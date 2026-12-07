//! The doorman: who may read a hosted repo, and from where in its stream.
//!
//! A host serves repos. A public one is open. A gated one admits two kinds
//! of caller: its owner, and a reader holding a live capability record in
//! **that repo's own** records. Presence is authorization and absence is
//! revocation, so the answer is read from the repo each time it is asked.
//!
//! Nothing here reads a repo, a socket or a clock. The caller says who
//! knocked and what proved it, whether the repo is public, and what the
//! repo's records grant; the answers here are the rules themselves, so a
//! host in any language admits and refuses the same callers.

/// Who is asking, and what proved it.
///
/// `proof` is the scope of the evidence: `"signature"` when the caller
/// signed a challenge with the key its `did:key` names; `"repo:<did>"`
/// when the identity was established by records in that repo (a tunnel
/// bound by a capability there, or a delegation chain rooted there); None
/// when nothing says. The capability rule needs only the DID. The owner
/// rule needs the proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller<'a> {
    pub did: &'a str,
    pub proof: Option<&'a str>,
}

/// What a caller could be to a repo, going by its proof alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerClaim {
    /// A pen (`did:key`) whose proof stands for this repo. It is the owner
    /// if it is the pen that writes the repo, which the host checks: the
    /// key verifies the head commit, or the host's own rule names it.
    Pen,
    /// The repo's identity itself, established by this repo's own records:
    /// the identity reading its repo through one of its devices.
    Identity,
    /// Not an owner, whatever it says.
    Stranger,
}

/// The owner rule's first half: is the caller's proof this repo's own?
///
/// The proof must be a signature by the pen, or a binding or delegation
/// chain rooted in **this** repo's records. A DID with no stated proof, or
/// one established by another hosted repo's records, is never an owner
/// here: any repo can write a record naming any DID, and a record in
/// another repo must never make someone the owner of this one. A document
/// DID that is not the repo's own is a different identity, never a pen.
pub fn owner_claim(caller: Caller<'_>, repo_did: &str) -> OwnerClaim {
    let here = caller
        .proof
        .and_then(|proof| proof.strip_prefix("repo:"))
        .is_some_and(|scope| scope == repo_did);
    if caller.did.starts_with("did:key:") {
        if here || caller.proof == Some("signature") {
            return OwnerClaim::Pen;
        }
        return OwnerClaim::Stranger;
    }
    if here && caller.did == repo_did {
        OwnerClaim::Identity
    } else {
        OwnerClaim::Stranger
    }
}

/// The doorman's answer for one read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The repo is public: anyone reads.
    Public,
    /// The caller is the repo's owner, and the host allows owner pull.
    Owner,
    /// The caller holds a live capability for the action in this repo.
    Granted,
    /// The connection could not be tied to any identity.
    NoIdentity,
    /// The caller is known, and this repo grants it nothing for the
    /// action.
    NotAdmitted,
}

impl Verdict {
    pub fn admits(self) -> bool {
        matches!(self, Verdict::Public | Verdict::Owner | Verdict::Granted)
    }

    /// Why the read is refused, as a builder's handler is told it; None
    /// when it is admitted.
    pub fn unadmitted(self) -> Option<crate::policy::Unadmitted> {
        match self {
            Verdict::NoIdentity => Some(crate::policy::Unadmitted::NoIdentity),
            Verdict::NotAdmitted => Some(crate::policy::Unadmitted::NotAdmitted),
            Verdict::Public | Verdict::Owner | Verdict::Granted => None,
        }
    }
}

/// What the host knows about a caller of a gated repo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing<'a> {
    /// The caller is the owner and the host opted the repo into owner
    /// pull.
    pub owner: bool,
    /// The actions of the caller's live capability in this repo, or None
    /// when it holds none.
    pub granted: Option<&'a [&'a str]>,
}

/// May this caller perform `action` (reading is `subscribe`) on the repo?
/// `standing` is None when the connection named nobody. Every way of not
/// being admitted fails closed.
pub fn admit(public: bool, standing: Option<Standing<'_>>, action: &str) -> Verdict {
    if public {
        return Verdict::Public;
    }
    let Some(standing) = standing else {
        return Verdict::NoIdentity;
    };
    if standing.owner {
        return Verdict::Owner;
    }
    match standing.granted {
        Some(actions) if actions.contains(&action) => Verdict::Granted,
        _ => Verdict::NotAdmitted,
    }
}

/// Where a subscriber's stream starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchUp {
    /// No cursor: the live tail only.
    Live,
    /// The cursor is ahead of the stream: a `FutureCursor` error frame,
    /// then close.
    Future,
    /// The cursor is older than what the host kept: an `OutdatedCursor`
    /// info frame, then a `#sync` of the current state.
    Checkpoint,
    /// Replay every kept frame whose seq is above the cursor, then the
    /// live tail.
    Replay,
}

/// What to send a subscriber who asked to resume after `cursor`, on a
/// stream whose last seq is `seq` and whose oldest kept frame is
/// `oldest_kept` (None when it kept none).
pub fn catch_up(cursor: Option<i64>, seq: i64, oldest_kept: Option<i64>) -> CatchUp {
    let Some(cursor) = cursor else {
        return CatchUp::Live;
    };
    if cursor > seq {
        return CatchUp::Future;
    }
    // is there an event after the cursor that the host no longer holds?
    let gap = match oldest_kept {
        // nothing kept: only a subscriber already at the head missed none
        None => cursor < seq,
        // the event after the cursor is older than the oldest kept
        Some(oldest) => oldest.checked_sub(1).is_some_and(|before| cursor < before),
    };
    if gap {
        CatchUp::Checkpoint
    } else {
        CatchUp::Replay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "did:web:alice.example";
    const PEN: &str = "did:key:zDnaerx9CtbPJ1q36T5Ln3wYt3MQYeGRG5ehnPAmxcf5mDZpv";

    fn caller<'a>(did: &'a str, proof: Option<&'a str>) -> Caller<'a> {
        Caller { did, proof }
    }

    #[test]
    fn a_pen_may_be_the_owner_only_on_this_repos_word_or_its_own() {
        let here = format!("repo:{REPO}");
        assert_eq!(
            owner_claim(caller(PEN, Some("signature")), REPO),
            OwnerClaim::Pen
        );
        assert_eq!(owner_claim(caller(PEN, Some(&here)), REPO), OwnerClaim::Pen);
        for proof in [
            None,
            Some("repo:did:web:mallory.example"),
            Some(""),
            Some("repo:"),
        ] {
            assert_eq!(owner_claim(caller(PEN, proof), REPO), OwnerClaim::Stranger);
        }
    }

    #[test]
    fn the_identity_is_itself_only_through_its_own_repo() {
        let here = format!("repo:{REPO}");
        assert_eq!(
            owner_claim(caller(REPO, Some(&here)), REPO),
            OwnerClaim::Identity
        );
        // a signature proves a did:key, never a document DID
        for proof in [
            None,
            Some("signature"),
            Some("repo:did:web:mallory.example"),
        ] {
            assert_eq!(owner_claim(caller(REPO, proof), REPO), OwnerClaim::Stranger);
        }
        // another identity, even on this repo's word, is not the owner
        assert_eq!(
            owner_claim(caller("did:web:bob.example", Some(&here)), REPO),
            OwnerClaim::Stranger
        );
        // a device repo's DID is its own pen
        assert_eq!(
            owner_claim(caller(PEN, Some("signature")), PEN),
            OwnerClaim::Pen
        );
    }

    #[test]
    fn the_doorman_fails_closed() {
        let nobody = Standing {
            owner: false,
            granted: None,
        };
        assert_eq!(admit(true, None, "subscribe"), Verdict::Public);
        assert_eq!(admit(false, None, "subscribe"), Verdict::NoIdentity);
        assert_eq!(
            admit(false, Some(nobody), "subscribe"),
            Verdict::NotAdmitted
        );
        let owner = Standing {
            owner: true,
            granted: None,
        };
        assert_eq!(admit(false, Some(owner), "subscribe"), Verdict::Owner);
        let sender = Standing {
            owner: false,
            granted: Some(&["send"]),
        };
        assert_eq!(
            admit(false, Some(sender), "subscribe"),
            Verdict::NotAdmitted
        );
        assert_eq!(admit(false, Some(sender), "send"), Verdict::Granted);
        let none = Standing {
            owner: false,
            granted: Some(&[]),
        };
        assert_eq!(admit(false, Some(none), "subscribe"), Verdict::NotAdmitted);
        assert!(Verdict::Granted.admits() && Verdict::Owner.admits() && Verdict::Public.admits());
        assert!(!Verdict::NoIdentity.admits() && !Verdict::NotAdmitted.admits());
    }

    #[test]
    fn a_cursor_says_where_the_stream_starts() {
        assert_eq!(catch_up(None, 10, Some(5)), CatchUp::Live);
        assert_eq!(catch_up(Some(11), 10, Some(5)), CatchUp::Future);
        assert_eq!(catch_up(Some(10), 10, Some(5)), CatchUp::Replay);
        assert_eq!(catch_up(Some(4), 10, Some(5)), CatchUp::Replay);
        assert_eq!(catch_up(Some(3), 10, Some(5)), CatchUp::Checkpoint);
        assert_eq!(catch_up(Some(-7), 10, Some(5)), CatchUp::Checkpoint);
        // nothing kept: at the head there is no gap, behind it there is
        assert_eq!(catch_up(Some(10), 10, None), CatchUp::Replay);
        assert_eq!(catch_up(Some(9), 10, None), CatchUp::Checkpoint);
        assert_eq!(catch_up(Some(0), 0, None), CatchUp::Replay);
        assert_eq!(catch_up(Some(i64::MAX), i64::MAX, None), CatchUp::Replay);
        // one behind the head at the very end of the range is still a gap
        assert_eq!(
            catch_up(Some(i64::MAX - 1), i64::MAX, None),
            CatchUp::Checkpoint
        );
        assert_eq!(
            catch_up(Some(i64::MAX - 1), i64::MAX, Some(i64::MAX)),
            CatchUp::Replay
        );
        assert_eq!(
            catch_up(Some(i64::MAX - 2), i64::MAX, Some(i64::MAX)),
            CatchUp::Checkpoint
        );
        assert_eq!(catch_up(Some(i64::MIN), 0, Some(i64::MIN)), CatchUp::Replay);
    }
}
