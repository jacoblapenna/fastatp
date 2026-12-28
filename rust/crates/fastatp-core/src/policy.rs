//! The decisions a builder can take over, and what each is called.
//!
//! A peer decides things in loops its builder cannot reach: what to do when
//! a followed peer's event is refused, whether to admit a key whose type is
//! on the way out. A builder registers a handler for one such decision and
//! the peer asks it at that moment (ADR 0006).
//!
//! This module is the shared vocabulary: the kinds, the places, the answers
//! and each kind's default, defined once so a Rust peer and a Python peer
//! mean the same thing by the same name. Registering a handler and calling
//! it belong to each language's own peer.
//!
//! A handler decides policy, never validity. Every answer here is something
//! to do after a refusal, or a way to be stricter than the default. None of
//! them accepts what failed verification.

use crate::sync::SyncError;

/// Why a followed peer's event was refused.
///
/// More kinds will come, which is why a handler is registered for one kind
/// by name and never for all of them.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The event is sound but does not follow the commit the follower
    /// holds: there is a gap between the two, and it cannot be verified
    /// against the state held. A commit in between never arrived, or
    /// arrived and was refused.
    CommitGap,
    /// A `#sync` whose tree holds a block that is present and is not a
    /// readable tree node. Its signer vouched for those bytes.
    MalformedTree,
    /// The commit's signature does not verify under the producer's current
    /// keys, or the commit is for another DID.
    BadSignature,
    /// The producer's DID document offers no signing key of an algorithm
    /// this peer has chosen to accept, so the signature was never looked
    /// at. Every commit from that producer is refused the same way until
    /// this peer's builder accepts the algorithm or the producer rotates
    /// to one it accepts (ADR 0009). A document that offers an accepted
    /// key beside another is checked against the accepted one, and a
    /// commit that fails there is a [`Refusal::BadSignature`].
    AlgorithmNotAccepted,
    /// The commit verified under a key whose type is deprecated, and the
    /// builder's own handler refused it.
    DeprecatedKey,
    /// No DID document could be had for the producer, so the event could
    /// not be checked at all. The cause may pass (a network fault, a
    /// timeout) or may not (a DID that is unknown, or deactivated); the
    /// error says which.
    Unresolved,
    /// Any other event that was refused: the kind for a refusal with no
    /// kind of its own.
    BadEvent,
    /// The producer sent its own error in place of an event: it cannot
    /// serve the follower from where the follower asked (a cursor it has
    /// not reached, a follower it dropped for falling behind). There the
    /// producer did the refusing, as in no other kind. A frame too large
    /// for the follower to take in is reported here as well: it was not
    /// read, so like an error frame it leaves no event to check and a
    /// stream that cannot be followed from where it is.
    ProducerError,
    /// A recovery did not work: the producer's repo could not be fetched,
    /// or what was fetched did not verify. The copy held stays as it was,
    /// and may be out of date.
    RecoveryFailed,
}

impl Refusal {
    /// Every kind there is, in the order the documentation lists them.
    pub const ALL: &'static [Refusal] = &[
        Refusal::CommitGap,
        Refusal::MalformedTree,
        Refusal::BadSignature,
        Refusal::AlgorithmNotAccepted,
        Refusal::DeprecatedKey,
        Refusal::Unresolved,
        Refusal::BadEvent,
        Refusal::ProducerError,
        Refusal::RecoveryFailed,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Refusal::CommitGap => "commit-gap",
            Refusal::MalformedTree => "malformed-tree",
            Refusal::BadSignature => "bad-signature",
            Refusal::AlgorithmNotAccepted => "algorithm-not-accepted",
            Refusal::DeprecatedKey => "deprecated-key",
            Refusal::Unresolved => "unresolved",
            Refusal::BadEvent => "bad-event",
            Refusal::ProducerError => "producer-error",
            Refusal::RecoveryFailed => "recovery-failed",
        }
    }

    pub fn parse(name: &str) -> Option<Refusal> {
        Self::ALL.iter().copied().find(|kind| kind.name() == name)
    }

    /// What a peer does about this kind when its builder has registered
    /// nothing. A gap, and a producer's own error, is answered by fetching
    /// the producer's state; anything else is dropped. No default
    /// unfollows: that is always the builder's.
    pub fn default_next(self) -> Next {
        match self {
            Refusal::CommitGap | Refusal::ProducerError => Next::Recover,
            _ => Next::Ignore,
        }
    }

    /// The answers a handler for this kind can give. Any other is treated
    /// as the default. A producer's error cannot be ignored: there is no
    /// event to drop, and the stream cannot be followed from where it is.
    pub fn answers(self) -> &'static [Next] {
        match self {
            Refusal::ProducerError => &[Next::Recover, Next::Unfollow],
            _ => Next::ALL,
        }
    }

    /// The kind of a refusal the core raised while checking an event.
    pub fn of(error: &SyncError) -> Refusal {
        match error {
            SyncError::Gap { .. } | SyncError::NothingHeld | SyncError::PrevDataMismatch { .. } => {
                Refusal::CommitGap
            }
            SyncError::MalformedTree(_) => Refusal::MalformedTree,
            _ => Refusal::BadEvent,
        }
    }
}

/// What happens after a refusal.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Next {
    /// Fetch the producer's full current state, verify it, adopt it, and
    /// carry on from there.
    Recover,
    /// Stop following this producer.
    Unfollow,
    /// Drop the event and carry on following.
    Ignore,
}

impl Next {
    pub const ALL: &'static [Next] = &[Next::Recover, Next::Unfollow, Next::Ignore];

    pub fn name(self) -> &'static str {
        match self {
            Next::Recover => "recover",
            Next::Unfollow => "unfollow",
            Next::Ignore => "ignore",
        }
    }

    pub fn parse(name: &str) -> Option<Next> {
        Self::ALL.iter().copied().find(|next| next.name() == name)
    }
}

/// Where a key of a deprecated type was seen. Only a key that has proved
/// itself there is worth asking about.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Seen {
    /// A browser pen's knock that verified, before anything is read.
    Knock,
    /// A followed peer's commit that verified.
    Commit,
    /// A proof pushed to a peer's intake, whose commit verified.
    PushedProof,
}

impl Seen {
    pub const ALL: &'static [Seen] = &[Seen::Knock, Seen::Commit, Seen::PushedProof];

    pub fn name(self) -> &'static str {
        match self {
            Seen::Knock => "knock",
            Seen::Commit => "commit",
            Seen::PushedProof => "pushed-proof",
        }
    }

    pub fn parse(name: &str) -> Option<Seen> {
        Self::ALL.iter().copied().find(|seen| seen.name() == name)
    }
}

/// Why a follow ended without the builder asking it to.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ended {
    /// The producer closed its firehose.
    Closed,
    /// The source failed in a way it does not retry.
    Failed,
}

impl Ended {
    pub const ALL: &'static [Ended] = &[Ended::Closed, Ended::Failed];

    pub fn name(self) -> &'static str {
        match self {
            Ended::Closed => "closed",
            Ended::Failed => "failed",
        }
    }

    pub fn parse(name: &str) -> Option<Ended> {
        Self::ALL.iter().copied().find(|ended| ended.name() == name)
    }
}

/// Why the doorman refused a read of a gated repo.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unadmitted {
    /// The connection could not be tied to any identity.
    NoIdentity,
    /// The caller is known, and the repo grants it nothing for reading.
    NotAdmitted,
    /// The caller is let in, and did not come over the post-quantum tunnel
    /// the repo is hosted with.
    PostQuantumRequired,
}

impl Unadmitted {
    pub const ALL: &'static [Unadmitted] = &[
        Unadmitted::NoIdentity,
        Unadmitted::NotAdmitted,
        Unadmitted::PostQuantumRequired,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Unadmitted::NoIdentity => "no-identity",
            Unadmitted::NotAdmitted => "not-admitted",
            Unadmitted::PostQuantumRequired => "post-quantum-required",
        }
    }

    pub fn parse(name: &str) -> Option<Unadmitted> {
        Self::ALL.iter().copied().find(|why| why.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_parses_back_and_no_two_are_alike() {
        for kind in Refusal::ALL {
            assert_eq!(Refusal::parse(kind.name()), Some(*kind));
        }
        for next in Next::ALL {
            assert_eq!(Next::parse(next.name()), Some(*next));
        }
        for seen in Seen::ALL {
            assert_eq!(Seen::parse(seen.name()), Some(*seen));
        }
        for ended in Ended::ALL {
            assert_eq!(Ended::parse(ended.name()), Some(*ended));
        }
        for why in Unadmitted::ALL {
            assert_eq!(Unadmitted::parse(why.name()), Some(*why));
        }
        assert_eq!(Refusal::parse("gap"), None);
        assert_eq!(Next::parse("accept"), None);
        assert_eq!(Seen::parse(""), None);
    }

    #[test]
    fn only_a_gap_and_a_producer_error_recover_and_nothing_unfollows_by_default() {
        for kind in Refusal::ALL {
            let expected = if matches!(kind, Refusal::CommitGap | Refusal::ProducerError) {
                Next::Recover
            } else {
                Next::Ignore
            };
            assert_eq!(kind.default_next(), expected);
        }
    }

    #[test]
    fn every_default_is_an_answer_its_kind_takes() {
        for kind in Refusal::ALL {
            assert!(kind.answers().contains(&kind.default_next()));
        }
        assert!(!Refusal::ProducerError.answers().contains(&Next::Ignore));
    }

    #[test]
    fn no_answer_accepts_what_was_refused() {
        // the closed set is the rule: a handler picks what happens next,
        // and none of the choices is to take the event after all
        let names: Vec<_> = Next::ALL.iter().map(|next| next.name()).collect();
        assert_eq!(names, ["recover", "unfollow", "ignore"]);
    }
}
