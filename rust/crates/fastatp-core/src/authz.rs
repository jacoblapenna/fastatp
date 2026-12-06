//! The authorization decisions: is a grant still live, which grant speaks
//! for a subject, and is a pen vouched for right now.
//!
//! A capability or a delegation is a record in its grantor's repo. It is
//! live while the record is there and has not expired; deleting it is the
//! revocation. Everything here is a decision over records the caller has
//! already read: nothing fetches, and nothing reads a clock. The caller
//! says what time it is and hands over what the repos hold.
//!
//! Three decisions, each the one answer every peer must give:
//!
//! - [`is_expired`]: has a grant's `expiresAt` passed. A value that is not
//!   an atproto datetime has passed: what cannot be read fails closed.
//! - [`newest_live`]: of the grants in one repo, the one that speaks for
//!   each subject. The newest record key wins ([`rkey_order`]).
//! - [`DelegationWalk`]: is there an unbroken chain of live delegations
//!   from a root identity down to a pen. The walk asks for one repo at a
//!   time and the caller supplies it, or says it could not be read, which
//!   is the same as the repo holding nothing.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::syntax::datetime_micros;
use crate::tid::decode_tid;

/// Whether a grant with this `expiresAt` has expired at `now_micros`
/// (microseconds since the Unix epoch). A grant with no expiry never does;
/// one whose expiry is not an atproto datetime always has. A grant expires
/// at its expiry, not just after it.
pub fn is_expired(expires_at: Option<&str>, now_micros: i64) -> bool {
    match expires_at {
        None => false,
        Some(expiry) => datetime_micros(expiry).map_or(true, |expiry| expiry <= now_micros),
    }
}

/// The order record keys supersede in: a TID by the time it was minted,
/// then as text; a key that is not a TID sorts before every TID that has a
/// time, and among its kind as text.
pub fn rkey_order(a: &str, b: &str) -> Ordering {
    let minted = |rkey: &str| decode_tid(rkey).map_or(0, |(micros, _clock)| micros);
    // text compares by code point, which UTF-8's byte order is
    minted(a).cmp(&minted(b)).then_with(|| a.cmp(b))
}

/// One grant as its repo holds it: the record's key, who it is for, who
/// it says granted it (a delegation names its issuer; a capability does
/// not), and when it expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant<'a> {
    pub rkey: &'a str,
    pub subject: &'a str,
    pub issuer: Option<&'a str>,
    pub expires_at: Option<&'a str>,
}

/// The grant that speaks for each subject: positions in `grants`, one per
/// subject, in the order the subjects first appear among the live grants.
///
/// An expired grant is as good as absent. With `issuer` given, a grant
/// that names another issuer is dropped before anything is compared: a
/// repo cannot vouch in someone else's name, and a newer record that tries
/// must not shadow an older honest one. Of what is left, the newest record
/// key wins for each subject.
pub fn newest_live(grants: &[Grant<'_>], now_micros: i64, issuer: Option<&str>) -> Vec<usize> {
    let mut winners: Vec<usize> = Vec::new();
    let mut place: HashMap<&str, usize> = HashMap::new();
    for (index, grant) in grants.iter().enumerate() {
        if is_expired(grant.expires_at, now_micros) {
            continue;
        }
        if issuer.is_some_and(|issuer| grant.issuer != Some(issuer)) {
            continue;
        }
        match place.get(grant.subject) {
            None => {
                place.insert(grant.subject, winners.len());
                winners.push(index);
            }
            Some(&at) => {
                if rkey_order(grant.rkey, grants[winners[at]].rkey) == Ordering::Greater {
                    winners[at] = index;
                }
            }
        }
    }
    winners
}

/// One link of a chain: `issuer` vouches for `subject` with the record at
/// `rkey` in its own repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub issuer: String,
    pub rkey: String,
    pub subject: String,
}

/// What a [`DelegationWalk`] needs next, or what it found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The live delegations in this DID's repo: answer with
    /// [`DelegationWalk::supply`].
    Wanted(String),
    /// The chain from the root down to the pen, empty when the pen is the
    /// root itself.
    Vouched(Vec<Link>),
    /// No live chain. A missing record, an expired one, a repo that could
    /// not be read and a refusal all end here, and are not told apart.
    Refused,
}

/// A repo the walk has read and is working through.
struct Frame {
    issuer: String,
    /// `(rkey, subject)` for each live delegation, in the repo's order
    live: Vec<(String, String)>,
    /// the delegation being followed is `live[next - 1]`
    next: usize,
}

/// The presence walk: is `pen` vouched for by `root`, right now?
///
/// The walk owns no I/O. It names the repo it needs ([`Step::Wanted`]),
/// the caller reads that repo however it can and hands over its live
/// delegations with [`supply`](DelegationWalk::supply), and so on until
/// the walk ends. It goes depth first, in each repo's own order, and
/// reads no repo twice, so a cycle ends it and the number of delegators
/// bounds it.
pub struct DelegationWalk {
    pen: String,
    visited: HashSet<String>,
    stack: Vec<Frame>,
    step: Step,
}

impl DelegationWalk {
    pub fn new(pen: &str, root: &str) -> Self {
        let mut walk = DelegationWalk {
            pen: pen.to_owned(),
            visited: HashSet::new(),
            stack: Vec::new(),
            step: Step::Vouched(Vec::new()),
        };
        // the root presenting its own key is not a delegation question
        if pen != root {
            walk.visited.insert(root.to_owned());
            walk.step = Step::Wanted(root.to_owned());
        }
        walk
    }

    /// Where the walk stands.
    pub fn step(&self) -> &Step {
        &self.step
    }

    /// Answer a [`Step::Wanted`]: the wanted repo's live delegations as
    /// `(rkey, subject)`, one per subject, in the repo's order
    /// ([`newest_live`] gives exactly these), or `None` when the repo
    /// could not be read. Does nothing once the walk has ended.
    pub fn supply(&mut self, live: Option<Vec<(String, String)>>) {
        let Step::Wanted(issuer) = &self.step else {
            return;
        };
        let issuer = issuer.clone();
        if let Some(live) = live {
            if let Some((rkey, subject)) = live.iter().find(|(_, subject)| *subject == self.pen) {
                let mut chain: Vec<Link> = self
                    .stack
                    .iter()
                    .map(|frame| {
                        let (rkey, subject) = &frame.live[frame.next - 1];
                        Link {
                            issuer: frame.issuer.clone(),
                            rkey: rkey.clone(),
                            subject: subject.clone(),
                        }
                    })
                    .collect();
                chain.push(Link {
                    issuer,
                    rkey: rkey.clone(),
                    subject: subject.clone(),
                });
                self.stack.clear();
                self.step = Step::Vouched(chain);
                return;
            }
            self.stack.push(Frame {
                issuer,
                live,
                next: 0,
            });
        }
        self.advance();
    }

    /// Move to the next repo not yet read, backing out of repos that are
    /// used up.
    fn advance(&mut self) {
        while let Some(frame) = self.stack.last_mut() {
            let Some((_, subject)) = frame.live.get(frame.next) else {
                self.stack.pop();
                continue;
            };
            frame.next += 1;
            if self.visited.insert(subject.clone()) {
                self.step = Step::Wanted(subject.clone());
                return;
            }
        }
        self.step = Step::Refused;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_796_500_800_000_000; // 2026-12-05T20:00:00Z

    #[test]
    fn a_grant_expires_at_its_expiry() {
        assert!(!is_expired(None, NOW));
        assert!(!is_expired(Some("2026-12-05T20:00:00.000001Z"), NOW));
        assert!(is_expired(Some("2026-12-05T20:00:00Z"), NOW));
        assert!(is_expired(Some("2026-12-05T12:00:00-08:00"), NOW));
        assert!(!is_expired(Some("2026-12-05T12:00:01-08:00"), NOW));
    }

    #[test]
    fn an_expiry_that_cannot_be_read_has_passed() {
        for bad in [
            "",
            "tomorrow",
            "2099-01-01",
            "2099-01-01T00:00:00",
            "2099-13-01T00:00:00Z",
        ] {
            assert!(is_expired(Some(bad), NOW), "{bad}");
        }
    }

    #[test]
    fn a_newer_tid_supersedes_and_other_keys_sort_first() {
        let old = "3jzfcijpj2z2a";
        let new = "3k2fcijpj2z2a";
        assert_eq!(rkey_order(new, old), Ordering::Greater);
        assert_eq!(rkey_order(old, old), Ordering::Equal);
        assert_eq!(rkey_order("zzz", old), Ordering::Less);
        assert_eq!(rkey_order("b", "a"), Ordering::Greater);
        // the zero TID has no time, so it sorts among the plain keys
        assert_eq!(rkey_order("2222222222222", "a"), Ordering::Less);
    }

    fn grant<'a>(rkey: &'a str, subject: &'a str, issuer: Option<&'a str>) -> Grant<'a> {
        Grant {
            rkey,
            subject,
            issuer,
            expires_at: None,
        }
    }

    #[test]
    fn the_newest_live_grant_speaks_for_a_subject() {
        let mut expired = grant("3k4fcijpj2z2a", "did:web:bob", None);
        expired.expires_at = Some("2020-01-01T00:00:00Z");
        let grants = [
            grant("3jzfcijpj2z2a", "did:web:bob", None),
            grant("3jzfcijpj2z2b", "did:web:carol", None),
            grant("3k2fcijpj2z2a", "did:web:bob", None),
            expired,
        ];
        // bob keeps his first place, and his newest live record
        assert_eq!(newest_live(&grants, NOW, None), vec![2, 1]);
    }

    #[test]
    fn a_grant_in_another_name_is_dropped_before_it_can_shadow() {
        let grants = [
            grant("3jzfcijpj2z2a", "did:key:pen", Some("did:web:alice")),
            grant("3k2fcijpj2z2a", "did:key:pen", Some("did:web:mallory")),
            grant("3k2fcijpj2z2b", "did:key:other", None),
        ];
        assert_eq!(newest_live(&grants, NOW, Some("did:web:alice")), vec![0]);
        assert_eq!(newest_live(&grants, NOW, None), vec![1, 2]);
    }

    fn live(pairs: &[(&str, &str)]) -> Option<Vec<(String, String)>> {
        Some(
            pairs
                .iter()
                .map(|(rkey, subject)| ((*rkey).to_owned(), (*subject).to_owned()))
                .collect(),
        )
    }

    fn link(issuer: &str, rkey: &str, subject: &str) -> Link {
        Link {
            issuer: issuer.to_owned(),
            rkey: rkey.to_owned(),
            subject: subject.to_owned(),
        }
    }

    #[test]
    fn the_root_itself_needs_no_chain() {
        let walk = DelegationWalk::new("did:web:alice", "did:web:alice");
        assert_eq!(walk.step(), &Step::Vouched(vec![]));
    }

    #[test]
    fn a_direct_delegation_is_a_chain_of_one() {
        let mut walk = DelegationWalk::new("pen", "root");
        assert_eq!(walk.step(), &Step::Wanted("root".to_owned()));
        walk.supply(live(&[("r1", "other"), ("r2", "pen")]));
        assert_eq!(walk.step(), &Step::Vouched(vec![link("root", "r2", "pen")]));
    }

    #[test]
    fn the_walk_goes_down_and_backs_out() {
        let mut walk = DelegationWalk::new("pen", "root");
        walk.supply(live(&[("r1", "a"), ("r2", "b")]));
        assert_eq!(walk.step(), &Step::Wanted("a".to_owned()));
        walk.supply(live(&[("a1", "dead-end")]));
        assert_eq!(walk.step(), &Step::Wanted("dead-end".to_owned()));
        walk.supply(None);
        assert_eq!(walk.step(), &Step::Wanted("b".to_owned()));
        walk.supply(live(&[("b1", "c")]));
        walk.supply(live(&[("c1", "pen")]));
        assert_eq!(
            walk.step(),
            &Step::Vouched(vec![
                link("root", "r2", "b"),
                link("b", "b1", "c"),
                link("c", "c1", "pen"),
            ])
        );
        // an ended walk stays ended
        walk.supply(None);
        assert!(matches!(walk.step(), Step::Vouched(chain) if chain.len() == 3));
    }

    #[test]
    fn an_unreadable_root_refuses() {
        let mut walk = DelegationWalk::new("pen", "root");
        walk.supply(None);
        assert_eq!(walk.step(), &Step::Refused);
    }

    #[test]
    fn a_cycle_ends_the_walk() {
        let mut walk = DelegationWalk::new("pen", "root");
        walk.supply(live(&[("r1", "a")]));
        walk.supply(live(&[("a1", "root"), ("a2", "a"), ("a3", "b")]));
        assert_eq!(walk.step(), &Step::Wanted("b".to_owned()));
        walk.supply(live(&[("b1", "a")]));
        assert_eq!(walk.step(), &Step::Refused);
    }

    #[test]
    fn no_repo_is_read_twice() {
        let mut walk = DelegationWalk::new("pen", "root");
        walk.supply(live(&[("r1", "a"), ("r2", "b")]));
        walk.supply(live(&[("a1", "b")]));
        assert_eq!(walk.step(), &Step::Wanted("b".to_owned()));
        walk.supply(live(&[]));
        // b was read under a; root's own link to b is not followed again
        assert_eq!(walk.step(), &Step::Refused);
    }
}
