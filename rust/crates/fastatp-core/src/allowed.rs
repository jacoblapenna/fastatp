//! Which record types an app lets into a repo.
//!
//! A repo takes any record until it is given a list. The list is the app's
//! own check on itself, held where commits are made: it is not in the repo,
//! nobody else sees it, and it does not stop whoever holds the key.

use crate::syntax::{self, SyntaxError};

/// The records about who may read a repo, and the note of one ending. A repo
/// that could not hold these could not be shared, or stop being shared.
const ALWAYS: [&str; 2] = ["com.fastatp.auth.capability", "com.fastatp.auth.revocation"];

/// The lists a repo was given. Each one narrows: a record type has to be on
/// every list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowed {
    lists: Vec<Vec<String>>,
}

impl Allowed {
    /// Add a list, each entry an NSID or a pattern of one
    /// ([`check_pattern`]). Refused whole when one entry is neither, with
    /// that entry and why.
    pub fn narrow(
        &mut self,
        patterns: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<(), (String, SyntaxError)> {
        let patterns: Vec<String> = patterns.into_iter().map(Into::into).collect();
        for pattern in &patterns {
            check_pattern(pattern).map_err(|why| (pattern.clone(), why))?;
        }
        self.lists.push(patterns);
        Ok(())
    }

    /// May a record of the type `collection` be written?
    pub fn takes(&self, collection: &str) -> bool {
        ALWAYS.contains(&collection)
            || self
                .lists
                .iter()
                .all(|list| list.iter().any(|pattern| matches(pattern, collection)))
    }

    /// The first of a repo's paths (`collection/rkey`) that is of a type
    /// not taken.
    pub fn refuses<'a>(&self, paths: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
        if self.lists.is_empty() {
            return None;
        }
        // paths come sorted, so one collection's are together
        let mut taken = "";
        for path in paths {
            let collection = path.split_once('/').map_or(path, |(name, _)| name);
            if collection != taken {
                if !self.takes(collection) {
                    return Some(collection);
                }
                taken = collection;
            }
        }
        None
    }
}

/// An NSID, or one with `*` for some of its parts. A `*` stands for a whole
/// part, never a piece of one.
pub fn check_pattern(pattern: &str) -> Result<(), SyntaxError> {
    if !pattern.contains('*') {
        return syntax::nsid(pattern);
    }
    for part in pattern.split('.') {
        if part.contains('*') && part != "*" {
            return Err(SyntaxError("a * stands for a whole part of an NSID"));
        }
    }
    // with each * filled in it has to read as an NSID; a last * may stand
    // for several parts, so a short pattern is filled out to the three
    let mut filled = pattern.replace('*', "a");
    while filled.split('.').count() < 3 {
        filled.push_str(".a");
    }
    syntax::nsid(&filled)
}

/// `*` in the middle is exactly one part; at the end it is everything below,
/// one part or more.
fn matches(pattern: &str, collection: &str) -> bool {
    let mut wanted = pattern.split('.').peekable();
    let mut parts = collection.split('.');
    while let Some(want) = wanted.next() {
        let Some(part) = parts.next() else {
            return false;
        };
        if want == "*" {
            if wanted.peek().is_none() {
                return true;
            }
        } else if want != part {
            return false;
        }
    }
    parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(patterns: &[&str]) -> Allowed {
        let mut allowed = Allowed::default();
        allowed.narrow(patterns.iter().copied()).unwrap();
        allowed
    }

    #[test]
    fn a_star_is_one_part_in_the_middle_and_everything_below_at_the_end() {
        let below = only(&["com.things.*"]);
        assert!(below.takes("com.things.note") && below.takes("com.things.a.note"));
        assert!(!below.takes("com.things") && !below.takes("com.thingsnote.a"));
        let middle = only(&["com.*.note"]);
        assert!(middle.takes("com.things.note"));
        assert!(!middle.takes("com.note") && !middle.takes("com.a.b.note"));
        assert!(!middle.takes("com.things.other"));
        let exact = only(&["com.things.note"]);
        assert!(exact.takes("com.things.note"));
        assert!(!exact.takes("com.things.note.a") && !exact.takes("com.things.other"));
        assert!(only(&["*"]).takes("com.things.note"));
    }

    #[test]
    fn a_list_only_narrows_and_grants_are_always_taken() {
        let mut allowed = Allowed::default();
        assert!(allowed.takes("com.things.note"));
        allowed.narrow(["com.things.*"]).unwrap();
        allowed.narrow(["com.things.note", "org.other.*"]).unwrap();
        assert!(allowed.takes("com.things.note"));
        assert!(!allowed.takes("com.things.other") && !allowed.takes("org.other.note"));
        let none = only(&[]);
        assert!(!none.takes("com.things.note"));
        assert!(ALWAYS.iter().all(|grant| none.takes(grant)));
        assert!(!none.takes("com.fastatp.auth.delegation"));
    }

    #[test]
    fn an_entry_that_is_no_nsid_refuses_the_whole_list() {
        let mut allowed = Allowed::default();
        for bad in [
            "",
            "com.things",
            "com.th*.note",
            "com..*",
            "com.things.**",
            "9.*",
        ] {
            assert_eq!(allowed.narrow(["com.a.b", bad]).unwrap_err().0, bad);
        }
        assert_eq!(allowed, Allowed::default());
        for good in ["*", "com.*", "*.things.note", "com.*.*"] {
            assert_eq!(check_pattern(good), Ok(()), "{good}");
        }
    }

    #[test]
    fn a_repo_that_holds_something_else_says_what() {
        let allowed = only(&["com.things.note"]);
        let held = ["com.fastatp.auth.capability/1", "com.things.note/1"];
        assert_eq!(allowed.refuses(held), None);
        assert_eq!(
            allowed.refuses(["com.things.note/1", "com.things.other/1"]),
            Some("com.things.other")
        );
        assert_eq!(Allowed::default().refuses(["anything/1"]), None);
    }
}
