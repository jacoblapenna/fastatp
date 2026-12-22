//! Handle normalization against the vendored handle syntax vectors: a
//! valid handle normalizes to itself lower-cased unless its top-level
//! domain is one no handle may use, and an invalid one never normalizes
//! (normalizing drops surrounding space and a leading `@`, so a case that
//! is a valid handle once those are dropped is left out).

mod common;

use fastatp_core::handle::{normalize, HandleError, DISALLOWED_TLDS};

fn lines(name: &str) -> Vec<String> {
    let path = common::vectors_dir().join("syntax").join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .split('\n')
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_valid_handle_normalizes_unless_its_tld_is_reserved() {
    for line in lines("handle_syntax_valid.txt") {
        let lowered = line.to_ascii_lowercase();
        let tld = lowered.rsplit('.').next().unwrap();
        match normalize(&line) {
            Ok(handle) => assert_eq!(handle, lowered, "{line:?}"),
            Err(HandleError::DisallowedTld { .. }) => {
                assert!(DISALLOWED_TLDS.contains(&tld), "{line:?}")
            }
            Err(error) => panic!("{line:?}: {error}"),
        }
    }
}

#[test]
fn no_invalid_handle_normalizes() {
    for line in lines("handle_syntax_invalid.txt") {
        let bare = line.trim();
        let bare = bare.strip_prefix('@').unwrap_or(bare);
        if bare != line && fastatp_core::syntax::handle(&bare.to_ascii_lowercase()).is_ok() {
            continue;
        }
        assert!(normalize(&line).is_err(), "{line:?}");
    }
}
