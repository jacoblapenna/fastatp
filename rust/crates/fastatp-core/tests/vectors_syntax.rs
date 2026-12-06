//! Lexicon string-format conformance: the vendored `tests/vectors/syntax`
//! files. Every line of a `valid` file must pass and every line of an
//! `invalid` file must fail.

mod common;

use fastatp_core::syntax::{self, SyntaxError};

type Check = fn(&str) -> Result<(), SyntaxError>;

/// The lines of a vector file, as the reference's `readInteropFile` reads
/// them: comments and empty lines dropped, everything else kept verbatim
/// (leading and trailing spaces are part of some cases).
fn lines(name: &str) -> Vec<String> {
    let path = common::vectors_dir().join("syntax").join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .split('\n')
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn at_uri(v: &str) -> Result<(), SyntaxError> {
    syntax::at_uri(v, true)
}

const CASES: [(&str, Check, &[&str], &[&str]); 11] = [
    (
        "did",
        syntax::did,
        &["did_syntax_valid"],
        &["did_syntax_invalid"],
    ),
    (
        "handle",
        syntax::handle,
        &["handle_syntax_valid"],
        &["handle_syntax_invalid"],
    ),
    (
        "at-identifier",
        syntax::at_identifier,
        &["atidentifier_syntax_valid"],
        &["atidentifier_syntax_invalid"],
    ),
    (
        "nsid",
        syntax::nsid,
        &["nsid_syntax_valid"],
        &["nsid_syntax_invalid"],
    ),
    (
        "at-uri",
        at_uri,
        &["aturi_syntax_valid"],
        &["aturi_syntax_invalid"],
    ),
    (
        "cid",
        syntax::cid,
        &["cid_syntax_valid"],
        &["cid_syntax_invalid"],
    ),
    (
        "tid",
        syntax::tid,
        &["tid_syntax_valid"],
        &["tid_syntax_invalid"],
    ),
    (
        "record-key",
        syntax::record_key,
        &["recordkey_syntax_valid"],
        &["recordkey_syntax_invalid"],
    ),
    (
        "uri",
        syntax::uri,
        &["uri_syntax_valid"],
        &["uri_syntax_invalid"],
    ),
    (
        "language",
        syntax::language,
        &["language_syntax_valid"],
        &["language_syntax_invalid", "language_parse_invalid"],
    ),
    (
        "datetime",
        syntax::datetime,
        &["datetime_syntax_valid"],
        &["datetime_syntax_invalid", "datetime_parse_invalid"],
    ),
];

#[test]
fn valid_vectors_pass() {
    for (format, check, valid, _) in CASES {
        for file in valid {
            let cases = lines(&format!("{file}.txt"));
            assert!(!cases.is_empty(), "{file} is empty");
            for case in cases {
                if let Err(reason) = check(&case) {
                    panic!("{format}: {case:?} refused: {reason}");
                }
            }
        }
    }
}

#[test]
fn invalid_vectors_fail() {
    for (format, check, _, invalid) in CASES {
        for file in invalid {
            let cases = lines(&format!("{file}.txt"));
            assert!(!cases.is_empty(), "{file} is empty");
            for case in cases {
                assert!(check(&case).is_err(), "{format}: {case:?} accepted");
            }
        }
    }
}
