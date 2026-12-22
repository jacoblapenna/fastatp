//! Lexicon string-format conformance: the vendored `tests/vectors/syntax`
//! files. Every line of a `valid` file must pass and every line of an
//! `invalid` file must fail, except the lines a case lists as a marked
//! conflict (`SPACE_URI_CONFLICTS`): space URIs the Go reference's valid
//! file holds and FastATP refuses, as the TypeScript reference and the
//! spaces spec do. Those must fail.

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

const CASES: [(&str, Check, &[&str], &[&str]); 12] = [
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
        &["aturi_syntax_valid", "spaceuri_syntax_valid"],
        &["aturi_syntax_invalid", "spaceuri_syntax_invalid"],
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
        "space-ref",
        syntax::space_ref,
        &["spaceref_syntax_valid"],
        &["spaceref_syntax_invalid"],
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

// FASTATP-CONFLICT: indigo's space URI vectors call these valid. The
// TypeScript reference and the spaces spec take a space, or a whole record
// in it, and nothing in between; FastATP follows them (PROVENANCE.md).
const SPACE_URI_CONFLICTS: [&str; 2] = [
    "at:space/did:plc:asdf123/com.example.space/skey/did:plc:xyz",
    "at:space/did:plc:asdf123/com.example.space/skey/did:plc:xyz/com.example.record",
];

#[test]
fn valid_vectors_pass() {
    for (format, check, valid, _) in CASES {
        for file in valid {
            let cases = lines(&format!("{file}.txt"));
            assert!(!cases.is_empty(), "{file} is empty");
            for case in cases {
                if SPACE_URI_CONFLICTS.contains(&case.as_str()) {
                    assert!(check(&case).is_err(), "{format}: {case:?} accepted");
                    continue;
                }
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

// Edges no interop vector covers, pinned to the reference's verdict.
//
// The language strings and their verdicts are picked from shrike's
// reference-generated vectors (`testdata/syntax/ts_vectors.json` in
// `shrike`, MIT OR Apache-2.0), which record what the TypeScript
// `parseLanguageString` of `@atproto/syntax` answers for each string.
// That is the strict reading `syntax::language` follows.

/// Tags `parseLanguageString` takes: an extended-language subtag is three
/// letters in either case.
const LANGUAGE_TAKEN: [&str; 16] = [
    "zs-IrU",
    "zj-pGc",
    "oz-Zfc",
    "en-KGt",
    "zh-GNK",
    "dq-OFY",
    "zpp-pUi",
    "pb-lit-CMK-AgG",
    "qm-eJS-jgu-MRw",
    "ax-CAV-UT",
    "rb-ITS-340",
    "akx-vJA-923",
    "tby-DEf-JrBK",
    "wh-gQI-uO-2ocuKSz",
    "hlq-erN-X-MBvQJSwf-r-D",
    "ksn-CIQ-uEQAdq-s-PIXwa5XK",
];

/// Tags `parseLanguageString` refuses: the language itself is two or three
/// lower-case letters, never four to eight, and never upper case.
const LANGUAGE_REFUSED: [&str; 26] = [
    // a language of 5 to 8 lower-case letters
    "vitest",
    "nedis",
    "boont",
    "arevela",
    "biske",
    "mgsbp",
    "pwnpwn",
    "mqgel",
    "alwmshs",
    "ubhuh",
    "mqgel-zaj",
    "sntsnt-3",
    "mgyez-mgyez",
    "yfpei-yfpei",
    "mingo-i-mingo",
    "hzoxuj-ZNZL1f7",
    "hzoxuj-ZNZL1fv-ZNZL1FV",
    // of 4 letters, or of 5 in mixed case
    "Latn",
    "tsdp",
    "BxAqC",
    // an upper-case letter in the language, whatever follows it
    "vM-GGZ",
    "Zh-zJf",
    "ndF-GxA",
    "igU-igU",
    "muR-muR",
    // a fourth extended-language subtag
    "jgi-BsB-ufk-TTb-wNf",
];

#[test]
fn a_language_tag_is_read_as_the_reference_reads_it() {
    for tag in LANGUAGE_TAKEN {
        if let Err(reason) = syntax::language(tag) {
            panic!("language: {tag:?} refused: {reason}");
        }
    }
    for tag in LANGUAGE_REFUSED {
        assert!(syntax::language(tag).is_err(), "language: {tag:?} accepted");
    }
}

/// The reference's offset is `[+-](?:[0-1][0-9]|2[0-3]):[0-5][0-9]`, and
/// only `-00:00` is refused on top of it (`packages/syntax/src/datetime.ts`).
/// The interop files hold `-07:00` and `+07:00` alone, and a pattern that
/// refuses `-10:00` passes them.
#[test]
fn a_datetime_offset_is_any_hour_and_minute_of_the_day() {
    for offset in [
        "-10:00", "-20:00", "+10:00", "-23:59", "+23:59", "+00:00", "-00:30",
    ] {
        let value = format!("1985-04-12T23:20:50.123{offset}");
        if let Err(reason) = syntax::datetime(&value) {
            panic!("datetime: {value:?} refused: {reason}");
        }
    }
    for offset in [
        "-00:00", "-24:00", "+24:00", "-10:60", "-1:00", "-1000", "-10",
    ] {
        let value = format!("1985-04-12T23:20:50.123{offset}");
        assert!(
            syntax::datetime(&value).is_err(),
            "datetime: {value:?} accepted"
        );
    }
}
