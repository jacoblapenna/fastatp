"""Conformance tests for the Lexicon string-format validators.

Driven by the CC-0 interop vectors in reference/atproto-interop-tests/syntax.
Each format has a valid file (every line must pass) and one or more invalid
files (every line must fail).
"""

import pytest

from fastatp.lex.types import (
    validate_at_identifier,
    validate_at_uri,
    validate_cid,
    validate_datetime,
    validate_did,
    validate_handle,
    validate_language,
    validate_nsid,
    validate_record_key,
    validate_space_ref,
    validate_tid,
    validate_uri,
)
from tests.conftest import read_vector_lines

VALIDATORS = {
    "did": validate_did,
    "handle": validate_handle,
    "atidentifier": validate_at_identifier,
    "nsid": validate_nsid,
    "aturi": validate_at_uri,
    "cid": validate_cid,
    "tid": validate_tid,
    "recordkey": validate_record_key,
    "spaceref": validate_space_ref,
    "uri": validate_uri,
    "language": validate_language,
    "datetime": validate_datetime,
}

# (format, vector file stem, should pass)
CASES = [
    ("did", "did_syntax_valid", True),
    ("did", "did_syntax_invalid", False),
    ("handle", "handle_syntax_valid", True),
    ("handle", "handle_syntax_invalid", False),
    ("atidentifier", "atidentifier_syntax_valid", True),
    ("atidentifier", "atidentifier_syntax_invalid", False),
    ("nsid", "nsid_syntax_valid", True),
    ("nsid", "nsid_syntax_invalid", False),
    ("aturi", "aturi_syntax_valid", True),
    ("aturi", "aturi_syntax_invalid", False),
    ("aturi", "spaceuri_syntax_valid", True),
    ("aturi", "spaceuri_syntax_invalid", False),
    ("cid", "cid_syntax_valid", True),
    ("cid", "cid_syntax_invalid", False),
    ("tid", "tid_syntax_valid", True),
    ("tid", "tid_syntax_invalid", False),
    ("recordkey", "recordkey_syntax_valid", True),
    ("recordkey", "recordkey_syntax_invalid", False),
    ("spaceref", "spaceref_syntax_valid", True),
    ("spaceref", "spaceref_syntax_invalid", False),
    ("uri", "uri_syntax_valid", True),
    ("uri", "uri_syntax_invalid", False),
    ("language", "language_syntax_valid", True),
    ("language", "language_syntax_invalid", False),
    ("language", "language_parse_invalid", False),
    ("datetime", "datetime_syntax_valid", True),
    ("datetime", "datetime_syntax_invalid", False),
    ("datetime", "datetime_parse_invalid", False),
]


def test_datetime_year_zero_matches_ts_reference():
    """Pin an edge no interop vector covers: bare year-0000 datetimes.

    The TS reference (reference/atproto/packages/syntax/src/datetime.ts)
    defines the valid range as "the years 0000 and 9999" and errors only
    when a datetime "normalizes to a negative year". So bare 0000-...Z is
    VALID, while 0000-01-01T00:00:00+01:00 normalizes to year -1 and is
    invalid (it appears in datetime_syntax_invalid.txt; covered above).
    The MarshalX SDK rejects bare year-0000 — a divergence on this uncovered
    edge; ours matches the reference.
    """
    validator = VALIDATORS["datetime"]
    validator("0000-01-01T00:00:00Z")
    validator("0000-01-01T00:00:00.000Z")
    with pytest.raises(ValueError):
        validator("0000-01-01T00:00:00+01:00")  # normalizes to year -1


# Language tags no interop vector covers, with the verdict of the reference's
# strict parseLanguageString (reference/atproto/packages/syntax/src/language.ts).
# Picked from shrike's reference-generated vectors (testdata/syntax/ts_vectors.json
# in shrike, MIT OR Apache-2.0). The fuller set is in the core's
# rust/crates/fastatp-core/tests/vectors_syntax.rs.
LANGUAGE_PINS = [
    # an extended-language subtag is three letters in either case
    ("zs-IrU", True),
    ("zh-GNK", True),
    ("qm-eJS-jgu-MRw", True),
    ("rb-ITS-340", True),
    ("tby-DEf-JrBK", True),
    # the language itself is two or three lower-case letters
    ("vitest", False),
    ("arevela", False),
    ("mqgel-zaj", False),
    ("mingo-i-mingo", False),
    ("tsdp", False),
    ("Zh-zJf", False),
    # a fourth extended-language subtag
    ("jgi-BsB-ufk-TTb-wNf", False),
]


@pytest.mark.parametrize(("value", "expect_ok"), LANGUAGE_PINS)
def test_language_matches_ts_reference(value, expect_ok):
    if expect_ok:
        assert validate_language(value) == value
    else:
        with pytest.raises(ValueError):
            validate_language(value)


def test_datetime_offsets_match_ts_reference():
    """Pin an edge no interop vector covers: offsets other than 07:00.

    The TS reference takes any hour 00 to 23 and minute 00 to 59 either side
    of UTC and refuses only "-00:00". A pattern that refuses "-10:00" passes
    the interop files, which hold "-07:00" and "+07:00" alone.
    """
    for offset in ("-10:00", "-20:00", "+10:00", "-23:59", "+00:00"):
        validate_datetime(f"1985-04-12T23:20:50.123{offset}")
    for offset in ("-00:00", "-24:00", "-10:60"):
        with pytest.raises(ValueError):
            validate_datetime(f"1985-04-12T23:20:50.123{offset}")


# FASTATP-CONFLICT: indigo's space URI vectors call these valid. The
# TypeScript reference and the spaces spec take a space, or a whole record in
# it, and nothing in between; FastATP follows them (tests/vectors/PROVENANCE.md).
SPACE_URI_CONFLICTS = {
    "at:space/did:plc:asdf123/com.example.space/skey/did:plc:xyz",
    "at:space/did:plc:asdf123/com.example.space/skey/did:plc:xyz/com.example.record",
}


@pytest.mark.parametrize(("fmt", "stem", "expect_ok"), CASES)
def test_syntax_vectors(interop_dir, fmt, stem, expect_ok):
    validator = VALIDATORS[fmt]
    lines = read_vector_lines(f"{stem}.txt")
    assert lines, f"no vectors loaded from {stem}.txt"
    failures = []
    for value in lines:
        try:
            validator(value)
            ok = True
        except ValueError:
            ok = False
        expected = expect_ok and value not in SPACE_URI_CONFLICTS
        if ok != expected:
            failures.append(value)
    assert not failures, f"{fmt}/{stem}: {len(failures)} mismatches: {failures[:10]!r}"
