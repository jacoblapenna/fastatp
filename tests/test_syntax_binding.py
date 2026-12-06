"""The Lexicon string formats are checked by the Rust core.

`tests/test_lex_types.py` and the interop vectors hold the behaviour,
unchanged from when this was Python. These pin what the move changed on
purpose, and that a string Rust cannot hold is refused rather than crashing.
"""

from __future__ import annotations

import pytest

from fastatp.lex import types
from fastatp.lex.types import MaxGraphemes, _grapheme_len

VALID = {
    "validate_did": "did:web:example.com",
    "validate_handle": "alice.example.com",
    "validate_at_identifier": "alice.example.com",
    "validate_nsid": "com.example.thing",
    "validate_tid": "3jzfcijpj2z2a",
    "validate_record_key": "self",
    "validate_uri": "https://example.com/a",
    "validate_datetime": "1985-04-12T23:20:50.123Z",
    "validate_language": "en-US",
    "validate_cid": "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a",
    "validate_at_uri": "at://did:plc:asdf123/com.example.thing/self",
}


@pytest.mark.parametrize("name", sorted(VALID))
def test_a_valid_value_comes_back_as_it_went_in(name: str) -> None:
    value = VALID[name]
    assert getattr(types, name)(value) is value


@pytest.mark.parametrize("name", sorted(VALID))
def test_a_trailing_newline_is_refused(name: str) -> None:
    # `$` in Python's `re` matches before a final newline, so most of these
    # used to pass
    with pytest.raises(ValueError):
        getattr(types, name)(VALID[name] + "\n")


@pytest.mark.parametrize("name", sorted(VALID))
def test_a_lone_surrogate_is_refused_not_a_crash(name: str) -> None:
    with pytest.raises(ValueError):
        getattr(types, name)("\ud800" + VALID[name])


@pytest.mark.parametrize(
    "value",
    [
        "1985-04-12T23:20:5\uff12Z",  # fullwidth two
        "198\u0663-04-12T23:20:50Z",  # arabic-indic three
        "1985-04-12T23:20:50.12\u0663Z",
    ],
)
def test_a_datetime_takes_ascii_digits_only(value: str) -> None:
    with pytest.raises(ValueError, match="datetime syntax not valid"):
        types.validate_datetime(value)


def test_the_messages_are_the_ones_python_gave() -> None:
    cases = {
        "validate_did": ("nope", "DID syntax not valid"),
        "validate_handle": ("a" * 254, r"handle is too long \(253 chars max\)"),
        "validate_at_identifier": ("nope", "not a valid DID or handle"),
        "validate_nsid": ("com.example", "NSID needs at least three parts"),
        "validate_tid": ("nope", "TID syntax not valid"),
        "validate_record_key": ("..", "record key syntax not valid"),
        "validate_uri": ("nope", "URI syntax not valid"),
        "validate_datetime": ("1985-04-12T23:20:60Z", "datetime leap second not allowed"),
        "validate_language": ("en-a-bb-a-cc", "duplicate variant or singleton"),
        "validate_cid": (
            "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG",
            "CIDv0 is not supported",
        ),
        "validate_at_uri": ("at://did:plc:asdf123/", "AT-URI can not have a trailing slash"),
    }
    for name, (value, message) in cases.items():
        with pytest.raises(ValueError, match=message):
            getattr(types, name)(value)


def test_a_loose_at_uri_keeps_its_trailing_slash_and_query() -> None:
    types.validate_at_uri("at://did:plc:asdf123/", strict=False)
    types.validate_at_uri("at://did:plc:asdf123/com.example.thing?x=1", strict=False)
    with pytest.raises(ValueError):
        types.validate_at_uri("at://did:plc:asdf123/com.example.thing?x=1")


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("", 0),
        ("abc", 3),
        ("é", 1),
        ("\r\n", 1),
        ("👨‍👩‍👧‍👧", 1),
        ("🇺🇸🇺", 2),
        # a conjunct: consonant, virama, consonant
        ("क्क", 1),
        # no consonant before the virama, so UAX #29 splits it; the old
        # counter said 1
        ("्क", 2),
        ("a्क", 2),
    ],
)
def test_graphemes_are_counted_by_the_unicode_rules(text: str, count: int) -> None:
    assert _grapheme_len(text) == count


def test_max_graphemes_counts_clusters_not_code_points() -> None:
    from typing import Annotated

    from pydantic import BaseModel, ValidationError

    class Post(BaseModel):
        text: Annotated[str, MaxGraphemes(2)]

    Post(text="👨‍👩‍👧‍👧é")
    with pytest.raises(ValidationError):
        Post(text="abc")


def test_regex_is_not_a_dependency() -> None:
    import tomllib
    from pathlib import Path

    project = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())
    names = [d.split(">")[0].split("=")[0].strip() for d in project["project"]["dependencies"]]
    assert "regex" not in names
