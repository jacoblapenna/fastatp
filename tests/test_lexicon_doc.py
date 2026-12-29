"""LexiconDoc conformance: lexicon-valid/-invalid vectors and the full
com.atproto.* corpus round-trip (json -> Pydantic -> json, faithfully)."""

import json
from pathlib import Path

import pytest

from fastatp.exceptions import LexiconValidationError
from fastatp.lex.schema import LexiconCatalog, LexiconDoc
from tests.conftest import ATPROTO_LEXICONS

CORPUS = sorted(ATPROTO_LEXICONS.rglob("*.json"))


def test_corpus_present():
    # vendored, so a missing or emptied corpus is a failure, not a skip (an
    # empty CORPUS would otherwise parametrize test_corpus_round_trip to zero)
    assert ATPROTO_LEXICONS.is_dir(), f"lexicon corpus missing at {ATPROTO_LEXICONS}"
    assert len(CORPUS) > 50


@pytest.mark.parametrize("path", CORPUS, ids=lambda p: p.stem + "/" + p.parent.name)
def test_corpus_round_trip(path: Path):
    original = json.loads(path.read_text(encoding="utf-8"))
    doc = LexiconDoc.from_json_dict(original)
    assert doc.to_json_dict() == original


def test_lexicon_valid_vectors(interop_dir):
    cases = json.loads((interop_dir / "lexicon" / "lexicon-valid.json").read_text(encoding="utf-8"))
    for case in cases:
        doc = LexiconDoc.from_json_dict(case["lexicon"])
        assert doc.to_json_dict() == case["lexicon"], case["name"]


def test_lexicon_invalid_vectors(interop_dir):
    cases = json.loads(
        (interop_dir / "lexicon" / "lexicon-invalid.json").read_text(encoding="utf-8")
    )
    for case in cases:
        with pytest.raises(LexiconValidationError):
            LexiconDoc.from_json_dict(case["lexicon"])


def test_catalog_round_trip(interop_dir):
    for path in sorted((interop_dir / "lexicon" / "catalog").glob("*.json")):
        original = json.loads(path.read_text(encoding="utf-8"))
        doc = LexiconDoc.from_json_dict(original)
        assert doc.to_json_dict() == original, path.name


SPACE_CASES = json.loads(
    (Path(__file__).parent / "lexicon_cases" / "space.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", SPACE_CASES["valid"], ids=lambda c: c["name"])
def test_a_space_type_loads_and_round_trips(case):
    """A space type (``type: "space"``): the cases in
    ``tests/lexicon_cases/space.json``, which the Rust core is held to too."""
    doc = LexiconDoc.from_json_dict(case["lexicon"])
    assert doc.to_json_dict() == case["lexicon"]


@pytest.mark.parametrize("case", SPACE_CASES["invalid"], ids=lambda c: c["name"])
def test_a_malformed_space_type_is_refused(case):
    with pytest.raises(LexiconValidationError):
        LexiconDoc.from_json_dict(case["lexicon"])


def test_a_space_type_has_no_runtime_model():
    """It describes no data, as a permission set does not: loading it into a
    catalog works, and asking for its model says so."""
    from fastatp.lex.schema import from_lexicon_json

    with pytest.raises(LexiconValidationError, match="no runtime model"):
        from_lexicon_json(SPACE_CASES["valid"][0]["lexicon"])


def test_a_directory_of_lexicons_is_read_as_utf_8(tmp_path, monkeypatch):
    """Whatever the system's own encoding is: JSON is UTF-8, and Windows'
    is not before Python 3.15."""
    import io

    doc = {
        "lexicon": 1,
        "id": "com.example.accented",
        "description": "température",
        "defs": {"main": {"type": "token"}},
    }
    (tmp_path / "a.json").write_bytes(json.dumps(doc, ensure_ascii=False).encode())
    monkeypatch.setattr(io, "text_encoding", lambda given, *_: given or "cp1252")
    catalog = LexiconCatalog()
    assert catalog.add_directory(tmp_path) == 1
    assert catalog.doc("com.example.accented").description == "température"
