"""Small rules of the Lexicon layer that no interop vector covers, each
pinned to what the atproto reference does."""

import pytest

from fastatp.lex.schema import LexiconDoc, _mime_matches


@pytest.mark.parametrize(
    ("pattern", "mime", "matches"),
    [
        ("image/*", "image/png", True),
        ("image/*", "image/", True),
        # the reference matches `image/*` by the prefix `image/`: a type
        # with no subtype is not in the family
        ("image/*", "image", False),
        ("image/*", "imagex/png", False),
        ("*/*", "anything", True),
        ("text/plain", "text/plain", True),
        ("text/plain", "text/html", False),
    ],
)
def test_a_wildcard_mime_type_matches_by_its_prefix(pattern, mime, matches):
    assert _mime_matches(pattern, mime) is matches


def _doc(field: dict) -> dict:
    return {
        "lexicon": 1,
        "id": "com.example.invalid",
        "defs": {
            "main": {"type": "object", "properties": {"test": field}},
            "test": {"type": "object", "properties": {}},
        },
    }


@pytest.mark.parametrize(
    "field",
    [
        {"type": "ref", "ref": "com.example.invalid#test#test"},
        {"type": "union", "refs": ["#test", "com.example.invalid#test#test"]},
        {"type": "array", "items": {"type": "ref", "ref": "#a#b"}},
    ],
)
def test_a_ref_with_two_hashes_is_refused(field):
    """The reference: "fails validation when ref uri has multiple hash
    segments" (lex-document, lexicon-schema-builder.test.ts)."""
    with pytest.raises(Exception, match="more than one '#'"):
        LexiconDoc.from_json_dict(_doc(field))


@pytest.mark.parametrize("ref", ["#test", "com.example.invalid#test", "com.example.invalid"])
def test_a_ref_that_names_one_definition_is_read(ref):
    LexiconDoc.from_json_dict(_doc({"type": "ref", "ref": ref}))
