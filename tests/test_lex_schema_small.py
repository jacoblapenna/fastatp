"""Small rules of the Lexicon layer that no interop vector covers, each
pinned to what the atproto reference does."""

import pytest

from fastatp.lex.schema import _mime_matches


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
def test_a_wildcard_mime_type_needs_a_subtype_to_match(pattern, mime, matches):
    assert _mime_matches(pattern, mime) is matches
