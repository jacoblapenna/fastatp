"""The limits atproto made explicit since July 2026, pinned (todo 0212's
probes). Each matches the Rust core, which has the same pins."""

from __future__ import annotations

import pytest

from fastatp import crypto, datamodel
from fastatp.cid import CID
from fastatp.exceptions import CryptoError, DataModelError
from fastatp.lex.types import Blob

LINK = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"


def _nested(depth: int) -> dict:
    value: object = 1
    for _ in range(depth - 1):
        value = [value]
    return {"x": value}


def test_data_nests_as_deep_as_the_reference_writes():
    """256 levels, the reference's ``MAX_CBOR_NESTED_LEVELS``; 128 before."""
    assert datamodel.MAX_DEPTH == 256
    datamodel.from_json(_nested(200))
    with pytest.raises(DataModelError, match="nested too deeply"):
        datamodel.from_json(_nested(datamodel.MAX_DEPTH + 2))


@pytest.mark.parametrize(
    ("mime", "size"), [("text/plain", -1), ("", 4)], ids=["negative size", "empty mimeType"]
)
def test_a_blob_size_is_never_negative_and_its_mime_type_never_empty(mime, size):
    blob = {"$type": "blob", "ref": {"$link": LINK}, "mimeType": mime, "size": size}
    with pytest.raises(DataModelError):
        datamodel.from_json(blob)
    with pytest.raises(ValueError):
        Blob.model_validate(blob)


def test_a_blob_of_zero_bytes_and_a_legacy_blob_are_read():
    datamodel.from_json({"$type": "blob", "ref": {"$link": LINK}, "mimeType": "a/b", "size": 0})
    legacy = Blob.model_validate({"cid": LINK, "mimeType": "image/png"})
    assert legacy.size == -1


def test_a_cid_string_over_256_characters_is_refused_before_it_is_decoded():
    with pytest.raises(ValueError, match="at most 256"):
        CID.decode("b" + "a" * 256)


def test_a_multikey_over_4096_characters_is_refused_before_it_is_decoded():
    with pytest.raises(CryptoError, match="at most 4096"):
        crypto.decode_multikey("z" + "1" * 4096)
