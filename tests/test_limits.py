"""The limits atproto made explicit since July 2026, pinned (todo 0212's
probes). Each matches the Rust core, which has the same pins."""

from __future__ import annotations

import pytest

from fastatp import crypto, dagcbor, datamodel
from fastatp.cid import CID
from fastatp.exceptions import CryptoError, DataModelError
from fastatp.lex.types import Blob

LINK = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"


def _nested(containers: int) -> dict:
    """An object holding lists, ``containers`` of them in all, with a
    scalar at the bottom."""
    value: object = 1
    for _ in range(containers - 1):
        value = [value]
    return {"x": value}


def test_data_nests_as_deep_as_the_reference_writes():
    """The reference's ``MAX_CBOR_NESTED_LEVELS`` is 256 (128 before), and
    its PDS takes a record whose deepest object sits 256 levels below the
    record: 257 containers. Only containers count, so a scalar at the
    bottom adds none. Exact at both edges, in both directions."""
    assert datamodel.MAX_DEPTH == 256
    deepest = _nested(datamodel.MAX_DEPTH + 1)
    assert datamodel.to_json(datamodel.from_json(deepest)) == deepest
    assert dagcbor.decode(dagcbor.encode(deepest)) == deepest
    too_deep = _nested(datamodel.MAX_DEPTH + 2)
    with pytest.raises(DataModelError, match="nested too deeply"):
        datamodel.from_json(too_deep)
    with pytest.raises(DataModelError, match="nested too deeply"):
        datamodel.to_json(too_deep)
    with pytest.raises(DataModelError):
        dagcbor.encode(too_deep)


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


def test_a_legacy_blob_is_written_back_as_it_was_read():
    """A typed blob must state its size, and -1 is not one: the legacy form
    goes out as it came in, and the data model takes it back. Its mimeType
    is not checked, as in Rust, which reads the legacy form as it is."""
    for mime in ("image/png", ""):
        read = {"cid": LINK, "mimeType": mime}
        legacy = Blob.model_validate(read)
        written = legacy.model_dump(by_alias=True, mode="json")
        assert written == read
        datamodel.from_json({"blob": written})
        assert Blob.model_validate(legacy).size == -1
    legacy = Blob.model_validate({"cid": LINK, "mimeType": "a/b"})
    assert legacy.model_dump(by_alias=True, exclude={"ref"}) == {"mimeType": "a/b"}
    assert legacy.model_dump(include={"mime_type"}) == {"mime_type": "a/b"}


@pytest.mark.parametrize("size", [-1.0, "-1"], ids=["float", "string"])
def test_a_typed_blob_given_minus_one_another_way_is_refused(size):
    with pytest.raises(ValueError, match="negative"):
        Blob.model_validate(
            {"$type": "blob", "ref": {"$link": LINK}, "mimeType": "a/b", "size": size}
        )


def test_a_cid_string_over_256_characters_is_refused_before_it_is_decoded():
    with pytest.raises(ValueError, match="at most 256"):
        CID.decode("b" + "a" * 256)


def test_a_multikey_over_4096_characters_is_refused_before_it_is_decoded():
    with pytest.raises(CryptoError, match="at most 4096"):
        crypto.decode_multikey("z" + "1" * 4096)
