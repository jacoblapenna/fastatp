"""fastatp.cid at the boundary between Python and the Rust core.

The conformance vectors prove the core computes the right CIDs. These tests
are about the binding in front of it: what Python hands in, what comes back,
which exception a bad value raises, and that a CID behaves as a Python value.
Each answer is checked against a few lines of independent Python (hashlib and
base64 from the standard library), not against the code under test.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import pickle
import random

import pytest

from fastatp.cid import CID, DAG_CBOR_CODEC, RAW_CODEC, SHA2_256


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte, value = value & 0x7F, value >> 7
        out.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(out)


def _reference_bytes(codec: int, data: bytes) -> bytes:
    digest = hashlib.sha256(data).digest()
    return _varint(1) + _varint(codec) + _varint(SHA2_256) + _varint(32) + digest


def _reference_string(raw: bytes) -> str:
    return "b" + base64.b32encode(raw).decode().lower().rstrip("=")


def _samples() -> list[tuple[int, bytes]]:
    rng = random.Random(52)
    codecs = [DAG_CBOR_CODEC, RAW_CODEC, 0, 0x7F, 0x80, 0x0200, 2**32, 2**63]
    return [(rng.choice(codecs), rng.randbytes(rng.randrange(0, 300))) for _ in range(200)]


def test_bytes_and_strings_match_an_independent_implementation() -> None:
    for codec, data in _samples():
        cid = CID.create(codec, data)
        raw = _reference_bytes(codec, data)
        assert bytes(cid) == raw
        assert str(cid) == cid.encode() == _reference_string(raw)
        assert repr(cid) == f"CID({_reference_string(raw)!r})"
        assert (cid.version, cid.codec) == (1, codec)
        assert cid.multihash == b"\x12\x20" + hashlib.sha256(data).digest()
    assert bytes(CID.for_dag_cbor(b"x")) == _reference_bytes(DAG_CBOR_CODEC, b"x")
    assert bytes(CID.for_raw(b"x")) == _reference_bytes(RAW_CODEC, b"x")


def test_every_way_in_gives_the_same_cid() -> None:
    for codec, data in _samples()[:40]:
        raw = _reference_bytes(codec, data)
        cid = CID(raw)
        for value in (raw, bytearray(raw), memoryview(raw), _reference_string(raw), cid):
            assert CID.decode(value) == cid
        assert CID(bytearray(raw)) == cid and CID(memoryview(raw)) == cid
        # the other multibase spellings atproto data can carry
        assert CID.decode("f" + raw.hex()) == cid
        assert CID.decode("m" + base64.b64encode(raw).decode().rstrip("=")) == cid
        assert CID.decode("u" + base64.urlsafe_b64encode(raw).decode().rstrip("=")) == cid


def test_bytes_out_are_plain_bytes() -> None:
    cid = CID.for_raw(b"x")
    assert type(bytes(cid)) is bytes and type(cid.multihash) is bytes
    assert type(cid.encode()) is str and type(cid.codec) is int


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x01",
        b"\x01\x71",
        b"\x01\x71\x12",
        b"\x80",  # a varint that never ends
        b"\x00\x71\x12\x00",  # version 0
        b"\x02\x71\x12\x00",  # version 2
        _reference_bytes(DAG_CBOR_CODEC, b"x")[:-1],  # a byte short
        _reference_bytes(DAG_CBOR_CODEC, b"x") + b"\x00",  # a byte over
        b"\x01\x71\x12" + b"\x80" * 10 + b"\x01",  # a varint longer than ten bytes
        # a length of 2**64: read with the top bits dropped it would be 0,
        # and an empty multihash would be accepted
        b"\x01\x71\x12" + b"\x80" * 9 + b"\x02",
        b"\x01" + b"\x80" * 9 + b"\x02" + b"\x12\x00",  # the same, in the codec
    ],
)
def test_malformed_bytes_raise_value_error(raw: bytes) -> None:
    for value in (raw, bytearray(raw), memoryview(raw)):
        with pytest.raises(ValueError):
            CID(value)
        with pytest.raises(ValueError):
            CID.decode(value)


@pytest.mark.parametrize(
    "prefix",
    [
        b"\x81\x00\x55\x12\x20",  # the version, as two bytes
        b"\x01\xd5\x00\x12\x20",  # the codec
        b"\x01\x55\x92\x00\x20",  # the hash code
        b"\x01\x55\x12\xa0\x00",  # the digest length
        b"\x01\xd5\x80\x00\x12\x20",  # the codec again, as three
    ],
)
def test_a_cid_has_one_byte_form(prefix: bytes) -> None:
    # each number at the front of a CID is a varint, and a varint with a
    # spare zero group on the end reads as the same number: the same CID,
    # under other bytes and so under another string
    digest = hashlib.sha256(b"hello world").digest()
    short = b"\x01\x55\x12\x20" + digest
    assert CID(short) == CID.for_raw(b"hello world")
    long = prefix + digest
    for value in (long, bytearray(long), memoryview(long), _reference_string(long)):
        with pytest.raises(ValueError, match="non-minimal varint"):
            CID.decode(value)
    with pytest.raises(ValueError, match="non-minimal varint"):
        CID(long)
    # the other multibase spellings come to the same refusal
    for text in (
        "f" + long.hex(),
        "m" + base64.b64encode(long).decode().rstrip("="),
        "u" + base64.urlsafe_b64encode(long).decode().rstrip("="),
    ):
        with pytest.raises(ValueError, match="non-minimal varint"):
            CID.decode(text)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "b",
        "x",
        "Qm" + "a" * 44,  # a CIDv0 string
        "bafy-not-base32!",
        "BAFYREIA",  # the upper-case alphabet is another multibase
        "b" + "a" * 5,
        "f0",
        "fzz",
        "zl",
        "m====",
        _reference_string(_reference_bytes(DAG_CBOR_CODEC, b"x")) + "=",
        _reference_string(_reference_bytes(DAG_CBOR_CODEC, b"x"))[:-1],
        _reference_string(_reference_bytes(DAG_CBOR_CODEC, b"x")) + "a",
        " " + _reference_string(_reference_bytes(DAG_CBOR_CODEC, b"x")),
        _reference_string(_reference_bytes(DAG_CBOR_CODEC, b"x")) + "\n",
    ],
)
def test_malformed_strings_raise_value_error(text: str) -> None:
    with pytest.raises(ValueError):
        CID.decode(text)


def test_a_missing_cid_is_a_bad_value_and_another_type_is_a_type_error() -> None:
    # untrusted input is rejected by catching ValueError; None is what a
    # missing field gives
    with pytest.raises(ValueError):
        CID.decode(None)  # type: ignore[arg-type]
    for wrong in (5, 1.5, object()):
        with pytest.raises(TypeError):
            CID.decode(wrong)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            CID(wrong)  # type: ignore[arg-type]


def test_a_cid_is_an_ordinary_immutable_python_value() -> None:
    cid = CID.for_dag_cbor(b"record")
    same = CID(bytes(cid))
    other = CID.for_dag_cbor(b"another")
    assert cid == same and hash(cid) == hash(same) and cid is not same
    assert cid != other and cid != bytes(cid) and cid != str(cid)
    assert {cid: 1}[same] == 1 and len({cid, same, other}) == 2
    assert copy.copy(cid) == cid and copy.deepcopy({"link": [cid]}) == {"link": [cid]}
    for protocol in range(pickle.HIGHEST_PROTOCOL + 1):
        assert pickle.loads(pickle.dumps(cid, protocol)) == cid
    assert type(cid).__module__ == "fastatp.cid" and type(cid).__name__ == "CID"
    with pytest.raises(AttributeError):
        cid.codec = 1  # type: ignore[misc]
