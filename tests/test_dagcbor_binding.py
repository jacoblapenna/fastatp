"""The binding under ``fastatp.dagcbor``, ``fastatp.repo.car`` and the varint
reader: what Python hands the Rust core, and what comes back.

The codec's own rules are held by the vector and strictness tests. These
hold the seam: every Python type ``encode`` accepts, the exception each
refusal surfaces as, and the limits a peer must not be talked past.
"""

from __future__ import annotations

import base64
import random
from collections import OrderedDict
from types import MappingProxyType

import pytest

from fastatp import dagcbor
from fastatp.cid import CID
from fastatp.datamodel import MAX_DEPTH
from fastatp.exceptions import DataModelError, RepoError
from fastatp.lex.types import Bytes, CidLink, read_varint
from fastatp.repo.car import decode_car, encode_car

CID_A = CID.for_dag_cbor(b"a")


# --- what encode accepts --------------------------------------------------------


def test_every_accepted_type_encodes_to_its_data_model_kind():
    tree = {
        "null": None,
        "true": True,
        "false": False,
        "int": -7,
        "text": "héllo",
        "bytes": b"\x00\x01",
        "bytearray": bytearray(b"\x02"),
        "memoryview": memoryview(b"\x03"),
        "Bytes": Bytes(b"\x04"),
        "cid": CID_A,
        "CidLink": CidLink(CID_A.encode()),
        "$link form": {"$link": CID_A.encode()},
        "$bytes form": {"$bytes": "BQ"},
        "list": [1, [2]],
        "tuple": (3, (4,)),
        "map": {"k": {}},
    }
    assert dagcbor.decode(dagcbor.encode(tree)) == {
        "null": None,
        "true": True,
        "false": False,
        "int": -7,
        "text": "héllo",
        "bytes": b"\x00\x01",
        "bytearray": b"\x02",
        "memoryview": b"\x03",
        "Bytes": b"\x04",
        "cid": CID_A,
        "CidLink": CID_A,
        "$link form": CID_A,
        "$bytes form": b"\x05",
        "list": [1, [2]],
        "tuple": [3, [4]],
        "map": {"k": {}},
    }


def test_bool_is_not_encoded_as_an_integer():
    assert dagcbor.encode(True) == b"\xf5"
    assert dagcbor.encode(False) == b"\xf4"
    assert dagcbor.decode(b"\xf5") is True
    assert dagcbor.decode(b"\x01") == 1 and dagcbor.decode(b"\x01") is not True


def test_subclasses_of_the_builtins_encode_as_their_base():
    class Text(str):
        pass

    class Number(int):
        pass

    assert dagcbor.encode(Text("a")) == dagcbor.encode("a")
    assert dagcbor.encode(Number(5)) == dagcbor.encode(5)
    assert dagcbor.encode(OrderedDict(b=1, a=2)) == dagcbor.encode({"a": 2, "b": 1})


def test_a_dollar_key_beside_another_key_is_an_ordinary_map():
    tree = {"$link": CID_A.encode(), "other": 1}
    assert dagcbor.decode(dagcbor.encode(tree)) == tree
    # and a non-string value under the key alone is not the JSON form either
    assert dagcbor.decode(dagcbor.encode({"$bytes": 5})) == {"$bytes": 5}


# --- what encode refuses, and as which exception --------------------------------


@pytest.mark.parametrize(
    ("value", "error", "message"),
    [
        (1.5, DataModelError, "floats are not allowed"),
        ({1: 2}, DataModelError, "map keys must be strings, got int"),
        (object(), DataModelError, "object has no DAG-CBOR encoding"),
        ({1, 2}, DataModelError, "set has no DAG-CBOR encoding"),
        ({"$link": "nope"}, DataModelError, r"invalid \$link CID"),
        ({"$link": ""}, DataModelError, r"invalid \$link CID: empty multibase string"),
        # these two have always been ValueError, from the palette's own types
        ({"$bytes": "!!!!"}, ValueError, r"invalid base64 in \$bytes"),
        (CidLink("bafyaaaaaaaaaaaa"), ValueError, "CID"),
    ],
)
def test_refusals_keep_their_exception_and_words(value, error, message):
    with pytest.raises(error, match=message) as caught:
        dagcbor.encode({"field": [value]})
    assert type(caught.value) is error


def test_integers_stop_at_64_bits_signed():
    # the data model's integer is signed 64-bit; CBOR's own range is wider
    for value in (2**63 - 1, -(2**63)):
        assert dagcbor.decode(dagcbor.encode(value)) == value
    for value in (2**63, 2**64 - 1, -(2**63) - 1, -(2**64)):
        with pytest.raises(DataModelError, match="signed 64-bit range"):
            dagcbor.encode(value)
    for value in (2**64, -(2**64) - 1, 10**40):
        with pytest.raises(DataModelError, match="out of CBOR range"):
            dagcbor.encode(value)
    # and the same integers are refused when another peer sends them
    for wire in (b"\x1b" + b"\xff" * 8, b"\x1b\x80" + b"\x00" * 7, b"\x3b\x80" + b"\x00" * 7):
        with pytest.raises(DataModelError, match="out of data-model range"):
            dagcbor.decode(wire)


def _reference_dollar_bytes(text: str) -> bytes | None:
    """The rule for a ``$bytes`` string, spelled out: standard base64 with
    its padding, part of it or none, and never more than it needs. (What
    ``base64.b64decode`` makes of extra padding depends on the Python
    version; the core does not.)"""
    symbols = text.rstrip("=")
    needed = {0: 0, 2: 2, 3: 1}.get(len(symbols) % 4)
    if needed is None or len(text) - len(symbols) > needed:
        return None
    try:
        return base64.b64decode(symbols + "=" * needed, validate=True)
    except ValueError:
        return None


def test_dollar_bytes_reads_base64_with_or_without_its_padding():
    rng = random.Random(53)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    samples = [
        "",
        "=",
        "==",
        "QQ",
        "QR",
        "QQ=",
        "QQ==",
        "QQ===",
        "QUI",
        "QUI=",
        "QUFB",
        "Q",
        "Q===",
    ]
    samples += ["QUFB=", "QUFB==", "QQ=Q", "QU-_", "QU I", "QUFBQQ\n", "é", "QQé"]
    for _ in range(3000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 9)))
        if rng.random() < 0.1:
            text += rng.choice("-_ \n=.")
        samples.append(text + "=" * rng.choice([0, 0, 1, 2, 3]))
    for text in samples:
        expected = _reference_dollar_bytes(text)
        if expected is None:
            with pytest.raises(ValueError, match="invalid base64"):
                dagcbor.encode({"$bytes": text})
        else:
            assert dagcbor.decode(dagcbor.encode({"$bytes": text})) == expected, text
            # and wherever the core accepts, the palette's own type agrees
            assert Bytes._validate({"$bytes": text}).data == expected, text
    assert dagcbor.encode({"$bytes": base64.b64encode(b"\x00" * 50).decode()}) == dagcbor.encode(
        b"\x00" * 50
    )


# --- limits ---------------------------------------------------------------------


def _nested_list(levels: int) -> list:
    tree: list = []
    for _ in range(levels - 1):
        tree = [tree]
    return tree


def test_nesting_is_limited_on_the_way_out():
    deepest = _nested_list(MAX_DEPTH + 1)
    assert dagcbor.decode(dagcbor.encode(deepest)) == deepest
    with pytest.raises(DataModelError, match="nested too deeply"):
        dagcbor.encode(_nested_list(MAX_DEPTH + 2))
    maps: dict = {}
    for _ in range(MAX_DEPTH + 1):
        maps = {"a": maps}
    with pytest.raises(DataModelError, match="nested too deeply"):
        dagcbor.encode(maps)
    # a list that contains itself ends as a refusal, not a crash
    loop: list = []
    loop.append(loop)
    with pytest.raises(DataModelError, match="nested too deeply"):
        dagcbor.encode(loop)


def test_nesting_is_limited_on_the_way_in():
    assert dagcbor.decode(b"\x81" * MAX_DEPTH + b"\x80") == _nested_list(MAX_DEPTH + 1)
    with pytest.raises(DataModelError, match="nested too deeply"):
        dagcbor.decode(b"\x81" * (MAX_DEPTH + 1) + b"\x80")
    # a megabyte of array heads from an untrusted peer must not reach the stack
    with pytest.raises(DataModelError, match="nested too deeply"):
        dagcbor.decode(b"\x81" * (1 << 20))
    with pytest.raises(DataModelError, match="nested too deeply"):
        dagcbor.decode(b"\xa1\x61a" * (1 << 18) + b"\xf6")


def test_a_declared_length_past_the_input_is_truncated_not_allocated():
    for head in (b"\x5b", b"\x7b", b"\x9b", b"\xbb"):
        with pytest.raises(DataModelError, match="truncated"):
            dagcbor.decode(head + b"\xff" * 8)


# --- what decode takes and gives back -------------------------------------------


def test_decode_takes_any_bytes_like_and_refuses_the_rest():
    wire = dagcbor.encode({"a": b"x"})
    for data in (wire, bytearray(wire), memoryview(wire)):
        assert dagcbor.decode(data) == {"a": b"x"}
    for bad in ("text", 5, None, [1]):
        with pytest.raises(TypeError):
            dagcbor.decode(bad)


def test_decoded_values_are_plain_python():
    decoded = dagcbor.decode(dagcbor.encode({"b": [b"x", CID_A, "s", 1, None]}))
    assert type(decoded) is dict and type(decoded["b"]) is list
    assert [type(item) for item in decoded["b"]] == [bytes, CID, str, int, type(None)]


def test_decoded_maps_come_back_in_canonical_key_order():
    assert list(dagcbor.decode(dagcbor.encode({"bb": 1, "c": 2, "a": 3}))) == ["a", "c", "bb"]


def test_decode_first_returns_the_rest_of_what_it_was_given():
    wire = dagcbor.encode({"op": 1}) + dagcbor.encode([2]) + b"\xff"
    value, rest = dagcbor.decode_first(wire)
    assert value == {"op": 1} and type(rest) is bytes
    value, rest = dagcbor.decode_first(rest)
    assert value == [2] and rest == b"\xff"
    with pytest.raises(DataModelError):
        dagcbor.decode_first(b"")
    _, rest = dagcbor.decode_first(memoryview(wire))
    assert bytes(rest) == dagcbor.encode([2]) + b"\xff"


def test_lone_surrogates_are_refused_as_they_always_were():
    with pytest.raises(UnicodeEncodeError):
        dagcbor.encode("\ud800")


# --- CAR ------------------------------------------------------------------------


def _block(data: bytes, codec: int = 0x71) -> tuple[CID, bytes]:
    return CID.create(codec, data), data


def test_car_round_trips_in_the_order_given():
    blocks = dict(_block(bytes([i]) * 3, 0x55 if i % 2 else 0x71) for i in range(6))
    roots = [next(iter(blocks))]
    car = encode_car(roots, blocks)
    decoded_roots, decoded = decode_car(car)
    assert decoded_roots == roots and decoded == blocks
    assert list(decoded) == list(blocks)
    assert type(decoded_roots) is list and type(decoded) is dict
    assert decode_car(bytearray(car)) == (roots, blocks)


def test_car_takes_any_mapping_and_bytes_like_blocks():
    cid, data = _block(b"data")
    expected = encode_car([cid], {cid: data})
    assert encode_car([cid], MappingProxyType({cid: data})) == expected
    assert encode_car([cid], OrderedDict({cid: bytearray(data)})) == expected
    assert encode_car((cid,), {cid: memoryview(data)}) == expected


def test_car_refuses_what_is_not_a_cid_or_bytes():
    cid, data = _block(b"data")
    with pytest.raises(TypeError):
        encode_car(["not a cid"], {cid: data})
    with pytest.raises(TypeError):
        encode_car([cid], {"not a cid": data})
    with pytest.raises(TypeError):
        encode_car([cid], {cid: "not bytes"})


def test_a_block_of_any_codec_is_accepted_when_it_hashes_to_its_cid():
    cid, data = _block(b"something else", 0x70)
    assert decode_car(encode_car([], {cid: data})) == ([], {cid: data})
    wrong = CID.create(0x70, b"other")
    with pytest.raises(RepoError, match="does not hash"):
        decode_car(encode_car([], {wrong: data}))


def test_car_header_must_say_version_one_and_fit_in_the_data():
    header = dagcbor.encode({"roots": [], "version": 1})
    assert decode_car(bytes([len(header)]) + header) == ([], {})
    # true is not 1
    truthy = dagcbor.encode({"roots": [], "version": True})
    with pytest.raises(RepoError, match="header"):
        decode_car(bytes([len(truthy)]) + truthy)
    # a header length past the end of the data
    with pytest.raises(RepoError, match="truncated"):
        decode_car(bytes([len(header) + 5]) + header)
    with pytest.raises(RepoError, match="truncated"):
        decode_car(b"\xff" * 9 + b"\x01" + header)
    with pytest.raises(RepoError, match="truncated varint"):
        decode_car(b"")
    with pytest.raises(TypeError):
        decode_car("text")


def test_a_section_cannot_declare_a_digest_longer_than_itself():
    header = dagcbor.encode({"roots": [], "version": 1})
    section = b"\x01\x71\x12" + b"\xff" * 9 + b"\x01"
    with pytest.raises(RepoError, match="truncated"):
        decode_car(bytes([len(header)]) + header + bytes([len(section)]) + section)


def _long(value: int) -> bytes:
    """A one-byte varint spelled as two: the same number, with a spare group."""
    assert value < 0x80
    return bytes([value | 0x80, 0x00])


def test_a_car_length_has_one_spelling():
    cid, data = _block(b"\xf6")
    header = dagcbor.encode({"roots": [cid], "version": 1})
    section = bytes(cid) + data
    car = bytes([len(header)]) + header + bytes([len(section)]) + section
    assert car == encode_car([cid], {cid: data})
    assert decode_car(car) == ([cid], {cid: data})
    # the header length, then the section length, with a spare zero group
    with pytest.raises(RepoError, match="invalid CAR: non-minimal varint"):
        decode_car(_long(len(header)) + header + bytes([len(section)]) + section)
    with pytest.raises(RepoError, match="invalid CAR: non-minimal varint"):
        decode_car(bytes([len(header)]) + header + _long(len(section)) + section)
    # the section's own CID with its codec spelled long: the block still
    # hashes to the CID those numbers name
    raw = bytes(cid)
    long_cid = raw[:1] + _long(raw[1]) + raw[2:]
    body = long_cid + data
    with pytest.raises(RepoError, match="invalid CID in CAR section: non-minimal varint"):
        decode_car(bytes([len(header)]) + header + bytes([len(body)]) + body)
    # and a root in the header spelled that way
    long_root = b"\xd8\x2a\x58" + bytes([len(long_cid) + 1]) + b"\x00" + long_cid
    long_header = header.replace(dagcbor.encode(cid), long_root)
    assert long_header != header
    with pytest.raises(RepoError, match="header"):
        decode_car(bytes([len(long_header)]) + long_header + bytes([len(section)]) + section)


def test_a_link_has_one_byte_form():
    cid = CID.for_raw(b"hello world")
    raw = bytes(cid)
    assert raw[:4] == b"\x01\x55\x12\x20"
    short = b"\xd8\x2a\x58\x25\x00" + raw
    assert dagcbor.encode(cid) == short
    assert dagcbor.decode(short) == cid
    # the same link with one of its four numbers a byte longer: the CBOR
    # around it is canonical, and it used to decode to a link that printed
    # as another CID string
    for at in range(4):
        long = b"\xd8\x2a\x58\x26\x00" + raw[:at] + _long(raw[at]) + raw[at + 1 :]
        with pytest.raises(DataModelError, match=r"invalid CID in tag 42.*non-minimal varint"):
            dagcbor.decode(long)
        # inside a record, where a link usually sits
        with pytest.raises(DataModelError, match="non-minimal varint"):
            dagcbor.decode(b"\xa1\x61l" + long)
        with pytest.raises(DataModelError, match="non-minimal varint"):
            dagcbor.decode_first(long + b"rest")


# --- varint ---------------------------------------------------------------------


def test_read_varint():
    assert read_varint(b"\x00", 0) == (0, 1)
    assert read_varint(b"\xff\xac\x02rest", 1) == (300, 3)
    assert read_varint(bytearray(b"\xff" * 9 + b"\x01"), 0) == (2**64 - 1, 10)
    with pytest.raises(ValueError, match="truncated varint"):
        read_varint(b"\x80", 0)
    # an offset past the data, however far, is a varint that is not there
    for offset in (1, 5, 2**64, 2**100):
        with pytest.raises(ValueError, match="truncated varint"):
            read_varint(b"\x01", offset)
    with pytest.raises(ValueError, match="negative"):
        read_varint(b"\x01", -1)
    with pytest.raises(ValueError, match="varint too long"):
        read_varint(b"\xff" * 9 + b"\x02", 0)
    with pytest.raises(ValueError, match="varint too long"):
        read_varint(b"\x80" * 10 + b"\x01", 0)


@pytest.mark.parametrize(
    "data",
    [
        b"\x80\x00",  # 0
        b"\x81\x00",  # 1
        b"\xf1\x00",  # 0x71
        b"\x80\x80\x00",  # 0, three bytes
        b"\xac\x82\x00",  # 300
        b"\x80" * 9 + b"\x00",  # 0, ten bytes
    ],
)
def test_read_varint_takes_only_the_shortest_spelling(data: bytes):
    for value in (data, bytearray(data), memoryview(data)):
        with pytest.raises(ValueError, match="non-minimal varint"):
            read_varint(value, 0)
    # counted from where the varint starts, not from the start of the data
    with pytest.raises(ValueError, match="non-minimal varint"):
        read_varint(b"\xff" + data, 1)
    assert read_varint(b"\xff\x00", 1) == (0, 2)
    # a zero byte in the middle is part of the number
    assert read_varint(b"\x80\x01", 0) == (128, 2)
