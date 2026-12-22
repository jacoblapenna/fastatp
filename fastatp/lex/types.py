"""The Lexicon type palette.

String-format validators ported from the reference @atproto/syntax package
(the interop vectors in reference/atproto-interop-tests are the oracle),
plus the compound data-model types (CidLink, Bytes, Blob) and constraint
helpers, all packaged as Pydantic-compatible types so users never hand-roll
format or constraint validators.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ModelWrapValidatorHandler,
    PrivateAttr,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)
from pydantic_core import core_schema

from fastatp import _core

__all__ = [
    "AtIdentifier",
    "AtUri",
    "Blob",
    "Bytes",
    "Cid",
    "CidLink",
    "Datetime",
    "Did",
    "Handle",
    "KnownValues",
    "Language",
    "LexFormat",
    "MaxGraphemes",
    "MaxLength",
    "MinGraphemes",
    "MinLength",
    "Nsid",
    "RecordKey",
    "SpaceRef",
    "Tid",
    "Uri",
    "validate_at_identifier",
    "validate_at_uri",
    "validate_cid",
    "validate_datetime",
    "validate_did",
    "validate_handle",
    "validate_language",
    "validate_nsid",
    "validate_record_key",
    "validate_space_ref",
    "validate_tid",
    "validate_uri",
]


# ---------------------------------------------------------------------------
# String-format validators. Each returns the (unmodified) value or raises
# ValueError, so they plug directly into pydantic's AfterValidator. The
# checking itself is the core's (fastatp_core::syntax), so a Rust peer and
# a Python peer refuse the same strings.
# ---------------------------------------------------------------------------


def validate_did(v: str) -> str:
    _core.syntax_did(v)
    return v


def validate_handle(v: str) -> str:
    _core.syntax_handle(v)
    return v


def validate_at_identifier(v: str) -> str:
    _core.syntax_at_identifier(v)
    return v


def validate_nsid(v: str) -> str:
    _core.syntax_nsid(v)
    return v


def validate_tid(v: str) -> str:
    _core.syntax_tid(v)
    return v


def validate_record_key(v: str) -> str:
    _core.syntax_record_key(v)
    return v


def validate_space_ref(v: str) -> str:
    _core.syntax_space_ref(v)
    return v


def validate_uri(v: str) -> str:
    _core.syntax_uri(v)
    return v


def validate_datetime(v: str) -> str:
    """Strict atproto Lexicon datetime: RFC 3339 ∩ ISO 8601, timezone required."""
    _core.syntax_datetime(v)
    return v


def format_datetime(v: datetime) -> str:
    """Serialize an aware datetime to a conforming atproto datetime string."""
    if v.tzinfo is None or v.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return v.isoformat().replace("+00:00", "Z")


def validate_language(v: str) -> str:
    """A BCP 47 language tag, as strict as the interop vectors."""
    _core.syntax_language(v)
    return v


# --- CID ---------------------------------------------------------------------

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {c: i for i, c in enumerate(_BASE58_ALPHABET)}


def base58btc_decode(s: str) -> bytes:
    num = 0
    for ch in s:
        try:
            num = num * 58 + _BASE58_INDEX[ch]
        except KeyError:
            raise ValueError(f"invalid base58 character {ch!r}") from None
    n_leading = len(s) - len(s.lstrip("1"))
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * n_leading + body


def base58btc_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    out = []
    while num:
        num, rem = divmod(num, 58)
        out.append(_BASE58_ALPHABET[rem])
    n_leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * n_leading + "".join(reversed(out))


def _decode_bits(s: str, alphabet: str, bits_per_char: int) -> bytes:
    """RFC 4648 style no-padding decode, strict about trailing bits."""
    index = {c: i for i, c in enumerate(alphabet)}
    buffer = 0
    bits = 0
    out = bytearray()
    for ch in s:
        if ch not in index:
            raise ValueError(f"invalid character {ch!r}")
        buffer = (buffer << bits_per_char) | index[ch]
        bits += bits_per_char
        if bits >= 8:
            bits -= 8
            out.append((buffer >> bits) & 0xFF)
    if bits >= bits_per_char or (buffer << (8 - bits)) & 0xFF:
        raise ValueError("unexpected end of data")
    return bytes(out)


_BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def multibase_decode(s: str) -> bytes:
    """Decode a multibase string (the bases that appear in atproto data)."""
    if not s:
        raise ValueError("empty multibase string")
    prefix, rest = s[0], s[1:]
    if prefix == "z":
        return base58btc_decode(rest)
    if prefix == "b":
        return _decode_bits(rest, _BASE32_ALPHABET, 5)
    if prefix == "m":
        return _decode_bits(rest, _BASE64_ALPHABET, 6)
    if prefix == "u":
        return _decode_bits(rest, _BASE64URL_ALPHABET, 6)
    if prefix == "f":
        try:
            return binascii.unhexlify(rest)
        except (binascii.Error, ValueError) as e:
            raise ValueError(f"invalid base16: {e}") from None
    raise ValueError(f"unsupported multibase prefix {prefix!r}")


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Read an unsigned LEB128 varint; returns (value, new offset).

    Only the shortest spelling of a number is read: one with a spare zero
    group on the end (``0x80 0x00`` for 0) raises ``ValueError``.
    """
    return _core.read_varint(data, offset)


def validate_cid_bytes(data: bytes) -> bytes:
    """Validate binary CIDv1 structure: version, codec, well-formed multihash."""
    version, off = read_varint(data, 0)
    if version != 1:
        raise ValueError(f"unsupported CID version {version}")
    _codec, off = read_varint(data, off)
    _hash_code, off = read_varint(data, off)
    hash_size, off = read_varint(data, off)
    if len(data) - off != hash_size:
        raise ValueError("CID multihash length mismatch")
    return data


def validate_cid(v: str) -> str:
    """Loose syntax check for CID strings (per the interop vectors).

    Charset/length only, plus rejecting CIDv0 ("Qm..."); it deliberately does
    not multibase-decode. Strict binary validation lives in
    :func:`validate_cid_bytes` and is used wherever CIDs are decoded.
    """
    _core.syntax_cid(v)
    return v


def validate_at_uri(v: str, strict: bool = True) -> str:
    """An AT URI in either form: ``at://`` for a public repo, or
    ``at:space/`` for a space or a whole record in one (atproto's spaces).
    Reading the space form is syntax only: FastATP does not join spaces."""
    _core.syntax_at_uri(v, strict)
    return v


# ---------------------------------------------------------------------------
# Pydantic palette types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LexFormat:
    """Annotation marker: identifies the Lexicon string format for export."""

    format: str


def _coerce_datetime(v: Any) -> Any:
    if isinstance(v, datetime):
        return format_datetime(v)
    return v


Did = Annotated[str, AfterValidator(validate_did), LexFormat("did")]
Handle = Annotated[str, AfterValidator(validate_handle), LexFormat("handle")]
AtIdentifier = Annotated[str, AfterValidator(validate_at_identifier), LexFormat("at-identifier")]
Nsid = Annotated[str, AfterValidator(validate_nsid), LexFormat("nsid")]
AtUri = Annotated[str, AfterValidator(validate_at_uri), LexFormat("at-uri")]
Cid = Annotated[str, AfterValidator(validate_cid), LexFormat("cid")]
Tid = Annotated[str, AfterValidator(validate_tid), LexFormat("tid")]
RecordKey = Annotated[str, AfterValidator(validate_record_key), LexFormat("record-key")]
SpaceRef = Annotated[str, AfterValidator(validate_space_ref), LexFormat("space-ref")]
Uri = Annotated[str, AfterValidator(validate_uri), LexFormat("uri")]
Language = Annotated[str, AfterValidator(validate_language), LexFormat("language")]
Datetime = Annotated[
    str,
    BeforeValidator(_coerce_datetime),
    AfterValidator(validate_datetime),
    LexFormat("datetime"),
]


# --- constraint helpers -------------------------------------------------------


def _grapheme_len(s: str) -> int:
    return _core.syntax_grapheme_len(s)


@dataclass(frozen=True)
class _StringConstraint:
    """Base for string constraint annotations usable in Annotated[...]."""

    limit: int

    def _check(self, v: Any) -> Any:
        raise NotImplementedError

    def __get_pydantic_core_schema__(
        self, source_type: Any, handler: Callable[[Any], core_schema.CoreSchema]
    ) -> core_schema.CoreSchema:
        return core_schema.no_info_after_validator_function(self._check, handler(source_type))


def _lexicon_length(v: Any) -> tuple[int, str, str]:
    """What Lexicon's maxLength and minLength count: (count, what, unit).

    A string counts UTF-8 bytes, not Python len(); bytes count bytes; an
    array counts its items.
    """
    if isinstance(v, str):
        return len(v.encode("utf-8")), "string", "UTF-8 bytes"
    if isinstance(v, Bytes):
        return len(v.data), "bytes", "bytes"
    if isinstance(v, list):
        return len(v), "list", "items"
    raise ValueError("maxLength and minLength apply to a string, a list or Bytes")


@dataclass(frozen=True)
class MaxLength(_StringConstraint):
    """Lexicon maxLength: UTF-8 bytes of a string, bytes of bytes, items of a list."""

    def _check(self, v: Any) -> Any:
        count, what, unit = _lexicon_length(v)
        if count > self.limit:
            raise ValueError(f"{what} exceeds {self.limit} {unit}")
        return v


@dataclass(frozen=True)
class MinLength(_StringConstraint):
    """Lexicon minLength: UTF-8 bytes of a string, bytes of bytes, items of a list."""

    def _check(self, v: Any) -> Any:
        count, what, unit = _lexicon_length(v)
        if count < self.limit:
            raise ValueError(f"{what} is shorter than {self.limit} {unit}")
        return v


@dataclass(frozen=True)
class MaxGraphemes(_StringConstraint):
    """Lexicon maxGraphemes: grapheme cluster count."""

    def _check(self, v: str) -> str:
        if _grapheme_len(v) > self.limit:
            raise ValueError(f"string exceeds {self.limit} graphemes")
        return v


@dataclass(frozen=True)
class MinGraphemes(_StringConstraint):
    """Lexicon minGraphemes: grapheme cluster count."""

    def _check(self, v: str) -> str:
        if _grapheme_len(v) < self.limit:
            raise ValueError(f"string is shorter than {self.limit} graphemes")
        return v


@dataclass(frozen=True)
class KnownValues:
    """Lexicon knownValues: advisory open enumeration (never fails validation)."""

    values: tuple[str, ...]

    def __init__(self, values: Any) -> None:
        object.__setattr__(self, "values", tuple(values))


# --- compound data-model types --------------------------------------------------

#: The key, in a Pydantic validation context, that says the value being read
#: came off the wire (``Lexicon.from_json_dict``) and was not built in code.
WIRE = "fastatp.wire"


class CidLink:
    """A link to content-addressed data: ``{"$link": "<cid>"}`` in JSON."""

    __slots__ = ("ref",)

    def __init__(self, ref: str) -> None:
        self.ref = validate_cid(ref)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CidLink) and other.ref == self.ref

    def __hash__(self) -> int:
        return hash((CidLink, self.ref))

    def __repr__(self) -> str:
        return f"CidLink({self.ref!r})"

    @classmethod
    def _validate(cls, v: Any, info: Any = None) -> CidLink:
        if isinstance(v, CidLink):
            return v
        # a bare CID string is a convenience for code that builds a record.
        # On the wire a link is {"$link": ...} and nothing else (data model)
        from_wire = bool(info is not None and (info.context or {}).get(WIRE))
        if isinstance(v, str) and not from_wire:
            return cls(v)
        if isinstance(v, dict) and set(v.keys()) == {"$link"} and isinstance(v["$link"], str):
            return cls(v["$link"])
        if from_wire:
            raise ValueError("cid-link must be {'$link': <cid>}")
        raise ValueError("cid-link must be a CID string or {'$link': <cid>}")

    @classmethod
    def __get_pydantic_core_schema__(cls, source_type: Any, handler: Any) -> core_schema.CoreSchema:
        return core_schema.with_info_plain_validator_function(
            cls._validate,
            serialization=core_schema.plain_serializer_function_ser_schema(
                lambda v: {"$link": v.ref}
            ),
        )


class Bytes:
    """Raw bytes: ``{"$bytes": "<base64, no padding>"}`` in JSON."""

    __slots__ = ("data",)

    def __init__(self, data: bytes) -> None:
        self.data = bytes(data)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Bytes) and other.data == self.data

    def __hash__(self) -> int:
        return hash((Bytes, self.data))

    def __repr__(self) -> str:
        return f"Bytes({self.data!r})"

    def encode(self) -> str:
        return base64.b64encode(self.data).decode("ascii").rstrip("=")

    @classmethod
    def _validate(cls, v: Any) -> Bytes:
        if isinstance(v, Bytes):
            return v
        if isinstance(v, (bytes, bytearray)):
            return cls(bytes(v))
        if isinstance(v, dict) and set(v.keys()) == {"$bytes"} and isinstance(v["$bytes"], str):
            raw = v["$bytes"]
            try:
                return cls(base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True))
            except (binascii.Error, ValueError):
                raise ValueError("invalid base64 in $bytes") from None
        raise ValueError("bytes must be raw bytes or {'$bytes': <base64>}")

    @classmethod
    def __get_pydantic_core_schema__(cls, source_type: Any, handler: Any) -> core_schema.CoreSchema:
        return core_schema.no_info_plain_validator_function(
            cls._validate,
            serialization=core_schema.plain_serializer_function_ser_schema(
                lambda v: {"$bytes": v.encode()}
            ),
        )


class Blob(BaseModel):
    """The atproto blob object (typed form).

    The deprecated legacy form ``{"cid": ..., "mimeType": ...}`` is accepted
    on input, read with a ``size`` of -1 (it never recorded one), and
    written back in the form it was read: a typed blob must state its size,
    and -1 is not one.
    """

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    type: str = Field(default="blob", alias="$type", frozen=True)
    ref: CidLink
    mime_type: str = Field(alias="mimeType")
    size: int
    _legacy: bool = PrivateAttr(default=False)

    @model_validator(mode="wrap")
    @classmethod
    def _legacy_or_typed(cls, v: Any, handler: ModelWrapValidatorHandler[Blob]) -> Blob:
        if isinstance(v, dict) and "$type" not in v and "cid" in v and "mimeType" in v:
            # the deprecated pre-typed form: its size was never recorded
            legacy = handler(
                {"$type": "blob", "ref": {"$link": v["cid"]}, "mimeType": v["mimeType"], "size": -1}
            )
            legacy._legacy = True
            return legacy
        blob = handler(v)
        if not blob._legacy:
            # the data-model spec: a typed blob's size is never negative and
            # its mimeType never empty (checked on the value read, whatever
            # shape it arrived in)
            if blob.size < 0:
                raise ValueError("blob size may not be negative")
            if blob.mime_type == "":
                raise ValueError("blob mimeType may not be empty")
        return blob

    @model_serializer(mode="wrap")
    def _written_as_read(self, handler: SerializerFunctionWrapHandler) -> Any:
        written = handler(self)
        if not self._legacy:
            return written
        # the legacy shape, keeping what the caller asked for: the fields
        # it included and the names (alias or not) it chose
        legacy: dict[str, Any] = {}
        for name, value in written.items():
            if name == "ref":
                legacy["cid"] = self.ref.ref
            elif name in ("mimeType", "mime_type"):
                legacy[name] = value
        return legacy

    def model_post_init(self, __context: Any) -> None:
        if self.type != "blob":
            raise ValueError("blob $type must be 'blob'")
