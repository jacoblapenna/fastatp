"""FastATP's Rust core, as the Python package sees it.

A private module: import from the public modules (``fastatp.cid`` and the
rest), which serve these names under the ones they have always had.
"""

from collections.abc import Mapping, Sequence
from typing import Any, final

__version__: str

@final
class CID:
    """An immutable CIDv1."""

    def __new__(cls, raw: bytes | bytearray | memoryview) -> CID: ...
    @staticmethod
    def create(codec: int, data: bytes) -> CID:
        """The CIDv1 of ``data`` under ``codec``, hashed with SHA-256."""

    @staticmethod
    def for_dag_cbor(encoded: bytes) -> CID:
        """The CID of a canonical DAG-CBOR node (hashes ``encoded``)."""

    @staticmethod
    def for_raw(data: bytes) -> CID:
        """The CID of a raw blob (hashes ``data``)."""

    @staticmethod
    def decode(value: str | bytes | bytearray | memoryview | CID) -> CID:
        """A CID from its string form, its bytes, or a CID (returned as it is)."""

    @property
    def version(self) -> int: ...
    @property
    def codec(self) -> int: ...
    @property
    def multihash(self) -> bytes: ...
    def encode(self) -> str:
        """Base32 multibase string form (``b`` prefix)."""

    def __bytes__(self) -> bytes: ...
    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

def base32_encode(data: bytes) -> str:
    """RFC 4648 base32, lowercase, no padding."""

def dagcbor_encode(obj: Any) -> bytes:
    """Encode a data-model tree to canonical DAG-CBOR bytes."""

def dagcbor_decode(data: bytes | bytearray | memoryview) -> Any:
    """Strictly decode canonical DAG-CBOR bytes into a data-model tree."""

def dagcbor_decode_first(data: bytes | bytearray | memoryview) -> tuple[Any, int]:
    """Decode one DAG-CBOR item; returns it and how many bytes it took."""

def car_encode(roots: Sequence[CID], blocks: Mapping[CID, bytes | bytearray | memoryview]) -> bytes:
    """Encode a CARv1: header roots, then the blocks in the order given."""

def car_decode(data: bytes | bytearray | memoryview) -> tuple[list[CID], dict[CID, bytes]]:
    """Decode a CARv1 into (roots, blocks). Block CIDs are verified."""

def read_varint(data: bytes | bytearray | memoryview, offset: int) -> tuple[int, int]:
    """Read an unsigned LEB128 varint; returns (value, new offset)."""

def crypto_sign(
    algorithm: str, secret: bytes, message: bytes | bytearray | memoryview, context: bytes
) -> bytes:
    """Sign with the private key these 32 bytes are (an ECDSA scalar or an
    ML-DSA seed). ECDSA gives a compact low-S signature."""

def crypto_verify(
    algorithm: str,
    public: bytes,
    message: bytes | bytearray | memoryview,
    signature: bytes | bytearray | memoryview,
    context: bytes,
) -> bool:
    """Whether the signature is this public key's over the message, under
    the context. An ECDSA signature must be compact (64-byte R||S) and
    low-S, and has no context: a non-empty one makes it False."""

def crypto_normalize_signature(curve: str, signature: bytes | bytearray | memoryview) -> bytes:
    """A DER or raw r||s signature as compact low-S 64-byte R||S."""

def crypto_encode_multikey(algorithm: str, public: bytes) -> str:
    """The Multikey of a public key given as its algorithm and bytes."""

def crypto_decode_multikey(multikey: str, ecdsa_only: bool) -> tuple[str, bytes]:
    """A Multikey as its algorithm name and public key bytes."""
