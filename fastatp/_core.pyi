"""FastATP's Rust core, as the Python package sees it.

A private module: import from the public modules (``fastatp.cid`` and the
rest), which serve these names under the ones they have always had.
"""

from typing import final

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
