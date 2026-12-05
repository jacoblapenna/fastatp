"""CIDv1: the content-identifier format used throughout atproto.

Only the "blessed" atproto configuration is produced: CIDv1, SHA-256
multihash, codec ``dag-cbor`` (0x71) for nodes or ``raw`` (0x55) for blobs,
base32 string encoding. Decoding accepts any well-formed binary CIDv1.

:class:`CID` is implemented in FastATP's Rust core (ADR 0005) and served
here under the name it has always had.
"""

from __future__ import annotations

from fastatp._core import CID as CID

__all__ = ["CID", "DAG_CBOR_CODEC", "RAW_CODEC", "SHA2_256"]

DAG_CBOR_CODEC = 0x71
RAW_CODEC = 0x55
SHA2_256 = 0x12
