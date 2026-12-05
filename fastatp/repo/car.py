"""CARv1 (Content Addressable aRchive) encode/decode.

Layout: varint-prefixed DAG-CBOR header ``{"roots": [CID], "version": 1}``,
then blocks as ``varint(len(cid_bytes + data)) || cid_bytes || data``.

The codec is the Rust core's (``fastatp._core``); this module is its Python
face.
"""

from __future__ import annotations

from fastatp import _core
from fastatp.cid import CID


def encode_car(roots: list[CID], blocks: dict[CID, bytes]) -> bytes:
    """Encode a CARv1: header roots + blocks in the given dict order."""
    return _core.car_encode(roots, blocks)


def decode_car(data: bytes) -> tuple[list[CID], dict[CID, bytes]]:
    """Decode a CARv1 into (roots, blocks). Block CIDs are verified."""
    return _core.car_decode(data)
