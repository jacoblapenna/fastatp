"""Canonical DAG-CBOR codec.

Encodes the atproto data model: maps with string keys sorted length-first
then bytewise, minimal-width integer heads, tag 42 for CID links, no floats,
no indefinite-length items. The decoder is strict: it rejects non-canonical
input (wide integers, unsorted or duplicate map keys, unknown tags, floats),
which matters when verifying repo bytes from other implementations.

The codec is the Rust core's (``fastatp._core``); this module is its Python
face.
"""

from __future__ import annotations

from typing import Any

from fastatp import _core


def encode(obj: Any) -> bytes:
    """Encode a data-model tree to canonical DAG-CBOR bytes."""
    return _core.dagcbor_encode(obj)


def decode(data: bytes) -> Any:
    """Strictly decode canonical DAG-CBOR bytes into a data-model tree.

    Byte strings come back as ``bytes`` and links as :class:`CID` — use
    ``fastatp.datamodel.to_json`` for the ``$bytes`` / ``$link`` JSON forms.
    """
    return _core.dagcbor_decode(data)


def decode_first(data: bytes) -> tuple[Any, bytes]:
    """Decode one DAG-CBOR item, returning it and the remaining bytes."""
    value, used = _core.dagcbor_decode_first(data)
    return value, data[used:]


__all__ = ["decode", "decode_first", "encode"]
