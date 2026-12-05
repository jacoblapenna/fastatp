"""Time dag-cbor and CAR work against libipld, on this machine.

    uv run python scripts/bench_dagcbor.py

Prints one row per workload: FastATP's best-of-5 time per call, libipld's,
and the ratio. It also checks that libipld re-encodes FastATP's bytes to the
same bytes. The numbers in docs/COMPARISON-ATPROTO-SDK.md section 6 come
from here. It uses only the public API, so it runs on any commit: the
"before" column of that table is this script on the commit before the codec
moved to Rust.
"""

from __future__ import annotations

import timeit
from collections.abc import Callable
from typing import Any

import libipld

from fastatp import dagcbor
from fastatp.cid import CID
from fastatp.repo.car import decode_car, encode_car


def _record(i: int) -> dict[str, Any]:
    return {
        "$type": "com.example.note",
        "text": f"note number {i}: " + "the quick brown fox jumps over the lazy dog " * 3,
        "createdAt": "2026-01-01T00:00:00.000Z",
        "langs": ["en"],
        "reply": {"parent": CID.for_dag_cbor(b"parent%d" % i), "depth": i},
        "tags": ["bench", "example"],
    }


def _mst_node() -> dict[str, Any]:
    entries = [
        {
            "k": b"com.example.note/3l%011d" % i,
            "p": 0,
            "t": CID.for_dag_cbor(b"tree%d" % i) if i % 4 == 0 else None,
            "v": CID.for_dag_cbor(b"value%d" % i),
        }
        for i in range(24)
    ]
    return {"e": entries, "l": CID.for_dag_cbor(b"left")}


def _best(fn: Callable[[], Any]) -> float:
    """Best of 5 runs, in seconds per call."""
    number, _ = timeit.Timer(fn).autorange()
    return min(timeit.repeat(fn, number=number, repeat=5)) / number


def _show(seconds: float) -> str:
    if seconds >= 1e-3:
        return f"{seconds * 1e3:.2f} ms"
    return f"{seconds * 1e6:.1f} µs"


def main() -> None:
    record = _record(1)
    record_bytes = dagcbor.encode(record)
    node = _mst_node()
    node_bytes = dagcbor.encode(node)
    blocks = {}
    for i in range(300):
        data = dagcbor.encode(_record(i))
        blocks[CID.for_dag_cbor(data)] = data
    root = next(iter(blocks))
    car = encode_car([root], blocks)

    # libipld has its own link type, so it encodes the tree it decoded
    their_record = libipld.decode_dag_cbor(record_bytes)
    their_node = libipld.decode_dag_cbor(node_bytes)
    for theirs, ours in ((their_record, record_bytes), (their_node, node_bytes)):
        if libipld.encode_dag_cbor(theirs) != ours:
            raise SystemExit("libipld re-encodes FastATP's bytes differently")

    rows: list[tuple[str, Callable[[], Any], Callable[[], Any]]] = [
        (
            f"encode {len(record_bytes)} B record",
            lambda: dagcbor.encode(record),
            lambda: libipld.encode_dag_cbor(their_record),
        ),
        (
            f"decode {len(record_bytes)} B record",
            lambda: dagcbor.decode(record_bytes),
            lambda: libipld.decode_dag_cbor(record_bytes),
        ),
        (
            f"encode {len(node_bytes) / 1000:.1f} KB MST node",
            lambda: dagcbor.encode(node),
            lambda: libipld.encode_dag_cbor(their_node),
        ),
        (
            f"decode {len(node_bytes) / 1000:.1f} KB MST node",
            lambda: dagcbor.decode(node_bytes),
            lambda: libipld.decode_dag_cbor(node_bytes),
        ),
        (
            f"decode CAR of {len(blocks)} records ({len(car) // 1000} KB)",
            lambda: decode_car(car),
            lambda: libipld.decode_car(car),
        ),
    ]
    print("| Workload | FastATP | libipld | Ratio |")
    print("| --- | --- | --- | --- |")
    for name, ours_fn, theirs_fn in rows:
        ours_time, theirs_time = _best(ours_fn), _best(theirs_fn)
        ratio = ours_time / theirs_time
        print(f"| {name} | {_show(ours_time)} | {_show(theirs_time)} | {ratio:.1f}x |")


if __name__ == "__main__":
    main()
