"""The links a repo is built from are read as the repository spec writes
them: a commit's ``data`` and ``prev`` and a tree node's links to other
nodes are CIDv1, DAG-CBOR, SHA-256, and are refused any other way. A link
to a record is the record author's, and is read whatever it is."""

from __future__ import annotations

import pytest

from fastatp import dagcbor
from fastatp.cid import CID
from fastatp.exceptions import RepoError
from fastatp.repo.commit import Commit
from fastatp.repo.mst import MST
from fastatp.repo.store import MemoryBlockStore

KEY = "com.example.note/a"


def _odd(head: bytes, digest: int) -> CID:
    return CID(head + bytes([7]) * digest)


ODD = [
    pytest.param(_odd(bytes([1, 0x55, 0x12, 32]), 32), id="raw codec"),
    pytest.param(_odd(bytes([1, 0x70, 0x12, 32]), 32), id="dag-pb codec"),
    pytest.param(_odd(bytes([1, 0x71, 0x11, 20]), 20), id="sha-1"),
    pytest.param(_odd(bytes([1, 0x71, 0x13, 64]), 64), id="sha-512"),
    pytest.param(_odd(bytes([1, 0x71, 0x12, 31]), 31), id="a short digest"),
]


def _commit(**fields: object) -> bytes:
    commit: dict[str, object] = {
        "did": "did:web:a.example",
        "rev": "3jzfcijpj2z2a",
        "data": CID.for_dag_cbor(b"tree"),
        "prev": None,
        "version": 3,
        "sig": bytes([7]) * 64,
    }
    commit.update(fields)
    return dagcbor.encode(commit)


def _put(store: MemoryBlockStore, node: object) -> CID:
    data = dagcbor.encode(node)
    cid = CID.for_dag_cbor(data)
    store.put(cid, data)
    return cid


def test_a_commit_with_ordinary_links_is_read():
    older = CID.for_dag_cbor(b"older")
    assert Commit.from_dag_cbor(_commit(prev=older)).prev == older


@pytest.mark.parametrize("field", ["data", "prev"])
@pytest.mark.parametrize("odd", ODD)
def test_a_commit_link_of_another_kind_is_refused(field: str, odd: CID):
    with pytest.raises(RepoError, match=f"commit field '{field}' links by {odd}"):
        Commit.from_dag_cbor(_commit(**{field: odd}))


@pytest.mark.parametrize("side", ["left", "right"])
@pytest.mark.parametrize("odd", ODD)
def test_a_link_to_a_node_of_another_kind_is_refused(side: str, odd: CID):
    store = MemoryBlockStore()
    value = CID.for_dag_cbor(b"record")
    entry = {"k": KEY.encode(), "p": 0, "t": odd if side == "right" else None, "v": value}
    root = _put(store, {"e": [entry], "l": odd if side == "left" else None})
    with pytest.raises(RepoError, match="is not a DAG-CBOR SHA-256 CID"):
        MST(store).load(root)
    with pytest.raises(RepoError, match="is not a DAG-CBOR SHA-256 CID"):
        MST(store).get(root, KEY)


@pytest.mark.parametrize("odd", ODD)
def test_a_link_to_a_record_of_any_kind_is_read(odd: CID):
    store = MemoryBlockStore()
    root = _put(store, {"e": [{"k": KEY.encode(), "p": 0, "t": None, "v": odd}], "l": None})
    assert MST(store).get(root, KEY) == odd
