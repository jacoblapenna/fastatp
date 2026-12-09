"""The tree and the commit checks are the Rust core's; the blocks are Python's.

`tests/test_mst.py` and the repo tests hold the behaviour, unchanged from
when this was Python. These pin what the move itself must keep: the store is
any object with the block store's methods and is only ever read from Python,
crafted trees end as `RepoError`, and the messages say what they always
said.
"""

from __future__ import annotations

import time

import pytest

from fastatp import _core, dagcbor
from fastatp.cid import CID
from fastatp.exceptions import DataModelError, RepoError
from fastatp.repo.commit import Commit
from fastatp.repo.mst import MST, validate_mst_key
from fastatp.repo.store import MemoryBlockStore, SqliteBlockStore

VALUE = CID.for_raw(b"value")


class CountingStore(MemoryBlockStore):
    """A block store that remembers every read."""

    def __init__(self) -> None:
        super().__init__()
        self.reads: list[CID] = []

    def get(self, cid: CID) -> bytes | None:
        self.reads.append(cid)
        return super().get(cid)


def _entries(count: int) -> dict[str, CID]:
    return {f"com.example.note/{i:05d}": CID.for_raw(str(i).encode()) for i in range(count)}


def _put(store: MemoryBlockStore, node: object) -> CID:
    data = dagcbor.encode(node)
    cid = CID.for_dag_cbor(data)
    store.put(cid, data)
    return cid


def _entry(key: str, tree: CID | None) -> dict[str, object]:
    return {"k": key.encode(), "p": 0, "t": tree, "v": VALUE}


# --- the store stays Python's ---------------------------------------------------


def test_a_whole_tree_read_fetches_each_node_once():
    store = CountingStore()
    mst = MST(store)
    entries = _entries(2000)
    root = mst.build(entries)
    nodes = mst.node_cids(root)
    store.reads.clear()
    assert mst.load(root) == entries
    assert len(store.reads) == len(nodes) and set(store.reads) == nodes


def test_a_lookup_reads_only_its_path():
    store = CountingStore()
    mst = MST(store)
    entries = _entries(2000)
    root = mst.build(entries)
    key = "com.example.note/01234"
    path = mst.prove_path(root, key)
    store.reads.clear()
    assert mst.get(root, key) == entries[key]
    assert store.reads == path
    assert len(path) < 12 < len(mst.node_cids(root))


def test_build_stores_exactly_the_tree_it_made():
    store = MemoryBlockStore()
    mst = MST(store)
    root = mst.build(_entries(300))
    assert set(store.cids()) == mst.node_cids(root)
    for cid in store.cids():
        block = store.get(cid)
        assert block is not None and CID.for_dag_cbor(block) == cid


def test_any_block_store_serves_the_tree(tmp_path):
    """Bring your own database: the tree asks the store for bytes and
    nothing else, whatever kind of bytes it answers with."""

    class Views(MemoryBlockStore):
        def get(self, cid: CID) -> bytes | None:
            block = super().get(cid)
            return None if block is None else memoryview(block)  # type: ignore[return-value]

    entries = _entries(200)
    for store in (SqliteBlockStore(tmp_path / "blocks.db"), Views()):
        mst = MST(store)
        root = mst.build(entries)
        assert mst.load(root) == entries
        assert mst.get(root, "com.example.note/00007") == entries["com.example.note/00007"]
        assert mst.get(root, "com.example.note/nope") is None


def test_an_absent_block_is_asked_for_once_and_then_known_absent():
    store = CountingStore()
    mst = MST(store)
    root = mst.build(_entries(50))
    missing = next(cid for cid in mst.node_cids(root) if cid != root)
    store.delete(missing)
    store.reads.clear()
    with pytest.raises(RepoError, match=f"missing MST block {missing}"):
        mst.load(root)
    assert store.reads.count(missing) == 1
    partial = mst.load_partial(root)
    assert 0 < len(partial) < 50


def test_the_core_is_handed_blocks_and_says_what_it_still_needs():
    store = MemoryBlockStore()
    root = MST(store).build(_entries(50))
    blocks = _core.MstBlocks()
    needed, answer = blocks.load(root)
    assert needed == [root] and answer is None
    links = blocks.add(root, store.get(root))
    assert links and all(link in store for link in links)
    # a link is named once, however often the block that holds it is added
    assert blocks.add(root, store.get(root)) == []


# --- crafted trees ---------------------------------------------------------------


def test_a_chain_of_empty_nodes_is_a_repo_error():
    store = MemoryBlockStore()
    below: CID | None = None
    for _ in range(5000):
        below = _put(store, {"e": [], "l": below})
    assert below is not None
    mst = MST(store)
    for read in (mst.load, mst.load_partial, mst.flatten_frontier):
        with pytest.raises(RepoError, match="deeper than any key can sit"):
            read(below)
    for lookup in (mst.get, mst.prove_path, mst.covering_proof):
        with pytest.raises(RepoError, match="deeper than any key can sit"):
            lookup(below, "com.example.note/a")


def test_a_tree_that_links_each_node_twice_is_refused_quickly():
    """Reading every path of this tree would take 2**100 steps."""
    store = MemoryBlockStore()
    below: CID | None = None
    for layer in range(100):
        below = _put(store, {"e": [_entry(f"a/{layer:03d}", below)], "l": below})
    assert below is not None
    mst = MST(store)
    started = time.monotonic()
    for read in (mst.load, mst.load_partial, mst.flatten_frontier):
        with pytest.raises(RepoError, match="out of order"):
            read(below)
    with pytest.raises(RepoError, match="out of order"):
        mst.invert_changes(below, [])
    assert time.monotonic() - started < 5


def test_keys_out_of_order_are_refused():
    store = MemoryBlockStore()
    root = _put(store, {"e": [_entry("a/b", None), _entry("a/a", None)], "l": None})
    with pytest.raises(RepoError, match=f"MST keys are out of order in node {root}"):
        MST(store).load(root)


def test_an_entry_without_its_subtree_field_is_malformed():
    store = MemoryBlockStore()
    root = _put(store, {"e": [{"k": b"a/b", "p": 0, "v": VALUE}], "l": None})
    mst = MST(store)
    with pytest.raises(RepoError, match="malformed MST entry"):
        mst.load(root)
    with pytest.raises(RepoError, match="malformed MST entry"):
        mst.get(root, "a/b")


def test_a_block_that_is_not_dag_cbor_is_a_data_model_error():
    store = MemoryBlockStore()
    root = CID.for_dag_cbor(b"\xff")
    store.put(root, b"\xff")
    with pytest.raises(DataModelError):
        MST(store).load(root)


# --- the words stay the same ----------------------------------------------------


@pytest.mark.parametrize("key", ["nope", "a/b/c", "it's/x", 'say "hi"/x', "a/" + "b" * 1023])
def test_a_bad_key_is_quoted_as_python_quotes_it(key):
    with pytest.raises(ValueError) as caught:
        validate_mst_key(key)
    assert str(caught.value) == f"invalid MST key: {key!r}"
    with pytest.raises(ValueError) as caught:
        MST(MemoryBlockStore()).build({key: VALUE})
    assert str(caught.value) == f"invalid MST key: {key!r}"


def test_inversion_and_proof_messages():
    store = MemoryBlockStore()
    mst = MST(store)
    root = mst.build({"a/one": VALUE})
    other = CID.for_raw(b"other")
    cases = [
        (("create", "a/one", other, None), "create op for 'a/one' does not match the diff tree"),
        (("update", "a/two", VALUE, other), "update op for 'a/two' does not match the diff tree"),
        (
            ("update", "a/one", VALUE, None),
            "update op for 'a/one' lacks prev (required for inversion)",
        ),
        (
            ("delete", "a/one", None, other),
            "delete op for 'a/one' but the key is in the diff tree",
        ),
        (
            ("delete", "a/two", None, None),
            "delete op for 'a/two' lacks prev (required for inversion)",
        ),
        (("rename", "a/one", VALUE, None), "unknown op action 'rename'"),
    ]
    for change, message in cases:
        with pytest.raises(RepoError) as caught:
            mst.invert_changes(root, [change])
        assert str(caught.value) == message
    with pytest.raises(RepoError) as caught:
        mst.prove_path(root, "a/it's")
    assert str(caught.value) == """key "a/it's" is not present in the tree"""
    with pytest.raises(RepoError) as caught:
        mst.build_frontier([("sub", root, None), ("leaf", "a/z", VALUE)])
    assert str(caught.value) == "opaque subtree of unknown layer is not alone in the tree"


# --- commits ---------------------------------------------------------------------


def _commit_map() -> dict[str, object]:
    return {
        "did": "did:web:a.example",
        "rev": "3jzfcijpj2z2a",
        "data": VALUE,
        "prev": None,
        "version": 3,
        "sig": b"s" * 64,
    }


def test_a_commit_reads_back_from_its_map_and_its_block():
    commit = Commit.from_map(_commit_map())
    assert commit == Commit(did="did:web:a.example", data=VALUE, rev="3jzfcijpj2z2a", sig=b"s" * 64)
    assert commit.to_dag_cbor() == dagcbor.encode(_commit_map())
    assert Commit.from_dag_cbor(commit.to_dag_cbor()) == commit
    # fields a commit does not have are carried by the map and ignored
    assert Commit.from_map({**_commit_map(), "extra": [1.5]}) == commit
    assert Commit.from_map({**_commit_map(), "prev": VALUE}).prev == VALUE


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"version": 2}, "unsupported commit version 2"),
        ({"version": "3"}, "unsupported commit version '3'"),
        ({"version": True}, "unsupported commit version True"),
        ({"version": 2**70}, f"unsupported commit version {2**70}"),
        ({"did": 1}, "commit field has the wrong type"),
        ({"data": "bafy"}, "commit field has the wrong type"),
        ({"rev": b"x"}, "commit field has the wrong type"),
        ({"sig": "x"}, "commit field has the wrong type"),
        ({"prev": 1}, "commit field has the wrong type"),
        ({"sig": object()}, "commit field has the wrong type"),
        # the JSON forms of a link and of bytes are not a CID and bytes
        ({"data": {"$link": str(VALUE)}}, "commit field has the wrong type"),
        ({"prev": {"$link": str(VALUE)}}, "commit field has the wrong type"),
        ({"sig": {"$bytes": "c2ln"}}, "commit field has the wrong type"),
        ({"sig": bytearray(b"s" * 64)}, "commit field has the wrong type"),
        ({"version": 3.0}, "unsupported commit version 3.0"),
    ],
)
def test_a_crafted_commit_map_is_a_repo_error(change, message):
    with pytest.raises(RepoError) as caught:
        Commit.from_map({**_commit_map(), **change})
    assert str(caught.value) == message


@pytest.mark.parametrize("field", ["version", "did", "data", "rev", "sig"])
def test_a_commit_missing_a_field_says_which(field):
    obj = _commit_map()
    del obj[field]
    with pytest.raises(RepoError) as caught:
        Commit.from_map(obj)
    assert str(caught.value) == f"commit is missing field '{field}'"
    with pytest.raises(RepoError) as caught:
        Commit.from_dag_cbor(dagcbor.encode(obj))
    assert str(caught.value) == f"commit is missing field '{field}'"


def test_a_missing_field_is_named_before_a_wrong_type():
    obj = {**_commit_map(), "did": 1}
    del obj["sig"]
    with pytest.raises(RepoError, match="commit is missing field 'sig'"):
        Commit.from_map(obj)


def test_a_commit_is_read_as_exactly_what_was_signed():
    """The signature is over every field but ``sig``, and the CID over every
    field. A commit read without one of its fields, or with ``prev`` filled
    in where there was none, would be checked against bytes its signer never
    saw and named by a CID its block does not have."""
    obj = _commit_map()
    commit = Commit.from_map(obj)
    assert commit.to_dag_cbor() == dagcbor.encode(obj)
    assert commit.cid() == CID.for_dag_cbor(dagcbor.encode(obj))

    with pytest.raises(RepoError) as caught:
        Commit.from_dag_cbor(dagcbor.encode({**obj, "extra": 1}))
    assert str(caught.value) == "commit has a field it does not define: 'extra'"
    without_prev = {key: value for key, value in obj.items() if key != "prev"}
    with pytest.raises(RepoError) as caught:
        Commit.from_dag_cbor(dagcbor.encode(without_prev))
    assert str(caught.value) == "commit is missing field 'prev'"
    # a map is not a block: `from_map` takes the commit's own fields out of
    # one that may carry others or leave `prev` out, as it always has
    assert Commit.from_map({**obj, "extra": 1}) == commit
    assert Commit.from_map(without_prev) == commit
    # a missing field is still named first
    del obj["rev"]
    with pytest.raises(RepoError, match="commit is missing field 'rev'"):
        Commit.from_dag_cbor(dagcbor.encode({**obj, "extra": 1}))


@pytest.mark.parametrize("obj", [None, [], "commit", 3])
def test_a_commit_that_is_not_a_map(obj):
    with pytest.raises(RepoError, match="commit must be a map"):
        Commit.from_map(obj)
    with pytest.raises(RepoError, match="commit must be a map"):
        Commit.from_dag_cbor(dagcbor.encode(obj))


def test_a_commit_block_that_is_not_dag_cbor_is_a_data_model_error():
    with pytest.raises(DataModelError):
        Commit.from_dag_cbor(b"\xff")
