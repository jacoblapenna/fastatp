"""Firehose frames and the mirror's checks are served from the Rust core.

`tests/test_firehose.py`, `tests/test_firehose_hardening.py`,
`tests/test_firehose_resume.py` and `tests/test_sync_units.py` hold the
behaviour, unchanged from when this was Python. These pin the seam: the
core opens an event and gives a verdict, the mirror's state stays in Python
and moves only on a yes, and the one frame the core reads more strictly.
"""

from __future__ import annotations

import pytest

from fastatp import Peer, PeerServer, RepoMirror, _core, build_did_document, crypto, dagcbor
from fastatp.cid import CID
from fastatp.exceptions import CommitGap, FirehoseErrorFrame, RepoError
from fastatp.lexicon import Lexicon
from fastatp.repo.car import decode_car, encode_car
from fastatp.repo.commit import Commit
from fastatp.repo.repo import WriteOp
from fastatp.repo.sync import (
    commit_frame_body,
    decode_frame,
    encode_error_frame,
    encode_frame,
    sync_frame_body,
    verify_commit_inversion,
)
from fastatp.tid import generate_tid

DID = "did:web:syncbinding.example"
KEY = crypto.generate_keypair("k256")
DOC = build_did_document(did=DID, signing_key=KEY.public_key())


class Note(Lexicon):
    nsid = "com.example.test.bindingNote"
    text: str


async def _resolver(did: str):
    return DOC if did == DID else None


async def _followed() -> tuple[PeerServer, RepoMirror]:
    """A server one record in, and a mirror that has its checkpoint."""
    server = await PeerServer.create(Peer(did=DID, signing_key=KEY))
    await server.put_record(Note.nsid, "one", Note(text="one"))
    mirror = RepoMirror(DID, resolver=_resolver)
    await mirror.load_checkpoint(server.repo.export_car())
    return server, mirror


def _frame(header: object, body: object) -> bytes:
    return dagcbor.encode(header) + dagcbor.encode(body)


def test_a_frame_is_the_bytes_it_always_was() -> None:
    body = {"seq": 1, "items": [1, "a", None, b"b"]}
    assert encode_frame("#commit", body) == _frame({"op": 1, "t": "#commit"}, body)
    assert encode_error_frame("Boom", "why") == _frame(
        {"op": -1}, {"error": "Boom", "message": "why"}
    )
    assert encode_error_frame("Boom") == _frame({"op": -1}, {"error": "Boom"})
    assert encode_error_frame("Boom", "") == encode_error_frame("Boom")
    assert decode_frame(encode_frame("#commit", body)) == ({"op": 1, "t": "#commit"}, body)


def test_only_an_integer_one_is_an_event() -> None:
    # CBOR `true` is not the integer 1. Python's `True == 1` used to let
    # such a frame through as an event.
    for op in (True, False, None, 0, 2, "1"):
        with pytest.raises(RepoError, match="unknown op") as refused:
            decode_frame(_frame({"op": op, "t": "#commit"}, {}))
        assert not isinstance(refused.value, FirehoseErrorFrame)
    with pytest.raises(RepoError, match="unknown op None"):
        decode_frame(_frame({"t": "#commit"}, {}))


def test_an_error_frame_says_what_the_producer_said() -> None:
    with pytest.raises(FirehoseErrorFrame) as raised:
        decode_frame(encode_error_frame("FutureCursor", "too far"))
    assert raised.value.error == "FutureCursor"
    assert str(raised.value) == "firehose error frame: FutureCursor: too far"
    with pytest.raises(FirehoseErrorFrame) as raised:
        decode_frame(_frame({"op": -1}, {}))
    assert raised.value.error == "None"
    assert str(raised.value) == "firehose error frame: None: "


async def test_an_opened_event_names_its_commit_before_anything_is_trusted() -> None:
    server, mirror = await _followed()
    event = await server.put_record(Note.nsid, "two", Note(text="two"))
    body = commit_frame_body(DID, server.seq, event)
    opened = _core.sync_open_commit(body)
    commit = Commit.from_dag_cbor(opened.commit_block)
    assert (commit.did, commit.rev) == (DID, event.rev)
    assert opened.blocks() == decode_car(body["blocks"])[1]
    assert mirror.commit is not None
    changes, records, blocks = opened.apply_commit(
        mirror.entries, mirror.commit.rev, mirror.commit.data
    )
    path = f"{Note.nsid}/two"
    cid = body["ops"][0]["cid"]
    assert changes == [(path, cid)]
    assert records == [(path, "create", cid, {"$type": Note.nsid, "text": "two"})]
    assert list(blocks) == [cid]
    # a verdict changes nothing: the mirror still holds what it held
    assert path not in mirror.entries
    # half a local state is refused, not read as none
    with pytest.raises(ValueError, match="both or neither"):
        opened.apply_commit(mirror.entries, mirror.commit.rev, None)
    with pytest.raises(ValueError, match="both or neither"):
        opened.apply_commit(mirror.entries, None, mirror.commit.data)


async def test_a_refused_commit_leaves_the_mirror_as_it_was() -> None:
    server, mirror = await _followed()
    event = await server.put_record(Note.nsid, "two", Note(text="two"))
    body = commit_frame_body(DID, server.seq, event)
    before = (dict(mirror.entries), mirror.commit, mirror.seq, set(mirror.store.cids()))
    bent = [
        ({**body, "ops": []}, RepoError, "root"),
        ({**body, "rev": "3jzfcijpj2z2a"}, RepoError, "rev"),
        ({**body, "since": None}, CommitGap, "commit gap: event since=None"),
        ({**body, "prevData": None}, CommitGap, "prevData mismatch: event says None"),
        ({**body, "ops": [{**body["ops"][0], "action": "rename"}]}, RepoError, "'rename'"),
        ({**body, "ops": [{**body["ops"][0], "path": "nope"}]}, RepoError, "invalid path"),
        ({**body, "ops": "create"}, RepoError, "malformed event data"),
        ({**body, "blocks": "car"}, RepoError, "malformed event data"),
        ({k: v for k, v in body.items() if k != "commit"}, RepoError, "'commit'"),
    ]
    for wrong, kind, message in bent:
        with pytest.raises(kind, match=message):
            await mirror.apply_commit(wrong)
        assert (
            dict(mirror.entries),
            mirror.commit,
            mirror.seq,
            set(mirror.store.cids()),
        ) == before
    records = await mirror.apply_commit(body)
    assert records[0]["record"]["text"] == "two"
    assert mirror.seq == server.seq
    assert mirror.rev == event.rev


async def test_a_batch_that_writes_a_path_twice_announces_its_net_effect() -> None:
    """A follower inverts a commit's ops against the tree, where a path
    changes once: a replacement is one update, and a create the same batch
    deletes again is nothing."""
    server, mirror = await _followed()
    repo = server.repo
    old = dict(repo.list_records(Note.nsid))["one"]
    batches = [
        [WriteOp("delete", Note.nsid, "one"), WriteOp("create", Note.nsid, "one", Note(text="2"))],
        [
            WriteOp("update", Note.nsid, "one", Note(text="3")),
            WriteOp("update", Note.nsid, "one", Note(text="4")),
        ],
        [
            WriteOp("create", Note.nsid, "brief", Note(text="brief")),
            WriteOp("delete", Note.nsid, "brief"),
            WriteOp("create", Note.nsid, "stays", Note(text="stays")),
        ],
    ]
    announced = []
    for seq, batch in enumerate(batches, start=server.seq + 1):
        event = await repo.apply_writes(batch)
        assert event is not None
        body = commit_frame_body(DID, seq, event)
        assert verify_commit_inversion(body) == body["prevData"]
        await mirror.apply_commit(body)  # and a follower takes it
        if not announced:
            assert event.ops[0]["prev"] == old
        announced.append([(op["action"], op["path"]) for op in event.ops])
        # nothing the batch replaced on the way is left in the store
        assert set(repo.store.cids()) == repo._reachable()
    assert announced == [
        [("update", f"{Note.nsid}/one")],
        [("update", f"{Note.nsid}/one")],
        [("create", f"{Note.nsid}/stays")],
    ]
    assert dict(mirror.entries) == repo._entries


async def test_a_diff_too_thin_to_invert_is_refused() -> None:
    server, mirror = await _followed()
    event = await server.put_record(Note.nsid, "two", Note(text="two"))
    body = commit_frame_body(DID, server.seq, event)
    assert verify_commit_inversion(body) == body["prevData"]
    _roots, blocks = decode_car(body["blocks"])
    keep = {body["commit"], body["ops"][0]["cid"]}
    thin = {
        **body,
        "blocks": encode_car(
            [body["commit"]], {cid: block for cid, block in blocks.items() if cid in keep}
        ),
    }
    # the mirror's own map still rebuilds the signed root; only inversion
    # sees that the event does not carry the tree
    with pytest.raises(RepoError):
        verify_commit_inversion(thin)
    with pytest.raises(RepoError):
        await mirror.apply_commit(thin)
    with pytest.raises(KeyError):
        verify_commit_inversion({"ops": []})


async def test_a_sync_with_a_malformed_tree_is_refused() -> None:
    """A node that is there and wrong was signed for by the key holder, and
    a fetch brings the same bytes back: refused, where a block left out is
    only a reason to fetch."""
    _, mirror = await _followed()
    held = mirror.rev

    def state() -> tuple[object, ...]:
        return mirror.rev, mirror.seq, dict(mirror.entries), mirror.commit, mirror.resync_target

    before = state()
    junk = dagcbor.encode({"not": "a node"})
    junk_cid = CID.for_dag_cbor(junk)
    commit = await Commit.create(DID, junk_cid, generate_tid(), KEY)
    commit_cid = commit.cid()
    car = encode_car([commit_cid], {commit_cid: commit.to_dag_cbor(), junk_cid: junk})
    body = sync_frame_body(DID, 7, commit.rev, car, "2026-12-06T20:00:00Z")
    with pytest.raises(RepoError, match="malformed MST node"):
        await mirror.apply_sync(body)
    assert state() == before  # nothing was touched, the cursor included
    assert mirror.resync_target is None

    alone = encode_car([commit_cid], {commit_cid: commit.to_dag_cbor()})
    await mirror.apply_sync(sync_frame_body(DID, 7, commit.rev, alone, "2026-12-06T20:00:00Z"))
    assert mirror.resync_target is not None
    assert mirror.rev == held


async def test_a_sync_confirms_loads_or_asks_for_the_repo() -> None:
    server, mirror = await _followed()
    full = server.repo.export_car()
    rev = server.repo.rev
    body = sync_frame_body(DID, 7, rev, full, "2026-12-05T20:00:00Z")
    assert _core.sync_open_sync(body).apply_sync(None)[0] == "loaded"
    assert mirror.commit is not None
    assert _core.sync_open_sync(body).apply_sync(mirror.commit.data) == ("confirmed", None)
    await mirror.apply_sync(body)
    assert mirror.seq == 7
    assert mirror.resync_target is None

    await server.put_record(Note.nsid, "two", Note(text="two"))
    roots, blocks = decode_car(server.repo.export_car())
    alone = encode_car(roots, {roots[0]: blocks[roots[0]]})
    body = sync_frame_body(DID, 8, server.repo.rev, alone, "2026-12-05T20:00:01Z")
    await mirror.apply_sync(body)
    assert mirror.resync_target is not None
    assert mirror.resync_target.rev == server.repo.rev
    assert mirror.rev == rev  # still what it held
    with pytest.raises(RepoError, match="#sync rev does not match"):
        await mirror.apply_sync({**body, "rev": rev})
    with pytest.raises(RepoError, match="missing required field 'blocks'"):
        await mirror.apply_sync({"rev": rev})
