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
from fastatp.exceptions import (
    CommitGap,
    FirehoseErrorFrame,
    RepoError,
    StaleCheckpoint,
    StaleEvent,
)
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
    assert _core.sync_open_sync(body).apply_sync(None, None)[0] == "loaded"
    assert mirror.commit is not None
    held = (mirror.commit.rev, mirror.commit.data)
    assert _core.sync_open_sync(body).apply_sync(*held) == ("confirmed", None)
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


async def test_an_older_state_sent_again_is_refused_and_brings_nothing_back() -> None:
    """A signed commit stays validly signed for ever, so an old ``#sync``,
    an old copy of the repo and an old ``#commit`` can each be sent again
    by anyone who saw them. A deleted record is how a capability is
    revoked: a mirror that went back would grant it again."""
    server = await PeerServer.create(Peer(did=DID, signing_key=KEY))
    mirror = RepoMirror(DID, resolver=_resolver)
    await mirror.load_checkpoint(server.repo.export_car())

    # the grant is written, and everything about that moment is kept
    granted = await server.put_record(Note.nsid, "grant", Note(text="yes"))
    assert granted is not None
    granting = commit_frame_body(DID, server.seq, granted)
    await mirror.apply_commit(granting)
    old_repo, old_rev = server.repo.export_car(), server.repo.rev
    roots, blocks = decode_car(old_repo)
    commit_only = encode_car(roots, {roots[0]: blocks[roots[0]]})

    # the grant is revoked, and the mirror hears of it
    revoked = await server.delete_record(Note.nsid, "grant")
    assert revoked is not None
    revoking = commit_frame_body(DID, server.seq, revoked)
    await mirror.apply_commit(revoking)
    assert mirror.get_record(Note.nsid, "grant") is None

    def state() -> tuple[object, ...]:
        return mirror.rev, mirror.seq, dict(mirror.entries), mirror.commit, mirror.resync_target

    before = state()
    # the old #sync as the spec sends it, and one carrying the whole old repo
    later = server.seq + 1
    for car in (commit_only, old_repo):
        with pytest.raises(StaleEvent, match=r"#sync at rev .* is not newer"):
            await mirror.apply_sync(
                sync_frame_body(DID, later, old_rev, car, "2026-12-09T20:00:02Z")
            )
    # the old repo, as a fetch might be answered with it
    with pytest.raises(StaleCheckpoint, match=r"checkpoint at rev .* is not newer"):
        await mirror.load_checkpoint(old_repo)
    # the old commit, and the one held sent again: stale, and not a gap,
    # which would be answered by fetching the repo
    for old in (granting, revoking):
        with pytest.raises(StaleEvent, match=r"#commit at rev .* is not newer"):
            await mirror.apply_commit(old)
    # nothing moved, the cursor included, and the grant did not come back
    assert state() == before
    assert mirror.get_record(Note.nsid, "grant") is None

    # where the mirror already is, sent again, changes nothing
    now = server.repo.export_car()
    await mirror.load_checkpoint(now)
    await mirror.apply_sync(
        sync_frame_body(DID, later, server.repo.rev, now, "2026-12-09T20:00:03Z")
    )
    assert mirror.rev == server.repo.rev
    assert mirror.get_record(Note.nsid, "grant") is None


async def test_a_commit_that_does_not_move_the_rev_forward_is_refused() -> None:
    """Only the key holder can make one, and it is still not followed: a
    commit that builds on the one held is after it."""
    server, mirror = await _followed()
    event = await server.put_record(Note.nsid, "two", Note(text="two"))
    assert event is not None
    body = commit_frame_body(DID, server.seq, event)
    # the same change, signed again at the rev the mirror already holds
    held = mirror.rev
    assert held is not None
    _, blocks = decode_car(body["blocks"])
    resigned = await Commit.create(DID, server.repo.commit.data, held, KEY)
    cid = resigned.cid()
    blocks = {
        **{k: v for k, v in blocks.items() if k != body["commit"]},
        cid: resigned.to_dag_cbor(),
    }
    again = {**body, "commit": cid, "rev": held, "blocks": encode_car([cid], blocks)}
    with pytest.raises(StaleEvent, match=r"#commit at rev .* is not newer"):
        await mirror.apply_commit(again)
    assert mirror.rev == held
    assert mirror.get_record(Note.nsid, "two") is None
    await mirror.apply_commit(body)
    assert mirror.get_record(Note.nsid, "two") is not None


async def test_a_state_older_than_the_one_being_fetched_is_refused() -> None:
    """A ``#sync`` names a state the mirror does not hold, and the mirror
    sets out to fetch it. A state between the one held and the one named
    is newer than what is held and still an old one."""
    server, mirror = await _followed()
    held = mirror.rev
    led_there = await server.put_record(Note.nsid, "two", Note(text="two"))
    assert led_there is not None
    between_commit = commit_frame_body(DID, server.seq, led_there)
    between, between_rev = server.repo.export_car(), server.repo.rev
    await server.put_record(Note.nsid, "three", Note(text="three"))
    roots, blocks = decode_car(server.repo.export_car())
    alone = encode_car(roots, {roots[0]: blocks[roots[0]]})
    sync = sync_frame_body(DID, server.seq + 1, server.repo.rev, alone, "2026-12-09T20:00:00Z")
    await mirror.apply_sync(sync)
    assert mirror.resync_target is not None
    target = mirror.resync_target.rev

    with pytest.raises(StaleCheckpoint):
        await mirror.load_checkpoint(between)
    with pytest.raises(StaleEvent):
        await mirror.apply_sync(
            sync_frame_body(DID, server.seq + 2, between_rev, between, "2026-12-09T20:00:01Z")
        )
    # the commit that led there builds on what is held, and is from before
    # the state named all the same
    with pytest.raises(StaleEvent, match=r"#commit at rev .* is not newer"):
        await mirror.apply_commit(between_commit)
    # still out to fetch the state named, and holding what it held
    assert mirror.resync_target is not None and mirror.resync_target.rev == target
    assert mirror.rev == held
    assert mirror.get_record(Note.nsid, "two") is None

    # the same #sync again changes nothing, and the fetch closes it
    await mirror.apply_sync(sync)
    assert mirror.resync_target is not None
    await mirror.load_checkpoint(server.repo.export_car())
    assert mirror.resync_target is None
    assert mirror.rev == server.repo.rev


async def test_half_a_held_state_is_not_no_state() -> None:
    """The binding takes the rev and tree root of one commit. One without
    the other would be read as holding nothing and skip the check."""
    server, mirror = await _followed()
    assert mirror.commit is not None
    body = sync_frame_body(
        DID, 7, server.repo.rev, server.repo.export_car(), "2026-12-09T20:00:00Z"
    )
    event = _core.sync_open_sync(body)
    for half in ((mirror.commit.rev, None), (None, mirror.commit.data)):
        with pytest.raises(ValueError, match="give both or neither"):
            event.apply_sync(*half)
        with pytest.raises(ValueError, match="give both or neither"):
            event.advances("#sync", *half)
