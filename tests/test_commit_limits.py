"""A commit keeps the sync spec's limits, on the way out and on the way in.

At most 200 record operations, a record block of at most 1,000,000 bytes,
and blocks of at most 2,000,000 bytes as the CAR they are sent as. A repo
refuses writes that would make a larger commit and commits nothing; a
follower refuses an event over the limits. The same holds for the shape of
a ``#commit``: its CAR is rooted at the commit, a path changes once, a
create replaces nothing and a delete leaves nothing.
"""

import pytest

from fastatp import Peer, PeerServer, RepoMirror, build_did_document, crypto
from fastatp.cid import CID
from fastatp.exceptions import CommitTooLarge, RepoError
from fastatp.repo.car import decode_car, encode_car
from fastatp.repo.repo import WriteOp
from fastatp.repo.sync import commit_frame_body, encode_frame, sync_frame_body

DID = "did:web:limits.example"
KEY = crypto.generate_keypair("k256")
DOC = build_did_document(did=DID, signing_key=KEY.public_key())
NOTE = "com.example.note"


def note(text: str) -> dict:
    return {"$type": NOTE, "text": text}


async def _resolver(did):
    return DOC if did == DID else None


async def _server() -> PeerServer:
    return await PeerServer.create(Peer(did=DID, signing_key=KEY))


def _blocks(repo) -> set[CID]:
    return set(repo.store.cids())


# --- on the way out -----------------------------------------------------------


async def test_more_paths_than_a_commit_announces_are_refused():
    srv = await _server()
    rev, held = srv.repo.rev, _blocks(srv.repo)
    writes = [WriteOp("create", NOTE, f"n{n}", note("x")) for n in range(201)]
    with pytest.raises(CommitTooLarge, match="at most 200 record operations and this one has 201"):
        await srv.repo.apply_writes(writes)
    assert (srv.repo.rev, _blocks(srv.repo)) == (rev, held)

    # 200 paths are a commit, however often one of them is written
    writes = [*writes[:200], WriteOp("update", NOTE, "n0", note("y"))]
    event = await srv.repo.apply_writes(writes)
    assert event is not None and len(event.ops) == 200


async def test_a_record_too_large_for_a_block_is_refused():
    srv = await _server()
    rev, held = srv.repo.rev, _blocks(srv.repo)
    with pytest.raises(CommitTooLarge, match="belongs in a blob") as refused:
        await srv.repo.put_record(NOTE, "big", note("x" * 1_000_000))
    assert "com.example.note/big" in str(refused.value)
    assert isinstance(refused.value, RepoError)
    assert (srv.repo.rev, _blocks(srv.repo)) == (rev, held)
    # just under the limit is a record
    await srv.repo.put_record(NOTE, "fits", note("x" * 999_000))


async def test_records_that_fit_alone_and_not_together_are_refused_whole():
    srv = await _server()
    await srv.repo.put_record(NOTE, "first", note("kept"))
    rev, held = srv.repo.rev, _blocks(srv.repo)
    # each its own record: the same bytes twice are one block
    writes = [WriteOp("create", NOTE, name, note(name * 700_000)) for name in "abc"]
    with pytest.raises(CommitTooLarge, match="send the writes as several commits"):
        await srv.repo.apply_writes(writes)
    # nothing landed, and nothing staged for the commit is left in the store
    assert (srv.repo.rev, _blocks(srv.repo)) == (rev, held)
    assert srv.repo.get_record(NOTE, "a") is None

    # the same writes as two commits land, and a follower takes them
    mirror = RepoMirror(DID, resolver=_resolver)
    await mirror.load_checkpoint(srv.repo.export_car())
    for batch in (writes[:2], writes[2:]):
        event = await srv.repo.apply_writes(batch)
        assert event is not None and len(event.blocks_car()) <= 2_000_000
        await mirror.handle_frame(encode_frame("#commit", commit_frame_body(DID, event.seq, event)))
    assert mirror.rev == srv.repo.rev


async def test_a_batch_is_held_to_the_limits_by_what_it_leaves():
    """The limits are on the commit: a path created and deleted again is no
    operation, and a record a later write of the batch replaced is not in it."""
    srv = await _server()
    writes: list[WriteOp] = []
    for n in range(201):
        writes += [
            WriteOp("create", NOTE, f"gone{n}", note("x")),
            WriteOp("delete", NOTE, f"gone{n}"),
        ]
    writes.append(WriteOp("create", NOTE, "kept", note("x")))
    event = await srv.repo.apply_writes(writes)
    assert event is not None and len(event.ops) == 1

    # a record too large on the way to one that fits
    event = await srv.repo.apply_writes(
        [
            WriteOp("update", NOTE, "kept", note("x" * 1_000_000)),
            WriteOp("update", NOTE, "kept", note("small")),
        ]
    )
    assert event is not None and len(event.blocks_car()) < 10_000

    # four large records written to one path are one block in the commit
    writes = [WriteOp("update", NOTE, "kept", note(str(n) * 700_000)) for n in range(4)]
    event = await srv.repo.apply_writes(writes)
    assert event is not None and 700_000 < len(event.blocks_car()) <= 2_000_000


# --- on the way in ------------------------------------------------------------


async def _following():
    """A server, a mirror caught up with it, and the body of its next commit:
    a create, an update and a delete."""
    srv = await _server()
    await srv.repo.apply_writes(
        [WriteOp("create", NOTE, "a", note("one")), WriteOp("create", NOTE, "b", note("two"))]
    )
    mirror = RepoMirror(DID, resolver=_resolver)
    await mirror.load_checkpoint(srv.repo.export_car())
    event = await srv.repo.apply_writes(
        [
            WriteOp("create", NOTE, "d", note("four")),
            WriteOp("update", NOTE, "a", note("one, again")),
            WriteOp("delete", NOTE, "b"),
        ]
    )
    assert event is not None
    return mirror, commit_frame_body(DID, event.seq, event)


async def _refused(mirror: RepoMirror, body: dict, error: type[Exception], match: str) -> None:
    rev = mirror.rev
    with pytest.raises(error, match=match):
        await mirror.handle_frame(encode_frame("#commit", body))
    assert mirror.rev == rev


async def test_a_follower_refuses_an_event_over_a_limit():
    mirror, body = await _following()
    # blocks too large, refused before a byte of them is read
    await _refused(
        mirror, {**body, "blocks": bytes(2_000_001)}, CommitTooLarge, "at most 2000000 bytes"
    )
    # more ops than a commit announces
    ops = (body["ops"] * 70)[:201]
    await _refused(mirror, {**body, "ops": ops}, CommitTooLarge, "this one has 201")
    # a record block too large, named by an op and carried in the blocks
    from fastatp import dagcbor

    big = dagcbor.encode(note("x" * 1_000_000))
    big_cid = CID.for_dag_cbor(big)
    roots, blocks = decode_car(body["blocks"])
    ops = [dict(op) for op in body["ops"]]
    ops[0]["cid"] = big_cid
    carrying = {**body, "ops": ops, "blocks": encode_car(roots, {**blocks, big_cid: big})}
    await _refused(mirror, carrying, CommitTooLarge, "com.example.note/d")
    # the honest event is still taken
    await mirror.handle_frame(encode_frame("#commit", body))


async def test_a_follower_refuses_a_commit_that_is_not_shaped_as_one():
    mirror, body = await _following()
    roots, blocks = decode_car(body["blocks"])
    other = next(cid for cid in blocks if cid != roots[0])
    ops = [dict(op) for op in body["ops"]]
    assert [op["action"] for op in ops] == ["create", "update", "delete"]

    # the CAR's first root is the commit the event names
    rerooted = {**body, "blocks": encode_car([other, roots[0]], blocks)}
    await _refused(mirror, rerooted, RepoError, "not rooted at the commit")
    # a path changes once in a commit
    await _refused(mirror, {**body, "ops": [*ops, ops[1]]}, RepoError, "two ops for one path")
    # a create replaces nothing
    bent = [{**ops[0], "prev": other}, *ops[1:]]
    await _refused(mirror, {**body, "ops": bent}, RepoError, "names a previous record")
    # a delete leaves nothing
    bent = [*ops[:2], {**ops[2], "cid": other}]
    await _refused(mirror, {**body, "ops": bent}, RepoError, "names a new record")

    await mirror.handle_frame(encode_frame("#commit", body))


async def test_a_sync_is_not_held_to_a_commits_limits():
    """A ``#sync`` here may carry a whole repo, which is larger than one commit."""
    srv = await _server()
    for name in "abc":
        await srv.repo.put_record(NOTE, name, note(name * 900_000))
    car = srv.repo.export_car()
    assert len(car) > 2_000_000
    mirror = RepoMirror(DID, resolver=_resolver)
    frame = encode_frame(
        "#sync", sync_frame_body(DID, 1, srv.repo.rev, car, "2026-01-01T00:00:00Z")
    )
    await mirror.handle_frame(frame)
    assert mirror.rev == srv.repo.rev
