"""A new follow can be told "nothing older than this".

A mirror keeps what it holds in memory, so one started again holds nothing,
and a signed commit stays validly signed for ever: the first state a new
mirror is shown is adopted however old it is. The rollback check compares
with the commit held, and after a restart there is none.

``RepoMirror.status`` (and ``PeerApp.follow_status``) is the commit held,
for the builder to save; ``newer_than`` gives it to the next mirror, which
refuses anything older from its first event. Nothing else is kept: the repo
is fetched again and its records handed on again.
"""

from __future__ import annotations

import asyncio

import pytest

from fastatp import (
    FollowStatus,
    Peer,
    PeerApp,
    PeerServer,
    RepoMirror,
    build_did_document,
    crypto,
)
from fastatp.cid import CID
from fastatp.exceptions import StaleCheckpoint, StaleEvent
from fastatp.lexicon import Lexicon
from fastatp.peerapp import FrameSource
from fastatp.repo.car import decode_car, encode_car
from fastatp.repo.sync import commit_frame_body, encode_frame, sync_frame_body

DID = "did:web:floor.example"
KEY = crypto.generate_keypair("k256")
DOC = build_did_document(did=DID, signing_key=KEY.public_key())
TIME = "2026-12-09T20:00:00Z"


class Grant(Lexicon):
    nsid = "com.example.test.floorGrant"
    text: str


async def _resolver(did: str):
    return DOC if did == DID else None


class _Story:
    """A producer that granted something and then took it back, with
    everything about the moment of the grant kept by whoever saw it."""

    server: PeerServer
    old_repo: bytes
    old_rev: str
    old_status: FollowStatus
    granting: dict
    revoking: dict
    status: FollowStatus

    @classmethod
    async def told(cls) -> _Story:
        self = cls()
        self.server = await PeerServer.create(Peer(did=DID, signing_key=KEY))
        mirror = RepoMirror(DID, resolver=_resolver)
        await mirror.load_checkpoint(self.server.repo.export_car())
        granted = await self.server.put_record(Grant.nsid, "grant", Grant(text="yes"))
        assert granted is not None
        self.granting = commit_frame_body(DID, self.server.seq, granted)
        await mirror.apply_commit(self.granting)
        self.old_repo, self.old_rev = self.server.repo.export_car(), self.server.repo.rev
        assert mirror.status is not None
        self.old_status = mirror.status
        revoked = await self.server.delete_record(Grant.nsid, "grant")
        assert revoked is not None
        self.revoking = commit_frame_body(DID, self.server.seq, revoked)
        await mirror.apply_commit(self.revoking)
        # what a follower saved before it stopped
        assert mirror.status is not None
        self.status = mirror.status
        return self

    def old_sync(self, *, whole: bool) -> dict:
        roots, blocks = decode_car(self.old_repo)
        car = self.old_repo if whole else encode_car(roots, {roots[0]: blocks[roots[0]]})
        return sync_frame_body(DID, 9, self.old_rev, car, TIME)


def test_a_status_is_the_commit_held():
    async def run() -> None:
        story = await _Story.told()
        mirror = RepoMirror(DID, resolver=_resolver)
        assert mirror.status is None  # nothing adopted yet
        await mirror.load_checkpoint(story.old_repo)
        assert mirror.status == FollowStatus(story.old_rev, mirror.commit.data, None, 1)
        await mirror.apply_commit(story.revoking)
        assert mirror.status == FollowStatus(
            story.server.repo.rev, story.server.repo.commit.data, story.revoking["seq"], 0
        )
        assert mirror.status == story.status

    asyncio.run(run())


def test_a_saved_status_comes_back_from_two_strings():
    status = FollowStatus("3mabc", CID.for_dag_cbor(b"\xa0"))
    saved = {"rev": status.rev, "data": status.data.encode()}
    again = FollowStatus(saved["rev"], CID.decode(saved["data"]))
    assert again == status
    # the text form is read into a CID as well
    assert FollowStatus(saved["rev"], saved["data"]).data == status.data  # type: ignore[arg-type]


async def test_without_a_floor_a_new_mirror_takes_an_old_state():
    """The gap: a mirror that holds nothing has nothing to compare with."""
    story = await _Story.told()
    mirror = RepoMirror(DID, resolver=_resolver)
    await mirror.load_checkpoint(story.old_repo)
    assert mirror.get_record(Grant.nsid, "grant") == {"$type": Grant.nsid, "text": "yes"}


async def test_a_new_mirror_given_the_floor_refuses_every_older_state():
    story = await _Story.told()
    mirror = RepoMirror(DID, resolver=_resolver, newer_than=story.status)

    # the old repo, as a fetch might be answered with it
    with pytest.raises(StaleCheckpoint, match=r"checkpoint at rev .* is not newer"):
        await mirror.load_checkpoint(story.old_repo)
    # the old #sync, as the spec sends it and carrying the whole old repo
    for whole in (False, True):
        with pytest.raises(StaleEvent, match=r"#sync at rev .* is not newer"):
            await mirror.apply_sync(story.old_sync(whole=whole))
    # the old commit: stale, and not a gap, which would be answered by a fetch
    with pytest.raises(StaleEvent, match=r"#commit at rev .* is not newer"):
        await mirror.apply_commit(story.granting)
    # nothing was adopted, and nothing was asked to be fetched
    assert mirror.commit is None and mirror.entries == {} and mirror.resync_target is None
    assert mirror.status is None

    # the very state the floor names is taken
    await mirror.load_checkpoint(story.server.repo.export_car())
    assert mirror.status is not None
    assert (mirror.status.rev, mirror.status.data) == (story.status.rev, story.status.data)
    assert mirror.get_record(Grant.nsid, "grant") is None


async def test_the_floor_takes_the_state_it_names_as_a_sync_and_anything_newer():
    story = await _Story.told()
    now = story.server.repo.export_car()
    mirror = RepoMirror(DID, resolver=_resolver, newer_than=story.status)
    await mirror.apply_sync(sync_frame_body(DID, 9, story.server.repo.rev, now, TIME))
    assert mirror.rev == story.status.rev

    # a producer that has moved on since is followed from where it is
    later = await story.server.put_record(Grant.nsid, "other", Grant(text="new"))
    assert later is not None
    fresh = RepoMirror(DID, resolver=_resolver, newer_than=story.status)
    await fresh.load_checkpoint(story.server.repo.export_car())
    assert fresh.rev == story.server.repo.rev > story.status.rev

    # and the commit that moved it applies to a mirror at the floor
    await mirror.apply_commit(commit_frame_body(DID, story.server.seq, later))
    assert mirror.rev == story.server.repo.rev


async def test_the_same_rev_over_another_tree_is_older_too():
    story = await _Story.told()
    other = CID.for_dag_cbor(b"\xa0")
    floor = FollowStatus(story.status.rev, other)
    mirror = RepoMirror(DID, resolver=_resolver, newer_than=floor)
    with pytest.raises(StaleCheckpoint):
        await mirror.load_checkpoint(story.server.repo.export_car())


# --- through the app ----------------------------------------------------------


class _Held(FrameSource):
    """Sends its frames, then stays open until it is closed."""

    def __init__(self, frames: list[bytes]) -> None:
        self.frames = frames
        self.sent = asyncio.Event()
        self.closed = asyncio.Event()

    async def open(self) -> None: ...

    async def close(self) -> None:
        self.closed.set()

    def advance(self, cursor: int) -> None: ...

    async def checkpoint(self, did: str) -> bytes | None:
        return None

    async def __aiter__(self):
        for frame in self.frames:
            yield frame
        self.sent.set()
        await self.closed.wait()


async def _app() -> tuple[PeerApp, list[str], list[str]]:
    server = await PeerServer.create(
        Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair())
    )
    app = PeerApp(server, resolver=_resolver)
    seen: list[str] = []
    refused: list[str] = []

    @app.on(Grant)
    async def granted(grant, envelope) -> None:
        seen.append(grant.text)

    @app.on_refusal("bad-event")
    async def bad(refusal) -> str:
        refused.append(type(refusal.error).__name__)
        return "ignore"

    return app, seen, refused


async def _settled(app: PeerApp, source: _Held) -> None:
    await asyncio.wait_for(source.sent.wait(), 5)
    for _ in range(50):  # let the handlers run
        await asyncio.sleep(0)


async def test_a_follow_begun_again_with_its_saved_status_refuses_the_old_repo():
    story = await _Story.told()
    old = encode_frame("#sync", story.old_sync(whole=True))
    now = encode_frame(
        "#sync",
        sync_frame_body(DID, 9, story.server.repo.rev, story.server.repo.export_car(), TIME),
    )

    # with nothing saved, the app takes the old repo and acts on the grant
    app, seen, refused = await _app()
    source = _Held([old])
    await app.follow(DID, source=source)
    await _settled(app, source)
    assert seen == ["yes"] and refused == []
    status = app.follow_status(DID)
    assert status is not None and status.rev == story.old_rev and status.records == 1
    await app.aclose()
    assert app.follow_status(DID) is None  # not followed any more

    # with the status it saved before stopping, the old repo is refused,
    # the handler is never called, and the state it was at is taken
    app, seen, refused = await _app()
    assert app.follow_status(DID) is None
    source = _Held([old, now])
    await app.follow(DID, source=source, newer_than=story.status)
    await _settled(app, source)
    assert seen == [] and refused == ["StaleEvent"]
    status = app.follow_status(DID)
    assert status is not None
    assert (status.rev, status.data, status.records) == (story.status.rev, story.status.data, 0)
    await app.aclose()
