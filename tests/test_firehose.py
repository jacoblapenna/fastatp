"""Firehose: live PeerServer over WebSocket, commit-order delivery,
verified consumption (RepoMirror), disconnect + cursor resume, and the
checkpoint fallback for cursors beyond the backfill window."""

import asyncio
import socket
from collections.abc import Awaitable
from typing import cast

import httpx
import pytest
import uvicorn
import websockets

from fastatp import Peer, PeerServer, RepoMirror, build_did_document, crypto
from fastatp.exceptions import DIDNotFound, RepoError
from fastatp.lex.types import Datetime
from fastatp.lexicon import Lexicon
from fastatp.repo.sync import decode_frame
from fastatp.server.peer_server import FIREHOSE_PATH, GET_REPO_PATH
from tests._ports import held, held_port

DID = "did:web:producer.example"


class Reading(Lexicon):
    nsid = "com.example.telemetry.firehoseReading"
    seq: int
    at: Datetime


def _reading(i):
    return Reading(seq=i, at="2026-07-02T12:00:00Z")


@pytest.fixture
async def server():
    key = crypto.generate_keypair("k256")
    peer = Peer(did=DID, signing_key=key)
    srv = await PeerServer.create(peer, backfill_window=8)
    port = held_port()
    config = uvicorn.Config(srv.app, log_level="error")
    uv_server = uvicorn.Server(config)
    task = asyncio.create_task(uv_server.serve(sockets=held(port)))
    while not uv_server.started:
        await asyncio.sleep(0.01)

    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    yield srv, f"ws://127.0.0.1:{port}{FIREHOSE_PATH}", f"http://127.0.0.1:{port}", resolver
    uv_server.should_exit = True
    await task


async def _recv_frame(ws, timeout=5.0):
    return decode_frame(await asyncio.wait_for(ws.recv(), timeout))


async def test_commit_order_delivery_and_verification(server):
    srv, ws_url, _http, resolver = server
    mirror = RepoMirror(DID, resolver=resolver)
    async with websockets.connect(ws_url) as ws:
        await asyncio.sleep(0.05)  # subscription registered before writes
        for i in range(3):
            await srv.put_record(Reading.nsid, f"r{i}", _reading(i))
        seen = []
        for _ in range(3):
            header, body = await _recv_frame(ws)
            assert header["t"] == "#commit"
            records = await mirror.apply_commit(body)
            seen.append((body["seq"], records[0]["record"]["seq"]))
    # seq 1 and 2 are the repo's #identity and #account announcements
    assert seen == [(3, 0), (4, 1), (5, 2)]
    assert mirror.rev == srv.repo.rev
    r2 = mirror.get_record(Reading.nsid, "r2")
    assert r2 is not None
    assert r2["seq"] == 2


async def test_disconnect_and_cursor_resume(server):
    srv, ws_url, _http, resolver = server
    mirror = RepoMirror(DID, resolver=resolver)

    async with websockets.connect(ws_url) as ws:
        await asyncio.sleep(0.05)
        await srv.put_record(Reading.nsid, "a", _reading(1))
        _, body = await _recv_frame(ws)
        await mirror.apply_commit(body)
    # consumer is now offline; producer keeps committing
    await srv.put_record(Reading.nsid, "b", _reading(2))
    await srv.put_record(Reading.nsid, "c", _reading(3))

    # reconnect with the kept cursor: replay only the two missed commits
    async with websockets.connect(f"{ws_url}?cursor={mirror.seq}") as ws:
        for expected_seq in (4, 5):
            header, body = await _recv_frame(ws)
            assert header["t"] == "#commit"
            assert body["seq"] == expected_seq
            await mirror.apply_commit(body)
    rec_c = mirror.get_record(Reading.nsid, "c")
    assert rec_c is not None
    assert rec_c["seq"] == 3
    assert mirror.rev == srv.repo.rev


async def test_outdated_cursor_falls_back_to_checkpoint(server):
    srv, ws_url, http, resolver = server
    # push far beyond the backfill window (8)
    for i in range(20):
        await srv.put_record(Reading.nsid, f"r{i}", _reading(i))
    # a consumer whose cursor predates the window
    mirror = RepoMirror(DID, resolver=resolver)
    async with websockets.connect(f"{ws_url}?cursor=1") as ws:
        header, body = await _recv_frame(ws)
        assert header["t"] == "#info" and body["name"] == "OutdatedCursor"
        header, body = await _recv_frame(ws)
        assert header["t"] == "#sync"
        await mirror.apply_sync(body)
        assert mirror.seq == 22  # 2 announcement frames + 20 commits
        # spec shape: the #sync carries the commit block only; the consumer
        # re-fetches the full state through getRepo
        assert mirror.resync_target is not None
        assert mirror.entries == {}
        async with httpx.AsyncClient() as client:
            response = await client.get(f"{http}{GET_REPO_PATH}", params={"did": DID})
        await mirror.load_checkpoint(response.content)
        assert mirror.resync_target is None
        assert len(mirror.entries) == 20
        # and the stream continues live from the checkpoint
        await srv.put_record(Reading.nsid, "after", _reading(99))
        header, body = await _recv_frame(ws)
        assert header["t"] == "#commit" and body["seq"] == 23
        await mirror.apply_commit(body)
    rec_after = mirror.get_record(Reading.nsid, "after")
    assert rec_after is not None
    assert rec_after["seq"] == 99
    assert len(mirror.entries) == 21
    assert mirror.rev == srv.repo.rev


async def test_future_cursor_rejected(server):
    _srv, ws_url, _http, _resolver = server
    async with websockets.connect(f"{ws_url}?cursor=999") as ws:
        with pytest.raises(RepoError, match="FutureCursor"):
            # the server only sends binary frames on this socket
            decode_frame(await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5))


async def test_get_repo_checkpoint_route(server):
    srv, _ws, http, _resolver = server
    await srv.put_record(Reading.nsid, "x", _reading(5))
    async with httpx.AsyncClient() as client:
        response = await client.get(f"{http}{GET_REPO_PATH}")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/vnd.ipld.car")
        assert response.headers["x-fastatp-rev"] == srv.repo.rev
        missing = await client.get(f"{http}{GET_REPO_PATH}?did=did:web:other.example")
        assert missing.status_code == 404

    from fastatp.repo.repo import Repo

    commit, entries, _ = Repo.read_car(response.content)
    assert commit.did == DID
    assert f"{Reading.nsid}/x" in entries


async def test_mirror_rejects_forged_commit(server):
    """A commit signed by the wrong key must not be accepted by consumers."""
    srv, _ws, _http, _resolver = server
    forger_key = crypto.generate_keypair("k256")
    forged_doc = build_did_document(did=DID, signing_key=forger_key.public_key())

    async def forged_resolver(did):  # resolves to the real producer's doc
        return forged_doc

    # a mirror resolving the honest document must reject events from a repo
    # signed with a different key
    honest_key_doc_resolver_mirror = RepoMirror(DID, resolver=forged_resolver)
    from fastatp.repo.sync import commit_frame_body

    event = await srv.put_record(Reading.nsid, "forge-test", _reading(1))
    body = commit_frame_body(DID, srv.seq, event)
    with pytest.raises(RepoError, match="signature"):
        await honest_key_doc_resolver_mirror.apply_commit(body)


async def test_a_source_reads_over_connections_it_is_handed():
    """Stream and checkpoint both ride sockets the builder opens: here to
    a loopback port, the address in the URL never looked up."""
    from fastatp.peerapp import WebSocketFrameSource

    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did=DID, signing_key=key))
    await srv.put_record(Reading.nsid, "first", _reading(0))
    serving = held_port()
    uv_server = uvicorn.Server(uvicorn.Config(srv.app, log_level="error"))
    task = asyncio.create_task(uv_server.serve(sockets=held(serving)))
    while not uv_server.started:
        await asyncio.sleep(0.01)
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    dialed: list[tuple[str, int]] = []

    async def connector(host: str, port: int) -> socket.socket:
        dialed.append((host, port))
        sock = socket.socket()
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", serving))
        return sock

    source = WebSocketFrameSource(f"ws://[fd5a::1]:2583{FIREHOSE_PATH}", connector=connector)
    try:
        car = await source.checkpoint(DID)
        assert car is not None
        mirror = RepoMirror(DID, resolver=resolver)
        await mirror.load_checkpoint(car)
        assert mirror.get_record(Reading.nsid, "first") is not None

        await source.open()
        await asyncio.sleep(0.05)  # subscription registered before the write
        await srv.put_record(Reading.nsid, "second", _reading(1))
        frames = aiter(source)
        while True:
            header, body = decode_frame(await asyncio.wait_for(anext(frames), 5.0))
            if header["t"] == "#commit":
                break
        await mirror.apply_commit(body)
        assert mirror.get_record(Reading.nsid, "second") is not None
        assert dialed == [("fd5a::1", 2583), ("fd5a::1", 2583)]
    finally:
        await source.close()
        uv_server.should_exit = True
        await task


async def test_what_a_mirror_verified_is_kept_and_taken_up_again(server):
    """Followed commit by commit, exported, and taken up by a new mirror and
    by a repo without the producer being asked again."""
    from fastatp.repo.car import decode_car
    from fastatp.repo.repo import Repo

    srv, ws_url, _http, resolver = server
    mirror = RepoMirror(DID, resolver=resolver)
    assert mirror.export_car() is None
    async with websockets.connect(ws_url + "?cursor=0") as ws:
        await asyncio.sleep(0.05)
        await srv.put_record(Reading.nsid, "a", _reading(0))
        await srv.put_record(Reading.nsid, "b", _reading(1))
        await srv.delete_record(Reading.nsid, "a")
        while mirror.rev != srv.repo.rev:
            header, body = await _recv_frame(ws)
            if header["t"] == "#commit":
                await mirror.apply_commit(body)

    kept = mirror.export_car()
    assert kept is not None
    roots, _blocks = decode_car(kept)
    assert roots == [srv.repo.commit_cid]

    again = RepoMirror(DID, resolver=resolver)
    await again.load_checkpoint(kept)
    assert again.entries == mirror.entries
    assert again.get_record(Reading.nsid, "b") == mirror.get_record(Reading.nsid, "b")

    held = Repo(DID, None)  # frozen: this host has no pen for it
    from fastatp.did.document import signing_key_candidates

    doc = await resolver(DID)
    await held.import_car(kept, verify_key=signing_key_candidates(doc)[0])
    assert held.get_record(Reading.nsid, "b") is not None
    assert held.get_record(Reading.nsid, "a") is None


async def test_a_follower_cuts_the_proofs_its_producer_would(server):
    srv, ws_url, _http, resolver = server
    mirror = RepoMirror(DID, resolver=resolver)
    with pytest.raises(RepoError):
        mirror.prove_absent(Reading.nsid, "a")
    with pytest.raises(RepoError):
        mirror.prove_newest(Reading.nsid, 1)
    async with websockets.connect(ws_url + "?cursor=0") as ws:
        await asyncio.sleep(0.05)
        for i, rkey in enumerate(("a", "b", "c")):
            await srv.put_record(Reading.nsid, rkey, _reading(i))
        await srv.delete_record(Reading.nsid, "b")
        while mirror.rev != srv.repo.rev:
            header, body = await _recv_frame(ws)
            if header["t"] == "#commit":
                await mirror.apply_commit(body)

    for rkey in ("a", "c"):
        assert mirror.prove(Reading.nsid, rkey) == srv.repo.prove(Reading.nsid, rkey)
    assert mirror.prove_absent(Reading.nsid, "b") == srv.repo.prove_absent(Reading.nsid, "b")
    for limit in (1, 9):
        newest = mirror.prove_newest(Reading.nsid, limit)
        assert newest == srv.repo.prove_newest(Reading.nsid, limit)
    with pytest.raises(RepoError):
        mirror.prove(Reading.nsid, "b")
    with pytest.raises(RepoError):
        mirror.prove_absent(Reading.nsid, "a")


async def test_a_source_says_when_it_lost_the_producer_and_why():
    from fastatp.peerapp import PeerApp, SourceHealth, WebSocketFrameSource

    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did=DID, signing_key=key))
    serving = held_port()
    uv_server = uvicorn.Server(uvicorn.Config(srv.app, log_level="error"))
    task = asyncio.create_task(uv_server.serve(sockets=held(serving)))
    while not uv_server.started:
        await asyncio.sleep(0.01)
    refuse = False
    opened = 0

    async def connector(host: str, port: int) -> socket.socket:
        nonlocal opened
        if refuse:
            raise ConnectionRefusedError("refused by the test")
        opened += 1
        sock = socket.socket()
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", serving))
        return sock

    url = f"ws://[fd5a::1]:2583{FIREHOSE_PATH}"
    # a producer that writes nothing for this long is taken for lost
    source = WebSocketFrameSource(url, connector=connector, recv_timeout=0.3, max_backoff=0.1)
    try:
        assert source.health == SourceHealth("idle")
        await source.open()
        assert source.health.state == "connected"

        # a producer that is quiet but still there is checked on and never
        # reads as lost: each check is a new connection, and nothing more
        quiet = WebSocketFrameSource(url, connector=connector, recv_timeout=0.3, max_backoff=0.1)
        await quiet.open()
        first = quiet.health.since
        before = opened
        seen: list[SourceHealth] = []

        async def look() -> None:
            while True:
                seen.append(quiet.health)
                await asyncio.sleep(0.005)

        looking = asyncio.create_task(look())
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(anext(aiter(quiet)), 2.5)
        looking.cancel()
        assert [h for h in seen if h.state == "lost"] == []
        assert quiet.health.state == "connected"
        assert first is not None and quiet.health.since is not None
        assert quiet.health.since > first, "the quiet link was never checked"
        assert opened - before >= 2, f"checked {opened - before} times, not again and again"
        await quiet.close()

        # the producer goes quiet, and then every try is refused: the
        # source keeps trying, and says so
        refuse = True
        frames = aiter(source)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(anext(frames), 2.5)
        health = source.health
        assert health.state == "lost" and health.attempts >= 2, health
        assert health.reason is not None and "refused by the test" in health.reason
        await source.close()
        assert source.health.state == "closed"

        # a connection that never opens fails at the time limit
        async def stuck(host: str, port: int) -> socket.socket:
            await asyncio.Event().wait()
            raise AssertionError("never")

        slow = WebSocketFrameSource(url, connector=stuck, connect_timeout=0.2)
        with pytest.raises(TimeoutError):
            await slow.open()
        assert slow.health.state == "lost" and slow.health.attempts == 1
        assert slow.health.reason == "not open in 0.2s"

        # a PeerApp hands on what its follow's source says
        refuse = False
        own = crypto.generate_keypair("k256")
        app = PeerApp(
            await PeerServer.create(
                Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)
            )
        )
        try:
            assert app.follow_health(DID) is None
            await app.follow(DID, source=WebSocketFrameSource(url, connector=connector))
            health = app.follow_health(DID)
            assert health is not None and health.state == "connected"
        finally:
            await app.aclose()
    finally:
        await source.close()
        uv_server.should_exit = True
        await task


async def test_a_driver_waits_for_a_change_of_health_with_no_timer():
    from fastatp.peerapp import FrameSource, PeerApp, SourceHealth, WebSocketFrameSource

    url = f"ws://[fd5a::1]:2583{FIREHOSE_PATH}"

    async def refused(host: str, port: int) -> socket.socket:
        raise ConnectionRefusedError("refused by the test")

    # a wait is woken by the change, and answers with what it is now
    source = WebSocketFrameSource(url, connector=refused)
    seen = source.health
    waiting = asyncio.create_task(source.health_changed_from(seen))
    await asyncio.sleep(0.05)
    assert not waiting.done()  # nothing changed, so it is still waiting
    with pytest.raises(ConnectionRefusedError):
        await source.open()
    now = await asyncio.wait_for(waiting, 2)
    assert now.state == "lost" and now.attempts == 1
    # a change made before the wait began is not missed
    assert (await asyncio.wait_for(source.health_changed_from(SourceHealth("idle")), 2)) == now
    # and closing is a change too
    waiting = asyncio.create_task(source.health_changed_from(now))
    await source.close()
    assert (await asyncio.wait_for(waiting, 2)).state == "closed"

    # a source that keeps no health has none to wait on
    class Silent(FrameSource):
        async def __aiter__(self):  # type: ignore[override]
            await asyncio.Event().wait()
            yield b""

    assert await Silent().health_changed_from(SourceHealth("idle")) is None

    # a PeerApp's follow: none to wait on when not followed, and a wait on
    # one that ends is woken with "closed"
    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did=DID, signing_key=key))
    serving = held_port()
    uv_server = uvicorn.Server(uvicorn.Config(srv.app, log_level="error"))
    task = asyncio.create_task(uv_server.serve(sockets=held(serving)))
    while not uv_server.started:
        await asyncio.sleep(0.01)

    async def connector(host: str, port: int) -> socket.socket:
        sock = socket.socket()
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", serving))
        return sock

    own = crypto.generate_keypair("k256")
    app = PeerApp(
        await PeerServer.create(Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own))
    )
    try:
        assert await app.follow_health_changed(DID, SourceHealth("idle")) is None
        for end in ("unfollow", "aclose"):
            if end == "aclose":
                app = PeerApp(
                    await PeerServer.create(
                        Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)
                    )
                )
            await app.follow(DID, source=WebSocketFrameSource(url, connector=connector))
            seen = app.follow_health(DID)
            assert seen is not None and seen.state == "connected"
            waiting = asyncio.create_task(app.follow_health_changed(DID, seen))
            await asyncio.sleep(0.05)
            assert not waiting.done()
            await (app.unfollow(DID) if end == "unfollow" else app.aclose())
            woken = await asyncio.wait_for(waiting, 2)
            assert woken is not None and woken.state == "closed", end
            assert app.follow_health(DID) is None
    finally:
        await app.aclose()
        uv_server.should_exit = True
        await task


async def test_a_follow_that_ends_wakes_its_wait_whatever_its_source_does():
    from fastatp.peerapp import FrameSource, PeerApp, SourceHealth

    class Mute(FrameSource):
        """A builder's source that keeps health, sends nothing until told
        to end (failing, or ending the stream), and wakes no one, not even
        on close."""

        def __init__(self, fails: bool) -> None:
            self.fails = fails
            self.end = asyncio.Event()

        async def open(self) -> None:
            pass

        async def __aiter__(self):  # type: ignore[override]
            await self.end.wait()
            if self.fails:
                raise RuntimeError("a fault the follow cannot get past")
            return
            yield b""  # pragma: no cover - makes this an async generator

        async def close(self) -> None:
            pass

        @property
        def health(self) -> SourceHealth:
            return SourceHealth("connected")

        async def health_changed_from(self, seen: SourceHealth) -> SourceHealth:
            await asyncio.Event().wait()  # never woken
            raise AssertionError("never")

    own = crypto.generate_keypair("k256")

    async def app() -> PeerApp:
        return PeerApp(
            await PeerServer.create(
                Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)
            )
        )

    for end in ("unfollow", "aclose", "a fault", "the stream ending"):
        peer = await app()
        source = Mute(fails=end == "a fault")
        try:
            await peer.follow(DID, source=source)
            seen = peer.follow_health(DID)
            assert seen == SourceHealth("connected")
            waiting = asyncio.create_task(peer.follow_health_changed(DID, seen))
            await asyncio.sleep(0.05)
            assert not waiting.done()
            if end == "unfollow":
                await peer.unfollow(DID)
            elif end == "aclose":
                await peer.aclose()
            else:
                source.end.set()
            woken = await asyncio.wait_for(waiting, 2)
            assert woken == SourceHealth("closed"), end
            assert peer.follow_health(DID) is None
        finally:
            await peer.aclose()


async def test_a_follow_starts_from_a_copy_it_saved():
    from fastatp.peerapp import PeerApp, WebSocketFrameSource
    from fastatp.repo.sync import FollowStatus

    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did=DID, signing_key=key))
    serving = held_port()
    uv_server = uvicorn.Server(uvicorn.Config(srv.app, log_level="error"))
    task = asyncio.create_task(uv_server.serve(sockets=held(serving)))
    while not uv_server.started:
        await asyncio.sleep(0.01)
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    # the producer can be put out of reach
    refuse = False

    async def connector(host: str, port: int) -> socket.socket:
        if refuse:
            raise ConnectionRefusedError("out of reach")
        sock = socket.socket()
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", serving))
        return sock

    url = f"ws://[fd5a::1]:2583{FIREHOSE_PATH}"

    def source() -> WebSocketFrameSource:
        return WebSocketFrameSource(url, connector=connector, max_backoff=0.1)

    async def app() -> PeerApp:
        own = crypto.generate_keypair("k256")
        return PeerApp(
            await PeerServer.create(
                Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)
            ),
            resolver=resolver,
        )

    async def until(what, check, timeout=10.0):
        async with asyncio.timeout(timeout):
            while not check():
                await asyncio.sleep(0.01)

    apps: list[PeerApp] = []
    try:
        # a first run follows, hears a note, and saves what it verified
        # and where it is
        first = await app()
        apps.append(first)
        await first.follow(DID, source=source())
        await srv.put_record(Reading.nsid, "first", _reading(0))
        await until("the first follow holds the repo", lambda: first.follow_status(DID))
        at = first.follow_status(DID)
        view = first.mirror(DID)
        assert at is not None and view is not None
        car = view.export_car()
        assert car is not None
        await first.aclose()

        # the next run holds the copy from the start, with the producer out
        # of reach, and says the link is down
        refuse = True
        second = await app()
        apps.append(second)
        heard: asyncio.Queue[str] = asyncio.Queue()

        @second.on(Reading)
        async def on_reading(record, envelope):
            await heard.put(envelope.rkey)

        with pytest.raises(ValueError):
            await second.follow(DID, source=source(), saved_copy=car)
        await second.follow(DID, source=source(), saved_copy=car, newer_than=at)
        copy = second.mirror(DID)
        assert copy is not None and copy.get_record(Reading.nsid, "first") is not None
        status = second.follow_status(DID)
        assert status is not None and status.rev == at.rev
        health = second.follow_health(DID)
        assert health is not None and health.state == "lost"

        # the producer comes back and writes: only what is new is handed on
        refuse = False
        await srv.put_record(Reading.nsid, "second", _reading(1))
        assert await asyncio.wait_for(heard.get(), 10) == "second"
        await asyncio.sleep(0.2)
        assert heard.empty(), "a record in the copy was handed on again"
        now = second.follow_status(DID)
        assert now is not None and now.rev > at.rev and now.records == 2
        await second.aclose()

        # a copy that does not verify is refused, and so is one that is
        # not the state it was given with; neither is followed
        third = await app()
        apps.append(third)
        broken = bytearray(car)
        broken[-3] ^= 0xFF
        with pytest.raises(RepoError):
            await third.follow(DID, source=source(), saved_copy=bytes(broken), newer_than=at)
        elsewhere = FollowStatus("2222222222222", at.data)
        with pytest.raises(RepoError, match="not at 2222222222222"):
            await third.follow(DID, source=source(), saved_copy=car, newer_than=elsewhere)
        assert third.follow_status(DID) is None and third.mirror(DID) is None

        # a copy that cannot be checked yet, the producer's document out of
        # reach, is not refused as a bad copy: it may verify later
        own = crypto.generate_keypair("k256")
        blind = PeerApp(
            await PeerServer.create(
                Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)
            ),
            resolver=lambda did: asyncio.sleep(0, None),
        )
        apps.append(blind)
        with pytest.raises(DIDNotFound):
            await blind.follow(DID, source=source(), saved_copy=car, newer_than=at)
        assert blind.mirror(DID) is None
    finally:
        for each in apps:
            await each.aclose()
        uv_server.should_exit = True
        await task


async def test_a_new_follow_reads_what_a_quiet_repo_already_holds():
    """A repo written once and then left quiet: a follow begun after the
    write still hands the record over, and holds it, without waiting for
    the producer to write again. A follow from a cursor fetches nothing
    first, and replays the stream instead."""
    from fastatp.peerapp import PeerApp, WebSocketFrameSource

    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did=DID, signing_key=key))
    serving = held_port()
    uv_server = uvicorn.Server(uvicorn.Config(srv.app, log_level="error"))
    task = asyncio.create_task(uv_server.serve(sockets=held(serving)))
    while not uv_server.started:
        await asyncio.sleep(0.01)
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    async def connector(host: str, port: int) -> socket.socket:
        sock = socket.socket()
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", serving))
        return sock

    url = f"ws://[fd5a::1]:2583{FIREHOSE_PATH}"
    own = crypto.generate_keypair("k256")
    peer = PeerApp(
        await PeerServer.create(Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)),
        resolver=resolver,
    )
    try:
        await srv.put_record(Reading.nsid, "early", _reading(0))
        heard: asyncio.Queue[str] = asyncio.Queue()

        @peer.on(Reading)
        async def on_reading(record, envelope):
            await heard.put(envelope.rkey)

        source = WebSocketFrameSource(url, connector=connector)
        assert source.starts_live
        await peer.follow(DID, source=source)
        assert await asyncio.wait_for(heard.get(), 5) == "early"
        view = peer.mirror(DID)
        assert view is not None
        assert view.get_record(Reading.nsid, "early") is not None

        # a write after the fetch arrives on the stream as before, and the
        # follow learns where the stream is
        await srv.put_record(Reading.nsid, "later", _reading(1))
        assert await asyncio.wait_for(heard.get(), 5) == "later"
        status = peer.follow_status(DID)
        assert status is not None and status.seq is not None
        assert heard.empty()

        # a source that resumes from a cursor does not start live
        assert not WebSocketFrameSource(url, 0, connector=connector).starts_live
    finally:
        await peer.aclose()
        uv_server.should_exit = True
        await task


async def test_writes_during_the_first_fetch_are_neither_missed_nor_refused():
    """The subscription opens before the repo is fetched. A write just
    before the fetch is in the copy and on the stream: its event only tells
    the follow where the stream is. A write just after is on the stream
    alone, and applies on top of the copy. Each record reaches the handler
    once, and nothing is refused."""
    from fastatp.peerapp import PeerApp, WebSocketFrameSource

    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did=DID, signing_key=key))
    serving = held_port()
    uv_server = uvicorn.Server(uvicorn.Config(srv.app, log_level="error"))
    task = asyncio.create_task(uv_server.serve(sockets=held(serving)))
    while not uv_server.started:
        await asyncio.sleep(0.01)
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    async def connector(host: str, port: int) -> socket.socket:
        sock = socket.socket()
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", serving))
        return sock

    class Busy(WebSocketFrameSource):
        async def checkpoint(self, did: str) -> bytes | None:
            await srv.put_record(Reading.nsid, "before", _reading(1))
            car = await super().checkpoint(did)
            await srv.put_record(Reading.nsid, "after", _reading(2))
            return car

    own = crypto.generate_keypair("k256")
    peer = PeerApp(
        await PeerServer.create(Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)),
        resolver=resolver,
    )
    refused: list[object] = []
    for kind in ("bad-event", "commit-gap", "recovery-failed"):
        peer.on_refusal(kind)(lambda refusal: refused.append(refusal) or "ignore")
    try:
        await srv.put_record(Reading.nsid, "early", _reading(0))
        heard: asyncio.Queue[str] = asyncio.Queue()

        @peer.on(Reading)
        async def on_reading(record, envelope):
            await heard.put(envelope.rkey)

        url = f"ws://[fd5a::1]:2583{FIREHOSE_PATH}"
        await peer.follow(DID, source=Busy(url, connector=connector))
        got = [await asyncio.wait_for(heard.get(), 5) for _ in range(3)]
        assert sorted(got) == ["after", "before", "early"]
        await asyncio.sleep(0.2)
        assert heard.empty()
        assert refused == []
        view = peer.mirror(DID)
        assert view is not None
        assert {
            rkey for rkey in ("early", "before", "after") if view.get_record(Reading.nsid, rkey)
        } == {
            "early",
            "before",
            "after",
        }
        status = peer.follow_status(DID)
        assert status is not None and status.seq is not None

        # a cursor written into the url is a cursor too
        assert not WebSocketFrameSource(f"{url}?cursor=5", connector=connector).starts_live
    finally:
        await peer.aclose()
        uv_server.should_exit = True
        await task


async def test_a_driver_waits_for_a_followed_copy_to_change_with_no_timer():
    from fastatp.peerapp import FrameSource, PeerApp, WebSocketFrameSource

    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did=DID, signing_key=key))
    serving = held_port()
    uv_server = uvicorn.Server(uvicorn.Config(srv.app, log_level="error"))
    task = asyncio.create_task(uv_server.serve(sockets=held(serving)))
    while not uv_server.started:
        await asyncio.sleep(0.01)
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    async def connector(host: str, port: int) -> socket.socket:
        sock = socket.socket()
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", serving))
        return sock

    own = crypto.generate_keypair("k256")

    async def app() -> PeerApp:
        return PeerApp(
            await PeerServer.create(
                Peer(did=crypto.encode_did_key(own.public_key()), signing_key=own)
            ),
            resolver=resolver,
        )

    url = f"ws://[fd5a::1]:2583{FIREHOSE_PATH}"
    peer = await app()
    try:
        assert await peer.follow_changed(DID, None) is None
        heard: asyncio.Queue[str] = asyncio.Queue()

        @peer.on(Reading)
        async def on_reading(record, envelope):
            await heard.put(envelope.rkey)

        await peer.follow(DID, source=WebSocketFrameSource(url, connector=connector))

        # a follow that held nothing fetches the repo first, empty as it is,
        # and a wait on it wakes with that
        fetched = await asyncio.wait_for(peer.follow_changed(DID, None), 5)
        assert fetched is not None

        # a record written wakes a wait on it
        waiting = asyncio.create_task(peer.follow_changed(DID, fetched))
        await asyncio.sleep(0.05)
        assert not waiting.done()
        await srv.put_record(Reading.nsid, "kept", _reading(0))
        written = await asyncio.wait_for(waiting, 5)
        assert written is not None
        assert await asyncio.wait_for(heard.get(), 5) == "kept"
        view = peer.mirror(DID)
        assert view is not None
        assert f"{Reading.nsid}/kept" in dict(view.entries)

        # a wait nothing changes for is still waiting
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(peer.follow_changed(DID, written), 0.1)

        # a record deleted wakes it too, though no handler hears of it, and
        # shows as absent from the copy
        waiting = asyncio.create_task(peer.follow_changed(DID, written))
        await asyncio.sleep(0.05)
        assert not waiting.done()
        await srv.delete_record(Reading.nsid, "kept")
        deleted = await asyncio.wait_for(waiting, 5)
        assert deleted is not None and deleted > written
        assert f"{Reading.nsid}/kept" not in dict(view.entries)
        assert heard.empty()

        # a change made before the wait began is not missed
        assert await asyncio.wait_for(peer.follow_changed(DID, written), 1) == deleted
    finally:
        await peer.aclose()
        uv_server.should_exit = True
        await task

    class Mute(FrameSource):
        """Sends nothing until told to end, failing or ending the stream."""

        def __init__(self, fails: bool) -> None:
            self.fails = fails
            self.end = asyncio.Event()

        async def open(self) -> None:
            pass

        async def __aiter__(self):  # type: ignore[override]
            await self.end.wait()
            if self.fails:
                raise RuntimeError("a fault the follow cannot get past")
            return
            yield b""  # pragma: no cover - makes this an async generator

        async def close(self) -> None:
            pass

    # a wait on a follow that ends is woken with None, however it ends
    for end in ("unfollow", "aclose", "a fault", "the stream ending"):
        peer = await app()
        source = Mute(fails=end == "a fault")
        try:
            await peer.follow(DID, source=source)
            # holding nothing yet, it waits, whatever rev was seen before
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(peer.follow_changed(DID, "3jzfcijpj2z2a"), 0.05)
            waiting = asyncio.create_task(peer.follow_changed(DID, None))
            await asyncio.sleep(0.05)
            assert not waiting.done()
            if end == "unfollow":
                await peer.unfollow(DID)
            elif end == "aclose":
                await peer.aclose()
            else:
                source.end.set()
            assert await asyncio.wait_for(waiting, 2) is None, end
        finally:
            await peer.aclose()


def test_a_source_out_of_reach_for_days_keeps_its_backoff():
    from fastatp.peerapp import _backoff

    assert 1.0 <= _backoff(0, 64.0) <= 1.5
    assert 64.0 <= _backoff(10, 64.0) <= 64.5
    # past a thousand failed tries in a row, the doubling no longer
    # overflows a float
    assert 64.0 <= _backoff(5000, 64.0) <= 64.5
    assert 0.1 <= _backoff(5000, 0.1) <= 0.6
