"""Firehose consumer hardening, incident-derived.

Each test encodes a production lesson from the MarshalX atproto SDK's
history (patterns credited per test; see docs/COMPARISON-ATPROTO-SDK.md):
reconnect-with-fresh-cursor, error-frame triage, gap recovery, unknown-op
frames, and cache invalidation on #identity.
"""

import asyncio
from typing import Any

import pytest

from fastatp import Peer, PeerServer, build_did_document, crypto, dagcbor
from fastatp.exceptions import CommitGap, FirehoseErrorFrame, RepoError
from fastatp.peerapp import FrameSource, PeerApp, WebSocketFrameSource
from fastatp.repo.sync import RepoMirror, commit_frame_body, decode_frame, encode_frame

DID = "did:web:hardening.example"
NSID = "com.example.hardening.note"


def _note(i: int) -> dict[str, Any]:
    return {"$type": NSID, "n": i}


# --- frame decode triage ---------------------------------------------------------


def test_error_frames_are_typed():
    """op -1 raises FirehoseErrorFrame carrying the error name — the triage
    signal recovery routing needs (never conflate with malformed frames)."""
    frame = dagcbor.encode({"op": -1}) + dagcbor.encode(
        {"error": "ConsumerTooSlow", "message": "reconnect with cursor"}
    )
    with pytest.raises(FirehoseErrorFrame) as exc:
        decode_frame(frame)
    assert exc.value.error == "ConsumerTooSlow"


def test_unknown_op_frames_are_skippable_errors():
    """The event-stream spec reserves other ops; a future op=2 frame with a
    #commit-shaped t must be ignored, not applied as if op were 1."""
    frame = dagcbor.encode({"op": 2, "t": "#commit"}) + dagcbor.encode({"seq": 1})
    with pytest.raises(RepoError, match="unknown op"):
        decode_frame(frame)


async def test_commit_gap_is_typed():
    """since/prevData mismatches raise CommitGap (recovery), not bare
    RepoError (skip) — skipping a gap warn-loops forever."""

    async def run() -> None:
        key = crypto.generate_keypair("k256")
        doc = build_did_document(did=DID, signing_key=key.public_key())

        async def resolver(did):
            return doc if did == DID else None

        from fastatp.repo.repo import Repo

        repo = await Repo.create(DID, key)
        mirror = RepoMirror(DID, resolver=resolver)
        await mirror.apply_commit(
            commit_frame_body(DID, 1, await repo.put_record(NSID, "a", _note(0)))
        )
        await repo.put_record(NSID, "b", _note(1))  # the mirror never sees this one
        stale = await repo.put_record(NSID, "c", _note(2))
        with pytest.raises(CommitGap):
            await mirror.apply_commit(commit_frame_body(DID, 3, stale))

    await run()


async def test_a_mirror_that_holds_nothing_sees_a_gap_when_it_joins_late():
    """A commit that builds on records the mirror never saw is a CommitGap,
    which a follow closes by fetching the repo. It used to be a RepoError,
    so a follow that joined a producer with records dropped every commit."""
    key = crypto.generate_keypair("k256")
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    from fastatp.repo.repo import Repo

    repo = await Repo.create(DID, key)
    first = await repo.put_record(NSID, "a", _note(0))
    second = await repo.put_record(NSID, "b", _note(1))

    late = RepoMirror(DID, resolver=resolver)
    with pytest.raises(CommitGap):
        await late.apply_commit(commit_frame_body(DID, 2, second))
    assert late.commit is None and late.entries == {}

    # from the producer's first write a mirror needs nothing to start
    early = RepoMirror(DID, resolver=resolver)
    await early.apply_commit(commit_frame_body(DID, 1, first))
    await early.apply_commit(commit_frame_body(DID, 2, second))
    assert set(early.entries) == {f"{NSID}/a", f"{NSID}/b"}


# --- WebSocketFrameSource: cursor and reconnect ----------------------------------


def test_source_advance_updates_resume_cursor():
    """Reconnects must resume from the last applied seq, not the
    construction-time cursor (the stale-cursor replay bug; pattern from
    MarshalX/atproto@071a6fb — automated here instead of left to callers)."""
    src = WebSocketFrameSource("ws://example.invalid/xrpc/x", start_cursor=5)
    assert src._full_url().endswith("cursor=5")
    src.advance(42)
    assert src._full_url().endswith("cursor=42")
    live_tail = WebSocketFrameSource("ws://example.invalid/xrpc/x")
    assert live_tail._full_url() == "ws://example.invalid/xrpc/x"
    live_tail.advance(7)
    assert live_tail._full_url().endswith("cursor=7")


def test_source_defaults_encode_operational_lessons():
    """max_size covers the sync spec's frame ceiling (websockets' 1 MiB
    default drops legitimate commits — MarshalX/atproto@63537e4); an
    inactivity timeout exists (alive-but-silent servers are invisible to WS
    pings — MarshalX/atproto@8b89a24)."""
    src = WebSocketFrameSource("ws://example.invalid/xrpc/x")
    assert src.max_size >= 5 * 1024 * 1024
    assert src.recv_timeout is not None
    assert src.max_backoff <= 120  # capped, never unbounded


async def test_close_wins_over_reconnect_backoff():
    """close() must stop the reconnect loop even mid-backoff (the SDK needed
    two fixes for this exact bug class)."""

    async def run() -> None:
        src = WebSocketFrameSource("ws://127.0.0.1:9/xrpc/x")  # port 9: refused

        class _DeadWS:
            async def recv(self):
                raise ConnectionError("gone")

            async def close(self):
                pass

        src._ws = _DeadWS()
        frames = []

        async def consume():
            async for frame in src:
                frames.append(frame)

        task = asyncio.create_task(consume())
        await asyncio.sleep(0.05)  # let it enter the backoff/reconnect path
        await src.close()
        await asyncio.wait_for(task, 5)  # terminates promptly, no frames
        assert frames == []

    await run()


async def _closing_producer(codes: list[int]):
    """A firehose that sends one frame per connection and then closes it
    with the next code in ``codes``. Answers with its URL and a stop."""
    import websockets

    connections = 0

    async def serve(ws) -> None:
        nonlocal connections
        mine = connections
        connections += 1
        await ws.send(f"frame {mine}".encode())
        await ws.close(code=codes[mine])

    server = await websockets.serve(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return f"ws://127.0.0.1:{port}/", server


async def _frames_until_done(url: str) -> list[bytes]:
    src = WebSocketFrameSource(url, max_backoff=0.01)
    await src.open()
    frames: list[bytes] = []

    async def consume() -> None:
        async for frame in src:
            frames.append(frame)

    try:
        await asyncio.wait_for(consume(), 10)
    finally:
        await src.close()
    return frames


async def test_a_producer_going_away_is_reconnected_to():
    """1001 is a server shutting down or restarting: it comes back, and a
    follower should be there when it does. Only 1000 says the producer is
    done. The websockets library reports both as a clean close, and the
    Rust source already told them apart."""
    url, server = await _closing_producer([1001, 1001, 1000])
    try:
        assert await _frames_until_done(url) == [b"frame 0", b"frame 1", b"frame 2"]
    finally:
        server.close()


async def test_a_normal_close_ends_the_stream():
    url, server = await _closing_producer([1000, 1000])
    try:
        assert await _frames_until_done(url) == [b"frame 0"]
    finally:
        server.close()


async def test_a_close_with_no_code_is_reconnected_to():
    """A close frame that carries no code (the library reads it as 1005)
    is not a statement that the producer is done. A connection that ends
    with no close frame at all is an error to the library, and was always
    reconnected to."""
    from websockets import exceptions as ws_exc
    from websockets.frames import Close

    src = WebSocketFrameSource("ws://127.0.0.1:9/xrpc/x", max_backoff=0.01)
    waits = 0

    class _WS:
        def __init__(self, rcvd) -> None:
            self.rcvd = rcvd

        async def recv(self):
            raise ws_exc.ConnectionClosedOK(self.rcvd, None)

        async def close(self):
            pass

    async def reconnect() -> None:
        nonlocal waits
        waits += 1
        # the second connection is closed as done, which ends the stream
        src._ws = _WS(Close(1000, ""))

    src._ws = _WS(Close(1005, ""))
    src._connect = reconnect  # type: ignore[method-assign]
    frames = [frame async for frame in src]
    assert frames == [] and waits == 1


# --- recovery routing in the dispatcher ------------------------------------------


class _ScriptedSource(FrameSource):
    """In-process source: yields scripted frames, serves a checkpoint."""

    def __init__(self, frames: list[bytes], checkpoint_car: bytes | None) -> None:
        self.frames = frames
        self.checkpoint_car = checkpoint_car
        self.checkpoint_calls = 0
        self.advanced: list[int] = []

    async def open(self) -> None: ...

    async def close(self) -> None: ...

    def advance(self, cursor: int) -> None:
        self.advanced.append(cursor)

    async def checkpoint(self, did: str) -> bytes | None:
        self.checkpoint_calls += 1
        return self.checkpoint_car

    async def __aiter__(self):
        for frame in self.frames:
            yield frame


async def _pipeline(frames, checkpoint_car):
    """Run one follow over scripted frames; returns (app, mirror-ish state)."""
    key = crypto.generate_keypair("k256")
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    async def run():
        server = await PeerServer.create(
            Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair("k256"))
        )
        app = PeerApp(server, resolver=resolver)
        source = _ScriptedSource(frames, checkpoint_car)
        await app.follow(DID, source=source)
        await asyncio.sleep(0.3)  # let ingestion drain
        task, _ = app._followed[DID]
        await asyncio.wait_for(task, 5)
        return source

    return await run()


async def test_gap_triggers_checkpoint_recovery():
    """A missed commit routes to the checkpoint seam instead of the
    warn-and-drop-forever loop (our verification strength deserves a
    recovery path)."""
    from fastatp.repo.repo import Repo

    key = crypto.generate_keypair("k256")
    global DID  # keep the resolver simple: one DID for producer identity
    repo = await Repo.create(DID, key)
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    e1 = await repo.put_record(NSID, "a", _note(0))
    await repo.put_record(NSID, "b", _note(1))  # never emitted: the gap
    e3 = await repo.put_record(NSID, "c", _note(2))
    checkpoint = repo.export_car()
    frames = [
        encode_frame("#commit", commit_frame_body(DID, 1, e1)),
        encode_frame("#commit", commit_frame_body(DID, 3, e3)),  # gap!
    ]

    async def run():
        server = await PeerServer.create(
            Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair("k256"))
        )
        app = PeerApp(server, resolver=resolver)
        source = _ScriptedSource(frames, checkpoint)
        await app.follow(DID, source=source)
        task, _ = app._followed[DID]
        await asyncio.wait_for(task, 5)
        return source

    source = await run()
    assert source.checkpoint_calls == 1  # the gap fetched a checkpoint
    assert source.advanced  # and the cursor advanced past the applied frame


async def test_error_frame_triggers_checkpoint_recovery():
    """A protocol error frame (ConsumerTooSlow) recovers explicitly instead
    of being dropped as a bad frame."""
    from fastatp.repo.repo import Repo

    key = crypto.generate_keypair("k256")
    repo = await Repo.create(DID, key)
    await repo.put_record(NSID, "x", _note(0))
    checkpoint = repo.export_car()
    error_frame = dagcbor.encode({"op": -1}) + dagcbor.encode(
        {"error": "ConsumerTooSlow", "message": "evicted"}
    )
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    async def run():
        server = await PeerServer.create(
            Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair("k256"))
        )
        app = PeerApp(server, resolver=resolver)
        source = _ScriptedSource([error_frame], checkpoint)
        await app.follow(DID, source=source)
        task, _ = app._followed[DID]
        await asyncio.wait_for(task, 5)
        return source

    source = await run()
    assert source.checkpoint_calls == 1


# --- WebResolver.invalidate ------------------------------------------------------


async def test_web_resolver_invalidate():
    """#identity's purpose: drop the cached document so the next verification
    re-resolves instead of trusting a rotated-away key until TTL expiry
    (invalidation-API pattern from MarshalX/atproto's identity cache)."""

    async def run() -> None:
        import httpx

        from fastatp.did.resolver import WebResolver

        key = crypto.generate_keypair("k256")
        doc_json = build_did_document(
            did="did:web:inv.example", signing_key=key.public_key()
        ).to_json_dict()
        fetches = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal fetches
            fetches += 1
            return httpx.Response(200, json=doc_json, headers={"Cache-Control": "max-age=3600"})

        resolver = WebResolver(client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        await resolver("did:web:inv.example")
        await resolver("did:web:inv.example")  # cached
        assert fetches == 1
        resolver.invalidate("did:web:inv.example")
        await resolver("did:web:inv.example")  # refetches
        assert fetches == 2

    await run()


async def test_checkpoint_failure_does_not_kill_ingest():
    """A 503 from getRepo during recovery must degrade to out-of-sync, never
    terminate the follow."""
    from fastatp.repo.repo import Repo

    key = crypto.generate_keypair("k256")
    repo = await Repo.create(DID, key)
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    e1 = await repo.put_record(NSID, "a", _note(0))
    await repo.put_record(NSID, "b", _note(1))  # the gap
    e3 = await repo.put_record(NSID, "c", _note(2))
    e4 = await repo.put_record(NSID, "d", _note(3))

    class _FailingCheckpoint(_ScriptedSource):
        async def checkpoint(self, did: str) -> bytes | None:
            self.checkpoint_calls += 1
            raise ConnectionError("getRepo returned 503")

    frames = [
        encode_frame("#commit", commit_frame_body(DID, 1, e1)),
        encode_frame("#commit", commit_frame_body(DID, 3, e3)),  # gap -> recovery fails
        encode_frame("#commit", commit_frame_body(DID, 4, e4)),  # still consumed
    ]

    async def run():
        server = await PeerServer.create(
            Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair("k256"))
        )
        app = PeerApp(server, resolver=resolver)
        source = _FailingCheckpoint(frames, None)
        await app.follow(DID, source=source)
        task, _ = app._followed[DID]
        await asyncio.wait_for(task, 5)  # the loop ran to completion, not died
        return source

    source = await run()
    assert source.checkpoint_calls >= 2  # recovery retried on each gap signal


def test_rotation_key_excluded_even_in_legacy_encoding():
    """A rotation key exposed through a legacy 2019 verification method
    (different encoding, same key) must still be excluded from signing
    candidates."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from fastatp.crypto import encode_did_key
    from fastatp.did.document import DIDDocument, signing_key_candidates
    from fastatp.exceptions import DIDDocumentInvalid
    from fastatp.lex.types import base58btc_encode

    rotation = crypto.generate_keypair("k256")
    uncompressed = rotation.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    legacy_form = "z" + base58btc_encode(uncompressed)
    doc = DIDDocument.model_validate(
        {
            "id": "did:web:legacyrot.example",
            "verificationMethod": [
                {
                    "id": "did:web:legacyrot.example#atproto",
                    "type": "EcdsaSecp256k1VerificationKey2019",
                    "controller": "did:web:legacyrot.example",
                    "publicKeyMultibase": legacy_form,
                }
            ],
            "rotationKeys": [encode_did_key(rotation.public_key())],
        }
    )
    with pytest.raises(DIDDocumentInvalid, match="no usable signing key"):
        signing_key_candidates(doc)


async def test_a_reader_refused_and_then_let_in_hears_the_repo():
    """The server says no with an error and closes with 1008 (policy), as
    atproto's does. 1000 would say the producer is done, and the follow of a
    reader let in a moment later would already be over."""
    import socket

    import uvicorn
    import websockets

    from fastatp import TunnelIdentityResolver
    from fastatp.authz import MemoryWireGuardInterface, WireGuardReconciler, overlay_address
    from fastatp.authz.wireguard import generate_wireguard_keypair
    from fastatp.did.resolver import default_resolver
    from fastatp.repo.repo import Repo

    def a_peer() -> Peer:
        key = crypto.generate_keypair()
        return Peer(did=crypto.encode_did_key(key.public_key()), signing_key=key)

    wg_key = generate_wireguard_keypair()[1]
    server = await PeerServer.create(a_peer(), identity_resolver=TunnelIdentityResolver())
    pen = crypto.generate_keypair()
    private = await server.register(
        await Repo.create(crypto.encode_did_key(pen.public_key()), pen),
        public=False,
        pq_tunnel=False,
    )
    await private.put_record("com.example.note", "early", {"text": "hello"})

    async def through_the_tunnel(scope: Any, receive: Any, send: Any) -> None:
        await server.app({**scope, "client": (overlay_address(wg_key), 0)}, receive, send)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    uv = uvicorn.Server(uvicorn.Config(through_the_tunnel, log_level="error", lifespan="off"))
    serving = asyncio.create_task(uv.serve(sockets=[sock]))
    url = (
        f"ws://127.0.0.1:{sock.getsockname()[1]}"
        f"/xrpc/com.atproto.sync.subscribeRepos?did={private.did}"
    )
    reader = PeerApp(await PeerServer.create(a_peer()))
    try:
        while not uv.started:
            await asyncio.sleep(0.01)
        async with websockets.connect(url) as ws:
            with pytest.raises(FirehoseErrorFrame, match="RepoNotFound"):
                decode_frame(await ws.recv())
            with pytest.raises(websockets.ConnectionClosedError):
                await ws.recv()
            assert (ws.close_code, ws.close_reason) == (1008, "RepoNotFound")

        source = WebSocketFrameSource(url, max_backoff=0.05)
        await reader.follow(private.did, source=source)
        async with asyncio.timeout(10):
            while source._attempt < 3:  # refused each time, and each a longer wait
                await asyncio.sleep(0.01)
        reconciler = WireGuardReconciler(private, MemoryWireGuardInterface(), default_resolver)
        await reconciler.grant(reader.did, wg_public_key=wg_key)
        copy = reader.mirror(private.did)
        assert copy is not None
        async with asyncio.timeout(10):  # with nothing written since
            while copy.get_record("com.example.note", "early") is None:
                await asyncio.sleep(0.01)
        await private.put_record("com.example.note", "late", {"text": "you are in"})
        async with asyncio.timeout(10):
            while copy.get_record("com.example.note", "late") is None:
                await asyncio.sleep(0.01)
        health = reader.follow_health(private.did)
        assert health is not None and health.state == "connected"
    finally:
        await reader.aclose()
        uv.should_exit = True
        await serving
