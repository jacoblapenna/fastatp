"""PeerApp: dispatch, emit, call, admit/evict, decoupled execution.

Two PeerApps with real DIDs served over localhost HTTP, real signed records,
and an in-process firehose transport GATED by the reconciler-managed WireGuard
interface (so admit/evict genuinely toggles delivery — the same SimTunnel-style
gate the v0.4 integration test uses, minus real kernel WG).
"""

import asyncio
import base64
import socket
from collections.abc import Awaitable, Callable

import pytest
import uvicorn
from websockets.exceptions import InvalidURI

from fastatp import (
    DIDServer,
    Envelope,
    Peer,
    PeerApp,
    PeerServer,
    WebResolver,
    build_did_document,
    crypto,
)
from fastatp.authz import MemoryWireGuardInterface, WireGuardReconciler, build_wireguard_service
from fastatp.exceptions import RepoError
from fastatp.lex.types import Datetime, Tid
from fastatp.lexicon import Lexicon
from fastatp.peerapp import FrameSource, WebSocketFrameSource
from fastatp.repo.repo import CommitEvent
from fastatp.repo.sync import commit_frame_body, encode_frame, sync_frame_body
from fastatp.tid import generate_tid

# --- developer-defined lexicons (their namespace, not ours) -------------------


class QuoteRequest(Lexicon):
    nsid = "com.example.fx.quoteRequest"
    context_id: Tid
    pair: str


class Quote(Lexicon):
    nsid = "com.example.fx.quote"
    context_id: Tid
    price: str


class Noise(Lexicon):
    nsid = "com.example.fx.noise"
    context_id: Tid
    at: Datetime


def _wg_key(seed: int) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode()


# --- an in-process frame source gated by the producer's WG interface ----------


class GatedInProcessSource(FrameSource):
    """Delivers a producer PeerServer's firehose to a follower IFF the
    follower's WG pubkey is present on the producer's interface — the same
    'absence = unreachable' gate the reconciler manages, in-process.

    On open (when admitted) it sends a #sync checkpoint of the producer's
    current state first, then live #commit frames — exactly the real
    "subscribe pulls a checkpoint, then follows" flow, so the follower's
    inductive verification never diverges from prior (genesis/capability)
    commits it wasn't present for.
    """

    def __init__(self, producer: PeerServer, interface, follower_pubkey: str) -> None:
        self._producer = producer
        self._interface = interface
        self._follower_pubkey = follower_pubkey
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._seq = 0
        self._original_emit: Callable[[CommitEvent], Awaitable[CommitEvent]] | None = None

    def _admitted(self) -> bool:
        return self._follower_pubkey in self._interface.peers()

    async def open(self) -> None:
        if self._admitted():
            repo = self._producer.repo
            body = sync_frame_body(
                repo.did,
                self._producer.seq,
                repo.rev,
                repo.export_car(),
                "2026-07-02T12:00:00Z",
            )
            self._queue.put_nowait(encode_frame("#sync", body))
        original = self._producer._emit

        async def hook(event: CommitEvent) -> CommitEvent:
            result = await original(event)
            if self._admitted():
                self._seq += 1
                frame = encode_frame(
                    "#commit", commit_frame_body(self._producer.repo.did, self._seq, event)
                )
                self._queue.put_nowait(frame)
            return result

        # deliberately swap the producer's emit hook to observe live commits
        self._producer._emit = hook  # type: ignore[method-assign]
        self._original_emit = original

    async def __aiter__(self):
        while True:
            yield await self._queue.get()

    async def close(self) -> None:
        if self._original_emit is not None:
            self._producer._emit = self._original_emit  # type: ignore[method-assign, assignment]


# --- environment --------------------------------------------------------------


def _bind() -> tuple[socket.socket, int]:
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    return sock, sock.getsockname()[1]


async def _serve_did(doc, port: int, sock: socket.socket):
    async def resolver(slug: str):
        return doc if slug == "" else None

    server = DIDServer(domain=f"localhost:{port}", resolver=resolver)
    uv = uvicorn.Server(uvicorn.Config(server.app, log_level="error"))
    task = asyncio.create_task(uv.serve(sockets=[sock]))  # keep the bound socket: no rebind race
    while not uv.started:
        await asyncio.sleep(0.01)
    return uv, task


class _Peer:
    did: str
    wg: str
    server: PeerServer
    iface: MemoryWireGuardInterface
    recon: WireGuardReconciler
    app: PeerApp


@pytest.fixture
async def two_apps():
    """Agent app + tool app, each its own DID/repo/PeerServer/reconciler, with
    a shared HTTP resolver and mutual in-process gated transports."""
    sock_a, port_a = _bind()
    sock_b, port_b = _bind()
    did_a = f"did:web:localhost%3A{port_a}"
    did_b = f"did:web:localhost%3A{port_b}"
    sk_a = crypto.generate_keypair("k256")
    sk_b = crypto.generate_keypair("p256")
    wg_a, wg_b = _wg_key(1), _wg_key(2)

    doc_a = build_did_document(
        did=did_a,
        signing_key=sk_a.public_key(),
        extra_services=[build_wireguard_service(wg_a)],
    )
    doc_b = build_did_document(
        did=did_b,
        signing_key=sk_b.public_key(),
        extra_services=[build_wireguard_service(wg_b)],
    )

    uv_a, t_a = await _serve_did(doc_a, port_a, sock_a)
    uv_b, t_b = await _serve_did(doc_b, port_b, sock_b)
    resolver = WebResolver()

    agent = _Peer()
    agent.did, agent.wg = did_a, wg_a
    agent.server = await PeerServer.create(Peer(did=did_a, signing_key=sk_a))
    agent.iface = MemoryWireGuardInterface()
    agent.recon = WireGuardReconciler(agent.server, agent.iface, resolver)
    agent.app = PeerApp(agent.server, agent.recon, resolver=resolver)

    tool = _Peer()
    tool.did, tool.wg = did_b, wg_b
    tool.server = await PeerServer.create(Peer(did=did_b, signing_key=sk_b))
    tool.iface = MemoryWireGuardInterface()
    tool.recon = WireGuardReconciler(tool.server, tool.iface, resolver)
    tool.app = PeerApp(tool.server, tool.recon, resolver=resolver)

    yield agent, tool

    await agent.app.aclose()
    await tool.app.aclose()
    await resolver.aclose()
    for uv, task in ((uv_a, t_a), (uv_b, t_b)):
        uv.should_exit = True
        await task


def _src(producer_peer, follower_peer) -> GatedInProcessSource:
    return GatedInProcessSource(producer_peer.server, producer_peer.iface, follower_peer.wg)


async def _until(there: Callable[[], object]) -> None:
    """Wait for what a follow brings. Looking a ``localhost`` DID up takes
    Windows a while: it tries the IPv6 address first and gives up slowly."""
    async with asyncio.timeout(10):
        while not there():
            await asyncio.sleep(0.01)


async def _solo_app(**settings) -> PeerApp:
    """A standalone app with no reconciler, for error-branch unit tests."""
    peer = Peer(did="did:web:solo.example", signing_key=crypto.generate_keypair("k256"))
    return PeerApp(await PeerServer.create(peer), **settings)


# --- tests --------------------------------------------------------------------


async def test_dispatch_by_type_and_unknown_ignored(two_apps):
    agent, tool = two_apps
    seen = []

    @tool.app.on(QuoteRequest)
    async def handle(req: QuoteRequest, ctx: Envelope) -> None:
        seen.append((req.pair, ctx.issuer_did, ctx.context_id))

    await agent.app.admit(tool.did)  # tool may reach the agent's firehose (to follow it)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.02)

    cid = generate_tid()
    await agent.app.emit(QuoteRequest.nsid, "r1", QuoteRequest(context_id=cid, pair="EURUSD"))
    # an unregistered $type on the same firehose must be ignored, not error
    await agent.app.emit(
        Noise.nsid, "n1", Noise(context_id=generate_tid(), at="2026-07-02T12:00:00Z")
    )
    await _until(lambda: seen)
    await asyncio.sleep(0.1)

    assert seen == [("EURUSD", agent.did, cid)]


async def test_a_followed_record_says_which_commit_it_was_seen_in(two_apps):
    """``Envelope.rev`` is the commit held when the record arrived: the head
    for one caught up on, and its own commit for one heard live."""
    agent, tool = two_apps
    heard: asyncio.Queue[tuple[str, str]] = asyncio.Queue()

    @tool.app.on(QuoteRequest)
    async def handle(req: QuoteRequest, ctx: Envelope) -> None:
        heard.put_nowait((ctx.rkey, ctx.rev))

    async def ask(rkey: str) -> str:
        request = QuoteRequest(context_id=generate_tid(), pair=rkey)
        await agent.app.emit(QuoteRequest.nsid, rkey, request)
        return agent.server.repo.rev

    await agent.app.admit(tool.did)
    written = await ask("early")
    head = await ask("second")
    assert written < head
    await tool.app.follow(agent.did, source=_src(agent, tool))
    async with asyncio.timeout(5):
        caught_up = {await heard.get(), await heard.get()}
        assert caught_up == {("early", head), ("second", head)}
        live = await ask("live")
        assert await heard.get() == ("live", live)
    assert live > head


async def test_the_copy_of_a_followed_repo_shows_what_its_owner_deleted(two_apps):
    agent, tool = two_apps
    assert tool.app.mirror(agent.did) is None
    heard = []

    @tool.app.on(QuoteRequest)
    async def handle(req: QuoteRequest, ctx: Envelope) -> None:
        heard.append(ctx.rkey)

    await agent.app.admit(tool.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    copy = tool.app.mirror(agent.did)
    assert copy is not None
    entries = copy.entries  # kept: it must go on showing the copy as it is

    async def until(done: Callable[[], bool]) -> None:
        async with asyncio.timeout(5):
            while not done():
                await asyncio.sleep(0.01)

    await until(lambda: copy.status is not None)
    for rkey in ("kept", "gone"):
        await agent.app.emit(
            QuoteRequest.nsid, rkey, QuoteRequest(context_id=generate_tid(), pair=rkey)
        )
    paths = {f"{QuoteRequest.nsid}/{rkey}" for rkey in ("kept", "gone")}
    await until(lambda: len(heard) == 2 and paths <= set(entries))
    before = dict(entries)
    walking = iter(entries.items())  # a loop that awaits mid-way
    assert sorted(heard) == ["gone", "kept"]

    # a handler hears of no deletion; the copy shows it
    await agent.server.delete_record(QuoteRequest.nsid, "gone")
    await until(lambda: f"{QuoteRequest.nsid}/gone" not in entries)
    assert dict(walking) == before  # walked to the end, nothing missing
    assert [path for path in before if path not in entries] == [f"{QuoteRequest.nsid}/gone"]
    assert copy.get_record(QuoteRequest.nsid, "gone") is None
    kept = copy.get_record(QuoteRequest.nsid, "kept")
    assert kept is not None and kept["pair"] == "kept"
    assert sorted(heard) == ["gone", "kept"]
    assert copy.did == agent.did and copy.status is not None
    with pytest.raises(TypeError):
        copy.entries["x/y"] = None  # type: ignore[index]

    # what the copy holds, and what it no longer does, can be shown to anyone
    # who can look up the agent's keys
    reader = Peer(resolver=agent.app.resolver)
    shown = await reader.verify(
        copy.prove(QuoteRequest.nsid, "kept"),
        expected_signer=agent.did,
        path=f"{QuoteRequest.nsid}/kept",
    )
    assert isinstance(shown, QuoteRequest) and shown.pair == "kept"
    await reader.verify_absent(
        copy.prove_absent(QuoteRequest.nsid, "gone"),
        f"{QuoteRequest.nsid}/gone",
        expected_signer=agent.did,
    )
    with pytest.raises(RepoError):
        copy.prove(QuoteRequest.nsid, "gone")

    await tool.app.unfollow(agent.did)
    assert tool.app.mirror(agent.did) is None


async def test_call_correlates_reply(two_apps):
    agent, tool = two_apps

    @tool.app.on(QuoteRequest)
    async def price(req: QuoteRequest, ctx: Envelope) -> None:
        await tool.app.emit(
            Quote.nsid, generate_tid(), Quote(context_id=req.context_id, price="1.09")
        )

    # mutual admission + the tool follows the agent to receive requests
    await agent.app.admit(tool.did)
    await tool.app.admit(agent.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.02)

    ctx = generate_tid()
    reply = await agent.app.call(
        tool.did,
        QuoteRequest(context_id=ctx, pair="EURUSD"),
        reply_type=Quote,
        source=_src(tool, agent),
        timeout=5,
    )
    assert isinstance(reply, Quote)
    assert reply.price == "1.09" and reply.context_id == ctx


async def test_call_is_answered_only_by_the_peer_that_was_called(two_apps):
    """A record of the reply's type and context from anyone else this app
    hears is not the reply: only the called peer's record answers."""
    agent, tool = two_apps
    await tool.app.admit(agent.did)
    ctx = generate_tid()
    waiting = asyncio.create_task(
        agent.app.call(
            tool.did,
            QuoteRequest(context_id=ctx, pair="EURUSD"),
            reply_type=Quote,
            source=_src(tool, agent),
            timeout=5,
        )
    )
    await asyncio.sleep(0.05)

    def heard(issuer: str, price: str) -> Envelope:
        quote = Quote(context_id=ctx, price=price)
        return Envelope(
            issuer_did=issuer,
            record_cid=quote.cid(),
            received_at="2026-01-01T00:00:00Z",
            record=quote,
            collection=Quote.nsid,
            rkey=generate_tid(),
            rev=generate_tid(),
        )

    # the very same content, so the same CID: it is not the reply, and it
    # does not use up the real one by being seen first
    await agent.app._enqueue("did:web:eve.example", heard("did:web:eve.example", "1.09"))
    await asyncio.sleep(0.05)
    assert not waiting.done()

    # one call waits for a given reply at a time
    with pytest.raises(ValueError, match="already waiting"):
        await agent.app.call(
            tool.did,
            QuoteRequest(context_id=ctx, pair="EURUSD"),
            reply_type=Quote,
            source=_src(tool, agent),
            timeout=5,
        )
    assert not waiting.done()

    await agent.app._enqueue(tool.did, heard(tool.did, "1.09"))
    assert (await waiting).price == "1.09"


async def test_call_local_timeout_raises_without_reply(two_apps):
    agent, tool = two_apps
    await tool.app.admit(agent.did)  # agent may reach the tool (to hear a reply)
    # no tool handler emits a reply -> the caller's LOCAL timeout fires
    with pytest.raises(asyncio.TimeoutError):
        await agent.app.call(
            tool.did,
            QuoteRequest(context_id=generate_tid(), pair="EURUSD"),
            reply_type=Quote,
            source=_src(tool, agent),
            timeout=0.3,
        )


async def test_admit_evict_toggles_delivery(two_apps):
    agent, tool = two_apps
    seen = []

    @tool.app.on(QuoteRequest)
    async def handle(req: QuoteRequest, ctx: Envelope) -> None:
        seen.append(req.pair)

    # admit first (a follower cannot reach the firehose until admitted), follow,
    # then records flow
    await agent.app.admit(tool.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.02)
    await agent.app.emit(
        QuoteRequest.nsid, "live", QuoteRequest(context_id=generate_tid(), pair="DURING")
    )
    await _until(lambda: seen)
    assert seen == ["DURING"]

    # evict -> gate closes -> new records never arrive
    await agent.app.evict(tool.did)
    await agent.app.emit(
        QuoteRequest.nsid, "post", QuoteRequest(context_id=generate_tid(), pair="AFTER")
    )
    await asyncio.sleep(0.1)
    assert seen == ["DURING"]


async def test_idempotent_redelivery(two_apps):
    agent, tool = two_apps
    fired = []

    @tool.app.on(QuoteRequest)
    async def handle(req: QuoteRequest, ctx: Envelope) -> None:
        fired.append(ctx.record_cid)

    await agent.app.admit(tool.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.02)

    await agent.app.emit(
        QuoteRequest.nsid, "once", QuoteRequest(context_id=generate_tid(), pair="X")
    )
    await _until(lambda: fired)
    assert len(fired) == 1

    # reconnect with a FRESH mirror (unfollow/refollow): the checkpoint re-delivers
    # the already-processed record — the app's CID seen-set must suppress it
    await tool.app.unfollow(agent.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.1)

    assert len(fired) == 1  # same record CID -> handler fires once across reconnects


async def test_multi_app_per_process_isolation(two_apps):
    agent, tool = two_apps
    a_seen, b_seen = [], []

    # two apps in one process register handlers for the SAME $type; each must
    # only see its own ingestion, not the other's
    @agent.app.on(QuoteRequest)
    async def a_handle(req: QuoteRequest, ctx: Envelope) -> None:
        a_seen.append(req.pair)

    @tool.app.on(QuoteRequest)
    async def b_handle(req: QuoteRequest, ctx: Envelope) -> None:
        b_seen.append(req.pair)

    await agent.app.admit(tool.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.02)

    await agent.app.emit(
        QuoteRequest.nsid, "r", QuoteRequest(context_id=generate_tid(), pair="ONLY_B")
    )
    await _until(lambda: b_seen)
    assert b_seen == ["ONLY_B"]
    assert a_seen == []  # agent.app never followed itself


async def test_slow_handler_does_not_stall_ingestion(two_apps):
    """A slow handler must not block the mirror read loop (which would fill the
    producer's queue and trigger ConsumerTooSlow). Records keep being ingested
    while one handler is still running."""
    agent, tool = two_apps
    started, release = [], asyncio.Event()

    @tool.app.on(QuoteRequest)
    async def slow(req: QuoteRequest, ctx: Envelope) -> None:
        started.append(req.pair)
        if req.pair == "SLOW":
            await release.wait()

    await agent.app.admit(tool.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.02)

    await agent.app.emit(
        QuoteRequest.nsid, "s", QuoteRequest(context_id=generate_tid(), pair="SLOW")
    )
    await agent.app.emit(
        QuoteRequest.nsid, "f", QuoteRequest(context_id=generate_tid(), pair="FAST")
    )
    await _until(lambda: "FAST" in started)
    # FAST ran even though SLOW is still blocked -> ingestion wasn't stalled
    assert "SLOW" in started and "FAST" in started
    release.set()


async def test_publish_schemas_only_advertised(two_apps):
    _agent, tool = two_apps

    @tool.app.on(QuoteRequest, advertise=True)
    async def public(req: QuoteRequest, ctx: Envelope) -> None: ...

    @tool.app.on(Noise)  # advertise defaults False
    async def private(req: Noise, ctx: Envelope) -> None: ...

    published = await tool.app.publish_schemas()
    ids = {doc["id"] for doc in published}
    assert ids == {QuoteRequest.nsid}  # only the advertised lexicon
    assert tool.server.repo.record_count("com.atproto.lexicon.schema") == 1

    # as atproto publishes a lexicon: the record's key is the NSID, so
    # publishing again replaces it
    await tool.app.publish_schemas()
    assert tool.server.repo.record_count("com.atproto.lexicon.schema") == 1
    record = tool.server.repo.get_record("com.atproto.lexicon.schema", QuoteRequest.nsid)
    assert record == {**published[0], "$type": "com.atproto.lexicon.schema"}


# --- focused unit coverage: error branches, ordering, transport helper --------


async def test_on_requires_nsid():
    from fastatp import Peer, PeerApp, PeerServer, crypto

    app = PeerApp(
        await PeerServer.create(
            Peer(did="did:web:x.example", signing_key=crypto.generate_keypair("k256"))
        )
    )

    class NoNsid(Lexicon):
        v: int

    async def _noop(r: Lexicon, c: Envelope) -> None: ...

    with pytest.raises(ValueError, match="nsid"):
        app.on(NoNsid)(_noop)


async def test_admit_evict_and_follow_require_config():
    from fastatp import Peer, PeerApp, PeerServer, crypto

    app = PeerApp(
        await PeerServer.create(
            Peer(did="did:web:x.example", signing_key=crypto.generate_keypair("k256"))
        )
    )
    with pytest.raises(ValueError, match="reconciler"):
        await app.admit("did:web:y.example")
    with pytest.raises(ValueError, match="reconciler"):
        await app.evict("did:web:y.example")
    bare = crypto.encode_did_key(crypto.generate_keypair("k256").public_key())
    with pytest.raises(ValueError, match="firehose_url"):
        await app.follow(bare)  # no source and no url, and its document names no host
    await app.aclose()


def test_websocket_frame_source_url():
    from fastatp.peerapp import WebSocketFrameSource

    assert WebSocketFrameSource("ws://h/x")._full_url() == "ws://h/x"
    assert WebSocketFrameSource("ws://h/x", 5)._full_url() == "ws://h/x?cursor=5"
    assert WebSocketFrameSource("ws://h/x?a=b", 5)._full_url() == "ws://h/x?a=b&cursor=5"


async def test_call_missing_correlation_field(two_apps):
    agent, tool = two_apps
    await tool.app.admit(agent.did)

    class NoCorr(Lexicon):
        nsid = "com.example.fx.nocorr"
        v: int

    with pytest.raises(ValueError, match="correlate"):
        await agent.app.call(
            tool.did, NoCorr(v=1), reply_type=Quote, source=_src(tool, agent), timeout=1
        )


async def test_ordered_handler_preserves_commit_order(two_apps):
    agent, tool = two_apps
    order = []

    @tool.app.on(QuoteRequest, ordered=True)
    async def handle(req: QuoteRequest, ctx: Envelope) -> None:
        if req.pair == "FIRST":
            await asyncio.sleep(0.05)  # would finish last if concurrent
        order.append(req.pair)

    await agent.app.admit(tool.did)
    await tool.app.follow(agent.did, source=_src(agent, tool))
    await asyncio.sleep(0.02)
    await agent.app.emit(
        QuoteRequest.nsid, "a", QuoteRequest(context_id=generate_tid(), pair="FIRST")
    )
    await agent.app.emit(
        QuoteRequest.nsid, "b", QuoteRequest(context_id=generate_tid(), pair="SECOND")
    )
    await _until(lambda: len(order) == 2)
    assert order == ["FIRST", "SECOND"]  # ordered: slow FIRST still lands before SECOND


async def test_unfollow_unknown_is_noop(two_apps):
    _agent, tool = two_apps
    await tool.app.unfollow("did:web:never-followed.example")  # no raise


async def test_publish_schemas_empty_when_none_advertised():
    from fastatp import Peer, PeerApp, PeerServer, crypto

    app = PeerApp(
        await PeerServer.create(
            Peer(did="did:web:x.example", signing_key=crypto.generate_keypair("k256"))
        )
    )

    @app.on(Quote)
    async def h(r, c): ...

    assert await app.publish_schemas() == []


# --- push intake (documentless requester posts to a board) -----------


class WantAd(Lexicon):
    nsid = "com.example.board.wantAd"
    context_id: Tid
    seeking: str


async def test_push_intake_documentless_requester(two_apps):
    """A did:key requester that hosts nothing posts a signed want ad to a board
    via push intake; the board verifies it (zero resolution) and dispatches."""
    import httpx

    from fastatp import Repo
    from fastatp.peerapp import PUSH_INTAKE_PATH

    board, _tool = two_apps  # reuse one app as the public board
    seen = []

    @board.app.on(WantAd)
    async def on_ad(ad: WantAd, ctx: Envelope) -> None:
        seen.append((ad.seeking, ctx.issuer_did, ctx.rev))

    board.app.enable_push_intake()

    # a fully ephemeral requester: keypair + in-memory repo, no hosted infra
    req_key = crypto.generate_keypair("k256")
    req_did = crypto.encode_did_key(req_key.public_key())
    repo = await Repo.create(req_did, req_key)
    ctx = generate_tid()
    await repo.put_record(WantAd.nsid, "ad", WantAd(context_id=ctx, seeking="fx quotes"))
    proof = repo.prove(WantAd.nsid, "ad")
    proved_at = repo.rev
    await repo.put_record(WantAd.nsid, "later", WantAd(context_id=ctx, seeking="more"))

    transport = httpx.ASGITransport(app=board.server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://board") as client:
        resp = await client.post(PUSH_INTAKE_PATH, content=proof)
        assert resp.status_code == 202
    await asyncio.sleep(0.1)
    # verified against the did:key, dispatched, at the rev the proof is of
    assert seen == [("fx quotes", req_did, proved_at)]


async def test_push_intake_rejects_bad_proof_and_policy(two_apps):
    import httpx

    from fastatp import Repo
    from fastatp.peerapp import PUSH_INTAKE_PATH

    board, _tool = two_apps

    @board.app.on(WantAd)
    async def on_ad(ad: WantAd, ctx: Envelope) -> None: ...

    # policy: reject anything over 10 bytes (forces a 403 on a real proof)
    board.app.enable_push_intake(policy=lambda did, nsid, size: size <= 10)

    transport = httpx.ASGITransport(app=board.server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://board") as client:
        # garbage bytes -> invalid proof -> 400
        bad = await client.post(PUSH_INTAKE_PATH, content=b"not a car")
        assert bad.status_code == 400

        # a valid proof that the policy rejects -> 403
        req_key = crypto.generate_keypair("k256")
        req_did = crypto.encode_did_key(req_key.public_key())
        repo = await Repo.create(req_did, req_key)
        await repo.put_record(WantAd.nsid, "ad", WantAd(context_id=generate_tid(), seeking="x"))
        proof = repo.prove(WantAd.nsid, "ad")
        rejected = await client.post(PUSH_INTAKE_PATH, content=proof)
        assert rejected.status_code == 403


async def test_push_intake_does_not_say_why_a_signer_was_out_of_reach(two_apps, caplog):
    """A pusher names the address its signer's document is fetched from, so what
    went wrong there goes to the log and not to the pusher."""
    import httpx

    from fastatp import Repo
    from fastatp.did.resolver import WebResolver
    from fastatp.peerapp import PUSH_INTAKE_PATH

    board, _tool = two_apps
    board.app.resolver = WebResolver()
    board.app.enable_push_intake()
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    repo = await Repo.create(f"did:web:127.0.0.1%3A{port}", crypto.generate_keypair("p256"))
    await repo.put_record(WantAd.nsid, "ad", WantAd(context_id=generate_tid(), seeking="x"))

    transport = httpx.ASGITransport(app=board.server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://board") as client:
        with caplog.at_level("DEBUG", logger="fastatp.peerapp"):
            answer = await client.post(PUSH_INTAKE_PATH, content=repo.prove(WantAd.nsid, "ad"))
    assert answer.status_code == 400
    assert answer.json() == {
        "error": "invalid",
        "message": "the signer's DID document could not be fetched",
    }
    assert "a pushed proof was not checked" in caplog.text


async def test_push_intake_off_by_default(two_apps):
    """A peer that never enables push intake exposes no such route."""
    import httpx

    from fastatp.peerapp import PUSH_INTAKE_PATH

    _board, tool = two_apps  # tool never calls enable_push_intake
    transport = httpx.ASGITransport(app=tool.server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://tool") as client:
        resp = await client.post(PUSH_INTAKE_PATH, content=b"x")
        assert resp.status_code == 404  # route absent — nothing to probe


async def test_a_followed_attestation_survives_a_reconcile_and_a_failed_one_leaves_nothing():
    """The peer added for an attested channel has no capability in the app's
    repo, so a reconcile must be told to keep it; and a follow that does not
    open, or cannot be tried, leaves no peer on the interface."""
    import base64

    from fastatp import Peer, PeerApp, PeerServer, crypto
    from fastatp.authz import MemoryWireGuardInterface, WireGuardReconciler
    from fastatp.authz.attestation import build_attestation
    from fastatp.authz.wireguard import overlay_address

    key = crypto.generate_keypair("k256")
    server = await PeerServer.create(
        Peer(did=crypto.encode_did_key(key.public_key()), signing_key=key)
    )
    interface = MemoryWireGuardInterface()
    app = PeerApp(server, reconciler=WireGuardReconciler(server, interface, resolver=None))
    channel_key = crypto.generate_keypair("k256")
    channel_did = crypto.encode_did_key(channel_key.public_key())
    wg_key = base64.b64encode(bytes(range(1, 33))).decode()
    pointer = build_attestation(
        context_id="request-1",
        ephemeral_did=channel_did,
        wg_public_key=wg_key,
        expires_at="2099-01-01T00:00:00.000Z",
    )

    # no URL: the host is dialled at the address its key derives, inside
    # the tunnel, and the channel is asked for by its DID (ADR 0012)
    dialled: list[str | None] = []
    follow = app.follow

    async def not_really(did, *, source=None, firehose_url=None, start_cursor=0):
        dialled.append(firehose_url)
        raise OSError("unreachable")

    app.follow = not_really  # type: ignore[method-assign]
    with pytest.raises(OSError):
        await app.follow_attested(pointer)
    app.follow = follow  # type: ignore[method-assign]
    address = overlay_address(wg_key)
    assert dialled == [f"ws://[{address}]/xrpc/com.atproto.sync.subscribeRepos?did={channel_did}"]
    assert interface.peers() == {} and interface.endpoints() == {}

    # an attestation that says where to send is where a new peer is sent,
    # and a peer that was here already keeps the address it had
    located = build_attestation(
        context_id="request-2",
        ephemeral_did=channel_did,
        wg_public_key=wg_key,
        expires_at="2099-01-01T00:00:00.000Z",
        host="host.example:51820",
    )

    class Open:
        async def open(self) -> None: ...
        async def __aiter__(self):
            await asyncio.Event().wait()
            yield b""

        def advance(self, cursor: int) -> None: ...
        async def checkpoint(self, did: str):
            return None

        async def close(self) -> None: ...

    await app.follow_attested(located, source=Open())
    assert interface.endpoints() == {wg_key: "host.example:51820"}
    await app.unfollow(channel_did)
    assert interface.peers() == {} and interface.endpoints() == {}
    interface.add_peer(wg_key, "fd5a::9/128")
    interface.set_endpoint(wg_key, "known.example:51820")
    await app.follow_attested(located, source=Open())
    assert interface.endpoints() == {wg_key: "known.example:51820"}
    await app.unfollow(channel_did)
    interface.remove_peer(wg_key)

    class Unreachable:
        async def open(self) -> None:
            raise OSError("unreachable")

    with pytest.raises(OSError):
        await app.follow_attested(pointer, source=Unreachable())
    assert interface.peers() == {}
    assert wg_key not in app.reconciler.pinned_pubkeys
    # and a peer that was there already gets back what it had
    interface.add_peer(wg_key, "fd5a::9/128")
    with pytest.raises(OSError):
        await app.follow_attested(pointer, source=Unreachable())
    assert interface.peers() == {wg_key: "fd5a::9/128"}
    interface.remove_peer(wg_key)

    class Quiet:
        async def open(self) -> None: ...
        async def __aiter__(self):
            await asyncio.Event().wait()
            yield b""

        def advance(self, cursor: int) -> None: ...
        async def checkpoint(self, did: str):
            return None

        async def close(self) -> None: ...

    await app.follow_attested(pointer, source=Quiet())
    assert wg_key in interface.peers()
    await app.reconciler.reconcile()
    assert wg_key in interface.peers()
    # following it again, by whatever key, opens nothing and so changes nothing
    other_key = base64.b64encode(bytes(range(2, 34))).decode()
    again = build_attestation(
        context_id="request-1",
        ephemeral_did=channel_did,
        wg_public_key=other_key,
        expires_at="2099-01-01T00:00:00.000Z",
    )
    await app.follow_attested(again, source=Unreachable())
    assert set(interface.peers()) == {wg_key}
    # the peer is there for the follow, and goes when it ends
    await app.unfollow(channel_did)
    assert interface.peers() == {}
    assert wg_key not in app.reconciler.pinned_pubkeys
    # unless a capability names the same key by then
    await app.follow_attested(pointer, source=Quiet())
    await app.admit(channel_did, wg_public_key=wg_key)
    await app.aclose()
    assert wg_key in interface.peers()


async def test_a_writer_speaks_for_a_did_through_the_delegations_the_app_holds_now(two_apps):
    from fastatp.authz import Delegation

    phone, pi = two_apps
    watch, stranger = "did:web:watch.example", "did:web:stranger.example"
    # the Pi vouches for the phone in its own repo, and the phone for the
    # watch in the phone's, which the Pi holds only as a followed copy
    await pi.app.emit(Delegation.nsid, "phone", Delegation(issuer=pi.did, subject=phone.did))
    await phone.app.admit(pi.did)
    await pi.app.follow(phone.did, source=_src(phone, pi))
    await phone.app.emit(Delegation.nsid, "watch", Delegation(issuer=phone.did, subject=watch))
    copy = pi.app.mirror(phone.did)
    assert copy is not None
    async with asyncio.timeout(5):
        while not copy.list_records(Delegation.nsid):
            await asyncio.sleep(0.01)
    assert [rkey for rkey, _ in copy.list_records(Delegation.nsid)] == ["watch"]

    assert await pi.app.speaks_for(pi.did, pi.did)
    assert await pi.app.speaks_for(phone.did, pi.did)
    assert await pi.app.speaks_for(watch, pi.did)
    assert not await pi.app.speaks_for(stranger, pi.did)
    # nobody speaks for the phone that the phone has not vouched for
    assert not await pi.app.speaks_for(pi.did, phone.did)

    # a delegator whose repo the app no longer holds breaks the chain
    await pi.app.unfollow(phone.did)
    assert not await pi.app.speaks_for(watch, pi.did)
    assert await pi.app.speaks_for(phone.did, pi.did)

    # and a deleted delegation is absent at the next ask
    await pi.server.delete_record(Delegation.nsid, "phone")
    assert not await pi.app.speaks_for(phone.did, pi.did)


def test_a_delegation_with_a_null_or_wrong_typed_field_is_not_one() -> None:
    """Rust reads the record the same way (``a_delegation_with_a_null_or_
    wrong_typed_field_is_not_one`` in its authz tests): an optional field
    that is there and is not text makes the record no delegation."""
    from fastatp.authz import Delegation
    from fastatp.exceptions import LexiconValidationError

    record = {
        "$type": Delegation.nsid,
        "subject": crypto.encode_did_key(crypto.generate_keypair().public_key()),
        "issuer": "did:web:hub.example",
    }
    assert Delegation.from_json_dict(record).served_at is None
    kept = Delegation.from_json_dict(record | {"servedAt": "http://100.64.0.5:8000"})
    assert kept.served_at == "http://100.64.0.5:8000"
    for field in ("servedAt", "note", "scope", "expiresAt"):
        for wrong in (None, 5):
            with pytest.raises(LexiconValidationError):
                Delegation.from_json_dict(record | {field: wrong})


async def test_a_delegated_did_key_is_followed_where_its_delegation_says() -> None:
    from fastatp.authz import Delegation

    asked: list[str] = []

    async def resolver(did: str) -> object:
        asked.append(did)
        return None

    # the device: a did:key serving its own repo, on two addresses
    socks = [_bind()[0], _bind()[0]]
    first, second = (f"http://127.0.0.1:{sock.getsockname()[1]}" for sock in socks)
    key = crypto.generate_keypair()
    device_did = crypto.encode_did_key(key.public_key())
    device = await PeerServer.create(Peer(did=device_did, signing_key=key))
    serving = uvicorn.Server(uvicorn.Config(device.app, log_level="error"))
    task = asyncio.create_task(serving.serve(sockets=socks))
    hub_key = crypto.generate_keypair()
    hub_did = crypto.encode_did_key(hub_key.public_key())
    hub = PeerApp(
        await PeerServer.create(Peer(did=hub_did, signing_key=hub_key)), resolver=resolver
    )
    heard: list[str] = []

    @hub.on(QuoteRequest)
    async def handle(request: QuoteRequest, mail: Envelope) -> None:
        heard.append(mail.issuer_did)

    async def until(done: Callable[[], bool]) -> None:
        async with asyncio.timeout(5):
            while not done():
                await asyncio.sleep(0.01)

    async def hear() -> None:
        heard.clear()
        async with asyncio.timeout(5):
            while not heard:
                ask = QuoteRequest(context_id=generate_tid(), pair="water the plants")
                await device.put_record(QuoteRequest.nsid, generate_tid(), ask)
                await asyncio.sleep(0.05)

    def vouch(served_at: str | None) -> Delegation:
        return Delegation(issuer=hub_did, subject=device_did, served_at=served_at)

    try:
        while not serving.started:
            await asyncio.sleep(0.01)
        await hub.follow_delegates()

        # with no address, a did:key is not followed
        await hub.emit(Delegation.nsid, "device", vouch(None))
        await hub.emit(Delegation.nsid, "marker", Delegation(issuer=hub_did, subject="did:web:zz"))
        await until(lambda: "did:web:zz" in asked)
        assert hub.mirror(device_did) is None

        # one record says where to follow it
        await hub.emit(Delegation.nsid, "device", vouch(first))
        await until(lambda: hub.mirror(device_did) is not None)
        await hear()
        assert hub._delegated[device_did] == first
        # the address was the record's: nothing was resolved to find it
        assert device_did not in asked

        # a new address moves the follow
        await hub.emit(Delegation.nsid, "device", vouch(second))
        await until(lambda: hub._delegated.get(device_did) == second)
        # the subscription itself moved, not only the bookkeeping
        moved = hub._followed[device_did][1]
        assert isinstance(moved, WebSocketFrameSource)
        assert moved.url.startswith(second.replace("http", "ws", 1))
        await hear()

        # an address that is not an origin ends it, and follows nothing
        await hub.emit(Delegation.nsid, "device", vouch(first + "/a/path"))
        await until(lambda: hub.mirror(device_did) is None)

        # and deleting the record is all it takes to stop
        await hub.emit(Delegation.nsid, "device", vouch(first))
        await until(lambda: hub.mirror(device_did) is not None)
        await hub.server.delete_record(Delegation.nsid, "device")
        await until(lambda: hub.mirror(device_did) is None)
        assert device_did not in hub._delegated
    finally:
        await hub.aclose()
        serving.should_exit = True
        await task


async def test_a_device_is_followed_while_it_is_delegated() -> None:
    from fastatp.authz import Delegation
    from fastatp.authz.delegation import live_delegations

    documents: dict[str, object] = {}
    asked: list[str] = []

    async def resolver(did: str) -> object:
        asked.append(did)
        return documents.get(did)

    # the phone: a did:web whose document names where its repo is served
    sock, port = _bind()
    phone_key = crypto.generate_keypair()
    phone_did = "did:web:phone.example"
    documents[phone_did] = build_did_document(
        did=phone_did, signing_key=phone_key.public_key(), pds_endpoint=f"http://127.0.0.1:{port}"
    )
    phone = await PeerServer.create(Peer(did=phone_did, signing_key=phone_key))
    serving = uvicorn.Server(uvicorn.Config(phone.app, log_level="error"))
    task = asyncio.create_task(serving.serve(sockets=[sock]))
    pi_key = crypto.generate_keypair()
    pi_did = "did:web:pi.example"
    documents[pi_did] = build_did_document(did=pi_did, signing_key=pi_key.public_key())
    pi = PeerApp(await PeerServer.create(Peer(did=pi_did, signing_key=pi_key)), resolver=resolver)
    heard: list[str] = []

    @pi.on(QuoteRequest)
    async def handle(request: QuoteRequest, mail: Envelope) -> None:
        heard.append(mail.issuer_did)

    async def until(done: Callable[[], bool]) -> None:
        async with asyncio.timeout(5):
            while not done():
                await asyncio.sleep(0.01)

    try:
        while not serving.started:
            await asyncio.sleep(0.01)
        await pi.follow_delegates()
        await pi.follow_delegates()
        assert pi.mirror(phone_did) is None

        # a delegation is all it takes to add the phone
        await pi.emit(Delegation.nsid, "phone", Delegation(issuer=pi_did, subject=phone_did))
        await until(lambda: pi.mirror(phone_did) is not None)
        # a follow that has just begun hears what is written next
        async with asyncio.timeout(5):
            while not heard:
                ask = QuoteRequest(context_id=generate_tid(), pair="water the plants")
                await phone.put_record(QuoteRequest.nsid, generate_tid(), ask)
                await asyncio.sleep(0.05)
        assert set(heard) == {phone_did}

        # a device with no repo to follow, a did:key, is not followed
        bare = crypto.encode_did_key(crypto.generate_keypair().public_key())
        await pi.emit(Delegation.nsid, "bare", Delegation(issuer=pi_did, subject=bare))

        # and deleting the delegation is all it takes to remove the phone,
        # leaving nothing followed: the did:key never was
        await pi.server.delete_record(Delegation.nsid, "phone")
        await until(lambda: pi.mirror(phone_did) is None)
        # the pass that let the phone go held the did:key's delegation too
        assert bare in live_delegations(pi.server.repo, issuer=pi_did)
        assert pi.mirror(bare) is None and bare not in pi._delegated
        assert pi._followed == {}
        # a pass takes the delegated devices in order, and a did:web sorts
        # after a did:key: once the resolver is asked for one delegated
        # after the did:key, a pass has gone by it without asking for it
        marker = "did:web:zz.example"
        await pi.emit(Delegation.nsid, "marker", Delegation(issuer=pi_did, subject=marker))
        await until(lambda: marker in asked)
        assert bare not in asked
    finally:
        await pi.aclose()
        serving.should_exit = True
        await task


async def test_a_delegated_shelved_device_is_followed_where_its_chain_says() -> None:
    """A device whose only DID is its slug DID names its repo on its chain,
    so its document, the chain's head, is all an app needs to follow it."""
    from fastatp import Identity
    from fastatp.authz import Delegation
    from fastatp.did.document import Service

    sock, port = _bind()
    device = await Identity.bootstrap(
        domain="fleet.example",
        ephemeral_ok=True,
        shelved=True,
        services=[
            Service(
                id="#atproto_pds",
                type="AtprotoPersonalDataServer",
                service_endpoint=f"http://127.0.0.1:{port}",
            )
        ],
    )
    hub_key = crypto.generate_keypair()
    hub_did = "did:web:hub.example"
    documents: dict[str, object] = {
        # what the device's shelf serves: the head of its chain
        device.did: device.twin_document(),
        hub_did: build_did_document(did=hub_did, signing_key=hub_key.public_key()),
    }

    async def resolver(did: str) -> object:
        return documents.get(did)

    served = device.create_server()
    serving = uvicorn.Server(uvicorn.Config(served.app, log_level="error"))
    task = asyncio.create_task(serving.serve(sockets=[sock]))
    hub = PeerApp(
        await PeerServer.create(Peer(did=hub_did, signing_key=hub_key)), resolver=resolver
    )
    heard: list[str] = []

    @hub.on(QuoteRequest)
    async def handle(request: QuoteRequest, mail: Envelope) -> None:
        heard.append(mail.issuer_did)

    try:
        while not serving.started:
            await asyncio.sleep(0.01)
        await hub.follow_delegates()
        await hub.emit(Delegation.nsid, "pump", Delegation(issuer=hub_did, subject=device.did))
        async with asyncio.timeout(5):
            while not heard:
                ask = QuoteRequest(context_id=generate_tid(), pair="a reading")
                await served.put_record(QuoteRequest.nsid, generate_tid(), ask)
                await asyncio.sleep(0.05)
        assert set(heard) == {device.did}
    finally:
        await hub.aclose()
        serving.should_exit = True
        await task


async def test_a_documents_plain_http_is_followed_only_on_hosts_the_operator_names() -> None:
    """A private network's peer names its repo over plain http. Followed by
    its DID alone, it is refused unless the operator named the host, and
    followed when it did. 127.0.0.2 stands in for a LAN host: loopback, so
    the test needs no network, but not the local host the library takes
    plain http from on its own."""
    from fastatp import Identity
    from fastatp.did.document import Service

    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("127.0.0.2", 0))
    except OSError:
        sock.close()
        pytest.skip("this machine has no 127.0.0.2")
    port = sock.getsockname()[1]
    device = await Identity.bootstrap(
        domain="plant.lan",
        ephemeral_ok=True,
        shelved=True,
        services=[
            Service(
                id="#atproto_pds",
                type="AtprotoPersonalDataServer",
                service_endpoint=f"http://127.0.0.2:{port}",
            )
        ],
    )
    documents = {device.did: device.twin_document()}

    async def resolver(did: str) -> object:
        return documents.get(did)

    served = device.create_server()
    serving = uvicorn.Server(uvicorn.Config(served.app, log_level="error"))
    task = asyncio.create_task(serving.serve(sockets=[sock]))

    async def app(**given: object) -> PeerApp:
        return PeerApp(
            await PeerServer.create(
                Peer(did="did:web:peer.example", signing_key=crypto.generate_keypair())
            ),
            resolver=resolver,
            **given,
        )

    unnamed = await app()
    named = await app(plain_http_hosts=["127.0.0.2"])
    heard: list[str] = []

    @named.on(QuoteRequest)
    async def handle(request: QuoteRequest, mail: Envelope) -> None:
        heard.append(mail.issuer_did)

    try:
        while not serving.started:
            await asyncio.sleep(0.01)
        with pytest.raises(ValueError, match="plain_http_hosts"):
            await unnamed.follow(device.did)
        with pytest.raises(TypeError):
            PeerApp(named.server, resolver=resolver, plain_http_hosts="127.0.0.2")
        await named.follow(device.did)
        ask = QuoteRequest(context_id=generate_tid(), pair="a reading")
        await served.put_record(QuoteRequest.nsid, generate_tid(), ask)
        async with asyncio.timeout(5):
            while not heard:
                await asyncio.sleep(0.05)
        assert heard == [device.did]
    finally:
        await unnamed.aclose()
        await named.aclose()
        serving.should_exit = True
        await task


async def test_a_shelved_peer_is_followed_from_its_did_alone() -> None:
    """A mesh peer finds another from nothing but its DID: the document,
    the head of its chain, names where its repo is served."""
    from fastatp import Identity
    from fastatp.did.document import Service
    from fastatp.did.resolver import did_key_resolver

    sock, port = _bind()
    device = await Identity.bootstrap(
        domain="fleet.example",
        ephemeral_ok=True,
        shelved=True,
        services=[
            Service(
                id="#atproto_pds",
                type="AtprotoPersonalDataServer",
                service_endpoint=f"http://127.0.0.1:{port}",
            )
        ],
    )
    bare = crypto.encode_did_key(crypto.generate_keypair().public_key())
    documents: dict[str, object] = {device.did: device.twin_document()}

    async def resolver(did: str) -> object:
        if did.startswith("did:key:"):
            return await did_key_resolver(did)
        return documents.get(did)

    served = device.create_server()
    serving = uvicorn.Server(uvicorn.Config(served.app, log_level="error"))
    task = asyncio.create_task(serving.serve(sockets=[sock]))
    peer = PeerApp(
        await PeerServer.create(
            Peer(did="did:web:peer.example", signing_key=crypto.generate_keypair())
        ),
        resolver=resolver,
    )
    heard: list[str] = []

    @peer.on(QuoteRequest)
    async def handle(request: QuoteRequest, mail: Envelope) -> None:
        heard.append(mail.issuer_did)

    try:
        while not serving.started:
            await asyncio.sleep(0.01)
        await peer.follow(device.did)  # no firehose given: the DID says where
        async with asyncio.timeout(5):
            while not heard:
                ask = QuoteRequest(context_id=generate_tid(), pair="a reading")
                await served.put_record(QuoteRequest.nsid, generate_tid(), ask)
                await asyncio.sleep(0.05)
        assert set(heard) == {device.did}
        with pytest.raises(ValueError, match="names no repo host"):
            await peer.follow(bare)  # a did:key's document says nothing of where
    finally:
        await peer.aclose()
        serving.should_exit = True
        await task


async def test_a_delegated_device_that_starts_late_is_followed() -> None:
    """The app's first try is not its last: a device that is not served yet,
    or whose document is not there yet, is found once it is, and one that
    hangs holds up no other."""
    from fastatp.authz import Delegation

    documents: dict[str, object] = {}

    async def resolver(did: str) -> object:
        return documents.get(did)

    # bound, and not listening: they refuse
    (keyed_sock, keyed_port), (named_sock, named_port) = _bind(), _bind()
    pen = crypto.generate_keypair()
    keyed_did = crypto.encode_did_key(pen.public_key())
    named_did = "did:web:late.example"
    # takes a connection and never answers it
    reached, hung_up = asyncio.Event(), asyncio.Event()

    async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        reached.set()
        while await reader.read(1024):
            pass
        hung_up.set()
        writer.close()

    hanging = await asyncio.start_server(hang, "127.0.0.1", 0)
    hanging_at = f"http://127.0.0.1:{hanging.sockets[0].getsockname()[1]}"
    hanging_did = crypto.encode_did_key(crypto.generate_keypair().public_key())

    async def until(done: Callable[[], bool]) -> None:
        async with asyncio.timeout(8):
            while not done():
                await asyncio.sleep(0.01)

    app = await _solo_app(resolver=resolver)
    keyed_at = f"http://127.0.0.1:{keyed_port}"
    for rkey, did, where in (("keyed", keyed_did, keyed_at), ("named", named_did, None)):
        vouch = Delegation(issuer=app.did, subject=did, served_at=where)
        await app.emit(Delegation.nsid, rkey, vouch)
    serving: list[tuple[uvicorn.Server, asyncio.Task[None]]] = []
    try:
        await app.follow_delegates()
        assert app.mirror(keyed_did) is None and app.mirror(named_did) is None

        # one that hangs is being tried all the while
        vouch = Delegation(issuer=app.did, subject=hanging_did, served_at=hanging_at)
        await app.emit(Delegation.nsid, "hanging", vouch)
        await asyncio.wait_for(reached.wait(), 5)

        for did, sock in ((keyed_did, keyed_sock), (named_did, named_sock)):
            device = await PeerServer.create(Peer(did=did, signing_key=pen))
            server = uvicorn.Server(uvicorn.Config(device.app, log_level="error"))
            serving.append((server, asyncio.create_task(server.serve(sockets=[sock]))))
        documents[named_did] = build_did_document(
            did=named_did,
            signing_key=pen.public_key(),
            pds_endpoint=f"http://127.0.0.1:{named_port}",
        )
        await until(lambda: app.mirror(keyed_did) is not None)
        await until(lambda: app.mirror(named_did) is not None)

        # revoked while it is tried, it is let go of at once
        await app.server.delete_record(Delegation.nsid, "hanging")
        await asyncio.wait_for(hung_up.wait(), 5)
        await until(lambda: hanging_did not in app._trying)
    finally:
        await app.aclose()
        assert not app._trying
        hanging.close()
        for server, task in serving:
            server.should_exit = True
            await task
        keyed_sock.close()
        named_sock.close()


async def test_a_device_is_not_tried_past_its_delegations_end() -> None:
    """An expiry changes nothing in the repo, so the tries look for it: a
    device that starts after its delegation ran out is not followed."""
    from datetime import UTC, datetime, timedelta

    from fastatp.authz import Delegation

    asked: list[str] = []

    async def resolver(did: str) -> object:
        asked.append(did)
        return None  # never there, so it is tried for as long as may be

    app = await _solo_app(resolver=resolver)
    ends = datetime.now(UTC) + timedelta(seconds=0.9)
    vouch = Delegation(
        issuer=app.did,
        subject="did:web:brief.example",
        expires_at=ends.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    )
    try:
        await app.emit(Delegation.nsid, "brief", vouch)
        await app.follow_delegates()
        assert asked == ["did:web:brief.example"]
        _served_at, tries = app._trying["did:web:brief.example"]
        await asyncio.wait_for(asyncio.shield(tries), 5)
        assert asked == ["did:web:brief.example"]  # not asked for again
    finally:
        await app.aclose()


async def test_an_app_closed_while_it_lets_a_device_go_still_closes() -> None:
    """Closing cancels the watch over the app's delegations. When that lands
    while the watch is ending a follow, the watch must still end: it once took
    the cancel for the follow's own, went on watching, and the close never
    returned."""
    from fastatp.authz import Delegation

    unwinding = asyncio.Event()

    class Source:
        closed = False

        async def open(self) -> None: ...
        async def __aiter__(self):
            try:
                await asyncio.Event().wait()
                yield b""
            finally:
                unwinding.set()
                await asyncio.sleep(0.05)  # long enough for the close to land

        def advance(self, cursor: int) -> None: ...
        async def checkpoint(self, did: str):
            return None

        async def close(self) -> None:
            self.closed = True

    app = await _solo_app()
    device, source = "did:web:pump.example", Source()
    await app.emit(Delegation.nsid, "pump", Delegation(issuer=app.did, subject=device))
    await app.follow(device, source=source)
    app._delegated[device] = None  # as if the watch had begun it
    await app.follow_delegates()
    watch = app._delegates
    assert watch is not None

    await app.server.delete_record(Delegation.nsid, "pump")
    async with asyncio.timeout(5):
        await unwinding.wait()
    # not asyncio.timeout: what this looks for is a close that swallows cancels
    closing = asyncio.create_task(app.aclose())
    done, _ = await asyncio.wait({closing}, timeout=5)
    if not done:
        watch.cancel()  # so the test ends, and says why
        await closing
    assert done, "aclose never returned"
    assert watch.cancelled() and source.closed


async def test_a_producer_at_a_known_address_is_waited_for() -> None:
    """Followed where the app says it is, before it is there: the follow is
    on the books, says why it is not connected, and once the producer
    starts holds what was written before and hears what comes after."""
    sock, port = _bind()  # bound, and not listening: it refuses
    pen = crypto.generate_keypair()
    did = crypto.encode_did_key(pen.public_key())
    producer = await PeerServer.create(Peer(did=did, signing_key=pen))
    await producer.put_record("com.example.note", "before", {"text": "early"})
    served_at = f"http://127.0.0.1:{port}"

    async def until(done: Callable[[], bool]) -> None:
        async with asyncio.timeout(8):
            while not done():
                await asyncio.sleep(0.01)

    def held(rkey: str) -> bool:
        view = app.mirror(did)
        return view is not None and view.get_record("com.example.note", rkey) is not None

    app = await _solo_app()
    server = uvicorn.Server(uvicorn.Config(producer.app, log_level="error"))
    serving = None
    try:
        with pytest.raises(OSError):  # without it, one try
            await app.follow(did, served_at=served_at)
        assert app.follow_health(did) is None
        await app.follow(did, served_at=served_at, keep_trying=True)
        health = app.follow_health(did)
        assert health is not None and health.state == "lost" and health.reason

        serving = asyncio.create_task(server.serve(sockets=[sock]))
        await until(lambda: held("before"))
        await producer.put_record("com.example.note", "after", {"text": "late"})
        await until(lambda: held("after"))
        health = app.follow_health(did)
        assert health is not None and health.state == "connected"
    finally:
        await app.aclose()
        server.should_exit = True
        if serving is not None:
            await serving
        sock.close()


async def test_unfollowing_ends_the_wait_for_a_producer() -> None:
    sock, port = _bind()
    did = crypto.encode_did_key(crypto.generate_keypair().public_key())
    app = await _solo_app()
    try:
        source = WebSocketFrameSource(f"ws://127.0.0.1:{port}", keep_trying=True)
        await app.follow(did, source=source)
        async with asyncio.timeout(5):
            while source._attempt == 0:  # until it is waiting to try again
                await asyncio.sleep(0)
        async with asyncio.timeout(0.5):  # less than the wait before a try
            await app.unfollow(did)
        assert app.follow_health(did) is None
    finally:
        await app.aclose()
        sock.close()


async def test_an_address_that_cannot_be_used_is_refused() -> None:
    did = crypto.encode_did_key(crypto.generate_keypair().public_key())
    app = await _solo_app()
    try:
        for bad in ("alice.example", "http://alice.example/a/path", "http://a.example:99999", ""):
            with pytest.raises(ValueError, match="not an origin"):
                await app.follow(did, served_at=bad, keep_trying=True)
        with pytest.raises(ValueError, match="one of"):
            await app.follow(did, served_at="http://a.example", firehose_url="ws://a.example")
        source = WebSocketFrameSource("ws://a.example")
        with pytest.raises(ValueError, match="one of"):
            await app.follow(did, source=source, firehose_url="ws://a.example")
        with pytest.raises(ValueError, match="keeps trying"):
            await app.follow(did, source=source, keep_trying=True)
        # no wait makes a malformed address a good one
        for bad in ("nonsense", "http://a.example/x", "ws://a.example:99999/x"):
            with pytest.raises((InvalidURI, ValueError)):
                await app.follow(did, firehose_url=bad, keep_trying=True)
        assert app.follow_health(did) is None
    finally:
        await app.aclose()
