"""Private repos over the post-quantum tunnel (ADR 0018): what a host asks,
what a reader gets, and what is refused. The tunnel here is loopback, with
a resolver standing in for what WireGuard says of who connects; the
handshake and its key exchange are tested in the core."""

import asyncio
import contextlib
import pickle
import socket
from types import SimpleNamespace

import httpx
import pytest
import uvicorn
import websockets

from fastatp import Peer, PeerServer, _core, _sealed, crypto
from fastatp.authz import Capability, MemoryWireGuardInterface, overlay_address
from fastatp.cid import CID
from fastatp.exceptions import RepoError
from fastatp.peerapp import PeerApp, WebSocketFrameSource, push_proof
from fastatp.pq_tunnel import pq_tunnel_connect, pq_tunnel_transport
from fastatp.repo.repo import Repo
from fastatp.repo.storage import MemoryStorage
from fastatp.repo.sync import RepoMirror, decode_frame
from fastatp.server.peer_server import (
    FIREHOSE_PATH,
    GET_REPO_PATH,
    LIST_REPOS_PATH,
    ResolvedCaller,
)
from fastatp.server.pq_tunnel import pq_tunnel_http
from tests._ports import held, held_port

NOTE = "com.example.sealedNote"
READER = "did:key:zReader"
WG_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="


async def _server(**kwargs) -> PeerServer:
    key = crypto.generate_keypair()
    peer = Peer(did=crypto.encode_did_key(key.public_key()), signing_key=key)
    kwargs.setdefault("identity_resolver", lambda conn: READER)
    return await PeerServer.create(peer, public=False, **kwargs)


async def _admit(server) -> None:
    await server.put_record(Capability.nsid, "reader", Capability(subject=READER))


async def _note(server, rkey: str, text: str = "hello") -> None:
    await server.put_record(NOTE, rkey, {"$type": NOTE, "text": text})


@contextlib.asynccontextmanager
async def _serving(server, port: int | None = None, **config):
    """The server on a port, as a builder who runs uvicorn serves it."""
    config.setdefault("http", pq_tunnel_http())
    port = port or held_port()
    uv = uvicorn.Server(uvicorn.Config(server.app, log_level="error", **config))
    task = asyncio.create_task(uv.serve(sockets=held(port)))
    while not uv.started:
        if task.done():
            task.result()
            raise AssertionError("the server stopped before it started")
        await asyncio.sleep(0.01)
    try:
        yield port
    finally:
        uv.should_exit = True
        await asyncio.wait_for(task, 10)


def _source(server, port: int, **kwargs) -> WebSocketFrameSource:
    kwargs.setdefault("pq_tunnel", True)
    url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={server.repo.did}"
    return WebSocketFrameSource(url, start_cursor=kwargs.pop("start_cursor", 0), **kwargs)


async def _get(server, port: int, *, sealed: bool, path: str = GET_REPO_PATH) -> int | bytes:
    """What the host answers: the body, or the status that refused it."""
    params = {"did": server.repo.did} if path != LIST_REPOS_PATH else {}
    transport = pq_tunnel_transport() if sealed else None
    async with httpx.AsyncClient(transport=transport) as client:
        answer = await client.get(f"http://127.0.0.1:{port}{path}", params=params)
    return answer.content if answer.status_code == 200 else answer.status_code


async def _until(frames, wanted: str) -> None:
    async with asyncio.timeout(10):
        async for frame in frames:
            _header, body = decode_frame(frame)
            if any(op["path"] == f"{NOTE}/{wanted}" for op in body.get("ops", [])):
                return
    raise AssertionError(f"{wanted} never came")


async def _no_tunnel_left() -> None:
    async with asyncio.timeout(5):
        while _sealed._carrying:
            await asyncio.sleep(0.01)


@pytest.mark.parametrize("ws", ["websockets", "websockets-sansio"])
async def test_a_private_repo_is_followed_over_it_through_a_restart(ws):
    server = await _server()
    await _admit(server)
    # bigger than any buffer between the two ends
    await _note(server, "long", "x" * 900_000)
    async with _serving(server, ws=ws) as port:
        source = _source(server, port, max_backoff=0.1)
        await source.open()
        frames = aiter(source)
        await _until(frames, "long")
        await _note(server, "live")
        await _until(frames, "live")
        assert await source.checkpoint(server.repo.did) == server.repo.export_car()
        source.advance(server.seq)
    await _note(server, "while-away")
    async with _serving(server, port, ws=ws):
        await _until(frames, "while-away")
        await source.close()
        await _no_tunnel_left()


async def test_serve_takes_both_kinds_of_connection():
    server = await _server()
    await _admit(server)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    task = asyncio.create_task(server.serve(port=port, log_level="error"))
    async with asyncio.timeout(10):
        while True:
            with contextlib.suppress(httpx.ConnectError):
                assert await _get(server, port, sealed=False) == 403
                break
            await asyncio.sleep(0.02)
    assert isinstance(await _get(server, port, sealed=True), bytes)
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


async def test_one_who_is_let_in_and_came_without_it_is_told_what_is_missing():
    server = await _server()
    told: asyncio.Queue = asyncio.Queue()

    @server.on_refused_read
    async def refused(read):
        told.put_nowait((read.caller, read.reason))

    async with _serving(server) as port:
        # a stranger is told nothing of it, whichever way it comes
        for sealed in (False, True):
            assert await _get(server, port, sealed=sealed) == 404
            assert await told.get() == (READER, "not-admitted")
        await _admit(server)
        assert await _get(server, port, sealed=False) == 403
        assert await told.get() == (READER, "post-quantum-required")
        # the firehose says it too, and closes as it does on any refusal
        source = _source(server, port, pq_tunnel=False)
        await source.open()
        async with asyncio.timeout(5):
            frame = await anext(aiter(source))
        assert b"PostQuantumRequired" in frame
        await source.close()
        # and a listing leaves it out, as it does for a stranger
        did = server.repo.did.encode()
        listed = [await _get(server, port, sealed=s, path=LIST_REPOS_PATH) for s in (False, True)]
        assert isinstance(listed[0], bytes)
        assert isinstance(listed[1], bytes)
        assert did not in listed[0]
        assert did in listed[1]


async def test_a_public_repo_on_the_same_port_is_anybodys():
    server = await _server()
    key = crypto.generate_keypair()
    board = await Repo.create(crypto.encode_did_key(key.public_key()), key)
    handle = await server.register(board, public=True)
    assert not handle.pq_tunnel  # a public repo asks nothing of its readers
    async with _serving(server) as port:
        for sealed in (False, True):
            assert isinstance(await _get(handle, port, sealed=sealed), bytes)


async def test_a_repo_that_does_not_ask_for_it_is_read_either_way():
    server = await _server(pq_tunnel=False)
    await _admit(server)
    async with _serving(server) as port:
        for sealed in (False, True):
            assert isinstance(await _get(server, port, sealed=sealed), bytes)


async def test_a_host_that_does_not_speak_it_is_an_error_that_says_so():
    server = await _server(pq_tunnel=False)
    await _admit(server)
    async with _serving(server, http="auto") as port:
        source = _source(server, port)
        with pytest.raises(ConnectionError, match="does not speak the post-quantum tunnel"):
            await source.open()
        assert "does not speak" in (source.health.reason or "")
        with pytest.raises(httpx.ConnectError, match="does not speak the post-quantum tunnel"):
            await source.checkpoint(server.repo.did)


async def test_a_host_that_hangs_up_is_an_error_that_says_so():
    async def hang_up(reader, writer):
        await reader.read(65536)
        writer.close()

    async with await asyncio.start_server(hang_up, "127.0.0.1", 0) as door:
        port = door.sockets[0].getsockname()[1]
        with pytest.raises(ConnectionError, match="does not speak the post-quantum tunnel"):
            await _sealed.seal(await _sealed.dial("127.0.0.1", port))


async def test_a_uvicorn_that_was_not_told_of_it_serves_no_repo_that_asks():
    server = await _server()
    await _admit(server)
    async with _serving(server, http="auto") as port:
        assert await _get(server, port, sealed=False) == 403


async def test_a_reader_cannot_claim_it():
    server = await _server()
    await _admit(server)
    async with _serving(server) as port, httpx.AsyncClient() as client:
        answer = await client.get(
            f"http://127.0.0.1:{port}{GET_REPO_PATH}",
            params={"did": server.repo.did, "fastatp.pq_tunnel": "true"},
            headers={"fastatp.pq_tunnel": "true", "state": "fastatp.pq_tunnel"},
        )
    assert answer.status_code == 403
    assert answer.json()["error"] == "PostQuantumRequired"


async def test_a_browser_on_the_web_is_not_asked_and_one_in_the_tunnel_is():
    server = await _server(
        identity_resolver=lambda conn: ResolvedCaller(READER, "signature", _browser=True)
    )
    await _admit(server)
    for address, status in (("203.0.113.9", 200), (overlay_address(WG_KEY), 403)):
        transport = httpx.ASGITransport(server.app, client=(address, 1234))
        async with httpx.AsyncClient(transport=transport, base_url="http://host") as client:
            answer = await client.get(GET_REPO_PATH, params={"did": server.repo.did})
        assert answer.status_code == status


async def test_a_connection_that_says_nothing_does_not_hold_up_the_end():
    server = await _server()
    begun = _core.PqTunnelSession().outgoing()[:40]
    async with _serving(server) as port:
        silent = await _sealed.dial("127.0.0.1", port)
        half = await _sealed.dial("127.0.0.1", port)
        await asyncio.get_running_loop().sock_sendall(half, begun)
        await asyncio.sleep(0.05)
        # _serving waits ten seconds for the server to stop, and no more
    silent.close()
    half.close()


async def test_an_event_loop_may_hand_over_a_bytearray(monkeypatch):
    """Python 3.11's own does on Windows, and no private repo was read there."""
    from fastatp.server.pq_tunnel import _Sealing

    received = _Sealing.data_received
    monkeypatch.setattr(
        _Sealing, "data_received", lambda self, data: received(self, bytearray(data))
    )
    server = await _server()
    await _admit(server)
    async with _serving(server) as port:
        assert isinstance(await _get(server, port, sealed=True), bytes)


async def test_noise_after_the_handshake_ends_the_connection():
    server = await _server()
    loop = asyncio.get_running_loop()
    async with _serving(server) as port:
        sock = await _sealed.dial("127.0.0.1", port)
        session = _core.PqTunnelSession()
        while not session.agreed:
            await loop.sock_sendall(sock, session.outgoing())
            session.receive(await loop.sock_recv(sock, 65536))
        await loop.sock_sendall(sock, session.outgoing() + b"\x17\x03\x03\x00\x20" + bytes(32))
        async with asyncio.timeout(5):
            while await loop.sock_recv(sock, 65536):
                pass
        sock.close()


async def test_a_connector_and_the_tunnel_work_together():
    server = await _server()
    await _admit(server)
    dialed: list[tuple[str, int]] = []

    async def connector(host: str, port: int) -> socket.socket:
        dialed.append((host, port))
        return await _sealed.dial(host, port)

    async with _serving(server) as port:
        source = _source(server, port, connector=connector)
        await source.open()
        assert await source.checkpoint(server.repo.did) == server.repo.export_car()
        await source.close()
        assert dialed == [("127.0.0.1", port)] * 2
        await _no_tunnel_left()


async def _liar(body: bytes, status: str = "200 OK"):
    """A host that answers anything with ``body``."""

    async def answer(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        head = f"HTTP/1.1 {status}\r\ncontent-length: {len(body)}\r\nconnection: close\r\n\r\n"
        writer.write(head.encode() + body)
        with contextlib.suppress(ConnectionError):
            await writer.drain()
        writer.close()

    return await asyncio.start_server(answer, "127.0.0.1", 0)


@pytest.mark.parametrize("own_connector", [False, True])
async def test_a_private_repos_picture_is_read_as_its_records_are(own_connector):
    server = await _server(storage=MemoryStorage(blobs=True))
    blob = server.repo.add_blob(b"a picture" * 100_000, "image/png")
    kwargs = {"connector": _sealed.dial} if own_connector else {}
    async with _serving(server) as port:
        source = _source(server, port, **kwargs)
        with pytest.raises(httpx.HTTPStatusError, match="status 404 RepoNotFound"):
            await source.blob(server.repo.did, blob.ref.ref, max_bytes=1_000_000)
        await _admit(server)
        note = {"$type": NOTE, "text": "look", "picture": blob.model_dump(by_alias=True)}
        await server.put_record(NOTE, "shown", note)
        await source.open()  # one that a follow has is asked as well
        frames = aiter(source)
        await _until(frames, "shown")
        mirror = RepoMirror(server.repo.did)
        await mirror.load_checkpoint(await source.checkpoint(server.repo.did))
        picture = mirror.get_record(NOTE, "shown")["picture"]["ref"]["$link"]
        got = await source.blob(server.repo.did, picture, max_bytes=900_000)
        assert got == b"a picture" * 100_000
        again = await source.blob(server.repo.did, CID.decode(picture), max_bytes=900_000)
        assert again == got
        with pytest.raises(RepoError, match="longer than 899999 bytes"):
            await source.blob(server.repo.did, picture, max_bytes=899_999)
        assert await source.blob(server.repo.did, CID.for_raw(b"none"), max_bytes=9) is None
        await _note(server, "after")
        await _until(frames, "after")  # and its subscription goes on
        await source.close()
        plain = _source(server, port, pq_tunnel=False, **kwargs)
        with pytest.raises(httpx.HTTPStatusError, match="status 403 PostQuantumRequired: ") as no:
            await plain.blob(server.repo.did, picture, max_bytes=900_000)
        assert no.value.response.status_code == 403
        await _no_tunnel_left()


async def test_a_picture_that_is_not_the_one_named_is_refused():
    did, asked = "did:key:zAny", CID.for_raw(b"a picture")
    for body, status, wanted in (
        (b"another", "200 OK", "is not what"),
        (b"x" * 100_000, "200 OK", "longer than 1000 bytes"),
        (b"\xff not json", "500 Oops", "status 500$"),
        (b'["a list"]', "500 Oops", "status 500$"),
        (
            b'{"error": "Bad\\nnews\\u2028today", "message": 7}',
            "400 No",
            "status 400 Bad news today$",
        ),
        (b"x" * 100_000, "502 Bad", "status 502$"),
    ):
        async with await _liar(body, status) as host:
            port = host.sockets[0].getsockname()[1]
            source = WebSocketFrameSource(f"ws://127.0.0.1:{port}{FIREHOSE_PATH}")
            error = RepoError if status == "200 OK" else httpx.HTTPStatusError
            with pytest.raises(error, match=wanted):
                await source.blob(did, asked, max_bytes=1000)
    with pytest.raises(ValueError, match="must not be negative"):
        await source.blob(did, CID.for_raw(b""), max_bytes=-1)
    with pytest.raises(RepoError, match="not a subscribeRepos address"):
        await WebSocketFrameSource("ws://127.0.0.1/other").blob(did, asked, max_bytes=1)


async def test_a_private_channel_asks_for_it_unless_told_not_to():
    server = await _server()
    app = PeerApp(server, wg_interface=MemoryWireGuardInterface())
    for said, asked in (({}, True), ({"pq_tunnel": False}, False)):
        channel = await app.open_private_channel(READER, issuer_wg_public_key=WG_KEY, **said)
        assert channel.handle.pq_tunnel is asked
        await channel.close()
    await app.aclose()


async def test_a_transport_need_not_be_asyncios_own():
    """uvloop's is not, and uvicorn uses uvloop where it is installed."""

    class Uvloops:
        def __init__(self) -> None:
            self.closed = False
            self.protocol: object = None

        def set_protocol(self, protocol: object) -> None:
            self.protocol = protocol

        def close(self) -> None:
            self.closed = True

    class Plain:
        def __init__(self, **_made_with: object) -> None:
            self.heard = b""

        def connection_made(self, _transport: object) -> None:
            pass

        def data_received(self, data: bytes) -> None:
            self.heard += data

    state = SimpleNamespace(connections=set())
    waiting, asked = Uvloops(), Uvloops()
    for transport in (waiting, asked):
        sealing = pq_tunnel_http(Plain)(server_state=state)
        sealing.connection_made(transport)
    sealing.data_received(b"GET /")
    assert isinstance(asked.protocol, Plain)
    assert asked.protocol.heard == b"GET /"
    # the one that said nothing is closed when uvicorn stops
    (left,) = state.connections
    left.shutdown()
    assert waiting.closed and not asked.closed


async def test_it_survives_the_pickling_uvicorn_does_to_start_a_process():
    server = await _server()
    await _admit(server)
    config = uvicorn.Config("tests:app", http=pq_tunnel_http())
    copied = pickle.loads(pickle.dumps(config)).http
    async with _serving(server, http=copied) as port:
        assert isinstance(await _get(server, port, sealed=True), bytes)


def test_it_is_not_read_at_a_wss_address():
    with pytest.raises(ValueError, match="ws:// address"):
        WebSocketFrameSource("wss://host.example/xrpc/x", pq_tunnel=True)


def test_an_address_in_the_tunnel_is_read_over_it_unasked():
    inside = overlay_address(WG_KEY)
    assert WebSocketFrameSource(f"ws://[{inside}]:8000/xrpc/x?did=y").pq_tunnel
    assert not WebSocketFrameSource(f"ws://[{inside}]/xrpc/x", pq_tunnel=False).pq_tunnel
    for outside in (
        f"wss://[{inside}]/xrpc/x",
        "ws://[fd5a:7a7f:9c3f::1]/xrpc/x",
        "ws://100.64.0.5:8000/xrpc/x",
        "ws://alice.example/xrpc/x",
        "ws://[not an address",
    ):
        assert not WebSocketFrameSource(outside).pq_tunnel, outside


async def test_a_proof_is_pushed_over_it_to_an_address_in_the_tunnel(monkeypatch):
    server = await _server()
    app = PeerApp(server)
    path = app.enable_push_intake()
    await _admit(server)
    proof = server.repo.prove(Capability.nsid, "reader")
    dialed: list[tuple[str, int]] = []
    dial = _sealed.dial
    async with _serving(server) as port:

        async def to_loopback(host: str, _port: int) -> socket.socket:
            dialed.append((host, _port))
            return await dial("127.0.0.1", port)

        monkeypatch.setattr(_sealed, "dial", to_loopback)
        inside = f"http://[{overlay_address(WG_KEY)}]:8000{path}"
        await push_proof(inside, proof)
        with pytest.raises(httpx.HTTPStatusError) as refused:
            await push_proof(inside, b"not a proof")
        assert refused.value.response.text
        assert dialed == [(overlay_address(WG_KEY), 8000)] * 2
    async with _serving(server, http="auto") as port:
        with pytest.raises(httpx.ConnectError, match="does not speak the post-quantum tunnel"):
            await push_proof(inside, proof)
    await app.aclose()


async def test_a_proof_is_pushed_through_a_connector_of_the_apps_own(monkeypatch):
    server = await _server()
    app = PeerApp(server)
    path = app.enable_push_intake()
    await _admit(server)
    proof = server.repo.prove(Capability.nsid, "reader")
    dialed: list[tuple[str, int]] = []
    async with _serving(server) as port:

        async def connector(host: str, asked: int) -> socket.socket:
            dialed.append((host, asked))
            return await _sealed.dial("127.0.0.1", port)

        sealed: list[int] = []  # how many had been dialed at each handshake
        seal = _sealed.seal

        async def counted(sock: socket.socket) -> socket.socket:
            sealed.append(len(dialed))
            return await seal(sock)

        monkeypatch.setattr(_sealed, "seal", counted)
        address = overlay_address(WG_KEY)
        # sealed because of its address, then in the open, then sealed by name
        await push_proof(f"http://[{address}]:8000{path}", proof, connector=connector)
        await push_proof(
            f"http://[{address}]:8000{path}", proof, connector=connector, pq_tunnel=False
        )
        await push_proof(f"http://board{path}", proof, connector=connector, pq_tunnel=True)
        assert dialed == [(address, 8000), (address, 8000), ("board", 80)]
        assert sealed == [1, 3]
        for scheme in ("ws", "wss"):  # refused, never sent in the open
            with pytest.raises(httpx.UnsupportedProtocol, match=f"not {scheme}://"):
                await push_proof(f"{scheme}://board{path}", proof, connector=connector)
        with pytest.raises(httpx.UnsupportedProtocol, match="http:// address"):
            await push_proof(f"https://board{path}", proof, pq_tunnel=True)
    await app.aclose()


async def test_httpx_and_websockets_of_ones_own_read_through_it():
    server = await _server()
    await _admit(server)
    await _note(server, "long", "x" * 900_000)
    did = server.repo.did
    async with _serving(server) as port:
        async with httpx.AsyncClient(transport=pq_tunnel_transport()) as client:
            url = f"http://127.0.0.1:{port}{GET_REPO_PATH}"
            answer = await client.get(url, params={"did": did})
            assert answer.content == server.repo.export_car()
            assert answer.headers["x-fastatp-seq"] == str(server.seq)
            with pytest.raises(httpx.UnsupportedProtocol, match="http:// address"):
                await client.get(url.replace("http", "https"))
        sock = await pq_tunnel_connect("127.0.0.1", port)
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={did}&cursor=0"
        async with websockets.connect(url, sock=sock) as ws:
            await _until(ws, "long")
        await _no_tunnel_left()


async def test_a_host_that_says_nothing_runs_out_of_time():
    done = asyncio.Event()

    async def silent(_reader, writer):
        await done.wait()
        writer.close()

    async with await asyncio.start_server(silent, "127.0.0.1", 0) as door:
        port = door.sockets[0].getsockname()[1]
        async with httpx.AsyncClient(transport=pq_tunnel_transport(), timeout=0.2) as client:
            with pytest.raises(httpx.ConnectTimeout):
                await client.get(f"http://127.0.0.1:{port}/")
        done.set()
