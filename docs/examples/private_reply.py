"""docs/PEERAPP.md, "The private-response pattern": a reply only its asker reads."""

import asyncio
import contextlib
import socket

import uvicorn

import fastatp.peerapp
from fastatp import Lexicon, Peer, PeerApp, PeerServer, TunnelIdentityResolver
from fastatp.authz import MemoryWireGuardInterface, overlay_address
from fastatp.authz.attestation import Attestation, build_attestation
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.server.peer_server import FIREHOSE_PATH
from fastatp.server.pq_tunnel import pq_tunnel_http
from fastatp.tid import generate_tid


class InspectionRequest(Lexicon):
    nsid = "com.example.inspection.request"
    context_id: str
    asset: str


class InspectionResult(Lexicon):
    nsid = "com.example.inspection.result"
    context_id: str
    finding: str


async def a_server(**server_options) -> PeerServer:
    """A peer server for a fresh did:key, which names its own key."""
    key = generate_keypair()
    peer = Peer(did=encode_did_key(key.public_key()), signing_key=key)
    return await PeerServer.create(peer, **server_options)


@contextlib.asynccontextmanager
async def serving(server: PeerServer):
    """Serve a peer on a loopback port, and give its address."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    uv = uvicorn.Server(uvicorn.Config(server.app, http=pq_tunnel_http(), log_level="error"))
    task = asyncio.create_task(uv.serve(sockets=[sock]))
    while not uv.started:
        if task.done():
            task.result()  # the server failed to start: raise why, at once
            raise RuntimeError("the server stopped before it started")
        await asyncio.sleep(0.01)
    try:
        yield f"ws://127.0.0.1:{sock.getsockname()[1]}"
    finally:
        uv.should_exit = True
        await task


@contextlib.contextmanager
def tunnel(to_overlay: str, listener: str, from_overlay: str):
    """Stand in for the WireGuard tunnel this run does not have.

    A channel is asked for at its host's overlay address, which only a
    tunnel reaches. Here a connection to that address is carried to the
    host's loopback listener instead, and says the overlay address it came
    from, which is what the kernel would have checked by the caller's key.
    """
    real = fastatp.peerapp.WebSocketFrameSource

    class ThroughTheTunnel(real):
        def __init__(self, url: str, *args, **kwargs) -> None:
            inside = f"ws://[{to_overlay}]"
            if url.startswith(inside):
                url = f"{listener}{url[len(inside) :]}&from={from_overlay}"
                kwargs["pq_tunnel"] = True  # as at any address in the tunnel
            super().__init__(url, *args, **kwargs)

    fastatp.peerapp.WebSocketFrameSource = ThroughTheTunnel
    try:
        yield
    finally:
        fastatp.peerapp.WebSocketFrameSource = real


async def main(running: contextlib.AsyncExitStack) -> None:
    # the service: its doorman names a caller by the tunnel address it comes from.
    # NEVER COPY THIS source_address: it is this run's stand-in for the tunnel
    # (see ``tunnel`` above), and it believes a ``from`` the caller wrote into
    # the query, which proves nothing. A real doorman reads the source address
    # of the connection itself, which the tunnel vouches for: WireGuard only
    # delivers a packet from an address to the peer whose key holds it.
    doorman = TunnelIdentityResolver(source_address=lambda conn: conn.query_params.get("from"))
    tool_interface = MemoryWireGuardInterface()
    app = PeerApp(await a_server(identity_resolver=doorman), wg_interface=tool_interface)
    tool_did = app.did

    # the asker, and how it is reached: its own interface's key
    agent_interface = MemoryWireGuardInterface()
    agent = PeerApp(await a_server(), wg_interface=agent_interface)
    request = InspectionRequest(context_id=generate_tid(), asset="wellhead-7")
    my_coords = build_attestation(
        context_id=request.context_id,
        ephemeral_did=agent.did,
        wg_public_key=agent.wg_public_key(),
        expires_at="2999-01-01T00:00:00Z",
    )

    tool_at = await running.enter_async_context(serving(app.server))
    agent_at = await running.enter_async_context(serving(agent.server))
    running.push_async_callback(app.aclose)
    running.push_async_callback(agent.aclose)
    tool_overlay = overlay_address(app.wg_public_key())
    running.enter_context(tunnel(tool_overlay, tool_at, overlay_address(agent.wg_public_key())))
    # each follows the other's public firehose: the request and the asker's
    # coordinates go one way, the attestation comes back the other
    await app.follow(agent.did, firehose_url=f"{agent_at}{FIREHOSE_PATH}")
    await agent.follow(tool_did, firehose_url=f"{tool_at}{FIREHOSE_PATH}")

    # docs: begin
    # Producer — one call spins the channel, admits the issuer by key, writes the
    # reply into it, and publishes the signed attestation. The channel is reached
    # through the app's WireGuard interface, PeerApp(server, wg_interface=...);
    # an app built without one raises EnforcementError here:
    @app.on(InspectionRequest)
    async def handle(req, ctx):
        result = InspectionResult(context_id=req.context_id, finding="within spec")
        await app.reply_private(ctx, result, ttl=120)

    # Consumer — same call site as the public path:
    reply = await agent.call(
        tool_did, request, reply_type=InspectionResult, private=True, self_attestation=my_coords
    )
    # docs: end

    assert isinstance(reply, InspectionResult)
    assert (reply.context_id, reply.finding) == (request.context_id, "within spec")
    # the reply is in a channel of its own, not in the service's public repo
    (channel_did,) = [did for did in app.server.hosts() if did != tool_did]
    assert app.server.repo.list_records(InspectionResult.nsid) == []
    assert len(app.server.hosted_repo(channel_did).list_records(InspectionResult.nsid)) == 1
    # what the public repo says is where the channel is, and nothing more
    assert len(app.server.repo.list_records(Attestation.nsid)) == 1
    # each end has the other's interface key as its one peer
    assert list(tool_interface.peers()) == [agent.wg_public_key()]
    assert list(agent_interface.peers()) == [app.wg_public_key()]


async def run() -> None:
    """Whatever ``main`` started is stopped when it is done: the apps, then
    the listeners."""
    async with contextlib.AsyncExitStack() as running:
        await main(running)


asyncio.run(asyncio.wait_for(run(), 60))
