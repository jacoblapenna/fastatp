"""README, "Dispatch, reply, admit": a handler answers a request with a signed record."""

import asyncio
import contextlib
import socket

import uvicorn

from fastatp import Lexicon, Peer, PeerServer
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.server.peer_server import FIREHOSE_PATH


class InspectionRequest(Lexicon):
    nsid = "com.example.inspection.request"
    context_id: str
    asset: str


class InspectionResult(Lexicon):
    nsid = "com.example.inspection.result"
    context_id: str
    finding: str


async def a_server() -> PeerServer:
    """A peer server for a fresh did:key, which names its own key."""
    key = generate_keypair()
    return await PeerServer.create(Peer(did=encode_did_key(key.public_key()), signing_key=key))


@contextlib.asynccontextmanager
async def serving(server: PeerServer):
    """Serve a peer on a loopback port, and give the address of its firehose."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    uv = uvicorn.Server(uvicorn.Config(server.app, log_level="error"))
    task = asyncio.create_task(uv.serve(sockets=[sock]))
    while not uv.started:
        if task.done():
            task.result()  # the server failed to start: raise why, at once
            raise RuntimeError("the server stopped before it started")
        await asyncio.sleep(0.01)
    try:
        yield f"ws://127.0.0.1:{sock.getsockname()[1]}{FIREHOSE_PATH}"
    finally:
        uv.should_exit = True
        await task


async def main() -> None:
    server = await a_server()

    # docs: begin
    from fastatp import PeerApp
    from fastatp.tid import generate_tid

    app = PeerApp(server)  # a PeerServer for this peer's DID
    # for the private lines at the end, give it this peer's WireGuard interface too:
    #     from fastatp.authz import WgToolInterface
    #     app = PeerApp(server, wg_interface=WgToolInterface("wg0"))

    @app.on(InspectionRequest)  # your lexicon, in your namespace
    async def handle(req, ctx):
        # work happens on your clock: there is no call waiting on the other side
        result = InspectionResult(context_id=req.context_id, finding="within spec")
        await app.emit(InspectionResult.nsid, generate_tid(), result)  # a durable signed reply

    # a private, one-shot reply on an ephemeral channel only the requester can read.
    # The channel is reached through the app's WireGuard interface, and an app
    # built without one refuses:
    #     await app.reply_private(ctx, result, ttl=120)
    # consumer side, same call site as the public path, with the requester's own
    # WireGuard coordinates so the tool can admit it:
    #     reply = await agent.call(tool_did, req, reply_type=InspectionResult,
    #                              private=True, self_attestation=my_coords)
    # docs: end

    # a requester asks, over real sockets: its request is a record the tool
    # reads off the requester's firehose, and the answer is a record the
    # requester reads off the tool's
    agent = PeerApp(await a_server())
    async with serving(server) as tool_firehose, serving(agent.server) as agent_firehose:
        try:
            await app.follow(agent.did, firehose_url=agent_firehose)
            request = InspectionRequest(context_id=generate_tid(), asset="wellhead-7")
            reply = await agent.call(
                app.did,
                request,
                reply_type=InspectionResult,
                firehose_url=tool_firehose,
                timeout=10,
            )
        finally:
            await agent.aclose()
            await app.aclose()

    assert isinstance(reply, InspectionResult)
    assert (reply.context_id, reply.finding) == (request.context_id, "within spec")
    # the reply is a record in the tool's own repo, signed by its key
    assert len(server.repo.list_records(InspectionResult.nsid)) == 1


asyncio.run(main())
