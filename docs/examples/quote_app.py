"""docs/PEERAPP.md, "The PeerApp API to build": a handler answers a quote request."""

import asyncio
import contextlib
import socket

import uvicorn

from fastatp import Peer, PeerServer
from fastatp.authz import MemoryWireGuardInterface, WireGuardReconciler
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.server.peer_server import FIREHOSE_PATH


def quote(req) -> str:
    """The developer's own pricing."""
    return "1.0842" if req.pair == "EURUSD" else "0"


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


async def no_documents(did: str):
    """This run's peers are did:keys, which need no document resolved."""
    return None


async def main() -> None:
    server = await a_server()
    reconciler = WireGuardReconciler(server, MemoryWireGuardInterface(), no_documents)

    # docs: begin
    from fastatp import Envelope, Lexicon, PeerApp
    from fastatp.lex.types import Tid
    from fastatp.tid import generate_tid

    # The developer defines their OWN records (their namespace, not ours):
    class QuoteRequest(Lexicon):
        nsid = "com.acme.fx.quoteRequest"
        context_id: Tid
        pair: str
        notional: int

    class Quote(Lexicon):
        nsid = "com.acme.fx.quote"
        context_id: Tid
        price: str

    # The framework we ship:
    app = PeerApp(server, reconciler)  # one DID's PeerServer + reconciler

    @app.on(QuoteRequest)  # dispatch by $type — any Lexicon subclass
    async def price_it(req: QuoteRequest, ctx: Envelope) -> None:
        # ctx: issuer_did, record_cid, received_at — the record is already
        # verified (commit signature, MST membership, rotation-key ban)
        # and parsed. The handler just does work.
        await app.emit(
            "com.acme.fx.quote", generate_tid(), Quote(context_id=req.context_id, price=quote(req))
        )

    # docs: end

    # a requester asks over real sockets, and the quote comes back as a
    # record in the app's repo
    requester = PeerApp(await a_server())
    async with serving(server) as app_firehose, serving(requester.server) as requester_firehose:
        try:
            await app.follow(requester.did, firehose_url=requester_firehose)
            asked = QuoteRequest(context_id=generate_tid(), pair="EURUSD", notional=1_000_000)
            reply = await requester.call(
                app.did, asked, reply_type=Quote, firehose_url=app_firehose, timeout=10
            )
        finally:
            await requester.aclose()
            await app.aclose()

    assert isinstance(reply, Quote)
    assert (reply.context_id, reply.price) == (asked.context_id, "1.0842")
    assert len(server.repo.list_records(Quote.nsid)) == 1


asyncio.run(asyncio.wait_for(main(), 60))
