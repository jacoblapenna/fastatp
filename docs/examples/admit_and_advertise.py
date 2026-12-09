"""docs/PEERAPP.md, "Conveniences & composition patterns": admit the sender,
advertise a lexicon, and a front desk that decides who reaches a worker."""

import asyncio
import contextlib
import socket

import uvicorn

from fastatp import Envelope, Lexicon, Peer, PeerApp, PeerServer, build_did_document
from fastatp.authz import (
    MemoryWireGuardInterface,
    WireGuardReconciler,
    build_wireguard_service,
    live_capabilities,
)
from fastatp.authz.wireguard import generate_wireguard_keypair
from fastatp.crypto import generate_keypair
from fastatp.server.peer_server import FIREHOSE_PATH

SCHEMA = "com.atproto.lexicon.schema"


class InspectionRequest(Lexicon):
    nsid = "com.example.inspection.request"
    context_id: str
    asset: str


class InternalReindex(Lexicon):
    nsid = "com.example.inspection.internalReindex"
    context_id: str


class AdmissionRequest(Lexicon):
    nsid = "com.example.inspection.admissionRequest"
    context_id: str
    purpose: str


def my_policy_accepts(ask: AdmissionRequest, issuer_did: str) -> bool:
    """The tool's policy for who reaches its worker; the front desk runs it.

    A stand-in for the builder's real policy, and not one to copy: it
    decides on ``purpose``, which the requester writes and can simply
    assert. A real policy rests on something the requester cannot say for
    itself: a capability record, a payment, a person's approval.
    """
    return ask.purpose == "inspection"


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


async def until(holds, what: str) -> None:
    for _ in range(500):
        if holds():
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"{what} did not come about")


async def main() -> None:
    documents = {}

    async def resolver(did: str):
        return documents.get(did)

    async def a_server(name: str, wg_public_key: str | None = None) -> PeerServer:
        """A peer server for a did:web, its document where this run resolves.
        The document names the peer's WireGuard key when it is given one."""
        did, key = f"did:web:{name}.example", generate_keypair()
        services = [build_wireguard_service(wg_public_key)] if wg_public_key else []
        documents[did] = build_did_document(
            did=did, signing_key=key.public_key(), extra_services=services
        )
        return await PeerServer.create(Peer(did=did, signing_key=key))

    def admitting(server: PeerServer) -> tuple[PeerApp, MemoryWireGuardInterface]:
        """An app that can admit: a reconciler over its WireGuard interface."""
        interface = MemoryWireGuardInterface()
        return PeerApp(server, WireGuardReconciler(server, interface, resolver)), interface

    tool_app, tool_interface = admitting(await a_server("tool"))
    worker_app, worker_interface = admitting(await a_server("worker"))
    frontdesk_app = PeerApp(await a_server("frontdesk"), resolver=resolver)

    # docs: begin
    # --- admitting the sender: reply-path bootstrapping -----------------------
    @tool_app.on(InspectionRequest)
    async def handle(req: InspectionRequest, ctx: Envelope) -> None:
        # Admit the sender so it can subscribe to THIS peer's firehose and hear
        # the reply. Without it a first-time sender isn't admitted to your
        # firehose and your response broadcasts where they can't reach it.
        # Admission is a sovereign act, so the handler says it: no flag does it
        # unasked. It grants subscribe on your WHOLE firehose (the DID/repo is
        # the boundary); for reply-only exposure, reply from a dedicated response
        # DID/repo instead.
        await tool_app.admit(ctx.issuer_did)
        ...

    # --- advertise + publish_schemas: opt-in public discovery -----------------
    # (shown apart; in one app a second @on for a lexicon replaces the first,
    # so put advertise=True on the handler above)
    @tool_app.on(InspectionRequest, advertise=True)  # this lexicon is public-facing
    async def handle_public(req: InspectionRequest, ctx: Envelope) -> None: ...

    @tool_app.on(InternalReindex)  # advertise defaults False -> NOT published
    async def handle_private(req: InternalReindex, ctx: Envelope) -> None: ...

    published = await tool_app.publish_schemas()
    # Writes a com.atproto.lexicon.schema record, keyed by the lexicon's NSID,
    # into this peer's repo for every advertise=True handler — and ONLY those. A tool routinely
    # supports lexicons it does NOT want to advertise (internal/admin/privileged),
    # so publication is per-lexicon opt-in, never "publish everything I handle".
    # Returns the schema docs so you can also post them to a bulletin board.

    # --- sovereign admission negotiation (edge business logic) ----------------
    # A tool sets its own admission policy: its front desk decides who reaches its private worker.
    # The front desk is a PUBLIC (ungated) peer; the worker firehose is admitted-only.
    @frontdesk_app.on(AdmissionRequest)
    async def consider(ask: AdmissionRequest, ctx: Envelope) -> None:
        if my_policy_accepts(ask, ctx.issuer_did):  # proof-of-need, payment, OAuth,
            await worker_app.admit(ctx.issuer_did)  # human approval — the tool's choice.
        # admit() adds the WireGuard peer; the requester can now reach the private
        # worker firehose. admit()/evict() wrap reconciler.grant/revoke. Whatever
        # policy runs here is this tool's edge business logic, never the substrate —
        # an OAuth check here gates nothing for any other peer (PHILOSOPHY.md).

    # docs: end

    # only the advertised lexicon was published, under its NSID
    assert published == [InspectionRequest.to_lexicon_json()]
    assert [rkey for rkey, _ in tool_app.server.repo.list_records(SCHEMA)] == [
        InspectionRequest.nsid
    ]

    # The page registers two handlers for one type to show two things, and the
    # later registration replaces the earlier. Put the admitting one back (still
    # advertised), so a request that really arrives reaches it
    tool_app.on(InspectionRequest, advertise=True)(handle)

    # the front desk's handler as the page has it, and a note of each ask it
    # has finished with, so a refusal can be looked at before the next ask
    considered: list[str] = []

    @frontdesk_app.on(AdmissionRequest)
    async def consider_and_note(ask: AdmissionRequest, ctx: Envelope) -> None:
        await consider(ask, ctx)
        considered.append(ask.context_id)

    # a requester whose document names its WireGuard key: what admit() reads
    _private, requester_key = generate_wireguard_keypair()
    requester = PeerApp(await a_server("requester", requester_key), resolver=resolver)
    async with serving(requester.server) as firehose:
        try:
            await tool_app.follow(requester.did, firehose_url=firehose)
            await frontdesk_app.follow(requester.did, firehose_url=firehose)

            # its request reaches the tool, and the handler admits it
            asked = InspectionRequest(context_id="request-1", asset="wellhead-7")
            await requester.emit(InspectionRequest.nsid, "request-1", asked)
            await until(lambda: requester_key in tool_interface.peers(), "the tool's admission")
            assert requester.did in live_capabilities(tool_app.server.repo)

            # the front desk turns away an ask its policy refuses: once it has
            # finished with it, the worker has admitted nobody
            idle = AdmissionRequest(context_id="ask-1", purpose="curiosity")
            await requester.emit(AdmissionRequest.nsid, "ask-1", idle)
            await until(lambda: "ask-1" in considered, "the front desk's refusal")
            assert not worker_interface.peers()
            assert not live_capabilities(worker_app.server.repo)

            # and it admits one it accepts to the worker: a peer other than itself
            good = AdmissionRequest(context_id="ask-2", purpose="inspection")
            await requester.emit(AdmissionRequest.nsid, "ask-2", good)
            await until(lambda: requester_key in worker_interface.peers(), "the worker's admission")
            assert list(live_capabilities(worker_app.server.repo)) == [requester.did]
            assert not live_capabilities(frontdesk_app.server.repo)
        finally:
            for app in (requester, tool_app, worker_app, frontdesk_app):
                await app.aclose()


asyncio.run(asyncio.wait_for(main(), 60))
