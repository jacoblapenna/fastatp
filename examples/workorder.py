"""The workload pattern on PeerApp, end to end — runnable without root.

An **agent** peer and a **tool** peer, each its own DID / repo / PeerServer /
reconciler, cross-admit, and exchange the developer's OWN lexicons (defined
here in ``com.example.*`` — FastATP ships none of these). The agent asks the
tool to do a job; the tool acknowledges (a liveness signal), does the work, and
returns a result; the agent correlates both by ``context_id``. Then the agent
evicts the tool (the bilateral kill switch) and a further request never lands.

This is the async, signed, provenance-carrying substitute for "call a tool and
block": no connection is held, every record is a signed durable object, and the
tool's reply is verifiable by anyone against the tool's DID.

Everything but the tunnel is real: signed records, did:web resolution over
HTTP, and each peer's gated firehose served on a socket, where the doorman
lets a reader in only while the peer's capability record for it is present.
The tunnel is simulated so this runs without root: the WireGuard interface
is the in-memory one, and a reader names itself with ``?as=``, where a
deployed peer knows it by the tunnel it arrived through. Kernel enforcement
is proven separately in tests/test_wireguard_netns.py.

Run: python examples/workorder.py
"""

import asyncio
import base64
import socket
from datetime import UTC, datetime
from urllib.parse import urlencode

import uvicorn

from fastatp import DIDServer, Peer, PeerApp, PeerServer, WebResolver, build_did_document
from fastatp.authz import MemoryWireGuardInterface, WireGuardReconciler, build_wireguard_service
from fastatp.crypto import generate_keypair
from fastatp.exceptions import FirehoseErrorFrame
from fastatp.lex.types import Datetime, Tid
from fastatp.lexicon import Lexicon
from fastatp.server.peer_server import FIREHOSE_PATH
from fastatp.tid import generate_tid

# --- the developer's own lexicons (com.example.*, not shipped by FastATP) -----


class InspectionRequest(Lexicon):
    nsid = "com.example.ops.inspectionRequest"
    context_id: Tid
    asset: str


class InspectionAck(Lexicon):
    nsid = "com.example.ops.inspectionAck"
    context_id: Tid
    at: Datetime


class InspectionResult(Lexicon):
    nsid = "com.example.ops.inspectionResult"
    context_id: Tid
    finding: str


def now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _as_resolver(conn):
    # loopback stand-in for WireGuard cryptokey routing: a connection's identity
    # is the DID it presents via ?as= (in production this is the unspoofable
    # source tunnel IP the kernel bound at handshake).
    return conn.query_params.get("as")


def _reading(firehose, did, *, as_):
    """``did``'s gated firehose, as the reader ``as_`` reaches it."""
    return f"{firehose}?{urlencode({'did': did, 'as': as_})}"


def _bind():
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    return sock, sock.getsockname()[1]


async def _serve(app, sock):
    uv = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    task = asyncio.create_task(uv.serve(sockets=[sock]))  # keep the bound socket: no rebind race
    while not uv.started:
        await asyncio.sleep(0.01)
    return uv, task


def _documents(doc):
    async def resolver(slug):
        return doc if slug == "" else None

    return resolver


async def main() -> None:
    sock_a, port_a = _bind()
    sock_t, port_t = _bind()
    did_agent = f"did:web:localhost%3A{port_a}"
    did_tool = f"did:web:localhost%3A{port_t}"
    sk_a, sk_t = generate_keypair("k256"), generate_keypair("p256")
    wg_a, wg_t = base64.b64encode(b"\x01" * 32).decode(), base64.b64encode(b"\x02" * 32).decode()

    doc_a = build_did_document(
        did=did_agent,
        signing_key=sk_a.public_key(),
        extra_services=[build_wireguard_service(wg_a)],
    )
    doc_t = build_did_document(
        did=did_tool,
        signing_key=sk_t.public_key(),
        extra_services=[build_wireguard_service(wg_t)],
    )
    # each peer's did:web documents, where its DID says they are
    served = [
        await _serve(DIDServer(domain=f"localhost:{port}", resolver=_documents(doc)).app, sock)
        for doc, port, sock in ((doc_a, port_a, sock_a), (doc_t, port_t, sock_t))
    ]
    resolver = WebResolver()

    # each peer's firehose, gated: public=False, so the doorman admits a
    # reader only while a capability record for it is in the peer's repo
    async def gated_peer(did, key):
        server = await PeerServer.create(
            Peer(did=did, signing_key=key),
            public=False,
            pq_tunnel=False,  # on loopback, with no WireGuard tunnel for it to be inside
            identity_resolver=_as_resolver,
            warn_on_proxy=False,  # loopback on purpose: the ?as= stand-in names the reader
        )
        sock, port = _bind()
        served.append(await _serve(server.app, sock))
        return server, f"ws://127.0.0.1:{port}{FIREHOSE_PATH}"

    agent_srv, agent_hose = await gated_peer(did_agent, sk_a)
    agent = PeerApp(
        agent_srv,
        WireGuardReconciler(agent_srv, MemoryWireGuardInterface(), resolver),
        resolver=resolver,
    )
    tool_srv, tool_hose = await gated_peer(did_tool, sk_t)
    tool = PeerApp(
        tool_srv,
        WireGuardReconciler(tool_srv, MemoryWireGuardInterface(), resolver),
        resolver=resolver,
    )

    # the tool's handler: acknowledge (liveness), work, return a result
    @tool.on(InspectionRequest)
    async def inspect(req: InspectionRequest, ctx) -> None:
        ack = InspectionAck(context_id=req.context_id, at=now())
        await tool.emit(InspectionAck.nsid, generate_tid(), ack)
        await asyncio.sleep(0.05)  # "the work"
        await tool.emit(
            InspectionResult.nsid,
            generate_tid(),
            InspectionResult(context_id=req.context_id, finding=f"{req.asset}: nominal"),
        )

    # the tool's say when a peer it follows refuses it: a gated repo answers
    # a reader it no longer admits with RepoNotFound, which by default reads
    # as "fetch the whole repo again"; for this tool it means it was evicted
    @tool.on_refusal("producer-error")
    async def cut_off(refusal) -> str:
        if isinstance(refusal.error, FirehoseErrorFrame) and refusal.error.error == "RepoNotFound":
            print(f"tool: {refusal.did} no longer admits it; unfollowing")
            return "unfollow"
        return "recover"

    # mutual admission: tool may reach agent (to reply), agent may reach tool (to ask)
    await agent.admit(did_tool)
    await tool.admit(did_agent)
    # each follows the other from the start of its firehose (cursor 0), so
    # it holds the whole repo and every commit after builds on what it has
    await tool.follow(
        did_agent, firehose_url=_reading(agent_hose, did_agent, as_=did_tool), start_cursor=0
    )
    await agent.follow(
        did_tool, firehose_url=_reading(tool_hose, did_tool, as_=did_agent), start_cursor=0
    )
    print(f"agent {did_agent}")
    print(f"tool  {did_tool}")
    print("mutually admitted; each following the other's gated firehose")

    # the agent correlates the ack (liveness) as it streams, and calls for the result
    ctx = generate_tid()
    acks: list[str] = []

    @agent.on(InspectionAck)
    async def on_ack(ack: InspectionAck, _ctx) -> None:
        acks.append(ack.context_id)
        print(f"agent saw ACK for {ack.context_id} (tool is alive and working)")

    result = await agent.call(
        did_tool,
        InspectionRequest(context_id=ctx, asset="pump-7"),
        reply_type=InspectionResult,
        firehose_url=_reading(tool_hose, did_tool, as_=did_agent),
        timeout=5,
    )
    assert acks == [ctx], "liveness: the ack must precede the result"
    print(f"agent got RESULT: {result.finding!r} (correlated by context_id {ctx})")

    # the bilateral kill switch: evict the tool; a new request never lands. The
    # revocation is a signed audit record on the grantor's (agent's) firehose.
    from fastatp.authz import Revocation

    await agent.evict(did_tool)
    agent_revs = agent_srv.repo.list_records(Revocation.nsid)
    print(f"agent evicted tool; revocation audit record on agent's firehose: {agent_revs[0][0]}")

    try:
        await agent.call(
            did_tool,
            InspectionRequest(context_id=generate_tid(), asset="pump-8"),
            reply_type=InspectionResult,
            firehose_url=_reading(tool_hose, did_tool, as_=did_agent),
            timeout=1.0,
        )
        raise SystemExit("BUG: reply arrived after eviction")
    except TimeoutError:
        print("post-eviction request timed out locally — the doorman no longer lets the tool read")

    await agent.aclose()
    await tool.aclose()
    await resolver.aclose()
    for uv, task in served:
        uv.should_exit = True
        await task
    print("done: admitted, asked, verified reply, evicted, unreachable.")


if __name__ == "__main__":
    asyncio.run(main())
