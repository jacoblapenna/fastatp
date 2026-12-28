"""A Python peer on a real WireGuard interface, answering and asking
privately (ADR 0012).

    python -m tests._wg_channel_peer <interface> <port> <endpoint>

The same peer as ``fastatp-cross channel`` (``rust/crates/fastatp-cross/
src/channel.rs``), line for line on the wire: a ``PeerApp`` on the
interface, driven through the ``wg`` tool, serving its repo on every address
at the port. It prints one JSON line (``did``, ``wg``: the interface's own
key), answers an ask it hears in a private channel (``replied``), and does
what each line of stdin says:

    follow <did> <firehose_url>
    call <did> <firehose_url> <channel_url> <context>

``tests/_wg_channel_scenario.py`` runs one of each inside a network
namespace. No pytest here: it runs as a module in the namespace.
"""

from __future__ import annotations

import asyncio
import json
import socket
import sys

import uvicorn

from fastatp import Peer, PeerApp, PeerServer, TunnelIdentityResolver
from fastatp.authz import WgToolInterface
from fastatp.authz.attestation import build_attestation
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.lexicon import Lexicon
from fastatp.server.pq_tunnel import pq_tunnel_http


class Ask(Lexicon):
    nsid = "com.example.crossChannelAsk"
    context_id: str


class Answer(Lexicon):
    nsid = "com.example.crossChannelAnswer"
    context_id: str


def say(**what: object) -> None:
    print(json.dumps(what), flush=True)


async def main(interface: str, port: int, endpoint: str) -> int:
    key = generate_keypair("k256")
    did = encode_did_key(key.public_key())
    # callers are named by the tunnel address they come from: asked for, never assumed
    server = await PeerServer.create(
        Peer(did=did, signing_key=key), identity_resolver=TunnelIdentityResolver()
    )
    tunnel = WgToolInterface(interface)

    # a did:key resolves from its own name: nothing is asked of this
    async def resolver(_did: str):
        return None

    app = PeerApp(server, resolver=resolver, wg_interface=tunnel, channel_endpoint=endpoint)
    answered: asyncio.Queue = asyncio.Queue()

    # an ask is answered in a channel only its sender reads
    @app.on(Ask)
    async def on_ask(record, envelope):
        channel = await app.reply_private(
            envelope, Answer(context_id=record.context_id), self_attestation_timeout=20.0
        )
        say(replied=record.context_id, channel=channel.did)

    @app.on(Answer)
    async def on_answer(record, envelope):
        await answered.put((record.context_id, envelope.issuer_did))

    # every address: the public repo is read over the underlay, and a channel
    # through the tunnel
    # (asyncio binds "::" for IPv6 alone, so each family gets its own socket)
    listening = []
    for family, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        bound = socket.socket(family, socket.SOCK_STREAM)
        bound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            bound.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        bound.bind((host, port))
        listening.append(bound)
    uv = uvicorn.Server(uvicorn.Config(server.app, http=pq_tunnel_http(), log_level="error"))
    serving = asyncio.create_task(uv.serve(sockets=listening))
    while not uv.started:
        if serving.done():
            serving.result()
        await asyncio.sleep(0.01)
    say(did=did, wg=app.wg_public_key())

    loop = asyncio.get_running_loop()
    try:
        while line := (await loop.run_in_executor(None, sys.stdin.readline)).strip():
            match line.split(" "):
                case ["follow", peer, url]:
                    await app.follow(peer, firehose_url=url)
                    say(following=peer)
                case ["call", peer, url, channel_url, context]:
                    # how this app is reached: its interface's own key
                    of_itself = build_attestation(
                        context_id=context,
                        ephemeral_did=did,
                        wg_public_key=app.wg_public_key(),
                        expires_at="2099-01-01T00:00:00.000Z",
                    )
                    reply = await app.call(
                        peer,
                        Ask(context_id=context),
                        reply_type=Answer,
                        timeout=60.0,
                        firehose_url=url,
                        private=True,
                        self_attestation=of_itself,
                        channel_firehose_url=channel_url,
                    )
                    _, by = await asyncio.wait_for(answered.get(), timeout=10.0)
                    say(answered=reply.context_id, by=by)
                case _:
                    print(f"unknown command: {line}", file=sys.stderr)
                    return 2
    finally:
        await app.aclose()
        uv.should_exit = True
        await serving
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], int(sys.argv[2]), sys.argv[3])))
