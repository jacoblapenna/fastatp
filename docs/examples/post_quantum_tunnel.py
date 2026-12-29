"""docs/DIRECT.md: alice hosts a private room that is read over the
post-quantum tunnel only, and bob asks for it."""

import asyncio
import socket

import uvicorn

from fastatp import Lexicon, Peer, PeerApp, PeerServer
from fastatp.authz import Capability
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.peerapp import WebSocketFrameSource
from fastatp.repo.repo import Repo
from fastatp.server.peer_server import FIREHOSE_PATH
from fastatp.server.pq_tunnel import pq_tunnel_http


class Message(Lexicon):
    nsid = "com.example.chat.message"
    text: str


async def main() -> None:
    bob_key, room_key = generate_keypair(), generate_keypair()
    bob = PeerApp(
        await PeerServer.create(Peer(did=encode_did_key(bob_key.public_key()), signing_key=bob_key))
    )
    room = await Repo.create(encode_did_key(room_key.public_key()), room_key)
    alice_key = generate_keypair()
    alice = await PeerServer.create(
        Peer(did=encode_did_key(alice_key.public_key()), signing_key=alice_key),
        # stands in for the tunnel, which says who a connection is from
        identity_resolver=lambda _conn: bob.did,
    )
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    address = f"ws://127.0.0.1:{sock.getsockname()[1]}"

    # docs: begin
    # alice, the host: a private room, so it is read over the post-quantum
    # tunnel only
    handle = await alice.register(room, public=False)

    # bob, the reader, at an address of a tunnel they set up themselves
    firehose = f"{address}{FIREHOSE_PATH}?did={room.did}"
    source = WebSocketFrameSource(firehose, pq_tunnel=True, keep_trying=True)
    await bob.follow(room.did, source=source)
    # docs: end

    await handle.put_record(Capability.nsid, "bob", Capability(subject=bob.did))
    await handle.put_record(Message.nsid, "hello", Message(text="hello"))
    config = uvicorn.Config(alice.app, http=pq_tunnel_http(), log_level="error")
    server = uvicorn.Server(config)
    serving = asyncio.create_task(server.serve(sockets=[sock]))
    async with asyncio.timeout(20):
        while (copy := bob.mirror(room.did)) is None or not copy.list_records(Message.nsid):
            await asyncio.sleep(0.01)
    await bob.aclose()
    server.should_exit = True
    await serving


if __name__ == "__main__":
    asyncio.run(main())
