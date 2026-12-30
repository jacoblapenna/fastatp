"""docs/PEERAPP.md, "What is new from a peer you do not follow": ask a host
for the newest notes of a peer, and check that none was left out."""

import asyncio
import socket

import httpx
import uvicorn

from fastatp import Lexicon, Peer, PeerServer
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.peer import VerifiedNewest
from fastatp.tid import generate_tid


class Note(Lexicon):
    nsid = "com.example.assistant.note"
    text: str


# docs: begin
reader = Peer()


async def whats_new(host: str, did: str, seen: str | None) -> VerifiedNewest:
    """The newest 20 notes of `did`, asked of the host that serves it."""
    async with httpx.AsyncClient() as client:
        answer = await client.get(
            f"{host}/xrpc/com.fastatp.sync.getNewestRecords",
            params={"did": did, "collection": Note.nsid, "limit": 20},
        )
    answer.raise_for_status()
    newest = await reader.verify_newest(answer.content, Note.nsid, 20, expected_signer=did)
    if seen is not None and newest.rev < seen:
        raise ValueError("the host answered with an older copy than was seen before")
    return newest


# docs: end


async def main() -> None:
    key = generate_keypair()
    alice = Peer(did=encode_did_key(key.public_key()), signing_key=key)
    server = await PeerServer.create(alice)
    for n in range(30):
        await server.put_record(Note.nsid, generate_tid(), Note(text=f"note {n}"))

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    web = uvicorn.Server(uvicorn.Config(server.app, log_level="error"))
    serving = asyncio.create_task(web.serve(sockets=[sock]))
    while not web.started:
        if serving.done():
            serving.result()  # the server failed to start: raise why, at once
            raise RuntimeError("the server stopped before it started")
        await asyncio.sleep(0.01)
    host = f"http://127.0.0.1:{sock.getsockname()[1]}"
    try:
        newest = await whats_new(host, alice.did, None)
        texts = [one.record["text"] for one in newest.records]
        assert texts == [f"note {n}" for n in range(29, 9, -1)]
        assert newest.more and newest.rev == server.repo.rev

        later = generate_tid()  # a rev from after anything this host has
        try:
            await whats_new(host, alice.did, later)
        except ValueError:
            pass
        else:
            raise AssertionError("an old answer was taken for a new one")
    finally:
        web.should_exit = True
        await serving


asyncio.run(asyncio.wait_for(main(), 60))
