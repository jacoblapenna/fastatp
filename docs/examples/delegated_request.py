"""docs/PEERAPP.md, "Many devices, one repo": the phone asks, the Pi signs.
A delegated device's request is written; an undelegated one's is not; and
a device whose delegation was deleted is refused at its next request."""

import asyncio
import contextlib
import socket

import uvicorn

from fastatp import Envelope, Lexicon, Peer, PeerApp, PeerServer, build_did_document
from fastatp.authz import Delegation
from fastatp.crypto import generate_keypair
from fastatp.server.peer_server import FIREHOSE_PATH
from fastatp.tid import generate_tid


class Request(Lexicon):
    nsid = "com.example.assistant.request"
    text: str


class Note(Lexicon):
    nsid = "com.example.assistant.note"
    text: str
    asked_by: str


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

    async def an_app(name: str) -> PeerApp:
        """An app over a did:web, its document where this run resolves."""
        did, key = f"did:web:{name}.example", generate_keypair()
        documents[did] = build_did_document(did=did, signing_key=key.public_key())
        return PeerApp(await PeerServer.create(Peer(did=did, signing_key=key)), resolver=resolver)

    app, phone, stranger = await an_app("pi"), await an_app("phone"), await an_app("stranger")
    # the Pi vouches for the phone: a record in the Pi's own repo, until deleted
    await app.emit(Delegation.nsid, "phone", Delegation(issuer=app.did, subject=phone.did))
    asked: list[str] = []

    # docs: begin
    @app.on(Request)
    async def on_request(request: Request, mail: Envelope) -> None:
        if await app.speaks_for(mail.issuer_did, app.did):
            note = Note(text=request.text, asked_by=mail.issuer_did)
            await app.emit(Note.nsid, generate_tid(), note)
        # docs: end
        asked.append(mail.rkey)

    def notes() -> list[tuple[str, str]]:
        """The notes in the Pi's repo, as (what was asked, who asked it)."""
        repo = app.server.repo
        held = [repo.get_record(Note.nsid, rkey) for rkey, _ in repo.list_records(Note.nsid)]
        return [(note["text"], note["asked_by"]) for note in held if note]

    async with (
        serving(phone.server) as phone_firehose,
        serving(stranger.server) as stranger_firehose,
    ):
        try:
            await app.follow(phone.did, firehose_url=phone_firehose)
            await app.follow(stranger.did, firehose_url=stranger_firehose)

            # the phone is delegated: its request is written, in the Pi's repo
            await phone.emit(Request.nsid, "ask-1", Request(text="water the plants"))
            await until(lambda: "ask-1" in asked, "the phone's first request")
            written = [("water the plants", phone.did)]
            assert notes() == written

            # a device nobody delegated is not
            await stranger.emit(Request.nsid, "ask-2", Request(text="open the door"))
            await until(lambda: "ask-2" in asked, "the stranger's request")
            assert notes() == written

            # the delegation deleted, the phone is refused at its next request
            await app.server.delete_record(Delegation.nsid, "phone")
            await phone.emit(Request.nsid, "ask-3", Request(text="water them again"))
            await until(lambda: "ask-3" in asked, "the phone's request after its delegation")
            assert notes() == written
        finally:
            for each in (app, phone, stranger):
                await each.aclose()


asyncio.run(asyncio.wait_for(main(), 60))
