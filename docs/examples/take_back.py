"""docs/PEERAPP.md, "A device that serves nothing takes something back": a
did:key device pushes the proof of a note, then the proof that the note is
gone, and the old proof pushed again does not bring it back."""

import asyncio
import socket

import uvicorn

from fastatp import Envelope, Lexicon, Peer, PeerApp, PeerServer
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.peerapp import push_proof


class Note(Lexicon):
    nsid = "com.example.assistant.note"
    text: str


def a_peer() -> Peer:
    key = generate_keypair()
    return Peer(did=encode_did_key(key.public_key()), signing_key=key)


async def main() -> None:
    app = PeerApp(await PeerServer.create(a_peer()))
    intake = app.enable_push_intake()
    phone = await a_peer().create_repo()

    # docs: begin
    # the last word on each device's path: its rev, and the text, or None
    ledger: dict[tuple[str, str], tuple[str, str | None]] = {}

    def heard(did: str, path: str, rev: str, text: str | None) -> None:
        last = ledger.get((did, path))
        if last is None or rev > last[0]:
            ledger[did, path] = (rev, text)

    @app.on(Note)
    async def on_note(note: Note, mail: Envelope) -> None:
        heard(mail.issuer_did, f"{mail.collection}/{mail.rkey}", mail.rev, note.text)

    checker = Peer(resolver=app.resolver)

    async def take_back(proof: bytes, path: str) -> None:
        gone = await checker.verify_absent(proof, path)
        heard(gone.issuer_did, gone.path, gone.rev, None)

    # docs: end

    async def until(path: str, text: str) -> None:
        for _ in range(500):
            if ledger.get((phone.did, path), ("", None))[1] == text:
                return
            await asyncio.sleep(0.01)
        raise AssertionError(f"{path} was never heard")

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app.server.app, log_level="error"))
    serving = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started:
        if serving.done():
            serving.result()  # the server failed to start: raise why, at once
            raise RuntimeError("the server stopped before it started")
        await asyncio.sleep(0.01)
    url = f"http://127.0.0.1:{sock.getsockname()[1]}{intake}"
    try:
        # the phone serves nothing: it pushes the proof of what it wrote
        await phone.put_record(Note.nsid, "milk", Note(text="buy milk"))
        written = phone.prove(Note.nsid, "milk")
        await push_proof(url, written)
        await until(f"{Note.nsid}/milk", "buy milk")

        # then the proof that it is gone
        await phone.delete_record(Note.nsid, "milk")
        await take_back(phone.prove_absent(Note.nsid, "milk"), f"{Note.nsid}/milk")
        taken_back = (phone.did, f"{Note.nsid}/milk")
        assert ledger[taken_back] == (phone.rev, None)

        # the first proof is still sound, and pushed again it changes nothing
        await push_proof(url, written)
        await phone.put_record(Note.nsid, "eggs", Note(text="buy eggs"))
        await push_proof(url, phone.prove(Note.nsid, "eggs"))
        await until(f"{Note.nsid}/eggs", "buy eggs")
        await asyncio.sleep(0.2)
        assert ledger[taken_back][1] is None

        # written again after that, the note is the newer word
        await phone.put_record(Note.nsid, "milk", Note(text="oat milk"))
        await push_proof(url, phone.prove(Note.nsid, "milk"))
        await until(f"{Note.nsid}/milk", "oat milk")
    finally:
        server.should_exit = True
        await serving
        await app.aclose()


asyncio.run(asyncio.wait_for(main(), 60))
