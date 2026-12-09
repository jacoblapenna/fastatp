"""README, "Handlers": the builder decides what follows a refusal, and a deprecated key."""

import asyncio
import contextlib
import socket
import warnings

import uvicorn

from fastatp import Lexicon, Peer, PeerApp, PeerServer, build_did_document, crypto
from fastatp.server.peer_server import FIREHOSE_PATH

IMPOSTOR = "did:web:impostor.example"
MIGRATING = "did:web:migrating.example"
LAGGARD = "did:web:laggard.example"

# the peers this builder still listens to while they move off a deprecated key
STILL_MIGRATING = {MIGRATING}


class Note(Lexicon):
    nsid = "com.example.note"
    text: str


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

    async def producer(did: str, *, published_key=None) -> PeerServer:
        """A peer server for ``did``, whose document names ``published_key``
        (its own key, unless the document is to name another)."""
        key = crypto.generate_keypair()
        named = (published_key or key).public_key()
        documents[did] = build_did_document(did=did, signing_key=named)
        return await PeerServer.create(Peer(did=did, signing_key=key))

    me = crypto.generate_keypair()
    own = Peer(did=crypto.encode_did_key(me.public_key()), signing_key=me)
    app = PeerApp(await PeerServer.create(own), resolver=resolver)

    # docs: begin
    strikes: dict[str, int] = {}

    @app.on_refusal("bad-signature")  # one handler, one kind of refusal
    async def react(refusal):
        strikes[refusal.did] = strikes.get(refusal.did, 0) + 1
        return "unfollow" if strikes[refusal.did] >= 3 else "ignore"

    @app.on_deprecated_key("commit")  # a key type the library has deprecated
    async def decide(seen):
        return seen.did in STILL_MIGRATING  # True admits, False refuses

    # docs: end

    heard: list[tuple[str, str]] = []

    @app.on(Note)
    async def note(record, ctx):
        heard.append((ctx.issuer_did, record.text))

    # a peer whose document names a key it does not sign with: every commit
    # of its is a bad signature. Three strikes, and the app lets go of it
    impostor = await producer(IMPOSTOR, published_key=crypto.generate_keypair())
    async with serving(impostor) as firehose:
        await app.follow(IMPOSTOR, firehose_url=firehose)
        written = 0
        while strikes.get(IMPOSTOR, 0) < 3:
            written += 1
            before = strikes.get(IMPOSTOR, 0)
            await impostor.put_record(Note.nsid, f"n{written}", Note(text="forged"))
            await until(lambda b=before: strikes.get(IMPOSTOR, 0) > b, "a strike")
        # unfollowed: what the impostor writes now is not even refused
        await impostor.put_record(Note.nsid, "late", Note(text="forged"))
        await asyncio.sleep(0.2)
        assert strikes == {IMPOSTOR: 3}
        assert heard == []  # and no answer made a refused commit count

    # No key type is deprecated today, so `decide` would never be asked. Say
    # the default one is, as the library will on the day one is on its way out
    retired = crypto.SIGNING_ALGORITHM
    crypto._successor = {retired: "the-next-one"}.get
    warnings.simplefilter("ignore", DeprecationWarning)
    migrating, laggard = await producer(MIGRATING), await producer(LAGGARD)
    async with serving(migrating) as one, serving(laggard) as other:
        await app.follow(MIGRATING, firehose_url=one)
        await app.follow(LAGGARD, firehose_url=other)
        await laggard.put_record(Note.nsid, "a", Note(text="from the laggard"))
        await migrating.put_record(Note.nsid, "a", Note(text="still migrating"))
        await until(lambda: heard, "the admitted peer's note")
        await asyncio.sleep(0.2)
        # the peer on the list is heard; the other's commits are refused
        assert heard == [(MIGRATING, "still migrating")]
        await app.aclose()


asyncio.run(main())
