"""docs/DIRECT.md: an app introduces alice and bob, steps aside, and their two
peers go on talking with nothing between them."""

import asyncio
import contextlib
import gc
import socket
import tempfile
from collections.abc import Callable
from pathlib import Path

import uvicorn

from fastatp import (
    Envelope,
    Lexicon,
    Peer,
    PeerApp,
    PeerServer,
    TunnelIdentityResolver,
    default_resolver,
)
from fastatp.authz import MemoryWireGuardInterface, WireGuardReconciler, overlay_address
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.identity import Identity
from fastatp.lex.types import Bytes, Did
from fastatp.server.peer_server import RepoHandle
from fastatp.tid import generate_tid


# docs: begin
# --- the records: yours, in your namespace ------------------------------------
class Offer(Lexicon):
    """The app to two people: would you like to meet?"""

    nsid = "com.example.meet.offer"
    between: list[Did]


class Yes(Lexicon):
    """One peer's answer: here is the room I made for the other, and my tunnel."""

    nsid = "com.example.meet.yes"
    to: Did
    room: Did
    wg_key: str
    endpoint: str | None = None  # host:port, from a side that can be reached


class Introduction(Lexicon):
    """The app to one of them: the other's yes, still in its own signature."""

    nsid = "com.example.meet.introduction"
    to: Did
    who: Did
    yes: Bytes


class Message(Lexicon):
    nsid = "com.example.chat.message"
    text: str


# --- the app: discovery only. It passes on what each of them signed -----------
def introduces(app: PeerApp) -> None:
    said: dict[tuple[str, str], bytes] = {}  # (who, to whom) -> the signed yes

    @app.on(Yes)
    async def heard(yes: Yes, mail: Envelope) -> None:
        one, other = mail.issuer_did, yes.to
        copy = app.mirror(one)
        if copy is None:
            return  # no longer followed
        said[one, other] = copy.prove(mail.collection, mail.rkey)
        if (other, one) not in said:
            return  # one yes is not a meeting
        for to, who in ((one, other), (other, one)):
            word = Introduction(to=to, who=who, yes=said[who, to])
            await app.emit(Introduction.nsid, generate_tid(), word)


# --- each person's peer: the two that talk ------------------------------------
def meets_people(
    me: PeerApp,
    introducer: str,  # the app's DID: the only one whose offers count
    interface: MemoryWireGuardInterface,  # on a real machine: WgToolInterface("wg0")
    state: Path,
    ask: Callable,  # shows the person an offer, and answers True or False
    address_of: Callable[[str], str],
    endpoint: str | None,
) -> dict[str, RepoHandle]:
    rooms: dict[str, RepoHandle] = {}  # by whom each is for

    @me.on(Offer)
    async def offered(offer: Offer, mail: Envelope) -> None:
        if mail.issuer_did != introducer or me.did not in offer.between:
            return
        other = next((did for did in offer.between if did != me.did), None)
        if other is None or not await ask(other):
            return
        # a private repo for this one reader; nobody is let in yet
        room = await Identity.bootstrap(state_dir=state / other.replace(":", "+"))
        room.repo.allow_only(["com.example.chat.*"])
        rooms[other] = await me.server.register(room.repo, public=False)
        key = interface.public_key()
        yes = Yes(to=other, room=room.did, wg_key=key, endpoint=endpoint)
        await me.emit(Yes.nsid, mail.rkey, yes)

    @me.on(Introduction, ordered=True)
    async def introduced(word: Introduction, mail: Envelope) -> None:
        if mail.issuer_did != introducer or word.to != me.did or word.who not in rooms:
            return  # not for me, or somebody I never said yes to
        # the yes must be signed by the one it is said to come from
        signed = await me.server.peer.verify_detailed(word.yes.data, expected_signer=word.who)
        yes = signed.record
        if not signed.path.startswith(f"{Yes.nsid}/") or not isinstance(yes, Yes):
            return  # signed, but not as a yes
        if yes.to != me.did:
            return  # a yes to somebody else
        reconciler = WireGuardReconciler(rooms[word.who], interface, default_resolver)
        await reconciler.grant(word.who, wg_public_key=yes.wg_key)
        if yes.endpoint is not None:
            interface.set_endpoint(yes.wg_key, yes.endpoint)
        # from here on it is the two of them
        await me.follow(yes.room, served_at=address_of(yes.wg_key), keep_trying=True)

    return rooms


# docs: end


@contextlib.asynccontextmanager
async def serving(server: PeerServer, caller: str | None = None):
    """The server on a local port. With ``caller``, as the owner of that
    WireGuard key reaches it: every connection comes from the overlay address
    the key derives. That stands in for the tunnel this run does not have,
    where the kernel checks the address by the key."""

    async def app(scope, receive, send) -> None:
        if caller is not None:
            # and over the post-quantum tunnel, as a reader at a tunnel address does
            inside = {"client": (overlay_address(caller), 0), "state": {"fastatp.pq_tunnel": True}}
            scope = {**scope, **inside}
        await server.app(scope, receive, send)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    uv = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="off"))
    task = asyncio.create_task(uv.serve(sockets=[sock]))
    while not uv.started:
        if task.done():
            task.result()  # the server failed to start: raise why, at once
            raise RuntimeError("the server stopped before it started")
        await asyncio.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{sock.getsockname()[1]}"
    finally:
        uv.should_exit = True
        await task


async def an_app() -> PeerApp:
    key = generate_keypair()
    peer = Peer(did=encode_did_key(key.public_key()), signing_key=key)
    server = await PeerServer.create(peer, identity_resolver=TunnelIdentityResolver())
    return PeerApp(server)


async def until(done: Callable[[], bool]) -> None:
    async with asyncio.timeout(10):
        while not done():
            await asyncio.sleep(0.01)


async def main(state: Path) -> None:
    app, alice, bob, eve = [await an_app() for _ in range(4)]
    wires = {who.did: MemoryWireGuardInterface() for who in (alice, bob, eve)}
    heard: dict[str, list[tuple[str, str]]] = {alice.did: [], bob.did: []}
    rooms = {}
    introduces(app)

    async with contextlib.AsyncExitStack() as up:
        for_all = {
            who.did: await up.enter_async_context(serving(who.server)) for who in (alice, bob, eve)
        }
        # alice's server as bob's tunnel reaches it, and bob's as alice's does
        inside = {
            wires[me.did].public_key(): await up.enter_async_context(
                serving(me.server, caller=wires[other.did].public_key())
            )
            for me, other in ((alice, bob), (bob, alice))
        }
        async with serving(app.server) as at_the_app:
            asked = []
            for me in (alice, bob):

                async def says_yes(other: str, me: PeerApp = me) -> bool:
                    asked.append((me.did, other))
                    return other != eve.did

                rooms[me.did] = meets_people(
                    me,
                    app.did,
                    wires[me.did],
                    state / me.did.replace(":", "+"),
                    says_yes,
                    inside.__getitem__,
                    "203.0.113.7:51820" if me is alice else None,
                )

                @me.on(Message)
                async def read(message: Message, mail: Envelope, me: PeerApp = me) -> None:
                    heard[me.did].append((mail.issuer_did, message.text))

                await me.follow(app.did, served_at=at_the_app)
                await app.follow(me.did, served_at=for_all[me.did])

            # eve is offered to alice, which says no: eve gets nothing
            await app.emit(Offer.nsid, "alice-eve", Offer(between=[alice.did, eve.did]))
            await until(lambda: (alice.did, eve.did) in asked)
            assert not rooms[alice.did]

            await app.emit(Offer.nsid, "alice-bob", Offer(between=[alice.did, bob.did]))
            await until(lambda: all(wires[me.did].peers() for me in (alice, bob)))

            # an introducer that puts eve's key in alice's place is caught
            forged = Yes(to=bob.did, room=eve.did, wg_key=wires[eve.did].public_key())
            await eve.emit(Yes.nsid, "forged", forged)
            proof = eve.server.repo.prove(Yes.nsid, "forged")
            word = Introduction(to=bob.did, who=alice.did, yes=proof)
            await app.emit(Introduction.nsid, "forged", word)
            # introductions are handled in order, so once bob is asked about
            # an offer made after the forged one, the forged one is dealt with
            await app.emit(Offer.nsid, "bob-eve", Offer(between=[bob.did, eve.did]))
            await until(lambda: (bob.did, eve.did) in asked)
            assert set(wires[bob.did].peers()) == {wires[alice.did].public_key()}

            for me in (alice, bob):
                await me.unfollow(app.did)
        await app.aclose()

        # the app is gone. The two peers talk
        from_alice, from_bob = rooms[alice.did][bob.did], rooms[bob.did][alice.did]
        await from_alice.put_record(Message.nsid, generate_tid(), Message(text="hello bob"))
        await until(lambda: heard[bob.did] == [(from_alice.did, "hello bob")])
        await from_bob.put_record(Message.nsid, generate_tid(), Message(text="hello alice"))
        await until(lambda: heard[alice.did] == [(from_bob.did, "hello alice")])
        # only the side that said where it is has an endpoint set for it
        assert wires[bob.did].endpoints() == {wires[alice.did].public_key(): "203.0.113.7:51820"}
        assert wires[alice.did].endpoints() == {}

        for who in (alice, bob, eve):
            await who.aclose()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(main(Path(folder)))
        gc.collect()  # close what the run left open: Windows deletes no open database
