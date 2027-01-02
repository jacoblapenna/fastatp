"""docs/SHARING.md: alice shows bob one thing and its doctor another, from a
repo for each, and alice's repo for bob comes through a restart."""

import asyncio
import contextlib
import gc
import socket
import tempfile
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
from fastatp.authz import (
    Delegation,
    MemoryWireGuardInterface,
    WireGuardReconciler,
    overlay_address,
)
from fastatp.authz.wireguard import generate_wireguard_keypair
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.exceptions import RecordTypeNotAllowed
from fastatp.identity import Identity
from fastatp.server.peer_server import RepoHandle


class Watering(Lexicon):
    nsid = "com.example.garden.watering"
    bed: str


class Pulse(Lexicon):
    nsid = "com.example.health.pulse"
    beats: int


@contextlib.asynccontextmanager
async def through_the_tunnel_of(wg_key: str, server: PeerServer):
    """Alice's server as one reader reaches it: a listener whose every
    connection comes from the overlay address of that reader's WireGuard key.
    It stands in for the tunnel this run does not have, where the kernel
    checks the address by the key."""

    async def app(scope, receive, send) -> None:
        # and over the post-quantum tunnel, as a reader at a tunnel address does
        inside = {"client": (overlay_address(wg_key), 0), "state": {"fastatp.pq_tunnel": True}}
        await server.app({**scope, **inside}, receive, send)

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


async def a_reader() -> PeerApp:
    key = generate_keypair()
    peer = Peer(did=encode_did_key(key.public_key()), signing_key=key)
    return PeerApp(await PeerServer.create(peer))


async def holds(app: PeerApp, did: str, path: str) -> None:
    """Wait for ``app``'s copy of ``did``'s repo to hold ``path``."""
    async with asyncio.timeout(10):
        while (view := app.mirror(did)) is None or path not in view.entries:
            await asyncio.sleep(0.01)


async def main(state: Path) -> None:
    interface = MemoryWireGuardInterface()  # on a real machine: WgToolInterface("wg0")
    bob, doctor = await a_reader(), await a_reader()
    bob_key, doctor_key = generate_wireguard_keypair()[1], generate_wireguard_keypair()[1]

    async def start_alice() -> PeerServer:
        alice = await Identity.bootstrap(state_dir=state / "alice")
        return alice.create_server(identity_resolver=TunnelIdentityResolver())

    server = await start_alice()

    # docs: begin
    # --- alice: a repo for each reader ----------------------------------------
    async def a_repo_for(name: str, takes: list[str]) -> RepoHandle:
        # made the first time, and opened again after that: the same DID,
        # key, records and grants
        its_own = await Identity.bootstrap(state_dir=state / name)
        its_own.repo.allow_only(takes)
        return await server.register(its_own.repo, public=False)

    garden = await a_repo_for("bob", ["com.example.garden.*"])
    health = await a_repo_for("doctor", ["com.example.health.*"])

    # once for each: the grant is a record in the repo, and stays there
    for repo, reader, key in ((garden, bob, bob_key), (health, doctor, doctor_key)):
        reconciler = WireGuardReconciler(repo, interface, default_resolver)
        await reconciler.grant(reader.did, wg_public_key=key)

    # each record goes to the repo of whoever it is for
    await garden.put_record(Watering.nsid, "monday", Watering(bed="tomatoes"))
    await health.put_record(Pulse.nsid, "monday", Pulse(beats=61))

    async def tell_bob(served_at: str) -> None:
        # a link in alice's public repo: alice vouches for this key, and its repo is here
        link = Delegation(issuer=server.repo.did, subject=garden.did, served_at=served_at)
        await server.put_record(Delegation.nsid, "garden", link)

    # --- bob: follow the link -------------------------------------------------
    @bob.on(Delegation)
    async def found(link: Delegation, mail: Envelope) -> None:
        if mail.rkey == "garden":
            await bob.follow(link.subject, served_at=link.served_at, keep_trying=True)

    # docs: end

    async with (
        through_the_tunnel_of(bob_key, server) as for_bob,
        through_the_tunnel_of(doctor_key, server) as for_doctor,
    ):
        await tell_bob(for_bob)
        await bob.follow(server.repo.did, served_at=for_bob)
        await holds(bob, garden.did, f"{Watering.nsid}/monday")
        # the doctor is handed the DID and the address: no record links them
        await doctor.follow(health.did, served_at=for_doctor)
        await holds(doctor, health.did, f"{Pulse.nsid}/monday")

        # alice vouches for the one key, and nothing is said of the other
        assert await bob.speaks_for(garden.did, server.repo.did)
        assert not await bob.speaks_for(health.did, server.repo.did)
        # neither reader gets the other's repo
        for reader, other, at in ((bob, health, for_bob), (doctor, garden, for_doctor)):
            await reader.follow(other.did, served_at=at)
            async with asyncio.timeout(10):  # until it was turned away
                while (health := reader.follow_health(other.did)) and health.state != "lost":
                    await asyncio.sleep(0.01)
            copy = reader.mirror(other.did)
            assert copy is None or not copy.entries

    # a record meant for the doctor does not land in bob's repo by mistake
    try:
        await garden.put_record(Pulse.nsid, "tuesday", Pulse(beats=64))
    except RecordTypeNotAllowed:
        pass
    else:
        raise AssertionError("bob's repo took a health record")
    await bob.aclose()
    await doctor.aclose()

    # alice starts again: the same repo, and bob is still let in
    before = garden.did
    server = await start_alice()
    garden = await a_repo_for("bob", ["com.example.garden.*"])
    assert garden.did == before
    bob = holding_nothing(bob)
    async with through_the_tunnel_of(bob_key, server) as for_bob:
        await bob.follow(garden.did, served_at=for_bob)
        await holds(bob, garden.did, f"{Watering.nsid}/monday")
    await bob.aclose()


def holding_nothing(app: PeerApp) -> PeerApp:
    """The same reader with no copy of any repo, so what it holds next it was
    let in to read."""
    return PeerApp(PeerServer(app.server.peer, repo=app.server.repo))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(main(Path(folder)))
        gc.collect()  # close what the run left open: Windows deletes no open database
