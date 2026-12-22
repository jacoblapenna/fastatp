"""Hub and spoke: devices operate a hub from their own repos.

The hub is one peer on metal that stays up (a Raspberry Pi, a NAS, a small
server). Each device is a peer too, a native app with its own pen and its
own repo. A device asks by writing a request in its own repo; the hub
follows the device, hears the request, and acts only when the device speaks
for it, which is a delegation record in the hub's own repo. The hub writes
what it did into its own repo, and the device follows the hub to see it.

Every identity here is a ``did:key``. Only the hub ever looks at a device's
DID, and a ``did:key`` carries its own public key: its DID document is made
from the key, so no document is fetched and none is served for a device.
Each device serves its own repo. Where to connect is the builder's to say: each
device's delegation record names the address its repo is served at, and the
hub follows it there.

Privacy in this shape comes from the network: who can reach a device, and
who that device lets in. A ``did:key`` is its public key, so anyone who can
read a device's repo can verify it. Run it on a network only its peers can
reach, or gate the repos (see the README).

Run ``python hub.py`` for a local demo on 127.0.0.1, which stands in for
the network the hub and its devices share.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable

import uvicorn

from fastatp import Peer, PeerApp, PeerServer, crypto
from fastatp.authz import Delegation
from fastatp.lexicon import Lexicon
from fastatp.peerapp import Envelope
from fastatp.tid import generate_tid

FIREHOSE = "/xrpc/com.atproto.sync.subscribeRepos"


class Ask(Lexicon):
    """What a device asks the hub to do, written in the device's repo."""

    nsid = "com.example.hub.ask"
    text: str


class Done(Lexicon):
    """What the hub did, written in the hub's repo."""

    nsid = "com.example.hub.done"
    text: str
    asked_by: str


async def _peer() -> PeerApp:
    """A ``did:key`` peer: a new pen, its own repo, and an app over it."""
    key = crypto.generate_keypair()
    server = await PeerServer.create(
        Peer(did=crypto.encode_did_key(key.public_key()), signing_key=key)
    )
    # no resolver named: the app checks continuity strictly (ADR 0014)
    return PeerApp(server)


class Hub:
    """The hub: the handler that acts for its devices, and the table of
    where each device is reached."""

    def __init__(self, app: PeerApp) -> None:
        self.app = app
        self.refused: list[str] = []

        @app.on(Ask)
        async def on_ask(ask: Lexicon, mail: Envelope) -> None:
            assert isinstance(ask, Ask)
            if await app.speaks_for(mail.issuer_did, app.did):
                done = Done(text=f"done: {ask.text}", asked_by=mail.issuer_did)
                await app.emit(Done.nsid, generate_tid(), done)
            else:
                self.refused.append(mail.issuer_did)

    async def add(self, name: str, device_did: str, address: str) -> None:
        """Add a device: one delegation record, which also says where the
        device's repo is served. ``follow_delegates`` does the following."""
        vouch = Delegation(issuer=self.app.did, subject=device_did, served_at=f"http://{address}")
        await self.app.emit(Delegation.nsid, name, vouch)

    async def revoke(self, name: str) -> None:
        """Revoke a device: delete its delegation. Absence is revocation:
        the hub stops following it, and refuses what it had still heard."""
        await self.app.server.delete_record(Delegation.nsid, name)


class Device:
    """A spoke: a peer that writes its requests in its own repo and follows
    the hub's repo for what the hub did."""

    def __init__(self, app: PeerApp) -> None:
        self.app = app
        self.results: list[str] = []

        @app.on(Done)
        async def on_done(done: Lexicon, mail: Envelope) -> None:
            assert isinstance(done, Done)
            if done.asked_by == app.did and done.text not in self.results:
                self.results.append(done.text)

    @property
    def did(self) -> str:
        return self.app.did

    async def join(self, hub_did: str, hub_address: str) -> None:
        await self.app.follow(hub_did, firehose_url=f"ws://{hub_address}{FIREHOSE}")

    async def ask(self, text: str) -> None:
        """Local first: the request is a record in this device's own repo."""
        await self.app.emit(Ask.nsid, generate_tid(), Ask(text=text))


def _bind() -> socket.socket:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock


async def _until(
    done: Callable[[], bool], retry: Callable[[], Awaitable[None]] | None = None
) -> None:
    """Wait for ``done``. A follow that has just begun hears what is written
    next, so the demo may write again while it waits."""
    async with asyncio.timeout(10):
        while not done():
            if retry is not None:
                await retry()
            await asyncio.sleep(0.1)


async def run_demo() -> dict[str, object]:
    """A hub and two devices: both ask and see their answers, a revoked
    device is no longer followed, and a peer that was never delegated to is
    heard and refused."""
    hub = Hub(await _peer())
    laptop, handheld, stranger = [Device(await _peer()) for _ in range(3)]
    apps = (hub.app, laptop.app, handheld.app, stranger.app)
    socks = [_bind() for _ in apps]  # bound here and kept
    servers = [uvicorn.Server(uvicorn.Config(a.server.app, log_level="error")) for a in apps]
    tasks = [
        asyncio.create_task(server.serve(sockets=[sock]))
        for server, sock in zip(servers, socks, strict=True)
    ]
    hub_at, laptop_at, handheld_at, stranger_at = (f"127.0.0.1:{s.getsockname()[1]}" for s in socks)

    try:
        await _until(lambda: all(server.started for server in servers))

        # the hub follows whoever it delegates to, for as long as it does
        await hub.app.follow_delegates()
        # one record adds a device; each device follows the hub for results
        await hub.add("laptop", laptop.did, laptop_at)
        await hub.add("handheld", handheld.did, handheld_at)
        for device in (laptop, handheld):
            await device.join(hub.app.did, hub_at)

        # each asks in its own repo, and sees the answer in the hub's
        await _until(lambda: bool(laptop.results), lambda: laptop.ask("lights off"))
        await _until(lambda: bool(handheld.results), lambda: handheld.ask("water the plants"))

        # deleting the record revokes the handheld: the hub lets it go
        await hub.revoke("handheld")
        await _until(lambda: hub.app.mirror(handheld.did) is None)

        # hearing is not acting: a peer the hub follows but has not
        # delegated to is heard, and refused
        await hub.app.follow(stranger.did, firehose_url=f"ws://{stranger_at}{FIREHOSE}")
        await _until(lambda: stranger.did in hub.refused, lambda: stranger.ask("unlock the door"))

        return {
            "laptop": laptop.results,
            "handheld": handheld.results,
            "refused": sorted(set(hub.refused)),
            "stranger_did": stranger.did,
            "handheld_followed": hub.app.mirror(handheld.did) is not None,
            "laptop_followed": hub.app.mirror(laptop.did) is not None,
        }
    finally:
        for app in apps:
            await app.aclose()
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks)


if __name__ == "__main__":  # pragma: no cover - runnable demo
    print(asyncio.run(run_demo()))
