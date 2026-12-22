"""A fleet of devices as a mesh: each serves its own repo, one backend serves their DIDs.

A fleet of native devices (field units, service peers in containers) each
mints its own identity and pen, and serves its own repo, on a network only
the fleet reaches. One backend serves every device's DID document under its
own name, and nothing else: it holds no device's pen, keeps no device's
repo, and signs for nobody.

- The **shelf** (``DIDServer`` with the shelf intake on) takes each
  device's self-certifying chain and serves its DID,
  ``did:web:<backend's private name>:<slug>``, and the chain beside it.
- A **device** is a shelved ``Identity``: its chain names where its own
  repo is served (an ``#atproto_pds`` service), it shelves the chain, serves
  its repo itself, and rotates by turning a page and shelving the longer
  chain.
- Devices find **each other** from a DID alone: the document, checked
  against its chain, says where the repo is. Here the valve follows the
  pump that way.
- The backend's **hub** delegates to each device (a record in its own
  repo) and follows every device it delegates to with
  ``follow_delegates``: adding a device is writing that record, and
  dropping it is deleting it.

The private network is a carrier only. Nothing here trusts its addresses:
every document is checked against its chain, and every repo against the
pen its chain names. Its name resolves only inside the network and has a
real certificate there (``WebResolver`` resolves a ``did:web`` on a
private name over HTTPS like any other). The device repos here are public
to the fleet's network, which keeps the example short; for a repo that
must stay confidential inside the fleet too, gate it as
``examples/hosted_peer`` does (capability records and the doorman).

Run ``python fleet.py`` for a local demo on 127.0.0.1, which stands in for
the fleet's network.
"""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass

import httpx
import uvicorn
from starlette.applications import Starlette

from fastatp import Identity, Peer, PeerApp, PeerServer, crypto
from fastatp.authz import Delegation
from fastatp.crypto import AnyPrivateKey
from fastatp.did.continuity import ContinuityChain
from fastatp.did.document import DIDDocument, Service
from fastatp.did.resolver import ContinuityResolver, WebResolver
from fastatp.lexicon import Lexicon
from fastatp.peerapp import Envelope
from fastatp.server.did_server import DIDServer


class Reading(Lexicon):
    """What a device reports: the example's own record, not the library's."""

    nsid = "com.example.fleet.reading"
    text: str


def _bind() -> tuple[socket.socket, int]:
    """A port bound here and kept, so no other process can take it between
    naming it and serving on it."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock, sock.getsockname()[1]


async def _serve(app: Starlette, sock: socket.socket) -> tuple[uvicorn.Server, asyncio.Task[None]]:
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started:
        await asyncio.sleep(0.01)
    return server, task


# --- the backend ----------------------------------------------------------------


@dataclass
class Backend:
    """The fleet's backend: the shelf of its devices' DIDs."""

    domain: str
    shelf: DIDServer
    chains: dict[str, dict]

    def shelved(self) -> list[str]:
        """The DIDs whose documents the backend serves."""
        return sorted(ContinuityChain.from_json(entry).twin_did for entry in self.chains.values())


def make_backend(domain: str) -> Backend:
    """A backend for ``domain``, its name on the fleet's network, as a
    ``did:web`` writes it. It serves documents and chains, and no repo."""
    chains: dict[str, dict] = {}

    async def document(slug: str) -> DIDDocument | None:
        entry = chains.get(slug)
        return None if entry is None else DIDDocument.from_json_dict(entry["chain"][-1]["document"])

    async def chain(slug: str) -> dict | None:
        return chains.get(slug)

    def keep(slug: str, taken: ContinuityChain) -> None:
        chains[slug] = taken.to_json()

    shelf = DIDServer(domain, document, chain_resolver=chain, shelf_store=keep)
    return Backend(domain=domain, shelf=shelf, chains=chains)


def checking_resolver(web: WebResolver) -> ContinuityResolver:
    """Every peer's resolver here. A device's DID is self-certifying (its
    slug is a hash of its chain's first page), so the continuity resolver
    fetches the chain beside the document and refuses a document that is
    not that chain's head. ``web`` fetches the document and is the
    caller's to close; the chain is fetched by the continuity resolver
    itself."""
    return ContinuityResolver(web)  # strict, the default


# --- a device -------------------------------------------------------------------


@dataclass
class Device:
    """A native device: its own pen, its own chain, its own repo, served
    by itself."""

    identity: Identity
    server: PeerServer
    sock: socket.socket
    rotation_key: AnyPrivateKey  # cold: a real device keeps it off the box

    @property
    def did(self) -> str:
        return self.identity.did

    @classmethod
    async def mint(cls, domain: str) -> Device:
        """Mint a shelved identity under the backend's name, whose chain
        names where this device serves its repo."""
        sock, port = _bind()
        identity = await Identity.bootstrap(
            domain=domain,
            ephemeral_ok=True,  # a demo: a real device keeps a state_dir
            shelved=True,
            services=[
                Service(
                    id="#atproto_pds",
                    type="AtprotoPersonalDataServer",
                    service_endpoint=f"http://localhost:{port}",
                )
            ],
        )
        assert identity.rotation_private_key is not None  # minted here, so held
        return cls(identity, identity.create_server(), sock, identity.rotation_private_key)

    async def report(self, rkey: str, text: str) -> None:
        await self.server.put_record(Reading.nsid, rkey, Reading(text=text))

    async def rotate(self, shelf: str) -> None:
        """A new pen: a page naming it, signed by the rotation key, and the
        longer chain shelved. The identity re-signs its repo head itself."""
        following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
        await self.identity.rotate(
            crypto.generate_keypair(),
            self.rotation_key,
            next_rotation_keys=[crypto.encode_did_key(following.public_key())],
        )
        self.rotation_key = following
        await self.identity.shelve_to(shelf)


# --- the demo -------------------------------------------------------------------


async def run_demo() -> dict[str, object]:
    """Two devices on one backend's shelf. The valve follows the pump by its
    DID alone, through a rotation; the hub follows both by delegation."""
    sock, port = _bind()
    domain = f"localhost%3A{port}"  # as a did:web writes localhost:<port>
    shelf_at = f"http://localhost:{port}"
    backend = make_backend(domain)
    serving = [await _serve(backend.shelf.app, sock)]

    web = WebResolver(cache_size=0)  # uncached, so the demo sees a rotation at once
    resolver = checking_resolver(web)
    apps: list[PeerApp] = []
    try:
        pump, valve = await Device.mint(domain), await Device.mint(domain)
        for device in (pump, valve):
            await device.identity.shelve_to(shelf_at)
            await device.report("boot", "up")
            serving.append(await _serve(device.server.app, device.sock))

        # the valve hears the pump: a mesh peer finds another from its DID
        valve_app = PeerApp(valve.server, resolver=resolver)
        apps.append(valve_app)
        valve_heard: list[str] = []

        @valve_app.on(Reading)
        async def at_the_valve(record: Lexicon, mail: Envelope) -> None:
            assert isinstance(record, Reading)
            if mail.issuer_did == pump.did:
                valve_heard.append(record.text)

        await valve_app.follow(pump.did)  # no address given: the DID says where

        # the hub is the backend's own peer: it signs only its own repo, where
        # a delegation names each device, and it follows every one of them
        hub = PeerApp(
            await PeerServer.create(
                Peer(did=f"did:web:{domain}", signing_key=crypto.generate_keypair())
            ),
            resolver=resolver,
        )
        apps.append(hub)
        hub_heard: set[str] = set()

        @hub.on(Reading)
        async def at_the_hub(record: Lexicon, mail: Envelope) -> None:
            hub_heard.add(mail.issuer_did)

        await hub.follow_delegates()
        for name, device in (("pump", pump), ("valve", valve)):
            await hub.emit(Delegation.nsid, name, Delegation(issuer=hub.did, subject=device.did))

        async with asyncio.timeout(10):
            while not valve_heard or hub_heard != {pump.did, valve.did}:
                await pump.report("t1", "1 bar")
                await valve.report("v1", "open")
                await asyncio.sleep(0.1)

        # the pump rotates: a new pen, the longer chain shelved; the valve
        # carries on, the pump's document checked again against its chain
        old_pen = pump.identity.signer.public_key
        await pump.rotate(shelf_at)
        await pump.report("t2", "2 bar")
        async with asyncio.timeout(10):
            while "2 bar" not in valve_heard:
                await asyncio.sleep(0.05)
        rotated = await resolver(pump.did)
        assert rotated is not None
        new_pen = rotated.get_verification_method().public_key()

        # the backend serves documents and chains, and takes in no repo
        async with httpx.AsyncClient(base_url=shelf_at) as client:
            push = await client.post("/push-car", params={"did": pump.did}, content=b"")
        return {
            "devices": [pump.did, valve.did],
            "shelved": backend.shelved(),
            "valve_heard": valve_heard,
            "hub_heard": sorted(hub_heard),
            "rotated": crypto.encode_multikey(new_pen) != crypto.encode_multikey(old_pen),
            "push": push.status_code,
        }
    finally:
        for app in apps:
            await app.aclose()
        await web.aclose()
        for server, task in serving:
            server.should_exit = True
            await task


if __name__ == "__main__":  # pragma: no cover - runnable demo
    print(asyncio.run(run_demo()))
