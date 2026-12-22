"""A backend hosts its devices' DIDs and repos, privately, from shipped parts.

A fleet of native devices (field units, service peers in containers) each
mints its own identity and pen; one backend serves their DID documents and
hosts their repos, on a network only the fleet reaches. The backend never
holds a device's pen and never signs for one: it serves what each device
signed, and refuses what does not verify.

- The **shelf** (``DIDServer`` with the shelf intake on) takes each
  device's self-certifying chain and serves its twin-only DID,
  ``did:web:<backend's private name>:<slug>``, and the chain beside it.
- The **host** (``PeerServer``) hosts each device's repo, frozen (no pen on
  this host), from the full CAR the device pushes to its ``RepoIntake``,
  which checks it against the device's current chain head on the shelf and
  refuses a replayed, older checkpoint.
- A **device** mints its chain (twin-only: no pretty DID), shelves it,
  writes its repo with its own pen, pushes it, and rotates by adding a page
  and shelving the longer chain.
- Any **follower** on the fleet's network resolves a device's DID, checked
  against its chain, and follows its repo at the backend.

The private network is a carrier only. Nothing here trusts its addresses:
every document is checked against its chain, and every repo against the
pen its chain names. Its name resolves only inside the network and has a
real certificate there (``WebResolver`` resolves a ``did:web`` on a
private name over HTTPS like any other). The device repos here are hosted
public to the fleet's network, which keeps the example short; for a repo
that must stay confidential inside the fleet too, gate it as
``examples/hosted_peer`` does (capability records and the doorman).

What this example still writes by hand is listed in the README.

Run ``python fleet.py`` for a local demo on 127.0.0.1, which stands in for
the fleet's network.
"""

from __future__ import annotations

import asyncio
import socket
import urllib.parse
from dataclasses import dataclass

import httpx
import uvicorn
from starlette.applications import Starlette

from fastatp import Peer, PeerServer, RepoIntake, build_did_document, crypto
from fastatp.crypto import AnyPrivateKey
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.did.document import DIDDocument
from fastatp.did.resolver import ContinuityResolver, WebResolver
from fastatp.lexicon import Lexicon
from fastatp.peerapp import Envelope
from fastatp.repo.repo import Repo
from fastatp.server.did_server import DIDServer
from fastatp.server.repo_intake import DEFAULT_PATH as PUSH_PATH


class Reading(Lexicon):
    """What a device reports: the example's own record, not the library's."""

    nsid = "com.example.fleet.reading"
    text: str


# --- the backend ----------------------------------------------------------------


@dataclass
class Backend:
    """The fleet's backend: the shelf and the host, one app on one name."""

    domain: str
    shelf: DIDServer
    host: PeerServer
    app: Starlette

    def hosted(self) -> list[str]:
        """The devices whose repos the backend hosts (not its own)."""
        return sorted(did for did in self.host.hosts() if did != self.host.repo.did)

    def firehose_url(self, base: str, did: str) -> str:
        """Where a device's repo is followed. Its DID document does not say
        (a twin-only document names no service), so a follower knows it by
        the fleet's convention: the backend that shelves a DID hosts it."""
        query = urllib.parse.quote(did, safe=":")  # a did:web may hold a %
        return f"{base.replace('http', 'ws', 1)}/xrpc/com.atproto.sync.subscribeRepos?did={query}"


async def make_backend(domain: str) -> Backend:
    """A backend for ``domain``, its name on the fleet's network, as a
    ``did:web`` writes it."""
    chains: dict[str, dict] = {}

    async def document(slug: str) -> DIDDocument | None:
        entry = chains.get(slug)
        return None if entry is None else DIDDocument.from_json_dict(entry["chain"][-1]["document"])

    async def chain(slug: str) -> dict | None:
        return chains.get(slug)

    def keep(slug: str, taken: ContinuityChain) -> None:
        chains[slug] = taken.to_json()

    shelf = DIDServer(domain, document, chain_resolver=chain, shelf_store=keep)
    # the backend is a peer too, with its own DID and pen; it signs only its
    # own repo
    own = f"did:web:{domain}"
    host = await PeerServer.create(Peer(did=own, signing_key=crypto.generate_keypair()))
    # each device pushes its whole repo here, checked against its chain on
    # the shelf; the repos are public to the fleet's network
    RepoIntake(chain, public=True).install(host)
    app = Starlette(routes=[*shelf.app.routes, *host.app.routes])
    return Backend(domain=domain, shelf=shelf, host=host, app=app)


# --- a device -------------------------------------------------------------------


@dataclass
class Device:
    """A native device: its own pen, its own chain, its own repo."""

    pen: AnyPrivateKey
    rotation_key: AnyPrivateKey
    chain: ContinuityChain
    repo: Repo

    @property
    def did(self) -> str:
        return self.chain.twin_did

    @classmethod
    async def mint(cls, domain: str) -> Device:
        """Mint a twin-only identity under the backend's name: the slug DID is
        the identity, and nothing binds a pretty DID to it."""
        pen = crypto.generate_keypair()
        rotation_key = crypto.generate_key(crypto.ROTATION_ALGORITHM)
        chain = ContinuityChain.create(
            domain,
            pen.public_key(),
            [rotation_key_hash(rotation_key.public_key())],
            bind_pretty=False,
        )
        return cls(pen, rotation_key, chain, await Repo.create(chain.twin_did, pen))

    async def shelve(self, client: httpx.AsyncClient) -> None:
        """Hand the backend this device's chain (again after a rotation)."""
        await self.chain.shelve_to(str(client.base_url))

    async def push(self, client: httpx.AsyncClient) -> None:
        """Hand the backend this device's whole repo, signed by its pen."""
        answer = await client.post(
            PUSH_PATH, params={"did": self.did}, content=self.repo.export_car()
        )
        answer.raise_for_status()

    async def rotate(self, client: httpx.AsyncClient) -> None:
        """A new pen: a page naming it, signed by the rotation key, shelved;
        then the repo head re-signed under it and pushed."""
        pen = crypto.generate_keypair()
        following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
        page = build_did_document(
            did=self.did,
            signing_key=pen.public_key(),
            next_rotation_key_hashes=[rotation_key_hash(following.public_key())],
        )
        self.chain.append(page, self.rotation_key)
        self.pen, self.rotation_key = pen, following
        await self.shelve(client)
        self.repo.signer = crypto.as_signer(pen)
        await self.repo.recommit()
        await self.push(client)


# --- a follower ------------------------------------------------------------------


def checking_resolver(web: WebResolver) -> ContinuityResolver:
    """A follower's resolver. A device's DID is self-certifying (its slug is
    a hash of its chain's first page), so the continuity resolver fetches
    the chain beside the document and refuses a document that is not that
    chain's head. ``web`` fetches the document and is the caller's to
    close; the chain is fetched by the continuity resolver itself."""
    return ContinuityResolver(web)  # strict, the default


# --- the demo -------------------------------------------------------------------


async def run_demo() -> dict[str, object]:
    """Two devices on one backend; a follower hears one, through a rotation."""
    from fastatp import PeerApp

    # bound here and kept, so no other process can take the port between
    # naming the backend after it and serving on it
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    domain = f"localhost%3A{port}"  # as a did:web writes localhost:<port>
    backend = await make_backend(domain)
    server = uvicorn.Server(uvicorn.Config(backend.app, log_level="error"))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    while not server.started:
        await asyncio.sleep(0.01)
    base = f"http://localhost:{port}"

    # uncached, so the demo sees a rotation at once
    web = WebResolver(cache_size=0)
    resolver = checking_resolver(web)
    follower = PeerApp(
        await PeerServer.create(
            Peer(did="did:web:follower.test", signing_key=crypto.generate_keypair())
        ),
        resolver=resolver,
    )
    heard: list[str] = []
    try:
        async with httpx.AsyncClient(base_url=base) as client:
            pump, valve = await Device.mint(domain), await Device.mint(domain)
            for device in (pump, valve):
                await device.repo.put_record(Reading.nsid, "boot", Reading(text="up"))
                await device.shelve(client)
                await device.push(client)

            # a follower resolves the pump, checked against its chain, and
            # follows it at the backend
            await resolver(pump.did)

            @follower.on(Reading)
            async def reading(record: Lexicon, mail: Envelope) -> None:
                assert isinstance(record, Reading)
                heard.append(record.text)

            await follower.follow(pump.did, firehose_url=backend.firehose_url(base, pump.did))
            async with asyncio.timeout(10):
                while not heard:
                    await pump.repo.put_record(Reading.nsid, "t1", Reading(text="1 bar"))
                    await pump.push(client)
                    await asyncio.sleep(0.1)

            # the pump rotates: a new pen, the longer chain shelved, the head
            # re-signed and pushed; the follower carries on, checked again
            old_pen = pump.pen.public_key()
            await pump.rotate(client)
            rotated = await resolver(pump.did)
            assert rotated is not None
            new_key = rotated.get_verification_method().public_key()
            await pump.repo.put_record(Reading.nsid, "t2", Reading(text="2 bar"))
            await pump.push(client)
            async with asyncio.timeout(10):
                while "2 bar" not in heard:
                    await asyncio.sleep(0.05)

            # another device's checkpoint does not verify under the pump's pen
            replay = await client.post(
                PUSH_PATH, params={"did": pump.did}, content=valve.repo.export_car()
            )
            return {
                "devices": [pump.did, valve.did],
                "hosted": backend.hosted(),
                "heard": heard,
                "rotated": crypto.encode_multikey(new_key) != crypto.encode_multikey(old_pen),
                "foreign_push": replay.status_code,
            }
    finally:
        await follower.aclose()
        await web.aclose()
        server.should_exit = True
        await task


if __name__ == "__main__":  # pragma: no cover - runnable demo
    print(asyncio.run(run_demo()))
