"""The example builder: hosted sovereign peers from shipped primitives ONLY.

This is edge/example code, not library code (PHILOSOPHY.md: the substrate
ships primitives; builders compose them). It wires together:

- a neutral **shelf** (DIDServer + shelf intake): serves the
  users' twin-only DID documents and continuity chains,
- a **PeerServer** with the **browser gate** installed, so a browser's pen
  is named by a signed knock and never a login,
- a **RepoIntake** on that server: ``POST /push-car?did=`` takes a peer's
  whole pen-signed repo as a CAR. The library checks every push (signed by
  the key the shelved chain head names now, or the key a ``did:key`` is;
  for the right DID; newer than what is held, so a replay never rolls the
  repo back), hosts the repo on its first push, frozen and gated with
  owner pull, and announces every landed push on the firehose. The first
  push of an identity's genesis repo is its sign-up: shelf rental, not
  account creation.

The one thing the builder writes is its rule, which says which DIDs this
host keeps repos for: its own shelf's identities, and the devices those
identities delegate to (a device writes its own repo; its DID is its pen).
Anything else is refused, so the host is nobody's free storage.

At no point does the builder hold a user secret or sign user content:
hosted repos are frozen (no pen on this host, every write raises), so the
host can drop or delay, never forge.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from fastatp import DIDDocument, Peer, PeerServer, Push, RepoIntake, crypto
from fastatp.authz.delegation import live_delegations
from fastatp.server.browser_gate import BrowserGate
from fastatp.server.did_server import DIDServer


@dataclass
class ExampleBuilder:
    """Everything a hosted-peers builder runs, built from shipped parts."""

    domain: str
    shelf: DIDServer
    peers: PeerServer
    gate: BrowserGate
    intake: RepoIntake
    chain_store: dict[str, dict]


async def make_builder(domain: str) -> ExampleBuilder:
    chain_store: dict[str, dict] = {}

    async def resolver(slug: str) -> DIDDocument | None:
        entry = chain_store.get(slug)
        if entry is None:
            return None
        return DIDDocument.from_json_dict(entry["chain"][-1]["document"])

    async def chain_resolver(slug: str) -> dict | None:
        return chain_store.get(slug)

    def shelf_store(slug: str, chain) -> None:
        chain_store[slug] = chain.to_json()

    shelf = DIDServer(domain, resolver, chain_resolver=chain_resolver, shelf_store=shelf_store)

    peers = await PeerServer.create(
        Peer(did=f"did:web:{domain}", signing_key=crypto.generate_keypair("k256"))
    )
    gate = BrowserGate()
    gate.install(peers)

    def shelved(did: str) -> bool:
        """``did`` is an identity on this shelf: its chain's head names it."""
        entry = chain_store.get(did.rsplit(":", 1)[-1])
        return entry is not None and entry["chain"][-1]["document"].get("id") == did

    def ours(push: Push) -> bool:
        """The builder's rule: an identity on this shelf, or a device that
        an identity on this shelf delegates to. Only an identity's own repo
        speaks for it: a device's repo is hosted here too, and what it
        delegates admits nobody."""
        if push.shelved:
            return True
        for did in peers.hosts():
            repo = peers.hosted_repo(did)
            if repo is not None and shelved(did) and push.did in live_delegations(repo, issuer=did):
                return True
        return False

    intake = RepoIntake(chain_resolver, accept=ours)
    intake.install(peers)
    return ExampleBuilder(domain, shelf, peers, gate, intake, chain_store)


async def main() -> None:  # pragma: no cover - runnable demo
    import uvicorn

    builder = await make_builder("shelf.example")
    shelf = uvicorn.Server(uvicorn.Config(builder.shelf.app, port=8100, log_level="info"))
    peers = uvicorn.Server(uvicorn.Config(builder.peers.app, port=8101, log_level="info"))
    print("shelf:  http://127.0.0.1:8100   (DID docs, chains, shelf intake)")
    print("peers:  http://127.0.0.1:8101   (gated repos, browser gate, repo intake)")
    await asyncio.gather(shelf.serve(), peers.serve())


if __name__ == "__main__":  # pragma: no cover
    asyncio.run(main())
