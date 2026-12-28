"""Geese, the app: this machine's peer.py, plus a home for people who sign up from a browser.

python geese.py geese.lan

Runs everything peer.py runs, unchanged: it imports it. Beside it, it hosts
identities whose key, the pen, never leaves the browser that minted it:

- a shelf: each identity's DID document and its continuity chain, served at
  http://geese.lan/<slug>/did.json, so did:web:geese.lan:<slug> resolves;
- POST /push-car: a repo signed in the browser, checked against the key the
  shelf names now: the first one is hosted, gated, readable by its own pen,
  and every later one replaces it, newer only (after a rotation, the new
  pen's first push replaces it whatever its rev), announced on the firehose;
- the app itself, at /app/, and the browser peer it runs, at /fastatp/.

This host never holds a pen and never signs for anyone it hosts. A hosted
repo is frozen here: it changes only by a whole repo, signed elsewhere,
replacing it. The host can drop or delay a push; it cannot forge one. It
does serve the app's code, though, and code it serves runs beside the pen:
the pen's bytes can't be read out, but that code could ask it to sign. A
real app keeps those two apart, or pins its code where users can check it.

The push route is the library's RepoIntake, as in examples/hosted_peer/ in
this repository; this is lab code, not library code.
"""

import asyncio
import socket
from pathlib import Path

import peer  # this machine's peer, exactly as guide one left it
import uvicorn
from dids import resolver
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from fastatp import DIDServer, RepoIntake, RepoMirror
from fastatp.browser import browser_peer_assets
from fastatp.did.document import DIDDocument
from fastatp.server.browser_gate import BrowserGate
from fastatp.server.pq_tunnel import pq_tunnel_http

APP = Path(__file__).resolve().parent / "geese"  # the app: a page and the module it runs

chains: dict[str, dict] = {}  # slug -> a hosted identity's continuity chain, as shelved


async def shelved_document(slug: str):
    """A did.json request: a hosted identity's newest document, or this machine's own."""
    if slug in chains:
        return DIDDocument.from_json_dict(chains[slug]["chain"][-1]["document"])
    if slug == "":
        return peer.document()
    return peer.identity.twin_document() if slug == peer.identity.chain.slug else None


async def shelved_chain(slug: str):
    if slug in chains:
        return chains[slug]
    return peer.identity.chain.to_json() if slug == peer.identity.chain.slug else None


def shelve(slug: str, chain) -> None:
    """The shelf takes a chain only if it is valid and extends what it has; this keeps it."""
    chains[slug] = chain.to_json()


async def hosted_chain(slug: str):
    """The chains a pushed repo is checked against: the shelved ones only, so
    no push is taken for this machine's own identity."""
    return chains.get(slug)


async def mine(request: Request) -> JSONResponse:
    """/mine: the repos this host keeps for people who signed up, as the host
    sees them. Only this machine may ask; the demo shows it backstage. Each is
    read back like any reader would, signature and every hash checked: the
    host can show them, and can't have written a byte of them."""
    if (denied := peer.local_only(request)) is not None:
        return denied
    found = []
    resolve = resolver()  # the identities' documents, as anyone resolves them
    for slug in list(chains):  # a sign-up may land while this reads
        did = f"did:web:{peer.domain}:{slug}"
        repo = peer.server.hosted_repo(did)
        if repo is None:
            continue  # shelved, and no repo pushed yet
        mirror = RepoMirror(did, resolver=resolve)
        await mirror.load_checkpoint(repo.export_car())
        records = [
            {"path": path, "cid": cid.encode(), "value": mirror.get_record(*path.split("/"))}
            for path, cid in sorted(mirror.entries.items())
        ]
        name = did.rsplit(":", 1)[-1][
            :8
        ]  # a name a person would never choose: a slice of the key's hash
        found.append({"name": name, "did": did, "readers": ["its own pen"], "records": records})
    return JSONResponse(found)


async def main() -> None:
    app = await peer.boot()
    gate = BrowserGate()  # a browser reads its own repo by signing a one-time challenge
    gate.install(peer.server)
    # a browser's repo, pushed whole: the first push hosts it, gated and
    # readable by its own pen; a later one replaces it, newer only, except
    # the first from a pen a rotation just named. Each is checked against the
    # pen the shelved chain names now, one at a time.
    intake = RepoIntake(hosted_chain, max_bytes=8 * 1024 * 1024)
    intake.install(peer.server)
    push_car = peer.server.app.routes[-1]  # the route install() just added
    shelf = DIDServer(
        domain=peer.domain,
        resolver=shelved_document,
        chain_resolver=shelved_chain,
        shelf_store=shelve,
    )
    # Ahead of peer.py's routes: the shelf answers every did.json, this
    # machine's own included.
    app.router.routes[0:0] = [
        *shelf.app.routes,
        gate.route(),
        push_car,
        Route("/mine", mine),
        Route("/", lambda request: RedirectResponse("/app/")),
        Mount("/app", StaticFiles(directory=APP, html=True)),
        Mount("/fastatp", browser_peer_assets()),
    ]
    sockets = [peer.listen(socket.AF_INET, "0.0.0.0"), peer.listen(socket.AF_INET6, "::")]
    print(
        f"[{peer.domain}] serving on http://{peer.domain} (LAN)"
        f" and http://[{peer.tunnel_ip}] (tunnel)"
    )
    print(f"[{peer.domain}] Geese: sign up from a browser at http://{peer.domain}/app/")
    config = uvicorn.Config(
        app, port=80, http=pq_tunnel_http(), log_level="warning"
    )  # as peer.py's
    await uvicorn.Server(config).serve(sockets=sockets)


if __name__ == "__main__":
    asyncio.run(main())
