"""The peer process: one PUBLIC persona repo + gated internal repos, one server.

This is the segmentation rule demonstrated, not just documented:

- the persona repo (``did:web:<domain>``) is PUBLIC: a repo a relay crawls
  is one anyone can read, since the relay's read path is unauthenticated
  (atproto's access-controlled spaces are kept outside the repo);
- internal agents (here: the curator) are slug-DID twins hosted GATED on the
  SAME process — the doorman admits only capability holders, and these DIDs
  are never announced to any relay.

Run it behind any https tunnel (Cloudflare Tunnel / Tailscale Funnel — the
DID doc's serviceEndpoint may point at any https host). WebSockets pass
through both. There is no login surface anywhere in this file: writes are
in-process (the pen lives here); reads are open (public repo) or
capability-gated (internal repos).

Usage:
  python peer.py --domain alice.example.com --state ./state [--port 8100] [--pds URL]
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from fastatp import IdentityDocuments
from fastatp.exceptions import IdentityError
from fastatp.identity import Identity
from fastatp.repo.blobs import SqliteBlobStore


async def build_server(
    domain: str,
    state: str | Path,
    *,
    identity_resolver=None,
    mint: bool = False,
    pds: str | None = None,
    **kwargs,
):
    """The composed server: persona identity + blob store, ready to host.

    The identity must already be in ``state`` (``bootstrap_identity.py``
    made it): a serve command pointed at the wrong directory is refused
    rather than minting a stranger. ``mint=True`` is for a demo that starts
    from nothing.

    The server answers the identity's own documents beside its repo
    (``/.well-known/did.json``, the handle file, the twin's document and
    chain), naming ``pds`` (default ``https://<domain>``) as where the repo
    is served: a public peer is its own website. A peer behind something
    private exports them for a static host instead
    (``bootstrap_identity.py --out``) and passes ``identity_documents=None``.

    Returns ``(identity, server)``. The gated curator repo is registered by
    the pipeline when it starts (see pipeline/demo.py) — a peer with no
    internal agents hosts just the public persona repo.
    """
    state = Path(state)
    if mint:
        identity = await Identity.bootstrap(domain=domain, state_dir=state)
    else:
        identity = await Identity.load(state_dir=state)
        if identity.domain != domain:
            raise IdentityError(
                f"{state} holds the identity of {identity.domain or identity.did}, not {domain}"
            )
    # the media capability is optional wiring — a persona posts
    # images, so this peer wires a durable blob store into its repo
    identity.repo.blobs = SqliteBlobStore(state / "blobs.sqlite")
    # a relay asks describeServer before it crawls a host, and refuses a
    # host that does not answer; this host is the persona's, so it answers
    # with the persona's DID. Off unless given: only a peer that asks a
    # relay to crawl it needs it.
    kwargs.setdefault("describe_server", identity.did)
    if "identity_documents" not in kwargs:
        documents = IdentityDocuments()
        # named from the identity held, never from what was typed
        handle = identity.domain or domain
        pds = pds or f"https://{handle}"
        documents.publish(identity, identity.pretty_document(handle=handle, pds_endpoint=pds))
        kwargs["identity_documents"] = documents
    server = identity.create_server(identity_resolver=identity_resolver, **kwargs)
    return identity, server


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--host", default="127.0.0.1", help="bind address (tunnel origin)")
    ap.add_argument("--port", type=int, default=8100)
    ap.add_argument("--pds", help="public https URL of this peer (default: https://<domain>)")
    args = ap.parse_args()

    identity, server = await build_server(args.domain, args.state, pds=args.pds)
    print(f"hosting {identity.did} (public) on {args.host}:{args.port}")
    print("firehose: /xrpc/com.atproto.sync.subscribeRepos")
    await server.serve(host=args.host, port=args.port)


if __name__ == "__main__":
    asyncio.run(main())
