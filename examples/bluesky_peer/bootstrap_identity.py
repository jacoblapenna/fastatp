"""Bootstrap a Bluesky-visible FastATP identity, and export its documents.

One subdomain = one atproto-visible identity. This script mints (or
reloads) the durable identity for ``did:web:<domain>``. The peer
(``peer.py``) serves the identity's documents itself, beside its repo, so a
public peer needs nothing else. ``--out`` exports the same files, byte for
byte, for a static host instead (a CDN page survives your peer being down,
and keeps DID lookups off a peer that sits behind something private):

  <out>/.well-known/did.json         -> the pretty document (did:web resolution)
  <out>/.well-known/atproto-did      -> the handle file (handle -> DID)
  <out>/<slug>/did.json              -> the twin's current document (chain head)
  <out>/<slug>/chain.json            -> the twin's rotation-signed chain —
                                        FastATP's continuity resolver fetches
                                        exactly this path; the network sees
                                        only the pretty DID

Serve the whole <out> tree as the site root of https://<domain>/.

The did.json here is the *atproto-visible* pretty document: same signing key
as the chain head, ``alsoKnownAs`` carrying both the ``at://<handle>`` alias
(the handle IS the domain) and the continuity twin, and an
``AtprotoPersonalDataServer`` service entry pointing at YOUR peer's public
URL (a tunnel hostname works; identity is not tied to the tunnel vendor).

The signing pen is minted into ``--state`` and NEVER leaves it. The rotation
pen (recovery authority, a post-quantum ML-DSA-87 seed) is printed ONCE —
store it colder than this box. The genesis publishes only a hash of its
public key; the rotation page it signs reveals that public key, and the
next pen is again only a hash.

Usage:
  python bootstrap_identity.py --domain alice.example.com --state ./state \
      [--pds https://peer.example.com --out ./static]
"""

from __future__ import annotations

import argparse
import asyncio

from fastatp import IdentityDocuments
from fastatp.crypto import private_key_bytes
from fastatp.identity import Identity


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--domain", required=True, help="the handle/subdomain, e.g. alice.example.com")
    ap.add_argument("--state", required=True, help="durable identity state dir (keys live here)")
    ap.add_argument(
        "--pds",
        help="public https URL of YOUR peer, named in the exported document (required with --out)",
    )
    ap.add_argument("--out", help="export the identity documents here, for a static host")
    args = ap.parse_args()
    if args.out and not args.pds:
        # a static host answering for the domain means the peer is elsewhere,
        # and the document must say where
        ap.error("--out needs --pds: the peer's own https URL, not the static host's")

    identity = await Identity.bootstrap(domain=args.domain, state_dir=args.state)
    assert identity.chain is not None  # did:web bootstrap always builds a chain

    print(f"identity : {identity.did}")
    print(f"handle   : {args.domain}  (the peer serves .well-known/atproto-did, or")
    print(f"           publish DNS TXT _atproto.{args.domain} -> did={identity.did})")
    print(f"twin     : {identity.chain.twin_did}")
    if args.out:
        # the atproto-visible pretty document: handle alias + twin alias +
        # PDS service entry, same signing key as the chain head; the same
        # bytes the peer serves when it serves them itself
        documents = IdentityDocuments()
        documents.publish(
            identity, identity.pretty_document(handle=args.domain, pds_endpoint=args.pds)
        )
        documents.export(args.out)
        print(f"exported : serve {args.out}/ as the site root of https://{args.domain}/")
    if identity.rotation_private_key is not None:
        # printed exactly once at mint; Identity does not persist it
        pen = private_key_bytes(identity.rotation_private_key).hex()
        print("\nROTATION PEN (hex, shown ONCE — store cold, never on this box):")
        print(f"  {pen}")


if __name__ == "__main__":
    asyncio.run(main())
