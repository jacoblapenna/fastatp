"""Recovery path 1: rotate the signing pen, keep the identity.

Turns the page with the COLD rotation pen: mints a fresh signing key, appends
a rotation-signed document to the continuity chain (``Identity.rotate`` checks
the pen against the hash the current head lists before anything mutates),
persists the new key + chain, and re-signs the repo head. Same DID, same twin,
same record CIDs — every strong ref anyone holds to your records still
matches; continuity verifiers see a legitimate, pre-authorized event.

The rotation pen is prompted for (never passed on argv — shell history) or
read from ``--pen-file``. It is single-use: this rotation spends it, and the
new page commits to the hash of a NEXT pen, minted here and printed once.
Store the next pen before you republish; the one you typed is dead.

The documents published before are stale the instant rotation succeeds. A
peer that serves its own documents serves the new ones when it restarts; a
static host gets them from ``--out``, which exports them again: republish it
as the site root. Restart the peer.

Rotating needs the current signing pen. When that pen is gone, ``recover.py``
is the road back instead.

Run with the peer STOPPED (single writer). The domain and curve come from the
state dir itself; there is nothing to retype wrong.

Usage:
  python rotate.py --state ../bluesky_peer/state \
      [--pds https://YOUR-TUNNEL-HOSTNAME --out ../bluesky_peer/static]
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
from pathlib import Path

from fastatp import IdentityDocuments
from fastatp.crypto import (
    ROTATION_ALGORITHM,
    encode_did_key,
    generate_key,
    generate_keypair,
    load_key,
    private_key_bytes,
)
from fastatp.did.continuity import rotation_key_hash
from fastatp.exceptions import CryptoError, DIDDocumentInvalid, IdentityError
from fastatp.identity import Identity


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--state", required=True, help="durable identity state dir")
    ap.add_argument(
        "--pds", help="public https URL of YOUR peer, named in the export (required with --out)"
    )
    ap.add_argument("--out", help="export the refreshed identity documents here, for a static host")
    ap.add_argument(
        "--pen-file", help="file holding the rotation pen hex (default: prompt, no echo)"
    )
    args = ap.parse_args()
    if args.out and not args.pds:
        # a static host answering for the domain means the peer is elsewhere,
        # and the document must say where
        ap.error("--out needs --pds: the peer's own https URL, not the static host's")

    state = Path(args.state)
    try:
        # rotating needs the existing identity: load refuses a bare state
        # dir where bootstrap would mint a fresh one
        identity = await Identity.load(state_dir=state)
    except IdentityError as exc:
        sys.exit(
            f"cannot open the identity in {state} to rotate it: {exc} "
            "(if its signing pen is gone, recover.py replaces it)"
        )
    if identity.chain is None or identity.domain is None:
        sys.exit(f"{identity.did} is a did:key — a did:key's name IS its key; nothing rotates")

    if args.pen_file:
        pen_hex = Path(args.pen_file).read_text(encoding="utf-8").strip()
    else:
        pen_hex = getpass.getpass("rotation pen (hex, from your password manager): ").strip()
    try:
        rotation_pen = load_key(bytes.fromhex(pen_hex), ROTATION_ALGORITHM)
    except (ValueError, CryptoError) as exc:
        sys.exit(f"rotation refused (nothing changed): not a {ROTATION_ALGORITHM} pen: {exc}")
    # check the pen before minting the next one, so a typo shows no new pen
    if (
        rotation_key_hash(rotation_pen.public_key())
        not in identity.chain.head.next_rotation_key_hashes
    ):
        sys.exit("rotation refused (nothing changed): that pen is not the one the chain lists")

    # the next pen is shown BEFORE the rotation: if anything dies between the
    # two, the chain can name no pen you never saw
    next_pen = generate_key(ROTATION_ALGORITHM)
    print("NEXT ROTATION PEN (hex, shown ONCE — store it cold now, beside your current one):")
    print(f"  {private_key_bytes(next_pen).hex()}", flush=True)

    new_signing_key = generate_keypair(identity.curve)
    try:
        await identity.rotate(
            new_signing_key,
            rotation_pen,
            next_rotation_keys=[encode_did_key(next_pen.public_key())],
        )  # rejects a wrong or spent pen before mutating
    except DIDDocumentInvalid as exc:
        sys.exit(
            f"rotation refused (nothing changed; your current pen still stands, "
            f"discard the one above): {exc}"
        )
    print(f"rotated: {identity.did} now signs with a fresh {identity.curve} key")
    print(f"         chain has {len(identity.chain.pages)} pages")
    print("         the pen you typed is now spent: keep only the NEXT pen above")

    if args.out:
        # export the documents again, the same files bootstrap_identity.py
        # exports: the published copies are stale the moment the rotation
        # above succeeded
        documents = IdentityDocuments()
        document = identity.pretty_document(handle=identity.domain, pds_endpoint=args.pds)
        documents.publish(identity, document)
        documents.export(args.out)
        print(f"exported: republish {args.out}/ as the site root of https://{identity.domain}/")
    print("then: restart the peer; it serves the new documents")


if __name__ == "__main__":
    asyncio.run(main())
