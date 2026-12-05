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

The emitted ``--out`` tree is the moment-of-truth artifact: the previously
published ``did.json``/``chain.json`` are stale the instant rotation succeeds.
Republish it as the site root, restart the peer, and update any
password-manager copy of ``signing.key``.

Run with the peer STOPPED (single writer). The domain and curve come from the
state dir itself; there is nothing to retype wrong.

Usage:
  python rotate.py --state ../bluesky_peer/state \
      --pds https://YOUR-TUNNEL-HOSTNAME --out ../bluesky_peer/static
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
from pathlib import Path

from fastatp import build_did_document
from fastatp.crypto import (
    ROTATION_ALGORITHM,
    encode_any_did_key,
    generate_key,
    generate_keypair,
    load_key,
    private_key_bytes,
)
from fastatp.did.continuity import rotation_key_hash
from fastatp.exceptions import CryptoError, DIDDocumentInvalid
from fastatp.identity import Identity


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--state", required=True, help="durable identity state dir")
    ap.add_argument("--pds", required=True, help="public https URL of YOUR peer")
    ap.add_argument("--out", required=True, help="output dir for the refreshed static artifacts")
    ap.add_argument(
        "--pen-file", help="file holding the rotation pen hex (default: prompt, no echo)"
    )
    args = ap.parse_args()

    state = Path(args.state)
    if not (state / "identity.json").exists():
        # never fall through to bootstrap-as-mint: rotating requires the
        # existing identity, and a bare state dir would mint a fresh one
        sys.exit(f"{state} has no identity.json — nothing to rotate. Restore it first.")

    identity = await Identity.bootstrap(state_dir=state)
    if identity.chain is None or identity.domain is None:
        sys.exit(f"{identity.did} is a did:key — a did:key's name IS its key; nothing rotates")

    if args.pen_file:
        pen_hex = Path(args.pen_file).read_text().strip()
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
            next_rotation_keys=[encode_any_did_key(next_pen.public_key())],
        )  # rejects a wrong or spent pen before mutating
    except DIDDocumentInvalid as exc:
        sys.exit(
            f"rotation refused (nothing changed; your current pen still stands, "
            f"discard the one above): {exc}"
        )
    print(f"rotated: {identity.did} now signs with a fresh {identity.curve} key")
    print(f"         chain has {len(identity.chain.pages)} pages")
    print("         the pen you typed is now spent: keep only the NEXT pen above")

    # re-emit the static artifacts, same layout as bootstrap_identity.py —
    # the published copies are stale the moment the rotation above succeeded
    doc = build_did_document(
        did=identity.did,
        signing_key=identity.signing_key.public_key(),
        also_known_as=[f"at://{identity.domain}", identity.chain.twin_did],
        pds_endpoint=args.pds,
    )
    out = Path(args.out)
    slug = identity.chain.twin_did.rsplit(":", 1)[-1]
    (out / ".well-known").mkdir(parents=True, exist_ok=True)
    (out / slug).mkdir(parents=True, exist_ok=True)
    (out / ".well-known" / "did.json").write_text(json.dumps(doc.to_json_dict(), indent=2) + "\n")
    (out / ".well-known" / "atproto-did").write_text(identity.did + "\n")
    (out / slug / "did.json").write_text(
        json.dumps(identity.chain.head.to_json_dict(), indent=2) + "\n"
    )
    (out / slug / "chain.json").write_text(json.dumps(identity.chain.to_json()) + "\n")

    print(f"artifacts: republish {out}/ as the site root of https://{identity.domain}/")
    print("then: restart the peer; update any password-manager copy of signing.key")


if __name__ == "__main__":
    asyncio.run(main())
