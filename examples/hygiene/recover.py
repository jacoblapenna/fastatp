"""Recovery when the signing pen is gone: a new pen, the same identity.

A pen is never restored from a backup. When it is lost (a dead machine, a
disk that failed, a restore onto a new box), ``restore.py`` brings back the
state, which holds no pen, and this script puts a new pen on it with the
COLD rotation pen: ``Identity.recover`` mints a fresh signing key, appends a
page naming it to the continuity chain, signed by the rotation pen, and
re-signs the repo head. Same DID, same twin, same record CIDs; followers
accept it as they accept any rotation, from the chain. The old pen is never
read, and if a thief holds it, the chain no longer names it.

``Identity.recover`` refuses, with nothing written, a wrong or spent
rotation pen and a repo the old pen did not sign. The rotation pen is
prompted for (never passed on argv, which shell history keeps) or read from
``--pen-file``. It is single-use: the new page commits to the hash of a NEXT
pen, minted here and printed once. Store it before you republish.

With no copy of the repo left, bring ``chain.json`` alone and add
``--empty-repo``: the same identity goes on with an empty repo. The chain is
public, so a copy of the one you served will do, if it is from after your
last rotation: an older one does not list your current rotation pen.

Run with the peer STOPPED (single writer). The domain and curve come from
the state dir itself.

Usage:
  python recover.py --state ../bluesky_peer/state \\
      [--empty-repo] \\
      [--pds https://YOUR-TUNNEL-HOSTNAME --out ../bluesky_peer/static]
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import sys
from pathlib import Path

from fastatp import IdentityDocuments
from fastatp.crypto import (
    ROTATION_ALGORITHM,
    algorithm_of,
    encode_did_key,
    generate_key,
    load_key,
    private_key_bytes,
)
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.exceptions import CryptoError, FastATPError
from fastatp.identity import Identity


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--state", required=True, help="the restored state dir (no pen in it)")
    ap.add_argument(
        "--pds", help="public https URL of YOUR peer, named in the export (required with --out)"
    )
    ap.add_argument("--out", help="export the refreshed identity documents here, for a static host")
    ap.add_argument(
        "--pen-file", help="file holding the rotation pen hex (default: prompt, no echo)"
    )
    ap.add_argument(
        "--empty-repo",
        action="store_true",
        help="no copy of the repo is left: begin an empty one if the state dir holds none",
    )
    args = ap.parse_args()
    if args.out and not args.pds:
        ap.error("--out needs --pds: the peer's own https URL, not the static host's")

    state = Path(args.state)
    if (state / "signing.key").exists():
        sys.exit(
            f"{state} still holds a signing pen: if it is this identity's, rotate.py replaces "
            "it; recovering is for a pen that is gone. Move it aside to recover anyway."
        )
    try:
        chain = ContinuityChain.from_json(
            json.loads((state / "chain.json").read_text(encoding="utf-8"))
        )
        chain.verify()
    except FileNotFoundError:
        sys.exit(f"{state} lacks chain.json: restore.py a backup, or fetch the one you served")
    except FastATPError as exc:
        sys.exit(f"recovery refused (nothing changed): {state}/chain.json does not verify: {exc}")
    if args.out and not chain.pretty_did:
        # a shelved identity has no did:web of its domain's own to export
        ap.error("--out is for a did:web of its own domain; a shelved identity's shelf serves it")

    if args.pen_file:
        pen_hex = Path(args.pen_file).read_text(encoding="utf-8").strip()
    else:
        pen_hex = getpass.getpass("rotation pen (hex, from your password manager): ").strip()
    try:
        rotation_pen = load_key(bytes.fromhex(pen_hex), ROTATION_ALGORITHM)
    except (ValueError, CryptoError) as exc:
        sys.exit(f"recovery refused (nothing changed): not a {ROTATION_ALGORITHM} pen: {exc}")
    # check the pen before minting the next one, so a typo shows no new pen
    if rotation_key_hash(rotation_pen.public_key()) not in chain.head.next_rotation_key_hashes:
        sys.exit("recovery refused (nothing changed): that pen is not the one the chain lists")

    # the next pen is shown BEFORE the recovery: if anything dies between
    # the two, the chain can name no pen you never saw
    next_pen = generate_key(ROTATION_ALGORITHM)
    print("NEXT ROTATION PEN (hex, shown ONCE — store it cold now, beside your current one):")
    print(f"  {private_key_bytes(next_pen).hex()}", flush=True)

    try:
        identity = await Identity.recover(
            state_dir=state,
            rotation_private_key=rotation_pen,
            next_rotation_keys=[encode_did_key(next_pen.public_key())],
            # the new pen is of the curve the old one was
            algorithm=algorithm_of(chain.head.get_verification_method().public_key()),
            empty_repo_ok=args.empty_repo,
        )
    except FastATPError as exc:
        sys.exit(
            f"recovery refused (nothing changed; your current pen still stands, "
            f"discard the one above): {exc}"
        )
    print(f"recovered: {identity.did} now signs with a new {identity.curve} pen")
    print(f"           chain has {len(identity.chain.pages) if identity.chain else 0} pages")
    print(f"           the repo holds {identity.repo.record_count()} records")
    print("           the pen you typed is now spent: keep only the NEXT pen above")

    if args.out:
        # the published documents name the lost pen: export them again
        documents = IdentityDocuments()
        document = identity.pretty_document(handle=identity.domain, pds_endpoint=args.pds)
        documents.publish(identity, document)
        documents.export(args.out)
        print(f"exported: republish {args.out}/ as the site root of https://{identity.domain}/")
    print("then: start the peer; it serves the new documents")


if __name__ == "__main__":
    asyncio.run(main())
