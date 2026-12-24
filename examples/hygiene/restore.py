"""Restore a ``backup.py`` snapshot into a state dir — refusing the footgun.

The footgun: ``await Identity.bootstrap()`` decides "does this identity exist?" by
the presence of ``identity.json``. Point it at an incompletely restored state
dir and it does not error — it silently mints a brand-new identity (new keys,
new genesis, new twin) under your durable domain, which every continuity
verifier then sees as an unauthorized key swap. A peer that must already
exist opens itself with ``Identity.load``, which refuses instead. This script
also hard-refuses a backup without ``identity.json``, and refuses to
overwrite an existing identity without ``--force``.

A backup carries no pen, and a pen is never restored. If this machine still
holds the identity's pen (``signing.key`` in ``--state``: the database was
lost, the pen was not), the restore is verified by loading the identity,
which fail-closes on a corrupt head or tampered chain. If it holds none (a
new machine, a pen that is gone), the next step is ``recover.py``: the
rotation pen puts a new signing pen on the restored identity.

Usage:
  python restore.py --backup /backups/alice-2026-07-19 --state ../bluesky_peer/state
"""

from __future__ import annotations

import argparse
import asyncio
import shutil
import sys
from pathlib import Path

from fastatp.exceptions import FastATPError
from fastatp.identity import Identity

PLAIN_FILES = (
    "identity.json",
    "chain.json",
    "repo_head",
    "blocks.sqlite",
    "blobs.sqlite",
    "devices.sqlite",
)


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--backup", required=True, help="snapshot dir produced by backup.py")
    ap.add_argument("--state", required=True, help="state dir to restore into")
    ap.add_argument(
        "--force",
        action="store_true",
        help="overwrite an existing identity in --state (the current one is discarded)",
    )
    args = ap.parse_args()

    backup = Path(args.backup)
    state = Path(args.state)

    if not (backup / "identity.json").exists():
        sys.exit(
            f"{backup} has no identity.json — refusing. Restoring without it leaves a "
            "state dir that bootstrap treats as empty and silently RE-MINTS a new "
            "identity under your domain. Find a complete snapshot."
        )
    if (state / "identity.json").exists() and not args.force:
        sys.exit(f"{state} already holds an identity — pass --force to replace it")

    state.mkdir(parents=True, exist_ok=True)
    for name in PLAIN_FILES:
        if (backup / name).exists():
            shutil.copy2(backup / name, state / name)
            print(f"restored {name}")
        elif name == "devices.sqlite" and (state / name).exists():
            # it tells of the posts of the repo that was here, not of this one
            (state / name).unlink()
            print(f"removed {name}: the backup has none")
    # stale WAL/SHM sidecars from a previous occupant would shadow the
    # restored databases; the snapshot is self-contained, so drop them
    for stale in (*state.glob("*.sqlite-wal"), *state.glob("*.sqlite-shm")):
        stale.unlink()
        print(f"removed stale {stale.name}")

    if not (state / "signing.key").exists():
        # the usual case on a new machine: no pen came with the backup
        print(f"restored, with no pen: run recover.py --state {state} with your rotation pen")
        return

    # the pen survived here: load the identity, which fail-closes on a head
    # that doesn't verify or a tampered chain, so surviving it means the
    # restore is coherent
    try:
        identity = await Identity.load(state_dir=state)
    except FastATPError as exc:
        sys.exit(
            f"the pen in {state} does not open the restored identity ({exc}); if the pen "
            f"is not this identity's, move it aside and run recover.py --state {state}"
        )
    print(f"verified: {identity.did} loads from {state}")


if __name__ == "__main__":
    asyncio.run(main())
