"""Snapshot a FastATP ``state/`` directory into a consistent backup.

Both stores are WAL-mode SQLite: a plain ``cp``/``rsync`` from under a live
writer copies a stale or torn database. This script uses SQLite's online
backup API, which folds the WAL into one consistent file per database. That
fixes per-file corruption — and the repo's head and seq live in the same
file as its blocks (``blocks.sqlite``), so one consistent copy of that file is
the whole repo. The store garbage-collects on every commit, so the snapshot
is only coherent when nothing is writing. **Stop the peer first** — the same
single-writer discipline as ``post.py``.

No pen is ever copied: not ``signing.key``, and not ``rotation.key``, which
should not exist on the box at all. A pen is never restored; a lost one is
replaced through the rotation pen (``recover.py``). So the archive holds
no key, and losing it signs nothing in your name.

Usage:
  python backup.py --state ../bluesky_peer/state --dest /backups/alice-2026-07-19
"""

from __future__ import annotations

import argparse
import shutil
import sqlite3
import sys
from pathlib import Path

PLAIN_FILES = ("identity.json", "chain.json", "repo_head")  # repo_head: pre-0.3 dirs only
SQLITE_FILES = ("blocks.sqlite", "blobs.sqlite")


def snapshot_sqlite(src: Path, dst: Path) -> None:
    src_db = sqlite3.connect(src)
    dst_db = sqlite3.connect(dst)
    try:
        src_db.backup(dst_db)  # folds the WAL in; dst is one consistent file
    finally:
        dst_db.close()
        src_db.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--state", required=True, help="the state dir to snapshot")
    ap.add_argument("--dest", required=True, help="destination dir (created; must be empty)")
    args = ap.parse_args()

    state = Path(args.state)
    dest = Path(args.dest)
    if not (state / "identity.json").exists():
        sys.exit(f"{state} has no identity.json — not a minted state dir; nothing to back up")
    if dest.exists() and any(dest.iterdir()):
        sys.exit(f"{dest} already exists and is not empty — refusing to mix snapshots")
    dest.mkdir(parents=True, exist_ok=True)

    copied: list[str] = []
    for name in PLAIN_FILES:
        if (state / name).exists():
            shutil.copy2(state / name, dest / name)
            copied.append(name)
    for name in SQLITE_FILES:
        if (state / name).exists():
            snapshot_sqlite(state / name, dest / name)
            copied.append(f"{name} (sqlite snapshot)")
    if (state / "rotation.key").exists():
        print(
            "WARNING: rotation.key exists in the state dir. The rotation pen "
            "should live in a password manager, not on the serving box.",
            file=sys.stderr,
        )

    print(f"snapshot: {dest}")
    for name in copied:
        print(f"  {name}")
    print("no pen in it: a restore onto a machine without this pen recovers with recover.py")


if __name__ == "__main__":
    main()
