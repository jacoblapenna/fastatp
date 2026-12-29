#!/usr/bin/env python3
"""FastATP's version: read it, change it, and check nothing was left behind.

The version is written once, in ``rust/Cargo.toml`` under
``[workspace.package]``, in Cargo's spelling (``0.5.1-dev.0``,
``0.5.1-rc.1``, ``0.5.1``). Every crate takes it from there
(``version.workspace = true``), and so does the Python package: maturin
reads it from the ``fastatp-py`` crate and spells it for Python
(``0.5.1.dev0``, ``0.5.1rc1``, ``0.5.1``), so ``pyproject.toml`` and
``uv.lock`` name no version at all.

Three things repeat it and cannot draw from it, so this script writes them
and ``--check`` (and the test suite) holds them to it:

- the two exact pins beside it in ``rust/Cargo.toml``, which ``fastatp``
  puts on ``fastatp-core`` and ``fastatp-macros``;
- ``rust/Cargo.lock``, which records every crate of the workspace;
- ``rust/props/Cargo.lock``, the property tests' own lock, which records
  ``fastatp-core``.

    python3 scripts/set_version.py 0.5.2.dev0   # or 0.5.2-dev.0: either spelling
    python3 scripts/set_version.py --show       # the version, as Python spells it
    python3 scripts/set_version.py --check      # exit 1 if anything disagrees

It edits text and runs nothing, so it needs no toolchain and no network,
and it runs on a system ``python3`` older than the package supports.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

MANIFEST = "rust/Cargo.toml"
#: every lock that records one of FastATP's own crates
LOCKS = ("rust/Cargo.lock", "rust/props/Cargo.lock")
#: the crates ``fastatp`` is published with, pinned at exactly its version
PINNED = ("fastatp-core", "fastatp-macros")

# ASCII digits and no leading zeros: Cargo refuses 0.5.01 and 0.5.1-dev.01
NUMBER = r"(?:0|[1-9][0-9]*)"
CARGO = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(?:dev|rc)\.{NUMBER})?")
OWN_VERSION = re.compile(r'^version = "([^"]*)"$', re.M)
CRATE_NAME = re.compile(r'^name = "([^"]+)"$', re.M)


def cargo_spelling(version: str) -> str:
    """A version as Cargo spells it: 0.5.1.dev0 -> 0.5.1-dev.0, 0.5.1rc1 -> 0.5.1-rc.1."""
    return re.sub(r"(?:\.(dev)|(rc))(\d+)$", lambda m: f"-{m[1] or m[2]}.{m[3]}", version)


def python_spelling(version: str) -> str:
    """A version as Python spells it: 0.5.1-dev.0 -> 0.5.1.dev0, 0.5.1-rc.1 -> 0.5.1rc1."""
    version = re.sub(r"-dev\.(\d+)$", r".dev\1", version)
    return re.sub(r"-rc\.(\d+)$", r"rc\1", version)


def read(root: Path) -> str:
    """The version, in Cargo's spelling, from the one place it is written."""
    found = OWN_VERSION.findall((root / MANIFEST).read_text(encoding="utf-8"))
    if len(found) != 1:
        raise SystemExit(f"version: expected one version line in {MANIFEST}, found {found}")
    if not CARGO.fullmatch(found[0]):
        raise SystemExit(f"version: {MANIFEST} says {found[0]!r}, which is not X.Y.Z[-dev.N|-rc.N]")
    return found[0]


def crates(root: Path) -> dict[str, Path]:
    """Every workspace crate's manifest, by crate name."""
    found = {}
    for manifest in sorted((root / "rust" / "crates").glob("*/Cargo.toml")):
        names = CRATE_NAME.findall(manifest.read_text(encoding="utf-8"))
        if not names:
            raise SystemExit(f"version: no crate name in {manifest}")
        found[names[0]] = manifest
    if not found:
        raise SystemExit("version: no crates under rust/crates")
    return found


def _pin(name: str) -> re.Pattern[str]:
    return re.compile(rf'^({re.escape(name)} = \{{[^}}\n]*\bversion = )"=([^"]*)"', re.M)


def _locked(name: str) -> re.Pattern[str]:
    # a crate of this tree has no `source` line; one of the same name from a
    # registry has, and is somebody else's
    return re.compile(
        rf'(\[\[package\]\]\nname = "{re.escape(name)}"\nversion = )"([^"]*)"(?!\nsource = )'
    )


def problems(root: Path) -> list[str]:
    """Everything in the tree that disagrees with the version. Empty when all is well."""
    version = read(root)
    found = []
    manifest = (root / MANIFEST).read_text(encoding="utf-8")
    for name in PINNED:
        pins = [pin for _, pin in _pin(name).findall(manifest)]
        if pins != [version]:
            found.append(f"{MANIFEST} pins {name} at {pins}, the version is {version}")

    own = crates(root)
    for path in own.values():
        text = path.read_text(encoding="utf-8")
        where = path.relative_to(root)
        if OWN_VERSION.search(text) or "version.workspace = true" not in text:
            found.append(f"{where} writes its own version; it must say version.workspace = true")
        if 'version = "=' in text:
            found.append(f"{where} pins a version itself; the pins live in {MANIFEST}")

    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    if OWN_VERSION.search(pyproject) or 'dynamic = ["version"]' not in pyproject:
        found.append('pyproject.toml writes a version; it must say dynamic = ["version"]')
    uv_lock = root / "uv.lock"
    if uv_lock.exists() and re.search(
        r'name = "fastatp"\nversion = ', uv_lock.read_text(encoding="utf-8")
    ):
        found.append("uv.lock records a version for fastatp; run `uv lock`")

    for lock in LOCKS:
        text = (root / lock).read_text(encoding="utf-8")
        seen = 0
        for name in own:
            for _, locked in _locked(name).findall(text):
                seen += 1
                if locked != version:
                    found.append(f"{lock} has {name} at {locked}, the version is {version}")
            if lock == LOCKS[0] and not _locked(name).search(text):
                found.append(f"{lock} has no entry for {name}")
        if not seen:
            found.append(f"{lock} records none of FastATP's crates")
    return found


def write(root: Path, version: str) -> str:
    """Set the version everywhere it is written or repeated. Returns Cargo's spelling."""
    new = cargo_spelling(version)
    if not CARGO.fullmatch(new):
        raise SystemExit(
            f"version: {version!r} is not X.Y.Z, X.Y.Z.devN or X.Y.ZrcN, in either spelling"
        )
    read(root)  # the one line is there to replace
    was = {name: (root / name).read_text(encoding="utf-8") for name in (MANIFEST, *LOCKS)}
    now = dict(was)
    now[MANIFEST] = OWN_VERSION.sub(f'version = "{new}"', now[MANIFEST])
    for name in PINNED:
        now[MANIFEST], count = _pin(name).subn(rf'\1"={new}"', now[MANIFEST])
        if count != 1:
            raise SystemExit(f"version: expected one pin on {name} in {MANIFEST}, found {count}")
    for lock in LOCKS:
        for name in crates(root):
            # only our own entries move: a dependency can sit at the very
            # version this tree is at, and it must stay there
            now[lock] = _locked(name).sub(rf'\1"{new}"', now[lock])

    for name, text in now.items():
        (root / name).write_text(text, encoding="utf-8")
    left = problems(root)
    if left:
        # all or nothing: a tree this script cannot finish is left as it was
        for name, text in was.items():
            (root / name).write_text(text, encoding="utf-8")
        raise SystemExit("version: nothing changed: " + "\nversion: ".join(left))
    return new


def main(argv: list[str], root: Path | None = None) -> int:
    if root is None:
        root = Path(__file__).resolve().parent.parent
    if len(argv) != 2:
        print("usage: set_version.py X.Y.Z[.devN|rcN] | --show | --check", file=sys.stderr)
        return 2
    if argv[1] == "--show":
        print(python_spelling(read(root)))
        return 0
    if argv[1] == "--check":
        found = problems(root)
        for problem in found:
            print(f"version: {problem}", file=sys.stderr)
        return 1 if found else 0
    new = write(root, argv[1])
    print(f"version: {python_spelling(new)} ({new} in Cargo) in {MANIFEST} and {', '.join(LOCKS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
