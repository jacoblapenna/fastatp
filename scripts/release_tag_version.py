#!/usr/bin/env python3
"""Check a release tag against the package version, and stamp rc builds.

Run by release.yml before anything is built:

    python3 scripts/release_tag_version.py "$GITHUB_REF_NAME"

``pyproject.toml`` on a release commit always carries the exact release
version, ``X.Y.Z``. Two tags are accepted for that commit:

- ``vX.Y.Z`` builds and publishes ``X.Y.Z`` (PyPI).
- ``vX.Y.ZrcN`` builds the same commit as ``X.Y.ZrcN`` (TestPyPI) by
  stamping the rc version into ``pyproject.toml`` and ``uv.lock``, and into
  the Rust crates and ``rust/Cargo.lock`` in Cargo's spelling
  (``X.Y.Z-rc.N``), for this build only. So ``uv sync --locked`` and
  ``cargo --locked`` still pass and every artifact says the rc: the wheel,
  the wasm bundle's VERSION file and its ``bundle_version()``, and the
  crates a dry run packages. Nothing is committed.

The crates must already carry the same ``X.Y.Z`` as ``pyproject.toml``; a
release commit where they differ is refused.

Anything else is refused, in particular a dev version (``X.Y.Z.devN``, what
``main`` carries between releases): dev builds never publish.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

RELEASE = re.compile(r"\d+\.\d+\.\d+")
PYPROJECT_VERSION = re.compile(r'^version = "([^"]+)"$', re.M)


def _stamp(path: Path, pattern: str, old: str, new: str) -> None:
    text = path.read_text()
    stamped, count = re.subn(
        pattern, lambda m: m.group(0).replace(f'"{old}"', f'"{new}"'), text, flags=re.M
    )
    if count != 1:
        raise SystemExit(f"release-tag: expected one version line in {path}, found {count}")
    path.write_text(stamped)


SIBLING_PIN = re.compile(r'^([A-Za-z0-9_-]+) = \{[^}\n]*\bversion = "=([^"]+)"', re.M)
CRATE_NAME = re.compile(r'^name = "([^"]+)"$', re.M)


def cargo_version(version: str) -> str:
    """A PEP 440 release or rc version in Cargo's spelling: 0.4.1rc1 -> 0.4.1-rc.1."""
    return re.sub(r"rc(\d+)$", r"-rc.\1", version)


def _crates(root: Path) -> dict[str, Path]:
    """Every workspace crate's manifest, by crate name."""
    found = {}
    for manifest in sorted((root / "rust" / "crates").glob("*/Cargo.toml")):
        names = CRATE_NAME.findall(manifest.read_text())
        if not names:
            raise SystemExit(f"release-tag: no crate name in {manifest}")
        found[names[0]] = manifest
    if not found:
        raise SystemExit("release-tag: no crates under rust/crates")
    return found


def _check_crates(root: Path, version: str) -> dict[str, Path]:
    crates = _crates(root)
    for name, manifest in crates.items():
        # a manifest has one line-start version: its own ([package] comes
        # first, and dependencies spell theirs inline)
        got = PYPROJECT_VERSION.findall(manifest.read_text())
        if got != [version]:
            raise SystemExit(
                f"release-tag: refusing: crate {name} is at {got}, pyproject.toml is at {version}"
            )
    # a crate that pins a sibling exactly must pin this version, or the
    # crates could not be published together
    for name, manifest in crates.items():
        for sibling, pin in SIBLING_PIN.findall(manifest.read_text()):
            if sibling in crates and pin != version:
                raise SystemExit(
                    f"release-tag: refusing: crate {name} pins {sibling} at ={pin}, "
                    f"pyproject.toml is at {version}"
                )
    return crates


def _stamp_crates(root: Path, crates: dict[str, Path], version: str, rc: str) -> None:
    """Stamp ``rc`` (Cargo spelling) over ``version`` in every crate and the lock."""
    for manifest in crates.values():
        text = manifest.read_text()
        # the crate's own version, and any exact pin on a sibling crate
        stamped, own = re.subn(
            rf'^version = "{re.escape(version)}"$', f'version = "{rc}"', text, flags=re.M
        )
        if own != 1:
            raise SystemExit(f"release-tag: expected one version line in {manifest}, found {own}")
        stamped = stamped.replace(f'version = "={version}"', f'version = "={rc}"')
        manifest.write_text(stamped)

    lock = root / "rust" / "Cargo.lock"
    text = lock.read_text()
    for name in crates:
        text, count = re.subn(
            rf'(\[\[package\]\]\nname = "{re.escape(name)}"\nversion = )"{re.escape(version)}"',
            rf'\1"{rc}"',
            text,
        )
        if count != 1:
            raise SystemExit(f"release-tag: expected one {name} entry in {lock}, found {count}")
    lock.write_text(text)


def main(argv: list[str], root: Path | None = None) -> int:
    if len(argv) != 2 or not argv[1].startswith("v"):
        print("usage: release_tag_version.py vX.Y.Z | vX.Y.ZrcN", file=sys.stderr)
        return 2
    tag = argv[1][1:]
    if root is None:
        root = Path(__file__).resolve().parent.parent
    pyproject = root / "pyproject.toml"
    found = PYPROJECT_VERSION.findall(pyproject.read_text())
    if len(found) != 1:
        raise SystemExit(f"release-tag: expected one version line in pyproject.toml, found {found}")
    version = found[0]
    print(f"pyproject version: {version}   tag: v{tag}")

    if not RELEASE.fullmatch(version):
        raise SystemExit(
            f"release-tag: refusing: pyproject version {version} is not a release version "
            "(X.Y.Z). Dev versions never publish; tag a release PR's merge commit."
        )
    crates = _check_crates(root, version)
    if tag == version:
        return 0
    rc = re.fullmatch(rf"{re.escape(version)}rc(\d+)", tag)
    if rc is None:
        raise SystemExit(f"release-tag: refusing: tag must be v{version} or v{version}rcN")

    _stamp(pyproject, r'^version = "[^"]+"$', version, tag)
    _stamp(
        root / "uv.lock",
        r'\[\[package\]\]\nname = "fastatp"\nversion = "[^"]+"\nsource = \{ editable = "\." \}',
        version,
        tag,
    )
    _stamp_crates(root, crates, version, cargo_version(tag))
    print(
        f"release-tag: building this commit as {tag} (stamped into pyproject.toml and "
        f"uv.lock, and as {cargo_version(tag)} into the crates and rust/Cargo.lock)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
