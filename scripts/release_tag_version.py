#!/usr/bin/env python3
"""Check a release tag against the package version, and stamp rc builds.

Run by release.yml before anything is built:

    python3 scripts/release_tag_version.py "$GITHUB_REF_NAME"

The version is written once, in ``rust/Cargo.toml`` (see
``scripts/set_version.py``), and a release commit always carries the exact
release version there, ``X.Y.Z``. Two tags are accepted for that commit:

- ``vX.Y.Z`` builds and publishes ``X.Y.Z`` (PyPI, then crates.io).
- ``vX.Y.ZrcN`` builds the same commit as ``X.Y.ZrcN`` (TestPyPI) by
  setting the version to the rc, in Cargo's spelling (``X.Y.Z-rc.N``), for
  this build only: the one line, the pins beside it and the Cargo locks,
  exactly as ``set_version.py`` does for any other version. So ``cargo
  --locked`` still passes and every artifact says the rc: the wheel (maturin
  reads the version from the crate), the wasm bundle's VERSION file and its
  ``bundle_version()``, and the crates a dry run packages. Nothing is
  committed.

A tree where a pin or a lock disagrees with the version is refused, and so
is anything else, in particular a dev version (``X.Y.Z-dev.N``, what
``main`` carries between releases): dev builds never publish.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import set_version

RELEASE = re.compile(r"\d+\.\d+\.\d+")


def main(argv: list[str], root: Path | None = None) -> int:
    if len(argv) != 2 or not argv[1].startswith("v"):
        print("usage: release_tag_version.py vX.Y.Z | vX.Y.ZrcN", file=sys.stderr)
        return 2
    tag = argv[1][1:]
    if root is None:
        root = Path(__file__).resolve().parent.parent
    version = set_version.read(root)
    print(f"version: {version}   tag: v{tag}")

    if not RELEASE.fullmatch(version):
        raise SystemExit(
            f"release-tag: refusing: {version} is not a release version (X.Y.Z). "
            "Dev versions never publish; tag a release PR's merge commit."
        )
    left = set_version.problems(root)
    if left:
        raise SystemExit("release-tag: refusing: " + "\nrelease-tag: refusing: ".join(left))
    if tag == version:
        return 0
    if re.fullmatch(rf"{re.escape(version)}rc\d+", tag) is None:
        raise SystemExit(f"release-tag: refusing: tag must be v{version} or v{version}rcN")

    rc = set_version.write(root, tag)
    print(f"release-tag: building this commit as {tag} ({rc} in Cargo)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
