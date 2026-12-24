"""Every record type and route FastATP ships is named under fastatp.com.

An NSID's authority is a domain name read backwards, and belongs to whoever
controls that domain. The names began as ``dev.fastatp.*``, which is
``fastatp.dev``, a domain the project never held.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = (
    "fastatp/**/*.py",
    "rust/crates/*/src/**/*.rs",
    "examples/**/*.py",
    "examples/**/*.js",
    "examples/**/*.mjs",
    "tutorials/lab/**/*.py",
    "tutorials/lab/**/*.js",
)
# "com.fastatp.auth", "dev.fastatp.shelf": the authority, then a name under it.
NAME = re.compile(r"\b([a-z0-9-]+)\.fastatp\.[a-zA-Z]")


def test_every_shipped_name_is_under_fastatp_com():
    found: dict[str, set[str]] = {}
    for pattern in SOURCES:
        for path in ROOT.glob(pattern):
            if "node_modules" in path.parts or not path.is_file():
                continue
            for match in NAME.finditer(path.read_text(encoding="utf-8")):
                found.setdefault(match[1], set()).add(str(path.relative_to(ROOT)))
    assert "com" in found, "the scan found no names at all"
    assert set(found) == {"com"}, {k: sorted(v) for k, v in found.items() if k != "com"}
