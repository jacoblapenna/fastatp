"""Every record type and route FastATP ships is named under fastatp.com.

An NSID's authority is a domain name read backwards, and belongs to whoever
controls that domain. The names began as ``dev.fastatp.*``, which is
``fastatp.dev``, a domain the project never held.
"""

import re
from pathlib import Path

from fastatp.authz import Capability, Delegation, Revocation
from fastatp.authz.attestation import Attestation
from fastatp.peerapp import PUSH_INTAKE_PATH
from fastatp.server.browser_gate import CHALLENGE_PATH
from fastatp.server.did_server import SHELF_INTAKE_PATH

ROOT = Path(__file__).resolve().parent.parent
SOURCES = (
    "fastatp/**/*.py",
    "rust/crates/*/src/**/*.rs",
    "rust/crates/*/examples/**/*.rs",
    "examples/**/*.py",
    "examples/**/*.js",
    "examples/**/*.mjs",
    "tutorials/lab/**/*.py",
    "tutorials/lab/**/*.js",
)
# All of what comes before ".fastatp." in a name: "com", "dev", "org.com".
NAME = re.compile(r"(?<![\w.-])([a-z0-9-]+(?:\.[a-z0-9-]+)*)\.fastatp\.[a-zA-Z]")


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


def test_the_record_types_and_routes_are_under_fastatp_com():
    for record in (Capability, Delegation, Attestation, Revocation):
        assert record.nsid.startswith("com.fastatp."), record.nsid
    for route in (PUSH_INTAKE_PATH, CHALLENGE_PATH, SHELF_INTAKE_PATH):
        assert route.startswith("/xrpc/com.fastatp."), route


def test_the_scan_reads_the_whole_authority():
    assert NAME.search('"dev.fastatp.auth.x"')[1] == "dev"
    assert NAME.search('"/xrpc/org.com.fastatp.auth.x"')[1] == "org.com"
    assert NAME.search("from fastatp.authz import x") is None
