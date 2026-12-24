"""Every record type and route FastATP ships is named under fastatp.com.

An NSID's authority is a domain name read backwards, and belongs to whoever
controls that domain. The names began as ``dev.fastatp.*``, which is
``fastatp.dev``, a domain the project never held.
"""

import re
from pathlib import Path

import pytest

from fastatp.authz import Capability, Delegation, Revocation
from fastatp.authz.attestation import Attestation
from fastatp.exceptions import LexiconValidationError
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


DID = "did:web:bob.example"
TIME = "2030-01-01T00:00:00Z"
CID = "bafyreigihryyhwr2r3feeddnhbasneg5sjvtonlsjm2cq5vdzp3pfebmta"
# every field of every record, as it is spelled in one
RECORDS = {
    Capability: {
        "subject": DID,
        "actions": ["subscribe"],
        "expiresAt": TIME,
        "note": "a reader",
        "wgPublicKey": "key",
    },
    Revocation: {
        "subject": DID,
        "capabilityRkey": "3mz23jmkvekiw",
        "capabilityCid": CID,
        "revokedAt": TIME,
        "reason": "revoked",
    },
    Delegation: {
        "subject": DID,
        "issuer": DID,
        "expiresAt": TIME,
        "scope": "reserved",
        "note": "a phone",
        "servedAt": "https://bob.example",
    },
    Attestation: {
        "contextId": "request-1",
        "ephemeralDid": DID,
        "wgPublicKey": "key",
        "endpoint": "wg://host",
        "expiresAt": TIME,
    },
}
RENAMED = [
    (record, name, field.alias)
    for record in RECORDS
    for name, field in record.model_fields.items()
    if field.alias != name
]


@pytest.mark.parametrize("record", RECORDS)
def test_every_field_is_spelled_as_atproto_spells_one(record):
    """In the record, that is. The lexicon's own words may not name a field
    by the name it has in Python either: they are published with it."""
    main = record.to_lexicon_json()["defs"]["main"]
    assert set(main["record"]["properties"]) == set(RECORDS[record])
    for field in record.model_fields:
        assert "_" not in field or field not in main["description"], field
    whole = {"$type": record.nsid, **RECORDS[record]}
    assert record.from_json_dict(whole).to_json_dict() == whole


@pytest.mark.parametrize(("record", "old", "new"), RENAMED)
def test_a_record_with_a_field_spelled_the_old_way_is_refused(record, old, new):
    """Read without it, a grant that ends would be one that never does. Rust
    refuses the same ones (``a_field_spelled_the_old_way_is_refused``)."""
    fields = RECORDS[record]
    with pytest.raises(LexiconValidationError, match=new):
        record.from_json_dict({**fields, old: fields[new]})
    only_old = {name: value for name, value in fields.items() if name != new}
    with pytest.raises(LexiconValidationError, match=new):
        record.from_json_dict({**only_old, old: fields[new]})


def test_every_renamed_field_is_tried():
    assert len(RENAMED) == 11
