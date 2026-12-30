"""A DID document built in Rust is the one Python builds, and a Python
peer admits a Rust peer by the document it serves.

The first tutorial publishes a peer's WireGuard key in its ``did:web``
document, and a grantor reads the key from there. Both halves are here:
the same options give the same document in either language, and a Rust
peer that serves such a document on a real socket is granted by a Python
reconciler that resolved it.

The Rust side is ``fastatp-cross``'s ``document`` and ``serve-did``,
written against the ``fastatp`` crate alone. Skips cleanly without a Rust
toolchain.
"""

import asyncio
import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from fastatp import Peer, PeerServer, build_did_document, crypto
from fastatp.authz import (
    MemoryWireGuardInterface,
    WireGuardReconciler,
    build_wireguard_service,
    overlay_address,
    parse_wireguard_service,
)
from fastatp.did.document import Service
from fastatp.did.resolver import ContinuityResolver, WebResolver
from tests._ports import free_port

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

if not (Path(CARGO).exists() and RUST_DIR.exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)

WG_KEY = base64.b64encode(bytes(range(1, 33))).decode()
KEY = crypto.generate_keypair("k256").public_key()
ROTATION = crypto.encode_did_key(crypto.generate_keypair("p256").public_key())


@pytest.fixture(scope="session")
def cross_bin() -> Path:
    env = dict(os.environ, PATH=f"{Path(CARGO).parent}{os.pathsep}{os.environ.get('PATH', '')}")
    subprocess.run(
        [CARGO, "build", "-q", "-p", "fastatp-cross"],
        cwd=RUST_DIR,
        env=env,
        check=True,
        timeout=900,
    )
    return RUST_DIR / "target" / "debug" / "fastatp-cross"


def _rust_document(cross_bin: Path, asked: dict) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(cross_bin), "document"],
        input=json.dumps(asked),
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize(
    "options",
    [
        {},
        {"fragment": "signing"},
        {"also_known_as": ["did:web:a.example:twin", "at://a.example"]},
        {"rotation_keys": [ROTATION]},
        {"next_rotation_key_hashes": ["zQmHash"]},
        {"pds_endpoint": "https://a.example"},
        {"wireguard": [WG_KEY, None]},
        {"wireguard": [WG_KEY, "a.example:51820"]},
        {"services": [["#notes", "ExampleNotes", "https://notes.a.example"]]},
        {
            "fragment": "atproto",
            "also_known_as": ["did:web:a.example:twin"],
            "rotation_keys": [ROTATION],
            "next_rotation_key_hashes": ["zQmHash"],
            "pds_endpoint": "http://a.example",
            "wireguard": [WG_KEY, "[2001:db8::1]:51820"],
            "services": [["#notes", "ExampleNotes", "https://notes.a.example"]],
        },
    ],
)
def test_rust_builds_the_document_python_builds(cross_bin, options):
    did = "did:web:a.example"
    ran = _rust_document(cross_bin, {"did": did, "key": crypto.encode_multikey(KEY), **options})
    assert ran.returncode == 0, ran.stderr

    services = []
    if "wireguard" in options:
        services.append(build_wireguard_service(*options["wireguard"]))
    for entry_id, kind, endpoint in options.get("services", []):
        services.append(Service(id=entry_id, type=kind, service_endpoint=endpoint))
    expected = build_did_document(
        did,
        KEY,
        fragment=options.get("fragment", "atproto"),
        also_known_as=options.get("also_known_as"),
        rotation_keys=options.get("rotation_keys"),
        next_rotation_key_hashes=options.get("next_rotation_key_hashes"),
        pds_endpoint=options.get("pds_endpoint"),
        extra_services=services,
    )
    assert json.loads(ran.stdout) == expected.to_json_dict()


@pytest.mark.parametrize(
    "malformed",
    [
        {"fragmnet": "signing"},
        {"fragment": 5},
        {"also_known_as": "did:web:a.example:twin"},
        {"rotation_keys": [ROTATION, 5]},
        {"wireguard": [WG_KEY]},
        {"services": [["#notes", "ExampleNotes"]]},
    ],
)
def test_rust_refuses_an_option_it_cannot_read(cross_bin, malformed):
    """The command the comparison rests on never guesses: an option it does
    not know or cannot read is an error, not a document without it."""
    asked = {"did": "did:web:a.example", "key": crypto.encode_multikey(KEY), **malformed}
    ran = _rust_document(cross_bin, asked)
    assert ran.returncode == 1, ran.stdout


def test_rust_refuses_to_build_a_document_for_what_is_not_a_did(cross_bin):
    asked = {"did": "web:a.example", "key": crypto.encode_multikey(KEY)}
    ran = _rust_document(cross_bin, asked)
    assert ran.returncode == 1
    assert "DID" in ran.stderr
    with pytest.raises(ValueError):
        build_did_document("web:a.example", KEY)


async def test_python_grants_a_rust_peer_by_the_document_it_serves(cross_bin, tmp_path):
    port = free_port()
    domain = f"localhost%3A{port}"
    process = await asyncio.create_subprocess_exec(
        str(cross_bin),
        "serve-did",
        str(tmp_path / "rust-state"),
        domain,
        str(port),
        WG_KEY,
        "203.0.113.5:51820",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert process.stdout is not None and process.stderr is not None
    web = WebResolver()
    try:
        line = await asyncio.wait_for(process.stdout.readline(), timeout=60)
        if not line:
            raise AssertionError((await process.stderr.read()).decode())
        rust = json.loads(line)

        # the document still passes the twin check with what was added to it
        resolver = ContinuityResolver(web, strict=True)
        document = await resolver(rust["did"])
        assert document is not None
        assert [(s.id, s.type) for s in document.service] == [("#wireguard", "WireGuardFirehose")]

        assert parse_wireguard_service(document).endpoint == "203.0.113.5:51820"

        grantor = crypto.generate_keypair("k256")
        server = await PeerServer.create(Peer(did="did:web:grantor.example", signing_key=grantor))
        interface = MemoryWireGuardInterface()
        reconciler = WireGuardReconciler(server, interface, resolver)
        _rkey, capability = await reconciler.grant(rust["did"])

        assert capability.wg_public_key == WG_KEY
        assert interface.peers() == {WG_KEY: f"{overlay_address(WG_KEY)}/128"}
    finally:
        await web.aclose()
        process.kill()
        await process.wait()
