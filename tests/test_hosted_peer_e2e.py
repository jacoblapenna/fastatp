"""The hosted-peer capability, end to end.

The shipped wasm bundle (driven under Node 22 — same artifact, same WebCrypto)
runs connection zero against an example builder composed ONLY of shipped
primitives, pushes pen-signed state to the host's repo intake, reads its own
repo back as its owner, delegates device pens that sync through the browser
gate, locks one out at the next connect after its delegation is deleted, and
then loses every device and recovers with the paper secret onto a new pen.
Every hop verifies; no secret ever crosses the wire.

The same client then does all of it again against the Rust host
(`rust/crates/fastatp/examples/hosted_peer.rs`), which must answer every
step the way the Python one does.
"""

import asyncio
import binascii
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from fastatp import browser, crypto
from fastatp.authz.capability import live_capabilities
from fastatp.authz.delegation import Delegation, live_delegations
from fastatp.browser import bundled_version
from fastatp.did.document import DIDDocument
from fastatp.repo.repo import Repo

REPO_ROOT = Path(__file__).resolve().parent.parent
# the bundle of the fastatp under test: an installed wheel brings its own
STATIC = Path(browser.__file__).parent / "static" / "fastatp_wasm_bg.wasm"
CLIENT = REPO_ROOT / "examples" / "hosted_peer" / "client.mjs"
NODE = shutil.which("node") or ""
DOMAIN = "shelf.example"
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

# what the client reports for each step, whichever host it talks to
PHASES = {
    "shelf-put-chain": 201,
    "signup": 201,
    "push-1": 200,
    "owner-pull-device1": 200,
    "push-device2-repo": 201,
    "owner-pull-device2-repo": 200,
    "stranger-pull-device2-repo": 404,
    "sync-device2": 200,
    "sync-stranger": 404,
    "push-severance": 200,
    "sync-device2-severed": 404,
    "push-replay": 409,
    "sync-device2-after-replay": 404,
    "recovery-put-chain": 201,
    "recovery-pull": 200,
    "recovery-push": 200,
    "old-pen-pull": 404,
    "old-pen-push": 400,
    "sync-device3-pruned": 404,
}

if not NODE:
    pytest.skip("node not available", allow_module_level=True)
if not STATIC.exists():
    pytest.skip("wasm bundle not built (scripts/build-wasm.sh)", allow_module_level=True)

_spec = importlib.util.spec_from_file_location(
    "hosted_peer_builder", REPO_ROOT / "examples" / "hosted_peer" / "builder.py"
)
if _spec is None or _spec.loader is None:
    raise RuntimeError("cannot load examples/hosted_peer/builder.py")
hosted_peer_builder = importlib.util.module_from_spec(_spec)
# dataclasses resolve annotations via sys.modules[cls.__module__]
sys.modules["hosted_peer_builder"] = hosted_peer_builder
_spec.loader.exec_module(hosted_peer_builder)


async def test_hosted_peer_end_to_end(serve_app, tmp_path):
    builder = await hosted_peer_builder.make_builder(DOMAIN)

    async with (
        serve_app(builder.shelf.app) as shelf_port,
        serve_app(builder.peers.app) as peer_port,
    ):
        proc = await asyncio.create_subprocess_exec(
            NODE,
            str(CLIENT),
            f"http://127.0.0.1:{peer_port}",
            f"http://127.0.0.1:{shelf_port}",
            str(tmp_path),
            DOMAIN,
            str(STATIC.parent),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=120)
        assert proc.returncode == 0, f"client failed:\n{err.decode()}\n{out.decode()}"

    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    phases = report["phases"]
    assert phases == PHASES
    twin = report["twin_did"]

    # connection zero: a twin-only slug DID minted client-side, shelved (201),
    # and its genesis repo hosted gated (201) — shelf rental, never an account
    assert twin.startswith(f"did:web:{DOMAIN}:")
    assert phases["shelf-put-chain"] == 201
    assert phases["signup"] == 201
    assert builder.peers.hosted_repo(twin) is not None

    # the pen-signed push was verified against the shelved chain head and
    # re-hosted (the host can never forge, only withhold)
    assert phases["push-1"] == 200

    # the pen that writes the repo reads it back as its owner: no capability
    # record, no delegation, no iss — owner pull, not a subscription
    assert phases["owner-pull-device1"] == 200
    hosted = builder.peers.hosted_repo(twin)
    # the first push was announced like every later one: #identity, #account, #sync
    assert hosted.seq >= 3
    assert live_capabilities(hosted) == {}  # nobody is admitted by record, ever

    # each device writes its own repo: device 2's is hosted on first push,
    # verified against its DID (its pen), and only that pen reads it back
    assert phases["push-device2-repo"] == 201
    assert phases["owner-pull-device2-repo"] == 200
    assert phases["stranger-pull-device2-repo"] == 404
    device2 = builder.peers.hosted_repo(report["pen2_did"])
    assert device2.commit.verify(crypto.decode_ecdsa_did_key(report["pen2_did"]))
    d2_note = device2.get_record("com.example.hosted.note", "d2-1")
    assert d2_note is not None and d2_note["text"] == "written on device 2"
    assert live_capabilities(device2) == {}

    # device 2, delegated by a record PRESENT in the hosted repo, knocks as the
    # identity and syncs the full repo (multi-device sync)
    assert phases["sync-device2"] == 200
    synced = await Repo.create(twin, crypto.generate_keypair("k256"))
    await synced.import_car(
        Path(report["files"]["device2-sync"]).read_bytes(),
        verify_key=crypto.decode_ecdsa_did_key(report["pen_did"]),  # the pen of that moment
    )
    note = synced.get_record("com.example.hosted.note", "note-1")
    assert note is not None and note["text"] == "hello hosted world"
    assert {report["pen2_did"], report["pen3_did"]} <= set(live_delegations(synced))

    # a stranger pen with a perfectly valid knock is refused: identity comes
    # from the delegation chain, not from holding a signature
    assert phases["sync-stranger"] == 404

    # severance: the delegation record was DELETED and the new state pushed;
    # device 2's next connect — fresh, valid knock — is refused.
    # Absence IS revocation.
    assert phases["push-severance"] == 200
    assert phases["sync-device2-severed"] == 404
    # a replayed older checkpoint, correctly signed, cannot roll the host back
    assert phases["push-replay"] == 409
    assert phases["sync-device2-after-replay"] == 404

    # recovery: every device lost. The typed-back check passed on the page;
    # the paper secret turned the chain onto a new pen (a LONGER chain, which
    # the shelf accepts and the old one cannot roll back)
    assert report["typed_back_ok"] is True
    assert report["rotated_chain_pages"] == 2
    assert report["next_secret_differs"] is True  # the typed secret is spent
    assert phases["recovery-put-chain"] == 201
    new_pen = crypto.decode_ecdsa_did_key(report["new_pen_did"])
    slug = twin.rsplit(":", 1)[-1]
    head = DIDDocument.from_json_dict(builder.chain_store[slug]["chain"][-1]["document"])
    assert head.id == twin  # the slug's chain is this twin's, not a namesake's
    head_pen = crypto.encode_did_key(head.get_verification_method().public_key())
    assert head_pen == report["new_pen_did"]
    # the new pen pulled the repo as its owner BEFORE it had signed anything:
    # owner pull reads the chain head, not the hosted head commit
    assert phases["recovery-pull"] == 200
    # restored (verified against the old pen), pruned, wrote, pushed: the
    # push verified against the NEW chain head, and the rev kept climbing
    assert phases["recovery-push"] == 200
    assert report["recovered_rev"] > report["restored_rev"]
    assert hosted.commit.verify(new_pen)
    recovered = hosted.get_record("com.example.hosted.note", "note-recovered")
    assert recovered is not None and recovered["n"] == 2
    assert live_delegations(hosted) == {}  # device 3 pruned, device 2 already severed
    # the old pen is out: it is nobody's owner and its commits no longer verify
    assert phases["old-pen-pull"] == 404
    assert phases["old-pen-push"] == 400
    assert hosted.get_record("com.example.hosted.note", "note-stale") is None
    assert phases["sync-device3-pruned"] == 404

    # no secret ever crossed the wire: every body the client sent is on disk;
    # none contains the paper-root secret (hex or raw) — the genesis carries
    # only its hash and the rotated chain only its PUBLIC half — and the pen
    # is non-extractable so there is nothing else to leak
    secret_hex = report["rotation_secret"].encode("ascii")
    secret_raw = binascii.unhexlify(report["rotation_secret"])
    bodies = sorted((tmp_path / "bodies").glob("*.bin"))
    assert len(bodies) >= 7  # chain, signup CAR, three pushes, rotated chain, stale push
    for body in bodies:
        data = body.read_bytes()
        assert secret_hex not in data, f"paper secret leaked in {body.name}"
        assert secret_raw not in data, f"paper secret leaked (raw) in {body.name}"

    # the delegation lexicon the flow relied on is the shipped one
    assert Delegation.nsid == "com.fastatp.auth.delegation"


async def test_hosted_peer_end_to_end_against_the_rust_host(tmp_path):
    """The same browser client, the same steps, a host written in Rust."""
    if not (Path(CARGO).exists() and RUST_DIR.exists()):
        pytest.skip("rust toolchain/workspace not present")
    env = dict(os.environ, PATH=f"{Path(CARGO).parent}{os.pathsep}{os.environ.get('PATH', '')}")
    subprocess.run(
        [CARGO, "build", "-q", "--locked", "-p", "fastatp", "--example", "hosted_peer"],
        cwd=RUST_DIR,
        env=env,
        check=True,
        timeout=900,
    )
    host = await asyncio.create_subprocess_exec(
        str(RUST_DIR / "target" / "debug" / "examples" / "hosted_peer"),
        "0",  # any free port for the shelf, and for the peers
        "0",
        DOMAIN,
        str(STATIC.parent),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        assert host.stdout is not None and host.stderr is not None
        line = await asyncio.wait_for(host.stdout.readline(), timeout=60)
        assert line, f"the host did not start:\n{(await host.stderr.read()).decode()}"
        listening = json.loads(line)

        # the host serves the browser peer it was built beside: the very
        # bundle the client below runs, refused at start had it drifted
        async with httpx.AsyncClient() as http:
            manifest = await http.get(f"{listening['peers']}/fastatp/")
            wasm = await http.get(f"{listening['peers']}/fastatp/{STATIC.name}")
        assert manifest.json()["version"] == bundled_version()
        assert STATIC.name in manifest.json()["files"]
        assert wasm.headers["content-type"] == "application/wasm"
        assert wasm.content == STATIC.read_bytes()

        proc = await asyncio.create_subprocess_exec(
            NODE,
            str(CLIENT),
            listening["peers"],
            listening["shelf"],
            str(tmp_path),
            DOMAIN,
            str(STATIC.parent),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=120)
        except TimeoutError:
            proc.kill()  # a client that hung must not outlive the test
            await proc.wait()
            raise
        assert proc.returncode == 0, f"client failed:\n{err.decode()}\n{out.decode()}"

        report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
        # every step answered as the Python host answers it
        assert report["phases"] == PHASES
        twin = report["twin_did"]
        assert twin.startswith(f"did:web:{DOMAIN}:")

        # what device 2 synced through the gate is the repo the first pen
        # signed, with both delegations in it
        synced = await Repo.create(twin, crypto.generate_keypair("k256"))
        await synced.import_car(
            Path(report["files"]["device2-sync"]).read_bytes(),
            verify_key=crypto.decode_ecdsa_did_key(report["pen_did"]),
        )
        note = synced.get_record("com.example.hosted.note", "note-1")
        assert note is not None and note["text"] == "hello hosted world"
        assert {report["pen2_did"], report["pen3_did"]} <= set(live_delegations(synced))

        # recovery moved the identity to the new pen, and the host kept up
        assert report["typed_back_ok"] is True
        assert report["rotated_chain_pages"] == 2
        assert report["recovered_rev"] > report["restored_rev"]

        # the host is left holding what the new pen signed, and gives it to
        # nobody who has not knocked: a gated repo is not even admitted to
        async with httpx.AsyncClient() as http:
            unasked = await http.get(
                f"{listening['peers']}/xrpc/com.atproto.sync.getRepo", params={"did": twin}
            )
        assert unasked.status_code == 404

        secret_hex = report["rotation_secret"].encode("ascii")
        secret_raw = binascii.unhexlify(report["rotation_secret"])
        bodies = sorted((tmp_path / "bodies").glob("*.bin"))
        assert len(bodies) >= 7
        for body in bodies:
            data = body.read_bytes()
            assert secret_hex not in data, f"paper secret leaked in {body.name}"
            assert secret_raw not in data, f"paper secret leaked (raw) in {body.name}"
    finally:
        host.terminate()
        await host.wait()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
