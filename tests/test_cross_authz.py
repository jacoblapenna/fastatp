"""A capability signed in one language opens the other's door, and its
revocation closes it.

What crosses is what would cross a real tunnel's two ends: the signed repo
(as a CAR) and the address the grantee arrives from. Both languages derive
that address from the granted WireGuard key, so neither is told it: a
doorman that derived another address would name nobody. No interface is
touched; the kernel's part (dropping packets from a key it was not given)
is covered by the netns test.
"""

import base64
import json
import shutil
from pathlib import Path

import httpx
import pytest

from fastatp import Peer, PeerServer, Repo, crypto
from fastatp.authz import (
    Capability,
    MemoryWireGuardInterface,
    Revocation,
    WireGuardReconciler,
    live_capabilities,
    overlay_address,
)
from fastatp.server.peer_server import GET_REPO_PATH, TunnelIdentityResolver
from tests.test_cross_impl import cross_bin  # noqa: F401

REPO_ROOT = Path(__file__).resolve().parent.parent
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
if not (Path(CARGO).exists() and (REPO_ROOT / "rust").exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)

WG_KEY = base64.b64encode(bytes(range(1, 33))).decode()
OTHER_KEY = base64.b64encode(bytes(range(32, 0, -1))).decode()


def _rust(cross_bin: Path, *args: str):  # noqa: F811
    import subprocess

    result = subprocess.run(
        [str(cross_bin), "authz", *args], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _did_key() -> str:
    return crypto.encode_did_key(crypto.generate_keypair("k256").public_key())


async def _python_door(car: bytes, did: str, arriving_from: str) -> int:
    """Host a verified copy of ``did``'s repo, gated, in a Python server, and
    answer a read that arrives from the overlay address ``arriving_from``."""
    hosted = await Repo.create(did, crypto.generate_keypair("k256"))
    await hosted.import_car(car, verify_key=crypto.decode_ecdsa_did_key(did))
    host_key = crypto.generate_keypair("k256")
    server = await PeerServer.create(
        Peer(did=crypto.encode_did_key(host_key.public_key()), signing_key=host_key)
    )
    server.identity_resolver = TunnelIdentityResolver(
        server, source_address=lambda conn: arriving_from
    )
    await server.register(hosted)
    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://door") as client:
        return (await client.get(GET_REPO_PATH, params={"did": did})).status_code


async def test_a_rust_grant_opens_a_python_door_and_its_revocation_closes_it(
    cross_bin,  # noqa: F811
    tmp_path,
):
    bob = _did_key()
    made = _rust(cross_bin, "grant", str(tmp_path), bob, WG_KEY)
    # the two derive one address from the key, with nothing passed between them
    assert made["address"] == overlay_address(WG_KEY)
    granted = (tmp_path / "granted.car").read_bytes()
    revoked = (tmp_path / "revoked.car").read_bytes()

    # the record Rust signed is a capability Python reads
    held = await Repo.create(made["did"], crypto.generate_keypair("k256"))
    await held.import_car(granted, verify_key=crypto.decode_ecdsa_did_key(made["did"]))
    rkey, capability = live_capabilities(held)[bob]
    assert capability.wg_public_key == WG_KEY and capability.actions == ["subscribe"]

    assert await _python_door(granted, made["did"], overlay_address(WG_KEY)) == 200
    # a stranger's address, with the grant in place, is refused
    assert await _python_door(granted, made["did"], overlay_address(OTHER_KEY)) == 404
    # absence is revocation
    assert await _python_door(revoked, made["did"], overlay_address(WG_KEY)) == 404

    # and what is left says why, naming the record that is gone
    await held.import_car(revoked, verify_key=crypto.decode_ecdsa_did_key(made["did"]))
    assert live_capabilities(held) == {}
    ((revocation_rkey, _cid),) = held.list_records(Revocation.nsid)
    revocation = Revocation.from_json_dict(held.get_record(Revocation.nsid, revocation_rkey))
    assert (revocation.subject, revocation.capability_rkey) == (bob, rkey)
    assert revocation.capability_cid == capability.cid().encode()
    assert revocation.reason == "revoked"


async def test_a_python_grant_opens_a_rust_door_and_its_revocation_closes_it(
    cross_bin,  # noqa: F811
    tmp_path,
):
    key = crypto.generate_keypair("k256")
    did = crypto.encode_did_key(key.public_key())
    repo = await Repo.create(did, key)
    reconciler = WireGuardReconciler(repo, MemoryWireGuardInterface(), resolver=None)
    bob = _did_key()

    async def door(arriving_from: str):
        car = tmp_path / "python.car"
        car.write_bytes(repo.export_car())
        return _rust(cross_bin, "door", str(car), did, arriving_from)

    assert (await door(overlay_address(WG_KEY)))["status"] == 404

    await reconciler.grant(bob, wg_public_key=WG_KEY)
    assert isinstance(live_capabilities(repo)[bob][1], Capability)
    assert await door(overlay_address(WG_KEY)) == {"status": 200, "caller": bob}
    assert await door(overlay_address(OTHER_KEY)) == {"status": 404, "caller": None}

    await reconciler.revoke(bob)
    assert await door(overlay_address(WG_KEY)) == {"status": 404, "caller": None}
