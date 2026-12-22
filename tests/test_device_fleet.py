"""examples/device_fleet runs end to end: a mesh of devices, each serving
its own repo, on one backend that serves only their DIDs. A device finds
another from its DID alone, through a rotation, and the backend's hub
follows every device it delegates to."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

from device_fleet.fleet import run_demo  # noqa: E402


async def test_a_fleet_of_devices_finds_each_other_by_did() -> None:
    summary = await run_demo()
    devices = summary["devices"]
    assert isinstance(devices, list) and len(devices) == 2
    # both DIDs live under the backend's name, which serves both documents
    assert all(did.startswith("did:web:localhost%3A") for did in devices)
    assert summary["shelved"] == sorted(devices)
    # the valve heard the pump before and after it rotated its pen; what
    # one #sync brings reaches the handlers in no set order, and the reading
    # written after the rotation comes last
    heard = summary["valve_heard"]
    assert isinstance(heard, list) and {"up", "1 bar"} <= set(heard)
    assert heard[-1] == "2 bar"
    assert summary["rotated"] is True
    # the hub heard both devices it delegates to
    assert summary["hub_heard"] == sorted(devices)
    # the backend serves documents, and takes in no repo
    assert summary["push"] == 404
