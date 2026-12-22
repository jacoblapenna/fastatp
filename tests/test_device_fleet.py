"""examples/device_fleet runs end to end: a backend shelves its devices'
twin-only DIDs and hosts their repos, a follower hears a device through a
rotation, and a checkpoint the device's chain does not name is refused."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

from device_fleet.fleet import run_demo  # noqa: E402


async def test_a_backend_hosts_its_devices_dids_and_repos() -> None:
    summary = await run_demo()
    devices = summary["devices"]
    assert isinstance(devices, list) and len(devices) == 2
    # both twin-only DIDs live under the backend's name, and both are hosted
    assert all(did.startswith("did:web:localhost%3A") for did in devices)
    assert summary["hosted"] == sorted(devices)
    # the follower heard the pump before and after it rotated its pen; what
    # one #sync brings reaches the handlers in no set order, and the reading
    # written after the rotation comes last
    heard = summary["heard"]
    assert isinstance(heard, list) and {"up", "1 bar"} <= set(heard)
    assert heard[-1] == "2 bar"
    assert summary["rotated"] is True
    # another device's checkpoint does not verify under the pump's pen
    assert summary["foreign_push"] == 400
