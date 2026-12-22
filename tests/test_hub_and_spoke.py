"""examples/hub_and_spoke runs end to end: two devices operate a hub from
their own repos while it delegates to them, a revoked device is no longer
followed, and a peer it never delegated to is refused."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

from hub_and_spoke.hub import run_demo  # noqa: E402


async def test_two_devices_operate_the_hub_until_one_is_revoked_and_a_stranger_is_refused() -> None:
    summary = await run_demo()
    # each device saw its answer by following the hub's repo
    assert summary["laptop"] == ["done: lights off"]
    assert summary["handheld"] == ["done: water the plants"]
    # deleting its delegation was all it took to stop following the handheld
    assert summary["handheld_followed"] is False
    assert summary["laptop_followed"] is True
    # a peer the hub follows but never delegated to was heard and refused
    # (a request of the handheld's still waiting when it was revoked may be
    # refused too)
    assert summary["stranger_did"] in summary["refused"]
