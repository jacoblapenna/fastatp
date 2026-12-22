"""examples/hub_and_spoke runs end to end: two devices operate a hub from
their own repos while it delegates to them, and a revoked device is refused
and then no longer heard."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

from hub_and_spoke.hub import run_demo  # noqa: E402


async def test_two_devices_operate_the_hub_until_one_is_revoked() -> None:
    summary = await run_demo()
    # each device saw its answer by following the hub's repo
    assert summary["laptop"] == ["done: lights off"]
    assert summary["handheld"] == ["done: water the plants"]
    # revoked, the handheld's request was heard and refused
    assert summary["refused"] == [summary["handheld_did"]]
    assert summary["handheld_followed"] is False
    assert summary["laptop_followed"] is True
