"""examples/phone_assistant runs end to end: a phone that pushes and a
laptop that is followed both operate the Pi's assistant while delegated,
and neither does once its delegation is deleted."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

from phone_assistant.assistant import run_demo  # noqa: E402


async def test_a_phone_and_a_laptop_operate_the_assistant_until_removed() -> None:
    summary = await run_demo()
    assert summary["phone"] == ["done: water the plants"]
    assert summary["laptop"] == ["done: lights off"]
    # after removal the phone's request reached the Pi and was refused
    assert summary["refused"] == [summary["phone_did"]]
    assert summary["laptop_followed"] is False
