"""The one required check needs every job of the test workflow.

The main-branch ruleset requires a single check, ``all tests ran``. A job
that check does not need can fail and the pull request can still merge, so
every job in ``test.yml`` is in its ``needs`` list. This fails when a job is
added and the list is not.
"""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "test.yml"
GATE = "all-tests-ran"


def _jobs_and_needs() -> tuple[set[str], set[str]]:
    text = WORKFLOW.read_text(encoding="utf-8")
    jobs_text = text[text.index("\njobs:\n") :]
    jobs = set(re.findall(r"^  ([a-z0-9-]+):$", jobs_text, re.M))
    gate = jobs_text[jobs_text.index(f"\n  {GATE}:\n") :]
    block = re.search(r"^    needs:\n((?:      - \S+\n)+)", gate, re.M)
    assert block, f"{GATE} no longer lists its needs one to a line"
    return jobs, set(re.findall(r"- (\S+)", block.group(1)))


def test_the_required_check_needs_every_other_job() -> None:
    jobs, needs = _jobs_and_needs()
    assert GATE in jobs and len(jobs) > 5, "the pattern no longer finds the workflow's jobs"
    assert needs == jobs - {GATE}, (
        f"not needed by {GATE}: {sorted(jobs - {GATE} - needs)}; "
        f"needed but not a job: {sorted(needs - jobs)}"
    )
