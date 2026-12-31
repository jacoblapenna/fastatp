"""Every action a workflow uses is one this repository is allowed to run.

The repository only runs actions from GitHub, from itself, or on the list
below, each pinned to a full commit SHA (Settings > Actions > General). A
workflow naming anything else fails at startup, before any job runs. For
``release.yml`` that is only found out when a release is tagged, so this
finds it out on the pull request instead.

``ALLOWED`` mirrors the repository setting. Adding an action means adding
it in both places.
"""

from __future__ import annotations

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"

ALLOWED = {
    "astral-sh/setup-uv",
    "pypa/gh-action-pypi-publish",
    "rust-lang/crates-io-auth-action",
}
GITHUB_OWNED = ("actions/", "github/")

USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)", re.M)


def _uses() -> list[tuple[str, str]]:
    found = []
    for workflow in sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")]):
        for ref in USES.findall(workflow.read_text(encoding="utf-8")):
            found.append((workflow.name, ref))
    return found


def test_workflows_use_actions() -> None:
    assert len(_uses()) > 10, "the pattern no longer finds the workflows' actions"


def test_every_action_is_allowed_and_pinned() -> None:
    for workflow, ref in _uses():
        if ref.startswith("./"):
            continue  # an action or workflow in this repository
        action, _, pin = ref.partition("@")
        repo = "/".join(action.split("/")[:2])
        assert repo.startswith(GITHUB_OWNED) or repo in ALLOWED, (
            f"{workflow}: {repo} is not an allowed action; add it to the repository's "
            "allowed actions and to ALLOWED here"
        )
        assert re.fullmatch(r"[0-9a-f]{40}", pin), f"{workflow}: {ref} is not pinned to a commit"


def test_a_release_publishes_only_after_every_other_job() -> None:
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    jobs = re.split(r"^  (?=[\w-]+:$)", text.partition("\njobs:\n")[2], flags=re.M)[1:]
    bodies = {job.partition(":")[0]: job for job in jobs}
    publishing = {"testpypi", "pypi", "crates-io", "github-release"}
    after = {"site"}  # publishes nothing: it tells the site what is out
    assert publishing | after < set(bodies), "the publishing jobs were renamed: say so here"
    needs = {
        name: set(found[1].split(", "))
        if (found := re.search(r"^    needs: \[?(.*?)\]?$", body, re.M))
        else set()
        for name, body in bodies.items()
    }

    def waits_on(name: str) -> set[str]:
        return needs[name].union(*(waits_on(other) for other in needs[name]))

    for name in publishing:
        missing = set(bodies) - publishing - after - waits_on(name)
        assert not missing, f"{name} publishes without waiting for {missing}"
    assert {"pypi", "crates-io"} <= needs["site"]
