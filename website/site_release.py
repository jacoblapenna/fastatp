"""The landing page's first line: is the release the same as the repo?

`main` carries a version of its own (rust/Cargo.toml), and pip and cargo
install whatever was published last. The two are the same only between a
release and the next change a user would install. The registries are asked
when the site is built, which the release workflow does again once it has
published, so the line changes with nobody editing it.

The badges are drawn here and not fetched from a badge service: the words and
the numbers come from the same answers, and a visitor's browser asks nobody
else for anything.
"""

from __future__ import annotations

import html
import json
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

PYPI = "https://pypi.org/pypi/fastatp/json"
CRATES = "https://crates.io/api/v1/crates/fastatp"
TRIES = 3


@dataclass(frozen=True)
class Released:
    """The newest release a plain install gives: never a dev or rc version."""

    crates: str
    pypi: str


def fetch(url: str) -> dict:
    # crates.io refuses a request that does not say what it comes from
    request = urllib.request.Request(url, headers={"User-Agent": "static-site-build"})
    with urllib.request.urlopen(request, timeout=20) as answer:
        body: dict = json.load(answer)
    return body


def released(get: Callable[[str], dict] = fetch, wait: float = 5) -> Released | None:
    """What the registries serve now, or None when one of them does not say."""
    for tried in range(TRIES):
        if tried:
            time.sleep(wait)
        try:
            found = (get(CRATES)["crate"]["max_stable_version"], get(PYPI)["info"]["version"])
            if not all(isinstance(version, str) and version for version in found):
                raise ValueError(f"not two versions: {found}")
            return Released(*found)
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"the released versions were not read: {error!r}")
    return None


def note(repo: str, release: Released, github: str) -> str:
    """The line, for a repo at version `repo` (Cargo's spelling)."""
    same = release.crates == release.pypi == repo
    says = "is up to date with" if same else "is behind"
    badges = "".join(
        f'<a class="badge" href="{to}"><span>{name}</span> <b>v{html.escape(version)}</b></a>'
        for name, to, version in (
            ("crates.io", "https://crates.io/crates/fastatp", release.crates),
            ("PyPI", "https://pypi.org/project/fastatp/", release.pypi),
            ("GitHub", github, repo),
        )
    )
    return (
        '<aside class="release" data-pagefind-ignore>'
        f"<span>The FastATP release {says} the repo:</span>{badges}</aside>\n"
    )
