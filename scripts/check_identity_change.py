"""May this change to fastatp.com's identity merge? Its rotation key decides.

    python -I scripts/check_identity_change.py BASE HEAD

What fastatp.com serves from website/identity/ decides who controls the
account of that name. This compares what `main` (BASE) holds with what it
would hold once HEAD is merged, and passes in two cases:

- none of the guarded files changes; or
- the identity is rotated. Its chain (ADR 0004) keeps every page it had and
  gains at least one, each signed by a rotation key the page before it had
  committed to, and both DID documents name the key on the newest page.

Anything else fails: another key, a shorter or rewritten chain, a new twin,
and also what no chain signs, such as a new server address, a change to
CODEOWNERS, or a change to this check. The maintainer makes those by turning
off the ruleset "Identity files need their owner" for one merge.

.github/workflows/identity.yml runs `main`'s copy of this, never the pull
request's, and it reads the pull request from git as data. A chain is verified
by a released fastatp that .github/identity-requirements.txt pins, not by the
code in this tree, which a pull request can change. `-I` keeps the tree's
own fastatp/ from being imported instead.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

FOLDER = "website/identity/"
HANDLE = FOLDER + ".well-known/atproto-did"
DOMAIN = FOLDER + ".well-known/did.json"
TWIN = FOLDER + "pnpphxk2haybbweipw7ev2mpki33vh5o/did.json"
CHAIN = FOLDER + "pnpphxk2haybbweipw7ev2mpki33vh5o/chain.json"
ROTATED = {DOMAIN, TWIN, CHAIN}  # what a rotation changes, all three together
GUARDED = (
    FOLDER,
    ".github/CODEOWNERS",
    ".github/identity-requirements.txt",
    ".github/workflows/identity.yml",
    "scripts/check_identity_change.py",
)


class Refused(Exception):
    """Why the change may not merge."""


def git(*args: str, ok: tuple[int, ...] = (0,)) -> bytes:
    done = subprocess.run(["git", *args], capture_output=True)
    if done.returncode not in ok:
        raise Refused(f"git {args[0]} failed: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def merged_tree(base: str, head: str) -> str:
    """The tree BASE would have with HEAD merged. A conflict elsewhere is not
    this check's business: GitHub does not merge one, and resolving it is a
    push, which runs this again."""
    out = git("merge-tree", "--write-tree", "--name-only", "-z", base, head, ok=(0, 1))
    tree, *rest = out.decode().split("\0")
    conflicted = rest[: rest.index("")] if "" in rest else rest
    if any(path.startswith(GUARDED) for path in conflicted):
        raise Refused("it conflicts with main in a guarded file: bring main in first")
    return tree


def guarded_changes(base: str, tree: str) -> set[str]:
    out = git("diff-tree", "-r", "-z", "--no-renames", "--name-only", base + "^{tree}", tree)
    return {path for path in out.decode().split("\0") if path.startswith(GUARDED)}


def read(tree: str, path: str) -> bytes:
    entry = git("ls-tree", tree, "--", path).decode()
    if not entry.startswith("100644 blob "):  # not a link, a program or a gap
        raise Refused(f"{path} is not an ordinary file")
    return git("cat-file", "blob", entry.split()[2])


def parse(raw: bytes, path: str) -> Any:
    """The JSON in RAW, which must be in the one form these files have: sorted
    keys, no spaces, no newline. So no key hides behind another of its name."""
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise Refused(f"{path} is not JSON") from None
    if json.dumps(value, sort_keys=True, separators=(",", ":")).encode() != raw:
        raise Refused(f"{path} is not written with sorted keys, no spaces and no newline")
    return value


def check_rotation(old: dict[str, bytes], new: dict[str, bytes]) -> int:
    """How many pages the chain gained, or `Refused`."""
    from fastatp.did.continuity import ContinuityChain
    from fastatp.did.document import DIDDocument
    from fastatp.exceptions import DIDDocumentInvalid

    before, after = parse(old[CHAIN], CHAIN), parse(new[CHAIN], CHAIN)
    if (
        not isinstance(after, dict)
        or set(after) != {"chain"}
        or not isinstance(after["chain"], list)
    ):
        raise Refused(f'{CHAIN} is not an object with a "chain" list and nothing else')
    kept, pages = before["chain"], after["chain"]
    if pages[: len(kept)] != kept:
        raise Refused("the chain does not keep every page it had")
    if len(pages) == len(kept):
        raise Refused("no page was added to the chain, so no rotation key signed this change")
    if any(
        not isinstance(page, dict) or set(page) != {"document", "rotationKey", "signature"}
        for page in pages
    ):
        raise Refused("a page of the chain has a field that is missing or that nothing signs")
    try:
        ContinuityChain.from_json(after).verify()
        # fastatp 0.5.2 checks a page's signature over the fields it knows, so
        # it accepts one it does not know, which nobody signed. 0.6 checks the
        # page as served: once the pin is 0.6 or later, this can go.
        if any(
            DIDDocument.from_json_dict(page["document"]).to_json_dict() != page["document"]
            for page in pages
        ):
            raise Refused("a page of the chain holds something fastatp would not have written")
    except (DIDDocumentInvalid, ValueError) as e:
        raise Refused(f"the chain does not verify: {e}") from None

    head = pages[-1]["document"]
    if parse(new[TWIN], TWIN) != head:
        raise Refused("the twin's did.json is not the newest page of its chain")
    methods = head.get("verificationMethod", [])
    signing = [m for m in methods if m.get("id") == f"{head['id']}#atproto"]
    if len(methods) != 1 or len(signing) != 1:
        raise Refused("the newest page does not name exactly one signing key")
    expected = copy.deepcopy(parse(old[DOMAIN], DOMAIN))
    (method,) = expected["verificationMethod"]
    method["publicKeyMultibase"] = signing[0]["publicKeyMultibase"]
    if parse(new[DOMAIN], DOMAIN) != expected:
        raise Refused(
            "the domain's did.json is not what it was with only its key turned to the newest page's"
        )
    return len(pages) - len(kept)


def check(base: str, head: str) -> str:
    tree = merged_tree(base, head)
    changed = guarded_changes(base, tree)
    if not changed:
        return "no guarded file changes"
    if beyond := sorted(changed - ROTATED):
        raise Refused(f"no rotation key can sign a change to {', '.join(beyond)}")
    paths = sorted(ROTATED)
    pages = check_rotation(
        {path: read(base, path) for path in paths}, {path: read(tree, path) for path in paths}
    )
    return (
        f"the identity is rotated: {pages} new page(s), signed by the keys its chain committed to"
    )


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_identity_change.py BASE HEAD", file=sys.stderr)
        return 2
    try:
        print(f"may merge: {check(*argv)}")
    except Refused as e:
        print(
            f"may not merge: {e}\n\nWhat fastatp.com serves decides who controls its account. "
            f"{Path(__file__).name} says which changes pass, and how the maintainer makes another."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
