"""Only its rotation key may change who fastatp.com is (scripts/check_identity_change.py).

Every identity here is minted for the test, at the paths the site's own has.
"""

import copy
import importlib.util
import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from fastatp.crypto import ROTATION_ALGORITHM, generate_key, generate_keypair
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.did.document import build_did_document

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_identity_change.py"
pytestmark = pytest.mark.skipif(
    not (ROOT / "website").exists(), reason="website/ is the repo's, not an sdist's"
)

DOMAIN = "alice.example.com"
Files = dict[str, bytes]


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_identity_change", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = _script()


def written(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class Identity:
    """A chain, and the rotation key its newest page committed to."""

    def __init__(self) -> None:
        self.rotation = generate_key(ROTATION_ALGORITHM)
        self.pen = generate_keypair("k256")
        self.chain = ContinuityChain.create(
            DOMAIN, self.pen.public_key(), [rotation_key_hash(self.rotation.public_key())]
        )

    def rotate(self, signer: Any = None) -> None:
        following = generate_key(ROTATION_ALGORITHM)
        self.pen = generate_keypair("k256")
        document = build_did_document(
            self.chain.twin_did,
            self.pen.public_key(),
            also_known_as=[f"did:web:{DOMAIN}"],
            next_rotation_key_hashes=[rotation_key_hash(following.public_key())],
        )
        self.chain.append(document, signer or self.rotation)
        self.rotation = following

    def files(self) -> Files:
        pretty = build_did_document(
            f"did:web:{DOMAIN}",
            self.pen.public_key(),
            also_known_as=[f"at://{DOMAIN}", self.chain.twin_did],
            pds_endpoint=f"https://pds.{DOMAIN}",
        )
        return {
            check.HANDLE: f"did:web:{DOMAIN}".encode(),
            check.DOMAIN: written(pretty.to_json_dict()),
            check.TWIN: written(self.chain.head.to_json_dict()),
            check.CHAIN: written(self.chain.to_json()),
        }


class Repo:
    """A git repository whose `main` serves an identity, and pull requests to it."""

    def __init__(self, path: Path) -> None:
        self.path, self.identity = path, Identity()
        self.git("init", "-q", "-b", "main")
        self.write(self.identity.files())
        self.write({"README.md": b"one\n", ".github/CODEOWNERS": b"* @someone\n"})
        self.commit()

    def git(self, *args: str) -> None:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        who += ["-c", "core.autocrlf=false"]
        subprocess.run(["git", *who, *args], cwd=self.path, check=True, capture_output=True)

    def write(self, files: Files) -> None:
        for name, content in files.items():
            (self.path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.path / name).write_bytes(content)

    def commit(self) -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "a change")

    def judge(self, files: Files | None = None) -> str:
        self.git("switch", "-q", "-C", "pr", "main")
        self.write(files or {})
        self.commit()
        return check.check("main", "pr")


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Repo:
    made = Repo(tmp_path)
    monkeypatch.chdir(tmp_path)
    return made


def test_an_ordinary_change_passes(repo: Repo) -> None:
    assert repo.judge({"README.md": b"two\n"}) == "no guarded file changes"


def test_a_rotation_passes_and_so_do_two_at_once(repo: Repo) -> None:
    repo.identity.rotate()
    assert "1 new page" in repo.judge(repo.identity.files())
    repo.identity.rotate()
    assert "2 new page" in repo.judge(repo.identity.files())


def test_an_old_branch_does_not_undo_a_rotation(repo: Repo) -> None:
    """What counts is main with the change merged, not the branch's own files."""
    repo.git("switch", "-q", "-c", "old", "main")
    repo.write({"README.md": b"two\n"})
    repo.commit()
    repo.git("switch", "-q", "main")
    repo.identity.rotate()
    repo.write(repo.identity.files())
    repo.commit()
    assert check.check("main", "old") == "no guarded file changes"


def refused(why: str, repo: Repo, files: Files) -> None:
    with pytest.raises(check.Refused, match=why):
        repo.judge(files)


def test_a_key_the_chain_never_named_cannot_rotate(repo: Repo) -> None:
    # append() refuses to make this, so the signature is moved from another chain
    thief = Identity()
    thief.rotate()
    chain = repo.identity.chain.to_json()
    page = copy.deepcopy(thief.chain.to_json()["chain"][-1])
    page["document"] = json.loads(
        json.dumps(page["document"]).replace(thief.chain.twin_did, repo.identity.chain.twin_did)
    )
    chain["chain"].append(page)
    files = thief.files() | {check.CHAIN: written(chain), check.TWIN: written(page["document"])}
    refused("does not verify", repo, files)


def test_another_twin_is_refused(repo: Repo) -> None:
    refused("does not keep every page", repo, Identity().files())
    longer = Identity()
    longer.rotate()
    refused("does not keep every page", repo, longer.files())


def test_a_shorter_chain_is_refused(repo: Repo) -> None:
    before = repo.identity.files()
    repo.identity.rotate()
    repo.git("switch", "-q", "main")
    repo.write(repo.identity.files())
    repo.commit()
    refused("does not keep every page", repo, before)


def test_a_key_swapped_without_a_page_is_refused(repo: Repo) -> None:
    files, thief = repo.identity.files(), Identity().files()
    refused("no page was added", repo, {check.DOMAIN: thief[check.DOMAIN]})
    refused(
        "no page was added",
        repo,
        {check.TWIN: files[check.TWIN].replace(b"did:web", b"did:wed", 1)},
    )


def _domain(change: Callable[[dict[str, Any]], None]) -> Callable[[Files], None]:
    def apply(files: Files) -> None:
        document = json.loads(files[check.DOMAIN])
        change(document)
        files[check.DOMAIN] = written(document)

    return apply


def _page(change: Callable[[dict[str, Any]], None]) -> Callable[[Files], None]:
    def apply(files: Files) -> None:
        chain = json.loads(files[check.CHAIN])
        change(chain["chain"][-1])
        files[check.CHAIN] = written(chain)
        files[check.TWIN] = written(chain["chain"][-1]["document"])

    return apply


THIEF = "https://thief.example"


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (_domain(lambda d: d["service"][0].update(serviceEndpoint=THIEF)), "only its key"),
        (_domain(lambda d: d["alsoKnownAs"].append("at://thief.example")), "only its key"),
        (_page(lambda p: p["document"].update(alsoKnownAs=["did:web:x.org"])), "does not verify"),
        (_page(lambda p: p["document"].update(unknown="field")), "verify|would not have written"),
        (_page(lambda p: p.update(note="unsigned")), "nothing signs"),
        (lambda f: f.update({check.TWIN: Identity().files()[check.TWIN]}), "newest page of its"),
        (lambda f: f.update({check.CHAIN: f[check.CHAIN] + b"\n"}), "sorted keys"),
        (lambda f: f.update({check.CHAIN: b'{"chain":[],' + f[check.CHAIN][1:]}), "sorted keys"),
        (lambda f: f.update({check.CHAIN: b"not json"}), "not JSON"),
    ],
)
def test_a_rotation_carries_nothing_else(
    repo: Repo, change: Callable[[Files], None], why: str
) -> None:
    repo.identity.rotate()
    files = repo.identity.files()
    change(files)
    refused(why, repo, files)


@pytest.mark.parametrize(
    "name",
    [
        ".github/CODEOWNERS",
        ".github/workflows/identity.yml",
        ".github/identity-requirements.txt",
        "scripts/check_identity_change.py",
        "website/identity/.well-known/atproto-did",
        "website/identity/another",
    ],
)
def test_what_no_key_can_sign_is_refused_even_beside_a_rotation(repo: Repo, name: str) -> None:
    refused("no rotation key can sign", repo, {name: b"changed"})
    repo.identity.rotate()
    refused("no rotation key can sign", repo, repo.identity.files() | {name: b"changed"})


def test_a_deleted_file_is_refused(repo: Repo) -> None:
    repo.git("switch", "-q", "-C", "pr", "main")
    repo.git("rm", "-q", check.CHAIN)
    repo.commit()
    with pytest.raises(check.Refused, match="not an ordinary file"):
        check.check("main", "pr")


def test_a_conflict_in_a_guarded_file_is_refused(repo: Repo) -> None:
    repo.git("switch", "-q", "-c", "other", "main")
    repo.write({".github/CODEOWNERS": b"* @thief\n"})
    repo.commit()
    repo.git("switch", "-q", "main")
    repo.write({".github/CODEOWNERS": b"* @owner\n"})
    repo.commit()
    with pytest.raises(check.Refused, match="conflicts with main"):
        check.check("main", "other")


def test_the_check_guards_the_files_the_site_serves_and_itself() -> None:
    build = (ROOT / "website" / "build.py").read_text(encoding="utf-8")
    for path in (check.HANDLE, check.DOMAIN, check.TWIN, check.CHAIN):
        assert f'"{path.removeprefix(check.FOLDER)}"' in build
        assert (ROOT / path).is_file()
    for path in check.GUARDED:
        assert (ROOT / path).exists(), path
    workflow = (ROOT / ".github/workflows/identity.yml").read_text(encoding="utf-8")
    assert "name: identity files\n" in workflow  # the ruleset requires it by this name
    assert "ref: main\n" in workflow and "python -I" in workflow.replace('python" -I', "python -I")
