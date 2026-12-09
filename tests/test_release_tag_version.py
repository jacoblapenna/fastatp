"""The release tag script: which tags it accepts and what an rc build is stamped as.

An rc tag builds the release commit as ``X.Y.ZrcN``. Python and Rust must
both say so, or the wasm bundle (which reads the crate version) and a crate
packaged from the tag would claim to be the final release.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "release_tag_version.py"

_spec = importlib.util.spec_from_file_location("release_tag_version", SCRIPT)
assert _spec is not None and _spec.loader is not None
release_tag_version = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release_tag_version)

VERSION_FILES = ["pyproject.toml", "uv.lock", "rust/Cargo.lock"]


def _to_cargo(version: str) -> str:
    """What the tree spells a version as in Cargo.

    A dev version on ``main`` (0.4.1.dev0 -> 0.4.1-dev.0), and an rc in the
    release job, which runs this suite on the tree after stamping it
    (0.4.1rc2 -> 0.4.1-rc.2).
    """
    return release_tag_version.cargo_version(re.sub(r"\.dev(\d+)$", r"-dev.\1", version))


def _set_version(root: Path, current: str, new: str) -> None:
    """Move a copied tree's own packages from ``current`` to ``new``.

    In the manifests and ``pyproject.toml`` every mention moves. In the two
    locks only fastatp's own packages do: a dependency can be at the very
    version this tree is (getrandom was, at 0.4.3), and it must stay there.
    """
    spellings = {current, _to_cargo(current)}
    manifests = list((root / "rust/crates").glob("*/Cargo.toml"))
    for path in [root / "pyproject.toml", *manifests]:
        text = path.read_text()
        for spelling in spellings:
            text = text.replace(f'"{spelling}"', f'"{new}"')
            text = text.replace(f'"={spelling}"', f'"={new}"')
        path.write_text(text)
    for lock in (root / "uv.lock", root / "rust/Cargo.lock"):
        text = lock.read_text()
        for spelling in spellings:
            text = re.sub(
                rf'(\[\[package\]\]\nname = "fastatp[^"]*"\nversion = )"{re.escape(spelling)}"',
                rf'\1"{new}"',
                text,
            )
        lock.write_text(text)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A copy of the tree's version-carrying files, set to release 9.8.7."""
    manifests = [str(p.relative_to(REPO)) for p in (REPO / "rust/crates").glob("*/Cargo.toml")]
    current = re.search(r'^version = "([^"]+)"$', (REPO / "pyproject.toml").read_text(), re.M)
    assert current is not None
    for name in VERSION_FILES + manifests:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / name, target)
    _set_version(tmp_path, current.group(1), "9.8.7")
    return tmp_path


def _versions(tree: Path) -> set[str]:
    """Every version the copied files give fastatp or one of its crates."""
    found = set(re.findall(r'^version = "([^"]+)"$', (tree / "pyproject.toml").read_text(), re.M))
    for manifest in (tree / "rust/crates").glob("*/Cargo.toml"):
        text = manifest.read_text()
        found.update(re.findall(r'^version = "([^"]+)"$', text, re.M))
        found.update(re.findall(r'version = "=([^"]+)"', text))
    for lock in ("uv.lock", "rust/Cargo.lock"):
        found.update(
            re.findall(
                r'\[\[package\]\]\nname = "fastatp[^"]*"\nversion = "([^"]+)"',
                (tree / lock).read_text(),
            )
        )
    return found


def test_the_fixture_sees_every_crate(tree: Path) -> None:
    assert _versions(tree) == {"9.8.7"}
    assert len(list((tree / "rust/crates").glob("*/Cargo.toml"))) >= 4


def test_a_release_tag_changes_nothing(tree: Path) -> None:
    assert release_tag_version.main(["x", "v9.8.7"], root=tree) == 0
    assert _versions(tree) == {"9.8.7"}


def test_an_rc_tag_stamps_python_and_rust(tree: Path) -> None:
    assert release_tag_version.main(["x", "v9.8.7rc2"], root=tree) == 0
    # PEP 440 for Python, Cargo's spelling for the crates, and nothing left
    # at the final version
    assert _versions(tree) == {"9.8.7rc2", "9.8.7-rc.2"}
    assert 'version = "9.8.7rc2"' in (tree / "pyproject.toml").read_text()
    for manifest in (tree / "rust/crates").glob("*/Cargo.toml"):
        assert 'version = "9.8.7-rc.2"' in manifest.read_text(), manifest
    assert '"=9.8.7-rc.2"' in (tree / "rust/crates/fastatp/Cargo.toml").read_text()
    assert "9.8.7" not in re.findall(
        r'name = "fastatp[^"]*"\nversion = "([^"]+)"', (tree / "rust/Cargo.lock").read_text()
    )


@pytest.mark.parametrize("tag", ["v9.8.8", "v9.8.7.dev0", "v9.8.7rc", "v9.8.7-rc.1", "v9.9.0rc1"])
def test_other_tags_are_refused(tree: Path, tag: str) -> None:
    with pytest.raises(SystemExit, match="refusing"):
        release_tag_version.main(["x", tag], root=tree)
    assert _versions(tree) == {"9.8.7"}


def test_a_dev_version_never_publishes(tree: Path) -> None:
    pyproject = tree / "pyproject.toml"
    pyproject.write_text(pyproject.read_text().replace('"9.8.7"', '"9.8.7.dev0"'))
    with pytest.raises(SystemExit, match="not a release version"):
        release_tag_version.main(["x", "v9.8.7.dev0"], root=tree)


def test_a_crate_left_behind_is_refused(tree: Path) -> None:
    manifest = tree / "rust/crates/fastatp-core/Cargo.toml"
    manifest.write_text(manifest.read_text().replace('version = "9.8.7"', 'version = "9.8.6"'))
    for tag in ("v9.8.7", "v9.8.7rc1"):
        with pytest.raises(SystemExit, match="fastatp-core"):
            release_tag_version.main(["x", tag], root=tree)


def test_a_stale_pin_on_a_sibling_crate_is_refused(tree: Path) -> None:
    manifest = tree / "rust/crates/fastatp/Cargo.toml"
    assert '"=9.8.7"' in manifest.read_text()
    manifest.write_text(manifest.read_text().replace('"=9.8.7"', '"=9.8.6"'))
    for tag in ("v9.8.7", "v9.8.7rc1"):
        with pytest.raises(SystemExit, match=re.escape("pins fastatp-core at =9.8.6")):
            release_tag_version.main(["x", tag], root=tree)


def test_cargo_spelling() -> None:
    assert release_tag_version.cargo_version("0.4.1rc1") == "0.4.1-rc.1"
    assert release_tag_version.cargo_version("0.4.1rc12") == "0.4.1-rc.12"
    assert release_tag_version.cargo_version("0.4.1") == "0.4.1"


def test_the_tree_carries_one_version() -> None:
    """pyproject.toml and every crate say the same version, each in its spelling."""
    current = re.search(r'^version = "([^"]+)"$', (REPO / "pyproject.toml").read_text(), re.M)
    assert current is not None
    for manifest in (REPO / "rust/crates").glob("*/Cargo.toml"):
        assert f'version = "{_to_cargo(current.group(1))}"' in manifest.read_text(), manifest


def test_published_crates_carry_the_license() -> None:
    """A crate is packaged from its own folder, so each published one holds a copy."""
    for crate in ("fastatp", "fastatp-core", "fastatp-macros"):
        copy = REPO / "rust/crates" / crate / "LICENSE"
        assert copy.read_bytes() == (REPO / "LICENSE").read_bytes(), crate


BUNDLE = REPO / "fastatp/browser/static/VERSION"


def _other_packages(lock_text: str) -> set[tuple[str, str]]:
    """The (name, version) of every package in a Cargo.lock that is not ours."""
    found = re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', lock_text)
    return {(name, version) for name, version in found if not name.startswith("fastatp")}


@pytest.mark.skipif(
    shutil.which("cargo") is None or not BUNDLE.exists(),
    reason="needs cargo and its fetched crates (the job that builds the wasm bundle)",
)
def test_an_rc_stamp_keeps_the_cargo_lock_in_step(tmp_path: Path) -> None:
    """After an rc stamp ``cargo --locked`` still accepts the lock."""
    work = tmp_path / "repo"
    work.mkdir()
    shutil.copytree(REPO / "rust", work / "rust", ignore=shutil.ignore_patterns("target"))
    shutil.copy(REPO / "rust-toolchain.toml", work)
    for name in ("pyproject.toml", "uv.lock"):
        shutil.copy(REPO / name, work)
    current = re.search(r'^version = "([^"]+)"$', (REPO / "pyproject.toml").read_text(), re.M)
    assert current is not None
    lock = work / "rust/Cargo.lock"
    theirs = _other_packages(lock.read_text())
    _set_version(work, current.group(1), "9.8.7")
    assert _other_packages(lock.read_text()) == theirs, "the setup moved a dependency"

    assert release_tag_version.main(["x", "v9.8.7rc1"], root=work) == 0
    done = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=work / "rust",
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    assert '"version":"9.8.7-rc.1"' in done.stdout
    assert '"version":"9.8.7"' not in done.stdout
    assert _other_packages(lock.read_text()) == theirs, "the stamp moved a dependency"
