"""The version: written once, set by one command, and stamped for an rc build.

``rust/Cargo.toml`` is the one place the version is written. The pins beside
it and the Cargo locks repeat it, and ``scripts/set_version.py`` writes them
together. These tests fail when any of them is left behind, and hold the
release tag script to which tags it accepts and what an rc build says it is:
Python and Rust must both say the rc, or the wasm bundle (which reads the
crate version) and a crate packaged from the tag would claim to be the final
release.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parent.parent


def _script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


set_version = _script("set_version")
release_tag_version = _script("release_tag_version")

# every file that writes, repeats or must not write the version
VERSION_FILES = ["pyproject.toml", "uv.lock", set_version.MANIFEST, *set_version.LOCKS]


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A copy of the tree's version-carrying files, set to release 9.8.7."""
    manifests = [
        p.relative_to(REPO).as_posix() for p in (REPO / "rust/crates").glob("*/Cargo.toml")
    ]
    for name in VERSION_FILES + manifests:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO / name, target)
    set_version.write(tmp_path, "9.8.7")
    return tmp_path


def _versions(tree: Path) -> set[str]:
    """Every version the copied files give fastatp or one of its crates."""
    found = set()
    manifests = (tree / "rust/crates").glob("*/Cargo.toml")
    for path in [tree / "pyproject.toml", tree / set_version.MANIFEST, *manifests]:
        text = path.read_text(encoding="utf-8")
        found.update(re.findall(r'^version = "([^"]+)"$', text, re.M))
        found.update(re.findall(r'version = "=([^"]+)"', text))
    for lock in ("uv.lock", *set_version.LOCKS):
        found.update(
            re.findall(
                r'\[\[package\]\]\nname = "fastatp(?:-(?!props)[^"]*)?"\nversion = "([^"]+)"',
                (tree / lock).read_text(encoding="utf-8"),
            )
        )
    return found


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} is not in {path}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


# --- the version is written once ------------------------------------------------


def test_the_tree_carries_one_version() -> None:
    """Nothing in this tree disagrees with the one place the version is written."""
    assert set_version.problems(REPO) == []
    assert len(_versions(REPO)) == 1


def test_the_fixture_sees_every_crate(tree: Path) -> None:
    assert _versions(tree) == {"9.8.7"}
    assert len(list((tree / "rust/crates").glob("*/Cargo.toml"))) >= 4


def test_one_command_moves_every_copy(tree: Path) -> None:
    # either spelling is taken, and Cargo's is what gets written
    for asked, written in (("9.9.0.dev0", "9.9.0-dev.0"), ("9.9.0-rc.3", "9.9.0-rc.3")):
        assert set_version.write(tree, asked) == written
        assert _versions(tree) == {written}
        assert set_version.problems(tree) == []
    assert set_version.main(["x", "9.9.0"], root=tree) == 0
    assert _versions(tree) == {"9.9.0"}


def test_only_three_files_change_with_the_version(tree: Path) -> None:
    before = {p: p.read_bytes() for p in tree.rglob("*") if p.is_file()}
    set_version.write(tree, "9.9.0")
    changed = {p.relative_to(tree).as_posix() for p, was in before.items() if p.read_bytes() != was}
    assert changed == {set_version.MANIFEST, *set_version.LOCKS}


def test_a_dependency_at_our_version_stays_there(tree: Path) -> None:
    lock = tree / "rust/Cargo.lock"
    theirs = '[[package]]\nname = "getrandom"\nversion = "9.8.7"\n'
    # nor does a crate of our name that came from somewhere else
    other = (
        '[[package]]\nname = "fastatp-core"\nversion = "9.8.7"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    )
    lock.write_text(
        lock.read_text(encoding="utf-8") + "\n" + theirs + "\n" + other, encoding="utf-8"
    )
    set_version.write(tree, "9.9.0")
    assert theirs in lock.read_text(encoding="utf-8") and other in lock.read_text(encoding="utf-8")


def test_a_tree_the_command_cannot_finish_is_left_as_it_was(tree: Path) -> None:
    _replace(tree / "pyproject.toml", 'dynamic = ["version"]', 'version = "9.8.7"')
    before = {p: p.read_bytes() for p in tree.rglob("*") if p.is_file()}
    with pytest.raises(SystemExit, match="nothing changed"):
        set_version.write(tree, "9.9.0")
    assert {p: p.read_bytes() for p in before} == before


@pytest.mark.parametrize(
    "version",
    ["9.9", "v9.9.0", "9.9.0.post1", "9.9.0a1", "9.9.0-dev", "9.9.0.dev01", "9.09.0", "1٢.2.3", ""],
)
def test_a_version_this_project_does_not_use_is_refused(tree: Path, version: str) -> None:
    with pytest.raises(SystemExit, match=r"is not X\.Y\.Z"):
        set_version.write(tree, version)
    assert _versions(tree) == {"9.8.7"}


def test_spelling() -> None:
    for python, cargo in (
        ("0.4.1", "0.4.1"),
        ("0.4.1rc1", "0.4.1-rc.1"),
        ("0.4.1rc12", "0.4.1-rc.12"),
        ("0.4.1.dev0", "0.4.1-dev.0"),
    ):
        assert set_version.cargo_spelling(python) == cargo
        assert set_version.cargo_spelling(cargo) == cargo
        assert set_version.python_spelling(cargo) == python


def test_show_prints_pythons_spelling(tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    set_version.write(tree, "9.9.0-dev.2")
    assert set_version.main(["x", "--show"], root=tree) == 0
    assert capsys.readouterr().out == "9.9.0.dev2\n"


# --- anything left behind is found ----------------------------------------------

OURS = 'name = "{}"\nversion = "{}"'
LEFT_BEHIND = [
    (
        set_version.MANIFEST,
        'version = "=9.8.7" }\nfastatp-macros',
        'version = "=9.8.6" }\nfastatp-macros',
        "pins fastatp-core",
    ),
    (
        set_version.MANIFEST,
        'fastatp-macros", version = "=9.8.7"',
        'fastatp-macros", version = "=9.8.6"',
        "pins fastatp-macros",
    ),
    (
        "rust/Cargo.lock",
        OURS.format("fastatp-wasm", "9.8.7"),
        OURS.format("fastatp-wasm", "9.8.6"),
        "fastatp-wasm at 9.8.6",
    ),
    (
        "rust/Cargo.lock",
        OURS.format("fastatp", "9.8.7"),
        OURS.format("fastatp", "9.8.6"),
        "fastatp at 9.8.6",
    ),
    (
        "rust/props/Cargo.lock",
        OURS.format("fastatp-core", "9.8.7"),
        OURS.format("fastatp-core", "9.8.6"),
        "rust/props/Cargo.lock has fastatp-core at 9.8.6",
    ),
    (
        "rust/crates/fastatp-core/Cargo.toml",
        "version.workspace = true",
        'version = "9.8.7"',
        "writes its own version",
    ),
    (
        "rust/crates/fastatp/Cargo.toml",
        "fastatp-core = { workspace = true }",
        'fastatp-core = { path = "../fastatp-core", version = "=9.8.7" }',
        "pins a version itself",
    ),
    (
        "pyproject.toml",
        'dynamic = ["version"]',
        'version = "9.8.7"',
        "pyproject.toml writes a version",
    ),
    (
        "uv.lock",
        'name = "fastatp"\nsource',
        'name = "fastatp"\nversion = "9.8.7"\nsource',
        "uv.lock records a version",
    ),
]


@pytest.mark.parametrize(
    ("name", "old", "new", "says"), LEFT_BEHIND, ids=[case[3] for case in LEFT_BEHIND]
)
def test_a_copy_left_behind_is_found(tree: Path, name: str, old: str, new: str, says: str) -> None:
    _replace(tree / name, old, new)
    found = set_version.problems(tree)
    assert len(found) == 1 and says in found[0], found
    assert set_version.main(["x", "--check"], root=tree) == 1
    # and no tag builds from such a tree
    for tag in ("v9.8.7", "v9.8.7rc1"):
        with pytest.raises(SystemExit, match="refusing"):
            release_tag_version.main(["x", tag], root=tree)


def test_every_lock_that_names_a_crate_is_known() -> None:
    """A new Cargo.lock that records one of our crates must join ``LOCKS``."""
    # walked, not asked of git: the suite also runs from a tree with no .git
    # and past what is built, installed or vendored, which is not this tree
    skipped = {"target", "node_modules", "reference", ".venv", ".git"}
    locks = []
    for folder, folders, files in os.walk(REPO):
        folders[:] = [name for name in folders if name not in skipped]
        if "Cargo.lock" in files:
            locks.append((Path(folder) / "Cargo.lock").relative_to(REPO).as_posix())
    naming = {
        lock
        for lock in locks
        if any(
            re.search(
                rf'name = "{re.escape(crate)}"\nversion', (REPO / lock).read_text(encoding="utf-8")
            )
            for crate in set_version.crates(REPO)
        )
    }
    assert naming == set(set_version.LOCKS)


# --- release tags ---------------------------------------------------------------


def test_a_release_tag_changes_nothing(tree: Path) -> None:
    assert release_tag_version.main(["x", "v9.8.7"], root=tree) == 0
    assert _versions(tree) == {"9.8.7"}


def test_an_rc_tag_stamps_every_copy(tree: Path) -> None:
    assert release_tag_version.main(["x", "v9.8.7rc2"], root=tree) == 0
    # Cargo's spelling everywhere, which maturin spells 9.8.7rc2 for Python,
    # and nothing left at the final version
    assert _versions(tree) == {"9.8.7-rc.2"}
    assert set_version.problems(tree) == []
    assert set_version.python_spelling(set_version.read(tree)) == "9.8.7rc2"


@pytest.mark.parametrize("tag", ["v9.8.8", "v9.8.7.dev0", "v9.8.7rc", "v9.8.7-rc.1", "v9.9.0rc1"])
def test_other_tags_are_refused(tree: Path, tag: str) -> None:
    with pytest.raises(SystemExit, match="refusing"):
        release_tag_version.main(["x", tag], root=tree)
    assert _versions(tree) == {"9.8.7"}


def test_a_dev_version_never_publishes(tree: Path) -> None:
    set_version.write(tree, "9.8.7.dev0")
    for tag in ("v9.8.7.dev0", "v9.8.7", "v9.8.7rc1"):
        with pytest.raises(SystemExit, match="not a release version"):
            release_tag_version.main(["x", tag], root=tree)


def test_published_crates_carry_the_license() -> None:
    """A crate is packaged from its own folder, so each published one holds a copy."""
    for crate in ("fastatp", "fastatp-core", "fastatp-macros"):
        copy = REPO / "rust/crates" / crate / "LICENSE"
        assert copy.read_bytes() == (REPO / "LICENSE").read_bytes(), crate


# --- with cargo: the locks still satisfy --locked -------------------------------

BUNDLE = REPO / "fastatp/browser/static/VERSION"


def _other_packages(lock_text: str) -> set[tuple[str, str]]:
    """The (name, version) of every package in a Cargo.lock that is not ours."""
    found = re.findall(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', lock_text)
    return {(name, version) for name, version in found if not name.startswith("fastatp")}


@pytest.mark.skipif(
    shutil.which("cargo") is None or not BUNDLE.exists(),
    reason="needs cargo and its fetched crates (the job that builds the wasm bundle)",
)
def test_a_changed_version_keeps_the_cargo_locks_in_step(tmp_path: Path) -> None:
    """After the command, and after an rc stamp, ``cargo --locked`` accepts both locks."""
    work = tmp_path / "repo"
    work.mkdir()
    shutil.copytree(REPO / "rust", work / "rust", ignore=shutil.ignore_patterns("target"))
    shutil.copy(REPO / "rust-toolchain.toml", work)
    for name in ("pyproject.toml", "uv.lock"):
        shutil.copy(REPO / name, work)
    theirs = {
        lock: _other_packages((work / lock).read_text(encoding="utf-8"))
        for lock in set_version.LOCKS
    }

    def cargo_says(folder: str) -> str:
        done = subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            cwd=work / folder,
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, done.stderr
        return done.stdout

    set_version.write(work, "9.8.7")
    assert release_tag_version.main(["x", "v9.8.7rc1"], root=work) == 0
    for folder in ("rust", "rust/props"):
        said = cargo_says(folder)
        assert '"version":"9.8.7-rc.1"' in said
        assert '"version":"9.8.7"' not in said
    for lock, packages in theirs.items():
        assert _other_packages((work / lock).read_text(encoding="utf-8")) == packages, (
            f"{lock}: a dependency moved"
        )
