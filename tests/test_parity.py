"""The Python front end and the Rust one, held name for name.

``docs/PARITY.md`` has a row for every public Python name: the Rust name
that does the same job, or why there is none. This test is what keeps the
table true:

- every public Python name (``tests/_parity_names.py`` says which) has a
  row, and every row names a Python name that exists;
- every Rust name in the table exists in the ``fastatp`` crate, read from
  the crate's own documentation (``cargo doc``);
- a row with no Rust name says why, and one that is a gap says so.

Skips the Rust half cleanly without a Rust toolchain.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests._parity_names import public_names

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "docs" / "PARITY.md"
RUST_DIR = ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

#: what a Rust cell says when there is no Rust name
NONE, NOT_YET = "none", "not yet"
#: the page rustdoc writes for an item, by the kind of item
KINDS = ("struct", "enum", "trait", "fn", "constant", "type", "macro", "derive")
#: the anchor rustdoc gives a member of an item
MEMBERS = ("method", "tymethod", "variant", "structfield", "associatedconstant")


def rows() -> list[tuple[str, list[str], str]]:
    """The table: ``(python name, rust names, note)`` for each row. A Rust
    cell of ``none`` or ``not yet`` is the one name it holds."""
    found = []
    for line in TABLE.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 3 or not cells[0].startswith("`"):
            continue
        python, rust, note = cells
        names = re.findall(r"`([^`]+)`", rust) or [rust]
        found.append((python.strip("`"), names, note))
    return found


def test_every_public_python_name_has_a_row_and_every_row_a_name():
    table = [python for python, _rust, _note in rows()]
    assert len(table) == len(set(table)), "a Python name has two rows"
    public = public_names()
    missing = [name for name in public if name not in set(table)]
    assert not missing, (
        "public Python names with no row in docs/PARITY.md (add the Rust name, "
        f"or why there is none): {missing}"
    )
    gone = [name for name in table if name not in set(public)]
    assert not gone, f"rows in docs/PARITY.md for Python names that no longer exist: {gone}"


def test_a_row_with_no_rust_name_says_why():
    for python, rust, note in rows():
        if rust in ([NONE], [NOT_YET]):
            assert note, f"{python}: no Rust name and no reason"
        else:
            assert all("::" in name for name in rust), f"{python}: not a Rust path: {rust}"


@pytest.fixture(scope="session")
def rust_docs() -> Path:
    """The crate's documentation, built from this tree."""
    if not (Path(CARGO).exists() and RUST_DIR.exists()):
        pytest.skip("no Rust toolchain: the Rust names in the table go unchecked")
    env = dict(os.environ, PATH=f"{Path(CARGO).parent}{os.pathsep}{os.environ.get('PATH', '')}")
    subprocess.run(
        [
            *(CARGO, "doc", "-q", "--locked", "--no-deps", "-p", "fastatp", "-p", "fastatp-core"),
            *("--features", "fastatp/tpm"),
        ],
        cwd=RUST_DIR,
        env=env,
        check=True,
        timeout=900,
    )
    return RUST_DIR / "target" / "doc" / "fastatp"


def _item_page(docs: Path, parts: list[str]) -> Path | None:
    """The page of the item at ``module::...::Name``, if there is one."""
    *modules, name = parts
    for kind in KINDS:
        page = docs.joinpath(*modules, f"{kind}.{name}.html")
        if page.exists():
            return page
    return None


def exists_in_rust(docs: Path, path: str) -> bool:
    """Whether ``path`` (from the crate root) names an item, or a member of
    one: a method, a field, a variant or an associated constant."""
    parts = path.split("::")
    if _item_page(docs, parts) is not None:
        return True
    page = _item_page(docs, parts[:-1]) if len(parts) > 1 else None
    if page is None:
        return False
    html = page.read_text(encoding="utf-8")
    return any(f'id="{kind}.{parts[-1]}"' in html for kind in MEMBERS)


def test_every_rust_name_in_the_table_exists(rust_docs):
    absent = [
        f"{python} -> {name}"
        for python, rust, _note in rows()
        if rust not in ([NONE], [NOT_YET])
        for name in rust
        if not exists_in_rust(rust_docs, name)
    ]
    assert not absent, f"docs/PARITY.md names Rust items the fastatp crate does not have: {absent}"
    # the check can tell a name that is not there
    assert not exists_in_rust(rust_docs, "app::PeerApp::no_such_method")
    assert not exists_in_rust(rust_docs, "app::NoSuchType")
