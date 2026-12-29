#!/usr/bin/env python3
"""Hold the code examples in the docs to the files that are run.

A page shows an example in both languages, the Python block and then the
Rust one, under a comment that names it::

    <!-- example: sign_and_verify -->
    ```python
    ...
    ```

    ```rust
    ...
    ```

The Python block is the lines between ``# docs: begin`` and ``# docs: end``
in ``docs/examples/NAME.py``; the Rust block is the lines between
``// docs: begin`` and ``// docs: end`` in
``rust/crates/fastatp-docs/tests/NAME.rs``. Those files run in CI
(``tests/test_docs_examples.py`` and ``cargo test``), so what a page shows
is code that ran.

    python scripts/docs_examples.py            # say what has drifted, exit 1
    python scripts/docs_examples.py --write    # copy the files into the pages
"""

from __future__ import annotations

import re
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON = ROOT / "docs" / "examples"
RUST = ROOT / "rust" / "crates" / "fastatp-docs" / "tests"

PAIR = re.compile(
    r"<!-- example: (?P<name>[a-z0-9_]+) -->\n"
    r"```python\n(?P<python>.*?)```\n"
    r"\n```rust\n(?P<rust>.*?)```\n",
    re.S,
)
FENCE = re.compile(r"^```(python|rust)$", re.M)


def pages() -> list[Path]:
    """The pages whose examples are held: the README and the docs."""
    return [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


def region(path: Path, comment: str) -> str:
    """The lines of ``path`` a page shows, without the indent they share."""
    begin, end = f"{comment} docs: begin", f"{comment} docs: end"
    lines = path.read_text(encoding="utf-8").splitlines()
    marks = [n for n, line in enumerate(lines) if line.strip() in (begin, end)]
    if len(marks) != 2 or lines[marks[0]].strip() != begin or lines[marks[1]].strip() != end:
        raise SystemExit(f"{path.relative_to(ROOT)}: wants one `{begin}` and then one `{end}`")
    return textwrap.dedent("\n".join(lines[marks[0] + 1 : marks[1]])).strip("\n") + "\n"


def shown(name: str) -> tuple[str, str]:
    """What a page shows for the example ``name``: the Python and the Rust."""
    python, rust = PYTHON / f"{name}.py", RUST / f"{name}.rs"
    for half in (python, rust):
        if not half.is_file():
            raise SystemExit(f"example {name!r}: {half.relative_to(ROOT)} is missing")
    return formatted(region(python, "#")), region(rust, "//")


def formatted(python: str) -> str:
    """``python`` as ``ruff format`` lays it out at the top of a file.

    A region often sits inside a function in its example, where the
    formatter keeps one blank line between definitions; on the page it is
    top-level code, where the formatter (which checks the pages' Python
    blocks too) wants two.
    """
    done = subprocess.run(
        [sys.executable, "-m", "ruff", "format", "--stdin-filename", "page.py", "-"],
        input=python,
        capture_output=True,
        encoding="utf-8",
        cwd=ROOT,
    )
    if done.returncode:
        raise SystemExit(f"ruff could not format an example:\n{done.stderr}")
    return done.stdout


def synced(text: str) -> str:
    def pair(found: re.Match[str]) -> str:
        python, rust = shown(found["name"])
        return f"<!-- example: {found['name']} -->\n```python\n{python}```\n\n```rust\n{rust}```\n"

    return PAIR.sub(pair, text)


def unpaired(text: str) -> int:
    """How many Python or Rust blocks stand outside a named pair."""
    return len(FENCE.findall(text)) - 2 * len(PAIR.findall(text))


def names() -> set[str]:
    return {
        found["name"]
        for page in pages()
        for found in PAIR.finditer(page.read_text(encoding="utf-8"))
    }


def main(argv: list[str]) -> int:
    write = "--write" in argv
    drifted = []
    for page in pages():
        text = page.read_text(encoding="utf-8")
        new = synced(text)
        if new != text:
            drifted.append(page.relative_to(ROOT))
            if write:
                page.write_text(new, encoding="utf-8")
    if drifted and not write:
        for page in drifted:
            print(f"{page}: an example differs from the file it quotes")
        print("run: python scripts/docs_examples.py --write")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
