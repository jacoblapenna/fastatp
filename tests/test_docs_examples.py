"""The code the docs show is code that ran: every example is a pair of
files, one Python and one Rust, and the pages quote them exactly."""

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "docs_examples.py"
PYTHON = ROOT / "docs" / "examples"
RUST = ROOT / "rust" / "crates" / "fastatp-docs" / "tests"

# The source archive carries neither the script nor the Rust tests.
pytestmark = pytest.mark.skipif(
    not (SCRIPT.is_file() and RUST.is_dir()), reason="needs a checkout, not an sdist"
)


def _script() -> ModuleType:
    if "docs_examples" in sys.modules:
        return sys.modules["docs_examples"]
    spec = importlib.util.spec_from_file_location("docs_examples", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["docs_examples"] = module
    spec.loader.exec_module(module)
    return module


def _examples() -> list[str]:
    return sorted(p.stem for p in PYTHON.glob("*.py")) if PYTHON.is_dir() else []


def test_the_pages_show_the_files_as_they_are():
    """A page that drifted from the file it quotes shows code nobody ran."""
    script = _script()
    drifted = [
        str(page.relative_to(ROOT))
        for page in script.pages()
        if script.synced(page.read_text(encoding="utf-8")) != page.read_text(encoding="utf-8")
    ]
    assert not drifted, f"run: python scripts/docs_examples.py --write ({drifted})"


def test_every_python_or_rust_block_is_half_of_a_pair():
    """No page shows one language alone, and none shows a block that is not
    held to a file."""
    script = _script()
    alone = {
        str(page.relative_to(ROOT)): script.unpaired(page.read_text(encoding="utf-8"))
        for page in script.pages()
        if script.unpaired(page.read_text(encoding="utf-8"))
    }
    assert not alone, f"Python or Rust blocks outside a named pair: {alone}"


def test_every_example_has_both_halves_and_a_page():
    script = _script()
    shown = script.names()
    python = set(_examples())
    rust = {p.stem for p in RUST.glob("*.rs")}
    assert shown, "no page shows an example"
    assert python == rust == shown, (
        f"Python only: {sorted(python - rust)}, Rust only: {sorted(rust - python)}, "
        f"on no page: {sorted((python | rust) - shown)}, "
        f"on a page with no file: {sorted(shown - (python & rust))}"
    )


@pytest.mark.parametrize("name", _examples())
def test_the_python_half_runs(name: str):
    """The Rust halves run under ``cargo test``; these are the Python ones."""
    ran = subprocess.run(
        [sys.executable, str(PYTHON / f"{name}.py")],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=ROOT,
    )
    assert ran.returncode == 0, ran.stderr[-2000:]


def test_the_site_shows_a_pair_as_two_tabs():
    from tests.test_website import BUILD, _site

    if not BUILD.is_file():
        pytest.skip("needs website/")
    module = _site()
    body = (
        "<p>before</p>\n"
        '<pre><code class="language-python">print(1)\n</code></pre>\n'
        '<pre><code class="language-rust">fn main() {}\n</code></pre>\n'
        '<pre><code class="language-python">alone\n</code></pre>\n'
    )
    html = module.language_tabs(body, "/readme/")
    assert html.count('class="langs-pair"') == 1
    assert 'id="lang-readme-1-python" checked>' in html
    assert '<pre class="rust"><code class="language-rust">fn main() {}' in html
    # a block with no partner is left as it was
    assert html.endswith('<pre><code class="language-python">alone\n</code></pre>\n')


def test_a_block_with_no_partner_does_not_reach_a_pair_further_down():
    from markdown_it import MarkdownIt

    from tests.test_website import BUILD, _site

    if not BUILD.is_file():
        pytest.skip("needs website/")
    module = _site()
    # rendered as the site renders a page, so the code is escaped as it is there
    body = MarkdownIt("commonmark").render(
        "```python\nalone = 1 < 2\n```\n\n"
        "between\n\n"
        "```python\nprint(1)\n```\n\n"
        "```rust\nlet bytes: Vec<u8> = Vec::new();\n```\n"
    )
    html = module.language_tabs(body, "/readme/")
    # the block on its own is left as it was, and outside the tabs
    alone = '<pre><code class="language-python">alone = 1 &lt; 2\n</code></pre>\n'
    assert html.startswith(alone + "<p>between</p>\n" + '<div class="langs-pair">')
    assert html.count('class="langs-pair"') == 1
    assert '<pre class="python"><code class="language-python">print(1)\n</code></pre>' in html
    assert "let bytes: Vec&lt;u8&gt; = Vec::new();" in html
