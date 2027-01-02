"""Build fastatp.com from the repo's own markdown, read where it lives.

    python website/build.py            # writes website/_build/
    python website/build.py --serve    # builds, then serves it on :8000

Every page is a markdown file somewhere in the repo; nothing is copied into
a docs folder. Links are rewritten so a link to another page goes to that
page, a link to code goes to GitHub, and a picture is copied beside the page
at its repo path. A link that leads nowhere fails the build.
"""

from __future__ import annotations

import argparse
import html
import http.server
import json
import posixpath
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

from markdown_it import MarkdownIt
from markdown_it.rules_core import StateCore
from markdown_it.token import Token
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name
from pygments.util import ClassNotFound

sys.path.insert(0, str(Path(__file__).resolve().parent))
import site_api  # beside this file, not an installed package
import site_lexicons
import site_release

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import set_version  # the repo's own script, which knows where the version is

ROOT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
SITE = "https://fastatp.com"
GITHUB = "https://github.com/jacoblapenna/fastatp"
GITHUB_FILE = (f"{GITHUB}/blob/main/", f"{GITHUB}/tree/main/")
RAW = "https://raw.githubusercontent.com/jacoblapenna/fastatp/main/"
BRAND_SRC = ROOT / "tutorials/conductor/src/brand"
BRAND_FILES = ("favicon.svg", "lockup-dark.svg", "lockup-light.svg")

PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
# the version is written once, in rust/Cargo.toml, not in pyproject.toml
VERSION = set_version.python_spelling(set_version.read(ROOT))

# Top-level files and where they live on the site. docs/ and its ADRs are
# found by globbing, so a new doc becomes a page without touching this.
FIXED = {
    "README.md": "/readme/",
    # the `fastatp` crate's own page on crates.io: the README for Rust
    "rust/crates/fastatp/README.md": "/rust/",
    "PHILOSOPHY.md": "/philosophy/",
    "CHANGELOG.md": "/changelog/",
    "CONTRIBUTING.md": "/contributing/",
    "SECURITY.md": "/security/",
    "CODE_OF_CONDUCT.md": "/code-of-conduct/",
}

# The header's tabs. Everything a reader looks something up in is under
# Docs: the tab goes to a page that lists it all, and opens as a menu of
# the pages below where a pointer or a keyboard can open one. Resources is
# the explainers: one topic each, with something to press.
DOCS_URL = "/docs/"
NAV = (
    ("Tutorials", "/tutorials/"),
    ("Docs", DOCS_URL),
    ("Resources", "/resources/"),
    ("Essays", "/essays/"),
    ("Search", "/search/"),
)
DOCS = (
    ("README", "/readme/"),
    ("Examples", "/examples/"),
    ("Philosophy", "/philosophy/"),
    ("API", "/api/"),
    ("Decisions", "/decisions/"),
    ("Changelog", "/changelog/"),
)
# The page of FastATP's own record types, which site_lexicons writes.
LEXICONS = "/docs/lexicons/"
# Pages the docs page lists and the menu does not: looked for by few, and
# by name.
DOCS_MORE = ("/contributing/", "/security/", "/code-of-conduct/")


@dataclass
class Page:
    url: str
    title: str
    description: str
    markdown: str  # the page's source
    twin: str = ""  # the markdown copy served beside the page: the source, links made absolute
    src: str | None = None  # repo path, None for a generated page
    origin: str | None = None  # for an API page: the source file and line it documents
    generated: bool = False  # written by the build, not a file in the repo
    card: str = ""  # the picture a link to this page shows when it is shared
    live: list[str] = field(default_factory=list)  # the live parts its markers name, in order
    mounted: bool = False  # the live parts' script is in the site, so the page links it
    body: str = ""
    ids: set[str] = field(default_factory=set)
    notes: int = 0  # how many sidenotes its footnotes became


# The one page that is a tool, not a document: Pagefind's box, in the site's
# colors. The index it reads is written by `search_index` after the build.
SEARCH = """<h1>Search</h1>
<link rel="stylesheet" href="/pagefind/pagefind-ui.css">
<div id="search"></div>
<noscript><p>Search needs JavaScript. Every page is also listed in
<a href="/llms.txt">llms.txt</a> and <a href="/sitemap.xml">sitemap.xml</a>.</p></noscript>
<script src="/pagefind/pagefind-ui.js"></script>
<script>
  const ui = new PagefindUI({
    element: "#search", showSubResults: true, showImages: false, autofocus: true,
  });
  const asked = new URLSearchParams(location.search).get("q");
  if (asked) ui.triggerSearch(asked);
</script>
"""

# Pages that are not documents: no markdown copy, no place in the sitemap,
# and nothing in them for the search index.
TOOLS = ("/404/", "/search/")

NOT_FOUND = """<h1>Not found</h1>
<p>There is no page at this address. <a href="/">Start at the home page</a>.</p>
"""


class BuildError(Exception):
    pass


def slug(stem: str) -> str:
    return stem.lower().replace("_", "-")


def twin_url(url: str) -> str:
    return "/index.md" if url == "/" else url.rstrip("/") + ".md"


def source_pages() -> dict[str, str]:
    """Repo path -> site URL for every markdown file that is a page."""
    found = {path: url for path, url in FIXED.items() if (ROOT / path).exists()}
    for p in sorted((ROOT / "docs").glob("*.md")):
        found[f"docs/{p.name}"] = f"{DOCS_URL}{slug(p.stem)}/"
    for p in sorted((ROOT / "docs/decisions").glob("*.md")):
        name = "" if p.stem == "README" else f"{slug(p.stem)}/"
        found[f"docs/decisions/{p.name}"] = f"/decisions/{name}"
    for p in sorted((ROOT / "tutorials").glob("*.md")):
        found[f"tutorials/{p.name}"] = f"/tutorials/{slug(p.stem)}/"
    for p in sorted((ROOT / "examples").glob("*/README.md")):
        found[f"examples/{p.parent.name}/README.md"] = f"/examples/{slug(p.parent.name)}/"
    # An explainer is a resource with live parts: markdown, read like any page.
    for p in sorted((HERE / "explainers").glob("*.md")):
        if p.stem != "README":
            found[f"website/explainers/{p.name}"] = f"/resources/{slug(p.stem)}/"
    for p in sorted((HERE / "essays").glob("*.md")):
        found[f"website/essays/{p.name}"] = f"/essays/{slug(p.stem)}/"
    # Pages the site writes itself, such as the tutorials' front page.
    for p in sorted((HERE / "pages").glob("*.md")):
        url = "/" if p.stem == "index" else f"/{slug(p.stem)}/"
        found[f"website/pages/{p.name}"] = url
    return found


# A row of the guide table in tutorials/README.md: | 3 | [HOOT.md](HOOT.md) | what | runs |
# A guide in parts lists them under it, numbered 1.1, 1.2 and so on.
GUIDE_ROW = re.compile(r"^\|\s*(\d+(?:\.\d+)?)\s*\|\s*(.+?)\s*\|\s*(.+?)\s*\|\s*(\w+)\s*\|\s*$")
GUIDE_LINK = re.compile(r"\[([A-Z_]+)\.md\]\(\1\.md\)")


@dataclass
class Guide:
    number: str
    name: str  # what lab.sh calls it, like HOOT; empty for one not written yet
    title: str
    shows: str


def guides() -> list[Guide]:
    """The series, in order, from the table in tutorials/README.md."""
    found = []
    for line in (ROOT / "tutorials/README.md").read_text(encoding="utf-8").splitlines():
        row = GUIDE_ROW.match(line)
        if not row:
            continue
        number, cell, shows, _status = row.groups()
        link = GUIDE_LINK.search(cell)
        name = link.group(1) if link else ""
        if name:
            first = (ROOT / f"tutorials/{name}.md").read_text(encoding="utf-8").splitlines()[0]
            title = first.removeprefix("# ")
        else:
            title = cell
        found.append(Guide(number, name, title, shows))
    if not found:
        raise BuildError("tutorials/README.md has no guide table")
    return found


def guide_list(series: list[Guide]) -> str:
    rows = []
    for g in series:
        if g.name and "." in g.number:  # a part of the guide above it: a bullet under that guide
            rows.append(
                f"   - [{g.title}](../../tutorials/{g.name}.md): {g.shows}.\n"
                f"     Watch it with `./lab.sh conductor {g.name}`."
            )
        elif g.name:
            rows.append(
                f"{g.number}. [{g.title}](../../tutorials/{g.name}.md): {g.shows}.\n"
                f"   Watch it with `./lab.sh conductor {g.name}`."
            )
        else:
            rows.append(f"{g.number}. {g.title}, coming next: {g.shows}.")
    return "\n".join(rows)


def watch_note(name: str) -> str:
    return (
        '<aside class="note"><p>Watch this guide played on your own machine: clone '
        f"the repo, then run <code>./lab.sh conductor {name}</code> in "
        '<code>tutorials/lab</code>. <a href="/tutorials/#watch-one">How</a>.</p></aside>\n'
    )


def github_slug(text: str, seen: dict[str, int]) -> str:
    """The id GitHub gives a heading, so `#anchor` links keep working."""
    base = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
    n = seen.get(base, 0)
    seen[base] = n + 1
    return base if n == 0 else f"{base}-{n}"


def plain(inline: Token) -> str:
    out = []
    for child in inline.children or []:
        if child.type == "text":
            out.append(NOTE_REF.sub("", child.content))
        elif child.type in ("code_inline", "image"):
            out.append(child.content)
        elif child.type in ("softbreak", "hardbreak"):
            out.append(" ")
        elif child.type == "html_inline" and child.content == ESCAPED_BRACKET:
            out.append("[")
    return "".join(out)


# Footnotes become sidenotes. An author writes ordinary markdown footnotes,
# `[^name]` in the text and `[^name]: ...` below it, as GitHub renders them;
# the page numbers each reference and puts its note in an aside beside the
# paragraph that first refers to it, which the stylesheet sets in the
# margin on a wide window and under the paragraph on a narrow one. A
# reference belongs in a paragraph: one in a heading or a table cell stops
# the build. `\[^name]` stays literal. The markdown copy keeps the
# footnotes as written.
NOTE_REF = re.compile(r"\[\^([\w-]+)\]")
NOTE_DEF = re.compile(r"^\[\^([\w-]+)\]:[ \t]?(.*)$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
FENCE_CLOSE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")  # a closing fence is the marker alone
ESCAPED_BRACKET = "&#91;"  # an escaped `[`, kept apart so `\[^name]` is never a reference


def take_notes(source: str, where: str) -> tuple[str, dict[str, str]]:
    """The source without its footnote definitions, and each definition's
    markdown by name. A definition is a `[^name]:` line and the indented
    lines after it (blank lines between them included); fenced code is
    left alone."""
    kept: list[str] = []
    notes: dict[str, str] = {}
    lines = source.split("\n")
    fence = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        opened = FENCE.match(line)
        if fence:
            closed = FENCE_CLOSE.match(line)
            if closed and closed.group(1)[0] == fence[0] and len(closed.group(1)) >= len(fence):
                fence = ""
            kept.append(line)
            i += 1
            continue
        if opened:
            fence = opened.group(1)
            kept.append(line)
            i += 1
            continue
        found = NOTE_DEF.match(line)
        if not found:
            kept.append(line)
            i += 1
            continue
        name, body = found.group(1), [found.group(2)]
        if name in notes:
            raise BuildError(f"{where}: footnote [^{name}] is defined twice")
        i += 1
        while i < len(lines):
            nxt = lines[i]
            if nxt.startswith(("    ", "\t")):
                body.append(nxt[4:] if nxt.startswith("    ") else nxt[1:])
            elif not nxt.strip() and i + 1 < len(lines) and lines[i + 1].startswith(("    ", "\t")):
                body.append("")
            else:
                break
            i += 1
        notes[name] = "\n".join(body).strip()
    return "\n".join(kept), notes


def sidenotes(
    tokens: list[Token],
    notes: dict[str, str],
    md: MarkdownIt,
    fix: Callable[[Token], None],
    where: str,
) -> int:
    """Number each footnote reference in `tokens` and wrap the paragraph that
    first refers to a note with it: the notes come first in the wrapper, so
    a wide window floats them level with the paragraph's top, and the style
    sheet shows them after it on a narrow one. Answers how many notes there
    are."""
    numbers: dict[str, int] = {}
    pending: list[int] = []  # notes first referred to in the open paragraph
    opened = 0  # where in `out` the open paragraph starts
    out: list[Token] = []
    for tok in tokens:
        if tok.type == "paragraph_open":
            opened = len(out)
        if tok.type == "inline" and tok.children:
            children: list[Token] = []
            for child in tok.children:
                if child.type != "text" or not NOTE_REF.search(child.content):
                    children.append(child)
                    continue
                at = 0
                for ref in NOTE_REF.finditer(child.content):
                    name = ref.group(1)
                    if not out or out[-1].type != "paragraph_open":
                        block = out[-1].type.removesuffix("_open") if out else "block"
                        raise BuildError(
                            f"{where}: footnote [^{name}] is in a {block}; "
                            "refer to a note from a paragraph"
                        )
                    if name not in notes:
                        raise BuildError(f"{where}: footnote [^{name}] has no definition")
                    if ref.start() > at:
                        children.append(_text(child.content[at : ref.start()]))
                    first = name not in numbers
                    n = numbers.setdefault(name, len(numbers) + 1)
                    if first:
                        pending.append(n)
                    ident = f' id="sn-ref-{n}"' if first else ""
                    sup = Token("html_inline", "", 0)
                    sup.content = (
                        f'<sup class="sn-ref"{ident}>'
                        f'<a href="#sn-{n}" aria-describedby="sn-{n}">{n}</a></sup>'
                    )
                    children.append(sup)
                    at = ref.end()
                if at < len(child.content):
                    children.append(_text(child.content[at:]))
            tok.children = children
        out.append(tok)
        if tok.type == "paragraph_close" and pending:
            asides = []
            for n in pending:
                name = next(k for k, v in numbers.items() if v == n)
                inner = md.parse(notes[name])
                for t in inner:
                    fix(t)
                body = md.renderer.render(inner, md.options, {}).strip()
                aside = Token("html_block", "", 0)
                aside.content = (
                    f'<aside class="sidenote" id="sn-{n}" role="doc-footnote"'
                    f">"
                    f'<span class="sn-num">{n}</span>{body}'
                    f' <a class="sn-back" href="#sn-ref-{n}" aria-label="Back to the text">↩</a>'
                    "</aside>\n"
                )
                asides.append(aside)
            start = Token("html_block", "", 0)
            start.content = '<div class="sn-para">\n'
            end = Token("html_block", "", 0)
            end.content = "</div>\n"
            out[opened:opened] = [start, *asides]
            out.append(end)
            pending = []
    unused = [name for name in notes if name not in numbers]
    if unused:
        raise BuildError(f"{where}: footnote [^{unused[0]}] is never referred to")
    tokens[:] = out
    return len(numbers)


def keep_escaped_brackets(state: StateCore) -> None:
    """Make each escaped `[` an entity before text runs are joined, so a
    written `\\[^name]` reaches the sidenote pass as anything but text."""
    for tok in state.tokens:
        for child in tok.children or []:
            if child.type == "text_special" and child.info == "escape" and child.content == "[":
                child.type, child.content = "html_inline", ESCAPED_BRACKET


def _text(content: str) -> Token:
    tok = Token("text", "", 0)
    tok.content = content
    return tok


def clip(text: str, limit: int = 160) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "…"


class Linker:
    """Rewrites one page's links and pictures, and remembers what to check."""

    def __init__(self, src: str, pages: dict[str, str], out: Path) -> None:
        self.src = src
        self.pages = pages
        self.out = out
        self.anchors: list[tuple[str, str]] = []  # (page url, id) to check
        self.errors: list[str] = []

    def __call__(self, href: str, picture: bool = False) -> str:
        if href.startswith("#"):
            self.anchors.append((self.pages[self.src], href[1:]))
            return href
        path = self.repo_path(href)
        if path is None:
            return href  # somewhere else on the web
        path, _, frag = path.partition("#")
        path = path.rstrip("/")
        target = ROOT / path
        if path not in self.pages and not target.exists():
            self.errors.append(f"{self.src}: {href} leads nowhere")
            return href
        page = self.pages.get(path) or self.pages.get(f"{path}/README.md")
        if page and not picture:
            if frag:
                self.anchors.append((page, frag))
            return page + (f"#{frag}" if frag else "")
        if picture:
            dest = self.out / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(target, dest)
            return f"/{path}"
        kind = "tree" if target.is_dir() else "blob"
        return f"{GITHUB}/{kind}/main/{path}" + (f"#{frag}" if frag else "")

    def repo_path(self, href: str) -> str | None:
        for prefix in (*GITHUB_FILE, RAW):
            if href.startswith(prefix):
                return href[len(prefix) :]
        if re.match(r"^[a-z][a-z0-9+.-]*:", href) or href.startswith("//"):
            return None
        path, _, frag = href.partition("#")
        joined = posixpath.normpath(posixpath.join(posixpath.dirname(self.src), path))
        if joined.startswith(".."):
            self.errors.append(f"{self.src}: {href} climbs out of the repo")
        return joined + (f"#{frag}" if frag else "")


DEMO_CUE = re.compile(r"<!--\s*@demo\b.*?-->\n?", re.S)
ATTR = re.compile(r'\b(href|src|srcset|poster)="([^"]*)"')
HTML_ID = re.compile(r'\bid="([^"]*)"')


def rewrite_html(chunk: str, link: Linker) -> str:
    def sub(m: re.Match[str]) -> str:
        name, value = m.group(1), m.group(2)
        return f'{name}="{link(html.unescape(value), picture=name != "href")}"'

    return ATTR.sub(sub, chunk)


MD_LINK = re.compile(r'(!?)\[((?:[^\]\\]|\\.)*)\]\(([^)\s]+)((?:\s+"[^"]*")?)\)')


def twin_text(page: Page, pages: dict[str, str], out: Path) -> str:
    """The page's markdown with every link made absolute.

    A copy served at /philosophy.md is not where its source was, so a link
    written relative to the source would lead nowhere from it. A link to
    another page goes to that page's own markdown copy.
    """
    assert page.src is not None
    link = Linker(page.src, pages, out)  # the page's links were checked when it was rendered
    urls = set(pages.values())

    def absolute(href: str, picture: bool) -> str:
        known = len(link.errors)
        to = link(href, picture=picture)
        if len(link.errors) > known or to.startswith("#") or not to.startswith("/"):
            return to  # an anchor on this page, or somewhere else on the web
        path, sep, frag = to.partition("#")
        return SITE + (twin_url(path) if path in urls and not picture else path) + sep + frag

    def prose(line: str) -> str:
        # a link written inside a code span is text about links, not a link
        spans = [m.span() for m in re.finditer(r"`[^`]*`", line)]

        def outside(m: re.Match[str]) -> bool:
            return not any(a < m.start() < b for a, b in spans)

        line = MD_LINK.sub(
            lambda m: f"{m[1]}[{m[2]}]({absolute(m[3], bool(m[1]))}{m[4]})" if outside(m) else m[0],
            line,
        )
        return ATTR.sub(
            lambda m: (
                f'{m[1]}="{absolute(html.unescape(m[2]), m[1] != "href")}"' if outside(m) else m[0]
            ),
            line,
        )

    lines, fenced = [], False
    for line in page.markdown.splitlines(keepends=True):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        elif not fenced:
            line = prose(line)
        lines.append(line)
    return "".join(lines)


# An example in both languages: a Python block with a Rust block right under
# it (scripts/docs_examples.py holds the pair to files that run in CI).
# The renderer escapes a block's code, so the only tags inside one are the
# spans that colour it: CODE ends at the block's own close, and a Python block
# with no Rust block under it cannot reach on to a pair further down the page.
CODE = r"(?:[^<]|</?span\b)*"
PAIR = re.compile(
    rf'<pre><code class="language-python">(?P<python>{CODE})</code></pre>\n'
    rf'<pre><code class="language-rust">(?P<rust>{CODE})</code></pre>\n'
)


def in_colour(code: str, language: str, attrs: str) -> str:
    """A block's code as HTML, each part in a span that site.css colours.
    Empty for a language Pygments does not know, or none: the renderer then
    escapes the code itself and shows it plain."""
    try:  # `rust,no_run` is rust
        lexer = get_lexer_by_name(language.partition(",")[0], stripnl=False, ensurenl=False)
    except ClassNotFound:
        return ""
    return highlight(code, lexer, HtmlFormatter(nowrap=True))


def language_tabs(body: str, url: str) -> str:
    """Show a Python block and the Rust block under it as two tabs.

    No script: a tab is a radio button and its label, and the stylesheet
    shows the block that belongs to the one that is checked. Without the
    stylesheet both blocks show, one under the other, each under its name.
    """
    count = 0

    def tabs(pair: re.Match[str]) -> str:
        nonlocal count
        count += 1
        name = f"lang-{slug(url.strip('/') or 'home').replace('/', '-')}-{count}"
        return (
            '<div class="langs-pair">\n'
            f'<input type="radio" name="{name}" id="{name}-python" checked>'
            f'<label for="{name}-python">Python</label>\n'
            f'<input type="radio" name="{name}" id="{name}-rust">'
            f'<label for="{name}-rust">Rust</label>\n'
            f'<pre class="python"><code class="language-python">{pair["python"]}</code></pre>\n'
            f'<pre class="rust"><code class="language-rust">{pair["rust"]}</code></pre>\n'
            "</div>\n"
        )

    return PAIR.sub(tabs, body)


def leaves_site(href: str) -> bool:
    """A link to somewhere other than this site (GitHub included)."""
    where = urllib.parse.urlsplit(html.unescape(href))
    return (
        where.scheme in ("http", "https", "")
        and bool(where.netloc)
        and (where.hostname != urllib.parse.urlsplit(SITE).hostname)
    )


ANCHOR = re.compile(r'<a href="([^"]*)"(?![^>]*\btarget=)')


def new_tabs(body: str) -> str:
    """Open every link that leaves the site in a new tab, the page's own
    markup and the markdown's alike, so a reader keeps their place."""
    return ANCHOR.sub(
        lambda m: m[0] + ' target="_blank" rel="noopener"' if leaves_site(m[1]) else m[0], body
    )


def render(page: Page, pages: dict[str, str], out: Path) -> Linker:
    # a docstring is text, never markup: `<did>` in one must show, not vanish
    md = MarkdownIt("commonmark", {"html": not page.generated, "highlight": in_colour})
    md.enable(["table", "strikethrough"])
    md.core.ruler.before("text_join", "keep_escaped_brackets", keep_escaped_brackets)
    assert page.src is not None
    link = Linker(page.src, pages, out)
    source, notes = take_notes(live_markup(page), page.src)
    tokens = md.parse(source)

    def fix(tok: Token) -> None:
        if tok.type == "html_block":  # in a note; the page's own are handled below
            tok.content = rewrite_html(DEMO_CUE.sub("", tok.content), link)
            page.ids.update(HTML_ID.findall(tok.content))
        for child in tok.children or []:
            if child.type == "link_open":
                child.attrSet("href", link(str(child.attrGet("href"))))
            elif child.type == "image":
                child.attrSet("src", link(str(child.attrGet("src")), picture=True))
            elif child.type == "html_inline":
                child.content = rewrite_html(DEMO_CUE.sub("", child.content), link)
                page.ids.update(HTML_ID.findall(child.content))

    seen: dict[str, int] = {}
    title = description = ""
    for i, tok in enumerate(tokens):
        if tok.type == "heading_open":
            text = plain(tokens[i + 1])
            ident = github_slug(text, seen)
            tok.attrSet("id", ident)
            page.ids.add(ident)
            if tok.tag == "h1" and not title:
                title = text
        elif tok.type == "html_block":
            # the conductor's cues are for the show, not the page
            tok.content = rewrite_html(DEMO_CUE.sub("", tok.content), link)
            page.ids.update(HTML_ID.findall(tok.content))
            if not title and "<h1" in tok.content:
                title = re.sub(r"<[^>]+>", " ", tok.content).strip()
                alt = re.search(r'alt="([^"]*)"', tok.content)
                title = title or (alt.group(1) if alt else "")
        elif tok.type == "inline":
            if not description and tokens[i - 1].type == "paragraph_open" and title:
                description = plain(tok)
            fix(tok)
    page.notes = sidenotes(tokens, notes, md, fix, page.src)
    page.ids.update(f"sn-{n}" for n in range(1, page.notes + 1))
    page.ids.update(f"sn-ref-{n}" for n in range(1, page.notes + 1))
    page.body = language_tabs(md.renderer.render(tokens, md.options, {}), page.url)
    if page.url.startswith("/essays/"):  # an essay keeps its place: what it cites opens beside it
        page.body = new_tabs(page.body)
    page.title = page.title or title or page.src
    page.description = page.description or clip(description)
    return link


# The resources' front page has no file: it lists docs/, so a note added
# there is on the site with no site change. Pages link to it by this path.
RESOURCES = "website/resources/README.md"
DOCS_PAGE = "website/docs/README.md"  # the same, for the page the Docs tab goes to


# An explainer's live parts are Svelte, built by npm (website/explainers) into
# one script and one stylesheet. The page around them is markdown like any
# other; a `<!-- @live name -->` line in it marks where a part goes.
# fastatp.com's atproto identity, at its paths from the top of the site. Named
# one by one, so a stray file beside them is never published.
IDENTITY = HERE / "identity"
IDENTITY_FILES = (
    ".well-known/did.json",
    ".well-known/atproto-did",
    "pnpphxk2haybbweipw7ev2mpki33vh5o/did.json",
    "pnpphxk2haybbweipw7ev2mpki33vh5o/chain.json",
)

LIVE_DIST = HERE / "explainers" / "dist"
LIVE_PARTS = HERE / "explainers" / "src" / "islands.js"  # its `parts` names every part
LIVE_MARKER = re.compile(r"^<!-- @live ([a-z0-9-]+) -->[ \t]*$", re.M)
LIVE_FILES = ("islands.js", "islands.css")
NEEDS_JS = "This part is live and needs JavaScript."


def live_markup(page: Page) -> str:
    """The page's markdown with each marker made the spot its part mounts in."""
    if page.generated:
        return page.markdown
    page.live = LIVE_MARKER.findall(page.markdown)
    return LIVE_MARKER.sub(
        lambda m: f'<div class="live" data-live="{m[1]}"><p class="said">{NEEDS_JS}</p></div>',
        page.markdown,
    )


def live_names(source: str) -> set[str]:
    """The keys of `parts = {...}` in islands.js, however they are quoted or spaced."""
    found = re.search(r"\bparts\s*=\s*\{(.*?)\}", source, re.S)
    if not found:
        raise BuildError(f"{LIVE_PARTS.relative_to(ROOT)} has no `parts = {{...}}`")
    return set(re.findall(r"""(?:^|[{,\s])['"`]?([A-Za-z0-9_-]+)['"`]?\s*:""", found[1]))


def live_parts(out: Path, pages: list[Page], required: bool) -> list[str]:
    """Carry the live parts' build into the site, if npm has made it; errors otherwise."""
    marked = [p for p in pages if p.live]
    if not marked:
        return []
    known = live_names(LIVE_PARTS.read_text(encoding="utf-8"))
    errors = [
        f"{p.src}: no live part named {name!r} (the parts are in {LIVE_PARTS.relative_to(ROOT)})"
        for p in marked
        for name in p.live
        if name not in known
    ]
    if errors:
        return errors
    if not all((LIVE_DIST / name).is_file() for name in LIVE_FILES):
        if required:
            return [
                "the live parts are not built: run `npm ci && npm run build` in website/explainers"
            ]
        return []  # the pages still read; each part shows its line until it is built
    (out / "live").mkdir(exist_ok=True)
    for name in LIVE_FILES:
        shutil.copyfile(LIVE_DIST / name, out / "live" / name)
    for p in marked:
        p.mounted = True
    return []


def resources_index(pages: list[Page]) -> Page:
    resources = [p for p in pages if p.url.startswith("/resources/")]
    lines = ["# Resources", ""]
    lines += ["Technical deep dives into FastATP and atproto: one topic each, with"]
    lines += ["something to press. The design notes and the reference are under"]
    lines += [f"[Docs]({DOCS_URL}).", ""]
    lines += ["## Explainers", ""]
    lines += [f"- [{p.title}]({p.url}): {p.description}" for p in resources]
    text = "\n".join(lines) + "\n"
    body = MarkdownIt("commonmark").render(text)
    twin = re.sub(r"\]\((/[^)]*?)/\)", lambda m: f"]({SITE}{twin_url(m[1] + '/')})", text)
    return Page(
        "/resources/",
        "Resources",
        "Interactive explainers of how FastATP and atproto work, one topic each.",
        text,
        twin=twin,
        body=body,
    )


def docs_index(pages: list[Page]) -> Page:
    """The page the Docs tab goes to: every page of documentation, by kind.
    It has no file: it lists what the site holds, so a note added to docs/
    is on it with no site change."""
    by_url = {p.url: p for p in pages}

    def row(p: Page) -> str:
        return f"- [{p.title}]({p.url}): {p.description}"

    lines = ["# Docs", ""]
    lines += ["Everything there is to look something up in. The", "[tutorials](/tutorials/)"]
    lines += ["are where to start; these are what to come back to.", ""]
    lines += [f"- [{name}]({url}): {by_url[url].description}" for name, url in DOCS]
    guides = [by_url[url] for url in GUIDES if url in by_url]
    if guides:
        lines += ["", "## Guides", ""] + [row(p) for p in guides]
    lines += ["", "## Reference", "", row(by_url[LEXICONS])]
    apart = (*GUIDES, LEXICONS)
    notes = [p for p in pages if p.url.startswith(DOCS_URL) and p.url not in apart]
    if notes:
        lines += ["", "## Design notes", ""] + [row(p) for p in notes]
    more = [by_url[url] for url in DOCS_MORE if url in by_url]
    if more:
        lines += ["", "## For contributors", ""] + [row(p) for p in more]
    lines += [""]
    text = "\n".join(lines)
    body = MarkdownIt("commonmark").render(text)
    twin = re.sub(r"\]\((/[^)]*?)/\)", lambda m: f"]({SITE}{twin_url(m[1] + '/')})", text)
    return Page(
        DOCS_URL,
        "Docs",
        "Every page of FastATP's documentation: the README, the philosophy, the API "
        "reference, the decision records, the design notes and the changelog.",
        text,
        twin=twin,
        body=body,
    )


# The `fastatp` crate's own reference is rustdoc's, made by `cargo doc` and
# carried into the site whole: it looks like any crate's docs, and its links
# are its own. The Python reference's first page points at it.
RUST_DOC = ROOT / "rust" / "target" / "doc"
RUST_URL = "/api/rust/"
RUST_HOME = f"{RUST_URL}fastatp/"
RUST_BUILD = "RUSTDOCFLAGS='-D warnings' cargo doc --locked -p fastatp --no-deps"


def rust_built() -> bool:
    return (RUST_DOC / "fastatp" / "index.html").is_file()


def rust_missing(required: bool) -> list[str]:
    """An error when the build needs the Rust reference and cargo has not
    made it. Without one the Python reference still reads, and does not
    point at it."""
    if required and not rust_built():
        return [f"the Rust reference is not built: run `{RUST_BUILD}` in rust/"]
    return []


RUST_HEAD = (
    '<link rel="stylesheet" href="/tokens.css">'
    '<link rel="stylesheet" href="/header.css">'
    '<link rel="stylesheet" href="/rustdoc.css">'
)
RUST_BODY = re.compile(r'<body class="rustdoc[^>]*>')


def rust_reference(out: Path) -> None:
    """Carry rustdoc's output into the site, if cargo has made it, and give
    each of its pages the site's header, so a reader who went into the Rust
    reference has the same way out as from any other page. The pages stay
    rustdoc's own under it. A page that only redirects is left as it is."""
    if not rust_built():
        return
    to = out / RUST_URL.strip("/")
    shutil.copytree(RUST_DOC, to, ignore=shutil.ignore_patterns(".lock"))
    shutil.copyfile(HERE / "rustdoc.css", out / "rustdoc.css")
    top = (
        f'<div class="site-top">{header("/api/")}'
        f'<p class="langs">API reference: <a href="/api/">Python</a> · <strong>Rust</strong></p>'
        "</div>"
    )
    for page in to.rglob("*.html"):
        text = page.read_text(encoding="utf-8")
        body = RUST_BODY.search(text)
        if body is None or "</head>" not in text:
            continue
        text = text[: body.end()] + top + text[body.end() :]
        page.write_text(text.replace("</head>", RUST_HEAD + "</head>", 1), encoding="utf-8")


def handler_rows(reference: list[site_api.ApiPage]) -> list[str]:
    """One line a handler for llms.txt: nothing fails when none is registered,
    so a reader finds them only by being told."""
    rows = []
    for ref in reference:
        for method, summary in ref.handlers:
            address = f"{SITE}{twin_url(f'/api/{slug(ref.name)}/')}#{method}"
            rows.append(f"- [{ref.name}.{method}]({address}): {summary}")
    return rows


HANDLERS: list[str] = []  # filled by api_pages, read by llms_txt


def api_pages(where: dict[str, str]) -> list[Page]:
    """The reference pages, added to `where` so every page can link to them."""
    reference, index = site_api.pages(ROOT, rust=f"{SITE}{RUST_HOME}" if rust_built() else None)
    HANDLERS[:] = handler_rows(reference)
    made = [
        Page(
            "/api/",
            "API reference",
            "Every name fastatp exports, with its signature and docstring.",
            index,
            src=f"{site_api.FOLDER}/README.md",
            generated=True,
        )
    ]
    for ref in reference:
        made.append(
            Page(
                f"/api/{slug(ref.name)}/",
                ref.name,
                clip(ref.summary) or f"{ref.name}, in the FastATP API reference.",
                ref.markdown,
                src=ref.src,
                origin=ref.origin,
                generated=True,
            )
        )
    urls = [p.url for p in made]
    if len(urls) != len(set(urls)):
        raise BuildError("two public names share an API page address")
    where.update({p.src: p.url for p in made if p.src})
    return made


def lexicons_page(where: dict[str, str]) -> Page:
    """The page of FastATP's own record types, added to `where` like the API's."""
    if LEXICONS in where.values():
        raise BuildError(f"a file in docs/ and the record types both want {LEXICONS}: rename it")
    where[site_lexicons.SRC] = LEXICONS
    return Page(
        LEXICONS,
        site_lexicons.TITLE,
        site_lexicons.DESCRIPTION,
        site_lexicons.markdown(ROOT),
        src=site_lexicons.SRC,
        generated=True,
    )


# The picture Slack, LinkedIn and the rest show under a shared link. They
# ignore SVG, so the build draws a PNG at the size they all crop well (1200
# by 630) with a headless Chrome. An essay gets its own card, with its title,
# because an essay is what gets shared; every other page shows the site's.
CARD_SIZE = (1200, 630)
SITE_CARD = "/cards/site.png"
CHROMES = ("google-chrome", "chromium", "chromium-browser")
CARD_TIMEOUT = 60  # seconds; one card takes under one, so a hung Chrome fails the build


def is_essay(page: Page) -> bool:
    return page.url.startswith("/essays/") and page.url != "/essays/"


def card_html(title: str, line: str, lead: str = "") -> str:
    """A card's page: its title, a sentence under it if there is one, and a last line."""
    lockup = (ROOT / "brand/lockup-dark.svg").read_text(encoding="utf-8")
    under = f'<p class="lead">{html.escape(lead)}</p>' if lead else ""
    w, h = CARD_SIZE
    return f"""<!doctype html><html data-theme="dark"><head><meta charset="utf-8"><style>
{(BRAND_SRC / "tokens.css").read_text(encoding="utf-8")}
html, body {{ margin: 0; width: {w}px; height: {h}px; overflow: hidden; }}
body {{ background: var(--color-bg); color: var(--color-text); font-family: var(--font-sans);
  box-sizing: border-box; padding: 64px 80px; display: flex; flex-direction: column; }}
.lockup svg {{ width: 300px; height: auto; display: block; }}
main {{ margin: auto 0; }}
h1 {{ font-size: {80 if lead else 64}px; line-height: 1.15; font-weight: 700; margin: 0;
  text-wrap: balance;
  display: -webkit-box; -webkit-line-clamp: 4; -webkit-box-orient: vertical; overflow: hidden; }}
p {{ font-size: 30px; margin: 0; color: var(--color-text-muted); }}
.lead {{ font-size: 32px; line-height: 1.4; margin-top: 28px; color: var(--color-text); }}
</style></head><body>
<div class="lockup">{lockup}</div>
<main><h1>{html.escape(title)}</h1>{under}</main>
<p>{html.escape(line)}</p>
</body></html>"""


def cards(out: Path, pages: list[Page], required: bool) -> None:
    """Draw the share cards and point each page at its own, if a Chrome is installed."""
    chrome = next((c for c in CHROMES if shutil.which(c)), None)
    if chrome is None:
        if required:
            raise BuildError("no headless Chrome to draw the share cards: install Chrome")
        return
    essays = [p for p in pages if is_essay(p)]
    wanted = {SITE_CARD: card_html(SLOGAN, "fastatp.com", LEAD)}
    for p in essays:
        p.card = f"/cards/{p.url.strip('/').split('/')[-1]}.png"
        wanted[p.card] = card_html(p.title, "An essay · fastatp.com")
    w, h = CARD_SIZE
    for url, page in wanted.items():
        png = out / url.lstrip("/")
        png.parent.mkdir(parents=True, exist_ok=True)
        source = png.with_suffix(".html")
        source.write_text(page, encoding="utf-8")
        try:
            done = subprocess.run(
                [
                    chrome,
                    "--headless=new",
                    "--disable-gpu",
                    "--no-sandbox",
                    "--hide-scrollbars",
                    f"--window-size={w},{h}",
                    f"--screenshot={png}",
                    source.resolve().as_uri(),
                ],
                check=False,
                capture_output=True,
                timeout=CARD_TIMEOUT,
            )
        except subprocess.TimeoutExpired as hung:
            raise BuildError(f"{url}: Chrome drew no card in {CARD_TIMEOUT} seconds") from hung
        finally:
            source.unlink()
        if done.returncode != 0 or not png.is_file():
            raise BuildError(
                f"{url}: Chrome drew no card ({done.stderr.decode(errors='replace')[-200:]})"
            )
    for p in pages:
        p.card = p.card or SITE_CARD


# What the page's title says, for a search engine: the words people look for.
TAGLINE = "Signed AT Protocol (atproto) records for Rust and Python peers"
# What a shared link says, for a person: the landing page's own opening.
SLOGAN = "Secrets were made to be kept."
LEAD = (
    "A Python and Rust library that turns anything into an atproto peer. "
    "Declarative privacy, with no login."
)


def page_title(page: Page) -> str:
    if page.url == "/":
        return f"FastATP: {TAGLINE[0].lower()}{TAGLINE[1:]}"
    return f"{page.title} · FastATP"


def json_ld() -> str:
    data = {
        "@context": "https://schema.org",
        "@type": "SoftwareSourceCode",
        "name": "FastATP",
        "description": PROJECT["description"],
        # for search engines and models, which confuse the two names; a
        # person on the site sees the brand on every page
        "disambiguatingDescription": NOT_FASTAPI,
        "url": SITE,
        "codeRepository": GITHUB,
        "programmingLanguage": ["Rust", "Python"],
        "license": "https://spdx.org/licenses/MIT.html",
        "version": VERSION,
    }
    return f'<script type="application/ld+json">{json.dumps(data)}</script>'


def header(url: str) -> str:
    """The site's header, with the tab for `url` marked as the current one.
    A page under Docs marks the Docs tab, and itself in the menu."""

    def tab(name: str, to: str, current: bool) -> str:
        return f'<a href="{to}"{" aria-current=page" if current else ""}>{name}</a>'

    under = [to for _, to in DOCS] + list(DOCS_MORE)
    in_docs = url.startswith(DOCS_URL) or any(url.startswith(to) for to in under)
    menu = "".join(tab(name, to, url.startswith(to)) for name, to in DOCS)
    nav = ""
    for name, to in NAV:
        if to != DOCS_URL:
            nav += tab(name, to, url.startswith(to))
            continue
        nav += (
            f'<span class="menu">{tab(name, to, in_docs)}<span class="under">{menu}</span></span>'
        )
    return f"""<header class="top">
<a class="home" href="/"><img src="/brand/favicon.svg" alt="" width="28" height="28">FastATP</a>
<nav>{nav}<a href="{GITHUB}">GitHub</a></nav>
</header>"""


def share_meta(page: Page) -> str:
    """What a link to the page shows when it is shared: title, description, card."""
    esc = html.escape
    title, description = page_title(page), page.description
    if page.url == "/":
        title, description = f"FastATP: {SLOGAN}", LEAD
    return (
        f'<meta property="og:type" content="{"article" if is_essay(page) else "website"}">\n'
        '<meta property="og:site_name" content="FastATP">\n'
        f'<meta property="og:title" content="{esc(title)}">\n'
        f'<meta property="og:description" content="{esc(description)}">\n'
        f'<meta property="og:url" content="{SITE}{page.url}">\n' + card_meta(page)
    )


def card_meta(page: Page) -> str:
    if not page.card:
        return '<meta name="twitter:card" content="summary">\n'
    w, h = CARD_SIZE
    says = (
        f"FastATP: {SLOGAN} {LEAD}" if page.card == SITE_CARD else f"{page.title}, on fastatp.com"
    )
    alt = html.escape(says, quote=True)
    return (
        f'<meta property="og:image" content="{SITE}{page.card}">\n'
        f'<meta property="og:image:width" content="{w}">\n'
        f'<meta property="og:image:height" content="{h}">\n'
        f'<meta property="og:image:alt" content="{alt}">\n'
        '<meta name="twitter:card" content="summary_large_image">\n'
    )


LIVE_HEAD = '<link rel="stylesheet" href="/live/islands.css">\n'
LIVE_SCRIPT = '<script type="module" src="/live/islands.js"></script>\n'


def layout(page: Page) -> str:
    esc = html.escape
    origin = page.origin if page.generated else page.src
    source = f'<a href="{GITHUB}/blob/main/{origin}">Source on GitHub</a> · ' if origin else ""
    addresses = footer = ""
    if page.url not in TOOLS:
        addresses = (
            f'<link rel="canonical" href="{SITE}{page.url}">\n'
            f'<link rel="alternate" type="text/markdown" href="{twin_url(page.url)}">\n'
        )
        footer = f'{source}<a href="{twin_url(page.url)}">This page as markdown</a>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(page_title(page))}</title>
<meta name="description" content="{esc(page.description)}">
{addresses}<link rel="icon" href="/brand/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/tokens.css">
<link rel="stylesheet" href="/header.css">
<link rel="stylesheet" href="/site.css">
{share_meta(page)}{json_ld() if page.url == "/" else ""}{LIVE_HEAD if page.mounted else ""}
</head>
<body>
{header(page.url)}
<main class="page{" has-notes" if page.notes else ""}">
<article{"" if page.url in TOOLS else " data-pagefind-body"}>
{page.body}</article>
<footer>{footer}</footer>
</main>
{LIVE_SCRIPT if page.mounted else ""}</body>
</html>
"""


def themed_tokens() -> str:
    """The conductor's tokens, plus the light theme for a reader whose
    system asks for it: the site follows the system with no JavaScript."""
    css = (BRAND_SRC / "tokens.css").read_text(encoding="utf-8")
    light = re.search(r":root\[data-theme='light'\]\s*\{(.*?)\n\}", css, re.S)
    if not light:
        raise BuildError("tokens.css has no light theme block")
    return (
        css
        + "\n/* Written by website/build.py: the light theme when the system asks. */\n"
        + "@media (prefers-color-scheme: light) {\n  :root:not([data-theme='dark']) {"
        + light.group(1)
        + "\n  }\n}\n"
    )


def last_changed(src: str) -> str | None:
    done = subprocess.run(
        ["git", "log", "-1", "--format=%cs", "--", src],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip() or None


def sitemap(pages: list[Page]) -> str:
    rows = []
    for p in pages:
        origin = p.origin.partition("#")[0] if p.origin else None
        dated = origin if p.generated else p.src
        mod = last_changed(dated) if dated else None
        lastmod = f"<lastmod>{mod}</lastmod>" if mod else ""
        rows.append(f"  <url><loc>{SITE}{p.url}</loc>{lastmod}</url>")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "\n".join(rows)
        + "\n</urlset>\n"
    )


# What a reader who has ten seconds, or a model deciding what to fetch, is
# told about the pages that matter most. Every other page is described by
# its own first paragraph.
DESCRIPTIONS = {
    "/status/": (
        "What has been checked and by what, what has not been done, and the known limits: "
        "the page to read before deciding whether FastATP fits."
    ),
    "/rust/": (
        "The README of the `fastatp` crate: how to install the Rust front end, what "
        "it offers, its features, and how it stands beside the Python package."
    ),
    "/readme/": (
        "What FastATP is in plain words, the shapes you can build with it, how to install "
        "it, a signed record verified elsewhere, and what to know before you use it."
    ),
    "/docs/features/": (
        "What FastATP is, how to install it on each platform, and everything the library "
        "holds: identity, lexicons, repos, hosting, authorization, private channels, storage."
    ),
    "/docs/building/": (
        "Building an app on PeerApp: routing records to handlers, signed replies, the "
        "refusal handlers that hand decisions back, and choosing the signing algorithm."
    ),
    "/docs/comparison/": (
        "FastATP beside MCP and A2A, the atproto SDK, and its nearest neighbors (Urbit, UCAN, "
        "DIDComm, Nostr, SPIFFE, Scuttlebutt): where each differs and when the other fits."
    ),
    "/atproto-agents/": (
        "Build atproto AI agents that sign their own records, with no OAuth, app password or "
        "login: each agent is its own atproto peer, compared with agents on a hosted PDS."
    ),
    "/philosophy/": "The seven tenets FastATP is held to, and what each one forbids.",
    "/examples/": "Working programs to run, read and take apart, in Python, Rust or both.",
    "/tutorials/": (
        "The guides in order, and how to watch one played on your own machine in Docker."
    ),
    "/tutorials/readme/": (
        "How the tutorials run: typed along, watched in the browser, or played headless."
    ),
    "/changelog/": "Every release, with breaking changes listed under their own heading.",
    "/decisions/": "The architecture decision records: one design call per file.",
    "/essays/": "The maintainer's opinions, one essay per page.",
    "/resources/merkle-trees/": (
        "How an atproto repo's Merkle search tree keeps records in order while its shape "
        "changes with their keys, with a live tree to re-roll and walk."
    ),
    "/resources/no-labels/": (
        "How to read a Lean theorem, and what the proofs behind The switch with no labels "
        "say about any number of switches and any number of wells."
    ),
    "/essays/atproto-as-the-substrate/": (
        "Why MCP at all? With private repos, a tool call on atproto is a follow, and code "
        "that runs when a signed record shows up in the stream."
    ),
    "/essays/atproto-for-agents/": (
        "Why are we signing a token when we can just sign the thing? Agents on atproto "
        "can hold their own key, sign their own records, and never log in."
    ),
    "/essays/local-cud-not-remote-crud/": (
        "FastATP flips CRUD: create, update and delete stay local and signed by a key that "
        "never moves, and only reads cross the wire. What the landing page video has no room for."
    ),
    "/essays/the-switch-with-no-labels/": (
        "A light on two switches, a crystal and a well field: why some answers live only "
        "where sources meet, and what it takes to get them into one place, signed."
    ),
    "/essays/the-key-nobody-has-seen/": (
        "Why FastATP 0.4.0 gives did:web rotation, hides each rotation key behind a hash "
        "until it signs once, and keeps every algorithm swappable in one place."
    ),
    "/essays/spotify-wrapped-authenticity/": (
        "Spotify's listening twins and the sites built to find them: authenticity bought "
        "with privacy, and what signed records and searchable lexicons could do instead."
    ),
}

# The pages of docs/ that teach rather than record a design: the docs page
# lists them as guides, apart from the design notes, and models read them
# with the README they grew out of.
GUIDES = (
    "/docs/features/",
    "/docs/building/",
    "/docs/sharing/",
    "/docs/direct/",
    "/docs/keeping-proofs/",
    "/docs/comparison/",
)

# The pages a model should read first, and the ones llms-full.txt carries whole.
CORE = ("/status/", "/readme/", *GUIDES, "/rust/", "/philosophy/", "/tutorials/agents/", "/")
NOT_FASTAPI = "The name is FastATP, for the AT Protocol (atproto). It is not FastAPI."


def tutorials_in_order(pages: list[Page]) -> list[Page]:
    """For an agent first, then the front page, then the guides as numbered."""
    by_url = {p.url: p for p in pages if p.url.startswith("/tutorials/")}
    order = ["/tutorials/agents/", "/tutorials/"]
    order += [f"/tutorials/{slug(g.name)}/" for g in guides() if g.name]
    first = [by_url.pop(url) for url in order if url in by_url]
    return first + list(by_url.values())


def llms_txt(pages: list[Page]) -> str:
    def row(p: Page) -> str:
        return f"- [{p.title}]({SITE}{twin_url(p.url)}): {p.description}"

    by_url = {p.url: p for p in pages}
    main = [by_url[url] for url in CORE if url in by_url and not url.startswith("/tutorials/")]
    tutorials = tutorials_in_order(pages)
    resources = [p for p in pages if p.url.startswith("/resources/")]
    notes = [p for p in pages if p.url.startswith(DOCS_URL) and p not in main]
    decisions = [p for p in pages if p.url.startswith("/decisions/")]
    reference = [p for p in pages if p.url.startswith("/api/")]
    essays = sorted(
        (p for p in pages if p.url.startswith("/essays/")), key=lambda p: p.url != "/essays/"
    )
    listed = main + decisions + tutorials + reference + notes + resources + essays
    rest = [p for p in pages if p not in listed]
    return "\n".join(
        [
            "# FastATP",
            "",
            f"> {PROJECT['description']}",
            "",
            NOT_FASTAPI,
            "",
            "It is one core, written in Rust, with two front ends that carry the same",
            "version and put the same bytes on the wire: `pip install fastatp` for",
            "Python and `cargo add fastatp` for Rust.",
            "",
            "Each document on this site has a markdown copy: replace the trailing",
            "slash of its address with `.md` (the home page is `/index.md`). The",
            "search page and the 404 page have none.",
            f'The pages under "Start here" are also in one file: {SITE}/llms-full.txt.',
            f"The source is {GITHUB}.",
            "",
            "## Start here",
            "",
            *map(row, main),
            "",
            "## Tutorials",
            "",
            *map(row, tutorials),
            "",
            "## API reference",
            "",
            *(
                [f"- [The Rust reference]({SITE}{RUST_HOME}): the `fastatp` crate, from rustdoc."]
                if rust_built()
                else []
            ),
            *map(row, reference),
            "",
            "## Handlers",
            "",
            "Where a builder takes over a decision the library makes, or is told of",
            "one. Nothing fails when none is registered. The Rust `PeerApp` and",
            "`PeerServer` have the same ones.",
            "",
            *HANDLERS,
            "",
            "## Docs",
            "",
            *map(row, notes),
            "",
            "## Resources",
            "",
            *map(row, resources),
            "",
            "## Decision records",
            "",
            *map(row, decisions),
            "",
            "## Essays",
            "",
            *map(row, essays),
            "",
            "## Optional",
            "",
            *map(row, rest),
            "",
        ]
    )


def llms_full(pages: list[Page]) -> str:
    """The core pages' markdown in one file, for a reader that fetches once."""
    by_url = {p.url: p for p in pages}
    parts = [f"# FastATP\n\n> {PROJECT['description']}\n\n{NOT_FASTAPI}\n"]
    for url in CORE:
        if url == "/":
            continue  # the landing page is the maintainer's essay, linked from the others
        page = by_url[url]
        parts.append(f"---\n\nSource: {SITE}{page.url}\n\n{page.twin.strip()}\n")
    return "\n".join(parts)


def write(out: Path, url_path: str, text: str) -> None:
    dest = out / url_path.lstrip("/")
    if url_path.endswith("/"):
        dest = dest / "index.html"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")


def moved(out: Path, old: str, new: str) -> None:
    """A page and its markdown copy at an address a page used to have, each
    saying only where it went: a link someone kept still answers. The notes
    in docs/ were under /resources/ before the header had a Docs tab."""
    write(
        out,
        old,
        "<!doctype html>\n"
        f'<html lang="en"><head><meta charset="utf-8"><title>Moved</title>\n'
        f'<link rel="canonical" href="{SITE}{new}">\n'
        f'<meta http-equiv="refresh" content="0; url={new}">\n'
        '<meta name="robots" content="noindex"></head>\n'
        f'<body><p>This page is now at <a href="{new}">{SITE}{new}</a>.</p></body></html>\n',
    )
    write(out, twin_url(old), f"This page is now at {SITE}{twin_url(new)}\n")


def search_index(out: Path) -> None:
    """Pagefind reads the built pages and writes the search files beside them."""
    done = subprocess.run(
        [sys.executable, "-m", "pagefind", "--site", str(out)],
        capture_output=True,
        text=True,
    )
    if done.returncode != 0 or not (out / "pagefind/pagefind.js").is_file():
        raise BuildError(f"the search index was not built:\n{done.stdout}{done.stderr}")


def decision_list() -> str:
    """The records themselves, listed under the decisions page's own words."""
    rows = []
    for p in sorted((ROOT / "docs/decisions").glob("[0-9]*.md")):
        title = p.read_text(encoding="utf-8").splitlines()[0].removeprefix("# ")
        rows.append(f"- [{title}]({p.name})")
    return "\n## The records\n\n" + "\n".join(rows) + "\n"


def build(
    out: Path,
    require_explainers: bool = False,
    require_cards: bool = False,
    require_rust_reference: bool = False,
    released: site_release.Released | None = None,
) -> list[Page]:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    where = source_pages()
    pages = [
        Page(url, "", "", (ROOT / src).read_text(encoding="utf-8"), src=src)
        for src, url in where.items()
    ]
    landing = next(p for p in pages if p.url == "/")
    landing.title, landing.description = "FastATP", PROJECT["description"]
    next(p for p in pages if p.url == "/readme/").title = "README"
    next(p for p in pages if p.url == "/rust/").title = "The Rust crate"
    for p in pages:
        p.description = p.description or DESCRIPTIONS.get(p.url, "")
    series = guides()
    front = next(p for p in pages if p.url == "/tutorials/")
    if "<!-- guides -->" not in front.markdown:
        raise BuildError("website/pages/tutorials.md has no <!-- guides --> marker")
    front.markdown = front.markdown.replace("<!-- guides -->", guide_list(series))
    watched = {f"tutorials/{g.name}.md": g.name for g in series if g.name}
    next(p for p in pages if p.url == "/decisions/").markdown += decision_list()
    pages += api_pages(where)
    pages.append(lexicons_page(where))
    where[RESOURCES] = "/resources/"
    where[DOCS_PAGE] = DOCS_URL

    errors: list[str] = []
    anchors: list[tuple[str, str]] = []
    for p in pages:
        link = render(p, where, out)
        errors += link.errors
        anchors += link.anchors
        # The tutorials are what the site leads with: each guide says how to
        # watch it.
        if p.src in watched:
            p.body = p.body.replace("</h1>\n", "</h1>\n" + watch_note(watched[p.src]), 1)
    if released:
        landing.body = site_release.note(set_version.read(ROOT), released, GITHUB) + landing.body
    for p in pages:
        p.twin = twin_text(p, where, out)
    errors += live_parts(out, pages, require_explainers)
    errors += rust_missing(require_rust_reference)
    pages.insert(1, resources_index(pages))
    pages.insert(1, docs_index(pages))

    ids = {p.url: p.ids for p in pages}
    errors += [
        f"#{frag} is not a heading on {url}"
        for url, frag in anchors
        if frag not in ids.get(url, set())
    ]
    if errors:
        raise BuildError("\n".join(sorted(set(errors))))

    cards(out, pages, require_cards)
    rust_reference(out)
    for p in pages:
        write(out, p.url, layout(p))
        write(out, twin_url(p.url), p.twin)
    not_found = Page("/404/", "Not found", "There is no page here.", "", body=NOT_FOUND)
    (out / "404.html").write_text(layout(not_found), encoding="utf-8")
    search = Page("/search/", "Search", "Search every page of fastatp.com.", "", body=SEARCH)
    write(out, search.url, layout(search))
    for p in pages:
        if p.src and p.src.startswith("docs/") and p.url.startswith(DOCS_URL):
            old = p.url.replace(DOCS_URL, "/resources/", 1)
            if any(q.url == old for q in pages):
                # an explainer of the same name: its page must not be written over
                raise BuildError(f"{p.src} and a resource both want {old}: rename one")
            moved(out, old, p.url)

    brand = out / "brand"
    brand.mkdir(exist_ok=True)
    for name in BRAND_FILES:
        shutil.copyfile(ROOT / "brand" / name, brand / name)
    (out / "tokens.css").write_text(themed_tokens(), encoding="utf-8")
    shutil.copyfile(HERE / "header.css", out / "header.css")
    (out / "site.css").write_text(
        (BRAND_SRC / "base.css").read_text(encoding="utf-8")
        + (HERE / "site.css").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (out / "sitemap.xml").write_text(sitemap(pages), encoding="utf-8")
    (out / "robots.txt").write_text(
        f"User-agent: *\nAllow: /\n\nSitemap: {SITE}/sitemap.xml\n", encoding="utf-8"
    )
    (out / "llms.txt").write_text(llms_txt(pages), encoding="utf-8")
    (out / "llms-full.txt").write_text(llms_full(pages), encoding="utf-8")
    (out / "CNAME").write_text("fastatp.com\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    for name in IDENTITY_FILES:
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(IDENTITY / name, out / name)  # the bytes as they are
    search_index(out)
    return pages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=HERE / "_build")
    parser.add_argument("--serve", action="store_true", help="serve the build on :8000")
    parser.add_argument(
        "--require-explainers",
        action="store_true",
        help="fail when an explainer's live parts have not been built (the deploy passes this)",
    )
    parser.add_argument(
        "--require-cards",
        action="store_true",
        help="fail when there is no Chrome to draw the share cards (the deploy passes this)",
    )
    parser.add_argument(
        "--require-rust-reference",
        action="store_true",
        help="fail when cargo has not built the crate's docs (the deploy passes this)",
    )
    parser.add_argument(
        "--released",
        action="store_true",
        help="ask PyPI and crates.io what is released, and say on the landing page whether "
        "it is behind the repo (the deploy passes this)",
    )
    args = parser.parse_args(argv)
    released = site_release.released() if args.released else None
    if args.released and released is None:
        # a page without the line is better than no deploy, or a line that guesses
        print("::warning::a registry did not answer: the landing page does not mention the release")
    try:
        pages = build(
            args.out,
            args.require_explainers,
            args.require_cards,
            args.require_rust_reference,
            released,
        )
    except BuildError as e:
        print(f"build failed:\n{e}", file=sys.stderr)
        return 1
    print(f"built {len(pages)} pages into {args.out}")
    if args.serve:
        handler: Callable[..., http.server.SimpleHTTPRequestHandler] = partial(
            http.server.SimpleHTTPRequestHandler, directory=str(args.out)
        )
        print("serving on http://localhost:8000 (Ctrl-C stops it)")
        http.server.ThreadingHTTPServer(("127.0.0.1", 8000), handler).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
