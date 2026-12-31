"""fastatp.com builds from the repo's own markdown, and a link that leads nowhere stops it."""

import html
import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

from fastatp.did.continuity import ContinuityChain

BUILD = Path(__file__).resolve().parent.parent / "website" / "build.py"

# The source archive leaves website/ out, so from an sdist there is nothing to build.
pytestmark = pytest.mark.skipif(not BUILD.exists(), reason="website/ is the repo's, not an sdist's")


def _site() -> ModuleType:
    if "website_build" in sys.modules:
        return sys.modules["website_build"]
    spec = importlib.util.spec_from_file_location("website_build", BUILD)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["website_build"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, list]:
    """One build for the module: it raises on any link or anchor that leads nowhere."""
    out = tmp_path_factory.mktemp("site")
    site = _site()
    return out, site.build(out, released=site.site_release.Released(crates="0.0.1", pypi="0.0.2"))


def test_every_page_is_written_with_its_markdown_twin(built: tuple[Path, list]) -> None:
    out, pages = built
    site = _site()
    assert {
        "/",
        "/readme/",
        "/philosophy/",
        "/tutorials/",
        "/api/",
        "/docs/",
        "/resources/",
        "/decisions/",
    } <= {p.url for p in pages}
    for page in pages:
        assert (out / page.url.lstrip("/") / "index.html").is_file(), page.url
        assert (out / site.twin_url(page.url).lstrip("/")).is_file(), page.url


def test_every_page_has_its_own_title_and_a_description(built: tuple[Path, list]) -> None:
    _, pages = built
    site = _site()
    titles = [site.page_title(p) for p in pages]
    assert len(titles) == len(set(titles))
    assert all(p.description for p in pages), [p.url for p in pages if not p.description]
    # words on either side of a line break in the source stay two words
    hosted = next(p for p in pages if p.url == "/docs/hosted-peers/")
    assert "will not run their own" in hosted.description


def test_what_crawlers_and_agents_read_is_there(built: tuple[Path, list]) -> None:
    out, pages = built
    for name in ("sitemap.xml", "robots.txt", "llms.txt", "404.html", "CNAME"):
        assert (out / name).is_file(), name
    sitemap = (out / "sitemap.xml").read_text(encoding="utf-8")
    llms = (out / "llms.txt").read_text(encoding="utf-8")
    site = _site()
    for page in pages:
        assert f"<loc>{site.SITE}{page.url}</loc>" in sitemap
        assert f"{site.SITE}{site.twin_url(page.url)}" in llms


def test_the_site_serves_its_identity_byte_for_byte(built: tuple[Path, list]) -> None:
    out, _ = built
    site = _site()
    for name in site.IDENTITY_FILES:
        assert (out / name).read_bytes() == (site.IDENTITY / name).read_bytes(), name
    held = {
        p.relative_to(site.IDENTITY).as_posix() for p in site.IDENTITY.rglob("*") if p.is_file()
    }
    assert held == set(site.IDENTITY_FILES)

    # the domain and its twin name each other, and the chain ends at the twin
    domain, twin = (
        json.loads((out / n).read_bytes()) for n in site.IDENTITY_FILES if n.endswith("/did.json")
    )
    served = json.loads((out / site.IDENTITY_FILES[3]).read_bytes())
    ContinuityChain.from_json(served).verify()
    assert served["chain"][-1]["document"] == twin
    assert (out / ".well-known/atproto-did").read_text(encoding="utf-8") == domain["id"]
    assert domain["id"] in twin["alsoKnownAs"] and twin["id"] in domain["alsoKnownAs"]


def test_the_deploy_keeps_the_identity() -> None:
    """The Pages upload leaves out hidden folders, .well-known included, unless told."""
    workflow = (BUILD.parent.parent / ".github/workflows/site.yml").read_text(encoding="utf-8")
    assert "include-hidden-files: true" in workflow


def test_every_guide_in_the_series_has_a_page(built: tuple[Path, list]) -> None:
    """A guide added to tutorials/README.md's table is on the site with no site change."""
    out, _ = built
    site = _site()
    front = (out / "tutorials/index.html").read_text(encoding="utf-8")
    written = [g for g in site.guides() if g.name]
    assert written
    for guide in written:
        url = f"/tutorials/{site.slug(guide.name)}/"
        assert (out / url.lstrip("/") / "index.html").is_file(), guide.name
        assert f'href="{url}"' in front, guide.name


def test_no_page_needs_javascript_and_no_cue_reaches_one(built: tuple[Path, list]) -> None:
    """A page reads without scripts: only an explainer's live parts load one, beside the text."""
    out, _ = built
    # the search box, and rustdoc's own pages, which are a crate's docs as
    # every crate has them and not pages of this site
    tools = (out / "search", out / "pagefind", out / "api" / "rust")
    for page in out.rglob("*.html"):
        if any(tool in page.parents for tool in tools):
            continue
        text = page.read_text(encoding="utf-8")
        scripts = re.findall(r"<script\b[^>]*>", text, re.IGNORECASE)
        live = 'src="/live/islands.js"'
        assert all("application/ld+json" in s or live in s for s in scripts), page
        assert (live in text) <= ("data-live=" in text), page  # the script only where a part goes
        assert "<!-- @demo" not in text and "<!-- @live" not in text, page


def test_a_link_that_leads_nowhere_is_an_error(tmp_path: Path) -> None:
    site = _site()
    link = site.Linker("README.md", site.source_pages(), tmp_path)
    assert link("PHILOSOPHY.md") == "/philosophy/"
    assert link("fastatp/__init__.py").startswith(site.GITHUB)
    assert not link.errors
    link("docs/NO_SUCH_PAGE.md")
    assert link.errors == ["README.md: docs/NO_SUCH_PAGE.md leads nowhere"]


def test_every_public_name_has_a_reference_page(built: tuple[Path, list]) -> None:
    """The API reference is `fastatp.__all__` and the names a handler's docs
    refer to, no more and no less."""
    import fastatp

    out, pages = built
    site = _site()
    also = {dotted.rpartition(".")[2] for dotted in site.site_api.ALSO}
    reference = {p.title: p for p in pages if p.url.startswith("/api/") and p.url != "/api/"}
    assert set(reference) == set(fastatp.__all__) | also
    index = (out / "api/index.html").read_text(encoding="utf-8")
    for name, page in reference.items():
        assert f'href="{page.url}"' in index, name
        assert page.origin and (site.ROOT / page.origin.partition("#")[0]).is_file(), name


def test_the_record_types_fastatp_ships_have_a_page(built: tuple[Path, list]) -> None:
    """Every `com.fastatp.*` type the package defines is on it, as the code exports it."""
    out, _ = built
    site = _site()
    types = site.site_lexicons.shipped()
    # counted in the source too, so a type the page's own search misses is caught
    source = "".join(p.read_text(encoding="utf-8") for p in (site.ROOT / "fastatp").rglob("*.py"))
    named = re.findall(r'^    nsid = f"\{AUTH_NAMESPACE\}\.(\w+)"$', source, re.M)
    assert set(types) == {f"com.fastatp.auth.{name}" for name in named}
    assert len(re.findall(r'^    nsid = f?"', source, re.M)) == len(types)

    copy = (out / "docs/lexicons.md").read_text(encoding="utf-8")
    shown = [json.loads(block) for block in re.findall(r"```json\n(.*?)```", copy, re.S)]
    assert {doc["id"]: doc for doc in shown} == {
        nsid: cls.to_lexicon_json() for nsid, cls in types.items()
    }
    for page in ("docs/index.html", "api/index.html"):
        assert 'href="/docs/lexicons/"' in (out / page).read_text(encoding="utf-8"), page
    assert f"{site.SITE}/docs/lexicons/" in (out / "sitemap.xml").read_text(encoding="utf-8")
    assert f"{site.SITE}/docs/lexicons.md" in (out / "llms.txt").read_text(encoding="utf-8")


def test_a_type_read_from_a_schema_is_not_one_fastatp_ships(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fastatp import lexicon
    from fastatp.lex.schema import from_lexicon_json

    # the type made here is for this test only
    monkeypatch.setattr(lexicon, "_REGISTRY", dict(lexicon._REGISTRY))
    shipped = _site().site_lexicons.shipped
    before = shipped()
    record = {"type": "object", "properties": {"text": {"type": "string"}}}
    main = {"type": "record", "key": "tid", "record": record}
    made = from_lexicon_json({"lexicon": 1, "id": "com.example.site.read", "defs": {"main": main}})
    assert made is not None and shipped() == before


@pytest.mark.parametrize("change", ["type", "field", "blank"])
def test_a_record_type_nobody_described_stops_the_build(
    change: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    lexicons = _site().site_lexicons
    words = dict(lexicons.WORDS)
    about, fields = words.pop("com.fastatp.auth.delegation")
    if change == "field":
        fields = {k: v for k, v in fields.items() if k != "servedAt"}
        words["com.fastatp.auth.delegation"] = (about, fields)
    elif change == "blank":
        words["com.fastatp.auth.delegation"] = (about, {**fields, "servedAt": ""})
    monkeypatch.setattr(lexicons, "WORDS", words)
    with pytest.raises(ValueError, match="delegation" if change == "type" else "servedAt"):
        lexicons.markdown(_site().ROOT)


def test_a_docstring_is_text_and_links_to_the_names_it_mentions(built: tuple[Path, list]) -> None:
    out, _ = built
    peer = (out / "api/peer/index.html").read_text(encoding="utf-8")
    assert '<a href="/api/peerserver/"><code>PeerServer</code></a>' in peer
    assert 'id="verify"' in peer
    assert "`did` + `signing_key`" in (out / "api/peer.md").read_text(encoding="utf-8")


def test_every_page_carries_the_site_header(built: tuple[Path, list]) -> None:
    """Explainers included: they are markdown pages like any other."""
    out, _ = built
    assert (out / "header.css").is_file()
    for page in out.rglob("index.html"):
        text = page.read_text(encoding="utf-8")
        if 'http-equiv="refresh"' in text:
            continue  # an address a page used to have: it only says where the page went
        assert '<header class="top">' in text and 'href="/header.css"' in text, page


def test_the_header_keeps_the_docs_under_one_tab(built: tuple[Path, list]) -> None:
    """Five tabs and GitHub. Everything a reader looks something up in is
    under Docs: in its menu, and on the page the tab goes to. Resources is
    the explainers and nothing else."""
    out, _ = built
    site = _site()
    home = (out / "index.html").read_text(encoding="utf-8")
    nav = home[home.index("<nav>") : home.index("</nav>")]
    tabs = re.findall(r'<a href="([^"]+)"[^>]*>([^<]+)</a>', nav)
    under = nav[nav.index('<span class="under">') : nav.index("</span></span>")]
    menu = re.findall(r'<a href="([^"]+)">([^<]+)</a>', under)
    assert menu == [(to, name) for name, to in site.DOCS]
    top = [tab for tab in tabs if tab not in menu]
    names = [name for _, name in top]
    assert names == ["Tutorials", "Docs", "Resources", "Essays", "Search", "GitHub"]
    assert "aria-current" not in nav

    # a page under Docs marks the tab, and itself in the menu
    for _, to in site.DOCS:
        text = (out / to.strip("/") / "index.html").read_text(encoding="utf-8")
        assert '<a href="/docs/" aria-current=page>Docs</a>' in text, to
        assert f'<a href="{to}" aria-current=page>' in text, to
    for to in (*site.DOCS_MORE, "/docs/hosted-peers/"):
        text = (out / to.strip("/") / "index.html").read_text(encoding="utf-8")
        assert '<a href="/docs/" aria-current=page>Docs</a>' in text, to
    deep = (out / "decisions/0005-rust-core-two-front-ends/index.html").read_text(encoding="utf-8")
    assert '<a href="/docs/" aria-current=page>Docs</a>' in deep
    assert '<a href="/tutorials/" aria-current=page>' not in deep

    # the page the tab goes to lists every doc: the menu's pages, each
    # note in docs/, and the pages for contributors
    docs = (out / "docs/index.html").read_text(encoding="utf-8")
    listed = [to for _, to in site.DOCS] + list(site.DOCS_MORE)
    for to in listed:
        assert f'href="{to}"' in docs[docs.index("<article") :], to
    root = Path(__file__).resolve().parent.parent
    resources = (out / "resources/index.html").read_text(encoding="utf-8")
    for note in (root / "docs").glob("*.md"):
        name = site.slug(note.stem)
        assert f'href="/docs/{name}/"' in docs, note.name
        # a note is a doc, not a resource, and the address it had still answers
        assert f'href="/resources/{name}/"' not in resources, note.name
        old = (out / "resources" / name / "index.html").read_text(encoding="utf-8")
        assert f'content="0; url=/docs/{name}/"' in old, note.name
        assert f"https://fastatp.com/docs/{name}.md" in (out / f"resources/{name}.md").read_text(
            encoding="utf-8"
        )
    assert 'href="/resources/merkle-trees/"' in resources


def test_every_example_is_listed(built: tuple[Path, list]) -> None:
    """The Docs menu leads to one page of examples, and an example added to
    the folder has to be on it: a program, or a folder whose README is a page."""
    out, _ = built
    site = _site()
    assert ("Examples", "/examples/") in site.DOCS
    text = (out / "examples/index.html").read_text(encoding="utf-8")
    listed = text[text.index("<article") :]
    examples = Path(__file__).resolve().parent.parent / "examples"
    for script in examples.glob("*.py"):
        assert f'href="{site.GITHUB}/blob/main/examples/{script.name}"' in listed, script.name
    folders = [p.parent.name for p in examples.glob("*/README.md")]
    assert folders
    for name in folders:
        assert f'href="/examples/{site.slug(name)}/"' in listed, name
        assert (out / "examples" / site.slug(name) / "index.html").is_file(), name


def test_the_built_site_can_be_searched(built: tuple[Path, list]) -> None:
    """Pagefind indexed the pages, and the search page loads what it wrote."""
    out, pages = built
    entry = json.loads((out / "pagefind/pagefind-entry.json").read_text(encoding="utf-8"))
    indexed = sum(language["page_count"] for language in entry["languages"].values())
    assert indexed >= len(pages)  # every document; the 404 and the search page are left out
    search = (out / "search/index.html").read_text(encoding="utf-8")
    for needed in ("pagefind/pagefind-ui.js", "pagefind/pagefind-ui.css"):
        assert (out / needed).is_file() and f'"/{needed}"' in search
    assert "data-pagefind-body" not in search
    assert "data-pagefind-body" not in (out / "404.html").read_text(encoding="utf-8")
    assert '<a href="/search/">Search</a>' in (out / "index.html").read_text(encoding="utf-8")


def test_the_decisions_page_lists_every_record(built: tuple[Path, list]) -> None:
    out, _ = built
    site = _site()
    front = (out / "decisions/index.html").read_text(encoding="utf-8")
    records = sorted((site.ROOT / "docs/decisions").glob("[0-9]*.md"))
    assert records
    for record in records:
        assert f'href="/decisions/{site.slug(record.stem)}/"' in front, record.name


def test_a_model_is_told_what_to_read_first(built: tuple[Path, list]) -> None:
    """llms.txt leads with where the project stands, then the guides in the order they build."""
    out, _ = built
    site = _site()
    llms = (out / "llms.txt").read_text(encoding="utf-8")
    assert site.NOT_FASTAPI in llms
    order = ["## Start here", "/status.md", "/readme.md", "## Tutorials", "/tutorials/agents.md"]
    order += [f"/tutorials/{site.slug(g.name)}.md" for g in site.guides() if g.name]
    order += ["## API reference", "## Docs", "## Resources", "## Decision records"]
    places = [llms.index(mark) for mark in order]
    assert places == sorted(places), order
    full = (out / "llms-full.txt").read_text(encoding="utf-8")
    for url in ("/status/", "/readme/", "/philosophy/", "/tutorials/agents/", *site.GUIDES):
        assert f"Source: {site.SITE}{url}" in full
    # the guides the README's detail moved to are listed once, under Start here
    llms = (out / "llms.txt").read_text(encoding="utf-8")
    for url in site.GUIDES:
        assert llms.count(f"{site.SITE}{site.twin_url(url)})") == 1, url
    docs = (out / "docs/index.html").read_text(encoding="utf-8")
    assert docs.index(">Guides<") < docs.index(">Design notes<")


def test_the_status_page_links_to_what_it_cites(built: tuple[Path, list]) -> None:
    """Each claim of a check names its test; the build already failed if one had moved."""
    out, _ = built
    site = _site()
    status = (out / "status/index.html").read_text(encoding="utf-8")
    cited = {
        "tests/test_goat_oracle.py": "blob",
        "tests/vectors/PROVENANCE.md": "blob",
        "tests/cross_sdk/test_harvested.py": "blob",
        "tests/test_sensorthings_interop.py": "blob",
        "tests/test_wireguard_netns.py": "blob",
        "tests/test_cross_app.py": "blob",
    }
    for path, kind in cited.items():
        assert (site.ROOT / path).exists(), path
        assert f'href="{site.GITHUB}/{kind}/main/{path}"' in status, path
    assert 'href="/status/"' in (out / "index.html").read_text(encoding="utf-8")


def test_a_markdown_copy_links_to_where_things_are(built: tuple[Path, list]) -> None:
    """A copy is not where its source was, so a link relative to the source would lead nowhere."""
    out, pages = built
    site = _site()
    landing = (out / "index.md").read_text(encoding="utf-8")
    assert f"]({site.SITE}/readme.md)" in landing and f"]({site.SITE}/status.md)" in landing
    assert f"]({site.SITE}/api/peerserver.md)" in (out / "api/peer.md").read_text(encoding="utf-8")
    assert f"]({site.GITHUB}/blob/main/tests/test_goat_oracle.py)" in (out / "status.md").read_text(
        encoding="utf-8"
    )
    for page in pages:
        text = (out / site.twin_url(page.url).lstrip("/")).read_text(encoding="utf-8")
        assert "](../" not in text and "](./" not in text, page.url


@pytest.mark.skipif(
    not any(shutil.which(c) for c in ("google-chrome", "chromium", "chromium-browser")),
    reason="the share cards are drawn by a headless Chrome",
)
def test_a_shared_link_shows_a_card(built: tuple[Path, list]) -> None:
    """Slack and LinkedIn show a picture only when a page names a PNG by its full address."""
    out, pages = built
    for page in pages:
        text = (out / page.url.strip("/") / "index.html").read_text(encoding="utf-8")
        image = re.search(
            r'<meta property="og:image" content="https://fastatp\.com(/cards/[^"]+\.png)"', text
        )
        assert image, page.url
        png = (out / image.group(1).lstrip("/")).read_bytes()
        assert png[:8] == b"\x89PNG\r\n\x1a\n", page.url
        assert (int.from_bytes(png[16:20]), int.from_bytes(png[20:24])) == (1200, 630), page.url
        assert 'name="twitter:card" content="summary_large_image"' in text, page.url
    essay = next(p for p in pages if p.url == "/essays/spotify-wrapped-authenticity/")
    assert essay.card == "/cards/spotify-wrapped-authenticity.png"  # its own title, not the site's


def test_a_shared_link_says_what_the_landing_page_says(built: tuple[Path, list]) -> None:
    """The slogan is written twice, on the page and for the card, so the two are held together."""
    site = _site()
    text = (built[0] / "index.html").read_text(encoding="utf-8")
    assert f'<h1 class="slogan">{site.SLOGAN}</h1>' in text
    assert f'<meta property="og:title" content="FastATP: {site.SLOGAN}">' in text
    assert f'<meta property="og:description" content="{site.LEAD}">' in text
    assert f"{site.TAGLINE[1:]}</title>" in text  # a search engine still gets the plain words


def test_an_explainer_is_a_page_with_live_parts(built: tuple[Path, list]) -> None:
    """Its prose is markdown the site renders; npm builds only the parts that move."""
    out, pages = built
    explainer = next(p for p in pages if p.url == "/resources/merkle-trees/")
    assert explainer.src == "website/explainers/merkle-trees.md"
    assert explainer.live == ["hash-chain", "roll-tree", "walk-tree"]
    text = (out / "resources/merkle-trees/index.html").read_text(encoding="utf-8")
    for name in explainer.live:  # each spot reads without JavaScript until its part mounts
        assert f'data-live="{name}"><p class="said">This part is live' in text, name
    for frame in ('rel="canonical"', "<footer>", '<header class="top">', "data-pagefind-body"):
        assert frame in text, frame
    assert (out / "resources/merkle-trees.md").is_file()  # its markdown copy, for llms.txt
    assert "https://fastatp.com/resources/merkle-trees.md" in (out / "llms.txt").read_text(
        encoding="utf-8"
    )
    resources = (out / "resources/index.html").read_text(encoding="utf-8")
    assert resources.index("Explainers") < resources.index('href="/resources/merkle-trees/"')


def test_a_quoted_theorem_is_the_proof_files_own_text() -> None:
    """The proof page shows each claim as the Lean file states it, never a retyped copy."""
    root = BUILD.parent.parent
    page = (root / "website/explainers/no-labels.md").read_text(encoding="utf-8")
    proof = (root / "docs/proofs/NoLabels.lean").read_text(encoding="utf-8")
    quoted = re.findall(r"^```lean\n(.*?)^```$", page, re.S | re.M)
    assert len(quoted) > 10
    for block in quoted:
        for claim in block.strip().split("\n\n"):
            assert claim in proof, claim


def test_a_marker_naming_no_live_part_stops_the_build(tmp_path: Path) -> None:
    site = _site()
    page = site.Page("/x/", "", "", "<!-- @live no-such-part -->\n", src="website/explainers/x.md")
    site.live_markup(page)
    assert site.live_parts(tmp_path, [page], False) == [
        "website/explainers/x.md: no live part named 'no-such-part' "
        "(the parts are in website/explainers/src/islands.js)"
    ]


def test_a_live_part_is_known_however_its_key_is_written() -> None:
    site = _site()
    source = """export const parts = {
      'hash-chain': HashChain, "roll-tree" : RollTree,
      walkTree: WalkTree,
    };"""
    assert site.live_names(source) == {"hash-chain", "roll-tree", "walkTree"}
    real = site.live_names(site.LIVE_PARTS.read_text(encoding="utf-8"))
    assert real == {"hash-chain", "roll-tree", "walk-tree"}


def test_every_handler_can_be_found(built: tuple[Path, list]) -> None:
    """Nothing fails when a handler is never registered, so the reference
    lists each one, with what it is given and what it raises."""
    import fastatp
    from fastatp import hooks
    from fastatp.server.browser_gate import BrowserGate

    out, _ = built
    index = (out / "api/index.html").read_text(encoding="utf-8")
    llms = (out / "llms.txt").read_text(encoding="utf-8")
    owners = (fastatp.PeerApp, fastatp.PeerServer, BrowserGate)
    handlers = [
        (owner.__name__, name) for owner in owners for name in vars(owner) if name.startswith("on_")
    ]
    assert ("PeerApp", "on_refusal") in handlers and ("PeerServer", "on_refused_read") in handlers
    for owner, name in handlers:
        page = (out / f"api/{owner.lower()}/index.html").read_text(encoding="utf-8")
        assert f'id="{name}"' in page, (owner, name)
        assert f'href="/api/{owner.lower()}/#{name}"' in index, (owner, name)
        assert f"/api/{owner.lower()}.md#{name}" in llms, (owner, name)
    assert llms.index("## API reference") < llms.index("## Handlers") < llms.index("## Resources")

    # what a handler is given: a page each, with every field described
    for given in (hooks.Refusal, hooks.DeprecatedKey, hooks.FollowEnded, hooks.RefusedRead):
        page = (out / f"api/{given.__name__.lower()}.md").read_text(encoding="utf-8")
        assert f"from fastatp.hooks import {given.__name__}" in page
        for field in given.__dataclass_fields__:
            line = next(line for line in page.splitlines() if line.startswith(f"- `{field}:"))
            assert line.split("`: ", 1)[1].strip(), (given.__name__, field)
    # every kind of refusal and every answer is on the page that registers for them
    peerapp = (out / "api/peerapp.md").read_text(encoding="utf-8")
    for word in (*hooks.REFUSALS, *hooks.ANSWERS, *hooks.FOLLOW_ENDINGS):
        assert f'"{word}"' in peerapp, word
    # and a handler's docs link to what it is given, not to the module it is in
    for given in ("Refusal", "DeprecatedKey", "FollowEnded"):
        assert (
            f"[`fastatp.hooks.{given}`](https://fastatp.com/api/{given.lower()}.md)" in peerapp
        ), given
    server = (out / "api/peerserver.md").read_text(encoding="utf-8")
    assert "[`fastatp.hooks.RefusedRead`](https://fastatp.com/api/refusedread.md)" in server
    peerserver = (out / "api/peerserver.md").read_text(encoding="utf-8")
    for word in hooks.READ_REFUSALS:
        assert f'"{word}"' in peerserver, word


def test_the_rust_reference_is_carried_when_cargo_has_built_it(tmp_path: Path) -> None:
    """rustdoc's output goes to /api/rust/ and the Python reference points
    at it; without it the site is still built, unless told to need it. Each
    of its pages gets the site's header, so the way out of the Rust
    reference is the one every page has, and is otherwise rustdoc's."""
    site = _site()
    made = tmp_path / "doc"
    (made / "fastatp").mkdir(parents=True)
    page = (
        "<html><head><title>fastatp - Rust</title></head>"
        '<body class="rustdoc mod crate"><main>the crate</main></body></html>'
    )
    moved = '<html><head><meta http-equiv="refresh" content="0;URL=index.html"></head></html>'
    (made / "fastatp" / "index.html").write_text(page, encoding="utf-8")
    (made / "fastatp" / "app").mkdir()
    (made / "fastatp" / "app" / "struct.PeerApp.html").write_text(
        page.replace("mod crate", "struct").replace("the crate", "a struct"), encoding="utf-8"
    )
    (made / "fastatp" / "old.html").write_text(moved, encoding="utf-8")
    real = site.RUST_DOC
    try:
        site.RUST_DOC = made
        out = tmp_path / "with"
        site.build(out, require_rust_reference=True)
        carried = (out / "api/rust/fastatp/index.html").read_text(encoding="utf-8")
        assert "<title>fastatp - Rust</title>" in carried and "<main>the crate</main>" in carried
        top = carried.index('<header class="top">')
        assert carried.index('<body class="rustdoc mod crate">') < top < carried.index("<main>")
        assert '<a href="/api/" aria-current=page>' in carried  # the header's own tab
        assert '<a href="/api/">Python</a> · <strong>Rust</strong>' in carried
        for sheet in ("/tokens.css", "/header.css", "/rustdoc.css"):
            assert f'href="{sheet}"' in carried.split("</head>")[0], sheet
            assert (out / sheet.strip("/")).is_file(), sheet
        # a page that is not an index, deeper in, gets the same
        deeper = (out / "api/rust/fastatp/app/struct.PeerApp.html").read_text(encoding="utf-8")
        assert '<body class="rustdoc struct"><div class="site-top"><header class="top">' in deeper
        assert all(f'href="{sheet}"' in deeper for sheet in ("/header.css", "/rustdoc.css"))
        # a page that only redirects has no body to head
        assert (out / "api/rust/fastatp/old.html").read_text(encoding="utf-8") == moved
        assert f'href="{site.SITE}{site.RUST_HOME}"' in (out / "api/index.html").read_text(
            encoding="utf-8"
        )
        assert f"{site.SITE}{site.RUST_HOME}" in (out / "llms.txt").read_text(encoding="utf-8")

        site.RUST_DOC = tmp_path / "nothing"
        out = tmp_path / "without"
        site.build(out)
        assert not (out / "api/rust").exists()
        assert site.RUST_HOME not in (out / "api/index.html").read_text(encoding="utf-8")
        with pytest.raises(site.BuildError, match="the Rust reference is not built"):
            site.build(tmp_path / "needed", require_rust_reference=True)
    finally:
        site.RUST_DOC = real


def test_the_essay_video_is_the_picture_its_script_draws(built: tuple[Path, list]) -> None:
    out, _ = built
    sys.path.insert(0, str(BUILD.parent / "video"))
    import crud_flipped

    assert crud_flipped.main(["--check"]) == 0, "website/video/crud-flipped.svg is out of date"
    essay = (out / "essays" / "local-cud-not-remote-crud" / "index.html").read_text(
        encoding="utf-8"
    )
    for name in ("crud-flipped.mp4", "crud-flipped.png"):
        assert f"/website/video/{name}" in essay
        assert (out / "website" / "video" / name).stat().st_size > 0
    (video,) = re.findall(r"<video.*?</video>", essay, re.S)
    assert " autoplay" not in video
    assert 'media="(prefers-reduced-motion: no-preference)"' in video


def test_the_readme_opens_on_the_banner_in_words_a_newcomer_has() -> None:
    """Before its first section the README says what FastATP is, with none of
    the protocol's words, and it stays a front door: the detail is in docs/."""
    readme = (BUILD.parent.parent / "README.md").read_text(encoding="utf-8")
    assert "/fastatp/main/brand/banner.png" in readme.split("<h1", 1)[0]
    assert (BUILD.parent.parent / "brand" / "banner.png").is_file()
    opening = re.sub(r"<[^>]+>|\(https?:[^)]*\)", "", readme.split("\n## ", 1)[0])
    for word in ("PDS", "DID", "MCP", "symmetric"):
        assert not re.search(rf"\b{word}\b", opening), word
    # it links the film to where it plays
    landing = (BUILD.parent / "pages" / "index.md").read_text(encoding="utf-8")
    assert "fastatp.com/#fastatp-in-90-seconds" in readme
    assert "\n## FastATP in 90 seconds\n" in landing
    # three pages and outside links use its anchor
    assert "\n### When MCP or A2A is the better choice\n" in readme
    prose = re.sub(r"```.*?```|<[^>]+>|\(https?:[^)]*\)", "", readme, flags=re.S)
    assert len(prose.split()) < 1200


def test_the_landing_page_opens_on_its_film(
    built: tuple[Path, list],
) -> None:
    """The film plays muted, small enough to load on a phone, with a still
    for a reader who asked for less motion."""
    out, _ = built
    home = (out / "index.html").read_text(encoding="utf-8")
    (film,) = re.findall(r"<video.*?</video>", home, re.S)
    assert "what-is-fastatp.mp4" in film
    assert " autoplay" in film and " muted" in film
    sources = re.findall(r"<source[^>]*>", film)  # none is fetched when motion is reduced
    assert sources
    assert all('media="(prefers-reduced-motion: no-preference)"' in s for s in sources)
    assert re.search(
        r'<img class="still" src="[^"]*what-is-fastatp\.png"[^>]* alt="[^"]{40,}"', home
    )
    size = (out / "website" / "video" / "what-is-fastatp.mp4").stat().st_size
    assert 0 < size < 5_000_000


def test_the_landing_page_says_whether_the_release_is_behind(built: tuple[Path, list]) -> None:
    site = _site()
    release = site.site_release

    def says(repo: str, crates: str, pypi: str) -> str:
        line = release.note(repo, release.Released(crates, pypi), site.GITHUB)
        assert re.findall(r"<b>v(.*?)</b>", line) == [crates, pypi, repo]
        return re.search(r"release (.*?) the repo", line)[1]

    assert says("0.6.0", "0.6.0", "0.6.0") == "is up to date with"
    assert says("0.6.0-dev.0", "0.5.2", "0.5.2") == "is behind"
    # the release commit, before its rc or its release is out
    assert says("0.6.0", "0.5.2", "0.5.2") == "is behind"
    # and while only one registry has it
    assert says("0.6.0", "0.5.2", "0.6.0") == "is behind"

    # it is the first thing on the landing page, and on no other
    out, _ = built
    main = (out / "index.html").read_text(encoding="utf-8").partition("<article")[2]
    line, _, rest = main.partition("</aside>")
    assert "is behind the repo" in line and rest.lstrip().startswith("<h1")
    repo = site.set_version.read(site.ROOT)
    assert re.findall(r"<b>v(.*?)</b>", line) == ["0.0.1", "0.0.2", repo]
    assert 'class="release"' not in (out / "readme" / "index.html").read_text(encoding="utf-8")


def test_a_registry_that_does_not_answer_leaves_the_line_out() -> None:
    release = _site().site_release
    answers = {
        release.CRATES: {"crate": {"max_stable_version": "0.6.0"}},
        release.PYPI: {"info": {"version": "0.6.0"}},
    }
    assert release.released(answers.__getitem__) == release.Released("0.6.0", "0.6.0")

    asked = []

    def down(url: str) -> dict:
        asked.append(url)
        raise TimeoutError(url)

    assert release.released(down, wait=0) is None
    assert len(asked) == release.TRIES
    assert release.released(lambda url: {}, wait=0) is None
    for nothing in (None, ""):
        answers[release.CRATES] = {"crate": {"max_stable_version": nothing}}
        assert release.released(answers.__getitem__, wait=0) is None


def test_the_deploy_asks_what_is_released_and_a_release_runs_it() -> None:
    workflows = BUILD.parent.parent / ".github" / "workflows"
    assert "--released" in (workflows / "site.yml").read_text(encoding="utf-8")
    assert "gh workflow run site.yml" in (workflows / "release.yml").read_text(encoding="utf-8")


NOTED = """# Notes

A first claim.[^first] Then `code [^not-a-note]` stays code.

A second paragraph names the first note again[^first] and a second.[^second]

```text
[^fenced]: a fenced line is code, not a note
```

[^first]: The first note, with a link to [the philosophy](../../PHILOSOPHY.md).

[^second]: The second note.

    It runs to a second paragraph.
"""


def test_footnotes_become_numbered_sidenotes_beside_their_paragraph(tmp_path: Path) -> None:
    site = _site()
    page = site.Page("/essays/notes/", "", "", NOTED, src="website/essays/notes.md")
    link = site.render(page, site.source_pages(), tmp_path)
    assert not link.errors
    body = page.body
    assert page.notes == 2
    # each reference is numbered, the first of each with an id to come back to
    assert body.count('class="sn-ref"') == 3
    assert body.count('id="sn-ref-1"') == 1 and body.count('id="sn-ref-2"') == 1
    assert '<a href="#sn-1" aria-describedby="sn-1">1</a>' in body
    # the paragraph that first refers to a note is wrapped with it, the note
    # first, so a float starts level with the paragraph; once per note
    wraps = [m.start() for m in re.finditer('<div class="sn-para">', body)]
    note1 = body.index('<aside class="sidenote" id="sn-1"')
    first_para = body.index("A first claim.")
    note2 = body.index('<aside class="sidenote" id="sn-2"')
    second_para = body.index("A second paragraph")
    assert len(wraps) == 2
    assert wraps[0] < note1 < first_para < wraps[1] < note2 < second_para
    assert body[first_para : wraps[1]].count("</p>\n</div>") == 1
    assert body.count('<aside class="sidenote"') == 2
    # the link back resolves, and a link in a note is rewritten like any other
    assert 'href="#sn-ref-1"' in body and 'href="#sn-ref-2"' in body
    assert {"sn-1", "sn-2", "sn-ref-1", "sn-ref-2"} <= page.ids
    assert 'href="/philosophy/"' in body
    assert "It runs to a second paragraph." in body
    # code is left alone, and no definition reaches the page as text
    assert "<code>code [^not-a-note]</code>" in body
    assert "[^fenced]: a fenced line is code" in body
    assert "[^first]" not in body and "[^second]" not in body
    # the description carries no reference, and the page widens for its notes
    assert page.description == "A first claim. Then code [^not-a-note] stays code."
    assert '<main class="page has-notes">' in site.layout(page)
    # the markdown copy keeps the footnotes as written
    assert "[^first]: The first note" in site.twin_text(page, site.source_pages(), tmp_path)


def test_a_footnote_without_its_other_half_stops_the_build(tmp_path: Path) -> None:
    site = _site()
    for source, said in (
        ("# T\n\nText.[^gone]\n", "[^gone] has no definition"),
        ("# T\n\nText.\n\n[^idle]: never used\n", "[^idle] is never referred to"),
        ("# T\n\nText.[^a]\n\n[^a]: one\n\n[^a]: two\n", "[^a] is defined twice"),
        ("# T [^a]\n\nText.\n\n[^a]: one\n", "[^a] is in a heading"),
        ("# T\n\n| a |\n| - |\n| b[^a] |\n\n[^a]: one\n", "[^a] is in a td"),
    ):
        page = site.Page("/essays/t/", "", "", source, src="website/essays/t.md")
        with pytest.raises(site.BuildError, match=re.escape(said)):
            site.render(page, site.source_pages(), tmp_path)


def test_what_only_looks_like_a_footnote_stays_text(tmp_path: Path) -> None:
    site = _site()
    source = (
        "# T\n\nA \\[^x] is written out, and so is this.[^a]\n\n"
        "```\ncode\n```not-a-close\n[^z]: still code\n```\n\n"
        "[^a]: A note with raw HTML:\n\n"
        '    <div><a href="../../PHILOSOPHY.md">the philosophy</a></div>\n'
    )
    page = site.Page("/essays/t/", "", "", source, src="website/essays/t.md")
    link = site.render(page, site.source_pages(), tmp_path)
    assert not link.errors
    assert page.notes == 1
    # an escaped reference is literal text, on the page and in the description
    assert "A &#91;^x] is written out" in page.body
    assert page.description.startswith("A [^x] is written out")
    # a fence closes only on the marker alone, so the line inside stays code
    assert "[^z]: still code" in page.body
    # HTML in a note has its links rewritten like any other
    assert '<a href="/philosophy/">the philosophy</a>' in page.body


def test_an_essay_opens_what_it_cites_in_a_new_tab(tmp_path: Path) -> None:
    site = _site()
    source = (
        "# T\n\nSee [a post](https://example.com/post), [the philosophy](../../PHILOSOPHY.md),"
        " [the home page](https://fastatp.com/), [its top](https://fastatp.com#top),"
        " [a file](../../fastatp/peer.py) and a note.[^a]\n\n"
        '<p><a href="https://example.net/">raw</a>'
        ' <a href="https://example.net/stay" target="_self">kept</a></p>\n\n'
        "[^a]: From [a source](https://example.org/).\n"
    )
    page = site.Page("/essays/t/", "", "", source, src="website/essays/t.md")
    assert not site.render(page, site.source_pages(), tmp_path).errors
    new_tab = 'target="_blank" rel="noopener"'
    assert f'<a href="https://example.com/post" {new_tab}>' in page.body
    assert f'<a href="https://example.org/" {new_tab}>' in page.body  # in a note too
    assert f'<a href="{site.GITHUB}/blob/main/fastatp/peer.py" {new_tab}>' in page.body
    assert f'<a href="https://example.net/" {new_tab}>' in page.body  # raw HTML too
    # an anchor that names its own target keeps it
    assert '<a href="https://example.net/stay" target="_self">kept</a>' in page.body
    assert '<a href="/philosophy/">' in page.body
    assert '<a href="https://fastatp.com/">' in page.body
    assert '<a href="https://fastatp.com#top">' in page.body
    assert '<a href="#sn-1" aria-describedby="sn-1">' in page.body
    # a page that isn't an essay leaves links as they are
    doc = site.Page("/t/", "", "", source, src="website/pages/t.md")
    assert not site.render(doc, site.source_pages(), tmp_path).errors
    assert "_blank" not in doc.body


def test_the_agents_page_is_linked_from_the_front_and_the_tutorials(
    built: tuple[Path, list],
) -> None:
    out, _ = built
    for page in ("index.html", "tutorials/index.html"):
        assert 'href="/atproto-agents/"' in (out / page).read_text(encoding="utf-8"), page
    agents = (out / "atproto-agents/index.html").read_text(encoding="utf-8")
    assert "<title>Build atproto agents that sign their own records" in agents


CODE = (
    '```python\n\nif a < b and c:\n    say("<&>")  # hi\n\n```\n\n'
    "```rust\nlet v: Vec<u8> = f(&'a');\n```\n\n"
    "```rust,no_run\nfn main() {}\n```\n\n"
    "```no-such-language\nif a < b\n```\n\n"
    "```\nif a < b\n```\n"
)


def test_code_is_coloured_and_says_what_it_said(tmp_path: Path) -> None:
    site = _site()
    page = site.Page("/x/", "", "", CODE, src="website/pages/x.md")
    site.render(page, {page.src: page.url}, tmp_path)
    blocks = re.findall(r"<pre[^>]*><code[^>]*>(.*?)</code></pre>", page.body, re.S)
    said = [html.unescape(re.sub(r"</?span[^>]*>", "", block)) for block in blocks]
    # every character, blank lines at either end included
    assert said == re.findall(r"```[^\n]*\n(.*?)```", CODE, re.S)
    assert '<span class="k">if</span>' in blocks[0]
    assert '<span class="k">fn</span>' in blocks[2]
    assert ["<span" in block for block in blocks] == [True, True, True, False, False]
    # the two languages, coloured, are still a pair of tabs
    assert page.body.count('class="langs-pair"') == 1
    assert '<pre class="rust"><code class="language-rust"><span' in page.body
