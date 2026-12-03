# Website

fastatp.com, built from the repo's own markdown where it lives: no copies,
no docs folder.

```bash
uv run python website/build.py           # writes website/_build/
uv run python website/build.py --serve   # and serves it on :8000
```

- `build.py` finds the pages (`FIXED`, plus every `docs/*.md` under
  `/resources/`, every ADR, every guide and every essay in `essays/`
  under `/essays/`),
  renders them with markdown-it-py, and rewrites links: to another page,
  to that page; to code, to GitHub; a picture, copied beside the page at
  its repo path. A link or `#anchor` that leads nowhere fails the build.
- Every page made from markdown has its twin beside it (`/philosophy/`
  and `/philosophy.md`), listed in `llms.txt`: the source, with its links
  made absolute so they lead somewhere from the copy. The 404, the search
  page and an explainer have no twin; `llms.txt` lists an explainer by its
  own address.
- The look is the conductor's brand: `tokens.css` and `base.css` are read
  from `tutorials/conductor/src/brand/`, never copied into this folder.
  `header.css` is the header every page has, and `site.css` is the
  reading column. The light theme follows the reader's
  system, with no JavaScript.
- The output also carries `sitemap.xml` (dated from git), `robots.txt`,
  `CNAME`, `.nojekyll` and a `404.html`, ready for GitHub Pages.
- `tests/test_website.py` builds the site in the test suite, so a broken
  link fails a pull request. `.github/workflows/site.yml` publishes the
  build to GitHub Pages on every merge to `main`.
- A shared link shows a card: the build draws `/cards/site.png`, and one
  per essay with its title, as 1200×630 PNGs with a headless Chrome (Slack
  and LinkedIn ignore SVG), and every page names its card in `og:image`.
  With no Chrome installed the pages are built without cards;
  `--require-cards`, which the deploy passes, fails the build instead.
- `explainers/` is a Svelte page built with npm (its README says how).
  `build.py` carries its `dist/` to `/resources/merkle-trees/` when it has
  been built, puts the site's header into it, and with
  `--require-explainers` fails the build when it has not been built.
- The Decisions page lists every record in `docs/decisions/` under the
  README's own words.
- `site_api.py` writes the API reference: griffe reads each name in
  `fastatp.__all__` from the source, and the page is markdown that
  `build.py` renders like any other. A name in backticks in a docstring
  becomes a link when the site has that page.
- Search is Pagefind: after the pages are written, `build.py` runs it over
  the output and it leaves its index in `pagefind/`. Only an `<article>`
  marked `data-pagefind-body` is indexed, so the 404 and the search page
  itself are not. `/search/?q=word` opens with that search made.
- `pages/status.md` is "Where FastATP stands": each check it claims links
  to the test that makes it, so a test that moves fails the build.
  `llms.txt` lists it first, then the README and the philosophy, then the
  guides in series order; `llms-full.txt` is those core pages in one file.
  `DESCRIPTIONS` in `build.py` holds the one-line descriptions written by
  hand; every other page is described by its first paragraph.
