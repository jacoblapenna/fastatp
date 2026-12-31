# Website

fastatp.com, built from the repo's own markdown where it lives: no copies,
no docs folder.

```bash
uv run python website/build.py           # writes website/_build/
uv run python website/build.py --serve   # and serves it on :8000
```

- `build.py` finds the pages (`FIXED`, plus every `docs/*.md` under
  `/docs/`, every explainer in `explainers/*.md` under `/resources/`, every
  ADR, every guide, every `examples/*/README.md` under `/examples/` and
  every essay in `essays/` under `/essays/`),
  renders them with markdown-it-py, and rewrites links: to another page,
  to that page; to code, to GitHub; a picture, copied beside the page at
  its repo path. A link or `#anchor` that leads nowhere fails the build.
- Every page made from markdown has its twin beside it (`/philosophy/`
  and `/philosophy.md`), listed in `llms.txt`: the source, with its links
  made absolute so they lead somewhere from the copy. The 404 and the
  search page have no twin.
- The look is the conductor's brand: `tokens.css` and `base.css` are read
  from `tutorials/conductor/src/brand/`, never copied into this folder.
  `header.css` is the header every page has, and `site.css` is the
  reading column. The light theme follows the reader's
  system, with no JavaScript.
- Code is coloured when the site is built (`in_colour`, with Pygments), so
  no page needs a script for it. `site.css` gives Pygments' class names the
  brand's `code-` tokens. A language Pygments does not know stays plain.
- The header has five tabs (`NAV` in `build.py`). Docs is a tab and a
  menu: the tab goes to `/docs/`, a page the build writes that lists
  every doc, and the pages in `DOCS` open under it on hover or keyboard
  focus, in CSS alone. A new top-level doc needs its file in `FIXED`,
  which makes the page, and its entry in `DOCS`, not `NAV`, which lists
  it. A new file directly in `docs/` is a page under `/docs/` and is
  listed with no change here (a record in `docs/decisions/` is a page
  under `/decisions/`, as before). A new example's README is a page too,
  and `pages/examples.md` has to list it, as it does a single-file
  example: a test fails until it does. The notes in `docs/` were under
  `/resources/` once, so each old address is still written, saying
  where the page went.
- The output also carries `sitemap.xml` (dated from git), `robots.txt`,
  `CNAME`, `.nojekyll` and a `404.html`, ready for GitHub Pages.
- `identity/` is fastatp.com's atproto identity, `did:web:fastatp.com`: its
  DID document, its handle, and its self-certifying twin with the twin's
  chain. The build copies the files in `IDENTITY_FILES` byte for byte to the
  same paths on the site. They are public and are made elsewhere: never edit
  or reformat one by hand, and never put a key here.
  The twin's `did.json` and `chain.json` are replaced together and never
  removed: the chain only grows, and a peer that cannot fetch it refuses the
  identity.
  A pull request that changes them merges only if the identity's rotation key
  signed the change: `scripts/check_identity_change.py`, run by
  `.github/workflows/identity.yml`, is required by the ruleset "Identity files
  need their owner", which nobody can bypass while it is on.
  To rotate, write all three JSON files as they are written now (sorted keys,
  no spaces, no newline) and open a pull request. For a change the chain does
  not sign, such as a new server address, the maintainer turns that ruleset
  off for one merge, and on again.
- `tests/test_website.py` builds the site in the test suite, so a broken
  link fails a pull request. `.github/workflows/site.yml` publishes the
  build to GitHub Pages on every merge to `main`.
- A shared link shows a card: the build draws `/cards/site.png`, and one
  per essay with its title, as 1200×630 PNGs with a headless Chrome (Slack
  and LinkedIn ignore SVG), and every page names its card in `og:image`.
  With no Chrome installed the pages are built without cards;
  `--require-cards`, which the deploy passes, fails the build instead.
- The landing page's first line says whether the release is behind the repo,
  with the version on crates.io, on PyPI and on `main`. `site_release.py` writes
  it from what the two registries answer during the build, and draws the badges
  itself. Only `--released`, which the deploy passes, asks them, so a local
  build has no such line unless you add it. When a registry does not answer
  the line is left out, with a warning. `release.yml` runs the deploy again
  after it publishes.
- The landing page opens on `video/what-is-fastatp.mp4`, "FastATP in 90
  seconds". `video/what_is_fastatp.js` draws it, one frame for any second,
  and `video/what_is_fastatp.py` renders the video, its still
  (`what-is-fastatp.png`, shown first and when motion is reduced) and
  `what-is-fastatp-play.png`, the same still with a play button for the main
  README, which cannot play a video. To change the film, edit the script,
  render, and commit the script and all three: nothing checks that the video
  is what the script draws.
- The video in the essay on local CUD is drawn by `video/crud_flipped.py`,
  which writes `video/crud-flipped.svg`: one SVG that animates itself. `video/render.py` draws the same picture
  from the script again (it does not read the SVG file, so an edit made
  to that file by hand changes nothing), steps it frame by frame in a
  headless Chrome and encodes `crud-flipped.mp4` with `ffmpeg`, keeping
  one frame as `crud-flipped.png`, the still the page shows first and
  when motion is reduced. `render.py --slides` writes `video/slides/`,
  the half frames the essay on the video stops on (`SLIDES` names the
  seconds). To change the video: edit the script, write the SVG, render
  the video, render the slides, and commit all of them. A test fails
  when the SVG is not what the script draws; nothing checks the MP4 or
  the slides, so render both before you commit. The video's
  `<source>` carries `media="(prefers-reduced-motion: no-preference)"`,
  so a browser that honors it fetches and plays nothing for a reader who
  asked for less motion; one that ignores it plays the video hidden
  behind the still, as before. No page script is involved.
- An explainer is a markdown page in `explainers/` with live parts: a
  `<!-- @live name -->` line marks where one goes, and `build.py` writes a
  spot there that reads "This part is live and needs JavaScript" until the
  part mounts. The parts are Svelte, built with npm into one script and one
  stylesheet (`explainers/README.md` says how); `build.py` carries them to
  `/live/` and links them only from pages with a marker. Without that build
  the pages are made with the spots alone; `--require-explainers`, which
  the deploy passes, fails the build instead, as does a marker that names
  no part. The Resources page lists the explainers.
- The Decisions page lists every record in `docs/decisions/` under the
  README's own words.
- `site_api.py` writes the API reference: griffe reads each name in
  `fastatp.__all__` from the source, and the page is markdown that
  `build.py` renders like any other. A name in backticks in a docstring
  becomes a link when the site has that page. The names in its `ALSO`
  list get a page too: what a handler is given, raises or is registered
  on, which `fastatp` does not export. The first page lists every handler
  (a method named `on_...`), since nothing fails when one is never
  registered, and so does `llms.txt`.
- `site_lexicons.py` writes `/docs/lexicons/`, the page of the record types
  FastATP ships. The fields and the JSON come from `to_lexicon_json()`;
  what a field means is written in its `WORDS`, and a type or field
  without words, or words for one that is gone, fails the build.
- The `fastatp` crate's reference is rustdoc's own, carried whole to
  `/api/rust/` from `rust/target/doc`, and the Python reference's first
  page points at it. Each of its pages that shows something (one that
  only redirects is left alone) is given the site's header and a
  line back to the Python reference (`rustdoc.css` lays them out), so the
  way out of it is the same as from any page; under that it is rustdoc's. Build it with
  `RUSTDOCFLAGS='-D warnings' cargo doc --locked -p fastatp --no-deps` in `rust/`.
  Without that build the site is made with the Python reference alone;
  `--require-rust-reference`, which the deploy passes, fails the build
  instead.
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
