# Explainers

Explainers for fastatp.com: one idea each, with something to press. They
are the pages the docs and tutorials link to when a reader needs the "why"
behind something a guide only shows.

An explainer is a markdown page in this folder, rendered by
`website/build.py` like every other page on the site: the same header,
footer, share card and search, and a markdown copy in `llms.txt`. Only the
parts that move are Svelte. A line like

```markdown
<!-- @live roll-tree -->
```

marks where a part goes. On the site the spot reads "This part is live and
needs JavaScript" until the part mounts, so the page reads with no
JavaScript and a crawler sees all of its text.

## Run it

```bash
cd website/explainers
npm ci           # the same pinned Svelte and Vite as tutorials/conductor
npm run dev      # the live parts together on one page, with hot reload
npm test         # the tree logic, checked against node's own SHA-256
npm run build    # the live parts: dist/islands.js and dist/islands.css
```

Then `uv run python website/build.py --serve` from the repo root shows the
explainers as the site does. Without `npm run build` the site still builds,
with each spot showing its line; the deploy passes `--require-explainers`
and fails instead.

Add `?theme=light` or `?theme=dark` to the dev address to force a theme. On
the site the theme follows the reader's system, as on every page.

## How it is put together

- **The page is the site's.** The prose, headings and tables are in
  `<name>.md` here, served at `/resources/<name>/`. Edit the article's
  words there; only the labels and notes inside a live part (a caption,
  a button, what a step shows) are in its component in `src/`.
- **`src/islands.js`** is the whole build: `parts` maps each marker's name
  to its component, and the script mounts each one where its marker is. A
  marker that names no part fails the site build.
- **The brand is not copied.** `vite.config.js` points `$brand` and
  `$theme` at `tutorials/conductor/src`, so the tokens, base styles and
  theme switch are the conductor's own files. A component here never names
  a raw color. On the site the tokens come from the site's own stylesheet.
- **`src/live.css`** is only what the parts need beyond the site's styles:
  the "lab" box with its buttons, drawings and tally bars.
- **`src/lib/`** is logic with no page in it, tested with `node --test`.
- **`index.html` and `src/dev.js`** are for `npm run dev` only.

## What is here

| Explainer | Page | Live parts | What it explains |
| --- | --- | --- | --- |
| The repo's tree | `merkle-trees.md` | `hash-chain`, `roll-tree`, `walk-tree` (`src/merkle-trees/`) | Why a repo's records keep their order while the tree's shape changes with their keys, and what finding one record costs |
| A proof a machine checked | `no-labels.md` | none yet | How to read a Lean theorem, and what `docs/proofs/NoLabels.lean` proves about any number of switches and wells. Its Lean blocks are excerpts of the file, word for word: `tests/test_website.py` fails when one is no longer in it |

`src/lib/mst.js` is the atproto tree rule in JavaScript, following
`rust/crates/fastatp-core/src/mst.rs` step for step. If the library's rule ever changes,
this must change with it; `npm test` checks the hash, the record keys and
the layer rule, not the library itself.

## Adding one

1. Write `<name>.md` here, with a `<!-- @live part -->` line where each
   live part goes.
2. Put its components in `src/<name>/` and add each to `parts` in
   `src/islands.js`.
3. Add a description for the page to `DESCRIPTIONS` in `website/build.py`
   if its first paragraph doesn't say what it is.

## Candidates for later

Nothing here is decided; these are the places a reader of the first guide
is most likely to want a "why".

- What a CID is: the hash of a block's bytes, and why that makes a block
  impossible to swap.
- A record key from the clock: what is in a TID, and what has to be true
  for two writers not to make the same one.
- What a follower checks when a commit arrives, step by step.
- A delete is a commit: which blocks are rebuilt and which survive.
- Presence is permission: a capability record, and what removing it does.

## Before any of this is published

- The prose was drafted by Claude from a chat on 2026-11-20 and moved from
  Svelte to `merkle-trees.md` on 2026-12-03 without changing its words,
  apart from layout: the title and the step labels joined their headings,
  and the two-column "order / shape" box became two paragraphs. Jacob
  checks the voice before it goes anywhere public.
- The two outside links in "Where to go from here" were opened on
  2026-11-27 and both resolve (the atproto repository spec, and the Merkle
  Search Trees paper on HAL).
