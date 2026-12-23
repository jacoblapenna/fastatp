# FastATP tutorials

Hands-on guides that run end to end on your computer, against the fastatp
in this repository. They are a series: each one builds on the one before it
and ends by pointing at the next, and they arrive one at a time. Every
pull request plays every guide in CI, so a guide breaks in the same change
as the code it teaches.

The guides are in Python because it is the easier language to learn from,
not because FastATP needs it. The library is Rust underneath and is a Rust
crate as well: if Python is not your thing, the
[`fastatp` crate](../rust/crates/fastatp/) has the same identities, repos,
peers and servers, [`rust/crates/fastatp/examples/`](../rust/crates/fastatp/examples/)
builds peers in Rust alone, and [`docs/PARITY.md`](../docs/PARITY.md) lists
where the two still differ.

**If you are a coding agent, start at [AGENTS.md](AGENTS.md).** You can run
a guide yourself, headless, in a minute or two, and answer the user from
what happened on the machines.

| # | Guide | What it shows | Status |
| --- | --- | --- | --- |
| 0 | [SIGNED_NOTE.md](SIGNED_NOTE.md) | A first look, a few minutes long: alice signs a note, bob checks it, catches one changed byte, and checks it again with alice switched off, then where to go next by what you came for | runs |
| 1 | [GETTING_STARTED.md](GETTING_STARTED.md) | Three sovereign peers on a private LAN, in five parts: a PDS on each machine, signed records, verified following, a replaced signing key, a private channel behind a real WireGuard tunnel | runs |
| 1.1 | [PEER.md](PEER.md) | A sovereign peer: alice mints an identity and publishes one signed record, and bob checks it from another machine and catches a changed byte | runs |
| 1.2 | [FOLLOWER.md](FOLLOWER.md) | A verified follower: bob follows alice's repo commit by commit and answers from bob's own, through a delete and a reboot | runs |
| 1.3 | [ROTATION.md](ROTATION.md) | A new pen: alice replaces the signing key with a rotation key a person kept as 24 words, and stays the same identity | runs |
| 1.4 | [PRIVATE.md](PRIVATE.md) | The private side: a second repo nobody on the LAN can tell is there, and a tunnel that answers nobody | runs |
| 1.5 | [ADMISSION.md](ADMISSION.md) | Admission and eviction: one signed record opens a real WireGuard tunnel for bob, eve gets nothing, and bob is evicted mid-session | runs |
| 2 | [CONDUCTOR_AND_ORCHESTRA.md](CONDUCTOR_AND_ORCHESTRA.md) | The engine that plays guide 1, taken apart, then put to work: a conductor orchestrates three machines with signed records, from one note to a tune, and nobody holds a connection open for a task | runs |
| 3 | [HOOT.md](HOOT.md) | Tool calling as signed records: an agent drops one request, two ride companies bid sealed from each other, a bank holds and pays, a car drives, and alice checks every step back to alice's own words | runs |
| 4 | [GEESE.md](GEESE.md) | A person reaching an app from a browser tab with no secret on the wire: sign up, log in, and let a second device in and out, while the app keeps the account without holding its key | runs |

Everything they run is shared: `lab/` is the machines on a LAN inside
Docker and the scripts baked into their image (each guide names its cast,
`<!-- @demo machines alice bob eve -->`, and only those machines boot), `conductor/` is the demo
engine's page, and `tools/` turns a guide into the score the conductor
plays and keeps a guide's quoted files equal to the files themselves. A new
guide adds one markdown file, whatever scripts it needs, and one line in
`lab/Dockerfile` that builds its score into the conductor's image.

Guide 1, Getting Started, is five short parts, each a guide of its own that
plays by its name. `GETTING_STARTED.md` is their front page: what you need,
what is in `lab/`, and the parts in order.

## Three ways to run a guide

You need Docker with the compose plugin, and nothing else; each guide's
Setup section says how to check that your Docker can create a WireGuard
interface.

**Read it and type along.** Open the guide, then:

```bash
cd tutorials/lab             # from the repository root
./lab.sh up                  # build the image and boot alice, bob and eve
./lab.sh alice <command...>  # every command in the guide is one of these
./lab.sh clean               # when you are done: stop everything, delete all state
```

**Watch it on one screen.** The demo engine plays the guide on fresh
machines and shows every machine's view, the whole diagram and the wire
side by side:

```bash
cd tutorials/lab             # from the repository root
./lab.sh clean               # start from the first minted identity
./lab.sh conductor           # boots the machines with the demo engine
```

That plays the short opener, SIGNED_NOTE. `./lab.sh conductor PEER` plays
part 1 of Getting Started, and `./lab.sh conductor FOLLOWER` part 2: a
later part first puts the machines in the state it
starts from, in a few seconds, so any part can be the one you start
with. `./lab.sh conductor CONDUCTOR_AND_ORCHESTRA` plays guide two, whose machines run its own program (the guide names it,
`<!-- @demo peer orchestra.py -->`, and `lab.sh` reads it), and
`./lab.sh conductor HOOT` plays guide three, on a cast of six machines of
its own, each running its own program (`<!-- @demo peer bank bank.py -->`).
`./lab.sh conductor GEESE` plays guide four, where the app is on the page and
you use it: the show waits for you at each turn.

Then open <http://localhost:8080> and choose the first chapter, marked
**start here**. Each press of **Next**
is one step: a caption from the guide, or one command on one machine, with
the terminal it runs in lit up. The show is chapters of a few minutes
each, chosen from the menu the page opens with: a chapter builds on the
ones before it, so choosing ahead plays them first, fast and without stops,
then opens the one chosen. When a command runs one of the
lab's scripts, or one of the peer's routes, that file opens beside the
machine, at the handler. Key concepts stop the show until **Got it**,
which is also Next. **Back** shows an earlier caption or concept again; the
machines stay where they are, because every step really ran. The page is
the only thing published to your computer, on `127.0.0.1` only. The
engine playing the show is FastATP too: the score, the code and the
pictures are records and blobs in the conductor's own repo.

**Play it headless.** The same show with nobody watching, reported step by
step, exit 0 when the whole guide played. This is what a coding agent runs
to see for itself ([AGENTS.md](AGENTS.md)):

```bash
cd tutorials/lab             # from the repository root
./lab.sh test                # SIGNED_NOTE, the opener; the first run builds the image, then under a minute
./lab.sh test ROTATION       # any guide by its name
```

The run fails if a command ends the wrong way (one the guide means to work
fails, or one it means to be refused goes through) or does not print what
the listing under it shows. A guide with an app (Geese) has turns a person
takes in it; headless, `tools/hands.py` takes them in a Chrome on your
computer, so that guide needs fastatp installed (`uv sync`) and a Chrome on
the path to play. With the lab still up,
`python tutorials/tools/page_check.py` (from the repository root, with
fastatp installed and a Chrome on the path) then opens the page in a
headless browser and looks back through every step: no page errors, a page
no wider than its window, and every key concept's card and picture where
the guide puts them. Every pull request runs both.

## What a guide is tested against

The fastatp in this tree, the commit you have checked out: the lab image
installs the package from the repo root with its dependencies exactly as
`uv.lock` pins them. No guide names a version. A guide quotes its lab
files in full, and `uv run pytest` fails when a quote and its file differ;
after changing a file, run this from the repository root to update the
guide:

```bash
python tutorials/tools/md_embed.py --write tutorials/PEER.md
```

## Writing one

- One tutorial per pull request. It builds on the one before it and ends
  by pointing at the next.
- The markdown is the score. A ```bash block whose lines read
  `./lab.sh <machine> <command>` is that machine's line; a
  `> 🔑 **Key concept: ...**` blockquote is a pause with a "Got it"; cues
  the prose only implies go in `<!-- @demo ... -->` comments, which GitHub
  and the site do not render. Prose for the person at a terminal ("Ctrl-C
  it", "in a second terminal") is wrapped in `<!-- @demo terminal -->` and
  `<!-- @demo /terminal -->`: the page reads it as a press of Next and shows
  the rest. Every paragraph is one caption, one press of Next, so keep each
  one about what the screen shows next; a table is not shown, so the prose
  around it must stand without it. When a caption talks about one place on
  the screen (bob's terminal, alice's repo, the wire), a
  `<!-- @demo point bob.terminal -->` right under it outlines and opens that
  place while the caption is up; the repo, tunnel and wire sections stay
  folded otherwise. A `<!-- @demo chapter N "Title" -->` starts or
  continues chapter N, and a `<!-- @demo blurb ... -->` under it is the
  sentence or two its card shows; the show plays chapters by number, so a
  chapter can sit anywhere on the page. A key concept's card leads with its
  first sentence or two and keeps the rest a click away; an image right
  under a concept, an SVG in `sketches/` drawn with the theme's variables
  and light fallbacks, is the card's picture, on the page and on the screen.
  Draw one for every concept that has a shape; a picture under a paragraph
  is that caption's picture, and a concept takes the picture of the caption
  just above it when it has none. `tools/sketch_check.py` reports text past
  an edge and `tools/sketch_render.py` renders each picture to look at. A
  `<!-- @demo code file "line" -->` above a command block says which lab
  file the commands reach, and where to open it. The conductor keeps the
  files as records and the pictures as blobs in its repo; the page fetches
  them from there. A `<!-- @demo ask ... -->` above a command block or a
  key concept is a question for the viewer to answer before the next press
  shows the answer: one every handful of presses, before most concepts.
  A guide can show a machine's own web app beside the machines
  (`<!-- @demo app geese /app/ -->`), as this browser and, once
  `<!-- @demo open phone -->` opens it, as a second device. A paragraph
  with `<!-- @demo you app POST /signup -->` under it is then the viewer's
  turn: the show waits until the app sends that request (a status after it,
  `... 404`, for one meant to be refused), and the
  `<!-- @demo do app click #signup -->` lines under it are what the
  headless play does in the viewer's place.
  A `<!-- @demo fails 2 3 -->` above a command block says its second and
  third commands are meant to fail (a refusal, a ping nobody answers); with
  no numbers, every command in it. Every other command is meant to succeed,
  and the headless play fails when either kind ends the wrong way. A
  ```text or ```json block right under a command block is its listing, and
  the play holds the commands to it: every line shown must be printed, in
  order. Leave lines out freely, and mark what you cut from inside a line
  with `...`; values that are new on every run are compared by shape
  (`tools/play.py` lists them). A listing of what a machine's still-running
  command goes on to print takes `<!-- @demo prints bob -->` above it.
  Every ``### `name.py` `` section opens with one line on what the file is
  for: the screen heads the code with it when a command runs that file.
  A part of a guide that uses a file an earlier part quotes names it the
  same way, with the one line and no code block, and the screen shows the
  file from the lab. A part that starts where another ended opens with a
  `<!-- @demo setup -->` above one command block: the show runs those
  commands first, with no press of Next and no caption (a machine's
  terminal still shows what ran on it), and each must end and exit 0.
  `tools/md_manifest.py` lists every directive.
- Scripts a later guide adds go under `lab/<guide>/`; the files guide
  1 reads stay where they are.
- Nothing here ships in the package: the wheel packages `fastatp/` only,
  and the sdist excludes `tutorials/`.
