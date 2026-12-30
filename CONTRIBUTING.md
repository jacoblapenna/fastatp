# Contributing to FastATP

Thanks for considering a contribution. This page is short because the real
rules live in two files you should read first.

## Read order

1. [`PHILOSOPHY.md`](PHILOSOPHY.md) — canonical. It says what FastATP is and
   what it refuses to be. Every change is measured against it.
2. [`README.md`](README.md) — the front door and the API at a glance.
3. [`AGENTS.md`](AGENTS.md) — if you work with an AI coding agent, seed it
   with this file before it writes a line. It carries the guardian mandate:
   the agent is expected to push back on off-philosophy requests, including
   yours.
4. [`docs/decisions/`](docs/decisions/) — the architecture decision records.

## The one rule

**Every pull request states which tenet it serves.** The PR template asks
for it and it is not optional. FastATP is *signed mail between sovereign
peers, not RPC with a login*. The tenets, in short:

- No trusted third party: no required central service, registry, token
  issuer, or default hostname on any core path.
- Data, not calls: the unit of exchange is a signed, content-addressed
  record.
- Symmetric peers: every peer signs what it sends and verifies what it
  receives.
- Ship primitives, not applications: no application schemas in the package.

A change that conflicts with a tenet is wrong until the tenet is
deliberately revised by a decision record in `docs/decisions/`. It is never
worked around silently in code. If you want something that seems
off-philosophy, open a *philosophy question* issue and argue the case in the
open; there is usually an on-philosophy shape for the same goal.

## Wire format

Bytes on the wire follow the AT Protocol specifications and the interop
vectors, which are vendored under `tests/vectors/`. A change to serialization,
hashing, signing, or schema handling cites the spec section or vector that
makes it correct. Don't guess; conform. Crypto never gets hand-rolled: the
`cryptography` package is the only primitive source.

`reference/` is for local clones of the upstream specs and SDKs. It is
gitignored and must stay that way. Never commit it.

## Development

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy fastatp
```

You need a Rust toolchain ([rustup](https://rustup.rs); `rust-toolchain.toml`
picks the version) and a C compiler. The install compiles `rust/crates/fastatp-py` into
`fastatp/_core`, the module the Python package runs on, and `uv` rebuilds it
when the Rust changes. After editing Rust, `uv sync --extra dev` (or the
install line again) picks it up. The browser peer ships pre-built in every
wheel; building it from the tree is in [`docs/TESTING.md`](docs/TESTING.md).

`uv` is a convenience for development only. The package must always install
with plain `pip install -e .`, and CI checks that it does.
Use the uv that CI pins (`UV_VERSION` in `.github/workflows/test.yml`):
`uv.lock` is written differently by each uv release, and `pyproject.toml`
refuses one older than CI's. A uv from its standalone installer updates
with `uv self update <version>`; one from pip, pipx, Homebrew or another
package manager updates through that tool instead.
[`docs/TESTING.md`](docs/TESTING.md) explains the optional tests (browser
bundle, WireGuard, cross-implementation) and how to enable them.

[`docs/PARITY.md`](docs/PARITY.md) maps every public Python name to its
Rust name, and a test holds it. A pull request that adds, renames or
removes a public Python name, or a Rust name the table uses, changes its
row in the same pull request.

Conventions: Python 3.11+, Pydantic v2, async-first resolvers, ruff and mypy
clean, one `pyproject.toml` as the source of truth. Examples and tests use
generic identifiers only (`example.com`, `example.org`, `com.example.*`).

### Code examples in the docs

An example in `README.md` or `docs/*.md` is shown in both languages, the
Python block and then the Rust one, under a comment that names it:
`<!-- example: sign_and_verify -->`. Neither block is written in the page.
The Python block is the lines between `# docs: begin` and `# docs: end` in
`docs/examples/NAME.py`, dedented and laid out as `ruff format` lays them
out at the top of a file (so one blank line between definitions inside a
function is two on the page), and the Rust block is the lines between
`// docs: begin` and `// docs: end` in
`rust/crates/fastatp-docs/tests/NAME.rs`. Both files run in CI (`pytest`
and `cargo test`), so what a page shows is code that ran. The site shows
the pair as two tabs; GitHub, PyPI and crates.io show one block under the
other.

To change an example, change its file and run
`uv run python scripts/docs_examples.py --write`. To add one, add both files and
the comment with an empty `python` and `rust` block under it, then run the
same. `tests/test_docs_examples.py` fails when a page has drifted from its
files, when a Python or Rust block stands outside a named pair, or when an
example is missing a half.

## What gates a merge

The deterministic test suite and the conformance vectors are the only gate.
The suite includes the tutorials: CI plays every guide under `tutorials/`
end to end against the pull request's own fastatp, checks that each command
ended the way the guide says, and looks at the page it was shown on. A
tutorial that breaks when the library changes under it fails the gate like
any other test. A pull request that adds a tutorial adds it to that job
(`tutorials` in `.github/workflows/test.yml`) in the same change.

Property tests run beside the suite, on releases and on `main`, never on a
pull request. They
live in `rust/props`, outside the workspace, and try the code that reads
foreign bytes on inputs drawn at random: bytes that decode are the bytes
the value encodes to, no reader panics, a proof with a block left out
proves nothing else. Because the inputs are random, a run can fail on one
push and pass on the next, so they are kept out of the merge gate and run
where a person is watching: a release runs them with everything else and
publishes nothing while one fails, and on `main` a red run is a report to
read. Run them with `cargo test` in `rust/props`, or
`PROPTEST_CASES=5000 cargo test` for a longer look. When one fails for a real reason, add the input it
prints to the deterministic suite as an ordinary test, and fix it there.

An automated review should run on every pull request. It is advisory: no
finding, on its own, blocks a merge, and you may disagree with any of them.
What it asks of you is an answer. Before a maintainer reads your pull
request, the tests pass and every review thread has a reply and is
resolved: either the fix, or one or two sentences on why you are leaving
it. Pushing a fix can draw new comments; answer those too. This is how you
get a fast review, because by the time a person opens your pull request the
mechanical questions are settled.

If no automated review ran on yours, say so in the pull request. Which
reviewer runs, and whether one does, can change; a maintainer decides what
stands in for it.

## Decision records

Ambiguous design calls get a short record in `docs/decisions/`: the problem,
the decision, the consequences. Keep them short, and don't block work on
them.

## Changelog and versions

Add a line under *Unreleased* in [`CHANGELOG.md`](CHANGELOG.md) for anything
a user would notice, under the heading that says what kind of change it is.
While FastATP is 0.x, the heading decides the next version:

- **Breaking** (public API changed or removed, or a support floor raised):
  the next release is a minor bump, 0.2.x to 0.3.0.
- **Added**, **Fixed**, **Security** and the like, with nothing broken: the
  next release is a patch bump, 0.2.0 to 0.2.1.

Feature PRs never set a release version. `main` says exactly the release
version only while nothing has changed since that release; after that it
carries the next version as a dev release, so a git install never claims to
be a release it isn't:

1. **Release: one PR.** It sets the exact version
   (`python3 scripts/set_version.py 0.2.0`), turns *Unreleased*
   into that version's section, and does nothing else. After it merges, the
   maintainer tags the merge commit `v0.2.0rc1`, which CI builds as
   `0.2.0rc1` for TestPyPI, and packages the crates as `0.2.0-rc.1` in a dry
   run that uploads nothing. Once that checks out, the same commit is tagged
   `v0.2.0` for PyPI and then crates.io. Every tag builds the sdist and
   a wheel for each platform ADR 0005 lists (`scripts/build-wheel.sh`),
   and runs the three ARM Linux ones, which are cross-compiled, on an ARM
   runner (`scripts/test-arm-wheels.sh`), runs the Python suite and the crates'
   tests on macOS and Windows, and runs the whole test workflow,
   every guide included, before it publishes anything. GitHub sometimes
   cancels an Apple silicon job after 15 minutes without a machine for it:
   nothing is published, and *Re-run failed jobs* on the run picks it up
   (within a day, while the browser bundle the wheels take is kept). A tag is
   where a wheel is first built: neither a pull request nor `main` builds
   one (`docs/TESTING.md`, "In CI: what a pull request runs"). If the rc turns up a problem, fix it in a normal PR
   that leaves the version at `0.2.0` (it isn't released yet, so no dev
   bump), then tag the new merge commit `v0.2.0rc2`. Tags are never moved.
2. **The next PR that changes what a user installs moves `main` to dev,
   in its own first commit.** What a user installs is the package code
   under `fastatp/`, the dependencies and metadata in `pyproject.toml`,
   `README.md` (the package's page on PyPI), and the published crates
   (`rust/crates/fastatp`, `rust/crates/fastatp-core` and
   `rust/crates/fastatp-macros`). If the version has already been released
   (its `vX.Y.Z` tag exists), that PR's first commit bumps it to the next
   patch's dev release (`python3 scripts/set_version.py 0.2.1.dev0`), and
   nothing else. A PR that only
   touches docs, tests, CI, `tutorials/`, `brand/` or `website/` leaves the
   version alone, and neither is there a PR whose only change is the dev
   bump: until something a user installs changes, `main` really is the
   release. (A dev release sorts before its release, so `0.2.0.dev0` would
   mean "before 0.2.0".)
3. **A breaking PR raises the dev version** to the next minor, `0.3.0.dev0`,
   if it isn't there already, in the same kind of dedicated first commit.
4. **The next release PR drops the `.devN`.**

Dev versions never publish: `release.yml` refuses any tag that isn't
`vX.Y.Z` or `vX.Y.ZrcN` on a commit whose version is exactly `X.Y.Z`.

The version is written in one place: `version` under `[workspace.package]`
in `rust/Cargo.toml`, in Cargo's spelling (a dev version is `0.2.1-dev.0`
and an rc `0.2.1-rc.1`). Every crate takes it from there. So does the
Python package: maturin reads it from the crate and spells it for Python
(`0.2.1.dev0`, `0.2.1rc1`), so `pyproject.toml` and `uv.lock` name no
version. `python3 scripts/set_version.py --show` prints it.

Never edit it by hand. Three things repeat it and cannot draw from it: the
two exact pins beside it, which `fastatp` puts on `fastatp-core` and
`fastatp-macros`, and the two Cargo locks (`rust/Cargo.lock` and the
property tests' `rust/props/Cargo.lock`). `scripts/set_version.py` writes
all of them in one go, taking either spelling, and a version change is
those three files and nothing else. `tests/test_release_tag_version.py`
fails when any of them is left behind, and when a new lock starts recording
one of the crates without the script knowing it.

### How a release is built

Releases are built in CI from a version tag (`release.yml`): the workflow
builds the browser bundle, runs the full suite, builds the sdist and a
wheel for every supported platform, checks what each one holds, and
publishes to PyPI, and then to crates.io once the repository variable
`CRATES_TRUSTED_PUBLISHING` is `true`, through trusted publishing. There are no
API tokens and no shared secrets anywhere in the pipeline, the same rule
the library lives by. Release candidates go to TestPyPI first, and each
publish waits for a maintainer's approval.

### The crates

`fastatp`, `fastatp-core` and `fastatp-macros` are published to crates.io
by the same release tag, after PyPI, with trusted publishing and no stored
token. The other crates are never published.

`fastatp-macros` holds the derive macros (ADR 0011). Rust requires them
to be a crate of their own; `fastatp` re-exports them, so an application
need not name it: `fastatp` is its one direct dependant. It has no API of its own to promise: what a derive accepts
is part of `fastatp`'s interface.

`fastatp` is the interface, and the rules above cover it as they cover the
Python package: while FastATP is 0.x a patch release never breaks, so
within a minor version its API only grows. `fastatp-core` carries no such
promise, the way pydantic-core carries none for pydantic's users: it is the
engine the front ends share, its API may change in any release, and
`fastatp` pins the exact version it was released with. So anything
`fastatp` re-exports from the core is under `fastatp`'s promise, and a core
change that would break it is a breaking change. Re-export with that in
mind.

crates.io has no test registry and never deletes a version, so an rc tag
publishes nothing: it packages the crates and builds them from the
package, which is what `cargo publish --dry-run` does.

crates.io allows trusted publishing only for a crate that already exists.
The first version of a new crate is therefore published by hand, once:

1. Tag the release as usual. With the repository variable
   `CRATES_TRUSTED_PUBLISHING` unset, the workflow publishes to PyPI and
   skips crates.io.
2. From a clean checkout of the release tag, with a crates.io API token
   scoped to publishing new crates: `cd rust && cargo publish --locked -p
   fastatp-core -p fastatp`.
3. On crates.io, add this repository as a trusted publisher for each crate
   (workflow `release.yml`, environment `crates-io`), turn on "require
   trusted publishing", and revoke the token.
4. Create the `crates-io` environment on GitHub with a required reviewer,
   and set `CRATES_TRUSTED_PUBLISHING` to `true`. Later releases publish
   from the workflow.

A crate added after that (as `fastatp-macros` was, in 0.4.6) has to exist
before the tag that first releases it, or that release's publish step
fails on it. Before tagging, from `main` at its dev version and with a
token scoped to publishing new crates, publish the new crate alone at
that dev version (`cd rust && cargo publish --locked -p fastatp-macros`
publishes `0.4.6-dev.0`, a pre-release nobody is given by default). Then
add the repository as its trusted publisher, as in step 3, and revoke the
token. The release tag publishes its first real version with the others.

## Reporting

- Bugs and features: GitHub issues, using the templates.
- Security: see [`SECURITY.md`](SECURITY.md). Please don't open a public
  issue for a vulnerability.
- Conduct: see [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
