# Running the tests

The test suite lives in the repository (a `git clone` has it; a `pip install`
does not). Every test **skips cleanly** when a capability it needs is absent, so
the baseline is always green:

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest
```

The install compiles FastATP's Rust core, so it needs a Rust toolchain
([rustup](https://rustup.rs)) and a C compiler.

That baseline runs the entire suite — identity, crypto, the strict
DAG-CBOR/CID codec, the full wire-conformance vectors (vendored in
`tests/vectors/`, so they never skip), repos, the firehose, authorization, the
PeerApp framework — **plus the cross-implementation differential codec check**
(`libipld` ships in the `dev` extra).

A skipped test is not a hole in the library; it means an *optional external
capability* is not installed on this machine. Each one is the only proof of a
real capability, so the goal on a dev box (and in CI) is to install the
prerequisites and run them all. Here is what each needs.

## Optional capabilities and how to enable them

| Test(s) | Proves | Prerequisite |
| --- | --- | --- |
| `test_hosted_peer_e2e`, `test_wheel_smoke`, `test_browser_assets` | the shipped browser (WASM) peer works | Build the bundle: `scripts/build-wasm.sh` (needs Rust, the `wasm32-unknown-unknown` target, and the exact wasm-pack, wasm-bindgen and wasm-opt versions pinned in `scripts/wasm-tools.env`; on x86_64 Linux, `scripts/install-wasm-tools.sh DIR` installs them hash-checked into `DIR`). The bundle is a build artifact, git-ignored; it ships inside the wheel. |
| `cross_sdk/test_harvested` | our DAG-CBOR/CID bytes match the reference Rust codec | `libipld` — already in `.[dev]`. |
| `test_wireguard_rootless_netns` | capability grant/revoke actually gates a real tunnel, unprivileged | `wireguard-tools` (`sudo apt install wireguard-tools`). Runs rootless. On Ubuntu 24.04+, unprivileged user namespaces may be restricted: `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (set it back to 1 after). |
| `test_wireguard_netns` | the same, end-to-end through a kernel WireGuard interface | `wireguard-tools` **and** run under `sudo` (creates network namespaces): `sudo env "PATH=$PATH" .venv/bin/python -m pytest tests/test_wireguard_netns.py -v`. Runs in CI in the WireGuard job. |
| `test_goat_oracle` | Bluesky's own `goat` firehose validator accepts our frames | On x86_64 Linux, `scripts/install-goat.sh DIR` installs the pinned, hash-checked release binary into `DIR`; put `DIR` on `PATH`. Elsewhere, install the same version from `bluesky-social/goat` releases. The test finds `goat` on `PATH` or at `~/go/bin/goat`. Runs in CI in the `interop oracles` job. |
| `test_sensorthings_interop` | an independent third-party implementation can flatten a FastATP CAR | `pip install -e ".[interop]"` — **note:** this pulls in the MarshalX `atproto` SDK (the SDK FastATP deliberately does not depend on) and its pins. Prefer a separate venv if you don't want the SDK in your dev environment. |

Build the WASM bundle and install `wireguard-tools` + Go, and the full suite
runs with nothing skipped (the kernel-netns case still needs `sudo`).

## In CI: what a pull request runs

Every pull request runs the Python suite, the browser peer, the interop
oracles, WireGuard, and every guide played end to end. To keep a run short,
it leaves out what it cannot have changed, and what `main` or a release tag
runs later:

| Job | On a pull request | On `main` | On every release tag, rc included |
| --- | --- | --- | --- |
| python | 3.11 and 3.15, the oldest and the newest | 3.11 to 3.15 | 3.11 to 3.15 |
| wheel, ARM wheels, plain pip install | never | never | always |
| the suite on macOS and Windows, the crates there and on ARM Linux, the minimum Rust | never | never | always |
| rust | only when it changes something the job reads (`rust/`, the toolchain, `tests/vectors/`, `tests/lexicon_cases/`, the workflow) | always | always |

Wheels are for people who install a release, so an rc tag is where they are
first built and tested; working from the repository needs none. A change that
breaks the build shows up there, gets fixed in a normal pull request, and the
next rc is tagged.

The `what changed` job decides, from the ref and the pull request's diff, and `all tests
ran` fails if a job was skipped that it did not let off. A release tag runs
all of `test.yml` and the property tests (`properties.yml`) from
`release.yml`, and nothing is published, to TestPyPI, PyPI or crates.io,
until every job in both has passed. No test job is skipped on a release.
`release.yml` adds what only a release needs: the Python suite against the
installed wheel on Apple silicon, Intel macOS and Windows, the crates' tests
there and on ARM Linux, and a build on the oldest Rust the crates promise. The
property tests draw random inputs, so they never run on a pull request,
whose gate is deterministic; a release has a maintainer's approval, which is
where a random find belongs. A failure found only on
`main` or an rc tag is fixed in a normal pull request. A red `main` is never
released: between releases its version says dev, and the commit a release
tags publishes nothing until the whole suite passes on it.

## In CI: every test must run somewhere

Each CI job skips some tests on purpose: the Python version matrix has no
browser bundle, goat or root, and the specialist jobs (browser peer bundle,
interop oracles, WireGuard) run exactly those. Locally, a skip is fine. In
CI, a test that skips in **every** job never runs at all, so the
`all tests ran` job forbids it:

- every pytest job saves a JUnit report;
- `all tests ran` merges them with `scripts/check_all_tests_ran.py` and fails
  if any test never passed in any job, if a module skipped at import never
  ran anywhere else, or if a test file appears in no report.

When you add a test that needs something new (a tool, root, a service
stand-in), give it a CI job or step that provides it, or the guard will fail
the PR and name the test.

This is a CI-only check; nothing changes locally (`uv run pytest` as usual).
The reports are temporary build artifacts of each CI run, never committed.
Running the script over a single local run would flag every test your
machine can't run, which is expected: CI's other jobs cover those.

## In CI: every tutorial is played

The `tutorial <GUIDE>` job plays each guide under `tutorials/` end to end,
with nobody watching, against the fastatp in the pull request: three peers
and the demo engine in Docker, every command the guide runs, in order, over
a real WireGuard tunnel. It fails if the lab does not build or boot, if the
play stalls, if a command ends the wrong way (one the guide means to work
fails, or one it means to be refused goes through), if a command does
not print what the listing under it in the guide shows, or if a record the
conductor commits is not answered the way the guide says (a member that
should play stays silent, or one that should stay silent plays). It then opens the
conductor's page in a headless Chrome and looks back through every step for
page errors, a page wider than its window, and a key concept without its
card or picture. `all tests ran` waits on it, so a guide that does not play
blocks the merge.

The job keeps the lab image's layers between runs, so a pull request that
changes no dependency downloads nothing from apt, PyPI or npm. It is no
faster for it (the build is under half a minute either way); it is less
traffic, and when every such layer is reused, a slow mirror cannot fail
the job. A layer is reused only when its Dockerfile line and every file it
copies from the checkout are byte for byte the same, so the machines always
run the fastatp, the guide and the lab scripts in the checkout. What a layer downloaded (the system packages)
is not part of that, so the kept layers are thrown away at the start of
each week and built from nothing once. `tutorials/lab/compose.ci.yml` is
the whole of it, and the build step's log says `CACHED` beside each step it
reused.

Run the same thing locally, from the repository root:

```bash
tutorials/lab/lab.sh test                        # about five minutes; needs Docker
uv run python tutorials/tools/page_check.py      # then the page; needs Chrome
tutorials/lab/lab.sh down
```

The play is not a pytest run and writes no JUnit report, so it is outside the
"every test must run somewhere" guard above. A new tutorial adds its file's
name to the job's list in the pull request that adds the guide;
[`tutorials/AGENTS.md`](../tutorials/AGENTS.md) explains how to read the
play's report.

## Coverage

Coverage is configured (`[tool.coverage.run]`: branch coverage over `fastatp/`)
but not wired into the default run. Measure it explicitly:

```bash
uv run pytest --cov=fastatp --cov-report=term-missing
```

The number is only meaningful with the optional capabilities installed — the
WASM and WireGuard tests exercise real code paths (`fastatp/browser/`, the live
`wg` interface in `fastatp/authz/wireguard.py`) that otherwise show as missed.
