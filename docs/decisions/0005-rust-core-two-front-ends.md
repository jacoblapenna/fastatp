# 0005: One implementation in Rust, with Python and Rust front ends

- Date: 2026-12-04
- Status: accepted
- Tenets served: symmetric peers (3); transport-agnostic core (5); ship
  primitives, not applications (4)

## Problem

The wire-format layer exists twice: pure Python in `fastatp/`, and Rust in
`rust/crates/fastatp-core`, which the browser peer runs as WebAssembly.
Tests keep the two in step, and every protocol change is written twice
(the post-quantum chain format in ADR 0004 was).

Nothing about the protocol needs Python. The library's users are mostly
coding agents, and someone starting an app should be able to write the
whole peer in Python or in Rust. Python is good at calling Rust; Rust
should never have to call Python. A Rust-native peer is also what lets a
browser or an embedded device be a full peer on its own.

Three standing rules assume a pure-Python package and stand in the way:

- "a plain `pip install` is pure Python and never needs a Rust toolchain"
  (README, `docs/COMPARISON-ATPROTO-SDK.md` §6);
- hatchling as the build backend (AGENTS.md);
- "use `cryptography` in Python" for every primitive (AGENTS.md).

This record replaces them deliberately, before any code moves.

## Decisions

### 1. Protocol logic has one implementation, and it is Rust

`fastatp-core` becomes the only implementation of anything two peers must
agree on: encodings, CIDs, the MST, commits, signatures, DID documents and
continuity, lexicon format and limit checks, capability decisions, firehose
frames, and the decisions inside `PeerApp`. Python binds it with PyO3.
Rust never calls Python.

A swap deletes the Python copy in the same pull request. No second
implementation survives a merged swap, and there is no pure-Python
fallback. Python remains so that operators can build Python applications:
the Pydantic authoring surface, the decorators, the framework glue. Where
exactly that line sits is found by doing the work, not fixed here.

The core stays socket-free (tenet 5). It takes state in and gives
decisions out; it opens no connection, reads no clock it was not handed,
and calls no storage.

### 2. Two front ends, one version

`pip install fastatp` and `cargo add fastatp` are both first-class. They
carry the same version number and are released together.

A Rust front-end feature is done when a Rust peer and a Python peer do the
thing to each other, never when Rust does it to Rust (tenet 3).

Switching language needs no migration for what FastATP itself writes: a
device that ran a Python peer and moves to a Rust one, or back, reads the
same pen and state directory, and the same built-in SQLite files, as they
are. So those on-disk formats are a contract between the two front ends,
held by tests that write with one and read with the other. An operator who
brought their own database (ADR 0003) wrote the adapter, and writes it
again in the other language over the same tables.

Left open: whether Python's I/O edges (servers, resolvers, storage
drivers) stay native Python beside Rust ones or become bindings over the
Rust ones. That is decided before the Rust servers are built.

### 3. Nothing breaks for a Python user

- Public names and import paths stay. `fastatp.crypto`, `fastatp.dagcbor`
  and the rest remain importable as thin modules.
- Rust errors surface as the same `fastatp.exceptions` classes.
- Keys stay `cryptography` key objects at the Python boundary.
  `cryptography` remains a dependency for that reason; the key is turned
  into bytes at the call, and signing itself runs in Rust (RustCrypto).
- A pen that cannot hand its key over (the `Signer` protocol: a TPM, an
  HSM, a remote signer) keeps working, and Rust still never calls Python.
  The core does not sign for it. The core hands back the bytes to be
  signed; Python awaits the `Signer` as it does today; the signature goes
  back into the core, which normalizes it, verifies it and finishes the
  commit. The Rust front end has the same seam as its own `Signer` trait.
- The existing Python test suite passes unchanged through every swap.

Because of this the work ships as patch releases (0.4.x). While FastATP is
0.x the middle number is the breaking one on PyPI and on crates.io alike,
so the `fastatp` crate's API only grows within a minor version. A change
that would need 0.5.0 gets its own ADR first.

`fastatp-core` makes no such promise. It is to `fastatp` what pydantic-core
is to pydantic: the engine the front ends share, free to change in any
release, pinned by `fastatp` at the exact version it was released with.
Applications depend on `fastatp`, which is the interface that is kept
stable.

### 4. Wheels replace the pure-Python install

The wheel carries a compiled extension, so it is built per platform. It
uses Python's stable ABI (abi3), so one wheel per platform serves every
supported Python version.

Wheels are published for:

- Linux, glibc (manylinux): x86_64, aarch64, and armv7 if it cross-compiles
  cleanly;
- Linux, musl (musllinux): x86_64, aarch64;
- macOS: arm64, x86_64;
- Windows: x86_64.

On those, `pip install fastatp` needs no Rust toolchain, as before. Any
other platform builds from the sdist, which needs a Rust toolchain no
older than `rust-version` in `rust/Cargo.toml`; a wheel for it is an issue
away.

Someone on an unlisted platform does lose something: their install used to
need nothing and now needs a toolchain. CONTRIBUTING.md counts "a support
floor raised" as **Breaking**, and this could be read as one. The
maintainer's decision is that it is not: the install still works there
from the sdist, the API is untouched, and it is unchanged for nearly
everyone who installs the package. So it ships in a patch release, with a
changelog entry that says plainly what changed and for whom.

Pull requests build and test a minimal set (Linux x86_64); a release builds
the full set. CI tests the installed wheel, not an editable tree.

### 5. maturin is the build backend

The build backend moves from hatchling to maturin when the first module is
swapped. `pyproject.toml` stays the single PEP 621 file holding metadata,
dependencies and tool config. `pip install -e .` and
`uv pip install -e ".[dev]"` keep working, and now need a Rust toolchain:
developing FastATP means having one.

### 6. Crates

| Crate | What it is | Published |
| --- | --- | --- |
| `fastatp-core` | Protocol logic, socket-free; no stable API | crates.io |
| `fastatp` | The Rust front end: what a Rust app depends on | crates.io |
| `fastatp-py` | The PyO3 binding, a private module inside the wheel | never |
| `fastatp-wasm` | The browser bindings, shipped pre-built in the wheel | never |
| `fastatp-cross` | A test tool for cross-language checks | never |

Publishing to crates.io uses trusted publishing from the release workflow,
with no stored token (tenet 7), the same as PyPI.

## Consequences

- A protocol change is written once, and the browser, Python and Rust
  peers all get it.
- The cross-language tests change what they prove. Today they hold two
  implementations to the same bytes. After a swap there is one
  implementation, and the same tests hold the two front ends to each
  other: the binding, the error mapping, and a Python peer and a Rust peer
  on the wire. They are kept, and they grow.
- Contributors need a Rust toolchain. Users on the listed platforms do
  not.
- The rules this replaces are rewritten where they are stated: AGENTS.md
  now, and the README's install note in the change that ships the first
  compiled wheel, since until then the wheel really is pure Python.
- The benchmark decision in `docs/COMPARISON-ATPROTO-SDK.md` §6 named the
  Rust core as "the natural home for acceleration". This takes that path
  for a different reason: one implementation, with speed as a side effect.
