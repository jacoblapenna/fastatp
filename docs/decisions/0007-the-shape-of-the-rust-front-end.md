# 0007: The shape of the Rust front end

- Date: 2026-12-06
- Status: accepted
- Tenets served: transport-agnostic core (5); ship primitives, not
  applications (4); no trusted third party (1)

## Problem

ADR 0005 says a peer can be written from line 0 in Python or in Rust, on
one core. It does not say what the Rust side looks like. The first Rust
modules a builder holds directly (identity, the repo, storage) force the
question, and whatever they answer is under the `fastatp` crate's promise
to only grow within a minor version.

Copying the Python signatures would give a crate that reads as translated
Python. The bar is that each language feels native to its own builder and
both can do the same things.

## Decisions

### 1. Same capability and same words, not the same signatures

What a Python builder can do, a Rust builder can do, with the same
vocabulary (pen, repo, storage, head, chain, rotate, frozen). The shapes
follow each language:

| Python | Rust |
| --- | --- |
| keyword arguments: `Identity.bootstrap(domain=, state_dir=)` | a builder: `Identity::builder().domain(..).state_dir(..).bootstrap()` |
| exceptions under `FastATPError` | `Result`, with an error type per module: a `#[non_exhaustive]` enum where a caller tells cases apart, and `StorageError`, a struct that wraps the backend's own error |
| a `Protocol` to duck-type (`Storage`, `Signer`) | a trait to implement (`BlockStore`, `HeadStore`, `BlobStore`, `HardwareSigner`) |
| `warnings.warn` | a line through the `log` crate |
| optional extras | Cargo features |

### 2. Rust decides, Python carries

Logic two peers must agree on lives once, in `fastatp-core`, as functions
that take bytes and return answers. Each language keeps the thin layer
that does the I/O: Python its Starlette routes, `httpx` and `sqlite3`, and
Rust its own. uvicorn still owns the socket for a Python peer, so a Python
builder cannot tell how much is Rust underneath.

What is duplicated is orchestration, such as the order a commit writes its
blocks and swaps its head. It is held together by tests that put both
languages on the same files (decision 5).

### 3. No runtime, and futures that are `Send`

The `fastatp` crate depends on no async runtime. Signing and the head
store are awaited, and every future the crate returns is `Send`, so a
builder runs them on tokio or anything else. A test fails the build if a
future stops being `Send`.

Revised by ADR 0008 (decision 3): the crate's default features now bring
tokio. The types above still call no runtime, and with the defaults off
the crate depends on none.

The traits a builder implements are used as trait objects
(`Arc<dyn HeadStore>`), so `Identity` and `Repo` carry no type parameters.
Their async methods therefore return a boxed future (`BoxFuture`). That
costs one allocation per call, on paths that already wait on a disk or a
device.

### 4. The pen is one type, named `Signer`

`Signer` is the key a peer signs with: a software key, or a `HardwareSigner`
whose key the process never sees. Everything a peer signs day to day
(commits, record proofs, the rotation probe) takes a `Signer`, so rotating
between software and hardware changes no types. A `Signer` normalizes and
verifies every signature a device returns before it is used, as
`sign_with` does in Python.

The cold rotation key is not a pen. It signs one continuity page and is
spent, it is of another algorithm, and it is not meant to be on the
device: `rotate` takes it as an `AnyPrivateKey`, as Python does.

**Amended 2026-12-07.** This type was first named `Pen`, after the word the guides use for this
key. The maintainer had it renamed before the release that first carries
it (2026-12-07): "signer is very clear that its the thing that signs. A
pen writes, and signing is only part of writing", and a type name has to
read plainly for as long as the crate lasts. It is also the name Python
uses (`Signer`, `signer=`) and the word Rust's cryptography crates use.
The device trait keeps its name, `HardwareSigner`. "Pen" stays the word
the guides and the stored formats use.

### 5. One peer's files open from either language

The state directory and the built-in SQLite tables are the same in both
languages. What a directory holds depends on the identity:

| File | Present when |
| --- | --- |
| `identity.json` | always: the DID, the pen's kind, curve and public key |
| `signing.key` | the pen is a software key; a hardware pen leaves no key file |
| `chain.json` | the identity is a `did:web`; a `did:key` has no chain |
| `rotation.key` | a `did:web` was minted with `persist_rotation_key(true)`, until a rotation spends it |
| `blocks.sqlite`, `blobs.sqlite` | the repo is in the built-in storage, not the builder's own |

A builder's own `Storage` is the builder's format: nothing here carries it
between languages. The Python suite hands
one directory back and forth between a Python peer and a Rust one
(`tests/test_cross_peer.py`). A change to either side's files that the
other cannot read fails there.

### 6. SQLite is a feature, on by default

`Storage::sqlite` needs the `sqlite` feature, which compiles SQLite in
(`rusqlite`, bundled), so `cargo add fastatp` gives what `pip install
fastatp` gives: durable storage with nothing else to install. A builder
with their own database turns it off and implements the three traits. No
other database driver is a dependency.

### 7. What `fastatp` re-exports from the core

`fastatp-core` has no stable API. `fastatp` re-exports from it by name,
only what a builder needs to use the modules above (keys and encodings,
`Commit`, `Chain`, the data model). Each re-export falls under the
grow-only promise, so the list grows a change at a time and never by
re-exporting a whole core module that was not already public here.

For FastATP an application depends on `fastatp` and no other FastATP
crate (its async runtime is its own choice, decision 3). One that reaches
into `fastatp-core` for something not offered here is outside the
promise, and pins the core to an exact version (`=0.4.5`), since any
release may reshape it.

## Consequences

- Grow-only is the rule within 0.4.x. PyPI and crates.io share one
  version, so a breaking change to either front end takes both to the
  next minor, with an ADR first.
- A Rust builder reads Rust documentation (docs.rs, and the site's Rust
  reference), not the Python reference with the names changed.
- Two orchestration layers must be kept in step by hand. The cross tests
  are the guard, and a behaviour worth sharing is moved into the core
  instead of being written twice.
- Records are data-model values for now. Typed records in Rust
  (`#[derive(Lexicon)]`) are a change of their own.
