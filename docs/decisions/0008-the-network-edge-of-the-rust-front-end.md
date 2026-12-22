# 0008: The network edge of the Rust front end

- Date: 2026-12-06
- Status: accepted
- Tenets served: transport-agnostic core (5); no trusted third party (1);
  ship primitives, not applications (4)

## Problem

Resolvers fetch and servers listen. ADR 0007 says the `fastatp` crate
brings no async runtime, and ADR 0005 says the core opens no socket and
that Rust decides while Python carries. A Rust resolver or server has to
meet a network somewhere, and the obvious way (build them on one HTTP
client and one server framework) would choose a runtime for every Rust
application and put a second copy of each decision beside Python's.

## Decisions

### 1. The decisions are in the core, for both languages

Where a `did:web` is fetched from, what a status means, how long an
answer may be cached, whether a continuity twin backs a served document,
how a `did:plc` head becomes a document, and what a shelf takes in are
functions of `fastatp-core` (`resolve`, `shelf`, `plc`). They take what
was fetched and answer; none of them fetches.

Python's resolvers and `DIDServer` now ask them. Their sockets, caches,
Pydantic documents, exceptions and messages are what they were.

### 2. A resolver takes a `Fetch`; a server answers a `Request`

In the `fastatp` crate a resolver is given a `Fetch`, a trait with one
method (an HTTP GET), and a server is a value with an async `handle`
method from a `Request` to a `Response`. Neither opens a socket, and both
are awaited on whatever runtime the application runs. So these types
need no runtime of their own, a server is tested with no network, and an
application on any HTTP stack can carry them.

### 3. reqwest and axum are features, on by default

- `http` gives `resolver::HttpFetch`, a `Fetch` on reqwest with rustls: no
  redirects followed, a time limit, a cap on what is read.
  It also gives `source::WebSocketSource`, a follower's WebSocket on
  tokio-tungstenite (decision 4).
- `axum` gives `DidServer::router`, the server as an `axum::Router`.

They are the stacks most Rust applications already run, which is why they
are the ones offered. Both run on tokio, so an application that keeps
either is a tokio application; one that turns them off implements `Fetch`
or calls `handle` from what it has. The application binds the listener
and owns the runtime in every case. (ADR 0015 revises this: the `axum`
feature also serves, on the application's runtime.)

Both are on by default, as `sqlite` is. `cargo add fastatp` should give
what `pip install fastatp` gives: a peer that stores, resolves and serves
with nothing else to choose. A peer in production runs on a Linux server,
a NAS or a small board, where a build toolchain is ordinary. The cases
the defaults do not fit (a target with no C compiler, another HTTP stack
or runtime) are special cases whose builders know they are, and the
crate's README says what each needs: `default-features = false` and the
features wanted.

This revises decision 3 of ADR 0007, which said the crate depends on no
async runtime. As installed by default it now depends on tokio, through
these two features. What still holds, with the features on or off, is
narrower: the types that decide (identities, repos, resolvers, a
server's `handle`) open no socket, call no runtime and start none, and
with the defaults off the crate depends on no runtime at all.

TLS for `http` is rustls with its default provider, which needs a C
compiler to build. That is a transport dependency of an optional feature, not a FastATP primitive: nothing
FastATP signs or verifies goes through it.

### 4. A firehose is a stream of frames, and what runs is plain tokio

The peer server follows the same split. What it answers (which paths are
routes, which parameters each needs, how a list is paged, the firehose
frame bodies and the words of every refusal) is in the core
(`fastatp_core::serve`, and the frame bodies in `sync`), and Python's
`PeerServer` asks it. In the crate, `PeerServer::handle` answers a
request, and `PeerServer::subscribe` answers with a `Subscription`: the
frames to send, one at a time, from `next()`. Neither calls a runtime, so
a firehose can be carried over anything that moves bytes, and is tested
with no socket.

A cursor is a repo's seq: one counter per repo, kept in its head store, so
it survives a restart and only ever grows. It can skip numbers a follower
never sees (a writer in another process took them), so a follower resumes
after the last seq it saw and does not expect the next to be one more. The
backfill a cursor replays from is kept in memory by the serving process
and is gone when it stops. A cursor older than what is kept is not
replayed: the subscriber is told (`OutdatedCursor`), sent the head as a
`#sync`, and fetches the whole repo from the checkpoint route.

A subscriber's queue is bounded. One that reads too slowly is dropped,
not waited for: it gets what it was already given, then a
`ConsumerTooSlow` error frame, and reconnects with its cursor.

Where something has to run (a WebSocket per subscriber; a follower's
WebSocket, its timeout and its wait before reconnecting; background
tasks for following later), the code is written on tokio
directly, behind the default-on feature that already means tokio (`axum`
for serving, `http` for fetching and following). There is no runtime-neutral layer for
spawning or sleeping and no feature named for the runtime: an ordinary
peer is a tokio application, and a builder on another transport keeps
the deciding part and writes its own loop, which it would have to do
anyway. Following has the same split as serving: a mirror is fed frames
and calls no runtime, and a `FrameSource` is what brings them. The one
shipped, `WebSocketSource`, is under `http`.

### 5. No hostname is shipped

`PlcResolver::new` takes the directory to ask. There is no default
directory, no default shelf and no module-level resolver in the crate:
which service to ask is the operator's to say (the anti-registry rule).

## Consequences

- A refusal reads the same from either language's resolver or shelf,
  because one function made it. The cross tests run both over real
  sockets (`tests/test_cross_net.py`).
- `Fetch`, `Resolver`, `Request`, `Response` and the feature names are
  under the crate's grow-only promise from the release that ships them.
- Concurrent resolutions of one DID are not coalesced in Rust as they are
  in Python: without a runtime there is no task to share. Each fetches,
  and the cache holds the answer for the next.
- `PeerServer`, `Subscription`, `RepoHandle`, `Hosting`, `CallerResolver`
  and `ResolvedCaller` join the names under the grow-only promise.
- A Rust peer server names no caller until it is given a
  `CallerResolver`, so its gated repos refuse everyone: the doorman fails
  closed. The resolver that names a caller by its WireGuard tunnel
  address comes with the private channel.
