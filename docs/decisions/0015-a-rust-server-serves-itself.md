# 0015: A Rust server serves itself

- Date: 2026-12-22
- Status: accepted
- Tenets served: transport-agnostic core (5); ship primitives, not
  applications (4)

## Problem

ADR 0008 decision 3 gave the `axum` feature a router and left the rest to
the application: "The application binds the listener and owns the runtime
in every case." In practice that meant every Rust peer added axum's
server features and tokio's network runtime to its own `Cargo.toml`, at
versions that had to match the crate's, and wrote the same lines to bind
a port and serve on it. Every example carried them, and a builder who
forgot the connect info a doorman needs to name a caller by address got a
server that named no one. Python serves with `server.run(port=)`. The
gap was the crate's, not the builder's.

## Decision

The `axum` feature also serves. `PeerServer`, `DidServer` and `PeerApp`
each gain `serve(addr)`, which binds and serves until the server stops,
and `start(addr)`, which does it in the background and answers with a
`server::Serving`: where it is served, its firehose URL (a peer
server's or an app's; a DID server has no firehose), `wait` and `stop`.
Cancelling `serve` or `wait` stops the server; dropping a `Serving`
leaves it running. `Serving::start` and `Serving::on` serve any router, an
application's own routes included, on an address or on a listener
already open. Requests carry the address they came from. A peer server's
account is announced before it serves, as Python's `serve` does.
`authz::Reconciler::run(interval)` is the reconcile loop beside it. The
crate re-exports `axum`, so an application that mounts a router in its
own routes uses the same version without matching it by hand.

This revises the sentence of ADR 0008 decision 3 quoted above. What
still holds: `fastatp-core` opens no socket (tenet 5 binds the signing
core), the types that decide (identities, repos, resolvers, a server's
`handle`) call no runtime, the crate starts no runtime of its own (these
calls run on the application's), and nothing listens until the
application asks. `router()` stays for an application on its own stack,
and with `axum` off the crate listens on no port (the `http` feature
still connects out, to resolve and to follow).

## Consequences

- The `axum` feature compiles axum's HTTP/1 server and tokio's network
  runtime, which an application that served it already compiled.
- `Serving`, the `serve` and `start` methods, `Reconciler::run`, the
  re-export of `axum` and `PeerServerError::Io` join the names under the
  crate's grow-only promise. A major release of axum is now a breaking
  release of `fastatp`, as it already was through `router()`.
- A Rust reconcile loop logs a failed reconcile and tries again at the
  next interval; Python's ends on the error. An interval under a second
  is taken as a second, so a zero does not spin.
