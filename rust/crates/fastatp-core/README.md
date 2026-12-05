# fastatp-core

The protocol logic of [FastATP](https://fastatp.com): atproto's wire
format (CID, TID, DAG-CBOR, MST, CAR, signed commits), keys and
signatures, and did:web continuity chains. It opens no socket, and builds
for native targets and `wasm32`.

**Depend on [`fastatp`](https://crates.io/crates/fastatp) instead** unless
you are building a FastATP front end. `fastatp` is the crate for
applications: its API only grows within a minor version, and it pins the
exact `fastatp-core` it was released with.

This crate makes no such promise. Its API can change in any release,
patch releases included, so if you do depend on it, pin it exactly
(`fastatp-core = "=0.4.1"`).

Everything else is at [fastatp.com](https://fastatp.com).
