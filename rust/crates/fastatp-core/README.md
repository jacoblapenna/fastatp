# fastatp-core

The protocol logic of [FastATP](https://fastatp.com): atproto's wire
format (CID, TID, DAG-CBOR, MST, CAR, signed commits), keys and
signatures, did:web continuity chains, and did:plc audit logs. It opens no socket. It builds
for native targets, and for `wasm32` with `--no-default-features` (the
default `rand` feature generates keys from OS randomness, which a browser
does not have).

**Depend on [`fastatp`](https://crates.io/crates/fastatp) where you can.**
It is the crate for applications: its API only grows within a minor
version, and it pins the exact `fastatp-core` it was released with. Today
`fastatp` offers the wire format (CID, TID, DAG-CBOR, CAR); repos, signing
and continuity move into it release by release.

This crate makes no such promise. Its API can change in any release,
patch releases included. If you need something `fastatp` does not offer
yet, depend on this crate and pin the exact version you tested with, with
an `=` requirement (`cargo add fastatp-core@=X.Y.Z`).

Everything else is at [fastatp.com](https://fastatp.com).
