# fastatp-core

The protocol logic of [FastATP](https://fastatp.com): atproto's wire
format (CID, TID, DAG-CBOR, MST, CAR, signed commits), keys and
signatures, and did:web continuity chains. It opens no socket, and builds
for native targets and `wasm32`.

**Depend on [`fastatp`](https://crates.io/crates/fastatp) instead** unless
you are building a FastATP front end. `fastatp` is the crate for
applications, and it pins the `fastatp-core` it was released with.

Everything else is at [fastatp.com](https://fastatp.com).
