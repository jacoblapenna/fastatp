# fastatp

Signed records between sovereign peers on atproto (AT Protocol). This is
the Rust front end of [FastATP](https://fastatp.com); the Python package
[`fastatp`](https://pypi.org/project/fastatp/) is the other, and the two
carry the same version.

```sh
cargo add fastatp
```

Today the crate offers identities (a `did:key`, or a `did:web` with a
continuity chain and post-quantum rotation keys), the signed repository a
DID publishes, and storage for it: SQLite built in, memory for tests, or
your own database behind three small traits. Under those sit the atproto
wire format: CIDs, TIDs, canonical DAG-CBOR and CAR files, checked against
the atproto interop vectors. Servers, resolvers and following arrive
release by release.

```rust
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;

// mint on the first run, load on every later one
let mut alice = Identity::builder()
    .domain("alice.example")
    .state_dir("state")
    .bootstrap()
    .await?;

let note = Value::map(vec![("text", Value::from("hello"))]);
alice.repo_mut().put_record("com.example.note", "first", note).await?;

// signed mail: a proof anyone can check with alice's public key alone
let proof = alice.repo().prove("com.example.note", "first")?;
```

A Rust peer and a Python peer keep the same files, so a device can switch
from one to the other with no migration. The crate brings no async runtime:
its futures run on yours.

The `sqlite` feature is on by default and compiles SQLite in. To bring
your own database and leave it out:

```sh
cargo add fastatp --no-default-features
```

Within a minor version this crate's API only grows.

Everything else, including what FastATP is for and how peers work, is at
[fastatp.com](https://fastatp.com).
