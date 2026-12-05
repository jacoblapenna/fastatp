# fastatp

Signed records between sovereign peers on atproto (AT Protocol). This is
the Rust front end of [FastATP](https://fastatp.com); the Python package
[`fastatp`](https://pypi.org/project/fastatp/) is the other, and the two
carry the same version.

```sh
cargo add fastatp
```

Today the crate offers the atproto wire format: CIDs, TIDs, canonical
DAG-CBOR and CAR files, checked against the atproto interop vectors. The
rest of a peer (repos, signing, identity, servers) arrives release by
release.

```rust
use fastatp::cid::Cid;
use fastatp::dagcbor::{decode, encode, Value};

let record = Value::map(vec![("text", Value::String("hello".into()))]);
let bytes = encode(&record).unwrap();
assert_eq!(decode(&bytes).unwrap(), record);

// a record's address is the hash of its bytes
let cid = Cid::from_dag_cbor(&bytes);
```

Within a minor version this crate's API only grows.

Everything else, including what FastATP is for and how peers work, is at
[fastatp.com](https://fastatp.com).
