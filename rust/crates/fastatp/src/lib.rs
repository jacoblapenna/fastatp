//! FastATP for Rust: signed records between sovereign peers on atproto.
//!
//! This is the crate a Rust application depends on. It is the Rust front end
//! of [FastATP](https://fastatp.com); the Python package `fastatp` is the
//! other, and the two carry the same version.
//!
//! Today it offers the atproto wire format: [`cid`], [`tid`], [`dagcbor`] and
//! [`car`]. The rest of a peer (repos, signing, identity, servers) arrives
//! here release by release. Within a minor version this crate's API only
//! grows.
//!
//! ```
//! use fastatp::cid::Cid;
//! use fastatp::dagcbor::{decode, encode, Value};
//!
//! let record = Value::map(vec![("text", Value::String("hello".into()))]);
//! let bytes = encode(&record).unwrap();
//! assert_eq!(decode(&bytes).unwrap(), record);
//!
//! // a record's address is the hash of its bytes
//! let cid = Cid::from_dag_cbor(&bytes);
//! assert_eq!(Cid::parse(&cid.to_string()).unwrap(), cid);
//! ```

pub use fastatp_core::{car, cid, dagcbor, tid};
