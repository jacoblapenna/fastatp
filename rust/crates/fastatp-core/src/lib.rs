//! The protocol logic of [FastATP](https://fastatp.com), proven against the
//! atproto interop vectors.
//!
//! **Applications should depend on the `fastatp` crate**, which is built on
//! this one and pins the version it was released with. This crate is what
//! FastATP's front ends share: the Rust crate, the Python package and the
//! browser peer. Its API has no stability promise and can change in any
//! release; `fastatp`'s only grows within a minor version.
//!
//! Scope: canonical DAG-CBOR, CIDv1, TID, MST with record-proof paths, signed
//! commit v3, CARv1, a present-state repo, keys and signatures, and did:web
//! continuity chains. It is socket-free and target-agnostic (native and
//! wasm32). Signing goes through the [`crypto::Signer`] trait: a software
//! signer natively; WebCrypto in the browser bindings, so a pen never exists
//! in linear memory.

pub mod car;
pub mod challenge;
pub mod cid;
pub mod commit;
pub mod continuity;
pub mod crypto;
pub mod dagcbor;
pub mod mst;
pub mod repo;
pub mod tid;
pub mod varint;
