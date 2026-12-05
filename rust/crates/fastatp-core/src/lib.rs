//! The protocol logic of [FastATP](https://fastatp.com), proven against the
//! atproto interop vectors.
//!
//! **Applications should depend on the `fastatp` crate where they can.** It
//! is built on this one, pins the version it was released with, and its API
//! only grows within a minor version. Today it offers the wire format (CID,
//! TID, DAG-CBOR, CAR); the rest of this crate moves into it release by
//! release. This crate's own API has no stability promise and can change in
//! any release, so pin it exactly if you depend on it.
//!
//! This is the engine FastATP's front ends share. The `fastatp` crate and
//! the browser peer run on it today. The Python package is still its own
//! implementation, checked against the same vectors, and moves onto this
//! core one module at a time (ADR 0005).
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
