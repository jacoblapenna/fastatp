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
//! This is the engine FastATP's front ends share: the `fastatp` crate, the
//! browser peer and the Python package, which runs on it one module at a
//! time (ADR 0005).
//!
//! Scope: canonical DAG-CBOR, CIDv1, TID, MST with record-proof paths, signed
//! commit v3, CARv1, a present-state repo, keys and signatures, did:web
//! continuity chains and did:plc audit logs, which DID a handle names and
//! whether its document claims it back, whether a document is a lexicon
//! and a record is valid for it, the overlay address a WireGuard key
//! derives, and what a resolver, a shelf, a
//! doorman and a peer server decide (where to fetch, who is admitted, which
//! routes are answered and how a refusal reads). It is socket-free and
//! target-agnostic (native and wasm32). Signing goes through the
//! [`crypto::Signer`] trait: a software signer natively; WebCrypto in the
//! browser bindings, so a pen never exists
//! in linear memory.

pub mod allowed;
pub mod authz;
pub mod car;
pub mod challenge;
pub mod cid;
pub mod commit;
pub mod continuity;
pub mod crypto;
pub mod dagcbor;
pub mod doorman;
pub mod handle;
pub mod lexicon;
pub mod mst;
pub mod plc;
pub mod policy;
#[cfg(feature = "pq-tunnel")]
pub mod pq_tunnel;
pub mod repo;
pub mod resolve;
pub mod serve;
pub mod shelf;
pub mod sync;
pub mod syntax;
pub mod tid;
pub mod unsigned;
pub mod varint;
pub mod wireguard;
