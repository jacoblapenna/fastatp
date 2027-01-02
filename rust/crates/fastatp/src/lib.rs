//! FastATP for Rust: signed records between sovereign peers on atproto.
//!
//! This is the crate a Rust application depends on. It is the Rust front end
//! of [FastATP](https://fastatp.com); the Python package `fastatp` is the
//! other, and the two carry the same version.
//!
//! What is here today:
//!
//! - [`identity`]: mint an identity as a `did:key` or a `did:web` with a
//!   continuity chain, and rotate its keys. Given a state directory it is
//!   minted once and loaded on every later run; without one it lasts as
//!   long as the process.
//! - [`repo`]: the signed repository of records a DID publishes.
//! - [`resolver`]: from a DID to the document that names its keys, for
//!   `did:key`, `did:plc` and `did:web`, and a wrapper
//!   ([`ContinuityResolver`](resolver::ContinuityResolver)) that checks a
//!   `did:web`'s continuity chain. The
//!   `http` feature (on by default) brings an HTTP client; without it you
//!   bring yours.
//! - [`handle`]: from a handle such as `alice.com` to the DID it stands
//!   for, only when the domain and the DID's document agree. With the
//!   `http` feature, DNS is asked through the system's own resolver.
//! - [`server`]: a DID server for a peer's documents and chain (and a
//!   shelf for other people's), and a peer server that hosts repos and
//!   serves them over the sync routes and a firehose. A server answers
//!   requests; the `axum` feature (on by default) makes it a router, the
//!   firehose a WebSocket, and serves it on a port with `serve`.
//!   A browser gate lets a peer server name a browser by a signed,
//!   single-use knock, with no login, and the browser peer's built
//!   files are served from a directory you name.
//! - `app` (with the `http` feature): `PeerApp`, a peer as an
//!   application. It writes records, follows other peers, and hands
//!   the records that verified to the handler registered for their type.
//!   It admits and evicts other peers, and follows a repo an attestation
//!   points at. `call` writes a request record and waits for the record
//!   that answers it, and an app can take in record proofs pushed to it.
//! - [`authz`]: who may reach a peer, as signed capability records, and
//!   the WireGuard peer list that enforces them. A grant is a record and
//!   then a peer on the interface; a revocation is the record gone.
//! - [`mirror`]: a verified copy of another peer's repo, kept from the
//!   firehose frames and checkpoints it is fed.
//! - [`source`]: where a mirror's frames come from. With the `http`
//!   feature, `WebSocketSource` reads a
//!   firehose over a WebSocket and reconnects from the cursor it reached.
//! - [`proof`]: checking a record proof against a resolver: signed mail,
//!   verified by whoever holds it.
//! - [`lexicon`]: a struct that is a record type, with
//!   `#[derive(Lexicon)]` (the `derive` feature), and a catalog of lexicon
//!   documents that says whether a record is valid for one.
//! - [`policy`]: the decisions a builder can take over, by name.
//! - [`storage`]: where a repo is kept. SQLite is built in (the `sqlite`
//!   feature, on by default), memory is for tests, and three small traits
//!   put it in your own database.
//! - [`crypto`]: the [`Signer`](crypto::Signer) a peer signs with, in memory or
//!   in hardware, and keys as DID documents carry them.
//! - the atproto wire format: [`cid`], [`tid`], [`dagcbor`], [`car`], and
//!   [`json`] for records as JSON.
//!
//! Within a minor version this crate's API only grows.
//!
//! A peer written in Rust and one written in Python keep the same files:
//! the same state directory and the same SQLite tables. A device can switch
//! from one to the other with no migration.
//!
//! The crate starts no async runtime: its futures are `Send`, and you
//! await them on yours. The default features `http` and `axum` are built
//! on tokio, so a peer that keeps them runs on tokio. Identities, repos,
//! and what a resolver or a server decides call no runtime, so with the
//! defaults off any runtime will do.
//!
//! ```
//! use fastatp::dagcbor::Value;
//! use fastatp::identity::Identity;
//!
//! # pollster::block_on(async {
//! // an ephemeral did:key peer; give a domain and a state_dir for a durable one
//! let mut alice = Identity::builder().bootstrap().await?;
//!
//! let note = Value::map(vec![("text", Value::from("hello"))]);
//! alice.repo_mut().put_record("com.example.note", "first", note).await?;
//!
//! // signed mail: a proof anyone can check with alice's public key alone
//! let proof = alice.repo().prove("com.example.note", "first")?;
//! # assert!(!proof.is_empty());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```

/// The Lexicon string formats (did, handle, at-identifier, nsid, tid,
/// record-key, uri, datetime, language, cid, at-uri) and the grapheme
/// count behind `maxGraphemes`: the checks a lexicon runs, for a builder
/// to run wherever else they need one.
pub use fastatp_core::syntax;
pub use fastatp_core::{car, cid, dagcbor, tid};

#[cfg(feature = "http")]
pub mod app;
pub mod authz;
mod durable;
pub mod handle;
#[cfg(feature = "http")]
mod http_client;
pub mod identity;
pub mod json;
pub mod lexicon;
pub mod mirror;
pub mod policy;
pub mod proof;
pub mod repo;
pub mod resolver;
#[cfg(any(feature = "http", feature = "axum"))]
mod sealed;
pub mod server;
#[cfg(feature = "http")]
mod shelve;
mod signer;
pub mod source;
pub mod storage;
#[cfg(feature = "tpm")]
pub mod tpm;
#[cfg(feature = "tunnel")]
pub mod tunnel;

pub use signer::BoxFuture;

/// The axum every router here is built with, for an application that
/// mounts one in routes of its own: the same version, with nothing to
/// match by hand.
#[cfg(feature = "axum")]
pub use axum;

/// Keys and signatures: the pen a peer signs with, public keys as a DID
/// document carries them, and the algorithms FastATP knows.
pub mod crypto {
    pub use crate::signer::{HardwareSigner, Signer};
    pub use fastatp_core::crypto::{
        decode_did_key, decode_ecdsa_did_key, decode_ecdsa_multikey, decode_multikey,
        encode_did_key, encode_multikey, sign_message, verify_any, verify_signature,
        AcceptedAlgorithms, Algorithm, AnyPrivateKey, AnyPublicKey, CryptoError, Curve, PrivateKey,
        PublicKey, COMMIT_CONTEXT, POST_QUANTUM_SIGNING_ALGORITHM, ROTATION_ALGORITHM,
        SIGNING_ALGORITHM,
    };
}

/// DID documents and the continuity chain that makes a `did:web`
/// self-certifying.
pub mod did {
    pub use fastatp_core::continuity::{
        rotation_key_hash, Chain, ChainPage, ContinuityError, Document, DocumentBuilder, Service,
        VerificationMethod, PDS_SERVICE_ID, PDS_SERVICE_TYPE,
    };

    #[cfg(feature = "http")]
    pub use crate::shelve::{shelve_chain, ShelveError};
}

/// A repo's signed commit.
pub mod commit {
    pub use fastatp_core::commit::{Commit, CommitError};
}
