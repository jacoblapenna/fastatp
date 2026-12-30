//! Checking a record proof: signed mail, verified by whoever holds it.
//!
//! A proof ([`Repo::prove`](crate::repo::Repo::prove)) is a record, the
//! path through its repo's tree, and the signed commit at the top. To
//! check one is to resolve the DID the commit names, verify the commit's
//! signature under one of that document's signing keys, and follow the
//! tree down to the record. Nothing is asked of the peer that made it.
//!
//! The document is the one the resolver gives now. After the signer replaces
//! its key, a proof saved earlier is refused under its new document. To check
//! it later, save the document with the proof and give a [`Resolver`] that
//! returns it. FastATP's `docs/KEEPING-PROOFS.md` has an example.
//!
//! ```
//! use fastatp::dagcbor::Value;
//! use fastatp::identity::Identity;
//! use fastatp::proof::{self, Expect};
//! use fastatp::resolver::KeyResolver;
//!
//! # pollster::block_on(async {
//! let mut alice = Identity::builder().bootstrap().await?;
//! let note = Value::map(vec![("text", Value::from("hello"))]);
//! alice.repo_mut().put_record("com.example.note", "first", note).await?;
//! let mail = alice.repo().prove("com.example.note", "first")?;
//!
//! // anyone, anywhere, later: alice is not asked
//! let expect = Expect::any().signer(alice.did());
//! let read = proof::verify(&mail, &KeyResolver, expect).await?;
//! assert_eq!(read.rkey, "first");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```

use fastatp_core::repo::Proof;
use thiserror::Error;

pub use fastatp_core::repo::{
    NewestRecord, ProofError, VerifiedAbsence, VerifiedNewest, VerifiedRecord,
};

use crate::crypto::{AcceptedAlgorithms, Algorithm};
use crate::resolver::{signing_keys, KeysError, ResolveError, Resolver};

/// What the caller requires of a proof beyond its being sound.
#[derive(Debug, Clone, Copy, Default)]
pub struct Expect<'a> {
    signer: Option<&'a str>,
    path: Option<&'a str>,
    accepted: Option<&'a AcceptedAlgorithms>,
}

impl<'a> Expect<'a> {
    /// Any signer, and the one record the proof carries.
    pub fn any() -> Self {
        Self::default()
    }

    /// The DID that must have signed. Without it a sound proof from any
    /// DID verifies, and the caller reads who signed from the answer.
    pub fn signer(mut self, did: &'a str) -> Self {
        self.signer = Some(did);
        self
    }

    /// The record to read, as `collection/rkey`. Without it the proof must
    /// carry exactly one record. [`verify_absent`] and [`verify_newest`]
    /// are told what to look for directly and do not read this.
    pub fn path(mut self, path: &'a str) -> Self {
        self.path = Some(path);
        self
    }

    /// The record-signing algorithms to accept, in place of the default,
    /// which is what atproto verifies (ADR 0009). A key of any other
    /// algorithm is never tried: a signer whose document offers no key of
    /// an accepted one is refused as
    /// [`VerifyError::AlgorithmNotAccepted`].
    pub fn accepting(mut self, algorithms: &'a AcceptedAlgorithms) -> Self {
        self.accepted = Some(algorithms);
        self
    }
}

/// Why a proof was refused.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// The proof itself: malformed, a signature that does not verify, or
    /// no such record under the signed root.
    #[error(transparent)]
    Proof(#[from] ProofError),
    /// The proof is sound or not, but it is not from who was expected.
    #[error("expected signer {expected:?}, proof signed by {signer:?}")]
    SignerMismatch {
        /// The DID the caller asked for.
        expected: String,
        /// The DID the proof's commit names.
        signer: String,
    },
    /// No document could be had for the signer, so nothing was checked.
    #[error(transparent)]
    Unresolved(ResolveError),
    /// The signer's document is not one to check a signature against: it
    /// is for another DID, or names no usable signing key.
    #[error("{0}")]
    BadDocument(String),
    /// The signer signs its records with an algorithm the caller has not
    /// chosen to accept ([`Expect::accepting`]), so no signature was
    /// looked at.
    #[error(
        "{signer}: signs its records with {}, which this peer has not chosen to accept",
        .algorithm.name()
    )]
    AlgorithmNotAccepted {
        /// The DID the proof's commit names.
        signer: String,
        /// The algorithm of its signing key.
        algorithm: Algorithm,
    },
}

/// Verify a record proof and read its record.
///
/// The commit names its signer; `resolver` finds that DID's document (a
/// `did:key` is read from its own name), and the signature must verify
/// under one of the document's signing keys. A rotation key is never one
/// of them. The answer names the signer, so a caller that passed no
/// expected signer decides what that DID may say.
pub async fn verify<R: Resolver + ?Sized>(
    proof: &[u8],
    resolver: &R,
    expect: Expect<'_>,
) -> Result<VerifiedRecord, VerifyError> {
    Ok(verify_detailed(proof, resolver, expect).await?.0)
}

/// As [`verify`], and also the algorithm of the key the commit's
/// signature verified under: what a caller asks
/// [`Algorithm::deprecated_successor`] of, to learn whether the signer
/// should be rotating.
pub async fn verify_detailed<R: Resolver + ?Sized>(
    proof: &[u8],
    resolver: &R,
    expect: Expect<'_>,
) -> Result<(VerifiedRecord, Algorithm), VerifyError> {
    let (opened, algorithm) = signed(proof, resolver, expect).await?;
    Ok((opened.record(expect.path)?, algorithm))
}

/// Verify a proof that a repo holds no record at `path`
/// (`collection/rkey`), made by
/// [`Repo::prove_absent`](crate::repo::Repo::prove_absent).
///
/// The commit is checked exactly as [`verify`] checks it: its signer's
/// document is resolved and its signature must verify under one of that
/// document's signing keys. Then the tree is followed from the signed
/// root down to where the record would be, and every node on the way must
/// have come with the proof. A node that did not is an error
/// ([`ProofError::AbsenceNotWitnessed`]), never absence; a record found
/// there is [`ProofError::Present`].
///
/// The answer is about one commit: it names the signer, the `rev` and the
/// tree root. It does not say the repo has no newer commit. A caller
/// deciding whether something was taken back compares the `rev` with the
/// one it saw the record at, and with how recent it needs the word to be.
///
/// ```
/// use fastatp::dagcbor::Value;
/// use fastatp::identity::Identity;
/// use fastatp::proof::{self, Expect};
/// use fastatp::resolver::KeyResolver;
///
/// # pollster::block_on(async {
/// let mut alice = Identity::builder().bootstrap().await?;
/// let note = Value::map(vec![("text", Value::from("hello"))]);
/// alice.repo_mut().put_record("com.example.note", "first", note).await?;
/// alice.repo_mut().delete_record("com.example.note", "first").await?;
/// let gone = alice.repo().prove_absent("com.example.note", "first")?;
///
/// let expect = Expect::any().signer(alice.did());
/// let absent = proof::verify_absent(&gone, "com.example.note/first", &KeyResolver, expect).await?;
/// assert_eq!(absent.rev, alice.repo().rev());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
pub async fn verify_absent<R: Resolver + ?Sized>(
    proof: &[u8],
    path: &str,
    resolver: &R,
    expect: Expect<'_>,
) -> Result<VerifiedAbsence, VerifyError> {
    Ok(verify_absent_detailed(proof, path, resolver, expect)
        .await?
        .0)
}

/// As [`verify_absent`], and also the algorithm of the key the commit's
/// signature verified under, as [`verify_detailed`] answers it for a
/// record: a caller that turns away a deprecated key's records can turn
/// away its deletions too.
pub async fn verify_absent_detailed<R: Resolver + ?Sized>(
    proof: &[u8],
    path: &str,
    resolver: &R,
    expect: Expect<'_>,
) -> Result<(VerifiedAbsence, Algorithm), VerifyError> {
    let (opened, algorithm) = signed(proof, resolver, expect).await?;
    Ok((opened.absent(path)?, algorithm))
}

/// Verify a proof of the newest `limit` records of `collection`, made by
/// [`Repo::prove_newest`](crate::repo::Repo::prove_newest) or answered by a
/// host at
/// [`GET_NEWEST_RECORDS_PATH`](crate::server::GET_NEWEST_RECORDS_PATH).
/// Ask with the `limit` and `before` the proof was asked for with.
///
/// The commit is checked exactly as [`verify`] checks it. Then the signed
/// tree is read from its last key back, and the answer holds what a read of
/// the whole repo would find: a record left out, or a tree node where one
/// could be, is an error ([`ProofError::RecordLeftOut`],
/// [`ProofError::NewestNotWitnessed`]), never a shorter answer. `more`
/// comes from the tree too, not from whoever sent the proof.
///
/// "Newest" is by record key, the last first, which is by time when the
/// keys are TIDs and not otherwise. And the answer is about one commit: a
/// host can still give an old one. Keep the `rev` of what was read last and
/// compare.
///
/// ```
/// use fastatp::dagcbor::Value;
/// use fastatp::identity::Identity;
/// use fastatp::proof::{self, Expect};
/// use fastatp::resolver::KeyResolver;
///
/// # pollster::block_on(async {
/// let mut alice = Identity::builder().bootstrap().await?;
/// for (rkey, text) in [("a", "one"), ("b", "two"), ("c", "three")] {
///     let note = Value::map(vec![("text", Value::from(text))]);
///     alice.repo_mut().put_record("com.example.note", rkey, note).await?;
/// }
/// let mail = alice.repo().prove_newest("com.example.note", 2, None)?;
///
/// let expect = Expect::any().signer(alice.did());
/// let read =
///     proof::verify_newest(&mail, "com.example.note", 2, None, &KeyResolver, expect).await?;
/// assert_eq!(read.records[0].record.get("text"), Some(&Value::from("three")));
/// assert!(read.more); // "one" is there too
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
pub async fn verify_newest<R: Resolver + ?Sized>(
    proof: &[u8],
    collection: &str,
    limit: usize,
    before: Option<&str>,
    resolver: &R,
    expect: Expect<'_>,
) -> Result<VerifiedNewest, VerifyError> {
    let read = verify_newest_detailed(proof, collection, limit, before, resolver, expect);
    Ok(read.await?.0)
}

/// As [`verify_newest`], and also the algorithm of the key the commit's
/// signature verified under, as [`verify_detailed`] answers it for one
/// record.
pub async fn verify_newest_detailed<R: Resolver + ?Sized>(
    proof: &[u8],
    collection: &str,
    limit: usize,
    before: Option<&str>,
    resolver: &R,
    expect: Expect<'_>,
) -> Result<(VerifiedNewest, Algorithm), VerifyError> {
    let (opened, algorithm) = signed(proof, resolver, expect).await?;
    Ok((opened.newest(collection, limit, before)?, algorithm))
}

/// Open a proof and verify its commit's signature under a signing key of
/// the DID the commit names. What the tree under that commit holds is the
/// caller's next question.
async fn signed<R: Resolver + ?Sized>(
    proof: &[u8],
    resolver: &R,
    expect: Expect<'_>,
) -> Result<(Proof, Algorithm), VerifyError> {
    // the proof is opened far enough to name its commit; nothing in it is
    // trusted until that commit's signature verifies
    let opened = Proof::open(proof)?;
    let signer = opened.commit.did.as_str();
    if let Some(expected) = expect.signer {
        if signer != expected {
            return Err(VerifyError::SignerMismatch {
                expected: expected.to_owned(),
                signer: signer.to_owned(),
            });
        }
    }
    let default = AcceptedAlgorithms::default();
    let accepted = expect.accepted.unwrap_or(&default);
    let keys = signing_keys(resolver, signer, accepted)
        .await
        .map_err(|error| match error {
            KeysError::Unresolved(error) => VerifyError::Unresolved(error),
            KeysError::BadDocument(reason) => VerifyError::BadDocument(reason),
            KeysError::NotAccepted(algorithm) => VerifyError::AlgorithmNotAccepted {
                signer: signer.to_owned(),
                algorithm,
            },
        })?;
    let Some(proved) = keys.iter().find(|key| opened.commit.verify(*key)) else {
        return Err(ProofError::SignatureInvalid.into());
    };
    let algorithm = proved.algorithm();
    Ok((opened, algorithm))
}
