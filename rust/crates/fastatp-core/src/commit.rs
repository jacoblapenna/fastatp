//! Signed repository commits: what `fastatp.repo.commit` serves to Python.
//!
//! A commit is the signed root of the repo: `{did, version: 3, data: <MST
//! root CID>, rev: <TID>, prev: null}` plus `sig`, the signature over the
//! canonical DAG-CBOR of the unsigned object: compact low-S ECDSA, as
//! atproto requires, or an ML-DSA-87 signature made under the commit context
//! when the builder chose a post-quantum pen (ADR 0009). Present-state repos
//! never point `prev` at an older commit — there is no walkable history
//! chain.

use thiserror::Error;

use crate::cid::Cid;
use crate::crypto::{verify_signature, AnyPublicKey, CryptoError, PublicKey, Signer};
use crate::dagcbor::{self, Value};
use crate::tid;

pub const COMMIT_VERSION: i64 = 3;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CommitError {
    #[error("commit must be a map")]
    NotAMap,
    /// Carries what the commit said its version was.
    #[error("unsupported commit version")]
    BadVersion(Value),
    #[error("commit is missing field '{0}'")]
    MissingField(&'static str),
    #[error("commit field has the wrong type")]
    BadFieldType,
    #[error("invalid did: {0:?}")]
    BadDid(String),
    #[error("invalid rev: {0}")]
    BadRev(#[from] tid::TidError),
    #[error("{0}")]
    DagCbor(#[from] dagcbor::DagCborError),
    #[error("signer error: {0}")]
    Signer(#[from] CryptoError),
}

/// Minimal did syntax check (`did:<method>:<identifier>`), matching the
/// shape `fastatp.lex.types.validate_did` enforces on the commit path.
fn validate_did(did: &str) -> Result<(), CommitError> {
    let mut parts = did.splitn(3, ':');
    let (scheme, method, ident) = (parts.next(), parts.next(), parts.next());
    let method_ok = method.is_some_and(|m| {
        !m.is_empty()
            && m.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    });
    let ident_ok = ident.is_some_and(|i| !i.is_empty());
    if scheme != Some("did") || !method_ok || !ident_ok {
        return Err(CommitError::BadDid(did.to_owned()));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub did: String,
    pub data: Cid,
    pub rev: String,
    pub sig: Vec<u8>,
    pub version: i64,
    pub prev: Option<Cid>,
}

impl Commit {
    fn unsigned_value(&self) -> Value {
        Value::map(vec![
            ("did", Value::String(self.did.clone())),
            ("rev", Value::String(self.rev.clone())),
            ("data", Value::Link(self.data.clone())),
            (
                "prev",
                match &self.prev {
                    Some(c) => Value::Link(c.clone()),
                    None => Value::Null,
                },
            ),
            ("version", Value::Integer(self.version)),
        ])
    }

    pub fn to_value(&self) -> Value {
        let Value::Map(mut entries) = self.unsigned_value() else {
            unreachable!("unsigned_value is a map");
        };
        entries.push(("sig".to_owned(), Value::Bytes(self.sig.clone())));
        Value::Map(entries)
    }

    /// The bytes the signature is over: the commit without `sig`.
    pub fn unsigned_dag_cbor(&self) -> Vec<u8> {
        dagcbor::encode(&self.unsigned_value()).expect("commit shape is always encodable")
    }

    pub fn to_dag_cbor(&self) -> Vec<u8> {
        dagcbor::encode(&self.to_value()).expect("commit shape is always encodable")
    }

    pub fn cid(&self) -> Cid {
        Cid::from_dag_cbor(&self.to_dag_cbor())
    }

    /// Verify the commit signature (compact low-S; high-S and DER rejected).
    pub fn verify(&self, public_key: &PublicKey) -> bool {
        verify_signature(public_key, &self.unsigned_dag_cbor(), &self.sig)
    }

    /// Verify the commit signature under a key of any algorithm the core
    /// implements (ADR 0009): an ECDSA key as [`Commit::verify`] does, an
    /// ML-DSA key under the commit context. Whether the algorithm is one
    /// the caller accepts is decided before this, where the key is chosen
    /// ([`crate::resolve::record_signing_keys`]).
    pub fn verify_any(&self, public_key: &AnyPublicKey) -> bool {
        public_key.verify_commit(&self.unsigned_dag_cbor(), &self.sig)
    }

    /// Sign a new commit through the [`Signer`] seam (async so the browser's
    /// WebCrypto pen can implement it; a [`crate::crypto::SoftwareSigner`]
    /// resolves immediately).
    pub async fn create<S: Signer>(
        did: String,
        data: Cid,
        rev: String,
        signer: &S,
    ) -> Result<Commit, CommitError> {
        validate_did(&did)?;
        tid::validate_tid(&rev)?;
        let unsigned = Value::map(vec![
            ("did", Value::String(did.clone())),
            ("rev", Value::String(rev.clone())),
            ("data", Value::Link(data.clone())),
            ("prev", Value::Null),
            ("version", Value::Integer(COMMIT_VERSION)),
        ]);
        let payload = dagcbor::encode(&unsigned)?;
        // FASTATP-CONFLICT: atproto signs a commit with k256 or p256 only.
        // The signer's algorithm is the builder's choice (ADR 0009); an
        // ML-DSA signature here is a repo atproto does not read.
        let sig = signer.sign(&payload).await?;
        Ok(Commit {
            did,
            data,
            rev,
            sig,
            version: COMMIT_VERSION,
            prev: None,
        })
    }

    /// Parse a commit from a decoded map; crafted blocks fail here with a
    /// typed error, never as a panic later.
    pub fn from_value(value: &Value) -> Result<Commit, CommitError> {
        if !matches!(value, Value::Map(_)) {
            return Err(CommitError::NotAMap);
        }
        // the version comes first: a commit of another version is refused
        // as that, whatever else it holds. Then every other field is looked
        // for before any is type-checked, so a commit that lacks one says so
        let field = |name: &'static str| value.get(name).ok_or(CommitError::MissingField(name));
        let version = field("version")?;
        if version.as_integer() != Some(COMMIT_VERSION) {
            return Err(CommitError::BadVersion(version.clone()));
        }
        let version = COMMIT_VERSION;
        let (did, data, rev, sig) = (field("did")?, field("data")?, field("rev")?, field("sig")?);
        let did = did.as_str().ok_or(CommitError::BadFieldType)?.to_owned();
        let data = data.as_link().ok_or(CommitError::BadFieldType)?.clone();
        let rev = rev.as_str().ok_or(CommitError::BadFieldType)?.to_owned();
        let sig = sig.as_bytes().ok_or(CommitError::BadFieldType)?.to_vec();
        let prev = match value.get("prev") {
            None | Some(Value::Null) => None,
            Some(Value::Link(c)) => Some(c.clone()),
            Some(_) => return Err(CommitError::BadFieldType),
        };
        Ok(Commit {
            did,
            data,
            rev,
            sig,
            version,
            prev,
        })
    }

    pub fn from_dag_cbor(data: &[u8]) -> Result<Commit, CommitError> {
        Self::from_value(&dagcbor::decode(data)?)
    }
}
