//! Signed repository commits: what `fastatp.repo.commit` serves to Python.
//!
//! A commit is the signed root of the repo: `{did, version: 3, data: <MST
//! root CID>, rev: <TID>, prev: null}` plus `sig`, the signature over the
//! canonical DAG-CBOR of the unsigned object: compact low-S ECDSA, as
//! atproto requires, or an ML-DSA-87 signature made under the commit context
//! when the builder chose a post-quantum pen (ADR 0009). Present-state repos
//! never point `prev` at an older commit — there is no walkable history
//! chain.

use std::borrow::Cow;
use thiserror::Error;

use crate::cid::Cid;
use crate::crypto::{AnyPublicKey, CryptoError, Signer};
use crate::dagcbor::{self, Value};
use crate::tid;

pub const COMMIT_VERSION: i64 = 3;

/// Every field of a version 3 commit.
const FIELDS: [&str; 6] = ["did", "rev", "data", "prev", "version", "sig"];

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
    /// The commit holds a field a version 3 commit does not have. The
    /// signature is over every field but `sig`, so a commit read without
    /// that field could never be checked, or named by its own CID.
    #[error("commit has a field it does not define: '{0}'")]
    UnknownField(String),
    /// `data` or `prev` is a link, but not the kind a repo is built from:
    /// CIDv1, DAG-CBOR, SHA-256. The repository spec writes both that way
    /// and no other.
    #[error("commit field '{field}' links by {link}, which is not a DAG-CBOR SHA-256 CID")]
    BadLink { field: &'static str, link: Cid },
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

    /// Verify the commit signature under a key of any algorithm the core
    /// implements (ADR 0009): an ECDSA signature must be compact and low-S
    /// (high-S and DER are rejected), and an ML-DSA one made under the
    /// commit context. Takes an [`AnyPublicKey`] or an ECDSA `PublicKey`
    /// by reference. Whether the algorithm is one the caller accepts is
    /// decided before this, where the key is chosen
    /// ([`crate::resolve::record_signing_keys`]).
    pub fn verify<'a>(&self, public_key: impl Into<Cow<'a, AnyPublicKey>>) -> bool {
        public_key
            .into()
            .verify_commit(&self.unsigned_dag_cbor(), &self.sig)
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
        // nothing is signed that this reader would refuse to read back
        if !data.is_dag_cbor_sha256() {
            return Err(CommitError::BadLink {
                field: "data",
                link: data,
            });
        }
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
        // `prev` must exist, null or a link (the repository spec): a commit
        // signed without the key was signed over other bytes than one with
        // it, and reading the two alike would check a signature against
        // bytes the signer never saw
        let prev = field("prev")?;
        let did = did.as_str().ok_or(CommitError::BadFieldType)?.to_owned();
        // the tree root and the old commit are named one way: a link of
        // another codec or hash could never be followed to a node or a
        // commit, so it is refused here and not as a missing block later
        let repo_link = |field: &'static str, link: &Cid| {
            if link.is_dag_cbor_sha256() {
                Ok(link.clone())
            } else {
                Err(CommitError::BadLink {
                    field,
                    link: link.clone(),
                })
            }
        };
        let data = repo_link("data", data.as_link().ok_or(CommitError::BadFieldType)?)?;
        let rev = rev.as_str().ok_or(CommitError::BadFieldType)?.to_owned();
        let sig = sig.as_bytes().ok_or(CommitError::BadFieldType)?.to_vec();
        let prev = match prev {
            Value::Null => None,
            Value::Link(c) => Some(repo_link("prev", c)?),
            _ => return Err(CommitError::BadFieldType),
        };
        // and nothing else may be there, for the same reason: what is
        // verified, and what the commit's CID is taken over, is exactly
        // what was read
        if let Value::Map(entries) = value {
            if let Some((unknown, _)) = entries
                .iter()
                .find(|(key, _)| !FIELDS.contains(&key.as_str()))
            {
                return Err(CommitError::UnknownField(unknown.clone()));
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn commit_map(extra: &[(&'static str, Value)], without: &str) -> Value {
        let data = Cid::from_dag_cbor(b"tree");
        let mut entries = vec![
            ("did", Value::from("did:web:a.example")),
            ("rev", Value::from("3jzfcijpj2z2a")),
            ("data", Value::Link(data)),
            ("prev", Value::Null),
            ("version", Value::Integer(COMMIT_VERSION)),
            ("sig", Value::Bytes(vec![7; 64])),
        ];
        entries.retain(|(key, _)| *key != without);
        entries.extend(extra.iter().cloned());
        Value::map(entries)
    }

    /// The repository spec: `data` and `prev` are DAG-CBOR, SHA-256 CIDs.
    /// A link of another codec, another hash or another digest length in
    /// either is refused, and names the field.
    #[test]
    fn a_commit_names_its_tree_and_its_old_commit_one_way() {
        let odd = |head: &[u8], digest: usize| {
            let mut raw = head.to_vec();
            raw.extend(std::iter::repeat_n(7, digest));
            Cid::from_bytes(&raw).unwrap()
        };
        let good = Cid::from_dag_cbor(b"older");
        let with = |field: &'static str, link: &Cid| {
            let mut entries = match commit_map(&[], field) {
                Value::Map(entries) => entries,
                _ => unreachable!(),
            };
            entries.push((field.to_owned(), Value::Link(link.clone())));
            Commit::from_value(&Value::Map(entries))
        };
        assert_eq!(with("prev", &good).unwrap().prev, Some(good));
        let raw = odd(&[1, 0x55, 0x12, 32], 32);
        let signer = crate::crypto::SoftwareSigner::new(crate::crypto::PrivateKey::generate(
            crate::crypto::SIGNING_ALGORITHM,
        ));
        let made = pollster::block_on(Commit::create(
            "did:web:a.example".into(),
            raw.clone(),
            "3jzfcijpj2z2a".into(),
            &signer,
        ));
        assert!(matches!(
            made,
            Err(CommitError::BadLink { field: "data", link }) if link == raw
        ));
        for link in [
            odd(&[1, 0x55, 0x12, 32], 32),
            odd(&[1, 0x70, 0x12, 32], 32),
            odd(&[1, 0x71, 0x11, 20], 20),
            odd(&[1, 0x71, 0x13, 64], 64),
            odd(&[1, 0x71, 0x12, 31], 31),
            odd(&[1, 0x71, 0x12, 0], 0),
        ] {
            for field in ["data", "prev"] {
                assert!(matches!(
                    with(field, &link),
                    Err(CommitError::BadLink { field: f, link: l }) if f == field && l == link
                ));
            }
        }
    }

    /// The signature is over every field but `sig`, and the CID over
    /// every field: a commit is read only when what is read is all of it.
    #[test]
    fn a_commit_is_read_as_exactly_what_was_signed() {
        let whole = commit_map(&[], "");
        let block = dagcbor::encode(&whole).unwrap();
        let commit = Commit::from_dag_cbor(&block).unwrap();
        assert_eq!(commit.to_dag_cbor(), block);
        assert_eq!(commit.cid(), Cid::from_dag_cbor(&block));

        // no `prev` key is not `prev: null`: other bytes were signed
        assert!(matches!(
            Commit::from_value(&commit_map(&[], "prev")),
            Err(CommitError::MissingField("prev"))
        ));
        // and a field a commit does not define cannot be left out of it
        match Commit::from_value(&commit_map(&[("extra", Value::Integer(1))], "")) {
            Err(CommitError::UnknownField(name)) => assert_eq!(name, "extra"),
            other => panic!("read as {other:?}"),
        }
        // a missing field is named before an unknown one
        assert!(matches!(
            Commit::from_value(&commit_map(&[("extra", Value::Integer(1))], "rev")),
            Err(CommitError::MissingField("rev"))
        ));
    }
}
