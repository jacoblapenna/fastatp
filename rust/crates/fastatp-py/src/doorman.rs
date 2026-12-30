//! The decisions behind `fastatp.peer`, `fastatp.server.peer_server` and
//! `fastatp.server.browser_gate`, served from the core: which record a
//! proof witnesses, whether a browser pen's knock is good, who owns a
//! repo, who the doorman admits, and where a subscriber's stream starts.
//!
//! Python keeps the sockets, the nonce store, the clock and the repos. It
//! asks; the core answers.

use fastatp_core::challenge::{self, ChallengeError, Speaker};
use fastatp_core::crypto::Algorithm;
use fastatp_core::doorman::{self, Caller, CatchUp, OwnerClaim, Standing, Verdict};
use fastatp_core::repo::Proof;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt, PyList, PyString};

use crate::cid::PyCid;
use crate::commit::{fields, Fields};
use crate::convert::{bytes_like, to_python};
use crate::errors::Error;
use crate::syntax::text;

/// The bytes a pen signs to knock for `repo_did`. ValueError for a DID or
/// a nonce that is not one.
#[pyfunction]
pub fn challenge_message<'py>(
    py: Python<'py>,
    repo_did: &Bound<'py, PyString>,
    nonce: &Bound<'py, PyString>,
) -> PyResult<Bound<'py, PyBytes>> {
    match challenge::challenge_message(&text(repo_did)?, &text(nonce)?) {
        Ok(message) => Ok(PyBytes::new(py, &message)),
        // the value as Python shows it, which is what was passed
        Err(ChallengeError::BadDid(_)) => Err(PyValueError::new_err(format!(
            "not a valid DID: {}",
            repo_did.repr()?
        ))),
        Err(_) => Err(PyValueError::new_err(format!(
            "not a valid nonce (base64url, 1..={} chars): {}",
            challenge::MAX_NONCE_LEN,
            nonce.repr()?
        ))),
    }
}

/// Check that `signature` is the pen `pen` (a did:key) answering the
/// challenge `nonce` for `repo_did`. A knock that verifies answers with the
/// algorithm of the pen's key; anything else, malformed or not, is None.
#[pyfunction]
pub fn knock_verify(
    repo_did: &Bound<'_, PyString>,
    nonce: &Bound<'_, PyString>,
    pen: &Bound<'_, PyString>,
    signature: &Bound<'_, PyAny>,
) -> PyResult<Option<&'static str>> {
    Ok(challenge::verify_knock(
        &text(repo_did)?,
        &text(nonce)?,
        &text(pen)?,
        &bytes_like(signature)?,
    )
    .map(Algorithm::name))
}

/// Who a pen that answered a challenge speaks for: None for itself, or
/// the issuer it named, whose delegation chain down to the pen must then
/// be walked.
#[pyfunction]
#[pyo3(signature = (pen, issuer))]
pub fn knock_speaker(
    pen: &Bound<'_, PyString>,
    issuer: Option<&Bound<'_, PyString>>,
) -> PyResult<Option<String>> {
    let issuer = issuer.map(text).transpose()?;
    Ok(match challenge::speaker(&text(pen)?, issuer.as_deref()) {
        Speaker::Pen => None,
        Speaker::Issuer(issuer) => Some(issuer),
    })
}

/// What a caller could be to a repo, going by its proof alone: `"pen"` (it
/// owns the repo if it is the pen that writes it), `"identity"` (the
/// repo's identity, on the repo's own word), or None.
#[pyfunction]
#[pyo3(signature = (did, proof, repo_did))]
pub fn doorman_owner_claim(
    did: &Bound<'_, PyString>,
    proof: Option<&Bound<'_, PyString>>,
    repo_did: &Bound<'_, PyString>,
) -> PyResult<Option<&'static str>> {
    let did = text(did)?;
    let proof = proof.map(text).transpose()?;
    let caller = Caller {
        did: &did,
        proof: proof.as_deref(),
    };
    Ok(match doorman::owner_claim(caller, &text(repo_did)?) {
        OwnerClaim::Pen => Some("pen"),
        OwnerClaim::Identity => Some("identity"),
        OwnerClaim::Stranger => None,
    })
}

/// The doorman's answer for one read: `"public"`, `"owner"` or `"granted"`
/// (admitted), `"no-identity"` or `"not-admitted"` (refused). `known` says
/// whether the connection named anybody; `owner` that the caller owns the
/// repo and owner pull is allowed; `granted` that it holds a
/// live capability in this repo.
#[pyfunction]
#[pyo3(signature = (public, known, owner, granted))]
pub fn doorman_admit(public: bool, known: bool, owner: bool, granted: bool) -> &'static str {
    let standing = known.then_some(Standing { owner, granted });
    let verdict = doorman::admit(public, standing);
    if let Some(why) = verdict.unadmitted() {
        // the name a builder's on_refused_read handler is given
        return why.name();
    }
    match verdict {
        Verdict::Owner => "owner",
        Verdict::Granted => "granted",
        _ => "public",
    }
}

/// How far `value` is from `origin`, as an i64 held at the ends. A Python
/// int has no size, and a stream position that does not fit in 64 bits
/// must still sort where it belongs: the sign of a distance survives the
/// hold, and only distances count.
fn distance(value: &Bound<'_, PyInt>, origin: &Bound<'_, PyInt>) -> PyResult<i64> {
    let apart = value.sub(origin)?;
    match apart.extract::<i64>() {
        Ok(apart) => Ok(apart),
        Err(_) if apart.lt(0)? => Ok(i64::MIN),
        Err(_) => Ok(i64::MAX),
    }
}

/// Where a subscriber's stream starts: `"live"`, `"future"`, `"checkpoint"`
/// or `"replay"`.
#[pyfunction]
#[pyo3(signature = (cursor, seq, oldest_kept))]
pub fn doorman_catch_up(
    cursor: Option<&Bound<'_, PyInt>>,
    seq: &Bound<'_, PyInt>,
    oldest_kept: Option<&Bound<'_, PyInt>>,
) -> PyResult<&'static str> {
    // the rule only compares positions, so measure each from the head
    let cursor = cursor.map(|cursor| distance(cursor, seq)).transpose()?;
    let oldest = oldest_kept
        .map(|oldest| distance(oldest, seq))
        .transpose()?;
    Ok(match doorman::catch_up(cursor, 0, oldest) {
        CatchUp::Live => "live",
        CatchUp::Future => "future",
        CatchUp::Checkpoint => "checkpoint",
        CatchUp::Replay => "replay",
    })
}

/// A record proof opened far enough to name the commit it is rooted at.
/// The commit is not yet trusted: check its signature before asking which
/// record the proof witnesses.
#[pyclass(module = "fastatp._core", frozen)]
pub struct RecordProof {
    proof: Proof,
}

/// Open a record proof CAR. SignatureInvalid when it is not one.
#[pyfunction]
pub fn proof_open(data: &Bound<'_, PyAny>) -> PyResult<RecordProof> {
    let proof = Proof::open(&bytes_like(data)?).map_err(Error::from)?;
    Ok(RecordProof { proof })
}

#[pymethods]
impl RecordProof {
    /// The fields of the commit the proof is rooted at: (did, data, rev,
    /// sig, prev).
    fn commit<'py>(&self, py: Python<'py>) -> PyResult<Fields<'py>> {
        fields(py, self.proof.commit.clone())
    }

    /// That the proof's commit holds no record at `path`. SignatureInvalid
    /// when the proof shows a record there, or does not bring every tree
    /// node down to where it would be.
    fn absent(&self, path: &Bound<'_, PyString>) -> PyResult<()> {
        self.proof.absent(&text(path)?).map_err(Error::from)?;
        Ok(())
    }

    /// The newest records of a collection, `([(rkey, cid, record)], more)`,
    /// the last key first. SignatureInvalid when the proof leaves out one,
    /// or a tree node where one could be.
    fn newest<'py>(
        &self,
        py: Python<'py>,
        collection: &Bound<'py, PyString>,
        limit: usize,
        before: Option<&Bound<'py, PyString>>,
    ) -> PyResult<(Bound<'py, PyList>, bool)> {
        let before = before.map(text).transpose()?;
        let found = self
            .proof
            .newest(&text(collection)?, limit, before.as_deref())
            .map_err(Error::from)?;
        let records = PyList::empty(py);
        for one in found.records {
            let cid = PyCid {
                inner: one.record_cid,
            };
            records.append((one.rkey, Bound::new(py, cid)?, to_python(py, one.record)?))?;
        }
        Ok((records, found.more))
    }

    /// The record the proof witnesses, as `(path, cid, record)`: the one at
    /// `path`, or with no path the only record whose block came with the
    /// proof. SignatureInvalid when there is no such record.
    #[pyo3(signature = (path=None))]
    fn record<'py>(
        &self,
        py: Python<'py>,
        path: Option<&Bound<'py, PyString>>,
    ) -> PyResult<(String, Bound<'py, PyCid>, Bound<'py, PyAny>)> {
        let wanted = path.map(text).transpose()?;
        let found = self.proof.record(wanted.as_deref()).map_err(Error::from)?;
        Ok((
            format!("{}/{}", found.collection, found.rkey),
            Bound::new(
                py,
                PyCid {
                    inner: found.record_cid,
                },
            )?,
            to_python(py, found.record)?,
        ))
    }
}
