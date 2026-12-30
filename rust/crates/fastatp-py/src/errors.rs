//! The one place a Rust error becomes a Python exception.
//!
//! Every function in this crate returns `Result<_, Error>` or a `PyResult`
//! built from one. `?` turns a core error into an [`Error`], and PyO3 turns
//! that into the exception a Python caller has always seen from the module
//! being served, so nothing above the binding can tell that the work moved
//! to Rust.

use fastatp_core::car::CarError;
use fastatp_core::cid::CidError;
use fastatp_core::commit::CommitError;
use fastatp_core::continuity::ContinuityError;
use fastatp_core::crypto::CryptoError as CoreCryptoError;
use fastatp_core::dagcbor::DagCborError;
use fastatp_core::dagcbor::Value;
use fastatp_core::handle::HandleError as CoreHandleError;
use fastatp_core::mst::MstError;
use fastatp_core::plc::PlcError;
use fastatp_core::repo::ProofError;
use fastatp_core::resolve::ResolveError;
use fastatp_core::sync::{FrameError, SyncError};
use fastatp_core::syntax::SyntaxError;
use fastatp_core::varint::VarintError;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyString;
use pyo3::{import_exception, PyErr};

use crate::convert::to_python;

// fastatp.exceptions stays in Python: applications subclass and catch these
import_exception!(fastatp.exceptions, DataModelError);
import_exception!(fastatp.exceptions, RepoError);
import_exception!(fastatp.exceptions, CryptoError);
import_exception!(fastatp.exceptions, DIDDocumentInvalid);
import_exception!(fastatp.exceptions, DIDNotFound);
import_exception!(fastatp.exceptions, AlgorithmNotAccepted);
import_exception!(fastatp.exceptions, CommitGap);
import_exception!(fastatp.exceptions, StaleCheckpoint);
import_exception!(fastatp.exceptions, StaleEvent);
import_exception!(fastatp.exceptions, CommitTooLarge);
import_exception!(fastatp.exceptions, MalformedTree);
import_exception!(fastatp.exceptions, SignatureInvalid);
import_exception!(fastatp.exceptions, FirehoseErrorFrame);
import_exception!(fastatp.exceptions, HandleError);
import_exception!(fastatp.exceptions, HandleNotFound);
import_exception!(fastatp.exceptions, HandleNotClaimed);
import_exception!(fastatp.exceptions, HandleUnreachable);

/// A core error on its way to Python.
pub enum Error {
    Cid(CidError),
    DagCbor(DagCborError),
    Car(CarError),
    Varint(VarintError),
    Crypto(CoreCryptoError),
    Mst(MstError),
    Commit(CommitError),
    Continuity(ContinuityError),
    /// A did:plc error, and the DID whose log it is about.
    Plc(String, PlcError),
    Syntax(SyntaxError),
    Frame(FrameError),
    Sync(SyncError),
    Proof(ProofError),
    Resolve(ResolveError),
    Handle(CoreHandleError),
}

impl From<CoreHandleError> for Error {
    fn from(error: CoreHandleError) -> Self {
        Error::Handle(error)
    }
}

impl From<ResolveError> for Error {
    fn from(error: ResolveError) -> Self {
        Error::Resolve(error)
    }
}

impl From<ProofError> for Error {
    fn from(error: ProofError) -> Self {
        Error::Proof(error)
    }
}

impl From<FrameError> for Error {
    fn from(error: FrameError) -> Self {
        Error::Frame(error)
    }
}

impl From<SyncError> for Error {
    fn from(error: SyncError) -> Self {
        Error::Sync(error)
    }
}

impl From<ContinuityError> for Error {
    fn from(error: ContinuityError) -> Self {
        Error::Continuity(error)
    }
}

impl From<MstError> for Error {
    fn from(error: MstError) -> Self {
        Error::Mst(error)
    }
}

impl From<CommitError> for Error {
    fn from(error: CommitError) -> Self {
        Error::Commit(error)
    }
}

impl From<CidError> for Error {
    fn from(error: CidError) -> Self {
        Error::Cid(error)
    }
}

impl From<DagCborError> for Error {
    fn from(error: DagCborError) -> Self {
        Error::DagCbor(error)
    }
}

impl From<CarError> for Error {
    fn from(error: CarError) -> Self {
        Error::Car(error)
    }
}

impl From<CoreCryptoError> for Error {
    fn from(error: CoreCryptoError) -> Self {
        Error::Crypto(error)
    }
}

impl From<SyntaxError> for Error {
    fn from(error: SyntaxError) -> Self {
        Error::Syntax(error)
    }
}

impl From<VarintError> for Error {
    fn from(error: VarintError) -> Self {
        Error::Varint(error)
    }
}

/// What `fastatp.cid` says about a bad CID: the varint reader's own words
/// for one that ends early, the core's for the rest.
pub fn cid_message(error: CidError) -> String {
    match error {
        CidError::Malformed(reason) => reason,
        other => other.to_string(),
    }
}

/// A string the way Python's `repr` shows it, which is how the tree and
/// commit messages have always quoted a key.
pub(crate) fn repr(text: &str) -> String {
    Python::attach(|py| match PyString::new(py, text).repr() {
        Ok(shown) => shown.to_string(),
        Err(_) => format!("{text:?}"),
    })
}

/// A resolver's refusal as `fastatp.did.resolver` has always worded it: a
/// miss is `DIDNotFound`, a document that cannot be trusted is
/// `DIDDocumentInvalid`, and a quoted value is quoted as Python quotes it.
fn resolve_error(error: ResolveError) -> PyErr {
    let missing = error.is_not_found();
    let message = match error {
        ResolveError::Chain(inner) => return continuity_error(inner),
        // its own exception, carrying the algorithm: a peer that has not
        // chosen to accept it is told which one it would have to choose
        ResolveError::AlgorithmNotAccepted { algorithm, .. } => {
            return AlgorithmNotAccepted::new_err((error.to_string(), algorithm.name()));
        }
        ResolveError::NotDidWeb(did) => format!("not a did:web: {}", repr(&did)),
        ResolveError::EmptyHost(did) => format!("did:web has empty host: {}", repr(&did)),
        ResolveError::NotDidKey(did) => format!("not a did:key: {}", repr(&did)),
        ResolveError::BadHost(did) => {
            format!("did:web does not name a host and path: {}", repr(&did))
        }
        ResolveError::HostRefused { did, host } => {
            format!(
                "{did}: host {} refused by resolver host_policy",
                repr(&host)
            )
        }
        ResolveError::IdMismatch { did, found } => {
            format!("{did}: document id mismatch ({})", repr(&found))
        }
        ResolveError::ChainUnreachable { did, twin } => format!(
            "{did}: advertises twin {} but its chain log is unreachable (fail closed)",
            repr(&twin)
        ),
        ResolveError::NotBoundBack { did, bound } => format!(
            "{did}: the twin's genesis binds to {}, not back to this DID",
            repr(&bound)
        ),
        ResolveError::OtherTwin {
            did,
            twin,
            chain_twin,
        } => format!(
            "{did}: served twin {} != chain twin {}",
            repr(&twin),
            repr(&chain_twin)
        ),
        other => other.to_string(),
    };
    if missing {
        DIDNotFound::new_err(message)
    } else {
        DIDDocumentInvalid::new_err(message)
    }
}

fn mst_error(error: MstError) -> PyErr {
    let message = match &error {
        // a bad key has always been a ValueError, as a bad CID is
        MstError::InvalidKey(key) => {
            return PyValueError::new_err(format!("invalid MST key: {}", repr(key)))
        }
        MstError::DagCbor(inner) => return DataModelError::new_err(inner.to_string()),
        MstError::KeyAbsent(key) => format!("key {} is not present in the tree", repr(key)),
        MstError::KeyPresent(key) => format!("key {} is present in the tree", repr(key)),
        MstError::OpMismatch { action, key } => {
            format!("{action} op for {} does not match the diff tree", repr(key))
        }
        MstError::OpLacksPrev { action, key } => format!(
            "{action} op for {} lacks prev (required for inversion)",
            repr(key)
        ),
        MstError::DeletedKeyPresent(key) => {
            format!(
                "delete op for {} but the key is in the diff tree",
                repr(key)
            )
        }
        MstError::InsufficientForDelete(key) => format!(
            "diff blocks are insufficient to invert the delete of {}",
            repr(key)
        ),
        // a key read out of somebody else's tree is a malformed tree, not a
        // bad argument: a RepoError, like every other tree that is not one
        MstError::InvalidKeyInNode { cid, key } => {
            format!("invalid key {} in MST node {cid}", repr(key))
        }
        MstError::MixedLayers {
            cid,
            key,
            key_layer,
            node_layer,
        } => format!(
            "MST node {cid} holds key {} of layer {key_layer} beside keys of layer {node_layer}",
            repr(key)
        ),
        other => other.to_string(),
    };
    RepoError::new_err(message)
}

fn commit_error(error: CommitError) -> PyErr {
    match error {
        CommitError::DagCbor(inner) => DataModelError::new_err(inner.to_string()),
        CommitError::BadVersion(version) => {
            let shown = Python::attach(|py| {
                to_python(py, version)
                    .and_then(|value| value.repr())
                    .map(|shown| shown.to_string())
            });
            match shown {
                Ok(shown) => RepoError::new_err(format!("unsupported commit version {shown}")),
                Err(_) => RepoError::new_err("unsupported commit version"),
            }
        }
        other => RepoError::new_err(other.to_string()),
    }
}

/// A value the way Python's `repr` shows it; a field that was not there
/// shows as `None`, which is what looking it up used to give.
fn repr_value(value: Option<Value>) -> String {
    let Some(value) = value else {
        return "None".to_owned();
    };
    let fallback = format!("{value:?}");
    Python::attach(|py| {
        to_python(py, value)
            .and_then(|value| value.repr())
            .map(|shown| shown.to_string())
    })
    .unwrap_or(fallback)
}

fn continuity_error(error: ContinuityError) -> PyErr {
    let message = match &error {
        // a key that does not decode has always been a CryptoError here
        ContinuityError::Crypto(inner) => return CryptoError::new_err(inner.to_string()),
        ContinuityError::Encode(inner) => return DataModelError::new_err(inner.to_string()),
        ContinuityError::BadTwinId(twin) => {
            format!(
                "twin id {} is not a did:web with a slug segment",
                repr(twin)
            )
        }
        ContinuityError::NoDomain(twin) => format!("twin id {} carries no domain", repr(twin)),
        ContinuityError::NotUnderPretty { twin, pretty } => format!(
            "twin id {} is not a path segment under its pretty DID {}",
            repr(twin),
            repr(pretty)
        ),
        ContinuityError::SlugMismatch { found, expected } => format!(
            "slug {} does not match the genesis hash {} (forged or tampered genesis)",
            repr(found),
            repr(expected)
        ),
        ContinuityError::TwinIdChanged { page, id } => {
            format!("chain page {page} changed the twin id to {}", repr(id))
        }
        ContinuityError::BadKeyHash(value) => format!(
            "{} is not a rotation key hash (a base58btc sha2-256 multihash)",
            repr(value)
        ),
        ContinuityError::NotTwin { expected, got } => format!(
            "a chain page must keep the twin id {}, got {}",
            repr(expected),
            repr(got)
        ),
        other => other.to_string(),
    };
    DIDDocumentInvalid::new_err(message)
}

fn plc_error(did: &str, error: PlcError) -> PyErr {
    let about_the_log = error.is_about_the_log();
    let message = match error {
        // not a did:plc at all is "no such DID", as the resolver reports it
        PlcError::NotDidPlc(did) => {
            return DIDNotFound::new_err(format!("not a valid did:plc: {}", repr(&did)))
        }
        PlcError::Encode(inner) => return DataModelError::new_err(inner.to_string()),
        PlcError::WrongDid { entry, found } => {
            format!("entry {entry} is for {}", repr_value(found))
        }
        PlcError::CidMismatch {
            entry,
            claimed,
            computed,
        } => format!(
            "entry {entry} served cid {} != computed {}",
            repr_value(Some(claimed)),
            repr(&computed)
        ),
        PlcError::GenesisHash(expected) => format!(
            "genesis operation hashes to {} (forged identity)",
            repr(&expected)
        ),
        PlcError::PrevNotActive { entry, prev } => format!(
            "entry {entry} prev {} is not an active operation \
             (misordered, nullified, or unknown)",
            repr(&prev)
        ),
        PlcError::UnknownOperationType(found) => {
            format!("unknown operation type {}", repr_value(found))
        }
        PlcError::BadCreatedAt(value) => {
            format!("bad createdAt timestamp {}", repr_value(Some(value)))
        }
        PlcError::MethodNotDidKey(fragment) => {
            format!("verification method {} is not a did:key", repr(&fragment))
        }
        other => other.to_string(),
    };
    DIDDocumentInvalid::new_err(if about_the_log {
        format!("{did}: {message}")
    } else {
        message
    })
}

/// A value the way Python's `str` shows it; one that was not there shows
/// as `None`.
fn str_value(value: Option<Value>) -> String {
    let Some(value) = value else {
        return "None".to_owned();
    };
    let fallback = format!("{value:?}");
    Python::attach(|py| {
        to_python(py, value)
            .and_then(|value| value.str())
            .map(|shown| shown.to_string())
    })
    .unwrap_or(fallback)
}

fn frame_error(error: FrameError) -> PyErr {
    match error {
        FrameError::ErrorFrame { error, message } => FirehoseErrorFrame::new_err((
            str_value(error),
            // a message that was not sent is empty; one sent as null says so
            message.map_or_else(String::new, |message| str_value(Some(message))),
        )),
        FrameError::UnknownOp(op) => {
            RepoError::new_err(format!("ignoring frame with unknown op {}", repr_value(op)))
        }
        other => RepoError::new_err(other.to_string()),
    }
}

fn sync_error(error: SyncError) -> PyErr {
    let message = match error {
        // a field of the wrong kind is malformed event data, which the
        // mirror reports under the name of the handler it reached
        SyncError::Malformed(reason) => return PyTypeError::new_err(reason),
        SyncError::Car(inner) => return Error::Car(inner).into(),
        SyncError::Commit(inner) => return commit_error(inner),
        SyncError::Mst(inner) => return mst_error(inner),
        SyncError::MalformedTree(inner) => {
            return MalformedTree::new_err(format!("#sync tree is malformed: {inner}"))
        }
        SyncError::Stale { what, .. } => {
            return if what == "checkpoint" {
                StaleCheckpoint::new_err(error.to_string())
            } else {
                StaleEvent::new_err(error.to_string())
            }
        }
        SyncError::Gap { since, local_rev } => {
            return CommitGap::new_err(format!(
                "commit gap: event since={} but local rev={}",
                repr_value(since),
                repr(&local_rev)
            ))
        }
        SyncError::NothingHeld => return CommitGap::new_err(error.to_string()),
        SyncError::Limit(_) => return CommitTooLarge::new_err(error.to_string()),
        SyncError::PrevDataMismatch { event, local } => {
            return CommitGap::new_err(format!(
                "prevData mismatch: event says {} but local data root is {local}",
                str_value(event)
            ))
        }
        SyncError::InvalidPath(MstError::InvalidKey(key)) => {
            format!(
                "commit op has invalid path: invalid MST key: {}",
                repr(&key)
            )
        }
        SyncError::UnknownAction(action) => {
            format!("unknown op action {}", repr_value(Some(action)))
        }
        SyncError::RecordBlockMissing(cid) => {
            format!(
                "record block {} missing from event blocks",
                str_value(Some(cid))
            )
        }
        SyncError::InversionMismatch { inverted, event } => format!(
            "operation inversion does not re-derive prevData \
             (inverted to {inverted}, event says {})",
            str_value(Some(event))
        ),
        other => other.to_string(),
    };
    RepoError::new_err(message)
}

/// What an exception says, for quoting inside another.
fn said(error: PyErr) -> String {
    Python::attach(|py| {
        error
            .value(py)
            .str()
            .map_or_else(|_| "unreadable".to_owned(), |text| text.to_string())
    })
}

/// A proof that does not prove is one error to a verifier, whatever was
/// wrong with it.
fn proof_error(error: ProofError) -> PyErr {
    let message = match error {
        ProofError::MalformedCommit(inner) => {
            format!("malformed commit: {}", said(commit_error(inner)))
        }
        ProofError::MalformedTree(inner) => {
            format!("malformed MST blocks in proof: {}", said(mst_error(inner)))
        }
        ProofError::NotWitnessed(path) => {
            format!("proof does not witness a record at {}", repr(&path))
        }
        ProofError::BadPath(path) => {
            format!("{} is not a record path a repo could hold", repr(&path))
        }
        ProofError::Present(path) => format!("proof shows a record at {}", repr(&path)),
        ProofError::AbsenceNotWitnessed(path) => {
            format!("proof does not reach where {} would be", repr(&path))
        }
        ProofError::NewestNotWitnessed(collection) => format!(
            "proof leaves out a part of the tree where a record of {} could be",
            repr(&collection)
        ),
        ProofError::RecordLeftOut(path) => {
            format!(
                "proof names the record at {} and does not bring it",
                repr(&path)
            )
        }
        ProofError::EmptyProof => "proof witnesses 0 records; pass path= to select one".to_owned(),
        ProofError::Ambiguous(count) => {
            format!("proof witnesses {count} records; pass path= to select one")
        }
        other => other.to_string(),
    };
    SignatureInvalid::new_err(message)
}

impl From<Error> for PyErr {
    fn from(error: Error) -> PyErr {
        match error {
            // fastatp.cid and the varint reader have always raised ValueError
            Error::Cid(error) => PyValueError::new_err(cid_message(error)),
            Error::Varint(error) => PyValueError::new_err(error.to_string()),
            Error::DagCbor(error) => DataModelError::new_err(error.to_string()),
            Error::Car(error) => RepoError::new_err(error.to_string()),
            Error::Crypto(error) => CryptoError::new_err(error.to_string()),
            Error::Mst(error) => mst_error(error),
            Error::Commit(error) => commit_error(error),
            Error::Continuity(error) => continuity_error(error),
            Error::Plc(did, error) => plc_error(&did, error),
            // a Pydantic validator says no with a ValueError
            Error::Syntax(error) => PyValueError::new_err(error.0),
            Error::Frame(error) => frame_error(error),
            Error::Sync(error) => sync_error(error),
            Error::Proof(error) => proof_error(error),
            Error::Resolve(error) => resolve_error(error),
            Error::Handle(error) => match error {
                CoreHandleError::NotFound { .. } => HandleNotFound::new_err(error.to_string()),
                CoreHandleError::Unreachable { .. } => {
                    HandleUnreachable::new_err(error.to_string())
                }
                CoreHandleError::NotClaimed { .. } => HandleNotClaimed::new_err(error.to_string()),
                _ => HandleError::new_err(error.to_string()),
            },
        }
    }
}
