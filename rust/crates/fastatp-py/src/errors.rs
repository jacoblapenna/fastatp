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
use fastatp_core::crypto::CryptoError as CoreCryptoError;
use fastatp_core::dagcbor::DagCborError;
use fastatp_core::mst::MstError;
use fastatp_core::varint::VarintError;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;
use pyo3::{import_exception, PyErr};

use crate::convert::to_python;

// fastatp.exceptions stays in Python: applications subclass and catch these
import_exception!(fastatp.exceptions, DataModelError);
import_exception!(fastatp.exceptions, RepoError);
import_exception!(fastatp.exceptions, CryptoError);

/// A core error on its way to Python.
pub enum Error {
    Cid(CidError),
    DagCbor(DagCborError),
    Car(CarError),
    Varint(VarintError),
    Crypto(CoreCryptoError),
    Mst(MstError),
    Commit(CommitError),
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
fn repr(text: &str) -> String {
    Python::attach(|py| match PyString::new(py, text).repr() {
        Ok(shown) => shown.to_string(),
        Err(_) => format!("{text:?}"),
    })
}

fn mst_error(error: MstError) -> PyErr {
    let message = match &error {
        // a bad key has always been a ValueError, as a bad CID is
        MstError::InvalidKey(key) => {
            return PyValueError::new_err(format!("invalid MST key: {}", repr(key)))
        }
        MstError::DagCbor(inner) => return DataModelError::new_err(inner.to_string()),
        MstError::KeyAbsent(key) => format!("key {} is not present in the tree", repr(key)),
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
        }
    }
}
