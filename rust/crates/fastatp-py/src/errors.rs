//! The one place a Rust error becomes a Python exception.
//!
//! Every function in this crate returns `Result<_, Error>` or a `PyResult`
//! built from one. `?` turns a core error into an [`Error`], and PyO3 turns
//! that into the exception a Python caller has always seen from the module
//! being served, so nothing above the binding can tell that the work moved
//! to Rust.

use fastatp_core::car::CarError;
use fastatp_core::cid::CidError;
use fastatp_core::crypto::CryptoError as CoreCryptoError;
use fastatp_core::dagcbor::DagCborError;
use fastatp_core::varint::VarintError;
use pyo3::exceptions::PyValueError;
use pyo3::{import_exception, PyErr};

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

impl From<Error> for PyErr {
    fn from(error: Error) -> PyErr {
        match error {
            // fastatp.cid and the varint reader have always raised ValueError
            Error::Cid(error) => PyValueError::new_err(cid_message(error)),
            Error::Varint(error) => PyValueError::new_err(error.to_string()),
            Error::DagCbor(error) => DataModelError::new_err(error.to_string()),
            Error::Car(error) => RepoError::new_err(error.to_string()),
            Error::Crypto(error) => CryptoError::new_err(error.to_string()),
        }
    }
}
