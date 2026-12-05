//! The one place a Rust error becomes a Python exception.
//!
//! Every function in this crate returns `Result<_, Error>`. `?` turns a core
//! error into an [`Error`], and PyO3 turns that into the exception a Python
//! caller has always seen from the module being served, so nothing above the
//! binding can tell that the work moved to Rust.

use fastatp_core::cid::CidError;
use pyo3::exceptions::PyValueError;
use pyo3::PyErr;

/// A core error on its way to Python.
pub enum Error {
    Cid(CidError),
}

impl From<CidError> for Error {
    fn from(error: CidError) -> Self {
        Error::Cid(error)
    }
}

impl From<Error> for PyErr {
    fn from(error: Error) -> PyErr {
        match error {
            // fastatp.cid has always raised ValueError, with the varint
            // reader's own words for a CID that ends early
            Error::Cid(CidError::Malformed(reason)) => PyValueError::new_err(reason),
            Error::Cid(other) => PyValueError::new_err(other.to_string()),
        }
    }
}
