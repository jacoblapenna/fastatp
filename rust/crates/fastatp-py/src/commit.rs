//! `fastatp.repo.commit`, served from the core.
//!
//! The commit stays a Python dataclass, and signing stays with the Python
//! `Signer` (a TPM or a secure element is reached from Python). What the
//! core decides is what makes a block, or a decoded map, a commit. Writing
//! one is the dataclass's own map through the core's DAG-CBOR encoder.

use fastatp_core::commit::{Commit, CommitError};
use fastatp_core::dagcbor::Value;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use crate::cid::PyCid;
use crate::convert::{bytes_like, to_value};
use crate::errors::{Error, RepoError};

type Fields<'py> = (
    String,
    Bound<'py, PyCid>,
    String,
    Bound<'py, PyBytes>,
    Option<Bound<'py, PyCid>>,
);

fn fields<'py>(py: Python<'py>, commit: Commit) -> PyResult<Fields<'py>> {
    Ok((
        commit.did,
        Bound::new(py, PyCid { inner: commit.data })?,
        commit.rev,
        PyBytes::new(py, &commit.sig),
        match commit.prev {
            Some(prev) => Some(Bound::new(py, PyCid { inner: prev })?),
            None => None,
        },
    ))
}

/// The fields of a decoded commit map: (did, data, rev, sig, prev).
#[pyfunction]
pub fn commit_from_map<'py>(obj: &Bound<'py, PyAny>) -> PyResult<Fields<'py>> {
    let py = obj.py();
    let Ok(map) = obj.cast::<PyDict>() else {
        return Err(Error::from(CommitError::NotAMap).into());
    };
    // only the commit's own fields cross: a commit map may carry others
    let mut entries = Vec::new();
    for name in ["version", "did", "data", "rev", "sig", "prev"] {
        if let Some(value) = map.get_item(name)? {
            let value = match to_value(&value, 0) {
                Ok(value) => value,
                // the version is the first thing checked, and says what it was
                Err(_) if name == "version" => {
                    return Err(RepoError::new_err(format!(
                        "unsupported commit version {}",
                        value.repr()?
                    )))
                }
                // a value the data model has no place for is of the wrong
                // type for any field: an empty list stands in for it
                Err(_) => Value::Array(Vec::new()),
            };
            entries.push((name.to_owned(), value));
        }
    }
    let commit = Commit::from_value(&Value::Map(entries)).map_err(Error::from)?;
    fields(py, commit)
}

/// The fields of a commit block: (did, data, rev, sig, prev).
#[pyfunction]
pub fn commit_from_dag_cbor<'py>(data: &Bound<'py, PyAny>) -> PyResult<Fields<'py>> {
    let commit = Commit::from_dag_cbor(&bytes_like(data)?).map_err(Error::from)?;
    fields(data.py(), commit)
}
