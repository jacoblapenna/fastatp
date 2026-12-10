//! `fastatp.repo.commit`, served from the core.
//!
//! The commit stays a Python dataclass, and signing stays with the Python
//! `Signer` (a TPM or a secure element is reached from Python). What the
//! core decides is what makes a block, or a decoded map, a commit. Writing
//! one is the dataclass's own map through the core's DAG-CBOR encoder.

use fastatp_core::commit::{Commit, CommitError};
use fastatp_core::dagcbor::Value;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyInt, PyString};

use crate::cid::PyCid;
use crate::convert::bytes_like;
use crate::errors::{Error, RepoError};

pub(crate) type Fields<'py> = (
    String,
    Bound<'py, PyCid>,
    String,
    Bound<'py, PyBytes>,
    Option<Bound<'py, PyCid>>,
);

pub(crate) fn fields<'py>(py: Python<'py>, commit: Commit) -> PyResult<Fields<'py>> {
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

/// A commit field as the core's value, or `None` for a Python object no
/// commit field can be.
///
/// Narrower than the data model's own conversion on purpose: a decoded
/// commit holds a `CID`, `bytes`, a `str`, an `int` or `None`, and the JSON
/// forms (`{"$link": ...}`, `{"$bytes": ...}`) are not those.
fn field_value(value: &Bound<'_, PyAny>) -> Option<Value> {
    if value.is_none() {
        Some(Value::Null)
    } else if value.is_instance_of::<PyBool>() {
        None
    } else if value.is_instance_of::<PyInt>() {
        value.extract::<i64>().ok().map(Value::Integer)
    } else if let Ok(text) = value.cast::<PyString>() {
        text.extract::<String>().ok().map(Value::String)
    } else if let Ok(bytes) = value.cast::<PyBytes>() {
        Some(Value::Bytes(bytes.as_bytes().to_vec()))
    } else if let Ok(cid) = value.cast::<PyCid>() {
        Some(Value::Link(cid.get().inner.clone()))
    } else {
        None
    }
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
            let value = match field_value(&value) {
                Some(value) => value,
                // the version is the first thing checked, and says what it was
                None if name == "version" => {
                    return Err(RepoError::new_err(format!(
                        "unsupported commit version {}",
                        value.repr()?
                    )))
                }
                // of the wrong type for any field: an empty list stands in
                None => Value::Array(Vec::new()),
            };
            entries.push((name.to_owned(), value));
        }
    }
    // a map is not a block: one that leaves `prev` out says what a commit
    // with `prev: null` says, as it always has here. A block must hold the
    // key, and `commit_from_dag_cbor` refuses one that does not
    if !entries.iter().any(|(name, _)| name == "prev") {
        entries.push(("prev".to_owned(), Value::Null));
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
