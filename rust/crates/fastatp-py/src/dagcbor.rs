//! `fastatp.dagcbor`, served from the core.

use fastatp_core::dagcbor;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::convert::{bytes_like, to_python, to_value};
use crate::errors::Error;

/// Encode a data-model tree to canonical DAG-CBOR bytes.
#[pyfunction]
pub fn dagcbor_encode<'py>(obj: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    let value = to_value(obj, 0)?;
    let encoded = dagcbor::encode(&value).map_err(Error::from)?;
    Ok(PyBytes::new(obj.py(), &encoded))
}

/// Strictly decode canonical DAG-CBOR bytes into a data-model tree.
#[pyfunction]
pub fn dagcbor_decode<'py>(data: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let value = dagcbor::decode(&bytes_like(data)?).map_err(Error::from)?;
    to_python(data.py(), value)
}

/// Decode one DAG-CBOR item; returns it and how many bytes it took.
#[pyfunction]
pub fn dagcbor_decode_first<'py>(data: &Bound<'py, PyAny>) -> PyResult<(Bound<'py, PyAny>, usize)> {
    let bytes = bytes_like(data)?;
    let (value, rest) = dagcbor::decode_first(&bytes).map_err(Error::from)?;
    let used = bytes.len() - rest.len();
    Ok((to_python(data.py(), value)?, used))
}
