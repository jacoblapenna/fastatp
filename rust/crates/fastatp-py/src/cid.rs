//! `fastatp.cid.CID`, served from the core.

use std::hash::{DefaultHasher, Hash, Hasher};

use fastatp_core::cid::{base32_lower, Cid, DAG_CBOR_CODEC, RAW_CODEC};
use pyo3::exceptions::{PyAttributeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyMemoryView, PyString, PyTuple, PyType};

use crate::errors::Error;

/// An immutable CIDv1.
#[pyclass(name = "CID", module = "fastatp.cid", frozen)]
pub struct PyCid {
    pub inner: Cid,
}

/// The bytes of a bytes-like argument (`bytes`, `bytearray` or `memoryview`).
fn bytes_like(value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(bytes.as_bytes().to_vec());
    }
    if let Ok(array) = value.cast::<PyByteArray>() {
        return Ok(array.to_vec());
    }
    if value.is_instance_of::<PyMemoryView>() {
        let bytes = value.call_method0("tobytes")?;
        return Ok(bytes.cast::<PyBytes>()?.as_bytes().to_vec());
    }
    Err(PyTypeError::new_err(format!(
        "expected bytes, got {}",
        value.get_type().name()?
    )))
}

#[pymethods]
impl PyCid {
    #[new]
    fn new(raw: &Bound<'_, PyAny>) -> PyResult<Self> {
        let inner = Cid::from_bytes(&bytes_like(raw)?).map_err(Error::from)?;
        Ok(PyCid { inner })
    }

    // --- constructors ------------------------------------------------------

    #[staticmethod]
    fn create(codec: u64, data: &[u8]) -> Self {
        PyCid {
            inner: Cid::create(codec, data),
        }
    }

    #[staticmethod]
    fn for_dag_cbor(encoded: &[u8]) -> Self {
        PyCid {
            inner: Cid::create(DAG_CBOR_CODEC, encoded),
        }
    }

    #[staticmethod]
    fn for_raw(data: &[u8]) -> Self {
        PyCid {
            inner: Cid::create(RAW_CODEC, data),
        }
    }

    /// A CID from its string form, its bytes, or a CID (returned as it is).
    #[staticmethod]
    fn decode(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<Py<PyCid>> {
        if let Ok(cid) = value.cast::<PyCid>() {
            return Ok(cid.clone().unbind());
        }
        if value.is_none() {
            // a missing CID is a bad value, not a programming error: callers
            // reject untrusted input by catching ValueError
            return Err(PyValueError::new_err("empty multibase string"));
        }
        let inner = if let Ok(text) = value.cast::<PyString>() {
            Cid::parse(text.to_str()?).map_err(Error::from)?
        } else {
            Cid::from_bytes(&bytes_like(value)?).map_err(Error::from)?
        };
        Py::new(py, PyCid { inner })
    }

    // --- accessors ---------------------------------------------------------

    #[getter]
    fn version(&self) -> u64 {
        self.inner.version()
    }

    #[getter]
    fn codec(&self) -> u64 {
        self.inner.codec()
    }

    #[getter]
    fn multihash<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.multihash())
    }

    /// Base32 multibase string form (``b`` prefix).
    fn encode(&self) -> String {
        self.inner.to_string()
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.as_bytes())
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        match other.cast::<PyCid>() {
            Ok(other) => other.get().inner == self.inner,
            Err(_) => false,
        }
    }

    fn __setattr__(&self, _name: &Bound<'_, PyAny>, _value: &Bound<'_, PyAny>) -> PyResult<()> {
        Err(PyAttributeError::new_err("CID is immutable"))
    }

    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.inner.hash(&mut hasher);
        hasher.finish()
    }

    fn __repr__(&self) -> String {
        format!("CID('{}')", self.inner)
    }

    fn __str__(&self) -> String {
        self.inner.to_string()
    }

    /// Rebuilt from its bytes, so a CID survives `copy` and `pickle`.
    fn __reduce__<'py>(
        slf: &Bound<'py, Self>,
    ) -> PyResult<(Bound<'py, PyType>, Bound<'py, PyTuple>)> {
        let py = slf.py();
        let raw = PyBytes::new(py, slf.get().inner.as_bytes());
        Ok((slf.get_type(), PyTuple::new(py, [raw])?))
    }
}

/// RFC 4648 base32, lowercase, no padding.
#[pyfunction]
pub fn base32_encode(data: &[u8]) -> String {
    base32_lower(data)
}
