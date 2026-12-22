//! Python values in and out of the data model: the one place it happens.
//!
//! [`to_value`] reads what `fastatp.dagcbor.encode` has always accepted:
//! `None`, `bool`, `int`, `str`, bytes-likes, `Bytes`, `CID`, `CidLink`,
//! `dict` (with the JSON `$link` and `$bytes` forms), `list` and `tuple`.
//! [`to_python`] gives back what `decode` has always returned: byte strings
//! as `bytes` and links as `CID`.

use std::borrow::Cow;
use std::sync::LazyLock;

use fastatp_core::cid::Cid;
use fastatp_core::dagcbor::{DagCborError, Value, MAX_DEPTH};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyInt, PyList, PyMemoryView, PyString, PyTuple,
    PyType,
};

use crate::cid::PyCid;
use crate::errors::{cid_message, DataModelError, Error};

/// The bytes of a bytes-like argument (`bytes`, `bytearray` or `memoryview`).
pub fn bytes_like<'a>(value: &'a Bound<'_, PyAny>) -> PyResult<Cow<'a, [u8]>> {
    match maybe_bytes_like(value)? {
        Some(bytes) => Ok(bytes),
        None => Err(PyTypeError::new_err(format!(
            "expected bytes, got {}",
            value.get_type().name()?
        ))),
    }
}

fn maybe_bytes_like<'a>(value: &'a Bound<'_, PyAny>) -> PyResult<Option<Cow<'a, [u8]>>> {
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return Ok(Some(Cow::Borrowed(bytes.as_bytes())));
    }
    if let Ok(array) = value.cast::<PyByteArray>() {
        return Ok(Some(Cow::Owned(array.to_vec())));
    }
    if value.is_instance_of::<PyMemoryView>() {
        let bytes = value.call_method0("tobytes")?;
        return Ok(Some(Cow::Owned(
            bytes.cast::<PyBytes>()?.as_bytes().to_vec(),
        )));
    }
    Ok(None)
}

// The lexicon palette's wrapper classes are Python (Pydantic builds on
// them); the binding only needs to recognize them and read one attribute.
static BYTES_TYPE: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static CID_LINK_TYPE: PyOnceLock<Py<PyType>> = PyOnceLock::new();

/// Standard base64 that does not insist on canonical trailing bits, as
/// Python's `base64.b64decode` does not.
static BASE64_LENIENT: LazyLock<data_encoding::Encoding> = LazyLock::new(|| {
    let mut spec = data_encoding::Specification::new();
    spec.symbols
        .push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    spec.check_trailing_bits = false;
    spec.encoding().expect("static base64 spec is valid")
});

/// The bytes of a `$bytes` string: base64 with its padding, part of it, or
/// none, exactly as `fastatp.lex.types.Bytes` reads it.
fn dollar_bytes(text: &str) -> PyResult<Vec<u8>> {
    let invalid = || PyValueError::new_err("invalid base64 in $bytes");
    let symbols = text.trim_end_matches('=');
    let given_padding = text.len() - symbols.len();
    let needed_padding = match symbols.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return Err(invalid()),
    };
    if given_padding > needed_padding {
        return Err(invalid());
    }
    BASE64_LENIENT
        .decode(symbols.as_bytes())
        .map_err(|_| invalid())
}

fn too_deep() -> PyErr {
    Error::from(DagCborError::TooDeep).into()
}

/// A Python value as a data-model tree.
pub fn to_value(obj: &Bound<'_, PyAny>, depth: usize) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    // bool before int: a Python bool is an int
    if let Ok(flag) = obj.cast::<PyBool>() {
        return Ok(Value::Bool(flag.is_true()));
    }
    if let Ok(int) = obj.cast::<PyInt>() {
        return integer(int);
    }
    if obj.is_instance_of::<PyFloat>() {
        return Err(Error::from(DagCborError::Float).into());
    }
    if let Ok(text) = obj.cast::<PyString>() {
        return Ok(Value::String(text.to_str()?.to_owned()));
    }
    if let Some(bytes) = maybe_bytes_like(obj)? {
        return Ok(Value::Bytes(bytes.into_owned()));
    }
    if let Ok(cid) = obj.cast::<PyCid>() {
        return Ok(Value::Link(cid.get().inner.clone()));
    }
    // the core's own limit, held here too since this walk recurses first:
    // only a list or a dict is a level, as the reference counts
    // (a dict's check is in `map`, past the link and bytes forms, which
    // are leaves)
    let sequence = obj.is_instance_of::<PyList>() || obj.is_instance_of::<PyTuple>();
    if sequence && depth > MAX_DEPTH {
        return Err(too_deep());
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        return map(dict, depth);
    }
    if let Ok(list) = obj.cast::<PyList>() {
        let items: PyResult<Vec<Value>> =
            list.iter().map(|item| to_value(&item, depth + 1)).collect();
        return Ok(Value::Array(items?));
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        let items: PyResult<Vec<Value>> = tuple
            .iter()
            .map(|item| to_value(&item, depth + 1))
            .collect();
        return Ok(Value::Array(items?));
    }
    let py = obj.py();
    if obj.is_instance(BYTES_TYPE.import(py, "fastatp.lex.types", "Bytes")?)? {
        let data = obj.getattr("data")?;
        return Ok(Value::Bytes(bytes_like(&data)?.into_owned()));
    }
    if obj.is_instance(CID_LINK_TYPE.import(py, "fastatp.lex.types", "CidLink")?)? {
        let reference = obj.getattr("ref")?;
        let cid = Cid::parse(reference.cast::<PyString>()?.to_str()?).map_err(Error::from)?;
        return Ok(Value::Link(cid));
    }
    Err(DataModelError::new_err(format!(
        "{} has no DAG-CBOR encoding",
        obj.get_type().name()?
    )))
}

fn integer(int: &Bound<'_, PyInt>) -> PyResult<Value> {
    if let Ok(value) = int.extract::<i64>() {
        return Ok(Value::Integer(value));
    }
    // CBOR itself can carry -2^64..2^64-1; the data model stops at 64 bits
    // signed, and that is what every peer decodes
    let fits_cbor = int
        .extract::<i128>()
        .is_ok_and(|value| (-(1i128 << 64)..(1i128 << 64)).contains(&value));
    let range = if fits_cbor {
        "the data model's signed 64-bit range"
    } else {
        "CBOR range"
    };
    Err(DataModelError::new_err(format!(
        "integer out of {range}: {}",
        int.str()?.to_str()?
    )))
}

fn map(dict: &Bound<'_, PyDict>, depth: usize) -> PyResult<Value> {
    if dict.len() == 1 {
        // the JSON forms of a link and of bytes
        if let Some((key, value)) = dict.iter().next() {
            if let (Ok(key), Ok(text)) = (key.cast::<PyString>(), value.cast::<PyString>()) {
                match key.to_str()? {
                    "$link" => {
                        let cid = Cid::parse(text.to_str()?).map_err(|error| {
                            DataModelError::new_err(format!(
                                "invalid $link CID: {}",
                                cid_message(error)
                            ))
                        })?;
                        return Ok(Value::Link(cid));
                    }
                    "$bytes" => return Ok(Value::Bytes(dollar_bytes(text.to_str()?)?)),
                    _ => {}
                }
            }
        }
    }
    if depth > MAX_DEPTH {
        return Err(too_deep());
    }
    let mut entries = Vec::with_capacity(dict.len());
    for (key, value) in dict.iter() {
        let Ok(key) = key.cast::<PyString>() else {
            return Err(DataModelError::new_err(format!(
                "map keys must be strings, got {}",
                key.get_type().name()?
            )));
        };
        entries.push((key.to_str()?.to_owned(), to_value(&value, depth + 1)?));
    }
    Ok(Value::Map(entries))
}

/// A data-model tree as Python values.
pub fn to_python<'py>(py: Python<'py>, value: Value) -> PyResult<Bound<'py, PyAny>> {
    Ok(match value {
        Value::Null => py.None().into_bound(py),
        Value::Bool(flag) => PyBool::new(py, flag).to_owned().into_any(),
        Value::Integer(int) => int.into_pyobject(py)?.into_any(),
        Value::String(text) => PyString::new(py, &text).into_any(),
        Value::Bytes(bytes) => PyBytes::new(py, &bytes).into_any(),
        Value::Link(cid) => Bound::new(py, PyCid { inner: cid })?.into_any(),
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(to_python(py, item)?)?;
            }
            list.into_any()
        }
        Value::Map(entries) => {
            let dict = PyDict::new(py);
            for (key, item) in entries {
                dict.set_item(key, to_python(py, item)?)?;
            }
            dict.into_any()
        }
    })
}
