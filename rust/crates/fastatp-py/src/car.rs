//! `fastatp.repo.car` and the varint reader, served from the core.

use fastatp_core::cid::Cid;
use fastatp_core::{car, varint};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

use crate::cid::PyCid;
use crate::convert::bytes_like;
use crate::errors::Error;

/// Encode a CARv1: header roots, then the blocks in the order given.
#[pyfunction]
pub fn car_encode<'py>(
    py: Python<'py>,
    roots: Vec<Bound<'py, PyCid>>,
    blocks: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let roots: Vec<Cid> = roots.iter().map(|cid| cid.get().inner.clone()).collect();
    let mut pairs: Vec<(Cid, Vec<u8>)> = Vec::new();
    let mut push = |cid: &Bound<'py, PyAny>, data: &Bound<'py, PyAny>| -> PyResult<()> {
        let cid = cid.cast::<PyCid>()?.get().inner.clone();
        pairs.push((cid, bytes_like(data)?.into_owned()));
        Ok(())
    };
    if let Ok(dict) = blocks.cast::<PyDict>() {
        for (cid, data) in dict.iter() {
            push(&cid, &data)?;
        }
    } else {
        // any other mapping, as `blocks.items()` always allowed
        for item in blocks.call_method0("items")?.try_iter()? {
            let (cid, data): (Bound<'py, PyAny>, Bound<'py, PyAny>) = item?.extract()?;
            push(&cid, &data)?;
        }
    }
    Ok(PyBytes::new(py, &car::encode_car(&roots, &pairs)))
}

/// Decode a CARv1 into (roots, blocks). Block CIDs are verified.
#[pyfunction]
pub fn car_decode<'py>(
    data: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyList>, Bound<'py, PyDict>)> {
    let py = data.py();
    let (roots, blocks) = car::decode_car(&bytes_like(data)?).map_err(Error::from)?;
    let root_list = PyList::empty(py);
    for cid in roots {
        root_list.append(Bound::new(py, PyCid { inner: cid })?)?;
    }
    let block_dict = PyDict::new(py);
    for (cid, block) in blocks {
        block_dict.set_item(
            Bound::new(py, PyCid { inner: cid })?,
            PyBytes::new(py, &block),
        )?;
    }
    Ok((root_list, block_dict))
}

/// Read an unsigned LEB128 varint; returns (value, new offset).
#[pyfunction]
pub fn read_varint(data: &Bound<'_, PyAny>, offset: usize) -> PyResult<(u64, usize)> {
    Ok(varint::decode(&bytes_like(data)?, offset).map_err(Error::from)?)
}
