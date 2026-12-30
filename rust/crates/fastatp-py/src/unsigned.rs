//! The unsigned reads of `fastatp.server.peer_server`, served from the core,
//! so a Python peer server and a Rust one answer alike.

use fastatp_core::dagcbor::Value;
use fastatp_core::serve::Refusal as ServeRefusal;
use fastatp_core::unsigned::{self, Listed};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyDict};

use crate::cid::PyCid;
use crate::convert::{to_python, to_value};

/// A refusal as the answer it becomes: status, error name, message.
type Refusal = (u16, &'static str, String);

fn refusal(refused: ServeRefusal) -> Refusal {
    (unsigned::REFUSED, refused.name(), refused.to_string())
}

/// The paths of the unsigned reads, by name.
#[pyfunction]
pub fn unsigned_constants(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let constants = PyDict::new(py);
    constants.set_item("DESCRIBE_REPO_PATH", unsigned::DESCRIBE_REPO_PATH)?;
    constants.set_item("GET_RECORD_PATH", unsigned::GET_RECORD_PATH)?;
    constants.set_item("LIST_RECORDS_PATH", unsigned::LIST_RECORDS_PATH)?;
    Ok(constants)
}

/// The DID a caller names as `repo`, or the refusal (a tuple).
#[pyfunction]
#[pyo3(signature = (repo, document))]
pub fn unsigned_repo_did<'py>(
    py: Python<'py>,
    repo: Option<&str>,
    document: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let document = document.map(|held| to_value(held, 0)).transpose()?;
    match unsigned::repo_did(repo, document.as_ref()) {
        Ok(did) => Ok(did.into_pyobject(py)?.into_any()),
        Err(refused) => Ok(refusal(refused).into_pyobject(py)?.into_any()),
    }
}

/// What a caller asks `getRecord` for, as `(collection, rkey, cid)`, or the
/// refusal (a tuple whose first item is an int).
#[pyfunction]
#[pyo3(signature = (repo, collection, rkey, cid))]
pub fn unsigned_record_asked<'py>(
    py: Python<'py>,
    repo: Option<&str>,
    collection: Option<&str>,
    rkey: Option<&str>,
    cid: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    match unsigned::record_asked(repo, collection, rkey, cid) {
        Ok((collection, rkey, version)) => {
            let version = version
                .map(|inner| Bound::new(py, PyCid { inner }))
                .transpose()?;
            Ok((collection, rkey, version).into_pyobject(py)?.into_any())
        }
        Err(refused) => Ok(refusal(refused).into_pyobject(py)?.into_any()),
    }
}

/// What a caller asks `listRecords` for, as `(collection, limit, cursor,
/// reverse)`, or the refusal (a tuple whose first item is an int).
#[pyfunction]
#[pyo3(signature = (repo, collection, limit, cursor, reverse))]
pub fn unsigned_list_asked<'py>(
    py: Python<'py>,
    repo: Option<&str>,
    collection: Option<&str>,
    limit: Option<&str>,
    cursor: Option<&str>,
    reverse: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    match unsigned::list_asked(repo, collection, limit, cursor, reverse) {
        Ok(asked) => Ok((asked.collection, asked.limit, asked.cursor, asked.reverse)
            .into_pyobject(py)?
            .into_any()),
        Err(refused) => Ok(refusal(refused).into_pyobject(py)?.into_any()),
    }
}

/// One page of a collection's record keys, given in key order, and the
/// cursor that asks for the next when more follow.
#[pyfunction]
#[pyo3(signature = (rkeys, limit, cursor, reverse))]
pub fn unsigned_page(
    rkeys: Vec<String>,
    limit: usize,
    cursor: Option<&str>,
    reverse: bool,
) -> (Vec<String>, Option<String>) {
    let asked = Listed {
        collection: "",
        limit,
        cursor,
        reverse,
    };
    let (page, next) = unsigned::page(rkeys.into_iter().map(|rkey| (rkey, ())), &asked);
    (page.into_iter().map(|(rkey, ())| rkey).collect(), next)
}

/// One record as `getRecord` answers it, and `listRecords` each of its own.
#[pyfunction]
pub fn unsigned_record_body<'py>(
    py: Python<'py>,
    did: &str,
    collection: &str,
    rkey: &str,
    cid: &str,
    record: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let record = to_value(record, 0)?;
    let body = unsigned::record_body(did, collection, rkey, cid, record);
    to_python(py, body)
}

/// The body of a `listRecords` answer.
#[pyfunction]
#[pyo3(signature = (records, cursor))]
pub fn unsigned_list_records_body<'py>(
    py: Python<'py>,
    records: Vec<Bound<'py, PyAny>>,
    cursor: Option<String>,
) -> PyResult<Bound<'py, PyAny>> {
    let records: PyResult<Vec<Value>> = records.iter().map(|one| to_value(one, 0)).collect();
    to_python(py, unsigned::list_records_body(records?, cursor))
}

/// The body of a `describeRepo` answer.
#[pyfunction]
#[pyo3(signature = (did, document, collections))]
pub fn unsigned_describe_repo_body<'py>(
    py: Python<'py>,
    did: &str,
    document: Option<&Bound<'py, PyAny>>,
    collections: Vec<String>,
) -> PyResult<Bound<'py, PyAny>> {
    let document = document.map(|held| to_value(held, 0)).transpose()?;
    to_python(py, unsigned::describe_repo_body(did, document, collections))
}
