//! What `fastatp.did.handle` decides, served from the core: which name and
//! URL to ask, which answers count, and whether a document claims the
//! handle back. The Python resolver keeps its DNS and HTTP clients.

use fastatp_core::dagcbor::Value;
use fastatp_core::handle;
use pyo3::prelude::*;

use crate::errors::Error;

/// The handle as it is compared; raises `HandleError` for one that is not
/// a handle or ends in a reserved top-level domain.
#[pyfunction]
pub fn handle_normalize(value: &str) -> PyResult<String> {
    Ok(handle::normalize(value).map_err(Error::from)?)
}

/// The DNS name whose TXT records point a handle at a DID.
#[pyfunction]
pub fn handle_dns_name(value: &str) -> String {
    handle::dns_name(value)
}

/// The URL whose body points a handle at a DID.
#[pyfunction]
pub fn handle_well_known_url(value: &str) -> String {
    handle::well_known_url(value)
}

/// The DID the TXT records at `name` name, or `None`.
#[pyfunction]
pub fn handle_did_from_txt(name: &str, records: Vec<String>) -> PyResult<Option<String>> {
    Ok(handle::did_from_txt(name, &records).map_err(Error::from)?)
}

/// The DID an HTTPS answer names, or `None` for a status that is not 2xx.
#[pyfunction]
pub fn handle_did_from_well_known(url: &str, status: u16, body: &[u8]) -> PyResult<Option<String>> {
    Ok(handle::did_from_well_known(url, status, body).map_err(Error::from)?)
}

fn document(also_known_as: Vec<String>) -> Value {
    Value::map(vec![(
        "alsoKnownAs",
        Value::Array(also_known_as.into_iter().map(Value::from).collect()),
    )])
}

/// The handles an `alsoKnownAs` list claims, normalized.
#[pyfunction]
pub fn handle_claimed_handles(also_known_as: Vec<String>) -> Vec<String> {
    handle::claimed_handles(&document(also_known_as))
}

/// Raise `HandleNotFound`, naming what was asked, for a handle no domain
/// named a DID for.
#[pyfunction]
pub fn handle_not_found(value: String, reason: String) -> PyResult<()> {
    Err(Error::from(handle::HandleError::NotFound {
        handle: value,
        reason,
    })
    .into())
}

/// Raise `HandleNotClaimed` unless `also_known_as` claims `value` back.
#[pyfunction]
pub fn handle_check_claim(also_known_as: Vec<String>, value: &str, did: &str) -> PyResult<()> {
    Ok(handle::check_claim(&document(also_known_as), value, did).map_err(Error::from)?)
}
