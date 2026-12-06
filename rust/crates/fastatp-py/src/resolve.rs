//! What `fastatp.did.resolver` and the `did:plc` resolver decide, served
//! from the core.
//!
//! The Python resolvers keep their sockets, caches and Pydantic documents.
//! Where to fetch, what a status means, how long an answer may be cached
//! and whether a continuity twin backs a document are asked here, so a
//! Python resolver and a Rust one answer alike.

use fastatp_core::resolve;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::convert::{to_python, to_value};
use crate::did::chain;
use crate::errors::Error;

/// Where a did:web's document is served.
#[pyfunction]
pub fn resolve_did_web_url(did: &Bound<'_, PyString>) -> PyResult<String> {
    Ok(resolve::did_web_url(&did.to_string_lossy()).map_err(Error::from)?)
}

/// The host a did:web is fetched from, as a host policy is asked about it.
#[pyfunction]
pub fn resolve_did_web_host(did: &Bound<'_, PyString>) -> PyResult<String> {
    Ok(resolve::did_web_host(&did.to_string_lossy()).map_err(Error::from)?)
}

/// Where a continuity twin's chain log is served.
#[pyfunction]
pub fn resolve_chain_url(twin: &Bound<'_, PyString>) -> PyResult<String> {
    Ok(resolve::chain_url(&twin.to_string_lossy()).map_err(Error::from)?)
}

/// Raise for a document fetch whose status is not a document.
#[pyfunction]
pub fn resolve_document_status(
    did: &str,
    url: &str,
    status: u16,
    gone_is_tombstone: bool,
) -> PyResult<()> {
    Ok(resolve::document_status(did, url, status, gone_is_tombstone).map_err(Error::from)?)
}

/// True for a chain to read, False for none there; raise for anything else.
#[pyfunction]
pub fn resolve_chain_status(url: &str, status: u16) -> PyResult<bool> {
    Ok(resolve::chain_status(url, status).map_err(Error::from)?)
}

/// The seconds a response may be cached; zero for not at all.
#[pyfunction]
pub fn resolve_cache_seconds(cache_control: &str, cap: f64) -> f64 {
    resolve::cache_seconds(cache_control, cap)
}

/// A did:key's document, as its JSON dict.
#[pyfunction]
pub fn resolve_did_key_document<'py>(
    py: Python<'py>,
    did: &Bound<'py, PyString>,
) -> PyResult<Bound<'py, PyAny>> {
    let document = resolve::did_key_document(&did.to_string_lossy()).map_err(Error::from)?;
    to_python(py, document)
}

/// The twin whose chain must be checked before `document` is trusted, or
/// `None` to accept it as a plain did:web.
#[pyfunction]
pub fn resolve_twin_to_check(
    did: &str,
    document: &Bound<'_, PyAny>,
    strict: bool,
) -> PyResult<Option<String>> {
    let document = to_value(document, 0)?;
    Ok(resolve::twin_to_check(did, &document, strict).map_err(Error::from)?)
}

/// Raise unless the twin's chain (its pages, or `None` when there was no
/// chain to fetch) backs the served document.
#[pyfunction]
pub fn resolve_check_twin(
    did: &str,
    document: &Bound<'_, PyAny>,
    twin: &str,
    pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    let document = to_value(document, 0)?;
    let chain = pages.map(chain).transpose()?;
    Ok(resolve::check_twin(did, &document, twin, chain.as_ref()).map_err(Error::from)?)
}
