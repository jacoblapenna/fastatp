//! What `fastatp.did.handle` decides, served from the core: which name and
//! URL to ask, which answers count, and whether a document claims the
//! handle back. The Python resolver keeps its DNS and HTTP clients.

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

/// The DID the TXT records at `name` name, or `None`; raises `HandleError`
/// for a `did=` record that is not a DID, or two that name different DIDs.
#[pyfunction]
pub fn handle_did_from_txt(name: &str, records: Vec<String>) -> PyResult<Option<String>> {
    Ok(handle::did_from_txt(name, &records).map_err(Error::from)?)
}

/// The DID an HTTPS answer names, or `None` for a status that is not 2xx;
/// raises `HandleError` for a body that is not a DID.
#[pyfunction]
pub fn handle_did_from_well_known(url: &str, status: u16, body: &[u8]) -> PyResult<Option<String>> {
    Ok(handle::did_from_well_known(url, status, body).map_err(Error::from)?)
}

/// The handle an `alsoKnownAs` list claims: its first valid `at://` name,
/// lower-cased, or `None`.
#[pyfunction]
pub fn handle_claimed_handle(also_known_as: Vec<String>) -> Option<String> {
    handle::claimed_handle_among(also_known_as.iter().map(String::as_str))
}

/// Raise `HandleUnreachable` when a lookup could not be asked, and
/// `HandleNotFound` when every one answered and named no DID; `reason`
/// says what each answered.
#[pyfunction]
pub fn handle_lookup_failed(value: &str, reason: String, unreachable: bool) -> PyResult<()> {
    Err(Error::from(handle::lookup_failed(value, reason, unreachable)).into())
}

/// Raise unless a document whose `id` is `document_id` and whose
/// `alsoKnownAs` is `also_known_as` is `did`'s, and claims `value` as its
/// handle: `HandleNotClaimed` when it does not claim it, `HandleError`
/// when it is another DID's document.
#[pyfunction]
pub fn handle_check_claim(
    document_id: &str,
    also_known_as: Vec<String>,
    value: &str,
    did: &str,
) -> PyResult<()> {
    let claimed = handle::claimed_handle_among(also_known_as.iter().map(String::as_str));
    Ok(
        handle::check_claim_among(Some(document_id), claimed.as_deref(), value, did)
            .map_err(Error::from)?,
    )
}
