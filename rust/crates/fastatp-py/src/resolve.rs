//! What `fastatp.did.resolver` and the `did:plc` resolver decide, served
//! from the core.
//!
//! The Python resolvers keep their sockets, caches and Pydantic documents.
//! Where to fetch, what a status means, how long an answer may be cached
//! and whether a continuity twin backs a document are asked here, so a
//! Python resolver and a Rust one answer alike.

use fastatp_core::resolve;
use fastatp_core::shelf::{self, ShelfRefusal};
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::convert::{to_python, to_value};
use crate::did::chain;
use crate::errors::Error;

/// A did:web as text. One that is not Unicode text (a lone surrogate) names
/// no host, and is refused here before anything could be fetched for it.
fn did_web_text(did: &Bound<'_, PyString>) -> Result<String, Error> {
    match did.to_str() {
        Ok(text) => Ok(text.to_owned()),
        Err(_) => Err(resolve::ResolveError::BadHost(did.to_string_lossy().into_owned()).into()),
    }
}

/// Where a did:web's document is served.
#[pyfunction]
pub fn resolve_did_web_url(did: &Bound<'_, PyString>) -> PyResult<String> {
    Ok(resolve::did_web_url(&did_web_text(did)?).map_err(Error::from)?)
}

/// Where a continuity twin's chain log is served.
#[pyfunction]
pub fn resolve_chain_url(twin: &Bound<'_, PyString>) -> PyResult<String> {
    Ok(resolve::chain_url(&did_web_text(twin)?).map_err(Error::from)?)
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

/// The firehose of `did`'s repo, from the `#atproto_pds` service its
/// document names. `None` when it names none, or names one that is not an
/// origin alone (a path, a query, a fragment, userinfo, a backslash or
/// whitespace), or names plain HTTP on a host that is neither local nor
/// one of `plain_http_hosts`, the operator's.
#[pyfunction]
#[pyo3(signature = (document, did, plain_http_hosts = Vec::new()))]
pub fn resolve_firehose_url(
    document: &Bound<'_, PyAny>,
    did: &str,
    plain_http_hosts: Vec<String>,
) -> PyResult<Option<String>> {
    let document = to_value(document, 0)?;
    Ok(resolve::firehose_url(&document, did, &plain_http_hosts))
}

/// The firehose of `did`'s repo at `endpoint`, an origin its delegator
/// wrote down. Plain HTTP is taken on any host: the address is the
/// operator's own, on a network of its choosing.
#[pyfunction]
pub fn resolve_firehose_at(endpoint: &str, did: &str) -> Option<String> {
    resolve::firehose_at(endpoint, did, true)
}

/// The bytes a document or chain log is served and exported as.
#[pyfunction]
pub fn shelf_document_json<'py>(
    py: Python<'py>,
    value: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, pyo3::types::PyBytes>> {
    let value = to_value(value, 0)?;
    Ok(pyo3::types::PyBytes::new(py, &shelf::document_json(&value)))
}

/// The path a DID server answers `kind` (`document`, `chain` or `handle`)
/// under, for the DID with `slug` (`""` for the root).
#[pyfunction]
pub fn shelf_route_path(kind: &str, slug: &str) -> PyResult<String> {
    let route = match kind {
        "document" => shelf::DidRoute::Document(slug.to_owned()),
        "chain" => shelf::DidRoute::Chain(slug.to_owned()),
        "handle" => shelf::DidRoute::Handle,
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "no DID route is a {other:?}"
            )))
        }
    };
    Ok(shelf::route_path(&route))
}

/// The DID `/.well-known/atproto-did` answers for a domain whose DID has
/// `document`, or `None` when it claims no handle.
#[pyfunction]
pub fn shelf_handle_answer(document: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    Ok(shelf::handle_answer(&to_value(document, 0)?))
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

/// The keys of a document that may have signed a record, as Multikeys, in
/// the order to try them, among the `accepted` algorithms. Raises when it
/// names none, and `AlgorithmNotAccepted` when the ones it names are of an
/// algorithm that is not accepted.
#[pyfunction]
pub fn resolve_signing_key_candidates(
    document: &Bound<'_, PyAny>,
    accepted: Vec<String>,
) -> PyResult<Vec<String>> {
    use fastatp_core::crypto::{encode_multikey, AcceptedAlgorithms};

    let document = to_value(document, 0)?;
    let accepted = AcceptedAlgorithms::parse(&accepted).map_err(Error::from)?;
    let keys = resolve::record_signing_keys(&document, &accepted).map_err(Error::from)?;
    Ok(keys.iter().map(encode_multikey).collect())
}

/// A shelf's refusal as the answer it becomes: status, error name, message.
type Refusal = (u16, &'static str, String);

fn refusal(refused: ShelfRefusal) -> Refusal {
    let message = match &refused {
        // quoted as Python quotes, as the shelf has always worded it
        ShelfRefusal::WrongDomain { twin, domain } => format!(
            "chain is minted for {}, not this shelf ({})",
            crate::errors::repr(twin),
            crate::errors::repr(domain)
        ),
        other => other.to_string(),
    };
    (refused.status(), refused.name(), message)
}

/// The refusal for a chain body of this many bytes, if it is too large.
#[pyfunction]
pub fn shelf_size_refusal(bytes: usize) -> Option<Refusal> {
    shelf::check_size(bytes).err().map(refusal)
}

/// The refusal for something the shelf's own code found: `"malformed"` or
/// `"invalid"` with what was wrong, or `"not-accepted"`.
#[pyfunction]
#[pyo3(signature = (kind, detail=None))]
pub fn shelf_refusal(kind: &str, detail: Option<&str>) -> PyResult<Refusal> {
    let detail = detail.unwrap_or_default().to_owned();
    Ok(refusal(match kind {
        "malformed" => ShelfRefusal::Malformed(detail),
        "invalid" => ShelfRefusal::Invalid(detail),
        "not-accepted" => ShelfRefusal::NotAccepted,
        other => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "unknown shelf refusal {other:?}"
            )))
        }
    }))
}

/// Verify an offered chain for the shelf at `domain`. Raises as
/// `ContinuityChain.verify` does when the chain does not certify itself;
/// answers with a refusal when it is sound and minted for another domain,
/// and with `None` when the shelf may take it.
#[pyfunction]
pub fn shelf_admit(domain: &str, pages: &Bound<'_, PyAny>) -> PyResult<Option<Refusal>> {
    let chain = chain(pages)?;
    Ok(shelf::admit(domain, &chain)
        .map_err(Error::from)?
        .err()
        .map(refusal))
}

/// The refusal for a chain shorter than the one already served, if it is.
#[pyfunction]
#[pyo3(signature = (served_pages, offered_pages))]
pub fn shelf_rollback_refusal(
    served_pages: Option<usize>,
    offered_pages: usize,
) -> Option<Refusal> {
    shelf::check_rollback(served_pages, offered_pages)
        .err()
        .map(refusal)
}
