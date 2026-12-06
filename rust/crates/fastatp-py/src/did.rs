//! `fastatp.did.continuity` and the audit-log check of `fastatp.did.plc`,
//! served from the core.
//!
//! DID documents stay Pydantic models and resolvers stay Python: they fetch,
//! and what they fetched is handed here as plain data (a document as its
//! JSON dict, a log as the list the directory served). The core decides
//! whether it holds together. Nothing here fetches or stores anything.

use fastatp_core::continuity::{self, Chain, ChainPage};
use fastatp_core::crypto::{Algorithm, AnyPublicKey};
use fastatp_core::dagcbor::Value;
use fastatp_core::plc::{self, PlcError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};

use crate::convert::{bytes_like, to_python, to_value};
use crate::errors::Error;

fn public_key(algorithm: &str, public: &[u8]) -> Result<AnyPublicKey, Error> {
    let algorithm = Algorithm::parse(algorithm)?;
    Ok(AnyPublicKey::from_public_bytes(algorithm, public)?)
}

/// The pages of a chain: each `(document, rotation_key, signature)`, the
/// document as its JSON dict.
pub(crate) fn chain(pages: &Bound<'_, PyAny>) -> PyResult<Chain> {
    let mut out = Vec::new();
    for page in pages.try_iter()? {
        type Page<'py> = (
            Bound<'py, PyAny>,
            Option<Bound<'py, PyString>>,
            Option<Bound<'py, PyAny>>,
        );
        let (document, rotation_key, signature): Page<'_> = page?.extract()?;
        out.push(ChainPage {
            document: to_value(&document, 0)?,
            // A served chain is JSON, and JSON can hold a string that is not
            // Unicode text (a lone surrogate). Such a key crosses with the
            // bad part replaced, and the core refuses it as no did:key.
            rotation_key: rotation_key.map(|key| key.to_string_lossy().into_owned()),
            signature: match signature {
                Some(signature) => Some(bytes_like(&signature)?.into_owned()),
                None => None,
            },
        });
    }
    Ok(Chain { pages: out })
}

/// The hash a page lists for a rotation key, given as its algorithm and
/// public bytes.
#[pyfunction]
pub fn continuity_rotation_key_hash(algorithm: &str, public: &[u8]) -> PyResult<String> {
    Ok(continuity::rotation_key_hash(&public_key(
        algorithm, public,
    )?))
}

/// Raise `DIDDocumentInvalid` unless `value` has the shape of a rotation key
/// hash.
#[pyfunction]
pub fn continuity_check_rotation_key_hash(value: &str) -> PyResult<()> {
    Ok(continuity::check_rotation_key_hash(value).map_err(Error::from)?)
}

/// The slug a genesis document certifies, from the document with the
/// placeholder where the slug will go.
#[pyfunction]
pub fn continuity_derive_slug(placeholder_document: &Bound<'_, PyAny>) -> PyResult<String> {
    let document = to_value(placeholder_document, 0)?;
    Ok(continuity::derive_slug(&document).map_err(Error::from)?)
}

/// The bytes a page's rotation key signs: the page's document, tied to the
/// page before it by that document's CID.
#[pyfunction]
pub fn continuity_page_payload<'py>(
    py: Python<'py>,
    document: &Bound<'py, PyAny>,
    previous: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let payload = continuity::page_payload(&to_value(document, 0)?, &to_value(previous, 0)?)
        .map_err(Error::from)?;
    Ok(PyBytes::new(py, &payload))
}

/// Raise unless the chain holds together from its genesis to its head.
#[pyfunction]
pub fn continuity_verify(pages: &Bound<'_, PyAny>) -> PyResult<()> {
    Ok(chain(pages)?.verify().map_err(Error::from)?)
}

/// Check that `new_document` may be the chain's next page, signed by the
/// rotation key given as its algorithm and public bytes. Answers with the
/// bytes that key must sign.
#[pyfunction]
pub fn continuity_prepare_append<'py>(
    py: Python<'py>,
    pages: &Bound<'py, PyAny>,
    new_document: &Bound<'py, PyAny>,
    algorithm: &str,
    public: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let payload = chain(pages)?
        .prepare_append(&to_value(new_document, 0)?, &public_key(algorithm, public)?)
        .map_err(Error::from)?;
    Ok(PyBytes::new(py, &payload))
}

/// A did:plc in lower case; `DIDNotFound` when it is not one.
#[pyfunction]
pub fn plc_require_did(did: &Bound<'_, PyString>) -> PyResult<String> {
    // a string that is not Unicode text (a lone surrogate) is no did:plc
    let did = did.to_string_lossy();
    Ok(plc::require_did_plc(&did).map_err(|error| Error::Plc(did.into_owned(), error))?)
}

/// The DID a genesis operation certifies for itself.
#[pyfunction]
pub fn plc_derive_did(genesis_op: &Bound<'_, PyAny>) -> PyResult<String> {
    let op = to_value(genesis_op, 0)?;
    Ok(plc::derive_did(&op).map_err(|error| Error::Plc(String::new(), error.into()))?)
}

/// A verified chain head rendered as a DID document's JSON dict.
#[pyfunction]
pub fn plc_document_from_op<'py>(
    py: Python<'py>,
    did: &str,
    op: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let fail = |error: PlcError| Error::Plc(did.to_owned(), error);
    // data with no place in the data model is not an operation's
    let op = to_value(op, 0).map_err(|_| fail(PlcError::MalformedHead))?;
    to_python(py, plc::document_from_op(did, &op).map_err(fail)?)
}

/// Verify a PLC audit log as the directory served it. Answers with the
/// operation at its head in `plc_operation` form, or `None` for a
/// tombstoned DID.
#[pyfunction]
pub fn plc_verify_audit_log<'py>(
    py: Python<'py>,
    did: &Bound<'py, PyString>,
    log: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let did = &*did.to_string_lossy();
    let fail = |error: PlcError| Error::Plc(did.to_owned(), error);
    // no log at all (`None`, an empty body) is an empty log
    if !log.is_truthy()? {
        return Err(fail(PlcError::EmptyLog).into());
    }
    let mut entries: Vec<Value> = Vec::new();
    for (i, entry) in log.try_iter()?.enumerate() {
        let Ok(entry) = to_value(&entry?, 0) else {
            // An entry the data model has no place for (a float, a key that
            // is not a string) is malformed. The log is read in order, so
            // anything wrong before it is what gets reported; its served
            // flags are not judged, since the log did not get to its end.
            if let Err(earlier) = plc::verify_audit_log(did, &entries) {
                if !matches!(earlier, PlcError::EmptyLog | PlcError::NullifiedFlag(_)) {
                    return Err(fail(earlier).into());
                }
            }
            return Err(fail(PlcError::MalformedEntry(i)).into());
        };
        entries.push(entry);
    }
    match plc::verify_audit_log(did, &entries).map_err(fail)? {
        Some(head) => Ok(Some(to_python(py, head)?)),
        None => Ok(None),
    }
}
