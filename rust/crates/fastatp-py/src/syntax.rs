//! The Lexicon string formats and the grapheme count behind
//! `fastatp.lex.types`, served from the core.
//!
//! Each check raises `ValueError` with the reason, which is what a Pydantic
//! validator raises to refuse a value.
//!
//! A Python `str` can hold what is not Unicode text (a lone surrogate, as
//! `json.loads` will produce). Such a string crosses with the bad part
//! replaced by U+FFFD, which no format but `uri` allows, so it is refused
//! for its shape as it always was, and not for failing to cross.

use fastatp_core::syntax;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::errors::Error;

/// Raise `ValueError` unless `value` is a DID.
#[pyfunction]
pub fn syntax_did(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::did(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a handle.
#[pyfunction]
pub fn syntax_handle(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::handle(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a DID or a handle.
#[pyfunction]
pub fn syntax_at_identifier(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::at_identifier(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is an NSID.
#[pyfunction]
pub fn syntax_nsid(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::nsid(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a TID.
#[pyfunction]
pub fn syntax_tid(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::tid(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a record key.
#[pyfunction]
pub fn syntax_record_key(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::record_key(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a URI.
#[pyfunction]
pub fn syntax_uri(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::uri(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is an atproto datetime.
#[pyfunction]
pub fn syntax_datetime(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::datetime(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a BCP 47 language tag.
#[pyfunction]
pub fn syntax_language(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::language(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a CID in a string (the loose check).
#[pyfunction]
pub fn syntax_cid(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::cid(&value.to_string_lossy()).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is an AT-URI; `strict` is the form a
/// record reference takes (no trailing slash, no query, a real record key).
#[pyfunction]
#[pyo3(signature = (value, strict = true))]
pub fn syntax_at_uri(value: &Bound<'_, PyString>, strict: bool) -> PyResult<()> {
    Ok(syntax::at_uri(&value.to_string_lossy(), strict).map_err(Error::from)?)
}

/// How many grapheme clusters `value` holds.
#[pyfunction]
pub fn syntax_grapheme_len(value: &Bound<'_, PyString>) -> usize {
    syntax::grapheme_len(&value.to_string_lossy())
}
