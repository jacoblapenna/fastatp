//! The Lexicon string formats and the grapheme count behind
//! `fastatp.lex.types`, served from the core.
//!
//! Each check raises `ValueError` with the reason, which is what a Pydantic
//! validator raises to refuse a value.
//!
//! A Python `str` can hold what is not Unicode text (a lone surrogate, as
//! `json.loads` will produce). Such a string crosses with each surrogate
//! replaced by one U+FFFD, so its length is what Python counts. No format
//! but `uri` allows that character, so the value is refused for its shape
//! as it always was, and it counts as one grapheme unless a combining mark
//! follows it, as the surrogate did.

use std::borrow::Cow;

use fastatp_core::syntax;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::errors::Error;

/// `value` as Rust text, each lone surrogate replaced by U+FFFD.
pub(crate) fn text<'a>(value: &'a Bound<'_, PyString>) -> PyResult<Cow<'a, str>> {
    if let Ok(text) = value.to_str() {
        return Ok(Cow::Borrowed(text));
    }
    // one code point at a time: two surrogates side by side in a `str` are
    // two characters to Python, not the pair they would spell in UTF-16
    // `str.encode` itself, so a subclass cannot answer for another string
    let encoded = value
        .py()
        .get_type::<PyString>()
        .call_method1("encode", (value, "utf-32-le", "surrogatepass"))?;
    let bytes: Vec<u8> = encoded.extract()?;
    Ok(Cow::Owned(
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|point| {
                char::from_u32(u32::from_le_bytes(*point)).unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect(),
    ))
}

/// Raise `ValueError` unless `value` is a DID.
#[pyfunction]
pub fn syntax_did(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::did(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a handle.
#[pyfunction]
pub fn syntax_handle(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::handle(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a DID or a handle.
#[pyfunction]
pub fn syntax_at_identifier(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::at_identifier(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is an NSID.
#[pyfunction]
pub fn syntax_nsid(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::nsid(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a TID.
#[pyfunction]
pub fn syntax_tid(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::tid(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a record key.
#[pyfunction]
pub fn syntax_record_key(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::record_key(&text(value)?).map_err(Error::from)?)
}

/// A reference to a permissioned space, `at:space/<did>/<nsid>/<key>`.
#[pyfunction]
pub fn syntax_space_ref(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::space_ref(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a URI.
#[pyfunction]
pub fn syntax_uri(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::uri(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is an atproto datetime.
#[pyfunction]
pub fn syntax_datetime(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::datetime(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a BCP 47 language tag.
#[pyfunction]
pub fn syntax_language(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::language(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is a CID in a string (the loose check).
#[pyfunction]
pub fn syntax_cid(value: &Bound<'_, PyString>) -> PyResult<()> {
    Ok(syntax::cid(&text(value)?).map_err(Error::from)?)
}

/// Raise `ValueError` unless `value` is an AT-URI; `strict` is the form a
/// record reference takes (no trailing slash, no query, a real record key).
#[pyfunction]
#[pyo3(signature = (value, strict = true))]
pub fn syntax_at_uri(value: &Bound<'_, PyString>, strict: bool) -> PyResult<()> {
    Ok(syntax::at_uri(&text(value)?, strict).map_err(Error::from)?)
}

/// How many grapheme clusters `value` holds.
#[pyfunction]
pub fn syntax_grapheme_len(value: &Bound<'_, PyString>) -> PyResult<usize> {
    Ok(syntax::grapheme_len(&text(value)?))
}
