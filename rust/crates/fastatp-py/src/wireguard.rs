//! What `fastatp.authz.wireguard` asks the core: is this a key, which
//! overlay address does it derive, and the `wg://` URI that names a peer.
//! The interface itself stays in Python: this opens nothing.

use fastatp_core::wireguard::{self, WireGuardError};
use pyo3::prelude::*;
use pyo3::types::PyString;
use pyo3::{import_exception, PyErr};

import_exception!(fastatp.exceptions, EnforcementError);

/// A Python string as text. One that is not Unicode text (a lone
/// surrogate) is no key, host or URI, and is refused sooner than altered.
fn text(value: &Bound<'_, PyString>) -> PyResult<String> {
    match value.to_str() {
        Ok(text) => Ok(text.to_owned()),
        Err(_) => Err(EnforcementError::new_err(format!(
            "not Unicode text: {}",
            value.to_string_lossy()
        ))),
    }
}

fn refused(error: WireGuardError) -> PyErr {
    EnforcementError::new_err(error.to_string())
}

/// Raise unless `key` is a WireGuard key: 32 bytes in padded base64.
#[pyfunction]
pub fn wireguard_check_key(key: &Bound<'_, PyString>) -> PyResult<()> {
    wireguard::key_bytes(&text(key)?).map(drop).map_err(refused)
}

/// The overlay address `key` derives under the /64 whose eight bytes are
/// `prefix`, as text.
#[pyfunction]
pub fn wireguard_overlay_address(prefix: [u8; 8], key: &Bound<'_, PyString>) -> PyResult<String> {
    let address = wireguard::overlay_address_under(prefix, &text(key)?).map_err(refused)?;
    Ok(address.to_string())
}

/// The `wg://[host]?pubkey=..` URI for `key`.
#[pyfunction]
#[pyo3(signature = (key, host))]
pub fn wireguard_build_uri(
    key: &Bound<'_, PyString>,
    host: Option<&Bound<'_, PyString>>,
) -> PyResult<String> {
    let host = host.map(text).transpose()?;
    wireguard::build_uri(&text(key)?, host.as_deref()).map_err(refused)
}

/// The key and the host (or None) of a `wg://` URI. `context` says what
/// the URI is, for the error.
#[pyfunction]
pub fn wireguard_parse_uri(
    uri: &Bound<'_, PyString>,
    context: &Bound<'_, PyString>,
) -> PyResult<(String, Option<String>)> {
    wireguard::parse_uri(&text(uri)?, &text(context)?).map_err(refused)
}

/// `endpoint` when it is a `host:port` fit to hand to WireGuard, and an
/// error when it is anything else.
#[pyfunction]
pub fn wireguard_check_endpoint(endpoint: &Bound<'_, PyString>) -> PyResult<String> {
    let endpoint = text(endpoint)?;
    wireguard::check_endpoint(&endpoint)
        .map(str::to_owned)
        .map_err(refused)
}
