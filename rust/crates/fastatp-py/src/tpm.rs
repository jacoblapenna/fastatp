//! The TPM's key for `fastatp.tpm`: the `fastatp` crate's `TpmKey`, whole.

use std::path::PathBuf;

use fastatp::crypto::{encode_did_key, HardwareSigner};
use fastatp::tpm::{self, TpmError as Refused};
use pyo3::prelude::*;
use pyo3::{import_exception, PyErr};

import_exception!(fastatp.exceptions, CryptoError);
import_exception!(fastatp.exceptions, TpmError);
import_exception!(fastatp.exceptions, TpmNotFound);
import_exception!(fastatp.exceptions, TpmNotAllowed);

fn refused(error: Refused) -> PyErr {
    let why = error.to_string();
    match error {
        Refused::NoTpm { .. } => TpmNotFound::new_err(why),
        Refused::NotAllowed { .. } => TpmNotAllowed::new_err(why),
        _ => TpmError::new_err(why),
    }
}

/// A signing key in a TPM.
#[pyclass(frozen, module = "fastatp._core")]
pub struct TpmKey(tpm::TpmKey);

#[pymethods]
impl TpmKey {
    /// The key kept at `path`, made there first if there is none. `device` is
    /// None for the machine's own TPM.
    #[new]
    fn new(py: Python<'_>, device: Option<PathBuf>, path: PathBuf) -> PyResult<Self> {
        py.detach(|| match device {
            Some(device) => tpm::TpmKey::on(device, path),
            None => tpm::TpmKey::kept_in(path),
        })
        .map(TpmKey)
        .map_err(refused)
    }

    fn did_key(&self) -> String {
        encode_did_key(&self.0.public_key())
    }

    /// The signature as the TPM gives it. Waits for the chip, and lets other
    /// Python threads run meanwhile.
    fn sign(&self, py: Python<'_>, message: &[u8]) -> PyResult<Vec<u8>> {
        py.detach(|| pollster::block_on(self.0.sign(message)))
            .map_err(|error| CryptoError::new_err(error.to_string()))
    }
}
