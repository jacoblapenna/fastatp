//! The post-quantum tunnel for `fastatp._sealed` (ADR 0018): TLS as bytes
//! in and bytes out. Python owns the sockets.

use std::sync::Arc;

use fastatp_core::pq_tunnel::{self, HostConfig, Session};
use pyo3::exceptions::PyConnectionError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

fn failed(error: impl std::fmt::Display) -> PyErr {
    PyConnectionError::new_err(error.to_string())
}

/// What a host answers with: a key made here and kept nowhere, for as
/// long as it serves.
#[pyclass(frozen, module = "fastatp._core")]
pub struct PqTunnelHost(Arc<HostConfig>);

#[pymethods]
impl PqTunnelHost {
    #[new]
    fn new() -> PyResult<Self> {
        Ok(PqTunnelHost(Arc::new(
            pq_tunnel::host_config().map_err(failed)?,
        )))
    }
}

/// One connection's TLS. A `ConnectionError` ends it.
#[pyclass(module = "fastatp._core")]
pub struct PqTunnelSession(Session);

#[pymethods]
impl PqTunnelSession {
    /// The host's end with `host`, the reader's without.
    #[new]
    #[pyo3(signature = (host=None))]
    fn new(host: Option<&PqTunnelHost>) -> PyResult<Self> {
        let session = match host {
            Some(host) => Session::host(host.0.clone()),
            None => Session::reader(),
        };
        Ok(PqTunnelSession(session.map_err(failed)?))
    }

    /// Take in bytes off the wire; what they say.
    fn receive<'py>(&mut self, py: Python<'py>, bytes: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let agreed = self.0.agreed();
        let said = self.0.receive(bytes).map_err(|error| {
            let told = pq_tunnel::not_spoken(Some(&error)).filter(|_| !agreed);
            told.map_or_else(|| failed(&error), PyConnectionError::new_err)
        })?;
        Ok(PyBytes::new(py, &said))
    }

    fn send(&mut self, bytes: &[u8]) -> PyResult<()> {
        self.0.send(bytes).map_err(failed)
    }

    fn finish(&mut self) {
        self.0.finish();
    }

    /// What is to go on the wire now.
    fn outgoing<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let wire = self.0.outgoing().map_err(failed)?;
        Ok(PyBytes::new(py, &wire))
    }

    #[getter]
    fn agreed(&self) -> bool {
        self.0.agreed()
    }

    #[getter]
    fn ended(&mut self) -> bool {
        self.0.ended()
    }
}

/// Why a host that hung up during the handshake may have.
#[pyfunction]
pub fn pq_tunnel_not_spoken() -> Option<String> {
    pq_tunnel::not_spoken(None)
}
