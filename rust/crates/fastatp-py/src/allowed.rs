//! Which record types an app lets into a repo, decided by the core.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

/// The lists a repo was given; none lets in everything.
#[pyclass(module = "fastatp._core")]
#[derive(Default)]
pub struct Allowed(fastatp_core::allowed::Allowed);

#[pymethods]
impl Allowed {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// These lists and one more. `ValueError` names an entry that is not an
    /// NSID or a pattern of one.
    fn narrowed(&self, patterns: Vec<String>) -> PyResult<Self> {
        let mut allowed = self.0.clone();
        allowed
            .narrow(patterns)
            .map_err(|(entry, why)| PyValueError::new_err(format!("{entry:?}: {why}")))?;
        Ok(Self(allowed))
    }

    /// May a record of this type be written?
    fn takes(&self, collection: &str) -> bool {
        self.0.takes(collection)
    }

    /// The first type among a repo's sorted paths that is not taken.
    fn refuses(&self, paths: Vec<String>) -> Option<String> {
        self.0
            .refuses(paths.iter().map(String::as_str))
            .map(str::to_owned)
    }
}
