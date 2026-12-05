//! `fastatp._core`: FastATP's protocol logic, served to the Python package.
//!
//! A private module. The public Python modules (`fastatp.cid` and the rest)
//! are thin layers over it and keep their names, signatures and exceptions.
//! Rust never calls back into Python here: values come in, values or errors
//! go out.

use pyo3::prelude::*;

mod cid;
mod errors;

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<cid::PyCid>()?;
    module.add_function(wrap_pyfunction!(cid::base32_encode, module)?)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
