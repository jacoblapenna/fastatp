//! `fastatp._core`: FastATP's protocol logic, served to the Python package.
//!
//! A private module. The public Python modules (`fastatp.cid` and the rest)
//! are thin layers over it and keep their names, signatures and exceptions.
//! Rust never calls back into Python here: values come in, values or errors
//! go out.

use pyo3::prelude::*;

mod car;
mod cid;
mod convert;
mod crypto;
mod dagcbor;
mod errors;

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<cid::PyCid>()?;
    module.add_function(wrap_pyfunction!(cid::base32_encode, module)?)?;
    module.add_function(wrap_pyfunction!(dagcbor::dagcbor_encode, module)?)?;
    module.add_function(wrap_pyfunction!(dagcbor::dagcbor_decode, module)?)?;
    module.add_function(wrap_pyfunction!(dagcbor::dagcbor_decode_first, module)?)?;
    module.add_function(wrap_pyfunction!(car::car_encode, module)?)?;
    module.add_function(wrap_pyfunction!(car::car_decode, module)?)?;
    module.add_function(wrap_pyfunction!(car::read_varint, module)?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_sign, module)?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_verify, module)?)?;
    module.add_function(wrap_pyfunction!(
        crypto::crypto_normalize_signature,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_encode_multikey, module)?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_decode_multikey, module)?)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
