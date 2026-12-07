//! `fastatp.crypto`'s signing, verification and Multikey work, served from
//! the core.
//!
//! Keys cross as bytes, never as Python objects. At the Python boundary a
//! key is a `cryptography` key object (ADR 0005); the Python module turns it
//! into the bytes it is kept as (an ECDSA scalar or compressed point, an
//! ML-DSA seed or raw public key) for the length of one call. The core's key
//! types wipe their secret when they are dropped at the end of that call.

use fastatp_core::crypto::{self, Algorithm, AnyPrivateKey, AnyPublicKey, Curve};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::convert::bytes_like;
use crate::errors::Error;

/// Sign `message` with the private key these 32 bytes are: ECDSA gives a
/// compact low-S signature, ML-DSA signs under `context`.
#[pyfunction]
pub fn crypto_sign<'py>(
    py: Python<'py>,
    algorithm: &str,
    secret: &[u8],
    message: &Bound<'py, PyAny>,
    context: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let algorithm = Algorithm::parse(algorithm).map_err(Error::from)?;
    let key = AnyPrivateKey::from_secret_bytes(secret, algorithm).map_err(Error::from)?;
    let signature = crypto::sign_any(&key, &bytes_like(message)?, context).map_err(Error::from)?;
    Ok(PyBytes::new(py, &signature))
}

/// Whether `signature` is this public key's over `message` under `context`.
/// ECDSA signatures must be compact and low-S.
#[pyfunction]
pub fn crypto_verify(
    algorithm: &str,
    public: &[u8],
    message: &Bound<'_, PyAny>,
    signature: &Bound<'_, PyAny>,
    context: &[u8],
) -> PyResult<bool> {
    let algorithm = Algorithm::parse(algorithm).map_err(Error::from)?;
    let key = AnyPublicKey::from_public_bytes(algorithm, public).map_err(Error::from)?;
    Ok(crypto::verify_any(
        &key,
        &bytes_like(message)?,
        &bytes_like(signature)?,
        context,
    ))
}

/// A DER or raw `r||s` signature as compact low-S 64-byte R||S.
#[pyfunction]
pub fn crypto_normalize_signature<'py>(
    curve: &str,
    signature: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let curve = Curve::parse(curve).map_err(Error::from)?;
    let compact =
        crypto::normalize_signature(curve, &bytes_like(signature)?).map_err(Error::from)?;
    Ok(PyBytes::new(signature.py(), &compact))
}

/// The context a commit signature of `algorithm` is made and verified
/// under: none for ECDSA.
#[pyfunction]
pub fn crypto_commit_context<'py>(
    py: Python<'py>,
    algorithm: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let algorithm = Algorithm::parse(algorithm).map_err(Error::from)?;
    Ok(PyBytes::new(py, crypto::commit_context(algorithm)))
}

/// The record-signing algorithms a peer accepts, by their canonical names:
/// the ones given, or what atproto verifies when none are. Raises for a
/// name that is no algorithm.
#[pyfunction]
#[pyo3(signature = (names=None))]
pub fn crypto_accepted_algorithms(names: Option<Vec<String>>) -> PyResult<Vec<&'static str>> {
    let accepted = match names {
        Some(names) => crypto::AcceptedAlgorithms::parse(&names).map_err(Error::from)?,
        None => crypto::AcceptedAlgorithms::atproto(),
    };
    Ok(accepted
        .algorithms()
        .iter()
        .map(|algorithm| algorithm.name())
        .collect())
}

/// The post-quantum algorithm a builder may choose for a signing key.
#[pyfunction]
pub fn crypto_post_quantum_signing_algorithm() -> &'static str {
    crypto::POST_QUANTUM_SIGNING_ALGORITHM.name()
}

/// The Multikey of a public key given as its algorithm and bytes.
#[pyfunction]
pub fn crypto_encode_multikey(algorithm: &str, public: &[u8]) -> PyResult<String> {
    let algorithm = Algorithm::parse(algorithm).map_err(Error::from)?;
    let key = AnyPublicKey::from_public_bytes(algorithm, public).map_err(Error::from)?;
    Ok(crypto::encode_any_multikey(&key))
}

/// The algorithm that replaces `algorithm`, if it is on its way out: the
/// core's one list of deprecated algorithms. None for one that is not, and
/// for a name that is no algorithm.
#[pyfunction]
pub fn crypto_deprecated_successor(algorithm: &str) -> Option<&'static str> {
    Algorithm::parse(algorithm)
        .ok()?
        .deprecated_successor()
        .map(Algorithm::name)
}

/// A Multikey as its algorithm name and public key bytes. With `ecdsa_only`
/// a post-quantum key is refused: it must never stand in for a signing key.
#[pyfunction]
pub fn crypto_decode_multikey<'py>(
    py: Python<'py>,
    multikey: &str,
    ecdsa_only: bool,
) -> PyResult<(&'static str, Bound<'py, PyBytes>)> {
    let key = if ecdsa_only {
        AnyPublicKey::Ecdsa(crypto::decode_multikey(multikey).map_err(Error::from)?)
    } else {
        crypto::decode_any_multikey(multikey).map_err(Error::from)?
    };
    Ok((
        key.algorithm().name(),
        PyBytes::new(py, &key.public_bytes()),
    ))
}
