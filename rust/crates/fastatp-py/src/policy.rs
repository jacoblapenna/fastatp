//! The vocabulary of builder decisions, served from the core (ADR 0006).
//!
//! Python registers handlers and calls them; what a kind, a place or an
//! answer is called, and what each kind does by default, it asks here.

use fastatp_core::policy::{Next, Refusal, Seen};
use pyo3::prelude::*;

/// Each kind of refusal with its default answer, in documented order.
#[pyfunction]
pub fn policy_refusals() -> Vec<(&'static str, &'static str)> {
    Refusal::ALL
        .iter()
        .map(|kind| (kind.name(), kind.default_next().name()))
        .collect()
}

/// The answers a refusal handler can give.
#[pyfunction]
pub fn policy_answers() -> Vec<&'static str> {
    Next::ALL.iter().map(|next| next.name()).collect()
}

/// The places a key of a deprecated type can be seen.
#[pyfunction]
pub fn policy_key_places() -> Vec<&'static str> {
    Seen::ALL.iter().map(|seen| seen.name()).collect()
}
