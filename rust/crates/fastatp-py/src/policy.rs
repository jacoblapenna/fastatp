//! The vocabulary of builder decisions, served from the core (ADR 0006).
//!
//! Python registers handlers and calls them; what a kind, a place or an
//! answer is called, and what each kind does by default, it asks here.

use fastatp_core::policy::{Ended, Next, Refusal, Seen, Unadmitted};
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

/// The answers a handler for one kind of refusal can give, or None for a
/// name that is not a kind.
#[pyfunction]
pub fn policy_refusal_answers(kind: &str) -> Option<Vec<&'static str>> {
    Refusal::parse(kind).map(|kind| kind.answers().iter().map(|next| next.name()).collect())
}

/// The ways a follow ends without the builder asking it to.
#[pyfunction]
pub fn policy_follow_endings() -> Vec<&'static str> {
    Ended::ALL.iter().map(|ended| ended.name()).collect()
}

/// The reasons the doorman refuses a read of a gated repo.
#[pyfunction]
pub fn policy_read_refusals() -> Vec<&'static str> {
    Unadmitted::ALL.iter().map(|why| why.name()).collect()
}
