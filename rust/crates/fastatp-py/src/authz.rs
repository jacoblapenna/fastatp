//! The authorization decisions behind `fastatp.authz`, served from the
//! core: has a grant expired, which grant speaks for a subject, and is a
//! pen vouched for.
//!
//! Python reads the repos and parses the records; what it found comes in
//! here as plain strings and the answer goes back. The walk never calls
//! out: it names the repo it wants and Python fetches it.

use fastatp_core::authz::{self, Grant, Step};
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::syntax::text;

/// Whether a grant with this `expiresAt` has expired at `now_micros`
/// (microseconds since the Unix epoch). None never expires; a value that
/// is not an atproto datetime always has.
#[pyfunction]
#[pyo3(signature = (expires_at, now_micros))]
pub fn authz_is_expired(
    expires_at: Option<&Bound<'_, PyString>>,
    now_micros: i64,
) -> PyResult<bool> {
    let expires_at = expires_at.map(text).transpose()?;
    Ok(authz::is_expired(expires_at.as_deref(), now_micros))
}

/// When a record key was minted, in microseconds, if it is a TID; 0 for
/// any other key. Keys supersede by this, then as text.
#[pyfunction]
pub fn authz_rkey_minted(rkey: &Bound<'_, PyString>) -> PyResult<u64> {
    Ok(fastatp_core::tid::decode_tid(&text(rkey)?).map_or(0, |(micros, _clock)| micros))
}

type GrantIn<'py> = (
    Bound<'py, PyString>,
    Bound<'py, PyString>,
    Option<Bound<'py, PyString>>,
    Option<Bound<'py, PyString>>,
);

/// The grant that speaks for each subject. `grants` are
/// `(rkey, subject, issuer, expires_at)` in the repo's order; the answer
/// is positions in that list, one per subject, in the order the subjects
/// first appear among the live grants. With `issuer` given, a grant that
/// names another issuer is dropped first.
#[pyfunction]
#[pyo3(signature = (grants, now_micros, issuer=None))]
pub fn authz_newest_live(
    grants: Vec<GrantIn<'_>>,
    now_micros: i64,
    issuer: Option<&Bound<'_, PyString>>,
) -> PyResult<Vec<usize>> {
    let mut owned = Vec::with_capacity(grants.len());
    for (rkey, subject, named, expires_at) in &grants {
        owned.push((
            text(rkey)?,
            text(subject)?,
            named.as_ref().map(text).transpose()?,
            expires_at.as_ref().map(text).transpose()?,
        ));
    }
    let borrowed: Vec<Grant<'_>> = owned
        .iter()
        .map(|(rkey, subject, named, expires_at)| Grant {
            rkey,
            subject,
            issuer: named.as_deref(),
            expires_at: expires_at.as_deref(),
        })
        .collect();
    let issuer = issuer.map(text).transpose()?;
    Ok(authz::newest_live(&borrowed, now_micros, issuer.as_deref()))
}

/// The presence walk: is `pen` vouched for by `root`, right now?
///
/// While `wanted()` names a DID, read that DID's repo and `supply` its
/// live delegations, or None when it cannot be read. When `wanted()` is
/// None the walk has ended and `chain()` is the answer.
#[pyclass(module = "fastatp._core")]
pub struct DelegationWalk {
    walk: authz::DelegationWalk,
}

#[pymethods]
impl DelegationWalk {
    #[new]
    fn new(pen: &Bound<'_, PyString>, root: &Bound<'_, PyString>) -> PyResult<Self> {
        Ok(DelegationWalk {
            walk: authz::DelegationWalk::new(&text(pen)?, &text(root)?),
        })
    }

    /// The DID whose live delegations the walk needs next, or None when it
    /// has ended.
    fn wanted(&self) -> Option<String> {
        match self.walk.step() {
            Step::Wanted(did) => Some(did.clone()),
            _ => None,
        }
    }

    /// Answer `wanted()`: `(rkey, subject)` for each live delegation in
    /// that repo, one per subject, in the repo's order; or None when the
    /// repo could not be read.
    #[pyo3(signature = (live))]
    fn supply(
        &mut self,
        live: Option<Vec<(Bound<'_, PyString>, Bound<'_, PyString>)>>,
    ) -> PyResult<()> {
        let live = match live {
            None => None,
            Some(pairs) => {
                let mut owned = Vec::with_capacity(pairs.len());
                for (rkey, subject) in &pairs {
                    owned.push((text(rkey)?.into_owned(), text(subject)?.into_owned()));
                }
                Some(owned)
            }
        };
        self.walk.supply(live);
        Ok(())
    }

    /// The chain from the root down to the pen as `(issuer, rkey,
    /// subject)` links, empty when the pen is the root; None when there is
    /// no live chain, or the walk has not ended.
    fn chain(&self) -> Option<Vec<(String, String, String)>> {
        match self.walk.step() {
            Step::Vouched(chain) => Some(
                chain
                    .iter()
                    .map(|link| (link.issuer.clone(), link.rkey.clone(), link.subject.clone()))
                    .collect(),
            ),
            _ => None,
        }
    }
}
