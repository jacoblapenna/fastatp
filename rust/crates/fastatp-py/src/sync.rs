//! `fastatp.repo.sync`, served from the core: firehose frames, and what a
//! follower checks before it believes an event.
//!
//! The mirror's state (its entries, its blocks, its last commit) stays in
//! Python, as does resolving the producer's keys. An event is opened here
//! far enough to hand Python the commit to check the signature of; Python
//! then asks for the verdict with the state it holds, and applies what
//! comes back.

use std::collections::BTreeMap;

use fastatp_core::cid::Cid;
use fastatp_core::dagcbor::Value;
use fastatp_core::sync::{self, Event, SyncError, Synced};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString};

use crate::cid::PyCid;
use crate::convert::{bytes_like, to_python, to_value};
use crate::errors::Error;

fn py_cid<'py>(py: Python<'py>, cid: Cid) -> PyResult<Bound<'py, PyCid>> {
    Bound::new(py, PyCid { inner: cid })
}

/// One event frame: the header for type `t`, then `body`.
#[pyfunction]
pub fn frame_encode<'py>(
    py: Python<'py>,
    t: &str,
    body: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let frame = sync::encode_frame(t, &to_value(body, 0)?).map_err(Error::from)?;
    Ok(PyBytes::new(py, &frame))
}

/// An error frame; an empty or absent `message` is left out.
#[pyfunction]
#[pyo3(signature = (error, message=None))]
pub fn frame_encode_error<'py>(
    py: Python<'py>,
    error: &str,
    message: Option<&str>,
) -> PyResult<Bound<'py, PyBytes>> {
    let frame = sync::encode_error_frame(error, message).map_err(Error::from)?;
    Ok(PyBytes::new(py, &frame))
}

/// The header and body of an event frame.
#[pyfunction]
pub fn frame_decode<'py>(
    data: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyAny>, Bound<'py, PyAny>)> {
    let py = data.py();
    let (header, body) = sync::decode_frame(&bytes_like(data)?).map_err(Error::from)?;
    Ok((to_python(py, header)?, to_python(py, body)?))
}

/// Verify a `#commit` body by operation inversion. Answers with the root
/// before the commit, or None for a genesis commit.
#[pyfunction]
pub fn sync_verify_commit_inversion<'py>(
    body: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyCid>>> {
    let py = body.py();
    let previous = sync::verify_commit_inversion(&to_value(body, 0)?).map_err(Error::from)?;
    previous.map(|cid| py_cid(py, cid)).transpose()
}

/// An event body opened far enough to name the commit it carries. The
/// commit is not yet trusted: check its signature before asking for more.
#[pyclass(module = "fastatp._core", frozen)]
pub struct SyncEvent {
    event: Event,
    body: Value,
}

/// Raise ``CommitTooLarge`` for more operations than one commit announces.
#[pyfunction]
pub fn sync_check_ops(count: usize) -> PyResult<()> {
    Ok(sync::check_ops(count).map_err(|e| Error::from(SyncError::from(e)))?)
}

/// Raise ``CommitTooLarge`` for a record block, at a path, that is too large.
#[pyfunction]
pub fn sync_check_record(at: &str, size: usize) -> PyResult<()> {
    Ok(sync::check_record(at, size).map_err(|e| Error::from(SyncError::from(e)))?)
}

/// Raise ``CommitTooLarge`` for a commit's blocks, as a CAR, that are too large.
#[pyfunction]
pub fn sync_check_blocks(size: usize) -> PyResult<()> {
    Ok(sync::check_blocks(size).map_err(|e| Error::from(SyncError::from(e)))?)
}

/// Open a `#commit` body.
#[pyfunction]
pub fn sync_open_commit(body: &Bound<'_, PyAny>) -> PyResult<SyncEvent> {
    let body = to_value(body, 0)?;
    let event = Event::open_commit(&body).map_err(Error::from)?;
    Ok(SyncEvent { event, body })
}

/// Open a `#sync` body.
#[pyfunction]
pub fn sync_open_sync(body: &Bound<'_, PyAny>) -> PyResult<SyncEvent> {
    let body = to_value(body, 0)?;
    let event = Event::open_sync(&body).map_err(Error::from)?;
    Ok(SyncEvent { event, body })
}

/// Open a full current-state CAR (a `getRepo` body).
#[pyfunction]
pub fn sync_open_checkpoint(car: &Bound<'_, PyAny>) -> PyResult<SyncEvent> {
    let event = Event::open_checkpoint(&bytes_like(car)?).map_err(Error::from)?;
    Ok(SyncEvent {
        event,
        body: Value::Null,
    })
}

fn entries_dict<'py>(
    py: Python<'py>,
    entries: BTreeMap<String, Cid>,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (key, cid) in entries {
        dict.set_item(key, py_cid(py, cid)?)?;
    }
    Ok(dict)
}

fn blocks_dict<'py>(py: Python<'py>, blocks: &sync::Blocks) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (cid, block) in blocks {
        dict.set_item(py_cid(py, cid.clone())?, PyBytes::new(py, block))?;
    }
    Ok(dict)
}

#[pymethods]
impl SyncEvent {
    /// The commit block as it arrived.
    #[getter]
    fn commit_block<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.event.commit_block)
    }

    /// Every block the event carried, by CID.
    fn blocks<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        blocks_dict(py, self.event.blocks())
    }

    /// The whole key to CID map under the commit, when the event carries
    /// the whole tree.
    fn load<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        entries_dict(py, self.event.load().map_err(Error::from)?)
    }

    /// Refuse a state the follower is already at or past: `local_rev` and
    /// `local_data` are the rev and tree root of the commit it holds
    /// (None when it holds nothing yet).
    #[pyo3(signature = (what, local_rev, local_data))]
    fn advances(
        &self,
        what: &str,
        local_rev: Option<&str>,
        local_data: Option<&Bound<'_, PyCid>>,
    ) -> PyResult<()> {
        let what = match what {
            "checkpoint" => "checkpoint",
            "#sync" => "#sync",
            _ => "#commit",
        };
        let local = one_commit(local_rev, local_data)?;
        Ok(self.event.advances(what, local).map_err(Error::from)?)
    }

    /// What a verified `#sync` means for a follower whose last commit has
    /// the rev `local_rev` and tree root `local_data`: `("confirmed",
    /// None)`, `("resync", None)`, or `("loaded", entries)`.
    #[pyo3(signature = (local_rev, local_data))]
    fn apply_sync<'py>(
        &self,
        py: Python<'py>,
        local_rev: Option<&str>,
        local_data: Option<&Bound<'py, PyCid>>,
    ) -> PyResult<(&'static str, Option<Bound<'py, PyDict>>)> {
        let local = one_commit(local_rev, local_data)?;
        Ok(
            match self
                .event
                .apply_sync(&self.body, local)
                .map_err(Error::from)?
            {
                Synced::Confirmed => ("confirmed", None),
                Synced::Resync => ("resync", None),
                Synced::Loaded(entries) => ("loaded", Some(entries_dict(py, entries)?)),
            },
        )
    }

    /// Check a verified `#commit` against the state a follower holds: its
    /// `entries`, and the rev and tree root of its last commit (None when
    /// it holds nothing yet). Answers `(changes, records, blocks)`:
    /// `(path, cid or None)` for each op in order, `(path, action, cid,
    /// record)` for each record created or updated, and their blocks.
    #[pyo3(signature = (entries, local_rev, local_data))]
    fn apply_commit<'py>(
        &self,
        py: Python<'py>,
        entries: &Bound<'py, PyDict>,
        local_rev: Option<&Bound<'py, PyString>>,
        local_data: Option<&Bound<'py, PyCid>>,
    ) -> PyResult<(Bound<'py, PyList>, Bound<'py, PyList>, Bound<'py, PyDict>)> {
        let mut held = BTreeMap::new();
        for (key, cid) in entries.iter() {
            let key: String = key.extract()?;
            held.insert(key, cid.cast::<PyCid>()?.get().inner.clone());
        }
        let local_rev = local_rev.map(|rev| rev.to_string_lossy().into_owned());
        let local = match (&local_rev, local_data) {
            (Some(rev), Some(data)) => Some((rev.as_str(), &data.get().inner)),
            (None, None) => None,
            // half a state would skip the checks that need the other half
            _ => {
                return Err(PyValueError::new_err(
                    "local_rev and local_data are one commit: give both or neither",
                ))
            }
        };
        let applied = self
            .event
            .apply_commit(&self.body, &held, local)
            .map_err(Error::from)?;
        let changes = PyList::empty(py);
        for (path, cid) in applied.changes {
            changes.append((path, cid.map(|cid| py_cid(py, cid)).transpose()?))?;
        }
        let records = PyList::empty(py);
        for record in applied.records {
            records.append((
                record.path,
                record.action,
                py_cid(py, record.cid)?,
                to_python(py, record.record)?,
            ))?;
        }
        Ok((changes, records, blocks_dict(py, &applied.blocks)?))
    }
}

/// The rev and tree root of the commit a follower holds, or None when it
/// holds nothing. Half a state would skip the checks that need the other
/// half.
fn one_commit<'a>(
    local_rev: Option<&'a str>,
    local_data: Option<&'a Bound<'_, PyCid>>,
) -> PyResult<Option<(&'a str, &'a Cid)>> {
    match (local_rev, local_data) {
        (Some(rev), Some(data)) => Ok(Some((rev, &data.get().inner))),
        (None, None) => Ok(None),
        _ => Err(PyValueError::new_err(
            "local_rev and local_data are one commit: give both or neither",
        )),
    }
}
