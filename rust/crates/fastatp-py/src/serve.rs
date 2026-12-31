//! What `fastatp.server.peer_server` decides, served from the core.
//!
//! The Python server keeps its sockets, its queues and its repos. Which
//! parameters a route needs, how a list is paged, the bodies it answers
//! with, the firehose frame bodies and the words of every refusal are
//! asked here, so a Python peer server and a Rust one answer alike.

use fastatp_core::cid::Cid;
use fastatp_core::dagcbor::Value;
use fastatp_core::serve::{self, Hosted, Listing, Refusal as ServeRefusal};
use fastatp_core::sync::{self, CommitFrame};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use crate::convert::{bytes_like, to_python, to_value};
use crate::errors::Error;

/// A refusal as the answer it becomes: status, error name, message.
type Refusal = (u16, &'static str, String);

fn refusal(refused: ServeRefusal) -> Refusal {
    (refused.status(), refused.name(), refused.to_string())
}

fn link(value: &Bound<'_, PyAny>, what: &str) -> PyResult<Cid> {
    match to_value(value, 0)? {
        Value::Link(cid) => Ok(cid),
        _ => Err(PyValueError::new_err(format!("{what} must be a CID"))),
    }
}

/// The paths, media types and headers of the sync routes, by name.
#[pyfunction]
pub fn serve_constants(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let constants = PyDict::new(py);
    for (name, value) in [
        ("FIREHOSE_PATH", serve::FIREHOSE_PATH),
        ("GET_REPO_PATH", serve::GET_REPO_PATH),
        ("LIST_REPOS_PATH", serve::LIST_REPOS_PATH),
        ("GET_LATEST_COMMIT_PATH", serve::GET_LATEST_COMMIT_PATH),
        ("GET_REPO_STATUS_PATH", serve::GET_REPO_STATUS_PATH),
        ("DESCRIBE_SERVER_PATH", serve::DESCRIBE_SERVER_PATH),
        ("GET_RECORD_PATH", serve::GET_RECORD_PATH),
        ("GET_NEWEST_RECORDS_PATH", serve::GET_NEWEST_RECORDS_PATH),
        ("GET_BLOB_PATH", serve::GET_BLOB_PATH),
        ("LIST_BLOBS_PATH", serve::LIST_BLOBS_PATH),
        ("CAR_MEDIA_TYPE", serve::CAR_MEDIA_TYPE),
        ("BLOB_MEDIA_TYPE", serve::BLOB_MEDIA_TYPE),
        ("SEQ_HEADER", serve::SEQ_HEADER),
        ("REV_HEADER", serve::REV_HEADER),
    ] {
        constants.set_item(name, value)?;
    }
    Ok(constants)
}

/// The refusal for a route whose named parameters were not all given.
/// `given` pairs each name the route needs with whether it was.
#[pyfunction]
pub fn serve_require(given: Vec<(String, bool)>) -> Option<Refusal> {
    let given: Vec<(&str, bool)> = given
        .iter()
        .map(|(name, present)| (name.as_str(), *present))
        .collect();
    serve::require(&given).err().map(refusal)
}

/// How many entries a list answers with for this `limit` parameter, or the
/// refusal (a tuple) when it is not a whole number.
#[pyfunction]
#[pyo3(signature = (param))]
pub fn serve_limit<'py>(py: Python<'py>, param: Option<&str>) -> PyResult<Bound<'py, PyAny>> {
    match serve::limit(param) {
        Ok(limit) => Ok(limit.into_pyobject(py)?.into_any()),
        Err(refused) => Ok(refusal(refused).into_pyobject(py)?.into_any()),
    }
}

/// What a caller asks `getRecord` for, as `(collection, rkey)`, or the
/// refusal (a tuple whose first item is an int).
#[pyfunction]
#[pyo3(signature = (did, collection, rkey))]
pub fn serve_record_asked<'py>(
    py: Python<'py>,
    did: Option<&str>,
    collection: Option<&str>,
    rkey: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    match serve::record_asked(did, collection, rkey) {
        Ok(asked) => Ok(asked.into_pyobject(py)?.into_any()),
        Err(refused) => Ok(refusal(refused).into_pyobject(py)?.into_any()),
    }
}

/// What a caller asks `getNewestRecords` for, as `(collection, limit,
/// before)`, or the refusal (a tuple whose first item is an int).
#[pyfunction]
#[pyo3(signature = (did, collection, limit, before))]
pub fn serve_newest_asked<'py>(
    py: Python<'py>,
    did: Option<&str>,
    collection: Option<&str>,
    limit: Option<&str>,
    before: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    match serve::newest_asked(did, collection, limit, before) {
        Ok(asked) => Ok(asked.into_pyobject(py)?.into_any()),
        Err(refused) => Ok(refusal(refused).into_pyobject(py)?.into_any()),
    }
}

/// The cursor a subscriber asked to resume after (an int, or None when it
/// gave none), or the refusal (a tuple) when it is not a whole number.
#[pyfunction]
#[pyo3(signature = (param))]
pub fn serve_cursor<'py>(py: Python<'py>, param: Option<&str>) -> PyResult<Bound<'py, PyAny>> {
    match serve::cursor(param) {
        Ok(cursor) => Ok(cursor.into_pyobject(py)?.into_any()),
        Err(refused) => Ok(refusal(refused).into_pyobject(py)?.into_any()),
    }
}

/// A refusal the server's own code found: `"repo-not-found"` (with the DID
/// asked for, or None), `"record-not-found"` (collection, rkey),
/// `"blob-not-found"` (the CID as asked), `"bad-cid"`, `"too-slow"` or
/// `"post-quantum-required"` (the DID).
#[pyfunction]
#[pyo3(signature = (kind, first=None, second=None))]
pub fn serve_refusal(
    kind: &str,
    first: Option<String>,
    second: Option<String>,
) -> PyResult<Refusal> {
    Ok(refusal(match kind {
        "repo-not-found" => ServeRefusal::RepoNotFound(first),
        "record-not-found" => ServeRefusal::RecordNotFound {
            collection: first.unwrap_or_default(),
            rkey: second.unwrap_or_default(),
        },
        "blob-not-found" => ServeRefusal::BlobNotFound(first.unwrap_or_default()),
        "bad-cid" => ServeRefusal::BadCid,
        "too-slow" => ServeRefusal::ConsumerTooSlow,
        "post-quantum-required" => ServeRefusal::PostQuantumRequired(first.unwrap_or_default()),
        other => {
            return Err(PyValueError::new_err(format!(
                "unknown peer server refusal {other:?}"
            )))
        }
    }))
}

/// The refusal for a cursor ahead of a stream whose last seq is `seq`.
#[pyfunction]
pub fn serve_future_cursor(cursor: i64, seq: i64) -> Refusal {
    refusal(ServeRefusal::FutureCursor { cursor, seq })
}

/// One page of a sorted list: the entries after `cursor`, at most `limit`,
/// and the cursor to answer with when more follow.
#[pyfunction]
#[pyo3(signature = (entries, cursor, limit))]
pub fn serve_page_after(
    entries: Vec<String>,
    cursor: Option<&str>,
    limit: usize,
) -> (Vec<String>, Option<String>) {
    serve::page_after(entries, cursor, limit)
}

/// The CIDs `listBlobs` answers with for `since`, from each blob's CID and
/// the rev it was added at.
#[pyfunction]
#[pyo3(signature = (blobs, since))]
pub fn serve_blobs_since(blobs: Vec<(String, Option<String>)>, since: Option<&str>) -> Vec<String> {
    serve::blobs_since(blobs, since)
}

/// The body of a `listRepos` answer, from each repo's DID, head, rev,
/// and the hosting status its last `#account` frame announced.
#[pyfunction]
#[pyo3(signature = (repos, cursor))]
pub fn serve_list_repos_body(
    py: Python<'_>,
    repos: Vec<(String, String, String, bool, Option<String>)>,
    cursor: Option<String>,
) -> PyResult<Bound<'_, PyAny>> {
    let repos = repos
        .into_iter()
        .map(|(did, head, rev, active, reason)| Listing {
            did,
            head,
            rev,
            status: Hosted { active, reason },
        })
        .collect();
    to_python(py, serve::list_repos_body(repos, cursor))
}

/// The body of a `getRepoStatus` answer.
#[pyfunction]
#[pyo3(signature = (did, active, reason, rev))]
pub fn serve_repo_status_body<'py>(
    py: Python<'py>,
    did: &str,
    active: bool,
    reason: Option<String>,
    rev: &str,
) -> PyResult<Bound<'py, PyAny>> {
    to_python(
        py,
        serve::repo_status_body(did, &Hosted { active, reason }, rev),
    )
}

/// The body of a `describeServer` answer.
#[pyfunction]
pub fn serve_describe_server_body<'py>(
    py: Python<'py>,
    host_did: &str,
) -> PyResult<Bound<'py, PyAny>> {
    to_python(py, serve::describe_server_body(host_did))
}

/// The body of a `getLatestCommit` answer.
#[pyfunction]
pub fn serve_latest_commit_body<'py>(
    py: Python<'py>,
    cid: &str,
    rev: &str,
) -> PyResult<Bound<'py, PyAny>> {
    to_python(py, serve::latest_commit_body(cid, rev))
}

/// The body of a `listBlobs` answer.
#[pyfunction]
#[pyo3(signature = (cids, cursor))]
pub fn serve_list_blobs_body(
    py: Python<'_>,
    cids: Vec<String>,
    cursor: Option<String>,
) -> PyResult<Bound<'_, PyAny>> {
    to_python(py, serve::list_blobs_body(cids, cursor))
}

/// A `#commit` frame body. `ops` are the commit's ops as the repo shaped
/// them, and `blocks` its blocks as a CAR rooted at the commit.
#[pyfunction]
#[pyo3(signature = (did, seq, commit, rev, since, blocks, ops, time, prev_data))]
#[allow(clippy::too_many_arguments)]
pub fn frame_commit_body<'py>(
    py: Python<'py>,
    did: &str,
    seq: i64,
    commit: &Bound<'py, PyAny>,
    rev: &str,
    since: Option<&str>,
    blocks: &Bound<'py, PyAny>,
    ops: &Bound<'py, PyAny>,
    time: &str,
    prev_data: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let Value::Array(ops) = to_value(ops, 0)? else {
        return Err(PyValueError::new_err("ops must be a list"));
    };
    let commit = link(commit, "commit")?;
    let prev_data = prev_data.map(|cid| link(cid, "prev_data")).transpose()?;
    let blocks = bytes_like(blocks)?;
    to_python(
        py,
        sync::commit_frame_body(CommitFrame {
            did,
            seq,
            commit: &commit,
            rev,
            since,
            blocks: &blocks,
            ops,
            time,
            prev_data: prev_data.as_ref(),
        }),
    )
}

/// A `#sync` frame body.
#[pyfunction]
pub fn frame_sync_body<'py>(
    py: Python<'py>,
    did: &str,
    seq: i64,
    rev: &str,
    car: &Bound<'py, PyAny>,
    time: &str,
) -> PyResult<Bound<'py, PyAny>> {
    to_python(
        py,
        sync::sync_frame_body(did, seq, rev, &bytes_like(car)?, time),
    )
}

/// An `#account` frame body.
#[pyfunction]
#[pyo3(signature = (did, seq, time, active, status))]
pub fn frame_account_body<'py>(
    py: Python<'py>,
    did: &str,
    seq: i64,
    time: &str,
    active: bool,
    status: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    to_python(py, sync::account_frame_body(did, seq, time, active, status))
}

/// An `#identity` frame body.
#[pyfunction]
#[pyo3(signature = (did, seq, time, handle))]
pub fn frame_identity_body<'py>(
    py: Python<'py>,
    did: &str,
    seq: i64,
    time: &str,
    handle: Option<&str>,
) -> PyResult<Bound<'py, PyAny>> {
    to_python(py, sync::identity_frame_body(did, seq, time, handle))
}

/// Whether a firehose frame is the producer's error frame.
#[pyfunction]
pub fn frame_is_error(frame: &[u8]) -> bool {
    sync::is_error_frame(frame)
}

/// The `#info` frame a subscriber gets when its cursor is older than what
/// the host kept, before the checkpoint.
#[pyfunction]
pub fn frame_outdated_cursor(py: Python<'_>) -> PyResult<Bound<'_, PyBytes>> {
    let (name, message) = serve::OUTDATED_CURSOR;
    let frame = sync::encode_info_frame(name, message).map_err(Error::from)?;
    Ok(PyBytes::new(py, &frame))
}
