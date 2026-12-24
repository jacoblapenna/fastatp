//! Firehose frames, and what a follower checks before it believes one.
//!
//! A frame is two DAG-CBOR items back to back: a header `{"op": 1, "t":
//! "#commit" | "#sync" | ...}` (or `{"op": -1}` for an error) and a body
//! shaped like `com.atproto.sync.subscribeRepos`.
//!
//! A follower keeps the producer's current key to CID map and its last
//! commit. Each `#commit` is checked two ways before that state moves:
//!
//! - **by induction**: the announced ops, applied to the map the follower
//!   holds, must rebuild exactly the tree root the commit signs (the tree
//!   is deterministic, so there is one right answer); and
//! - **by inversion**, the check a sync v1.1 relay runs: the event's own
//!   blocks, with the ops applied in reverse, must lead back to `prevData`.
//!   This catches a diff that does not carry enough of the tree, which the
//!   first check, working from local state, cannot see.
//!
//! Nothing here opens a socket, resolves a DID or keeps state. An
//! [`Event`] is a body opened far enough to name its signed commit; the
//! caller checks that commit's signature against keys it resolved
//! ([`Commit::verify`]), then asks for the rest with the state it holds,
//! and applies what comes back.

use std::collections::{BTreeMap, HashMap, HashSet};

use thiserror::Error;

use crate::car::{decode_car, CarError};
use crate::cid::Cid;
use crate::commit::{Commit, CommitError};
use crate::dagcbor::{self, DagCborError, Value};
use crate::mst::{self, Change, MemoryBlockStore, MstError};

// --- limits -------------------------------------------------------------------

/// The most record operations one `#commit` announces.
pub const MAX_COMMIT_OPS: usize = 200;
/// The most bytes the `blocks` of one `#commit` hold, as the CAR they are
/// sent as.
pub const MAX_COMMIT_BLOCKS: usize = 2_000_000;
/// The most bytes one record's block holds.
pub const MAX_RECORD_BLOCK: usize = 1_000_000;

/// A commit over one of the sync spec's limits. A repo refuses to make
/// one, and a follower refuses to take one: what a peer may not send, a
/// peer does not accept.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LimitError {
    /// More operations than [`MAX_COMMIT_OPS`].
    #[error(
        "a commit announces at most {MAX_COMMIT_OPS} record operations and this one has {0}: \
         send the writes as several commits"
    )]
    Ops(usize),
    /// A record block over [`MAX_RECORD_BLOCK`] bytes.
    #[error(
        "a record is at most {MAX_RECORD_BLOCK} bytes and the one at {at} is {size}: \
         data this large belongs in a blob"
    )]
    Record {
        /// The record's path.
        at: String,
        /// The size of its block.
        size: usize,
    },
    /// Blocks over [`MAX_COMMIT_BLOCKS`] bytes.
    #[error(
        "the blocks of a commit are at most {MAX_COMMIT_BLOCKS} bytes and these are {0}: \
         send the writes as several commits"
    )]
    Blocks(usize),
}

/// Refuse more operations than one commit announces.
pub fn check_ops(count: usize) -> Result<(), LimitError> {
    if count > MAX_COMMIT_OPS {
        return Err(LimitError::Ops(count));
    }
    Ok(())
}

/// Refuse a record block, the one at the path `at`, that is too large.
pub fn check_record(at: &str, size: usize) -> Result<(), LimitError> {
    if size > MAX_RECORD_BLOCK {
        return Err(LimitError::Record {
            at: at.to_owned(),
            size,
        });
    }
    Ok(())
}

/// Refuse the blocks of a commit, `size` bytes as a CAR, that are too large.
pub fn check_blocks(size: usize) -> Result<(), LimitError> {
    if size > MAX_COMMIT_BLOCKS {
        return Err(LimitError::Blocks(size));
    }
    Ok(())
}

// --- frames -------------------------------------------------------------------

/// Why a frame was not read.
#[derive(Debug, Error, PartialEq)]
pub enum FrameError {
    #[error("malformed frame: {0}")]
    Malformed(DagCborError),
    #[error("trailing bytes after frame body")]
    Trailing,
    /// The header or the body is not a map.
    #[error("malformed frame")]
    NotMaps,
    /// The producer sent an error frame (`op` -1): its `error` and
    /// `message`, as the body gave them.
    #[error("firehose error frame")]
    ErrorFrame {
        error: Option<Value>,
        message: Option<Value>,
    },
    /// The event-stream spec reserves every other op. A frame with one is
    /// not applied as if it were op 1, whatever its `t` says.
    #[error("ignoring frame with unknown op")]
    UnknownOp(Option<Value>),
}

/// One event frame: the header for type `t`, then `body`.
pub fn encode_frame(t: &str, body: &Value) -> Result<Vec<u8>, DagCborError> {
    let header = Value::map(vec![
        ("op", Value::Integer(1)),
        ("t", Value::String(t.to_owned())),
    ]);
    let mut frame = dagcbor::encode(&header)?;
    frame.extend(dagcbor::encode(body)?);
    Ok(frame)
}

/// An error frame. An empty `message` is left out.
pub fn encode_error_frame(error: &str, message: Option<&str>) -> Result<Vec<u8>, DagCborError> {
    let mut body = vec![("error", Value::String(error.to_owned()))];
    if let Some(message) = message.filter(|message| !message.is_empty()) {
        body.push(("message", Value::String(message.to_owned())));
    }
    let mut frame = dagcbor::encode(&Value::map(vec![("op", Value::Integer(-1))]))?;
    frame.extend(dagcbor::encode(&Value::map(body))?);
    Ok(frame)
}

/// Whether this is an error frame: the producer refusing, or giving up on,
/// its reader. It reads the header alone, and says nothing of the body.
pub fn is_error_frame(frame: &[u8]) -> bool {
    // {"op": -1}, which DAG-CBOR has one spelling of
    frame.starts_with(b"\xa1\x62op\x20")
}

/// The WebSocket close code after an error frame: policy, as atproto's own
/// server closes. A normal closure (1000) would say the stream is done, and
/// a reader that was only slow, or is let in later, would never be back.
pub const REFUSED_CLOSE_CODE: u16 = 1008;

/// What a `#commit` frame says about one commit.
#[derive(Debug, Clone)]
pub struct CommitFrame<'a> {
    pub did: &'a str,
    pub seq: i64,
    pub commit: &'a Cid,
    pub rev: &'a str,
    /// The rev of the commit it replaced (`None` for a genesis).
    pub since: Option<&'a str>,
    /// The commit's blocks as a CAR whose root is the commit.
    pub blocks: &'a [u8],
    /// The ops, each shaped as [`op_value`] shapes one.
    pub ops: Vec<Value>,
    pub time: &'a str,
    /// The tree root of the commit it replaced (`None` for a genesis).
    pub prev_data: Option<&'a Cid>,
}

/// One op of a `#commit` body: a create names its record, a delete names
/// the record it removed, an update names both.
pub fn op_value(action: &str, path: &str, cid: Option<&Cid>, prev: Option<&Cid>) -> Value {
    let link = |cid: Option<&Cid>| cid.map_or(Value::Null, |cid| Value::Link(cid.clone()));
    let mut op = vec![
        ("action", Value::String(action.to_owned())),
        ("path", Value::String(path.to_owned())),
        ("cid", link(cid)),
    ];
    if prev.is_some() {
        op.push(("prev", link(prev)));
    }
    Value::map(op)
}

/// A `com.atproto.sync.subscribeRepos#commit` body.
///
/// `rebase` and `blobs` are deprecated in the lexicon but still listed as
/// required there (the reference PDS emits both), so they stay.
pub fn commit_frame_body(frame: CommitFrame<'_>) -> Value {
    let text = |text: &str| Value::String(text.to_owned());
    Value::map(vec![
        ("seq", Value::Integer(frame.seq)),
        ("rebase", Value::Bool(false)),
        ("tooBig", Value::Bool(false)),
        ("repo", text(frame.did)),
        ("commit", Value::Link(frame.commit.clone())),
        ("rev", text(frame.rev)),
        ("since", frame.since.map_or(Value::Null, text)),
        ("blocks", Value::Bytes(frame.blocks.to_vec())),
        ("ops", Value::Array(frame.ops)),
        ("blobs", Value::Array(Vec::new())),
        ("time", text(frame.time)),
        (
            "prevData",
            frame
                .prev_data
                .map_or(Value::Null, |cid| Value::Link(cid.clone())),
        ),
    ])
}

/// A `com.atproto.sync.subscribeRepos#sync` body.
///
/// Per the sync spec `car` holds the commit block only (its root is the
/// commit): a `#sync` asserts the current state, and a consumer that needs
/// the contents fetches them with `getRepo`.
pub fn sync_frame_body(did: &str, seq: i64, rev: &str, car: &[u8], time: &str) -> Value {
    Value::map(vec![
        ("seq", Value::Integer(seq)),
        ("did", Value::String(did.to_owned())),
        ("blocks", Value::Bytes(car.to_vec())),
        ("rev", Value::String(rev.to_owned())),
        ("time", Value::String(time.to_owned())),
    ])
}

/// A `com.atproto.sync.subscribeRepos#account` body: the hosting status.
///
/// Relays ignore `#commit` and `#sync` events for accounts they do not
/// know to be active, so a host announces activation before commits flow.
pub fn account_frame_body(
    did: &str,
    seq: i64,
    time: &str,
    active: bool,
    status: Option<&str>,
) -> Value {
    let mut body = vec![
        ("seq", Value::Integer(seq)),
        ("did", Value::String(did.to_owned())),
        ("time", Value::String(time.to_owned())),
        ("active", Value::Bool(active)),
    ];
    if let Some(status) = status {
        body.push(("status", Value::String(status.to_owned())));
    }
    Value::map(body)
}

/// A `com.atproto.sync.subscribeRepos#identity` body: a prod to refresh
/// what is cached about the DID.
pub fn identity_frame_body(did: &str, seq: i64, time: &str, handle: Option<&str>) -> Value {
    let mut body = vec![
        ("seq", Value::Integer(seq)),
        ("did", Value::String(did.to_owned())),
        ("time", Value::String(time.to_owned())),
    ];
    if let Some(handle) = handle {
        body.push(("handle", Value::String(handle.to_owned())));
    }
    Value::map(body)
}

/// An `#info` frame: a note to the subscriber, not an event.
pub fn encode_info_frame(name: &str, message: &str) -> Result<Vec<u8>, DagCborError> {
    encode_frame(
        "#info",
        &Value::map(vec![
            ("name", Value::String(name.to_owned())),
            ("message", Value::String(message.to_owned())),
        ]),
    )
}

/// The header and body of an event frame.
pub fn decode_frame(data: &[u8]) -> Result<(Value, Value), FrameError> {
    let (header, rest) = dagcbor::decode_first(data).map_err(FrameError::Malformed)?;
    let (body, remainder) = dagcbor::decode_first(rest).map_err(FrameError::Malformed)?;
    if !remainder.is_empty() {
        return Err(FrameError::Trailing);
    }
    if !matches!(header, Value::Map(_)) || !matches!(body, Value::Map(_)) {
        return Err(FrameError::NotMaps);
    }
    match header.get("op") {
        Some(Value::Integer(1)) => Ok((header, body)),
        Some(Value::Integer(-1)) => Err(FrameError::ErrorFrame {
            error: body.get("error").cloned(),
            message: body.get("message").cloned(),
        }),
        other => Err(FrameError::UnknownOp(other.cloned())),
    }
}

// --- events -------------------------------------------------------------------

/// Which kind of body an [`Event`] was opened from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Commit,
    Sync,
    Checkpoint,
}

/// Why an event was refused.
#[derive(Debug, Error)]
pub enum SyncError {
    #[error("{place} is missing required field '{key}'")]
    MissingField {
        place: &'static str,
        key: &'static str,
    },
    /// A field holds a kind of value the event format has no reading for.
    #[error("{0}")]
    Malformed(&'static str),
    #[error("{0}")]
    Car(#[from] CarError),
    #[error("#commit blocks CAR is missing the commit block")]
    CommitBlockMissing,
    #[error("#sync CAR is missing its commit block")]
    SyncCommitBlockMissing,
    #[error("checkpoint CAR is missing its commit block")]
    CheckpointCommitBlockMissing,
    #[error("{0}")]
    Commit(#[from] CommitError),
    #[error("frame rev does not match the signed commit")]
    RevMismatch,
    #[error("#sync rev does not match the signed commit")]
    SyncRevMismatch,
    /// The event does not follow the commit held: `since` is not its rev.
    /// The event or checkpoint is at a rev the follower is already at or
    /// past: a replay, or an older copy. Adopting it would bring back
    /// records the producer has since deleted.
    #[error("{what} at rev {rev} is not newer than the rev held, {local_rev}")]
    Stale {
        /// What was refused: `"#sync"`, `"#commit"` or `"checkpoint"`.
        what: &'static str,
        /// The rev of the commit refused.
        rev: String,
        /// The rev of the commit the follower holds.
        local_rev: String,
    },
    #[error("commit gap")]
    Gap {
        since: Option<Value>,
        local_rev: String,
    },
    /// The follower holds nothing, and the event builds on a tree that is
    /// not the empty one: it joined a producer that already has records.
    #[error("commit gap: the event builds on a repo this follower does not hold")]
    NothingHeld,
    /// The event does not start from the tree held.
    #[error("prevData mismatch")]
    PrevDataMismatch { event: Option<Value>, local: Cid },
    #[error("commit op has invalid path: {0}")]
    InvalidPath(MstError),
    #[error("delete for unknown record {0}")]
    UnknownDelete(String),
    #[error("unknown op action")]
    UnknownAction(Value),
    /// A create or update names a record the event's blocks do not carry.
    #[error("record block missing from event blocks")]
    RecordBlockMissing(Value),
    #[error("record block {cid} is not valid DAG-CBOR: {error}")]
    BadRecord { cid: Cid, error: DagCborError },
    #[error("ops do not reproduce the signed MST root (derived {derived}, commit says {signed})")]
    RootMismatch { derived: Cid, signed: Cid },
    #[error("{0}")]
    Mst(#[from] MstError),
    /// A `#sync` whose tree holds a block that is present and cannot be
    /// read as a tree node.
    #[error("#sync tree is malformed: {0}")]
    MalformedTree(MstError),
    #[error("#commit has since but no prevData (required for inversion)")]
    SinceWithoutPrevData,
    #[error("empty ops but the data root changed")]
    EmptyOpsRootChanged,
    #[error("operation inversion does not re-derive prevData")]
    InversionMismatch { inverted: Cid, event: Value },
    /// The event is over one of the sync spec's limits.
    #[error("{0}")]
    Limit(#[from] LimitError),
    /// The CAR's first root is not the commit the event names.
    #[error("#commit blocks CAR is not rooted at the commit the event names")]
    RootNotCommit,
    /// Two ops name one path. A commit changes a path once.
    #[error("two ops for one path: {0}")]
    DuplicatePath(String),
    /// A create that names a record it replaces: there is none.
    #[error("create at {0} names a previous record")]
    CreateWithPrev(String),
    /// A delete that names a new record: it leaves none.
    #[error("delete at {0} names a new record")]
    DeleteWithCid(String),
}

/// A body opened far enough to name the commit it carries. The commit is
/// parsed, not yet trusted: check its `did` and its signature before
/// asking the event for anything else.
#[derive(Debug, Clone)]
pub struct Event {
    pub kind: Kind,
    pub commit: Commit,
    /// The commit block as it arrived.
    pub commit_block: Vec<u8>,
    /// Every block the event carried, held once and read in place.
    store: MemoryBlockStore,
}

fn field<'a>(
    map: &'a Value,
    key: &'static str,
    place: &'static str,
) -> Result<&'a Value, SyncError> {
    // a value that is not a map has no fields
    map.get(key).ok_or(SyncError::MissingField { place, key })
}

/// A field that may be absent, with null read as absent.
fn optional<'a>(map: &'a Value, key: &str) -> Option<&'a Value> {
    map.get(key).filter(|value| **value != Value::Null)
}

/// The blocks an event carried, by CID.
pub type Blocks = HashMap<Cid, Vec<u8>>;

fn open_car(data: &Value) -> Result<(Vec<Cid>, Blocks), SyncError> {
    let Value::Bytes(car) = data else {
        return Err(SyncError::Malformed("blocks is not a CAR in bytes"));
    };
    let (roots, blocks) = decode_car(car)?;
    // a CID that comes twice keeps its last block
    Ok((roots, blocks.into_iter().collect()))
}

impl Event {
    fn open(kind: Kind, blocks: Blocks, commit_cid: Option<&Cid>) -> Result<Event, SyncError> {
        let missing = || match kind {
            Kind::Commit => SyncError::CommitBlockMissing,
            Kind::Sync => SyncError::SyncCommitBlockMissing,
            Kind::Checkpoint => SyncError::CheckpointCommitBlockMissing,
        };
        let commit_block = commit_cid
            .and_then(|cid| blocks.get(cid))
            .ok_or_else(missing)?
            .clone();
        let commit = Commit::from_dag_cbor(&commit_block)?;
        Ok(Event {
            kind,
            commit,
            commit_block,
            store: MemoryBlockStore::from(blocks),
        })
    }

    /// Open a `#commit` body: its blocks, and the commit block it names.
    pub fn open_commit(body: &Value) -> Result<Event, SyncError> {
        let car = field(body, "blocks", "#commit body")?;
        if let Value::Bytes(bytes) = car {
            // before anything in it is read
            check_blocks(bytes.len())?;
        }
        let (roots, blocks) = open_car(car)?;
        let commit_cid = field(body, "commit", "#commit body")?.as_link();
        if commit_cid.is_some() && roots.first() != commit_cid {
            return Err(SyncError::RootNotCommit);
        }
        Event::open(Kind::Commit, blocks, commit_cid)
    }

    /// Open a `#sync` body: the commit is the CAR's first root.
    pub fn open_sync(body: &Value) -> Result<Event, SyncError> {
        let (roots, blocks) = open_car(field(body, "blocks", "#sync body")?)?;
        Event::open(Kind::Sync, blocks, roots.first())
    }

    /// Open a full current-state CAR (a `getRepo` body).
    pub fn open_checkpoint(car: &[u8]) -> Result<Event, SyncError> {
        let (roots, blocks) = decode_car(car)?;
        Event::open(
            Kind::Checkpoint,
            blocks.into_iter().collect(),
            roots.first(),
        )
    }

    /// Every block the event carried, by CID.
    pub fn blocks(&self) -> &Blocks {
        self.store.blocks()
    }

    /// The whole key to CID map under the commit, when the event carries
    /// the whole repo: every node of the tree and every record it names.
    ///
    /// A record whose block did not come is [`MstError::MissingBlock`], as
    /// a node that did not come is. Otherwise a repo cut short after its
    /// tree would be taken for the whole of it, and the records left out
    /// would be paths nobody could read.
    pub fn load(&self) -> Result<BTreeMap<String, Cid>, MstError> {
        let entries = mst::load(&self.store, &self.commit.data)?;
        match entries
            .values()
            .find(|cid| !self.blocks().contains_key(*cid))
        {
            Some(absent) => Err(MstError::MissingBlock(absent.clone())),
            None => Ok(entries),
        }
    }

    /// Refuse a state the follower is already at or past. `local` is the
    /// rev and tree root of the commit it holds (None when it holds
    /// nothing yet), and `what` names the thing checked in the error.
    ///
    /// A signed commit stays validly signed for ever, so the host or relay
    /// a follower reads from can send an old `#sync`, or an old copy of the
    /// repo, again. The signature says who wrote the state, never that it
    /// is the latest: the rev says that. A follower that went back would
    /// hold records their owner has since deleted.
    ///
    /// The same rev over the same tree is let through: a stream that
    /// reconnects may send an event twice, and that changes nothing.
    pub fn advances(
        &self,
        what: &'static str,
        local: Option<(&str, &Cid)>,
    ) -> Result<(), SyncError> {
        let Some((local_rev, local_data)) = local else {
            return Ok(());
        };
        let rev = self.commit.rev.as_str();
        if rev > local_rev || (rev == local_rev && &self.commit.data == local_data) {
            return Ok(());
        }
        Err(SyncError::Stale {
            what,
            rev: rev.to_owned(),
            local_rev: local_rev.to_owned(),
        })
    }

    /// What a verified `#sync` means for a follower whose last commit has
    /// the rev and tree root `local` (None when it holds nothing yet).
    pub fn apply_sync(
        &self,
        body: &Value,
        local: Option<(&str, &Cid)>,
    ) -> Result<Synced, SyncError> {
        if body.get("rev").and_then(Value::as_str) != Some(self.commit.rev.as_str()) {
            return Err(SyncError::SyncRevMismatch);
        }
        self.advances("#sync", local)?;
        if local.map(|(_, data)| data) == Some(&self.commit.data) {
            return Ok(Synced::Confirmed);
        }
        match self.load() {
            Ok(entries) => Ok(Synced::Loaded(entries)),
            // a block not sent, as in the commit-only #sync the spec
            // describes: the follower knows only that a signed commit names
            // a state it does not hold. Nothing is adopted, and the state
            // must be fetched and verified on its own
            Err(MstError::MissingBlock(_)) => Ok(Synced::Resync),
            // a node that is there and wrong is another matter. Its bytes
            // hash to the CID the signed commit leads to, so the key holder
            // signed for it, and fetching the repo would bring the same
            // bytes back. The event is refused
            Err(malformed) => Err(SyncError::MalformedTree(malformed)),
        }
    }

    /// Check a verified `#commit` against the state a follower holds:
    /// `entries` is its key to CID map, `local` the rev and tree root of
    /// its last commit (None when it holds nothing yet). Answers with what
    /// to change; nothing is changed here.
    pub fn apply_commit(
        &self,
        body: &Value,
        entries: &BTreeMap<String, Cid>,
        local: Option<(&str, &Cid)>,
    ) -> Result<Applied, SyncError> {
        let commit = &self.commit;
        if body.get("rev").and_then(Value::as_str) != Some(commit.rev.as_str()) {
            return Err(SyncError::RevMismatch);
        }
        if let Some((local_rev, local_data)) = local {
            // a commit at or before the one held is an old event sent
            // again, and is refused as that before it is looked at as a
            // gap: a gap is answered by fetching the repo, and a replay
            // must not be able to ask for a fetch. The same rev is refused
            // too: every commit takes a new one
            if commit.rev.as_str() <= local_rev {
                return Err(SyncError::Stale {
                    what: "#commit",
                    rev: commit.rev.clone(),
                    local_rev: local_rev.to_owned(),
                });
            }
            let since = optional(body, "since");
            if since.and_then(Value::as_str) != Some(local_rev) {
                return Err(SyncError::Gap {
                    since: since.cloned(),
                    local_rev: local_rev.to_owned(),
                });
            }
            let prev_data = optional(body, "prevData");
            if prev_data.and_then(Value::as_link) != Some(local_data) {
                return Err(SyncError::PrevDataMismatch {
                    event: prev_data.cloned(),
                    local: local_data.clone(),
                });
            }
        }

        if local.is_none() && entries.is_empty() {
            // a follower that holds nothing can check a commit only if it
            // starts from nothing. One that builds on records is a gap
            // like any other, closed by fetching the repo; left to the
            // root check it would be refused as a bad event, and so
            // would every commit after it
            if let Some(prev_data) = optional(body, "prevData") {
                let empty = mst::build(&mut MemoryBlockStore::new(), &BTreeMap::new())?;
                if prev_data.as_link() != Some(&empty) {
                    return Err(SyncError::NothingHeld);
                }
            }
        }

        let mut entries = entries.clone();
        let mut applied = Applied::default();
        for op in ops(body)? {
            let path = field(op, "path", "commit op")?;
            let action = field(op, "action", "commit op")?;
            let Some(path) = path.as_str() else {
                return Err(SyncError::Malformed("commit op path is not a string"));
            };
            mst::validate_mst_key(path).map_err(SyncError::InvalidPath)?;
            let action = match action.as_str() {
                Some("delete") => {
                    if entries.remove(path).is_none() {
                        return Err(SyncError::UnknownDelete(path.to_owned()));
                    }
                    applied.changes.push((path.to_owned(), None));
                    continue;
                }
                Some("create") => "create",
                Some("update") => "update",
                _ => return Err(SyncError::UnknownAction(action.clone())),
            };
            let named = field(op, "cid", "commit op")?;
            let Some((cid, block)) = named
                .as_link()
                .and_then(|cid| Some((cid, self.blocks().get(cid)?)))
            else {
                return Err(SyncError::RecordBlockMissing(named.clone()));
            };
            check_record(path, block.len())?;
            let record = dagcbor::decode(block).map_err(|error| SyncError::BadRecord {
                cid: cid.clone(),
                error,
            })?;
            entries.insert(path.to_owned(), cid.clone());
            applied.changes.push((path.to_owned(), Some(cid.clone())));
            applied.blocks.insert(cid.clone(), block.clone());
            applied.records.push(NewRecord {
                path: path.to_owned(),
                action,
                cid: cid.clone(),
                record,
            });
        }

        // by induction: the tree over the announced keys is the signed one
        let derived = mst::build(&mut MemoryBlockStore::new(), &entries)?;
        if derived != commit.data {
            return Err(SyncError::RootMismatch {
                derived,
                signed: commit.data.clone(),
            });
        }
        // by inversion: the event's own blocks lead back to prevData
        self.invert(body)?;
        Ok(applied)
    }

    /// The inversion check on this event's blocks. See
    /// [`verify_commit_inversion`].
    fn invert(&self, body: &Value) -> Result<Option<Cid>, SyncError> {
        // the ops are checked whether or not there is a tree to invert
        // them against: a first commit has none
        let ops = ops(body)?;
        let Some(prev_data) = optional(body, "prevData") else {
            if optional(body, "since").is_some() {
                return Err(SyncError::SinceWithoutPrevData);
            }
            return Ok(None);
        };
        let mut changes = Vec::new();
        for op in ops {
            let key = match op.get("path") {
                Some(Value::String(key)) => key.clone(),
                _ => return Err(SyncError::Malformed("commit op path is not a string")),
            };
            let link = |name: &str| match optional(op, name) {
                None => Ok(None),
                Some(Value::Link(cid)) => Ok(Some(cid.clone())),
                Some(_) => Err(SyncError::Malformed(
                    "commit op names a record that is not a CID",
                )),
            };
            let (cid, prev) = (link("cid")?, link("prev")?);
            let action = op.get("action").cloned().unwrap_or(Value::Null);
            changes.push(match action.as_str() {
                Some("create") => Change::Create { key, cid },
                Some("update") => Change::Update { key, cid, prev },
                Some("delete") => Change::Delete { key, prev },
                _ => return Err(SyncError::UnknownAction(action)),
            });
        }
        if changes.is_empty() {
            // an empty commit (a fresh rev or signature) must not move the
            // tree; there is nothing to invert and no tree blocks to ask
            // for (the reference PDS sends the commit block alone)
            if prev_data.as_link() != Some(&self.commit.data) {
                return Err(SyncError::EmptyOpsRootChanged);
            }
            return Ok(Some(self.commit.data.clone()));
        }
        let inverted = mst::invert_changes(&self.store, &self.commit.data, &changes)?;
        if prev_data.as_link() != Some(&inverted) {
            return Err(SyncError::InversionMismatch {
                inverted,
                event: prev_data.clone(),
            });
        }
        Ok(Some(inverted))
    }
}

/// The ops of a `#commit` body, none when the field is absent, checked
/// for what any reader of them relies on: no more than a commit
/// announces, each with a path, a path named once, a create that names no
/// record before it and a delete that names none after it.
fn ops(body: &Value) -> Result<&[Value], SyncError> {
    let ops = match body.get("ops") {
        None => return Ok(&[]),
        Some(Value::Array(ops)) => ops,
        Some(_) => return Err(SyncError::Malformed("ops is not a list")),
    };
    check_ops(ops.len())?;
    let mut paths = HashSet::new();
    for op in ops {
        let Some(path) = field(op, "path", "commit op")?.as_str() else {
            return Err(SyncError::Malformed("commit op path is not a string"));
        };
        // a commit changes a path once: its ops are inverted against the
        // tree, where a path holds one record
        if !paths.insert(path) {
            return Err(SyncError::DuplicatePath(path.to_owned()));
        }
        match field(op, "action", "commit op")?.as_str() {
            Some("create") if optional(op, "prev").is_some() => {
                return Err(SyncError::CreateWithPrev(path.to_owned()));
            }
            Some("delete") if optional(op, "cid").is_some() => {
                return Err(SyncError::DeleteWithCid(path.to_owned()));
            }
            _ => {}
        }
    }
    Ok(ops)
}

/// What a verified `#sync` asks of a follower.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Synced {
    /// It asserts the tree already held (perhaps signed afresh): keep the
    /// state, adopt the commit.
    Confirmed,
    /// It carried the whole tree: adopt these entries and its blocks.
    Loaded(BTreeMap<String, Cid>),
    /// A block of the tree was not sent, as in the commit alone the spec
    /// says a `#sync` carries: fetch the repo and open it with
    /// [`Event::open_checkpoint`].
    Resync,
}

/// A record a commit created or updated.
#[derive(Debug, Clone, PartialEq)]
pub struct NewRecord {
    pub path: String,
    pub action: &'static str,
    pub cid: Cid,
    pub record: Value,
}

/// What a verified `#commit` changes in a follower's state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Applied {
    /// Each op in order: the path, and its record's CID or None for a
    /// delete.
    pub changes: Vec<(String, Option<Cid>)>,
    /// The records created or updated, decoded.
    pub records: Vec<NewRecord>,
    /// Their blocks, to store.
    pub blocks: Blocks,
}

/// Verify a `#commit` body by operation inversion, the algorithm a sync
/// v1.1 relay runs: read `blocks` as a partial tree rooted at the commit's
/// `data`, apply `ops` in reverse, and require the root that gives to be
/// `prevData`.
///
/// Answers with that previous root, or None for a genesis commit, which
/// carries no `prevData` and has nothing to lead back to. An error is a
/// relay's exact reason to refuse the event: the diff cannot support the
/// inversion, or the ops are not what happened.
pub fn verify_commit_inversion(body: &Value) -> Result<Option<Cid>, SyncError> {
    Event::open_commit(body)?.invert(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_round_trips() {
        let body = Value::map(vec![("seq", Value::Integer(7))]);
        let frame = encode_frame("#commit", &body).unwrap();
        let (header, read) = decode_frame(&frame).unwrap();
        assert_eq!(header.get("t").and_then(Value::as_str), Some("#commit"));
        assert_eq!(read, body);
    }

    #[test]
    fn frame_bodies_have_the_lexicon_fields() {
        let commit = Cid::from_dag_cbor(b"commit");
        let record = Cid::from_dag_cbor(b"record");
        let old = Cid::from_dag_cbor(b"old");
        let ops = vec![
            op_value("create", "a.b/1", Some(&record), None),
            op_value("update", "a.b/2", Some(&record), Some(&old)),
            op_value("delete", "a.b/3", None, Some(&old)),
        ];
        // a create names no prev at all; a delete's cid is null
        assert!(ops[0].get("prev").is_none());
        assert_eq!(ops[1].get("prev"), Some(&Value::Link(old.clone())));
        assert_eq!(ops[2].get("cid"), Some(&Value::Null));

        let body = commit_frame_body(CommitFrame {
            did: "did:web:a.example",
            seq: 3,
            commit: &commit,
            rev: "3k",
            since: None,
            blocks: b"car",
            ops,
            time: "2026-12-06T00:00:00Z",
            prev_data: None,
        });
        assert_eq!(body.get("seq"), Some(&Value::Integer(3)));
        assert_eq!(
            body.get("repo").and_then(Value::as_str),
            Some("did:web:a.example")
        );
        assert_eq!(body.get("commit"), Some(&Value::Link(commit)));
        // a genesis has no since and no prevData: both are there, and null
        assert_eq!(body.get("since"), Some(&Value::Null));
        assert_eq!(body.get("prevData"), Some(&Value::Null));
        assert_eq!(body.get("rebase"), Some(&Value::Bool(false)));
        assert_eq!(body.get("tooBig"), Some(&Value::Bool(false)));
        assert_eq!(body.get("blobs"), Some(&Value::Array(vec![])));
        assert_eq!(
            body.get("ops")
                .and_then(Value::as_array)
                .map(<[Value]>::len),
            Some(3)
        );

        let sync = sync_frame_body("did:web:a.example", 4, "3k", b"car", "t");
        assert_eq!(
            sync.get("blocks").and_then(Value::as_bytes),
            Some(&b"car"[..])
        );
        assert_eq!(
            sync.get("did").and_then(Value::as_str),
            Some("did:web:a.example")
        );

        let account = account_frame_body("did:web:a.example", 5, "t", true, None);
        assert_eq!(account.get("active"), Some(&Value::Bool(true)));
        assert!(account.get("status").is_none());
        let gone = account_frame_body("did:web:a.example", 6, "t", false, Some("deactivated"));
        assert_eq!(
            gone.get("status").and_then(Value::as_str),
            Some("deactivated")
        );

        let identity = identity_frame_body("did:web:a.example", 7, "t", None);
        assert!(identity.get("handle").is_none());
        let named = identity_frame_body("did:web:a.example", 7, "t", Some("a.example"));
        assert_eq!(
            named.get("handle").and_then(Value::as_str),
            Some("a.example")
        );

        let info = encode_info_frame("OutdatedCursor", "old").unwrap();
        let (header, body) = decode_frame(&info).unwrap();
        assert_eq!(header.get("t").and_then(Value::as_str), Some("#info"));
        assert_eq!(
            body.get("name").and_then(Value::as_str),
            Some("OutdatedCursor")
        );
    }

    #[test]
    fn an_error_frame_is_an_error() {
        let frame = encode_error_frame("FutureCursor", Some("too far")).unwrap();
        assert_eq!(
            decode_frame(&frame),
            Err(FrameError::ErrorFrame {
                error: Some(Value::String("FutureCursor".to_owned())),
                message: Some(Value::String("too far".to_owned())),
            })
        );
        assert!(is_error_frame(&frame));
        let info = encode_info_frame("OutdatedCursor", "old").unwrap();
        assert!(!is_error_frame(&info) && !is_error_frame(b""));
        let bare = encode_error_frame("Boom", Some("")).unwrap();
        assert_eq!(
            decode_frame(&bare),
            Err(FrameError::ErrorFrame {
                error: Some(Value::String("Boom".to_owned())),
                message: None,
            })
        );
    }

    fn frame(header: Value, body: Value) -> Vec<u8> {
        let mut frame = dagcbor::encode(&header).unwrap();
        frame.extend(dagcbor::encode(&body).unwrap());
        frame
    }

    #[test]
    fn only_op_one_is_an_event() {
        let body = Value::map(Vec::<(&str, Value)>::new());
        for op in [
            Value::Integer(2),
            Value::Integer(0),
            Value::Bool(true),
            Value::Null,
        ] {
            let header = Value::map(vec![
                ("op", op.clone()),
                ("t", Value::String("#commit".into())),
            ]);
            assert_eq!(
                decode_frame(&frame(header, body.clone())),
                Err(FrameError::UnknownOp(Some(op)))
            );
        }
        let header = Value::map(vec![("t", Value::String("#commit".into()))]);
        assert_eq!(
            decode_frame(&frame(header, body)),
            Err(FrameError::UnknownOp(None))
        );
    }

    #[test]
    fn a_frame_is_two_maps_and_nothing_more() {
        let good = encode_frame("#info", &Value::map(Vec::<(&str, Value)>::new())).unwrap();
        let mut long = good.clone();
        long.push(0);
        assert_eq!(decode_frame(&long), Err(FrameError::Trailing));
        assert!(matches!(
            decode_frame(&good[..good.len() - 1]),
            Err(FrameError::Malformed(_))
        ));
        assert!(matches!(decode_frame(b""), Err(FrameError::Malformed(_))));
        let header = Value::map(vec![("op", Value::Integer(1))]);
        assert_eq!(
            decode_frame(&frame(header, Value::Array(vec![]))),
            Err(FrameError::NotMaps)
        );
    }

    #[test]
    fn a_body_without_its_fields_does_not_open() {
        let empty = Value::map(Vec::<(&str, Value)>::new());
        assert!(matches!(
            Event::open_commit(&empty).unwrap_err(),
            SyncError::MissingField {
                place: "#commit body",
                key: "blocks"
            }
        ));
        assert!(matches!(
            Event::open_sync(&Value::Null).unwrap_err(),
            SyncError::MissingField {
                place: "#sync body",
                key: "blocks"
            }
        ));
        let text = Value::map(vec![("blocks", Value::String("car".into()))]);
        assert!(matches!(
            Event::open_commit(&text).unwrap_err(),
            SyncError::Malformed(_)
        ));
        assert!(matches!(
            Event::open_checkpoint(b"not a car").unwrap_err(),
            SyncError::Car(_)
        ));
    }
}
