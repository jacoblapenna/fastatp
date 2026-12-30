//! A verified copy of one peer's repo, kept up to date from its firehose.
//!
//! A [`RepoMirror`] is the following half of sync. It is fed what the
//! producer sends, frame by frame, and holds what those frames prove: the
//! records, the last signed commit, and the sequence number to resume
//! from. It opens no socket and starts nothing: whoever carries the
//! frames hands them over.
//!
//! Every commit is checked three ways before anything changes. Its
//! signature must verify under a signing key of the producer's DID
//! document, resolved afresh each time so a rotated key stops working.
//! The announced writes, applied to the records held, must rebuild
//! exactly the tree the commit signed. And the event's own blocks, with
//! the writes undone, must lead back to the tree held before. An event
//! that fails any of them is refused and the mirror is as it was.
//!
//! ```
//! use fastatp::dagcbor::Value;
//! use fastatp::identity::Identity;
//! use fastatp::mirror::RepoMirror;
//! use fastatp::resolver::KeyResolver;
//!
//! # pollster::block_on(async {
//! let mut alice = Identity::builder().bootstrap().await?;
//! let note = Value::map(vec![("text", Value::from("hello"))]);
//! alice.repo_mut().put_record("com.example.note", "first", note).await?;
//!
//! // bob holds a copy: the whole repo once, then a frame per commit
//! let mut copy = RepoMirror::new(alice.did(), KeyResolver);
//! copy.load_checkpoint(&alice.repo().export_car()?).await?;
//! assert!(copy.get_record("com.example.note", "first")?.is_some());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use fastatp_core::car;
use fastatp_core::mst;
use fastatp_core::sync::Synced;
use thiserror::Error;

pub use fastatp_core::sync::NewRecord;
/// The firehose's own pieces, for a builder who looks at a frame before,
/// or instead of, handing it to a mirror: [`decode_frame`] splits a frame
/// into its header and body, and [`Event`] opens a `#commit` or `#sync`
/// body, or a whole-repo CAR, far enough to name the commit it carries.
/// Opening one checks nothing: a mirror checks the signature.
pub use fastatp_core::sync::{decode_frame, Blocks, Event, FrameError, Kind, SyncError};

use crate::cid::Cid;
use crate::commit::Commit;
use crate::crypto::{AcceptedAlgorithms, Algorithm};
use crate::dagcbor::{self, DagCborError, Value};
use crate::policy::{DeprecatedKey, DeprecatedKeyHandler, Refusal, Seen};
use crate::repo::RepoError;
use crate::resolver::{signing_keys, KeysError, ResolveError, Resolver};

/// Why the mirror refused what it was fed. The mirror is unchanged.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MirrorError {
    /// The bytes are not an event frame, or are the producer's own error
    /// frame.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// The event does not hold together, or does not follow what the
    /// mirror holds.
    #[error(transparent)]
    Event(#[from] SyncError),
    /// The commit is for another DID than the one mirrored.
    #[error("commit is for {commit}, expected {expected}")]
    WrongDid {
        /// The DID the commit names.
        commit: String,
        /// The DID this mirror follows.
        expected: String,
    },
    /// The commit's signature verifies under none of the producer's
    /// current signing keys.
    #[error("{0}: commit signature does not verify")]
    BadSignature(String),
    /// The commit verified under a key of a deprecated type, and the
    /// handler set with [`RepoMirror::on_deprecated_key`] refused it.
    #[error(
        "{did}: commit is signed with a {} key, which this peer's deprecated-key handler refuses",
        algorithm.name()
    )]
    DeprecatedKey {
        /// The producer.
        did: String,
        /// The type of the key that signed.
        algorithm: Algorithm,
    },
    /// The producer signs with an algorithm this mirror was not told to
    /// accept ([`RepoMirror::accepting`]), so no signature was looked at.
    #[error(
        "{did}: signs its records with {}, which this peer has not chosen to accept",
        .algorithm.name()
    )]
    AlgorithmNotAccepted {
        /// The producer.
        did: String,
        /// The algorithm of its signing key.
        algorithm: Algorithm,
    },
    /// No document could be had for the producer, so the event was not
    /// checked at all. The cause may pass, and the same event may verify
    /// a moment later.
    #[error(transparent)]
    Unresolved(ResolveError),
    /// The producer's document is not one to check a signature against:
    /// it is for another DID, or names no usable signing key.
    #[error("{did}: unusable DID document: {reason}")]
    BadDocument {
        /// The producer.
        did: String,
        /// What is wrong with its document.
        reason: String,
    },
    /// The producer sent a frame larger than the frame source takes in,
    /// so it was not read. A `PeerApp` reports it;
    /// a mirror fed by hand never sees one.
    #[error("{did}: sent a frame over {limit} bytes, which was not read")]
    FrameTooLarge {
        /// The producer.
        did: String,
        /// The most bytes a frame may have.
        limit: usize,
    },
    /// The producer's whole repo was wanted and could not be fetched: the
    /// frame source failed to fetch it, or has no way to. A
    /// `PeerApp` reports it; a mirror fed by hand
    /// never sees one.
    #[error("{did}: its repo could not be fetched: {reason}")]
    NotFetched {
        /// The producer.
        did: String,
        /// What went wrong.
        reason: String,
    },
}

impl MirrorError {
    /// The name and message of the producer's error frame, when this is
    /// one: `("ConsumerTooSlow", "...")`, `("FutureCursor", "...")`. A
    /// part the producer left out is empty. None for any other refusal.
    pub fn producer_error(&self) -> Option<(&str, &str)> {
        match self {
            MirrorError::Frame(FrameError::ErrorFrame { error, message }) => Some((
                error.as_ref().and_then(Value::as_str).unwrap_or_default(),
                message.as_ref().and_then(Value::as_str).unwrap_or_default(),
            )),
            _ => None,
        }
    }

    /// The kind of refusal this is, by the name a builder's handler is
    /// registered for.
    pub fn refusal(&self) -> Refusal {
        match self {
            MirrorError::Event(error) => Refusal::of(error),
            MirrorError::WrongDid { .. } | MirrorError::BadSignature(_) => Refusal::BadSignature,
            MirrorError::DeprecatedKey { .. } => Refusal::DeprecatedKey,
            MirrorError::Unresolved(_) => Refusal::Unresolved,
            MirrorError::Frame(FrameError::ErrorFrame { .. })
            | MirrorError::FrameTooLarge { .. } => Refusal::ProducerError,
            MirrorError::NotFetched { .. } => Refusal::RecoveryFailed,
            MirrorError::AlgorithmNotAccepted { .. } => Refusal::AlgorithmNotAccepted,
            MirrorError::Frame(_) | MirrorError::BadDocument { .. } => Refusal::BadEvent,
        }
    }
}

/// Where a follower is with one producer's repo: the commit it holds.
///
/// It is what a follower can keep between runs. A mirror holds its state
/// in memory, so one started again holds nothing, and a signed commit
/// stays validly signed for ever: without something kept, the first
/// state a new mirror is shown is adopted however old it is. Save `rev`
/// and `data` (two short strings, `data` through its `to_string`)
/// wherever the application keeps its state, and give them to the next mirror with
/// [`RepoMirror::newer_than`]: it then refuses anything older, from its
/// first event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FollowStatus {
    /// The rev of the commit held.
    pub rev: String,
    /// The root of the tree that commit signs (its `data`).
    pub data: Cid,
    /// The sequence number of the last event taken in, when there was
    /// one. It is not the event that brought the commit above: after a
    /// `#sync` whose repo has not been fetched yet it is already that
    /// event's, while `rev` and `data` still name the commit held. A
    /// floor is `rev` and `data` only.
    pub seq: Option<i64>,
    /// How many records are held.
    pub records: usize,
}

impl FollowStatus {
    /// The status to give [`RepoMirror::newer_than`], from a rev and a
    /// tree root that were saved.
    pub fn new(rev: impl Into<String>, data: Cid) -> Self {
        FollowStatus {
            rev: rev.into(),
            data,
            seq: None,
            records: 0,
        }
    }
}

/// A verified follower of one producer's repo.
pub struct RepoMirror {
    did: String,
    resolver: Arc<dyn Resolver>,
    entries: BTreeMap<String, Cid>,
    blocks: HashMap<Cid, Vec<u8>>,
    commit: Option<Commit>,
    seq: Option<i64>,
    resync_target: Option<Commit>,
    /// the rev and tree root its builder said nothing may be older than
    newer_than: Option<(String, Cid)>,
    on_deprecated_key: Option<Arc<dyn DeprecatedKeyHandler>>,
    accepted: AcceptedAlgorithms,
    /// The tree under the commit held, built from the records when a
    /// proof or an export first asks, and kept while that commit is held.
    tree: Mutex<Option<(Cid, Arc<mst::MemoryBlockStore>)>>,
}

impl std::fmt::Debug for RepoMirror {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoMirror")
            .field("did", &self.did)
            .field("rev", &self.rev())
            .field("seq", &self.seq)
            .field("records", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl RepoMirror {
    /// An empty mirror of `did`'s repo. `resolver` finds the producer's
    /// document each time a commit is checked; a `did:key` is read from
    /// its own name and never asked of it.
    pub fn new(did: impl Into<String>, resolver: impl Resolver + 'static) -> Self {
        RepoMirror {
            did: did.into(),
            resolver: Arc::new(resolver),
            entries: BTreeMap::new(),
            blocks: HashMap::new(),
            commit: None,
            seq: None,
            resync_target: None,
            newer_than: None,
            on_deprecated_key: None,
            accepted: AcceptedAlgorithms::default(),
            tree: Mutex::new(None),
        }
    }

    /// Refuse any state older than `status`, from the first event on: a
    /// checkpoint, a `#sync` or a `#commit` at an older rev, or at the
    /// same rev over another tree, is refused as stale
    /// ([`SyncError::Stale`]) exactly as one older than the commit held
    /// is. The very state `status` names is taken.
    ///
    /// A new mirror holds nothing, so on its own it has nothing to
    /// compare with. Give it the [`status`](Self::status) a mirror of the
    /// same producer had when the application last saved it. Only `rev`
    /// and `data` are read.
    pub fn newer_than(mut self, status: &FollowStatus) -> Self {
        self.newer_than = Some((status.rev.clone(), status.data.clone()));
        self
    }

    /// Where this mirror is: the commit it holds, for an application to
    /// save and give a later mirror through
    /// [`newer_than`](Self::newer_than). None before the first commit is
    /// adopted.
    pub fn status(&self) -> Option<FollowStatus> {
        let commit = self.commit.as_ref()?;
        Some(FollowStatus {
            rev: commit.rev.clone(),
            data: commit.data.clone(),
            seq: self.seq,
            records: self.entries.len(),
        })
    }

    /// The record-signing algorithms this mirror accepts, in place of the
    /// default, which is what atproto verifies (ADR 0009). A key of any
    /// other algorithm is never tried. When the producer's document offers
    /// no key of an accepted one, the refusal is
    /// [`MirrorError::AlgorithmNotAccepted`]; when it offers one beside a
    /// key that is not accepted, a commit signed by the latter is a
    /// [`MirrorError::BadSignature`] like any other that fails.
    pub fn accepting(mut self, algorithms: AcceptedAlgorithms) -> Self {
        self.accepted = algorithms;
        self
    }

    /// Ask `handler` when a commit verifies under a key whose type is
    /// deprecated. It is asked only after the signature verified, and its
    /// one power is to refuse: without a handler such a key is admitted.
    pub fn on_deprecated_key(mut self, handler: impl DeprecatedKeyHandler + 'static) -> Self {
        self.on_deprecated_key = Some(Arc::new(handler));
        self
    }

    /// The DID whose repo this mirrors.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The last commit verified and adopted; none before the first.
    pub fn commit(&self) -> Option<&Commit> {
        self.commit.as_ref()
    }

    /// The revision of the last commit adopted.
    pub fn rev(&self) -> Option<&str> {
        self.commit.as_ref().map(|commit| commit.rev.as_str())
    }

    /// The sequence number of the last event taken in: the cursor to
    /// resume the firehose from. A checkpoint carries none, so it leaves
    /// this where it was: see [`resume_from`](Self::resume_from).
    pub fn seq(&self) -> Option<i64> {
        self.seq
    }

    /// Say that what is held is current to the event with this seq, as
    /// whoever served a checkpoint may know (a `getRepo` answer says so
    /// in a header). The next resume starts after it.
    pub fn resume_from(&mut self, seq: i64) {
        self.seq = Some(seq);
    }

    /// Set when a `#sync` announced a state this mirror does not hold.
    /// Whoever carries the frames should fetch the producer's whole repo
    /// and hand it to [`load_checkpoint`](Self::load_checkpoint), which
    /// clears it.
    pub fn resync_target(&self) -> Option<&Commit> {
        self.resync_target.as_ref()
    }

    /// Every record held, as its `collection/rkey` path and its CID.
    pub fn entries(&self) -> &BTreeMap<String, Cid> {
        &self.entries
    }

    /// The keys and CIDs of the records held in `collection`, in key
    /// order, as [`Repo::list_records`](crate::repo::Repo::list_records)
    /// gives a repo's own.
    pub fn list_records(&self, collection: &str) -> Vec<(String, Cid)> {
        let prefix = format!("{collection}/");
        let held = self.entries.iter();
        held.filter_map(|(path, cid)| Some((path.strip_prefix(&prefix)?.to_owned(), cid.clone())))
            .collect()
    }

    /// The record at `collection/rkey`; none when the producer has no
    /// such record.
    pub fn get_record(&self, collection: &str, rkey: &str) -> Result<Option<Value>, DagCborError> {
        let block = self
            .entries
            .get(&format!("{collection}/{rkey}"))
            .and_then(|cid| self.blocks.get(cid));
        block.map(|block| dagcbor::decode(block)).transpose()
    }

    /// What this mirror holds, as a CAR: the producer's signed commit,
    /// the tree under it and every record, the shape a `getRepo` route
    /// answers with. None before a commit is held.
    ///
    /// It is how a follower keeps what it verified without asking the
    /// producer again: save it where you choose, and after a restart
    /// hand it to [`load_checkpoint`](Self::load_checkpoint) of a new
    /// mirror, or to a frozen repo's
    /// [`import_car`](crate::repo::Repo::import_car). Either checks the
    /// signature again. The tree is built anew from the records held,
    /// which gives the very tree the commit signed.
    ///
    /// The CAR holds the repo, not the follow. Save
    /// [`status`](Self::status) beside it: give it to
    /// [`newer_than`](Self::newer_than) of the new mirror, so nothing
    /// older than what was kept is adopted, and its `seq` to
    /// [`resume_from`](Self::resume_from), so the stream picks up where
    /// it was.
    ///
    /// A mirror whose records do not build the tree its commit signed, or
    /// that lacks a record's block, is refused
    /// ([`RepoError::Invalid`], [`RepoError::MissingBlock`]) rather than
    /// written out as a CAR no one would take.
    pub fn export_car(&self) -> Result<Option<Vec<u8>>, RepoError> {
        let Some((commit, tree)) = self.tree()? else {
            return Ok(None);
        };
        let mut blocks = vec![(commit.cid(), commit.to_dag_cbor())];
        blocks.extend(
            tree.blocks()
                .iter()
                .map(|(cid, block)| (cid.clone(), block.clone())),
        );
        for cid in self.entries.values().collect::<HashSet<_>>() {
            let block = self
                .blocks
                .get(cid)
                .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
            blocks.push((cid.clone(), block.clone()));
        }
        Ok(Some(car::encode_car(&[commit.cid()], &blocks)))
    }

    /// A standalone proof of the record at `collection/rkey` as this
    /// mirror holds it: the same CAR [`Repo::prove`](crate::repo::Repo::prove)
    /// cuts, the producer's signed commit, the tree path down to the
    /// record and the record. Anyone holding it can check it with the
    /// producer's public key and nothing else
    /// ([`proof::verify`](crate::proof::verify)).
    ///
    /// It is how a follower keeps the mail it was shown: what it verified
    /// once, cut into a piece that outlives the record's deletion at the
    /// source. A path with no record is refused as
    /// [`RepoError::NoRecord`].
    pub fn prove(&self, collection: &str, rkey: &str) -> Result<Vec<u8>, RepoError> {
        let key = format!("{collection}/{rkey}");
        let record = self
            .entries
            .get(&key)
            .ok_or_else(|| RepoError::NoRecord(key.clone()))?;
        let (commit, tree) = self
            .tree()?
            .ok_or_else(|| RepoError::NoRecord(key.clone()))?;
        let path = mst::prove_path(&*tree, &commit.data, &key)?;
        let block = self
            .blocks
            .get(record)
            .ok_or_else(|| RepoError::NoRecord(key.clone()))?;
        Ok(Self::proof(commit, &tree, path, vec![(record, block)]))
    }

    /// A standalone proof that the producer's repo, at the commit this
    /// mirror holds, has no record at `collection/rkey`: the same CAR
    /// [`Repo::prove_absent`](crate::repo::Repo::prove_absent) cuts
    /// ([`proof::verify_absent`](crate::proof::verify_absent)). A path
    /// that holds a record is refused as [`RepoError::RecordExists`],
    /// and a mirror that holds no commit yet has nothing to prove from
    /// ([`RepoError::Invalid`]).
    pub fn prove_absent(&self, collection: &str, rkey: &str) -> Result<Vec<u8>, RepoError> {
        let key = format!("{collection}/{rkey}");
        if self.entries.contains_key(&key) {
            return Err(RepoError::RecordExists(key));
        }
        let (commit, tree) = self
            .tree()?
            .ok_or_else(|| RepoError::Invalid(format!("nothing of {} is held yet", self.did)))?;
        let path = mst::prove_absent(&*tree, &commit.data, &key)?;
        Ok(Self::proof(commit, &tree, path, Vec::new()))
    }

    /// A standalone proof of the newest `limit` records of `collection` as
    /// this mirror holds them: the same CAR
    /// [`Repo::prove_newest`](crate::repo::Repo::prove_newest) cuts
    /// ([`proof::verify_newest`](crate::proof::verify_newest)). A mirror
    /// that holds no commit yet has nothing to prove from
    /// ([`RepoError::Invalid`]).
    pub fn prove_newest(
        &self,
        collection: &str,
        limit: usize,
        before: Option<&str>,
    ) -> Result<Vec<u8>, RepoError> {
        let (commit, tree) = self
            .tree()?
            .ok_or_else(|| RepoError::Invalid(format!("nothing of {} is held yet", self.did)))?;
        let found = mst::newest(&*tree, &commit.data, collection, limit, before)?;
        let mut records = Vec::new();
        for (_, cid) in &found.records {
            let block = self
                .blocks
                .get(cid)
                .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
            records.push((cid, block));
        }
        Ok(Self::proof(commit, &tree, found.nodes, records))
    }

    /// The CAR of a proof: the commit, the tree nodes on `path`, and the
    /// records there are.
    fn proof(
        commit: &Commit,
        tree: &mst::MemoryBlockStore,
        path: Vec<Cid>,
        records: Vec<(&Cid, &Vec<u8>)>,
    ) -> Vec<u8> {
        let mut seen = HashSet::new();
        let mut blocks = vec![(commit.cid(), commit.to_dag_cbor())];
        for cid in path {
            if let Some(block) = tree.blocks().get(&cid) {
                if seen.insert(cid.clone()) {
                    blocks.push((cid, block.clone()));
                }
            }
        }
        for (cid, block) in records {
            if seen.insert(cid.clone()) {
                blocks.push((cid.clone(), block.clone()));
            }
        }
        car::encode_car(&[commit.cid()], &blocks)
    }

    /// The commit held and the tree under it, built from the records held
    /// the first time it is asked for at this commit. None before a
    /// commit is held; refused when the records held do not build the
    /// tree the commit signed.
    fn tree(&self) -> Result<Option<(&Commit, Arc<mst::MemoryBlockStore>)>, RepoError> {
        let Some(commit) = self.commit.as_ref() else {
            return Ok(None);
        };
        let mut kept = self.tree.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((root, tree)) = kept.as_ref() {
            if *root == commit.data {
                return Ok(Some((commit, tree.clone())));
            }
        }
        let mut tree = mst::MemoryBlockStore::new();
        let root = mst::build(&mut tree, &self.entries).map_err(|error| {
            RepoError::Invalid(format!(
                "the records of {} build no tree: {error}",
                self.did
            ))
        })?;
        if root != commit.data {
            // only a bug here could bring it about: every change held was
            // checked against the commit that came with it
            return Err(RepoError::Invalid(format!(
                "the records held for {} are not the tree its commit signed",
                self.did
            )));
        }
        let tree = Arc::new(tree);
        *kept = Some((root, tree.clone()));
        Ok(Some((commit, tree)))
    }

    /// Take in one frame off the producer's firehose. Answers with the
    /// records a `#commit` created or updated; a `#sync` and every other
    /// kind of event answer with none.
    pub async fn handle_frame(&mut self, frame: &[u8]) -> Result<Vec<NewRecord>, MirrorError> {
        let (header, body) = decode_frame(frame)?;
        match header.get("t").and_then(Value::as_str) {
            Some("#commit") => self.apply_commit(&body).await,
            Some("#sync") => self.apply_sync(&body).await.map(|()| Vec::new()),
            // #account, #identity, #info and kinds yet to come change no
            // records
            kind => {
                self.note(kind, &body);
                Ok(Vec::new())
            }
        }
    }

    /// An event that carries no commit. One about this mirror's DID moves
    /// the resume cursor past itself, and an `#identity` has the resolver
    /// forget the producer's document: its keys may have changed, and a
    /// cached one would go on checking signatures against the old key.
    /// Such a frame is not signed, and the most a forged one can do is
    /// cause one more resolution.
    fn note(&mut self, kind: Option<&str>, body: &Value) {
        if body.get("did").and_then(Value::as_str) != Some(self.did.as_str()) {
            return;
        }
        if kind == Some("#identity") {
            self.resolver.invalidate(&self.did);
        }
        if let Some(seq) = body.get("seq").and_then(Value::as_integer) {
            self.seq = Some(seq);
        }
    }

    /// Verify one `#commit` body and apply it. Answers with the records
    /// it created or updated.
    pub async fn apply_commit(&mut self, body: &Value) -> Result<Vec<NewRecord>, MirrorError> {
        let event = Event::open_commit(body)?;
        self.verify(&event.commit).await?;
        // the core checks the event against what is held, by induction
        // and by inversion, and answers with what to change
        let local = self
            .commit
            .as_ref()
            .map(|commit| (commit.rev.as_str(), &commit.data));
        // while a state a #sync named is still to be fetched, a commit
        // from before it is an old one too, though it builds on what is
        // held: it could bring a record the named state no longer has
        // and so is one from before the state the builder said nothing
        // may be older than
        if let Some(pending) = self.pending_floor() {
            event.advances("#commit", Some(pending))?;
        }
        let applied = event.apply_commit(body, &self.entries, local)?;

        // nothing changed until here: a refused commit leaves no trace
        for (path, cid) in applied.changes {
            match cid {
                Some(cid) => self.entries.insert(path, cid),
                None => self.entries.remove(&path),
            };
        }
        self.blocks.extend(applied.blocks);
        // a commit that reaches the state being fetched, or passes it,
        // leaves nothing to fetch
        if matches!(&self.resync_target, Some(target) if target.rev <= event.commit.rev) {
            self.resync_target = None;
        }
        self.commit = Some(event.commit);
        // keep the blocks of current records only, as the producer's own
        // store does
        let live: HashSet<&Cid> = self.entries.values().collect();
        self.blocks.retain(|cid, _| live.contains(cid));
        if let Some(seq) = body.get("seq").and_then(Value::as_integer) {
            self.seq = Some(seq);
        }
        Ok(applied.records)
    }

    /// Verify one `#sync` body: the producer asserting where its repo is.
    ///
    /// When that is the tree already held, the commit is adopted and
    /// nothing else moves. When the event carried the whole tree, it is
    /// adopted. Otherwise, as in the commit alone that the sync spec
    /// describes, [`resync_target`](Self::resync_target) is set and the
    /// records held stay as they are until the repo is fetched.
    ///
    /// A `#sync` at an older rev than the mirror holds, or at the same
    /// rev over another tree, is refused ([`SyncError::Stale`]) and
    /// nothing moves: an old one sent again is still validly signed, and
    /// would bring back deleted records. So is one older than a state an
    /// earlier `#sync` named and the mirror has yet to fetch. The very
    /// state held, sent again, is taken and changes nothing.
    pub async fn apply_sync(&mut self, body: &Value) -> Result<(), MirrorError> {
        let event = Event::open_sync(body)?;
        self.verify(&event.commit).await?;
        event.advances("#sync", self.floor())?;
        let outcome = event.apply_sync(body, self.held())?;
        if let Some(seq) = body.get("seq").and_then(Value::as_integer) {
            self.seq = Some(seq);
        }
        match outcome {
            Synced::Confirmed => {
                self.commit = Some(event.commit);
                self.resync_target = None;
            }
            Synced::Resync => self.resync_target = Some(event.commit),
            Synced::Loaded(entries) => self.adopt(event, entries),
        }
        Ok(())
    }

    /// Adopt the producer's whole repo, as a CAR (what its `getRepo`
    /// route answers with), in place of whatever is held.
    ///
    /// A CAR at a rev older than the commit held, or than the state a
    /// `#sync` named for fetching, or at the same rev over another tree,
    /// is refused ([`SyncError::Stale`]) and nothing moves. To follow a
    /// producer from an older state, start a new mirror.
    pub async fn load_checkpoint(&mut self, car: &[u8]) -> Result<(), MirrorError> {
        let event = Event::open_checkpoint(car)?;
        self.verify(&event.commit).await?;
        event.advances("checkpoint", self.floor())?;
        let entries = event.load().map_err(SyncError::from)?;
        self.adopt(event, entries);
        Ok(())
    }

    /// The rev and tree root of the commit held, when there is one.
    fn held(&self) -> Option<(&str, &Cid)> {
        let commit = self.commit.as_ref()?;
        Some((commit.rev.as_str(), &commit.data))
    }

    /// The later of the two states a mirror can be held to without
    /// holding them: the one a `#sync` named and the mirror has yet to
    /// fetch, and the one its builder said nothing may be older than.
    fn pending_floor(&self) -> Option<(&str, &Cid)> {
        let target = self
            .resync_target
            .as_ref()
            .map(|target| (target.rev.as_str(), &target.data));
        let given = self
            .newer_than
            .as_ref()
            .map(|(rev, data)| (rev.as_str(), data));
        match (target, given) {
            (Some(target), Some(given)) if given.0 > target.0 => Some(given),
            (None, given) => given,
            (target, _) => target,
        }
    }

    /// The state nothing adopted may be older than: the one held, the one
    /// a `#sync` named and the mirror has yet to fetch, or the one its
    /// builder gave, whichever is latest. A state between two of them is
    /// newer than what is held and still an old one: adopting it would
    /// end the fetch short of where the producer said it is, or go back
    /// past where the builder last saw it.
    fn floor(&self) -> Option<(&str, &Cid)> {
        match (self.held(), self.pending_floor()) {
            (Some(held), Some(pending)) if pending.0 > held.0 => Some(pending),
            (None, pending) => pending,
            (held, _) => held,
        }
    }

    fn adopt(&mut self, event: Event, entries: BTreeMap<String, Cid>) {
        self.blocks = event.blocks().clone();
        self.entries = entries;
        self.commit = Some(event.commit);
        self.resync_target = None;
    }

    /// The commit is for this mirror's DID and signed by one of its
    /// current signing keys.
    async fn verify(&self, commit: &Commit) -> Result<(), MirrorError> {
        if commit.did != self.did {
            return Err(MirrorError::WrongDid {
                commit: commit.did.clone(),
                expected: self.did.clone(),
            });
        }
        // resolved for every commit: the resolver has the cache, and a
        // key pinned here would outlive its rotation
        let keys = signing_keys(self.resolver.as_ref(), &self.did, &self.accepted)
            .await
            .map_err(|error| match error {
                KeysError::NotAccepted(algorithm) => MirrorError::AlgorithmNotAccepted {
                    did: self.did.clone(),
                    algorithm,
                },
                KeysError::Unresolved(error) => MirrorError::Unresolved(error),
                KeysError::BadDocument(reason) => MirrorError::BadDocument {
                    did: self.did.clone(),
                    reason,
                },
            })?;
        let Some(key) = keys.iter().find(|key| commit.verify(*key)) else {
            return Err(MirrorError::BadSignature(self.did.clone()));
        };
        let algorithm = key.algorithm();
        self.key_proved(algorithm, algorithm.deprecated_successor())
            .await
    }

    /// A commit verified under a key of type `algorithm`. If the type is
    /// on its way out, say so and let the builder's handler refuse it.
    async fn key_proved(
        &self,
        algorithm: Algorithm,
        successor: Option<Algorithm>,
    ) -> Result<(), MirrorError> {
        let Some(successor) = successor else {
            return Ok(());
        };
        log::warn!(
            "{}: commit signed with a {} key, which is deprecated; its owner should rotate to {}",
            self.did,
            algorithm.name(),
            successor.name()
        );
        let Some(handler) = &self.on_deprecated_key else {
            return Ok(());
        };
        let seen = DeprecatedKey {
            seen: Seen::Commit,
            did: self.did.clone(),
            algorithm,
            successor,
        };
        if handler.admit(&seen).await {
            return Ok(());
        }
        Err(MirrorError::DeprecatedKey {
            did: self.did.clone(),
            algorithm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ROTATION_ALGORITHM, SIGNING_ALGORITHM};
    use crate::resolver::KeyResolver;

    // No algorithm is deprecated today, so no commit can reach the
    // handler from outside: these ask as a verified commit would, with a
    // successor the table does not hold yet.
    fn outgoing() -> (Algorithm, Option<Algorithm>) {
        (
            Algorithm::Ecdsa(SIGNING_ALGORITHM),
            Some(ROTATION_ALGORITHM),
        )
    }

    #[test]
    fn a_deprecated_key_is_admitted_until_a_handler_refuses_it() {
        pollster::block_on(async {
            let (algorithm, successor) = outgoing();
            let mirror = RepoMirror::new("did:example:alice", KeyResolver);
            assert!(mirror.key_proved(algorithm, successor).await.is_ok());

            let mirror = mirror.on_deprecated_key(|key: &DeprecatedKey| {
                assert_eq!(key.seen, Seen::Commit);
                assert_eq!(key.did, "did:example:alice");
                false
            });
            let refused = mirror.key_proved(algorithm, successor).await.unwrap_err();
            assert_eq!(refused.refusal(), Refusal::DeprecatedKey);
            assert!(refused
                .to_string()
                .contains("deprecated-key handler refuses"));

            let mirror = mirror.on_deprecated_key(|_: &DeprecatedKey| true);
            assert!(mirror.key_proved(algorithm, successor).await.is_ok());
        });
    }

    #[test]
    fn a_current_key_is_never_asked_about() {
        pollster::block_on(async {
            let mirror = RepoMirror::new("did:example:alice", KeyResolver)
                .on_deprecated_key(|_: &DeprecatedKey| panic!("asked about a current key"));
            let algorithm = Algorithm::Ecdsa(SIGNING_ALGORITHM);
            assert!(mirror.key_proved(algorithm, None).await.is_ok());
        });
    }
}
