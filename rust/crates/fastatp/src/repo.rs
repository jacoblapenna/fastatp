//! A DID's signed repository, kept in the builder's storage.
//!
//! A repo is present state: the current tree of records and one signed
//! commit over it, nothing else. One DID is one repo holding many
//! collections. Commits carry no history chain; every commit collects the
//! blocks it orphaned, so the size on disk tracks current records, never
//! total writes.
//!
//! [`Repo::create`] signs the genesis commit; [`Repo::open`] loads the head
//! the storage holds. Every write is awaited, because the pen may be a
//! device that takes tens of milliseconds to sign.
//!
//! The head lives in the storage's [`HeadStore`](crate::storage::HeadStore)
//! and moves by compare-and-swap, so several processes behind one database
//! can never fork a repo: a commit that loses the swap reloads the new head
//! and retries on it (a write the other process already made, byte for
//! byte, is then a no-op).
//!
//! A repo opened with no pen is **frozen**: it reads, serves and takes
//! verified pushes through [`Repo::import_car`], and refuses every commit.
//! That is the shape of a host serving a repo whose pen lives elsewhere.
//! Frozen is not what keeps a repo honest; signatures are, and it is always
//! the consumer's job to verify that a commit was signed by the identity's
//! signer. Frozen adds that the host itself has no path that makes a commit
//! the owner did not sign.
//!
//! ```
//! use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
//! use fastatp::dagcbor::Value;
//! use fastatp::repo::Repo;
//! use fastatp::storage::Storage;
//!
//! # pollster::block_on(async {
//! let signer = Signer::generate(SIGNING_ALGORITHM);
//! let mut repo = Repo::create(signer.did_key(), signer, Storage::memory()).await?;
//!
//! let note = Value::map(vec![("text", Value::from("hello"))]);
//! repo.put_record("com.example.note", "first", note.clone()).await?;
//! assert_eq!(repo.get_record("com.example.note", "first")?, Some(note));
//! assert_eq!(repo.seq(), 1); // the genesis is 0; the first write is 1
//! # Ok::<(), fastatp::repo::RepoError>(())
//! # }).unwrap();
//! ```

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use fastatp_core::allowed::Allowed;
use fastatp_core::car;
use fastatp_core::cid::Cid;
use fastatp_core::commit::{Commit, CommitError};
use fastatp_core::crypto::AnyPublicKey;
use fastatp_core::dagcbor::{self, DagCborError, Value};
use fastatp_core::mst::{self, MstError};
use fastatp_core::repo::{read_car, RepoError as CoreRepoError};
use fastatp_core::syntax;
use fastatp_core::tid::{self, TidClock};
use thiserror::Error;

use fastatp_core::repo::{check_write_limits, ops_between};
pub use fastatp_core::repo::{RepoOp, WriteAction, WriteOp};
use fastatp_core::sync::check_blocks;
pub use fastatp_core::sync::{LimitError, MAX_COMMIT_BLOCKS, MAX_COMMIT_OPS, MAX_RECORD_BLOCK};

use crate::signer::Signer;
use crate::storage::{BlobInfo, BlobStore, BlockStore, Head, Storage, StorageError};

/// Why a repo refused, or could not finish, what it was asked.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RepoError {
    /// The repo has no pen on this host, so it serves and never commits.
    #[error(
        "this repo is frozen: it has no pen on this host, so it serves and never commits; \
         a push still lands through import_car"
    )]
    Frozen,
    /// Another process moved the head first. Nothing became visible. The
    /// repo has already reloaded to the head given here, so the caller
    /// re-reads and retries; [`Repo::apply_writes`] retries a few times
    /// itself before letting this out. `None` means the store no longer
    /// holds a head for this DID at all: reopen or recreate the repo.
    #[error("the head moved under this write; it is now {0:?}")]
    HeadMoved(Option<Head>),
    /// A checkpoint whose head rev is not newer than the one asked for: a
    /// replay, or an older copy. Refused before any state changed.
    #[error("checkpoint rev {rev} is not newer than {newer_than}")]
    StaleCheckpoint {
        /// The checkpoint's head rev.
        rev: String,
        /// The rev it had to be newer than.
        newer_than: String,
    },
    /// [`Repo::create`] found a head already stored for the DID.
    #[error("the storage already holds a head for {0}; open it with Repo::open instead of creating it again")]
    AlreadyExists(String),
    /// [`Repo::open`] found no head stored for the DID.
    #[error("the storage holds no head for {0}: create the repo with Repo::create first")]
    NoHead(String),
    /// A write named a path that holds no record.
    #[error("no record at {0}")]
    NoRecord(String),
    /// A create named a path that already holds a record.
    #[error("record already exists at {0}")]
    RecordExists(String),
    /// A block the head reaches is not in the store.
    #[error("block {0} missing from store")]
    MissingBlock(Cid),
    /// The repo has no blob store.
    #[error("this repo has no blob store; give its Storage one to enable media")]
    NoBlobStore,
    /// The request, or the stored repo, is not valid.
    #[error("{0}")]
    Invalid(String),
    /// A record of a type the app did not let into this repo
    /// ([`Repo::allow_only`]): written, imported, or already there when the
    /// list was given. Nothing was changed.
    #[error(
        "this repo does not take {0} records: the app limited it with allow_only(). Put the \
         type on its list, or write the record to another repo"
    )]
    NotAllowed(String),
    /// The storage failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The tree could not be read or built.
    #[error("MST error: {0}")]
    Mst(#[from] MstError),
    /// A commit could not be read, made or signed.
    #[error("commit error: {0}")]
    Commit(#[from] CommitError),
    /// A record is not valid DAG-CBOR data.
    #[error("DAG-CBOR error: {0}")]
    DagCbor(#[from] DagCborError),
    /// The writes would make a commit over one of the sync spec's limits
    /// ([`MAX_COMMIT_OPS`], [`MAX_RECORD_BLOCK`], [`MAX_COMMIT_BLOCKS`]).
    /// Nothing was committed. Send the writes as several commits; data
    /// too large for a record belongs in a blob.
    #[error("{0}")]
    Limit(#[from] LimitError),
}

impl From<CoreRepoError> for RepoError {
    fn from(error: CoreRepoError) -> Self {
        match error {
            CoreRepoError::Invalid(why) => RepoError::Invalid(why),
            CoreRepoError::NoRecord(path) => RepoError::NoRecord(path),
            CoreRepoError::RecordExists(path) => RepoError::RecordExists(path),
            CoreRepoError::MissingBlock(cid) => RepoError::MissingBlock(cid),
            CoreRepoError::Mst(e) => RepoError::Mst(e),
            CoreRepoError::Commit(e) => RepoError::Commit(e),
            CoreRepoError::DagCbor(e) => RepoError::DagCbor(e),
            CoreRepoError::Limit(e) => RepoError::Limit(e),
            other => RepoError::Invalid(other.to_string()),
        }
    }
}

/// Everything a firehose needs to announce one commit.
#[derive(Debug, Clone)]
pub struct CommitEvent {
    /// The signed commit.
    pub commit: Commit,
    /// Its CID.
    pub commit_cid: Cid,
    /// Its rev.
    pub rev: String,
    /// The rev of the commit it replaced (`None` for a genesis).
    pub since: Option<String>,
    /// The tree root of the commit it replaced (`None` for a genesis).
    pub prev_data: Option<Cid>,
    /// The writes it made.
    pub ops: Vec<RepoOp>,
    /// The commit, the tree nodes new in it, its new records, and the
    /// covering proof for every written path, so a consumer can verify the
    /// change by inverting it.
    pub blocks: Vec<(Cid, Vec<u8>)>,
    /// The firehose seq the head store assigned this commit.
    pub seq: u64,
}

impl CommitEvent {
    /// The event's blocks as a CAR whose root is the commit.
    pub fn blocks_car(&self) -> Vec<u8> {
        car::encode_car(std::slice::from_ref(&self.commit_cid), &self.blocks)
    }
}

/// A reference to a stored blob, to embed in a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRef {
    /// The blob's CID (raw codec and sha-256).
    pub cid: Cid,
    /// Its content type.
    pub mime_type: String,
    /// Its size in bytes.
    pub size: u64,
}

impl BlobRef {
    /// The typed blob object a record carries:
    /// `{"$type": "blob", "ref": <link>, "mimeType": ..., "size": ...}`.
    pub fn to_value(&self) -> Value {
        Value::map(vec![
            ("$type", Value::from("blob")),
            ("ref", Value::Link(self.cid.clone())),
            ("mimeType", Value::from(self.mime_type.as_str())),
            ("size", Value::Integer(self.size as i64)),
        ])
    }
}

/// How [`Repo::import_car`] takes a checkpoint.
#[derive(Debug, Clone, Default)]
pub struct Import<'a> {
    /// Check the commit's signature against this key, of whatever
    /// algorithm the owner's pen is ([`Signer::public_key`] gives it). A
    /// frozen repo takes only verified imports.
    pub verify_key: Option<&'a AnyPublicKey>,
    /// Refuse a checkpoint whose head rev is not strictly greater than this
    /// one (normally the repo's current rev), before any state changes.
    pub newer_than: Option<&'a str>,
    /// Leave the blocks the import orphaned in the store, for a later
    /// [`Repo::collect_garbage`].
    pub keep_orphans: bool,
}

/// The core's tree functions read through this: the builder's store, with
/// its failures kept for the caller, since the core's own trait cannot
/// carry them.
struct View<'a> {
    blocks: &'a dyn BlockStore,
    failed: RefCell<Option<StorageError>>,
}

impl View<'_> {
    fn note<T>(&self, result: Result<T, StorageError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.failed.borrow_mut().get_or_insert(error);
                None
            }
        }
    }
}

impl mst::BlockStore for View<'_> {
    fn get(&self, cid: &Cid) -> Option<Vec<u8>> {
        self.note(self.blocks.get(cid)).flatten()
    }

    fn put(&mut self, cid: Cid, data: Vec<u8>) {
        // a block is its content: one already stored needs no second write
        if self.note(self.blocks.has(&cid)) == Some(false) {
            self.note(self.blocks.put(&cid, &data));
        }
    }

    fn delete(&mut self, cid: &Cid) {
        self.note(self.blocks.delete(cid));
    }

    fn cids(&self) -> Vec<Cid> {
        self.note(self.blocks.cids()).unwrap_or_default()
    }
}

/// The state a head commit gives a repo.
struct Loaded {
    commit: Commit,
    commit_cid: Cid,
    entries: BTreeMap<String, Cid>,
    mst_nodes: HashSet<Cid>,
}

/// A DID's signed, present-state repository over a [`Storage`].
pub struct Repo {
    did: String,
    signer: Option<Signer>,
    storage: Storage,
    clock: TidClock,
    /// The store's view of the head: what the next swap expects.
    head: Head,
    commit: Commit,
    commit_cid: Cid,
    entries: BTreeMap<String, Cid>,
    mst_nodes: HashSet<Cid>,
    /// Everything, until [`Repo::allow_only`].
    allowed: Allowed,
}

/// How many times a write is retried on a head another process moved.
const RETRIES: usize = 3;

/// How far [`Repo::restart_seq`] moves a seq the clock is not already past.
const RESTART_MARGIN: u64 = 1_000_000;

/// The spec keeps a seq under this, so a JavaScript number holds it.
const SEQ_LIMIT: u64 = 1 << 53;

fn check_allowed(entries: &BTreeMap<String, Cid>, allowed: &Allowed) -> Result<(), RepoError> {
    match allowed.refuses(entries.keys().map(String::as_str)) {
        Some(collection) => Err(RepoError::NotAllowed(collection.to_owned())),
        None => Ok(()),
    }
}

fn check_rev(rev: &str) -> Result<(), RepoError> {
    tid::decode_tid(rev)
        .map(|_| ())
        .map_err(|e| RepoError::Invalid(format!("head commit rev {rev:?} is not a TID: {e}")))
}

fn observe(clock: &TidClock, rev: &str) {
    if let Ok((timestamp_us, _)) = tid::decode_tid(rev) {
        clock.observe_us(timestamp_us);
    }
}

/// Ask the core about the tree in `blocks`, surfacing a storage failure
/// ahead of whatever the core made of the missing answer.
fn tree<T>(
    blocks: &dyn BlockStore,
    ask: impl FnOnce(&mut View<'_>) -> Result<T, MstError>,
) -> Result<T, RepoError> {
    let mut view = View {
        blocks,
        failed: RefCell::new(None),
    };
    let answer = ask(&mut view);
    if let Some(error) = view.failed.into_inner() {
        return Err(error.into());
    }
    Ok(answer?)
}

/// Read the state the commit at `head_cid` gives, from blocks already in
/// the store. Integrity is by content address (the block must hash to
/// `head_cid`), not by signature: after a key rotation the head is signed
/// by the new key, and tying loadability to the current pen would make a
/// crash mid-rotation unrecoverable.
fn load_head(blocks: &dyn BlockStore, did: &str, head_cid: &Cid) -> Result<Loaded, RepoError> {
    let block = blocks.get(head_cid)?.ok_or_else(|| {
        RepoError::Invalid(format!(
            "cannot load repo: head commit {head_cid} not in store"
        ))
    })?;
    if &Cid::from_dag_cbor(&block) != head_cid {
        return Err(RepoError::Invalid(format!(
            "stored head block does not hash to {head_cid} (corruption)"
        )));
    }
    let commit = Commit::from_dag_cbor(&block)?;
    if commit.did != did {
        return Err(RepoError::Invalid(format!(
            "stored repo is for {}, not {did}",
            commit.did
        )));
    }
    check_rev(&commit.rev)?;
    let entries = tree(blocks, |view| mst::load(view, &commit.data))?;
    let mst_nodes = tree(blocks, |view| mst::node_cids(view, &commit.data))?;
    Ok(Loaded {
        commit,
        commit_cid: head_cid.clone(),
        entries,
        mst_nodes,
    })
}

fn record_bytes(record: &Value) -> Result<(Cid, Vec<u8>), RepoError> {
    let data = dagcbor::encode(record)?;
    Ok((Cid::from_dag_cbor(&data), data))
}

fn walk_blob_refs(value: &Value, out: &mut HashSet<Cid>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| walk_blob_refs(item, out)),
        Value::Map(entries) => {
            if value.get("$type").and_then(Value::as_str) == Some("blob") {
                if let Some(cid) = value.get("ref").and_then(Value::as_link) {
                    out.insert(cid.clone());
                }
            }
            entries
                .iter()
                .for_each(|(_, item)| walk_blob_refs(item, out));
        }
        _ => {}
    }
}

impl Repo {
    /// A new repo with its genesis commit: a signed empty tree, at seq 0.
    /// Fails with [`RepoError::AlreadyExists`] when the storage already
    /// holds a head for `did`; [`Repo::open`] that one instead.
    pub async fn create(
        did: impl Into<String>,
        signer: Signer,
        storage: Storage,
    ) -> Result<Repo, RepoError> {
        let did = did.into();
        let clock = TidClock::random();
        let entries = BTreeMap::new();
        // The empty tree is the same block for everyone, so a repo already
        // in this store may reach it. Build it aside and add only what the
        // store lacks, so a genesis that fails can take back what it added.
        let mut scratch = mst::MemoryBlockStore::new();
        let root = mst::build(&mut scratch, &entries)?;
        let mut added = Vec::new();
        for (cid, data) in scratch.blocks() {
            if !storage.blocks.has(cid)? {
                storage.blocks.put(cid, data)?;
                added.push(cid.clone());
            }
        }
        let mst_nodes: HashSet<Cid> = scratch.blocks().keys().cloned().collect();
        let commit = match Commit::create(did.clone(), root, clock.now(), &signer).await {
            Ok(commit) => commit,
            Err(error) => {
                // nothing is the head, so only a head made meanwhile could
                // reach these
                Self::take_back(&storage, &did, &added).await?;
                return Err(error.into());
            }
        };
        let commit_cid = commit.cid();
        storage.blocks.put(&commit_cid, &commit.to_dag_cbor())?; // blocks before head, always
        let head = Head {
            cid: commit_cid.clone(),
            seq: 0,
        };
        if !storage.heads.swap(&did, None, &head).await? {
            storage.blocks.delete(&commit_cid)?; // this genesis's alone
            Self::take_back(&storage, &did, &added).await?;
            return Err(RepoError::AlreadyExists(did));
        }
        Ok(Repo {
            did,
            signer: Some(signer),
            storage,
            clock,
            head,
            commit,
            commit_cid,
            entries,
            mst_nodes,
            allowed: Allowed::default(),
        })
    }

    /// A frozen repo whose first state is a checkpoint its owner pushed:
    /// what a host does when it is asked to keep a repo it has no pen
    /// for. The CAR's commit must be `did`'s and must verify under
    /// `verify_key`, the owner's key as the host knows it (from the
    /// owner's DID document, or the DID itself when it is a `did:key`).
    /// Later pushes go through [`import_car`](Repo::import_car).
    ///
    /// Fails with [`RepoError::AlreadyExists`] when the storage already
    /// holds a head for `did`.
    pub async fn from_car(
        did: impl Into<String>,
        data: &[u8],
        verify_key: &AnyPublicKey,
        storage: Storage,
    ) -> Result<Repo, RepoError> {
        let did = did.into();
        let (commit, _entries, blocks) = read_car(data, Some(verify_key))?;
        if commit.did != did {
            return Err(RepoError::Invalid(format!(
                "CAR is for {}, not {did}",
                commit.did
            )));
        }
        check_rev(&commit.rev)?;
        if storage.heads.load(&did).await?.is_some() {
            return Err(RepoError::AlreadyExists(did));
        }
        // which blocks this CAR brought: one the store already held may
        // be another repo's, and is never this call's to remove
        let mut brought = HashSet::new();
        for (cid, block) in &blocks {
            if !storage.blocks.has(cid)? {
                brought.insert(cid.clone());
            }
            storage.blocks.put(cid, block)?; // blocks before head, always
        }
        let head = Head {
            cid: commit.cid(),
            seq: 0,
        };
        if !storage.heads.swap(&did, None, &head).await? {
            // another writer made the head meanwhile. The blocks stay: a
            // block nothing reaches is harmless, and one of these may be
            // one that head reaches
            return Err(RepoError::AlreadyExists(did));
        }
        let repo = Repo::open(did, None, storage).await?;
        // a checkpoint may carry blocks its own commit does not reach: the
        // signature says nothing for those, and a host does not keep them
        repo.collect_orphans(brought)?;
        Ok(repo)
    }

    /// Remove the tree blocks a genesis added and will not use, except any
    /// the head now in the store reaches: another creator may have added the
    /// same empty tree at the same moment and won. A head that cannot be
    /// read keeps everything, since leaving a block is harmless and
    /// deleting one a head reaches is not.
    async fn take_back(storage: &Storage, did: &str, added: &[Cid]) -> Result<(), RepoError> {
        let keep = match storage.heads.load(did).await? {
            None => HashSet::new(),
            Some(head) => match load_head(&*storage.blocks, did, &head.cid) {
                Ok(loaded) => loaded.mst_nodes,
                Err(_) => return Ok(()),
            },
        };
        for cid in added {
            if !keep.contains(cid) {
                storage.blocks.delete(cid)?;
            }
        }
        Ok(())
    }

    /// Load `did`'s current head from the storage. `signer: None` opens it
    /// frozen: it reads and takes verified imports, and never commits.
    pub async fn open(
        did: impl Into<String>,
        signer: Option<Signer>,
        storage: Storage,
    ) -> Result<Repo, RepoError> {
        let did = did.into();
        let head = storage
            .heads
            .load(&did)
            .await?
            .ok_or_else(|| RepoError::NoHead(did.clone()))?;
        let loaded = load_head(&*storage.blocks, &did, &head.cid)?;
        let clock = TidClock::random();
        observe(&clock, &loaded.commit.rev);
        Ok(Repo {
            did,
            signer,
            storage,
            clock,
            head,
            commit: loaded.commit,
            commit_cid: loaded.commit_cid,
            entries: loaded.entries,
            mst_nodes: loaded.mst_nodes,
            allowed: Allowed::default(),
        })
    }

    /// Take the head the store holds now (after a lost swap).
    pub(crate) async fn reload(&mut self) -> Result<(), RepoError> {
        let head = self
            .storage
            .heads
            .load(&self.did)
            .await?
            .ok_or_else(|| RepoError::NoHead(self.did.clone()))?;
        if head.cid != self.commit_cid {
            let loaded = load_head(&*self.storage.blocks, &self.did, &head.cid)?;
            observe(&self.clock, &loaded.commit.rev);
            self.adopt(loaded);
        }
        self.head = head;
        Ok(())
    }

    fn adopt(&mut self, loaded: Loaded) {
        self.commit = loaded.commit;
        self.commit_cid = loaded.commit_cid;
        self.entries = loaded.entries;
        self.mst_nodes = loaded.mst_nodes;
    }

    // --- state ---------------------------------------------------------------

    /// The DID this repo belongs to.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The storage this repo keeps everything in.
    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    /// The pen this repo signs with; `None` when it is frozen.
    pub fn signer(&self) -> Option<&Signer> {
        self.signer.as_ref()
    }

    /// Sign later commits with `signer` (after a key rotation), or freeze the
    /// repo with `None`. Nothing is re-signed until [`Repo::recommit`] or
    /// the next write.
    pub fn set_signer(&mut self, signer: Option<Signer>) {
        self.signer = signer;
    }

    /// True when this host holds no pen for the repo: reads and imports
    /// work, every commit is refused.
    pub fn frozen(&self) -> bool {
        self.signer.is_none()
    }

    /// The head commit.
    pub fn commit(&self) -> &Commit {
        &self.commit
    }

    /// The head commit's CID.
    pub fn commit_cid(&self) -> &Cid {
        &self.commit_cid
    }

    /// The head commit's rev.
    pub fn rev(&self) -> &str {
        &self.commit.rev
    }

    /// The root of the record tree.
    pub fn root(&self) -> &Cid {
        &self.commit.data
    }

    /// The last firehose seq used on this repo (0 after the genesis).
    pub fn seq(&self) -> u64 {
        self.head.seq
    }

    /// How many records the repo holds, in one collection or in all.
    pub fn record_count(&self, collection: Option<&str>) -> usize {
        match collection {
            None => self.entries.len(),
            Some(collection) => {
                let prefix = format!("{collection}/");
                self.entries
                    .keys()
                    .filter(|key| key.starts_with(&prefix))
                    .count()
            }
        }
    }

    /// The collections this repo holds a record of, in order.
    pub fn collections(&self) -> Vec<String> {
        let mut held: Vec<String> = Vec::new();
        for key in self.entries.keys() {
            let collection = key.split_once('/').map_or(key.as_str(), |(name, _)| name);
            if held.last().map(String::as_str) != Some(collection) {
                held.push(collection.to_owned());
            }
        }
        // paths sort by the `/` after a name too, so `a.b.c.d/` is before `a.b.c/`
        held.sort_unstable();
        held
    }

    /// A collection's records in key order, read as they are asked for.
    pub(crate) fn records_of(
        &self,
        collection: &str,
    ) -> impl DoubleEndedIterator<Item = (String, Cid)> + '_ {
        let start = format!("{collection}/");
        // `0` is the character that follows `/`
        let end = format!("{collection}0");
        let at = start.len();
        self.entries
            .range(start..end)
            .map(move |(key, cid)| (key[at..].to_owned(), cid.clone()))
    }

    /// A collection's records as `(rkey, record CID)`, sorted by rkey.
    pub fn list_records(&self, collection: &str) -> Vec<(String, Cid)> {
        let prefix = format!("{collection}/");
        self.entries
            .iter()
            .filter_map(|(key, cid)| {
                key.strip_prefix(&prefix)
                    .map(|rkey| (rkey.to_owned(), cid.clone()))
            })
            .collect()
    }

    /// The CID of the record at `collection/rkey`, when there is one.
    pub(crate) fn record_cid(&self, collection: &str, rkey: &str) -> Option<&Cid> {
        self.entries.get(&format!("{collection}/{rkey}"))
    }

    /// The record at `collection/rkey`, or `None` when there is none.
    pub fn get_record(&self, collection: &str, rkey: &str) -> Result<Option<Value>, RepoError> {
        let Some(cid) = self.entries.get(&format!("{collection}/{rkey}")) else {
            return Ok(None);
        };
        let data = self.block(cid)?;
        Ok(Some(dagcbor::decode(&data)?))
    }

    fn block(&self, cid: &Cid) -> Result<Vec<u8>, RepoError> {
        self.storage
            .blocks
            .get(cid)?
            .ok_or_else(|| RepoError::MissingBlock(cid.clone()))
    }

    // --- what goes in it -------------------------------------------------------

    /// Let only records of these types into this repo from now on.
    ///
    /// A repo kept for one reader should not take a record meant for
    /// another. Say what belongs in it, each time you open it, and a write
    /// of anything else fails with [`RepoError::NotAllowed`] and commits
    /// nothing.
    ///
    /// ```
    /// use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
    /// use fastatp::repo::Repo;
    /// use fastatp::storage::Storage;
    ///
    /// # pollster::block_on(async {
    /// let pen = Signer::generate(SIGNING_ALGORITHM);
    /// let mut repo = Repo::create(pen.did_key(), pen, Storage::memory()).await?;
    /// repo.allow_only(["com.example.shared.*", "com.example.invoice"])?;
    /// # Ok::<(), fastatp::repo::RepoError>(())
    /// # }).unwrap();
    /// ```
    ///
    /// Each entry is a record type or a pattern of one. A `*` at the end is
    /// everything below, so `com.example.*` takes `com.example.a.note` too;
    /// a `*` anywhere else is exactly one part. Capabilities and
    /// revocations are always let in, so a limited repo can still be shared
    /// and unshared. Everything else is only what you list: a delegation,
    /// or the lexicons and offers an app publishes, need their types on it.
    /// Deleting is always allowed.
    ///
    /// It fails, and sets nothing, when the repo already holds a type that
    /// is not listed, and [`import_car`](Repo::import_car) refuses a CAR
    /// that does. Called again it narrows further: a type has to be on
    /// every list. To widen it, open the repo again with a longer one.
    ///
    /// The list is this program's check on itself. It is not in the repo,
    /// nobody else can see it, and it does not stop another program that
    /// holds the same key. A server made by an
    /// [`Identity`](crate::identity::Identity) takes the list its repo has
    /// at that moment, so give it before.
    pub fn allow_only(
        &mut self,
        collections: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<(), RepoError> {
        let mut allowed = self.allowed.clone();
        allowed
            .narrow(collections)
            .map_err(|(entry, why)| RepoError::Invalid(format!("{entry:?}: {why}")))?;
        check_allowed(&self.entries, &allowed)?;
        self.allowed = allowed;
        Ok(())
    }

    /// Hold this repo to the same lists as `other`, another view of it.
    pub(crate) fn allow_as(&mut self, other: &Repo) {
        self.allowed = other.allowed.clone();
    }

    // --- writes --------------------------------------------------------------

    /// Write a record: a create when the path is free, an update when it
    /// holds one. `None` means another process already wrote exactly this.
    pub async fn put_record(
        &mut self,
        collection: &str,
        rkey: &str,
        record: Value,
    ) -> Result<Option<CommitEvent>, RepoError> {
        let op = if self.entries.contains_key(&format!("{collection}/{rkey}")) {
            WriteOp::update(collection, rkey, record)
        } else {
            WriteOp::create(collection, rkey, record)
        };
        self.apply_writes(vec![op]).await
    }

    /// Delete a record. Its absence is the whole of it: nothing is left to
    /// say it was ever there.
    pub async fn delete_record(
        &mut self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<CommitEvent>, RepoError> {
        self.apply_writes(vec![WriteOp::delete(collection, rkey)])
            .await
    }

    /// Re-sign the current state under the current pen (no data change).
    /// Used after a key rotation, so the stored head verifies under the new
    /// key.
    pub async fn recommit(&mut self) -> Result<CommitEvent, RepoError> {
        for attempt in 0..=RETRIES {
            match self.commit_now(&[]).await {
                Err(RepoError::HeadMoved(_)) if attempt < RETRIES => continue,
                other => return other,
            }
        }
        unreachable!("the last attempt returns")
    }

    /// Commit `writes` as one signed change.
    ///
    /// Across processes the head store decides: the commit lands only if
    /// the store's head is still the one it was built on. When it is not,
    /// the repo reloads the new head and retries the writes on it, a few
    /// times, validating again each time. A write the other process already
    /// made byte for byte is dropped as done, and if nothing is left this
    /// returns `None` (the repo already holds exactly this). A create whose
    /// path now holds different bytes fails as it always has. Contention
    /// beyond the retries surfaces as [`RepoError::HeadMoved`].
    ///
    /// One call is one commit, and a commit has limits (the sync spec's):
    /// [`MAX_COMMIT_OPS`] paths, [`MAX_RECORD_BLOCK`] bytes a record, and
    /// [`MAX_COMMIT_BLOCKS`] bytes for the blocks it announces. Writes over
    /// one fail with [`RepoError::Limit`] and commit nothing. Nothing is
    /// split for you, because a commit is all or nothing and two commits
    /// are not: call again with fewer writes, and put data too large for a
    /// record in a blob.
    pub async fn apply_writes(
        &mut self,
        writes: Vec<WriteOp>,
    ) -> Result<Option<CommitEvent>, RepoError> {
        if writes.is_empty() {
            return Err(RepoError::Invalid(
                "apply_writes requires at least one write".into(),
            ));
        }
        let mut pending = writes.clone();
        for attempt in 0..=RETRIES {
            if attempt > 0 {
                pending = self.still_needed(&writes)?;
                if pending.is_empty() {
                    return Ok(None); // the other writer did exactly this already
                }
            }
            self.check_writes(&pending)?;
            match self.commit_now(&pending).await {
                Err(RepoError::HeadMoved(_)) if attempt < RETRIES => continue,
                other => return other.map(Some),
            }
        }
        unreachable!("the last attempt returns")
    }

    /// On a retry, the writes the reloaded head does not already hold.
    ///
    /// Decided per path from the batch's final intent, never op by op: a
    /// delete then a create of one path is a replacement, and dropping only
    /// its create would delete the path. A bare create keeps its meaning
    /// (it fails if the path now holds other bytes); a replacement becomes
    /// an update.
    fn still_needed(&self, writes: &[WriteOp]) -> Result<Vec<WriteOp>, RepoError> {
        let mut order: Vec<String> = Vec::new();
        let mut by_path: HashMap<String, Vec<&WriteOp>> = HashMap::new();
        for write in writes {
            let path = write.path();
            if !by_path.contains_key(&path) {
                order.push(path.clone());
            }
            by_path.entry(path).or_default().push(write);
        }
        let mut needed = Vec::new();
        for path in order {
            let ops = &by_path[&path];
            let last = ops[ops.len() - 1];
            let current = self.entries.get(&path);
            if last.action == WriteAction::Delete {
                if current.is_some() {
                    needed.push(WriteOp::delete(&last.collection, &last.rkey));
                }
                continue;
            }
            let record = last
                .record
                .clone()
                .ok_or_else(|| RepoError::Invalid("a write requires a record".into()))?;
            if current == Some(&record_bytes(&record)?.0) {
                continue; // the other writer put exactly this here
            }
            let replaces = ops[..ops.len() - 1]
                .iter()
                .any(|op| op.action == WriteAction::Delete);
            let update = current.is_some() && (last.action == WriteAction::Update || replaces);
            needed.push(if update {
                WriteOp::update(&last.collection, &last.rkey, record)
            } else {
                // free path, or a bare create on an occupied one: still refused
                WriteOp::create(&last.collection, &last.rkey, record)
            });
        }
        Ok(needed)
    }

    /// Validate against the accumulated batch state, not just the committed
    /// state: two creates for one path in a batch is a protocol error.
    fn check_writes(&self, writes: &[WriteOp]) -> Result<(), RepoError> {
        check_write_limits(writes, |path| self.entries.contains_key(path))?;
        let mut pending: HashSet<String> = self.entries.keys().cloned().collect();
        for write in writes {
            syntax::nsid(&write.collection)
                .map_err(|e| RepoError::Invalid(format!("invalid collection: {e}")))?;
            let path = write.path();
            fastatp_core::repo::check_write_path(write)?;
            if write.action != WriteAction::Delete && !self.allowed.takes(&write.collection) {
                return Err(RepoError::NotAllowed(write.collection.clone()));
            }
            match write.action {
                WriteAction::Create => {
                    if write.record.is_none() {
                        return Err(RepoError::Invalid("create requires a record".into()));
                    }
                    if !pending.insert(path.clone()) {
                        return Err(RepoError::RecordExists(path));
                    }
                }
                WriteAction::Update => {
                    if write.record.is_none() {
                        return Err(RepoError::Invalid("update requires a record".into()));
                    }
                    if !pending.contains(&path) {
                        return Err(RepoError::NoRecord(path));
                    }
                }
                WriteAction::Delete => {
                    if !pending.remove(&path) {
                        return Err(RepoError::NoRecord(path));
                    }
                }
            }
        }
        Ok(())
    }

    async fn commit_now(&mut self, writes: &[WriteOp]) -> Result<CommitEvent, RepoError> {
        let signer = self.signer.clone().ok_or(RepoError::Frozen)?;
        let old_reachable = self.reachable();
        let since = self.commit.rev.clone();
        let prev_data = self.commit.data.clone();

        let mut new_entries = self.entries.clone();
        let mut record_blocks: Vec<(Cid, Vec<u8>)> = Vec::new();
        // the record blocks this batch brought into the store: one already
        // there is someone's (a store may be shared) and is never taken back
        let mut brought: Vec<Cid> = Vec::new();
        for write in writes {
            let path = write.path();
            // the action decides, never whether a record came along
            let record = match (&write.action, &write.record) {
                (WriteAction::Delete, _) | (_, None) => {
                    new_entries.remove(&path);
                    continue;
                }
                (_, Some(record)) => record,
            };
            let (cid, data) = record_bytes(record)?;
            if !self.storage.blocks.has(&cid)? {
                brought.push(cid.clone());
            }
            self.storage.blocks.put(&cid, &data)?;
            new_entries.insert(path, cid.clone());
            record_blocks.push((cid, data));
        }
        // one op per path, its net effect: a follower inverts them against
        // the tree, where a path changes once
        let ops = ops_between(writes, &self.entries, &new_entries);

        // From here every early return drops what this commit staged. A
        // future dropped while the pen signs leaves its staged blocks
        // behind; they are unreachable, and collect_garbage removes them.
        let staged = self.stage(&new_entries, writes, &signer).await;
        let (commit, mut staged_nodes, mut event_blocks) = match staged {
            Ok(staged) => staged,
            Err((nodes, error)) => {
                self.drop_staged(nodes, &brought)?;
                return Err(error);
            }
        };
        let commit_cid = commit.cid();
        // the records the commit leaves in place; one a later write of the
        // same batch replaced or deleted is not part of it
        let written: HashSet<&Cid> = ops.iter().filter_map(|op| op.cid.as_ref()).collect();
        let mut announced = HashSet::new();
        for (cid, data) in &record_blocks {
            if written.contains(cid) && announced.insert(cid) {
                event_blocks.push((cid.clone(), data.clone()));
            }
        }

        // a commit too large to announce does not land
        let size = car::encode_car(std::slice::from_ref(&commit_cid), &event_blocks).len();
        if let Err(over) = check_blocks(size) {
            staged_nodes.insert(commit_cid);
            self.drop_staged(staged_nodes, &brought)?;
            return Err(over.into());
        }

        // The event is assembled before the head moves: once it has, another
        // process may commit on top and collect the proof nodes this one
        // reads back, and a commit must never be durable with no event to
        // announce it.
        let new_head = Head {
            cid: commit_cid.clone(),
            seq: self.head.seq + 1,
        };
        let swapped = self
            .storage
            .heads
            .swap(&self.did, Some(&self.head), &new_head)
            .await?;
        if !swapped {
            // another process extended this head first: take its head, then
            // drop what this commit staged, except what the new head reaches
            // (the same record written by both has the same blocks)
            let current = self.storage.heads.load(&self.did).await?;
            if current.is_some() {
                self.reload().await?;
            }
            staged_nodes.insert(commit_cid);
            self.drop_staged(staged_nodes, &brought)?;
            return Err(RepoError::HeadMoved(current));
        }
        self.head = new_head;
        self.entries = new_entries;
        self.commit = commit.clone();
        self.commit_cid = commit_cid.clone();
        self.mst_nodes = staged_nodes;

        // the head is durable before the old commit's blocks go: a crash
        // between the two leaks blocks, and never names a deleted one
        // along with what the batch wrote on the way and did not keep
        let mut orphans = old_reachable;
        orphans.extend(brought);
        self.collect_orphans(orphans)?;
        Ok(CommitEvent {
            rev: commit.rev.clone(),
            commit,
            commit_cid,
            since: Some(since),
            prev_data: Some(prev_data),
            ops,
            blocks: event_blocks,
            seq: self.head.seq,
        })
    }

    /// Build the tree for `new_entries`, sign the commit over it, store the
    /// commit, and gather the event's blocks (all but the records). On
    /// failure, the tree nodes staged so far come back with the error.
    #[allow(clippy::type_complexity)]
    async fn stage(
        &self,
        new_entries: &BTreeMap<String, Cid>,
        writes: &[WriteOp],
        signer: &Signer,
    ) -> Result<(Commit, HashSet<Cid>, Vec<(Cid, Vec<u8>)>), (HashSet<Cid>, RepoError)> {
        let blocks = &*self.storage.blocks;
        let none = |error: RepoError| (HashSet::new(), error);
        let root = tree(blocks, |view| mst::build(view, new_entries)).map_err(none)?;
        let mut staged = tree(blocks, |view| mst::node_cids(view, &root)).map_err(none)?;
        let fail = |staged: &HashSet<Cid>, error: RepoError| (staged.clone(), error);

        let commit = Commit::create(self.did.clone(), root.clone(), self.clock.now(), signer)
            .await
            .map_err(|e| fail(&staged, e.into()))?;
        let commit_cid = commit.cid();
        let commit_bytes = commit.to_dag_cbor();
        blocks
            .put(&commit_cid, &commit_bytes) // blocks before head, always
            .map_err(|e| fail(&staged, e.into()))?;

        // event blocks: the commit, the tree nodes new in this commit, and
        // (the repository spec's diff rules) the covering proof for every
        // written path, so consumers can verify by operation inversion
        let mut needed: HashSet<Cid> = staged.difference(&self.mst_nodes).cloned().collect();
        staged.insert(commit_cid.clone());
        for write in writes {
            let proof = tree(blocks, |view| {
                mst::covering_proof(view, &root, &write.path())
            })
            .map_err(|e| fail(&staged, e))?;
            needed.extend(proof);
        }
        let mut event_blocks = vec![(commit_cid, commit_bytes)];
        for cid in needed {
            let block = blocks
                .get(&cid)
                .map_err(RepoError::from)
                .and_then(|found| {
                    found.ok_or_else(|| {
                        RepoError::Invalid(format!("store lost freshly written MST block {cid}"))
                    })
                })
                .map_err(|e| fail(&staged, e))?;
            event_blocks.push((cid, block));
        }
        staged.remove(&event_blocks[0].0);
        Ok((commit, staged, event_blocks))
    }

    /// A commit that will not land leaves no blocks behind: its new tree
    /// nodes, its commit and the record blocks it brought into the store
    /// go, except any the current head reaches.
    fn drop_staged(&self, staged: HashSet<Cid>, brought: &[Cid]) -> Result<(), RepoError> {
        let keep = self.reachable();
        for cid in staged.iter().chain(brought) {
            if !keep.contains(cid) {
                self.storage.blocks.delete(cid)?;
            }
        }
        Ok(())
    }

    /// Every block the current head reaches.
    fn reachable(&self) -> HashSet<Cid> {
        let mut reachable = self.mst_nodes.clone();
        reachable.insert(self.commit_cid.clone());
        reachable.extend(self.entries.values().cloned());
        reachable
    }

    /// Delete what the head move orphaned: blocks the old head reached and
    /// the new one does not. Scoped to this repo's own history, so a store
    /// shared with other repos or other processes loses nothing of theirs.
    fn collect_orphans(&self, old_reachable: HashSet<Cid>) -> Result<(), RepoError> {
        let reachable = self.reachable();
        for cid in old_reachable.difference(&reachable) {
            self.storage.blocks.delete(cid)?;
        }
        Ok(())
    }

    /// Sweep the store: drop every block the current head does not reach.
    ///
    /// Commits and imports already collect what they orphan, per repo. The
    /// sweep is for a store this repo has to itself: it also removes blocks
    /// a crash left staged, and what an import that kept its orphans left.
    /// Never run it over a store shared with other repos, or with other
    /// processes on this repo.
    pub fn collect_garbage(&self) -> Result<(), RepoError> {
        let reachable = self.reachable();
        for cid in self.storage.blocks.cids()? {
            if !reachable.contains(&cid) {
                self.storage.blocks.delete(&cid)?;
            }
        }
        Ok(())
    }

    /// Move the firehose seq well past the one this repo holds.
    ///
    /// For a repo brought back from a copy, or begun again: the seqs used
    /// after the copy was made are not in it. A follower that saw one asks
    /// to resume from it, and is refused (`FutureCursor`) for as long as
    /// this repo's seq is lower. A relay may then drop the host, and ask
    /// from the same place each time it comes back.
    ///
    /// The new seq is the time in milliseconds, or a million past the seq
    /// held when that is more. What was used after the copy is not known,
    /// so this is a margin and not a proof: it holds for a repo that
    /// averages under a thousand events a second, on a machine whose clock
    /// is right. The spec allows gaps. A follower is told it is behind
    /// (`OutdatedCursor`) and reads the repo again; the events it missed
    /// are not replayed.
    /// [`IdentityBuilder::recover`](crate::identity::IdentityBuilder::recover)
    /// calls this. Call it yourself after putting back an older copy whose
    /// pen is still here. Returns the new seq.
    pub async fn restart_seq(&mut self) -> Result<u64, RepoError> {
        self.move_seq(|seq| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let millis = now.map_or(0, |since| since.as_millis() as u64);
            millis.max(seq.saturating_add(RESTART_MARGIN))
        })
        .await
    }

    /// Take the next firehose seq for a frame that is not a commit (an
    /// account, identity or sync announcement): the head stays, the seq
    /// moves, through the same swap, so the number is durable before the
    /// frame it stamps is delivered.
    pub async fn advance_seq(&mut self) -> Result<u64, RepoError> {
        self.move_seq(|seq| seq.saturating_add(1)).await
    }

    async fn move_seq(&mut self, after: impl Fn(u64) -> u64) -> Result<u64, RepoError> {
        for _ in 0..=RETRIES {
            let new_head = Head {
                cid: self.commit_cid.clone(),
                seq: after(self.head.seq),
            };
            if new_head.seq >= SEQ_LIMIT {
                return Err(RepoError::Invalid(format!(
                    "the seq {} is past the spec's limit, 2^53",
                    new_head.seq
                )));
            }
            let swapped = self
                .storage
                .heads
                .swap(&self.did, Some(&self.head), &new_head)
                .await?;
            if swapped {
                self.head = new_head;
                return Ok(self.head.seq);
            }
            self.reload().await?;
        }
        Err(RepoError::HeadMoved(
            self.storage.heads.load(&self.did).await?,
        ))
    }

    // --- blobs (the optional media capability) ------------------------------

    fn blobs(&self) -> Result<&dyn BlobStore, RepoError> {
        self.storage.blobs.as_deref().ok_or(RepoError::NoBlobStore)
    }

    /// Store blob bytes and get the reference to embed in a record
    /// ([`BlobRef::to_value`]). The CID is raw codec and sha-256, never
    /// dag-cbor.
    pub fn add_blob(&self, data: &[u8], mime_type: &str) -> Result<BlobRef, RepoError> {
        let cid = Cid::from_raw(data);
        // the rev stamp is the head's now, the rev before the commit that
        // references this blob: a relay cursored at exactly this rev has
        // not seen that commit
        self.blobs()?
            .put(&cid, data, Some(mime_type), Some(&self.commit.rev))?;
        Ok(BlobRef {
            cid,
            mime_type: mime_type.to_owned(),
            size: data.len() as u64,
        })
    }

    /// A blob's bytes, or `None` when the repo does not hold it.
    pub fn get_blob(&self, cid: &Cid) -> Result<Option<Vec<u8>>, RepoError> {
        match &self.storage.blobs {
            Some(blobs) => Ok(blobs.get(cid)?),
            None => Ok(None),
        }
    }

    /// What is known about a blob, or `None` when the repo does not hold it.
    pub fn blob_info(&self, cid: &Cid) -> Result<Option<BlobInfo>, RepoError> {
        match &self.storage.blobs {
            Some(blobs) => Ok(blobs.info(cid)?),
            None => Ok(None),
        }
    }

    /// All stored blobs, sorted by CID string.
    pub fn list_blobs(&self) -> Result<Vec<BlobInfo>, RepoError> {
        let Some(blobs) = &self.storage.blobs else {
            return Ok(Vec::new());
        };
        let mut infos = blobs.infos()?;
        infos.sort_by_key(|info| info.cid.to_string());
        Ok(infos)
    }

    /// Blob CIDs the current records reference (walks every record).
    pub fn blob_refs(&self) -> Result<HashSet<Cid>, RepoError> {
        let mut refs = HashSet::new();
        let records: HashSet<&Cid> = self.entries.values().collect();
        for cid in records {
            walk_blob_refs(&dagcbor::decode(&self.block(cid)?)?, &mut refs);
        }
        Ok(refs)
    }

    /// Delete blobs no current record references; returns how many went.
    /// Explicit, not per commit: blob retention is the application's
    /// policy, like record retention.
    pub fn gc_blobs(&self) -> Result<usize, RepoError> {
        let Some(blobs) = &self.storage.blobs else {
            return Ok(0);
        };
        let live = self.blob_refs()?;
        let mut dropped = 0;
        for info in blobs.infos()? {
            if !live.contains(&info.cid) {
                blobs.delete(&info.cid)?;
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    // --- CAR export / import / prove ----------------------------------------

    fn car_of(&self, cids: impl IntoIterator<Item = Cid>) -> Result<Vec<u8>, RepoError> {
        let mut blocks = Vec::new();
        let mut seen = HashSet::new();
        for cid in cids {
            if seen.insert(cid.clone()) {
                let data = self.block(&cid)?;
                blocks.push((cid, data));
            }
        }
        Ok(car::encode_car(
            std::slice::from_ref(&self.commit_cid),
            &blocks,
        ))
    }

    /// A CAR carrying the current commit block only.
    pub fn commit_car(&self) -> Result<Vec<u8>, RepoError> {
        self.car_of([self.commit_cid.clone()])
    }

    /// The whole current state as a CAR: the commit, and every block it
    /// reaches.
    pub fn export_car(&self) -> Result<Vec<u8>, RepoError> {
        self.car_of(
            std::iter::once(self.commit_cid.clone())
                .chain(self.mst_nodes.iter().cloned())
                .chain(self.entries.values().cloned()),
        )
    }

    /// A standalone record proof: a CAR of the commit, the tree path and the
    /// record block. Anyone holding it can verify, with nothing but the
    /// owner's public key, that this exact record is in this repo's signed
    /// current state. It is signed mail: send it over any transport.
    pub fn prove(&self, collection: &str, rkey: &str) -> Result<Vec<u8>, RepoError> {
        let key = format!("{collection}/{rkey}");
        let record = self
            .entries
            .get(&key)
            .ok_or_else(|| RepoError::NoRecord(key.clone()))?;
        let path = tree(&*self.storage.blocks, |view| {
            mst::prove_path(view, self.root(), &key)
        })?;
        self.car_of(
            std::iter::once(self.commit_cid.clone())
                .chain(path)
                .chain(std::iter::once(record.clone())),
        )
    }

    /// A standalone proof that this repo holds no record at this path: a
    /// CAR of the commit and the tree path down to where the record would
    /// be. Anyone holding it can verify, with nothing but the owner's
    /// public key, that the repo's signed state at this commit has no such
    /// record ([`proof::verify_absent`](crate::proof::verify_absent)).
    ///
    /// It is how a record's being gone is shown to a third party: a
    /// capability or a delegation that was deleted, say. The proof is of
    /// this commit and no other, so whoever checks it reads its `rev` and
    /// decides whether that is recent enough. A path that holds a record
    /// is refused as [`RepoError::RecordExists`].
    pub fn prove_absent(&self, collection: &str, rkey: &str) -> Result<Vec<u8>, RepoError> {
        let key = format!("{collection}/{rkey}");
        if self.entries.contains_key(&key) {
            return Err(RepoError::RecordExists(key));
        }
        let path = tree(&*self.storage.blocks, |view| {
            mst::prove_absent(view, self.root(), &key)
        })?;
        self.car_of(std::iter::once(self.commit_cid.clone()).chain(path))
    }

    /// A standalone proof of the newest `limit` records of `collection`: a
    /// CAR of the commit, the records, and every tree node where another
    /// could be. Whoever checks it
    /// ([`proof::verify_newest`](crate::proof::verify_newest)) sees that
    /// each is in this repo's signed state and that none was left out.
    ///
    /// "Newest" is by record key, the last first. Record keys that are TIDs
    /// ([`TidClock`]) sort by when they were made;
    /// others do not.
    /// With `before`, a record key, the newest are those that sort before
    /// it: give the last one of an answer to get the next.
    ///
    /// The proof is of this commit and no other. A `collection` or `before`
    /// that no repo could hold is refused.
    pub fn prove_newest(
        &self,
        collection: &str,
        limit: usize,
        before: Option<&str>,
    ) -> Result<Vec<u8>, RepoError> {
        let found = tree(&*self.storage.blocks, |view| {
            mst::newest(view, self.root(), collection, limit, before)
        })?;
        self.car_of(
            std::iter::once(self.commit_cid.clone())
                .chain(found.nodes)
                .chain(found.records.into_iter().map(|(_, cid)| cid)),
        )
    }

    /// Replace this repo's state with a CAR's contents (a checkpoint load).
    ///
    /// A checkpoint is not a commit: nothing is signed and there is no
    /// event to announce. Integrity comes from content addressing; give
    /// [`Import::verify_key`] to check the commit's signature too, which a
    /// frozen repo requires, having no other way to know the bytes are the
    /// owner's. [`Import::newer_than`] refuses a replayed or older copy in
    /// the same parse.
    pub async fn import_car(&mut self, data: &[u8], import: Import<'_>) -> Result<(), RepoError> {
        self.import_checked(data, import.verify_key, &import).await
    }

    async fn import_checked(
        &mut self,
        data: &[u8],
        verify_key: Option<&AnyPublicKey>,
        import: &Import<'_>,
    ) -> Result<(), RepoError> {
        if self.frozen() && verify_key.is_none() {
            return Err(RepoError::Invalid(
                "a frozen repo takes only verified pushes: give Import::verify_key (the \
                 owner's public key). With no pen of its own, this host has no other way to \
                 know the bytes are the owner's"
                    .into(),
            ));
        }
        let (commit, entries, blocks) = read_car(data, verify_key)?;
        if commit.did != self.did {
            return Err(RepoError::Invalid(format!(
                "CAR is for {}, not {}",
                commit.did, self.did
            )));
        }
        check_rev(&commit.rev)?;
        if let Some(newer_than) = import.newer_than {
            if commit.rev.as_str() <= newer_than {
                return Err(RepoError::StaleCheckpoint {
                    rev: commit.rev,
                    newer_than: newer_than.to_owned(),
                });
            }
        }
        check_allowed(&entries, &self.allowed)?;
        let old_reachable = self.reachable();
        for (cid, block) in &blocks {
            self.storage.blocks.put(cid, block)?; // blocks before head
        }
        let commit_cid = commit.cid();
        let new_head = Head {
            cid: commit_cid.clone(),
            seq: self.head.seq + 1,
        };
        let swapped = self
            .storage
            .heads
            .swap(&self.did, Some(&self.head), &new_head)
            .await?;
        if !swapped {
            let current = self.storage.heads.load(&self.did).await?;
            if current.is_some() {
                self.reload().await?; // the imported blocks stay until a sweep
            }
            return Err(RepoError::HeadMoved(current));
        }
        let mst_nodes = tree(&*self.storage.blocks, |view| {
            mst::node_cids(view, &commit.data)
        })?;
        // only once the head is in place: the next rev must sort after it
        observe(&self.clock, &commit.rev);
        self.head = new_head;
        self.adopt(Loaded {
            commit,
            commit_cid,
            entries,
            mst_nodes,
        });
        if !import.keep_orphans {
            // what the old head reached, and what this CAR brought: a
            // checkpoint may carry blocks its own commit does not reach
            let mut orphans = old_reachable;
            orphans.extend(blocks.into_iter().map(|(cid, _)| cid));
            self.collect_orphans(orphans)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Repo")
            .field("did", &self.did)
            .field("rev", &self.commit.rev)
            .field("seq", &self.head.seq)
            .field("frozen", &self.frozen())
            .finish_non_exhaustive()
    }
}
