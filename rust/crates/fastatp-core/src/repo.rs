//! Present-state repository, mirroring `fastatp/repo/repo.py`: current MST +
//! signed commit, nothing else.
//!
//! One DID = one repo holding many collections. A delete restructures the
//! tree and orphans blocks; every commit ends with a garbage collection that
//! deletes blocks unreachable from the new commit, so store size tracks
//! current records, never total writes. Commits carry `prev: null` — there is
//! no walkable history chain.
//!
//! Deviations from the Python module, both deliberate: records are raw
//! data-model [`Value`]s (the Lexicon type layer stays Python-side; the wasm
//! bindings pass JSON through the data model), and [`CommitEvent`] carries no
//! wall-clock `time` field (that stamp belongs to the serving firehose, which
//! is not part of the core).

use std::collections::{BTreeMap, HashMap, HashSet};

use thiserror::Error;

use crate::car::{self, CarError};
use crate::cid::Cid;
use crate::commit::{Commit, CommitError};
use crate::crypto::{AnyPublicKey, Signer};
use crate::dagcbor::{self, Value};
use crate::mst::{self, BlockStore, MemoryBlockStore, MstError};
use crate::sync::{self, LimitError};
use crate::tid;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RepoError {
    #[error("{0}")]
    Invalid(String),
    #[error("no record at {0}")]
    NoRecord(String),
    #[error("record already exists at {0}")]
    RecordExists(String),
    #[error("block {0} missing from store")]
    MissingBlock(Cid),
    #[error("MST error: {0}")]
    Mst(#[from] MstError),
    #[error("CAR error: {0}")]
    Car(#[from] CarError),
    #[error("commit error: {0}")]
    Commit(#[from] CommitError),
    #[error("DAG-CBOR error: {0}")]
    DagCbor(#[from] dagcbor::DagCborError),
    /// The writes would make a commit over one of the sync spec's limits.
    #[error("{0}")]
    Limit(#[from] LimitError),
}

/// Refuse writes that cannot be one commit: more operations than a commit
/// announces, or a record whose block is too large. `held` says whether a
/// path holds a record now. Checked before anything is stored. What the
/// commit's blocks come to is known only once its tree is built, and is
/// checked then.
///
/// A batch is judged by what it leaves, as the commit that announces it
/// is: one operation for each path it changes, however often the path is
/// written, none for a path it creates and deletes again, and only the
/// record a path ends with.
pub fn check_write_limits(
    writes: &[WriteOp],
    held: impl Fn(&str) -> bool,
) -> Result<(), RepoError> {
    // the last write to each path is what the commit leaves there
    let mut last: HashMap<String, &WriteOp> = HashMap::new();
    for write in writes {
        last.insert(write.path(), write);
    }
    let mut ops = 0;
    for (path, write) in &last {
        match (&write.action, &write.record) {
            (WriteAction::Delete, _) | (_, None) => ops += usize::from(held(path)),
            (_, Some(record)) => {
                sync::check_record(path, dagcbor::encode(record)?.len())?;
                ops += 1;
            }
        }
    }
    Ok(sync::check_ops(ops)?)
}

/// Where a repo's `rev` TIDs come from. Injectable so the wasm peer can stamp
/// time from its own environment (`performance.timeOrigin` etc.) while native
/// code uses [`tid::TidClock`] directly.
pub trait RevClock {
    /// A TID strictly greater than every TID this clock has produced.
    fn next_rev(&mut self) -> String;

    /// Note a rev this repo already has (its restored head), so every later
    /// `next_rev` is strictly greater even when the clock runs behind it.
    /// Required, not defaulted: a clock that ignored it would let a restored
    /// repo write a rev below its own head.
    fn observe(&mut self, rev: &str);
}

#[cfg(not(target_arch = "wasm32"))]
impl RevClock for tid::TidClock {
    fn next_rev(&mut self) -> String {
        self.now()
    }

    fn observe(&mut self, rev: &str) {
        // an undecodable rev is a repo problem the load path reports; the
        // clock just has nothing to learn from it
        if let Ok((timestamp_us, _clock_id)) = tid::decode_tid(rev) {
            self.observe_us(timestamp_us);
        }
    }
}

/// A [`RevClock`] over any caller-supplied microsecond-timestamp source;
/// monotonicity is enforced here so the source only has to be roughly right.
pub struct ExternalClock<F: FnMut() -> u64> {
    provider: F,
    clock_id: u16,
    last_us: u64,
}

impl<F: FnMut() -> u64> ExternalClock<F> {
    pub fn new(provider: F, clock_id: u16) -> Self {
        Self {
            provider,
            clock_id: clock_id & 0x3FF,
            last_us: 0,
        }
    }
}

impl<F: FnMut() -> u64> RevClock for ExternalClock<F> {
    fn next_rev(&mut self) -> String {
        let provided = (self.provider)();
        self.last_us = provided.max(self.last_us + 1);
        tid::encode_tid(self.last_us, self.clock_id).expect("in-range timestamp")
    }

    fn observe(&mut self, rev: &str) {
        if let Ok((timestamp_us, _)) = tid::decode_tid(rev) {
            self.last_us = self.last_us.max(timestamp_us);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAction {
    Create,
    Update,
    Delete,
}

#[derive(Debug, Clone)]
pub struct WriteOp {
    pub action: WriteAction,
    pub collection: String,
    pub rkey: String,
    pub record: Option<Value>,
}

impl WriteOp {
    pub fn create(collection: &str, rkey: &str, record: Value) -> Self {
        Self {
            action: WriteAction::Create,
            collection: collection.into(),
            rkey: rkey.into(),
            record: Some(record),
        }
    }

    pub fn update(collection: &str, rkey: &str, record: Value) -> Self {
        Self {
            action: WriteAction::Update,
            collection: collection.into(),
            rkey: rkey.into(),
            record: Some(record),
        }
    }

    pub fn delete(collection: &str, rkey: &str) -> Self {
        Self {
            action: WriteAction::Delete,
            collection: collection.into(),
            rkey: rkey.into(),
            record: None,
        }
    }

    pub fn path(&self) -> String {
        format!("{}/{}", self.collection, self.rkey)
    }
}

/// One committed write, as a firehose would announce it.
#[derive(Debug, Clone)]
pub struct RepoOp {
    pub action: &'static str,
    pub path: String,
    pub cid: Option<Cid>,
    pub prev: Option<Cid>,
}

/// The ops a commit announces: one for each path it changed, from the record
/// there before the commit to the record there after it, in the order the
/// paths were first written.
///
/// A batch may write one path more than once (a delete then a create is a
/// replacement). A follower verifies a commit by inverting its ops against
/// the tree, where a path can change only once, so the writes are announced
/// as their net effect: a replacement is one update, and a create that the
/// same batch deletes again is nothing.
pub fn ops_between(
    writes: &[WriteOp],
    before: &BTreeMap<String, Cid>,
    after: &BTreeMap<String, Cid>,
) -> Vec<RepoOp> {
    let mut seen = HashSet::new();
    let mut ops = Vec::new();
    for write in writes {
        let path = write.path();
        if !seen.insert(path.clone()) {
            continue;
        }
        let (prev, cid) = (before.get(&path).cloned(), after.get(&path).cloned());
        let action = match (&prev, &cid) {
            (None, None) => continue,
            (None, Some(_)) => "create",
            (Some(_), Some(_)) => "update",
            (Some(_), None) => "delete",
        };
        ops.push(RepoOp {
            action,
            path,
            cid,
            prev,
        });
    }
    ops
}

/// Everything a firehose needs to announce one commit.
#[derive(Debug, Clone)]
pub struct CommitEvent {
    pub commit: Commit,
    pub commit_cid: Cid,
    pub rev: String,
    pub since: Option<String>,
    pub prev_data: Option<Cid>,
    pub ops: Vec<RepoOp>,
    pub blocks: Vec<(Cid, Vec<u8>)>,
}

impl CommitEvent {
    pub fn blocks_car(&self) -> Vec<u8> {
        car::encode_car(std::slice::from_ref(&self.commit_cid), &self.blocks)
    }
}

/// A DID's signed, present-state repository over a block store.
pub struct Repo<S: Signer> {
    did: String,
    signer: S,
    store: Box<dyn BlockStore>,
    clock: Box<dyn RevClock>,
    entries: BTreeMap<String, Cid>,
    commit: Commit,
    commit_cid: Cid,
    root: Cid,
    mst_nodes: HashSet<Cid>,
}

impl<S: Signer> Repo<S> {
    /// A fresh repo over explicit parts; signs the genesis (empty) commit.
    pub async fn create(
        did: String,
        signer: S,
        store: Box<dyn BlockStore>,
        clock: Box<dyn RevClock>,
    ) -> Result<Self, RepoError> {
        let mut repo = Repo {
            did,
            signer,
            store,
            clock,
            entries: BTreeMap::new(),
            // placeholder state; the genesis commit below replaces it
            commit: Commit {
                did: String::new(),
                data: Cid::from_raw(b""),
                rev: String::new(),
                sig: Vec::new(),
                version: 3,
                prev: None,
            },
            commit_cid: Cid::from_raw(b""),
            root: Cid::from_raw(b""),
            mst_nodes: HashSet::new(),
        };
        repo.commit_now(Vec::new()).await?;
        Ok(repo)
    }

    /// Native convenience: in-memory store, OS-random monotonic TID clock.
    #[cfg(all(feature = "rand", not(target_arch = "wasm32")))]
    pub async fn new(did: &str, signer: S) -> Result<Self, RepoError> {
        Self::create(
            did.to_owned(),
            signer,
            Box::new(MemoryBlockStore::new()),
            Box::new(tid::TidClock::random()),
        )
        .await
    }

    /// Reconstruct a repo from a current-state CAR (checkpoint load). Pass
    /// `verify_key` to also check the commit signature; integrity always
    /// comes from content addressing regardless.
    pub fn from_car(
        data: &[u8],
        signer: S,
        mut clock: Box<dyn RevClock>,
        verify_key: Option<&AnyPublicKey>,
    ) -> Result<Self, RepoError> {
        let (commit, entries, blocks) = read_car(data, verify_key)?;
        // the next commit must sort after the restored head, whatever the
        // device clock says
        clock.observe(&commit.rev);
        let mut store: Box<dyn BlockStore> = Box::new(MemoryBlockStore::new());
        for (cid, block) in &blocks {
            store.put(cid.clone(), block.clone());
        }
        let commit_cid = commit.cid();
        let root = commit.data.clone();
        let mst_nodes = mst::node_cids(store.as_ref(), &root)?;
        Ok(Repo {
            did: commit.did.clone(),
            signer,
            store,
            clock,
            entries,
            commit,
            commit_cid,
            root,
            mst_nodes,
        })
    }

    // --- state ---------------------------------------------------------------

    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn commit(&self) -> &Commit {
        &self.commit
    }

    pub fn commit_cid(&self) -> &Cid {
        &self.commit_cid
    }

    pub fn rev(&self) -> &str {
        &self.commit.rev
    }

    pub fn root(&self) -> &Cid {
        &self.root
    }

    pub fn record_count(&self, collection: Option<&str>) -> usize {
        match collection {
            None => self.entries.len(),
            Some(name) => {
                let prefix = format!("{name}/");
                self.entries
                    .keys()
                    .filter(|k| k.starts_with(&prefix))
                    .count()
            }
        }
    }

    pub fn list_records(&self, collection: &str) -> Vec<(String, Cid)> {
        let prefix = format!("{collection}/");
        self.entries
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(key, cid)| (key[prefix.len()..].to_owned(), cid.clone()))
            .collect()
    }

    pub fn get_record(&self, collection: &str, rkey: &str) -> Result<Option<Value>, RepoError> {
        let Some(cid) = self.entries.get(&format!("{collection}/{rkey}")) else {
            return Ok(None);
        };
        let data = self
            .store
            .get(cid)
            .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
        Ok(Some(dagcbor::decode(&data)?))
    }

    /// The store's current block count (steady-state/GC assertions in tests).
    pub fn block_count(&self) -> usize {
        self.store.cids().len()
    }

    // --- writes ----------------------------------------------------------------

    pub async fn put_record(
        &mut self,
        collection: &str,
        rkey: &str,
        record: Value,
    ) -> Result<CommitEvent, RepoError> {
        let path = format!("{collection}/{rkey}");
        let op = if self.entries.contains_key(&path) {
            WriteOp::update(collection, rkey, record)
        } else {
            WriteOp::create(collection, rkey, record)
        };
        self.apply_writes(vec![op]).await
    }

    pub async fn delete_record(
        &mut self,
        collection: &str,
        rkey: &str,
    ) -> Result<CommitEvent, RepoError> {
        self.apply_writes(vec![WriteOp::delete(collection, rkey)])
            .await
    }

    /// Re-sign the current state under the current signer (no data change).
    pub async fn recommit(&mut self) -> Result<CommitEvent, RepoError> {
        self.commit_now(Vec::new()).await
    }

    pub async fn apply_writes(&mut self, writes: Vec<WriteOp>) -> Result<CommitEvent, RepoError> {
        if writes.is_empty() {
            return Err(RepoError::Invalid(
                "apply_writes requires at least one write".into(),
            ));
        }
        check_write_limits(&writes, |path| self.entries.contains_key(path))?;
        // validate against the ACCUMULATED batch state, not just the committed
        // state — two creates for one path in a batch is a protocol error
        let mut pending: HashSet<String> = self.entries.keys().cloned().collect();
        for write in &writes {
            validate_nsid_shape(&write.collection)?;
            check_write_path(write)?;
            let path = write.path();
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
        self.commit_now(writes).await
    }

    async fn commit_now(&mut self, writes: Vec<WriteOp>) -> Result<CommitEvent, RepoError> {
        let old_entries = self.entries.clone();
        let old_mst_nodes = self.mst_nodes.clone();
        let since = if self.commit.rev.is_empty() {
            None
        } else {
            Some(self.commit.rev.clone())
        };
        let prev_data = if self.commit.rev.is_empty() {
            None
        } else {
            Some(self.root.clone())
        };

        let mut new_entries = self.entries.clone();
        let mut new_record_blocks: Vec<(Cid, Vec<u8>)> = Vec::new();
        for write in &writes {
            let path = write.path();
            // the action decides, never whether a record came along
            let record = match (&write.action, &write.record) {
                (WriteAction::Delete, _) | (_, None) => {
                    new_entries.remove(&path);
                    continue;
                }
                (_, Some(record)) => record,
            };
            let data = dagcbor::encode(record)?;
            let cid = Cid::from_dag_cbor(&data);
            self.store.put(cid.clone(), data.clone());
            new_record_blocks.push((cid.clone(), data));
            new_entries.insert(path, cid);
        }
        let ops = ops_between(&writes, &old_entries, &new_entries);

        let root = mst::build(self.store.as_mut(), &new_entries)?;
        let rev = self.clock.next_rev();
        let commit = Commit::create(self.did.clone(), root.clone(), rev, &self.signer).await?;
        let commit_bytes = commit.to_dag_cbor();
        let commit_cid = commit.cid();
        self.store.put(commit_cid.clone(), commit_bytes.clone());

        let new_mst_nodes = mst::node_cids(self.store.as_ref(), &root)?;

        // event blocks: the commit, MST nodes new in this commit, new records
        let mut event_blocks = vec![(commit_cid.clone(), commit_bytes)];
        for cid in new_mst_nodes.difference(&old_mst_nodes) {
            let block = self
                .store
                .get(cid)
                .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
            event_blocks.push((cid.clone(), block));
        }
        // the records the commit leaves in place, each once: one a later
        // write of the same batch replaced or deleted is not part of it
        let written: HashSet<&Cid> = ops.iter().filter_map(|op| op.cid.as_ref()).collect();
        let mut announced = HashSet::new();
        for (cid, data) in new_record_blocks {
            if written.contains(&cid) && announced.insert(cid.clone()) {
                event_blocks.push((cid, data));
            }
        }
        // a commit too large to announce does not land: the head has not
        // moved, so what was staged for it is unreachable and collected
        let size = car::encode_car(std::slice::from_ref(&commit_cid), &event_blocks).len();
        if let Err(over) = sync::check_blocks(size) {
            self.collect_garbage();
            return Err(over.into());
        }

        self.entries = new_entries;
        self.commit = commit.clone();
        self.commit_cid = commit_cid.clone();
        self.root = root;
        self.mst_nodes = new_mst_nodes;

        let event = CommitEvent {
            rev: commit.rev.clone(),
            commit,
            commit_cid,
            since,
            prev_data,
            ops,
            blocks: event_blocks,
        };
        self.collect_garbage();
        Ok(event)
    }

    fn collect_garbage(&mut self) {
        let mut reachable: HashSet<Cid> = self.mst_nodes.clone();
        reachable.insert(self.commit_cid.clone());
        reachable.extend(self.entries.values().cloned());
        for cid in self.store.cids() {
            if !reachable.contains(&cid) {
                self.store.delete(&cid);
            }
        }
    }

    // --- CAR export / import / prove -------------------------------------------

    /// Current-state CAR: commit root + every reachable block.
    pub fn export_car(&self) -> Result<Vec<u8>, RepoError> {
        let mut blocks: Vec<(Cid, Vec<u8>)> = Vec::new();
        let mut reachable: Vec<Cid> = vec![self.commit_cid.clone()];
        reachable.extend(self.mst_nodes.iter().cloned());
        let record_cids: HashSet<Cid> = self.entries.values().cloned().collect();
        reachable.extend(record_cids);
        for cid in reachable {
            let data = self
                .store
                .get(&cid)
                .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
            blocks.push((cid, data));
        }
        Ok(car::encode_car(
            std::slice::from_ref(&self.commit_cid),
            &blocks,
        ))
    }

    /// Replace this repo's state with a CAR's contents (checkpoint load).
    pub fn import_car(
        &mut self,
        data: &[u8],
        verify_key: Option<&AnyPublicKey>,
    ) -> Result<(), RepoError> {
        let (commit, entries, blocks) = read_car(data, verify_key)?;
        if commit.did != self.did {
            return Err(RepoError::Invalid(format!(
                "CAR is for {}, not {}",
                commit.did, self.did
            )));
        }
        for (cid, block) in &blocks {
            self.store.put(cid.clone(), block.clone());
        }
        self.commit_cid = commit.cid();
        self.root = commit.data.clone();
        self.mst_nodes = mst::node_cids(self.store.as_ref(), &self.root)?;
        self.entries = entries;
        self.clock.observe(&commit.rev); // the next rev sorts after this head, clock or no clock
        self.commit = commit;
        self.collect_garbage();
        Ok(())
    }

    /// A standalone record proof: CAR of commit + MST path + record block.
    ///
    /// Anyone holding this slice can verify — with nothing but the issuer's
    /// public key — that this exact record is present in this repo's signed
    /// current state.
    pub fn prove(&self, collection: &str, rkey: &str) -> Result<Vec<u8>, RepoError> {
        let key = format!("{collection}/{rkey}");
        let record_cid = self
            .entries
            .get(&key)
            .ok_or_else(|| RepoError::NoRecord(key.clone()))?;
        let mut needed = vec![self.commit_cid.clone()];
        needed.extend(mst::prove_path(self.store.as_ref(), &self.root, &key)?);
        needed.push(record_cid.clone());
        let mut blocks = Vec::new();
        for cid in needed {
            let data = self
                .store
                .get(&cid)
                .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
            blocks.push((cid, data));
        }
        Ok(car::encode_car(
            std::slice::from_ref(&self.commit_cid),
            &blocks,
        ))
    }

    /// A standalone proof that no record is at this path: CAR of commit +
    /// the MST path to where the record would be.
    ///
    /// Anyone holding it can verify, with nothing but the issuer's public
    /// key, that this repo's signed state at this commit holds no such
    /// record. It says nothing of any other commit.
    pub fn prove_absent(&self, collection: &str, rkey: &str) -> Result<Vec<u8>, RepoError> {
        let key = format!("{collection}/{rkey}");
        if self.entries.contains_key(&key) {
            return Err(RepoError::RecordExists(key));
        }
        let mut needed = vec![self.commit_cid.clone()];
        needed.extend(mst::prove_absent(self.store.as_ref(), &self.root, &key)?);
        let mut blocks = Vec::new();
        for cid in needed {
            let data = self
                .store
                .get(&cid)
                .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
            blocks.push((cid, data));
        }
        Ok(car::encode_car(
            std::slice::from_ref(&self.commit_cid),
            &blocks,
        ))
    }
}

impl<S: Signer> Repo<S> {
    /// A standalone proof of the newest records of a collection
    /// ([`mst::newest`]): CAR of commit + the nodes read to find them + the
    /// records.
    pub fn prove_newest(
        &self,
        collection: &str,
        limit: usize,
        before: Option<&str>,
    ) -> Result<Vec<u8>, RepoError> {
        let found = mst::newest(self.store.as_ref(), &self.root, collection, limit, before)?;
        let mut needed = vec![self.commit_cid.clone()];
        needed.extend(found.nodes);
        needed.extend(found.records.into_iter().map(|(_, cid)| cid));
        let mut seen = HashSet::new();
        let mut blocks = Vec::new();
        for cid in needed {
            if seen.insert(cid.clone()) {
                let data = self
                    .store
                    .get(&cid)
                    .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
                blocks.push((cid, data));
            }
        }
        Ok(car::encode_car(
            std::slice::from_ref(&self.commit_cid),
            &blocks,
        ))
    }
}

/// Light NSID shape check on the write path (full validation is the Lexicon
/// layer's job, Python-side): dotted, ≥3 segments, ASCII.
fn validate_nsid_shape(nsid: &str) -> Result<(), RepoError> {
    let segments: Vec<&str> = nsid.split('.').collect();
    let ok = segments.len() >= 3
        && segments
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if !ok {
        return Err(RepoError::Invalid(format!("invalid NSID {nsid:?}")));
    }
    Ok(())
}

/// Hold the path of a write to the rule for what it does.
///
/// A record is written only at a path the spec allows
/// ([`mst::validate_record_path`]). A delete is held to the looser rule a
/// tree is read by: a repo may hold a path from before the strict rule, or
/// one another implementation wrote, and it must be possible to remove it.
pub fn check_write_path(write: &WriteOp) -> Result<(), MstError> {
    let path = write.path();
    match write.action {
        WriteAction::Delete => mst::validate_mst_key(&path),
        _ => mst::validate_record_path(&path),
    }
}

/// Parse a repo CAR into (commit, key→record-CID map, blocks).
///
/// Integrity comes from content addressing: every CAR block is checked
/// against its CID on decode, and the entry map is read by walking only CIDs
/// reachable from the signed commit's `data` root. Pass `verify_key` to also
/// check the commit signature.
#[allow(clippy::type_complexity)]
pub fn read_car(
    data: &[u8],
    verify_key: Option<&AnyPublicKey>,
) -> Result<(Commit, BTreeMap<String, Cid>, Vec<(Cid, Vec<u8>)>), RepoError> {
    let (roots, blocks) = car::decode_car(data)?;
    if roots.len() != 1 {
        return Err(RepoError::Invalid(
            "repo CAR must have exactly one root (the commit)".into(),
        ));
    }
    let commit_block = blocks
        .iter()
        .find(|(cid, _)| cid == &roots[0])
        .map(|(_, block)| block.clone())
        .ok_or_else(|| RepoError::Invalid("repo CAR is missing its commit block".into()))?;
    let commit = Commit::from_dag_cbor(&commit_block)?;
    if let Some(key) = verify_key {
        if !commit.verify(key) {
            return Err(RepoError::Invalid(
                "commit signature does not verify".into(),
            ));
        }
    }
    let mut store = MemoryBlockStore::new();
    for (cid, block) in &blocks {
        store.put(cid.clone(), block.clone());
    }
    let entries = mst::load(&store, &commit.data)?;
    // a repo CAR is the whole repo: a record the signed tree names and the
    // CAR does not bring is a CAR cut short, not a smaller repo
    if let Some(absent) = entries
        .values()
        .find(|cid| !store.blocks().contains_key(*cid))
    {
        return Err(RepoError::MissingBlock(absent.clone()));
    }
    Ok((commit, entries, blocks))
}

// --- proof verification --------------------------------------------------------

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProofError {
    #[error("malformed proof: {0}")]
    Malformed(String),
    #[error("malformed commit: {0}")]
    MalformedCommit(CommitError),
    #[error("malformed MST blocks in proof: {0}")]
    MalformedTree(MstError),
    #[error("proof must be rooted at its commit block")]
    BadRoot,
    #[error("commit signature does not verify")]
    SignatureInvalid,
    #[error("proof does not witness a record at {0:?}")]
    NotWitnessed(String),
    #[error("proof witnesses {0} records; pass a path to select one")]
    Ambiguous(usize),
    #[error("proof witnesses no record at all")]
    EmptyProof,
    #[error("proof is missing the record block")]
    MissingRecordBlock,
    #[error("record block is not valid DAG-CBOR: {0}")]
    BadRecord(String),
    /// Asked whether a path is absent, and the proof shows a record there.
    #[error("proof shows a record at {0:?}")]
    Present(String),
    /// Asked whether a path is absent, and the proof does not bring the
    /// tree nodes down to where the record would be. A block that is not
    /// there is never read as a record that is not there.
    #[error("proof does not reach where {0:?} would be")]
    AbsenceNotWitnessed(String),
    /// The question names a path no tree could hold. That is the question's
    /// fault, not the proof's.
    #[error("{0:?} is not a record path a repo could hold")]
    BadPath(String),
    /// Asked for the newest records of a collection, and the proof does not
    /// bring every tree node where one could be. What is not there is never
    /// read as there being no more.
    #[error("proof leaves out a part of the tree where a record of {0:?} could be")]
    NewestNotWitnessed(String),
    /// Asked for the newest records of a collection, and the proof names
    /// this one and does not bring it.
    #[error("proof names the record at {0:?} and does not bring it")]
    RecordLeftOut(String),
}

/// A path verified to hold no record, and whose word that is: the repo
/// `did` signed, at the commit `rev`, over the tree `data`. It is the
/// state of that one commit. Whether the repo has a newer one, and what
/// that holds, it does not say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAbsence {
    pub did: String,
    pub rev: String,
    pub data: Cid,
    pub collection: String,
    pub rkey: String,
}

/// A verified record and its provenance, mirroring what `Peer.verify_detailed`
/// establishes minus DID resolution and Lexicon typing (caller's layers).
#[derive(Debug, Clone)]
pub struct VerifiedRecord {
    pub did: String,
    pub rev: String,
    pub collection: String,
    pub rkey: String,
    pub record_cid: Cid,
    pub record: Value,
}

/// The newest records of one collection, verified to be all of them, and
/// whose word that is: the repo `did` signed, at the commit `rev`, over the
/// tree `data`. It is the state of that one commit. Whether the repo has a
/// newer one, it does not say.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct VerifiedNewest {
    pub did: String,
    pub rev: String,
    pub data: Cid,
    pub collection: String,
    /// The last record key first.
    pub records: Vec<NewestRecord>,
    /// Whether the collection holds records before these. It is read from
    /// the signed tree: when it is false there are none.
    pub more: bool,
}

/// One of the newest records of a collection ([`VerifiedNewest`]).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct NewestRecord {
    pub rkey: String,
    pub record_cid: Cid,
    pub record: Value,
}

/// A record proof opened far enough to name the commit it is rooted at.
/// The commit is parsed, not yet trusted: check its signature
/// ([`Commit::verify`]) against a key resolved for its `did` before asking
/// which record the proof witnesses.
#[derive(Debug, Clone)]
pub struct Proof {
    pub commit: Commit,
    store: MemoryBlockStore,
}

impl Proof {
    /// Parse a proof CAR: one root, the commit block.
    pub fn open(proof: &[u8]) -> Result<Proof, ProofError> {
        let (roots, blocks) =
            car::decode_car(proof).map_err(|e| ProofError::Malformed(e.to_string()))?;
        let store: MemoryBlockStore = blocks.into_iter().collect();
        let commit_block = match roots.as_slice() {
            [root] => store.blocks().get(root).ok_or(ProofError::BadRoot)?,
            _ => return Err(ProofError::BadRoot),
        };
        let commit = Commit::from_dag_cbor(commit_block).map_err(ProofError::MalformedCommit)?;
        Ok(Proof { commit, store })
    }

    /// The record the proof witnesses under its commit's tree root: the one
    /// at `path` (`collection/rkey`), or with no path the only record whose
    /// block travelled with the proof.
    pub fn record(&self, path: Option<&str>) -> Result<VerifiedRecord, ProofError> {
        let commit = &self.commit;
        let blocks = self.store.blocks();
        let (resolved_path, record_cid) = match path {
            Some(wanted) => {
                // a path that runs into a block the proof did not bring is
                // not witnessed; a tree that is not one is refused as that
                let found = match mst::get(&self.store, &commit.data, wanted) {
                    Ok(Some(found)) => found,
                    Ok(None) | Err(MstError::MissingBlock(_)) => {
                        return Err(ProofError::NotWitnessed(wanted.to_owned()))
                    }
                    Err(malformed) => return Err(ProofError::MalformedTree(malformed)),
                };
                (wanted.to_owned(), found)
            }
            None => {
                // leaf values are record CIDs by construction, so the witnessed
                // values whose blocks travelled with the proof are its records
                let witnessed = mst::load_partial(&self.store, &commit.data)
                    .map_err(ProofError::MalformedTree)?;
                let candidates: Vec<(String, Cid)> = witnessed
                    .into_iter()
                    .filter(|(_, cid)| blocks.contains_key(cid))
                    .collect();
                match candidates.as_slice() {
                    [(path, cid)] => (path.clone(), cid.clone()),
                    [] => return Err(ProofError::EmptyProof),
                    other => return Err(ProofError::Ambiguous(other.len())),
                }
            }
        };

        let record_block = blocks
            .get(&record_cid)
            .ok_or(ProofError::MissingRecordBlock)?;
        let record =
            dagcbor::decode(record_block).map_err(|e| ProofError::BadRecord(e.to_string()))?;
        let (collection, rkey) = resolved_path
            .split_once('/')
            .ok_or_else(|| ProofError::NotWitnessed(resolved_path.clone()))?;
        Ok(VerifiedRecord {
            did: commit.did.clone(),
            rev: commit.rev.clone(),
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
            record_cid,
            record,
        })
    }
}

impl Proof {
    /// That the proof's commit holds no record at `path`
    /// (`collection/rkey`): the tree nodes from the signed root down to
    /// where the record would be are all here, each is the node its link
    /// says it is, and none of them holds the path.
    ///
    /// A node the proof did not bring is an error
    /// ([`ProofError::AbsenceNotWitnessed`]), never absence: leaving a
    /// block out must not be a way to say a record is gone.
    pub fn absent(&self, path: &str) -> Result<VerifiedAbsence, ProofError> {
        let commit = &self.commit;
        if mst::validate_mst_key(path).is_err() {
            return Err(ProofError::BadPath(path.to_owned()));
        }
        match mst::get(&self.store, &commit.data, path) {
            Ok(None) => {}
            Ok(Some(_)) => return Err(ProofError::Present(path.to_owned())),
            Err(MstError::MissingBlock(_)) => {
                return Err(ProofError::AbsenceNotWitnessed(path.to_owned()))
            }
            Err(malformed) => return Err(ProofError::MalformedTree(malformed)),
        }
        let (collection, rkey) = path
            .split_once('/')
            .ok_or_else(|| ProofError::BadPath(path.to_owned()))?;
        Ok(VerifiedAbsence {
            did: commit.did.clone(),
            rev: commit.rev.clone(),
            data: commit.data.clone(),
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
        })
    }
}

impl Proof {
    /// The last `limit` records of `collection` in key order, the last
    /// first, or with `before` the last that sort before that record key.
    ///
    /// Nothing between them, or after them, can be left out unseen. A tree
    /// node where a record of the collection could be and that the proof
    /// did not bring is [`ProofError::NewestNotWitnessed`], and a record it
    /// names and did not bring is [`ProofError::RecordLeftOut`].
    pub fn newest(
        &self,
        collection: &str,
        limit: usize,
        before: Option<&str>,
    ) -> Result<VerifiedNewest, ProofError> {
        let commit = &self.commit;
        let found =
            mst::newest(&self.store, &commit.data, collection, limit, before).map_err(|error| {
                match error {
                    MstError::InvalidKey(path) => ProofError::BadPath(path),
                    MstError::MissingBlock(_) => {
                        ProofError::NewestNotWitnessed(collection.to_owned())
                    }
                    malformed => ProofError::MalformedTree(malformed),
                }
            })?;
        let records = found.records.into_iter().map(|(rkey, record_cid)| {
            let block = self.store.blocks().get(&record_cid);
            let block =
                block.ok_or_else(|| ProofError::RecordLeftOut(format!("{collection}/{rkey}")))?;
            let record =
                dagcbor::decode(block).map_err(|error| ProofError::BadRecord(error.to_string()))?;
            if !matches!(record, Value::Map(_)) {
                return Err(ProofError::BadRecord("it is not an object".to_owned()));
            }
            Ok(NewestRecord {
                rkey,
                record_cid,
                record,
            })
        });
        Ok(VerifiedNewest {
            did: commit.did.clone(),
            rev: commit.rev.clone(),
            data: commit.data.clone(),
            collection: collection.to_owned(),
            records: records.collect::<Result<_, ProofError>>()?,
            more: found.more,
        })
    }
}

/// Verify a proof of absence against a known public key: parse the CAR,
/// check the commit signature, and re-derive that the signed MST root
/// holds no record at `path`. DID-document resolution stays out of the
/// core, as for [`verify_proof`].
pub fn verify_absence(
    proof: &[u8],
    public_key: &AnyPublicKey,
    path: &str,
) -> Result<VerifiedAbsence, ProofError> {
    let proof = Proof::open(proof)?;
    if !proof.commit.verify(public_key) {
        return Err(ProofError::SignatureInvalid);
    }
    proof.absent(path)
}

/// Verify a record proof against a known public key: parse the CAR, check
/// the commit signature, re-derive the record's membership in the signed MST
/// root, and return the witnessed record. DID-document resolution stays out
/// of the core — the caller supplies the key it resolved and trusts.
pub fn verify_proof(
    proof: &[u8],
    public_key: &AnyPublicKey,
    path: Option<&str>,
) -> Result<VerifiedRecord, ProofError> {
    let proof = Proof::open(proof)?;
    if !proof.commit.verify(public_key) {
        return Err(ProofError::SignatureInvalid);
    }
    proof.record(path)
}
