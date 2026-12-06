//! Merkle Search Tree (MST): the one `fastatp.repo.mst` serves to Python.
//!
//! Fully deterministic in its key set: a key's layer is the number of leading
//! zero bits of sha256(key) counted in 2-bit chunks (fanout 4); entries live
//! at exactly their layer; subtree pointers descend exactly one layer
//! (structural nodes fill multi-layer gaps); node maps are canonical
//! DAG-CBOR. Mutations rebuild the tree from the sorted key set instead of
//! splicing — correct by construction, verified against the
//! interop root CIDs.
//!
//! Node data: `{"e": [entry...], "l": CID|null}`; entry: `{"k": suffix-bytes,
//! "p": shared-prefix-len, "t": right-subtree CID|null, "v": value CID}`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use thiserror::Error;

use crate::cid::Cid;
use crate::crypto::sha256;
use crate::dagcbor::{self, Value};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MstError {
    #[error("invalid MST key: '{0}'")]
    InvalidKey(String),
    #[error("missing MST block {0}")]
    MissingBlock(Cid),
    #[error("malformed MST node {0}")]
    MalformedNode(Cid),
    #[error("malformed MST entry in node {0}")]
    MalformedEntry(Cid),
    #[error("non-UTF-8 key bytes in MST node {0}")]
    NonUtf8Key(Cid),
    #[error("key '{0}' is not present in the tree")]
    KeyAbsent(String),
    #[error("{0}")]
    DagCbor(#[from] dagcbor::DagCborError),
    #[error("MST is deeper than any key can sit")]
    TooDeep,
    #[error("MST keys are out of order in node {0}")]
    KeysOutOfOrder(Cid),
    #[error("{action} op for '{key}' does not match the diff tree")]
    OpMismatch { action: &'static str, key: String },
    #[error("{action} op for '{key}' lacks prev (required for inversion)")]
    OpLacksPrev { action: &'static str, key: String },
    #[error("delete op for '{0}' but the key is in the diff tree")]
    DeletedKeyPresent(String),
    #[error("diff blocks are insufficient to invert the delete of '{0}'")]
    InsufficientForDelete(String),
    #[error(
        "diff blocks are insufficient to invert: an unopened subtree must merge with its neighbors"
    )]
    InsufficientToMerge,
    #[error("opaque subtree of unknown layer is not alone in the tree")]
    OpaqueSubtreeOfUnknownLayer,
}

/// How many nodes may sit under one another.
///
/// A key's layer is at most 128 (the 256 bits of its hash, two at a time),
/// so an honest tree is never deeper than this. The readers recurse, and a
/// crafted chain of empty nodes must end as an error, not a stack overflow.
pub const MAX_TREE_DEPTH: usize = 130;

/// The block-store seam: content-addressed bytes, nothing more.
pub trait BlockStore {
    fn get(&self, cid: &Cid) -> Option<Vec<u8>>;
    fn put(&mut self, cid: Cid, data: Vec<u8>);
    fn delete(&mut self, cid: &Cid);
    /// A snapshot of every stored CID (callers mutate while iterating).
    fn cids(&self) -> Vec<Cid>;
    /// Whether the block is here. A store that can say without copying the
    /// block out overrides this.
    fn has(&self, cid: &Cid) -> bool {
        self.get(cid).is_some()
    }
    /// The tree node at `cid`. A store that keeps its nodes decoded
    /// overrides this, and a tree is then decoded once however often it is
    /// read.
    fn node(&self, cid: &Cid) -> Result<Arc<Node>, MstError> {
        let data = self
            .get(cid)
            .ok_or_else(|| MstError::MissingBlock(cid.clone()))?;
        Ok(Arc::new(Node::decode(cid, &data)?))
    }
}

/// Dict-backed block store (the default; swap in your own persistence).
#[derive(Debug, Default, Clone)]
pub struct MemoryBlockStore {
    blocks: HashMap<Cid, Vec<u8>>,
}

impl MemoryBlockStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Every block held, by CID.
    pub fn blocks(&self) -> &HashMap<Cid, Vec<u8>> {
        &self.blocks
    }
}

impl From<HashMap<Cid, Vec<u8>>> for MemoryBlockStore {
    fn from(blocks: HashMap<Cid, Vec<u8>>) -> Self {
        MemoryBlockStore { blocks }
    }
}

impl FromIterator<(Cid, Vec<u8>)> for MemoryBlockStore {
    /// A CID that comes twice keeps its last block.
    fn from_iter<I: IntoIterator<Item = (Cid, Vec<u8>)>>(blocks: I) -> Self {
        MemoryBlockStore {
            blocks: blocks.into_iter().collect(),
        }
    }
}

impl BlockStore for MemoryBlockStore {
    fn get(&self, cid: &Cid) -> Option<Vec<u8>> {
        self.blocks.get(cid).cloned()
    }

    fn put(&mut self, cid: Cid, data: Vec<u8>) {
        self.blocks.insert(cid, data);
    }

    fn delete(&mut self, cid: &Cid) {
        self.blocks.remove(cid);
    }

    fn cids(&self) -> Vec<Cid> {
        self.blocks.keys().cloned().collect()
    }

    fn has(&self, cid: &Cid) -> bool {
        self.blocks.contains_key(cid)
    }
}

fn key_part_ok(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.' | b'~'))
}

pub fn validate_mst_key(key: &str) -> Result<(), MstError> {
    let parts: Vec<&str> = key.split('/').collect();
    if key.len() > 1024 || parts.len() != 2 || !key_part_ok(parts[0]) || !key_part_ok(parts[1]) {
        return Err(MstError::InvalidKey(key.to_owned()));
    }
    Ok(())
}

/// Layer for a key: leading zero bits of sha256(key), in 2-bit chunks.
pub fn key_height(key: &str) -> u32 {
    let digest = sha256(key.as_bytes());
    let mut zeros = 0u32;
    for byte in digest {
        if byte == 0 {
            zeros += 8;
            continue;
        }
        zeros += byte.leading_zeros(); // u8: counts within 8 bits
        break;
    }
    zeros / 2
}

/// Shared leading characters of two keys (character count, like Python).
pub fn common_prefix_len(left: &str, right: &str) -> usize {
    left.chars()
        .zip(right.chars())
        .take_while(|(a, b)| a == b)
        .count()
}

#[derive(Debug)]
struct NodeEntry {
    prefix_len: usize,
    key_suffix: Vec<u8>,
    value: Cid,
    tree: Option<Cid>,
}

/// One decoded, shape-checked node of a tree.
#[derive(Debug)]
pub struct Node {
    left: Option<Cid>,
    entries: Vec<NodeEntry>,
}

impl Node {
    /// Decode the block stored at `cid` as a node.
    pub fn decode(cid: &Cid, data: &[u8]) -> Result<Node, MstError> {
        check_node_shape(dagcbor::decode(data)?, cid)
    }

    /// The nodes this one points down to, in reading order.
    pub fn links(&self) -> impl Iterator<Item = &Cid> {
        self.left
            .iter()
            .chain(self.entries.iter().filter_map(|entry| entry.tree.as_ref()))
    }
}

fn link_or_null(cid: &Option<Cid>) -> Value {
    match cid {
        Some(c) => Value::Link(c.clone()),
        None => Value::Null,
    }
}

fn put_node(
    store: &mut dyn BlockStore,
    left: Option<Cid>,
    entries: Vec<NodeEntry>,
) -> Result<Cid, MstError> {
    let entry_values: Vec<Value> = entries
        .into_iter()
        .map(|entry| {
            Value::map(vec![
                ("p", Value::Integer(entry.prefix_len as i64)),
                ("k", Value::Bytes(entry.key_suffix)),
                ("v", Value::Link(entry.value)),
                ("t", link_or_null(&entry.tree)),
            ])
        })
        .collect();
    let node = Value::map(vec![
        ("e", Value::Array(entry_values)),
        ("l", link_or_null(&left)),
    ]);
    let data = dagcbor::encode(&node)?;
    let cid = Cid::from_dag_cbor(&data);
    store.put(cid.clone(), data);
    Ok(cid)
}

/// Store the canonical tree for a key→CID map; return the root CID.
pub fn build(store: &mut dyn BlockStore, entries: &BTreeMap<String, Cid>) -> Result<Cid, MstError> {
    for key in entries.keys() {
        validate_mst_key(key)?;
    }
    let items: Vec<(&str, &Cid)> = entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let heights: Vec<u32> = items.iter().map(|(k, _)| key_height(k)).collect();
    let top = heights.iter().copied().max().unwrap_or(0);
    build_node(store, &items, &heights, top)
}

fn build_node(
    store: &mut dyn BlockStore,
    items: &[(&str, &Cid)],
    heights: &[u32],
    layer: u32,
) -> Result<Cid, MstError> {
    if items.is_empty() {
        return put_node(store, None, Vec::new());
    }
    fn subtree(
        store: &mut dyn BlockStore,
        items: &[(&str, &Cid)],
        heights: &[u32],
        layer: u32,
        start: usize,
        end: usize,
    ) -> Result<Option<Cid>, MstError> {
        if start == end {
            return Ok(None);
        }
        Ok(Some(build_node(
            store,
            &items[start..end],
            &heights[start..end],
            layer - 1,
        )?))
    }

    let mut node_entries: Vec<NodeEntry> = Vec::new();
    let mut left: Option<Cid> = None;
    let mut prev_key = "";
    let mut group_start = 0usize;
    for (i, height) in heights.iter().enumerate() {
        if *height != layer {
            continue;
        }
        let child = subtree(store, items, heights, layer, group_start, i)?;
        if let Some(last) = node_entries.last_mut() {
            last.tree = child;
        } else {
            left = child;
        }
        let key = items[i].0;
        let shared = common_prefix_len(prev_key, key);
        node_entries.push(NodeEntry {
            prefix_len: shared,
            // byte indexing is safe: build() validated keys as ASCII, so the
            // char count from common_prefix_len IS a byte offset
            key_suffix: key.as_bytes()[shared..].to_vec(),
            value: items[i].1.clone(),
            tree: None,
        });
        prev_key = key;
        group_start = i + 1;
    }
    let trailing = subtree(store, items, heights, layer, group_start, items.len())?;
    if let Some(last) = node_entries.last_mut() {
        last.tree = trailing;
    } else {
        // structural node: no entries at this layer, everything below
        left = trailing;
    }
    put_node(store, left, node_entries)
}

// --- reading -----------------------------------------------------------------

fn check_node_shape(value: Value, cid: &Cid) -> Result<Node, MstError> {
    let (Some(entries_value), Some(left_value)) = (value.get("e"), value.get("l")) else {
        return Err(MstError::MalformedNode(cid.clone()));
    };
    let left = match left_value {
        Value::Null => None,
        Value::Link(c) => Some(c.clone()),
        _ => return Err(MstError::MalformedNode(cid.clone())),
    };
    let Value::Array(raw_entries) = entries_value else {
        return Err(MstError::MalformedNode(cid.clone()));
    };
    let mut entries = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        let (Some(p), Some(k), Some(v)) = (raw.get("p"), raw.get("k"), raw.get("v")) else {
            return Err(MstError::MalformedEntry(cid.clone()));
        };
        // a negative p would silently slice prev_key from the end; it fails
        // the usize conversion here instead
        let prefix_len = p
            .as_integer()
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| MstError::MalformedEntry(cid.clone()))?;
        let key_suffix = k
            .as_bytes()
            .ok_or_else(|| MstError::MalformedEntry(cid.clone()))?
            .to_vec();
        std::str::from_utf8(&key_suffix).map_err(|_| MstError::NonUtf8Key(cid.clone()))?;
        let value_cid = v
            .as_link()
            .ok_or_else(|| MstError::MalformedEntry(cid.clone()))?
            .clone();
        // `t` is nullable, not optional: an entry without one is malformed,
        // as a node without `l` is
        let tree = match raw.get("t") {
            Some(Value::Null) => None,
            Some(Value::Link(c)) => Some(c.clone()),
            _ => return Err(MstError::MalformedEntry(cid.clone())),
        };
        entries.push(NodeEntry {
            prefix_len,
            key_suffix,
            value: value_cid,
            tree,
        });
    }
    Ok(Node { left, entries })
}

fn get_node(store: &dyn BlockStore, cid: &Cid) -> Result<Arc<Node>, MstError> {
    store.node(cid)
}

fn entry_key(prev_key: &str, entry: &NodeEntry) -> String {
    let mut key: String = prev_key.chars().take(entry.prefix_len).collect();
    key.push_str(std::str::from_utf8(&entry.key_suffix).expect("shape-checked utf-8"));
    key
}

/// Read the full key→CID map reachable from a root.
pub fn load(store: &dyn BlockStore, root: &Cid) -> Result<BTreeMap<String, Cid>, MstError> {
    let mut out = BTreeMap::new();
    walk(store, root, 0, &mut out)?;
    Ok(out)
}

fn check_depth(depth: usize) -> Result<(), MstError> {
    if depth > MAX_TREE_DEPTH {
        return Err(MstError::TooDeep);
    }
    Ok(())
}

/// A walk reads keys in strictly ascending order, or the tree is not one.
///
/// This is also what bounds a walk: a node linked from two places would be
/// read twice, and a crafted tree that does so at every layer would take
/// 2^depth steps to read. Its keys come round again, and the walk ends here.
fn check_order(last: Option<&str>, key: &str, cid: &Cid) -> Result<(), MstError> {
    match last {
        Some(last) if key <= last => Err(MstError::KeysOutOfOrder(cid.clone())),
        _ => Ok(()),
    }
}

fn walk(
    store: &dyn BlockStore,
    cid: &Cid,
    depth: usize,
    out: &mut BTreeMap<String, Cid>,
) -> Result<(), MstError> {
    check_depth(depth)?;
    let node = get_node(store, cid)?;
    if let Some(left) = &node.left {
        walk(store, left, depth + 1, out)?;
    }
    let mut prev_key = String::new();
    for entry in &node.entries {
        let key = entry_key(&prev_key, entry);
        check_order(
            out.last_key_value().map(|(last, _)| last.as_str()),
            &key,
            cid,
        )?;
        out.insert(key.clone(), entry.value.clone());
        prev_key = key;
        if let Some(tree) = &entry.tree {
            walk(store, tree, depth + 1, out)?;
        }
    }
    Ok(())
}

/// The Python lookup-step semantics shared by [`get`] and [`prove_path`]:
/// either the key is AT this node (Some(value)), or the search descends to a
/// child (None, Some(child)) or bottoms out (None, None).
fn lookup_step(node: &Node, key: &str) -> (Option<Cid>, Option<Cid>) {
    let mut prev_key = String::new();
    let mut candidate = node.left.clone();
    for entry in &node.entries {
        let this_key = entry_key(&prev_key, entry);
        prev_key = this_key.clone();
        if this_key == key {
            return (Some(entry.value.clone()), None);
        }
        if key < this_key.as_str() {
            return (None, candidate); // descend left of this entry
        }
        candidate = entry.tree.clone();
    }
    // ran off the right edge: last entry's subtree (or `l` when empty)
    let candidate = match node.entries.last() {
        Some(last) => last.tree.clone(),
        None => node.left.clone(),
    };
    (None, candidate)
}

/// Point lookup without materializing the whole map.
pub fn get(store: &dyn BlockStore, root: &Cid, key: &str) -> Result<Option<Cid>, MstError> {
    let mut cursor = Some(root.clone());
    let mut depth = 0;
    while let Some(cid) = cursor {
        check_depth(depth)?;
        depth += 1;
        let node = get_node(store, &cid)?;
        let (found, next) = lookup_step(&node, key);
        if found.is_some() {
            return Ok(found);
        }
        cursor = next;
    }
    Ok(None)
}

/// All MST node CIDs reachable from a root (not record values).
pub fn node_cids(store: &dyn BlockStore, root: &Cid) -> Result<HashSet<Cid>, MstError> {
    let mut seen = HashSet::new();
    let mut stack = vec![root.clone()];
    while let Some(cid) = stack.pop() {
        if !seen.insert(cid.clone()) {
            continue;
        }
        let node = get_node(store, &cid)?;
        stack.extend(node.links().cloned());
    }
    Ok(seen)
}

/// Node CIDs along the lookup path for a present key (a record proof).
///
/// Together with the signed commit and the record block, these nodes let a
/// verifier re-derive the record's membership in the signed root.
pub fn prove_path(store: &dyn BlockStore, root: &Cid, key: &str) -> Result<Vec<Cid>, MstError> {
    let mut path = Vec::new();
    let mut cursor = Some(root.clone());
    while let Some(cid) = cursor {
        check_depth(path.len())?;
        path.push(cid.clone());
        let node = get_node(store, &cid)?;
        let (found, next) = lookup_step(&node, key);
        if found.is_some() {
            return Ok(path);
        }
        cursor = next;
    }
    Err(MstError::KeyAbsent(key.to_owned()))
}

/// Like [`load`], but skips subtrees whose blocks are absent.
///
/// Used to read the entries witnessed by a proof slice: only keys whose path
/// nodes are all present appear in the result.
pub fn load_partial(store: &dyn BlockStore, root: &Cid) -> Result<BTreeMap<String, Cid>, MstError> {
    let mut out = BTreeMap::new();
    walk_partial(store, root, 0, &mut out)?;
    Ok(out)
}

fn walk_partial(
    store: &dyn BlockStore,
    cid: &Cid,
    depth: usize,
    out: &mut BTreeMap<String, Cid>,
) -> Result<(), MstError> {
    check_depth(depth)?;
    let node = match get_node(store, cid) {
        Err(MstError::MissingBlock(_)) => return Ok(()),
        node => node?,
    };
    if let Some(left) = &node.left {
        walk_partial(store, left, depth + 1, out)?;
    }
    let mut prev_key = String::new();
    for entry in &node.entries {
        let key = entry_key(&prev_key, entry);
        check_order(
            out.last_key_value().map(|(last, _)| last.as_str()),
            &key,
            cid,
        )?;
        out.insert(key.clone(), entry.value.clone());
        prev_key = key;
        if let Some(tree) = &entry.tree {
            walk_partial(store, tree, depth + 1, out)?;
        }
    }
    Ok(())
}

// --- covering proofs (repository spec: "Repository Diffs") -------------------

/// One thing a node holds, in reading order.
enum Mixed {
    Tree(Cid),
    Leaf(String),
}

/// A node's entries in reading order, subtrees interleaved with leaves.
fn mixed_entries(store: &dyn BlockStore, cid: &Cid) -> Result<Vec<Mixed>, MstError> {
    let node = get_node(store, cid)?;
    let mut out = Vec::new();
    if let Some(left) = &node.left {
        out.push(Mixed::Tree(left.clone()));
    }
    let mut prev_key = String::new();
    for entry in &node.entries {
        let key = entry_key(&prev_key, entry);
        out.push(Mixed::Leaf(key.clone()));
        prev_key = key;
        if let Some(tree) = &entry.tree {
            out.push(Mixed::Tree(tree.clone()));
        }
    }
    Ok(out)
}

/// Index of the first leaf with key >= `key` (`entries.len()` if none).
fn ge_leaf_index(entries: &[Mixed], key: &str) -> usize {
    entries
        .iter()
        .position(|e| matches!(e, Mixed::Leaf(k) if k.as_str() >= key))
        .unwrap_or(entries.len())
}

/// Node CIDs needed to invert an operation on `key` (repository spec: the
/// diff must include "any additional MST nodes needed to support operation
/// inversion", i.e. nodes referencing paths directly adjacent to those
/// mutated). Computed on the tree the ops produced: the union of the key's
/// own lookup path and the paths to its left and right neighbor leaves. A
/// faithful port of the reference implementation's `MST.getCoveringProof`.
pub fn covering_proof(
    store: &dyn BlockStore,
    root: &Cid,
    key: &str,
) -> Result<HashSet<Cid>, MstError> {
    let mut blocks = proof_for_key(store, root, key, 0)?;
    blocks.extend(proof_left_sib(store, root, key, 0)?);
    blocks.extend(proof_right_sib(store, root, key, 0)?);
    Ok(blocks)
}

fn proof_for_key(
    store: &dyn BlockStore,
    cid: &Cid,
    key: &str,
    depth: usize,
) -> Result<HashSet<Cid>, MstError> {
    check_depth(depth)?;
    let entries = mixed_entries(store, cid)?;
    let i = ge_leaf_index(&entries, key);
    let mut blocks = match entries.get(i) {
        Some(Mixed::Leaf(k)) if k == key => HashSet::new(),
        _ => match i.checked_sub(1).map(|j| &entries[j]) {
            Some(Mixed::Tree(sub)) => proof_for_key(store, sub, key, depth + 1)?,
            // absent key at a leaf gap: the sibling proofs cover it
            _ => return Ok(HashSet::new()),
        },
    };
    blocks.insert(cid.clone());
    Ok(blocks)
}

fn proof_left_sib(
    store: &dyn BlockStore,
    cid: &Cid,
    key: &str,
    depth: usize,
) -> Result<HashSet<Cid>, MstError> {
    check_depth(depth)?;
    let entries = mixed_entries(store, cid)?;
    let i = ge_leaf_index(&entries, key);
    let mut blocks = match i.checked_sub(1).map(|j| &entries[j]) {
        Some(Mixed::Tree(sub)) => proof_left_sib(store, sub, key, depth + 1)?,
        _ => HashSet::new(),
    };
    blocks.insert(cid.clone());
    Ok(blocks)
}

fn proof_right_sib(
    store: &dyn BlockStore,
    cid: &Cid,
    key: &str,
    depth: usize,
) -> Result<HashSet<Cid>, MstError> {
    check_depth(depth)?;
    let entries = mixed_entries(store, cid)?;
    let i = ge_leaf_index(&entries, key);
    let found = entries
        .get(i)
        .or_else(|| i.checked_sub(1).map(|j| &entries[j]));
    let mut blocks = match found {
        None => HashSet::new(),
        Some(Mixed::Tree(sub)) => proof_right_sib(store, sub, key, depth + 1)?,
        Some(Mixed::Leaf(k)) => {
            // the neighbor on the far side of the leaf that was found
            let j = if k == key {
                i.checked_add(1)
            } else {
                i.checked_sub(1)
            };
            match j.and_then(|j| entries.get(j)) {
                Some(Mixed::Tree(sub)) => proof_right_sib(store, sub, key, depth + 1)?,
                _ => HashSet::new(),
            }
        }
    };
    blocks.insert(cid.clone());
    Ok(blocks)
}

// --- operation inversion (sync spec: "Reliable Repository Synchronization") --

/// One element of a partial tree's reading frontier.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrontierItem {
    /// A leaf whose node block is present.
    Leaf { key: String, value: Cid },
    /// A pointer into an absent block. `layer` is `None` when it cannot be
    /// worked out from the blocks at hand.
    Sub { cid: Cid, layer: Option<i64> },
}

/// A stored node's layer: the height of any entry key, or one above the
/// first entry-bearing descendant for structural nodes. `None` when the
/// chain descends into an absent block (undeterminable).
pub fn node_layer(store: &dyn BlockStore, cid: &Cid) -> Result<Option<i64>, MstError> {
    let mut cursor = cid.clone();
    let mut above = 0i64;
    loop {
        check_depth(above as usize)?;
        let node = get_node(store, &cursor)?;
        if let Some(entry) = node.entries.first() {
            return Ok(Some(i64::from(key_height(&entry_key("", entry))) + above));
        }
        let Some(left) = &node.left else {
            return Ok(Some(above)); // empty tree
        };
        if !store.has(left) {
            return Ok(None);
        }
        cursor = left.clone();
        above += 1;
    }
}

/// The partial tree's reading frontier, in key order: every leaf whose node
/// block is present, and every pointer into an absent block. The root block
/// must be present.
pub fn flatten_frontier(store: &dyn BlockStore, root: &Cid) -> Result<Vec<FrontierItem>, MstError> {
    let mut out = Vec::new();
    let layer = node_layer(store, root)?;
    walk_frontier(store, root, layer, 0, &mut None, &mut out)?;
    Ok(out)
}

fn walk_frontier(
    store: &dyn BlockStore,
    cid: &Cid,
    layer: Option<i64>,
    depth: usize,
    last: &mut Option<String>,
    out: &mut Vec<FrontierItem>,
) -> Result<(), MstError> {
    check_depth(depth)?;
    let below = layer.map(|l| l - 1);
    let node = get_node(store, cid)?;
    let child = |sub: &Cid,
                 last: &mut Option<String>,
                 out: &mut Vec<FrontierItem>|
     -> Result<(), MstError> {
        if !store.has(sub) {
            out.push(FrontierItem::Sub {
                cid: sub.clone(),
                layer: below,
            });
            Ok(())
        } else {
            walk_frontier(store, sub, below, depth + 1, last, out)
        }
    };
    if let Some(left) = &node.left {
        child(left, last, out)?;
    }
    let mut prev_key = String::new();
    for entry in &node.entries {
        let key = entry_key(&prev_key, entry);
        check_order(last.as_deref(), &key, cid)?;
        *last = Some(key.clone());
        out.push(FrontierItem::Leaf {
            key: key.clone(),
            value: entry.value.clone(),
        });
        prev_key = key;
        if let Some(tree) = &entry.tree {
            child(tree, last, out)?;
        }
    }
    Ok(())
}

/// Recompute the canonical root over a frontier without entering opaque
/// subtrees. The inverse of [`flatten_frontier`], and, after a frontier has
/// been edited, the root the edited tree MUST hash to. Errors when an opaque
/// subtree makes the shape ambiguous (the frontier's blocks were
/// insufficient for the edit).
pub fn build_frontier(
    store: &mut dyn BlockStore,
    elements: &[FrontierItem],
) -> Result<Cid, MstError> {
    if elements.is_empty() {
        return put_node(store, None, Vec::new());
    }
    if let [FrontierItem::Sub { cid, .. }] = elements {
        return Ok(cid.clone());
    }
    let mut heights = Vec::with_capacity(elements.len());
    for element in elements {
        heights.push(match element {
            FrontierItem::Leaf { key, .. } => i64::from(key_height(key)),
            FrontierItem::Sub { layer: None, .. } => {
                return Err(MstError::OpaqueSubtreeOfUnknownLayer)
            }
            FrontierItem::Sub {
                layer: Some(layer), ..
            } => *layer,
        });
    }
    let top = heights.iter().copied().max().unwrap_or(0);
    let cid = build_frontier_seg(store, elements, &heights, top)?;
    Ok(cid.expect("elements is non-empty"))
}

fn build_frontier_seg(
    store: &mut dyn BlockStore,
    elements: &[FrontierItem],
    heights: &[i64],
    layer: i64,
) -> Result<Option<Cid>, MstError> {
    if elements.is_empty() {
        return Ok(None);
    }
    if let ([FrontierItem::Sub { cid, .. }], [height]) = (elements, heights) {
        if *height == layer {
            return Ok(Some(cid.clone())); // an untouched subtree, reused whole
        }
    }
    for (element, height) in elements.iter().zip(heights) {
        if matches!(element, FrontierItem::Sub { .. }) && *height >= layer {
            return Err(MstError::InsufficientToMerge);
        }
    }
    let mut node_entries: Vec<NodeEntry> = Vec::new();
    let mut left: Option<Cid> = None;
    let mut prev_key = "";
    let mut group_start = 0usize;
    for (i, element) in elements.iter().enumerate() {
        let FrontierItem::Leaf { key, value } = element else {
            continue;
        };
        if heights[i] != layer {
            continue;
        }
        let child = build_frontier_seg(
            store,
            &elements[group_start..i],
            &heights[group_start..i],
            layer - 1,
        )?;
        if let Some(last) = node_entries.last_mut() {
            last.tree = child;
        } else {
            left = child;
        }
        let shared = common_prefix_len(prev_key, key);
        // the suffix starts at a character boundary: `shared` counts
        // characters, and frontier keys need not be ASCII
        let suffix: String = key.chars().skip(shared).collect();
        node_entries.push(NodeEntry {
            prefix_len: shared,
            key_suffix: suffix.into_bytes(),
            value: value.clone(),
            tree: None,
        });
        prev_key = key;
        group_start = i + 1;
    }
    let trailing = build_frontier_seg(
        store,
        &elements[group_start..],
        &heights[group_start..],
        layer - 1,
    )?;
    if let Some(last) = node_entries.last_mut() {
        last.tree = trailing;
    } else {
        left = trailing; // structural node filling a multi-layer gap
    }
    put_node(store, left, node_entries).map(Some)
}

/// What a commit did to one key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// `cid` is the record the op created.
    Create { key: String, cid: Option<Cid> },
    /// `cid` is the new record, `prev` the one it replaced.
    Update {
        key: String,
        cid: Option<Cid>,
        prev: Option<Cid>,
    },
    /// `prev` is the record the op removed.
    Delete { key: String, prev: Option<Cid> },
}

/// Recompute the PREVIOUS root by applying `changes` in reverse to the
/// partial tree at `root` (the sync spec's "operation inversion").
///
/// Order-independent: each key may appear at most once per commit. Errors
/// when the blocks at hand cannot support the inversion, which is exactly a
/// relay's reason to reject the diff.
pub fn invert_changes(
    store: &dyn BlockStore,
    root: &Cid,
    changes: &[Change],
) -> Result<Cid, MstError> {
    let mut elements = flatten_frontier(store, root)?;
    fn leaf_index(elements: &[FrontierItem], wanted: &str) -> Option<usize> {
        elements
            .iter()
            .position(|e| matches!(e, FrontierItem::Leaf { key, .. } if key == wanted))
    }
    fn leaf_value(elements: &[FrontierItem], index: usize) -> Option<&Cid> {
        match &elements[index] {
            FrontierItem::Leaf { value, .. } => Some(value),
            FrontierItem::Sub { .. } => None,
        }
    }
    for change in changes {
        match change {
            Change::Create { key, cid } => {
                let mismatch = || MstError::OpMismatch {
                    action: "create",
                    key: key.clone(),
                };
                let index = leaf_index(&elements, key).ok_or_else(mismatch)?;
                if leaf_value(&elements, index) != cid.as_ref() {
                    return Err(mismatch());
                }
                elements.remove(index);
            }
            Change::Update { key, cid, prev } => {
                let mismatch = || MstError::OpMismatch {
                    action: "update",
                    key: key.clone(),
                };
                let index = leaf_index(&elements, key).ok_or_else(mismatch)?;
                if leaf_value(&elements, index) != cid.as_ref() {
                    return Err(mismatch());
                }
                let prev = prev.clone().ok_or_else(|| MstError::OpLacksPrev {
                    action: "update",
                    key: key.clone(),
                })?;
                elements[index] = FrontierItem::Leaf {
                    key: key.clone(),
                    value: prev,
                };
            }
            Change::Delete { key, prev } => {
                if leaf_index(&elements, key).is_some() {
                    return Err(MstError::DeletedKeyPresent(key.clone()));
                }
                let prev = prev.clone().ok_or_else(|| MstError::OpLacksPrev {
                    action: "delete",
                    key: key.clone(),
                })?;
                // re-insert at the key's sorted position; an opaque subtree
                // in that gap means the position is ambiguous
                let position = elements
                    .iter()
                    .position(|e| matches!(e, FrontierItem::Leaf { key: k, .. } if k > key))
                    .unwrap_or(elements.len());
                if position > 0 && matches!(elements[position - 1], FrontierItem::Sub { .. }) {
                    return Err(MstError::InsufficientForDelete(key.clone()));
                }
                elements.insert(
                    position,
                    FrontierItem::Leaf {
                        key: key.clone(),
                        value: prev,
                    },
                );
            }
        }
    }
    build_frontier(&mut MemoryBlockStore::new(), &elements)
}
