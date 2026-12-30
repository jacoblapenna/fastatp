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
//! A tree somebody else signed is held to the same shape as it is read. A
//! lookup follows one path and a full read walks every node, and the two
//! agree only on the tree the keys define: a key put on the wrong layer is
//! one a walk finds and a lookup misses. Every check is on a node and the
//! link that led to it, so it holds on a slice of a tree (a proof, a
//! firehose diff) as well as on a whole one.
//!
//! Node data: `{"e": [entry...], "l": CID|null}`; entry: `{"k": suffix-bytes,
//! "p": shared-prefix-len, "t": right-subtree CID|null, "v": value CID}`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use thiserror::Error;

use crate::cid::Cid;
use crate::crypto::sha256;
use crate::dagcbor::{self, Value};
use crate::syntax;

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
    /// A proof of absence was asked for a key the tree holds.
    #[error("key '{0}' is present in the tree")]
    KeyPresent(String),
    #[error("{0}")]
    DagCbor(#[from] dagcbor::DagCborError),
    #[error("MST keys are out of order in node {0}")]
    KeysOutOfOrder(Cid),
    #[error("invalid key '{key}' in MST node {cid}")]
    InvalidKeyInNode { cid: Cid, key: String },
    #[error("an entry in MST node {0} shares more bytes with the key before it than that key has")]
    PrefixTooLong(Cid),
    #[error(
        "MST node {cid} holds key '{key}' of layer {key_layer} beside keys of layer {node_layer}"
    )]
    MixedLayers {
        cid: Cid,
        key: String,
        key_layer: u32,
        node_layer: u32,
    },
    #[error(
        "MST node {cid} holds keys of layer {found} where its parent's link puts layer {expected}"
    )]
    WrongLayer { cid: Cid, expected: u32, found: u32 },
    #[error("MST node {node} links a node by {link}, which is not a DAG-CBOR SHA-256 CID")]
    BadNodeLink { node: Cid, link: Cid },
    #[error("MST node {0} links a subtree below layer 0")]
    SubtreeBelowLayerZero(Cid),
    #[error("MST node {0} is empty and is not the root")]
    EmptyNode(Cid),
    #[error("MST root {0} holds no keys over a subtree")]
    RootWithoutKeys(Cid),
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

/// The rule for a key a tree may hold: two parts around one `/`, each of
/// letters, digits and `_-:.~`, 1024 bytes at most.
///
/// This is the rule the reference implementation reads with
/// (`isValidMstKey`), and it is looser than the one for a path a repo may
/// write ([`validate_record_path`]): a tree that holds `a/..` is one the
/// network's other readers accept, so it is read here too.
pub fn validate_mst_key(key: &str) -> Result<(), MstError> {
    let parts: Vec<&str> = key.split('/').collect();
    if key.len() > 1024 || parts.len() != 2 || !key_part_ok(parts[0]) || !key_part_ok(parts[1]) {
        return Err(MstError::InvalidKey(key.to_owned()));
    }
    Ok(())
}

/// The rule for a path a repo writes a record at: a collection NSID, a `/`,
/// and a record key (repository spec, "Repository Paths").
///
/// Stricter than [`validate_mst_key`]: the record key is 512 characters at
/// most and is never `.` or `..`, and the collection is an NSID. A write is
/// held to the spec; a read is held to what the reference accepts.
pub fn validate_record_path(key: &str) -> Result<(), MstError> {
    validate_mst_key(key)?;
    let ok = key.split_once('/').is_some_and(|(collection, rkey)| {
        syntax::nsid(collection).is_ok() && syntax::record_key(rkey).is_ok()
    });
    if !ok {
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

/// One key a decoded node holds, with its record and the subtree to its
/// right.
#[derive(Debug)]
struct Leaf {
    key: String,
    value: Cid,
    tree: Option<Cid>,
}

/// One decoded node of a tree. Decoding checks what needs no hashing: its
/// keys are whole, valid and in order.
#[derive(Debug)]
pub struct Node {
    left: Option<Cid>,
    entries: Vec<Leaf>,
    /// The layer its keys sit at, worked out the first time a read asks.
    layer: OnceLock<Result<Option<u32>, OffLayer>>,
}

/// The first key of a node that is not on the layer of the keys before it.
#[derive(Debug, Clone, Copy)]
struct OffLayer {
    entry: usize,
    key_layer: u32,
    node_layer: u32,
}

impl Node {
    /// Decode the block stored at `cid` as a node.
    pub fn decode(cid: &Cid, data: &[u8]) -> Result<Node, MstError> {
        check_node_shape(dagcbor::decode(data)?, cid)
    }

    /// The layer this node's keys sit at, `None` for a node with no keys.
    /// A node is one layer of the tree, so every key it holds must hash to
    /// the same height, and a node of layer-0 keys links nothing: nothing
    /// sits below layer 0.
    ///
    /// This is the one place a read hashes: each key once, the first time
    /// the node is read. A store that keeps its nodes decoded pays it once
    /// per node, and listing a tree's nodes ([`node_cids`]) never pays it.
    fn layer(&self, cid: &Cid) -> Result<Option<u32>, MstError> {
        let found = self.layer.get_or_init(|| {
            let mut layer = None;
            for (entry, leaf) in self.entries.iter().enumerate() {
                let key_layer = key_height(&leaf.key);
                match layer {
                    None => layer = Some(key_layer),
                    Some(node_layer) if node_layer != key_layer => {
                        return Err(OffLayer {
                            entry,
                            key_layer,
                            node_layer,
                        })
                    }
                    Some(_) => {}
                }
            }
            Ok(layer)
        });
        match *found {
            Err(off) => Err(MstError::MixedLayers {
                cid: cid.clone(),
                key: self.entries[off.entry].key.clone(),
                key_layer: off.key_layer,
                node_layer: off.node_layer,
            }),
            Ok(Some(0)) if self.links().next().is_some() => {
                Err(MstError::SubtreeBelowLayerZero(cid.clone()))
            }
            Ok(layer) => Ok(layer),
        }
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
    // a link to another node is written one way, and by the repository
    // spec is invalid any other way; a link to a record (`v`) is the
    // record author's, and the spec leaves reading it lenient
    let node_link = |link: &Cid| {
        if link.is_dag_cbor_sha256() {
            Ok(Some(link.clone()))
        } else {
            Err(MstError::BadNodeLink {
                node: cid.clone(),
                link: link.clone(),
            })
        }
    };
    let left = match left_value {
        Value::Null => None,
        Value::Link(c) => node_link(c)?,
        _ => return Err(MstError::MalformedNode(cid.clone())),
    };
    let Value::Array(raw_entries) = entries_value else {
        return Err(MstError::MalformedNode(cid.clone()));
    };
    let mut entries: Vec<Leaf> = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        let (Some(p), Some(k), Some(v)) = (raw.get("p"), raw.get("k"), raw.get("v")) else {
            return Err(MstError::MalformedEntry(cid.clone()));
        };
        // a negative p fails the usize conversion here
        let prefix_len = p
            .as_integer()
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| MstError::MalformedEntry(cid.clone()))?;
        let key_suffix = k
            .as_bytes()
            .ok_or_else(|| MstError::MalformedEntry(cid.clone()))?;
        let suffix =
            std::str::from_utf8(key_suffix).map_err(|_| MstError::NonUtf8Key(cid.clone()))?;
        let value_cid = v
            .as_link()
            .ok_or_else(|| MstError::MalformedEntry(cid.clone()))?
            .clone();
        // `t` is nullable, not optional: an entry without one is malformed,
        // as a node without `l` is
        let tree = match raw.get("t") {
            Some(Value::Null) => None,
            Some(Value::Link(c)) => node_link(c)?,
            _ => return Err(MstError::MalformedEntry(cid.clone())),
        };

        // `p` counts bytes of the key before this one, and can not count
        // more than that key has. The first entry has no key before it, so
        // the same rule makes its `p` zero. Cutting the prefix short instead
        // would read a key the signer never wrote.
        let prev_key = entries.last().map_or("", |last| last.key.as_str());
        // the key before is ASCII (checked below), so any byte offset in
        // it is a character boundary
        let prefix = prev_key
            .get(..prefix_len)
            .ok_or_else(|| MstError::PrefixTooLong(cid.clone()))?;
        let key = format!("{prefix}{suffix}");
        if validate_mst_key(&key).is_err() {
            return Err(MstError::InvalidKeyInNode {
                cid: cid.clone(),
                key,
            });
        }
        if !prev_key.is_empty() && key.as_str() <= prev_key {
            return Err(MstError::KeysOutOfOrder(cid.clone()));
        }
        entries.push(Leaf {
            key,
            value: value_cid,
            tree,
        });
    }
    Ok(Node {
        left,
        entries,
        layer: OnceLock::new(),
    })
}

/// Where a node sits, as the link that led to it says.
#[derive(Clone, Copy)]
struct Place<'a> {
    /// The layer of the node the link is in. `None` for the root, which a
    /// commit's `data` names.
    parent: Option<u32>,
    /// The key just before the link, and the key just after it, as far up
    /// the tree as it takes to find one.
    lower: Option<&'a str>,
    upper: Option<&'a str>,
}

const ROOT: Place<'static> = Place {
    parent: None,
    lower: None,
    upper: None,
};

impl Node {
    /// Where the subtree under one of this node's links sits. Link 0 is the
    /// left link, and link `i` is the one right of entry `i - 1`. `layer`
    /// and `within` are this node's own layer and place.
    fn link_place<'a>(&'a self, layer: u32, link: usize, within: Place<'a>) -> Place<'a> {
        let key = |index: usize| self.entries.get(index).map(|entry| entry.key.as_str());
        Place {
            parent: Some(layer),
            lower: link.checked_sub(1).and_then(key).or(within.lower),
            upper: key(link).or(within.upper),
        }
    }
}

/// Read the node at `cid` and check it against the link that led to it.
/// Answers with the node and the layer it sits at.
///
/// A subtree sits exactly one layer under its parent: where no key falls on
/// a layer, a node with no keys and one link stands in for it (repository
/// spec, "MST Structure": "sub-tree links do not skip a level of depth").
/// The root is the layer of its own keys, and only the root of an empty
/// repo may hold nothing. And every key of a subtree falls between the two
/// keys its link sits between.
///
/// Every reader comes through here, so a lookup and a full read hold each
/// node they touch to the same rules.
///
/// This is also what bounds a read. A key's layer is at most 128, each step
/// down is one layer less, and nothing links below layer 0, so no crafted
/// chain of nodes is deeper than that. A node linked from two places is out
/// of range at the second, so no crafted tree is read twice over.
fn read_node(
    store: &dyn BlockStore,
    cid: &Cid,
    place: Place<'_>,
) -> Result<(Arc<Node>, u32), MstError> {
    let node = store.node(cid)?;
    let own = node.layer(cid)?;
    let layer = match place.parent {
        None => match own {
            Some(layer) => layer,
            None if node.left.is_none() => 0, // the empty tree
            None => return Err(MstError::RootWithoutKeys(cid.clone())),
        },
        Some(parent) => {
            let expected = parent
                .checked_sub(1)
                .ok_or_else(|| MstError::SubtreeBelowLayerZero(cid.clone()))?;
            match own {
                Some(found) if found != expected => {
                    return Err(MstError::WrongLayer {
                        cid: cid.clone(),
                        expected,
                        found,
                    })
                }
                Some(_) => {}
                None if node.left.is_none() => return Err(MstError::EmptyNode(cid.clone())),
                // a node with no keys stands in for a layer none fall on,
                // and there is no such layer under layer 0
                None if expected == 0 => return Err(MstError::SubtreeBelowLayerZero(cid.clone())),
                None => {}
            }
            expected
        }
    };
    if let (Some(first), Some(last)) = (node.entries.first(), node.entries.last()) {
        let inside = place.lower.is_none_or(|lower| lower < first.key.as_str())
            && place.upper.is_none_or(|upper| last.key.as_str() < upper);
        if !inside {
            return Err(MstError::KeysOutOfOrder(cid.clone()));
        }
    }
    Ok((node, layer))
}

fn get_node(store: &dyn BlockStore, cid: &Cid) -> Result<Arc<Node>, MstError> {
    store.node(cid)
}

/// Read the full key→CID map reachable from a root.
pub fn load(store: &dyn BlockStore, root: &Cid) -> Result<BTreeMap<String, Cid>, MstError> {
    let mut out = BTreeMap::new();
    walk(store, root, ROOT, false, &mut out)?;
    Ok(out)
}

/// Read every key under `cid` into `out`. With `partial`, a subtree whose
/// block is absent is passed over; without, it is an error.
fn walk(
    store: &dyn BlockStore,
    cid: &Cid,
    place: Place<'_>,
    partial: bool,
    out: &mut BTreeMap<String, Cid>,
) -> Result<(), MstError> {
    let (node, layer) = match read_node(store, cid, place) {
        Err(MstError::MissingBlock(_)) if partial => return Ok(()),
        read => read?,
    };
    if let Some(left) = &node.left {
        walk(store, left, node.link_place(layer, 0, place), partial, out)?;
    }
    for (index, entry) in node.entries.iter().enumerate() {
        out.insert(entry.key.clone(), entry.value.clone());
        if let Some(tree) = &entry.tree {
            let below = node.link_place(layer, index + 1, place);
            walk(store, tree, below, partial, out)?;
        }
    }
    Ok(())
}

/// Follow the lookup path for `key` down from `cid`, calling `visit` with
/// each node's CID on the way.
///
/// Every node on the path is checked against the link that led to it, as a
/// full read checks it. So the path a lookup takes is the path the keys
/// define, and a key a full read would find is found here too.
fn descend(
    store: &dyn BlockStore,
    cid: &Cid,
    place: Place<'_>,
    key: &str,
    visit: &mut dyn FnMut(&Cid),
) -> Result<Option<Cid>, MstError> {
    visit(cid);
    let (node, layer) = read_node(store, cid, place)?;
    // a node's keys are in order (checked as it was decoded)
    let split = node
        .entries
        .partition_point(|entry| entry.key.as_str() < key);
    if let Some(entry) = node.entries.get(split).filter(|entry| entry.key == key) {
        return Ok(Some(entry.value.clone()));
    }
    // the key is not at this node: it is under the link between the last
    // key before it and the first key after it, or nowhere
    let link = match split.checked_sub(1) {
        Some(before) => node.entries[before].tree.as_ref(),
        None => node.left.as_ref(),
    };
    match link {
        Some(child) => {
            let below = node.link_place(layer, split, place);
            descend(store, child, below, key, visit)
        }
        None => Ok(None),
    }
}

/// Point lookup without materializing the whole map.
pub fn get(store: &dyn BlockStore, root: &Cid, key: &str) -> Result<Option<Cid>, MstError> {
    descend(store, root, ROOT, key, &mut |_| {})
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
    match descend(store, root, ROOT, key, &mut |cid| path.push(cid.clone()))? {
        Some(_) => Ok(path),
        None => Err(MstError::KeyAbsent(key.to_owned())),
    }
}

/// Node CIDs along the lookup path for an absent key (a proof of absence).
///
/// The path ends at the node where the key would sit, which holds neither
/// the key nor a link under which it could be. Together with the signed
/// commit, these nodes let a verifier re-derive that a lookup of the key
/// in the signed root finds nothing: every node on the way is checked
/// against the link that led to it, so there is no other place in the
/// tree the key could be found.
pub fn prove_absent(store: &dyn BlockStore, root: &Cid, key: &str) -> Result<Vec<Cid>, MstError> {
    validate_mst_key(key)?;
    let mut path = Vec::new();
    match descend(store, root, ROOT, key, &mut |cid| path.push(cid.clone()))? {
        None => Ok(path),
        Some(_) => Err(MstError::KeyPresent(key.to_owned())),
    }
}

/// The newest records of one collection, as [`newest`] reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewestKeys {
    /// The record key and record CID of each, the last key first.
    pub records: Vec<(String, Cid)>,
    /// Whether the collection holds a record before the last of these.
    pub more: bool,
    /// Every node that was read to say so.
    pub nodes: Vec<Cid>,
}

/// Refuse a collection, or a record key beside it, that no tree could hold.
pub fn validate_newest(collection: &str, before: Option<&str>) -> Result<(), MstError> {
    let path = format!("{collection}/{}", before.unwrap_or("a"));
    match (validate_mst_key(&path), before) {
        (Err(_), None) => Err(MstError::InvalidKey(collection.to_owned())),
        (checked, _) => checked,
    }
}

/// The last `limit` records of `collection` in key order, the last first,
/// or with `before` the last that sort before that record key. And whether
/// there are more before those.
///
/// Only the nodes under which such a key could be are read, and each is
/// checked against the link that led to it. One that is not there is an
/// error, so the answer never leaves out a record without saying so. The
/// same walk makes the proof and checks it: over the signed commit, `nodes`
/// and the records are a proof that whoever holds them can walk again.
pub fn newest(
    store: &dyn BlockStore,
    root: &Cid,
    collection: &str,
    limit: usize,
    before: Option<&str>,
) -> Result<NewestKeys, MstError> {
    // any key of the collection is after `start` and before `end`: `0` is
    // the character that follows `/`
    let start = format!("{collection}/");
    validate_newest(collection, before)?;
    let end = match before {
        Some(before) => format!("{start}{before}"),
        None => format!("{collection}0"),
    };
    let mut out = NewestKeys::default();
    walk_newest(store, root, ROOT, (&start, &end), limit, &mut out)?;
    Ok(out)
}

/// Read what is under `cid` between the two keys, from the right. Answers
/// whether it is done: `limit` records were found and one more was seen.
fn walk_newest(
    store: &dyn BlockStore,
    cid: &Cid,
    place: Place<'_>,
    (start, end): (&str, &str),
    limit: usize,
    out: &mut NewestKeys,
) -> Result<bool, MstError> {
    let (node, layer) = read_node(store, cid, place)?;
    out.nodes.push(cid.clone());
    for link in (0..=node.entries.len()).rev() {
        let entry = link.checked_sub(1).map(|index| &node.entries[index]);
        let tree = match entry {
            Some(entry) => entry.tree.as_ref(),
            None => node.left.as_ref(),
        };
        if let Some(tree) = tree {
            let below = node.link_place(layer, link, place);
            let reaches = below.lower.is_none_or(|lower| lower < end)
                && below.upper.is_none_or(|upper| upper > start);
            if reaches && walk_newest(store, tree, below, (start, end), limit, out)? {
                return Ok(true);
            }
        }
        let Some(entry) = entry else { continue };
        if entry.key.as_str() < end {
            let Some(rkey) = entry.key.strip_prefix(start) else {
                // this key is before the collection, and so is all to its left
                return Ok(false);
            };
            if out.records.len() == limit {
                out.more = true;
                return Ok(true);
            }
            out.records.push((rkey.to_owned(), entry.value.clone()));
        }
    }
    Ok(false)
}

/// Like [`load`], but skips subtrees whose blocks are absent.
///
/// Used to read the entries witnessed by a proof slice: only keys whose path
/// nodes are all present appear in the result.
pub fn load_partial(store: &dyn BlockStore, root: &Cid) -> Result<BTreeMap<String, Cid>, MstError> {
    let mut out = BTreeMap::new();
    walk(store, root, ROOT, true, &mut out)?;
    Ok(out)
}

// --- covering proofs (repository spec: "Repository Diffs") -------------------

/// One thing a node holds, in reading order.
enum Mixed {
    Tree(Cid),
    Leaf(String),
}

/// A node's entries in reading order, subtrees interleaved with leaves, and
/// the layer the node sits at.
fn mixed_entries(
    store: &dyn BlockStore,
    cid: &Cid,
    place: Place<'_>,
) -> Result<(Vec<Mixed>, u32), MstError> {
    let (node, layer) = read_node(store, cid, place)?;
    let mut out = Vec::new();
    if let Some(left) = &node.left {
        out.push(Mixed::Tree(left.clone()));
    }
    for entry in &node.entries {
        out.push(Mixed::Leaf(entry.key.clone()));
        if let Some(tree) = &entry.tree {
            out.push(Mixed::Tree(tree.clone()));
        }
    }
    Ok((out, layer))
}

/// The subtree at `index` of a node's mixed entries, and where it sits.
/// `None` when what is there is a leaf, or nothing.
fn subtree_at<'a>(
    entries: &'a [Mixed],
    index: Option<usize>,
    layer: u32,
    within: Place<'a>,
) -> Option<(&'a Cid, Place<'a>)> {
    let index = index?;
    let Mixed::Tree(cid) = entries.get(index)? else {
        return None;
    };
    // two subtrees never sit side by side, so a neighbor is a leaf or absent
    let leaf = |at: Option<usize>| match entries.get(at?)? {
        Mixed::Leaf(key) => Some(key.as_str()),
        Mixed::Tree(_) => None,
    };
    let place = Place {
        parent: Some(layer),
        lower: leaf(index.checked_sub(1)).or(within.lower),
        upper: leaf(index.checked_add(1)).or(within.upper),
    };
    Some((cid, place))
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
    let mut blocks = proof_for_key(store, root, key, ROOT)?;
    blocks.extend(proof_left_sib(store, root, key, ROOT)?);
    blocks.extend(proof_right_sib(store, root, key, ROOT)?);
    Ok(blocks)
}

fn proof_for_key(
    store: &dyn BlockStore,
    cid: &Cid,
    key: &str,
    place: Place<'_>,
) -> Result<HashSet<Cid>, MstError> {
    let (entries, layer) = mixed_entries(store, cid, place)?;
    let i = ge_leaf_index(&entries, key);
    let mut blocks = match entries.get(i) {
        Some(Mixed::Leaf(k)) if k == key => HashSet::new(),
        _ => match subtree_at(&entries, i.checked_sub(1), layer, place) {
            Some((sub, below)) => proof_for_key(store, sub, key, below)?,
            // absent key at a leaf gap: the sibling proofs cover it
            None => return Ok(HashSet::new()),
        },
    };
    blocks.insert(cid.clone());
    Ok(blocks)
}

fn proof_left_sib(
    store: &dyn BlockStore,
    cid: &Cid,
    key: &str,
    place: Place<'_>,
) -> Result<HashSet<Cid>, MstError> {
    let (entries, layer) = mixed_entries(store, cid, place)?;
    let i = ge_leaf_index(&entries, key);
    let mut blocks = match subtree_at(&entries, i.checked_sub(1), layer, place) {
        Some((sub, below)) => proof_left_sib(store, sub, key, below)?,
        None => HashSet::new(),
    };
    blocks.insert(cid.clone());
    Ok(blocks)
}

fn proof_right_sib(
    store: &dyn BlockStore,
    cid: &Cid,
    key: &str,
    place: Place<'_>,
) -> Result<HashSet<Cid>, MstError> {
    let (entries, layer) = mixed_entries(store, cid, place)?;
    let i = ge_leaf_index(&entries, key);
    // what was found: the leaf at or after the key, or the last thing in
    // the node when every leaf sorts before it
    let found = if i < entries.len() {
        Some(i)
    } else {
        i.checked_sub(1)
    };
    let next = match found.map(|at| &entries[at]) {
        None => None,
        Some(Mixed::Tree(_)) => found,
        // the neighbor on the far side of the leaf that was found
        Some(Mixed::Leaf(k)) if k == key => i.checked_add(1),
        Some(Mixed::Leaf(_)) => i.checked_sub(1),
    };
    let mut blocks = match subtree_at(&entries, next, layer, place) {
        Some((sub, below)) => proof_right_sib(store, sub, key, below)?,
        None => HashSet::new(),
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

/// The partial tree's reading frontier, in key order: every leaf whose node
/// block is present, and every pointer into an absent block. The root block
/// must be present.
pub fn flatten_frontier(store: &dyn BlockStore, root: &Cid) -> Result<Vec<FrontierItem>, MstError> {
    let mut out = Vec::new();
    walk_frontier(store, root, ROOT, &mut out)?;
    Ok(out)
}

fn walk_frontier(
    store: &dyn BlockStore,
    cid: &Cid,
    place: Place<'_>,
    out: &mut Vec<FrontierItem>,
) -> Result<(), MstError> {
    let (node, layer) = read_node(store, cid, place)?;
    let child = |sub: &Cid, link: usize, out: &mut Vec<FrontierItem>| -> Result<(), MstError> {
        if !store.has(sub) {
            // an absent subtree sits one layer down, as a present one must
            out.push(FrontierItem::Sub {
                cid: sub.clone(),
                layer: Some(i64::from(layer) - 1),
            });
            Ok(())
        } else {
            walk_frontier(store, sub, node.link_place(layer, link, place), out)
        }
    };
    if let Some(left) = &node.left {
        child(left, 0, out)?;
    }
    for (index, entry) in node.entries.iter().enumerate() {
        out.push(FrontierItem::Leaf {
            key: entry.key.clone(),
            value: entry.value.clone(),
        });
        if let Some(tree) = &entry.tree {
            child(tree, index + 1, out)?;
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
