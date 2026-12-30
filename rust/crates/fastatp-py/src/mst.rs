//! `fastatp.repo.mst`, served from the core.
//!
//! Storage stays in Python (bring your own database), and Rust never calls
//! Python, so the tree functions here are handed blocks. A function that
//! reaches a block it was not handed answers with the CIDs it still needs;
//! Python fetches them from its store and asks again.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use fastatp_core::cid::Cid;
use fastatp_core::mst::{self, BlockStore, Change, FrontierItem, MstError, Node};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PySet, PyTuple};

use crate::cid::PyCid;
use crate::convert::bytes_like;
use crate::errors::{Error, RepoError};

fn py_cid<'py>(py: Python<'py>, cid: Cid) -> PyResult<Bound<'py, PyCid>> {
    Bound::new(py, PyCid { inner: cid })
}

/// A block Python handed over.
enum Block {
    /// The Python store said it does not have it.
    Absent,
    /// A tree node, decoded once when it arrived.
    Node(Vec<u8>, Arc<Node>),
    /// Bytes that are not a node. The read that reaches them says why.
    Other(Vec<u8>),
}

/// The blocks Python has handed over, and what a function did with them.
#[derive(Default)]
struct Handed {
    blocks: HashMap<Cid, Block>,
    /// CIDs a function reached that were never handed over.
    asked: Mutex<Vec<Cid>>,
    /// Nodes a build wrote, in the order it wrote them.
    written: Vec<(Cid, Vec<u8>)>,
}

impl Handed {
    /// The block at `cid`. One that was never handed over is noted as asked
    /// for, and reads as absent until Python brings it.
    fn block(&self, cid: &Cid) -> &Block {
        self.blocks.get(cid).unwrap_or_else(|| {
            self.asked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(cid.clone());
            &Block::Absent
        })
    }
}

impl BlockStore for Handed {
    fn get(&self, cid: &Cid) -> Option<Vec<u8>> {
        match self.block(cid) {
            Block::Absent => None,
            Block::Node(data, _) | Block::Other(data) => Some(data.clone()),
        }
    }

    fn put(&mut self, cid: Cid, data: Vec<u8>) {
        self.written.push((cid.clone(), data.clone()));
        self.blocks.insert(cid, Block::Other(data));
    }

    fn delete(&mut self, cid: &Cid) {
        self.blocks.remove(cid);
    }

    fn cids(&self) -> Vec<Cid> {
        self.blocks.keys().cloned().collect()
    }

    fn has(&self, cid: &Cid) -> bool {
        !matches!(self.block(cid), Block::Absent)
    }

    fn node(&self, cid: &Cid) -> Result<Arc<Node>, MstError> {
        match self.block(cid) {
            Block::Absent => Err(MstError::MissingBlock(cid.clone())),
            Block::Node(_, node) => Ok(node.clone()),
            Block::Other(data) => Ok(Arc::new(Node::decode(cid, data)?)),
        }
    }
}

impl Handed {
    fn written<'py>(self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for (cid, data) in self.written {
            out.append((py_cid(py, cid)?, PyBytes::new(py, &data)))?;
        }
        Ok(out)
    }
}

type Asked<'py> = (Vec<Bound<'py, PyCid>>, Bound<'py, PyAny>);

/// The blocks of one tree question, handed over as Python finds them.
///
/// Every question answers `(needed, result)`. While `needed` is not empty
/// the result means nothing: hand those blocks over with `add` and ask
/// again.
#[pyclass(module = "fastatp._core")]
#[derive(Default)]
pub struct MstBlocks {
    store: Handed,
    /// Links `add` has already answered with, so none is fetched twice.
    queued: HashSet<Cid>,
}

impl MstBlocks {
    /// `(needed, None)` when the question reached a block it was not handed,
    /// else the answer or its error.
    fn settle<'py, T>(
        &self,
        py: Python<'py>,
        outcome: Result<T, MstError>,
        convert: impl FnOnce(T) -> PyResult<Bound<'py, PyAny>>,
    ) -> PyResult<Asked<'py>> {
        let asked = std::mem::take(
            &mut *self
                .store
                .asked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        if !asked.is_empty() {
            let mut seen = HashSet::new();
            let mut needed = Vec::new();
            for cid in asked {
                if seen.insert(cid.clone()) {
                    needed.push(py_cid(py, cid)?);
                }
            }
            return Ok((needed, py.None().into_bound(py)));
        }
        Ok((Vec::new(), convert(outcome.map_err(Error::from)?)?))
    }
}

fn entries_dict<'py>(
    py: Python<'py>,
    entries: BTreeMap<String, Cid>,
) -> PyResult<Bound<'py, PyAny>> {
    let out = PyDict::new(py);
    for (key, cid) in entries {
        out.set_item(key, py_cid(py, cid)?)?;
    }
    Ok(out.into_any())
}

fn cid_set<'py>(py: Python<'py>, cids: HashSet<Cid>) -> PyResult<Bound<'py, PyAny>> {
    let out = PySet::empty(py)?;
    for cid in cids {
        out.add(py_cid(py, cid)?)?;
    }
    Ok(out.into_any())
}

#[pymethods]
impl MstBlocks {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Hand over a block, or `None` for one the store does not have.
    /// Answers with the nodes it points down to that are not yet known.
    fn add<'py>(
        &mut self,
        py: Python<'py>,
        cid: &Bound<'py, PyCid>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Vec<Bound<'py, PyCid>>> {
        let cid = cid.get().inner.clone();
        let mut links = Vec::new();
        let block = if data.is_none() {
            Block::Absent
        } else {
            let data = bytes_like(data)?.into_owned();
            match Node::decode(&cid, &data) {
                Ok(node) => {
                    for link in node.links() {
                        if !self.store.blocks.contains_key(link) && self.queued.insert(link.clone())
                        {
                            links.push(py_cid(py, link.clone())?);
                        }
                    }
                    Block::Node(data, Arc::new(node))
                }
                Err(_) => Block::Other(data),
            }
        };
        self.store.blocks.insert(cid, block);
        Ok(links)
    }

    fn load<'py>(&self, py: Python<'py>, root: &Bound<'py, PyCid>) -> PyResult<Asked<'py>> {
        let outcome = mst::load(&self.store, &root.get().inner);
        self.settle(py, outcome, |entries| entries_dict(py, entries))
    }

    fn load_partial<'py>(&self, py: Python<'py>, root: &Bound<'py, PyCid>) -> PyResult<Asked<'py>> {
        let outcome = mst::load_partial(&self.store, &root.get().inner);
        self.settle(py, outcome, |entries| entries_dict(py, entries))
    }

    fn get<'py>(
        &self,
        py: Python<'py>,
        root: &Bound<'py, PyCid>,
        key: &str,
    ) -> PyResult<Asked<'py>> {
        let outcome = mst::get(&self.store, &root.get().inner, key);
        self.settle(py, outcome, |found| match found {
            Some(cid) => Ok(py_cid(py, cid)?.into_any()),
            None => Ok(py.None().into_bound(py)),
        })
    }

    fn node_cids<'py>(&self, py: Python<'py>, root: &Bound<'py, PyCid>) -> PyResult<Asked<'py>> {
        let outcome = mst::node_cids(&self.store, &root.get().inner);
        self.settle(py, outcome, |cids| cid_set(py, cids))
    }

    fn prove_path<'py>(
        &self,
        py: Python<'py>,
        root: &Bound<'py, PyCid>,
        key: &str,
    ) -> PyResult<Asked<'py>> {
        let outcome = mst::prove_path(&self.store, &root.get().inner, key);
        self.settle(py, outcome, |path| {
            let out = PyList::empty(py);
            for cid in path {
                out.append(py_cid(py, cid)?)?;
            }
            Ok(out.into_any())
        })
    }

    fn prove_absent<'py>(
        &self,
        py: Python<'py>,
        root: &Bound<'py, PyCid>,
        key: &str,
    ) -> PyResult<Asked<'py>> {
        let outcome = mst::prove_absent(&self.store, &root.get().inner, key);
        self.settle(py, outcome, |path| {
            let out = PyList::empty(py);
            for cid in path {
                out.append(py_cid(py, cid)?)?;
            }
            Ok(out.into_any())
        })
    }

    /// The newest records of a collection: `([(rkey, cid)], more, nodes)`.
    fn newest<'py>(
        &self,
        py: Python<'py>,
        root: &Bound<'py, PyCid>,
        collection: &str,
        limit: usize,
        before: Option<&str>,
    ) -> PyResult<Asked<'py>> {
        let outcome = mst::newest(&self.store, &root.get().inner, collection, limit, before);
        self.settle(py, outcome, |found| {
            let records = PyList::empty(py);
            for (rkey, cid) in found.records {
                records.append((rkey, py_cid(py, cid)?))?;
            }
            let nodes = PyList::empty(py);
            for cid in found.nodes {
                nodes.append(py_cid(py, cid)?)?;
            }
            Ok((records, found.more, nodes).into_pyobject(py)?.into_any())
        })
    }

    fn covering_proof<'py>(
        &self,
        py: Python<'py>,
        root: &Bound<'py, PyCid>,
        key: &str,
    ) -> PyResult<Asked<'py>> {
        let outcome = mst::covering_proof(&self.store, &root.get().inner, key);
        self.settle(py, outcome, |cids| cid_set(py, cids))
    }

    /// The reading frontier: `("leaf", key, cid)` and `("sub", cid, layer)`.
    fn flatten_frontier<'py>(
        &self,
        py: Python<'py>,
        root: &Bound<'py, PyCid>,
    ) -> PyResult<Asked<'py>> {
        let outcome = mst::flatten_frontier(&self.store, &root.get().inner);
        self.settle(py, outcome, |elements| {
            let out = PyList::empty(py);
            for element in elements {
                match element {
                    FrontierItem::Leaf { key, value } => {
                        out.append(("leaf", key, py_cid(py, value)?))?
                    }
                    FrontierItem::Sub { cid, layer } => {
                        out.append(("sub", py_cid(py, cid)?, layer))?
                    }
                    _ => unreachable!("the core has two kinds of frontier item"),
                }
            }
            Ok(out.into_any())
        })
    }

    /// The root before `changes`, each `(action, key, cid, prev)`.
    fn invert_changes<'py>(
        &self,
        py: Python<'py>,
        root: &Bound<'py, PyCid>,
        changes: &Bound<'py, PyAny>,
    ) -> PyResult<Asked<'py>> {
        let mut parsed = Vec::new();
        for change in changes.try_iter()? {
            type Raw<'py> = (
                Bound<'py, PyAny>,
                String,
                Option<Bound<'py, PyCid>>,
                Option<Bound<'py, PyCid>>,
            );
            let (action, key, cid, prev): Raw<'py> = change?.extract()?;
            let cid = cid.map(|cid| cid.get().inner.clone());
            let prev = prev.map(|cid| cid.get().inner.clone());
            let name = action.extract::<String>().unwrap_or_default();
            parsed.push(match name.as_str() {
                "create" => Change::Create { key, cid },
                "update" => Change::Update { key, cid, prev },
                "delete" => Change::Delete { key, prev },
                _ => {
                    return Err(RepoError::new_err(format!(
                        "unknown op action {}",
                        action.repr()?
                    )))
                }
            });
        }
        let outcome = mst::invert_changes(&self.store, &root.get().inner, &parsed);
        self.settle(py, outcome, |cid| Ok(py_cid(py, cid)?.into_any()))
    }
}

/// Build the canonical tree for a key to CID mapping. Answers with the root
/// and the nodes to store, `(cid, bytes)` in the order they were made.
#[pyfunction]
pub fn mst_build<'py>(
    py: Python<'py>,
    entries: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyCid>, Bound<'py, PyList>)> {
    let mut map = BTreeMap::new();
    for item in entries.call_method0("items")?.try_iter()? {
        let (key, cid): (String, Bound<'py, PyCid>) = item?.extract()?;
        map.insert(key, cid.get().inner.clone());
    }
    let mut store = Handed::default();
    let root = mst::build(&mut store, &map).map_err(Error::from)?;
    Ok((py_cid(py, root)?, store.written(py)?))
}

/// Build the root over a frontier without entering its unopened subtrees.
/// Answers like `mst_build`.
#[pyfunction]
pub fn mst_build_frontier<'py>(
    py: Python<'py>,
    elements: &Bound<'py, PyAny>,
) -> PyResult<(Bound<'py, PyCid>, Bound<'py, PyList>)> {
    let mut items = Vec::new();
    for element in elements.try_iter()? {
        let element = element?;
        let element = element.cast::<PyTuple>()?;
        let kind: String = element.get_item(0)?.extract()?;
        items.push(match kind.as_str() {
            "leaf" => FrontierItem::Leaf {
                key: element.get_item(1)?.extract()?,
                value: element.get_item(2)?.cast::<PyCid>()?.get().inner.clone(),
            },
            "sub" => FrontierItem::Sub {
                cid: element.get_item(1)?.cast::<PyCid>()?.get().inner.clone(),
                layer: element.get_item(2)?.extract()?,
            },
            other => {
                return Err(PyValueError::new_err(format!(
                    "unknown frontier element {other:?}"
                )))
            }
        });
    }
    let mut store = Handed::default();
    let root = mst::build_frontier(&mut store, &items).map_err(Error::from)?;
    Ok((py_cid(py, root)?, store.written(py)?))
}

/// Raise `ValueError` unless `key` is `collection/rkey` in the allowed
/// characters and length.
#[pyfunction]
pub fn mst_validate_key(key: &str) -> PyResult<()> {
    Ok(mst::validate_mst_key(key).map_err(Error::from)?)
}

/// Raise `ValueError` unless `key` is a path a record may be written at: a
/// collection NSID, a `/`, and a record key.
#[pyfunction]
pub fn mst_validate_record_path(key: &str) -> PyResult<()> {
    Ok(mst::validate_record_path(key).map_err(Error::from)?)
}

/// A key's layer: the leading zero bits of its SHA-256, two at a time.
#[pyfunction]
pub fn mst_key_height(key: &str) -> u32 {
    mst::key_height(key)
}

/// How many leading characters two keys share.
#[pyfunction]
pub fn mst_common_prefix_len(left: &str, right: &str) -> usize {
    mst::common_prefix_len(left, right)
}
