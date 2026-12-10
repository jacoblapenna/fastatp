//! A tree somebody else signed is refused unless it is the tree its keys
//! define, by the full read and by the lookup alike.
//!
//! The repository spec ("MST Structure"): "When parsing MST data structures,
//! the depth and sort order of keys should be verified." A lookup follows one
//! path and a full read walks every node. On the tree the keys define the two
//! agree. A signer who puts a key on the wrong layer has signed a tree where
//! a reader that goes by layer and a reader that goes by order can disagree
//! about whether the key is there, so neither reader here takes such a tree.
//!
//! Every tree below is built by hand, one node block at a time, and breaks
//! one rule. Each is put to all six readers: `load`, `load_partial`, `get`,
//! `prove_path`, `covering_proof` and `flatten_frontier`.
//!
//! The cases follow two MIT-licensed projects that test the same rules:
//! atproto-crates (`crates/atproto-repo/tests/mst_structure_on_load.rs`) and
//! techne-lexicon-check (`tests/proof.rs`, "a tree that puts a key off its
//! layer is refused"). The way of finding keys for a layer, by scanning
//! fixed-width numbers so that later finds sort later, is atproto-crates'.
//! The trees and the assertions are written against this crate's readers.

use std::collections::BTreeMap;

use fastatp_core::car::encode_car;
use fastatp_core::cid::Cid;
use fastatp_core::commit::Commit;
use fastatp_core::crypto::{AnyPublicKey, Curve, PrivateKey, SoftwareSigner};
use fastatp_core::dagcbor::{self, Value};
use fastatp_core::mst::{self, BlockStore, FrontierItem, MemoryBlockStore, MstError};
use fastatp_core::repo::{read_car, verify_proof, ExternalClock, ProofError, Repo, WriteOp};

const DID: &str = "did:web:example.com";
const COLLECTION: &str = "com.example.note";

fn path(n: u32) -> String {
    format!("{COLLECTION}/{n:06}")
}

/// The first `count` keys at `layer`, in key order.
fn keys_at(layer: u32, count: usize) -> Vec<String> {
    (0..)
        .map(path)
        .filter(|key| mst::key_height(key) == layer)
        .take(count)
        .collect()
}

/// The first key at `layer` that sorts after `after`.
fn key_after(layer: u32, after: &str) -> String {
    (0..)
        .map(path)
        .find(|key| key.as_str() > after && mst::key_height(key) == layer)
        .expect("a key")
}

fn value() -> Cid {
    Cid::from_raw(b"a record")
}

fn link(cid: Option<&Cid>) -> Value {
    cid.cloned().map_or(Value::Null, Value::Link)
}

/// One entry, written exactly as given.
fn raw_entry(prefix_len: i64, suffix: &[u8], tree: Option<&Cid>) -> Value {
    Value::map(vec![
        ("k", Value::Bytes(suffix.to_vec())),
        ("p", Value::Integer(prefix_len)),
        ("t", link(tree)),
        ("v", Value::Link(value())),
    ])
}

fn raw_node(left: Option<&Cid>, entries: Vec<Value>) -> Value {
    Value::map(vec![("e", Value::Array(entries)), ("l", link(left))])
}

/// A node over `keys`, each with the subtree to its right, with every prefix
/// as long as it can be: the bytes a correct writer would write.
fn node(left: Option<&Cid>, keys: &[(&str, Option<&Cid>)]) -> Value {
    let mut previous: &[u8] = b"";
    let entries = keys
        .iter()
        .map(|(key, tree)| {
            let key = key.as_bytes();
            let shared = previous.iter().zip(key).take_while(|(a, b)| a == b).count();
            previous = key;
            raw_entry(shared as i64, &key[shared..], *tree)
        })
        .collect();
    raw_node(left, entries)
}

fn put(store: &mut MemoryBlockStore, node: Value) -> Cid {
    let data = dagcbor::encode(&node).unwrap();
    let cid = Cid::from_dag_cbor(&data);
    store.put(cid.clone(), data);
    cid
}

/// What each reader made of the tree at `root`, looking up `probe` where a
/// reader takes a key. `None` is a reader that took the tree.
fn verdicts(
    store: &MemoryBlockStore,
    root: &Cid,
    probe: &str,
) -> Vec<(&'static str, Option<MstError>)> {
    vec![
        ("load", mst::load(store, root).err()),
        ("load_partial", mst::load_partial(store, root).err()),
        ("get", mst::get(store, root, probe).err()),
        (
            "prove_path",
            // a key that is not there is an answer, not a refusal
            match mst::prove_path(store, root, probe) {
                Ok(_) | Err(MstError::KeyAbsent(_)) => None,
                Err(error) => Some(error),
            },
        ),
        (
            "covering_proof",
            mst::covering_proof(store, root, probe).err(),
        ),
        ("flatten_frontier", mst::flatten_frontier(store, root).err()),
    ]
}

/// Every reader refuses the tree, with an error `expected` accepts.
#[track_caller]
fn assert_refused(
    store: &MemoryBlockStore,
    root: &Cid,
    probe: &str,
    expected: impl Fn(&MstError) -> bool,
) {
    for (reader, verdict) in verdicts(store, root, probe) {
        match verdict {
            Some(error) if expected(&error) => {}
            Some(error) => panic!("{reader} refused with the wrong error: {error}"),
            None => panic!("{reader} took the tree"),
        }
    }
}

#[track_caller]
fn assert_accepted(store: &MemoryBlockStore, root: &Cid, probe: &str) {
    for (reader, verdict) in verdicts(store, root, probe) {
        if let Some(error) = verdict {
            panic!("{reader} refused a tree its keys define: {error}");
        }
    }
}

// --- a key off its layer ---------------------------------------------------------

/// A layer-1 key beside a layer-0 key in one node. Before the check both
/// readers here found both keys, where a reader that goes by layer looks
/// for the layer-1 key in a node above this one and finds nothing.
#[test]
fn a_node_holding_keys_of_two_layers_is_refused() {
    let low = &keys_at(0, 1)[0];
    let high = key_after(1, low);
    let mut store = MemoryBlockStore::new();
    let root = put(&mut store, node(None, &[(low, None), (&high, None)]));
    for probe in [low.as_str(), high.as_str()] {
        assert_refused(&store, &root, probe, |error| {
            matches!(
                error,
                MstError::MixedLayers { key, key_layer: 1, node_layer: 0, .. } if *key == high
            )
        });
    }
}

/// A layer-1 key one layer too low: in a node under a layer-1 root. The
/// key is in order, so a reader that goes by order finds it, and the tree
/// is still not the one the two keys define (one node holding both).
#[test]
fn a_key_one_layer_too_low_is_refused() {
    let hidden = &keys_at(1, 1)[0];
    let top = key_after(1, hidden);
    let mut store = MemoryBlockStore::new();
    let leaf = put(&mut store, node(None, &[(hidden, None)]));
    let root = put(&mut store, node(Some(&leaf), &[(&top, None)]));
    assert_refused(&store, &root, hidden, |error| {
        matches!(
            error,
            MstError::WrongLayer { cid, expected: 0, found: 1 } if *cid == leaf
        )
    });
}

/// A layer-2 root linking a layer-0 node directly. The spec keeps a node
/// with no keys on the layer between, "such that sub-tree links do not skip
/// a level of depth".
#[test]
fn a_subtree_two_layers_down_is_refused() {
    let low = &keys_at(0, 1)[0];
    let top = key_after(2, low);
    let mut store = MemoryBlockStore::new();
    let leaf = put(&mut store, node(None, &[(low, None)]));
    let root = put(&mut store, node(Some(&leaf), &[(&top, None)]));
    assert_refused(&store, &root, low, |error| {
        matches!(
            error,
            MstError::WrongLayer { cid, expected: 1, found: 0 } if *cid == leaf
        )
    });
}

// --- the links between nodes -------------------------------------------------------

/// CIDs that are well formed and are not the kind a tree is built from.
/// The shapes are those of the CID fixtures in hyphacoop/dasl-testing
/// (MIT), which the audit of other toolkits probed with: another codec,
/// another hash, and SHA-256 with a digest of the wrong length.
fn odd_links() -> Vec<(&'static str, Cid)> {
    let cid = |head: &[u8], digest: usize| {
        let mut raw = head.to_vec();
        raw.extend(std::iter::repeat_n(7, digest));
        Cid::from_bytes(&raw).unwrap()
    };
    vec![
        ("raw codec", cid(&[1, 0x55, 0x12, 32], 32)),
        ("dag-pb codec", cid(&[1, 0x70, 0x12, 32], 32)),
        ("sha-1", cid(&[1, 0x71, 0x11, 20], 20)),
        ("sha-512", cid(&[1, 0x71, 0x13, 64], 64)),
        ("a short digest", cid(&[1, 0x71, 0x12, 31], 31)),
        ("a long digest", cid(&[1, 0x71, 0x12, 33], 33)),
        ("an empty digest", cid(&[1, 0x71, 0x12, 0], 0)),
    ]
}

/// The repository spec: a link from one node to another that is not a
/// DAG-CBOR, SHA-256 CID makes the tree invalid. Such a link is refused
/// where it is read, in the node that holds it, by every reader, whether
/// it is the link to the left or the link to the right of a key.
#[test]
fn a_link_to_a_node_that_is_not_a_dag_cbor_sha_256_cid_is_refused() {
    let top = &keys_at(1, 1)[0];
    for (_, odd) in odd_links() {
        for left in [true, false] {
            let mut store = MemoryBlockStore::new();
            let root = if left {
                put(&mut store, node(Some(&odd), &[(top, None)]))
            } else {
                put(&mut store, node(None, &[(top, Some(&odd))]))
            };
            assert_refused(&store, &root, top, |error| {
                matches!(
                    error,
                    MstError::BadNodeLink { node, link } if *node == root && *link == odd
                )
            });
        }
    }
}

/// A link to a record is the record author's to choose, and the spec
/// leaves reading it lenient: a tree whose keys point at such CIDs is read.
#[test]
fn a_link_to_a_record_of_any_kind_is_read() {
    let key = &keys_at(0, 1)[0];
    for (what, odd) in odd_links() {
        let mut store = MemoryBlockStore::new();
        let entry = Value::map(vec![
            ("k", Value::Bytes(key.as_bytes().to_vec())),
            ("p", Value::Integer(0)),
            ("t", Value::Null),
            ("v", Value::Link(odd.clone())),
        ]);
        let root = put(&mut store, raw_node(None, vec![entry]));
        assert_accepted(&store, &root, key);
        assert_eq!(mst::get(&store, &root, key).unwrap(), Some(odd), "{what}");
    }
}

/// Nothing sits below layer 0, whatever the subtree holds.
#[test]
fn a_subtree_under_layer_zero_is_refused() {
    let [first, second] = &keys_at(0, 2)[..] else {
        panic!()
    };
    let mut store = MemoryBlockStore::new();
    let leaf = put(&mut store, node(None, &[(second, None)]));
    let root = put(&mut store, node(None, &[(first, Some(&leaf))]));
    assert_refused(
        &store,
        &root,
        second,
        |error| matches!(error, MstError::SubtreeBelowLayerZero(cid) if *cid == root),
    );
}

/// A node with no keys stands in for a layer no key falls on. Under a
/// layer-1 node there is no such layer, however long the chain.
#[test]
fn a_chain_of_keyless_nodes_under_layer_one_is_refused_at_its_first_node() {
    let low = &keys_at(0, 1)[0];
    let top = key_after(1, low);
    let mut store = MemoryBlockStore::new();
    let mut below = put(&mut store, node(None, &[(low, None)]));
    for _ in 0..10_000 {
        below = put(&mut store, raw_node(Some(&below), vec![]));
    }
    let root = put(&mut store, node(Some(&below), &[(&top, None)]));
    assert_refused(
        &store,
        &root,
        low,
        |error| matches!(error, MstError::SubtreeBelowLayerZero(cid) if *cid == below),
    );
}

// --- empty nodes -----------------------------------------------------------------

/// "The top of the tree must not be a an empty node which only points to a
/// sub-tree."
#[test]
fn a_keyless_root_over_a_subtree_is_refused() {
    let low = &keys_at(0, 1)[0];
    let mut store = MemoryBlockStore::new();
    let leaf = put(&mut store, node(None, &[(low, None)]));
    let root = put(&mut store, raw_node(Some(&leaf), vec![]));
    assert_refused(
        &store,
        &root,
        low,
        |error| matches!(error, MstError::RootWithoutKeys(cid) if *cid == root),
    );
}

/// An empty node is the whole tree of an empty repo and nothing else.
#[test]
fn an_empty_node_below_the_root_is_refused() {
    let top = &keys_at(1, 1)[0];
    let after = key_after(0, top);
    let mut store = MemoryBlockStore::new();
    let empty = put(&mut store, raw_node(None, vec![]));
    let root = put(&mut store, node(None, &[(top, Some(&empty))]));
    assert_refused(
        &store,
        &root,
        &after,
        |error| matches!(error, MstError::EmptyNode(cid) if *cid == empty),
    );
}

// --- order -----------------------------------------------------------------------

#[test]
fn keys_out_of_order_or_twice_in_a_node_are_refused() {
    let [first, second] = &keys_at(0, 2)[..] else {
        panic!()
    };
    let mut store = MemoryBlockStore::new();
    // each entry is written whole: a prefix can not say "sorts before"
    let whole = |key: &str| raw_entry(0, key.as_bytes(), None);
    for keys in [[second, first], [first, first]] {
        let root = put(
            &mut store,
            raw_node(None, keys.iter().map(|key| whole(key)).collect()),
        );
        assert_refused(
            &store,
            &root,
            first,
            |error| matches!(error, MstError::KeysOutOfOrder(cid) if *cid == root),
        );
    }
}

/// Each node is in order on its own, and at its layer. The subtree left of
/// `top` holds a key that sorts after `top`: a full read meets it out of
/// order, and a lookup that goes down that link meets a node whose keys are
/// not between the keys the link sits between.
#[test]
fn a_subtree_key_outside_the_range_of_its_link_is_refused() {
    let early = keys_at(0, 1).remove(0);
    let top = &key_after(1, &early);
    let late = key_after(0, top);
    let mut store = MemoryBlockStore::new();
    let leaf = put(&mut store, node(None, &[(&late, None)]));
    let root = put(&mut store, node(Some(&leaf), &[(top, None)]));
    // `early` sorts before `top`, so its lookup goes down the left link
    assert_refused(&store, &root, &early, |error| {
        matches!(error, MstError::KeysOutOfOrder(_))
    });
}

// --- prefixes and keys -----------------------------------------------------------

/// `p` counts bytes of the key before, so it can not count more than that
/// key has. It used to be cut short to fit, which read a key the entry
/// does not spell.
#[test]
fn a_prefix_longer_than_the_key_before_it_is_refused() {
    let first = &keys_at(0, 1)[0];
    let mut store = MemoryBlockStore::new();
    let root = put(
        &mut store,
        raw_node(
            None,
            vec![
                raw_entry(0, first.as_bytes(), None),
                raw_entry(first.len() as i64 + 1, b"x", None),
            ],
        ),
    );
    assert_refused(
        &store,
        &root,
        first,
        |error| matches!(error, MstError::PrefixTooLong(cid) if *cid == root),
    );

    // one byte fewer is the whole key before it and is a prefix like any
    // other. The longer key must sit on the same layer, so the first
    // suffix that puts it there is used
    let (suffix, longer) = (b'a'..=b'z')
        .map(|letter| (letter, format!("{first}{}", letter as char)))
        .find(|(_, key)| mst::key_height(key) == 0)
        .expect("one of 26 keys is on layer 0");
    let mut whole = MemoryBlockStore::new();
    let root = put(
        &mut whole,
        raw_node(
            None,
            vec![
                raw_entry(0, first.as_bytes(), None),
                raw_entry(first.len() as i64, &[suffix], None),
            ],
        ),
    );
    assert_eq!(
        mst::load(&whole, &root)
            .unwrap()
            .into_keys()
            .collect::<Vec<_>>(),
        [first.clone(), longer]
    );
}

/// "The first entry in the array for a given node must contain the full key,
/// and a common prefix length of 0."
#[test]
fn a_prefix_on_the_first_entry_of_a_node_is_refused() {
    let first = &keys_at(0, 1)[0];
    let mut store = MemoryBlockStore::new();
    let root = put(
        &mut store,
        raw_node(None, vec![raw_entry(1, first.as_bytes(), None)]),
    );
    assert_refused(
        &store,
        &root,
        first,
        |error| matches!(error, MstError::PrefixTooLong(cid) if *cid == root),
    );
}

/// A key a tree holds is checked as it is read, by the rule the reference
/// implementation reads with.
#[test]
fn a_key_that_is_not_a_repo_path_is_refused() {
    let long = format!("{COLLECTION}/{}", "x".repeat(1024));
    for bad in [
        "noslash",
        "a/b/c",
        "/leading",
        "trailing/",
        "com.example.note/caf\u{e9}",
        "com.example.note/a b",
        long.as_str(),
    ] {
        let mut store = MemoryBlockStore::new();
        let root = put(&mut store, node(None, &[(bad, None)]));
        assert_refused(
            &store,
            &root,
            bad,
            |error| matches!(error, MstError::InvalidKeyInNode { cid, key } if *cid == root && key == bad),
        );
    }
}

/// The read rule is the reference's, which is looser than the spec's rule
/// for a path: a tree holding such a key is one the rest of the network
/// reads, so it is read here, and can not be written here.
#[test]
fn a_key_the_reference_reads_is_read_and_is_not_written() {
    for odd in [
        "com.example.note/..".to_owned(),
        "com.example.note/.".to_owned(),
        "notannsid/self".to_owned(),
        format!("com.example.note/{}", "x".repeat(600)),
    ] {
        assert!(mst::validate_mst_key(&odd).is_ok(), "{odd}");
        assert!(mst::validate_record_path(&odd).is_err(), "{odd}");
        let entries: BTreeMap<String, Cid> = [(odd.clone(), value())].into();
        let mut store = MemoryBlockStore::new();
        let root = mst::build(&mut store, &entries).unwrap();
        assert_eq!(mst::load(&store, &root).unwrap(), entries);
        assert_eq!(mst::get(&store, &root, &odd).unwrap(), Some(value()));
    }
}

// --- trees the keys do define ----------------------------------------------------

#[test]
fn a_lone_empty_root_is_the_empty_repo() {
    let mut store = MemoryBlockStore::new();
    let root = put(&mut store, raw_node(None, vec![]));
    assert_eq!(
        root,
        mst::build(&mut MemoryBlockStore::new(), &BTreeMap::new()).unwrap()
    );
    assert_accepted(&store, &root, &path(0));
    assert!(mst::load(&store, &root).unwrap().is_empty());
}

/// A layer-0 key under a layer-2 key: a node with no keys holds layer 1.
/// Built by hand it is the tree `build` makes, and every reader takes it.
#[test]
fn a_keyless_node_between_two_layers_is_accepted() {
    let low = &keys_at(0, 1)[0];
    let top = key_after(2, low);
    let mut store = MemoryBlockStore::new();
    let leaf = put(&mut store, node(None, &[(low, None)]));
    let middle = put(&mut store, raw_node(Some(&leaf), vec![]));
    let root = put(&mut store, node(Some(&middle), &[(&top, None)]));

    let entries: BTreeMap<String, Cid> = [(low.clone(), value()), (top.clone(), value())].into();
    let built = mst::build(&mut MemoryBlockStore::new(), &entries).unwrap();
    assert_eq!(built, root, "the hand-built tree is the canonical one");

    for probe in [low.as_str(), top.as_str()] {
        assert_accepted(&store, &root, probe);
        assert_eq!(mst::get(&store, &root, probe).unwrap(), Some(value()));
    }
    assert_eq!(mst::load(&store, &root).unwrap(), entries);
}

/// On a tree `build` made over many layers the two readers agree key for
/// key, on keys that are there and keys that are not, and a slice of it (a
/// lookup path alone) reads as far as it goes.
#[test]
fn the_walk_and_the_lookup_agree_on_a_built_tree_and_on_a_slice_of_it() {
    let entries: BTreeMap<String, Cid> = (0..3000)
        .map(|n| (path(n), Cid::from_raw(n.to_string().as_bytes())))
        .collect();
    assert!(entries.keys().any(|key| mst::key_height(key) >= 3));
    let mut store = MemoryBlockStore::new();
    let root = mst::build(&mut store, &entries).unwrap();
    assert_eq!(mst::load(&store, &root).unwrap(), entries);
    for (key, cid) in &entries {
        assert_eq!(mst::get(&store, &root, key).unwrap().as_ref(), Some(cid));
        assert_eq!(mst::get(&store, &root, &format!("{key}x")).unwrap(), None);
    }

    // only the path to one key: the lookup still answers, the partial read
    // holds that key, and every pointer out of the slice is one layer down
    let wanted = path(1234);
    let mut slice = MemoryBlockStore::new();
    for cid in mst::prove_path(&store, &root, &wanted).unwrap() {
        slice.put(cid.clone(), store.get(&cid).unwrap());
    }
    assert_eq!(
        mst::get(&slice, &root, &wanted).unwrap(),
        entries.get(&wanted).cloned()
    );
    let partial = mst::load_partial(&slice, &root).unwrap();
    assert!(partial.contains_key(&wanted) && partial.len() < entries.len());
    let frontier = mst::flatten_frontier(&slice, &root).unwrap();
    assert!(frontier
        .iter()
        .any(|item| matches!(item, FrontierItem::Sub { layer: Some(_), .. })));
    assert!(!frontier
        .iter()
        .any(|item| matches!(item, FrontierItem::Sub { layer: None, .. })));
    assert_eq!(
        mst::build_frontier(&mut MemoryBlockStore::new(), &frontier).unwrap(),
        root
    );
}

// --- signed: a proof and a repo CAR ----------------------------------------------

fn record() -> Value {
    Value::map(vec![("$type", Value::String(COLLECTION.into()))])
}

/// A CAR of a genuine signed commit over the tree at `root`, with the tree's
/// blocks and one record block.
fn signed_car(root: &Cid, tree: &MemoryBlockStore) -> (Vec<u8>, AnyPublicKey, Cid) {
    let signer = SoftwareSigner::new(PrivateKey::generate(Curve::K256));
    let public: AnyPublicKey = signer.public_key();
    let commit = pollster::block_on(Commit::create(
        DID.to_owned(),
        root.clone(),
        "3jzfcijpj2z2a".to_owned(),
        &signer,
    ))
    .unwrap();
    let record_bytes = dagcbor::encode(&record()).unwrap();
    let record_cid = Cid::from_dag_cbor(&record_bytes);
    let mut blocks = vec![(commit.cid(), commit.to_dag_cbor())];
    blocks.extend(tree.blocks().iter().map(|(c, b)| (c.clone(), b.clone())));
    blocks.push((record_cid.clone(), record_bytes));
    (encode_car(&[commit.cid()], &blocks), public, record_cid)
}

fn record_entry(key: &str, record_cid: &Cid) -> Value {
    Value::map(vec![
        ("k", Value::Bytes(key.as_bytes().to_vec())),
        ("p", Value::Integer(0)),
        ("t", Value::Null),
        ("v", Value::Link(record_cid.clone())),
    ])
}

/// The signature is good and the record block is there. What is wrong is
/// the tree, and a proof is refused for it whether the reader names the
/// path (a lookup) or asks what the proof witnesses (a walk). A repo CAR
/// of the same tree is refused the same way.
#[test]
fn a_signed_tree_with_a_key_off_its_layer_proves_nothing() {
    let low = &keys_at(0, 1)[0];
    let high = key_after(1, low);
    let record_cid = Cid::from_dag_cbor(&dagcbor::encode(&record()).unwrap());

    // the record sits at a layer-1 key, in a node of layer-0 keys
    let mut tree = MemoryBlockStore::new();
    let root = put(
        &mut tree,
        raw_node(
            None,
            vec![
                raw_entry(0, low.as_bytes(), None),
                record_entry(&high, &record_cid),
            ],
        ),
    );
    let (car, public, _) = signed_car(&root, &tree);

    for wanted in [Some(high.as_str()), None] {
        match verify_proof(&car, &public, wanted) {
            Err(ProofError::MalformedTree(MstError::MixedLayers { .. })) => {}
            other => panic!("{wanted:?}: expected a malformed tree, got {other:?}"),
        }
    }
    assert!(matches!(
        read_car(&car, Some(&public)),
        Err(fastatp_core::repo::RepoError::Mst(
            MstError::MixedLayers { .. }
        ))
    ));

    // the same key in the tree it defines is proved
    let entries: BTreeMap<String, Cid> =
        [(low.clone(), value()), (high.clone(), record_cid.clone())].into();
    let mut tree = MemoryBlockStore::new();
    let root = mst::build(&mut tree, &entries).unwrap();
    let (car, public, _) = signed_car(&root, &tree);
    let verified = verify_proof(&car, &public, Some(&high)).unwrap();
    assert_eq!(verified.record_cid, record_cid);
    assert_eq!(verify_proof(&car, &public, None).unwrap().rkey, &high[17..]);
}

// --- the write path --------------------------------------------------------------

#[test]
fn record_path_rule_is_the_record_key_vectors_under_a_collection() {
    let dir = common::vectors_dir().join("syntax");
    let lines = |name: &str| -> Vec<String> {
        std::fs::read_to_string(dir.join(name))
            .unwrap()
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };
    let valid = lines("recordkey_syntax_valid.txt");
    let invalid = lines("recordkey_syntax_invalid.txt");
    assert!(!valid.is_empty() && !invalid.is_empty());
    for rkey in valid {
        let key = format!("{COLLECTION}/{rkey}");
        assert!(mst::validate_record_path(&key).is_ok(), "{key}");
    }
    for rkey in invalid {
        let key = format!("{COLLECTION}/{rkey}");
        assert!(mst::validate_record_path(&key).is_err(), "{key}");
    }
    assert!(mst::validate_record_path(&format!("{COLLECTION}/{}", "x".repeat(512))).is_ok());
    for bad in [
        format!("{COLLECTION}/{}", "x".repeat(513)),
        format!("{COLLECTION}/."),
        format!("{COLLECTION}/.."),
        "notannsid/self".to_owned(),
        "com.example/self".to_owned(),
        "com.example.3note/self".to_owned(),
    ] {
        assert!(matches!(
            mst::validate_record_path(&bad),
            Err(MstError::InvalidKey(key)) if key == bad
        ));
    }
}

mod common;

#[test]
fn a_repo_does_not_write_a_record_key_the_spec_forbids_and_can_delete_one_it_holds() {
    pollster::block_on(async {
        let signer = || SoftwareSigner::new(PrivateKey::generate(Curve::P256));
        let mut repo = Repo::new(DID, signer()).await.unwrap();
        let too_long = "x".repeat(513);
        for rkey in [".", "..", too_long.as_str()] {
            assert!(
                repo.put_record(COLLECTION, rkey, record()).await.is_err(),
                "{rkey}"
            );
            assert!(repo
                .apply_writes(vec![WriteOp::update(COLLECTION, rkey, record())])
                .await
                .is_err());
        }
        repo.put_record(COLLECTION, &"x".repeat(512), record())
            .await
            .unwrap();

        // a repo from before the rule, or from another writer, holds `..`:
        // it loads, its record can be deleted, and can not be written back
        let record_bytes = dagcbor::encode(&record()).unwrap();
        let record_cid = Cid::from_dag_cbor(&record_bytes);
        let entries: BTreeMap<String, Cid> = [
            (format!("{COLLECTION}/.."), record_cid.clone()),
            (format!("{COLLECTION}/kept"), record_cid.clone()),
        ]
        .into();
        let mut tree = MemoryBlockStore::new();
        let root = mst::build(&mut tree, &entries).unwrap();
        let (car, public, _) = signed_car(&root, &tree);
        let mut old = Repo::from_car(
            &car,
            signer(),
            Box::new(ExternalClock::new(|| 1, 0)),
            Some(&public),
        )
        .unwrap();
        assert_eq!(old.get_record(COLLECTION, "..").unwrap(), Some(record()));
        assert!(old
            .apply_writes(vec![WriteOp::update(COLLECTION, "..", record())])
            .await
            .is_err());
        old.delete_record(COLLECTION, "..").await.unwrap();
        assert_eq!(old.get_record(COLLECTION, "..").unwrap(), None);
        assert_eq!(old.record_count(None), 1);
    });
}
