//! Known tree roots and key rules from the TypeScript reference's own MST
//! tests (`packages/repo/tests/mst.test.ts` in bluesky-social/atproto: the
//! "MST Interop Allowable Keys", "MST Interop Known Maps" and "MST Interop
//! Edge Cases" groups). Every root CID and every accept or refuse verdict
//! here is copied from that file; none was computed by FastATP.
//!
//! The reference adds and deletes keys one at a time. The core has no
//! incremental add or delete: a tree is built whole from its key map
//! (`mst::build`), which is also how a repo commits. So each step of a
//! reference test is the map before and the map after, both built, and both
//! roots asserted. A tree's shape depends only on its keys, so the roots are
//! the same either way; what these tests cannot show is that an incremental
//! write path reaches them, because there is none to run.

use std::collections::BTreeMap;

use fastatp_core::cid::Cid;
use fastatp_core::mst::{self, MemoryBlockStore};

/// The record CID every leaf holds in the reference tests (`cid1`).
const LEAF: &str = "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454";

/// A tree under construction: the keys so far, rebuilt whole on every ask.
struct Tree {
    entries: BTreeMap<String, Cid>,
}

impl Tree {
    fn new() -> Self {
        Tree {
            entries: BTreeMap::new(),
        }
    }

    /// Add a key the reference test comments as sitting at `level`. The
    /// level is checked, so the comments carried over from the reference
    /// are held true as well.
    fn add(&mut self, key: &str, level: u32) {
        assert_eq!(mst::key_height(key), level, "level of {key}");
        let leaf: Cid = LEAF.parse().unwrap();
        assert!(self.entries.insert(key.to_owned(), leaf).is_none(), "{key}");
    }

    fn delete(&mut self, key: &str) {
        assert!(self.entries.remove(key).is_some(), "{key}");
    }

    /// Build the tree and hold it to what the reference asserts at this
    /// point: the leaf count, the layer of the root, and the root CID.
    fn expect(&self, leaves: usize, layer: u32, root: &str) {
        let mut store = MemoryBlockStore::new();
        let built = mst::build(&mut store, &self.entries).unwrap();
        assert_eq!(built.to_string(), root);
        // read back from the blocks alone, as a peer handed the tree would
        assert_eq!(mst::load(&store, &built).unwrap().len(), leaves);
        // the root sits at the layer of the highest key in the tree
        let highest = self.entries.keys().map(|k| mst::key_height(k)).max();
        assert_eq!(highest.unwrap_or(0), layer);
    }
}

// --- MST Interop Known Maps ----------------------------------------------------

/// Ports `computes "empty" tree root CID`.
#[test]
fn empty_tree_root() {
    Tree::new().expect(
        0,
        0,
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
    );
}

/// Ports `computes "trivial" tree root CID`.
#[test]
fn trivial_tree_root() {
    let mut tree = Tree::new();
    tree.add("com.example.record/3jqfcqzm3fo2j", 0);
    tree.expect(
        1,
        0,
        "bafyreibj4lsc3aqnrvphp5xmrnfoorvru4wynt6lwidqbm2623a6tatzdu",
    );
}

/// Ports `computes "singlelayer2" tree root CID`: one key, at layer 2.
#[test]
fn single_key_at_layer_two_root() {
    let mut tree = Tree::new();
    tree.add("com.example.record/3jqfcqzm3fx2j", 2);
    tree.expect(
        1,
        2,
        "bafyreih7wfei65pxzhauoibu3ls7jgmkju4bspy4t2ha2qdjnzqvoy33ai",
    );
}

/// Ports `computes "simple" tree root CID`.
#[test]
fn simple_tree_root() {
    let mut tree = Tree::new();
    tree.add("com.example.record/3jqfcqzm3fp2j", 0);
    tree.add("com.example.record/3jqfcqzm3fr2j", 0);
    tree.add("com.example.record/3jqfcqzm3fs2j", 1);
    tree.add("com.example.record/3jqfcqzm3ft2j", 0);
    tree.add("com.example.record/3jqfcqzm4fc2j", 0);
    tree.expect(
        5,
        1,
        "bafyreicmahysq4n6wfuxo522m6dpiy7z7qzym3dzs756t5n7nfdgccwq7m",
    );
}

// --- MST Interop Edge Cases ----------------------------------------------------

/// Ports `trims top of tree on delete`: with its only layer-1 key gone, the
/// tree is one layer-0 node, not a layer-1 root over it.
#[test]
fn deleting_the_top_key_trims_the_tree() {
    let l1root = "bafyreifnqrwbk6ffmyaz5qtujqrzf5qmxf7cbxvgzktl4e3gabuxbtatv4";
    let l0root = "bafyreie4kjuxbwkhzg2i5dljaswcroeih4dgiqq6pazcmunwt2byd725vi";

    let mut tree = Tree::new();
    tree.add("com.example.record/3jqfcqzm3fn2j", 0);
    tree.add("com.example.record/3jqfcqzm3fo2j", 0);
    tree.add("com.example.record/3jqfcqzm3fp2j", 0);
    tree.add("com.example.record/3jqfcqzm3fs2j", 1);
    tree.add("com.example.record/3jqfcqzm3ft2j", 0);
    tree.add("com.example.record/3jqfcqzm3fu2j", 0);
    tree.expect(6, 1, l1root);

    tree.delete("com.example.record/3jqfcqzm3fs2j");
    tree.expect(5, 0, l0root);
}

/// Ports `handles insertion that splits two layers down`: a layer-2 key
/// lands between two layer-0 keys that shared a node, so that node splits
/// under a layer-1 node that splits too. Deleting it puts both back.
#[test]
fn an_insertion_splits_two_layers_down() {
    let l1root = "bafyreiettyludka6fpgp33stwxfuwhkzlur6chs4d2v4nkmq2j3ogpdjem";
    let l2root = "bafyreid2x5eqs4w4qxvc5jiwda4cien3gw2q6cshofxwnvv7iucrmfohpm";

    let mut tree = Tree::new();
    tree.add("com.example.record/3jqfcqzm3fo2j", 0); // A
    tree.add("com.example.record/3jqfcqzm3fp2j", 0); // B
    tree.add("com.example.record/3jqfcqzm3fr2j", 0); // C
    tree.add("com.example.record/3jqfcqzm3fs2j", 1); // D
    tree.add("com.example.record/3jqfcqzm3ft2j", 0); // E; F goes after it
    tree.add("com.example.record/3jqfcqzm3fz2j", 0); // G
    tree.add("com.example.record/3jqfcqzm4fc2j", 0); // H
    tree.add("com.example.record/3jqfcqzm4fd2j", 1); // I
    tree.add("com.example.record/3jqfcqzm4ff2j", 0); // J
    tree.add("com.example.record/3jqfcqzm4fg2j", 0); // K
    tree.add("com.example.record/3jqfcqzm4fh2j", 0); // L
    tree.expect(11, 1, l1root);

    // F pushes E out of the node it shared with G and H
    tree.add("com.example.record/3jqfcqzm3fx2j", 2);
    tree.expect(12, 2, l2root);

    // and without F, E is back beside G and H
    tree.delete("com.example.record/3jqfcqzm3fx2j");
    tree.expect(11, 1, l1root);
}

/// Ports `handles new layers that are two higher than existing`: a layer-2
/// key over a layer-0 tree leaves a layer 1 with no keys of its own, which
/// still has to be there as nodes.
#[test]
fn a_new_layer_two_above_the_tree() {
    let l0root = "bafyreidfcktqnfmykz2ps3dbul35pepleq7kvv526g47xahuz3rqtptmky";
    let l2root = "bafyreiavxaxdz7o7rbvr3zg2liox2yww46t7g6hkehx4i4h3lwudly7dhy";
    let l2root2 = "bafyreig4jv3vuajbsybhyvb7gggvpwh2zszwfyttjrj6qwvcsp24h6popu";

    let mut tree = Tree::new();
    tree.add("com.example.record/3jqfcqzm3ft2j", 0); // A
    tree.add("com.example.record/3jqfcqzm3fz2j", 0); // C
    tree.expect(2, 0, l0root);

    // B is two layers above
    tree.add("com.example.record/3jqfcqzm3fx2j", 2);
    tree.expect(3, 2, l2root);

    tree.delete("com.example.record/3jqfcqzm3fx2j");
    tree.expect(2, 0, l0root);

    // B again, and D on the layer between
    tree.add("com.example.record/3jqfcqzm3fx2j", 2);
    tree.add("com.example.record/3jqfcqzm4fd2j", 1);
    tree.expect(4, 2, l2root2);

    tree.delete("com.example.record/3jqfcqzm4fd2j");
    tree.expect(3, 2, l2root);
}

// --- MST Interop Allowable Keys ------------------------------------------------
//
// The reference tries each key with `mst.add`, which holds it to
// `isValidMstKey`. That is the rule `mst::validate_mst_key` ports: the rule
// a tree is read by. `mst::validate_record_path` is the stricter rule a
// repo writes by (the collection is an NSID, the record key follows the
// record-key syntax), so it refuses everything refused here and more. A key
// refused here is also refused by `mst::build`, which is asserted too.

fn refused(key: &str) {
    assert!(mst::validate_mst_key(key).is_err(), "accepted {key:?}");
    assert!(mst::validate_record_path(key).is_err(), "written {key:?}");
    let leaf: Cid = LEAF.parse().unwrap();
    let entries = BTreeMap::from([(key.to_owned(), leaf)]);
    assert!(
        mst::build(&mut MemoryBlockStore::new(), &entries).is_err(),
        "built a tree holding {key:?}"
    );
}

fn allowed(key: &str) {
    assert!(mst::validate_mst_key(key).is_ok(), "refused {key:?}");
    let leaf: Cid = LEAF.parse().unwrap();
    let entries = BTreeMap::from([(key.to_owned(), leaf)]);
    assert!(
        mst::build(&mut MemoryBlockStore::new(), &entries).is_ok(),
        "no tree holding {key:?}"
    );
}

/// Ports `rejects the empty key`.
#[test]
fn the_empty_key_is_refused() {
    refused("");
}

/// Ports `rejects a key with no collection`.
#[test]
fn a_key_with_no_collection_is_refused() {
    refused("asdf");
}

/// Ports `rejects a key with a nested collection`.
#[test]
fn a_key_with_a_nested_collection_is_refused() {
    refused("nested/collection/asdf");
}

/// Ports `rejects on empty coll or rkey`.
#[test]
fn an_empty_collection_or_record_key_is_refused() {
    refused("coll/");
    refused("/rkey");
}

/// Ports `rejects non-ascii chars`.
#[test]
fn non_ascii_keys_are_refused() {
    refused("coll/jalapeñoA");
    refused("coll/coöperative");
    refused("coll/abc💩");
}

/// Ports `rejects ascii that we dont support`.
#[test]
fn unsupported_ascii_is_refused() {
    refused("coll/key$");
    refused("coll/key%");
    refused("coll/key(");
    refused("coll/key)");
    refused("coll/key+");
    refused("coll/key=");
    refused("coll/@handle");
    refused("coll/any space");
    refused("coll/#extra");
    refused("coll/any+space");
    refused("coll/number[3]");
    refused("coll/number(3)");
    refused("coll/dHJ1ZQ==");
    refused("coll/\"quote\"");
}

/// Ports `rejects keys over 1024 chars`. The reference's key is `coll/`
/// and then the same 252 characters five times over, 1265 in all; it is
/// built that way here and its length checked.
#[test]
fn a_key_over_1024_bytes_is_refused() {
    let unit = concat!(
        "asdofiupoiwqeurfpaosidfuapsodirupasoirupasoeiruaspeoriuaspeoriu",
        "2p3o4iu1pqw3oiuaspdfoiuaspdfoiuasdfpoiasdufpwoieruapsdofiuaspdf",
        "oiuasdpfoiausdfpoasidfupasodifuaspdofiuasdpfoiasudfpoasidfuapso",
        "dfiuasdpfoiausdfpoasidufpasodifuapsdofiuasdpofiuasdfpoaisdufpao",
    );
    assert_eq!(unit.len(), 252);
    let key = format!("coll/{}", unit.repeat(5));
    assert_eq!(key.len(), 1265);
    refused(&key);

    // The boundary itself is not in the reference's tests; it is its rule
    // (`str.length <= 1024` in `isValidMstKey`): 1024 is the longest key a
    // tree may hold.
    allowed(&key[..1024]);
    refused(&key[..1025]);
}

/// Ports `allows valid keys`.
#[test]
fn valid_keys_are_allowed() {
    allowed("coll/3jui7kd54zh2y");
    allowed("coll/self");
    allowed("coll/example.com");
    allowed("com.example/rkey");
    allowed("coll/~1.2-3_");
    allowed("coll/dHJ1ZQ");
    allowed("coll/pre:fix");
    allowed("coll/_");
}
