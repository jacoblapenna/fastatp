//! Properties of the code that reads foreign bytes.
//!
//! Each says something that must hold for every input, and is tried on
//! inputs drawn at random: bytes of no shape at all, and well-formed
//! bytes with a little damage, which get much further into a reader
//! before it gives up. `PROPTEST_CASES` sets how many of each.

use std::collections::BTreeMap;

use fastatp_core::car::{decode_car, encode_car};
use fastatp_core::cid::Cid;
use fastatp_core::commit::Commit;
use fastatp_core::crypto::{AnyPublicKey, Curve, PrivateKey, SoftwareSigner};
use fastatp_core::dagcbor::{self, Value};
use fastatp_core::mst::{self, MemoryBlockStore};
use fastatp_core::repo::{self, Proof, Repo};
use fastatp_core::sync::{self, Event};
use fastatp_core::tid::TidClock;
use fastatp_core::varint;
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;

const DID: &str = "did:web:props.example";
const NOTE: &str = "com.example.note";

// --- what is drawn -------------------------------------------------------------

fn cid() -> impl Strategy<Value = Cid> {
    (any::<bool>(), vec(any::<u8>(), 0..24)).prop_map(|(cbor, seed)| {
        if cbor {
            Cid::from_dag_cbor(&seed)
        } else {
            Cid::from_raw(&seed)
        }
    })
}

/// Any value of the data model, nested a few layers.
fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::Integer),
        ".{0,12}".prop_map(Value::String),
        vec(any::<u8>(), 0..24).prop_map(Value::Bytes),
        cid().prop_map(Value::Link),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..6).prop_map(Value::Array),
            btree_map(".{0,6}", inner, 0..6)
                .prop_map(|entries| Value::Map(entries.into_iter().collect())),
        ]
    })
}

/// Bytes with a little damage: some changed, one run cut out or cut off.
fn damaged(whole: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    let len = whole.len().max(1);
    (
        vec((0..len, any::<u8>()), 0..4),
        // the cut may run to the very end: a reader is also handed bytes
        // that stop early
        prop::option::of((0..len, 0..=len)),
    )
        .prop_map(move |(changes, cut)| {
            let mut bytes = whole.clone();
            for (at, byte) in changes {
                if let Some(slot) = bytes.get_mut(at) {
                    *slot = byte;
                }
            }
            if let Some((from, to)) = cut {
                let (from, to) = (from.min(to), from.max(to).min(bytes.len()));
                if from < to {
                    bytes.drain(from..to);
                }
            }
            bytes
        })
}

fn record_keys() -> impl Strategy<Value = BTreeMap<String, u8>> {
    btree_map("[a-z0-9]{1,8}", any::<u8>(), 1..40)
}

/// A note no other key holds: two records with one CID are one block, and
/// a proof that carries it honestly witnesses both paths.
fn note(rkey: &str, tag: u8) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("at", Value::from(rkey)),
        ("n", Value::Integer(i64::from(tag))),
    ])
}

/// A signed repo holding one note at each key, and the key that verifies it.
fn signed_repo(keys: &BTreeMap<String, u8>) -> (Repo<SoftwareSigner>, AnyPublicKey) {
    let order: Vec<String> = keys.keys().cloned().collect();
    written_in(keys, &order)
}

/// The same repo, its records written one commit each in `order`.
fn written_in(
    keys: &BTreeMap<String, u8>,
    order: &[String],
) -> (Repo<SoftwareSigner>, AnyPublicKey) {
    let signer = SoftwareSigner::new(PrivateKey::generate(Curve::K256));
    let public = signer.public_key();
    let repo = pollster::block_on(async {
        let mut repo = Repo::create(
            DID.to_owned(),
            signer,
            Box::new(MemoryBlockStore::new()),
            Box::new(TidClock::random()),
        )
        .await
        .unwrap();
        for rkey in order {
            repo.put_record(NOTE, rkey, note(rkey, keys[rkey]))
                .await
                .unwrap();
        }
        repo
    });
    (repo, public)
}

/// Nothing a reader is handed may panic it; what it answers is not the
/// point here.
fn read_everything(bytes: &[u8]) {
    let _ = dagcbor::decode(bytes);
    let _ = dagcbor::decode_first(bytes);
    let _ = varint::decode(bytes, 0);
    let _ = Cid::from_bytes(bytes);
    let _ = Commit::from_dag_cbor(bytes);
    let _ = decode_car(bytes);
    let _ = repo::read_car(bytes, None);
    let _ = Proof::open(bytes).map(|proof| proof.record(None));
    let _ = Event::open_checkpoint(bytes).map(|event| event.load());
    if let Ok((_, body)) = sync::decode_frame(bytes) {
        let _ = Event::open_commit(&body);
        let _ = Event::open_sync(&body);
        let _ = sync::verify_commit_inversion(&body);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = Cid::parse(text);
    }
}

// --- the properties ------------------------------------------------------------

proptest! {
    // a failure is reported with its input; nothing is written beside the tests
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    /// DAG-CBOR has one form of everything: bytes that decode are the
    /// bytes the value encodes to.
    #[test]
    fn bytes_that_decode_are_the_canonical_bytes(bytes in vec(any::<u8>(), 0..64)) {
        if let Ok(value) = dagcbor::decode(&bytes) {
            prop_assert_eq!(dagcbor::encode(&value).unwrap(), bytes);
        }
    }

    /// The same, starting from a real encoding with a little damage, which
    /// reaches the nested readers random bytes rarely do.
    #[test]
    fn damaged_encodings_decode_canonically_or_not_at_all(
        bytes in value().prop_flat_map(|v| damaged(dagcbor::encode(&v).unwrap()))
    ) {
        if let Ok(value) = dagcbor::decode(&bytes) {
            prop_assert_eq!(dagcbor::encode(&value).unwrap(), bytes);
        }
    }

    #[test]
    fn a_value_survives_the_round_trip(value in value()) {
        let bytes = dagcbor::encode(&value).unwrap();
        prop_assert_eq!(dagcbor::decode(&bytes).unwrap(), value);
    }

    /// A varint is read in one spelling: the one it is written in.
    #[test]
    fn a_varint_that_reads_is_the_one_that_is_written(bytes in vec(any::<u8>(), 0..12)) {
        if let Ok((number, end)) = varint::decode(&bytes, 0) {
            prop_assert_eq!(varint::encode(number), &bytes[..end]);
        }
    }

    /// One CID, one byte string.
    #[test]
    fn a_cid_that_reads_is_its_own_bytes(
        bytes in cid().prop_flat_map(|c| damaged(c.to_bytes()))
    ) {
        if let Ok(cid) = Cid::from_bytes(&bytes) {
            prop_assert_eq!(cid.to_bytes(), bytes);
            prop_assert_eq!(Cid::parse(&cid.to_string()).unwrap(), cid);
        }
    }

    #[test]
    fn no_reader_panics_on_bytes_of_no_shape(bytes in vec(any::<u8>(), 0..256)) {
        read_everything(&bytes);
    }

    /// A commit that is read is exactly the block that was signed.
    #[test]
    fn a_commit_that_reads_is_its_own_block(
        bytes in (cid(), "[a-z2-7]{13}", vec(any::<u8>(), 0..70)).prop_flat_map(|(data, rev, sig)| {
            let commit = Value::map(vec![
                ("did", Value::from(DID)),
                ("rev", Value::String(rev)),
                ("data", Value::Link(data)),
                ("prev", Value::Null),
                ("version", Value::Integer(3)),
                ("sig", Value::Bytes(sig)),
            ]);
            damaged(dagcbor::encode(&commit).unwrap())
        })
    ) {
        if let Ok(commit) = Commit::from_dag_cbor(&bytes) {
            prop_assert_eq!(commit.to_dag_cbor(), bytes);
        }
    }

    /// The tree is a function of what it holds: the order things went in
    /// does not show in its root.
    #[test]
    fn a_tree_root_does_not_depend_on_the_order_of_writes(
        (keys, order) in record_keys().prop_flat_map(|keys| {
            let names: Vec<String> = keys.keys().cloned().collect();
            (Just(keys), Just(names).prop_shuffle())
        })
    ) {
        let entries: BTreeMap<String, Cid> = keys
            .iter()
            .map(|(rkey, tag)| (format!("{NOTE}/{rkey}"), Cid::from_dag_cbor(&[*tag])))
            .collect();
        let mut store = MemoryBlockStore::new();
        let built = mst::build(&mut store, &entries).unwrap();
        prop_assert_eq!(&mst::load(&store, &built).unwrap(), &entries);

        // the same records, written one commit at a time in another order
        let (repo, _) = written_in(&keys, &order);
        let (other, _) = signed_repo(&keys);
        prop_assert_eq!(repo.root(), other.root());
    }

    /// A repo CAR with a little damage is refused, or is read as exactly
    /// the repo that was signed; no reader panics.
    #[test]
    fn a_damaged_repo_car_is_refused_or_is_the_signed_repo(
        (held, public, bytes) in record_keys().prop_flat_map(|keys| {
            let (repo, public) = signed_repo(&keys);
            let held: BTreeMap<String, Cid> = repo
                .list_records(NOTE)
                .into_iter()
                .map(|(rkey, cid)| (format!("{NOTE}/{rkey}"), cid))
                .collect();
            (Just(held), Just(public), damaged(repo.export_car().unwrap()))
        })
    ) {
        read_everything(&bytes);
        // with the signature checked, what is read is what was signed:
        // every record, each with its block
        if let Ok((_, entries, blocks)) = repo::read_car(&bytes, Some(&public)) {
            prop_assert_eq!(&entries, &held);
            for cid in entries.values() {
                prop_assert!(blocks.iter().any(|(have, _)| have == cid));
            }
        }
        if let Ok((roots, blocks)) = decode_car(&bytes) {
            // what a CAR reader hands on, a CAR writer writes back
            prop_assert_eq!(decode_car(&encode_car(&roots, &blocks)).unwrap(), (roots, blocks));
        }
    }

    /// A proof with a block left out is refused, or still proves the same
    /// record: it never proves another.
    #[test]
    fn a_proof_with_a_block_left_out_proves_nothing_else(
        (keys, pick, dropped) in (record_keys(), any::<prop::sample::Index>(), any::<prop::sample::Index>())
    ) {
        let (repo, public) = signed_repo(&keys);
        let rkey = keys.keys().nth(pick.index(keys.len())).unwrap();
        let path = format!("{NOTE}/{rkey}");
        let proof = repo.prove(NOTE, rkey).unwrap();
        let whole = repo::verify_proof(&proof, &public, None).unwrap();
        prop_assert_eq!(format!("{}/{}", whole.collection, whole.rkey), path.clone());

        let (roots, mut blocks) = decode_car(&proof).unwrap();
        blocks.remove(dropped.index(blocks.len()));
        let fewer = encode_car(&roots, &blocks);
        for asked in [None, Some(path.as_str())] {
            if let Ok(read) = repo::verify_proof(&fewer, &public, asked) {
                prop_assert_eq!(&read.record_cid, &whole.record_cid);
                prop_assert_eq!(&read.rkey, &whole.rkey);
            }
        }
    }

    /// No small change to a proof makes it prove a record the signer did
    /// not sign: what verifies is still a record of the repo, at its path.
    #[test]
    fn a_damaged_proof_proves_only_what_was_signed(
        (keys, pick, changes) in (
            record_keys(),
            any::<prop::sample::Index>(),
            vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
        )
    ) {
        let (repo, public) = signed_repo(&keys);
        let rkey = keys.keys().nth(pick.index(keys.len())).unwrap();
        let mut proof = repo.prove(NOTE, rkey).unwrap();
        for (at, byte) in &changes {
            let at = at.index(proof.len());
            proof[at] = *byte;
        }
        read_everything(&proof);
        if let Ok(read) = repo::verify_proof(&proof, &public, None) {
            // still the record the proof was made for, at its path
            prop_assert_eq!(read.collection.as_str(), NOTE);
            prop_assert_eq!(&read.rkey, rkey);
            let held = repo.get_record(NOTE, rkey).unwrap();
            prop_assert_eq!(held, Some(read.record));
        }
    }
}
