//! Vectors generated from the TypeScript reference (`@atproto/repo`) and
//! vendored from the shrike project under `tests/vectors/shrike/` (see
//! `tests/vectors/PROVENANCE.md`): covering proofs, commits applied to
//! repos, record proofs with the reference verifier's verdicts, four real
//! firehose `#commit` events, and the RFC 8949 CBOR corpus.
//!
//! Every expected value here is read from those files, or, where a file
//! carries none, copied from shrike's own test of the same file and marked
//! so. None was computed by FastATP.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::de::DeserializeOwned;
use serde::Deserialize;

use fastatp_core::car;
use fastatp_core::cid::Cid;
use fastatp_core::crypto::{decode_did_key, AnyPublicKey, Curve, PrivateKey, SoftwareSigner};
use fastatp_core::dagcbor::{self, DagCborError, Value};
use fastatp_core::mst::{self, Change, MemoryBlockStore, MstError};
use fastatp_core::repo::{verify_proof, Proof, ProofError, Repo, RepoError, WriteOp};
use fastatp_core::sync::{verify_commit_inversion, Event, Kind, SyncError};
use fastatp_core::tid::TidClock;

mod common;

fn read<T: DeserializeOwned>(name: &str) -> T {
    let path = common::vectors_dir().join("shrike").join(name);
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Standard base64, with or without its padding.
fn b64(s: &str) -> Vec<u8> {
    data_encoding::BASE64_NOPAD
        .decode(s.trim_end_matches('=').as_bytes())
        .unwrap()
}

fn cid(s: &str) -> Cid {
    s.parse().unwrap()
}

fn sorted_strings<'a>(cids: impl IntoIterator<Item = &'a Cid>) -> Vec<String> {
    let set: BTreeSet<String> = cids.into_iter().map(Cid::to_string).collect();
    set.into_iter().collect()
}

/// The blocks of a CAR as a store, and its roots.
fn car_store(data: &[u8]) -> (Vec<Cid>, MemoryBlockStore) {
    let (roots, blocks) = car::decode_car(data).unwrap();
    (roots, blocks.into_iter().collect())
}

// --- commit_vectors.json ---------------------------------------------------------
//
// Written by shrike's `scripts/repo-commit-vectors.mjs`, which drives the
// reference's `MST`, `Repo.formatCommit`, `getRecords`, `verifyProofs` and
// `verifyRecords`.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommitVectors {
    /// The record CID every key of a covering-proof tree holds.
    leaf: String,
    covering_proofs: Vec<CoveringTree>,
    commits: Vec<CommitCase>,
    multi_proofs: Vec<MultiProof>,
}

#[derive(Deserialize)]
struct CoveringTree {
    name: String,
    keys: Vec<String>,
    root: String,
    probes: Vec<CoveringProbe>,
}

#[derive(Deserialize)]
struct CoveringProbe {
    key: String,
    /// The CIDs `MST.getCoveringProof(key)` answered with.
    proof: Vec<String>,
}

/// Each tree builds to the reference's root, and the covering proof of each
/// probe key, present in the tree or not, is exactly the reference's set of
/// nodes.
#[test]
fn covering_proofs_match_the_reference() {
    let v: CommitVectors = read("repo_proofs/commit_vectors.json");
    let leaf = cid(&v.leaf);
    let (mut trees, mut probes) = (0, 0);
    for tree in &v.covering_proofs {
        let entries: BTreeMap<String, Cid> = tree
            .keys
            .iter()
            .map(|key| (key.clone(), leaf.clone()))
            .collect();
        let mut store = MemoryBlockStore::new();
        let root = mst::build(&mut store, &entries).unwrap();
        assert_eq!(root.to_string(), tree.root, "{}", tree.name);
        trees += 1;
        for probe in &tree.probes {
            let got = mst::covering_proof(&store, &root, &probe.key).unwrap();
            let mut want = probe.proof.clone();
            want.sort();
            assert_eq!(sorted_strings(&got), want, "{}: {}", tree.name, probe.key);
            probes += 1;
        }
    }
    // the file as vendored; a refreshed file that changes these is noticed
    assert_eq!((trees, probes), (8, 350));
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommitCase {
    name: String,
    /// The whole repo before the writes (`getFullRepo`), base64.
    car: String,
    data_before: String,
    writes: Vec<Write>,
    /// `"error"` when the reference refused the batch, or what it committed.
    expect: serde_json::Value,
}

#[derive(Deserialize)]
struct Write {
    action: String,
    /// `collection/rkey`.
    key: String,
    /// What the written record holds in its `v` field; null for a delete.
    v: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExpectedCommit {
    /// The tree root the new commit signs.
    data_after: String,
    /// Tree nodes and records new in the commit, the commit block left out.
    new_blocks: Vec<String>,
    /// `new_blocks` and the covering proof of every written key: what the
    /// reference sends on the firehose. The commit block is left out.
    relevant_blocks: Vec<String>,
    /// Tree nodes of the old tree that the new tree does not hold.
    removed_mst: Vec<String>,
    /// The net change to each path, sorted by path.
    ops: Vec<ExpectedOp>,
}

#[derive(Deserialize, Debug, PartialEq)]
struct ExpectedOp {
    action: String,
    key: String,
    cid: Option<String>,
    /// The record replaced or removed; null for a create.
    prev: Option<String>,
}

/// The record the generator writes at a path: `recordFor` in the script.
fn commit_record(collection: &str, rkey: &str, v: i64) -> Value {
    Value::map(vec![
        ("$type", Value::String(collection.into())),
        ("rkey", Value::String(rkey.into())),
        ("v", Value::Integer(v)),
    ])
}

fn write_ops(case: &CommitCase) -> Vec<WriteOp> {
    case.writes
        .iter()
        .map(|write| {
            let (collection, rkey) = write.key.split_once('/').unwrap();
            let record = || commit_record(collection, rkey, write.v.unwrap());
            match write.action.as_str() {
                "create" => WriteOp::create(collection, rkey, record()),
                "update" => WriteOp::update(collection, rkey, record()),
                "delete" => WriteOp::delete(collection, rkey),
                other => panic!("{}: unknown action {other}", case.name),
            }
        })
        .collect()
}

/// A repo loaded from the reference's CAR, the same writes applied, gives
/// the commit the reference gave: the same tree root, the same ops, the
/// same new blocks; and a batch the reference refused is refused.
///
/// The commit itself cannot match (its rev and signature are this repo's
/// own), so every comparison leaves the commit block out, as the file does.
///
/// Two of the file's fields are not on a `CommitEvent`, and are compared
/// through the tree functions instead of through private state:
/// `relevantBlocks` is rebuilt as the event's blocks and
/// `mst::covering_proof` of every written key over the new tree, and
/// `removedMst` as the nodes of the old tree missing from the new one.
#[test]
fn commits_match_the_reference() {
    let v: CommitVectors = read("repo_proofs/commit_vectors.json");
    let (mut committed, mut refused) = (0, 0);
    for case in &v.commits {
        let name = &case.name;
        let car_before = b64(&case.car);
        let (_, store_before) = car_store(&car_before);
        let signer = SoftwareSigner::new(PrivateKey::generate(Curve::K256));
        let mut repo =
            Repo::from_car(&car_before, signer, Box::new(TidClock::new(0)), None).unwrap();
        let root_before = repo.root().clone();
        assert_eq!(root_before.to_string(), case.data_before, "{name}");
        let (head_before, rev_before) = (repo.commit_cid().clone(), repo.rev().to_owned());

        let writes = write_ops(case);
        if case.expect == "error" {
            let error = pollster::block_on(repo.apply_writes(writes)).unwrap_err();
            assert!(
                matches!(error, RepoError::RecordExists(_) | RepoError::NoRecord(_)),
                "{name}: {error:?}"
            );
            // a refused batch leaves the repo where it was
            assert_eq!(repo.commit_cid(), &head_before, "{name}");
            assert_eq!(repo.root(), &root_before, "{name}");
            refused += 1;
            continue;
        }
        let expect: ExpectedCommit = serde_json::from_value(case.expect.clone()).unwrap();
        let event = if writes.is_empty() {
            // The reference commits an empty batch; `apply_writes` refuses
            // one, and `recommit` is how this repo signs afresh over the
            // same tree.
            pollster::block_on(repo.recommit()).unwrap()
        } else {
            pollster::block_on(repo.apply_writes(writes)).unwrap()
        };

        assert_eq!(event.commit.data.to_string(), expect.data_after, "{name}");
        assert_eq!(repo.root().to_string(), expect.data_after, "{name}");
        assert_eq!(event.prev_data.as_ref(), Some(&root_before), "{name}");
        assert_eq!(event.since.as_deref(), Some(rev_before.as_str()), "{name}");

        // the file sorts its ops by path; the event keeps the writes' order
        let mut ops: Vec<ExpectedOp> = event
            .ops
            .iter()
            .map(|op| ExpectedOp {
                action: op.action.to_owned(),
                key: op.path.clone(),
                cid: op.cid.as_ref().map(Cid::to_string),
                prev: op.prev.as_ref().map(Cid::to_string),
            })
            .collect();
        ops.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(ops, expect.ops, "{name}: ops");

        let event_blocks: HashSet<Cid> = event
            .blocks
            .iter()
            .map(|(cid, _)| cid.clone())
            .filter(|cid| cid != &event.commit_cid)
            .collect();
        let (_, store_after) = car_store(&repo.export_car().unwrap());

        // The reference's new blocks hold a record only if the commit
        // leaves it in the tree. A `CommitEvent` also carries every record
        // the batch wrote and then replaced or deleted again, so those are
        // taken out before comparing: the rest must be the reference's set
        // exactly.
        let entries_after = mst::load(&store_after, repo.root()).unwrap();
        let superseded: HashSet<Cid> = case
            .writes
            .iter()
            .filter_map(|write| {
                let (collection, rkey) = write.key.split_once('/').unwrap();
                let record = commit_record(collection, rkey, write.v?);
                let written = Cid::from_dag_cbor(&dagcbor::encode(&record).unwrap());
                (entries_after.get(&write.key) != Some(&written)).then_some(written)
            })
            .collect();
        let event_blocks: HashSet<Cid> = event_blocks.difference(&superseded).cloned().collect();
        assert_eq!(
            sorted_strings(&event_blocks),
            expect.new_blocks,
            "{name}: new blocks"
        );

        let mut relevant = event_blocks.clone();
        for write in &case.writes {
            relevant.extend(mst::covering_proof(&store_after, repo.root(), &write.key).unwrap());
        }
        assert_eq!(
            sorted_strings(&relevant),
            expect.relevant_blocks,
            "{name}: relevant blocks"
        );

        let nodes_before = mst::node_cids(&store_before, &root_before).unwrap();
        let nodes_after = mst::node_cids(&store_after, repo.root()).unwrap();
        assert_eq!(
            sorted_strings(nodes_before.difference(&nodes_after)),
            expect.removed_mst,
            "{name}: removed tree nodes"
        );
        committed += 1;
    }
    assert_eq!((committed, refused), (20, 3));
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MultiProof {
    name: String,
    /// The DID the verifier was told to expect.
    did: String,
    /// The `did:key` the verifier was told to check the signature with.
    signing_key: String,
    /// A `getRecords` proof for several paths, base64.
    proof: String,
    claims: Vec<Claim>,
    /// `verifyProofs`: one verdict for each claim, or `"error"`.
    verified: serde_json::Value,
    /// `verifyRecords`: the records the proof holds, or `"error"`.
    records: serde_json::Value,
}

#[derive(Deserialize)]
struct Claim {
    /// `collection/rkey`.
    key: String,
    /// The record claimed to be at the path, or null for "nothing is there".
    cid: Option<String>,
}

/// How a vector's name says its verifier was set up: with the repo's own
/// DID and key (`ok`), with another key (`wrong_key`), or expecting another
/// DID (`wrong_did`).
fn variant(name: &str) -> &str {
    name.rsplit('/').next().unwrap()
}

/// Hold a proof's commit to the DID and key a vector names, as a caller
/// does before asking the proof anything. The core does not compare the
/// DID itself (the caller resolved the key for the DID it expects), so
/// "refused for the wrong DID" is that comparison, made here.
///
/// Answers whether the proof may be read further.
fn commit_is_trusted(name: &str, proof: &Proof, did: &str, key: &AnyPublicKey) -> bool {
    match variant(name) {
        "ok" => {
            assert_eq!(proof.commit.did, did, "{name}");
            assert!(proof.commit.verify(key), "{name}");
            true
        }
        "wrong_key" => {
            assert_eq!(proof.commit.did, did, "{name}");
            assert!(!proof.commit.verify(key), "{name}");
            false
        }
        "wrong_did" => {
            assert_ne!(proof.commit.did, did, "{name}");
            false
        }
        other => panic!("{name}: unknown variant {other}"),
    }
}

/// Every claim about a multi-record proof gets the reference's verdict.
///
/// A claim that names a record is checked with `Proof::record`. A claim of
/// absence (a null CID) is checked with `mst::get` over the proof's own
/// blocks, read out of the CAR here, since the core's verifier for an
/// absence is not on this branch. Where the reference answers `"error"` for
/// a proof whose commit it trusts, one of the claimed paths runs into a
/// block the proof did not bring, and that is what is asserted.
#[test]
fn multi_record_proofs_match_the_reference() {
    let v: CommitVectors = read("repo_proofs/commit_vectors.json");
    let (mut trusted, mut refused) = (0, 0);
    let (mut record_claims, mut absence_claims, mut unwitnessed) = (0, 0, 0);
    for case in &v.multi_proofs {
        let name = &case.name;
        let car = b64(&case.proof);
        let key = decode_did_key(&case.signing_key).unwrap();
        let proof = Proof::open(&car).unwrap();
        if !commit_is_trusted(name, &proof, &case.did, &key) {
            assert_eq!(case.verified, "error", "{name}");
            assert_eq!(case.records, "error", "{name}");
            if variant(name) == "wrong_key" {
                let refusal = verify_proof(&car, &key, None).unwrap_err();
                assert!(matches!(refusal, ProofError::SignatureInvalid), "{name}");
            }
            refused += 1;
            continue;
        }
        trusted += 1;
        let (_, store) = car_store(&car);

        // What each claim comes to, by the reference's rule: it follows
        // the path through the tree and, where a record is there, reads the
        // record's block. True, false, or None where the proof did not
        // bring a block that takes.
        let mut verdicts: Vec<Option<bool>> = Vec::new();
        for claim in &case.claims {
            let at = format!("{name}: {}", claim.key);
            let found = match mst::get(&store, &proof.commit.data, &claim.key) {
                Ok(found) => Some(found),
                Err(MstError::MissingBlock(_)) => None,
                Err(other) => panic!("{at}: {other}"),
            };
            // the verifier's own reading of the same path
            let witnessed = proof.record(Some(&claim.key));
            let verdict = match (found, &witnessed) {
                // nothing is at the path
                (Some(None), Err(ProofError::NotWitnessed(_))) => Some(claim.cid.is_none()),
                // a record is there, and the proof brought it
                (Some(Some(found)), Ok(record)) => {
                    assert_eq!(record.record_cid, found, "{at}");
                    Some(claim.cid.as_deref().map(cid) == Some(found))
                }
                // a record is there, and the proof did not bring it
                (Some(Some(_)), Err(ProofError::MissingRecordBlock)) => None,
                // the path runs into a tree node the proof did not bring
                (None, Err(ProofError::NotWitnessed(_))) => None,
                (found, witnessed) => panic!("{at}: {found:?}, {witnessed:?}"),
            };
            match (verdict, &claim.cid) {
                (None, _) => unwitnessed += 1,
                (Some(_), Some(_)) => record_claims += 1,
                (Some(_), None) => absence_claims += 1,
            }
            verdicts.push(verdict);
        }
        match &case.verified {
            serde_json::Value::Array(want) => {
                let want: Vec<Option<bool>> = want.iter().map(|b| b.as_bool()).collect();
                assert_eq!(verdicts, want, "{name}");
            }
            error => {
                assert_eq!(error, "error", "{name}");
                assert!(verdicts.contains(&None), "{name}: {verdicts:?}");
            }
        }

        // `verifyRecords` lists the records a proof holds: each is
        // witnessed at its path, and the proof holds no other
        let want: BTreeMap<String, Cid> = case
            .records
            .as_array()
            .unwrap_or_else(|| panic!("{name}: records"))
            .iter()
            .map(|r| {
                (
                    r["key"].as_str().unwrap().to_owned(),
                    cid(r["cid"].as_str().unwrap()),
                )
            })
            .collect();
        for (path, record_cid) in &want {
            let record = proof.record(Some(path)).unwrap();
            assert_eq!(&record.record_cid, record_cid, "{name}: {path}");
        }
        let held: BTreeMap<String, Cid> = mst::load_partial(&store, &proof.commit.data)
            .unwrap()
            .into_iter()
            .filter(|(_, record_cid)| store.blocks().contains_key(record_cid))
            .collect();
        assert_eq!(held, want, "{name}: records held");
    }
    assert_eq!((trusted, refused), (16, 32));
    assert_eq!((record_claims, absence_claims, unwitnessed), (64, 64, 5));
}

// --- ts_vectors.json -------------------------------------------------------------
//
// Written by shrike's `scripts/repo-proof-vectors.mjs`: single-record proofs
// served as a PDS serves `com.atproto.sync.getRecord`, with the verdict of
// the reference's `verifyProofs`.

#[derive(Deserialize)]
struct ProofVectors {
    /// The collection every case's record key is in.
    collection: String,
    cases: Vec<ProofCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProofCase {
    name: String,
    /// The DID the verifier was told to expect.
    did: String,
    /// The `did:key` the verifier was told to check the signature with.
    signing_key: String,
    rkey: String,
    /// The tree root of the repo the proof was served from.
    data_cid: String,
    proof: String,
    /// The record's CID, null for a proven absence, or `"error"`.
    expect: Option<String>,
}

/// The record the generator wrote at a record key: `recordFor` in the script.
fn schema_record(collection: &str, rkey: &str) -> Value {
    Value::map(vec![
        ("$type", Value::String(collection.into())),
        ("lexicon", Value::Integer(1)),
        ("id", Value::String(rkey.into())),
        ("defs", Value::map(Vec::<(String, Value)>::new())),
    ])
}

/// Every proof of a record the reference verified verifies here, to the
/// same record CID at the same path, under the same tree root.
#[test]
fn record_proofs_from_the_reference_verify() {
    let v: ProofVectors = read("repo_proofs/ts_vectors.json");
    let mut ran = 0;
    for case in &v.cases {
        let Some(expect) = &case.expect else { continue };
        if variant(&case.name) != "ok" {
            continue;
        }
        let name = &case.name;
        let car = b64(&case.proof);
        let key = decode_did_key(&case.signing_key).unwrap();
        let path = format!("{}/{}", v.collection, case.rkey);

        let proof = Proof::open(&car).unwrap();
        assert!(commit_is_trusted(name, &proof, &case.did, &key), "{name}");
        assert_eq!(proof.commit.data.to_string(), case.data_cid, "{name}");
        let record = proof.record(Some(&path)).unwrap();
        assert_eq!(&record.record_cid.to_string(), expect, "{name}");
        assert_eq!(record.did, case.did, "{name}");
        assert_eq!(
            (record.collection.as_str(), record.rkey.as_str()),
            (v.collection.as_str(), case.rkey.as_str()),
            "{name}"
        );
        assert_eq!(
            record.record,
            schema_record(&v.collection, &case.rkey),
            "{name}"
        );

        // the one call does the same, and with no path finds the same
        // record: it is the only one the proof brought
        for asked in [Some(path.as_str()), None] {
            let record = verify_proof(&car, &key, asked).unwrap();
            assert_eq!(&record.record_cid.to_string(), expect, "{name}");
        }
        ran += 1;
    }
    assert_eq!(ran, 20);
}

/// Every proof the reference refused is refused: checked with another key
/// the signature fails, and checked for another DID the commit is not that
/// DID's.
#[test]
fn record_proofs_the_reference_refused_are_refused() {
    let v: ProofVectors = read("repo_proofs/ts_vectors.json");
    let (mut wrong_key, mut wrong_did) = (0, 0);
    for case in &v.cases {
        let name = &case.name;
        if variant(name) == "ok" {
            assert_ne!(case.expect.as_deref(), Some("error"), "{name}");
            continue;
        }
        assert_eq!(case.expect.as_deref(), Some("error"), "{name}");
        let car = b64(&case.proof);
        let key = decode_did_key(&case.signing_key).unwrap();
        let proof = Proof::open(&car).unwrap();
        assert!(!commit_is_trusted(name, &proof, &case.did, &key), "{name}");
        if variant(name) == "wrong_key" {
            let path = format!("{}/{}", v.collection, case.rkey);
            let refusal = verify_proof(&car, &key, Some(&path)).unwrap_err();
            assert!(matches!(refusal, ProofError::SignatureInvalid), "{name}");
            wrong_key += 1;
        } else {
            wrong_did += 1;
        }
    }
    assert_eq!((wrong_key, wrong_did), (50, 50));
}

/// The thirty proofs of absence, as far as this branch can read them: the
/// commit is the repo's and is signed, and the path, followed through the
/// proof's own blocks, ends with nothing there. The blocks are read out of
/// the CAR here; the core's own verifier for an absence is the test below.
#[test]
fn absent_paths_end_at_nothing_in_the_reference_proofs() {
    let v: ProofVectors = read("repo_proofs/ts_vectors.json");
    let mut ran = 0;
    for case in &v.cases {
        if case.expect.is_some() {
            continue;
        }
        let name = &case.name;
        let car = b64(&case.proof);
        let key = decode_did_key(&case.signing_key).unwrap();
        let path = format!("{}/{}", v.collection, case.rkey);

        let proof = Proof::open(&car).unwrap();
        assert!(commit_is_trusted(name, &proof, &case.did, &key), "{name}");
        assert_eq!(proof.commit.data.to_string(), case.data_cid, "{name}");
        let (_, store) = car_store(&car);
        assert_eq!(
            mst::get(&store, &proof.commit.data, &path).unwrap(),
            None,
            "{name}"
        );
        // and no record is witnessed there
        assert!(
            matches!(proof.record(Some(&path)), Err(ProofError::NotWitnessed(_))),
            "{name}"
        );
        ran += 1;
    }
    assert_eq!(ran, 30);
}

/// Every proof of absence the reference verified verifies here: nothing is
/// at the path under the signed tree root.
#[test]
fn absence_proofs_from_the_reference_verify() {
    use fastatp_core::repo::VerifiedAbsence;

    let v: ProofVectors = read("repo_proofs/ts_vectors.json");
    let mut ran = 0;
    for case in &v.cases {
        if case.expect.is_some() {
            continue;
        }
        let name = &case.name;
        let car = b64(&case.proof);
        let key = decode_did_key(&case.signing_key).unwrap();
        let path = format!("{}/{}", v.collection, case.rkey);

        let proof = Proof::open(&car).unwrap();
        assert!(commit_is_trusted(name, &proof, &case.did, &key), "{name}");
        assert_eq!(proof.commit.data.to_string(), case.data_cid, "{name}");
        let absence: Result<VerifiedAbsence, ProofError> = proof.absent(&path);
        assert!(absence.is_ok(), "{name}: {:?}", absence.err());
        ran += 1;
    }
    assert_eq!(ran, 30);

    // and a path that holds a record is not proved absent: the proof
    // shows the record there
    let mut present = 0;
    for case in &v.cases {
        if variant(&case.name) != "ok" || case.expect.is_none() {
            continue;
        }
        let path = format!("{}/{}", v.collection, case.rkey);
        let proof = Proof::open(&b64(&case.proof)).unwrap();
        assert!(
            matches!(proof.absent(&path), Err(ProofError::Present(at)) if at == path),
            "{}",
            case.name
        );
        present += 1;
    }
    assert_eq!(present, 20);
}

// --- firehose_commits/ -----------------------------------------------------------
//
// Four `#commit` events recorded from the network in February 2025, in the
// JSON form of the data model. shrike took them from indigo's test data.
// They predate `prevData`, and the files name no signing key, so there is
// no signature to check and no previous root in the event to compare with.
// The verdicts are the ones shrike's own test of these files asserts
// (`indigo_firehose_commits_invert` in its `tests/repo_commit_interop.rs`):
// for two, the root the ops invert to; for the other two, that the blocks
// sent are too few to invert at all.

/// (seq, the root shrike says the ops invert to, or None for "cannot")
const FIREHOSE_COMMITS: [(u64, Option<&str>); 4] = [
    (
        4623075231,
        Some("bafyreicfeeojgjj7gtgl6go25tk5jmcuoytjp5hhulbdd7gwzk7gtqw3ka"),
    ),
    (4621317030, None),
    (4621317332, None),
    (
        4621332152,
        Some("bafyreid4lxi7jmskjiigk6lfsmm55qmyy5zepfqlus5csbo37i4uc7drs4"),
    ),
];

/// The fields of a recorded event that a `#commit` body is read by, as a
/// data-model value: `{"$link": ...}` is a CID and `{"$bytes": ...}` bytes.
fn commit_body(event: &serde_json::Value, prev_data: Option<&Cid>) -> Value {
    let link = |v: &serde_json::Value| v["$link"].as_str().map(|s| Value::Link(cid(s)));
    let text = |v: &serde_json::Value| match v.as_str() {
        Some(s) => Value::String(s.to_owned()),
        None => Value::Null,
    };
    let ops = event["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| {
            let mut fields = vec![("action", text(&op["action"])), ("path", text(&op["path"]))];
            fields.push(("cid", link(&op["cid"]).unwrap_or(Value::Null)));
            if let Some(prev) = link(&op["prev"]) {
                fields.push(("prev", prev));
            }
            Value::map(fields)
        })
        .collect();
    let mut fields = vec![
        ("repo", text(&event["repo"])),
        ("rev", text(&event["rev"])),
        ("since", text(&event["since"])),
        ("seq", Value::Integer(event["seq"].as_i64().unwrap())),
        ("time", text(&event["time"])),
        ("commit", link(&event["commit"]).unwrap()),
        (
            "blocks",
            Value::Bytes(b64(event["blocks"]["$bytes"].as_str().unwrap())),
        ),
        ("ops", Value::Array(ops)),
    ];
    if let Some(prev_data) = prev_data {
        fields.push(("prevData", Value::Link(prev_data.clone())));
    }
    Value::map(fields)
}

/// The ops of a recorded event as the changes to invert.
fn commit_changes(event: &serde_json::Value) -> Vec<Change> {
    let link = |v: &serde_json::Value| v["$link"].as_str().map(cid);
    event["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| {
            let key = op["path"].as_str().unwrap().to_owned();
            let (cid, prev) = (link(&op["cid"]), link(&op["prev"]));
            match op["action"].as_str().unwrap() {
                "create" => Change::Create { key, cid },
                "update" => Change::Update { key, cid, prev },
                "delete" => Change::Delete { key, prev },
                other => panic!("unknown action {other}"),
            }
        })
        .collect()
}

/// Each recorded event opens to the commit it names, and its ops invert,
/// over only the blocks it carried, to the root shrike's test expects, or
/// cannot be inverted where shrike's test says they cannot.
#[test]
fn recorded_firehose_commits_invert_as_expected() {
    for (seq, inverted) in FIREHOSE_COMMITS {
        let recorded: serde_json::Value = read(&format!(
            "repo_proofs/firehose_commits/firehose_commit_{seq}.json"
        ));
        assert_eq!(recorded["seq"].as_u64(), Some(seq));
        let body = commit_body(&recorded, None);
        let event = Event::open_commit(&body).unwrap();
        assert_eq!(event.kind, Kind::Commit, "{seq}");
        assert_eq!(
            Some(event.commit.cid().to_string().as_str()),
            recorded["commit"]["$link"].as_str(),
            "{seq}"
        );
        assert_eq!(Some(event.commit.did.as_str()), recorded["repo"].as_str());
        assert_eq!(Some(event.commit.rev.as_str()), recorded["rev"].as_str());

        let store = MemoryBlockStore::from(event.blocks().clone());
        let got = mst::invert_changes(&store, &event.commit.data, &commit_changes(&recorded));
        let since = recorded["since"].as_str();
        match inverted {
            Some(root) => {
                let root = cid(root);
                assert_eq!(got.as_ref().ok(), Some(&root), "{seq}: {got:?}");
                // The event as recorded says what it follows and not what
                // tree it started from, which the verifier refuses to take
                // on trust.
                assert!(since.is_some(), "{seq}");
                assert!(
                    matches!(
                        verify_commit_inversion(&body),
                        Err(SyncError::SinceWithoutPrevData)
                    ),
                    "{seq}"
                );
                // Given the previous root an event of today would name, it
                // is verified whole.
                let named = commit_body(&recorded, Some(&root));
                assert_eq!(verify_commit_inversion(&named).unwrap(), Some(root));
                // and named any other root, it is refused
                let other = commit_body(&recorded, Some(&event.commit.data));
                assert!(
                    matches!(
                        verify_commit_inversion(&other),
                        Err(SyncError::InversionMismatch { .. })
                    ),
                    "{seq}"
                );
            }
            None => {
                assert!(got.is_err(), "{seq}: inverted to {got:?}");
                // whatever previous root it named, the blocks are too few
                let named = commit_body(&recorded, Some(&event.commit.data));
                assert!(
                    matches!(verify_commit_inversion(&named), Err(SyncError::Mst(_))),
                    "{seq}"
                );
            }
        }
    }
}

// --- cbor_rfc8949_vectors.json ---------------------------------------------------
//
// The RFC 8949 test corpus. Each vector's `flags` say what plain CBOR makes
// of it: `invalid` (not well-formed CBOR), `valid`, `canonical` (valid and
// in the deterministic encoding), and `float` beside those for a float.
// DAG-CBOR is stricter than CBOR, so it refuses everything CBOR refuses.

#[derive(Deserialize)]
struct CborVector {
    hex: String,
    flags: Vec<String>,
}

impl CborVector {
    fn is(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }

    fn bytes(&self) -> Vec<u8> {
        hex::decode(&self.hex).unwrap()
    }
}

/// Everything that is not CBOR is refused.
#[test]
fn invalid_cbor_is_refused() {
    let vectors: Vec<CborVector> = read("cbor_rfc8949_vectors.json");
    let mut ran = 0;
    for v in vectors.iter().filter(|v| v.is("invalid")) {
        assert!(dagcbor::decode(&v.bytes()).is_err(), "decoded {}", v.hex);
        ran += 1;
    }
    assert_eq!(ran, 693);
}

/// Why a vector that is good CBOR is still no value of the atproto data
/// model, which is narrower: no floats, integers that fit in 64 signed
/// bits, no tag but 42 (a CID), no simple value but true, false and null,
/// and map keys that are strings. A refusal for any other reason is not one
/// of the data model's rules, and fails the test that asks.
fn outside_the_data_model(refusal: &DagCborError) -> Option<&'static str> {
    match refusal {
        DagCborError::Float => Some("float"),
        DagCborError::IntegerRange => Some("integer"),
        DagCborError::BadTag(_) => Some("tag"),
        DagCborError::BadSimple(_) | DagCborError::ExtendedSimple => Some("simple"),
        DagCborError::NonStringKey => Some("map key"),
        _ => None,
    }
}

/// Every canonical vector either decodes and encodes back to its own bytes,
/// or is refused by a rule of the data model, never for its encoding. How
/// many fall each way is pinned, so a refreshed file that moves one is
/// noticed.
#[test]
fn canonical_cbor_round_trips_or_is_outside_the_data_model() {
    let vectors: Vec<CborVector> = read("cbor_rfc8949_vectors.json");
    let mut round_tripped = 0;
    let mut outside: BTreeMap<&str, usize> = BTreeMap::new();
    for v in vectors.iter().filter(|v| v.is("canonical")) {
        assert!(v.is("valid"), "{}", v.hex);
        let bytes = v.bytes();
        match dagcbor::decode(&bytes) {
            Ok(value) => {
                // the corpus's own word for a float is never taken for a value
                assert!(!v.is("float"), "decoded the float {}", v.hex);
                assert_eq!(dagcbor::encode(&value).unwrap(), bytes, "{}", v.hex);
                round_tripped += 1;
            }
            Err(refusal) => {
                let rule = outside_the_data_model(&refusal)
                    .unwrap_or_else(|| panic!("{} refused for its encoding: {refusal}", v.hex));
                *outside.entry(rule).or_default() += 1;
            }
        }
    }
    assert_eq!(round_tripped, 35);
    assert_eq!(
        outside,
        BTreeMap::from([
            ("float", 17),
            ("integer", 2),
            ("map key", 1),
            ("simple", 4),
            ("tag", 10),
        ])
    );
}

/// The vectors that are valid CBOR and not canonical (indefinite lengths,
/// and floats wider than they need be) are all refused: DAG-CBOR has one
/// encoding for a value, and a peer that took another would not agree with
/// its neighbours on the value's CID.
#[test]
fn cbor_that_is_valid_and_not_canonical_is_refused() {
    let vectors: Vec<CborVector> = read("cbor_rfc8949_vectors.json");
    let mut refused: BTreeMap<&str, usize> = BTreeMap::new();
    for v in &vectors {
        if !v.is("valid") || v.is("canonical") {
            continue;
        }
        let rule = match dagcbor::decode(&v.bytes()).expect_err(&v.hex) {
            DagCborError::IndefiniteLength => "indefinite length",
            DagCborError::Float => "float",
            other => panic!("{}: {other}", v.hex),
        };
        *refused.entry(rule).or_default() += 1;
    }
    assert_eq!(
        refused,
        BTreeMap::from([("float", 5), ("indefinite length", 11)])
    );
}
