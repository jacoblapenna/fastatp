//! A record proof checked against a resolved DID document: who signed it,
//! which keys may have, and what it carries.

use std::future::Future;

use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::proof::{self, Expect, ProofError, VerifyError};
use fastatp::repo::Repo;
use fastatp::resolver::{KeyResolver, ResolveError, Resolver};
use fastatp::storage::Storage;
use fastatp::BoxFuture;

const NOTE: &str = "com.example.note";
const ALICE: &str = "did:web:alice.example";

fn note(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from(text)),
    ])
}

fn run<T>(future: impl Future<Output = T>) -> T {
    pollster::block_on(future)
}

/// A resolver that knows one document, or none.
struct Directory(Option<Value>);

impl Resolver for Directory {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            self.0
                .clone()
                .ok_or(ResolveError::NoResolver(did.to_owned()))
        })
    }
}

fn document(did: &str, signing: &Signer, rotation: &[&Signer]) -> Value {
    let method = |fragment: &str, pen: &Signer| {
        Value::map(vec![
            ("id", Value::from(format!("{did}#{fragment}"))),
            ("type", Value::from("Multikey")),
            ("controller", Value::from(did)),
            ("publicKeyMultibase", Value::from(pen.multikey())),
        ])
    };
    // the signing key is listed last: #atproto is found wherever it sits
    let mut methods: Vec<Value> = rotation.iter().map(|pen| method("rotation", pen)).collect();
    methods.push(method("atproto", signing));
    Value::map(vec![
        ("id", Value::from(did)),
        ("verificationMethod", Value::Array(methods)),
        (
            "rotationKeys",
            Value::Array(
                rotation
                    .iter()
                    .map(|pen| Value::from(pen.did_key()))
                    .collect(),
            ),
        ),
    ])
}

/// Alice's repo with two notes, and the pen that signs it.
async fn alice() -> (Repo, Signer) {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let mut repo = Repo::create(ALICE, pen.clone(), Storage::memory())
        .await
        .unwrap();
    repo.put_record(NOTE, "one", note("one")).await.unwrap();
    repo.put_record(NOTE, "two", note("two")).await.unwrap();
    (repo, pen)
}

#[test]
fn a_proof_verifies_through_a_resolver_and_names_who_signed() {
    run(async {
        let (repo, pen) = alice().await;
        let cold = Signer::generate(SIGNING_ALGORITHM);
        let directory = Directory(Some(document(ALICE, &pen, &[&cold])));
        let mail = repo.prove(NOTE, "one").unwrap();

        let read = proof::verify(&mail, &directory, Expect::any())
            .await
            .unwrap();
        assert_eq!((read.did.as_str(), read.rev.as_str()), (ALICE, repo.rev()));
        assert_eq!(
            (read.collection.as_str(), read.rkey.as_str()),
            (NOTE, "one")
        );
        assert_eq!(read.record, note("one"));

        let expect = Expect::any().signer(ALICE).path("com.example.note/one");
        let read = proof::verify(&mail, &directory, expect).await.unwrap();
        assert_eq!(read.record, note("one"));

        // through a resolver held as a trait object, as an app holds one
        let held: Box<dyn Resolver> = Box::new(directory);
        assert!(proof::verify(&mail, held.as_ref(), Expect::any())
            .await
            .is_ok());
    });
}

#[test]
fn a_did_key_proof_needs_no_resolver_at_all() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let did = pen.did_key();
        let mut repo = Repo::create(&did, pen, Storage::memory()).await.unwrap();
        repo.put_record(NOTE, "one", note("one")).await.unwrap();
        let mail = repo.prove(NOTE, "one").unwrap();
        // a resolver that knows nobody is never asked
        let read = proof::verify(&mail, &Directory(None), Expect::any().signer(&did)).await;
        assert_eq!(read.unwrap().did, did);
    });
}

#[test]
fn the_wrong_signer_and_the_wrong_record_are_refused() {
    run(async {
        let (repo, pen) = alice().await;
        let directory = Directory(Some(document(ALICE, &pen, &[])));
        let mail = repo.prove(NOTE, "one").unwrap();

        let expect = Expect::any().signer("did:web:bob.example");
        let refused = proof::verify(&mail, &directory, expect).await.unwrap_err();
        assert!(matches!(refused, VerifyError::SignerMismatch { .. }));

        // the proof walks past a neighbour without carrying it
        let expect = Expect::any().path("com.example.note/two");
        let refused = proof::verify(&mail, &directory, expect).await.unwrap_err();
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::MissingRecordBlock | ProofError::NotWitnessed(_))
        ));
        let expect = Expect::any().path("com.example.note/absent");
        let refused = proof::verify(&mail, &directory, expect).await.unwrap_err();
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::NotWitnessed(_))
        ));
    });
}

#[test]
fn a_tampered_proof_is_refused_wherever_the_byte_is() {
    run(async {
        let (repo, pen) = alice().await;
        let directory = Directory(Some(document(ALICE, &pen, &[])));
        let mail = repo.prove(NOTE, "one").unwrap();
        for index in 0..mail.len() {
            let mut bent = mail.clone();
            bent[index] ^= 0x01;
            let read = proof::verify(&bent, &directory, Expect::any().signer(ALICE)).await;
            assert!(read.is_err(), "byte {index} changed and the proof held");
        }
    });
}

#[test]
fn only_a_current_signing_key_of_the_signers_own_document_counts() {
    run(async {
        let (repo, pen) = alice().await;
        let stranger = Signer::generate(SIGNING_ALGORITHM);
        let mail = repo.prove(NOTE, "one").unwrap();
        let check = |document: Option<Value>| {
            let mail = mail.clone();
            async move {
                proof::verify(&mail, &Directory(document), Expect::any())
                    .await
                    .unwrap_err()
            }
        };

        // rotated away
        let refused = check(Some(document(ALICE, &stranger, &[]))).await;
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::SignatureInvalid)
        ));
        // in the document, but as a rotation key
        let refused = check(Some(document(ALICE, &stranger, &[&pen]))).await;
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::SignatureInvalid)
        ));
        // nothing but rotation keys
        let refused = check(Some(document(ALICE, &pen, &[&pen]))).await;
        assert!(matches!(refused, VerifyError::BadDocument(_)));
        // the right key in somebody else's document
        let refused = check(Some(document("did:web:mallory.example", &pen, &[]))).await;
        assert!(matches!(refused, VerifyError::BadDocument(_)));
        // no document at all
        let refused = check(None).await;
        assert!(matches!(refused, VerifyError::Unresolved(_)));
    });
}

#[test]
fn verifying_crosses_threads() {
    fn send<T: Send>(_: &T) {}
    send(&proof::verify(b"", &KeyResolver, Expect::any()));
}

// --- a proof that a record is not there ---------------------------------------

/// A repo wide enough that its tree has more than one layer, so a proof
/// of absence carries a path and not only a root.
async fn wide() -> (Repo, Signer, Directory) {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let mut repo = Repo::create(ALICE, pen.clone(), Storage::memory())
        .await
        .unwrap();
    for index in 0..300 {
        let rkey = format!("n{index:04}");
        repo.put_record(NOTE, &rkey, note(&rkey)).await.unwrap();
    }
    let directory = Directory(Some(document(ALICE, &pen, &[])));
    (repo, pen, directory)
}

#[test]
fn a_record_that_is_gone_is_proved_gone_to_anyone() {
    run(async {
        let (mut repo, pen) = alice().await;
        let directory = Directory(Some(document(ALICE, &pen, &[])));
        repo.delete_record(NOTE, "one").await.unwrap();

        let gone = repo.prove_absent(NOTE, "one").unwrap();
        let expect = Expect::any().signer(ALICE);
        let absent = proof::verify_absent(&gone, "com.example.note/one", &directory, expect)
            .await
            .unwrap();
        assert_eq!(
            (absent.did.as_str(), absent.rev.as_str()),
            (ALICE, repo.rev())
        );
        assert_eq!(
            (absent.collection.as_str(), absent.rkey.as_str()),
            (NOTE, "one")
        );

        // a path nothing was ever written at is absent the same way
        let never = repo.prove_absent(NOTE, "never").unwrap();
        assert!(
            proof::verify_absent(&never, "com.example.note/never", &directory, expect)
                .await
                .is_ok()
        );
    });
}

#[test]
fn an_empty_repo_proves_any_path_absent() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let did = pen.did_key();
        let repo = Repo::create(&did, pen, Storage::memory()).await.unwrap();
        let gone = repo.prove_absent(NOTE, "one").unwrap();
        let absent = proof::verify_absent(
            &gone,
            "com.example.note/one",
            &Directory(None),
            Expect::any(),
        )
        .await
        .unwrap();
        assert_eq!(absent.did, did);
    });
}

#[test]
fn a_record_that_is_there_is_never_proved_gone() {
    run(async {
        let (repo, _, directory) = wide().await;
        // the repo will not make the proof
        assert!(matches!(
            repo.prove_absent(NOTE, "n0007"),
            Err(fastatp::repo::RepoError::RecordExists(path)) if path == "com.example.note/n0007"
        ));
        // a proof that the record is there says so when asked the other way
        let there = repo.prove(NOTE, "n0007").unwrap();
        let refused =
            proof::verify_absent(&there, "com.example.note/n0007", &directory, Expect::any())
                .await
                .unwrap_err();
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::Present(_))
        ));

        // and a proof that one path is absent proves no present path absent,
        // whichever nodes the two paths share
        let gone = repo.prove_absent(NOTE, "n0007x").unwrap();
        for index in 0..300 {
            let path = format!("com.example.note/n{index:04}");
            let refused = proof::verify_absent(&gone, &path, &directory, Expect::any())
                .await
                .unwrap_err();
            assert!(
                matches!(
                    refused,
                    VerifyError::Proof(ProofError::Present(_) | ProofError::AbsenceNotWitnessed(_))
                ),
                "{path}: {refused}"
            );
        }
    });
}

/// Leaving a block out must not be a way to say a record is gone: a path
/// that runs into a node the proof did not bring is an error, for a
/// record that is there and for one that is not.
#[test]
fn a_missing_block_is_never_read_as_absence() {
    run(async {
        let (repo, _, directory) = wide().await;
        for (made, path) in [
            (
                repo.prove_absent(NOTE, "n0150x").unwrap(),
                "com.example.note/n0150x",
            ),
            (repo.prove(NOTE, "n0150").unwrap(), "com.example.note/n0150"),
        ] {
            let (roots, blocks) = fastatp::car::decode_car(&made).unwrap();
            assert!(
                blocks.len() > 2,
                "the tree has one layer; the test proves nothing"
            );
            for dropped in 1..blocks.len() {
                let mut fewer = blocks.clone();
                let (gone, _) = fewer.remove(dropped);
                if gone == roots[0] {
                    continue;
                }
                let cut = fastatp::car::encode_car(&roots, &fewer);
                let read = proof::verify_absent(&cut, path, &directory, Expect::any()).await;
                match read {
                    Err(VerifyError::Proof(
                        ProofError::AbsenceNotWitnessed(_) | ProofError::Present(_),
                    )) => {}
                    other => panic!("block {dropped} left out of the proof for {path}: {other:?}"),
                }
            }
        }
    });
}

#[test]
fn a_proof_of_absence_is_held_to_its_signer_and_its_bytes() {
    run(async {
        let (repo, pen) = alice().await;
        let directory = Directory(Some(document(ALICE, &pen, &[])));
        let gone = repo.prove_absent(NOTE, "three").unwrap();
        let path = "com.example.note/three";

        let expect = Expect::any().signer("did:web:bob.example");
        let refused = proof::verify_absent(&gone, path, &directory, expect)
            .await
            .unwrap_err();
        assert!(matches!(refused, VerifyError::SignerMismatch { .. }));

        // the document names another key: the commit is not this DID's word
        let other = Signer::generate(SIGNING_ALGORITHM);
        let stranger = Directory(Some(document(ALICE, &other, &[])));
        let refused = proof::verify_absent(&gone, path, &stranger, Expect::any())
            .await
            .unwrap_err();
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::SignatureInvalid)
        ));

        for index in 0..gone.len() {
            let mut bent = gone.clone();
            bent[index] ^= 0x01;
            let read = proof::verify_absent(&bent, path, &directory, Expect::any()).await;
            assert!(read.is_err(), "byte {index} changed and the proof held");
        }

        // a path no tree could hold is not a question a proof answers
        let refused = proof::verify_absent(&gone, "no-slash", &directory, Expect::any())
            .await
            .unwrap_err();
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::BadPath(path)) if path == "no-slash"
        ));
    });
}

/// The proof is of one commit. It stays a true statement about that commit
/// after the repo moves on, and names the rev so a reader can tell.
#[test]
fn a_proof_of_absence_speaks_for_its_commit_only() {
    run(async {
        let (mut repo, pen) = alice().await;
        let directory = Directory(Some(document(ALICE, &pen, &[])));
        let gone = repo.prove_absent(NOTE, "three").unwrap();
        let then = repo.rev().to_owned();
        repo.put_record(NOTE, "three", note("three")).await.unwrap();

        let absent =
            proof::verify_absent(&gone, "com.example.note/three", &directory, Expect::any())
                .await
                .unwrap();
        assert_eq!(absent.rev, then);
        assert!(absent.rev.as_str() < repo.rev());
        // the same answer, and the type of the key it was signed under
        let path = "com.example.note/three";
        let detailed = proof::verify_absent_detailed(&gone, path, &directory, Expect::any())
            .await
            .unwrap();
        assert_eq!(detailed, (absent.clone(), SIGNING_ALGORITHM.into()));
        // the repo as it is now proves the record there, at a later rev
        let there = repo.prove(NOTE, "three").unwrap();
        let read = proof::verify(&there, &directory, Expect::any())
            .await
            .unwrap();
        assert!(read.rev > absent.rev);
    });
}

/// Records whose keys fall in the collection asked about and in ones that
/// sort right beside it, before and after.
async fn crowded(notes: usize) -> (Repo, Directory) {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let mut repo = Repo::create(ALICE, pen.clone(), Storage::memory())
        .await
        .unwrap();
    let beside = [
        "com.example.not",
        "com.example.note-x.sub",
        "com.example.note.sub",
        "com.example.notes",
    ];
    for index in 0..notes {
        // `-` and `~` are the first and last characters a key may start with
        let rkey = match index {
            0 => "-".to_owned(),
            1 => "~~".to_owned(),
            _ => format!("n{index:04}"),
        };
        repo.put_record(NOTE, &rkey, note(&rkey)).await.unwrap();
        let other = beside[index % beside.len()];
        repo.put_record(other, &rkey, note("beside")).await.unwrap();
    }
    if notes == 0 {
        for other in beside {
            repo.put_record(other, "~", note("beside")).await.unwrap();
        }
    }
    (repo, Directory(Some(document(ALICE, &pen, &[]))))
}

/// The answer is what a read of the whole repo finds, and with any one
/// block left out there is no answer at all.
#[test]
fn the_newest_records_are_what_the_repo_holds_and_never_fewer() {
    run(async {
        for notes in [0, 1, 2, 7, 60, 200] {
            let (repo, directory) = crowded(notes).await;
            let held = repo.list_records(NOTE);
            for limit in [0, 1, 5, 20, 100] {
                for before in [None, Some("n0040"), Some("-"), Some("zz")] {
                    let what = format!("{limit} of {notes} before {before:?}");
                    let car = repo.prove_newest(NOTE, limit, before).unwrap();
                    let expect = Expect::any().signer(ALICE);
                    let read = proof::verify_newest(&car, NOTE, limit, before, &directory, expect)
                        .await
                        .unwrap();
                    let older: Vec<_> = held
                        .iter()
                        .rev()
                        .filter(|(rkey, _)| before.is_none_or(|before| rkey.as_str() < before))
                        .collect();
                    let found: Vec<_> = read
                        .records
                        .iter()
                        .map(|one| (one.rkey.clone(), one.record_cid.clone()))
                        .collect();
                    let wanted: Vec<_> =
                        older.iter().take(limit).map(|one| (*one).clone()).collect();
                    assert_eq!(found, wanted, "{what}");
                    assert_eq!(read.more, older.len() > limit, "{what}");
                    assert!(read.records.iter().all(|one| one.record == note(&one.rkey)));
                    assert_eq!((read.did.as_str(), read.rev.as_str()), (ALICE, repo.rev()));

                    let (roots, blocks) = fastatp::car::decode_car(&car).unwrap();
                    for dropped in 0..blocks.len() {
                        let mut fewer = blocks.clone();
                        fewer.remove(dropped);
                        let cut = fastatp::car::encode_car(&roots, &fewer);
                        let read =
                            proof::verify_newest(&cut, NOTE, limit, before, &directory, expect)
                                .await;
                        assert!(
                            matches!(
                                read,
                                Err(VerifyError::Proof(
                                    ProofError::BadRoot
                                        | ProofError::NewestNotWitnessed(_)
                                        | ProofError::RecordLeftOut(_)
                                ))
                            ),
                            "{what}, without block {dropped}: {read:?}"
                        );
                    }
                }
            }
        }
    });
}

#[test]
fn a_host_that_is_not_honest_about_the_newest_is_caught() {
    run(async {
        let (mut repo, directory) = crowded(60).await;
        let old = repo.prove_newest(NOTE, 20, None).unwrap();
        let then = repo.rev().to_owned();
        repo.put_record(NOTE, "~~~", note("the last"))
            .await
            .unwrap();
        let car = repo.prove_newest(NOTE, 20, None).unwrap();
        let ask = |car: Vec<u8>, limit: usize| {
            let directory = &directory;
            async move { proof::verify_newest(&car, NOTE, limit, None, directory, Expect::any()).await }
        };
        assert_eq!(ask(car.clone(), 20).await.unwrap().records[0].rkey, "~~~");

        // a word changed in a record: under its own name, and under the name
        // of what it says now, which the tree does not have
        let (roots, mut blocks) = fastatp::car::decode_car(&car).unwrap();
        let mut altered = car.clone();
        let at = altered.windows(8).position(|part| part == b"the last");
        altered[at.unwrap()] = b'T';
        let refused = ask(altered, 20).await.unwrap_err();
        assert!(matches!(
            refused,
            VerifyError::Proof(ProofError::Malformed(_))
        ));
        for (cid, block) in &mut blocks {
            if let Some(at) = block.windows(8).position(|part| part == b"the last") {
                block[at] = b'T';
                *cid = fastatp::cid::Cid::from_dag_cbor(block);
            }
        }
        let renamed = fastatp::car::encode_car(&roots, &blocks);
        assert!(matches!(
            ask(renamed, 20).await,
            Err(VerifyError::Proof(ProofError::RecordLeftOut(path))) if path == "com.example.note/~~~"
        ));

        // fewer than were asked for is not an answer
        assert!(matches!(
            ask(repo.prove_newest(NOTE, 3, None).unwrap(), 20).await,
            Err(VerifyError::Proof(
                ProofError::NewestNotWitnessed(_) | ProofError::RecordLeftOut(_)
            ))
        ));

        // an old commit is sound, and its rev says how old
        let read = ask(old, 20).await.unwrap();
        assert!(read.rev == then && read.rev.as_str() < repo.rev());

        // somebody else's
        let expect = Expect::any().signer("did:web:bob.example");
        let refused = proof::verify_newest(&car, NOTE, 20, None, &directory, expect).await;
        assert!(matches!(refused, Err(VerifyError::SignerMismatch { .. })));

        // a question no repo could answer
        for (collection, before) in [("no/such", None), ("", None), (NOTE, Some("a/b"))] {
            assert!(repo.prove_newest(collection, 20, before).is_err());
            let refused =
                proof::verify_newest(&car, collection, 20, before, &directory, Expect::any()).await;
            assert!(matches!(
                refused,
                Err(VerifyError::Proof(ProofError::BadPath(_)))
            ));
        }
    });
}

/// Something that is no record at all does not cost the reader the others.
#[test]
fn one_bad_record_does_not_spoil_the_newest() {
    run(async {
        let (mut repo, directory) = crowded(5).await;
        let odd = Value::from("not an object");
        repo.put_record(NOTE, "~~~", odd.clone()).await.unwrap();
        let car = repo.prove_newest(NOTE, 3, None).unwrap();
        let read = proof::verify_newest(&car, NOTE, 3, None, &directory, Expect::any())
            .await
            .unwrap();
        assert_eq!(read.records.len(), 3);
        assert_eq!(read.records[0].record, odd);
        assert_eq!(read.records[1].record, note(&read.records[1].rkey));
    });
}
