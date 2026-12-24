//! The storage-backed repo: writes, the head swap between writers, garbage
//! collection, frozen repos, checkpoints, proofs and blobs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use fastatp::cid::Cid;
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::repo::{CommitEvent, Import, Repo, RepoError, WriteOp};
use fastatp::storage::{BlockStore, Head, HeadStore, Storage, StorageError};
use fastatp::BoxFuture;
use fastatp_core::repo::verify_proof;
use fastatp_core::sync::verify_commit_inversion;

const NOTE: &str = "com.example.note";

fn note(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from(text)),
    ])
}

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(future)
}

async fn fresh() -> (Repo, Signer, Storage) {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let storage = Storage::memory_with_blobs();
    let repo = Repo::create(pen.did_key(), pen.clone(), storage.clone())
        .await
        .unwrap();
    (repo, pen, storage)
}

/// The store holds exactly the blocks the head reaches: nothing leaked and
/// nothing missing. Only for a repo that has its store to itself.
fn assert_no_garbage(repo: &Repo) {
    let (_, reached) = fastatp::car::decode_car(&repo.export_car().unwrap()).unwrap();
    let names = |cids: Vec<Cid>| -> std::collections::BTreeSet<String> {
        cids.iter().map(Cid::to_string).collect()
    };
    let reached = names(reached.into_iter().map(|(cid, _)| cid).collect());
    assert_eq!(names(repo.storage().blocks.cids().unwrap()), reached);
}

/// The `#commit` body a firehose sends for `event`.
fn body(did: &str, event: &CommitEvent) -> Value {
    let link = |cid: &Option<Cid>| cid.clone().map_or(Value::Null, Value::Link);
    let ops = event
        .ops
        .iter()
        .map(|op| {
            let mut fields = vec![
                ("action", Value::from(op.action)),
                ("path", Value::from(op.path.as_str())),
                ("cid", link(&op.cid)),
            ];
            if op.prev.is_some() {
                fields.push(("prev", link(&op.prev)));
            }
            Value::map(fields)
        })
        .collect();
    Value::map(vec![
        ("seq", Value::Integer(event.seq as i64)),
        ("repo", Value::from(did)),
        ("commit", Value::Link(event.commit_cid.clone())),
        ("rev", Value::from(event.rev.as_str())),
        (
            "since",
            event.since.clone().map_or(Value::Null, Value::from),
        ),
        ("blocks", Value::Bytes(event.blocks_car())),
        ("ops", Value::Array(ops)),
        ("prevData", link(&event.prev_data)),
    ])
}

#[test]
fn records_are_written_read_listed_and_deleted() {
    run(async {
        let (mut repo, _, _) = fresh().await;
        assert_eq!((repo.seq(), repo.record_count(None)), (0, 0));

        let made = repo
            .put_record(NOTE, "b", note("one"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((made.ops[0].action, made.seq), ("create", 1));
        let changed = repo
            .put_record(NOTE, "b", note("two"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changed.ops[0].action, "update");
        assert_eq!(changed.ops[0].prev, made.ops[0].cid);
        assert_eq!(changed.since.as_deref(), Some(made.rev.as_str()));
        repo.put_record(NOTE, "a", note("first")).await.unwrap();
        repo.put_record("com.example.other", "x", note("else"))
            .await
            .unwrap();

        assert_eq!(repo.get_record(NOTE, "b").unwrap(), Some(note("two")));
        assert_eq!(repo.get_record(NOTE, "missing").unwrap(), None);
        let rkeys: Vec<String> = repo
            .list_records(NOTE)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(rkeys, ["a", "b"]);
        assert_eq!(
            (repo.record_count(Some(NOTE)), repo.record_count(None)),
            (2, 3)
        );

        let gone = repo.delete_record(NOTE, "b").await.unwrap().unwrap();
        assert_eq!(
            (gone.ops[0].action, gone.ops[0].cid.clone()),
            ("delete", None)
        );
        assert_eq!(repo.get_record(NOTE, "b").unwrap(), None);
        assert_eq!(repo.seq(), 5);
        assert_no_garbage(&repo);
    });
}

#[test]
fn a_write_the_repo_cannot_make_is_refused_and_leaves_nothing_behind() {
    run(async {
        let (mut repo, _, _) = fresh().await;
        repo.put_record(NOTE, "a", note("one")).await.unwrap();
        let (rev, blocks) = (
            repo.rev().to_owned(),
            repo.storage().blocks.cids().unwrap().len(),
        );

        let refused = |result: Result<Option<CommitEvent>, RepoError>| result.unwrap_err();
        assert!(matches!(
            refused(
                repo.apply_writes(vec![WriteOp::create(NOTE, "a", note("x"))])
                    .await
            ),
            RepoError::RecordExists(_)
        ));
        assert!(matches!(
            refused(
                repo.apply_writes(vec![WriteOp::update(NOTE, "no", note("x"))])
                    .await
            ),
            RepoError::NoRecord(_)
        ));
        assert!(matches!(
            refused(repo.delete_record(NOTE, "no").await),
            RepoError::NoRecord(_)
        ));
        // two creates of one path in one batch
        assert!(matches!(
            refused(
                repo.apply_writes(vec![
                    WriteOp::create(NOTE, "n", note("x")),
                    WriteOp::create(NOTE, "n", note("y")),
                ])
                .await
            ),
            RepoError::RecordExists(_)
        ));
        assert!(matches!(
            refused(repo.put_record("not a collection", "a", note("x")).await),
            RepoError::Invalid(_)
        ));
        assert!(matches!(
            refused(repo.put_record(NOTE, "bad key!", note("x")).await),
            RepoError::Mst(_)
        ));
        // record keys the spec forbids: `.`, `..`, and over 512 characters
        for rkey in [".", "..", "x".repeat(513).as_str()] {
            assert!(matches!(
                refused(repo.put_record(NOTE, rkey, note("x")).await),
                RepoError::Mst(_)
            ));
        }
        assert!(matches!(
            refused(repo.apply_writes(vec![]).await),
            RepoError::Invalid(_)
        ));

        assert_eq!(repo.rev(), rev);
        assert_eq!(repo.storage().blocks.cids().unwrap().len(), blocks);
    });
}

#[test]
fn writes_that_cannot_be_one_commit_are_refused_and_leave_nothing_behind() {
    use fastatp::repo::{LimitError, MAX_COMMIT_BLOCKS, MAX_COMMIT_OPS, MAX_RECORD_BLOCK};

    run(async {
        let (mut repo, _pen, _storage) = fresh().await;
        repo.put_record(NOTE, "first", note("kept")).await.unwrap();
        let rev = repo.rev().to_owned();
        let of = |size: usize| note(&"x".repeat(size));
        let unchanged = |repo: &Repo| {
            assert_eq!(repo.rev(), rev);
            assert_no_garbage(repo);
        };

        // more paths than a commit announces operations
        let many = (0..=MAX_COMMIT_OPS)
            .map(|n| WriteOp::create(NOTE, &format!("n{n}"), note("x")))
            .collect();
        assert!(matches!(
            repo.apply_writes(many).await,
            Err(RepoError::Limit(LimitError::Ops(count))) if count == MAX_COMMIT_OPS + 1
        ));
        unchanged(&repo);

        // a record too large for a block
        let refused = repo.put_record(NOTE, "big", of(MAX_RECORD_BLOCK)).await;
        assert!(matches!(
            &refused,
            Err(RepoError::Limit(LimitError::Record { at, .. })) if at == "com.example.note/big"
        ));
        assert!(refused
            .unwrap_err()
            .to_string()
            .contains("belongs in a blob"));
        unchanged(&repo);

        // records that each fit and together do not
        let three = |names: &[&str]| -> Vec<WriteOp> {
            names
                .iter()
                // each its own record: the same bytes twice are one block
                .map(|name| WriteOp::create(NOTE, name, note(&name.repeat(700_000))))
                .collect()
        };
        let refused = repo.apply_writes(three(&["a", "b", "c"])).await;
        assert!(matches!(
            &refused,
            Err(RepoError::Limit(LimitError::Blocks(size))) if *size > MAX_COMMIT_BLOCKS
        ));
        assert!(refused
            .unwrap_err()
            .to_string()
            .contains("send the writes as several commits"));
        unchanged(&repo);

        // the same writes as two commits land, each within the limit
        for batch in [three(&["a", "b"]), three(&["c"])] {
            let event = repo.apply_writes(batch).await.unwrap().unwrap();
            assert!(event.blocks_car().len() <= MAX_COMMIT_BLOCKS);
            verify_commit_inversion(&body(repo.did(), &event)).unwrap();
        }
        assert_eq!(repo.record_count(None), 4);
        assert_no_garbage(&repo);
    });
}

#[test]
fn a_follower_can_verify_every_commit_by_inverting_it() {
    run(async {
        let (mut repo, pen, _) = fresh().await;
        let did = repo.did().to_owned();
        let mut events = Vec::new();
        for i in 0..40 {
            events.extend(
                repo.put_record(NOTE, &format!("k{i:02}"), note("v"))
                    .await
                    .unwrap(),
            );
        }
        events.extend(repo.put_record(NOTE, "k07", note("changed")).await.unwrap());
        events.extend(repo.delete_record(NOTE, "k20").await.unwrap());
        events.extend(
            repo.apply_writes(vec![
                WriteOp::delete(NOTE, "k01"),
                WriteOp::create(NOTE, "zz", note("new")),
                WriteOp::update(NOTE, "k30", note("again")),
            ])
            .await
            .unwrap(),
        );
        assert_eq!(events.len(), 43);
        for event in &events {
            assert!(event.commit.verify(&pen.public_key()));
            // the event's own blocks are enough to rebuild the tree it replaced
            let previous = verify_commit_inversion(&body(&did, event)).unwrap();
            assert_eq!(previous, event.prev_data);
        }
    });
}

#[test]
fn a_batch_that_writes_a_path_twice_announces_its_net_effect() {
    run(async {
        let (mut repo, _, _) = fresh().await;
        let did = repo.did().to_owned();
        repo.put_record(NOTE, "a", note("one")).await.unwrap();
        let old = repo.list_records(NOTE)[0].1.clone();

        let batches = [
            // a replacement is one update
            vec![
                WriteOp::delete(NOTE, "a"),
                WriteOp::create(NOTE, "a", note("two")),
            ],
            // the last of two updates is the update
            vec![
                WriteOp::update(NOTE, "a", note("3")),
                WriteOp::update(NOTE, "a", note("4")),
            ],
            // a create the batch deletes again is nothing; the other write stands
            vec![
                WriteOp::create(NOTE, "b", note("brief")),
                WriteOp::delete(NOTE, "b"),
                WriteOp::create(NOTE, "c", note("stays")),
            ],
        ];
        let mut announced = Vec::new();
        for batch in batches {
            let event = repo.apply_writes(batch).await.unwrap().unwrap();
            // a follower can invert it: each path changes once
            assert_eq!(
                verify_commit_inversion(&body(&did, &event)).unwrap(),
                event.prev_data
            );
            announced.push(event);
            assert_no_garbage(&repo);
        }
        let ops = |event: &CommitEvent| -> Vec<(&str, String)> {
            event
                .ops
                .iter()
                .map(|op| (op.action, op.path.clone()))
                .collect()
        };
        assert_eq!(ops(&announced[0]), [("update", format!("{NOTE}/a"))]);
        assert_eq!(announced[0].ops[0].prev, Some(old));
        assert_eq!(ops(&announced[1]), [("update", format!("{NOTE}/a"))]);
        assert_eq!(ops(&announced[2]), [("create", format!("{NOTE}/c"))]);
        assert_eq!(repo.get_record(NOTE, "a").unwrap(), Some(note("4")));
        assert_eq!(repo.get_record(NOTE, "b").unwrap(), None);
    });
}

/// A genesis made elsewhere: its head and its blocks.
type Genesis = (Head, Vec<(Cid, Vec<u8>)>);

/// A head store in which a rival's genesis lands just before ours is
/// swapped in: two creators at the same moment, and we lose.
struct Raced {
    inner: Arc<dyn HeadStore>,
    blocks: Arc<dyn BlockStore>,
    rival: std::sync::Mutex<Option<Genesis>>,
}

impl HeadStore for Raced {
    fn load<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Option<Head>, StorageError>> {
        self.inner.load(did)
    }
    fn swap<'a>(
        &'a self,
        did: &'a str,
        expected: Option<&'a Head>,
        new: &'a Head,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        Box::pin(async move {
            let rival = self.rival.lock().unwrap().take();
            if let Some((head, blocks)) = rival {
                for (cid, data) in &blocks {
                    self.blocks.put(cid, data)?;
                }
                assert!(self.inner.swap(did, None, &head).await?);
            }
            self.inner.swap(did, expected, new).await
        })
    }
    fn delete<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
        self.inner.delete(did)
    }
}

#[test]
fn the_creator_that_loses_a_race_leaves_the_winners_repo_whole() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let did = pen.did_key();
        // the rival's genesis, made elsewhere: the same empty tree, its own commit
        let elsewhere = Storage::memory();
        let rival = Repo::create(&*did, pen.clone(), elsewhere.clone())
            .await
            .unwrap();
        let rival_head = elsewhere.heads.load(&did).await.unwrap().unwrap();
        let rival_blocks = fastatp::car::decode_car(&rival.export_car().unwrap())
            .unwrap()
            .1;

        let memory = Storage::memory();
        let raced = Arc::new(Raced {
            inner: memory.heads.clone(),
            blocks: memory.blocks.clone(),
            rival: std::sync::Mutex::new(Some((rival_head, rival_blocks))),
        });
        let storage = Storage::new(memory.blocks.clone(), raced, None);

        let lost = Repo::create(&*did, pen.clone(), storage.clone()).await;
        assert!(matches!(lost.unwrap_err(), RepoError::AlreadyExists(_)));
        // the tree both built is still there for the winner's head
        let mut winner = Repo::open(&*did, Some(pen), storage).await.unwrap();
        assert_eq!(winner.rev(), rival.rev());
        assert_no_garbage(&winner);
        winner
            .put_record(NOTE, "a", note("carries on"))
            .await
            .unwrap();
    });
}

/// A pen whose device fails.
struct Broken(fastatp::crypto::PublicKey);

impl fastatp::crypto::HardwareSigner for Broken {
    fn public_key(&self) -> fastatp::crypto::PublicKey {
        self.0.clone()
    }
    fn sign<'a>(
        &'a self,
        _message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, fastatp::crypto::CryptoError>> {
        Box::pin(async {
            Err(fastatp::crypto::CryptoError::SigningFailed(
                "the device is unplugged".into(),
            ))
        })
    }
}

#[test]
fn a_genesis_the_pen_cannot_sign_leaves_nothing_in_the_store() {
    run(async {
        let pen = Signer::hardware(Broken(
            fastatp::crypto::PrivateKey::generate(SIGNING_ALGORITHM).public_key(),
        ));
        let storage = Storage::memory();
        let failed = Repo::create(pen.did_key(), pen, storage.clone()).await;
        assert!(matches!(failed.unwrap_err(), RepoError::Commit(_)));
        assert!(storage.blocks.cids().unwrap().is_empty());
    });
}

#[test]
fn a_repo_is_created_once_and_opened_from_then_on() {
    run(async {
        let (mut repo, pen, storage) = fresh().await;
        let did = repo.did().to_owned();
        repo.put_record(NOTE, "a", note("kept")).await.unwrap();

        let again = Repo::create(&*did, pen.clone(), storage.clone()).await;
        assert!(matches!(again.unwrap_err(), RepoError::AlreadyExists(_)));
        // the refused genesis left the repo as it was
        assert_no_garbage(&repo);

        let mut opened = Repo::open(&*did, Some(pen.clone()), storage.clone())
            .await
            .unwrap();
        assert_eq!((opened.rev(), opened.seq()), (repo.rev(), repo.seq()));
        assert_eq!(opened.get_record(NOTE, "a").unwrap(), Some(note("kept")));
        // the next rev sorts after the head it was opened on
        let event = opened
            .put_record(NOTE, "b", note("more"))
            .await
            .unwrap()
            .unwrap();
        assert!(event.rev.as_str() > repo.rev());

        let nobody = Repo::open("did:web:nobody.example", None, storage).await;
        assert!(matches!(nobody.unwrap_err(), RepoError::NoHead(_)));
    });
}

#[test]
fn two_writers_on_one_storage_never_fork_the_repo() {
    run(async {
        let (mut first, pen, storage) = fresh().await;
        let did = first.did().to_owned();
        let mut second = Repo::open(&*did, Some(pen), storage).await.unwrap();

        first
            .put_record(NOTE, "a", note("from first"))
            .await
            .unwrap();
        // the second writer's head is stale: it loses the swap, reloads, retries
        let event = second
            .put_record(NOTE, "b", note("from second"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.seq, 2);
        assert_eq!(
            second.get_record(NOTE, "a").unwrap(),
            Some(note("from first"))
        );

        // a write the other already made, byte for byte, is done
        first.put_record(NOTE, "c", note("same")).await.unwrap();
        assert!(first
            .put_record(NOTE, "d", note("d"))
            .await
            .unwrap()
            .is_some());
        let same = second
            .apply_writes(vec![WriteOp::create(NOTE, "c", note("same"))])
            .await
            .unwrap();
        assert!(same.is_none());
        assert_eq!(second.rev(), first.rev());

        // a bare create on a path the other filled with other bytes is refused
        first.put_record(NOTE, "e", note("theirs")).await.unwrap();
        let clash = second
            .apply_writes(vec![WriteOp::create(NOTE, "e", note("mine"))])
            .await;
        assert!(matches!(clash.unwrap_err(), RepoError::RecordExists(_)));

        // a replacement (delete, then create) survives the retry as one
        first.put_record(NOTE, "f", note("moved on")).await.unwrap();
        second
            .apply_writes(vec![
                WriteOp::delete(NOTE, "a"),
                WriteOp::create(NOTE, "a", note("replaced")),
            ])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            second.get_record(NOTE, "a").unwrap(),
            Some(note("replaced"))
        );

        // seq numbers are handed out through the same swap
        let stale_seq = first.seq();
        assert!(first.advance_seq().await.unwrap() > stale_seq + 1);
        assert_no_garbage(&first);
    });
}

#[test]
fn a_frozen_repo_serves_and_never_commits() {
    run(async {
        let (mut owner, pen, storage) = fresh().await;
        let did = owner.did().to_owned();
        owner.put_record(NOTE, "a", note("one")).await.unwrap();

        // a host with no pen, over its own copy of the blocks
        let host_storage = Storage::memory();
        let mut seed = Repo::create(&*did, pen.clone(), host_storage.clone())
            .await
            .unwrap();
        seed.import_car(&owner.export_car().unwrap(), Import::default())
            .await
            .unwrap();
        drop(seed);
        let mut host = Repo::open(&*did, None, host_storage).await.unwrap();
        assert!(host.frozen());
        assert_eq!(host.get_record(NOTE, "a").unwrap(), Some(note("one")));
        assert!(host.export_car().is_ok());
        assert!(matches!(
            host.put_record(NOTE, "b", note("x")).await.unwrap_err(),
            RepoError::Frozen
        ));
        assert!(matches!(
            host.recommit().await.unwrap_err(),
            RepoError::Frozen
        ));

        // a push lands only when it verifies under the owner's key
        owner.put_record(NOTE, "b", note("two")).await.unwrap();
        let push = owner.export_car().unwrap();
        assert!(host.import_car(&push, Import::default()).await.is_err());
        let stranger = Signer::generate(SIGNING_ALGORITHM).public_key();
        let wrong = Import {
            verify_key: Some(&stranger),
            ..Import::default()
        };
        assert!(host.import_car(&push, wrong).await.is_err());
        let key = pen.public_key();
        let verified = Import {
            verify_key: Some(&key),
            ..Import::default()
        };
        host.import_car(&push, verified).await.unwrap();
        assert_eq!(host.get_record(NOTE, "b").unwrap(), Some(note("two")));
        assert_eq!(host.rev(), owner.rev());
        drop(storage);
    });
}

#[test]
fn a_checkpoint_replaces_the_state_and_an_old_one_is_refused() {
    run(async {
        let (mut source, pen, _) = fresh().await;
        let did = source.did().to_owned();
        source.put_record(NOTE, "a", note("one")).await.unwrap();
        let old = source.export_car().unwrap();
        source.put_record(NOTE, "b", note("two")).await.unwrap();
        source.delete_record(NOTE, "a").await.unwrap();
        let new = source.export_car().unwrap();

        let mut mirror = Repo::create(&*did, pen.clone(), Storage::memory())
            .await
            .unwrap();
        mirror
            .put_record(NOTE, "local", note("replaced by the import"))
            .await
            .unwrap();
        let seq = mirror.seq();
        mirror.import_car(&new, Import::default()).await.unwrap();
        assert_eq!(mirror.rev(), source.rev());
        assert_eq!(mirror.seq(), seq + 1);
        assert_eq!(mirror.record_count(None), 1);
        assert_no_garbage(&mirror);

        let rev = mirror.rev().to_owned();
        let replay = Import {
            newer_than: Some(&rev),
            ..Import::default()
        };
        assert!(matches!(
            mirror.import_car(&old, replay.clone()).await.unwrap_err(),
            RepoError::StaleCheckpoint { .. }
        ));
        assert!(matches!(
            mirror.import_car(&new, replay).await.unwrap_err(),
            RepoError::StaleCheckpoint { .. }
        ));
        assert_eq!(mirror.rev(), rev);

        // another DID's repo is not this one's checkpoint
        let other = Signer::generate(SIGNING_ALGORITHM);
        let theirs = Repo::create(other.did_key(), other, Storage::memory())
            .await
            .unwrap();
        let foreign = mirror
            .import_car(&theirs.export_car().unwrap(), Import::default())
            .await;
        assert!(matches!(foreign.unwrap_err(), RepoError::Invalid(_)));

        // the next commit sorts after the imported head
        let event = mirror
            .put_record(NOTE, "c", note("after"))
            .await
            .unwrap()
            .unwrap();
        assert!(event.rev > rev);
    });
}

#[test]
fn a_proof_is_a_record_anyone_can_check_with_the_owners_key() {
    run(async {
        let (mut repo, pen, _) = fresh().await;
        for i in 0..30 {
            repo.put_record(NOTE, &format!("k{i:02}"), note("filler"))
                .await
                .unwrap();
        }
        repo.put_record(NOTE, "the-one", note("signed mail"))
            .await
            .unwrap();
        let proof = repo.prove(NOTE, "the-one").unwrap();
        // a slice of the repo, not the whole of it
        assert!(proof.len() < repo.export_car().unwrap().len() / 2);
        let verified = verify_proof(&proof, &pen.public_key(), None).unwrap();
        assert_eq!(
            (verified.did.as_str(), verified.rkey.as_str()),
            (repo.did(), "the-one")
        );
        assert_eq!(verified.record, note("signed mail"));
        let stranger = Signer::generate(SIGNING_ALGORITHM).public_key();
        assert!(verify_proof(&proof, &stranger.clone(), None).is_err());
        assert!(matches!(
            repo.prove(NOTE, "absent").unwrap_err(),
            RepoError::NoRecord(_)
        ));
        assert_eq!(
            fastatp::car::decode_car(&repo.commit_car().unwrap())
                .unwrap()
                .1
                .len(),
            1
        );
    });
}

#[test]
fn blobs_are_kept_beside_the_tree_and_collected_when_asked() {
    run(async {
        let (mut repo, _, _) = fresh().await;
        let picture = repo.add_blob(b"picture bytes", "image/png").unwrap();
        let orphan = repo.add_blob(b"never referenced", "text/plain").unwrap();
        assert_eq!(picture.cid, Cid::from_raw(b"picture bytes"));
        assert_eq!(picture.cid.codec(), 0x55);

        let post = Value::map(vec![
            ("$type", Value::from(NOTE)),
            ("embed", Value::Array(vec![picture.to_value()])),
        ]);
        repo.put_record(NOTE, "with-picture", post).await.unwrap();

        assert_eq!(
            repo.get_blob(&picture.cid).unwrap().as_deref(),
            Some(&b"picture bytes"[..])
        );
        let info = repo.blob_info(&picture.cid).unwrap().unwrap();
        assert_eq!(
            (info.size, info.mime_type.as_deref()),
            (13, Some("image/png"))
        );
        assert_eq!(repo.list_blobs().unwrap().len(), 2);
        assert_eq!(repo.blob_refs().unwrap(), [picture.cid.clone()].into());

        assert_eq!(repo.gc_blobs().unwrap(), 1);
        assert_eq!(repo.get_blob(&orphan.cid).unwrap(), None);
        assert!(repo.get_blob(&picture.cid).unwrap().is_some());
        repo.delete_record(NOTE, "with-picture").await.unwrap();
        assert_eq!(repo.gc_blobs().unwrap(), 1);

        // a peer with no media pays nothing and is told so
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let bare = Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap();
        assert!(matches!(
            bare.add_blob(b"x", "text/plain").unwrap_err(),
            RepoError::NoBlobStore
        ));
        assert_eq!(bare.get_blob(&picture.cid).unwrap(), None);
        assert_eq!(
            (bare.list_blobs().unwrap().len(), bare.gc_blobs().unwrap()),
            (0, 0)
        );
    });
}

/// A store that works until it is told to fail.
struct Flaky {
    inner: Arc<dyn BlockStore>,
    failing: AtomicBool,
}

impl Flaky {
    fn check(&self) -> Result<(), StorageError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(StorageError::new("the disk is gone"));
        }
        Ok(())
    }
}

impl BlockStore for Flaky {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> {
        self.check()?;
        self.inner.get(cid)
    }
    fn put(&self, cid: &Cid, data: &[u8]) -> Result<(), StorageError> {
        self.check()?;
        self.inner.put(cid, data)
    }
    fn delete(&self, cid: &Cid) -> Result<(), StorageError> {
        self.check()?;
        self.inner.delete(cid)
    }
    fn cids(&self) -> Result<Vec<Cid>, StorageError> {
        self.check()?;
        self.inner.cids()
    }
}

#[test]
fn a_storage_failure_reaches_the_caller_as_one() {
    run(async {
        let memory = Storage::memory();
        let flaky = Arc::new(Flaky {
            inner: memory.blocks.clone(),
            failing: AtomicBool::new(false),
        });
        let storage = Storage::new(flaky.clone(), memory.heads.clone(), None);
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let mut repo = Repo::create(pen.did_key(), pen.clone(), storage.clone())
            .await
            .unwrap();
        repo.put_record(NOTE, "a", note("one")).await.unwrap();
        let rev = repo.rev().to_owned();

        flaky.failing.store(true, Ordering::SeqCst);
        let failed = |error: RepoError| {
            assert!(matches!(error, RepoError::Storage(_)), "{error}");
            assert!(error.to_string().contains("the disk is gone"));
        };
        failed(repo.put_record(NOTE, "b", note("two")).await.unwrap_err());
        failed(repo.get_record(NOTE, "a").unwrap_err());
        failed(repo.export_car().unwrap_err());
        failed(repo.prove(NOTE, "a").unwrap_err());
        failed(
            Repo::open(repo.did(), Some(pen), storage)
                .await
                .unwrap_err(),
        );

        // and the repo carries on from where it was once the store is back
        flaky.failing.store(false, Ordering::SeqCst);
        assert_eq!(repo.rev(), rev);
        repo.put_record(NOTE, "b", note("two"))
            .await
            .unwrap()
            .unwrap();
    });
}

/// A peer's futures must be able to move between threads: a server runs
/// them on a pool.
#[test]
fn the_futures_a_peer_awaits_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Signer>();
    assert_send_sync::<Storage>();
    assert_send_sync::<Repo>();
    assert_send_sync::<fastatp::identity::Identity>();

    let pen = Signer::generate(SIGNING_ALGORITHM);
    let create = Repo::create(pen.did_key(), pen.clone(), Storage::memory());
    assert_send(&create);
    let mut repo = run(create).unwrap();
    assert_send(&repo.put_record(NOTE, "a", note("x")));
    assert_send(&repo.recommit());
    assert_send(&repo.advance_seq());
    assert_send(&repo.import_car(&[], Import::default()));
    assert_send(&fastatp::identity::Identity::builder().bootstrap());
    assert_send(&pen.sign(b"x"));
}

#[test]
fn a_host_keeps_a_repo_from_the_checkpoint_its_owner_pushed() {
    pollster::block_on(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let did = pen.did_key();
        let mut owned = Repo::create(&did, pen.clone(), Storage::memory())
            .await
            .unwrap();
        let note = Value::map(vec![("text", Value::from("mine"))]);
        owned
            .put_record("com.example.note", "a", note.clone())
            .await
            .unwrap();
        let pushed = owned.export_car().unwrap();
        let key = pen.public_key();

        // signed by somebody else, or for another DID: not hosted
        let other = Signer::generate(SIGNING_ALGORITHM);
        let refused = Repo::from_car(&did, &pushed, &other.public_key(), Storage::memory()).await;
        assert!(refused.is_err());
        let refused = Repo::from_car(other.did_key(), &pushed, &key, Storage::memory()).await;
        assert!(matches!(refused, Err(RepoError::Invalid(why)) if why.contains("CAR is for")));

        let storage = Storage::memory();
        let hosted = Repo::from_car(&did, &pushed, &key, storage.clone())
            .await
            .unwrap();
        // the owner's state, with no pen here: it reads and never commits
        assert!(hosted.frozen());
        assert_eq!(hosted.rev(), owned.rev());
        assert_eq!(
            hosted.get_record("com.example.note", "a").unwrap(),
            Some(note)
        );
        // and it is hosted once
        let again = Repo::from_car(&did, &pushed, &key, storage).await;
        assert!(matches!(again, Err(RepoError::AlreadyExists(held)) if held == did));

        // a checkpoint padded with blocks its commit does not reach is the
        // owner's state all the same, and the padding is not kept
        let (roots, mut blocks) = fastatp::car::decode_car(&pushed).unwrap();
        let padding = b"signed by nobody".to_vec();
        blocks.push((Cid::from_raw(&padding), padding));
        let padded = fastatp::car::encode_car(&roots, &blocks);
        let hosted = Repo::from_car(&did, &padded, &key, Storage::memory())
            .await
            .unwrap();
        assert_eq!(hosted.rev(), owned.rev());
        assert_no_garbage(&hosted);

        // padding that names a block the store already held removes
        // nothing: that block may be another repo's
        let shared = Storage::memory();
        let (theirs, held) = blocks.last().cloned().unwrap();
        shared.blocks.put(&theirs, &held).unwrap();
        Repo::from_car(&did, &padded, &key, shared.clone())
            .await
            .unwrap();
        assert_eq!(shared.blocks.get(&theirs).unwrap(), Some(held));
    });
}

#[test]
fn a_limited_repo_takes_only_its_record_types() {
    run(async {
        let (mut repo, pen, storage) = fresh().await;
        let other = "com.other.note";
        let refused = |result: Result<(), RepoError>| {
            assert!(
                matches!(&result, Err(RepoError::NotAllowed(what)) if what == other),
                "{result:?}"
            );
        };
        repo.allow_only(["com.example.*"]).unwrap();
        repo.put_record(NOTE, "a", note("in")).await.unwrap();
        let head = repo.commit_cid().clone();
        let batch = vec![
            WriteOp::create(NOTE, "b", note("in")),
            WriteOp::create(other, "b", note("out")),
        ];
        refused(repo.apply_writes(batch).await.map(|_| ()));
        assert_eq!(repo.commit_cid(), &head);
        // it can still be shared
        let grant = Value::map(vec![("subject", Value::from("did:web:bob.example"))]);
        repo.put_record("com.fastatp.auth.capability", "g", grant)
            .await
            .unwrap();

        // opened again, it takes anything until it is told
        let mut open = Repo::open(pen.did_key(), Some(pen.clone()), storage.clone())
            .await
            .unwrap();
        open.put_record(other, "a", note("out")).await.unwrap();
        refused(open.allow_only(["com.example.*"]));
        open.put_record(other, "b", note("nothing was set"))
            .await
            .unwrap();
        assert!(matches!(
            open.allow_only(["com.th*.note"]),
            Err(RepoError::Invalid(_))
        ));

        // a CAR with something else is refused before a block is stored
        let car = open.export_car().unwrap();
        let store = Storage::memory();
        let mut limited = Repo::create(pen.did_key(), pen, store.clone())
            .await
            .unwrap();
        limited.allow_only([NOTE]).unwrap();
        let before = store.blocks.cids().unwrap().len();
        refused(limited.import_car(&car, Import::default()).await);
        assert_eq!(store.blocks.cids().unwrap().len(), before);

        // what is not allowed may still be deleted, and then the list fits
        for rkey in ["a", "b"] {
            open.delete_record(other, rkey).await.unwrap();
        }
        open.allow_only([NOTE]).unwrap();
    });
}

#[test]
fn an_identitys_server_is_held_to_its_repos_list() {
    run(async {
        let mut me = fastatp::identity::Identity::builder()
            .bootstrap()
            .await
            .unwrap();
        me.repo_mut().allow_only([NOTE]).unwrap();
        let handle = me.create_server().await.unwrap().primary();
        handle.put_record(NOTE, "a", note("in")).await.unwrap();
        assert!(handle
            .put_record("com.other.note", "a", note("out"))
            .await
            .is_err());
    });
}
