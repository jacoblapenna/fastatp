//! A mirror fed a peer server's frames ends where the repo is: through a
//! gap, a checkpoint, a `#sync`, a rotated key, and everything it refuses.
//! No socket is opened: a subscription is read and its frames handed over.

use std::future::Future;
use std::sync::{Arc, Mutex};

use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::mirror::{MirrorError, RepoMirror};
use fastatp::policy::Refusal;
use fastatp::repo::{Repo, WriteOp};
use fastatp::resolver::{KeyResolver, ResolveError, Resolver};
use fastatp::server::{PeerServer, Request, Subscription, FIREHOSE_PATH, GET_REPO_PATH};
use fastatp::storage::Storage;
use fastatp::BoxFuture;
use fastatp_core::sync::{decode_frame, encode_frame, SyncError};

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

/// A DID document naming `signing` as the `#atproto` key.
fn document(did: &str, signing: &Signer, rotation: &[&Signer]) -> Value {
    let method = |fragment: &str, pen: &Signer| {
        Value::map(vec![
            ("id", Value::from(format!("{did}#{fragment}"))),
            ("type", Value::from("Multikey")),
            ("controller", Value::from(did)),
            ("publicKeyMultibase", Value::from(pen.multikey())),
        ])
    };
    let mut methods = vec![method("atproto", signing)];
    methods.extend(rotation.iter().map(|pen| method("rotation", pen)));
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

/// A resolver that answers with whatever document the test last set, or
/// with a fetch that failed when it set none.
#[derive(Clone, Default)]
struct Directory(Arc<Mutex<Option<Value>>>, Arc<Mutex<Vec<String>>>);

impl Directory {
    fn of(document: Value) -> Self {
        Directory(Arc::new(Mutex::new(Some(document))), Arc::default())
    }
    fn forgotten(&self) -> Vec<String> {
        self.1.lock().unwrap().clone()
    }
    fn set(&self, document: Option<Value>) {
        *self.0.lock().unwrap() = document;
    }
}

impl Resolver for Directory {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        let document = self.0.lock().unwrap().clone();
        Box::pin(async move {
            document.ok_or(ResolveError::Unreachable {
                did: did.to_owned(),
                reason: "nobody home".to_owned(),
            })
        })
    }
    fn invalidate(&self, did: &str) {
        self.1.lock().unwrap().push(did.to_owned());
    }
}

/// A served repo for `did`, and the pen that signs it.
async fn served(did: &str) -> (PeerServer, Signer) {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let repo = Repo::create(did, pen.clone(), Storage::memory_with_blobs())
        .await
        .unwrap();
    (PeerServer::new(repo), pen)
}

/// A served `did:key` repo and its DID.
async fn served_key() -> (PeerServer, String) {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let did = pen.did_key();
    let repo = Repo::create(&did, pen, Storage::memory_with_blobs())
        .await
        .unwrap();
    (PeerServer::new(repo), did)
}

async fn from_the_start(server: &PeerServer) -> Subscription {
    let request = Request::get(FIREHOSE_PATH).with_query("cursor", "0");
    server.subscribe(&request).await
}

async fn checkpoint(server: &PeerServer) -> Vec<u8> {
    let answer = server.handle(Request::get(GET_REPO_PATH)).await;
    assert_eq!(answer.status, 200);
    answer.body
}

/// What the mirror holds is what the repo holds.
async fn assert_caught_up(mirror: &RepoMirror, server: &PeerServer) {
    let primary = server.primary();
    let repo = primary.repo().await;
    assert_eq!(mirror.rev(), Some(repo.rev()));
    assert_eq!(
        mirror.commit().map(|commit| &commit.data),
        Some(repo.root())
    );
    let held: Vec<(String, _)> = mirror
        .entries()
        .iter()
        .map(|(path, cid)| (path.clone(), cid.clone()))
        .collect();
    let there: Vec<(String, _)> = repo
        .list_records(NOTE)
        .into_iter()
        .map(|(rkey, cid)| (format!("{NOTE}/{rkey}"), cid))
        .collect();
    assert_eq!(held, there);
    for (path, _) in held {
        let (collection, rkey) = path.split_once('/').unwrap();
        assert_eq!(
            mirror.get_record(collection, rkey).unwrap(),
            repo.get_record(collection, rkey).unwrap()
        );
    }
}

#[test]
fn a_mirror_follows_a_firehose_from_its_first_frame() {
    run(async {
        let (server, did) = served_key().await;
        let primary = server.primary();
        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        primary
            .apply_writes(vec![
                WriteOp::update(NOTE, "a", note("b")),
                WriteOp::create(NOTE, "c", note("c")),
            ])
            .await
            .unwrap();
        primary.delete_record(NOTE, "c").await.unwrap();

        let mut feed = from_the_start(&server).await;
        let mut mirror = RepoMirror::new(&did, KeyResolver);
        assert_eq!((mirror.rev(), mirror.seq()), (None, None));

        // #identity and #account change no records
        for _ in 0..2 {
            let found = mirror.handle_frame(&feed.next().await.unwrap()).await;
            assert!(found.unwrap().is_empty());
        }
        let created = mirror.handle_frame(&feed.next().await.unwrap()).await;
        let created = created.unwrap();
        assert_eq!(created.len(), 1);
        assert_eq!(
            (created[0].path.as_str(), created[0].action),
            ("com.example.note/a", "create")
        );
        assert_eq!(created[0].record, note("a"));

        let changed = mirror.handle_frame(&feed.next().await.unwrap()).await;
        let actions: Vec<&str> = changed.unwrap().iter().map(|new| new.action).collect();
        assert_eq!(actions, ["update", "create"]);

        // a delete brings no record, and its block is let go
        let deleted = mirror.handle_frame(&feed.next().await.unwrap()).await;
        assert!(deleted.unwrap().is_empty());
        assert_eq!(mirror.get_record(NOTE, "c").unwrap(), None);
        assert_eq!(mirror.get_record(NOTE, "a").unwrap(), Some(note("b")));

        assert_eq!(mirror.seq(), Some(feed.last_seq()));
        assert_caught_up(&mirror, &server).await;
    });
}

#[test]
fn a_gap_is_refused_and_a_checkpoint_closes_it() {
    run(async {
        let (server, did) = served_key().await;
        let primary = server.primary();
        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        let mut mirror = RepoMirror::new(&did, KeyResolver);
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        assert!(mirror.entries().is_empty());

        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        primary.put_record(NOTE, "b", note("b")).await.unwrap();
        let _lost = feed.next().await.unwrap();
        let after = feed.next().await.unwrap();

        let before = mirror.rev().map(str::to_owned);
        let refused = mirror.handle_frame(&after).await.unwrap_err();
        assert!(matches!(refused, MirrorError::Event(SyncError::Gap { .. })));
        assert_eq!(refused.refusal(), Refusal::CommitGap);
        // refused whole: nothing of the event was kept
        assert_eq!(mirror.rev().map(str::to_owned), before);
        assert!(mirror.entries().is_empty());
        assert_eq!(mirror.seq(), None);

        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        assert_caught_up(&mirror, &server).await;

        // and the stream carries on from there
        primary.put_record(NOTE, "c", note("c")).await.unwrap();
        let next = feed.next().await.unwrap();
        assert_eq!(mirror.handle_frame(&next).await.unwrap().len(), 1);
        assert_eq!(mirror.seq(), Some(feed.last_seq()));
        assert_caught_up(&mirror, &server).await;
    });
}

#[test]
fn a_sync_confirms_what_is_held_or_asks_for_the_repo() {
    run(async {
        let (server, did) = served_key().await;
        let primary = server.primary();
        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        let _commit = feed.next().await.unwrap();
        primary.emit_sync().await.unwrap();
        let sync = feed.next().await.unwrap();

        // a mirror that is already there: confirmed, nothing to fetch
        let mut there = RepoMirror::new(&did, KeyResolver);
        there
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        assert!(there.handle_frame(&sync).await.unwrap().is_empty());
        assert!(there.resync_target().is_none());
        assert_eq!(there.seq(), Some(feed.last_seq()));
        assert_caught_up(&there, &server).await;

        // a mirror that is not: it keeps what it holds and names the
        // commit to fetch, until a checkpoint brings it
        let mut behind = RepoMirror::new(&did, KeyResolver);
        behind.handle_frame(&sync).await.unwrap();
        let target = behind.resync_target().expect("a state to fetch").clone();
        assert_eq!(target.rev, primary.repo().await.rev());
        assert!(behind.commit().is_none() && behind.entries().is_empty());
        behind
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        assert!(behind.resync_target().is_none());
        assert_caught_up(&behind, &server).await;
    });
}

/// A signed commit stays validly signed for ever, so an old `#sync`, an
/// old copy of the repo and an old `#commit` can each be sent again by
/// anyone who saw them. A deleted record is how a capability is revoked:
/// a mirror that went back would grant it again.
#[test]
fn an_older_state_sent_again_is_refused_and_brings_nothing_back() {
    run(async {
        let (server, did) = served_key().await;
        let primary = server.primary();
        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        let mut mirror = RepoMirror::new(&did, KeyResolver);
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();

        // the grant is written, and everything about that moment is kept
        primary
            .put_record(NOTE, "grant", note("yes"))
            .await
            .unwrap();
        let granting = feed.next().await.unwrap();
        mirror.handle_frame(&granting).await.unwrap();
        let old_repo = checkpoint(&server).await;
        let old_rev = primary.repo().await.rev().to_owned();
        primary.emit_sync().await.unwrap();
        let old_sync = feed.next().await.unwrap();
        mirror.handle_frame(&old_sync).await.unwrap();

        // the grant is revoked, and the mirror hears of it
        primary.delete_record(NOTE, "grant").await.unwrap();
        let revoking = feed.next().await.unwrap();
        mirror.handle_frame(&revoking).await.unwrap();
        assert!(mirror.get_record(NOTE, "grant").unwrap().is_none());
        assert_caught_up(&mirror, &server).await;
        let (rev, seq) = (mirror.rev().map(str::to_owned), mirror.seq());

        let stale = |refused: MirrorError, what: &str| {
            assert_eq!(refused.refusal(), Refusal::BadEvent);
            match refused {
                MirrorError::Event(SyncError::Stale { what: named, .. }) => assert_eq!(named, what),
                other => panic!("refused as {other}"),
            }
        };

        // the old #sync, as it was sent: no state to fetch is named
        stale(mirror.handle_frame(&old_sync).await.unwrap_err(), "#sync");
        assert!(mirror.resync_target().is_none());
        // a #sync carrying the whole old repo, which would be adopted
        let whole = Value::map(vec![
            ("blocks", Value::Bytes(old_repo.clone())),
            ("rev", Value::from(old_rev.as_str())),
        ]);
        stale(mirror.apply_sync(&whole).await.unwrap_err(), "#sync");
        // the old repo, as a fetch might be answered with it
        stale(
            mirror.load_checkpoint(&old_repo).await.unwrap_err(),
            "checkpoint",
        );
        // the old commit: stale, and not a gap, which would be answered
        // by fetching the repo
        stale(mirror.handle_frame(&granting).await.unwrap_err(), "#commit");
        // and the commit held itself, sent again
        stale(mirror.handle_frame(&revoking).await.unwrap_err(), "#commit");

        // nothing moved, and the grant did not come back
        assert_eq!((mirror.rev().map(str::to_owned), mirror.seq()), (rev, seq));
        assert!(mirror.get_record(NOTE, "grant").unwrap().is_none());
        assert_caught_up(&mirror, &server).await;

        // where the mirror already is, sent again, changes nothing
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        primary.emit_sync().await.unwrap();
        let current = feed.next().await.unwrap();
        mirror.handle_frame(&current).await.unwrap();
        mirror.handle_frame(&current).await.unwrap();
        assert_caught_up(&mirror, &server).await;
    });
}

/// A `#sync` names a state the mirror does not hold, and the mirror sets
/// out to fetch it. A state between the one held and the one named is
/// newer than what is held and still an old one.
#[test]
fn a_state_older_than_the_one_being_fetched_is_refused() {
    run(async {
        let (server, did) = served_key().await;
        let primary = server.primary();
        let mut mirror = RepoMirror::new(&did, KeyResolver);
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();

        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        let between_commit = feed.next().await.unwrap();
        let between = checkpoint(&server).await;
        let between_rev = primary.repo().await.rev().to_owned();
        primary.put_record(NOTE, "b", note("b")).await.unwrap();
        let _not_heard = feed.next().await.unwrap();
        primary.emit_sync().await.unwrap();
        let sync = feed.next().await.unwrap();
        mirror.handle_frame(&sync).await.unwrap();
        let target = mirror
            .resync_target()
            .expect("a state to fetch")
            .rev
            .clone();

        let stale = |refused: MirrorError| {
            assert!(matches!(
                refused,
                MirrorError::Event(SyncError::Stale { .. })
            ))
        };
        stale(mirror.load_checkpoint(&between).await.unwrap_err());
        let whole = Value::map(vec![
            ("blocks", Value::Bytes(between)),
            ("rev", Value::from(between_rev.as_str())),
        ]);
        stale(mirror.apply_sync(&whole).await.unwrap_err());
        // the commit that led there builds on what is held, and is from
        // before the state named all the same
        stale(mirror.handle_frame(&between_commit).await.unwrap_err());
        // still out to fetch the state named, and holding what it held
        assert_eq!(mirror.resync_target().map(|c| c.rev.clone()), Some(target));
        assert!(mirror.entries().is_empty());

        // the same #sync again changes nothing, and the fetch closes it
        mirror.handle_frame(&sync).await.unwrap();
        assert!(mirror.resync_target().is_some());
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        assert!(mirror.resync_target().is_none());
        assert_caught_up(&mirror, &server).await;
    });
}

#[test]
fn a_commit_is_checked_against_the_document_resolved_now() {
    run(async {
        let (server, pen) = served(ALICE).await;
        let primary = server.primary();
        let directory = Directory::of(document(ALICE, &pen, &[]));
        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        let mut mirror = RepoMirror::new(ALICE, directory.clone());
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();

        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        let frame = feed.next().await.unwrap();

        // no document to be had: nothing was checked, and it may pass
        directory.set(None);
        let refused = mirror.handle_frame(&frame).await.unwrap_err();
        assert!(matches!(refused, MirrorError::Unresolved(_)));
        assert_eq!(refused.refusal(), Refusal::Unresolved);

        // the key was rotated away: the same bytes no longer verify
        let stranger = Signer::generate(SIGNING_ALGORITHM);
        directory.set(Some(document(ALICE, &stranger, &[])));
        let refused = mirror.handle_frame(&frame).await.unwrap_err();
        assert!(matches!(refused, MirrorError::BadSignature(_)));
        assert_eq!(refused.refusal(), Refusal::BadSignature);

        // the signer is in the document, but as a rotation key: those
        // manage the identity and never sign records
        directory.set(Some(document(ALICE, &stranger, &[&pen])));
        let refused = mirror.handle_frame(&frame).await.unwrap_err();
        assert_eq!(refused.refusal(), Refusal::BadSignature);

        // a document with nothing but rotation keys has no signing key
        directory.set(Some(document(ALICE, &pen, &[&pen])));
        let refused = mirror.handle_frame(&frame).await.unwrap_err();
        assert!(matches!(refused, MirrorError::BadDocument { .. }));
        assert_eq!(refused.refusal(), Refusal::BadEvent);

        // a document for somebody else is not alice's
        directory.set(Some(document("did:web:mallory.example", &pen, &[])));
        let refused = mirror.handle_frame(&frame).await.unwrap_err();
        assert!(matches!(refused, MirrorError::BadDocument { .. }));

        // every one of those left the mirror where it was
        assert!(mirror.entries().is_empty() && mirror.seq().is_none());
        directory.set(Some(document(ALICE, &pen, &[])));
        assert_eq!(mirror.handle_frame(&frame).await.unwrap().len(), 1);
        assert_caught_up(&mirror, &server).await;
    });
}

#[test]
fn an_identity_event_has_the_resolver_forget_and_moves_the_cursor() {
    run(async {
        let (server, pen) = served(ALICE).await;
        let primary = server.primary();
        let directory = Directory::of(document(ALICE, &pen, &[]));
        let mut mirror = RepoMirror::new(ALICE, directory.clone());
        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        // a checkpoint carries no seq
        assert_eq!(mirror.seq(), None);

        primary.emit_identity(None).await.unwrap();
        let identity = feed.next().await.unwrap();
        assert!(directory.forgotten().is_empty());
        assert!(mirror.handle_frame(&identity).await.unwrap().is_empty());
        assert_eq!(directory.forgotten(), [ALICE]);
        assert_eq!(mirror.seq(), Some(feed.last_seq()));

        // an event about somebody else is not this mirror's business
        let (_header, body) = decode_frame(&identity).unwrap();
        let Value::Map(mut fields) = body else {
            panic!("an identity body is a map")
        };
        for (name, value) in fields.iter_mut() {
            match name.as_str() {
                "did" => *value = Value::from("did:web:bob.example"),
                "seq" => *value = Value::Integer(999),
                _ => {}
            }
        }
        let foreign = encode_frame("#identity", &Value::Map(fields)).unwrap();
        mirror.handle_frame(&foreign).await.unwrap();
        assert_eq!(directory.forgotten(), [ALICE]);
        assert_eq!(mirror.seq(), Some(feed.last_seq()));
    });
}

#[test]
fn another_peers_commit_and_a_doctored_one_are_refused() {
    run(async {
        let (server, did) = served_key().await;
        let (other, _other_did) = served_key().await;
        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        let mut theirs = other.subscribe(&Request::get(FIREHOSE_PATH)).await;
        let mut mirror = RepoMirror::new(&did, KeyResolver);

        other
            .primary()
            .put_record(NOTE, "a", note("a"))
            .await
            .unwrap();
        let foreign = theirs.next().await.unwrap();
        let refused = mirror.handle_frame(&foreign).await.unwrap_err();
        assert!(matches!(refused, MirrorError::WrongDid { .. }));
        assert_eq!(refused.refusal(), Refusal::BadSignature);

        // a sound commit announced with a write it did not make
        server
            .primary()
            .put_record(NOTE, "a", note("a"))
            .await
            .unwrap();
        let frame = feed.next().await.unwrap();
        let (_header, body) = decode_frame(&frame).unwrap();
        let Value::Map(mut fields) = body else {
            panic!("a commit body is a map")
        };
        for (name, value) in fields.iter_mut() {
            if name == "ops" {
                *value = Value::Array(Vec::new());
            }
        }
        let doctored = encode_frame("#commit", &Value::Map(fields)).unwrap();
        let refused = mirror.handle_frame(&doctored).await.unwrap_err();
        assert_eq!(refused.refusal(), Refusal::BadEvent);
        assert!(mirror.commit().is_none());

        // bytes that are no frame at all
        let refused = mirror.handle_frame(b"not a frame").await.unwrap_err();
        assert!(matches!(refused, MirrorError::Frame(_)));
        assert_eq!(refused.refusal(), Refusal::BadEvent);

        assert_eq!(mirror.handle_frame(&frame).await.unwrap().len(), 1);
        assert_caught_up(&mirror, &server).await;
    });
}

#[test]
fn a_mirror_and_its_futures_cross_threads() {
    fn send<T: Send>(_: &T) {}
    fn sync<T: Sync>(_: &T) {}
    let mut mirror = RepoMirror::new("did:web:alice.example", KeyResolver);
    send(&mirror);
    sync(&mirror);
    send(&mirror.load_checkpoint(b""));
    send(&mirror.handle_frame(b""));
}

/// A mirror holds what it holds in memory, so one started again holds
/// nothing, and on its own would take the first state it is shown. Given
/// the status the last one had, it refuses every older state from its
/// first event, and takes the state the status names.
#[test]
fn a_new_mirror_given_where_the_last_one_was_refuses_every_older_state() {
    use fastatp::mirror::FollowStatus;

    run(async {
        let (server, did) = served_key().await;
        let primary = server.primary();
        let mut feed = server.subscribe(&Request::get(FIREHOSE_PATH)).await;
        let mut mirror = RepoMirror::new(&did, KeyResolver);
        assert!(mirror.status().is_none());
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();

        // the grant is written, and everything about that moment is kept
        primary
            .put_record(NOTE, "grant", note("yes"))
            .await
            .unwrap();
        let granting = feed.next().await.unwrap();
        mirror.handle_frame(&granting).await.unwrap();
        let old_repo = checkpoint(&server).await;
        let old_rev = primary.repo().await.rev().to_owned();
        primary.emit_sync().await.unwrap();
        let old_sync = feed.next().await.unwrap();
        let old = mirror.status().unwrap();
        assert_eq!((old.rev.as_str(), old.records), (old_rev.as_str(), 1));

        // the grant is revoked; the follower saves where it is and stops
        primary.delete_record(NOTE, "grant").await.unwrap();
        mirror
            .handle_frame(&feed.next().await.unwrap())
            .await
            .unwrap();
        let saved = mirror.status().unwrap();
        assert!(saved.rev > old.rev && saved.records == 0 && saved.seq.is_some());
        let (rev, data) = (saved.rev.clone(), saved.data.to_string());
        drop(mirror);

        // with nothing saved, a new mirror takes the old repo
        let mut naive = RepoMirror::new(&did, KeyResolver);
        naive.load_checkpoint(&old_repo).await.unwrap();
        assert!(naive.get_record(NOTE, "grant").unwrap().is_some());

        // with the two strings it saved, it refuses every older state
        let floor = FollowStatus::new(rev, fastatp::cid::Cid::parse(&data).unwrap());
        let mut mirror = RepoMirror::new(&did, KeyResolver).newer_than(&floor);
        let stale = |refused: MirrorError, what: &str| {
            assert_eq!(refused.refusal(), Refusal::BadEvent);
            match refused {
                MirrorError::Event(SyncError::Stale { what: named, .. }) => assert_eq!(named, what),
                other => panic!("refused as {other}"),
            }
        };
        stale(
            mirror.load_checkpoint(&old_repo).await.unwrap_err(),
            "checkpoint",
        );
        stale(mirror.handle_frame(&old_sync).await.unwrap_err(), "#sync");
        let whole = Value::map(vec![
            ("blocks", Value::Bytes(old_repo.clone())),
            ("rev", Value::from(old_rev.as_str())),
        ]);
        stale(mirror.apply_sync(&whole).await.unwrap_err(), "#sync");
        // the old commit: stale, and not a gap, which would ask for a fetch
        stale(mirror.handle_frame(&granting).await.unwrap_err(), "#commit");
        assert!(mirror.status().is_none() && mirror.resync_target().is_none());
        assert!(mirror.entries().is_empty());

        // the same rev over another tree is older too
        let elsewhere = FollowStatus::new(saved.rev.clone(), old.data.clone());
        let mut other = RepoMirror::new(&did, KeyResolver).newer_than(&elsewhere);
        stale(
            other
                .load_checkpoint(&checkpoint(&server).await)
                .await
                .unwrap_err(),
            "checkpoint",
        );

        // the state the status names is taken, and so is what follows it
        mirror
            .load_checkpoint(&checkpoint(&server).await)
            .await
            .unwrap();
        let held = mirror.status().unwrap();
        assert_eq!((&held.rev, &held.data), (&saved.rev, &saved.data));
        primary
            .put_record(NOTE, "later", note("new"))
            .await
            .unwrap();
        mirror
            .handle_frame(&feed.next().await.unwrap())
            .await
            .unwrap();
        assert_caught_up(&mirror, &server).await;
    });
}

#[test]
fn what_a_mirror_verified_is_kept_and_taken_up_again_without_the_producer() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let did = pen.did_key();
        let repo = Repo::create(&did, pen.clone(), Storage::memory_with_blobs())
            .await
            .unwrap();
        let server = PeerServer::new(repo);
        let mut mirror = RepoMirror::new(&did, KeyResolver);
        assert!(mirror.export_car().unwrap().is_none());

        let primary = server.primary();
        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        primary.put_record(NOTE, "b", note("b")).await.unwrap();
        primary.delete_record(NOTE, "a").await.unwrap();
        primary.put_record(NOTE, "c", note("c")).await.unwrap();
        // followed commit by commit: the tree's nodes were never kept
        let mut feed = from_the_start(&server).await;
        for _ in 0..6 {
            mirror
                .handle_frame(&feed.next().await.unwrap())
                .await
                .unwrap();
        }
        assert_caught_up(&mirror, &server).await;

        let kept = mirror.export_car().unwrap().unwrap();
        // the producer's own signed commit comes back
        let (roots, _blocks) = fastatp_core::car::decode_car(&kept).unwrap();
        assert_eq!(roots, [primary.repo().await.commit_cid().clone()]);

        // a new mirror takes it up, checking it again, and goes on
        let mut again = RepoMirror::new(&did, KeyResolver);
        again.load_checkpoint(&kept).await.unwrap();
        assert_caught_up(&again, &server).await;
        primary.put_record(NOTE, "d", note("d")).await.unwrap();
        again
            .handle_frame(&feed.next().await.unwrap())
            .await
            .unwrap();
        assert_caught_up(&again, &server).await;

        // and so does a frozen repo, on a disk of the builder's choosing
        let frozen = Repo::from_car(&did, &kept, &pen.public_key(), Storage::memory())
            .await
            .unwrap();
        assert_eq!(frozen.get_record(NOTE, "b").unwrap(), Some(note("b")));
        assert_eq!(frozen.get_record(NOTE, "a").unwrap(), None);
    });
}

#[test]
fn a_follower_cuts_the_proofs_its_producer_would() {
    run(async {
        use fastatp::mirror::decode_frame;
        use fastatp::proof::{self, Expect};
        use fastatp::repo::RepoError;

        let (server, did) = served_key().await;
        let mut mirror = RepoMirror::new(&did, KeyResolver);
        assert!(matches!(
            mirror.prove_absent(NOTE, "a"),
            Err(RepoError::Invalid(_))
        ));
        let primary = server.primary();
        for rkey in ["a", "b", "c"] {
            primary.put_record(NOTE, rkey, note(rkey)).await.unwrap();
        }
        primary.delete_record(NOTE, "b").await.unwrap();
        let mut feed = from_the_start(&server).await;
        let mut commits = 0;
        while commits < 4 {
            let frame = feed.next().await.unwrap();
            // a builder can look at a frame without decoding it by hand
            let (header, _body) = decode_frame(&frame).unwrap();
            commits += usize::from(header.get("t").and_then(Value::as_str) == Some("#commit"));
            mirror.handle_frame(&frame).await.unwrap();
        }

        let repo = primary.repo().await;
        for rkey in ["a", "c"] {
            let cut = mirror.prove(NOTE, rkey).unwrap();
            // the very proof the producer would cut, from what was verified
            assert_eq!(cut, repo.prove(NOTE, rkey).unwrap());
            let path = format!("{NOTE}/{rkey}");
            let read = proof::verify(&cut, &KeyResolver, Expect::any().signer(&did).path(&path))
                .await
                .unwrap();
            assert_eq!(read.record, note(rkey));
        }
        let gone = mirror.prove_absent(NOTE, "b").unwrap();
        assert_eq!(gone, repo.prove_absent(NOTE, "b").unwrap());
        proof::verify_absent(&gone, &format!("{NOTE}/b"), &KeyResolver, Expect::any())
            .await
            .unwrap();
        for limit in [1, 9] {
            assert_eq!(
                mirror.prove_newest(NOTE, limit, None).unwrap(),
                repo.prove_newest(NOTE, limit, None).unwrap()
            );
        }
        assert!(matches!(
            mirror.prove(NOTE, "b"),
            Err(RepoError::NoRecord(_))
        ));
        assert!(matches!(
            mirror.prove_absent(NOTE, "a"),
            Err(RepoError::RecordExists(_))
        ));
    });
}
