//! A peer app: two apps follow each other and exchange records, handlers
//! get only what verified, and a builder decides what follows a refusal.
//! Frames come from a peer server in the same process, with no socket.
#![cfg(feature = "http")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastatp::app::{AppError, Envelope, PeerApp};
use fastatp::crypto::{Pen, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::policy::{DeprecatedKey, Next, Refusal, Refused, Seen};
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{
    PeerServer, Request, Subscription, FIREHOSE_PATH, GET_REPO_PATH, SEQ_HEADER,
};
use fastatp::source::{Checkpoint, FrameSource, SourceError};
use fastatp::storage::Storage;
use fastatp::BoxFuture;
use tokio::sync::mpsc;

const NOTE: &str = "com.example.note";
const THANKS: &str = "com.example.thanks";

fn note(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from(text)),
    ])
}

async fn server() -> PeerServer {
    let pen = Pen::generate(SIGNING_ALGORITHM);
    let repo = Repo::create(pen.did_key(), pen, Storage::memory_with_blobs())
        .await
        .unwrap();
    PeerServer::new(repo)
}

async fn app() -> PeerApp {
    PeerApp::new(server().await, KeyResolver)
}

/// A peer server's firehose read in the same process, which can be told
/// to lose frames.
struct Local {
    server: PeerServer,
    feed: Option<Subscription>,
    cursor: Option<i64>,
    lose: Arc<AtomicUsize>,
    checkpoints: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

impl Local {
    fn of(app: &PeerApp) -> Self {
        Local {
            server: app.server().clone(),
            feed: None,
            cursor: None,
            lose: Arc::default(),
            checkpoints: Arc::default(),
            closed: Arc::default(),
        }
    }
}

impl FrameSource for Local {
    fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
        Box::pin(async move {
            let mut request = Request::get(FIREHOSE_PATH);
            if let Some(cursor) = self.cursor {
                request = request.with_query("cursor", cursor.to_string());
            }
            self.feed = Some(self.server.subscribe(&request).await);
            Ok(())
        })
    }

    fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
        Box::pin(async move {
            loop {
                let Some(feed) = self.feed.as_mut() else {
                    return Ok(None);
                };
                let frame = feed.next().await;
                // only this source's task takes from the count
                let left = self.lose.load(Ordering::SeqCst);
                let lost = left > 0;
                if lost {
                    self.lose.store(left - 1, Ordering::SeqCst);
                }
                if frame.is_some() && lost {
                    continue;
                }
                return Ok(frame);
            }
        })
    }

    fn advance(&mut self, cursor: i64) {
        self.cursor = Some(cursor);
    }

    fn checkpoint<'a>(
        &'a mut self,
        did: &'a str,
    ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
        Box::pin(async move {
            self.checkpoints.fetch_add(1, Ordering::SeqCst);
            let request = Request::get(GET_REPO_PATH).with_query("did", did);
            let answer = self.server.handle(request).await;
            let seq = answer.header(SEQ_HEADER).and_then(|seq| seq.parse().ok());
            let mut fetched = Checkpoint::new(answer.body);
            if let Some(seq) = seq {
                fetched = fetched.at(seq);
            }
            Ok(Some(fetched))
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.feed = None;
            self.closed.fetch_add(1, Ordering::SeqCst);
        })
    }
}

/// A handler that sends every envelope it is given down a channel.
fn collect(app: &PeerApp, record_type: &str) -> mpsc::UnboundedReceiver<Envelope> {
    let (sent, received) = mpsc::unbounded_channel();
    app.on(record_type, move |mail| {
        let sent = sent.clone();
        async move {
            sent.send(mail)?;
            Ok(())
        }
    });
    received
}

async fn next(received: &mut mpsc::UnboundedReceiver<Envelope>) -> Envelope {
    tokio::time::timeout(Duration::from_secs(10), received.recv())
        .await
        .expect("a record within ten seconds")
        .expect("the handler is still registered")
}

/// Nothing more arrives for a moment.
async fn quiet(received: &mut mpsc::UnboundedReceiver<Envelope>) -> bool {
    tokio::time::timeout(Duration::from_millis(200), received.recv())
        .await
        .is_err()
}

async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    for _ in 0..500 {
        if holds() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what} did not come about");
}

#[tokio::test]
async fn two_apps_follow_each_other_and_exchange_signed_records() {
    let (alice, bob) = (app().await, app().await);

    // bob thanks alice for every note, with a record of his own
    let replies = bob.clone();
    bob.on(NOTE, move |mail| {
        let replies = replies.clone();
        async move {
            let thanks = Value::map(vec![
                ("$type", Value::from(THANKS)),
                ("to", Value::from(mail.issuer_did.as_str())),
                ("context_id", Value::from(mail.rkey.as_str())),
            ]);
            replies.emit(THANKS, &mail.rkey, thanks).await?;
            Ok(())
        }
    });
    let mut thanked = collect(&alice, THANKS);

    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    alice.follow(&bob.did(), Local::of(&bob)).await.unwrap();
    assert_eq!(bob.following(), [alice.did()]);

    let written = alice.emit(NOTE, "first", note("hello")).await.unwrap();
    let mail = next(&mut thanked).await;
    assert_eq!(mail.issuer_did, bob.did());
    assert_eq!(
        (mail.collection.as_str(), mail.rkey.as_str()),
        (THANKS, "first")
    );
    assert_eq!(mail.record_type(), Some(THANKS));
    assert_eq!(mail.context_id(), Some("first"));
    assert_eq!(
        mail.record.get("to").and_then(Value::as_str),
        Some(alice.did().as_str())
    );
    assert!(mail.received_at.ends_with('Z'));
    assert!(written.is_some());

    // what bob answered is in bob's repo, signed, for anyone to check
    let held = bob.server().primary();
    let held = held.repo().await;
    assert_eq!(held.get_record(THANKS, "first").unwrap(), Some(mail.record));

    alice.close().await;
    bob.close().await;
}

#[tokio::test]
async fn ordered_handlers_keep_a_producers_order() {
    let (alice, bob) = (app().await, app().await);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    bob.on_ordered(NOTE, move |mail| {
        let log = log.clone();
        async move {
            // the first ones take longest: only waiting keeps the order
            let n: u64 = mail.rkey.parse()?;
            tokio::time::sleep(Duration::from_millis(20u64.saturating_sub(n * 2))).await;
            log.lock().unwrap().push(n);
            Ok(())
        }
    });
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    for n in 0..10 {
        alice
            .emit(NOTE, &n.to_string(), note(&format!("note {n}")))
            .await
            .unwrap();
    }
    until("ten notes handled", || seen.lock().unwrap().len() == 10).await;
    assert_eq!(*seen.lock().unwrap(), (0..10).collect::<Vec<u64>>());
    bob.close().await;
}

#[tokio::test]
async fn a_handler_that_fails_or_panics_does_not_stop_the_follow() {
    let (alice, bob) = (app().await, app().await);
    let (sent, mut received) = mpsc::unbounded_channel();
    bob.on_ordered(NOTE, move |mail| {
        let sent = sent.clone();
        async move {
            match mail.rkey.as_str() {
                "fails" => Err("no".into()),
                "panics" => panic!("a handler's bug"),
                _ => {
                    sent.send(mail)?;
                    Ok(())
                }
            }
        }
    });
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    for rkey in ["fails", "panics", "fine"] {
        alice.emit(NOTE, rkey, note(rkey)).await.unwrap();
    }
    assert_eq!(next(&mut received).await.rkey, "fine");

    // a record of a type nobody registered for is passed over
    let other = Value::map(vec![("$type", Value::from("com.example.other"))]);
    alice.emit("com.example.other", "x", other).await.unwrap();
    alice.emit(NOTE, "after", note("after")).await.unwrap();
    assert_eq!(next(&mut received).await.rkey, "after");
    bob.close().await;
}

#[tokio::test]
async fn a_gap_is_closed_by_a_checkpoint_unless_the_builder_says_otherwise() {
    let (alice, bob) = (app().await, app().await);
    let mut notes = collect(&bob, NOTE);
    let source = Local::of(&alice);
    let (lose, checkpoints) = (source.lose.clone(), source.checkpoints.clone());
    bob.follow(&alice.did(), source).await.unwrap();

    alice.emit(NOTE, "a", note("a")).await.unwrap();
    assert_eq!(next(&mut notes).await.rkey, "a");

    // one commit never arrives; the next does not follow what bob holds
    lose.store(1, Ordering::SeqCst);
    alice.emit(NOTE, "lost", note("lost")).await.unwrap();
    until("the frame to be lost", || lose.load(Ordering::SeqCst) == 0).await;
    alice.emit(NOTE, "b", note("b")).await.unwrap();
    until("a checkpoint", || checkpoints.load(Ordering::SeqCst) == 1).await;

    // bob's copy is whole again: the note that was lost and the one that
    // could not be applied both reach the handler, verified in the repo
    // that was fetched, and the stream carries on from it
    let mut recovered = [next(&mut notes).await.rkey, next(&mut notes).await.rkey];
    recovered.sort();
    assert_eq!(recovered, ["b", "lost"]);
    alice.emit(NOTE, "c", note("c")).await.unwrap();
    assert_eq!(next(&mut notes).await.rkey, "c");
    assert_eq!(checkpoints.load(Ordering::SeqCst), 1);

    // a builder who would sooner stop: told the kind and the producer,
    // at the time, and the answer is theirs
    let told = Arc::new(Mutex::new(Vec::new()));
    let record = told.clone();
    bob.on_refusal(Refusal::CommitGap, move |refused: &Refused<'_>| {
        record.lock().unwrap().push((
            refused.kind,
            refused.did.to_owned(),
            refused.error.to_string(),
        ));
        Next::Unfollow
    });
    lose.store(1, Ordering::SeqCst);
    alice
        .emit(NOTE, "lost-again", note("lost again"))
        .await
        .unwrap();
    until("the frame to be lost", || lose.load(Ordering::SeqCst) == 0).await;
    alice.emit(NOTE, "d", note("d")).await.unwrap();
    until("bob to unfollow", || bob.following().is_empty()).await;

    let told = told.lock().unwrap().clone();
    assert_eq!(told.len(), 1);
    assert_eq!(
        (told[0].0, told[0].1.as_str()),
        (Refusal::CommitGap, alice.did().as_str())
    );
    assert_eq!(checkpoints.load(Ordering::SeqCst), 1);
    assert!(quiet(&mut notes).await);
    bob.close().await;
}

#[tokio::test]
async fn a_refusal_handler_that_panics_gets_the_default() {
    let (alice, bob) = (app().await, app().await);
    let mut notes = collect(&bob, NOTE);
    let source = Local::of(&alice);
    let (lose, checkpoints) = (source.lose.clone(), source.checkpoints.clone());
    bob.on_refusal(Refusal::CommitGap, |_: &Refused<'_>| -> Next {
        panic!("a handler's bug")
    });
    bob.follow(&alice.did(), source).await.unwrap();

    lose.store(1, Ordering::SeqCst);
    alice.emit(NOTE, "lost", note("lost")).await.unwrap();
    until("the frame to be lost", || lose.load(Ordering::SeqCst) == 0).await;
    alice.emit(NOTE, "b", note("b")).await.unwrap();
    until("a checkpoint", || checkpoints.load(Ordering::SeqCst) == 1).await;
    let mut recovered = [next(&mut notes).await.rkey, next(&mut notes).await.rkey];
    recovered.sort();
    assert_eq!(recovered, ["b", "lost"]);
    alice.emit(NOTE, "c", note("c")).await.unwrap();
    assert_eq!(next(&mut notes).await.rkey, "c");
    assert_eq!(bob.following(), [alice.did()]);
    bob.close().await;
}

#[tokio::test]
async fn a_sync_brings_the_records_a_follower_did_not_hold() {
    let (alice, bob) = (app().await, app().await);
    alice.emit(NOTE, "before", note("before")).await.unwrap();
    let mut notes = collect(&bob, NOTE);
    // bob joins at the live tail and holds nothing
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    assert!(quiet(&mut notes).await);

    // alice asserts where her repo is: bob fetches it and learns the note
    alice.server().primary().emit_sync().await.unwrap();
    assert_eq!(next(&mut notes).await.rkey, "before");
    alice.emit(NOTE, "after", note("after")).await.unwrap();
    assert_eq!(next(&mut notes).await.rkey, "after");
    bob.close().await;
}

#[tokio::test]
async fn a_record_that_comes_twice_is_handled_once_unless_told_otherwise() {
    let alice = app().await;
    let once = app().await;
    let twice = PeerApp::builder(server().await, KeyResolver)
        .dedupe(false)
        .build();
    let (mut seen_once, mut seen_twice) = (collect(&once, NOTE), collect(&twice, NOTE));
    once.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    twice.follow(&alice.did(), Local::of(&alice)).await.unwrap();

    // the same record under two keys has one CID
    alice.emit(NOTE, "a", note("same")).await.unwrap();
    alice.emit(NOTE, "b", note("same")).await.unwrap();
    alice.emit(NOTE, "c", note("other")).await.unwrap();

    assert_eq!(next(&mut seen_once).await.rkey, "a");
    assert_eq!(next(&mut seen_once).await.rkey, "c");
    let mut rkeys = Vec::new();
    for _ in 0..3 {
        rkeys.push(next(&mut seen_twice).await.rkey);
    }
    rkeys.sort();
    assert_eq!(rkeys, ["a", "b", "c"]);
    once.close().await;
    twice.close().await;
}

#[tokio::test]
async fn unfollowing_and_closing_stop_what_they_say() {
    let (alice, bob) = (app().await, app().await);
    let mut notes = collect(&bob, NOTE);
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    // following again changes nothing
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    assert_eq!(bob.following().len(), 1);

    alice.emit(NOTE, "a", note("a")).await.unwrap();
    assert_eq!(next(&mut notes).await.rkey, "a");

    bob.unfollow(&alice.did()).await;
    bob.unfollow(&alice.did()).await;
    assert!(bob.following().is_empty());
    alice.emit(NOTE, "b", note("b")).await.unwrap();
    assert!(quiet(&mut notes).await);

    // and can be taken up again. The new follow holds nothing, so the
    // first commit it hears is a gap: the repo is fetched, and what bob
    // missed arrives with it. What he already handled does not come twice
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    alice.emit(NOTE, "c", note("c")).await.unwrap();
    let mut caught_up = [next(&mut notes).await.rkey, next(&mut notes).await.rkey];
    caught_up.sort();
    assert_eq!(caught_up, ["b", "c"]);
    assert!(quiet(&mut notes).await);

    bob.close().await;
    assert!(bob.following().is_empty());
    let refused = bob.follow(&alice.did(), Local::of(&alice)).await;
    assert!(matches!(refused, Err(AppError::Closed)));
    // its server still writes: closing the app stops following, no more
    assert!(bob.emit(NOTE, "mine", note("mine")).await.is_ok());
}

#[tokio::test]
async fn an_app_that_is_dropped_stops_its_follows() {
    let (alice, bob) = (app().await, app().await);
    let source = Local::of(&alice);
    let closed = source.closed.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    // no close: the last handle simply goes away
    drop(bob);
    until("the source to be closed", || {
        closed.load(Ordering::SeqCst) == 1
    })
    .await;
}

#[tokio::test]
async fn a_record_nobody_handled_is_not_counted_as_seen() {
    const OTHER: &str = "com.example.other";
    let (alice, bob) = (app().await, app().await);
    let mut notes = collect(&bob, NOTE);
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    let other = Value::map(vec![("$type", Value::from(OTHER))]);
    alice.emit(OTHER, "early", other).await.unwrap();
    alice.emit(NOTE, "a", note("a")).await.unwrap();
    // the note came after it, so the other record has gone by
    assert_eq!(next(&mut notes).await.rkey, "a");
    // registered once it had, with nobody there to take it
    let mut others = collect(&bob, OTHER);

    // when it comes again, by a fresh follow's checkpoint, it is handed on
    bob.unfollow(&alice.did()).await;
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    alice.emit(NOTE, "c", note("c")).await.unwrap();
    assert_eq!(next(&mut others).await.rkey, "early");
    bob.close().await;
}

#[tokio::test]
async fn a_deprecated_key_handler_is_for_commits() {
    let bob = app().await;
    assert!(bob
        .on_deprecated_key(Seen::Commit, |_: &DeprecatedKey| false)
        .is_ok());
    let refused = bob.on_deprecated_key(Seen::Knock, |_: &DeprecatedKey| false);
    assert!(matches!(refused, Err(AppError::NotSeenHere(Seen::Knock))));
}

#[tokio::test]
async fn an_app_and_its_futures_cross_threads() {
    fn send<T: Send>(_: &T) {}
    fn sync<T: Sync>(_: &T) {}
    let (alice, bob) = (app().await, app().await);
    send(&bob);
    sync(&bob);
    send(&bob.follow("did:key:nobody", Local::of(&alice)));
    send(&bob.emit(NOTE, "a", note("a")));
    send(&bob.unfollow("did:key:nobody"));
    send(&bob.close());
}

// --- the builder's choice of signing algorithm (ADR 0009) ---------------------

/// The documents of this test's `did:web` peers, by DID.
#[derive(Clone, Default)]
struct Documents(Arc<Mutex<std::collections::HashMap<String, Value>>>);

impl fastatp::resolver::Resolver for Documents {
    fn resolve<'a>(
        &'a self,
        did: &'a str,
    ) -> BoxFuture<'a, Result<Value, fastatp::resolver::ResolveError>> {
        Box::pin(async move {
            self.0
                .lock()
                .unwrap()
                .get(did)
                .cloned()
                .ok_or_else(|| fastatp::resolver::ResolveError::NoResolver(did.to_owned()))
        })
    }
}

/// A peer server whose every record is signed with a post-quantum pen,
/// and its document published where the test's peers resolve.
async fn post_quantum_server(domain: &str, documents: &Documents) -> PeerServer {
    use fastatp::crypto::POST_QUANTUM_SIGNING_ALGORITHM;

    let pen = Pen::generate(POST_QUANTUM_SIGNING_ALGORITHM);
    let did = format!("did:web:{domain}");
    let document = Value::map(vec![
        ("id", Value::from(did.as_str())),
        (
            "verificationMethod",
            Value::Array(vec![Value::map(vec![
                ("id", Value::from(format!("{did}#atproto").as_str())),
                ("type", Value::from("Multikey")),
                ("controller", Value::from(did.as_str())),
                ("publicKeyMultibase", Value::from(pen.multikey().as_str())),
            ])]),
        ),
    ]);
    documents.0.lock().unwrap().insert(did.clone(), document);
    let repo = Repo::create(did, pen, Storage::memory_with_blobs())
        .await
        .unwrap();
    PeerServer::new(repo)
}

#[tokio::test]
async fn two_post_quantum_apps_follow_each_other_and_a_default_app_refuses_them() {
    use fastatp::crypto::{AcceptedAlgorithms, POST_QUANTUM_SIGNING_ALGORITHM};
    use fastatp_core::crypto::MLDSA87_SIGNATURE_LEN;

    let documents = Documents::default();
    let accepting = || AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM);
    let alice = PeerApp::builder(
        post_quantum_server("alice.example", &documents).await,
        documents.clone(),
    )
    .accepting(accepting())
    .build();
    let bob = PeerApp::builder(
        post_quantum_server("bob.example", &documents).await,
        documents.clone(),
    )
    .accepting(accepting())
    .build();

    let replies = bob.clone();
    bob.on(NOTE, move |mail| {
        let replies = replies.clone();
        async move {
            let thanks = Value::map(vec![
                ("$type", Value::from(THANKS)),
                ("to", Value::from(mail.issuer_did.as_str())),
            ]);
            replies.emit(THANKS, &mail.rkey, thanks).await?;
            Ok(())
        }
    });
    let mut thanked = collect(&alice, THANKS);

    // a peer that chose nothing follows alice too, and is told why it
    // hears nothing
    let carol = PeerApp::new(server().await, documents.clone());
    let mut heard = collect(&carol, NOTE);
    let told = Arc::new(Mutex::new(Vec::new()));
    let record = told.clone();
    carol.on_refusal(Refusal::BadEvent, move |refused: &Refused<'_>| {
        record.lock().unwrap().push(refused.error.to_string());
        Next::Ignore
    });

    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    alice.follow(&bob.did(), Local::of(&bob)).await.unwrap();
    carol.follow(&alice.did(), Local::of(&alice)).await.unwrap();

    alice.emit(NOTE, "first", note("hello")).await.unwrap();
    let mail = next(&mut thanked).await;
    assert_eq!(mail.issuer_did, bob.did());
    assert_eq!(mail.rkey, "first");

    // every commit either peer wrote carries its post-quantum signature
    for app in [&alice, &bob] {
        let held = app.server().primary();
        let held = held.repo().await;
        assert_eq!(held.commit().sig.len(), MLDSA87_SIGNATURE_LEN);
    }

    until("the default peer to refuse", || {
        !told.lock().unwrap().is_empty()
    })
    .await;
    let said = told.lock().unwrap()[0].clone();
    assert!(
        said.contains("mldsa-87") && said.contains("not chosen to accept"),
        "{said}"
    );
    assert!(quiet(&mut heard).await);

    alice.close().await;
    bob.close().await;
    carol.close().await;
}
