//! A peer app: two apps follow each other and exchange records, handlers
//! get only what verified, and a builder decides what follows a refusal.
//! Frames come from a peer server in the same process, with no socket.
#![cfg(feature = "http")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastatp::app::{AppError, Envelope, PeerApp};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::policy::{DeprecatedKey, Ended, FollowEnded, Next, Refusal, Refused, Seen};
use fastatp::repo::Repo;
use fastatp::resolver::{HttpFetch, KeyResolver, WebResolver};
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
    let pen = Signer::generate(SIGNING_ALGORITHM);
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
async fn the_copy_of_a_followed_repo_shows_what_its_owner_deleted() {
    let (alice, bob) = (app().await, app().await);
    assert!(bob.mirror(&alice.did()).await.is_none());
    let mut heard = collect(&bob, NOTE);
    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();

    alice.emit(NOTE, "kept", note("kept")).await.unwrap();
    alice.emit(NOTE, "gone", note("withdrawn")).await.unwrap();
    next(&mut heard).await;
    next(&mut heard).await;
    let before = bob.mirror(&alice.did()).await.unwrap().entries().clone();
    assert_eq!(before.len(), 2);

    // a handler hears of no deletion; the copy shows it
    alice
        .server()
        .primary()
        .delete_record(NOTE, "gone")
        .await
        .unwrap();
    for _ in 0..500 {
        if bob.mirror(&alice.did()).await.unwrap().entries().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let copy = bob.mirror(&alice.did()).await.unwrap();
    let removed: Vec<&String> = before
        .keys()
        .filter(|path| !copy.entries().contains_key(*path))
        .collect();
    assert_eq!(removed, [&format!("{NOTE}/gone")]);
    assert!(copy.get_record(NOTE, "gone").unwrap().is_none());
    assert_eq!(
        copy.get_record(NOTE, "kept")
            .unwrap()
            .and_then(|record| record
                .get("text")
                .and_then(Value::as_str)
                .map(str::to_owned)),
        Some("kept".to_owned())
    );
    assert!(quiet(&mut heard).await);
    drop(copy);

    bob.unfollow(&alice.did()).await;
    assert!(bob.mirror(&alice.did()).await.is_none());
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
    let mail = next(&mut notes).await;
    assert_eq!(mail.rkey, "before");
    // each says the commit it was seen in, so the two can be ordered
    let caught_up = alice.server().primary().repo().await.rev().to_owned();
    assert_eq!(mail.rev, caught_up);
    alice.emit(NOTE, "after", note("after")).await.unwrap();
    let mail = next(&mut notes).await;
    assert_eq!(mail.rkey, "after");
    assert_eq!(mail.rev, alice.server().primary().repo().await.rev());
    assert!(mail.rev > caught_up);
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
async fn a_deprecated_key_handler_is_for_a_commit_or_a_pushed_proof() {
    let bob = app().await;
    assert!(bob
        .on_deprecated_key(Seen::Commit, |_: &DeprecatedKey| false)
        .is_ok());
    let refused = bob.on_deprecated_key(Seen::Knock, |_: &DeprecatedKey| false);
    assert!(matches!(refused, Err(AppError::NotSeenHere(Seen::Knock))));
    assert!(bob
        .on_deprecated_key(Seen::PushedProof, |_: &DeprecatedKey| false)
        .is_ok());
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

// --- the hooks the audit added (ADR 0010) ---------------------------------

/// What a [`Faulty`] source does before it reads the firehose.
enum Step {
    /// The producer's own error frame.
    ProducerError(&'static str),
    /// A frame too large to take in.
    TooLarge,
    /// The producer closes its firehose.
    Close,
    /// The source fails for good.
    Fail,
}

/// A [`Local`] source that plays `steps` first, and whose checkpoint
/// fetch can be made to fail.
struct Faulty {
    local: Local,
    steps: std::collections::VecDeque<Step>,
    /// How many checkpoint fetches fail before one works.
    failing: Arc<AtomicUsize>,
    /// No checkpoint can be fetched at all.
    unfetchable: bool,
    /// The checkpoint fetched is another producer's.
    forged: Option<PeerServer>,
}

impl Faulty {
    fn of(app: &PeerApp, steps: Vec<Step>) -> Self {
        Faulty {
            local: Local::of(app),
            steps: steps.into(),
            failing: Arc::default(),
            unfetchable: false,
            forged: None,
        }
    }
}

impl FrameSource for Faulty {
    fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
        self.local.open()
    }

    fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
        match self.steps.pop_front() {
            Some(Step::ProducerError(name)) => {
                let frame = fastatp_core::sync::encode_error_frame(name, Some("evicted")).unwrap();
                Box::pin(async move { Ok(Some(frame)) })
            }
            Some(Step::TooLarge) => {
                Box::pin(async { Err(SourceError::FrameTooLarge { limit: 1024 }) })
            }
            Some(Step::Close) => Box::pin(async { Ok(None) }),
            Some(Step::Fail) => {
                Box::pin(async { Err(SourceError::Failed("the line is cut".to_owned())) })
            }
            None => self.local.next(),
        }
    }

    fn advance(&mut self, cursor: i64) {
        self.local.advance(cursor);
    }

    fn checkpoint<'a>(
        &'a mut self,
        did: &'a str,
    ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
        Box::pin(async move {
            if self.unfetchable {
                self.local.checkpoints.fetch_add(1, Ordering::SeqCst);
                return Ok(None);
            }
            let left = self.failing.load(Ordering::SeqCst);
            if left > 0 {
                self.failing.store(left - 1, Ordering::SeqCst);
                self.local.checkpoints.fetch_add(1, Ordering::SeqCst);
                return Err(SourceError::Failed("the shelf is down".to_owned()));
            }
            if let Some(other) = &self.forged {
                self.local.checkpoints.fetch_add(1, Ordering::SeqCst);
                let request = Request::get(GET_REPO_PATH);
                return Ok(Some(Checkpoint::new(other.handle(request).await.body)));
            }
            self.local.checkpoint(did).await
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        self.local.close()
    }
}

/// The kind, the error as text, and the producer's own error name.
type Told = Arc<Mutex<Vec<(Refusal, String, Option<String>)>>>;

/// A refusal handler that notes what it was told and answers `next`.
fn answering(told: &Told, next: Next) -> impl Fn(&Refused<'_>) -> Next + Send + Sync + 'static {
    let told = told.clone();
    move |refused: &Refused<'_>| {
        told.lock().unwrap().push((
            refused.kind,
            refused.error.to_string(),
            refused
                .error
                .producer_error()
                .map(|(name, _message)| name.to_owned()),
        ));
        next
    }
}

#[tokio::test]
async fn a_producers_error_recovers_unless_the_builder_lets_go() {
    // no handler: the producer's whole repo is fetched, as it always was,
    // for its error frame and for a frame too large to read
    let (alice, bob) = (app().await, app().await);
    alice.emit(NOTE, "a", note("a")).await.unwrap();
    let mut notes = collect(&bob, NOTE);
    let source = Faulty::of(
        &alice,
        vec![Step::ProducerError("ConsumerTooSlow"), Step::TooLarge],
    );
    let checkpoints = source.local.checkpoints.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    until("two checkpoints", || {
        checkpoints.load(Ordering::SeqCst) == 2
    })
    .await;
    assert_eq!(next(&mut notes).await.rkey, "a");
    assert_eq!(bob.following(), [alice.did()]);
    bob.close().await;

    // a handler is told which error it was, and can let go
    let bob = app().await;
    let told = Told::default();
    bob.on_refusal(Refusal::ProducerError, answering(&told, Next::Unfollow));
    // a handler for another kind is not asked about it. Counted, since
    // a panic in a handler would only be logged
    let other_kind = Arc::new(AtomicUsize::new(0));
    let asked = other_kind.clone();
    bob.on_refusal(Refusal::BadEvent, move |_: &Refused<'_>| {
        asked.fetch_add(1, Ordering::SeqCst);
        Next::Ignore
    });
    let source = Faulty::of(&alice, vec![Step::ProducerError("ConsumerTooSlow")]);
    let (checkpoints, closed) = (
        source.local.checkpoints.clone(),
        source.local.closed.clone(),
    );
    bob.follow(&alice.did(), source).await.unwrap();
    until("bob to unfollow", || closed.load(Ordering::SeqCst) == 1).await;
    assert!(bob.following().is_empty());
    assert_eq!(checkpoints.load(Ordering::SeqCst), 0);
    let told = told.lock().unwrap().clone();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].0, Refusal::ProducerError);
    assert_eq!(told[0].2.as_deref(), Some("ConsumerTooSlow"));
    assert_eq!(other_kind.load(Ordering::SeqCst), 0);
    bob.close().await;

    // it cannot be ignored: there is no event to drop, so the default is
    // done
    let bob = app().await;
    bob.on_refusal(Refusal::ProducerError, |_: &Refused<'_>| Next::Ignore);
    let source = Faulty::of(&alice, vec![Step::TooLarge]);
    let checkpoints = source.local.checkpoints.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    until("a checkpoint", || checkpoints.load(Ordering::SeqCst) == 1).await;
    assert_eq!(bob.following(), [alice.did()]);
    bob.close().await;
}

#[tokio::test]
async fn a_recovery_that_fails_is_ignored_unless_the_builder_says() {
    let alice = app().await;
    alice.emit(NOTE, "a", note("a")).await.unwrap();

    // no handler: the copy stays as it was and the follow goes on
    let bob = app().await;
    let mut notes = collect(&bob, NOTE);
    let source = Faulty::of(&alice, vec![Step::ProducerError("FutureCursor")]);
    source.failing.store(1, Ordering::SeqCst);
    let checkpoints = source.local.checkpoints.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    until("a checkpoint", || checkpoints.load(Ordering::SeqCst) == 1).await;
    alice.emit(NOTE, "b", note("b")).await.unwrap();
    let mut heard = vec![next(&mut notes).await.rkey];
    if heard[0] != "b" {
        heard.push(next(&mut notes).await.rkey);
    }
    assert!(heard.contains(&"b".to_owned()));
    assert_eq!(bob.following(), [alice.did()]);
    bob.close().await;

    // a handler hears why, and Recover tries once more
    let bob = app().await;
    let mut notes = collect(&bob, NOTE);
    let told = Told::default();
    bob.on_refusal(Refusal::RecoveryFailed, answering(&told, Next::Recover));
    let source = Faulty::of(&alice, vec![Step::ProducerError("FutureCursor")]);
    source.failing.store(2, Ordering::SeqCst);
    let checkpoints = source.local.checkpoints.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    until("the third fetch", || {
        checkpoints.load(Ordering::SeqCst) == 3
    })
    .await;
    // what the third fetch brought reaches the handler
    let mut adopted = [next(&mut notes).await.rkey, next(&mut notes).await.rkey];
    adopted.sort();
    assert_eq!(adopted, ["a", "b"]);
    let heard = told.lock().unwrap().clone();
    assert_eq!(heard.len(), 2);
    for (kind, why, _) in &heard {
        assert_eq!(*kind, Refusal::RecoveryFailed);
        assert!(why.contains("the shelf is down"), "{why}");
    }
    bob.close().await;

    // and Unfollow lets go of the producer
    let bob = app().await;
    bob.on_refusal(Refusal::RecoveryFailed, |_: &Refused<'_>| Next::Unfollow);
    let source = Faulty::of(&alice, vec![Step::ProducerError("FutureCursor")]);
    source.failing.store(1, Ordering::SeqCst);
    let closed = source.local.closed.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    until("bob to unfollow", || closed.load(Ordering::SeqCst) == 1).await;
    assert!(bob.following().is_empty());
    bob.close().await;
}

#[tokio::test]
async fn a_recovery_fails_when_nothing_can_be_fetched_or_it_does_not_verify() {
    let alice = app().await;
    alice.emit(NOTE, "a", note("a")).await.unwrap();

    // a frame source with no way to fetch
    let bob = app().await;
    let told = Told::default();
    bob.on_refusal(Refusal::RecoveryFailed, answering(&told, Next::Ignore));
    let mut source = Faulty::of(&alice, vec![Step::ProducerError("FutureCursor")]);
    source.unfetchable = true;
    bob.follow(&alice.did(), source).await.unwrap();
    until("bob to be told", || told.lock().unwrap().len() == 1).await;
    assert!(told.lock().unwrap()[0].1.contains("no way to fetch"));
    assert_eq!(bob.following(), [alice.did()]);
    bob.close().await;

    // a fetched repo that is somebody else's: refused, nothing adopted
    let (bob, mallory) = (app().await, app().await);
    mallory.emit(NOTE, "forged", note("forged")).await.unwrap();
    let mut notes = collect(&bob, NOTE);
    let told = Told::default();
    bob.on_refusal(Refusal::RecoveryFailed, answering(&told, Next::Ignore));
    let mut source = Faulty::of(&alice, vec![Step::ProducerError("FutureCursor")]);
    source.forged = Some(mallory.server().clone());
    bob.follow(&alice.did(), source).await.unwrap();
    until("bob to be told", || told.lock().unwrap().len() == 1).await;
    assert_eq!(told.lock().unwrap()[0].0, Refusal::RecoveryFailed);
    // nothing of the forged repo is adopted or reaches a handler
    assert!(quiet(&mut notes).await);
    assert_eq!(bob.following(), [alice.did()]);
    bob.close().await;
}

#[tokio::test]
async fn the_builder_is_told_when_a_follow_ends_and_can_follow_again() {
    let (alice, bob) = (app().await, app().await);
    alice.emit(NOTE, "a", note("a")).await.unwrap();
    let mut notes = collect(&bob, NOTE);

    type Endings = Arc<Mutex<Vec<(String, Ended, Option<String>)>>>;
    let endings = Endings::default();
    let told = endings.clone();
    bob.on_follow_ended(move |ended: &FollowEnded<'_>| {
        told.lock().unwrap().push((
            ended.did.to_owned(),
            ended.cause,
            ended.error.map(ToString::to_string),
        ));
    });

    // the producer closes its firehose
    let source = Faulty::of(&alice, vec![Step::Close]);
    let closed = source.local.closed.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    until("the ending to be told", || {
        endings.lock().unwrap().len() == 1
    })
    .await;
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    // the app let go of it, so the producer can be followed again
    assert!(bob.following().is_empty());
    bob.follow(&alice.did(), Faulty::of(&alice, Vec::new()))
        .await
        .unwrap();
    assert_eq!(bob.following(), [alice.did()]);
    alice.emit(NOTE, "b", note("b")).await.unwrap();
    while next(&mut notes).await.rkey != "b" {}

    // an ending the builder chose is not news
    bob.unfollow(&alice.did()).await;
    assert_eq!(endings.lock().unwrap().len(), 1);

    // the source fails for good
    bob.follow(&alice.did(), Faulty::of(&alice, vec![Step::Fail]))
        .await
        .unwrap();
    until("the failure to be told", || {
        endings.lock().unwrap().len() == 2
    })
    .await;
    let endings = endings.lock().unwrap().clone();
    assert_eq!(endings[0], (alice.did(), Ended::Closed, None));
    assert_eq!(endings[1].1, Ended::Failed);
    assert!(endings[1].2.as_ref().unwrap().contains("the line is cut"));
    assert!(bob.following().is_empty());

    // a handler that panics changes nothing
    let panics = Arc::new(AtomicUsize::new(0));
    let called = panics.clone();
    bob.on_follow_ended(move |_: &FollowEnded<'_>| {
        called.fetch_add(1, Ordering::SeqCst);
        panic!("the builder's bug")
    });
    let source = Faulty::of(&alice, vec![Step::Close]);
    let closed = source.local.closed.clone();
    bob.follow(&alice.did(), source).await.unwrap();
    until("the follow to end", || closed.load(Ordering::SeqCst) == 1).await;
    until("the handler to be called", || {
        panics.load(Ordering::SeqCst) == 1
    })
    .await;
    until("bob to let go", || bob.following().is_empty()).await;
    bob.close().await;
}

#[tokio::test]
async fn the_builder_is_told_of_a_record_the_queue_shed() {
    let alice = app().await;
    let bob = PeerApp::builder(server().await, KeyResolver)
        .queue_size(1)
        .max_concurrency(1)
        .build();
    let release = Arc::new(tokio::sync::Notify::new());
    let handled = Arc::new(Mutex::new(Vec::new()));
    let (wait, done) = (release.clone(), handled.clone());
    bob.on_ordered(NOTE, move |mail| {
        let (wait, done) = (wait.clone(), done.clone());
        async move {
            wait.notified().await;
            done.lock().unwrap().push(mail.rkey);
            Ok(())
        }
    });
    let shed = Arc::new(Mutex::new(Vec::<Envelope>::new()));
    let told = shed.clone();
    bob.on_dropped(move |dropped: &Envelope| told.lock().unwrap().push(dropped.clone()));

    bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
    for rkey in ["a", "b", "c", "d"] {
        alice.emit(NOTE, rkey, note(rkey)).await.unwrap();
    }
    until("a record to be shed", || !shed.lock().unwrap().is_empty()).await;
    for dropped in shed.lock().unwrap().iter() {
        // the record itself, verified, with who signed it
        assert_eq!(dropped.issuer_did, alice.did());
        assert_eq!(dropped.collection, NOTE);
        assert_eq!(dropped.record_type(), Some(NOTE));
    }
    // every note was either handled or reported, never lost unsaid
    for _ in 0..500 {
        release.notify_one();
        let seen = handled.lock().unwrap().len() + shed.lock().unwrap().len();
        if seen == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut all = handled.lock().unwrap().clone();
    all.extend(
        shed.lock()
            .unwrap()
            .iter()
            .map(|dropped| dropped.rkey.clone()),
    );
    all.sort();
    assert_eq!(all, ["a", "b", "c", "d"]);
    bob.close().await;
}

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

    let pen = Signer::generate(POST_QUANTUM_SIGNING_ALGORITHM);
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
    carol.on_refusal(
        Refusal::AlgorithmNotAccepted,
        move |refused: &Refused<'_>| {
            record.lock().unwrap().push(refused.error.to_string());
            Next::Ignore
        },
    );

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

mod calling {
    use super::*;
    use fastatp::app::{Call, PushError, PUSH_INTAKE_PATH};

    const ASK: &str = "com.example.ask";

    fn ask(context_id: &str) -> Value {
        Value::map(vec![
            ("$type", Value::from(ASK)),
            ("context_id", Value::from(context_id)),
        ])
    }

    fn thanks(context_id: &str) -> Value {
        Value::map(vec![
            ("$type", Value::from(THANKS)),
            ("context_id", Value::from(context_id)),
        ])
    }

    /// `app` answers every ask of `asker`'s with thanks of its own.
    async fn answering(app: &PeerApp, asker: &PeerApp) {
        let replies = app.clone();
        app.on(ASK, move |mail| {
            let replies = replies.clone();
            async move {
                let context_id = mail.context_id().unwrap_or_default().to_owned();
                replies
                    .emit(THANKS, &mail.rkey, thanks(&context_id))
                    .await?;
                Ok(())
            }
        });
        app.follow(&asker.did(), Local::of(asker)).await.unwrap();
    }

    #[tokio::test]
    async fn a_call_is_a_request_record_answered_by_a_record_of_the_peer_called() {
        let (alice, bob, carol) = (app().await, app().await, app().await);
        answering(&bob, &alice).await;
        let mut heard = collect(&alice, THANKS);

        let call = Call::reply(THANKS).rkey("first");
        let reply = alice
            .call(&bob.did(), ask("one"), Local::of(&bob), call)
            .await
            .unwrap();
        assert_eq!(reply.issuer_did, bob.did());
        assert_eq!(reply.context_id(), Some("one"));
        // the request is a record in the caller's own repo, and a handler
        // for the reply's type had the reply as well
        let held = alice.server().primary();
        assert!(held
            .repo()
            .await
            .get_record(ASK, "first")
            .unwrap()
            .is_some());
        assert_eq!(next(&mut heard).await.record_cid, reply.record_cid);

        // somebody else's record of the same type and context is not the
        // reply: only the peer that was called answers
        alice.follow(&carol.did(), Local::of(&carol)).await.unwrap();
        bob.unfollow(&alice.did()).await;
        let waiting = {
            let (alice, bob) = (alice.clone(), bob.did());
            tokio::spawn(async move {
                let call = Call::reply(THANKS).timeout(Duration::from_secs(10));
                alice.call(&bob, ask("two"), Unopened, call).await
            })
        };
        carol.emit(THANKS, "forged", thanks("two")).await.unwrap();
        assert_eq!(next(&mut heard).await.issuer_did, carol.did());
        assert!(!waiting.is_finished());
        bob.emit(THANKS, "real", thanks("two")).await.unwrap();
        assert_eq!(waiting.await.unwrap().unwrap().issuer_did, bob.did());

        for app in [alice, bob, carol] {
            app.close().await;
        }
    }

    /// A source for a peer that is followed already: it is never opened.
    struct Unopened;

    impl FrameSource for Unopened {
        fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
            Box::pin(async { panic!("the peer is followed already") })
        }

        fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
            Box::pin(async { Ok(None) })
        }

        fn close(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn a_call_gives_up_alone_and_says_what_it_cannot_send() {
        let (alice, bob) = (app().await, app().await);

        // nobody answers: the caller stops waiting, and the request stays
        let call = Call::reply(THANKS)
            .rkey("unanswered")
            .timeout(Duration::from_millis(50));
        let gave_up = alice
            .call(&bob.did(), ask("one"), Local::of(&bob), call)
            .await;
        assert!(matches!(gave_up, Err(AppError::CallTimedOut(_))));
        let held = alice.server().primary();
        assert!(held
            .repo()
            .await
            .get_record(ASK, "unanswered")
            .unwrap()
            .is_some());
        // and the same reply can be waited for again
        let again = Call::reply(THANKS).timeout(Duration::from_millis(50));
        let gave_up = alice.call(&bob.did(), ask("one"), Unopened, again).await;
        assert!(matches!(gave_up, Err(AppError::CallTimedOut(_))));

        // a request with nothing to match a reply by, or no type
        let call = Call::reply(THANKS);
        let refused = alice.call(&bob.did(), note("hi"), Unopened, call).await;
        assert!(matches!(refused, Err(AppError::NoCorrelation(field)) if field == "context_id"));
        let untyped = Value::map(vec![("context_id", Value::from("one"))]);
        let call = Call::reply(THANKS);
        let refused = alice.call(&bob.did(), untyped, Unopened, call).await;
        assert!(matches!(refused, Err(AppError::Untyped)));

        // a call still waiting when the app closes is told so
        let waiting = {
            let (alice, bob) = (alice.clone(), bob.did());
            tokio::spawn(async move {
                alice
                    .call(&bob, ask("two"), Unopened, Call::reply(THANKS))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        alice.close().await;
        assert!(matches!(waiting.await.unwrap(), Err(AppError::Closed)));
        bob.close().await;
    }

    /// A pusher names the address its signer's document is fetched from, so
    /// it is not told what went wrong there.
    #[tokio::test]
    async fn a_pusher_is_not_told_why_its_signer_was_out_of_reach() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let did = format!("did:web:127.0.0.1%3A{}", free.local_addr().unwrap().port());
        drop(free);
        let pen = || Signer::generate(SIGNING_ALGORITHM);
        let mut repo = Repo::create(&did, pen(), Storage::memory()).await.unwrap();
        repo.put_record(NOTE, "ad", note("wanted")).await.unwrap();
        let proof = repo.prove(NOTE, "ad").unwrap();

        let key = pen();
        let held = Repo::create(key.did_key(), key, Storage::memory())
            .await
            .unwrap();
        let web = WebResolver::new(HttpFetch::new().unwrap());
        let board = PeerApp::builder(PeerServer::builder(held).build(), web).build();
        board.enable_push_intake();
        // the app itself can read why
        let why = board.take_pushed(&proof).await.unwrap_err().to_string();
        assert!(why.to_lowercase().contains("refused"), "{why}");
        let answer = board.handle(Request::post(PUSH_INTAKE_PATH, proof)).await;
        assert_eq!(answer.status, 400);
        let said: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        let message = "the signer's DID document could not be fetched";
        assert_eq!(
            said,
            serde_json::json!({"error": "invalid", "message": message})
        );
    }

    #[tokio::test]
    async fn a_pushed_proof_is_verified_and_handed_to_the_same_handlers() {
        let (board, poster) = (app().await, app().await);
        let mut notes = collect(&board, NOTE);
        poster.emit(NOTE, "ad", note("wanted")).await.unwrap();
        let proof = {
            let held = poster.server().primary();
            let repo = held.repo().await;
            repo.prove(NOTE, "ad").unwrap()
        };

        // off unless turned on: the app answers as its server does
        let push = || Request::post(PUSH_INTAKE_PATH, proof.clone());
        assert!(matches!(
            board.take_pushed(&proof).await,
            Err(PushError::NotEnabled)
        ));
        assert_eq!(board.handle(push()).await.status, 405);

        board.enable_push_intake();
        assert_eq!(board.handle(push()).await.status, 202);
        let mail = next(&mut notes).await;
        assert_eq!(mail.issuer_did, poster.did());
        assert_eq!((mail.collection.as_str(), mail.rkey.as_str()), (NOTE, "ad"));
        assert_eq!(mail.rev, poster.server().primary().repo().await.rev());
        // everything else is still the server's to answer
        let listed = board.handle(Request::get(GET_REPO_PATH)).await;
        assert_eq!(listed.status, 200);

        // a proof that does not verify is refused, whatever the policy
        let mut broken = proof.clone();
        let last = broken.len() - 1;
        broken[last] ^= 1;
        let answer = board
            .handle(Request::post(PUSH_INTAKE_PATH, broken.clone()))
            .await;
        assert_eq!(answer.status, 400);
        assert!(matches!(
            board.take_pushed(&broken).await,
            Err(PushError::Invalid(_))
        ));

        // the policy is asked about a proof that verified, and may refuse
        let asked = Arc::new(Mutex::new(Vec::new()));
        let told = asked.clone();
        board.enable_push_intake_with(move |did: &str, record_type: &str, size: usize| {
            told.lock()
                .unwrap()
                .push((did.to_owned(), record_type.to_owned(), size));
            false
        });
        assert_eq!(board.handle(push()).await.status, 403);
        assert_eq!(
            *asked.lock().unwrap(),
            [(poster.did(), NOTE.to_owned(), proof.len())]
        );
        // and never about one that did not
        let unsound = Request::post(PUSH_INTAKE_PATH, broken);
        assert_eq!(board.handle(unsound).await.status, 400);
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert!(quiet(&mut notes).await);

        // a closed app hands nothing on
        board.enable_push_intake();
        board.close().await;
        assert!(matches!(
            board.take_pushed(&proof).await,
            Err(PushError::Closed)
        ));
        poster.close().await;
    }

    #[tokio::test]
    async fn a_push_there_is_no_room_for_is_answered_as_one() {
        let board = PeerApp::builder(server().await, KeyResolver)
            .queue_size(1)
            .build();
        board.enable_push_intake();
        // a handler that says it began and never finishes: what is
        // pushed piles up behind it
        let (began, mut begun) = mpsc::unbounded_channel();
        board.on_ordered(NOTE, move |_| {
            let _ = began.send(());
            std::future::pending()
        });
        let poster = app().await;
        let mut answers = Vec::new();
        for rkey in ["a", "b", "c", "d"] {
            poster.emit(NOTE, rkey, note(rkey)).await.unwrap();
            let proof = {
                let held = poster.server().primary();
                let repo = held.repo().await;
                repo.prove(NOTE, rkey).unwrap()
            };
            let push = Request::post(PUSH_INTAKE_PATH, proof);
            answers.push(board.handle(push).await.status);
            if rkey == "a" {
                // the handler has the first, so the queue is empty again
                tokio::time::timeout(Duration::from_secs(10), begun.recv())
                    .await
                    .expect("the handler began")
                    .unwrap();
            }
        }
        // one with the handler, one waiting, and the rest are told to
        // come back: never a 202 for a record nobody will be handed
        assert_eq!(answers, [202, 202, 503, 503]);
        board.close().await;
        poster.close().await;
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn a_proof_is_pushed_over_http_to_an_app_that_takes_them() {
        let (board, poster) = (app().await, app().await);
        let mut notes = collect(&board, NOTE);
        board.enable_push_intake();
        let serving = board.start("127.0.0.1:0").await.unwrap();

        poster.emit(NOTE, "ad", note("wanted")).await.unwrap();
        let proof = {
            let held = poster.server().primary();
            let repo = held.repo().await;
            repo.prove(NOTE, "ad").unwrap()
        };
        let url = format!("{}{PUSH_INTAKE_PATH}", serving.url());
        use fastatp::app::push_proof;
        push_proof(&url, &proof).await.unwrap();
        assert_eq!(next(&mut notes).await.issuer_did, poster.did());

        // a host that does not take it says so, and why
        match push_proof(&url, b"not a proof").await {
            Err(AppError::PushRefused { status, reason }) => {
                assert_eq!(status, 400);
                assert!(!reason.is_empty());
            }
            other => panic!("not a refusal: {other:?}"),
        }

        serving.stop().await;
        board.close().await;
        poster.close().await;
    }

    #[cfg(feature = "axum")]
    #[tokio::test]
    async fn a_refused_push_carries_the_hosts_status_and_words() {
        use axum::{http::StatusCode, routing::post, Router};
        use fastatp::app::push_proof;

        let long = "x".repeat(10_000);
        let hub = Router::new()
            .route(
                "/no",
                post(|| async { (StatusCode::FORBIDDEN, "not one of this hub's devices\n") }),
            )
            .route(
                "/silent",
                post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            )
            .route(
                "/long",
                post(move || async move { (StatusCode::FORBIDDEN, long) }),
            )
            .route(
                "/bytes",
                post(|| async { (StatusCode::CONFLICT, b"\x1b[2Jgone\xff".to_vec()) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", listener.local_addr().unwrap());
        let serving = tokio::spawn(async move { axum::serve(listener, hub).await.unwrap() });
        let refused = |path: &'static str| {
            let url = format!("{at}{path}");
            async move {
                let error = push_proof(&url, b"proof").await.unwrap_err();
                let message = error.to_string();
                match error {
                    AppError::PushRefused { status, reason } => (status, reason, message),
                    other => panic!("not a refusal: {other:?}"),
                }
            }
        };

        let (status, reason, message) = refused("/no").await;
        assert_eq!(
            (status, reason.as_str()),
            (403, "not one of this hub's devices\n")
        );
        assert_eq!(
            message,
            "the proof was not taken: the host answered 403: not one of this hub's devices"
        );

        let (status, reason, message) = refused("/silent").await;
        assert_eq!((status, reason.as_str()), (503, ""));
        assert_eq!(message, "the proof was not taken: the host answered 503");

        // a host cannot make a caller hold more than a little of it
        assert_eq!(refused("/long").await.1.len(), 4096);

        // nor write to the terminal its message is printed on
        let (status, reason, message) = refused("/bytes").await;
        assert_eq!((status, reason.as_str()), (409, "\u{1b}[2Jgone\u{fffd}"));
        assert!(!message.contains('\u{1b}'), "{message:?}");

        // what arrived before the answer broke off is kept: this host
        // promises 100 bytes, sends 12 and hangs up
        let broken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", broken.local_addr().unwrap());
        let host = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut socket, _) = broken.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\nproof") {
                assert_ne!(socket.read_buf(&mut request).await.unwrap(), 0);
            }
            let answer = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 100\r\n\r\nnot a device";
            socket.write_all(answer).await.unwrap();
        });
        match push_proof(&url, b"proof").await {
            Err(AppError::PushRefused { status, reason }) => {
                assert_eq!((status, reason.as_str()), (403, "not a device"));
            }
            other => panic!("not a refusal: {other:?}"),
        }
        host.await.unwrap();

        // a host that is not there refused nothing
        serving.abort();
        let _ = serving.await;
        let gone = push_proof(&format!("{at}/no"), b"proof").await;
        assert!(matches!(gone, Err(AppError::PushFailed(_))), "{gone:?}");
    }
}

#[cfg(feature = "derive")]
mod typed {
    use super::*;
    use fastatp::lexicon::{Catalog, Lexicon};

    /// A short note.
    #[derive(Lexicon, Debug, PartialEq)]
    #[lexicon(nsid = "com.example.note")]
    struct Note {
        #[lexicon(max_graphemes = 5)]
        text: String,
    }

    #[derive(Lexicon)]
    #[lexicon(nsid = "com.example.thanks")]
    struct Thanks {
        to: String,
    }

    const SCHEMA: &str = "com.atproto.lexicon.schema";

    #[tokio::test]
    async fn a_typed_handler_gets_the_type_and_never_a_record_its_lexicon_refuses() {
        let (alice, bob) = (app().await, app().await);
        let (sent, mut received) = mpsc::unbounded_channel();
        bob.on_record(move |note: Note, mail: Envelope| {
            let sent = sent.clone();
            async move {
                sent.send((note, mail))?;
                Ok(())
            }
        });
        bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();

        // each verifies: alice signed all three. Only the last is a note.
        alice
            .emit(NOTE, "long", note("far too long"))
            .await
            .unwrap();
        let not_text = Value::map(vec![("$type", Value::from(NOTE)), ("text", Value::from(7))]);
        alice.emit(NOTE, "number", not_text).await.unwrap();
        alice.emit(NOTE, "good", note("hello")).await.unwrap();

        let (note, mail) = tokio::time::timeout(Duration::from_secs(10), received.recv())
            .await
            .expect("a note within ten seconds")
            .unwrap();
        assert_eq!(
            note,
            Note {
                text: "hello".into()
            }
        );
        assert_eq!(
            (mail.issuer_did, mail.rkey),
            (alice.did(), "good".to_owned())
        );
        let more = tokio::time::timeout(Duration::from_millis(200), received.recv()).await;
        assert!(more.is_err(), "the refused records reached the handler");

        alice.close().await;
        bob.close().await;
    }

    #[tokio::test]
    async fn only_an_advertised_lexicon_is_published_under_its_nsid() {
        let app = app().await;
        app.on_record(|_: Note, _| async { Ok(()) });
        app.on_record(|_: Thanks, _| async { Ok(()) });
        assert!(app.publish_schemas().await.unwrap().is_empty());

        app.advertise::<Note>();
        let published = app.publish_schemas().await.unwrap();
        assert_eq!(published, [Note::lexicon_doc()]);

        // publishing again replaces the record: one schema, not two
        app.publish_schemas().await.unwrap();
        let held = app.server().primary();
        let held = held.repo().await;
        assert_eq!(held.record_count(Some(SCHEMA)), 1);
        let record = held.get_record(SCHEMA, Note::NSID).unwrap().unwrap();
        assert_eq!(record.get("$type").and_then(Value::as_str), Some(SCHEMA));

        // what is in the repo is a lexicon a reader can check records with
        let mut catalog = Catalog::new();
        catalog.add(record).unwrap();
        assert!(catalog.validate_record(&note("hello")).is_ok());
        assert!(catalog.validate_record(&note("far too long")).is_err());
    }
}

mod admission {
    use super::*;
    use fastatp::authz::{
        overlay_address, Attestation, Grant, MemoryWireGuard, WireGuardInterface,
        ATTESTATION_COLLECTION, CAPABILITY_COLLECTION, REVOCATION_COLLECTION,
    };

    const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

    fn on_wireguard(server: PeerServer) -> (PeerApp, Arc<MemoryWireGuard>) {
        let interface = Arc::new(MemoryWireGuard::new());
        let app = PeerApp::builder(server, KeyResolver)
            .wireguard(interface.clone())
            .build();
        (app, interface)
    }

    #[tokio::test]
    async fn admitting_signs_a_capability_and_evicting_takes_it_away() {
        let (alice, interface) = on_wireguard(server().await);
        let bob = app().await;

        let (rkey, capability) = alice.admit(&bob.did(), Grant::by_key(KEY)).await.unwrap();
        assert_eq!(capability.subject, bob.did());
        let allowed = format!("{}/128", overlay_address(KEY).unwrap());
        assert_eq!(interface.peers().unwrap().get(KEY), Some(&allowed));
        let held = alice.server().primary();
        let record = held.repo().await.get_record(CAPABILITY_COLLECTION, &rkey);
        assert_eq!(record.unwrap(), Some(capability.to_value()));

        let revocation = alice.evict(&bob.did()).await.unwrap().unwrap();
        assert_eq!(revocation.reason.as_deref(), Some("revoked"));
        assert!(interface.peers().unwrap().is_empty());
        let repo = held.repo().await;
        assert_eq!(repo.record_count(Some(CAPABILITY_COLLECTION)), 0);
        assert_eq!(repo.record_count(Some(REVOCATION_COLLECTION)), 1);
        drop(repo);
        // nothing left to take away
        assert_eq!(alice.evict(&bob.did()).await.unwrap(), None);

        // an app with no interface has nothing to enforce a grant with
        let admitted = bob.admit(&alice.did(), Grant::by_key(KEY)).await;
        assert!(matches!(admitted, Err(AppError::NoWireGuard)));
        assert!(matches!(
            bob.evict(&alice.did()).await,
            Err(AppError::NoWireGuard)
        ));
    }

    #[tokio::test]
    async fn an_attestation_is_published_signed_and_followed_to_the_repo_it_points_at() {
        let alice = app().await;
        let (bob, interface) = on_wireguard(server().await);

        // alice has a second repo, and says where it is in her own
        let channel = app().await;
        let pointer = Attestation::new(
            "request-1",
            channel.did(),
            KEY,
            "2099-01-01T00:00:00.000Z",
            None,
        )
        .unwrap();
        let mut attested = collect(&bob, ATTESTATION_COLLECTION);
        bob.follow(&alice.did(), Local::of(&alice)).await.unwrap();
        let rkey = alice.attest(&pointer).await.unwrap();

        // bob gets it as a verified record of alice's: nobody else can
        // write in her repo
        let mail = next(&mut attested).await;
        assert_eq!(
            (mail.issuer_did.clone(), mail.rkey.clone()),
            (alice.did(), rkey)
        );
        let received = Attestation::from_value(&mail.record).unwrap();
        assert_eq!(received, pointer);

        let mut notes = collect(&bob, NOTE);
        let followed = bob
            .follow_attested(&received, Local::of(&channel))
            .await
            .unwrap();
        assert_eq!(followed, channel.did());
        assert!(interface.peers().unwrap().contains_key(KEY));
        channel
            .emit(NOTE, "reply", note("only for bob"))
            .await
            .unwrap();
        assert_eq!(next(&mut notes).await.issuer_did, channel.did());

        // one whose time has passed is refused
        let stale = Attestation {
            expires_at: "2020-01-01T00:00:00.000Z".into(),
            ..pointer.clone()
        };
        let refused = bob.follow_attested(&stale, Local::of(&channel)).await;
        assert!(matches!(refused, Err(AppError::AttestationExpired(_))));

        for app in [alice, bob, channel] {
            app.close().await;
        }
    }

    /// A source that never opens.
    struct Unreachable;

    impl FrameSource for Unreachable {
        fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
            Box::pin(async {
                Err(SourceError::Connect {
                    url: "nowhere".into(),
                    reason: "unreachable".into(),
                })
            })
        }

        fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
            Box::pin(async { Ok(None) })
        }

        fn close(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn a_reconcile_keeps_the_peers_no_capability_explains_on_purpose() {
        const PINNED: &str = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";
        const STRAY: &str = "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";
        let interface = Arc::new(MemoryWireGuard::new());
        let bob = PeerApp::builder(server().await, KeyResolver)
            .wireguard(interface.clone())
            .pinned_peers([PINNED])
            .build();
        let channel = app().await;
        let pointer = Attestation::new(
            "request-1",
            channel.did(),
            KEY,
            "2099-01-01T00:00:00.000Z",
            None,
        )
        .unwrap();
        for key in [PINNED, STRAY] {
            interface.add_peer(key, "fd5a::1/128").unwrap();
        }

        // a follow that does not open leaves no peer behind, and one that
        // cannot be tried changes nothing
        let failed = bob.follow_attested(&pointer, Unreachable).await;
        assert!(failed.is_err());
        assert!(bob.follow_attested_url(&pointer, None).await.is_err());
        assert!(!interface.peers().unwrap().contains_key(KEY));
        // and a peer that was there already gets back what it had
        interface.add_peer(KEY, "fd5a::9/128").unwrap();
        assert!(bob.follow_attested(&pointer, Unreachable).await.is_err());
        assert_eq!(interface.peers().unwrap()[KEY], "fd5a::9/128");
        interface.remove_peer(KEY).unwrap();

        bob.follow_attested(&pointer, Local::of(&channel))
            .await
            .unwrap();
        let report = bob.reconciler().unwrap().reconcile().await.unwrap();
        // the followed channel's peer and the pinned one stay; the stray goes
        assert_eq!(report.removed, [STRAY]);
        let there = interface.peers().unwrap();
        assert_eq!(there.keys().collect::<Vec<_>>(), [KEY, PINNED]);

        // following it again, by whatever key, opens nothing and so
        // changes nothing
        let other = Attestation::new(
            "request-1",
            channel.did(),
            STRAY,
            "2099-01-01T00:00:00.000Z",
            None,
        )
        .unwrap();
        bob.follow_attested(&other, Unreachable).await.unwrap();
        let there = interface.peers().unwrap();
        assert_eq!(there.keys().collect::<Vec<_>>(), [KEY, PINNED]);

        // the peer is there for the follow, and goes when it ends
        bob.unfollow(&channel.did()).await;
        let there = interface.peers().unwrap();
        assert_eq!(there.keys().collect::<Vec<_>>(), [PINNED]);
        // unless a capability names the same key by then
        bob.follow_attested(&pointer, Local::of(&channel))
            .await
            .unwrap();
        bob.admit(&channel.did(), Grant::by_key(KEY)).await.unwrap();
        bob.close().await;
        let there = interface.peers().unwrap();
        assert_eq!(there.keys().collect::<Vec<_>>(), [KEY, PINNED]);

        channel.close().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_grants_at_once_leave_one_capability_and_one_peer() {
        const OTHER: &str = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";
        let (alice, interface) = on_wireguard(server().await);
        let bob = app().await.did();
        for _ in 0..20 {
            let (first, second) = (alice.clone(), alice.clone());
            let (one, two) = (bob.clone(), bob.clone());
            let a = tokio::spawn(async move { first.admit(&one, Grant::by_key(KEY)).await });
            let b = tokio::spawn(async move { second.admit(&two, Grant::by_key(OTHER)).await });
            let (a, b) = (a.await.unwrap().unwrap(), b.await.unwrap().unwrap());

            let held = alice.server().primary();
            let repo = held.repo().await;
            assert_eq!(repo.record_count(Some(CAPABILITY_COLLECTION)), 1);
            // whichever was written last is the one that holds, and its
            // key is the one on the interface
            let (rkey, capability) = if a.0 > b.0 { a } else { b };
            let record = repo.get_record(CAPABILITY_COLLECTION, &rkey).unwrap();
            assert_eq!(record, Some(capability.to_value()));
            drop(repo);
            let there: Vec<String> = interface.peers().unwrap().into_keys().collect();
            assert_eq!(Some(there), capability.wg_public_key.map(|key| vec![key]));

            // and one eviction cuts bob off entirely
            alice.evict(&bob).await.unwrap();
            assert!(interface.peers().unwrap().is_empty());
        }
    }
}

mod channels {
    use std::net::IpAddr;

    use super::*;
    use fastatp::app::{Call, Channel, PrivateCall, Reply};
    use fastatp::authz::{
        overlay_address, Attestation, Grant, MemoryWireGuard, WireGuardInterface,
        ATTESTATION_COLLECTION,
    };

    const ASK: &str = "com.example.ask";
    /// The key of the service's interface, and of the requester's.
    const HOST: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    const REQUESTER: &str = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";

    fn typed(record_type: &str, context_id: &str) -> Value {
        Value::map(vec![
            ("$type", Value::from(record_type)),
            ("context_id", Value::from(context_id)),
        ])
    }

    /// An app on an interface whose own key is `key`, whose server names
    /// a caller by the tunnel address it comes from.
    async fn on_interface(key: &str) -> (PeerApp, Arc<MemoryWireGuard>) {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let repo = Repo::create(pen.did_key(), pen, Storage::memory_with_blobs())
            .await
            .unwrap();
        let server = PeerServer::builder(repo).tunnel_callers().build();
        let interface = Arc::new(MemoryWireGuard::with_public_key(key).unwrap());
        let app = PeerApp::builder(server, KeyResolver)
            .wireguard(interface.clone())
            .channel_endpoint("host.example:51820")
            .build();
        (app, interface)
    }

    fn address(key: &str) -> IpAddr {
        IpAddr::V6(overlay_address(key).unwrap())
    }

    /// A read of the repo `did` on `host`, from the tunnel address `key`
    /// derives.
    async fn read(host: &PeerApp, did: &str, key: &str) -> u16 {
        let request = Request::get(GET_REPO_PATH)
            .with_query("did", did)
            .with_remote(address(key))
            .with_pq_tunnel(true);
        host.server().handle(request).await.status
    }

    /// The firehose of the one channel a server hosts, read from a tunnel
    /// address: which channel is not known until it is opened.
    struct Through {
        server: PeerServer,
        from: IpAddr,
        feed: Option<Subscription>,
    }

    impl Through {
        fn to(host: &PeerApp, key: &str) -> Self {
            Through {
                server: host.server().clone(),
                from: address(key),
                feed: None,
            }
        }

        fn channel(&self) -> String {
            let own = self.server.primary().did().to_owned();
            let hosted = self.server.hosts().into_iter().find(|did| *did != own);
            hosted.unwrap_or_default()
        }
    }

    impl FrameSource for Through {
        fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
            Box::pin(async move {
                let request = Request::get(FIREHOSE_PATH)
                    .with_query("did", self.channel())
                    .with_query("cursor", "0")
                    .with_remote(self.from)
                    .with_pq_tunnel(true);
                self.feed = Some(self.server.subscribe(&request).await);
                Ok(())
            })
        }

        fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
            Box::pin(async move {
                match self.feed.as_mut() {
                    Some(feed) => Ok(feed.next().await),
                    None => Ok(None),
                }
            })
        }

        fn advance(&mut self, _cursor: i64) {}

        fn checkpoint<'a>(
            &'a mut self,
            _did: &'a str,
        ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
            Box::pin(async { Ok(None) })
        }

        fn close(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move { self.feed = None })
        }
    }

    #[tokio::test]
    async fn a_channel_is_a_repo_of_its_own_behind_its_hosts_one_key() {
        let (service, interface) = on_interface(HOST).await;
        let requester = app().await.did();

        // a did:key has no document to read a key from, and an app with
        // no interface has no key to be reached by: nothing is made
        let keyless = service
            .open_private_channel(&requester, Channel::new())
            .await;
        assert!(matches!(keyless, Err(AppError::NoIssuerKey(did)) if did == requester));
        let bare = app().await;
        let opened = Channel::new().issuer_key(REQUESTER);
        let nowhere = bare.open_private_channel(&requester, opened.clone()).await;
        assert!(matches!(nowhere, Err(AppError::NoWireGuard)));
        assert_eq!(service.server().hosts(), [service.did()]);
        assert!(interface.peers().unwrap().is_empty());

        let channel = service
            .open_private_channel(&requester, opened.clone())
            .await
            .unwrap();
        let other = service
            .open_private_channel(&requester, opened)
            .await
            .unwrap();
        // two repos, each with a signing key of its own...
        assert_ne!(channel.did(), other.did());
        assert!(channel.did().starts_with("did:key:"));
        // ...and one way in: the interface's own key (ADR 0012)
        assert_eq!(channel.wg_public_key(), HOST);
        assert_eq!(other.wg_public_key(), HOST);
        assert_eq!(channel.issuer_did(), requester);
        // the requester is on the interface, and the host is no peer of itself
        let there: Vec<String> = interface.peers().unwrap().into_keys().collect();
        assert_eq!(there, [REQUESTER]);

        // what the attestation points at is the host, and the channel by name
        let pointer = channel.attestation("request-1").unwrap();
        assert_eq!(pointer.ephemeral_did, channel.did());
        assert_eq!(pointer.wg_public_key, HOST);
        assert_eq!(pointer.expires_at, channel.expires_at());
        let peer = pointer.peer().unwrap();
        assert_eq!(peer.endpoint.as_deref(), Some("host.example:51820"));
        assert!(!pointer.is_expired(0));

        // the requester reads it from its tunnel address, and nobody else
        // does: the doorman reads the channel's own capability
        channel
            .put_record(THANKS, "reply", typed(THANKS, "request-1"))
            .await
            .unwrap();
        assert_eq!(read(&service, channel.did(), REQUESTER).await, 200);
        assert_eq!(read(&service, channel.did(), HOST).await, 404);
        // being let into a channel opens nothing else on the host
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let beside = Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap();
        let gated = beside.did().to_owned();
        let hosting = fastatp::server::Hosting::gated();
        service.server().register(beside, hosting).await.unwrap();
        assert_eq!(read(&service, &gated, REQUESTER).await, 404);

        // the app's own repo holds no capability for the requester, and a
        // reconcile of it leaves an open channel's counterpart alone
        let report = service.reconciler().unwrap().reconcile().await.unwrap();
        assert!(report.removed.is_empty());
        assert!(interface.peers().unwrap().contains_key(REQUESTER));

        // closing one channel leaves the key the other still needs...
        channel.close().await.unwrap();
        assert_eq!(read(&service, channel.did(), REQUESTER).await, 404);
        assert!(interface.peers().unwrap().contains_key(REQUESTER));
        assert_eq!(read(&service, other.did(), REQUESTER).await, 200);
        // ...and closing the last takes it off
        other.close().await.unwrap();
        assert!(interface.peers().unwrap().is_empty());

        // a counterpart the app's own repo admits stays when its channel closes
        service
            .admit(&requester, Grant::by_key(REQUESTER))
            .await
            .unwrap();
        let again = Channel::new().issuer_key(REQUESTER);
        let third = service
            .open_private_channel(&requester, again)
            .await
            .unwrap();
        third.close().await.unwrap();
        assert!(interface.peers().unwrap().contains_key(REQUESTER));

        for app in [service, bare] {
            app.close().await;
        }
    }

    #[tokio::test]
    async fn a_private_call_is_answered_in_a_channel_only_the_caller_reads() {
        let (service, service_interface) = on_interface(HOST).await;
        let (requester, requester_interface) = on_interface(REQUESTER).await;

        // the service answers every ask privately, and follows the requester
        let replies = service.clone();
        service.on(ASK, move |mail| {
            let replies = replies.clone();
            async move {
                let context_id = mail.context_id().unwrap_or_default().to_owned();
                let reply = typed(THANKS, &context_id);
                let how = Reply::new();
                let channel = replies.reply_private(&mail, reply, how).await?;
                assert!(channel.handle().pq_tunnel());
                Ok(())
            }
        });
        service
            .follow(&requester.did(), Local::of(&requester))
            .await
            .unwrap();

        // the requester says how it is reached: its interface's own key
        let of_itself = Attestation::new(
            "one",
            requester.did(),
            REQUESTER,
            "2099-01-01T00:00:00.000Z",
            None,
        )
        .unwrap();
        let mut public = collect(&requester, THANKS);
        let call = Call::reply(THANKS).timeout(Duration::from_secs(20));
        let reply = requester
            .call_private(
                &service.did(),
                typed(ASK, "one"),
                Local::of(&service),
                Through::to(&service, REQUESTER),
                call,
                PrivateCall::new(of_itself),
            )
            .await
            .unwrap();

        // the reply is the channel's record, not one in the service's own repo
        let channel: Vec<String> = service
            .server()
            .hosts()
            .into_iter()
            .filter(|did| *did != service.did())
            .collect();
        assert_eq!(vec![reply.issuer_did.clone()], channel);
        assert_eq!(reply.context_id(), Some("one"));
        assert_eq!(next(&mut public).await.issuer_did, channel[0]);
        let own = service.server().primary();
        assert_eq!(own.repo().await.record_count(Some(THANKS)), 0);
        // what the service's own repo says is where the channel is
        assert_eq!(
            own.repo().await.record_count(Some(ATTESTATION_COLLECTION)),
            1
        );

        // each end has the other's interface key as a peer, and the
        // requester was told where to send
        let at_service: Vec<String> = service_interface.peers().unwrap().into_keys().collect();
        assert_eq!(at_service, [REQUESTER]);
        let at_requester: Vec<String> = requester_interface.peers().unwrap().into_keys().collect();
        assert_eq!(at_requester, [HOST]);
        let sent_to = requester_interface.endpoints();
        assert_eq!(
            sent_to.get(HOST).map(String::as_str),
            Some("host.example:51820")
        );
        // a stranger's tunnel address reads nothing
        assert_eq!(read(&service, &channel[0], HOST).await, 404);
        // the reply goes over the post-quantum tunnel, and its reader is
        // refused any other way
        assert_eq!(read(&service, &channel[0], REQUESTER).await, 200);
        let in_wireguard_alone = Request::get(GET_REPO_PATH)
            .with_query("did", channel[0].clone())
            .with_remote(address(REQUESTER));
        let refused = service.server().handle(in_wireguard_alone).await;
        assert_eq!(refused.status, 403);

        // a request nobody attested for gets no private reply: the
        // service has no key to admit its sender by
        let stranger = app().await;
        let mut asked = reply.clone();
        asked.issuer_did = stranger.did();
        asked.record = typed(ASK, "two");
        (asked.collection, asked.rkey) = (ASK.into(), "two".into());
        let brief = Reply::new().self_attestation_timeout(Duration::from_millis(50));
        let unanswered = service
            .reply_private(&asked, typed(THANKS, "two"), brief)
            .await;
        assert!(matches!(
            unanswered,
            Err(AppError::NoSelfAttestation { issuer, context })
                if issuer == stranger.did() && context == "two"
        ));
        // the app's own repo and the one channel: nothing was opened for it
        assert_eq!(service.server().hosts().len(), 2);

        for app in [service, requester, stranger] {
            app.close().await;
        }
    }
}

/// A follower that has connected is one the next commit reaches: the
/// server joins it to the firehose before it answers the handshake, and
/// not after, however long its doorman takes.
#[cfg(all(feature = "axum", feature = "http"))]
#[tokio::test]
async fn a_subscriber_that_has_connected_hears_the_next_commit() {
    use fastatp::server::{CallerResolver, Hosting, ResolvedCaller, CAPABILITY_COLLECTION};
    use fastatp::source::WebSocketSource;
    use fastatp_core::sync::decode_frame;

    const BOB: &str = "did:web:bob.example";

    /// A doorman that takes its time to say who is at the door.
    struct Slow;
    impl CallerResolver for Slow {
        fn resolve<'a>(&'a self, _request: &'a Request) -> BoxFuture<'a, Option<ResolvedCaller>> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Some(ResolvedCaller::unscoped(BOB))
            })
        }
    }

    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await)
        .caller_resolver(Slow)
        .build();
    let gated = fresh().await;
    let did = gated.did().to_owned();
    let hosting = Hosting::gated().pq_tunnel(false); // read on loopback
    let handle = server.register(gated, hosting).await.unwrap();
    let admits = Value::map(vec![
        ("$type", Value::from(CAPABILITY_COLLECTION)),
        ("subject", Value::from(BOB)),
    ]);
    handle
        .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", admits)
        .await
        .unwrap();

    let serving = server.clone().start("127.0.0.1:0").await.unwrap();

    // no cursor: only what is written from here on
    let url = format!("{}?did={did}", serving.firehose_url());
    let mut feed = WebSocketSource::new(url);
    feed.open().await.unwrap();
    // written the moment the handshake is over
    let written = handle
        .put_record(NOTE, "heard", note("heard"))
        .await
        .unwrap()
        .unwrap();
    let heard = loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), feed.next())
            .await
            .expect("the commit written after the handshake never came")
            .unwrap()
            .unwrap();
        let (header, body) = decode_frame(&frame).unwrap();
        if header.get("t").and_then(Value::as_str) == Some("#commit") {
            break body.get("seq").and_then(Value::as_integer);
        }
    };
    assert_eq!(heard, i64::try_from(written.seq).ok());
    feed.close().await;
    serving.stop().await;
}

/// Frames sent once, in order, on a stream that then stays open.
struct Replay(std::collections::VecDeque<Vec<u8>>);

impl FrameSource for Replay {
    fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
        Box::pin(async { Ok(()) })
    }

    fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
        Box::pin(async move {
            match self.0.pop_front() {
                Some(frame) => Ok(Some(frame)),
                None => std::future::pending().await,
            }
        })
    }

    fn advance(&mut self, _cursor: i64) {}

    fn checkpoint<'a>(
        &'a mut self,
        _did: &'a str,
    ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
        Box::pin(async { Ok(None) })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// A follow keeps what it holds in memory. One begun again after a
/// restart takes the first state it is shown, however old, unless it is
/// given the status the last one saved.
#[tokio::test]
async fn a_follow_begun_again_with_its_saved_status_refuses_an_old_repo() {
    use fastatp::mirror::FollowStatus;
    use fastatp_core::sync::{encode_frame, sync_frame_body};

    /// The producer's whole repo as it is now, as a `#sync` frame.
    async fn whole(alice: &PeerApp) -> Vec<u8> {
        let answer = alice.server().handle(Request::get(GET_REPO_PATH)).await;
        let rev = alice.server().primary().repo().await.rev().to_owned();
        let body = sync_frame_body(&alice.did(), 9, &rev, &answer.body, "2026-12-09T20:00:00Z");
        encode_frame("#sync", &body).unwrap()
    }

    let alice = app().await;
    alice.emit(NOTE, "grant", note("yes")).await.unwrap();
    let old = whole(&alice).await;

    // a follower takes that state, and says where it is
    let bob = app().await;
    let mut notes = collect(&bob, NOTE);
    assert!(bob.follow_status(&alice.did()).is_none());
    bob.follow(&alice.did(), Replay([old.clone()].into()))
        .await
        .unwrap();
    assert_eq!(next(&mut notes).await.rkey, "grant");
    let then = bob.follow_status(&alice.did()).unwrap();
    assert_eq!(then.records, 1);

    // the grant is taken back; the follower hears, saves its status, stops
    alice
        .server()
        .primary()
        .delete_record(NOTE, "grant")
        .await
        .unwrap();
    let now = whole(&alice).await;
    bob.unfollow(&alice.did()).await;
    bob.follow(&alice.did(), Replay([now.clone()].into()))
        .await
        .unwrap();
    until("the newer state is held", || {
        bob.follow_status(&alice.did())
            .is_some_and(|status| status.rev > then.rev)
    })
    .await;
    let saved = bob.follow_status(&alice.did()).unwrap();
    assert_eq!(saved.records, 0);
    bob.close().await;
    assert!(bob.follow_status(&alice.did()).is_none());

    // started again with nothing saved, it takes the old repo and acts on
    // the grant a second time
    let naive = app().await;
    let mut notes = collect(&naive, NOTE);
    naive
        .follow(&alice.did(), Replay([old.clone()].into()))
        .await
        .unwrap();
    assert_eq!(next(&mut notes).await.rkey, "grant");
    naive.close().await;

    // started again with the status it saved, the old repo is refused as
    // a bad event, the handler is not called, and the state it was at is
    // taken
    let again = app().await;
    let mut notes = collect(&again, NOTE);
    let refused = Arc::new(Mutex::new(Vec::new()));
    let told = refused.clone();
    again.on_refusal(Refusal::BadEvent, move |refusal: &Refused<'_>| {
        told.lock().unwrap().push(refusal.error.to_string());
        Next::Ignore
    });
    let floor = FollowStatus::new(saved.rev.clone(), saved.data.clone());
    again
        .follow_newer_than(&alice.did(), Replay([old, now].into()), &floor)
        .await
        .unwrap();
    until("the saved state is held again", || {
        again.follow_status(&alice.did()).is_some()
    })
    .await;
    let held = again.follow_status(&alice.did()).unwrap();
    assert_eq!((&held.rev, &held.data), (&saved.rev, &saved.data));
    assert!(quiet(&mut notes).await);
    let refused = refused.lock().unwrap().clone();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("is not newer than"), "{refused:?}");
    again.close().await;
}

#[tokio::test]
async fn a_writer_speaks_for_a_did_through_the_delegations_the_app_holds_now() {
    use fastatp::authz::{Delegation, DELEGATION_COLLECTION};

    let (pi, phone, watch, stranger) = (app().await, app().await, app().await, app().await);
    // the Pi vouches for the phone in its own repo, and the phone for the
    // watch in the phone's, which the Pi holds only as a followed copy
    let vouch = |issuer: &PeerApp, subject: &PeerApp| {
        Delegation::new(issuer.did(), subject.did()).to_value()
    };
    pi.emit(DELEGATION_COLLECTION, "phone", vouch(&pi, &phone))
        .await
        .unwrap();
    pi.follow(&phone.did(), Local::of(&phone)).await.unwrap();
    phone
        .emit(DELEGATION_COLLECTION, "watch", vouch(&phone, &watch))
        .await
        .unwrap();
    for _ in 0..500 {
        let copy = pi.mirror(&phone.did()).await.unwrap();
        if !copy.list_records(DELEGATION_COLLECTION).is_empty() {
            break;
        }
        drop(copy);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let held = pi.mirror(&phone.did()).await.unwrap();
    let keys: Vec<String> = held
        .list_records(DELEGATION_COLLECTION)
        .into_iter()
        .map(|(rkey, _)| rkey)
        .collect();
    assert_eq!(keys, ["watch"]);
    drop(held);

    let me = pi.did();
    assert!(pi.speaks_for(&me, &me).await);
    assert!(pi.speaks_for(&phone.did(), &me).await);
    assert!(pi.speaks_for(&watch.did(), &me).await);
    assert!(!pi.speaks_for(&stranger.did(), &me).await);
    // nobody speaks for the phone that the phone has not vouched for
    assert!(!pi.speaks_for(&me, &phone.did()).await);

    // a delegator whose repo the app no longer holds breaks the chain
    pi.unfollow(&phone.did()).await;
    assert!(!pi.speaks_for(&watch.did(), &me).await);
    assert!(pi.speaks_for(&phone.did(), &me).await);

    // and a deleted delegation is absent at the next ask
    pi.server()
        .primary()
        .delete_record(DELEGATION_COLLECTION, "phone")
        .await
        .unwrap();
    assert!(!pi.speaks_for(&phone.did(), &me).await);

    for each in [pi, phone, watch, stranger] {
        each.close().await;
    }
}

/// One device is let in while another's follow is just beginning. Neither
/// is taken for one that has moved.
#[cfg(feature = "axum")]
#[tokio::test(flavor = "multi_thread")]
async fn devices_added_one_upon_another_are_all_followed() {
    use fastatp::authz::{Delegation, DELEGATION_COLLECTION};

    let mut devices = Vec::new();
    for _ in 0..8 {
        let device = app().await;
        let serving = device.start("127.0.0.1:0").await.unwrap();
        devices.push((device, serving));
    }
    for round in 0..10 {
        let hub = app().await;
        hub.follow_delegates().await.unwrap();
        for (n, (device, serving)) in devices.iter().enumerate() {
            let vouch = Delegation::new(hub.did(), device.did()).served_at(serving.url());
            hub.emit(DELEGATION_COLLECTION, &format!("d{n}"), vouch.to_value())
                .await
                .unwrap();
        }
        let all = async {
            while hub.following().len() < devices.len() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let followed = tokio::time::timeout(Duration::from_secs(5), all).await;
        assert!(followed.is_ok(), "round {round}: {:?}", hub.following());
        hub.close().await;
    }
}

// the phone serves its repo on a real socket, through the axum router
#[cfg(feature = "axum")]
#[tokio::test]
async fn a_device_is_followed_while_it_is_delegated() {
    use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
    use fastatp::did::DocumentBuilder;

    let documents = Documents::default();
    // the phone: a did:web whose document names where its repo is served
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let phone_pen = Signer::generate(SIGNING_ALGORITHM);
    let phone_did = "did:web:phone.example".to_owned();
    let document = DocumentBuilder::new(phone_did.as_str(), &phone_pen.public_key())
        .pds_endpoint(format!("http://127.0.0.1:{port}"))
        .build()
        .unwrap();
    documents
        .0
        .lock()
        .unwrap()
        .insert(phone_did.clone(), document);
    let phone_repo = Repo::create(phone_did.clone(), phone_pen, Storage::memory())
        .await
        .unwrap();
    let phone = PeerServer::new(phone_repo);
    let router = phone.clone().router();
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    let asked = Asking(documents.clone(), Arc::default());
    let pi = PeerApp::new(server().await, asked.clone());
    let mut heard = collect(&pi, NOTE);
    pi.follow_delegates().await.unwrap();
    pi.follow_delegates().await.unwrap();
    assert!(pi.following().is_empty());

    // a delegation is all it takes to add the phone
    let vouch = Delegation::new(pi.did(), phone_did.clone());
    pi.emit(DELEGATION_COLLECTION, "phone", vouch.to_value())
        .await
        .unwrap();
    until("the phone to be followed", || {
        pi.following() == [phone_did.clone()]
    })
    .await;
    // a follow that has just begun hears what is written next
    let mut said = None;
    for attempt in 0..100 {
        let rkey = format!("ask-{attempt}");
        phone
            .primary()
            .put_record(NOTE, &rkey, note("water the plants"))
            .await
            .unwrap();
        if let Ok(mail) = tokio::time::timeout(Duration::from_millis(100), heard.recv()).await {
            said = mail;
            break;
        }
    }
    let said = said.expect("the phone's note was heard");
    assert_eq!(said.issuer_did, phone_did);

    // a device with no repo to follow, a did:key, is not followed
    let bare = Signer::generate(SIGNING_ALGORITHM).did_key();
    let vouch = Delegation::new(pi.did(), bare.clone());
    pi.emit(DELEGATION_COLLECTION, "bare", vouch.to_value())
        .await
        .unwrap();

    // and deleting the delegation is all it takes to remove the phone,
    // leaving nothing followed: the did:key never was
    pi.server()
        .primary()
        .delete_record(DELEGATION_COLLECTION, "phone")
        .await
        .unwrap();
    until("the phone to be unfollowed", || pi.following().is_empty()).await;
    // a pass takes the delegated devices in order, and a did:web sorts
    // after a did:key: once the resolver is asked for one delegated after
    // the did:key, a pass has gone by the did:key without asking for it
    let marker = "did:web:zz.example".to_owned();
    let vouch = Delegation::new(pi.did(), marker.clone());
    pi.emit(DELEGATION_COLLECTION, "marker", vouch.to_value())
        .await
        .unwrap();
    until("a pass to reach the marker", || {
        asked.1.lock().unwrap().contains(&marker)
    })
    .await;
    assert!(asked.1.lock().unwrap().contains(&phone_did));
    assert!(!asked.1.lock().unwrap().contains(&bare));

    pi.close().await;
    serving.abort();
}

// a did:key names no repo host, so its delegation says where it is served
#[cfg(feature = "axum")]
#[tokio::test]
async fn a_delegated_did_key_is_followed_where_its_delegation_says() {
    use fastatp::authz::{Delegation, DELEGATION_COLLECTION};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let device_did = pen.did_key();
    let repo = Repo::create(device_did.clone(), pen, Storage::memory())
        .await
        .unwrap();
    let device = PeerServer::new(repo);
    let router = device.clone().router();
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    let asked = Asking(Documents::default(), Arc::default());
    let hub = PeerApp::new(server().await, asked.clone());
    let mut heard = collect(&hub, NOTE);
    hub.follow_delegates().await.unwrap();

    // one record adds the device and says where to follow it
    let vouch = Delegation::new(hub.did(), device_did.clone()).served_at(origin.clone());
    hub.emit(DELEGATION_COLLECTION, "device", vouch.to_value())
        .await
        .unwrap();
    until("the device to be followed", || {
        hub.following() == [device_did.clone()]
    })
    .await;
    let mut said = None;
    for attempt in 0..100 {
        let rkey = format!("ask-{attempt}");
        device
            .primary()
            .put_record(NOTE, &rkey, note("water the plants"))
            .await
            .unwrap();
        if let Ok(mail) = tokio::time::timeout(Duration::from_millis(100), heard.recv()).await {
            said = mail;
            break;
        }
    }
    assert_eq!(said.expect("the device was heard").issuer_did, device_did);
    // the address was the record's: nothing was resolved to find it
    assert!(asked.1.lock().unwrap().iter().all(|did| *did != device_did));

    // an address that is not an origin follows nothing
    let crooked = Signer::generate(SIGNING_ALGORITHM).did_key();
    let vouch = Delegation::new(hub.did(), crooked.clone()).served_at(format!("{origin}/a/path"));
    hub.emit(DELEGATION_COLLECTION, "crooked", vouch.to_value())
        .await
        .unwrap();

    // deleting the record is all it takes to stop
    hub.server()
        .primary()
        .delete_record(DELEGATION_COLLECTION, "device")
        .await
        .unwrap();
    until("the device to be unfollowed", || hub.following().is_empty()).await;

    hub.close().await;
    serving.abort();
}

// the app and its devices start in any order, and a device that hangs
// holds up no other
#[cfg(feature = "axum")]
#[tokio::test]
async fn a_delegated_device_that_starts_late_is_followed() {
    use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
    use tokio::io::AsyncReadExt;

    // bound, and not listening: it refuses until it does
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let late = pen.did_key();
    let hub = app().await;
    let vouch = Delegation::new(hub.did(), late.clone()).served_at(origin);
    hub.emit(DELEGATION_COLLECTION, "late", vouch.to_value())
        .await
        .unwrap();
    hub.follow_delegates().await.unwrap();
    assert!(hub.following().is_empty());

    // one that takes the connection and never answers is being tried
    let hanging = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vouch = Delegation::new(hub.did(), Signer::generate(SIGNING_ALGORITHM).did_key())
        .served_at(format!("http://{}", hanging.local_addr().unwrap()));
    hub.emit(DELEGATION_COLLECTION, "hanging", vouch.to_value())
        .await
        .unwrap();
    let (mut held, _) = tokio::time::timeout(Duration::from_secs(5), hanging.accept())
        .await
        .expect("the hanging device was tried")
        .unwrap();

    // the late device starts, with no change to any delegation
    let repo = Repo::create(late.clone(), pen, Storage::memory())
        .await
        .unwrap();
    let router = PeerServer::new(repo).router();
    let listener = socket.listen(16).unwrap();
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });
    until("the late device to be followed", || {
        hub.following() == [late.clone()]
    })
    .await;

    // revoked while it is tried, the hanging one is let go of at once
    hub.server()
        .primary()
        .delete_record(DELEGATION_COLLECTION, "hanging")
        .await
        .unwrap();
    let mut sent = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), held.read_to_end(&mut sent))
        .await
        .expect("the app hung up")
        .unwrap();

    hub.close().await;
    serving.abort();
}

/// This test's documents, and every DID the app asked them for.
#[cfg(feature = "axum")]
#[derive(Clone)]
struct Asking(Documents, Arc<Mutex<Vec<String>>>);

#[cfg(feature = "axum")]
impl fastatp::resolver::Resolver for Asking {
    fn resolve<'a>(
        &'a self,
        did: &'a str,
    ) -> BoxFuture<'a, Result<Value, fastatp::resolver::ResolveError>> {
        self.1.lock().unwrap().push(did.to_owned());
        self.0.resolve(did)
    }
}

// a device whose only DID is its slug DID names its repo on its chain, so
// its document, the chain's head, is all an app needs to follow it
#[cfg(feature = "axum")]
#[tokio::test]
async fn a_delegated_shelved_device_is_followed_where_its_chain_says() {
    use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
    use fastatp::did::Service;
    use fastatp::identity::Identity;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let repo_at = Service::new(
        "#atproto_pds",
        "AtprotoPersonalDataServer",
        format!("http://127.0.0.1:{port}"),
    );
    let device = Identity::builder()
        .domain("fleet.example")
        .ephemeral_ok(true)
        .shelved(true)
        .services([repo_at])
        .bootstrap()
        .await
        .unwrap();
    let did = device.did().to_owned();
    let documents = Documents::default();
    // what the device's shelf serves: the head of its chain
    let head = device.twin_document().unwrap().clone();
    documents.0.lock().unwrap().insert(did.clone(), head);
    let repo = Repo::open(
        did.clone(),
        Some(device.signer().clone()),
        device.storage().clone(),
    )
    .await
    .unwrap();
    let served = PeerServer::new(repo);
    let router = served.clone().router();
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    let hub = PeerApp::new(server().await, documents.clone());
    let mut heard = collect(&hub, NOTE);
    hub.follow_delegates().await.unwrap();
    let vouch = Delegation::new(hub.did(), did.clone());
    hub.emit(DELEGATION_COLLECTION, "pump", vouch.to_value())
        .await
        .unwrap();
    until("the device to be followed", || {
        hub.following() == [did.clone()]
    })
    .await;
    let mut said = None;
    for attempt in 0..100 {
        let rkey = format!("reading-{attempt}");
        served
            .primary()
            .put_record(NOTE, &rkey, note("a reading"))
            .await
            .unwrap();
        if let Ok(mail) = tokio::time::timeout(Duration::from_millis(100), heard.recv()).await {
            said = mail;
            break;
        }
    }
    assert_eq!(said.expect("the reading was heard").issuer_did, did);
    hub.close().await;
    serving.abort();
}

// a private network's peer names its repo over plain HTTP: followed by its
// DID alone, it is refused unless the operator named the host, and
// followed when it did. 127.0.0.2 stands in for a LAN host: loopback, so
// the test needs no network, but not the local host plain HTTP is taken
// from on its own
#[cfg(feature = "axum")]
#[tokio::test]
async fn a_documents_plain_http_is_followed_only_on_hosts_the_operator_names() {
    use fastatp::app::AppError;
    use fastatp::did::Service;
    use fastatp::identity::Identity;

    let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.2", 0)).await else {
        eprintln!("this machine has no 127.0.0.2: skipped");
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let repo_at = Service::new(
        "#atproto_pds",
        "AtprotoPersonalDataServer",
        format!("http://127.0.0.2:{port}"),
    );
    let device = Identity::builder()
        .domain("plant.lan")
        .ephemeral_ok(true)
        .shelved(true)
        .services([repo_at])
        .bootstrap()
        .await
        .unwrap();
    let did = device.did().to_owned();
    let documents = Documents::default();
    let head = device.twin_document().unwrap().clone();
    documents.0.lock().unwrap().insert(did.clone(), head);
    let repo = Repo::open(
        did.clone(),
        Some(device.signer().clone()),
        device.storage().clone(),
    )
    .await
    .unwrap();
    let served = PeerServer::new(repo);
    let router = served.clone().router();
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    let unnamed = PeerApp::new(server().await, documents.clone());
    assert!(matches!(
        unnamed.follow_resolved(&did).await,
        Err(AppError::NoRepoHost(_))
    ));
    let named = PeerApp::builder(server().await, documents.clone())
        .plain_http_hosts(["127.0.0.2"])
        .build();
    let mut heard = collect(&named, NOTE);
    named.follow_resolved(&did).await.unwrap();
    served
        .primary()
        .put_record(NOTE, "reading", note("a reading"))
        .await
        .unwrap();
    let said = tokio::time::timeout(Duration::from_secs(5), heard.recv())
        .await
        .expect("the reading was heard");
    assert_eq!(said.unwrap().issuer_did, did);
    unnamed.close().await;
    named.close().await;
    serving.abort();
}

// a mesh peer finds another from nothing but its DID: the document, the
// head of its chain, names where its repo is served
#[cfg(feature = "axum")]
#[tokio::test]
async fn a_shelved_peer_is_followed_from_its_did_alone() {
    use fastatp::app::AppError;
    use fastatp::did::Service;
    use fastatp::identity::Identity;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let repo_at = Service::new(
        "#atproto_pds",
        "AtprotoPersonalDataServer",
        format!("http://127.0.0.1:{port}"),
    );
    let shelved = || {
        Identity::builder()
            .domain("fleet.example")
            .ephemeral_ok(true)
            .shelved(true)
    };
    let device = shelved().services([repo_at]).bootstrap().await.unwrap();
    let silent = shelved().bootstrap().await.unwrap(); // names no services
    let did = device.did().to_owned();
    let documents = Documents::default();
    for identity in [&device, &silent] {
        let head = identity.twin_document().unwrap().clone();
        documents
            .0
            .lock()
            .unwrap()
            .insert(identity.did().to_owned(), head);
    }
    let repo = Repo::open(
        did.clone(),
        Some(device.signer().clone()),
        device.storage().clone(),
    )
    .await
    .unwrap();
    let served = PeerServer::new(repo);
    let router = served.clone().router();
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    let peer = PeerApp::new(server().await, documents.clone());
    let mut heard = collect(&peer, NOTE);
    peer.follow_resolved(&did).await.unwrap(); // no firehose given: the DID says where
    let mut said = None;
    for attempt in 0..100 {
        let rkey = format!("reading-{attempt}");
        served
            .primary()
            .put_record(NOTE, &rkey, note("a reading"))
            .await
            .unwrap();
        if let Ok(mail) = tokio::time::timeout(Duration::from_millis(100), heard.recv()).await {
            said = mail;
            break;
        }
    }
    assert_eq!(said.expect("the reading was heard").issuer_did, did);
    // followed already: nothing is resolved again, so a document gone
    // missing meanwhile does not fail it
    documents.0.lock().unwrap().remove(&did);
    peer.follow_resolved(&did).await.unwrap();
    assert!(matches!(
        peer.follow_resolved(silent.did()).await,
        Err(AppError::NoRepoHost(_))
    ));
    assert!(matches!(
        peer.follow_resolved("did:web:nobody.example").await,
        Err(AppError::NoDocument { .. })
    ));
    peer.close().await;
    serving.abort();
}

// followed where the app says it is, before it is there: on the books, and
// once the producer starts it holds what was written before and hears what
// comes after
#[cfg(feature = "axum")]
#[tokio::test]
async fn a_producer_at_a_known_address_is_waited_for() {
    use fastatp::source::{Health, WebSocketSource};

    // bound, and not listening: it refuses until it does
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let did = pen.did_key();
    let repo = Repo::create(did.clone(), pen, Storage::memory())
        .await
        .unwrap();
    let producer = PeerServer::new(repo);
    let said = |text: &str| Value::map(vec![("text", Value::from(text))]);
    let handle = producer.primary();
    handle.put_record(NOTE, "a", said("early")).await.unwrap();
    let written = handle.repo().await.rev().to_owned();

    let app = app().await;
    let source = || WebSocketSource::at(&origin, &did).unwrap();
    // without it, one try
    assert!(app.follow(&did, source()).await.is_err());
    assert!(app.following().is_empty());
    app.follow(&did, source().keep_trying()).await.unwrap();
    assert!(matches!(app.follow_health(&did), Some(Health::Lost { .. })));

    let router = producer.clone().router();
    let listener = socket.listen(16).unwrap();
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });
    let soon = Duration::from_secs(8);
    let first = tokio::time::timeout(soon, app.follow_changed(&did, None))
        .await
        .expect("the producer was found once it was there");
    assert_eq!(first, Some(written.clone()));
    handle.put_record(NOTE, "b", said("late")).await.unwrap();
    let next = tokio::time::timeout(soon, app.follow_changed(&did, Some(&written)))
        .await
        .expect("the next record came");
    assert!(next > first);

    app.close().await;
    serving.abort();
}

// nor does an unfollow wait with a source that waits
#[cfg(feature = "http")]
#[tokio::test]
async fn unfollowing_ends_the_wait_for_a_producer() {
    use fastatp::source::{SourceError, WebSocketSource};

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let origin = format!("http://{}", socket.local_addr().unwrap());
    let did = Signer::generate(SIGNING_ALGORITHM).did_key();
    let app = app().await;
    let source = WebSocketSource::at(&origin, &did).unwrap();
    app.follow(&did, source.keep_trying()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await; // it is waiting by now
                                                         // less than the wait before a try
    tokio::time::timeout(Duration::from_millis(500), app.unfollow(&did))
        .await
        .expect("the wait ended");
    assert!(app.following().is_empty());

    for bad in ["alice.example", "http://alice.example/a/path", ""] {
        let refused = WebSocketSource::at(bad, &did);
        assert!(matches!(refused, Err(SourceError::Connect { .. })), "{bad}");
    }
    // no wait makes a malformed address a good one
    for bad in ["nonsense", "http://a.example/x", "ws://a.example:99999/x"] {
        let source = WebSocketSource::new(bad).keep_trying();
        assert!(app.follow(&did, source).await.is_err(), "{bad}");
    }
    assert!(app.following().is_empty());
}
