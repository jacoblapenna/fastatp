//! A source over connections the builder hands it: the stream and the
//! checkpoint both, with no socket opened, as a program whose tunnel
//! lives inside it reads.

#![cfg(all(feature = "http", feature = "axum"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::mirror::RepoMirror;
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{Hosting, PeerServer, FIREHOSE_PATH};
use fastatp::source::{FrameSource, Health, HealthWatch, SourceError, WebSocketSource};
use fastatp::storage::Storage;
use fastatp::BoxFuture;
use fastatp_core::sync::decode_frame;
use tokio::io::DuplexStream;
use tokio::sync::mpsc;

const NOTE: &str = "com.example.note";

fn note(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from(text)),
    ])
}

/// A listener whose connections are in-memory pipes.
struct Pipes(mpsc::UnboundedReceiver<DuplexStream>);

impl axum::serve::Listener for Pipes {
    type Io = DuplexStream;
    type Addr = ();

    async fn accept(&mut self) -> (DuplexStream, ()) {
        match self.0.recv().await {
            Some(pipe) => (pipe, ()),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_source_reads_a_repo_over_connections_it_is_handed() {
    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await).build();
    let repo = fresh().await;
    let did = repo.did().to_owned();
    let handle = server.register(repo, Hosting::public()).await.unwrap();
    handle
        .put_record(NOTE, "first", note("before the follower"))
        .await
        .unwrap();

    let (pipes, accepted) = mpsc::unbounded_channel();
    let router = server.clone().router();
    let serving = tokio::spawn(async move { axum::serve(Pipes(accepted), router).await });

    // the host in the address is never looked up: every connection is a pipe
    let dialed = Arc::new(AtomicUsize::new(0));
    let asked = dialed.clone();
    let url = format!("ws://[fd5a::1]:2583{FIREHOSE_PATH}?did={did}");
    let mut feed = WebSocketSource::new(url).connector(move |host: String, port: u16| {
        assert_eq!((host.as_str(), port), ("fd5a::1", 2583));
        asked.fetch_add(1, Ordering::SeqCst);
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let handed = pipes.send(theirs);
        async move {
            handed.map_err(|_| std::io::Error::other("the server is gone"))?;
            Ok(ours)
        }
    });

    // the checkpoint comes over a pipe, and it is the repo
    let checkpoint = feed.checkpoint(&did).await.unwrap().unwrap();
    let mut mirror = RepoMirror::new(did.clone(), KeyResolver);
    mirror.load_checkpoint(&checkpoint.car).await.unwrap();
    assert!(mirror.get_record(NOTE, "first").unwrap().is_some());

    // and so does the stream
    feed.open().await.unwrap();
    let written = handle
        .put_record(NOTE, "second", note("after"))
        .await
        .unwrap()
        .unwrap();
    let heard = loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), feed.next())
            .await
            .expect("the commit never came over the pipe")
            .unwrap()
            .unwrap();
        let (header, body) = decode_frame(&frame).unwrap();
        if header.get("t").and_then(Value::as_str) == Some("#commit") {
            break body.get("seq").and_then(Value::as_integer);
        }
    };
    assert_eq!(heard, i64::try_from(written.seq).ok());
    assert_eq!(dialed.load(Ordering::SeqCst), 2);
    feed.close().await;
    serving.abort();
}

#[tokio::test]
async fn a_source_says_when_it_lost_the_producer_and_why() {
    use fastatp::app::PeerApp;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    let pen = Signer::generate(SIGNING_ALGORITHM);
    let repo = Repo::create(pen.did_key(), pen, Storage::memory())
        .await
        .unwrap();
    let did = repo.did().to_owned();
    let server = PeerServer::builder(repo).build();
    let (pipes, accepted) = mpsc::unbounded_channel();
    let router = server.clone().router();
    let serving = tokio::spawn(async move { axum::serve(Pipes(accepted), router).await });

    let refuse = Arc::new(AtomicBool::new(false));
    let refusing = refuse.clone();
    let opened = Arc::new(AtomicUsize::new(0));
    let opening = opened.clone();
    let dial = move |_host: String, _port: u16| {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let refused = refusing.load(Ordering::SeqCst);
        if !refused {
            opening.fetch_add(1, Ordering::SeqCst);
        }
        let handed = (!refused).then(|| pipes.send(theirs));
        async move {
            match handed {
                Some(Ok(())) => Ok(ours),
                _ => Err(std::io::Error::other("refused by the test")),
            }
        }
    };
    let url = format!("ws://[fd5a::1]:2583{FIREHOSE_PATH}");
    let mut feed = WebSocketSource::new(url.clone())
        .connector(dial.clone())
        // a producer that writes nothing for this long is taken for lost
        .recv_timeout(Some(Duration::from_millis(300)))
        .max_backoff(Duration::from_millis(100));
    let watch = feed.health().unwrap();
    assert_eq!(watch.get(), Health::Idle);
    feed.open().await.unwrap();
    assert!(matches!(watch.get(), Health::Connected { .. }));

    // a producer that is quiet but still there is checked on and never
    // reads as lost: each check is a new connection, and nothing more
    let Health::Connected { since: first } = watch.get() else {
        panic!("not connected")
    };
    let before = opened.load(Ordering::SeqCst);
    let looking = async {
        let until = tokio::time::Instant::now() + Duration::from_millis(2_500);
        while tokio::time::Instant::now() < until {
            if let lost @ Health::Lost { .. } = watch.get() {
                return Some(lost);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        None
    };
    let (waited, lost) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(2_500), feed.next()),
        looking
    );
    assert!(waited.is_err(), "a quiet producer sent a frame");
    assert_eq!(lost, None, "a quiet producer read as lost");
    let Health::Connected { since: last } = watch.get() else {
        panic!("not connected")
    };
    assert!(last > first, "the quiet link was never checked");
    let checks = opened.load(Ordering::SeqCst) - before;
    assert!(checks >= 2, "checked {checks} times, not again and again");

    // the producer goes quiet, and then every try is refused: the source
    // keeps trying, and says so
    refuse.store(true, Ordering::SeqCst);
    assert!(
        tokio::time::timeout(Duration::from_millis(1_500), feed.next())
            .await
            .is_err()
    );
    match watch.get() {
        Health::Lost {
            attempts, reason, ..
        } => {
            assert!(attempts >= 2, "{attempts}");
            assert!(reason.contains("refused by the test"), "{reason}");
        }
        other => panic!("not lost: {other:?}"),
    }
    feed.close().await;
    assert_eq!(watch.get(), Health::Closed);

    // a connection that never opens fails at the time limit
    let mut stuck = WebSocketSource::new(url.clone())
        .connector(|_host: String, _port: u16| {
            std::future::pending::<std::io::Result<DuplexStream>>()
        })
        .connect_timeout(Duration::from_millis(200));
    let refused = stuck.open().await.unwrap_err();
    assert!(refused.to_string().contains("not open in"), "{refused}");
    assert!(matches!(
        stuck.health().unwrap().get(),
        Health::Lost { attempts: 1, .. }
    ));

    // a PeerApp hands on what its follow's source says
    refuse.store(false, Ordering::SeqCst);
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let own = Repo::create(pen.did_key(), pen, Storage::memory())
        .await
        .unwrap();
    let app = PeerApp::new(PeerServer::new(own), KeyResolver);
    assert!(app.follow_health(&did).is_none());
    let source = WebSocketSource::new(url)
        .connector(dial)
        .recv_timeout(Some(Duration::from_millis(300)))
        .max_backoff(Duration::from_millis(100));
    app.follow(&did, source).await.unwrap();
    assert!(matches!(
        app.follow_health(&did),
        Some(Health::Connected { .. })
    ));
    // and what it says once the producer is lost and every try refused,
    // waited for rather than looked at again and again
    refuse.store(true, Ordering::SeqCst);
    let lost = tokio::time::timeout(Duration::from_secs(5), async {
        let mut seen = app.follow_health(&did).unwrap();
        loop {
            seen = app
                .follow_health_changed(&did, &seen)
                .await
                .expect("still followed");
            if let Health::Lost {
                attempts, reason, ..
            } = &seen
            {
                if reason.contains("refused by the test") {
                    return *attempts;
                }
            }
        }
    })
    .await
    .expect("the follow never said it lost the producer");
    assert!(lost >= 1, "{lost}");
    app.close().await;
    serving.abort();
}

/// A source of the builder's own that is connected, sends nothing until
/// it is told to end, and says nothing when it is closed.
struct Silent {
    health: HealthWatch,
    // told: the stream fails (true) or ends (false)
    end: Arc<tokio::sync::Notify>,
    fails: bool,
}

impl Silent {
    fn new(fails: bool) -> (Self, Arc<tokio::sync::Notify>) {
        let end = Arc::new(tokio::sync::Notify::new());
        let silent = Silent {
            health: HealthWatch::new(),
            end: end.clone(),
            fails,
        };
        (silent, end)
    }
}

impl FrameSource for Silent {
    fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
        self.health.connected();
        Box::pin(async { Ok(()) })
    }

    fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
        Box::pin(async move {
            self.end.notified().await;
            if self.fails {
                Err(SourceError::Failed(
                    "a fault the follow cannot get past".into(),
                ))
            } else {
                Ok(None)
            }
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn health(&self) -> Option<HealthWatch> {
        Some(self.health.clone())
    }
}

#[tokio::test]
async fn a_driver_waits_for_a_change_of_health_with_no_timer() {
    use fastatp::app::PeerApp;

    async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .expect("the wait was never woken")
    }

    // a wait is woken by the change, and answers with what it is now
    let watch = HealthWatch::new();
    let seen = watch.get();
    let (now, ()) = tokio::join!(within(watch.changed_from(&seen)), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        watch.failed("refused");
    });
    assert!(matches!(now, Health::Lost { attempts: 1, .. }));
    // a change made before the wait began is not missed
    let stale = Health::Idle;
    assert!(matches!(
        within(watch.changed_from(&stale)).await,
        Health::Lost { .. }
    ));
    // each try that fails is a change of its own
    let seen = watch.get();
    let (now, ()) = tokio::join!(within(watch.changed_from(&seen)), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        watch.failed("refused again");
    });
    assert!(matches!(now, Health::Lost { attempts: 2, .. }));
    // and a wait nothing changes for is still waiting
    let seen = watch.get();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), watch.changed_from(&seen))
            .await
            .is_err()
    );

    // a PeerApp's follow: none to wait on when not followed, and a wait on
    // one that ends is woken with Closed however it ends, though the
    // source said nothing
    let producer = Signer::generate(SIGNING_ALGORITHM).did_key();
    for end in ["close", "unfollow", "a fault", "the stream ending"] {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let own = Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap();
        let app = PeerApp::new(PeerServer::new(own), KeyResolver);
        assert_eq!(
            app.follow_health_changed(&producer, &Health::Idle).await,
            None
        );
        let (source, ending) = Silent::new(end == "a fault");
        app.follow(&producer, source).await.unwrap();
        let seen = app.follow_health(&producer).unwrap();
        assert!(matches!(seen, Health::Connected { .. }));
        let (woken, ()) =
            tokio::join!(within(app.follow_health_changed(&producer, &seen)), async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                match end {
                    "close" => app.close().await,
                    "unfollow" => app.unfollow(&producer).await,
                    _ => ending.notify_one(),
                }
            });
        assert_eq!(woken, Some(Health::Closed), "{end}");
        let gone = within(async {
            while app.follow_health(&producer).is_some() {
                tokio::task::yield_now().await;
            }
        });
        gone.await;
        app.close().await;
    }
}

#[tokio::test]
async fn a_follow_starts_from_a_copy_it_saved() {
    use fastatp::app::{AppError, PeerApp};
    use fastatp::mirror::FollowStatus;
    use std::sync::atomic::AtomicBool;

    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await).build();
    let repo = fresh().await;
    let did = repo.did().to_owned();
    let handle = server.register(repo, Hosting::public()).await.unwrap();
    let (pipes, accepted) = mpsc::unbounded_channel();
    let router = server.clone().router();
    let serving = tokio::spawn(async move { axum::serve(Pipes(accepted), router).await });

    // the producer can be put out of reach
    let refuse = Arc::new(AtomicBool::new(false));
    let refusing = refuse.clone();
    let dial = move |_host: String, _port: u16| {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let handed = (!refusing.load(Ordering::SeqCst)).then(|| pipes.send(theirs));
        async move {
            match handed {
                Some(Ok(())) => Ok(ours),
                _ => Err(std::io::Error::other("out of reach")),
            }
        }
    };
    let url = format!("ws://[fd5a::1]:2583{FIREHOSE_PATH}?did={did}");
    let source = || {
        WebSocketSource::new(url.clone())
            .connector(dial.clone())
            .max_backoff(Duration::from_millis(100))
    };
    let app = || async { PeerApp::new(PeerServer::new(fresh().await), KeyResolver) };

    // a first run follows, hears a note, and saves what it verified and
    // where it is
    let first = app().await;
    first.follow(&did, source()).await.unwrap();
    let mut seen = Health::Idle;
    while !matches!(seen, Health::Connected { .. }) {
        seen = tokio::time::timeout(
            Duration::from_secs(5),
            first.follow_health_changed(&did, &seen),
        )
        .await
        .expect("the first follow never connected")
        .unwrap();
    }
    handle
        .put_record(NOTE, "first", note("before the copy was saved"))
        .await
        .unwrap();
    let at = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(at) = first.follow_status(&did) {
                return at;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first follow never held the repo");
    let car = first
        .mirror(&did)
        .await
        .unwrap()
        .export_car()
        .unwrap()
        .unwrap();
    first.close().await;

    // the next run holds the copy from the start, with the producer out
    // of reach, and says the link is down
    refuse.store(true, Ordering::SeqCst);
    let second = app().await;
    let (sent, mut heard) = mpsc::unbounded_channel();
    second.on(NOTE, move |mail| {
        let sent = sent.clone();
        async move {
            sent.send(mail.rkey)?;
            Ok(())
        }
    });
    second
        .follow_saved_copy(&did, source(), &car, &at)
        .await
        .unwrap();
    let held = second.mirror(&did).await.unwrap();
    assert!(held.get_record(NOTE, "first").unwrap().is_some());
    drop(held);
    assert_eq!(second.follow_status(&did).unwrap().rev, at.rev);
    assert!(matches!(
        second.follow_health(&did),
        Some(Health::Lost { .. })
    ));

    // the producer comes back and writes: only what is new is handed on
    refuse.store(false, Ordering::SeqCst);
    handle
        .put_record(NOTE, "second", note("after the copy"))
        .await
        .unwrap();
    let rkey = tokio::time::timeout(Duration::from_secs(10), heard.recv())
        .await
        .expect("the new record never came")
        .unwrap();
    assert_eq!(rkey, "second");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let now = second.follow_status(&did).unwrap();
    assert!(now.rev > at.rev);
    assert_eq!(now.records, 2, "the new record was not added to the copy");
    assert!(
        heard.try_recv().is_err(),
        "a record in the copy was handed on again"
    );
    second.close().await;

    // a copy that does not verify is refused, and so is one that is not
    // the state it was given with; neither is followed
    let third = app().await;
    let mut broken = car.clone();
    let last = broken.len() - 3;
    broken[last] ^= 0xff;
    assert!(matches!(
        third.follow_saved_copy(&did, source(), &broken, &at).await,
        Err(AppError::CopyRefused(_))
    ));
    let elsewhere = FollowStatus::new("2222222222222", at.data.clone());
    assert!(matches!(
        third
            .follow_saved_copy(&did, source(), &car, &elsewhere)
            .await,
        Err(AppError::CopyNotAt { .. })
    ));
    assert!(third.following().is_empty());
    third.close().await;

    // a copy that cannot be checked yet, the producer's document out of
    // reach, is not refused as a bad copy: it may verify later
    struct Away;
    impl fastatp::resolver::Resolver for Away {
        fn resolve<'a>(
            &'a self,
            did: &'a str,
        ) -> fastatp::BoxFuture<'a, Result<fastatp::dagcbor::Value, fastatp::resolver::ResolveError>>
        {
            Box::pin(async move {
                Err(fastatp::resolver::ResolveError::Unreachable {
                    did: did.to_owned(),
                    reason: "out of reach".into(),
                })
            })
        }
    }
    // a did:key carries its document in itself, so this producer has one
    // that must be fetched
    let web = "did:web:producer.example";
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let mut away = Repo::create(web, pen, Storage::memory()).await.unwrap();
    away.put_record(NOTE, "first", note("kept")).await.unwrap();
    let kept = away.export_car().unwrap();
    let there = FollowStatus::new(away.rev(), away.commit().data.clone());
    let blind = PeerApp::new(PeerServer::new(fresh().await), Away);
    assert!(matches!(
        blind.follow_saved_copy(web, source(), &kept, &there).await,
        Err(AppError::CopyUnchecked(_))
    ));
    assert!(blind.following().is_empty());
    blind.close().await;
    serving.abort();
}

/// A repo written once and then left quiet: a follow begun after the
/// write still hands the record over, and holds it, without waiting for
/// the producer to write again.
#[tokio::test]
async fn a_new_follow_reads_what_a_quiet_repo_already_holds() {
    use fastatp::app::PeerApp;

    async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("nothing came")
    }

    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await).build();
    let repo = fresh().await;
    let did = repo.did().to_owned();
    let handle = server.register(repo, Hosting::public()).await.unwrap();
    let (pipes, accepted) = mpsc::unbounded_channel();
    let router = server.clone().router();
    let serving = tokio::spawn(async move { axum::serve(Pipes(accepted), router).await });
    let dial = move |_host: String, _port: u16| {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let handed = pipes.send(theirs);
        async move {
            handed.map_err(|_| std::io::Error::other("gone"))?;
            Ok(ours)
        }
    };
    let url = format!("ws://[fd5a::1]:2583{FIREHOSE_PATH}?did={did}");

    handle
        .put_record(NOTE, "early", note("first"))
        .await
        .unwrap();
    let app = PeerApp::new(PeerServer::new(fresh().await), KeyResolver);
    let (sent, mut heard) = mpsc::unbounded_channel();
    app.on(NOTE, move |mail| {
        let sent = sent.clone();
        async move {
            sent.send(mail.rkey)?;
            Ok(())
        }
    });
    let source = WebSocketSource::new(url.clone()).connector(dial);
    assert!(source.starts_live());
    app.follow(&did, source).await.unwrap();
    assert_eq!(within(heard.recv()).await.unwrap(), "early");
    let held = app.mirror(&did).await.unwrap().entries().clone();
    assert!(held.contains_key(&format!("{NOTE}/early")));

    // a write after the fetch arrives on the stream as before, and the
    // follow learns where the stream is
    handle
        .put_record(NOTE, "later", note("second"))
        .await
        .unwrap();
    assert_eq!(within(heard.recv()).await.unwrap(), "later");
    assert!(app.follow_status(&did).unwrap().seq.is_some());
    assert!(heard.try_recv().is_err());

    // a source that resumes from a cursor does not start live
    assert!(!WebSocketSource::new(url).start_cursor(0).starts_live());
    app.close().await;
    serving.abort();
}

/// The subscription opens before the repo is fetched. A write just before
/// the fetch is in the copy and on the stream: its event only tells the
/// follow where the stream is. A write just after is on the stream alone,
/// and applies on top of the copy. Each record reaches the handler once,
/// and nothing is refused.
#[tokio::test]
async fn writes_during_the_first_fetch_are_neither_missed_nor_refused() {
    use fastatp::app::PeerApp;
    use fastatp::policy::{Next, Refusal, Refused};
    use fastatp::server::RepoHandle;
    use fastatp::source::Checkpoint;

    struct Busy {
        inner: WebSocketSource,
        writer: RepoHandle,
    }

    impl FrameSource for Busy {
        fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
            self.inner.open()
        }
        fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
            self.inner.next()
        }
        fn advance(&mut self, cursor: i64) {
            self.inner.advance(cursor);
        }
        fn starts_live(&self) -> bool {
            self.inner.starts_live()
        }
        fn checkpoint<'a>(
            &'a mut self,
            did: &'a str,
        ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
            Box::pin(async move {
                let writer = self.writer.clone();
                writer.put_record(NOTE, "before", note("1")).await.unwrap();
                let fetched = self.inner.checkpoint(did).await;
                writer.put_record(NOTE, "after", note("2")).await.unwrap();
                fetched
            })
        }
        fn close(&mut self) -> BoxFuture<'_, ()> {
            self.inner.close()
        }
    }

    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await).build();
    let repo = fresh().await;
    let did = repo.did().to_owned();
    let handle = server.register(repo, Hosting::public()).await.unwrap();
    let (pipes, accepted) = mpsc::unbounded_channel();
    let router = server.clone().router();
    let serving = tokio::spawn(async move { axum::serve(Pipes(accepted), router).await });
    let dial = move |_host: String, _port: u16| {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let handed = pipes.send(theirs);
        async move {
            handed.map_err(|_| std::io::Error::other("gone"))?;
            Ok(ours)
        }
    };
    let url = format!("ws://[fd5a::1]:2583{FIREHOSE_PATH}?did={did}");

    handle.put_record(NOTE, "early", note("0")).await.unwrap();
    let app = PeerApp::new(PeerServer::new(fresh().await), KeyResolver);
    let refused = Arc::new(AtomicUsize::new(0));
    for kind in [
        Refusal::BadEvent,
        Refusal::CommitGap,
        Refusal::RecoveryFailed,
    ] {
        let refused = refused.clone();
        app.on_refusal(kind, move |_: &Refused<'_>| {
            refused.fetch_add(1, Ordering::SeqCst);
            Next::Ignore
        });
    }
    let (sent, mut heard) = mpsc::unbounded_channel();
    app.on(NOTE, move |mail| {
        let sent = sent.clone();
        async move {
            sent.send(mail.rkey)?;
            Ok(())
        }
    });
    let source = Busy {
        inner: WebSocketSource::new(url.clone()).connector(dial),
        writer: handle.clone(),
    };
    app.follow(&did, source).await.unwrap();
    let mut got = Vec::new();
    for _ in 0..3 {
        let rkey = tokio::time::timeout(Duration::from_secs(5), heard.recv())
            .await
            .expect("a record came")
            .unwrap();
        got.push(rkey);
    }
    got.sort();
    assert_eq!(got, ["after", "before", "early"]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(heard.try_recv().is_err());
    assert_eq!(refused.load(Ordering::SeqCst), 0);
    let held = app.mirror(&did).await.unwrap().entries().clone();
    for rkey in ["early", "before", "after"] {
        assert!(held.contains_key(&format!("{NOTE}/{rkey}")), "{rkey}");
    }
    assert!(app.follow_status(&did).unwrap().seq.is_some());

    // a cursor written into the url is a cursor too
    assert!(!WebSocketSource::new(format!("{url}&cursor=5")).starts_live());
    app.close().await;
    serving.abort();
}

#[tokio::test]
async fn a_driver_waits_for_a_followed_copy_to_change_with_no_timer() {
    use fastatp::app::PeerApp;

    async fn within<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("the wait was never woken")
    }

    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await).build();
    let repo = fresh().await;
    let did = repo.did().to_owned();
    let handle = server.register(repo, Hosting::public()).await.unwrap();
    let (pipes, accepted) = mpsc::unbounded_channel();
    let router = server.clone().router();
    let serving = tokio::spawn(async move { axum::serve(Pipes(accepted), router).await });
    let dial = move |_host: String, _port: u16| {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let handed = pipes.send(theirs);
        async move {
            handed.map_err(|_| std::io::Error::other("gone"))?;
            Ok(ours)
        }
    };
    let url = format!("ws://[fd5a::1]:2583{FIREHOSE_PATH}?did={did}");

    let app = PeerApp::new(PeerServer::new(fresh().await), KeyResolver);
    assert_eq!(app.follow_changed(&did, None).await, None);
    let (sent, mut heard) = mpsc::unbounded_channel();
    app.on(NOTE, move |mail| {
        let sent = sent.clone();
        async move {
            sent.send(mail.rkey)?;
            Ok(())
        }
    });
    app.follow(&did, WebSocketSource::new(url).connector(dial))
        .await
        .unwrap();

    // a follow that held nothing fetches the repo first, empty as it is,
    // and a wait on it wakes with that
    let fetched = within(app.follow_changed(&did, None))
        .await
        .expect("still followed");

    // a record written wakes a wait on it
    let (written, ()) = tokio::join!(within(app.follow_changed(&did, Some(&fetched))), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        handle.put_record(NOTE, "kept", note("here")).await.unwrap();
    });
    let written = written.expect("still followed");
    assert_eq!(within(heard.recv()).await.unwrap(), "kept");
    let before = app.mirror(&did).await.unwrap().entries().clone();
    assert!(before.contains_key(&format!("{NOTE}/kept")));

    // a wait nothing changes for is still waiting
    assert!(tokio::time::timeout(
        Duration::from_millis(100),
        app.follow_changed(&did, Some(&written))
    )
    .await
    .is_err());

    // a record deleted wakes it too, though no handler hears of it, and
    // shows as absent from the copy
    let (deleted, ()) = tokio::join!(within(app.follow_changed(&did, Some(&written))), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        handle.delete_record(NOTE, "kept").await.unwrap();
    });
    let deleted = deleted.expect("still followed");
    assert!(deleted > written);
    let after = app.mirror(&did).await.unwrap().entries().clone();
    assert!(!after.contains_key(&format!("{NOTE}/kept")));
    assert!(heard.try_recv().is_err());

    // a change made before the wait began is not missed
    assert_eq!(
        within(app.follow_changed(&did, Some(&written))).await,
        Some(deleted.clone())
    );
    app.close().await;
    serving.abort();

    // a wait on a follow that ends is woken with None, however it ends,
    // though the source said nothing
    let producer = Signer::generate(SIGNING_ALGORITHM).did_key();
    for end in ["close", "unfollow", "a fault", "the stream ending"] {
        let app = PeerApp::new(PeerServer::new(fresh().await), KeyResolver);
        let (source, ending) = Silent::new(end == "a fault");
        app.follow(&producer, source).await.unwrap();
        // holding nothing yet, it waits, whatever rev was seen before
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            app.follow_changed(&producer, Some("3jzfcijpj2z2a"))
        )
        .await
        .is_err());
        let waiting = app.follow_changed(&producer, None);
        let (woken, ()) = tokio::join!(within(waiting), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            match end {
                "close" => app.close().await,
                "unfollow" => app.unfollow(&producer).await,
                _ => ending.notify_one(),
            }
        });
        assert_eq!(woken, None, "{end}");
        app.close().await;
    }
}

// a refusal closes with 1008 (policy), as atproto's server does, and not with
// a normal closure, which would say the producer is done: a reader let in a
// moment later is still following
#[tokio::test]
async fn a_reader_refused_and_then_let_in_hears_the_repo() {
    use axum::extract::ConnectInfo;
    use axum::Extension;
    use fastatp::app::PeerApp;
    use fastatp::authz::{overlay_address, Grant, MemoryWireGuard, Reconciler};
    use fastatp::server::Serving;
    use std::net::{IpAddr, SocketAddr};

    const WG_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await).tunnel_callers().build();
    let private = server
        .register(fresh().await, Hosting::gated().pq_tunnel(false))
        .await
        .unwrap();
    let did = private.did().to_owned();
    private
        .put_record(NOTE, "early", note("hello"))
        .await
        .unwrap();
    let from = SocketAddr::new(IpAddr::V6(overlay_address(WG_KEY).unwrap()), 0);
    let router = server.clone().router().layer(Extension(ConnectInfo(from)));
    let serving = Serving::start(router, "127.0.0.1:0").await.unwrap();

    let reader = PeerApp::new(PeerServer::new(fresh().await), KeyResolver);
    let source = WebSocketSource::at(&serving.url(), &did)
        .unwrap()
        .max_backoff(Duration::from_millis(50));
    reader.follow(&did, source).await.unwrap();
    let soon = Duration::from_secs(10);
    tokio::time::timeout(soon, async {
        loop {
            match reader.follow_health(&did) {
                Some(Health::Lost { reason, .. }) => {
                    assert!(reason.contains("RepoNotFound"), "{reason}");
                    break;
                }
                Some(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                None => panic!("the follow ended"),
            }
        }
    })
    .await
    .expect("the reader was refused");

    Reconciler::new(
        private.clone(),
        MemoryWireGuard::with_public_key(WG_KEY).unwrap(),
        KeyResolver,
    )
    .grant(&reader.did(), Grant::by_key(WG_KEY))
    .await
    .unwrap();
    // the first with nothing written since, and the second as it is written
    for (key, text) in [("early", None), ("late", Some("you are in"))] {
        if let Some(text) = text {
            private.put_record(NOTE, key, note(text)).await.unwrap();
        }
        tokio::time::timeout(soon, async {
            loop {
                let copy = reader.mirror(&did).await.expect("it is still following");
                if copy.get_record(NOTE, key).unwrap().is_some() {
                    break;
                }
                drop(copy);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("let in, it never held {key}"));
    }
    reader.close().await;
    serving.stop().await;
}

/// A host that answers one request with `body`.
async fn liar(status: &str, body: &[u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let door = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", door.local_addr().unwrap());
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let answer = [head.as_bytes(), body].concat();
    tokio::spawn(async move {
        let (mut stream, _) = door.accept().await.unwrap();
        let mut asked = Vec::new();
        while !asked.ends_with(b"\r\n\r\n") {
            asked.push(stream.read_u8().await.unwrap());
        }
        // the reader may have heard enough before the end
        let _ = stream.write_all(&answer).await;
    });
    at
}

#[tokio::test]
async fn a_picture_that_is_not_the_one_named_is_refused() {
    let (did, asked) = ("did:key:zAny", fastatp::cid::Cid::from_raw(b"a picture"));
    let long = vec![b'x'; 100_000];
    for (status, body, wanted) in [
        ("200 OK", &b"another"[..], "is not what the CID names"),
        ("200 OK", &long, "longer than 1000 bytes"),
        ("500 Oops", b"\xff not json", "status 500"),
        ("500 Oops", b"[\"a list\"]", "status 500"),
        (
            "400 No",
            b"{\"error\": \"Bad\\nnews\\u2028today\", \"message\": 7}",
            "status 400 Bad news today",
        ),
        ("502 Bad", &long, "status 502"),
    ] {
        let source = WebSocketSource::at(&liar(status, body).await, did).unwrap();
        let error = source.blob(did, &asked, 1000).await.unwrap_err();
        assert!(error.to_string().ends_with(wanted), "{error}");
    }
    let other = WebSocketSource::new("ws://127.0.0.1/other");
    let error = other.blob(did, &asked, 1).await.unwrap_err();
    assert!(
        error.to_string().contains("not a subscribeRepos"),
        "{error}"
    );
}
