//! The peer server: the sync routes, the firehose and its cursor, hosting
//! many repos, the doorman, and repos hosted for a time. No socket is
//! opened: a request is answered and a subscription is read.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::proof::{self, Expect};
use fastatp::repo::{Import, Repo, WriteOp};
use fastatp::resolver::KeyResolver;
use fastatp::server::{
    CallerResolver, Hosting, PeerServer, PeerServerError, Request, ResolvedCaller, Response,
    Subscription, CAPABILITY_COLLECTION, DESCRIBE_SERVER_PATH, FIREHOSE_PATH, GET_BLOB_PATH,
    GET_LATEST_COMMIT_PATH, GET_NEWEST_RECORDS_PATH, GET_RECORD_PATH, GET_REPO_PATH,
    GET_REPO_STATUS_PATH, LIST_BLOBS_PATH, LIST_REPOS_PATH, UNSIGNED_DESCRIBE_REPO_PATH,
    UNSIGNED_GET_RECORD_PATH, UNSIGNED_LIST_RECORDS_PATH,
};
use fastatp::storage::Storage;
use fastatp::BoxFuture;
use fastatp_core::repo::verify_proof;
use fastatp_core::sync::{decode_frame, verify_commit_inversion, Event, FrameError};

const NOTE: &str = "com.example.note";

fn note(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from(text)),
    ])
}

fn run<T>(future: impl Future<Output = T>) -> T {
    pollster::block_on(future)
}

async fn repo() -> (Repo, Signer, Storage) {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let storage = Storage::memory_with_blobs();
    let repo = Repo::create(pen.did_key(), pen.clone(), storage.clone())
        .await
        .unwrap();
    (repo, pen, storage)
}

async fn server() -> (PeerServer, String) {
    let (repo, _pen, _storage) = repo().await;
    let did = repo.did().to_owned();
    (PeerServer::new(repo), did)
}

fn json_body(response: &Response) -> serde_json::Value {
    serde_json::from_slice(&response.body).unwrap()
}

fn refusal(response: &Response) -> (u16, String, String) {
    let body = json_body(response);
    (
        response.status,
        body["error"].as_str().unwrap().to_owned(),
        body["message"].as_str().unwrap().to_owned(),
    )
}

/// The type and body of an event frame.
fn event(frame: &[u8]) -> (String, Value) {
    let (header, body) = decode_frame(frame).unwrap();
    (header.get("t").unwrap().as_str().unwrap().to_owned(), body)
}

/// The name and message of an error frame.
fn error(frame: &[u8]) -> (String, String) {
    match decode_frame(frame) {
        Err(FrameError::ErrorFrame { error, message }) => {
            let text = |value: Option<Value>| {
                value
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_default()
            };
            (text(error), text(message))
        }
        other => panic!("not an error frame: {other:?}"),
    }
}

fn seq(body: &Value) -> i64 {
    body.get("seq").unwrap().as_integer().unwrap()
}

/// Whether the stream has nothing to give right now.
fn waiting(subscription: &mut Subscription) -> bool {
    let mut next = pin!(subscription.next());
    let mut context = Context::from_waker(Waker::noop());
    matches!(next.as_mut().poll(&mut context), Poll::Pending)
}

/// A gated repo read by a request made here, which came over no tunnel.
fn in_plain() -> Hosting {
    Hosting::gated().pq_tunnel(false)
}

fn firehose() -> Request {
    Request::get(FIREHOSE_PATH)
}

/// A doorman that names whoever the test says is at the door.
#[derive(Clone, Default)]
struct Door {
    caller: Arc<Mutex<Option<ResolvedCaller>>>,
    asked: Arc<AtomicUsize>,
}

impl Door {
    fn is(&self, caller: Option<ResolvedCaller>) {
        *self.caller.lock().unwrap() = caller;
    }
}

impl CallerResolver for Door {
    fn resolve<'a>(&'a self, _request: &'a Request) -> BoxFuture<'a, Option<ResolvedCaller>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let caller = self.caller.lock().unwrap().clone();
        Box::pin(async move { caller })
    }
}

fn capability(subject: &str, expires_at: Option<&str>) -> Value {
    let mut fields = vec![
        ("$type", Value::from(CAPABILITY_COLLECTION)),
        ("subject", Value::from(subject)),
    ];
    if let Some(expires_at) = expires_at {
        fields.push(("expiresAt", Value::from(expires_at)));
    }
    Value::map(fields)
}

#[test]
fn the_sync_routes_serve_the_primary_repo() {
    run(async {
        let (server, did) = server().await;
        let primary = server.primary();
        primary
            .put_record(NOTE, "one", note("hello"))
            .await
            .unwrap();

        // the checkpoint: the whole repo as a CAR, with where it stands
        let checkpoint = server.handle(Request::get(GET_REPO_PATH)).await;
        assert_eq!(checkpoint.status, 200);
        assert_eq!(
            checkpoint.header("content-type"),
            Some("application/vnd.ipld.car")
        );
        let repo = primary.repo().await;
        assert_eq!(
            checkpoint.header("x-fastatp-seq"),
            Some(repo.seq().to_string().as_str())
        );
        assert_eq!(checkpoint.header("x-fastatp-rev"), Some(repo.rev()));
        assert_eq!(checkpoint.body, repo.export_car().unwrap());
        let opened = Event::open_checkpoint(&checkpoint.body).unwrap();
        assert!(opened.commit.verify(&repo.signer().unwrap().public_key()));

        let listed = json_body(&server.handle(Request::get(LIST_REPOS_PATH)).await);
        assert_eq!(
            listed,
            serde_json::json!({"repos": [{
                "did": did, "head": repo.commit_cid().to_string(), "rev": repo.rev(), "active": true,
            }]})
        );
        let latest = server
            .handle(Request::get(GET_LATEST_COMMIT_PATH).with_query("did", &did))
            .await;
        assert_eq!(
            json_body(&latest),
            serde_json::json!({"cid": repo.commit_cid().to_string(), "rev": repo.rev()})
        );

        // a record is served with the proof that it is in the repo
        let record = Request::get(GET_RECORD_PATH)
            .with_query("did", &did)
            .with_query("collection", NOTE)
            .with_query("rkey", "one");
        let proof = server.handle(record).await;
        assert_eq!(
            proof.header("content-type"),
            Some("application/vnd.ipld.car")
        );
        let key = repo.signer().unwrap().public_key();
        let proved = verify_proof(&proof.body, &key.clone(), None).unwrap();
        assert_eq!(
            (proved.did.as_str(), proved.rkey.as_str()),
            (did.as_str(), "one")
        );
        assert_eq!(proved.record, note("hello"));

        // and the newest of a collection with the proof that they are
        let newest = Request::get(GET_NEWEST_RECORDS_PATH)
            .with_query("did", &did)
            .with_query("collection", NOTE)
            .with_query("limit", "5");
        let answer = server.handle(newest.clone()).await;
        assert_eq!(
            answer.header("content-type"),
            Some("application/vnd.ipld.car")
        );
        assert_eq!(answer.body, repo.prove_newest(NOTE, 5, None).unwrap());
        let before = server.handle(newest.with_query("before", "one")).await;
        assert_eq!(
            before.body,
            repo.prove_newest(NOTE, 5, Some("one")).unwrap()
        );
    });
}

#[test]
fn a_route_refuses_in_the_words_every_peer_server_uses() {
    run(async {
        let (server, did) = server().await;
        let ask = |request: Request| async { refusal(&server.handle(request).await) };
        let invalid = |message: &str| (400, "InvalidRequest".to_owned(), message.to_owned());

        assert_eq!(
            ask(Request::get(GET_LATEST_COMMIT_PATH)).await,
            invalid("did is required")
        );
        assert_eq!(
            ask(Request::get(GET_RECORD_PATH).with_query("did", &did)).await,
            invalid("did, collection, and rkey are required")
        );
        let newest = |collection: &str, limit: &str| {
            Request::get(GET_NEWEST_RECORDS_PATH)
                .with_query("did", &did)
                .with_query("collection", collection)
                .with_query("limit", limit)
        };
        assert_eq!(
            ask(Request::get(GET_NEWEST_RECORDS_PATH).with_query("did", &did)).await,
            invalid("did, collection, and limit are required")
        );
        assert_eq!(
            ask(newest(NOTE, "many")).await,
            invalid("limit must be an integer")
        );
        for limit in ["0", "-1", "1001"] {
            assert_eq!(
                ask(newest(NOTE, limit)).await,
                invalid("limit must be from 1 to 1000")
            );
        }
        assert_eq!(
            ask(newest("a/b", "1")).await,
            invalid("'a/b' is not a record path a repo could hold")
        );
        assert_eq!(
            ask(newest(NOTE, "1").with_query("before", "a b")).await,
            invalid("'com.example.note/a b' is not a record path a repo could hold")
        );
        assert_eq!(
            ask(Request::get(GET_BLOB_PATH).with_query("did", &did)).await,
            invalid("did and cid are required")
        );
        let bad_cid = Request::get(GET_BLOB_PATH)
            .with_query("did", &did)
            .with_query("cid", "nope");
        assert_eq!(ask(bad_cid).await, invalid("cid is not a valid CID"));
        for path in [LIST_REPOS_PATH, LIST_BLOBS_PATH] {
            let request = Request::get(path)
                .with_query("did", &did)
                .with_query("limit", "many");
            assert_eq!(
                ask(request).await,
                invalid("limit must be an integer"),
                "{path}"
            );
        }

        let nobody = Request::get(GET_REPO_PATH).with_query("did", "did:web:nobody.example");
        assert_eq!(
            ask(nobody).await,
            (
                404,
                "RepoNotFound".to_owned(),
                "no repo 'did:web:nobody.example' is served to this caller".to_owned()
            )
        );
        let absent = Request::get(GET_RECORD_PATH)
            .with_query("did", &did)
            .with_query("collection", NOTE)
            .with_query("rkey", "absent");
        // no refusal: the repo's own signed word that it holds none there
        let answer = server.handle(absent).await;
        assert_eq!(
            (answer.status, answer.header("content-type")),
            (200, Some("application/vnd.ipld.car"))
        );
        let path = format!("{NOTE}/absent");
        let gone = proof::verify_absent(&answer.body, &path, &KeyResolver, Expect::any())
            .await
            .unwrap();
        assert_eq!(gone.did, did);
        let nowhere = Request::get(GET_RECORD_PATH)
            .with_query("did", &did)
            .with_query("collection", NOTE)
            .with_query("rkey", "a b");
        assert_eq!(
            ask(nowhere).await,
            (
                400,
                "InvalidRequest".to_owned(),
                format!("'{NOTE}/a b' is not a record path a repo could hold")
            )
        );

        // the firehose is not an HTTP answer, a POST is not a read, and a
        // path that is no route is nothing
        assert_eq!(server.handle(firehose()).await.status, 400);
        assert_eq!(
            server.handle(Request::post(GET_REPO_PATH, "")).await.status,
            405
        );
        assert_eq!(server.handle(Request::get("/xrpc/nope")).await.status, 404);
    });
}

#[test]
fn blobs_are_served_and_listed_by_page_and_since() {
    run(async {
        let (server, did) = server().await;
        let primary = server.primary();
        let genesis = primary.repo().await.rev().to_owned();
        let first = primary.repo().await.add_blob(b"one", "text/plain").unwrap();
        primary.put_record(NOTE, "a", note("a")).await.unwrap();
        let later = primary.repo().await.rev().to_owned();
        let second = primary.repo().await.add_blob(b"two", "").unwrap();

        let blob = |cid: String| {
            Request::get(GET_BLOB_PATH)
                .with_query("did", &did)
                .with_query("cid", cid)
        };
        let served = server.handle(blob(first.cid.to_string())).await;
        assert_eq!((served.status, served.body.as_slice()), (200, &b"one"[..]));
        assert_eq!(served.header("content-type"), Some("text/plain"));
        // a blob stored with no type is served as bytes
        let untyped = server.handle(blob(second.cid.to_string())).await;
        assert_eq!(
            untyped.header("content-type"),
            Some("application/octet-stream")
        );
        let unknown = fastatp::cid::Cid::from_raw(b"never stored").to_string();
        assert_eq!(
            refusal(&server.handle(blob(unknown.clone())).await),
            (404, "BlobNotFound".to_owned(), format!("no blob {unknown}"))
        );

        let list = |extra: Vec<(&str, String)>| {
            let mut request = Request::get(LIST_BLOBS_PATH).with_query("did", &did);
            for (name, value) in extra {
                request = request.with_query(name, value);
            }
            async { json_body(&server.handle(request).await) }
        };
        let mut both = vec![first.cid.to_string(), second.cid.to_string()];
        both.sort();
        assert_eq!(list(vec![]).await, serde_json::json!({"cids": both}));
        // a blob stamped with exactly `since` has not been seen: it is listed
        assert_eq!(
            list(vec![("since", genesis)]).await,
            serde_json::json!({"cids": both})
        );
        assert_eq!(
            list(vec![("since", later)]).await,
            serde_json::json!({"cids": [second.cid.to_string()]})
        );
        let page = list(vec![("limit", "1".to_owned())]).await;
        assert_eq!(
            page,
            serde_json::json!({"cids": [both[0]], "cursor": both[0]})
        );
        let rest = list(vec![("limit", "1".to_owned()), ("cursor", both[0].clone())]).await;
        assert_eq!(rest, serde_json::json!({"cids": [both[1]]}));
    });
}

#[test]
fn a_subscriber_hears_each_commit_in_order_and_can_verify_it() {
    run(async {
        let (server, did) = server().await;
        let primary = server.primary();
        let mut feed = server.subscribe(&firehose()).await;
        // the account was announced before anyone subscribed, and a
        // subscriber with no cursor starts at the live tail
        assert!(waiting(&mut feed));

        let first = primary
            .put_record(NOTE, "a", note("a"))
            .await
            .unwrap()
            .unwrap();
        let second = primary
            .apply_writes(vec![
                WriteOp::update(NOTE, "a", note("b")),
                WriteOp::create(NOTE, "c", note("c")),
            ])
            .await
            .unwrap()
            .unwrap();
        let third = primary.delete_record(NOTE, "c").await.unwrap().unwrap();

        for sent in [&first, &second, &third] {
            let (kind, body) = event(&feed.next().await.unwrap());
            assert_eq!(kind, "#commit");
            assert_eq!(seq(&body), sent.seq as i64);
            assert_eq!(body.get("repo").unwrap().as_str(), Some(did.as_str()));
            assert_eq!(
                body.get("commit"),
                Some(&Value::Link(sent.commit_cid.clone()))
            );
            assert_eq!(body.get("rev").unwrap().as_str(), Some(sent.rev.as_str()));
            assert!(body.get("time").unwrap().as_str().unwrap().ends_with('Z'));
            // what a relay does: invert the ops and land on the tree before
            verify_commit_inversion(&body).unwrap();
        }
        assert!(waiting(&mut feed));
        assert_eq!(feed.last_seq(), third.seq as i64);
    });
}

#[test]
fn the_account_is_announced_before_the_first_commit() {
    run(async {
        let (server, did) = server().await;
        server
            .primary()
            .put_record(NOTE, "a", note("a"))
            .await
            .unwrap();
        // from the start of the stream: identity, account, then the commit
        let mut feed = server
            .subscribe(&firehose().with_query("cursor", "0"))
            .await;
        let (kind, identity) = event(&feed.next().await.unwrap());
        assert_eq!((kind.as_str(), seq(&identity)), ("#identity", 1));
        let (kind, account) = event(&feed.next().await.unwrap());
        assert_eq!((kind.as_str(), seq(&account)), ("#account", 2));
        assert_eq!(account.get("did").unwrap().as_str(), Some(did.as_str()));
        assert_eq!(account.get("active"), Some(&Value::Bool(true)));
        let (kind, commit) = event(&feed.next().await.unwrap());
        assert_eq!((kind.as_str(), seq(&commit)), ("#commit", 3));
        assert!(waiting(&mut feed));

        // announced once, however often it is asked for
        server.announce().await.unwrap();
        assert_eq!(server.primary().seq().await, 3);
    });
}

#[test]
fn a_cursor_resumes_replays_checkpoints_or_is_refused() {
    run(async {
        let (repo, _pen, _storage) = repo().await;
        let server = PeerServer::builder(repo).backfill_window(3).build();
        let primary = server.primary();
        for n in 0..4 {
            primary
                .put_record(NOTE, &format!("r{n}"), note("x"))
                .await
                .unwrap();
        }
        // seqs 1 and 2 announced the account; the commits are 3 to 6, and
        // a window of three keeps 4, 5 and 6
        assert_eq!(primary.seq().await, 6);
        let subscribe = |cursor: &'static str| {
            let server = server.clone();
            async move {
                let request = firehose().with_query("cursor", cursor);
                server.subscribe(&request).await
            }
        };

        // inside the window: exactly what came after the cursor
        let mut feed = subscribe("4").await;
        for expected in [5, 6] {
            let (kind, body) = event(&feed.next().await.unwrap());
            assert_eq!((kind.as_str(), seq(&body)), ("#commit", expected));
        }
        assert!(waiting(&mut feed));
        // and the live tail follows on with nothing sent twice
        primary.put_record(NOTE, "live", note("x")).await.unwrap();
        assert_eq!(seq(&event(&feed.next().await.unwrap()).1), 7);
        assert!(waiting(&mut feed));

        // at the head: nothing was missed
        let mut feed = subscribe("7").await;
        assert!(waiting(&mut feed));

        // older than the window: told so, then the head to resume from
        let mut feed = subscribe("2").await;
        let (kind, info) = event(&feed.next().await.unwrap());
        assert_eq!(kind, "#info");
        assert_eq!(info.get("name").unwrap().as_str(), Some("OutdatedCursor"));
        let (kind, sync) = event(&feed.next().await.unwrap());
        assert_eq!((kind.as_str(), seq(&sync)), ("#sync", 7));
        let head = Event::open_sync(&sync).unwrap();
        assert_eq!(head.commit.rev, primary.repo().await.rev());
        assert!(waiting(&mut feed));
        assert_eq!(feed.last_seq(), 7);

        // ahead of the stream: refused, and the stream is over
        let mut feed = subscribe("99").await;
        assert_eq!(
            error(&feed.next().await.unwrap()),
            (
                "FutureCursor".to_owned(),
                "cursor 99 is ahead of the stream (7)".to_owned()
            )
        );
        assert_eq!(feed.next().await, None);

        let mut feed = subscribe("soon").await;
        assert_eq!(
            error(&feed.next().await.unwrap()),
            (
                "InvalidRequest".to_owned(),
                "cursor must be an integer".to_owned()
            )
        );
        assert_eq!(feed.next().await, None);
    });
}

#[test]
fn a_subscriber_that_falls_behind_is_dropped_and_told() {
    run(async {
        let (repo, _pen, _storage) = repo().await;
        let server = PeerServer::builder(repo).backfill_window(8).build();
        let primary = server.primary();
        let mut slow = server.subscribe(&firehose()).await;
        let mut keeping_up = server.subscribe(&firehose()).await;
        // the queue holds eight frames; the ninth finds it full
        for n in 0..9 {
            primary
                .put_record(NOTE, &format!("r{n}"), note("x"))
                .await
                .unwrap();
            keeping_up.next().await.unwrap();
        }
        // it reads what it was given, is told, and the stream is over
        for _ in 0..8 {
            assert_eq!(event(&slow.next().await.unwrap()).0, "#commit");
        }
        assert_eq!(
            error(&slow.next().await.unwrap()),
            (
                "ConsumerTooSlow".to_owned(),
                "subscriber fell behind; reconnect with cursor".to_owned()
            )
        );
        assert_eq!(slow.next().await, None);
        // the other subscriber never noticed, and resuming works
        assert!(waiting(&mut keeping_up));
        let resume = firehose().with_query("cursor", slow.last_seq().to_string());
        let mut resumed = server.subscribe(&resume).await;
        assert_eq!(
            seq(&event(&resumed.next().await.unwrap()).1),
            slow.last_seq() + 1
        );
    });
}

#[test]
fn each_hosted_repo_has_its_own_stream_and_its_own_seq() {
    run(async {
        let (server, did) = server().await;
        let (board, _pen, _storage) = repo().await;
        let board_did = board.did().to_owned();
        let handle = server.register(board, Hosting::public()).await.unwrap();
        assert_eq!(handle.did(), board_did);
        assert!(handle.public());
        let mut expected = vec![did.clone(), board_did.clone()];
        expected.sort();
        assert_eq!(server.hosts(), expected);

        let mut primary_feed = server.subscribe(&firehose()).await;
        let mut board_feed = server
            .subscribe(&firehose().with_query("did", &board_did))
            .await;
        handle
            .put_record(NOTE, "a", note("on the board"))
            .await
            .unwrap();
        handle
            .put_record(NOTE, "b", note("on the board"))
            .await
            .unwrap();
        // the board's subscriber hears both; the primary's hears nothing,
        // and its seq did not move
        for expected in [3, 4] {
            let (_, body) = event(&board_feed.next().await.unwrap());
            assert_eq!(seq(&body), expected);
            assert_eq!(body.get("repo").unwrap().as_str(), Some(board_did.as_str()));
        }
        assert!(waiting(&mut primary_feed));
        assert_eq!(server.primary().seq().await, 2);

        let checkpoint = server
            .handle(Request::get(GET_REPO_PATH).with_query("did", &board_did))
            .await;
        assert_eq!(checkpoint.body, handle.repo().await.export_car().unwrap());

        // one DID is hosted once
        let twice = Repo::open(&board_did, None, handle.repo().await.storage().clone())
            .await
            .unwrap();
        assert!(matches!(
            server.register(twice, Hosting::public()).await,
            Err(PeerServerError::AlreadyHosting(did)) if did == board_did
        ));
    });
}

#[test]
fn a_gated_repo_is_read_only_by_a_caller_its_own_records_admit() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let door = Door::default();
        let server = PeerServer::builder(primary)
            .caller_resolver(door.clone())
            .build();
        let (private, _pen, _storage) = repo().await;
        let private_did = private.did().to_owned();
        let handle = server.register(private, in_plain()).await.unwrap();
        handle.put_record(NOTE, "a", note("private")).await.unwrap();

        let bob = "did:web:bob.example";
        let read = Request::get(GET_REPO_PATH).with_query("did", &private_did);
        let gone = |did: &str| {
            (
                404,
                "RepoNotFound".to_owned(),
                format!("no repo '{did}' is served to this caller"),
            )
        };
        let listed = || async {
            let body = json_body(&server.handle(Request::get(LIST_REPOS_PATH)).await);
            let repos = body["repos"].as_array().unwrap().clone();
            repos.iter().any(|repo| repo["did"] == private_did.as_str())
        };

        // nobody at the door: refused, in the words used for a repo that
        // is not hosted at all, and not listed
        assert_eq!(
            refusal(&server.handle(read.clone()).await),
            gone(&private_did)
        );
        let absent = Request::get(GET_REPO_PATH).with_query("did", "did:web:absent.example");
        assert_eq!(
            refusal(&server.handle(absent).await),
            gone("did:web:absent.example")
        );
        assert!(!listed().await);
        let mut refused = server
            .subscribe(&firehose().with_query("did", &private_did))
            .await;
        assert_eq!(error(&refused.next().await.unwrap()).0, "RepoNotFound");
        assert_eq!(refused.next().await, None);

        // somebody, with no capability in this repo: refused the same way
        door.is(Some(ResolvedCaller::unscoped(bob)));
        assert_eq!(
            refusal(&server.handle(read.clone()).await),
            gone(&private_did)
        );
        assert!(!listed().await);

        // a record that says it is something else is not a capability
        let mut mistyped = capability(bob, None);
        if let Value::Map(fields) = &mut mistyped {
            fields[0].1 = Value::from("com.example.note");
        }
        handle
            .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaab22", mistyped)
            .await
            .unwrap();
        assert_eq!(server.handle(read.clone()).await.status, 404);
        // presence is authorization
        handle
            .put_record(
                CAPABILITY_COLLECTION,
                "3kbbbbbbbbb22",
                capability(bob, None),
            )
            .await
            .unwrap();
        assert_eq!(server.handle(read.clone()).await.status, 200);
        assert!(listed().await);
        let mut feed = server
            .subscribe(&firehose().with_query("did", &private_did))
            .await;
        assert!(waiting(&mut feed));
        // someone else is still a stranger
        door.is(Some(ResolvedCaller::unscoped("did:web:eve.example")));
        assert_eq!(server.handle(read.clone()).await.status, 404);

        // an expired grant is as good as absent: a newer one that has
        // expired does not shadow the live one
        door.is(Some(ResolvedCaller::unscoped(bob)));
        handle
            .put_record(
                CAPABILITY_COLLECTION,
                "3kccccccccc22",
                capability(bob, Some("2020-01-01T00:00:00Z")),
            )
            .await
            .unwrap();
        assert_eq!(
            server.handle(read.clone()).await.status,
            200,
            "an expired grant is absent"
        );
        // absence is revocation
        handle
            .delete_record(CAPABILITY_COLLECTION, "3kbbbbbbbbb22")
            .await
            .unwrap();
        assert_eq!(
            refusal(&server.handle(read.clone()).await),
            gone(&private_did)
        );
        assert!(!listed().await);

        // a list resolves the caller once, however many repos it weighs
        let before = door.asked.load(Ordering::SeqCst);
        server.handle(Request::get(LIST_REPOS_PATH)).await;
        assert_eq!(door.asked.load(Ordering::SeqCst), before + 1);
        // and a public repo asks the door nothing
        let before = door.asked.load(Ordering::SeqCst);
        assert_eq!(server.handle(Request::get(GET_REPO_PATH)).await.status, 200);
        assert_eq!(door.asked.load(Ordering::SeqCst), before);
    });
}

/// `ahead` from now, to the second, as atproto writes a time.
fn iso_in(ahead: Duration) -> String {
    let at = (SystemTime::now() + ahead)
        .duration_since(UNIX_EPOCH)
        .unwrap();
    let seconds = at.as_secs() as i64;
    let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second / 3_600,
        second % 3_600 / 60,
        second % 60
    )
}

#[test]
fn a_tunnel_stream_ends_when_the_capability_naming_its_address_runs_out() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let server = PeerServer::builder(primary).tunnel_callers().build();
        let (stream_repo, _pen, _storage) = repo().await;
        let stream_did = stream_repo.did().to_owned();
        let streamed = server.register(stream_repo, in_plain()).await.unwrap();
        let (naming_repo, _pen, _storage) = repo().await;
        let naming = server.register(naming_repo, in_plain()).await.unwrap();
        let alice = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";
        let key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
        // the stream's repo admits alice with no end and names no address
        streamed
            .put_record(
                CAPABILITY_COLLECTION,
                "3kaaaaaaaaa22",
                capability(alice, None),
            )
            .await
            .unwrap();
        // the address is hers only by a capability elsewhere, which runs
        // out: to the second, so at least two seconds from now and at most three
        let binding = Value::map(vec![
            ("$type", Value::from(CAPABILITY_COLLECTION)),
            ("subject", Value::from(alice)),
            ("expiresAt", Value::from(iso_in(Duration::from_secs(3)))),
            ("wgPublicKey", Value::from(key)),
        ]);
        naming
            .put_record(CAPABILITY_COLLECTION, "3kbbbbbbbbb22", binding)
            .await
            .unwrap();
        let address = std::net::IpAddr::V6(fastatp::authz::overlay_address(key).unwrap());
        let mut feed = server
            .subscribe(
                &firehose()
                    .with_query("did", &stream_did)
                    .with_remote(address),
            )
            .await;
        streamed
            .put_record(NOTE, "a", note("in time"))
            .await
            .unwrap();
        assert_eq!(event(&feed.next().await.unwrap()).0, "#commit");
        std::thread::sleep(Duration::from_millis(3_200));
        streamed
            .put_record(NOTE, "b", note("too late"))
            .await
            .unwrap();
        assert_eq!(error(&feed.next().await.unwrap()).0, "RepoNotFound");
        assert_eq!(feed.next().await, None);
    });
}

#[test]
fn a_capability_that_names_a_limit_nobody_applies_admits_nobody() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let door = Door::default();
        let server = PeerServer::builder(primary)
            .caller_resolver(door.clone())
            .build();
        let (gated, _pen, _storage) = repo().await;
        let did = gated.did().to_owned();
        let gated = server.register(gated, in_plain()).await.unwrap();
        let alice = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";
        door.is(Some(ResolvedCaller::unscoped(alice)));

        let read = || server.handle(Request::get(GET_REPO_PATH).with_query("did", &did));
        for (limit, only) in [("collections", NOTE), ("actions", "send")] {
            let mut limited = capability(alice, None);
            if let Value::Map(fields) = &mut limited {
                fields.push((limit.into(), Value::Array(vec![Value::from(only)])));
            }
            gated
                .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", limited)
                .await
                .unwrap();
            assert_eq!(read().await.status, 404, "{limit}");
        }
        let whole = capability(alice, None);
        gated
            .put_record(CAPABILITY_COLLECTION, "3kbbbbbbbbb22", whole)
            .await
            .unwrap();
        assert_eq!(read().await.status, 200);
    });
}

#[test]
fn a_tunnel_stream_ends_when_the_repo_naming_its_address_runs_out() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let server = PeerServer::builder(primary).tunnel_callers().build();
        let (stream_repo, _pen, _storage) = repo().await;
        let stream_did = stream_repo.did().to_owned();
        let streamed = server.register(stream_repo, in_plain()).await.unwrap();
        // the capability naming the address never runs out; its repo does
        let (naming_repo, _pen, _storage) = repo().await;
        let naming = server
            .register(naming_repo, in_plain().ttl(Duration::from_secs(3)))
            .await
            .unwrap();
        let alice = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";
        let key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
        streamed
            .put_record(
                CAPABILITY_COLLECTION,
                "3kaaaaaaaaa22",
                capability(alice, None),
            )
            .await
            .unwrap();
        let binding = Value::map(vec![
            ("$type", Value::from(CAPABILITY_COLLECTION)),
            ("subject", Value::from(alice)),
            ("wgPublicKey", Value::from(key)),
        ]);
        naming
            .put_record(CAPABILITY_COLLECTION, "3kbbbbbbbbb22", binding)
            .await
            .unwrap();
        let address = std::net::IpAddr::V6(fastatp::authz::overlay_address(key).unwrap());
        let mut feed = server
            .subscribe(
                &firehose()
                    .with_query("did", &stream_did)
                    .with_remote(address),
            )
            .await;
        streamed
            .put_record(NOTE, "a", note("in time"))
            .await
            .unwrap();
        assert_eq!(event(&feed.next().await.unwrap()).0, "#commit");
        std::thread::sleep(Duration::from_millis(3_300));
        streamed
            .put_record(NOTE, "b", note("too late"))
            .await
            .unwrap();
        assert_eq!(error(&feed.next().await.unwrap()).0, "RepoNotFound");
        assert_eq!(feed.next().await, None);
    });
}

#[test]
fn a_stream_open_when_its_capability_goes_gets_no_frame_after_it() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let door = Door::default();
        let server = PeerServer::builder(primary)
            .caller_resolver(door.clone())
            .build();
        let (private, _pen, _storage) = repo().await;
        let private_did = private.did().to_owned();
        let handle = server.register(private, in_plain()).await.unwrap();
        let bob = "did:web:bob.example";
        let subscribe = || firehose().with_query("did", &private_did);
        handle
            .put_record(
                CAPABILITY_COLLECTION,
                "3kbbbbbbbbb22",
                capability(bob, None),
            )
            .await
            .unwrap();
        door.is(Some(ResolvedCaller::unscoped(bob)));
        let mut feed = server.subscribe(&subscribe()).await;
        // the stream keeps who it admitted: the door is not asked again
        let asked = door.asked.load(Ordering::SeqCst);
        door.is(None);

        handle.put_record(NOTE, "a", note("first")).await.unwrap();
        assert_eq!(event(&feed.next().await.unwrap()).0, "#commit");
        // a grant to someone else changes nothing for bob
        handle
            .put_record(
                CAPABILITY_COLLECTION,
                "3kccccccccc22",
                capability("did:web:carol.example", None),
            )
            .await
            .unwrap();
        assert_eq!(event(&feed.next().await.unwrap()).0, "#commit");
        // absence is revocation: not even the commit that deletes the
        // capability reaches bob, only the refusal a stranger gets
        handle
            .delete_record(CAPABILITY_COLLECTION, "3kbbbbbbbbb22")
            .await
            .unwrap();
        assert_eq!(
            error(&feed.next().await.unwrap()),
            (
                "RepoNotFound".to_owned(),
                format!("no repo '{private_did}' is served to this caller")
            )
        );
        assert_eq!(feed.next().await, None);
        assert_eq!(door.asked.load(Ordering::SeqCst), asked);

        // a capability that runs out ends the stream when it does, with
        // no write to its record
        handle
            .put_record(
                CAPABILITY_COLLECTION,
                "3kddddddddd22",
                // to the second, so at least two seconds from now and at most three
                capability(bob, Some(&iso_in(Duration::from_secs(3)))),
            )
            .await
            .unwrap();
        door.is(Some(ResolvedCaller::unscoped(bob)));
        let mut feed = server.subscribe(&subscribe()).await;
        handle.put_record(NOTE, "b", note("in time")).await.unwrap();
        assert_eq!(event(&feed.next().await.unwrap()).0, "#commit");
        std::thread::sleep(Duration::from_millis(3_200));
        handle
            .put_record(NOTE, "c", note("too late"))
            .await
            .unwrap();
        assert_eq!(error(&feed.next().await.unwrap()).0, "RepoNotFound");
        assert_eq!(feed.next().await, None);

        // a public repo's subscribers are never asked about
        let mut open = server.subscribe(&firehose()).await;
        server
            .primary()
            .put_record(NOTE, "d", note("public"))
            .await
            .unwrap();
        assert_eq!(event(&open.next().await.unwrap()).0, "#commit");
    });
}

#[test]
fn a_gated_primary_is_read_only_by_whom_its_own_records_admit() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let primary_did = primary.did().to_owned();
        let door = Door::default();
        let server = PeerServer::builder(primary)
            .caller_resolver(door.clone())
            .gated()
            .pq_tunnel(false)
            .build();
        let (other, _pen, _storage) = repo().await;
        let other_did = other.did().to_owned();
        let handle = server.register(other, in_plain()).await.unwrap();
        let (bob, carol) = ("did:web:bob.example", "did:web:carol.example");
        handle
            .put_record(
                CAPABILITY_COLLECTION,
                "3kbbbbbbbbb22",
                capability(bob, None),
            )
            .await
            .unwrap();
        server
            .primary()
            .put_record(
                CAPABILITY_COLLECTION,
                "3kccccccccc22",
                capability(carol, None),
            )
            .await
            .unwrap();
        let read = |did: Option<&str>| match did {
            Some(did) => Request::get(GET_REPO_PATH).with_query("did", did),
            None => Request::get(GET_REPO_PATH),
        };

        // bob is admitted to the other repo only: the primary refuses bob,
        // named or not
        door.is(Some(ResolvedCaller::unscoped(bob)));
        assert_eq!(server.handle(read(Some(&other_did))).await.status, 200);
        assert_eq!(server.handle(read(Some(&primary_did))).await.status, 404);
        assert_eq!(server.handle(read(None)).await.status, 404);
        let mut refused = server.subscribe(&firehose()).await;
        assert_eq!(error(&refused.next().await.unwrap()).0, "RepoNotFound");
        assert_eq!(refused.next().await, None);
        // carol holds a capability in the primary itself, and none in the
        // other repo
        door.is(Some(ResolvedCaller::unscoped(carol)));
        assert_eq!(server.handle(read(Some(&primary_did))).await.status, 200);
        assert_eq!(server.handle(read(None)).await.status, 200);
        assert_eq!(server.handle(read(Some(&other_did))).await.status, 404);
        // nobody at the door
        door.is(None);
        assert_eq!(server.handle(read(None)).await.status, 404);
    });
}

#[test]
fn owner_pull_serves_a_frozen_repo_to_its_own_pen() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let door = Door::default();
        let server = PeerServer::builder(primary)
            .caller_resolver(door.clone())
            .build();

        // the owner writes a repo elsewhere and pushes it to this host
        let (mut owned, _pen, _storage) = repo().await;
        owned.put_record(NOTE, "a", note("mine")).await.unwrap();
        let did = owned.did().to_owned();
        // a host that holds the pen may not serve the repo to that pen
        assert!(matches!(
            server.register(owned, in_plain().owner_pull()).await,
            Err(PeerServerError::OwnerPullNeedsFrozen(refused)) if refused == did
        ));
        let (source, source_pen, _storage) = repo().await;
        let source_did = source.did().to_owned();
        let pushed = source.export_car().unwrap();
        let hosted_storage = Storage::memory();
        let mut frozen = Repo::create(&source_did, source_pen.clone(), hosted_storage.clone())
            .await
            .unwrap();
        frozen.set_signer(None);
        let handle = server
            .register(frozen, in_plain().owner_pull())
            .await
            .unwrap();
        let read = Request::get(GET_REPO_PATH).with_query("did", &source_did);

        // the pen, proved by its own signature, reads its repo back
        door.is(Some(ResolvedCaller::signature(&source_did)));
        assert_eq!(server.handle(read.clone()).await.status, 200);
        // the same DID with no proof, or proved by another repo's records,
        // is not the owner
        door.is(Some(ResolvedCaller::unscoped(&source_did)));
        assert_eq!(server.handle(read.clone()).await.status, 404);
        door.is(Some(ResolvedCaller::by_repo(
            &source_did,
            "did:web:other.example",
        )));
        assert_eq!(server.handle(read.clone()).await.status, 404);
        // another pen is a stranger, signature or not
        let stranger = Signer::generate(SIGNING_ALGORITHM).did_key();
        door.is(Some(ResolvedCaller::signature(stranger)));
        assert_eq!(server.handle(read.clone()).await.status, 404);

        // a push lands through the repo and is announced as a #sync
        door.is(Some(ResolvedCaller::signature(&source_did)));
        let mut feed = server
            .subscribe(&firehose().with_query("did", &source_did))
            .await;
        let key = source_pen.public_key();
        let import = Import {
            verify_key: Some(&key),
            ..Import::default()
        };
        handle
            .repo_mut()
            .await
            .import_car(&pushed, import)
            .await
            .unwrap();
        assert!(waiting(&mut feed), "an import announces nothing by itself");
        handle.emit_sync().await.unwrap();
        let (kind, body) = event(&feed.next().await.unwrap());
        assert_eq!(kind, "#sync");
        assert_eq!(body.get("did").unwrap().as_str(), Some(source_did.as_str()));

        // the host's own rule names the pen when it knows better
        let (other, other_pen, _storage) = repo().await;
        let other_did = other.did().to_owned();
        let mut other_frozen = Repo::open(&other_did, None, other.storage().clone())
            .await
            .unwrap();
        other_frozen.set_signer(None);
        let rotated = Signer::generate(SIGNING_ALGORITHM).did_key();
        let named = rotated.clone();
        server
            .register(
                other_frozen,
                in_plain().owner_rule(move |_repo| Some(named.clone())),
            )
            .await
            .unwrap();
        let read = Request::get(GET_REPO_PATH).with_query("did", &other_did);
        door.is(Some(ResolvedCaller::signature(rotated)));
        assert_eq!(server.handle(read.clone()).await.status, 200);
        door.is(Some(ResolvedCaller::signature(other_pen.did_key())));
        assert_eq!(server.handle(read).await.status, 404);
    });
}

#[test]
fn a_repo_hosted_for_a_time_is_retired_and_its_subscribers_cut() {
    run(async {
        let (server, did) = server().await;
        let (channel, _pen, _storage) = repo().await;
        let channel_did = channel.did().to_owned();
        let handle = server
            .register(channel, Hosting::public().ttl(Duration::from_secs(3600)))
            .await
            .unwrap();
        assert!(handle.expires_at().is_some());
        assert!(server.reap_expired().await.is_empty());
        // the server gives the handle of a repo it hosts, by DID
        let found = server.hosted(&channel_did).await.unwrap();
        assert_eq!(found.did(), channel_did);
        assert!(server.hosted("did:key:zNobodyHostedHere").await.is_none());
        let mut feed = server
            .subscribe(&firehose().with_query("did", &channel_did))
            .await;

        // taken down by its owner: subscribers are told the account is no
        // longer hosted, then cut, and the repo is not routed
        handle.unregister().await.unwrap();
        let (kind, account) = event(&feed.next().await.unwrap());
        assert_eq!(kind, "#account");
        assert_eq!(account.get("active"), Some(&Value::Bool(false)));
        assert_eq!(account.get("status").unwrap().as_str(), Some("deactivated"));
        assert_eq!(error(&feed.next().await.unwrap()).0, "ConsumerTooSlow");
        assert_eq!(feed.next().await, None);
        let read = Request::get(GET_REPO_PATH).with_query("did", &channel_did);
        assert_eq!(server.handle(read).await.status, 404);
        assert!(server.hosted(&channel_did).await.is_none());
        assert_eq!(server.hosts(), vec![did.clone()]);
        // taking it down twice is nothing to do; the primary stays
        server.unregister(&channel_did).await.unwrap();
        assert!(matches!(
            server.unregister(&did).await,
            Err(PeerServerError::PrimaryStays)
        ));
        assert!(matches!(
            server.primary().unregister().await,
            Err(PeerServerError::PrimaryStays)
        ));

        // one whose time has passed is not routed, whoever asks first
        let hour_ago = SystemTime::now() - Duration::from_secs(3600);
        let (stale, _pen, _storage) = repo().await;
        let stale_did = stale.did().to_owned();
        server
            .register(stale, Hosting::public().expires_at(hour_ago))
            .await
            .unwrap();
        let read = Request::get(GET_REPO_PATH).with_query("did", &stale_did);
        assert_eq!(server.handle(read).await.status, 404);
        assert_eq!(server.hosts(), vec![did.clone()]);
        // and reaping retires the ones nobody asked for
        let (idle, _pen, _storage) = repo().await;
        let idle_did = idle.did().to_owned();
        server
            .register(idle, Hosting::public().expires_at(hour_ago))
            .await
            .unwrap();
        assert_eq!(server.reap_expired().await, vec![idle_did]);
        // nor is one handed out: asking for it retires it
        let (late, _pen, _storage) = repo().await;
        let late_did = late.did().to_owned();
        server
            .register(late, Hosting::public().expires_at(hour_ago))
            .await
            .unwrap();
        assert!(server.hosted(&late_did).await.is_none());
        assert_eq!(server.hosts(), vec![did]);
    });
}

#[test]
fn a_repo_status_says_what_its_account_frame_last_announced() {
    run(async {
        let (server, did) = server().await;
        let primary = server.primary();
        primary
            .put_record(NOTE, "one", note("hello"))
            .await
            .unwrap();
        let status = |did: &str| Request::get(GET_REPO_STATUS_PATH).with_query("did", did);
        let rev = primary.repo().await.rev().to_owned();

        // active, with its rev: what a relay checking the account reads
        let answer = server.handle(status(&did)).await;
        assert_eq!(answer.status, 200);
        assert_eq!(
            json_body(&answer),
            serde_json::json!({"did": did, "active": true, "rev": rev})
        );

        // the host says it is not hosting the account now: the status
        // follows the frame, with the reason and without the rev, and
        // listRepos says the same
        primary
            .emit_account(false, Some("takendown"))
            .await
            .unwrap();
        assert_eq!(
            json_body(&server.handle(status(&did)).await),
            serde_json::json!({"did": did, "active": false, "status": "takendown"})
        );
        let listed = json_body(&server.handle(Request::get(LIST_REPOS_PATH)).await);
        assert_eq!(listed["repos"][0]["active"], false);
        assert_eq!(listed["repos"][0]["status"], "takendown");
        primary.emit_account(true, None).await.unwrap();
        assert_eq!(
            json_body(&server.handle(status(&did)).await)["active"],
            true
        );

        // a DID not hosted, and no DID at all, are refused as on every route
        assert_eq!(
            refusal(&server.handle(status("did:web:absent.example")).await),
            (
                404,
                "RepoNotFound".to_owned(),
                "no repo 'did:web:absent.example' is served to this caller".to_owned()
            )
        );
        assert_eq!(
            refusal(&server.handle(Request::get(GET_REPO_STATUS_PATH)).await),
            (
                400,
                "InvalidRequest".to_owned(),
                "did is required".to_owned()
            )
        );
    });
}

#[test]
fn a_gated_repos_status_is_told_only_to_whom_it_admits() {
    run(async {
        let (primary, _pen, _storage) = repo().await;
        let door = Door::default();
        let server = PeerServer::builder(primary)
            .caller_resolver(door.clone())
            .build();
        let (private, _pen, _storage) = repo().await;
        let private_did = private.did().to_owned();
        let handle = server.register(private, in_plain()).await.unwrap();
        let status = Request::get(GET_REPO_STATUS_PATH).with_query("did", &private_did);

        // a stranger hears what it would hear of a repo not hosted here
        assert_eq!(server.handle(status.clone()).await.status, 404);

        let bob = "did:web:bob.example";
        handle
            .put_record(CAPABILITY_COLLECTION, "bob", capability(bob, None))
            .await
            .unwrap();
        door.is(Some(ResolvedCaller::unscoped(bob)));
        let answer = server.handle(status).await;
        assert_eq!(answer.status, 200);
        assert_eq!(json_body(&answer)["active"], true);
    });
}

#[test]
fn a_host_describes_itself_only_when_its_operator_gives_its_did() {
    run(async {
        // off: nothing is served there, as for any path not served
        let (server, _did) = server().await;
        let quiet = server.handle(Request::get(DESCRIBE_SERVER_PATH)).await;
        assert_eq!(quiet.status, 404);

        // on: the host's own DID, and no domains to make an account under
        let (described, _pen, _storage) = repo().await;
        let server = PeerServer::builder(described)
            .describe_server("did:web:host.example")
            .unwrap()
            .build();
        let answer = server.handle(Request::get(DESCRIBE_SERVER_PATH)).await;
        assert_eq!(answer.status, 200);
        assert_eq!(
            json_body(&answer),
            serde_json::json!({"did": "did:web:host.example", "availableUserDomains": []})
        );

        // a DID that is not one is refused when it is given
        let (refused, _pen, _storage) = repo().await;
        assert!(matches!(
            PeerServer::builder(refused).describe_server("host.example"),
            Err(PeerServerError::NotADid(given)) if given == "host.example"
        ));
    });
}

#[test]
fn a_subscription_that_is_dropped_is_forgotten() {
    run(async {
        let (repo, _pen, _storage) = repo().await;
        let server = PeerServer::builder(repo).backfill_window(8).build();
        let primary = server.primary();
        // a subscriber that went away does not fill up and is not waited on
        drop(server.subscribe(&firehose()).await);
        let mut feed = server.subscribe(&firehose()).await;
        for n in 0..20 {
            primary
                .put_record(NOTE, &format!("r{n}"), note("x"))
                .await
                .unwrap();
            assert_eq!(event(&feed.next().await.unwrap()).0, "#commit");
        }
    });
}

/// A server runs these on a pool: they must be able to move between
/// threads.
#[test]
fn the_futures_a_peer_server_awaits_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PeerServer>();
    assert_send_sync::<fastatp::server::RepoHandle>();
    assert_send_sync::<Subscription>();

    run(async {
        let (server, _did) = server().await;
        let primary = server.primary();
        let request = firehose();
        assert_send(&server.handle(Request::get(GET_REPO_PATH)));
        assert_send(&server.subscribe(&request));
        assert_send(&server.reap_expired());
        assert_send(&primary.put_record(NOTE, "a", note("a")));
        assert_send(&primary.emit_sync());
        let mut feed = server.subscribe(&request).await;
        assert_send(&feed.next());
    });
}

#[test]
fn the_builder_is_told_of_a_refused_read_and_the_answer_is_the_same() {
    use fastatp::policy::{RefusedRead, Unadmitted};

    run(async {
        let (primary, _pen, _storage) = repo().await;
        let door = Door::default();
        let server = PeerServer::builder(primary)
            .caller_resolver(door.clone())
            .build();
        let (private, _pen, _storage) = repo().await;
        let private_did = private.did().to_owned();
        let handle = server.register(private, in_plain()).await.unwrap();
        let bob = "did:web:bob.example";
        let read = Request::get(GET_REPO_PATH).with_query("did", &private_did);

        let before = server.handle(read.clone()).await;
        let told = Arc::new(Mutex::new(Vec::<RefusedRead>::new()));
        let record = told.clone();
        server.on_refused_read(move |read: &RefusedRead| record.lock().unwrap().push(read.clone()));

        // nobody at the door
        let after = server.handle(read.clone()).await;
        // the wire says what it said with no handler
        assert_eq!((after.status, &after.body), (before.status, &before.body));
        // somebody the repo grants nothing
        door.is(Some(ResolvedCaller::unscoped(bob)));
        assert_eq!(server.handle(read.clone()).await.status, 404);
        // the firehose is a read too
        let mut refused = server
            .subscribe(&firehose().with_query("did", &private_did))
            .await;
        assert_eq!(error(&refused.next().await.unwrap()).0, "RepoNotFound");

        {
            let told = told.lock().unwrap();
            assert_eq!(told.len(), 3);
            assert_eq!(
                (
                    told[0].repo.as_str(),
                    told[0].caller.as_deref(),
                    told[0].why
                ),
                (private_did.as_str(), None, Unadmitted::NoIdentity)
            );
            assert_eq!(
                (
                    told[1].repo.as_str(),
                    told[1].caller.as_deref(),
                    told[1].why
                ),
                (private_did.as_str(), Some(bob), Unadmitted::NotAdmitted)
            );
            assert_eq!(told[2].why, Unadmitted::NotAdmitted);
        }

        // an admitted caller, a public repo, a listing and an absent DID
        // are not refused reads
        handle
            .put_record(
                CAPABILITY_COLLECTION,
                "3kaaaaaaaaa22",
                capability(bob, None),
            )
            .await
            .unwrap();
        assert_eq!(server.handle(read.clone()).await.status, 200);
        assert_eq!(server.handle(Request::get(GET_REPO_PATH)).await.status, 200);
        door.is(None);
        assert_eq!(
            server.handle(Request::get(LIST_REPOS_PATH)).await.status,
            200
        );
        let absent = Request::get(GET_REPO_PATH).with_query("did", "did:web:absent.example");
        assert_eq!(server.handle(absent).await.status, 404);
        assert_eq!(told.lock().unwrap().len(), 3);

        // a handler that panics changes nothing
        let panics = Arc::new(AtomicUsize::new(0));
        let called = panics.clone();
        server.on_refused_read(move |_: &RefusedRead| {
            called.fetch_add(1, Ordering::SeqCst);
            panic!("the builder's bug")
        });
        let panicked = server.handle(read).await;
        assert_eq!(panics.load(Ordering::SeqCst), 1);
        assert_eq!(
            (panicked.status, &panicked.body),
            (before.status, &before.body)
        );
    });
}

const READS: [&str; 3] = [
    UNSIGNED_DESCRIBE_REPO_PATH,
    UNSIGNED_GET_RECORD_PATH,
    UNSIGNED_LIST_RECORDS_PATH,
];

#[test]
fn the_unsigned_reads_are_answered_only_when_turned_on() {
    run(async {
        let (repo, _pen, _storage) = repo().await;
        let did = repo.did().to_owned();
        let server = PeerServer::builder(repo).unsigned_reads(true).build();
        let primary = server.primary();
        for rkey in ["a", "b", "c"] {
            primary.put_record(NOTE, rkey, note(rkey)).await.unwrap();
        }
        let sub = format!("{NOTE}.sub");
        primary.put_record(&sub, "one", note("one")).await.unwrap();
        let held = primary.repo().await.list_records(NOTE);
        let cid = |rkey: &str| {
            let (_, cid) = held.iter().find(|(held, _)| held == rkey).unwrap();
            cid.to_string()
        };
        let one = |rkey: &str| {
            serde_json::json!({
                "uri": format!("at://{did}/{NOTE}/{rkey}"),
                "cid": cid(rkey),
                "value": fastatp::json::from_value(&note(rkey)),
            })
        };
        let ask = |path: &'static str, params: Vec<(&'static str, String)>| {
            let mut request = Request::get(path).with_query("repo", &did);
            for (name, value) in params {
                request = request.with_query(name, value);
            }
            let server = &server;
            async move {
                let answer = server.handle(request).await;
                (answer.status, json_body(&answer))
            }
        };
        let of = |more: &[(&'static str, &str)]| {
            let mut params = vec![("collection", NOTE.to_owned())];
            params.extend(
                more.iter()
                    .map(|(name, value)| (*name, (*value).to_owned())),
            );
            params
        };

        let (status, body) = ask(UNSIGNED_DESCRIBE_REPO_PATH, vec![]).await;
        assert_eq!((status, &body["did"]), (200, &serde_json::json!(did)));
        assert_eq!(body["didDoc"]["id"], serde_json::json!(did));
        assert_eq!(body["handle"], "handle.invalid");
        assert_eq!(body["handleIsCorrect"], false);
        let collections = primary.repo().await.collections();
        // in order of their names, though this one's paths sort first
        let sub = format!("{NOTE}.sub");
        assert!(collections.contains(&NOTE.to_owned()) && collections.contains(&sub));
        assert!(collections.is_sorted());
        assert_eq!(body["collections"], serde_json::json!(collections));

        let list = |more: &[(&'static str, &str)]| ask(UNSIGNED_LIST_RECORDS_PATH, of(more));
        assert_eq!(
            list(&[("limit", "2")]).await,
            (
                200,
                serde_json::json!({"records": [one("c"), one("b")], "cursor": "b"})
            )
        );
        assert_eq!(
            list(&[("limit", "2"), ("cursor", "b")]).await,
            (200, serde_json::json!({"records": [one("a")]}))
        );
        assert_eq!(
            list(&[("reverse", "true"), ("cursor", "a")]).await,
            (200, serde_json::json!({"records": [one("b"), one("c")]}))
        );
        for limit in ["0", "101"] {
            let (status, no) = list(&[("limit", limit)]).await;
            assert_eq!((status, &no["error"]), (400, &"InvalidRequest".into()));
            assert_eq!(no["message"], "limit must be from 1 to 100");
        }

        let get = |more: &[(&'static str, &str)]| ask(UNSIGNED_GET_RECORD_PATH, of(more));
        assert_eq!(get(&[("rkey", "a")]).await, (200, one("a")));
        assert_eq!(
            get(&[("rkey", "a"), ("cid", &cid("a"))]).await,
            (200, one("a"))
        );
        for (rkey, version) in [("a b", cid("a")), ("z", "x".to_owned())] {
            let (status, no) = get(&[("rkey", rkey), ("cid", &version)]).await;
            assert_eq!((status, &no["error"]), (400, &"InvalidRequest".into()));
        }
        for (rkey, version) in [("a", cid("b")), ("z", cid("a"))] {
            let (status, no) = get(&[("rkey", rkey), ("cid", &version)]).await;
            assert_eq!((status, &no["error"]), (400, &"RecordNotFound".into()));
        }

        // not told to
        let (server, did) = self::server().await;
        for path in READS {
            let asked = Request::get(path).with_query("repo", &did);
            assert_eq!(server.handle(asked).await.status, 404, "{path}");
        }
    });
}

#[test]
fn a_private_repo_is_not_owned_up_to_by_the_unsigned_reads() {
    run(async {
        let (repo, _pen, _storage) = repo().await;
        let did = repo.did().to_owned();
        let server = PeerServer::builder(repo)
            .gated()
            .unsigned_reads(true)
            .build();
        for path in READS {
            let ask = |who: &str| {
                let asked = Request::get(path)
                    .with_query("repo", who)
                    .with_query("collection", NOTE)
                    .with_query("rkey", "one");
                server.handle(asked)
            };
            let hidden = ask(&did).await;
            let never = ask("did:web:nobody.example").await;
            assert_eq!((hidden.status, never.status), (400, 400));
            let hidden = String::from_utf8(hidden.body).unwrap();
            let never = String::from_utf8(never.body).unwrap();
            assert!(hidden.contains("RepoNotFound"));
            assert_eq!(hidden.replace(&did, "did:web:nobody.example"), never);
        }
    });
}
