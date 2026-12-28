//! The repo intake route: a host takes in a pushed repo, checked against
//! the pusher's chain. The Python twin is `tests/test_repo_intake.py`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fastatp::crypto::{
    encode_did_key, AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp::dagcbor::Value;
use fastatp::did::Chain;
use fastatp::identity::Identity;
use fastatp::repo::Repo;
use fastatp::server::{
    CallerResolver, DidSource, Documents, PeerServer, Push, RepoIntake, Request, ResolvedCaller,
    Response, GET_REPO_PATH, REPO_INTAKE_PATH,
};
use fastatp::storage::{Storage, StorageError};
use fastatp::BoxFuture;

const NOTE: &str = "com.example.note";

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(future)
}

/// One identity's chain on a host's shelf, and the rotation key that
/// turns its next page.
struct Shelf {
    identity: Identity,
    rotation: AnyPrivateKey,
    documents: Arc<Documents>,
}

impl Shelf {
    async fn new(documents: Arc<Documents>) -> Shelf {
        let mut identity = Identity::builder()
            .domain("shelf.example")
            .ephemeral_ok(true)
            .bootstrap()
            .await
            .unwrap();
        let rotation = identity.take_rotation_private_key().unwrap();
        documents.publish(&identity).unwrap();
        Shelf {
            identity,
            rotation,
            documents,
        }
    }

    fn did(&self) -> String {
        self.identity.chain().unwrap().twin_did().unwrap()
    }

    fn pen(&self) -> Signer {
        self.identity.signer().clone()
    }

    /// A new pen, named by a longer chain on the shelf.
    async fn rotate(&mut self) {
        self.rotate_to(Signer::generate(SIGNING_ALGORITHM)).await;
    }

    /// `pen`, named by a longer chain on the shelf.
    async fn rotate_to(&mut self, pen: Signer) {
        let next = AnyPrivateKey::generate(ROTATION_ALGORITHM);
        let named = encode_did_key(&next.public_key());
        let spent = std::mem::replace(&mut self.rotation, next);
        self.identity.rotate(pen, &spent, &[named]).await.unwrap();
        self.documents.publish(&self.identity).unwrap();
    }
}

/// Who asks: the doorman names whoever the test says.
#[derive(Clone, Default)]
struct Door(Arc<Mutex<Option<ResolvedCaller>>>);

impl CallerResolver for Door {
    fn resolve<'a>(&'a self, _request: &'a Request) -> BoxFuture<'a, Option<ResolvedCaller>> {
        let caller = self.0.lock().unwrap().clone();
        Box::pin(async move { caller })
    }
}

async fn server(intake: RepoIntake, door: &Door) -> PeerServer {
    let own = Repo::create(
        "did:web:host.example",
        Signer::generate(SIGNING_ALGORITHM),
        Storage::memory(),
    )
    .await
    .unwrap();
    PeerServer::builder(own)
        .caller_resolver(door.clone())
        .repo_intake(intake)
        .build()
}

async fn push(server: &PeerServer, did: &str, car: &[u8]) -> Response {
    let request = Request::post(REPO_INTAKE_PATH, car.to_vec());
    let request = if did.is_empty() {
        request
    } else {
        request.with_query("did", did)
    };
    server.handle(request).await
}

fn error(response: &Response) -> String {
    let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    body["error"].as_str().unwrap_or_default().to_owned()
}

fn field(response: &Response, name: &str) -> String {
    let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    body[name].as_str().unwrap_or_default().to_owned()
}

/// A repo the pen writes, and a checkpoint CAR after each write.
async fn written(did: &str, pen: Signer, texts: &[&str]) -> (Repo, Vec<Vec<u8>>) {
    let mut repo = Repo::create(did, pen, Storage::memory()).await.unwrap();
    let mut cars = vec![repo.export_car().unwrap()];
    for (i, text) in texts.iter().enumerate() {
        let note = Value::map(vec![
            ("$type", Value::from(NOTE)),
            ("text", Value::from(*text)),
        ]);
        repo.put_record(NOTE, &format!("n{i}"), note).await.unwrap();
        cars.push(repo.export_car().unwrap());
    }
    (repo, cars)
}

#[test]
fn a_push_is_hosted_then_updated_and_a_replay_is_refused() {
    run(async {
        let documents = Arc::new(Documents::new());
        let shelf = Shelf::new(documents.clone()).await;
        let server = server(RepoIntake::new(documents), &Door::default()).await;
        let did = shelf.did();
        let (_repo, cars) = written(&did, shelf.pen(), &["one"]).await;

        let first = push(&server, &did, &cars[0]).await;
        assert_eq!(first.status, 201);
        assert_eq!(field(&first, "hosting"), did);
        let handle = server.hosted(&did).await.unwrap();
        assert!(handle.repo().await.frozen()); // the host never holds the pen

        let update = push(&server, &did, &cars[1]).await;
        assert_eq!(update.status, 200);
        assert_eq!(field(&update, "accepted"), handle.repo().await.rev());
        assert!(handle
            .repo()
            .await
            .get_record(NOTE, "n0")
            .unwrap()
            .is_some());

        for old in &cars {
            // the same checkpoint again, or an older one
            let replay = push(&server, &did, old).await;
            assert_eq!((replay.status, error(&replay).as_str()), (409, "Stale"));
        }
    });
}

#[test]
fn a_foreign_repo_and_a_wrong_signature_are_refused() {
    run(async {
        let documents = Arc::new(Documents::new());
        let shelf = Shelf::new(documents.clone()).await;
        let stranger = Shelf::new(Arc::new(Documents::new())).await;
        let server = server(RepoIntake::new(documents), &Door::default()).await;
        let did = shelf.did();

        // a DID this host's shelf does not hold
        let (_repo, cars) = written(&stranger.did(), stranger.pen(), &[]).await;
        let refused = push(&server, &stranger.did(), &cars[0]).await;
        assert_eq!(
            (refused.status, error(&refused).as_str()),
            (404, "NotShelved")
        );
        let slug = did.rsplit(':').next().unwrap();
        let elsewhere = format!("did:web:elsewhere.example:{slug}"); // ends the same way
        assert_eq!(push(&server, &elsewhere, &cars[0]).await.status, 404);

        // a shelved DID, signed by a pen its chain does not name
        let (_repo, forged) = written(&did, Signer::generate(SIGNING_ALGORITHM), &[]).await;
        let bad = push(&server, &did, &forged[0]).await;
        assert_eq!((bad.status, error(&bad).as_str()), (400, "BadCar"));

        // signed by the right pen, but another DID's repo
        let (_repo, other) = written(&stranger.did(), shelf.pen(), &[]).await;
        assert_eq!(push(&server, &did, &other[0]).await.status, 400);

        assert!(server.hosted(&did).await.is_none());
        assert_eq!(error(&push(&server, "", b"").await), "MissingDid");
    });
}

#[test]
fn a_did_key_is_refused_by_default_and_taken_by_a_rule_that_says_so() {
    run(async {
        let documents = Arc::new(Documents::new());
        let device = Signer::generate(SIGNING_ALGORITHM);
        let device_did = device.did_key();
        let (_repo, cars) = written(&device_did, device, &["from the device"]).await;

        let server_default = server(RepoIntake::new(documents.clone()), &Door::default()).await;
        let refused = push(&server_default, &device_did, &cars[0]).await;
        assert_eq!((refused.status, error(&refused).as_str()), (403, "Refused"));

        let seen: Arc<Mutex<Vec<Push>>> = Arc::default();
        let saw = seen.clone();
        let rule = move |push: &Push| {
            saw.lock().unwrap().push(push.clone());
            push.shelved || push.did.starts_with("did:key:")
        };
        let server = server(RepoIntake::new(documents).accept(rule), &Door::default()).await;
        assert_eq!(push(&server, &device_did, &cars[0]).await.status, 201);
        assert_eq!(push(&server, &device_did, &cars[1]).await.status, 200);
        let seen = seen.lock().unwrap().clone();
        let flags: Vec<(bool, bool)> = seen.iter().map(|p| (p.shelved, p.hosted)).collect();
        assert_eq!(flags, [(false, false), (false, true)]);
        assert_eq!(seen[1].size, cars[1].len());
        let hosted = server.hosted(&device_did).await.unwrap();
        assert_eq!(seen[1].rev, hosted.repo().await.rev());
        let bad = push(&server, "did:key:zNotAKey", &cars[0]).await;
        assert_eq!((bad.status, error(&bad).as_str()), (400, "BadDid"));
    });
}

#[test]
fn the_owner_is_the_pen_the_chain_head_names_now() {
    run(async {
        let documents = Arc::new(Documents::new());
        let mut shelf = Shelf::new(documents.clone()).await;
        let door = Door::default();
        let server = server(RepoIntake::new(documents).pq_tunnel(false), &door).await;
        let did = shelf.did();
        let (mut repo, cars) = written(&did, shelf.pen(), &[]).await;
        assert_eq!(push(&server, &did, &cars[0]).await.status, 201);

        let read_as = |pen: &Signer| {
            *door.0.lock().unwrap() = Some(ResolvedCaller::signature(pen.did_key()));
            server.handle(Request::get(GET_REPO_PATH).with_query("did", did.clone()))
        };
        let old = shelf.pen();
        assert_eq!(read_as(&old).await.status, 200);
        shelf.rotate().await; // a longer chain lands on the shelf: nothing pushed yet
        assert_eq!(read_as(&old).await.status, 404);
        assert_eq!(read_as(&shelf.pen()).await.status, 200);

        // and a push must now be signed by the new pen
        let note = Value::map(vec![("$type", Value::from(NOTE))]);
        repo.put_record(NOTE, "late", note.clone()).await.unwrap();
        assert_eq!(
            push(&server, &did, &repo.export_car().unwrap())
                .await
                .status,
            400
        );
        repo.set_signer(Some(shelf.pen()));
        repo.put_record(NOTE, "new", note).await.unwrap();
        assert_eq!(
            push(&server, &did, &repo.export_car().unwrap())
                .await
                .status,
            200
        );
    });
}

/// What is held binds a push only while the key that signed it still
/// writes the repo. A thief with the old pen pushes a checkpoint whose rev
/// is ahead of the owner's; after the rotation the owner's push lands
/// anyway, the thief's is refused, and a replay of the owner's is Stale.
#[test]
fn a_stolen_pen_cannot_shut_the_owner_out_with_a_later_rev() {
    run(async {
        let documents = Arc::new(Documents::new());
        let mut shelf = Shelf::new(documents.clone()).await;
        let server = server(RepoIntake::new(documents), &Door::default()).await;
        let did = shelf.did();
        let (mut stolen, cars) = written(&did, shelf.pen(), &[]).await;
        assert_eq!(push(&server, &did, &cars[0]).await.status, 201);

        let new_pen = Signer::generate(SIGNING_ALGORITHM);
        let (_owner, owned) = written(&did, new_pen.clone(), &["mine"]).await; // signed first
        let note = Value::map(vec![("$type", Value::from(NOTE))]);
        stolen.put_record(NOTE, "x", note).await.unwrap();
        let thief = stolen.export_car().unwrap(); // signed later: its rev is ahead
        assert_eq!(push(&server, &did, &thief).await.status, 200);

        shelf.rotate_to(new_pen).await;
        let owners = owned.last().unwrap();
        assert_eq!(push(&server, &did, owners).await.status, 200);
        assert_eq!(push(&server, &did, &thief).await.status, 400);
        let again = push(&server, &did, owners).await;
        assert_eq!((again.status, error(&again).as_str()), (409, "Stale"));
        let hosted = server.hosted(&did).await.unwrap();
        assert!(hosted.repo().await.get_record(NOTE, "x").unwrap().is_none());
    });
}

#[cfg(feature = "sqlite")]
#[test]
fn a_restart_with_durable_storage_still_refuses_a_replay() {
    run(async {
        let documents = Arc::new(Documents::new());
        let shelf = Shelf::new(documents.clone()).await;
        let dir = tempfile::tempdir().unwrap();
        let did = shelf.did();
        let intake = RepoIntake::new(documents.clone()).state_dir(dir.path());
        let server = server(intake, &Door::default()).await;
        let (_repo, cars) = written(&did, shelf.pen(), &["one", "two"]).await;
        assert_eq!(push(&server, &did, &cars[0]).await.status, 201);
        assert_eq!(push(&server, &did, &cars[2]).await.status, 200);
        // each DID in a directory of its own, named so it stays under the root
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, [did.replace(':', "%3A")]);

        // a new process: new storage over the same directories
        let intake = RepoIntake::new(documents).state_dir(dir.path());
        let restarted = self::server(intake.clone(), &Door::default()).await;
        assert_eq!(push(&restarted, &did, &cars[1]).await.status, 409);
        assert!(intake.restore(&restarted, &did).await.unwrap());
        let held = server
            .hosted(&did)
            .await
            .unwrap()
            .repo()
            .await
            .rev()
            .to_owned();
        let restored = restarted.hosted(&did).await.unwrap();
        assert_eq!(restored.repo().await.rev(), held);
        let nobody = Shelf::new(Arc::new(Documents::new())).await.did();
        assert!(!intake.restore(&restarted, &nobody).await.unwrap());
    });
}

#[test]
fn each_repo_gets_a_storage_of_its_own() {
    run(async {
        let documents = Arc::new(Documents::new());
        let shelf = Shelf::new(documents.clone()).await;
        let made = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = made.clone();
        let intake =
            RepoIntake::new(documents)
                .accept(|_: &Push| true)
                .storage(move |did: &str| {
                    let mut seen = seen.lock().unwrap();
                    assert!(!seen.iter().any(|d| d == did), "asked once per DID");
                    seen.push(did.to_owned());
                    Ok(Storage::memory())
                });
        let server = server(intake, &Door::default()).await;
        let device = Signer::generate(SIGNING_ALGORITHM);
        for (did, pen) in [(shelf.did(), shelf.pen()), (device.did_key(), device)] {
            let (_repo, cars) = written(&did, pen, &["one"]).await;
            assert_eq!(push(&server, &did, &cars[0]).await.status, 201);
            assert_eq!(push(&server, &did, &cars[1]).await.status, 200);
        }
        assert_eq!(made.lock().unwrap().len(), 2);
    });
}

/// A shelf whose database can go down.
struct Flaky {
    documents: Arc<Documents>,
    down: Arc<AtomicBool>,
}

impl DidSource for Flaky {
    fn document<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Value>, StorageError>> {
        self.documents.document(slug)
    }

    fn chain<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Chain>, StorageError>> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StorageError::new("the shelf's database is down")) });
        }
        self.documents.chain(slug)
    }
}

#[test]
fn a_shelf_outage_is_unavailable_and_names_no_owner() {
    run(async {
        let documents = Arc::new(Documents::new());
        let shelf = Shelf::new(documents.clone()).await;
        let down = Arc::new(AtomicBool::new(false));
        let flaky = Flaky {
            documents,
            down: down.clone(),
        };
        let door = Door::default();
        let server = server(RepoIntake::new(flaky), &door).await;
        let did = shelf.did();
        let (_repo, cars) = written(&did, shelf.pen(), &["one"]).await;
        assert_eq!(push(&server, &did, &cars[0]).await.status, 201);

        down.store(true, Ordering::SeqCst);
        let outage = push(&server, &did, &cars[1]).await;
        assert_eq!(
            (outage.status, error(&outage).as_str()),
            (503, "Unavailable")
        );
        *door.0.lock().unwrap() = Some(ResolvedCaller::signature(shelf.pen().did_key()));
        let read = server.handle(Request::get(GET_REPO_PATH).with_query("did", did.clone()));
        assert_eq!(read.await.status, 404); // not an owner, and not a 500
        down.store(false, Ordering::SeqCst);
        assert_eq!(push(&server, &did, &cars[1]).await.status, 200);
    });
}

#[test]
fn a_push_over_the_size_limit_or_by_get_is_refused() {
    run(async {
        let documents = Arc::new(Documents::new());
        let shelf = Shelf::new(documents.clone()).await;
        let intake = RepoIntake::new(documents).max_bytes(64).path("/repo");
        let server = server(intake, &Door::default()).await;
        let (_repo, cars) = written(&shelf.did(), shelf.pen(), &[]).await;
        let request = Request::post("/repo", cars[0].clone()).with_query("did", shelf.did());
        let too_large = server.handle(request).await;
        assert_eq!(
            (too_large.status, error(&too_large).as_str()),
            (413, "TooLarge")
        );
        assert_eq!(server.handle(Request::get("/repo")).await.status, 405);
    });
}

/// The route reads a body up to the intake's own limit, past the server's
/// 1 MiB cap for every other path, and no further.
#[cfg(feature = "axum")]
#[tokio::test]
async fn the_served_route_reads_up_to_the_intakes_limit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let documents = Arc::new(Documents::new());
    let shelf = Shelf::new(documents.clone()).await;
    let limit = 2 * 1024 * 1024;
    let intake = RepoIntake::new(documents).max_bytes(limit);
    let router = server(intake, &Door::default()).await.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });

    let status = |size: usize| {
        let did = shelf.did();
        async move {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let head = format!(
                "POST {REPO_INTAKE_PATH}?did={did} HTTP/1.1\r\nhost: x\r\n\
                 content-length: {size}\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            // the server may answer and close before it has read it all
            let _ = stream.write_all(&vec![0u8; size]).await;
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer).await;
            String::from_utf8_lossy(&answer[..12.min(answer.len())]).into_owned()
        }
    };
    // past the 1 MiB cap and within the intake's: read, and refused as a CAR
    assert_eq!(status(limit * 3 / 4).await, "HTTP/1.1 400");
    assert_eq!(status(limit + 1).await, "HTTP/1.1 413");
}
