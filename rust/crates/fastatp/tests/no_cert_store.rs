//! A machine with no certificate store, like a slim container image
//! without `ca-certificates`: plain http still works, and https says what
//! is missing. Its own test binary, because the store is chosen through
//! the process's environment. Linux only: there the store is the bundle
//! and directory these variables name, while macOS and Windows keep theirs
//! in the system, which no variable empties.

#![cfg(all(feature = "http", feature = "axum", target_os = "linux"))]

use fastatp::app::{push_proof, AppError};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::repo::Repo;
use fastatp::resolver::{Fetch, FetchError, HttpFetch};
use fastatp::server::{PeerServer, FIREHOSE_PATH};
use fastatp::source::{FrameSource, SourceError, WebSocketSource};
use fastatp::storage::Storage;

#[tokio::test]
async fn plain_http_works_without_a_certificate_store_and_https_says_what_is_missing() {
    // an empty bundle and an empty directory: the store loads no
    // certificate, as on a machine that has none
    let empty = tempfile::tempdir().unwrap();
    let bundle = empty.path().join("none.pem");
    std::fs::write(&bundle, "").unwrap();
    std::env::set_var("SSL_CERT_FILE", &bundle);
    std::env::set_var("SSL_CERT_DIR", empty.path());

    let pen = Signer::generate(SIGNING_ALGORITHM);
    let repo = Repo::create(pen.did_key(), pen, Storage::memory())
        .await
        .unwrap();
    let did = repo.did().to_owned();
    let server = PeerServer::builder(repo).build();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    // somewhere to push to: what a push intake answers a proof it took
    let router = server
        .router()
        .route("/intake", axum::routing::post(|| async { "taken" }));
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    // a follower in a tunnel: the checkpoint comes over plain http
    let mut feed = WebSocketSource::new(format!("ws://127.0.0.1:{port}{FIREHOSE_PATH}"));
    let checkpoint = feed.checkpoint(&did).await.unwrap();
    assert!(checkpoint.is_some_and(|checkpoint| !checkpoint.car.is_empty()));

    // and a resolver fetches over plain http too
    let fetch = HttpFetch::new().unwrap();
    let page = fetch
        .get(&format!("http://127.0.0.1:{port}/xrpc/_health"))
        .await
        .unwrap();
    assert_ne!(page.status, 0);

    // and a peer that hosts nothing pushes a proof over plain http
    push_proof(&format!("http://127.0.0.1:{port}/intake"), b"proof")
        .await
        .unwrap();

    // https cannot be checked, and every client says why and what to do
    let missing = |reason: &str| {
        reason.contains("no certificate store") && reason.contains("ca-certificates")
    };
    let mut secure = WebSocketSource::new(format!("wss://127.0.0.1:{port}{FIREHOSE_PATH}"));
    match secure.checkpoint(&did).await {
        Err(SourceError::Checkpoint { reason, .. }) => assert!(missing(&reason), "{reason}"),
        other => panic!("an https checkpoint was not refused: {other:?}"),
    }
    match fetch.get("https://127.0.0.1:1/").await {
        Err(FetchError::Failed(reason)) => assert!(missing(&reason), "{reason}"),
        other => panic!("an https fetch was not refused: {other:?}"),
    }
    match push_proof("https://127.0.0.1:1/", b"proof").await {
        Err(AppError::PushFailed(reason)) => assert!(missing(&reason), "{reason}"),
        other => panic!("an https push was not refused: {other:?}"),
    }
    serving.abort();
}
