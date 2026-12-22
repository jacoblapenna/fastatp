//! The DID server: what it serves, and what its shelf takes in. No socket:
//! a request goes in and a response comes out.

use std::fs;
use std::sync::Arc;

use fastatp::crypto::{
    encode_did_key, AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp::dagcbor::Value;
use fastatp::did::Chain;
use fastatp::identity::Identity;
use fastatp::json;
use fastatp::resolver::signing_key;
use fastatp::server::{
    DidServer, Documents, Method, Request, Response, ShelfStore, SHELF_INTAKE_PATH,
};
use fastatp::storage::StorageError;
use fastatp::BoxFuture;

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(future)
}

async fn identity(domain: &str) -> (Identity, AnyPrivateKey) {
    let mut identity = Identity::builder()
        .domain(domain)
        .ephemeral_ok(true)
        .bootstrap()
        .await
        .unwrap();
    let rotation = identity.take_rotation_private_key().unwrap();
    (identity, rotation)
}

fn body(response: &Response) -> Value {
    json::to_value(&serde_json::from_slice(&response.body).unwrap()).unwrap()
}

fn error(response: &Response) -> String {
    body(response)
        .get("error")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned()
}

fn chain_body(chain: &Chain) -> Vec<u8> {
    serde_json::to_vec(&json::from_value(&chain.to_value())).unwrap()
}

fn slug(identity: &Identity) -> String {
    identity.chain().unwrap().slug().unwrap()
}

#[test]
fn a_peers_documents_and_chain_are_served_where_a_resolver_looks() {
    run(async {
        let (alice, _) = identity("alice.example").await;
        let documents = Arc::new(Documents::new());
        documents.publish(&alice).unwrap();
        let server = DidServer::new("alice.example", documents);
        let slug = slug(&alice);

        let root = server.handle(Request::get("/.well-known/did.json")).await;
        assert_eq!(root.status, 200);
        assert_eq!(root.header("cache-control"), Some("max-age=60"));
        assert_eq!(root.header("content-type"), Some("application/json"));
        assert_eq!(body(&root), alice.pretty_document().unwrap());
        assert_eq!(
            signing_key(&body(&root)).unwrap(),
            alice.signer().public_key()
        );

        let twin = server
            .handle(Request::get(format!("/{slug}/did.json")))
            .await;
        assert_eq!(&body(&twin), alice.twin_document().unwrap());
        let chain = server
            .handle(Request::get(format!("/{slug}/chain.json")))
            .await;
        assert_eq!(chain.status, 200);
        let served = Chain::from_value(&body(&chain)).unwrap();
        served.verify().unwrap();

        for missing in [
            "/nobody/did.json",
            "/nobody/chain.json",
            "/",
            "/a/b/did.json",
        ] {
            let answer = server.handle(Request::get(missing)).await;
            assert_eq!(
                (answer.status, error(&answer).as_str()),
                (404, "not_found"),
                "{missing}"
            );
        }
        // no shelf was asked for: the intake does not exist
        let post = server
            .handle(Request::post(SHELF_INTAKE_PATH, chain_body(&served)))
            .await;
        assert_eq!(post.status, 404);
        let put = Request::new(Method::Other, "/.well-known/did.json");
        assert_eq!(server.handle(put).await.status, 405);
        assert_eq!(root.header("Cache-Control"), Some("max-age=60"));
    });
}

#[test]
fn a_shelf_takes_a_chain_that_certifies_itself_and_serves_it() {
    run(async {
        let shelf = Arc::new(Documents::new());
        let server = DidServer::new("shelf.example", shelf.clone()).shelf(shelf.clone());
        let (mut alice, rotation) = identity("shelf.example").await;
        let slug = slug(&alice);

        let taken = server
            .handle(Request::post(
                SHELF_INTAKE_PATH,
                chain_body(alice.chain().unwrap()),
            ))
            .await;
        assert_eq!(
            taken.status,
            201,
            "{:?}",
            String::from_utf8_lossy(&taken.body)
        );
        assert_eq!(
            body(&taken).get("twin").and_then(Value::as_str),
            Some(format!("did:web:shelf.example:{slug}").as_str())
        );
        let served = server
            .handle(Request::get(format!("/{slug}/did.json")))
            .await;
        assert_eq!(&body(&served), alice.twin_document().unwrap());

        // a rotation arrives as a longer chain, and the old one cannot come back
        let short = chain_body(alice.chain().unwrap());
        let next = encode_did_key(&AnyPrivateKey::generate(ROTATION_ALGORITHM).public_key());
        alice
            .rotate(Signer::generate(SIGNING_ALGORITHM), &rotation, &[next])
            .await
            .unwrap();
        let long = chain_body(alice.chain().unwrap());
        assert_eq!(
            server
                .handle(Request::post(SHELF_INTAKE_PATH, long))
                .await
                .status,
            201
        );
        let rollback = server.handle(Request::post(SHELF_INTAKE_PATH, short)).await;
        assert_eq!(
            (rollback.status, error(&rollback).as_str()),
            (409, "ChainRollback")
        );
        let served = server
            .handle(Request::get(format!("/{slug}/chain.json")))
            .await;
        assert_eq!(Chain::from_value(&body(&served)).unwrap().pages.len(), 2);
    });
}

/// A shelf that admits nobody.
struct Closed;

impl ShelfStore for Closed {
    fn accept<'a>(&'a self, _slug: &'a str, _chain: &'a Chain) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn store<'a>(
        &'a self,
        _slug: &'a str,
        _chain: &'a Chain,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async { panic!("a refused chain is never stored") })
    }
}

#[test]
fn a_shelf_refuses_what_does_not_certify_itself_for_it() {
    run(async {
        let shelf = Arc::new(Documents::new());
        let server = DidServer::new("shelf.example", shelf.clone()).shelf(shelf.clone());
        let post = |body: Vec<u8>| server.handle(Request::post(SHELF_INTAKE_PATH, body));

        for junk in [
            &b"<html>"[..],
            b"[]",
            b"null",
            b"{}",
            b"{\"chain\": []}",
            b"{\"chain\": 7}",
        ] {
            let answer = post(junk.to_vec()).await;
            assert_eq!(
                (answer.status, error(&answer).as_str()),
                (400, "MalformedChain")
            );
        }
        let huge = post(vec![b' '; (1 << 20) + 1]).await;
        assert_eq!((huge.status, error(&huge).as_str()), (413, "ChainTooLarge"));

        // sound, and minted for another domain
        let (elsewhere, _) = identity("other.example").await;
        let wrong = post(chain_body(elsewhere.chain().unwrap())).await;
        assert_eq!((wrong.status, error(&wrong).as_str()), (422, "WrongDomain"));

        // tampered: the genesis no longer hashes to its slug
        let (alice, _) = identity("shelf.example").await;
        let text = String::from_utf8(chain_body(alice.chain().unwrap())).unwrap();
        let key = alice.signer().multikey();
        let forged = text.replace(&key, &Signer::generate(SIGNING_ALGORITHM).multikey());
        assert_ne!(forged, text);
        let invalid = post(forged.into_bytes()).await;
        assert_eq!(
            (invalid.status, error(&invalid).as_str()),
            (422, "InvalidChain")
        );

        // nothing above was stored
        let slug = slug(&alice);
        assert_eq!(
            server
                .handle(Request::get(format!("/{slug}/did.json")))
                .await
                .status,
            404
        );

        // the shelf's own policy has the last word
        let closed = DidServer::new("shelf.example", shelf.clone()).shelf(Closed);
        let declined = closed
            .handle(Request::post(
                SHELF_INTAKE_PATH,
                chain_body(alice.chain().unwrap()),
            ))
            .await;
        assert_eq!(
            (declined.status, error(&declined).as_str()),
            (403, "NotAccepted")
        );
    });
}

/// The web, as a resolver reaches it: `https://alice.test/<path>` is
/// whatever `answer` gives for the path.
struct Web<F>(F);

impl<F> fastatp::resolver::Fetch for Web<F>
where
    F: Fn(String) -> BoxFuture<'static, (u16, Vec<u8>)> + Send + Sync,
{
    fn get<'a>(
        &'a self,
        url: &'a str,
    ) -> BoxFuture<'a, Result<fastatp::resolver::Response, fastatp::resolver::FetchError>> {
        let path = url
            .strip_prefix("https://alice.test")
            .unwrap_or("/elsewhere")
            .to_owned();
        let answer = (self.0)(path);
        Box::pin(async move {
            let (status, body) = answer.await;
            Ok(fastatp::resolver::Response::new(status, body))
        })
    }
}

/// What the domain's DID resolves to, through the continuity check, and
/// the DID its handle names, both fetched from `web`.
async fn looked_up<F>(web: Web<F>) -> (Value, String)
where
    F: Fn(String) -> BoxFuture<'static, (u16, Vec<u8>)> + Send + Sync + 'static,
{
    use fastatp::handle::HandleResolver;
    use fastatp::resolver::{ContinuityResolver, Resolver, WebResolver};

    let web = Arc::new(web);
    let resolver =
        Arc::new(ContinuityResolver::new(WebResolver::new(web.clone()), web.clone()).strict(true));
    let document = resolver.resolve("did:web:alice.test").await.unwrap();
    let handles = HandleResolver::new(resolver, web);
    (document, handles.resolve("alice.test").await.unwrap())
}

#[test]
fn a_peer_serves_its_identity_documents_and_exports_the_same_bytes() {
    use fastatp::server::PeerServer;
    use fastatp::storage::Storage;

    run(async {
        let (mut alice, rotation) = identity("alice.test").await;
        let built = |alice: &Identity| {
            let document = alice.document_builder().unwrap();
            let document = document
                .handle("alice.test")
                .pds_endpoint("https://alice.test");
            document.build().unwrap()
        };
        let documents = Arc::new(Documents::new());
        documents.publish_with(&alice, built(&alice)).unwrap();
        let pen = alice.signer().clone();
        let repo = fastatp::repo::Repo::create(alice.did(), pen, Storage::memory())
            .await
            .unwrap();
        let server = PeerServer::builder(repo)
            .identity_documents(documents.clone())
            .build();
        let exported = tempfile::tempdir().unwrap();
        let slug = slug(&alice);
        let paths = [
            "/.well-known/did.json".to_owned(),
            format!("/{slug}/did.json"),
            format!("/{slug}/chain.json"),
            "/.well-known/atproto-did".to_owned(),
        ];

        for round in ["minted", "rotated"] {
            let written = documents.export(exported.path()).unwrap();
            assert_eq!(written.len(), 4, "{round}");
            // served and exported, the same bytes at the same paths
            for path in &paths {
                let served = server.handle(Request::get(path.as_str())).await;
                assert_eq!(served.status, 200, "{round} {path}");
                let file = exported.path().join(path.trim_start_matches('/'));
                assert_eq!(served.body, fs::read(file).unwrap(), "{round} {path}");
            }
            let handle = server
                .handle(Request::get("/.well-known/atproto-did"))
                .await;
            assert_eq!(handle.body, alice.did().as_bytes());

            // and either resolves, checked against its chain
            let peer = server.clone();
            let served = Web(move |path: String| -> BoxFuture<'static, (u16, Vec<u8>)> {
                let peer = peer.clone();
                Box::pin(async move {
                    let answer = peer.handle(Request::get(path.as_str())).await;
                    (answer.status, answer.body)
                })
            });
            let dir = exported.path().to_owned();
            let files = Web(move |path: String| -> BoxFuture<'static, (u16, Vec<u8>)> {
                let file = dir.join(path.trim_start_matches('/'));
                Box::pin(async move {
                    match fs::read(file) {
                        Ok(body) => (200, body),
                        Err(_) => (404, Vec::new()),
                    }
                })
            });
            for (document, did) in [looked_up(served).await, looked_up(files).await] {
                assert_eq!(did, alice.did(), "{round}");
                assert_eq!(
                    signing_key(&document).unwrap(),
                    alice.signer().public_key(),
                    "{round}"
                );
            }

            if round == "minted" {
                let (_, next) = {
                    let key = AnyPrivateKey::generate(fastatp::crypto::ROTATION_ALGORITHM);
                    let did = fastatp::crypto::encode_did_key(&key.public_key());
                    (key, did)
                };
                alice
                    .rotate(Signer::generate(SIGNING_ALGORITHM), &rotation, &[next])
                    .await
                    .unwrap();
                // published again, the server answers the new pen at once
                documents.publish_with(&alice, built(&alice)).unwrap();
            }
        }
    });
}

#[test]
fn an_export_drops_a_handle_the_document_no_longer_claims() {
    run(async {
        let (alice, _rotation) = identity("alice.test").await;
        let documents = Documents::new();
        let claimed = alice
            .document_builder()
            .unwrap()
            .handle("alice.test")
            .pds_endpoint("https://alice.test")
            .build()
            .unwrap();
        documents.publish_with(&alice, claimed).unwrap();
        let exported = tempfile::tempdir().unwrap();
        let handle_file = exported.path().join(".well-known/atproto-did");
        documents.export(exported.path()).unwrap();
        assert_eq!(fs::read(&handle_file).unwrap(), alice.did().as_bytes());

        // the live server stops answering the handle, and so does the export
        let unclaimed = alice
            .document_builder()
            .unwrap()
            .pds_endpoint("https://alice.test")
            .build()
            .unwrap();
        documents.publish_with(&alice, unclaimed).unwrap();
        let written = documents.export(exported.path()).unwrap();
        assert!(!written.contains(&handle_file));
        assert!(!handle_file.exists());
    });
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn a_did_server_serves_itself_on_a_port_until_stopped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (alice, _) = identity("alice.example").await;
    let documents = Arc::new(Documents::new());
    documents.publish(&alice).unwrap();
    let serving = DidServer::new("alice.example", documents)
        .start("127.0.0.1:0")
        .await
        .unwrap();
    assert_eq!(serving.url(), format!("http://{}", serving.local_addr()));

    let mut stream = tokio::net::TcpStream::connect(serving.local_addr())
        .await
        .unwrap();
    stream
        .write_all(b"GET /.well-known/did.json HTTP/1.1\r\nHost: alice.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains(alice.did()), "{answer}");

    let addr = serving.local_addr();
    serving.stop().await;
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn cancelling_a_wait_stops_the_server() {
    let (alice, _) = identity("alice.example").await;
    let documents = Arc::new(Documents::new());
    documents.publish(&alice).unwrap();
    let serving = DidServer::new("alice.example", documents)
        .start("127.0.0.1:0")
        .await
        .unwrap();
    let addr = serving.local_addr();
    let waiting = tokio::spawn(serving.wait());
    assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
    waiting.abort();
    let _ = waiting.await;
    // nothing is left listening that no one holds a handle to
    let mut closed = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(closed, "the server outlived its cancelled wait");
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn a_port_already_taken_is_an_error() {
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let documents = Arc::new(Documents::new());
    let refused = DidServer::new("alice.example", documents)
        .start(taken.local_addr().unwrap())
        .await;
    assert!(refused.is_err());
}
