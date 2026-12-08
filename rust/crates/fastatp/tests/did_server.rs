//! The DID server: what it serves, and what its shelf takes in. No socket:
//! a request goes in and a response comes out.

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
