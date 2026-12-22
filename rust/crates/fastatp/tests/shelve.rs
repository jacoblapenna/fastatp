//! `did::shelve_chain` and `Identity::shelve_to` against a real shelf: a
//! chain is taken, a rotation is taken as the longer chain, and each
//! refusal comes back as the shelf named it.
#![cfg(all(feature = "http", feature = "axum"))]

use std::sync::Arc;

use fastatp::crypto::{AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM};
use fastatp::did::{rotation_key_hash, shelve_chain, Chain, DocumentBuilder, ShelveError};
use fastatp::identity::Identity;
use fastatp::server::{DidServer, Documents, Method, Request};

/// A shelf for `domain` on a local port: its origin, and the documents it
/// holds.
async fn shelf(domain: &str) -> (String, Arc<Documents>) {
    let documents = Arc::new(Documents::new());
    let server = Arc::new(DidServer::new(domain, documents.clone()).shelf(documents.clone()));
    let route = axum::routing::any(move |incoming: axum::extract::Request| {
        let server = server.clone();
        async move {
            let path = incoming.uri().path().to_owned();
            let post = incoming.method() == axum::http::Method::POST;
            let body = axum::body::to_bytes(incoming.into_body(), 1 << 20)
                .await
                .unwrap_or_default();
            let request = if post {
                Request::post(path, body.to_vec())
            } else {
                Request::new(Method::Get, path)
            };
            let answer = server.handle(request).await;
            let status = axum::http::StatusCode::from_u16(answer.status).unwrap();
            (status, answer.body)
        }
    });
    let router = axum::Router::new().fallback(route);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    (origin, documents)
}

fn refusal(error: ShelveError) -> (u16, String) {
    match error {
        ShelveError::Refused { status, name, .. } => (status, name),
        other => panic!("not a refusal: {other}"),
    }
}

#[tokio::test]
async fn a_chain_is_shelved_and_again_after_a_rotation() {
    let (origin, _documents) = shelf("fleet.example").await;
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let rotation = AnyPrivateKey::generate(ROTATION_ALGORITHM);
    let next = [rotation_key_hash(&rotation.public_key())];
    let mut chain = Chain::create("fleet.example", &pen.multikey(), &next, false).unwrap();
    let genesis_only = chain.clone();
    let did = chain.twin_did().unwrap();
    let slug = did.rsplit(':').next().unwrap().to_owned();

    // with a trailing slash or without, and the same chain twice
    shelve_chain(&origin, &chain).await.unwrap();
    shelve_chain(&format!("{origin}/"), &chain).await.unwrap();

    // a rotation is the longer chain, sent the same way
    let new_pen = Signer::generate(SIGNING_ALGORITHM);
    let following = AnyPrivateKey::generate(ROTATION_ALGORITHM);
    let page = DocumentBuilder::with_multikey(did.as_str(), new_pen.multikey())
        .next_rotation_key_hashes([rotation_key_hash(&following.public_key())])
        .build()
        .unwrap();
    chain.append(page, &rotation).unwrap();
    shelve_chain(&origin, &chain).await.unwrap();
    let served = reqwest::get(format!("{origin}/{slug}/chain.json"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(served.contains(&new_pen.multikey()));

    // the shorter chain is refused, as the shelf names it
    let rollback = shelve_chain(&origin, &genesis_only).await.unwrap_err();
    assert_eq!(refusal(rollback), (409, "ChainRollback".to_owned()));

    // a chain minted for another domain
    let elsewhere = Chain::create("other.example", &pen.multikey(), &next, false).unwrap();
    let wrong = shelve_chain(&origin, &elsewhere).await.unwrap_err();
    assert_eq!(refusal(wrong), (422, "WrongDomain".to_owned()));
}

#[tokio::test]
async fn a_chain_that_reaches_no_shelf_says_so() {
    // nothing listens here
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let rotation = AnyPrivateKey::generate(ROTATION_ALGORITHM);
    let next = [rotation_key_hash(&rotation.public_key())];
    let chain = Chain::create("fleet.example", &pen.multikey(), &next, false).unwrap();
    let unreached = shelve_chain(&dead, &chain).await.unwrap_err();
    assert!(matches!(unreached, ShelveError::Failed(_)), "{unreached}");

    // a host that is not a shelf: its answer is no shelf's refusal
    let router = axum::Router::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    let stranger = shelve_chain(&origin, &chain).await.unwrap_err();
    assert!(matches!(stranger, ShelveError::Failed(_)), "{stranger}");

    // a success that is not the intake's, an error that names nothing,
    // and an answer too long to be a refusal
    let long = format!(
        r#"{{"error": "ChainRollback", "message": "{}"}}"#,
        "x".repeat(70_000)
    );
    for (status, body) in [
        (200, "{}".to_owned()),
        (204, String::new()),
        (200, r#"{"error": "InvalidChain"}"#.to_owned()),
        (502, r#"{"error": {"proxy": "down"}}"#.to_owned()),
        (502, r#"{"error": ""}"#.to_owned()),
        (409, long),
    ] {
        let code = axum::http::StatusCode::from_u16(status).unwrap();
        let router = axum::Router::new().fallback(move || {
            let body = body.clone();
            async move { (code, body) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let stranger = shelve_chain(&origin, &chain).await.unwrap_err();
        match stranger {
            ShelveError::Failed(why) => assert!(why.contains(&status.to_string()), "{why}"),
            other => panic!("{status}: {other}"),
        }
    }
}

#[tokio::test]
async fn an_identity_shelves_its_own_chain() {
    let (origin, _documents) = shelf("alice.example").await;
    let identity = Identity::builder()
        .domain("alice.example")
        .ephemeral_ok(true)
        .bootstrap()
        .await
        .unwrap();
    identity.shelve_to(&origin).await.unwrap();

    let keyed = Identity::builder()
        .ephemeral_ok(true)
        .bootstrap()
        .await
        .unwrap();
    let none = keyed.shelve_to(&origin).await.unwrap_err();
    assert!(matches!(none, ShelveError::NoChain));
}
