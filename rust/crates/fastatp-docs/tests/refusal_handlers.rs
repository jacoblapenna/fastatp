//! README, "Handlers": the builder decides what follows a refusal, and a
//! deprecated key.

mod common;

use common::{Documents, Local};
use fastatp::app::PeerApp;
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::did::DocumentBuilder;
use fastatp::repo::Repo;
use fastatp::server::PeerServer;
use fastatp::storage::Storage;

const IMPOSTOR: &str = "did:web:impostor.example";
const NOTE: &str = "com.example.note";

/// The peers this builder still listens to while they move off a
/// deprecated key.
const STILL_MIGRATING: [&str; 1] = ["did:web:migrating.example"];

fn note(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from(text)),
    ])
}

#[tokio::test]
async fn three_bad_signatures_and_the_peer_is_unfollowed() -> Result<(), Box<dyn std::error::Error>>
{
    let documents = Documents::default();
    let app = PeerApp::new(common::server().await, documents.clone());

    // docs: begin
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use fastatp::policy::{DeprecatedKey, Next, Refusal, Refused, Seen};

    let strikes: Arc<Mutex<HashMap<String, u32>>> = Arc::default();

    let counted = strikes.clone();
    // one handler, one kind of refusal
    app.on_refusal(Refusal::BadSignature, move |refusal: &Refused<'_>| {
        let mut strikes = counted.lock().unwrap();
        let count = strikes.entry(refusal.did.to_owned()).or_insert(0);
        *count += 1;
        if *count >= 3 {
            Next::Unfollow
        } else {
            Next::Ignore
        }
    });

    // a key type the library has deprecated
    app.on_deprecated_key(Seen::Commit, |seen: &DeprecatedKey| {
        STILL_MIGRATING.contains(&seen.did.as_str()) // true admits, false refuses
    })?;
    // docs: end

    let heard = Arc::new(Mutex::new(Vec::new()));
    let hears = heard.clone();
    app.on(NOTE, move |mail| {
        hears.lock().unwrap().push(mail.rkey);
        async { Ok(()) }
    });

    // a peer whose document names a key it does not sign with: every commit
    // of its is a bad signature. Three strikes, and the app lets go of it
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let another = Signer::generate(SIGNING_ALGORITHM);
    documents.publish(DocumentBuilder::new(IMPOSTOR, &another.public_key()).build()?);
    let impostor = PeerServer::new(Repo::create(IMPOSTOR, pen, Storage::memory()).await?);
    app.follow(IMPOSTOR, Local::of(&impostor)).await?;
    let struck = || strikes.lock().unwrap().get(IMPOSTOR).copied().unwrap_or(0);
    for n in 1..=3 {
        let own = impostor.primary();
        own.put_record(NOTE, &format!("n{n}"), note("forged"))
            .await?;
        common::until("a strike", || struck() == n).await;
    }
    common::until("the unfollow", || app.following().is_empty()).await;
    // no answer made a refused commit count
    assert!(heard.lock().unwrap().is_empty());

    // No key type is deprecated today, so the second handler is registered
    // and never asked: the day one is, it decides for a followed peer's commit
    app.close().await;
    Ok(())
}
