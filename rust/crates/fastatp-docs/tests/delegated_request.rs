//! docs/PEERAPP.md, "Many devices, one repo": the phone asks, the Pi
//! signs. A delegated device's request is written; an undelegated one's
//! is not; and a device whose delegation was deleted is refused at its
//! next request.

mod common;

use common::{Documents, Local};
use fastatp::app::{Envelope, PeerApp};
use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::did::DocumentBuilder;
use fastatp::lexicon::Lexicon;
use fastatp::repo::Repo;
use fastatp::server::PeerServer;
use fastatp::storage::Storage;
use fastatp::tid::generate_tid;

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.assistant.request")]
struct Request {
    text: String,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.assistant.note")]
struct Note {
    text: String,
    asked_by: String,
}

/// An app over a `did:web`, its document where this test resolves.
async fn an_app(name: &str, documents: &Documents) -> PeerApp {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let did = format!("did:web:{name}.example");
    let document = DocumentBuilder::new(did.as_str(), &pen.public_key());
    documents.publish(document.build().unwrap());
    let repo = Repo::create(did, pen, Storage::memory()).await.unwrap();
    PeerApp::new(PeerServer::new(repo), documents.clone())
}

/// The notes in the Pi's repo, as (what was asked, who asked it).
async fn notes(app: &PeerApp) -> Vec<(String, String)> {
    let own = app.server().primary();
    let repo = own.repo().await;
    let field = |note: &Value, name: &str| match note.get(name) {
        Some(Value::String(text)) => text.clone(),
        other => panic!("a note's {name} is {other:?}"),
    };
    let mut written = Vec::new();
    for (rkey, _) in repo.list_records(Note::NSID) {
        let note = repo.get_record(Note::NSID, &rkey).unwrap().unwrap();
        written.push((field(&note, "text"), field(&note, "asked_by")));
    }
    written
}

async fn until_written(app: &PeerApp, text: &str) {
    for _ in 0..500 {
        if notes(app).await.iter().any(|(held, _)| held == text) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the note {text:?} was not written");
}

/// Wait until the Pi's copy of `producer` holds its request at `rkey`.
async fn until_held(app: &PeerApp, producer: &str, rkey: &str) {
    for _ in 0..500 {
        if let Some(copy) = app.mirror(producer).await {
            if copy
                .get_record(Request::NSID, rkey)
                .ok()
                .flatten()
                .is_some()
            {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the Pi never held {producer}'s {rkey}");
}

#[tokio::test]
async fn a_delegated_device_is_written_for_and_others_are_not(
) -> Result<(), Box<dyn std::error::Error>> {
    let documents = Documents::default();
    let app = an_app("pi", &documents).await;
    let phone = an_app("phone", &documents).await;
    let stranger = an_app("stranger", &documents).await;
    // the Pi vouches for the phone: a record in the Pi's own repo, until deleted
    let vouch = Delegation::new(app.did(), phone.did());
    app.emit(DELEGATION_COLLECTION, "phone", vouch.to_value())
        .await?;

    // docs: begin
    let pi = app.clone();
    app.on_record(move |request: Request, mail: Envelope| {
        let pi = pi.clone();
        async move {
            if pi.speaks_for(&mail.issuer_did, &pi.did()).await {
                let note = Note {
                    text: request.text,
                    asked_by: mail.issuer_did.clone(),
                };
                pi.emit(Note::NSID, &generate_tid(), note.to_value()?)
                    .await?;
            }
            Ok(())
        }
    });
    // docs: end

    app.follow(&phone.did(), Local::of(phone.server())).await?;
    app.follow(&stranger.did(), Local::of(stranger.server()))
        .await?;
    let ask = |who: &PeerApp, rkey: &'static str, text: &str| {
        let who = who.clone();
        let request = Request {
            text: text.to_owned(),
        };
        let record = request.to_value().unwrap();
        async move { who.emit(Request::NSID, rkey, record).await }
    };

    // the phone is delegated: its request is written, in the Pi's repo
    ask(&phone, "ask-1", "water the plants").await?;
    until_written(&app, "water the plants").await;
    let written = vec![("water the plants".to_owned(), phone.did())];
    assert_eq!(notes(&app).await, written);

    // a device nobody delegated does not speak for the Pi, and its request,
    // once the Pi holds it, is not written
    assert!(!app.speaks_for(&stranger.did(), &app.did()).await);
    ask(&stranger, "ask-2", "open the door").await?;
    until_held(&app, &stranger.did(), "ask-2").await;

    // the delegation deleted, the phone speaks for the Pi no more
    app.server()
        .primary()
        .delete_record(DELEGATION_COLLECTION, "phone")
        .await?;
    assert!(!app.speaks_for(&phone.did(), &app.did()).await);
    ask(&phone, "ask-3", "water them again").await?;
    until_held(&app, &phone.did(), "ask-3").await;

    // a handler that wrote would have done so by now
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(notes(&app).await, written);

    for each in [app, phone, stranger] {
        each.close().await;
    }
    Ok(())
}
