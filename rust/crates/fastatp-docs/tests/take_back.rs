//! docs/PEERAPP.md, "A device that serves nothing takes something back": a
//! `did:key` device pushes the proof of a note, then the proof that the
//! note is gone, and the old proof pushed again does not bring it back.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fastatp::app::{Envelope, PeerApp};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::lexicon::Lexicon;
use fastatp::proof::{self, Expect, VerifyError};
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::PeerServer;
use fastatp::storage::Storage;

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.assistant.note")]
struct Note {
    text: String,
}

async fn a_repo() -> Repo {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let did = pen.did_key();
    Repo::create(did, pen, Storage::memory()).await.unwrap()
}

fn a_note(text: &str) -> fastatp::dagcbor::Value {
    let text = text.to_owned();
    Note { text }.to_value().unwrap()
}

// docs: begin
/// Whose path it is: the device's DID, and the path in its repo.
type Whose = (String, String);
/// The last word on it: the rev, and the text, or none.
type Word = (String, Option<String>);

#[derive(Clone, Default)]
struct Ledger(Arc<Mutex<HashMap<Whose, Word>>>);

impl Ledger {
    fn heard(&self, did: String, path: String, rev: String, text: Option<String>) {
        let mut held = self.0.lock().unwrap();
        let last = held.entry((did, path)).or_default();
        if rev > last.0 {
            *last = (rev, text);
        }
    }

    fn listen(&self, app: &PeerApp) {
        let ledger = self.clone();
        app.on_record(move |note: Note, mail: Envelope| {
            let path = format!("{}/{}", mail.collection, mail.rkey);
            ledger.heard(mail.issuer_did, path, mail.rev, Some(note.text));
            async { Ok(()) }
        });
    }

    async fn take_back(&self, proof: &[u8], path: &str) -> Result<(), VerifyError> {
        // KeyResolver reads a did:key; use your app's resolver for other DIDs
        let gone = proof::verify_absent(proof, path, &KeyResolver, Expect::any()).await?;
        self.heard(gone.did, path.to_owned(), gone.rev, None);
        Ok(())
    }
}
// docs: end

impl Ledger {
    fn text(&self, did: &str, path: &str) -> Option<String> {
        let held = self.0.lock().unwrap();
        held.get(&(did.to_owned(), path.to_owned()))?.1.clone()
    }

    async fn until(&self, did: &str, path: &str, text: &str) {
        for _ in 0..500 {
            if self.text(did, path).as_deref() == Some(text) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{path} was never heard");
    }
}

#[tokio::test]
async fn a_note_taken_back_stays_back() -> Result<(), Box<dyn std::error::Error>> {
    let app = PeerApp::new(PeerServer::new(a_repo().await), KeyResolver);
    app.enable_push_intake();
    let ledger = Ledger::default();
    ledger.listen(&app);
    let mut phone = a_repo().await;
    let did = phone.did().to_owned();
    let milk = format!("{}/milk", Note::NSID);

    // the phone serves nothing: it pushes the proof of what it wrote
    phone
        .put_record(Note::NSID, "milk", a_note("buy milk"))
        .await?;
    let written = phone.prove(Note::NSID, "milk")?;
    assert!(app.take_pushed(&written).await?);
    ledger.until(&did, &milk, "buy milk").await;

    // then the proof that it is gone
    phone.delete_record(Note::NSID, "milk").await?;
    let gone = phone.prove_absent(Note::NSID, "milk")?;
    ledger.take_back(&gone, &milk).await?;
    assert_eq!(ledger.text(&did, &milk), None);

    // the first proof is still sound, and pushed again it changes nothing
    assert!(app.take_pushed(&written).await?);
    phone
        .put_record(Note::NSID, "eggs", a_note("buy eggs"))
        .await?;
    assert!(app.take_pushed(&phone.prove(Note::NSID, "eggs")?).await?);
    ledger
        .until(&did, &format!("{}/eggs", Note::NSID), "buy eggs")
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(ledger.text(&did, &milk), None);

    // written again after that, the note is the newer word
    phone
        .put_record(Note::NSID, "milk", a_note("oat milk"))
        .await?;
    assert!(app.take_pushed(&phone.prove(Note::NSID, "milk")?).await?);
    ledger.until(&did, &milk, "oat milk").await;

    app.close().await;
    Ok(())
}
