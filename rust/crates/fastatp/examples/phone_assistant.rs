//! A phone operates an assistant on a Pi at home: the Rust twin of
//! `examples/phone_assistant/assistant.py`.
//!
//! The Pi holds the assistant's pen and never hands it out. A device asks by
//! writing a request in its own repo, signed with its own pen; the Pi acts
//! only when the device speaks for it, which is a delegation record in the
//! Pi's own repo. Deleting that record revokes the device: absence is
//! revocation.
//!
//! - A **phone** serves nothing: a `did:key` with a repo in memory, which
//!   pushes each request's proof to the Pi (push intake).
//! - A **laptop** serves its repo: a `did:web` on the home network, which
//!   the Pi follows while it is delegated (`follow_delegates`).
//!
//! Following decides only what the Pi hears, and `speaks_for` decides what
//! it acts on, at the moment each request arrives. Deleting a delegation
//! ends the laptop's follow at once; one that expires without being
//! deleted ends it at the next change to the delegations, but `speaks_for`
//! refuses the laptop from the moment it expires.
//!
//! The Pi's handler is the same for both: one `on` and one `if`. The
//! records (`com.example.assistant.*`) are the example's own schema.
//!
//! `cargo run --example phone_assistant --features http,axum` runs the demo
//! on 127.0.0.1, which stands in for the home network; `cargo test` runs it
//! too.

use std::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastatp::app::{push_proof, PeerApp, PUSH_INTAKE_PATH};
use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::repo::Repo;
use fastatp::resolver::{ContinuityResolver, HttpFetch, WebResolver};
use fastatp::server::{Documents, PeerServer};
use fastatp::storage::Storage;
use fastatp::tid::generate_tid;
use tokio::net::TcpListener;

const ASK: &str = "com.example.assistant.ask";
const DONE: &str = "com.example.assistant.done";

/// What a device asks the assistant to do.
fn ask(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(ASK)),
        ("text", Value::from(text)),
    ])
}

/// The Pi: its own pen, an app that hears its devices, and the handler
/// that acts for the ones that speak for it. Answers the app and the
/// writers it refused.
async fn home_assistant() -> Result<(PeerApp, Arc<Mutex<Vec<String>>>), Box<dyn Error>> {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let repo = Repo::create(pen.did_key(), pen, Storage::memory()).await?;
    let resolver = ContinuityResolver::new(WebResolver::new(HttpFetch::new()?), HttpFetch::new()?)
        .strict(true);
    let pi = PeerApp::new(PeerServer::new(repo), resolver);
    let refused = Arc::new(Mutex::new(Vec::new()));

    let (me, turned_away) = (pi.clone(), refused.clone());
    pi.on(ASK, move |mail| {
        let (pi, refused) = (me.clone(), turned_away.clone());
        async move {
            if pi.speaks_for(&mail.issuer_did, &pi.did()).await {
                let text = mail
                    .record
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let done = Value::map(vec![
                    ("$type", Value::from(DONE)),
                    ("text", Value::from(format!("done: {text}"))),
                    ("asked_by", Value::from(mail.issuer_did.clone())),
                ]);
                pi.emit(DONE, &generate_tid(), done).await?;
            } else {
                refused.lock().unwrap().push(mail.issuer_did.clone());
            }
            Ok(())
        }
    });

    pi.enable_push_intake(); // the phone, which serves nothing, pushes
    pi.follow_delegates().await?; // the laptop, which serves its repo, is followed
    Ok((pi, refused))
}

/// A device that serves nothing: a `did:key` and a repo in memory.
struct Phone {
    repo: Repo,
}

impl Phone {
    async fn mint() -> Result<Phone, Box<dyn Error>> {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let repo = Repo::create(pen.did_key(), pen, Storage::memory()).await?;
        Ok(Phone { repo })
    }

    fn did(&self) -> String {
        self.repo.did().to_owned()
    }

    /// Write the request in its own repo, and push its proof to the Pi.
    async fn ask(&mut self, pi_url: &str, text: &str) -> Result<(), Box<dyn Error>> {
        let rkey = generate_tid();
        self.repo.put_record(ASK, &rkey, ask(text)).await?;
        let proof = self.repo.prove(ASK, &rkey)?;
        push_proof(&format!("{pi_url}{PUSH_INTAKE_PATH}"), &proof).await?;
        Ok(())
    }
}

/// A device that serves its repo: a `did:web` on the home network, serving
/// its own DID document, which names where its repo is.
async fn laptop(port: u16) -> Result<(String, PeerServer), Box<dyn Error>> {
    let identity = Identity::builder()
        .domain(format!("localhost%3A{port}"))
        // the demo's laptop lasts as long as the process; give a
        // `state_dir` to keep one
        .ephemeral_ok(true)
        .bootstrap()
        .await?;
    let document = identity
        .document_builder()?
        .pds_endpoint(format!("http://localhost:{port}"))
        .build()?;
    let documents = Arc::new(Documents::new());
    documents.publish_with(&identity, document)?;
    let repo = Repo::open(
        identity.did(),
        Some(identity.signer().clone()),
        identity.storage().clone(),
    )
    .await?;
    let server = PeerServer::builder(repo)
        .identity_documents(documents)
        .build();
    Ok((identity.did().to_owned(), server))
}

/// What the Pi wrote back to `did`.
async fn answered(pi: &PeerApp, did: &str) -> Vec<String> {
    let held = pi.server().primary();
    let repo = held.repo().await;
    let mut texts = Vec::new();
    for (rkey, _) in repo.list_records(DONE) {
        let Ok(Some(done)) = repo.get_record(DONE, &rkey) else {
            continue;
        };
        if done.get("asked_by").and_then(Value::as_str) == Some(did) {
            let text = done.get("text").and_then(Value::as_str).unwrap_or_default();
            texts.push(text.to_owned());
        }
    }
    texts
}

/// Wait for `done` to hold, for at most ten seconds.
async fn until<F, Fut>(what: &str, done: F) -> Result<(), Box<dyn Error>>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..500 {
        if done().await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(format!("timed out waiting for {what}").into())
}

/// What the demo saw.
struct Summary {
    phone: Vec<String>,
    laptop: Vec<String>,
    refused: Vec<String>,
    laptop_followed: bool,
    phone_did: String,
}

/// The Pi, a phone and a laptop: both devices ask and are answered, and
/// once removed, neither is.
async fn run() -> Result<Summary, Box<dyn Error>> {
    let (pi_listener, laptop_listener) = (
        TcpListener::bind("127.0.0.1:0").await?,
        TcpListener::bind("127.0.0.1:0").await?,
    );
    let pi_url = format!("http://{}", pi_listener.local_addr()?);
    let (pi, refused) = home_assistant().await?;
    let (computer, computer_server) = laptop(laptop_listener.local_addr()?.port()).await?;
    let mut phone = Phone::mint().await?;
    let (pi_router, laptop_router) = (pi.router(), computer_server.clone().router());
    let serving = [
        tokio::spawn(async move { axum::serve(pi_listener, pi_router).await }),
        tokio::spawn(async move { axum::serve(laptop_listener, laptop_router).await }),
    ];

    // each device is added by one record in the Pi's own repo
    for (rkey, device) in [("phone", phone.did()), ("laptop", computer.clone())] {
        let vouch = Delegation::new(pi.did(), device);
        pi.emit(DELEGATION_COLLECTION, rkey, vouch.to_value())
            .await?;
    }
    until("the laptop to be followed", || async {
        pi.following().contains(&computer)
    })
    .await?;

    // the phone pushes its request; the laptop writes its own, and the Pi,
    // following it, hears what it writes next
    phone.ask(&pi_url, "water the plants").await?;
    until("the phone's answer", || async {
        !answered(&pi, &phone.did()).await.is_empty()
    })
    .await?;
    for attempt in 0.. {
        if !answered(&pi, &computer).await.is_empty() {
            break;
        }
        if attempt == 100 {
            return Err("the laptop's request was never answered".into());
        }
        let request = ask("lights off");
        computer_server
            .primary()
            .put_record(ASK, &generate_tid(), request)
            .await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // removing a device is deleting its delegation
    let own = pi.server().primary();
    own.delete_record(DELEGATION_COLLECTION, "phone").await?;
    phone.ask(&pi_url, "unlock the door").await?;
    let phone_did = phone.did();
    until("the phone to be refused", || async {
        refused.lock().unwrap().contains(&phone_did)
    })
    .await?;
    own.delete_record(DELEGATION_COLLECTION, "laptop").await?;
    until("the laptop to be let go", || async {
        !pi.following().contains(&computer)
    })
    .await?;

    let mut laptop_answers = answered(&pi, &computer).await;
    laptop_answers.dedup();
    let summary = Summary {
        phone: answered(&pi, &phone_did).await,
        laptop: laptop_answers,
        refused: refused.lock().unwrap().clone(),
        laptop_followed: pi.following().contains(&computer),
        phone_did,
    };
    pi.close().await;
    for task in serving {
        task.abort();
    }
    Ok(summary)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let summary = run().await?;
    println!("phone {}: {:?}", summary.phone_did, summary.phone);
    println!("laptop: {:?}", summary.laptop);
    println!("refused: {:?}", summary.refused);
    println!("laptop followed: {}", summary.laptop_followed);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "multi_thread")]
    async fn a_phone_and_a_laptop_operate_the_assistant_until_removed() {
        let summary = super::run().await.unwrap();
        assert_eq!(summary.phone, ["done: water the plants"]);
        assert_eq!(summary.laptop, ["done: lights off"]);
        assert_eq!(summary.refused, std::slice::from_ref(&summary.phone_did));
        assert!(!summary.laptop_followed);
    }
}
