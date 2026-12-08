//! A host for browser peers: no login, and no secret ever crosses the wire.
//!
//! This is the Rust twin of `examples/hosted_peer/builder.py`, and the
//! same browser client drives it
//! (`node examples/hosted_peer/client.mjs <peers> <shelf> <out_dir>`).
//! Everything here is example code at the edge, made of shipped parts:
//!
//! - a neutral **shelf** ([`DidServer`] with shelf intake) that serves
//!   each user's DID document and continuity chain;
//! - a [`PeerServer`] with a [`BrowserGate`], hosting each user's repo
//!   gated with owner pull: the pen that writes it (read from the chain
//!   head on every knock) and the identity itself (a device speaking for
//!   it through a delegation record) read it back with no capability
//!   record, and everyone else is refused;
//! - two routes of the builder's own:
//!   - `POST /signup?did=` takes a genesis repo CAR, checks it against
//!     the chain head's key **from the shelf**, and hosts it;
//!   - `POST /push-car?did=` takes a pen-signed CAR, checks it against
//!     the current chain head (a `did:web` repo) or the DID's own key (a
//!     `did:key` device repo, hosted on its first push), refuses one
//!     that is not newer than what is held, and replaces the hosted
//!     state.
//!
//! The host never holds a user's pen and never signs for one: every
//! user's repo it hosts is frozen, and every byte of one it serves was
//! signed by a key it does not have. It can drop or delay. It cannot
//! forge. (The one pen it does hold is its own, for its own repo.)
//!
//! That is a promise a reader checks, not one the host is trusted for.
//! Whoever reads a hosted repo verifies its commit under the owner's key
//! (`import_car` with `Import::verify_key`, or a mirror), and
//! every block under that commit is named by its hash. A reader who skips
//! the check is trusting the host by choice.
//!
//! Run: cargo run -p fastatp --example hosted_peer -- 8100 8101 shelf.example
//!
//! A fourth argument is a built browser peer bundle (the directory
//! `scripts/build-wasm.sh` fills) to serve under `/fastatp`.

use std::collections::HashMap;
use std::error::Error;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use fastatp::crypto::{decode_did_key, encode_did_key, AnyPublicKey, Signer, SIGNING_ALGORITHM};
use fastatp::repo::{Import, Repo, RepoError};
use fastatp::resolver::signing_key;
use fastatp::server::{
    BrowserAssets, BrowserGate, DidServer, DidSource, Documents, Hosting, PeerServer, RepoHandle,
};
use fastatp::storage::Storage;
use tokio::net::TcpListener;

/// What the builder runs, and the repos it hosts.
#[derive(Clone)]
struct Builder {
    /// The shelf's documents and chains.
    shelved: Arc<Documents>,
    peers: PeerServer,
    hosted: Arc<Mutex<HashMap<String, RepoHandle>>>,
}

/// The identity's signing key right now, from the head of its shelved
/// chain. It is read again on every use, so a rotation (a longer chain put
/// on the shelf) counts at once and the host never holds on to an old pen.
///
/// The chain is found by the DID's last part, so its head must also be the
/// document of that very DID: a DID of another domain that only ends the
/// same way is not shelved here, and gets no key.
fn head_key(shelved: &Documents, twin_did: &str) -> Option<AnyPublicKey> {
    let slug = twin_did.rsplit(':').next()?;
    // the table is in memory: this future is ready when it is made
    let chain = pollster::block_on(shelved.chain(slug)).ok()??;
    let head = chain.head();
    let named = head.get("id").and_then(|id| id.as_str());
    (named == Some(twin_did)).then(|| signing_key(head).ok())?
}

fn answer(status: StatusCode, body: serde_json::Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    let json = axum::http::HeaderValue::from_static("application/json");
    response
        .headers_mut()
        .insert(axum::http::header::CONTENT_TYPE, json);
    response
}

fn refused(status: StatusCode, error: &str) -> Response {
    answer(status, serde_json::json!({ "error": error }))
}

fn bad_car(error: &RepoError) -> Response {
    let body = serde_json::json!({ "error": "BadCar", "message": error.to_string() });
    answer(StatusCode::BAD_REQUEST, body)
}

/// The `did` a request names in its query, or nothing.
fn did_of(uri: &Uri) -> String {
    let query = uri.query().unwrap_or_default();
    let mut asked = form_urlencoded::parse(query.as_bytes());
    let did = asked.find(|(name, _)| name == "did");
    did.map(|(_, did)| did.into_owned()).unwrap_or_default()
}

impl Builder {
    fn handle(&self, did: &str) -> Option<RepoHandle> {
        let hosted = self.hosted.lock().unwrap_or_else(|p| p.into_inner());
        hosted.get(did).cloned()
    }

    /// Host a repo from the first checkpoint its owner pushed, frozen:
    /// this host never holds the pen.
    async fn host(&self, did: &str, car: &[u8], key: &AnyPublicKey, hosting: Hosting) -> Response {
        let repo = match Repo::from_car(did, car, key, Storage::memory()).await {
            Ok(repo) => repo,
            Err(error) => return bad_car(&error),
        };
        // the server refuses a second repo for one DID: it, and not the
        // look in `hosted` before this, is what makes a repo hosted once
        let Ok(handle) = self.peers.register(repo, hosting).await else {
            return refused(StatusCode::CONFLICT, "AlreadyHosted");
        };
        // the first state is announced like every later one
        if handle.emit_sync().await.is_err() {
            return refused(StatusCode::SERVICE_UNAVAILABLE, "Unavailable");
        }
        let mut hosted = self.hosted.lock().unwrap_or_else(|p| p.into_inner());
        hosted.insert(did.to_owned(), handle);
        answer(StatusCode::CREATED, serde_json::json!({ "hosting": did }))
    }

    /// Connection zero, the host's half: "host this repo I give you".
    async fn signup(&self, twin_did: &str, car: Bytes) -> Response {
        if twin_did.is_empty() {
            return refused(StatusCode::BAD_REQUEST, "MissingDid");
        }
        if self.handle(twin_did).is_some() {
            return refused(StatusCode::CONFLICT, "AlreadyHosted");
        }
        // the chain must be on the shelf first
        let Some(key) = head_key(&self.shelved, twin_did) else {
            return refused(StatusCode::NOT_FOUND, "NotShelved");
        };
        // gated, with owner pull by the chain head's pen: that pen, and
        // the identity through its delegations, read it back; nobody else
        let shelved = self.shelved.clone();
        let hosting = Hosting::gated()
            .owner_rule(move |repo| head_key(&shelved, repo.did()).map(|key| encode_did_key(&key)));
        self.host(twin_did, &car, &key, hosting).await
    }

    /// The example router: pen-signed state in, verified, hosted again.
    async fn push_car(&self, did: &str, car: Bytes) -> Response {
        let held = self.handle(did);
        let key = if did.starts_with("did:key:") {
            // a device's own repo: the DID is its pen
            let Ok(key) = decode_did_key(did) else {
                return refused(StatusCode::BAD_REQUEST, "BadDid");
            };
            if held.is_none() {
                // hosted on its first push, read back by that pen alone
                let hosting = Hosting::gated().owner_pull();
                return self.host(did, &car, &key, hosting).await;
            }
            key
        } else {
            if held.is_none() {
                return refused(StatusCode::NOT_FOUND, "NotHosted");
            }
            let Some(key) = head_key(&self.shelved, did) else {
                return refused(StatusCode::NOT_FOUND, "NotShelved");
            };
            key
        };
        let Some(handle) = held else {
            return refused(StatusCode::NOT_FOUND, "NotHosted");
        };
        // a signed checkpoint can be replayed, and an older one must never
        // roll the hosted state back: the head only moves forward
        let landed = {
            let mut repo = handle.repo_mut().await;
            let held_rev = repo.rev().to_owned();
            let import = Import {
                verify_key: Some(&key),
                newer_than: Some(&held_rev),
                ..Import::default()
            };
            repo.import_car(&car, import)
                .await
                .map(|()| repo.rev().to_owned())
        };
        match landed {
            Ok(rev) => {
                // subscribers learn the new head
                if handle.emit_sync().await.is_err() {
                    return refused(StatusCode::SERVICE_UNAVAILABLE, "Unavailable");
                }
                answer(StatusCode::OK, serde_json::json!({ "accepted": rev }))
            }
            Err(error @ RepoError::StaleCheckpoint { .. }) => {
                let body = serde_json::json!({ "error": "Stale", "message": error.to_string() });
                answer(StatusCode::CONFLICT, body)
            }
            Err(error) => bad_car(&error),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let shelf_port: u16 = args.next().as_deref().unwrap_or("8100").parse()?;
    let peer_port: u16 = args.next().as_deref().unwrap_or("8101").parse()?;
    let domain = args.next().unwrap_or_else(|| "shelf.example".into());

    // the shelf: documents and chains, and intake for new ones
    let shelved = Arc::new(Documents::new());
    let shelf = DidServer::new(domain.as_str(), shelved.clone()).shelf(shelved.clone());

    // the peer server's own repo is the builder's, signed by the builder
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let own = Repo::create(format!("did:web:{domain}"), pen, Storage::memory()).await?;
    let peers = PeerServer::builder(own)
        .browser_gate(BrowserGate::new())
        .build();

    let builder = Builder {
        shelved,
        peers: peers.clone(),
        hosted: Arc::default(),
    };
    let (signing_up, pushing) = (builder.clone(), builder);
    let mut peer_routes =
        peers
            .router()
            .route(
                "/signup",
                post(move |uri: Uri, car: Bytes| async move {
                    signing_up.signup(&did_of(&uri), car).await
                }),
            )
            .route(
                "/push-car",
                post(move |uri: Uri, car: Bytes| async move {
                    pushing.push_car(&did_of(&uri), car).await
                }),
            );
    // the page loads the browser peer from the host it talks to: a bundle
    // built from another release than this crate is refused here, at start
    if let Some(bundle) = args.next() {
        peer_routes = peer_routes.nest_service("/fastatp", BrowserAssets::load(bundle)?.router());
    }

    let shelf_listener = TcpListener::bind(("127.0.0.1", shelf_port)).await?;
    let peer_listener = TcpListener::bind(("127.0.0.1", peer_port)).await?;
    // one line a caller can wait for: both are listening
    println!(
        "{}",
        serde_json::json!({
            "shelf": format!("http://{}", shelf_listener.local_addr()?),
            "peers": format!("http://{}", peer_listener.local_addr()?),
        })
    );
    let shelf = tokio::spawn(async move { axum::serve(shelf_listener, shelf.router()).await });
    let peers = tokio::spawn(async move { axum::serve(peer_listener, peer_routes).await });
    tokio::select! {
        ended = shelf => ended??,
        ended = peers => ended??,
    }
    Ok(())
}
