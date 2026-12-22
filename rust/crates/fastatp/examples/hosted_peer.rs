//! A host for browser peers: no login, and no secret ever crosses the wire.
//!
//! This is the Rust twin of `examples/hosted_peer/builder.py`, and the
//! same browser client drives it
//! (`node examples/hosted_peer/client.mjs <peers> <shelf> <out_dir>`).
//! Everything here is example code at the edge, made of shipped parts:
//!
//! - a neutral **shelf** ([`DidServer`] with shelf intake) that serves
//!   each user's DID document and continuity chain;
//! - a [`PeerServer`] with a [`BrowserGate`], so a browser's pen is named
//!   by a signed knock and never a login;
//! - a [`RepoIntake`] on that server: `POST /push-car?did=` takes a
//!   peer's whole pen-signed repo as a CAR. The library checks every push
//!   (signed by the key the shelved chain head names now, or the key a
//!   `did:key` is; for the right DID; newer than what is held, so a
//!   replay never rolls the repo back), hosts the repo on its first push,
//!   frozen and gated with owner pull, and announces every landed push.
//!   The first push of an identity's genesis repo is its sign-up.
//!
//! The one thing the builder writes is its rule, which says which DIDs
//! this host keeps repos for: its own shelf's identities, and the devices
//! those identities delegate to. Anything else is refused, so the host is
//! nobody's free storage.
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

use std::error::Error;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use fastatp::authz::live_delegations;
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::repo::Repo;
use fastatp::server::{
    AcceptPush, BrowserAssets, BrowserGate, DidServer, DidSource, Documents, PeerServer, Push,
    RepoIntake,
};
use fastatp::storage::Storage;
use fastatp::BoxFuture;
use tokio::net::TcpListener;

/// The builder's rule: an identity on this shelf, or a device that an
/// identity on this shelf delegates to. Only an identity's own repo speaks
/// for it: a device's repo is hosted here too, and what it delegates
/// admits nobody.
struct Ours {
    server: Arc<OnceLock<PeerServer>>,
    shelf: Arc<Documents>,
}

impl Ours {
    /// `did` is an identity on this shelf: its chain's head names it.
    async fn shelved(&self, did: &str) -> bool {
        let Some(slug) = did
            .strip_prefix("did:web:")
            .and_then(|rest| rest.rsplit(':').next())
        else {
            return false;
        };
        match self.shelf.chain(slug).await {
            Ok(Some(chain)) => chain.head().get("id").and_then(|id| id.as_str()) == Some(did),
            _ => false,
        }
    }
}

impl AcceptPush for Ours {
    fn accept<'a>(&'a self, push: &'a Push) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            if push.shelved {
                return true;
            }
            let Some(server) = self.server.get() else {
                return false;
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_micros() as i64);
            for did in server.hosts() {
                if !self.shelved(&did).await {
                    continue;
                }
                let Some(handle) = server.hosted(&did).await else {
                    continue;
                };
                let repo = handle.repo().await;
                if live_delegations(&repo, now, Some(&did)).contains_key(&push.did) {
                    return true;
                }
            }
            false
        })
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

    // the rule reads the server it is installed on, made just below
    let server = Arc::new(OnceLock::new());
    let intake = RepoIntake::new(shelved.clone()).accept(Ours {
        server: server.clone(),
        shelf: shelved,
    });

    // the peer server's own repo is the builder's, signed by the builder
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let own = Repo::create(format!("did:web:{domain}"), pen, Storage::memory()).await?;
    let peers = PeerServer::builder(own)
        .browser_gate(BrowserGate::new())
        .repo_intake(intake)
        .build();
    let _ = server.set(peers.clone());

    let mut peer_routes = peers.router();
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
