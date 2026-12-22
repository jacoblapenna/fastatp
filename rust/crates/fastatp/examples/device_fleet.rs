//! A backend hosts its devices' DIDs and repos, privately, from shipped
//! parts: the Rust twin of `examples/device_fleet/fleet.py`.
//!
//! A fleet of native devices each mints its own identity and pen; one
//! backend serves their DID documents and hosts their repos, on a network
//! only the fleet reaches. The backend never holds a device's pen and never
//! signs for one.
//!
//! - The **shelf** ([`DidServer`] with the shelf intake on) takes each
//!   device's self-certifying chain and serves its twin-only DID,
//!   `did:web:<backend's private name>:<slug>`, and the chain beside it.
//! - The **host** ([`PeerServer`]) hosts each device's repo, frozen, from
//!   the full CAR the device pushes to its [`RepoIntake`], which checks it
//!   against the device's current chain head on the shelf and refuses an
//!   older checkpoint.
//! - A **device** mints its chain (twin-only), shelves it, writes its repo
//!   with its own pen, pushes it, and rotates by adding a page and shelving
//!   the longer chain.
//! - A **follower** resolves a device's DID, checked against its chain, and
//!   follows its repo at the backend.
//!
//! The private network is a carrier only: every document is checked
//! against its chain, and every repo against the pen its chain names. What
//! this still writes by hand is listed in `examples/device_fleet/README.md`.
//!
//! `cargo run --example device_fleet --features http,axum` runs the demo on
//! 127.0.0.1, which stands in for the fleet's network; `cargo test` runs it
//! too.

use std::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use fastatp::app::PeerApp;
use fastatp::crypto::{AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::did::{rotation_key_hash, shelve_chain, Chain, DocumentBuilder};
use fastatp::repo::Repo;
use fastatp::resolver::{signing_key, ContinuityResolver, HttpFetch, Resolver, WebResolver};
use fastatp::server::{
    DidServer, Documents, PeerServer, RepoIntake, REPO_INTAKE_PATH, SHELF_INTAKE_PATH,
};
use fastatp::source::WebSocketSource;
use fastatp::storage::Storage;
use tokio::net::TcpListener;

const PUSH_PATH: &str = REPO_INTAKE_PATH;
const READING: &str = "com.example.fleet.reading";

/// The fleet's backend: the host of its devices' repos.
#[derive(Clone)]
struct Backend {
    host: PeerServer,
}

impl Backend {
    /// The devices whose repos the backend hosts (not its own).
    fn hosted(&self) -> Vec<String> {
        let own = self.host.primary().did().to_owned();
        let hosts = self.host.hosts().into_iter();
        hosts.filter(|did| *did != own).collect()
    }
}

/// The `?did=` value for `did`: a `did:web` may hold a `%`.
fn query_did(did: &str) -> String {
    form_urlencoded::byte_serialize(did.as_bytes()).collect()
}

/// A backend for `domain`, its name on the fleet's network as a `did:web`
/// writes it, and the router that serves it.
async fn backend(domain: &str) -> Result<(Backend, axum::Router), Box<dyn Error>> {
    let shelved = Arc::new(Documents::new());
    let shelf = Arc::new(DidServer::new(domain, shelved.clone()).shelf(shelved.clone()));
    // the backend is a peer too, with its own DID and pen: it signs only
    // its own repo
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let own = Repo::create(format!("did:web:{domain}"), pen, Storage::memory()).await?;
    // each device pushes its whole repo here, checked against its chain on
    // the shelf; the repos are public to the fleet's network
    let intake = RepoIntake::new(shelved).public();
    let host = PeerServer::builder(own).repo_intake(intake).build();
    let backend = Backend { host: host.clone() };
    // the shelf answers its own paths; the host answers everything else
    let router = axum::Router::new()
        .route("/{slug}/did.json", shelf_route(&shelf))
        .route("/{slug}/chain.json", shelf_route(&shelf))
        .route(SHELF_INTAKE_PATH, shelf_route(&shelf))
        .fallback_service(host.router());
    Ok((backend, router))
}

/// The shelf as a route of the backend's one router.
fn shelf_route(shelf: &Arc<DidServer>) -> axum::routing::MethodRouter {
    let shelf = shelf.clone();
    axum::routing::any(move |incoming: axum::extract::Request| {
        let shelf = shelf.clone();
        async move {
            let uri = incoming.uri().clone();
            let method = incoming.method().clone();
            let body = axum::body::to_bytes(incoming.into_body(), 1 << 20)
                .await
                .unwrap_or_default();
            let mut request = match method {
                axum::http::Method::POST => {
                    fastatp::server::Request::post(uri.path(), body.to_vec())
                }
                _ => fastatp::server::Request::get(uri.path()),
            };
            // the shelf answers any other method with its own 405
            if !matches!(method, axum::http::Method::GET | axum::http::Method::POST) {
                request.method = fastatp::server::Method::Other;
            }
            let answer = shelf.handle(request).await;
            let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut response = (status, answer.body).into_response();
            for (name, value) in answer.headers {
                if let Ok(value) = axum::http::HeaderValue::from_str(&value) {
                    response.headers_mut().insert(name, value);
                }
            }
            response
        }
    })
}

/// A native device: its own pen, its own chain, its own repo.
struct Device {
    rotation_key: AnyPrivateKey,
    chain: Chain,
    repo: Repo,
}

impl Device {
    /// Mint a twin-only identity under the backend's name.
    async fn mint(domain: &str) -> Result<Device, Box<dyn Error>> {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let rotation_key = AnyPrivateKey::generate(ROTATION_ALGORITHM);
        let next = [rotation_key_hash(&rotation_key.public_key())];
        let chain = Chain::create(domain, &pen.multikey(), &next, false)?;
        let repo = Repo::create(chain.twin_did()?, pen, Storage::memory()).await?;
        Ok(Device {
            rotation_key,
            chain,
            repo,
        })
    }

    fn did(&self) -> String {
        self.repo.did().to_owned()
    }

    /// Hand the backend this device's chain (again after a rotation).
    async fn shelve(&self, base: &str) -> Result<(), Box<dyn Error>> {
        shelve_chain(base, &self.chain).await?;
        Ok(())
    }

    /// Hand the backend this device's whole repo, signed by its pen.
    async fn push(&self, base: &str) -> Result<(), Box<dyn Error>> {
        let url = format!("{base}{PUSH_PATH}?did={}", query_did(&self.did()));
        let car = self.repo.export_car()?;
        let answer = reqwest::Client::new().post(url).body(car).send().await?;
        answer.error_for_status()?;
        Ok(())
    }

    /// A new pen: a page naming it, signed by the rotation key, shelved;
    /// then the head re-signed under it and pushed.
    async fn rotate(&mut self, base: &str) -> Result<(), Box<dyn Error>> {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let following = AnyPrivateKey::generate(ROTATION_ALGORITHM);
        let page = DocumentBuilder::with_multikey(self.did(), pen.multikey())
            .next_rotation_key_hashes([rotation_key_hash(&following.public_key())])
            .build()?;
        self.chain.append(page, &self.rotation_key)?;
        self.rotation_key = following;
        self.shelve(base).await?;
        self.repo.set_signer(Some(pen));
        self.repo.recommit().await?;
        self.push(base).await?;
        Ok(())
    }
}

/// A reading as a record: its `$type` is what a follower's handler is
/// registered under.
fn reading(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(READING)),
        ("text", Value::from(text)),
    ])
}

/// A follower's resolver. A device's DID is self-certifying (its slug is a
/// hash of its chain's first page), so the continuity resolver fetches the
/// chain beside the document and refuses a document that is not that
/// chain's head. Uncached here, so the demo sees a rotation at once.
fn checking() -> Result<ContinuityResolver, Box<dyn Error>> {
    let documents = WebResolver::new(HttpFetch::new()?).cache_size(0);
    Ok(ContinuityResolver::new(documents, HttpFetch::new()?)) // strict, the default
}

/// What the demo saw.
struct Summary {
    devices: Vec<String>,
    hosted: Vec<String>,
    heard: Vec<String>,
    rotated: bool,
    foreign_push: u16,
}

async fn run() -> Result<Summary, Box<dyn Error>> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let domain = format!("localhost%3A{port}");
    let base = format!("http://localhost:{port}");
    let (backend, router) = backend(&domain).await?;
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    let mut pump = Device::mint(&domain).await?;
    let valve = Device::mint(&domain).await?;
    for device in [&mut pump] {
        let up = reading("up");
        device.repo.put_record(READING, "boot", up).await?;
    }
    for device in [&pump, &valve] {
        device.shelve(&base).await?;
        device.push(&base).await?;
    }

    // a follower resolves the pump, checked against its chain, and follows
    // it at the backend: the document names no service (a twin-only
    // document cannot), so the backend's firehose is the fleet's convention
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let own = Repo::create("did:web:follower.test", pen, Storage::memory()).await?;
    let follower = PeerApp::new(PeerServer::new(own), checking()?);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let seen = heard.clone();
    follower.on(READING, move |mail| {
        let seen = seen.clone();
        async move {
            if let Some(text) = mail.record.get("text").and_then(Value::as_str) {
                seen.lock().unwrap().push(text.to_owned());
            }
            Ok(())
        }
    });
    let firehose = format!(
        "ws://localhost:{port}/xrpc/com.atproto.sync.subscribeRepos?did={}",
        query_did(&pump.did())
    );
    follower
        .follow(&pump.did(), WebSocketSource::new(firehose))
        .await?;
    let heard_it = |text: &'static str| {
        let heard = heard.clone();
        move || heard.lock().unwrap().iter().any(|held| held == text)
    };
    for attempt in 0.. {
        let reading = reading("1 bar");
        pump.repo.put_record(READING, "t1", reading).await?;
        pump.push(&base).await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        if heard_it("1 bar")() || attempt == 100 {
            break;
        }
    }

    // the pump rotates; the follower carries on, checked again
    let old_pen = signing_key(&checking()?.resolve(&pump.did()).await?)?;
    pump.rotate(&base).await?;
    let new_pen = signing_key(&checking()?.resolve(&pump.did()).await?)?;
    let reading = reading("2 bar");
    pump.repo.put_record(READING, "t2", reading).await?;
    pump.push(&base).await?;
    let after = heard_it("2 bar");
    for _ in 0..200 {
        if after() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // another device's checkpoint does not verify under the pump's pen
    let url = format!("{base}{PUSH_PATH}?did={}", query_did(&pump.did()));
    let foreign = reqwest::Client::new()
        .post(url)
        .body(valve.repo.export_car()?)
        .send()
        .await?;

    let hosted = backend.hosted();
    let summary = Summary {
        devices: vec![pump.did(), valve.did()],
        hosted,
        heard: heard.lock().unwrap().clone(),
        rotated: old_pen != new_pen,
        foreign_push: foreign.status().as_u16(),
    };
    follower.close().await;
    serving.abort();
    Ok(summary)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let summary = run().await?;
    println!("devices: {:?}", summary.devices);
    println!("hosted: {:?}", summary.hosted);
    println!("heard: {:?}", summary.heard);
    println!("rotated: {}", summary.rotated);
    println!("foreign push: {}", summary.foreign_push);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "multi_thread")]
    async fn a_backend_hosts_its_devices_dids_and_repos() {
        let summary = super::run().await.unwrap();
        let mut devices = summary.devices.clone();
        devices.sort();
        assert!(summary
            .devices
            .iter()
            .all(|did| did.starts_with("did:web:localhost%3A")));
        assert_eq!(summary.hosted, devices);
        // what one #sync brings reaches the handlers in no set order; the
        // reading written after the rotation comes last
        assert!(["up", "1 bar"]
            .iter()
            .all(|text| summary.heard.iter().any(|heard| heard == text)));
        assert_eq!(summary.heard.last().map(String::as_str), Some("2 bar"));
        assert!(summary.rotated);
        assert_eq!(summary.foreign_push, 400);
    }
}
