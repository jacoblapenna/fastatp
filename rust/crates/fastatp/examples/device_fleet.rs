//! A fleet of devices as a mesh: each serves its own repo, one backend
//! serves their DIDs. The Rust twin of `examples/device_fleet/fleet.py`.
//!
//! A fleet of native devices each mints its own identity and pen, and
//! serves its own repo, on a network only the fleet reaches. One backend
//! serves every device's DID document under its own name, and nothing
//! else: it holds no device's pen, keeps no device's repo, and signs for
//! nobody.
//!
//! - The **shelf** ([`DidServer`] with the shelf intake on) takes each
//!   device's self-certifying chain and serves its DID,
//!   `did:web:<backend's private name>:<slug>`, and the chain beside it.
//! - A **device** is a shelved [`Identity`]: its chain names where its own
//!   repo is served (an `#atproto_pds` service), it shelves the chain,
//!   serves its repo itself, and rotates by turning a page and shelving
//!   the longer chain.
//! - Devices find **each other** from a DID alone
//!   ([`PeerApp::follow_resolved`]): the document, checked against its
//!   chain, says where the repo is. Here the valve follows the pump.
//! - The backend's **hub** delegates to each device (a record in its own
//!   repo) and follows every device it delegates to
//!   ([`PeerApp::follow_delegates`]).
//!
//! The private network is a carrier only: every document is checked
//! against its chain, and every repo against the pen its chain names.
//!
//! `cargo run --example device_fleet --features http,axum` runs the demo on
//! 127.0.0.1, which stands in for the fleet's network; `cargo test` runs it
//! too.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastatp::app::PeerApp;
use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
use fastatp::crypto::{
    encode_did_key, AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp::dagcbor::Value;
use fastatp::did::Service;
use fastatp::identity::Identity;
use fastatp::repo::Repo;
use fastatp::resolver::{signing_key, ContinuityResolver, HttpFetch, Resolver, WebResolver};
use fastatp::server::{DidServer, DidSource, Documents, PeerServer};
use fastatp::storage::Storage;
use tokio::net::TcpListener;

const READING: &str = "com.example.fleet.reading";

/// The fleet's backend: the shelf of its devices' DIDs, and the router
/// that serves it. It serves documents and chains, and no repo.
fn backend(domain: &str) -> (Arc<Documents>, axum::Router) {
    let shelved = Arc::new(Documents::new());
    let shelf = DidServer::new(domain, shelved.clone()).shelf(shelved.clone());
    (shelved, shelf.router())
}

/// Every peer's resolver here. A device's DID is self-certifying (its slug
/// is a hash of its chain's first page), so the continuity resolver
/// fetches the chain beside the document and refuses a document that is
/// not that chain's head. Uncached, so the demo sees a rotation at once.
fn checking() -> Result<ContinuityResolver, Box<dyn Error>> {
    let documents = WebResolver::new(HttpFetch::new()?).cache_size(0);
    Ok(ContinuityResolver::new(documents, HttpFetch::new()?)) // strict, the default
}

/// A native device: its own pen, its own chain, its own repo, served by
/// itself.
struct Device {
    identity: Identity,
    rotation_key: AnyPrivateKey, // cold: a real device keeps it off the box
    server: PeerServer,
    listener: Option<TcpListener>,
}

impl Device {
    /// Mint a shelved identity under the backend's name, whose chain names
    /// where this device serves its repo.
    async fn mint(domain: &str) -> Result<Device, Box<dyn Error>> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let repo_at = Service::new(
            "#atproto_pds",
            "AtprotoPersonalDataServer",
            format!("http://localhost:{port}"),
        );
        let mut identity = Identity::builder()
            .domain(domain)
            .ephemeral_ok(true) // a demo: a real device keeps a state_dir
            .shelved(true)
            .services([repo_at])
            .bootstrap()
            .await?;
        let rotation_key = identity
            .take_rotation_private_key()
            .ok_or("a minted identity holds its rotation key")?;
        let signer = identity.signer().clone();
        let repo = Repo::open(identity.did(), Some(signer), identity.storage().clone()).await?;
        Ok(Device {
            identity,
            rotation_key,
            server: PeerServer::new(repo),
            listener: Some(listener),
        })
    }

    fn did(&self) -> String {
        self.identity.did().to_owned()
    }

    /// Serve this device's repo on its own address.
    fn serve(&mut self) -> tokio::task::JoinHandle<std::io::Result<()>> {
        let listener = self.listener.take().expect("served once");
        let router = self.server.clone().router();
        tokio::spawn(async move { axum::serve(listener, router).await })
    }

    async fn report(&self, rkey: &str, text: &str) -> Result<(), Box<dyn Error>> {
        let reading = Value::map(vec![
            ("$type", Value::from(READING)),
            ("text", Value::from(text)),
        ]);
        self.server
            .primary()
            .put_record(READING, rkey, reading)
            .await?;
        Ok(())
    }

    /// A new pen: a page naming it, signed by the rotation key, and the
    /// longer chain shelved. The identity re-signs its repo head; the repo
    /// the device serves is told of the new pen too, since in Rust it is a
    /// repo of its own over the same storage.
    async fn rotate(&mut self, shelf: &str) -> Result<(), Box<dyn Error>> {
        let following = AnyPrivateKey::generate(ROTATION_ALGORITHM);
        let next = [encode_did_key(&following.public_key())];
        let pen = Signer::generate(SIGNING_ALGORITHM);
        self.identity
            .rotate(pen.clone(), &self.rotation_key, &next)
            .await?;
        self.rotation_key = following;
        self.identity.shelve_to(shelf).await?;
        self.server.primary().repo_mut().await.set_signer(Some(pen));
        Ok(())
    }
}

/// A peer app that keeps the text of each reading it hears, by device.
fn hearing(app: &PeerApp) -> Arc<Mutex<Vec<(String, String)>>> {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let seen = heard.clone();
    app.on(READING, move |mail| {
        let seen = seen.clone();
        async move {
            if let Some(text) = mail.record.get("text").and_then(Value::as_str) {
                seen.lock()
                    .unwrap()
                    .push((mail.issuer_did.clone(), text.to_owned()));
            }
            Ok(())
        }
    });
    heard
}

/// What the demo saw.
struct Summary {
    devices: Vec<String>,
    shelved: Vec<String>,
    valve_heard: Vec<String>,
    hub_heard: Vec<String>,
    rotated: bool,
    push: u16,
}

async fn run() -> Result<Summary, Box<dyn Error>> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let domain = format!("localhost%3A{port}");
    let shelf_at = format!("http://localhost:{port}");
    let (shelved, router) = backend(&domain);
    let mut serving = vec![tokio::spawn(
        async move { axum::serve(listener, router).await },
    )];

    let mut pump = Device::mint(&domain).await?;
    let mut valve = Device::mint(&domain).await?;
    for device in [&mut pump, &mut valve] {
        device.identity.shelve_to(&shelf_at).await?;
        device.report("boot", "up").await?;
        serving.push(device.serve());
    }

    // the valve hears the pump: a mesh peer finds another from its DID
    let valve_app = PeerApp::new(valve.server.clone(), checking()?);
    let at_the_valve = hearing(&valve_app);
    valve_app.follow_resolved(&pump.did()).await?; // no address given: the DID says where

    // the hub is the backend's own peer: it signs only its own repo, where a
    // delegation names each device, and it follows every one of them
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let own = Repo::create(format!("did:web:{domain}"), pen, Storage::memory()).await?;
    let hub = PeerApp::new(PeerServer::new(own), checking()?);
    let at_the_hub = hearing(&hub);
    hub.follow_delegates().await?;
    for (name, device) in [("pump", &pump), ("valve", &valve)] {
        let vouch = Delegation::new(hub.did(), device.did());
        hub.emit(DELEGATION_COLLECTION, name, vouch.to_value())
            .await?;
    }

    let devices: BTreeSet<String> = [pump.did(), valve.did()].into();
    let texts = |heard: &Arc<Mutex<Vec<(String, String)>>>, from: &str| -> Vec<String> {
        let heard = heard.lock().unwrap();
        heard
            .iter()
            .filter(|(did, _)| did == from)
            .map(|(_, text)| text.clone())
            .collect()
    };
    let issuers = |heard: &Arc<Mutex<Vec<(String, String)>>>| -> BTreeSet<String> {
        heard
            .lock()
            .unwrap()
            .iter()
            .map(|(did, _)| did.clone())
            .collect()
    };
    for _ in 0..100 {
        if !texts(&at_the_valve, &pump.did()).is_empty() && issuers(&at_the_hub) == devices {
            break;
        }
        pump.report("t1", "1 bar").await?;
        valve.report("v1", "open").await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // the pump rotates: a new pen, the longer chain shelved; the valve
    // carries on, the pump's document checked again against its chain
    let old_pen = signing_key(&checking()?.resolve(&pump.did()).await?)?;
    pump.rotate(&shelf_at).await?;
    pump.report("t2", "2 bar").await?;
    for _ in 0..200 {
        if texts(&at_the_valve, &pump.did())
            .iter()
            .any(|text| text == "2 bar")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let new_pen = signing_key(&checking()?.resolve(&pump.did()).await?)?;

    // the backend serves documents and chains, and takes in no repo
    let push = reqwest::Client::new()
        .post(format!("{shelf_at}/push-car"))
        .body(Vec::new())
        .send()
        .await?
        .status()
        .as_u16();

    // the shelf serves each device's chain, under the slug its DID ends in
    let mut on_shelf = Vec::new();
    for did in &devices {
        let slug = did.rsplit(':').next().unwrap_or_default();
        if let Some(chain) = shelved.chain(slug).await? {
            on_shelf.push(chain.twin_did()?);
        }
    }
    let summary = Summary {
        devices: vec![pump.did(), valve.did()],
        shelved: on_shelf,
        valve_heard: texts(&at_the_valve, &pump.did()),
        hub_heard: issuers(&at_the_hub).into_iter().collect(),
        rotated: old_pen != new_pen,
        push,
    };
    valve_app.close().await;
    hub.close().await;
    for task in serving {
        task.abort();
    }
    Ok(summary)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let summary = run().await?;
    println!("devices: {:?}", summary.devices);
    println!("shelved: {:?}", summary.shelved);
    println!("the valve heard the pump: {:?}", summary.valve_heard);
    println!("the hub heard: {:?}", summary.hub_heard);
    println!("rotated: {}", summary.rotated);
    println!("a pushed repo: {}", summary.push);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "multi_thread")]
    async fn a_fleet_of_devices_finds_each_other_by_did() {
        let summary = super::run().await.unwrap();
        let mut devices = summary.devices.clone();
        devices.sort();
        assert!(summary
            .devices
            .iter()
            .all(|did| did.starts_with("did:web:localhost%3A")));
        assert_eq!(summary.shelved, devices);
        // what one #sync brings reaches the handlers in no set order; the
        // reading written after the rotation comes last
        assert!(["up", "1 bar"]
            .iter()
            .all(|text| summary.valve_heard.iter().any(|heard| heard == text)));
        assert_eq!(
            summary.valve_heard.last().map(String::as_str),
            Some("2 bar")
        );
        assert!(summary.rotated);
        assert_eq!(summary.hub_heard, devices);
        assert_eq!(summary.push, 404);
    }
}
