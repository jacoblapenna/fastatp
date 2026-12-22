//! Hub and spoke: devices operate a hub from their own repos. The Rust
//! twin of `examples/hub_and_spoke/hub.py`.
//!
//! The hub is one peer on metal that stays up. Each device is a peer too,
//! a native app with its own pen and its own repo. A device asks by
//! writing a request in its own repo; the hub follows the device, hears
//! the request, and acts only when the device speaks for it, which is a
//! delegation record in the hub's own repo. The hub writes what it did
//! into its own repo, and the device follows the hub to see it.
//!
//! Every identity here is a `did:key`. Only the hub ever looks at a
//! device's DID, and a `did:key` carries its own public key: its DID
//! document is made from the key, so no document is fetched and none is
//! served for a device. Each device serves its own repo. Where to connect is the builder's to
//! say: each device's delegation record names the address its repo is
//! served at, and the hub follows it there.
//!
//! Privacy in this shape comes from the network: who can reach a device,
//! and who that device lets in. A `did:key` is its public key, so anyone
//! who can read a device's repo can verify it. Run it on a network only
//! its peers can reach, or gate the repos (see the example's README).
//!
//! `cargo run --example hub_and_spoke --features http,axum` runs the demo
//! on 127.0.0.1, which stands in for the network the hub and its devices
//! share; `cargo test` runs it too.

use std::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastatp::app::PeerApp;
use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::repo::Repo;
use fastatp::resolver::{ContinuityResolver, HttpFetch, WebResolver};
use fastatp::server::PeerServer;
use fastatp::source::WebSocketSource;
use fastatp::storage::Storage;
use fastatp::tid::generate_tid;
use tokio::net::TcpListener;

const ASK: &str = "com.example.hub.ask";
const DONE: &str = "com.example.hub.done";
const FIREHOSE: &str = "/xrpc/com.atproto.sync.subscribeRepos";

type Seen = Arc<Mutex<Vec<String>>>;

/// A `did:key` peer: a new pen, its own repo, and an app over it.
async fn peer() -> Result<PeerApp, Box<dyn Error>> {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let repo = Repo::create(pen.did_key(), pen, Storage::memory()).await?;
    let resolver = ContinuityResolver::new(WebResolver::new(HttpFetch::new()?), HttpFetch::new()?)
        .strict(true);
    Ok(PeerApp::new(PeerServer::new(repo), resolver))
}

fn firehose(address: &str) -> WebSocketSource {
    WebSocketSource::new(format!("ws://{address}{FIREHOSE}"))
}

/// The hub: the handler that acts for its devices. Answers the app and
/// the writers it refused.
async fn hub() -> Result<(PeerApp, Seen), Box<dyn Error>> {
    let app = peer().await?;
    let refused = Seen::default();
    let (me, turned_away) = (app.clone(), refused.clone());
    app.on(ASK, move |mail| {
        let (hub, refused) = (me.clone(), turned_away.clone());
        async move {
            if hub.speaks_for(&mail.issuer_did, &hub.did()).await {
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
                hub.emit(DONE, &generate_tid(), done).await?;
            } else {
                refused.lock().unwrap().push(mail.issuer_did.clone());
            }
            Ok(())
        }
    });
    Ok((app, refused))
}

/// Add a device: one delegation record, which also says where the
/// device's repo is served. `follow_delegates` does the following.
async fn add(hub: &PeerApp, name: &str, device: &str, address: &str) -> Result<(), Box<dyn Error>> {
    let vouch =
        Delegation::new(hub.did(), device.to_owned()).served_at(format!("http://{address}"));
    hub.emit(DELEGATION_COLLECTION, name, vouch.to_value())
        .await?;
    Ok(())
}

/// A spoke: a peer that writes its requests in its own repo and, once it
/// follows the hub's repo, sees there what the hub did. Answers the app
/// and the results it has seen.
async fn device() -> Result<(PeerApp, Seen), Box<dyn Error>> {
    let app = peer().await?;
    let results = Seen::default();
    let (me, seen) = (app.did(), results.clone());
    app.on(DONE, move |mail| {
        let (me, seen) = (me.clone(), seen.clone());
        async move {
            let field = |name| mail.record.get(name).and_then(Value::as_str);
            if let (Some(asked_by), Some(text)) = (field("asked_by"), field("text")) {
                let mut seen = seen.lock().unwrap();
                if asked_by == me && !seen.iter().any(|known| known == text) {
                    seen.push(text.to_owned());
                }
            }
            Ok(())
        }
    });
    Ok((app, results))
}

/// Local first: the request is a record in the device's own repo. A
/// follow that has just begun hears what is written next, so the demo
/// writes again until `done` holds.
async fn ask_until(
    device: &PeerApp,
    text: &str,
    done: impl Fn() -> bool,
) -> Result<(), Box<dyn Error>> {
    for _ in 0..100 {
        if done() {
            return Ok(());
        }
        let request = Value::map(vec![
            ("$type", Value::from(ASK)),
            ("text", Value::from(text)),
        ]);
        device.emit(ASK, &generate_tid(), request).await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // the last try may have been answered while this slept
    if done() {
        return Ok(());
    }
    Err(format!("nothing came of asking to {text}").into())
}

/// What the demo saw.
struct Summary {
    laptop: Vec<String>,
    handheld: Vec<String>,
    refused: Vec<String>,
    stranger_did: String,
    followed: Vec<String>,
    laptop_did: String,
}

/// A hub and two devices: both ask and see their answers, a revoked
/// device is no longer followed, and a peer that was never delegated to
/// is heard and refused.
async fn run() -> Result<Summary, Box<dyn Error>> {
    let mut listeners = Vec::new();
    for _ in 0..4 {
        listeners.push(TcpListener::bind("127.0.0.1:0").await?);
    }
    let at: Vec<String> = listeners
        .iter()
        .map(|l| l.local_addr().map(|a| a.to_string()))
        .collect::<Result<_, _>>()?;

    let (hub, refused) = hub().await?;
    let (laptop, laptop_results) = device().await?;
    let (handheld, handheld_results) = device().await?;
    let (stranger, _) = device().await?;
    let serving: Vec<_> = listeners
        .into_iter()
        .zip([
            hub.router(),
            laptop.router(),
            handheld.router(),
            stranger.router(),
        ])
        .map(|(listener, router)| tokio::spawn(async move { axum::serve(listener, router).await }))
        .collect();

    // the hub follows whoever it delegates to, for as long as it does
    hub.follow_delegates().await?;
    // one record adds a device; each device follows the hub for results
    add(&hub, "laptop", &laptop.did(), &at[1]).await?;
    add(&hub, "handheld", &handheld.did(), &at[2]).await?;
    for spoke in [&laptop, &handheld] {
        spoke.follow(&hub.did(), firehose(&at[0])).await?;
    }

    // each asks in its own repo, and sees the answer in the hub's
    ask_until(&laptop, "lights off", || {
        !laptop_results.lock().unwrap().is_empty()
    })
    .await?;
    ask_until(&handheld, "water the plants", || {
        !handheld_results.lock().unwrap().is_empty()
    })
    .await?;

    // deleting the record revokes the handheld: the hub lets it go
    let handheld_did = handheld.did();
    hub.server()
        .primary()
        .delete_record(DELEGATION_COLLECTION, "handheld")
        .await?;
    for attempt in 0.. {
        if !hub.following().contains(&handheld_did) {
            break;
        }
        if attempt == 500 {
            return Err("the hub still follows the handheld it revoked".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // hearing is not acting: a peer the hub follows but has not delegated
    // to is heard, and refused
    let stranger_did = stranger.did();
    hub.follow(&stranger_did, firehose(&at[3])).await?;
    ask_until(&stranger, "unlock the door", || {
        refused.lock().unwrap().contains(&stranger_did)
    })
    .await?;
    hub.unfollow(&stranger_did).await;

    let mut refused = refused.lock().unwrap().clone();
    refused.dedup();
    let summary = Summary {
        laptop: laptop_results.lock().unwrap().clone(),
        handheld: handheld_results.lock().unwrap().clone(),
        refused,
        stranger_did,
        followed: hub.following(),
        laptop_did: laptop.did(),
    };
    for app in [hub, laptop, handheld, stranger] {
        app.close().await;
    }
    for task in serving {
        task.abort();
    }
    Ok(summary)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let summary = run().await?;
    println!("laptop {}: {:?}", summary.laptop_did, summary.laptop);
    println!("handheld: {:?}", summary.handheld);
    println!("refused {}: {:?}", summary.stranger_did, summary.refused);
    println!("the hub still follows: {:?}", summary.followed);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "multi_thread")]
    async fn two_devices_operate_the_hub_until_one_is_revoked_and_a_stranger_is_refused() {
        let summary = super::run().await.unwrap();
        assert_eq!(summary.laptop, ["done: lights off"]);
        assert_eq!(summary.handheld, ["done: water the plants"]);
        // a peer the hub follows but never delegated to was heard and
        // refused (a request of the handheld's still waiting when it was
        // revoked may be refused too)
        assert!(summary.refused.contains(&summary.stranger_did));
        // deleting its delegation was all it took to stop following the handheld
        assert_eq!(summary.followed, std::slice::from_ref(&summary.laptop_did));
    }
}
