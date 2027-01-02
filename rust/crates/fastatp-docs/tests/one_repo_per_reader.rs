//! docs/SHARING.md: alice shows bob one thing and its doctor another, from a
//! repo for each, and alice's repo for bob comes through a restart.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Extension;
use fastatp::app::{Envelope, PeerApp};
use fastatp::authz::{
    overlay_address, Delegation, Grant, MemoryWireGuard, Reconciler, DELEGATION_COLLECTION,
};
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::lexicon::Lexicon;
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{Hosting, OverPqTunnel, PeerServer, RepoHandle, Serving};
use fastatp::source::{Health, WebSocketSource};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

/// The keys of the readers' WireGuard interfaces.
const BOB_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
const DOCTOR_KEY: &str = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.garden.watering")]
struct Watering {
    bed: String,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.health.pulse")]
struct Pulse {
    beats: i64,
}

/// Alice's server as one reader reaches it: every request comes from the
/// overlay address of that reader's WireGuard key. It stands in for the
/// tunnel this test does not have, where the kernel checks the address by
/// the key.
async fn through_the_tunnel_of(wg_key: &str, server: &PeerServer) -> Fallible<Serving> {
    let from = SocketAddr::new(IpAddr::V6(overlay_address(wg_key)?), 0);
    let router = server.clone().router();
    let router = router.layer(Extension(ConnectInfo(from)));
    // and over the post-quantum tunnel, as a reader at a tunnel address does
    let router = router.layer(Extension(OverPqTunnel(true)));
    Ok(Serving::start(router, "127.0.0.1:0").await?)
}

async fn start_alice(state: &Path) -> Fallible<PeerServer> {
    let mut alice = Identity::builder()
        .state_dir(state.join("alice"))
        .bootstrap()
        .await?;
    Ok(alice
        .create_server_with(|server| server.tunnel_callers())
        .await?)
}

/// Wait for `app`'s copy of `did`'s repo to hold `path`.
async fn holds(app: &PeerApp, did: &str, path: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(copy) = app.mirror(did).await {
                if copy.entries().contains_key(path) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the record arrived");
}

// docs: begin
// --- alice: a repo for each reader ------------------------------------------
async fn a_repo_for(
    server: &PeerServer,
    state: &Path,
    name: &str,
    takes: &[&str],
) -> Fallible<RepoHandle> {
    // made the first time, and opened again after that: the same DID, key,
    // records and grants
    let its_own = Identity::builder()
        .state_dir(state.join(name))
        .bootstrap()
        .await?;
    let pen = Some(its_own.signer().clone());
    let mut repo = Repo::open(its_own.did(), pen, its_own.storage().clone()).await?;
    repo.allow_only(takes.iter().copied())?;
    Ok(server.register(repo, Hosting::gated()).await?)
}

async fn share(
    server: &PeerServer,
    state: &Path,
    interface: &Arc<MemoryWireGuard>,
    bob: &str,
    doctor: &str,
) -> Fallible<(RepoHandle, RepoHandle)> {
    let garden = a_repo_for(server, state, "bob", &["com.example.garden.*"]).await?;
    let health = a_repo_for(server, state, "doctor", &["com.example.health.*"]).await?;

    // once for each: the grant is a record in the repo, and stays there
    for (repo, reader, key) in [(&garden, bob, BOB_KEY), (&health, doctor, DOCTOR_KEY)] {
        Reconciler::new(repo.clone(), interface.clone(), KeyResolver)
            .grant(reader, Grant::by_key(key))
            .await?;
    }

    // each record goes to the repo of whoever it is for
    let bed = "tomatoes".to_owned();
    let watering = Watering { bed }.to_value()?;
    garden
        .put_record(Watering::NSID, "monday", watering)
        .await?;
    let pulse = Pulse { beats: 61 }.to_value()?;
    health.put_record(Pulse::NSID, "monday", pulse).await?;
    Ok((garden, health))
}

/// A link in alice's public repo: alice vouches for this key, and its repo is
/// here.
async fn tell_bob(server: &PeerServer, garden: &str, served_at: &str) -> Fallible<()> {
    let alice = server.primary();
    let link = Delegation::new(alice.did(), garden).served_at(served_at);
    alice
        .put_record(DELEGATION_COLLECTION, "garden", link.to_value())
        .await?;
    Ok(())
}

// --- bob: follow the link ---------------------------------------------------
fn follow_the_link(bob: &PeerApp) {
    let app = bob.clone();
    bob.on(DELEGATION_COLLECTION, move |mail: Envelope| {
        let bob = app.clone();
        async move {
            let link = Delegation::from_value(&mail.record);
            if let Some((link, at)) = link.and_then(|link| Some((link.subject, link.served_at?))) {
                if mail.rkey == "garden" {
                    let source = WebSocketSource::at(&at, &link)?.keep_trying();
                    bob.follow(&link, source).await?;
                }
            }
            Ok(())
        }
    });
}
// docs: end

#[tokio::test]
async fn each_reader_gets_its_own_repo_and_no_other() -> Fallible<()> {
    let folder = tempfile::tempdir()?;
    let state = folder.path();
    let interface = Arc::new(MemoryWireGuard::with_public_key(BOB_KEY)?);
    let bob = PeerApp::new(common::server().await, KeyResolver);
    let doctor = PeerApp::new(common::server().await, KeyResolver);

    let server = start_alice(state).await?;
    let alice = server.primary().did().to_owned();
    let (garden, health) = share(&server, state, &interface, &bob.did(), &doctor.did()).await?;
    let for_bob = through_the_tunnel_of(BOB_KEY, &server).await?;
    let for_doctor = through_the_tunnel_of(DOCTOR_KEY, &server).await?;

    follow_the_link(&bob);
    tell_bob(&server, garden.did(), &for_bob.url()).await?;
    bob.follow(&alice, WebSocketSource::at(&for_bob.url(), &alice)?)
        .await?;
    holds(&bob, garden.did(), "com.example.garden.watering/monday").await;
    // the doctor is handed the DID and the address: no record links them
    let source = WebSocketSource::at(&for_doctor.url(), health.did())?;
    doctor.follow(health.did(), source).await?;
    holds(&doctor, health.did(), "com.example.health.pulse/monday").await;

    // alice vouches for the one key, and nothing is said of the other
    assert!(bob.speaks_for(garden.did(), &alice).await);
    assert!(!bob.speaks_for(health.did(), &alice).await);
    // neither reader gets the other's repo
    for (reader, other, at) in [
        (&bob, health.did(), &for_bob),
        (&doctor, garden.did(), &for_doctor),
    ] {
        let source = WebSocketSource::at(&at.url(), other)?;
        reader.follow(other, source).await?;
        common::until("the refusal", || {
            matches!(
                reader.follow_health(other),
                None | Some(Health::Lost { .. })
            )
        })
        .await;
        if let Some(copy) = reader.mirror(other).await {
            assert!(copy.entries().is_empty());
        }
    }

    // a record meant for the doctor does not land in bob's repo by mistake
    let pulse = Value::map(vec![("beats", Value::from(64))]);
    assert!(garden
        .put_record(Pulse::NSID, "tuesday", pulse)
        .await
        .is_err());

    // alice starts again: the same repo, and bob is still let in
    let before = garden.did().to_owned();
    bob.unfollow(&before).await;
    for_bob.stop().await;
    for_doctor.stop().await;
    let server = start_alice(state).await?;
    let garden = a_repo_for(&server, state, "bob", &["com.example.garden.*"]).await?;
    assert_eq!(garden.did(), before);
    let for_bob = through_the_tunnel_of(BOB_KEY, &server).await?;
    let source = WebSocketSource::at(&for_bob.url(), &before)?;
    bob.follow(&before, source).await?;
    holds(&bob, &before, "com.example.garden.watering/monday").await;

    bob.close().await;
    doctor.close().await;
    for_bob.stop().await;
    Ok(())
}
