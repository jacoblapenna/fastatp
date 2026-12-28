//! docs/DIRECT.md: alice hosts a private room that is read over the
//! post-quantum tunnel only, and bob asks for it.

mod common;

use std::time::Duration;

use fastatp::app::PeerApp;
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{
    CallerResolver, Hosting, PeerServer, Request, ResolvedCaller, Serving, CAPABILITY_COLLECTION,
};
use fastatp::source::WebSocketSource;
use fastatp::storage::Storage;
use fastatp::BoxFuture;

const MESSAGE: &str = "com.example.chat.message";

/// Stands in for the tunnel, which says who a connection is from.
struct From(String);

impl CallerResolver for From {
    fn resolve<'a>(&'a self, _: &'a Request) -> BoxFuture<'a, Option<ResolvedCaller>> {
        Box::pin(async { Some(ResolvedCaller::unscoped(self.0.as_str())) })
    }
}

async fn a_repo() -> Repo {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let repo = Repo::create(pen.did_key(), pen, Storage::memory());
    repo.await.unwrap()
}

#[tokio::test]
async fn bob_reads_alices_room_over_the_post_quantum_tunnel() {
    let bob = PeerServer::builder(a_repo().await).build();
    let bob = PeerApp::builder(bob, KeyResolver).build();
    let alice = PeerServer::builder(a_repo().await)
        .caller_resolver(From(bob.did()))
        .build();
    let serving = Serving::start(alice.clone().router(), "127.0.0.1:0")
        .await
        .unwrap();
    let address = format!("http://{}", serving.local_addr());
    let room = a_repo().await;
    let room_did = room.did().to_owned();

    // docs: begin
    // alice, the host: this room is read over the post-quantum tunnel only
    let hosting = Hosting::gated().pq_tunnel(true);
    let handle = alice.register(room, hosting).await.unwrap();

    // bob, the reader, at alice's address inside the tunnel
    let source = WebSocketSource::at(&address, &room_did)
        .unwrap()
        .pq_tunnel(true)
        .keep_trying();
    bob.follow(&room_did, source).await.unwrap();
    // docs: end

    let capability = Value::map(vec![
        ("$type", Value::from(CAPABILITY_COLLECTION)),
        ("subject", Value::from(bob.did().as_str())),
    ]);
    handle
        .put_record(CAPABILITY_COLLECTION, "bob", capability)
        .await
        .unwrap();
    let message = Value::map(vec![
        ("$type", Value::from(MESSAGE)),
        ("text", Value::from("hello")),
    ]);
    handle.put_record(MESSAGE, "hello", message).await.unwrap();
    let held = async {
        loop {
            if let Some(copy) = bob.mirror(&room_did).await {
                if copy.entries().contains_key(&format!("{MESSAGE}/hello")) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), held)
        .await
        .unwrap();
    bob.close().await;
    serving.stop().await;
}
