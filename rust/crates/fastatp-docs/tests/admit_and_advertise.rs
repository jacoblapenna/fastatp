//! docs/PEERAPP.md, "Conveniences & composition patterns": admit the
//! sender, advertise a lexicon, and a front desk that decides who reaches
//! a worker.

mod common;

use std::sync::Arc;

use common::{Documents, Local};
use fastatp::app::{Envelope, PeerApp};
use fastatp::authz::{
    live_capabilities, Grant, MemoryWireGuard, WireGuardInterface, WireGuardPeer,
};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::did::DocumentBuilder;
use fastatp::lexicon::Lexicon;
use fastatp::repo::Repo;
use fastatp::server::PeerServer;
use fastatp::storage::Storage;

const SCHEMA: &str = "com.atproto.lexicon.schema";
/// The requester's WireGuard public key, as its document names it.
const REQUESTER_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.inspection.request")]
struct InspectionRequest {
    context_id: String,
    asset: String,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.inspection.internalReindex")]
struct InternalReindex {
    context_id: String,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.inspection.admissionRequest")]
struct AdmissionRequest {
    context_id: String,
    purpose: String,
}

/// The tool's policy for who reaches its worker; the front desk runs it.
///
/// A stand-in for the builder's real policy, and not one to copy: it
/// decides on `purpose`, which the requester writes and can simply assert.
/// A real policy rests on something the requester cannot say for itself: a
/// capability record, a payment, a person's approval.
fn my_policy_accepts(ask: &AdmissionRequest, _issuer_did: &str) -> bool {
    ask.purpose == "inspection"
}

/// A peer server for a `did:web`, its document where this test resolves.
/// The document names the peer's WireGuard key when it is given one.
async fn server(name: &str, wg_public_key: Option<&str>, documents: &Documents) -> PeerServer {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let did = format!("did:web:{name}.example");
    let mut document = DocumentBuilder::new(did.as_str(), &pen.public_key());
    if let Some(key) = wg_public_key {
        let peer = WireGuardPeer::new(key).unwrap();
        document = document.service(peer.service().unwrap());
    }
    documents.publish(document.build().unwrap());
    PeerServer::new(Repo::create(did, pen, Storage::memory()).await.unwrap())
}

/// An app that can admit: it is given a WireGuard interface.
async fn admitting(name: &str, documents: &Documents) -> (PeerApp, Arc<MemoryWireGuard>) {
    let interface = Arc::new(MemoryWireGuard::new());
    let app = PeerApp::builder(server(name, None, documents).await, documents.clone())
        .wireguard(interface.clone())
        .build();
    (app, interface)
}

async fn admitted(app: &PeerApp) -> Vec<String> {
    let own = app.server().primary();
    let repo = own.repo().await;
    live_capabilities(&repo, 0).into_keys().collect()
}

#[tokio::test]
async fn the_sender_is_admitted_and_only_what_is_advertised_is_published(
) -> Result<(), Box<dyn std::error::Error>> {
    let documents = Documents::default();
    let (tool_app, tool_interface) = admitting("tool", &documents).await;
    let (worker_app, worker_interface) = admitting("worker", &documents).await;
    let frontdesk = server("frontdesk", None, &documents).await;
    let frontdesk_app = PeerApp::new(frontdesk, documents.clone());

    // docs: begin
    // --- admitting the sender: reply-path bootstrapping -----------------------
    let admits = tool_app.clone();
    tool_app.on_record(move |_req: InspectionRequest, ctx: Envelope| {
        let admits = admits.clone();
        async move {
            // Admit the sender so it can subscribe to THIS peer's firehose and hear
            // the reply. Without it a first-time sender isn't admitted to your
            // firehose and your response broadcasts where they can't reach it.
            // Admission is a sovereign act, so the handler says it: no flag does it
            // unasked. It grants subscribe on your WHOLE firehose (the DID/repo is
            // the boundary); for reply-only exposure, reply from a dedicated response
            // DID/repo instead.
            admits.admit(&ctx.issuer_did, Grant::default()).await?;
            Ok(())
        }
    });

    // --- advertise + publish_schemas: opt-in public discovery -----------------
    tool_app.advertise::<InspectionRequest>(); // this lexicon is public-facing

    // handled, and never advertised -> NOT published
    tool_app.on_record(|_req: InternalReindex, _ctx: Envelope| async { Ok(()) });

    let published = tool_app.publish_schemas().await?;
    // Writes a com.atproto.lexicon.schema record, keyed by the lexicon's NSID,
    // into this peer's repo for every advertised type — and ONLY those. A tool
    // routinely supports lexicons it does NOT want to advertise
    // (internal/admin/privileged), so publication is per-lexicon opt-in, never
    // "publish everything I handle". Returns the schema docs so you can also
    // post them to a bulletin board.

    // --- sovereign admission negotiation (edge business logic) ----------------
    // A tool sets its own admission policy: its front desk decides who reaches its private worker.
    // The front desk is a PUBLIC (ungated) peer; the worker firehose is admitted-only.
    let worker = worker_app.clone();
    frontdesk_app.on_record(move |ask: AdmissionRequest, ctx: Envelope| {
        let worker = worker.clone();
        async move {
            // proof-of-need, payment, OAuth, human approval — the tool's choice.
            if my_policy_accepts(&ask, &ctx.issuer_did) {
                worker.admit(&ctx.issuer_did, Grant::default()).await?;
            }
            // admit() adds the WireGuard peer; the requester can now reach the private
            // worker firehose. admit() and evict() sign and delete the capability
            // through the app's reconciler: they need the app built with
            // .wireguard(..), and refuse with AppError::NoWireGuard otherwise.
            // Whatever policy runs here is this tool's edge business logic, never
            // the substrate — an OAuth check here gates nothing for any other peer
            // (PHILOSOPHY.md).
            Ok(())
        }
    });
    // docs: end

    // only the advertised lexicon was published, under its NSID
    assert_eq!(published, [InspectionRequest::lexicon_doc()]);
    {
        let own = tool_app.server().primary();
        let repo = own.repo().await;
        let schemas = repo.list_records(SCHEMA);
        assert_eq!(schemas.len(), 1);
        assert_eq!(schemas[0].0, InspectionRequest::NSID);
    }

    // a requester whose document names its WireGuard key: what admit() reads
    let requester = server("requester", Some(REQUESTER_KEY), &documents).await;
    let requester = PeerApp::new(requester, documents.clone());
    let from_requester = || Local::of(requester.server());
    tool_app.follow(&requester.did(), from_requester()).await?;
    frontdesk_app
        .follow(&requester.did(), from_requester())
        .await?;
    let on = |interface: &Arc<MemoryWireGuard>| {
        let peers = interface.peers().unwrap();
        peers.contains_key(REQUESTER_KEY)
    };

    // its request reaches the tool, and the handler admits it
    let asked = InspectionRequest {
        context_id: "request-1".to_owned(),
        asset: "wellhead-7".to_owned(),
    };
    requester
        .emit(InspectionRequest::NSID, "request-1", asked.to_value()?)
        .await?;
    common::until("the tool's admission", || on(&tool_interface)).await;
    assert_eq!(admitted(&tool_app).await, [requester.did()]);

    // the front desk turns away an ask its policy refuses, and admits one it
    // accepts to the worker: a peer other than itself
    for (rkey, purpose) in [("ask-1", "curiosity"), ("ask-2", "inspection")] {
        let ask = AdmissionRequest {
            context_id: rkey.to_owned(),
            purpose: purpose.to_owned(),
        };
        requester
            .emit(AdmissionRequest::NSID, rkey, ask.to_value()?)
            .await?;
    }
    common::until("the worker's admission", || on(&worker_interface)).await;
    assert_eq!(admitted(&worker_app).await, [requester.did()]);
    assert!(admitted(&frontdesk_app).await.is_empty());

    for app in [requester, tool_app, worker_app, frontdesk_app] {
        app.close().await;
    }
    Ok(())
}
