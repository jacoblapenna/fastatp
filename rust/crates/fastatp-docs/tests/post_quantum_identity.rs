//! README, "The signing algorithm": a peer that signs with ML-DSA-87.

mod common;

use common::Documents;
use fastatp::dagcbor::Value;
use fastatp::proof::{self, Expect, VerifyError};

// docs: begin
use fastatp::app::PeerApp;
use fastatp::crypto::{AcceptedAlgorithms, POST_QUANTUM_SIGNING_ALGORITHM};
use fastatp::identity::Identity;
use fastatp::repo::Repo;
use fastatp::resolver::Resolver;
use fastatp::server::PeerServer;

async fn run(resolver: impl Resolver + 'static) -> Result<PeerApp, Box<dyn std::error::Error>> {
    let alice = Identity::builder()
        .domain("alice.example")
        .state_dir("state")
        .algorithm(POST_QUANTUM_SIGNING_ALGORITHM) // the pen
        .bootstrap()
        .await?;

    // a server is built from the identity's repo
    let pen = alice.signer().clone();
    let repo = Repo::open(alice.did(), Some(pen), alice.storage().clone()).await?;
    let app = PeerApp::builder(PeerServer::new(repo), resolver)
        // what this peer reads: atproto's curves, and post-quantum peers too
        .accepting(AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM))
        .build();
    Ok(app)
}
// docs: end

const NOTE: &str = "com.example.note";

#[tokio::test]
async fn the_peer_signs_with_ml_dsa_and_only_a_peer_that_accepts_it_reads(
) -> Result<(), Box<dyn std::error::Error>> {
    // the page keeps its identity in "state": make that a directory that
    // goes away with this test, the only one in this process
    let scratch = tempfile::tempdir()?;
    std::env::set_current_dir(scratch.path())?;

    let documents = Documents::default();
    let app = run(documents.clone()).await?;
    assert_eq!(app.did(), "did:web:alice.example");

    // a second bootstrap loads what the first minted
    let alice = Identity::builder()
        .domain("alice.example")
        .state_dir("state")
        .bootstrap()
        .await?;
    assert_eq!(alice.signer().algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
    documents.publish(alice.pretty_document()?);

    // what it signs verifies for a reader that accepts the algorithm, and a
    // default reader refuses it
    let note = Value::map(vec![("$type", Value::from(NOTE))]);
    app.emit(NOTE, "first", note).await?;
    let own = app.server().primary();
    let proof = own.repo().await.prove(NOTE, "first")?;
    let accepting = AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM);
    let expect = Expect::any().signer(alice.did()).accepting(&accepting);
    proof::verify(&proof, &documents, expect).await?;
    let expect = Expect::any().signer(alice.did());
    let refused = proof::verify(&proof, &documents, expect).await;
    assert!(matches!(
        refused,
        Err(VerifyError::AlgorithmNotAccepted { algorithm, .. })
            if algorithm == POST_QUANTUM_SIGNING_ALGORITHM
    ));

    app.close().await;
    Ok(())
}
