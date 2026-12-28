//! The browser gate: a pen answers a single-use challenge, and the server
//! names it by a delegation chain present in the repos it hosts. No
//! socket is opened: a request is answered.

use std::future::Future;
use std::time::Duration;

use fastatp::authz::{Capability, Delegation, DELEGATION_COLLECTION};
use fastatp::crypto::{Curve, Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::policy::{DeprecatedKey, Seen};
use fastatp::repo::Repo;
use fastatp::server::{
    challenge_message, BrowserGate, GateError, Hosting, PeerServer, RepoHandle, Request, Response,
    CAPABILITY_COLLECTION, CHALLENGE_PATH, FIREHOSE_PATH, GET_REPO_PATH, LIST_REPOS_PATH,
};
use fastatp::storage::Storage;
use fastatp_core::sync::{decode_frame, FrameError};

const ROOT: &str = "did:web:user.shelf.example:aaaabbbbccccddddeeeeffffgggghhhh";

fn run<T>(future: impl Future<Output = T>) -> T {
    pollster::block_on(future)
}

async fn new_repo(did: &str) -> Repo {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    Repo::create(did, pen, Storage::memory_with_blobs())
        .await
        .unwrap()
}

async fn server_with_gate() -> PeerServer {
    PeerServer::builder(new_repo("did:web:builder.example").await)
        .browser_gate(BrowserGate::with_ttl(Duration::from_secs(5)))
        .build()
}

fn capability(subject: &str) -> Value {
    Capability {
        subject: subject.to_owned(),
        expires_at: None,
        note: None,
        wg_public_key: None,
    }
    .to_value()
}

/// Host ROOT's gated repo, holding a capability for `subject`.
async fn user_repo(server: &PeerServer, subject: &str) -> RepoHandle {
    let handle = server
        .register(new_repo(ROOT).await, Hosting::gated())
        .await
        .unwrap();
    handle
        .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", capability(subject))
        .await
        .unwrap();
    handle
}

async fn delegate(handle: &RepoHandle, pen: &str) {
    let vouch = Delegation::new(ROOT, pen).to_value();
    handle
        .put_record(DELEGATION_COLLECTION, "3kaaaaaaaaa23", vouch)
        .await
        .unwrap();
}

/// A browser pen: P-256, as the bundle mints them.
fn pen() -> Signer {
    Signer::generate(Curve::P256)
}

fn body(response: &Response) -> serde_json::Value {
    serde_json::from_slice(&response.body).unwrap()
}

async fn nonce(server: &PeerServer) -> String {
    let answer = server.handle(Request::get(CHALLENGE_PATH)).await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.header("cache-control"), Some("no-store"));
    body(&answer)["nonce"].as_str().unwrap().to_owned()
}

/// The knock, as the bundle's `sign_challenge(pen, nonce, repo_did)` makes it.
async fn sign(pen: &Signer, nonce: &str, repo_did: &str) -> String {
    let message = challenge_message(repo_did, nonce).unwrap();
    data_encoding::BASE64URL_NOPAD.encode(&pen.sign(&message).await.unwrap())
}

fn knock(path: &str, did: &str, pen: &str, nonce: &str, sig: &str, iss: Option<&str>) -> Request {
    let mut request = Request::get(path)
        .with_query("did", did)
        .with_query("pen", pen)
        .with_query("nonce", nonce)
        .with_query("sig", sig);
    if let Some(iss) = iss {
        request = request.with_query("iss", iss);
    }
    request
}

/// A fresh, honest knock by `pen` for ROOT, speaking for ROOT.
async fn honest(server: &PeerServer, pen: &Signer) -> Request {
    let nonce = nonce(server).await;
    let sig = sign(pen, &nonce, ROOT).await;
    knock(
        GET_REPO_PATH,
        ROOT,
        &pen.did_key(),
        &nonce,
        &sig,
        Some(ROOT),
    )
}

#[test]
fn an_admitted_pen_reads_and_a_severed_pen_is_refused_at_its_next_knock() {
    run(async {
        let server = server_with_gate().await;
        let handle = user_repo(&server, ROOT).await;
        let pen = pen();
        delegate(&handle, &pen.did_key()).await;

        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 200);
        // and the firehose opens for it
        let nonce_ = nonce(&server).await;
        let sig = sign(&pen, &nonce_, ROOT).await;
        let subscribe = knock(
            FIREHOSE_PATH,
            ROOT,
            &pen.did_key(),
            &nonce_,
            &sig,
            Some(ROOT),
        )
        .with_query("cursor", "0");
        let mut feed = server.subscribe(&subscribe).await;
        assert!(feed.next().await.is_some());

        // sever: deleting the record is the revocation
        handle
            .delete_record(DELEGATION_COLLECTION, "3kaaaaaaaaa23")
            .await
            .unwrap();
        let refused = server.handle(honest(&server, &pen).await).await;
        assert_eq!(refused.status, 404);
        assert_eq!(body(&refused)["error"], "RepoNotFound");
    });
}

#[test]
fn a_stream_open_when_its_pen_is_severed_gets_no_frame_after_it() {
    run(async {
        let server = server_with_gate().await;
        let handle = user_repo(&server, ROOT).await;
        let pen = pen();
        delegate(&handle, &pen.did_key()).await;
        let nonce_ = nonce(&server).await;
        let sig = sign(&pen, &nonce_, ROOT).await;
        let subscribe = knock(
            FIREHOSE_PATH,
            ROOT,
            &pen.did_key(),
            &nonce_,
            &sig,
            Some(ROOT),
        );
        let mut feed = server.subscribe(&subscribe).await;
        handle
            .put_record(
                "com.example.note",
                "a",
                Value::map(vec![("text", Value::from("hi"))]),
            )
            .await
            .unwrap();
        let (header, _) = decode_frame(&feed.next().await.unwrap()).unwrap();
        assert_eq!(header.get("t").unwrap().as_str(), Some("#commit"));

        // sever: the capability still names ROOT, but this pen no longer
        // speaks for ROOT, so the stream it opened ends
        handle
            .delete_record(DELEGATION_COLLECTION, "3kaaaaaaaaa23")
            .await
            .unwrap();
        match decode_frame(&feed.next().await.unwrap()) {
            Err(FrameError::ErrorFrame { error, .. }) => {
                assert_eq!(error.unwrap().as_str(), Some("RepoNotFound"));
            }
            other => panic!("not an error frame: {other:?}"),
        }
        assert_eq!(feed.next().await, None);
    });
}

#[test]
fn a_nonce_is_good_once_and_a_bad_signature_still_spends_it() {
    run(async {
        let server = server_with_gate().await;
        let handle = user_repo(&server, ROOT).await;
        let (pen, other) = (pen(), pen());
        delegate(&handle, &pen.did_key()).await;

        // replay
        let request = honest(&server, &pen).await;
        assert_eq!(server.handle(request.clone()).await.status, 200);
        assert_eq!(server.handle(request).await.status, 404);

        // no knock at all: nobody
        let bare = Request::get(GET_REPO_PATH).with_query("did", ROOT);
        assert_eq!(server.handle(bare).await.status, 404);

        // signed by the wrong key: refused, and the nonce is gone
        let nonce = nonce(&server).await;
        let forged = sign(&other, &nonce, ROOT).await;
        let wrong = knock(
            GET_REPO_PATH,
            ROOT,
            &pen.did_key(),
            &nonce,
            &forged,
            Some(ROOT),
        );
        assert_eq!(server.handle(wrong).await.status, 404);
        let real = sign(&pen, &nonce, ROOT).await;
        let late = knock(
            GET_REPO_PATH,
            ROOT,
            &pen.did_key(),
            &nonce,
            &real,
            Some(ROOT),
        );
        assert_eq!(server.handle(late).await.status, 404);

        // a nonce the gate never minted
        let made_up = BrowserGate::new().issue();
        let made_up = made_up.as_str();
        let sig = sign(&pen, made_up, ROOT).await;
        let stranger = knock(
            GET_REPO_PATH,
            ROOT,
            &pen.did_key(),
            made_up,
            &sig,
            Some(ROOT),
        );
        assert_eq!(server.handle(stranger).await.status, 404);
    });
}

#[test]
fn a_spent_nonce_takes_no_room_from_one_still_waiting() {
    run(async {
        let gate = BrowserGate::new();
        let server = PeerServer::builder(new_repo("did:web:host.example").await)
            .browser_gate(gate.clone())
            .build();
        let pen = pen();

        // a browser is handed a nonce, and before it answers the gate
        // hands out and takes back more than it ever keeps waiting
        let first = gate.issue();
        for _ in 0..5000 {
            let spent = gate.issue();
            let bad = knock(GET_REPO_PATH, ROOT, &pen.did_key(), &spent, "AA", None);
            assert!(server.browser_caller(&bad).await.is_none());
        }
        // each of those was spent, so the first was never pushed out
        let sig = sign(&pen, &first, ROOT).await;
        let late = knock(GET_REPO_PATH, ROOT, &pen.did_key(), &first, &sig, None);
        assert!(server.browser_caller(&late).await.is_some());
    });
}

#[test]
fn a_nonce_nobody_answered_in_time_is_refused() {
    run(async {
        let server = PeerServer::builder(new_repo("did:web:builder.example").await)
            .browser_gate(BrowserGate::with_ttl(Duration::ZERO))
            .build();
        let handle = user_repo(&server, ROOT).await;
        let pen = pen();
        delegate(&handle, &pen.did_key()).await;
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 404);
    });
}

#[test]
fn a_pen_nobody_vouches_for_is_refused_and_one_with_no_issuer_is_itself() {
    run(async {
        let server = server_with_gate().await;
        let pen = pen();
        // the capability is the pen's own, by key
        user_repo(&server, &pen.did_key()).await;

        // naming ROOT without a delegation from it: refused
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 404);

        // naming nobody: the pen is the caller, proved by its signature
        let nonce = nonce(&server).await;
        let sig = sign(&pen, &nonce, ROOT).await;
        let own = knock(GET_REPO_PATH, ROOT, &pen.did_key(), &nonce, &sig, None);
        assert_eq!(server.handle(own).await.status, 200);
    });
}

#[test]
fn a_delegation_in_another_name_or_past_its_time_vouches_for_nobody() {
    run(async {
        let server = server_with_gate().await;
        let handle = user_repo(&server, ROOT).await;
        let pen = pen();

        // a record in ROOT's repo that says somebody else vouches
        let forged = Delegation::new("did:web:other.example", pen.did_key()).to_value();
        handle
            .put_record(DELEGATION_COLLECTION, "3kaaaaaaaaa24", forged)
            .await
            .unwrap();
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 404);

        // one that has expired is as good as absent
        let stale = Delegation::new(ROOT, pen.did_key()).expires_at("2020-01-01T00:00:00.000Z");
        // (a time in 2027, in microseconds)
        assert!(stale.is_expired(1_800_000_000_000_000));
        assert!(!Delegation::new(ROOT, pen.did_key()).is_expired(1_800_000_000_000_000));
        handle
            .put_record(DELEGATION_COLLECTION, "3kaaaaaaaaa25", stale.to_value())
            .await
            .unwrap();
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 404);

        // nor does one whose expiry is not a time at all: it is not read
        // as a delegation with no expiry
        let Value::Map(mut fields) = Delegation::new(ROOT, pen.did_key()).to_value() else {
            unreachable!("a record is a map");
        };
        fields.push(("expiresAt".into(), Value::Integer(4_102_444_800)));
        let malformed = Value::Map(fields);
        assert!(Delegation::from_value(&malformed).is_none());
        handle
            .put_record(DELEGATION_COLLECTION, "3kaaaaaaaaa26", malformed)
            .await
            .unwrap();
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 404);

        // and it hides nothing: an older record that is still good vouches
        delegate(&handle, &pen.did_key()).await;
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 200);
    });
}

#[test]
fn a_chain_runs_through_every_repo_hosted_here() {
    run(async {
        let server = server_with_gate().await;
        let handle = user_repo(&server, ROOT).await;
        // ROOT vouches for a device identity, whose own repo vouches for
        // the pen
        let device = "did:web:device.shelf.example:x";
        let device_repo = server
            .register(new_repo(device).await, Hosting::gated())
            .await
            .unwrap();
        let pen = pen();
        delegate(&handle, device).await;
        let vouch = Delegation::new(device, pen.did_key()).to_value();
        device_repo
            .put_record(DELEGATION_COLLECTION, "3kaaaaaaaaa23", vouch)
            .await
            .unwrap();
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 200);

        // the middle repo gone from the host: the chain cannot be seen
        device_repo.unregister().await.unwrap();
        assert_eq!(server.handle(honest(&server, &pen).await).await.status, 404);
    });
}

#[test]
fn a_signature_is_bound_to_the_repo_it_names() {
    run(async {
        let server = server_with_gate().await;
        let handle = user_repo(&server, ROOT).await;
        let pen = pen();
        delegate(&handle, &pen.did_key()).await;
        let did = pen.did_key();

        // the bare nonce, and a knock made for another repo
        let nonce_ = nonce(&server).await;
        let bare =
            data_encoding::BASE64URL_NOPAD.encode(&pen.sign(nonce_.as_bytes()).await.unwrap());
        let request = knock(GET_REPO_PATH, ROOT, &did, &nonce_, &bare, Some(ROOT));
        assert_eq!(server.handle(request).await.status, 404);
        let nonce_ = nonce(&server).await;
        let elsewhere = sign(&pen, &nonce_, "did:web:other.example:x").await;
        let request = knock(GET_REPO_PATH, ROOT, &did, &nonce_, &elsewhere, Some(ROOT));
        assert_eq!(server.handle(request).await.status, 404);

        // a knock for a repo that is not hosted spends its nonce all the same
        let absent = "did:web:nobody.example";
        let nonce_ = nonce(&server).await;
        let sig = sign(&pen, &nonce_, absent).await;
        let probe = server
            .handle(knock(
                GET_REPO_PATH,
                absent,
                &did,
                &nonce_,
                &sig,
                Some(ROOT),
            ))
            .await;
        assert_eq!(
            (probe.status, &body(&probe)["error"]),
            (404, &"RepoNotFound".into())
        );
        let sig = sign(&pen, &nonce_, ROOT).await;
        let reuse = knock(GET_REPO_PATH, ROOT, &did, &nonce_, &sig, Some(ROOT));
        assert_eq!(server.handle(reuse).await.status, 404);

        // padded base64url is read as well
        let nonce_ = nonce(&server).await;
        let padded = format!("{}==", sign(&pen, &nonce_, ROOT).await);
        let request = knock(GET_REPO_PATH, ROOT, &did, &nonce_, &padded, Some(ROOT));
        assert_eq!(server.handle(request).await.status, 200);
    });
}

#[test]
fn a_listing_asks_once_and_lists_what_the_identity_is_admitted_to() {
    run(async {
        let server = server_with_gate().await;
        let handle = user_repo(&server, ROOT).await;
        let other = server
            .register(new_repo("did:web:other.example:x").await, Hosting::gated())
            .await
            .unwrap();
        other
            .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", capability(ROOT))
            .await
            .unwrap();
        server
            .register(new_repo("did:web:hidden.example:x").await, Hosting::gated())
            .await
            .unwrap();
        let pen = pen();
        delegate(&handle, &pen.did_key()).await;

        let dids = |answer: &Response| -> Vec<String> {
            let repos = body(answer)["repos"].as_array().unwrap().clone();
            let mut dids: Vec<String> = repos
                .iter()
                .map(|repo| repo["did"].as_str().unwrap().to_owned())
                .collect();
            dids.sort();
            dids
        };
        let anonymous = server.handle(Request::get(LIST_REPOS_PATH)).await;
        assert_eq!(dids(&anonymous), ["did:web:builder.example"]);

        let nonce_ = nonce(&server).await;
        let sig = sign(&pen, &nonce_, ROOT).await;
        let asked = knock(
            LIST_REPOS_PATH,
            ROOT,
            &pen.did_key(),
            &nonce_,
            &sig,
            Some(ROOT),
        );
        let listed = server.handle(asked).await;
        assert_eq!(
            dids(&listed),
            ["did:web:builder.example", "did:web:other.example:x", ROOT]
        );
    });
}

#[test]
fn a_server_without_a_gate_hands_out_no_nonce_and_names_no_browser() {
    run(async {
        let server = PeerServer::new(new_repo("did:web:builder.example").await);
        assert_eq!(
            server.handle(Request::get(CHALLENGE_PATH)).await.status,
            404
        );
        let asked = Request::get(GET_REPO_PATH).with_query("did", ROOT);
        assert!(server.browser_caller(&asked).await.is_none());
        // and a gate answers a challenge to a GET only
        let gated = server_with_gate().await;
        assert_eq!(
            gated.handle(Request::post(CHALLENGE_PATH, [])).await.status,
            405
        );
    });
}

#[test]
fn a_gate_sees_a_key_at_a_knock_and_nowhere_else() {
    let gate = BrowserGate::new();
    assert!(gate
        .on_deprecated_key(Seen::Knock, |_: &DeprecatedKey| false)
        .is_ok());
    for seen in [Seen::Commit, Seen::PushedProof] {
        let refused = gate.on_deprecated_key(seen, |_: &DeprecatedKey| false);
        assert!(matches!(refused, Err(GateError::NotSeenHere(place)) if place == seen));
    }
    // every nonce it mints is one a pen can sign
    let nonce = gate.issue();
    assert!(challenge_message(ROOT, &nonce).is_ok());
    assert_ne!(nonce, gate.issue());
}

/// A repo on the post-quantum tunnel: a browser reads it over the web, and
/// from inside the tunnel nobody reads it the old way.
#[test]
fn a_browser_on_the_web_is_not_asked_for_the_post_quantum_tunnel() {
    run(async {
        let server = server_with_gate().await;
        let hosting = Hosting::gated().pq_tunnel(true);
        let handle = server
            .register(new_repo(ROOT).await, hosting)
            .await
            .unwrap();
        assert!(handle.pq_tunnel());
        let pen = pen();
        delegate(&handle, &pen.did_key()).await;
        handle
            .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", capability(ROOT))
            .await
            .unwrap();

        let web = honest(&server, &pen).await;
        assert_eq!(server.handle(web).await.status, 200);
        let web = honest(&server, &pen).await;
        let web = web.with_remote("192.0.2.7".parse().unwrap());
        assert_eq!(server.handle(web).await.status, 200);

        let inside = "fd5a:7a7f:9c3e::7".parse().unwrap();
        let plain = honest(&server, &pen).await.with_remote(inside);
        let refused = server.handle(plain).await;
        assert_eq!(refused.status, 403);
        assert_eq!(body(&refused)["error"], "PostQuantumRequired");
        let sealed = honest(&server, &pen).await.with_remote(inside);
        let sealed = sealed.with_pq_tunnel(true);
        assert_eq!(server.handle(sealed).await.status, 200);
    });
}
