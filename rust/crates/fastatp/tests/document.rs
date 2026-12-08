//! Building a DID document: the DID, the key that signs for it, and what
//! else its owner publishes.

use fastatp::authz::{WireGuardPeer, WIREGUARD_SERVICE_ID, WIREGUARD_SERVICE_TYPE};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::did::{DocumentBuilder, Service, PDS_SERVICE_ID, PDS_SERVICE_TYPE};
use fastatp::identity::Identity;
use fastatp::json;
use fastatp::resolver::signing_key;

const DID: &str = "did:web:a.example";
const WG_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

fn text(value: &serde_json::Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn a_document_names_its_did_and_the_key_that_signs_for_it() {
    let signer = Signer::generate(SIGNING_ALGORITHM);
    let document = DocumentBuilder::new(DID, &signer.public_key())
        .build()
        .unwrap();
    assert_eq!(signing_key(&document).unwrap(), signer.public_key());

    let read = json::from_value(&document);
    assert_eq!(text(&read["id"]), DID);
    let method = &read["verificationMethod"][0];
    assert_eq!(text(&method["id"]), "did:web:a.example#atproto");
    assert_eq!(text(&method["controller"]), DID);
    assert_eq!(text(&method["publicKeyMultibase"]), signer.multikey());
    // every list is there, empty or not; the chain's field is not
    for empty in ["alsoKnownAs", "rotationKeys", "service"] {
        assert_eq!(read[empty], serde_json::json!([]), "{empty}");
    }
    assert!(read.get("nextRotationKeyHashes").is_none());
}

#[test]
fn a_document_carries_what_its_builder_was_given() {
    let signer = Signer::generate(SIGNING_ALGORITHM);
    let document = DocumentBuilder::new(DID, &signer.public_key())
        .fragment("signing")
        .also_known_as(["did:web:a.example:twin"])
        .rotation_keys(["did:key:zRotation"])
        .next_rotation_key_hashes(["zQmHash"])
        .pds_endpoint("https://a.example")
        .service(Service::new(
            "#notes",
            "ExampleNotes",
            "https://notes.a.example",
        ))
        .build()
        .unwrap();
    let read = json::from_value(&document);
    assert_eq!(
        text(&read["verificationMethod"][0]["id"]),
        "did:web:a.example#signing"
    );
    assert_eq!(
        read["alsoKnownAs"],
        serde_json::json!(["did:web:a.example:twin"])
    );
    assert_eq!(
        read["rotationKeys"],
        serde_json::json!(["did:key:zRotation"])
    );
    assert_eq!(
        read["nextRotationKeyHashes"],
        serde_json::json!(["zQmHash"])
    );
    // where the repo is served comes first, then the rest in the order given
    assert_eq!(
        read["service"],
        serde_json::json!([
            {"id": PDS_SERVICE_ID, "type": PDS_SERVICE_TYPE, "serviceEndpoint": "https://a.example"},
            {"id": "#notes", "type": "ExampleNotes", "serviceEndpoint": "https://notes.a.example"},
        ])
    );
}

#[test]
fn a_document_is_not_built_for_what_is_not_a_did() {
    let signer = Signer::generate(SIGNING_ALGORITHM);
    let refused = DocumentBuilder::new("web:a.example", &signer.public_key()).build();
    assert!(refused.unwrap_err().to_string().contains("DID document id"));
}

#[test]
fn a_wireguard_key_published_in_a_document_is_read_back_from_it() {
    let signer = Signer::generate(SIGNING_ALGORITHM);
    let peer = WireGuardPeer::new(WG_KEY).unwrap().at("a.example:51820");
    let service = peer.service().unwrap();
    assert_eq!(service.id, WIREGUARD_SERVICE_ID);
    assert_eq!(service.kind, WIREGUARD_SERVICE_TYPE);
    assert_eq!(service.endpoint, peer.uri().unwrap());

    let document = DocumentBuilder::new(DID, &signer.public_key())
        .service(service)
        .build()
        .unwrap();
    assert_eq!(WireGuardPeer::from_document(&document).unwrap(), peer);

    // a key that is not one never becomes a service entry
    let mut broken = peer.clone();
    broken.public_key = "not-a-key".into();
    assert!(broken.service().is_err());
}

#[test]
fn an_identity_opens_its_own_document_for_adding_to() {
    let identity = pollster::block_on(
        Identity::builder()
            .domain("a.example")
            .ephemeral_ok(true)
            .bootstrap(),
    )
    .unwrap();
    // with nothing added it is the document the identity writes itself
    let plain = identity.document_builder().unwrap().build().unwrap();
    assert_eq!(plain, identity.pretty_document().unwrap());

    let peer = WireGuardPeer::new(WG_KEY).unwrap();
    let document: Value = identity
        .document_builder()
        .unwrap()
        .pds_endpoint("https://a.example")
        .service(peer.service().unwrap())
        .build()
        .unwrap();
    // the same DID, key and twin, and the key the tunnel answers with
    assert_eq!(
        signing_key(&document).unwrap(),
        identity.signer().public_key()
    );
    let read = json::from_value(&document);
    assert_eq!(read["alsoKnownAs"], json::from_value(&plain)["alsoKnownAs"]);
    assert_eq!(WireGuardPeer::from_document(&document).unwrap(), peer);

    // an identity with no domain has no document to add to
    let keyed = pollster::block_on(Identity::builder().ephemeral_ok(true).bootstrap()).unwrap();
    assert!(keyed.document_builder().is_err());
}
