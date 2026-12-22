//! Building a DID document: the DID, the key that signs for it, and what
//! else its owner publishes.

use fastatp::authz::{WireGuardPeer, WIREGUARD_SERVICE_ID, WIREGUARD_SERVICE_TYPE};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::did::{
    rotation_key_hash, Document, DocumentBuilder, Service, PDS_SERVICE_ID, PDS_SERVICE_TYPE,
};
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

#[test]
fn a_document_is_read_with_its_fields_typed() {
    let signer = Signer::generate(SIGNING_ALGORITHM);
    let next = rotation_key_hash(&Signer::generate(SIGNING_ALGORITHM).public_key());
    let value = DocumentBuilder::new(DID, &signer.public_key())
        .handle("alice.test.dev")
        .rotation_keys(["did:key:zRotation"])
        .next_rotation_key_hashes([next.as_str()])
        .pds_endpoint("https://a.example")
        .service(Service::new(
            "#notes",
            "ExampleNotes",
            "https://notes.a.example",
        ))
        .build()
        .unwrap();
    let document = Document::try_from(&value).unwrap();
    assert_eq!(document.id, DID);
    assert_eq!(document.handle().as_deref(), Some("alice.test.dev"));
    assert_eq!(document.pds_endpoint(), Some("https://a.example"));
    assert_eq!(document.rotation_keys, ["did:key:zRotation"]);
    assert_eq!(document.next_rotation_key_hashes, [next]);
    assert_eq!(document.signing_key().unwrap(), signer.public_key());
    assert!(!document.context.is_empty());
    // an entry is found by its fragment or by its id in full
    let notes = document.service("#notes").unwrap();
    assert_eq!(notes.endpoint, "https://notes.a.example");
    assert_eq!(document.service("did:web:a.example#notes"), Some(notes));
    assert_eq!(document.service("notes"), Some(notes));
    let method = &document.verification_method[0];
    assert_eq!(method.controller, DID);
    assert_eq!(document.verification_method(&method.id), Some(method));
    assert!(document.service("#absent").is_none());
}

#[test]
fn a_document_read_skips_a_service_it_cannot_read_but_refuses_a_bad_shape() {
    let read = |json: serde_json::Value| Document::from_value(&json::to_value(&json).unwrap());
    // the DID spec allows an endpoint that is a map: skipped, not refused
    let document = read(serde_json::json!({
        "@context": "https://www.w3.org/ns/did/v1",
        "id": DID,
        "service": [
            {"id": "#map", "type": "Other", "serviceEndpoint": {"origins": ["https://x"]}},
            {"id": "#atproto_pds", "type": PDS_SERVICE_TYPE, "serviceEndpoint": "https://a.example"},
        ],
    }))
    .unwrap();
    assert_eq!(document.context, ["https://www.w3.org/ns/did/v1"]);
    assert_eq!(document.service.len(), 1);
    assert_eq!(document.pds_endpoint(), Some("https://a.example"));
    assert!(document.verification_method.is_empty());
    assert!(document.signing_key().is_err());
    // what every document must have, it must have in its shape
    assert!(read(serde_json::json!({"id": "not a did"})).is_err());
    assert!(read(serde_json::json!({"service": []})).is_err());
    assert!(read(serde_json::json!({"id": DID, "alsoKnownAs": "at://a.example"})).is_err());
    assert!(read(serde_json::json!({"id": DID, "verificationMethod": [{"id": "#k"}]})).is_err());
    // a service with no type is malformed, not merely unread
    let typeless = serde_json::json!({"id": "#x", "serviceEndpoint": "https://x"});
    assert!(read(serde_json::json!({"id": DID, "service": [typeless]})).is_err());
    // the first valid `at://` name is the claim; a malformed one before it
    // does not hide it
    let aliases = serde_json::json!(["at://not a handle", "at://Alice.Test.Dev"]);
    let document = read(serde_json::json!({"id": DID, "alsoKnownAs": aliases})).unwrap();
    assert_eq!(document.handle().as_deref(), Some("alice.test.dev"));
}
