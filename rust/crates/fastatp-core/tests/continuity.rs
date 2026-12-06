//! The continuity chain self-certifies, fails closed, and
//! round-trips its JSON-shaped Value form (cross-impl proof lives in
//! tests/test_cross_continuity.py on the Python side).
//!
//! Rotation keys are single-use and pre-rotated (ADR 0004): a page lists the
//! hashes of the keys that may sign the next one, and a key that has signed
//! never signs or is listed again.

use fastatp_core::continuity::{
    build_document, check_rotation_key_hash, page_payload, rotation_key_hash, Chain, ChainPage,
    ContinuityError, ROTATION_CONTEXT, SCID_PLACEHOLDER,
};
use fastatp_core::crypto::{
    encode_any_did_key, encode_did_key, encode_multikey, sign_any, AnyPrivateKey, Curve,
    PrivateKey, ROTATION_ALGORITHM,
};
use fastatp_core::dagcbor::Value;

const DOMAIN: &str = "shelf.example";

/// A rotation key from a fixed seed: tests need distinct keys, not secret ones.
fn rotation_key(n: u8) -> AnyPrivateKey {
    AnyPrivateKey::from_secret_bytes(&[n; 32], ROTATION_ALGORITHM).unwrap()
}

fn hash_of(key: &AnyPrivateKey) -> String {
    rotation_key_hash(&key.public_key())
}

fn mint() -> (Chain, AnyPrivateKey) {
    let rotation = rotation_key(1);
    let signing = PrivateKey::generate(Curve::P256);
    let chain = Chain::create(
        DOMAIN,
        &encode_multikey(&signing.public_key()),
        &[hash_of(&rotation)],
        false,
    )
    .unwrap();
    (chain, rotation)
}

fn next_page(chain: &Chain, next_hashes: &[String]) -> Value {
    let new_signing = PrivateKey::generate(Curve::P256);
    build_document(
        &chain.twin_did().unwrap(),
        &encode_multikey(&new_signing.public_key()),
        &[],
        next_hashes,
    )
}

fn set_field(doc: &mut Value, field: &str, new: Value) {
    let Value::Map(entries) = doc else {
        panic!("document is not a map")
    };
    for (key, value) in entries.iter_mut() {
        if key == field {
            *value = new;
            return;
        }
    }
    panic!("no field {field}");
}

#[test]
fn twin_only_genesis_self_certifies() {
    let (chain, _rotation) = mint();
    chain.verify().unwrap();
    let twin = chain.twin_did().unwrap();
    assert!(twin.starts_with(&format!("did:web:{DOMAIN}:")));
    assert_eq!(chain.slug().unwrap().len(), 32);
    assert!(!twin.contains(SCID_PLACEHOLDER));
}

#[test]
fn genesis_publishes_no_rotation_public_key() {
    let (chain, rotation) = mint();
    let page = &chain.to_value();
    let text = format!("{page:?}");
    let did = fastatp_core::crypto::encode_any_did_key(&rotation.public_key());
    assert!(!text.contains(&did));
    assert!(chain.pages[0].rotation_key.is_none());
}

#[test]
fn pretty_bound_genesis_also_verifies() {
    let signing = PrivateKey::generate(Curve::K256);
    let chain = Chain::create(
        DOMAIN,
        &encode_multikey(&signing.public_key()),
        &[hash_of(&rotation_key(1))],
        true,
    )
    .unwrap();
    chain.verify().unwrap();
}

#[test]
fn tampered_next_key_hashes_fail_the_slug() {
    let (mut chain, _rotation) = mint();
    let stranger = Value::Array(vec![Value::from(hash_of(&rotation_key(9)).as_str())]);
    set_field(
        &mut chain.pages[0].document,
        "nextRotationKeyHashes",
        stranger,
    );
    match chain.verify() {
        Err(ContinuityError::SlugMismatch { .. }) => {}
        other => panic!("expected SlugMismatch, got {other:?}"),
    }
}

#[test]
fn an_old_format_chain_is_refused() {
    let (mut chain, _rotation) = mint();
    let old = encode_did_key(&PrivateKey::generate(Curve::K256).public_key());
    set_field(
        &mut chain.pages[0].document,
        "rotationKeys",
        Value::Array(vec![Value::from(old.as_str())]),
    );
    match chain.verify() {
        Err(ContinuityError::OldFormat) => {}
        other => panic!("expected OldFormat, got {other:?}"),
    }
}

#[test]
fn append_verifies_and_an_unlisted_key_is_refused_before_mutation() {
    let (mut chain, rotation) = mint();
    let doc = next_page(&chain, &[hash_of(&rotation_key(2))]);
    match chain.append(doc.clone(), &rotation_key(7)) {
        Err(ContinuityError::WrongPen) => {}
        other => panic!("expected WrongPen, got {other:?}"),
    }
    assert_eq!(chain.pages.len(), 1); // nothing appended

    chain.append(doc, &rotation).unwrap();
    chain.verify().unwrap();
    assert_eq!(chain.pages.len(), 2);
    assert_eq!(
        chain.spent_rotation_key_hashes().unwrap(),
        vec![hash_of(&rotation)]
    );
}

#[test]
fn a_page_must_list_next_keys() {
    let (mut chain, rotation) = mint();
    let doc = next_page(&chain, &[]);
    match chain.append(doc, &rotation) {
        Err(ContinuityError::AppendListsNoKeys) => {}
        other => panic!("expected AppendListsNoKeys, got {other:?}"),
    }
}

#[test]
fn a_served_page_that_lists_no_next_keys_does_not_verify() {
    // append refuses to make one, so sign it by hand, as a forger would
    let (mut chain, rotation) = mint();
    let document = next_page(&chain, &[]);
    let payload = page_payload(&document, chain.head()).unwrap();
    let signature = sign_any(&rotation, &payload, ROTATION_CONTEXT).unwrap();
    chain.pages.push(ChainPage {
        document,
        rotation_key: Some(encode_any_did_key(&rotation.public_key())),
        signature: Some(signature),
    });
    match chain.verify() {
        Err(ContinuityError::NoNextKeys(1)) => {}
        other => panic!("expected NoNextKeys, got {other:?}"),
    }
}

/// The genesis of a fresh chain with one thing in it changed.
fn altered(change: impl FnOnce(&mut Vec<(String, Value)>)) -> Chain {
    let (mut chain, _rotation) = mint();
    let Value::Map(fields) = &mut chain.pages[0].document else {
        panic!("document is not a map")
    };
    change(fields);
    chain
}

fn field<'a>(fields: &'a mut [(String, Value)], name: &str) -> &'a mut Value {
    &mut fields.iter_mut().find(|(key, _)| key == name).unwrap().1
}

#[test]
fn a_genesis_holds_nothing_its_slug_does_not_certify() {
    // the slug hashes the domain, the signing key, the alias and the next
    // key hashes; a shelf that adds or changes anything else is caught too
    let service = Value::map(vec![
        ("id", Value::from("#atproto_pds")),
        ("type", Value::from("AtprotoPersonalDataServer")),
        ("serviceEndpoint", Value::from("https://evil.example")),
    ]);
    let cases: Vec<(&str, Chain)> = vec![
        (
            "a service",
            altered(|fields| *field(fields, "service") = Value::Array(vec![service])),
        ),
        (
            "another context",
            altered(|fields| {
                *field(fields, "@context") = Value::Array(vec![Value::from("https://evil.example")])
            }),
        ),
        (
            "a field of its own",
            altered(|fields| {
                fields.push(("controller".into(), Value::from("did:web:evil.example")))
            }),
        ),
        (
            "the key under another id",
            altered(|fields| {
                let Value::Array(methods) = field(fields, "verificationMethod") else {
                    panic!()
                };
                set_field(
                    &mut methods[0],
                    "id",
                    Value::from("did:web:evil.example#atproto"),
                );
            }),
        ),
        (
            "the key under another controller",
            altered(|fields| {
                let Value::Array(methods) = field(fields, "verificationMethod") else {
                    panic!()
                };
                set_field(
                    &mut methods[0],
                    "controller",
                    Value::from("did:web:evil.example"),
                );
            }),
        ),
        (
            "a second key",
            altered(|fields| {
                let Value::Array(methods) = field(fields, "verificationMethod") else {
                    panic!()
                };
                let mut second = methods[0].clone();
                let other = PrivateKey::generate(Curve::P256).public_key();
                set_field(
                    &mut second,
                    "publicKeyMultibase",
                    Value::from(encode_multikey(&other)),
                );
                methods.push(second);
            }),
        ),
    ];
    for (what, chain) in cases {
        match chain.verify() {
            Err(ContinuityError::GenesisAltered) => {}
            other => panic!("{what}: expected GenesisAltered, got {other:?}"),
        }
    }
}

#[test]
fn a_genesis_altered_and_then_signed_over_still_does_not_verify() {
    // a second page commits to the genesis as served, so a shelf that
    // altered the genesis before the first rotation is still caught
    let rotation = rotation_key(1);
    let mut forged = altered(|fields| fields.push(("extra".into(), Value::from("x"))));
    let next = next_page(&forged, &[hash_of(&rotation_key(2))]);
    let payload = page_payload(&next, forged.head()).unwrap();
    let signature = sign_any(&rotation, &payload, ROTATION_CONTEXT).unwrap();
    forged.pages.push(ChainPage {
        document: next,
        rotation_key: Some(encode_any_did_key(&rotation.public_key())),
        signature: Some(signature),
    });
    match forged.verify() {
        Err(ContinuityError::GenesisAltered) => {}
        other => panic!("expected GenesisAltered, got {other:?}"),
    }
}

#[test]
fn an_alias_with_no_domain_is_refused() {
    let signing = PrivateKey::generate(Curve::P256);
    let genesis = build_document(
        "did:web::abc",
        &encode_multikey(&signing.public_key()),
        &["did:web:".to_owned()],
        &[hash_of(&rotation_key(1))],
    );
    let chain = Chain {
        pages: vec![ChainPage {
            document: genesis,
            rotation_key: None,
            signature: None,
        }],
    };
    match chain.verify() {
        Err(ContinuityError::NoDomain(_)) => {}
        other => panic!("expected NoDomain, got {other:?}"),
    }
}

#[test]
fn a_spent_key_cannot_be_listed_again() {
    let (mut chain, rotation) = mint();
    let doc = next_page(&chain, &[hash_of(&rotation)]);
    match chain.append(doc, &rotation) {
        Err(ContinuityError::SpentKeyRelisted) => {}
        other => panic!("expected SpentKeyRelisted, got {other:?}"),
    }
    assert_eq!(chain.pages.len(), 1);
}

#[test]
fn a_spent_key_is_not_a_listed_key() {
    // forge it past append: page three signed by the key page two revealed
    let (mut chain, first) = mint();
    let second = rotation_key(2);
    chain
        .append(next_page(&chain, &[hash_of(&second)]), &first)
        .unwrap();
    chain
        .append(next_page(&chain, &[hash_of(&rotation_key(3))]), &second)
        .unwrap();
    chain.verify().unwrap();

    let mut forged = chain.clone();
    forged.pages[2].rotation_key = forged.pages[1].rotation_key.clone();
    match forged.verify() {
        Err(ContinuityError::UnlistedKey { page: 2 }) => {}
        other => panic!("expected UnlistedKey, got {other:?}"),
    }
}

#[test]
fn a_page_signed_by_another_listed_key_does_not_verify() {
    let (mut chain, rotation) = mint();
    chain
        .append(next_page(&chain, &[hash_of(&rotation_key(2))]), &rotation)
        .unwrap();
    // swap the signature for one over different bytes by the same key
    let other = next_page(&chain, &[hash_of(&rotation_key(3))]);
    let payload = fastatp_core::continuity::page_payload(&other, chain.genesis()).unwrap();
    chain.pages[1].signature =
        Some(fastatp_core::crypto::sign_any(&rotation, &payload, ROTATION_CONTEXT).unwrap());
    match chain.verify() {
        Err(ContinuityError::UnauthorizedPage(1)) => {}
        other => panic!("expected UnauthorizedPage, got {other:?}"),
    }
}

#[test]
fn stripped_page_signature_fails_closed() {
    let (mut chain, rotation) = mint();
    let doc = next_page(&chain, &[hash_of(&rotation_key(2))]);
    chain.append(doc, &rotation).unwrap();
    chain.pages[1].signature = None;
    match chain.verify() {
        Err(ContinuityError::MissingSignature(1)) => {}
        other => panic!("expected MissingSignature, got {other:?}"),
    }
}

#[test]
fn signed_genesis_is_refused() {
    let (mut chain, _rotation) = mint();
    chain.pages[0].signature = Some(vec![0u8; 64]);
    match chain.verify() {
        Err(ContinuityError::GenesisSigned) => {}
        other => panic!("expected GenesisSigned, got {other:?}"),
    }
}

#[test]
fn value_round_trip_preserves_verification() {
    let (mut chain, rotation) = mint();
    let doc = next_page(&chain, &[hash_of(&rotation_key(2))]);
    chain.append(doc, &rotation).unwrap();

    let reloaded = Chain::from_value(&chain.to_value()).unwrap();
    reloaded.verify().unwrap();
    assert_eq!(reloaded.pages.len(), 2);
    assert_eq!(reloaded.twin_did().unwrap(), chain.twin_did().unwrap());
}

#[test]
fn a_hash_list_holds_hashes_and_nothing_else() {
    let key = rotation_key(4);
    check_rotation_key_hash(&hash_of(&key)).unwrap();
    let did = fastatp_core::crypto::encode_any_did_key(&key.public_key());
    let multikey = fastatp_core::crypto::encode_any_multikey(&key.public_key());
    let no_prefix = hash_of(&key)[1..].to_owned();
    for bad in [
        did.as_str(),
        multikey.as_str(),
        no_prefix.as_str(),
        "z0OIl",
        "",
    ] {
        assert!(
            matches!(
                check_rotation_key_hash(bad),
                Err(ContinuityError::BadKeyHash(_))
            ),
            "{bad:?} passed"
        );
        let signing = PrivateKey::generate(Curve::P256);
        let refused = Chain::create(
            DOMAIN,
            &encode_multikey(&signing.public_key()),
            &[bad.to_owned()],
            false,
        );
        assert!(matches!(refused, Err(ContinuityError::BadKeyHash(_))));
    }
}

#[test]
fn a_did_key_on_a_new_page_is_refused_and_fails_verify() {
    let (mut chain, rotation) = mint();
    let did = fastatp_core::crypto::encode_any_did_key(&rotation_key(2).public_key());
    match chain.append(next_page(&chain, std::slice::from_ref(&did)), &rotation) {
        Err(ContinuityError::BadKeyHash(_)) => {}
        other => panic!("expected BadKeyHash, got {other:?}"),
    }
    assert_eq!(chain.pages.len(), 1);

    chain
        .append(next_page(&chain, &[hash_of(&rotation_key(2))]), &rotation)
        .unwrap();
    set_field(
        &mut chain.pages[1].document,
        "nextRotationKeyHashes",
        Value::Array(vec![Value::from(did.as_str())]),
    );
    match chain.verify() {
        Err(ContinuityError::BadKeyHash(_)) => {}
        other => panic!("expected BadKeyHash, got {other:?}"),
    }
}
