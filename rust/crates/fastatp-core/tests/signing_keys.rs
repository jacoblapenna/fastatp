//! Which keys of a DID document may have signed a record. Here, and not
//! beside the function, because a test has to pick curves and only the
//! crypto module and the tests may (`algorithm_seam.rs`).

use fastatp_core::crypto::{encode_did_key, encode_multikey, Curve, PrivateKey, PublicKey};
use fastatp_core::dagcbor::Value;
use fastatp_core::resolve::{signing_key_candidates, ResolveError};

#[test]
fn a_documents_candidate_keys_put_atproto_first_and_never_a_rotation_key() {
    let key = |curve| PrivateKey::generate(curve).public_key();
    let (first, atproto, rotation) = (key(Curve::K256), key(Curve::P256), key(Curve::K256));
    let (second, old) = (key(Curve::P256), key(Curve::K256));
    let method = |id: &str, key: &PublicKey| {
        Value::map(vec![
            ("id", Value::String(id.to_owned())),
            ("type", Value::String("Multikey".to_owned())),
            ("publicKeyMultibase", Value::String(encode_multikey(key))),
        ])
    };
    let document = |methods: Vec<Value>| {
        Value::map(vec![
            ("id", Value::String("did:web:a.example".to_owned())),
            ("verificationMethod", Value::Array(methods)),
            (
                "rotationKeys",
                Value::Array(vec![Value::String(encode_did_key(&rotation))]),
            ),
        ])
    };
    let names = |keys: Vec<PublicKey>| keys.iter().map(encode_multikey).collect::<Vec<_>>();

    let broken = Value::map(vec![
        ("id", Value::String("did:web:a.example#broken".to_owned())),
        ("publicKeyMultibase", Value::String("zNotAKey".to_owned())),
    ]);
    let found = signing_key_candidates(&document(vec![
        method("did:web:a.example#key-1", &first),
        broken.clone(),
        method("did:web:a.example#rotation", &rotation),
        method("did:web:a.example#atproto", &atproto),
        method("did:web:a.example#key-2", &second),
    ]))
    .unwrap();
    // #atproto first, the rest in order; the broken one and the
    // rotation key are passed over
    assert_eq!(
        names(found),
        names(vec![atproto.clone(), first.clone(), second.clone()])
    );

    // a key written as a 2019 method is read
    let legacy_method = |key: &PublicKey| {
        Value::map(vec![
            ("id", Value::String("did:web:a.example#old".to_owned())),
            (
                "type",
                Value::String("EcdsaSecp256k1VerificationKey2019".to_owned()),
            ),
            (
                "publicKeyMultibase",
                Value::String(format!(
                    "z{}",
                    bs58::encode(key.compressed_point()).into_string()
                )),
            ),
        ])
    };
    let found = signing_key_candidates(&document(vec![legacy_method(&old)])).unwrap();
    assert_eq!(names(found), names(vec![old]));
    // and a rotation key written that way is still a rotation key
    let legacy = legacy_method(&rotation);
    for unusable in [vec![], vec![broken], vec![legacy]] {
        let refused = signing_key_candidates(&document(unusable)).unwrap_err();
        assert!(matches!(&refused, ResolveError::NoSigningKey(did) if did == "did:web:a.example"));
        assert!(!refused.is_not_found());
        assert!(refused
            .to_string()
            .starts_with("did:web:a.example: document has no usable signing key"));
    }

    // rotationKeys that cannot be read is no reason to trust every key
    for unreadable in [
        Value::String(encode_did_key(&rotation)),
        Value::Array(vec![Value::Integer(7)]),
    ] {
        let document = Value::map(vec![
            ("id", Value::String("did:web:a.example".to_owned())),
            (
                "verificationMethod",
                Value::Array(vec![method("did:web:a.example#atproto", &rotation)]),
            ),
            ("rotationKeys", unreadable),
        ]);
        let refused = signing_key_candidates(&document).unwrap_err();
        assert!(matches!(refused, ResolveError::BadRotationKeys(_)));
    }
}
