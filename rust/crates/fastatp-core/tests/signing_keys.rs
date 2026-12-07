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

// --- the builder's choice of algorithm (ADR 0009) -----------------------------

mod chosen_algorithm {
    use fastatp_core::cid::Cid;
    use fastatp_core::commit::Commit;
    use fastatp_core::continuity::ROTATION_CONTEXT;
    use fastatp_core::crypto::{
        encode_any_did_key, encode_any_multikey, sign_any, verify_any, AcceptedAlgorithms,
        Algorithm, AnyPrivateKey, AnyPublicKey, Curve, SoftwareSigner, COMMIT_CONTEXT,
        MLDSA87_SIGNATURE_LEN, POST_QUANTUM_SIGNING_ALGORITHM, SIGNING_ALGORITHM,
    };
    use fastatp_core::dagcbor::Value;
    use fastatp_core::resolve::{record_signing_keys, signing_key_candidates, ResolveError};

    const DID: &str = "did:web:a.example";

    fn method(fragment: &str, key: &AnyPublicKey) -> Value {
        Value::map(vec![
            ("id", Value::String(format!("{DID}#{fragment}"))),
            ("type", Value::String("Multikey".to_owned())),
            (
                "publicKeyMultibase",
                Value::String(encode_any_multikey(key)),
            ),
        ])
    }

    fn document(methods: Vec<Value>) -> Value {
        Value::map(vec![
            ("id", Value::String(DID.to_owned())),
            ("verificationMethod", Value::Array(methods)),
        ])
    }

    fn key(algorithm: Algorithm) -> AnyPrivateKey {
        AnyPrivateKey::generate(algorithm)
    }

    fn commit_by(key: &AnyPrivateKey) -> Commit {
        let data = Cid::from_dag_cbor(b"\xa0");
        let signer = SoftwareSigner::new(key.clone());
        pollster::block_on(Commit::create(
            DID.to_owned(),
            data,
            "3jzfcijpj2z2a".to_owned(),
            &signer,
        ))
        .unwrap()
    }

    #[test]
    fn the_default_accepts_what_atproto_verifies_and_nothing_else() {
        let default = AcceptedAlgorithms::default();
        assert_eq!(default, AcceptedAlgorithms::atproto());
        assert!(default.accepts(Algorithm::Ecdsa(Curve::K256)));
        assert!(default.accepts(Algorithm::Ecdsa(Curve::P256)));
        assert!(default.accepts(SIGNING_ALGORITHM.into()));
        assert!(!default.accepts(POST_QUANTUM_SIGNING_ALGORITHM));

        let both = AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM);
        assert!(both.accepts(POST_QUANTUM_SIGNING_ALGORITHM));
        assert!(both.accepts(SIGNING_ALGORITHM.into()));

        let only = AcceptedAlgorithms::only([POST_QUANTUM_SIGNING_ALGORITHM]);
        assert!(!only.accepts(SIGNING_ALGORITHM.into()));
        assert!(!AcceptedAlgorithms::only([]).accepts(SIGNING_ALGORITHM.into()));

        assert_eq!(
            AcceptedAlgorithms::parse(&["k256", "p256", "mldsa-87"]).unwrap(),
            both
        );
        assert!(AcceptedAlgorithms::parse(&["rsa"]).is_err());
    }

    #[test]
    fn a_post_quantum_commit_keeps_its_shape_and_verifies_under_its_own_key_only() {
        let pen = key(POST_QUANTUM_SIGNING_ALGORITHM);
        let commit = commit_by(&pen);
        assert_eq!(commit.sig.len(), MLDSA87_SIGNATURE_LEN);
        assert_eq!(commit.version, 3);
        // the same commit, read back from its bytes
        let read = Commit::from_dag_cbor(&commit.to_dag_cbor()).unwrap();
        assert!(read.verify_any(&pen.public_key()));

        let stranger = key(POST_QUANTUM_SIGNING_ALGORITHM).public_key();
        assert!(!read.verify_any(&stranger));
        let ecdsa = key(SIGNING_ALGORITHM.into()).public_key();
        assert!(!read.verify_any(&ecdsa));

        // and an ECDSA commit is what it always was: 64 bytes, verified
        // by either door
        let old = key(SIGNING_ALGORITHM.into());
        let commit = commit_by(&old);
        assert_eq!(commit.sig.len(), 64);
        assert!(commit.verify_any(&old.public_key()));
        let AnyPublicKey::Ecdsa(public) = old.public_key() else {
            unreachable!()
        };
        assert!(commit.verify(&public));
        assert!(!commit.verify_any(&pen.public_key()));
    }

    #[test]
    fn a_commit_signature_is_never_a_rotation_signature() {
        // one key used in both roles: what it signs in one is refused in
        // the other
        let both_roles = key(POST_QUANTUM_SIGNING_ALGORITHM);
        let commit = commit_by(&both_roles);
        let payload = commit.unsigned_dag_cbor();
        let public = both_roles.public_key();
        assert!(verify_any(&public, &payload, &commit.sig, COMMIT_CONTEXT));
        assert!(!verify_any(
            &public,
            &payload,
            &commit.sig,
            ROTATION_CONTEXT
        ));
        assert!(!verify_any(&public, &payload, &commit.sig, b""));

        let page = sign_any(&both_roles, &payload, ROTATION_CONTEXT).unwrap();
        let mut forged = commit.clone();
        forged.sig = page;
        assert!(!forged.verify_any(&public));
    }

    #[test]
    fn a_key_of_an_algorithm_not_accepted_is_never_a_candidate() {
        let pq = key(POST_QUANTUM_SIGNING_ALGORITHM).public_key();
        let document = document(vec![method("atproto", &pq)]);

        // the default says why, and names the algorithm
        for refused in [
            record_signing_keys(&document, &AcceptedAlgorithms::default()).map(|_| ()),
            signing_key_candidates(&document).map(|_| ()),
        ] {
            let error = refused.unwrap_err();
            assert!(matches!(
                &error,
                ResolveError::AlgorithmNotAccepted { did, algorithm }
                    if did == DID && *algorithm == POST_QUANTUM_SIGNING_ALGORITHM
            ));
            let said = error.to_string();
            assert!(said.contains("mldsa-87"), "{said}");
            assert!(said.contains("not chosen to accept"), "{said}");
        }

        let accepting = AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM);
        let found = record_signing_keys(&document, &accepting).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(encode_any_multikey(&found[0]), encode_any_multikey(&pq));

        // a peer that accepts post-quantum only refuses an ECDSA document
        let ecdsa = key(SIGNING_ALGORITHM.into()).public_key();
        let old = self::document(vec![method("atproto", &ecdsa)]);
        let only = AcceptedAlgorithms::only([POST_QUANTUM_SIGNING_ALGORITHM]);
        assert!(matches!(
            record_signing_keys(&old, &only),
            Err(ResolveError::AlgorithmNotAccepted { .. })
        ));

        // a document with both gives each peer the keys it accepts
        let mixed = self::document(vec![method("key-1", &ecdsa), method("atproto", &pq)]);
        let names = |accepted: &AcceptedAlgorithms| {
            record_signing_keys(&mixed, accepted)
                .unwrap()
                .iter()
                .map(|key| key.algorithm())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&AcceptedAlgorithms::default()).len(), 1);
        assert_eq!(names(&only), vec![POST_QUANTUM_SIGNING_ALGORITHM]);
        assert_eq!(
            names(&accepting),
            vec![POST_QUANTUM_SIGNING_ALGORITHM, SIGNING_ALGORITHM.into()]
        );
    }

    #[test]
    fn a_post_quantum_rotation_key_is_never_a_signing_key() {
        let pq = key(POST_QUANTUM_SIGNING_ALGORITHM).public_key();
        let mut document = document(vec![method("atproto", &pq)]);
        let Value::Map(entries) = &mut document else {
            unreachable!()
        };
        entries.push((
            "rotationKeys".to_owned(),
            Value::Array(vec![Value::String(encode_any_did_key(&pq))]),
        ));
        let accepting = AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM);
        assert!(matches!(
            record_signing_keys(&document, &accepting),
            Err(ResolveError::NoSigningKey(_))
        ));
    }

    #[test]
    fn a_stored_key_is_read_as_the_post_quantum_key_it_is_named_to_be() {
        let pen = key(POST_QUANTUM_SIGNING_ALGORITHM);
        let name = encode_any_multikey(&pen.public_key());
        let bytes = pen.secret_bytes();
        let read = AnyPrivateKey::from_secret_bytes_matching(bytes.as_slice(), &[&name]).unwrap();
        assert_eq!(read.algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
        assert_eq!(encode_any_multikey(&read.public_key()), name);

        // the same bytes are not some other key's
        let other = encode_any_multikey(&key(POST_QUANTUM_SIGNING_ALGORITHM).public_key());
        assert!(AnyPrivateKey::from_secret_bytes_matching(bytes.as_slice(), &[&other]).is_none());
    }
}
