//! A browser pen's knock, signed with a real key.

use fastatp_core::challenge::{challenge_message, verify_knock};
use fastatp_core::crypto::{encode_did_key, sign_message, Curve, PrivateKey};

const DID: &str = "did:web:shelf.example:abc";
const NONCE: &str = "n0nce_-A";

#[test]
fn a_knock_verifies_only_for_its_repo_nonce_and_pen() {
    for curve in [Curve::P256, Curve::K256] {
        let key = PrivateKey::generate(curve);
        let pen = encode_did_key(&key.public_key());
        let signature = sign_message(&key, &challenge_message(DID, NONCE).unwrap());
        assert!(verify_knock(DID, NONCE, &pen, &signature));
        assert!(!verify_knock(
            "did:web:other.example",
            NONCE,
            &pen,
            &signature
        ));
        assert!(!verify_knock(DID, "other", &pen, &signature));
        let other = encode_did_key(&PrivateKey::generate(curve).public_key());
        assert!(!verify_knock(DID, NONCE, &other, &signature));
        assert!(!verify_knock(DID, NONCE, &pen, &signature[..63]));
        // a field that is not what it should be is a no, never an error
        assert!(!verify_knock("not a did", NONCE, &pen, &signature));
        assert!(!verify_knock(DID, "bad nonce", &pen, &signature));
        assert!(!verify_knock(
            DID,
            NONCE,
            "did:web:alice.example",
            &signature
        ));
    }
}
