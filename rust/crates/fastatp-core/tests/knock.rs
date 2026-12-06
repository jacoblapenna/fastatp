//! A browser pen's knock, signed with a real key.

use fastatp_core::challenge::{challenge_message, verify_knock};
use fastatp_core::crypto::{encode_did_key, sign_message, Algorithm, Curve, PrivateKey};

const DID: &str = "did:web:shelf.example:abc";

#[test]
fn a_knock_verifies_only_for_its_repo_nonce_and_pen() {
    // a fresh nonce each run, as a host mints one (a TID is base64url)
    let nonce = fastatp_core::tid::generate_tid();
    let nonce = nonce.as_str();
    for curve in [Curve::P256, Curve::K256] {
        let key = PrivateKey::generate(curve);
        let pen = encode_did_key(&key.public_key());
        let signature = sign_message(&key, &challenge_message(DID, nonce).unwrap());
        assert_eq!(
            verify_knock(DID, nonce, &pen, &signature),
            Some(Algorithm::Ecdsa(curve))
        );
        assert!(verify_knock("did:web:other.example", nonce, &pen, &signature).is_none());
        assert!(verify_knock(DID, &format!("{nonce}x"), &pen, &signature).is_none());
        let other = encode_did_key(&PrivateKey::generate(curve).public_key());
        assert!(verify_knock(DID, nonce, &other, &signature).is_none());
        assert!(verify_knock(DID, nonce, &pen, &signature[..63]).is_none());
        // a field that is not what it should be is a no, never an error
        assert!(verify_knock("not a did", nonce, &pen, &signature).is_none());
        assert!(verify_knock(DID, &format!("{nonce} "), &pen, &signature).is_none());
        assert!(verify_knock(DID, nonce, "did:web:alice.example", &signature).is_none());
    }
}
