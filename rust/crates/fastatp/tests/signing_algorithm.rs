//! The builder chooses the algorithm that signs records (ADR 0009): a
//! post-quantum peer signs everything with its pen, peers that chose to
//! accept its algorithm read it, and a default peer refuses it and says
//! why. The default peer itself is what it was.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fastatp::crypto::{
    AcceptedAlgorithms, Signer, POST_QUANTUM_SIGNING_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp::dagcbor::Value;
use fastatp::identity::{Identity, IdentityError};
use fastatp::mirror::{MirrorError, RepoMirror};
use fastatp::policy::Refusal;
use fastatp::proof::{self, Expect, VerifyError};
use fastatp::resolver::{KeyResolver, ResolveError, Resolver};
use fastatp::BoxFuture;
use fastatp_core::crypto::MLDSA87_SIGNATURE_LEN;

const NOTE: &str = "com.example.note";

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(future)
}

fn note(text: &str) -> Value {
    Value::map(vec![("text", Value::from(text))])
}

/// The documents a test's peers publish, by DID.
#[derive(Clone, Default)]
struct Table(Arc<Mutex<HashMap<String, Value>>>);

impl Table {
    fn publish(&self, identity: &Identity) {
        let document = identity.pretty_document().unwrap();
        self.0
            .lock()
            .unwrap()
            .insert(identity.did().to_owned(), document);
    }
}

impl Resolver for Table {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            self.0
                .lock()
                .unwrap()
                .get(did)
                .cloned()
                .ok_or_else(|| ResolveError::NoResolver(did.to_owned()))
        })
    }
}

async fn post_quantum(domain: &str) -> Identity {
    Identity::builder()
        .domain(domain)
        .ephemeral_ok(true)
        .algorithm(POST_QUANTUM_SIGNING_ALGORITHM)
        .bootstrap()
        .await
        .unwrap()
}

fn both() -> AcceptedAlgorithms {
    AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM)
}

#[test]
fn a_post_quantum_pen_says_what_it_is_and_signs_commits() {
    run(async {
        let pen = Signer::generate(POST_QUANTUM_SIGNING_ALGORITHM);
        assert_eq!(pen.algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
        assert!(pen.software_key().is_some());
        let signature = pen.sign(b"hello").await.unwrap();
        assert_eq!(signature.len(), MLDSA87_SIGNATURE_LEN);
        let key = pen.public_key();
        assert!(key.verify_commit(b"hello", &signature));
        assert_eq!(key.algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
        // it is not an ECDSA key, and says so without a panic
        assert!(key.ecdsa().is_none());
        // a large key is not printed whole, as a pen or by itself
        assert!(format!("{pen:?}").len() < 200);
        assert!(format!("{key:?}").len() < 200);

        // the default pen is asked the same way, and is what it was
        let pen = Signer::generate(SIGNING_ALGORITHM);
        assert_eq!(pen.algorithm(), SIGNING_ALGORITHM.into());
        assert!(pen.software_key().is_some());
        let compact = pen.sign(b"hello").await.unwrap();
        assert_eq!(compact.len(), 64);
        let key = pen.public_key();
        assert!(key.verify_commit(b"hello", &compact));
        let ecdsa = key.ecdsa().expect("the default pen is ECDSA");
        assert!(fastatp::crypto::verify_signature(ecdsa, b"hello", &compact));
        assert_eq!(pen.did_key(), fastatp::crypto::encode_did_key(ecdsa));
        // one key is itself, typed either way, and no other
        assert_eq!(key, *ecdsa);
        assert_ne!(key, Signer::generate(SIGNING_ALGORITHM).public_key());
        assert_ne!(
            key,
            Signer::generate(POST_QUANTUM_SIGNING_ALGORITHM).public_key()
        );
    });
}

#[test]
fn a_post_quantum_peer_needs_a_domain() {
    run(async {
        let asked = Identity::builder()
            .algorithm(POST_QUANTUM_SIGNING_ALGORITHM)
            .bootstrap()
            .await;
        let given = Identity::builder()
            .signer(Signer::generate(POST_QUANTUM_SIGNING_ALGORITHM))
            .bootstrap()
            .await;
        for refused in [asked, given] {
            let Err(error) = refused else {
                panic!("a post-quantum pen was given a did:key");
            };
            assert!(matches!(
                error,
                IdentityError::DomainRequired(algorithm)
                    if algorithm == POST_QUANTUM_SIGNING_ALGORITHM
            ));
            assert!(error.to_string().contains("domain"));
        }
    });
}

#[test]
fn a_proof_is_read_only_by_a_peer_that_accepts_its_algorithm() {
    run(async {
        let table = Table::default();
        let mut alice = post_quantum("alice.example").await;
        table.publish(&alice);
        alice
            .repo_mut()
            .put_record(NOTE, "first", note("hello"))
            .await
            .unwrap();
        let mail = alice.repo().prove(NOTE, "first").unwrap();

        let accepted = both();
        let expect = Expect::any().signer(alice.did()).accepting(&accepted);
        let read = proof::verify(&mail, &table, expect).await.unwrap();
        assert_eq!(read.record, note("hello"));

        // the default peer refuses, and says why
        let refused = proof::verify(&mail, &table, Expect::any())
            .await
            .unwrap_err();
        assert!(matches!(
            &refused,
            VerifyError::AlgorithmNotAccepted { signer, algorithm }
                if signer == alice.did() && *algorithm == POST_QUANTUM_SIGNING_ALGORITHM
        ));
        let said = refused.to_string();
        assert!(
            said.contains("mldsa-87") && said.contains("not chosen to accept"),
            "{said}"
        );

        // a peer that accepts post-quantum only refuses an ECDSA peer
        let mut bob = Identity::builder().bootstrap().await.unwrap();
        bob.repo_mut()
            .put_record(NOTE, "first", note("hi"))
            .await
            .unwrap();
        let old = bob.repo().prove(NOTE, "first").unwrap();
        let only = AcceptedAlgorithms::only([POST_QUANTUM_SIGNING_ALGORITHM]);
        let refused = proof::verify(&old, &KeyResolver, Expect::any().accepting(&only))
            .await
            .unwrap_err();
        assert!(matches!(refused, VerifyError::AlgorithmNotAccepted { .. }));
        // which the default, and a peer that accepts both, still read
        assert!(proof::verify(&old, &KeyResolver, Expect::any())
            .await
            .is_ok());
        let expect = Expect::any().accepting(&accepted);
        assert!(proof::verify(&old, &KeyResolver, expect).await.is_ok());
    });
}

#[test]
fn a_mirror_follows_a_post_quantum_repo_only_when_told_to_accept_it() {
    run(async {
        let table = Table::default();
        let mut alice = post_quantum("alice.example").await;
        table.publish(&alice);
        alice
            .repo_mut()
            .put_record(NOTE, "first", note("hello"))
            .await
            .unwrap();
        let car = alice.repo().export_car().unwrap();

        let mut copy = RepoMirror::new(alice.did(), table.clone()).accepting(both());
        copy.load_checkpoint(&car).await.unwrap();
        assert_eq!(copy.get_record(NOTE, "first").unwrap(), Some(note("hello")));

        let mut default = RepoMirror::new(alice.did(), table.clone());
        let refused = default.load_checkpoint(&car).await.unwrap_err();
        assert!(matches!(
            &refused,
            MirrorError::AlgorithmNotAccepted { did, algorithm }
                if did == alice.did() && *algorithm == POST_QUANTUM_SIGNING_ALGORITHM
        ));
        assert_eq!(refused.refusal(), Refusal::AlgorithmNotAccepted);
        assert!(refused.to_string().contains("mldsa-87"));
        assert!(default.commit().is_none());
    });
}

/// With a state directory, which keeps its repo in SQLite.
#[cfg(feature = "sqlite")]
mod kept {
    use fastatp::crypto::{AnyPrivateKey, ROTATION_ALGORITHM};
    use fastatp::did::rotation_key_hash;
    use fastatp::resolver::signing_key;

    use super::*;

    #[test]
    fn a_post_quantum_identity_is_minted_once_and_loaded_from_then_on() {
        run(async {
            let state = tempfile::tempdir().unwrap();
            let builder = || {
                Identity::builder()
                    .domain("alice.example")
                    .state_dir(state.path())
                    .algorithm(POST_QUANTUM_SIGNING_ALGORITHM)
            };
            let mut alice = builder().bootstrap().await.unwrap();
            assert_eq!(alice.did(), "did:web:alice.example");
            assert_eq!(alice.signer().algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
            alice
                .repo_mut()
                .put_record(NOTE, "first", note("hello"))
                .await
                .unwrap();
            let head = alice.repo().commit().clone();
            assert_eq!(head.sig.len(), MLDSA87_SIGNATURE_LEN);
            assert!(head.verify(&alice.signer().public_key()));

            // the document names the key where it names any signing key
            let document = alice.pretty_document().unwrap();
            let named = signing_key(&document).unwrap();
            assert_eq!(named.algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
            assert_eq!(
                fastatp::crypto::encode_multikey(&named),
                alice.signer().multikey()
            );
            // and a reader that needs one of atproto's two curves is told
            // there is none, by the key and by the strict decoder alike
            assert!(named.ecdsa().is_none());
            assert!(fastatp::crypto::decode_ecdsa_multikey(&alice.signer().multikey()).is_err());

            let multikey = alice.signer().multikey();
            drop(alice);
            let again = builder().bootstrap().await.unwrap();
            assert_eq!(again.signer().multikey(), multikey);
            assert_eq!(again.repo().commit(), &head);
            assert!(again.repo().get_record(NOTE, "first").unwrap().is_some());
            // the same state loads without being told the algorithm again
            let plain = Identity::builder()
                .domain("alice.example")
                .state_dir(state.path())
                .bootstrap()
                .await
                .unwrap();
            assert_eq!(plain.signer().multikey(), multikey);
        });
    }

    #[test]
    fn changing_algorithm_is_a_rotation() {
        run(async {
            let state = tempfile::tempdir().unwrap();
            let cold = AnyPrivateKey::generate(ROTATION_ALGORITHM);
            let next = AnyPrivateKey::generate(ROTATION_ALGORITHM);
            let mut alice = Identity::builder()
                .domain("alice.example")
                .state_dir(state.path())
                .next_rotation_keys([rotation_key_hash(&cold.public_key())])
                .bootstrap()
                .await
                .unwrap();
            alice
                .repo_mut()
                .put_record(NOTE, "first", note("hello"))
                .await
                .unwrap();
            assert_eq!(alice.repo().commit().sig.len(), 64);

            let table = Table::default();
            table.publish(&alice);
            let mut follower = RepoMirror::new(alice.did(), table.clone());
            follower
                .load_checkpoint(&alice.repo().export_car().unwrap())
                .await
                .unwrap();

            let new_pen = Signer::generate(POST_QUANTUM_SIGNING_ALGORITHM);
            alice
                .rotate(
                    new_pen.clone(),
                    &cold,
                    &[rotation_key_hash(&next.public_key())],
                )
                .await
                .unwrap();
            table.publish(&alice);
            // one commit re-vouches for the whole repo under the new key
            let head = alice.repo().commit().clone();
            assert_eq!(head.sig.len(), MLDSA87_SIGNATURE_LEN);
            assert!(head.verify(&new_pen.public_key()));
            assert!(alice.repo().get_record(NOTE, "first").unwrap().is_some());

            // a follower that does not accept the new algorithm refuses the
            // repo from here on; one that does carries on
            let car = alice.repo().export_car().unwrap();
            assert!(matches!(
                follower.load_checkpoint(&car).await,
                Err(MirrorError::AlgorithmNotAccepted { .. })
            ));
            let mut follower = RepoMirror::new(alice.did(), table.clone()).accepting(both());
            follower.load_checkpoint(&car).await.unwrap();

            // and the identity loads again on its post-quantum pen
            drop(alice);
            let again = Identity::builder()
                .domain("alice.example")
                .state_dir(state.path())
                .bootstrap()
                .await
                .unwrap();
            assert_eq!(again.signer().multikey(), new_pen.multikey());
            assert_eq!(again.repo().commit(), &head);
        });
    }
}
