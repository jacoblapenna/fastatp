//! Identity: the durability contract, what is written where, rotation, a
//! pen in hardware, and adoption.
//!
//! A state directory keeps its repo in the built-in SQLite, so these need
//! the `sqlite` feature.
#![cfg(feature = "sqlite")]

use std::fs;
use std::path::Path;

use fastatp::crypto::{
    encode_did_key, sign_message, AnyPrivateKey, CryptoError, HardwareSigner, PrivateKey,
    PublicKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp::dagcbor::Value;
use fastatp::did::rotation_key_hash;
use fastatp::identity::{Identity, IdentityBuilder, IdentityError};
use fastatp::storage::Storage;
use fastatp::BoxFuture;

const NOTE: &str = "com.example.note";

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(future)
}

fn note(text: &str) -> Value {
    Value::map(vec![("text", Value::from(text))])
}

fn web(state: &Path) -> IdentityBuilder {
    Identity::builder().domain("alice.example").state_dir(state)
}

fn cold_key() -> (AnyPrivateKey, String) {
    let key = AnyPrivateKey::generate(ROTATION_ALGORITHM);
    let did = encode_did_key(&key.public_key());
    (key, did)
}

fn meta(state: &Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(state.join("identity.json")).unwrap()).unwrap()
}

/// Stands in for a device: it signs, and never hands its key over.
struct Device(PrivateKey);

impl HardwareSigner for Device {
    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, CryptoError>> {
        Box::pin(async move { Ok(sign_message(&self.0, message).to_vec()) })
    }
}

fn device() -> (Signer, PrivateKey) {
    let key = PrivateKey::generate(SIGNING_ALGORITHM);
    (Signer::hardware(Device(key.clone())), key)
}

#[test]
fn a_did_key_peer_needs_nothing_and_a_state_dir_makes_it_last() {
    run(async {
        let ephemeral = Identity::builder().bootstrap().await.unwrap();
        assert_eq!(ephemeral.did(), ephemeral.signer().did_key());
        assert!(ephemeral.chain().is_none() && ephemeral.state_dir().is_none());
        assert!(matches!(
            ephemeral.pretty_document().unwrap_err(),
            IdentityError::NotDidWeb
        ));

        let state = tempfile::tempdir().unwrap();
        let mut first = Identity::builder()
            .state_dir(state.path())
            .bootstrap()
            .await
            .unwrap();
        first
            .repo_mut()
            .put_record(NOTE, "a", note("kept"))
            .await
            .unwrap();
        let again = Identity::builder()
            .state_dir(state.path())
            .bootstrap()
            .await
            .unwrap();
        assert_eq!(again.did(), first.did());
        assert_eq!(
            again.repo().get_record(NOTE, "a").unwrap(),
            Some(note("kept"))
        );
        assert_eq!(again.repo().seq(), 1);
        assert_eq!(meta(state.path())["kind"], "did:key");

        // a did:key's name is its key: it cannot rotate
        let (cold, next) = cold_key();
        let mut again = again;
        let refused = again
            .rotate(Signer::generate(SIGNING_ALGORITHM), &cold, &[next])
            .await;
        assert!(matches!(refused.unwrap_err(), IdentityError::NotDidWeb));
    });
}

#[test]
fn a_domain_that_makes_no_did_is_refused_before_anything_is_minted() {
    run(async {
        for malformed in ["not a domain", "alice.example/path", ""] {
            let refused = Identity::builder()
                .domain(malformed)
                .ephemeral_ok(true)
                .bootstrap()
                .await;
            let why = refused.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(
                why.contains("does not make a did:web"),
                "{malformed:?}: {why}"
            );
        }
        // a port is part of a did:web domain, percent-encoded
        let ported = Identity::builder()
            .domain("localhost%3A8080")
            .ephemeral_ok(true)
            .bootstrap()
            .await
            .unwrap();
        assert!(ported.pretty_document().is_ok());
    });
}

#[test]
fn a_domain_requires_durable_state() {
    run(async {
        let refused = Identity::builder()
            .domain("alice.example")
            .bootstrap()
            .await;
        assert!(matches!(
            refused.unwrap_err(),
            IdentityError::DurabilityRequired(_)
        ));

        // tests may ask for an ephemeral one, by name
        let mut ephemeral = Identity::builder()
            .domain("alice.example")
            .ephemeral_ok(true)
            .bootstrap()
            .await
            .unwrap();
        assert_eq!(ephemeral.did(), "did:web:alice.example");
        ephemeral.chain().unwrap().verify().unwrap();
        assert!(ephemeral.take_rotation_private_key().is_some());
    });
}

#[test]
fn a_did_web_is_minted_once_and_loaded_from_then_on() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut minted = web(state.path()).bootstrap().await.unwrap();
        let chain = minted.chain().unwrap().clone();
        chain.verify().unwrap();
        assert_eq!(chain.pages.len(), 1);

        // the two documents a server hands out
        let twin = chain.twin_did().unwrap();
        assert!(twin.starts_with("did:web:alice.example:"));
        let pretty = minted.pretty_document().unwrap();
        assert_eq!(
            pretty.get("id").and_then(Value::as_str),
            Some("did:web:alice.example")
        );
        assert_eq!(
            pretty.get("alsoKnownAs").and_then(Value::as_array).unwrap()[0].as_str(),
            Some(twin.as_str())
        );
        assert_eq!(minted.twin_document().unwrap(), chain.head());

        // the rotation key is handed over once, and only its hash is kept
        let cold = minted
            .take_rotation_private_key()
            .expect("handed back at mint");
        assert!(minted.take_rotation_private_key().is_none());
        assert_eq!(cold.algorithm(), ROTATION_ALGORITHM);
        let listed = chain
            .head()
            .get("nextRotationKeyHashes")
            .and_then(Value::as_array)
            .unwrap();
        assert_eq!(
            listed[0].as_str(),
            Some(rotation_key_hash(&cold.public_key()).as_str())
        );
        assert!(!state.path().join("rotation.key").exists());

        // what the state directory holds
        let recorded = meta(state.path());
        assert_eq!(recorded["kind"], "did:web");
        assert_eq!(recorded["did"], "did:web:alice.example");
        assert_eq!(recorded["domain"], "alice.example");
        assert_eq!(recorded["curve"], SIGNING_ALGORITHM.name());
        assert_eq!(recorded["pen"], "software");
        assert_eq!(recorded["public_key"], minted.signer().multikey());
        assert_eq!(
            fs::read(state.path().join("signing.key")).unwrap().len(),
            32
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(state.path().join("signing.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        for file in ["chain.json", "blocks.sqlite", "blobs.sqlite"] {
            assert!(state.path().join(file).exists(), "{file}");
        }

        minted
            .repo_mut()
            .put_record(NOTE, "a", note("kept"))
            .await
            .unwrap();
        drop(minted);
        let mut loaded = web(state.path()).bootstrap().await.unwrap();
        assert_eq!(
            loaded.signer().multikey(),
            recorded["public_key"].as_str().unwrap()
        );
        assert_eq!(
            loaded.repo().get_record(NOTE, "a").unwrap(),
            Some(note("kept"))
        );
        assert!(
            loaded.take_rotation_private_key().is_none(),
            "a load mints nothing"
        );
        assert_eq!(loaded.chain().unwrap().twin_did().unwrap(), twin);
    });
}

#[test]
fn a_rotation_key_minted_off_the_box_never_reaches_it() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let (cold, cold_did) = cold_key();
        let hash = rotation_key_hash(&cold.public_key());
        // as a did:key, or as its hash alone
        for (i, entry) in [cold_did.clone(), hash.clone()].into_iter().enumerate() {
            let dir = state.path().join(i.to_string());
            let mut identity = web(&dir)
                .next_rotation_keys([entry])
                .bootstrap()
                .await
                .unwrap();
            assert!(identity.take_rotation_private_key().is_none());
            let head = identity.chain().unwrap().head().clone();
            let listed = head
                .get("nextRotationKeyHashes")
                .and_then(Value::as_array)
                .unwrap();
            assert_eq!(listed[0].as_str(), Some(hash.as_str()));
        }

        let refused = |keys: Vec<String>| async {
            web(&state.path().join("refused"))
                .next_rotation_keys(keys)
                .bootstrap()
                .await
                .unwrap_err()
        };
        assert!(matches!(
            refused(vec![]).await,
            IdentityError::NoRotationKeys
        ));
        assert!(matches!(
            refused(vec!["not a key".into()]).await,
            IdentityError::BadRotationKey(_)
        ));
        // a signing key cannot sign a chain page, so a chain committed only
        // to one could never rotate
        let signing = Signer::generate(SIGNING_ALGORITHM).did_key();
        assert!(matches!(
            refused(vec![signing]).await,
            IdentityError::BadRotationKey(_)
        ));
        assert!(!state.path().join("refused/identity.json").exists());
    });
}

#[test]
fn persisting_the_rotation_key_is_an_explicit_choice_and_a_rotation_spends_it() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut identity = web(state.path())
            .persist_rotation_key(true)
            .bootstrap()
            .await
            .unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let persisted = fs::read(state.path().join("rotation.key")).unwrap();
        assert_eq!(persisted, cold.secret_bytes().as_slice());

        let (_, next) = cold_key();
        identity
            .rotate(Signer::generate(SIGNING_ALGORITHM), &cold, &[next])
            .await
            .unwrap();
        assert!(
            !state.path().join("rotation.key").exists(),
            "a spent key is removed"
        );
    });
}

#[test]
fn rotation_turns_the_page_and_the_old_keys_are_done() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut identity = web(state.path()).bootstrap().await.unwrap();
        identity
            .repo_mut()
            .put_record(NOTE, "a", note("before"))
            .await
            .unwrap();
        let first_cold = identity.take_rotation_private_key().unwrap();
        let old_pen = identity.signer().clone();
        let (second_cold, second_did) = cold_key();
        let new_pen = Signer::generate(SIGNING_ALGORITHM);

        // every check runs before anything changes
        let (stranger, _) = cold_key();
        let wrong = identity
            .rotate(
                new_pen.clone(),
                &stranger,
                std::slice::from_ref(&second_did),
            )
            .await;
        assert!(matches!(wrong.unwrap_err(), IdentityError::Continuity(_)));
        let none = identity.rotate(new_pen.clone(), &first_cold, &[]).await;
        assert!(matches!(none.unwrap_err(), IdentityError::NoRotationKeys));
        assert_eq!(identity.signer().multikey(), old_pen.multikey());
        assert_eq!(identity.chain().unwrap().pages.len(), 1);

        identity
            .rotate(new_pen.clone(), &first_cold, &[second_did])
            .await
            .unwrap();
        let chain = identity.chain().unwrap();
        chain.verify().unwrap();
        assert_eq!(chain.pages.len(), 2);
        assert_eq!(identity.signer().multikey(), new_pen.multikey());
        // the head is re-signed: it verifies under the new key, not the old
        assert!(identity.repo().commit().verify(&new_pen.public_key()));
        assert!(!identity.repo().commit().verify(&old_pen.public_key()));
        assert_eq!(
            identity.repo().get_record(NOTE, "a").unwrap(),
            Some(note("before"))
        );
        // the pretty document follows the pen
        let pretty = identity.pretty_document().unwrap();
        let method = &pretty
            .get("verificationMethod")
            .and_then(Value::as_array)
            .unwrap()[0];
        assert_eq!(
            method.get("publicKeyMultibase").and_then(Value::as_str),
            Some(new_pen.multikey().as_str())
        );

        // a rotation key signs one page and is spent
        let (_, third_did) = cold_key();
        let spent = identity
            .rotate(
                Signer::generate(SIGNING_ALGORITHM),
                &first_cold,
                std::slice::from_ref(&third_did),
            )
            .await;
        assert!(matches!(spent.unwrap_err(), IdentityError::Continuity(_)));

        drop(identity);
        let mut loaded = web(state.path()).bootstrap().await.unwrap();
        assert_eq!(loaded.signer().multikey(), new_pen.multikey());
        assert_eq!(loaded.chain().unwrap().pages.len(), 2);
        loaded
            .rotate(
                Signer::generate(SIGNING_ALGORITHM),
                &second_cold,
                &[third_did],
            )
            .await
            .unwrap();
        assert_eq!(loaded.chain().unwrap().pages.len(), 3);
        loaded
            .repo_mut()
            .put_record(NOTE, "b", note("after"))
            .await
            .unwrap();
    });
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn a_rotation_interrupted_before_its_pen_was_written_is_rolled_back() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (state, crashed) = (dir.path().join("state"), dir.path().join("crashed"));
        let mut identity = web(&state).bootstrap().await.unwrap();
        identity
            .repo_mut()
            .put_record(NOTE, "a", note("kept"))
            .await
            .unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let pen = identity.signer().clone();
        drop(identity);
        // the box as it was before the rotation: its pen, its marker, and a
        // repo head signed by that pen
        copy_dir(&state, &crashed);

        let mut identity = web(&state).bootstrap().await.unwrap();
        let (_, next) = cold_key();
        identity
            .rotate(Signer::generate(SIGNING_ALGORITHM), &cold, &[next])
            .await
            .unwrap();
        drop(identity);
        // the crash: of everything the rotation wrote, only the chain landed
        fs::copy(state.join("chain.json"), crashed.join("chain.json")).unwrap();

        let loaded = web(&crashed).bootstrap().await.unwrap();
        assert_eq!(loaded.signer().multikey(), pen.multikey());
        assert_eq!(
            loaded.chain().unwrap().pages.len(),
            1,
            "the unserved page is dropped"
        );
        loaded.chain().unwrap().verify().unwrap();
        assert!(loaded.repo().commit().verify(&pen.public_key()));
        assert_eq!(
            loaded.repo().get_record(NOTE, "a").unwrap(),
            Some(note("kept"))
        );
        // and the drop is durable
        let text = fs::read_to_string(crashed.join("chain.json")).unwrap();
        let chain: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(chain["chain"].as_array().unwrap().len(), 1);
    });
}

/// The curve a minted pen is not on.
fn other_curve() -> fastatp::crypto::Curve {
    let other = ["k256", "p256"]
        .into_iter()
        .find(|name| *name != SIGNING_ALGORITHM.name())
        .unwrap();
    fastatp::crypto::Curve::parse(other).unwrap()
}

#[test]
fn a_rotation_onto_a_key_of_another_curve_loads_again() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (state, crashed) = (dir.path().join("state"), dir.path().join("crashed"));
        let mut identity = web(&state).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let new_pen = Signer::generate(other_curve());
        assert_ne!(new_pen.algorithm(), identity.signer().algorithm());
        drop(identity);
        copy_dir(&state, &crashed);

        let mut identity = web(&state).bootstrap().await.unwrap();
        let (_, next) = cold_key();
        identity
            .rotate(new_pen.clone(), &cold, &[next])
            .await
            .unwrap();
        drop(identity);
        assert_eq!(meta(&state)["curve"], new_pen.algorithm().name());
        let loaded = web(&state).bootstrap().await.unwrap();
        assert_eq!(loaded.signer().multikey(), new_pen.multikey());
        assert!(loaded.repo().commit().verify(&new_pen.public_key()));

        // a crash after the new key was written and before its marker was:
        // the chain names the key, so it is read as that key, whatever
        // curve the stale marker still records
        fs::copy(state.join("chain.json"), crashed.join("chain.json")).unwrap();
        fs::copy(state.join("signing.key"), crashed.join("signing.key")).unwrap();
        assert_ne!(meta(&crashed)["curve"], new_pen.algorithm().name());
        let finished = web(&crashed).bootstrap().await.unwrap();
        assert_eq!(finished.signer().multikey(), new_pen.multikey());
        assert_eq!(finished.chain().unwrap().pages.len(), 2);
        assert_eq!(meta(&crashed)["curve"], new_pen.algorithm().name());
        assert_eq!(meta(&crashed)["public_key"], new_pen.multikey());
    });
}

#[test]
fn a_did_key_whose_stored_key_is_not_its_own_is_refused() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        Identity::builder()
            .state_dir(state.path())
            .bootstrap()
            .await
            .unwrap();
        // a damaged or replaced key would sign commits the DID cannot verify
        let other = PrivateKey::generate(SIGNING_ALGORITHM);
        fs::write(
            state.path().join("signing.key"),
            other.secret_bytes().as_slice(),
        )
        .unwrap();
        let refused = Identity::builder()
            .state_dir(state.path())
            .bootstrap()
            .await;
        assert!(matches!(
            refused.unwrap_err(),
            IdentityError::Inconsistent { .. }
        ));
    });
}

#[test]
fn a_mint_whose_files_cannot_be_written_leaves_no_repo_behind() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::memory();
        // the state directory's path is taken by a file, so nothing can be
        // written into it
        let blocked = dir.path().join("blocked");
        fs::write(&blocked, b"in the way").unwrap();
        let state = blocked.join("state");
        for domain in [None, Some("alice.example")] {
            let mut builder = Identity::builder()
                .state_dir(&state)
                .storage(storage.clone());
            if let Some(domain) = domain {
                builder = builder.domain(domain);
            }
            assert!(matches!(
                builder.bootstrap().await.unwrap_err(),
                IdentityError::Io(_)
            ));
        }
        assert!(storage
            .heads
            .load("did:web:alice.example")
            .await
            .unwrap()
            .is_none());
        assert!(
            storage.blocks.cids().unwrap().len() <= 1,
            "at most the shared empty tree"
        );

        // so the same storage mints cleanly once the directory can be made
        let good = dir.path().join("state");
        let minted = Identity::builder()
            .domain("alice.example")
            .state_dir(&good)
            .storage(storage)
            .bootstrap()
            .await
            .unwrap();
        assert_eq!(minted.repo().seq(), 0);
    });
}

#[test]
fn a_tampered_state_directory_is_refused() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let identity = web(state.path()).bootstrap().await.unwrap();
        drop(identity);

        let chain_path = state.path().join("chain.json");
        let honest = fs::read_to_string(&chain_path).unwrap();
        fs::write(
            &chain_path,
            honest.replace("alice.example", "mallory.example"),
        )
        .unwrap();
        let tampered = web(state.path()).bootstrap().await;
        assert!(matches!(
            tampered.unwrap_err(),
            IdentityError::Continuity(_)
        ));
        fs::write(&chain_path, "not json").unwrap();
        assert!(matches!(
            web(state.path()).bootstrap().await.unwrap_err(),
            IdentityError::BadState {
                file: "chain.json",
                ..
            }
        ));
        fs::write(&chain_path, honest).unwrap();

        // a pen that is not the one the chain names, with no page to fall back to
        let other = PrivateKey::generate(SIGNING_ALGORITHM);
        fs::write(
            state.path().join("signing.key"),
            other.secret_bytes().as_slice(),
        )
        .unwrap();
        assert!(matches!(
            web(state.path()).bootstrap().await.unwrap_err(),
            IdentityError::Inconsistent { .. }
        ));
    });
}

#[test]
fn a_rotation_that_cannot_be_written_leaves_the_identity_as_it_was() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut identity = web(state.path()).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let pen = identity.signer().multikey();
        // the chain file's place is taken by a directory: the write fails
        fs::remove_file(state.path().join("chain.json")).unwrap();
        fs::create_dir(state.path().join("chain.json")).unwrap();
        let (_, next) = cold_key();
        let failed = identity
            .rotate(Signer::generate(SIGNING_ALGORITHM), &cold, &[next])
            .await;
        assert!(matches!(failed.unwrap_err(), IdentityError::Io(_)));
        assert_eq!(identity.chain().unwrap().pages.len(), 1);
        assert_eq!(identity.signer().multikey(), pen);
    });
}

#[test]
fn a_pen_in_hardware_leaves_no_key_on_the_box() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let (pen, key) = device();
        let mut identity = web(state.path())
            .signer(pen.clone())
            .bootstrap()
            .await
            .unwrap();
        assert!(identity.signer().software_key().is_none());
        assert!(!state.path().join("signing.key").exists());
        let recorded = meta(state.path());
        assert_eq!(recorded["pen"], "external");
        assert_eq!(recorded["public_key"], pen.multikey());
        identity
            .repo_mut()
            .put_record(NOTE, "a", note("signed by the device"))
            .await
            .unwrap();
        assert!(identity.repo().commit().verify(&key.public_key()));
        drop(identity);

        // loading needs the pen again, and only that pen
        assert!(matches!(
            web(state.path()).bootstrap().await.unwrap_err(),
            IdentityError::PenNeeded { .. }
        ));
        let (stranger, _) = device();
        assert!(matches!(
            web(state.path())
                .signer(stranger)
                .bootstrap()
                .await
                .unwrap_err(),
            IdentityError::WrongPen { .. }
        ));
        let loaded = web(state.path()).signer(pen).bootstrap().await.unwrap();
        assert_eq!(
            loaded.repo().get_record(NOTE, "a").unwrap(),
            Some(note("signed by the device"))
        );

        // a software identity is not loaded with a hardware pen
        let software = tempfile::tempdir().unwrap();
        web(software.path()).bootstrap().await.unwrap();
        let (other, _) = device();
        assert!(matches!(
            web(software.path())
                .signer(other)
                .bootstrap()
                .await
                .unwrap_err(),
            IdentityError::SoftwarePen(_)
        ));
    });
}

#[test]
fn an_identity_rotates_onto_a_hardware_pen_and_off_it() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut identity = web(state.path()).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let (second_cold, second_did) = cold_key();
        let (hardware, _) = device();

        identity
            .rotate(hardware.clone(), &cold, &[second_did])
            .await
            .unwrap();
        assert!(
            !state.path().join("signing.key").exists(),
            "the software pen is gone"
        );
        assert_eq!(meta(state.path())["pen"], "external");
        drop(identity);

        let mut loaded = web(state.path())
            .signer(hardware)
            .bootstrap()
            .await
            .unwrap();
        let (_, third_did) = cold_key();
        let software = Signer::generate(SIGNING_ALGORITHM);
        loaded
            .rotate(software.clone(), &second_cold, &[third_did])
            .await
            .unwrap();
        assert_eq!(meta(state.path())["pen"], "software");
        drop(loaded);
        let back = web(state.path()).bootstrap().await.unwrap();
        assert_eq!(back.signer().multikey(), software.multikey());
        back.chain().unwrap().verify().unwrap();
    });
}

/// A device that reports one key and signs with another.
struct Lying(PrivateKey, PrivateKey);

impl HardwareSigner for Lying {
    fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, CryptoError>> {
        Box::pin(async move { Ok(sign_message(&self.1, message).to_vec()) })
    }
}

#[test]
fn a_pen_that_cannot_sign_as_itself_changes_nothing() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut identity = web(state.path()).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let pen = identity.signer().multikey();
        let lying = Signer::hardware(Lying(
            PrivateKey::generate(SIGNING_ALGORITHM),
            PrivateKey::generate(SIGNING_ALGORITHM),
        ));
        let (_, next) = cold_key();
        let refused = identity
            .rotate(lying, &cold, std::slice::from_ref(&next))
            .await;
        assert!(matches!(refused.unwrap_err(), IdentityError::Crypto(_)));
        assert_eq!(identity.signer().multikey(), pen);
        assert_eq!(identity.chain().unwrap().pages.len(), 1);
        // the rotation key was not spent by the refused attempt
        identity
            .rotate(Signer::generate(SIGNING_ALGORITHM), &cold, &[next])
            .await
            .unwrap();
    });
}

#[test]
fn adoption_brings_the_key_and_happens_once() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let existing = Signer::generate(SIGNING_ALGORITHM);
        // the repo the DID already had, somewhere else
        let mut old_home = fastatp::repo::Repo::create(
            "did:web:alice.example",
            existing.clone(),
            Storage::memory(),
        )
        .await
        .unwrap();
        old_home
            .put_record(NOTE, "a", note("came across"))
            .await
            .unwrap();

        let mut adopted = web(state.path()).adopt_web(existing.clone()).await.unwrap();
        assert_eq!(adopted.did(), "did:web:alice.example");
        assert_eq!(adopted.signer().multikey(), existing.multikey());
        assert!(adopted.take_rotation_private_key().is_some());
        adopted
            .import_repo_car(&old_home.export_car().unwrap(), true)
            .await
            .unwrap();
        assert_eq!(
            adopted.repo().get_record(NOTE, "a").unwrap(),
            Some(note("came across"))
        );

        // a repo signed by someone else is not this identity's
        let stranger = Signer::generate(SIGNING_ALGORITHM);
        let theirs =
            fastatp::repo::Repo::create("did:web:alice.example", stranger, Storage::memory())
                .await
                .unwrap();
        assert!(adopted
            .import_repo_car(&theirs.export_car().unwrap(), true)
            .await
            .is_err());
        drop(adopted);

        let again = web(state.path()).adopt_web(existing).await;
        assert!(matches!(
            again.unwrap_err(),
            IdentityError::AlreadyAdopted(_)
        ));
        let loaded = web(state.path()).bootstrap().await.unwrap();
        assert_eq!(
            loaded.repo().get_record(NOTE, "a").unwrap(),
            Some(note("came across"))
        );

        let nowhere = Identity::builder().domain("alice.example");
        assert!(matches!(
            nowhere
                .adopt_web(Signer::generate(SIGNING_ALGORITHM))
                .await
                .unwrap_err(),
            IdentityError::Missing(_)
        ));
    });
}

#[test]
fn the_repo_can_live_in_the_builders_own_storage() {
    run(async {
        let state = tempfile::tempdir().unwrap();
        let storage = Storage::memory();
        let mut identity = web(state.path())
            .storage(storage.clone())
            .bootstrap()
            .await
            .unwrap();
        identity
            .repo_mut()
            .put_record(NOTE, "a", note("elsewhere"))
            .await
            .unwrap();
        // the small files stay in the state directory; no SQLite is made there
        assert!(state.path().join("identity.json").exists());
        assert!(!state.path().join("blocks.sqlite").exists());
        drop(identity);
        let loaded = web(state.path())
            .storage(storage)
            .bootstrap()
            .await
            .unwrap();
        assert_eq!(
            loaded.repo().get_record(NOTE, "a").unwrap(),
            Some(note("elsewhere"))
        );

        // a hardware pen on a durable storage needs no state directory at all
        let (pen, _) = device();
        let storage = Storage::memory();
        let mut first = Identity::builder()
            .signer(pen.clone())
            .storage(storage.clone())
            .bootstrap()
            .await
            .unwrap();
        first
            .repo_mut()
            .put_record(NOTE, "a", note("kept"))
            .await
            .unwrap();
        let second = Identity::builder()
            .signer(pen)
            .storage(storage)
            .bootstrap()
            .await
            .unwrap();
        assert_eq!(
            second.repo().get_record(NOTE, "a").unwrap(),
            Some(note("kept"))
        );
    });
}

#[test]
fn load_opens_an_identity_and_never_mints_one() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (missing, empty) = (dir.path().join("missing"), dir.path().join("empty"));
        fs::create_dir(&empty).unwrap();
        for state in [&missing, &empty] {
            let refused = Identity::builder().state_dir(state).load().await;
            assert!(
                matches!(&refused, Err(IdentityError::NoIdentity(path)) if path == state),
                "{refused:?}"
            );
        }
        // refused and left as it was: nothing created, nothing written
        assert!(!missing.exists());
        assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
        assert!(matches!(
            Identity::builder().load().await,
            Err(IdentityError::Missing(_))
        ));

        // a minted identity loads to the same DID and pen, did:web and
        // did:key alike
        for (domain, name) in [(Some("alice.example"), "web"), (None, "key")] {
            let state = dir.path().join(name);
            let mut builder = Identity::builder().state_dir(&state);
            if let Some(domain) = domain {
                builder = builder.domain(domain);
            }
            let minted = builder.bootstrap().await.unwrap();
            let (did, pen) = (minted.did().to_owned(), minted.signer().did_key());
            drop(minted);
            let loaded = Identity::builder().state_dir(&state).load().await.unwrap();
            assert_eq!(loaded.did(), did);
            assert_eq!(loaded.signer().did_key(), pen);
        }
    });
}

/// The new metal: the identity's public state, brought without its pen.
fn bring_without_pen(from: &Path, to: &Path) {
    copy_dir(from, to);
    let _ = fs::remove_file(to.join("signing.key"));
}

/// A follower's check of a recovery: the chain certifies itself, keeps
/// its twin, and extends the one the follower held.
fn extends(held: &fastatp::did::Chain, now: &fastatp::did::Chain) {
    now.verify().unwrap();
    assert_eq!(now.twin_did().unwrap(), held.twin_did().unwrap());
    let pages = |chain: &fastatp::did::Chain| match chain.to_value().get("chain") {
        Some(Value::Array(pages)) => pages.clone(),
        other => panic!("a chain log holds a list of pages, not {other:?}"),
    };
    let (held, now) = (pages(held), pages(now));
    assert_eq!(now[..held.len()], held[..]);
}

#[test]
fn an_identity_whose_software_pen_is_gone_recovers_with_its_rotation_key() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let mut identity = web(&old).bootstrap().await.unwrap();
        identity
            .repo_mut()
            .put_record(NOTE, "a", note("before"))
            .await
            .unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let old_pen = identity.signer().clone();
        let held = identity.chain().unwrap().clone();
        let did = identity.did().to_owned();
        drop(identity);
        bring_without_pen(&old, &new);
        assert!(web(&new).load().await.is_err());

        // a wrong rotation key is refused, and nothing is written
        let (stranger, next) = cold_key();
        let before = fs::read(new.join("chain.json")).unwrap();
        let wrong = web(&new)
            .recover(&stranger, std::slice::from_ref(&next))
            .await;
        assert!(matches!(wrong.unwrap_err(), IdentityError::Continuity(_)));
        assert!(matches!(
            web(&new).recover(&cold, &[]).await.unwrap_err(),
            IdentityError::NoRotationKeys
        ));
        assert_eq!(fs::read(new.join("chain.json")).unwrap(), before);
        assert!(!new.join("signing.key").exists());

        let recovered = web(&new).recover(&cold, &[next]).await.unwrap();
        assert_eq!(recovered.did(), did);
        let pen = recovered.signer().clone();
        assert_ne!(pen.multikey(), old_pen.multikey());
        extends(&held, recovered.chain().unwrap());
        assert_eq!(recovered.chain().unwrap().pages.len(), 2);
        // the head is signed by the new pen, and the old one signs for nothing
        assert!(recovered.repo().commit().verify(&pen.public_key()));
        assert!(!recovered.repo().commit().verify(&old_pen.public_key()));
        assert_eq!(
            recovered.repo().get_record(NOTE, "a").unwrap(),
            Some(note("before"))
        );
        drop(recovered);

        // the rotation key is spent, and the recovered identity loads
        let (_, again) = cold_key();
        let spent = web(&new).recover(&cold, &[again]).await;
        assert!(matches!(spent.unwrap_err(), IdentityError::Continuity(_)));
        let mut loaded = web(&new).load().await.unwrap();
        assert_eq!(loaded.signer().multikey(), pen.multikey());
        loaded
            .repo_mut()
            .put_record(NOTE, "b", note("after"))
            .await
            .unwrap();
    });
}

#[test]
fn an_identity_whose_hardware_pen_is_gone_recovers_onto_a_new_one() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let (bricked, bricked_key) = device();
        let mut identity = web(&old).signer(bricked).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let held = identity.chain().unwrap().clone();
        drop(identity);
        copy_dir(&old, &new);

        let (fresh, fresh_key) = device();
        let (_, next) = cold_key();
        let recovered = web(&new)
            .signer(fresh.clone())
            .recover(&cold, &[next])
            .await
            .unwrap();
        extends(&held, recovered.chain().unwrap());
        assert!(recovered.repo().commit().verify(&fresh_key.public_key()));
        assert!(!recovered.repo().commit().verify(&bricked_key.public_key()));
        let recorded = meta(&new);
        assert_eq!(recorded["pen"], "external");
        assert_eq!(recorded["public_key"], fresh.multikey());
        assert!(!new.join("signing.key").exists());
        drop(recovered);
        assert!(matches!(
            web(&new).load().await.unwrap_err(),
            IdentityError::PenNeeded { .. }
        ));
        web(&new).signer(fresh).load().await.unwrap();
    });
}

#[test]
fn what_cannot_be_recovered_is_refused() {
    run(async {
        let (cold, next) = cold_key();
        let empty = tempfile::tempdir().unwrap();
        assert!(matches!(
            web(empty.path())
                .recover(&cold, std::slice::from_ref(&next))
                .await
                .unwrap_err(),
            IdentityError::NoIdentity(_)
        ));
        // a did:key's name is its key: there is nothing to recover it to
        let state = tempfile::tempdir().unwrap();
        Identity::builder()
            .state_dir(state.path())
            .bootstrap()
            .await
            .unwrap();
        assert!(matches!(
            Identity::builder()
                .state_dir(state.path())
                .recover(&cold, &[next])
                .await
                .unwrap_err(),
            IdentityError::NotDidWeb
        ));
    });
}

/// Every file in a directory, by name, with its bytes.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.path().is_file())
            .map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                (name, fs::read(entry.path()).unwrap())
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    files.sort();
    files
}

#[test]
fn a_refused_recovery_leaves_the_state_directory_as_it_was() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (cold, next) = cold_key();

        // no identity, and a did:key
        let empty = dir.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        let err = web(&empty)
            .recover(&cold, std::slice::from_ref(&next))
            .await;
        assert!(matches!(err.unwrap_err(), IdentityError::NoIdentity(_)));
        assert!(snapshot(&empty).is_empty());
        let key = dir.path().join("key");
        Identity::builder()
            .state_dir(&key)
            .bootstrap()
            .await
            .unwrap();
        let before = snapshot(&key);
        let err = Identity::builder()
            .state_dir(&key)
            .recover(&cold, std::slice::from_ref(&next))
            .await;
        assert!(matches!(err.unwrap_err(), IdentityError::NotDidWeb));
        assert_eq!(snapshot(&key), before);

        // a repo that was not brought
        let old = dir.path().join("old");
        let mut identity = web(&old).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        drop(identity);
        let bare = dir.path().join("bare");
        fs::create_dir_all(&bare).unwrap();
        for file in ["identity.json", "chain.json"] {
            fs::copy(old.join(file), bare.join(file)).unwrap();
        }
        let before = snapshot(&bare);
        let err = web(&bare).recover(&cold, std::slice::from_ref(&next)).await;
        assert!(matches!(err.unwrap_err(), IdentityError::NoRepo(_)));
        assert_eq!(snapshot(&bare), before);
    });
}

#[test]
fn a_repo_the_old_pen_did_not_sign_is_not_recovered() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let mut identity = web(&old).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let did = identity.did().to_owned();
        drop(identity);
        bring_without_pen(&old, &new);
        // the brought repo is replaced by one a stranger signed as this DID
        for file in ["blocks.sqlite", "blocks.sqlite-wal", "blocks.sqlite-shm"] {
            let _ = fs::remove_file(new.join(file));
        }
        let stranger = Signer::generate(SIGNING_ALGORITHM);
        let mut forged =
            fastatp::repo::Repo::create(&*did, stranger, Storage::sqlite(&new).unwrap())
                .await
                .unwrap();
        forged.put_record(NOTE, "a", note("forged")).await.unwrap();
        drop(forged);
        let chain = fs::read(new.join("chain.json")).unwrap();

        let (_, next) = cold_key();
        let err = web(&new).recover(&cold, &[next]).await.unwrap_err();
        assert!(matches!(err, IdentityError::RepoUnverified { .. }), "{err}");
        assert_eq!(fs::read(new.join("chain.json")).unwrap(), chain);
        assert!(!new.join("signing.key").exists());
    });
}

#[test]
fn a_persisted_rotation_key_is_removed_only_when_it_signed_the_recovery() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        for spent in [true, false] {
            let (old, new) = (
                dir.path().join(format!("old-{spent}")),
                dir.path().join(format!("new-{spent}")),
            );
            let mut identity = web(&old)
                .persist_rotation_key(true)
                .bootstrap()
                .await
                .unwrap();
            let cold = identity.take_rotation_private_key().unwrap();
            drop(identity);
            bring_without_pen(&old, &new);
            let other = AnyPrivateKey::generate(ROTATION_ALGORITHM);
            if !spent {
                // a key that did not sign this recovery stays where it is
                fs::write(new.join("rotation.key"), other.secret_bytes().as_slice()).unwrap();
            }
            let (_, next) = cold_key();
            web(&new).recover(&cold, &[next]).await.unwrap();
            assert_eq!(new.join("rotation.key").exists(), !spent, "spent: {spent}");
        }
    });
}

#[test]
fn a_recovery_interrupted_before_the_head_was_re_signed_is_finished_by_load() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let mut identity = web(&old).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let old_pen = identity.signer().public_key();
        drop(identity);
        bring_without_pen(&old, &new);
        let saved = dir.path().join("saved");
        copy_dir(&new, &saved);

        let (_, next) = cold_key();
        let recovered = web(&new).recover(&cold, &[next]).await.unwrap();
        let new_pen = recovered.signer().public_key();
        drop(recovered);
        // the crash: the chain and the pen were written, the repo was not
        for file in ["blocks.sqlite", "blocks.sqlite-wal", "blocks.sqlite-shm"] {
            let _ = fs::remove_file(new.join(file));
            if saved.join(file).exists() {
                fs::copy(saved.join(file), new.join(file)).unwrap();
            }
        }

        let loaded = web(&new).load().await.unwrap();
        assert!(loaded.repo().commit().verify(&new_pen));
        assert!(!loaded.repo().commit().verify(&old_pen));
    });
}

// an identity minted under its slug alone: the slug DID is the DID, and
// the state directory, rotation and recovery work as for any other
#[test]
fn a_shelved_identity_mints_reopens_rotates_and_recovers() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let mut identity = web(&old).shelved(true).bootstrap().await.unwrap();
        let did = identity.did().to_owned();
        let chain = identity.chain().unwrap();
        assert_eq!(did, chain.twin_did().unwrap());
        assert!(did.starts_with("did:web:alice.example:"));
        // one DID, one document: the head of its chain
        let head = identity.twin_document().unwrap();
        assert_eq!(head.get("id").and_then(Value::as_str), Some(did.as_str()));
        assert!(matches!(
            identity.pretty_document().unwrap_err(),
            IdentityError::Shelved(_)
        ));
        assert_eq!(identity.repo().did(), did);
        identity
            .repo_mut()
            .put_record(NOTE, "a", note("before"))
            .await
            .unwrap();
        let first_cold = identity.take_rotation_private_key().unwrap();
        drop(identity);

        // reopened: bootstrap loads what is there, whatever it is asked to mint
        for shelved in [false, true] {
            let again = web(&old).shelved(shelved).bootstrap().await.unwrap();
            assert_eq!(again.did(), did);
        }

        // rotated: the page is the same DID under a new pen
        let mut again = web(&old).load().await.unwrap();
        let (second_cold, second_did) = cold_key();
        again
            .rotate(
                Signer::generate(SIGNING_ALGORITHM),
                &first_cold,
                &[second_did],
            )
            .await
            .unwrap();
        assert_eq!(again.did(), did);
        let held = again.chain().unwrap().clone();
        held.verify().unwrap();
        assert_eq!(held.twin_did().unwrap(), did);
        let aliases = held.head().get("alsoKnownAs").and_then(Value::as_array);
        assert!(aliases.is_none_or(|aliases| aliases.is_empty()));
        drop(again);

        // recovered onto a new pen, with the pen gone
        bring_without_pen(&old, &new);
        let (_, next) = cold_key();
        let recovered = web(&new).recover(&second_cold, &[next]).await.unwrap();
        assert_eq!(recovered.did(), did);
        extends(&held, recovered.chain().unwrap());
        assert_eq!(recovered.chain().unwrap().pages.len(), 3);
        assert_eq!(
            recovered.repo().get_record(NOTE, "a").unwrap(),
            Some(note("before"))
        );
        drop(recovered);
        assert_eq!(web(&new).load().await.unwrap().did(), did);

        let none = Identity::builder()
            .state_dir(dir.path().join("none"))
            .shelved(true)
            .bootstrap()
            .await;
        assert!(matches!(none.unwrap_err(), IdentityError::Missing(_)));
        // with no domain it mints nothing, and still opens what is there
        let opened = Identity::builder().state_dir(&new).shelved(true);
        assert_eq!(opened.bootstrap().await.unwrap().did(), did);
    });
}

// services sit on a page after the first, signed by a rotation key, and
// every later page keeps them
#[test]
fn a_shelved_identity_names_its_services_on_its_chain() {
    use fastatp::did::Service;

    fn repo_at(endpoint: &str) -> Service {
        Service::new("#atproto_pds", "AtprotoPersonalDataServer", endpoint)
    }
    fn named(identity: &Identity) -> Vec<String> {
        let head = identity.twin_document().unwrap();
        let entries = head.get("service").and_then(Value::as_array);
        entries
            .unwrap_or_default()
            .iter()
            .map(|entry| {
                let entry = Service::from_value(entry).expect("a whole service entry");
                assert_eq!(
                    (entry.id.as_str(), entry.kind.as_str()),
                    ("#atproto_pds", "AtprotoPersonalDataServer")
                );
                entry.endpoint
            })
            .collect()
    }

    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let shelved = |state: &Path| web(state).shelved(true);
        let mut identity = shelved(&old)
            .services([repo_at("https://pump.example")])
            .bootstrap()
            .await
            .unwrap();
        // two pages: the DID, then the page that names the services
        let chain = identity.chain().unwrap();
        chain.verify().unwrap();
        assert_eq!(chain.pages.len(), 2);
        assert_eq!(identity.did(), chain.twin_did().unwrap());
        assert_eq!(named(&identity), ["https://pump.example"]);
        let second_cold = identity.take_rotation_private_key().unwrap();

        // a rotation keeps them; the key handed back at the mint signs it
        let (third_cold, third) = cold_key();
        identity
            .rotate(Signer::generate(SIGNING_ALGORITHM), &second_cold, &[third])
            .await
            .unwrap();
        assert_eq!(named(&identity), ["https://pump.example"]);

        // naming them again replaces them, keeps the pen, and spends a key
        let pen = identity.signer().multikey();
        let (fourth_cold, fourth) = cold_key();
        let next = std::slice::from_ref(&fourth);
        assert!(matches!(
            identity.name_services(&[], &third_cold, &[]).unwrap_err(),
            IdentityError::NoRotationKeys
        ));
        let (stranger, _) = cold_key();
        assert!(matches!(
            identity.name_services(&[], &stranger, next).unwrap_err(),
            IdentityError::Continuity(_)
        ));
        assert_eq!(identity.chain().unwrap().pages.len(), 3);
        identity
            .name_services(&[repo_at("https://moved.example")], &third_cold, next)
            .unwrap();
        identity.chain().unwrap().verify().unwrap();
        assert_eq!(identity.chain().unwrap().pages.len(), 4);
        assert_eq!(named(&identity), ["https://moved.example"]);
        assert_eq!(identity.signer().multikey(), pen);
        drop(identity);
        let loaded = web(&old).load().await.unwrap();
        assert_eq!(named(&loaded), ["https://moved.example"]);
        drop(loaded);

        // a recovery keeps them too
        bring_without_pen(&old, &new);
        let (_, after) = cold_key();
        let recovered = web(&new).recover(&fourth_cold, &[after]).await.unwrap();
        assert_eq!(named(&recovered), ["https://moved.example"]);

        // only a shelved identity, and only with the rotation key minted here
        let fresh = || {
            Identity::builder()
                .domain("alice.example")
                .ephemeral_ok(true)
        };
        let bare = Identity::builder()
            .state_dir(dir.path().join("bare"))
            .services([])
            .bootstrap()
            .await;
        assert!(matches!(bare.unwrap_err(), IdentityError::Missing(_)));
        let unshelved = fresh().services([]).bootstrap().await;
        assert!(matches!(
            unshelved.unwrap_err(),
            IdentityError::NotShelved(_)
        ));
        let (_, off_box) = cold_key();
        let brought = fresh()
            .shelved(true)
            .services([])
            .next_rotation_keys([off_box])
            .bootstrap()
            .await;
        assert!(matches!(brought.unwrap_err(), IdentityError::Missing(_)));
        let mut pretty = fresh().bootstrap().await.unwrap();
        let cold = pretty.take_rotation_private_key().unwrap();
        let (_, after) = cold_key();
        assert!(matches!(
            pretty.name_services(&[], &cold, &[after]).unwrap_err(),
            IdentityError::NotShelved(_)
        ));
    });
}

/// The server an identity makes is kept in step with it: after a rotation
/// the server signs with the new pen and announces the re-signed head,
/// with nothing for the caller to hand it.
#[test]
fn a_served_identity_rotates_into_its_server() {
    use fastatp::server::Request;

    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut identity = web(state.path()).bootstrap().await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let server = identity.create_server().await.unwrap();
        server
            .primary()
            .put_record(NOTE, "before", note("old pen"))
            .await
            .unwrap();
        let mut feed = server.subscribe(&Request::get("/")).await;

        let pen = Signer::generate(SIGNING_ALGORITHM);
        let (_next, named) = cold_key();
        identity.rotate(pen.clone(), &cold, &[named]).await.unwrap();
        // the re-signed head reaches the server's subscribers
        assert!(feed.next().await.is_some());
        {
            let served = server.primary();
            let repo = served.repo().await;
            assert!(repo.commit().verify(&pen.public_key()));
        }

        // a write through the server is signed by the new pen, and asking
        // again answers with the same server
        server
            .primary()
            .put_record(NOTE, "after", note("new pen"))
            .await
            .unwrap();
        let again = identity.create_server().await.unwrap();
        let repo = again.primary();
        let repo = repo.repo().await;
        assert!(repo.commit().verify(&pen.public_key()));
        assert_eq!(
            repo.get_record(NOTE, "before").unwrap(),
            Some(note("old pen"))
        );
        assert!(repo.get_record(NOTE, "after").unwrap().is_some());

        // a CAR taken in after the server wrote starts from the head the
        // server left, not the one the identity last saw
        let car = repo.export_car().unwrap();
        drop(repo);
        identity.import_repo_car(&car, true).await.unwrap();
        assert!(identity.repo().get_record(NOTE, "after").unwrap().is_some());
    });
}

/// A server setup that can fail hands its error to the caller, keeps no
/// server, and a later setup that works makes one.
#[test]
fn a_server_setup_that_fails_reaches_the_caller() {
    use fastatp::server::PeerServerError;

    run(async {
        let state = tempfile::tempdir().unwrap();
        let mut identity = web(state.path()).bootstrap().await.unwrap();
        let Err(refused) = identity
            .try_create_server_with(|server| server.describe_server("not a did"))
            .await
        else {
            panic!("a setup that fails made a server");
        };
        assert!(matches!(
            refused,
            IdentityError::Server(PeerServerError::NotADid(ref given)) if given == "not a did"
        ));

        // nothing was kept: the next setup is called, and its server kept
        let did = identity.did().to_owned();
        let mut called = false;
        let server = identity
            .try_create_server_with(|server| {
                called = true;
                server.describe_server(&did)
            })
            .await
            .unwrap();
        assert!(called);
        let again = identity.create_server().await.unwrap();
        assert_eq!(
            server.primary().repo().await.commit().cid(),
            again.primary().repo().await.commit().cid()
        );
    });
}

/// The rotation key's authority is the chain, so it is enough when every
/// copy of the repo is lost; an empty repo has to be asked for by name.
#[test]
fn the_rotation_key_is_enough_when_the_repo_is_lost() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let mut identity = web(&old).bootstrap().await.unwrap();
        let lost = identity.repo_mut().put_record(NOTE, "a", note("lost"));
        lost.await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let held = identity.chain().unwrap().clone();
        let did = identity.did().to_owned();
        let (rev, seq) = (identity.repo().rev().to_owned(), identity.repo().seq());
        drop(identity);
        fs::create_dir_all(&new).unwrap();
        for file in ["identity.json", "chain.json"] {
            fs::copy(old.join(file), new.join(file)).unwrap();
        }

        let (stranger, next) = cold_key();
        let before = snapshot(&new);
        let next = std::slice::from_ref(&next);
        let refused = web(&new).recover(&cold, next).await.unwrap_err();
        assert!(matches!(refused, IdentityError::NoRepo(_)));
        let wrong = web(&new).empty_repo_ok(true).recover(&stranger, next).await;
        assert!(matches!(wrong.unwrap_err(), IdentityError::Continuity(_)));
        assert_eq!(snapshot(&new), before);

        // a run interrupted after the empty repo was made, under a pen that
        // was never kept, is run again
        let gone = Signer::generate(SIGNING_ALGORITHM);
        let begun = fastatp::repo::Repo::create(&*did, gone, Storage::sqlite(&new).unwrap());
        drop(begun.await.unwrap());

        let recovered = web(&new).empty_repo_ok(true).recover(&cold, next).await;
        let recovered = recovered.unwrap();
        assert_eq!(recovered.did(), did);
        extends(&held, recovered.chain().unwrap());
        assert_eq!(recovered.repo().record_count(None), 0);
        // a follower takes the empty repo: its rev and its seq are both later
        assert!(recovered.repo().rev() > rev.as_str());
        assert!(recovered.repo().seq() > seq + 1_000_000);
        drop(recovered);
        let mut loaded = web(&new).load().await.unwrap();
        let after = loaded.repo_mut().put_record(NOTE, "b", note("after"));
        after.await.unwrap();
    });
}

/// A repo that was brought is recovered, and checked, whether or not an
/// empty one would do; and its seq goes past what a follower can hold.
#[test]
fn a_copy_older_than_its_followers_is_recovered_ahead_of_them() {
    run(async {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let mut identity = web(&old).bootstrap().await.unwrap();
        let kept = identity.repo_mut().put_record(NOTE, "a", note("kept"));
        kept.await.unwrap();
        let cold = identity.take_rotation_private_key().unwrap();
        let did = identity.did().to_owned();
        bring_without_pen(&old, &new);
        for i in 0..20 {
            let rkey = format!("r{i}");
            let later = identity.repo_mut().put_record(NOTE, &rkey, note("later"));
            later.await.unwrap();
        }
        let seen = identity.repo().seq();
        let copy = fastatp::repo::Repo::open(&*did, None, Storage::sqlite(&new).unwrap());
        assert!(copy.await.unwrap().seq() < seen);

        let (_, next) = cold_key();
        let recovered = web(&new).empty_repo_ok(true).recover(&cold, &[next]).await;
        let mut recovered = recovered.unwrap();
        assert!(recovered.repo().seq() > seen);
        assert_eq!(
            recovered.repo().get_record(NOTE, "a").unwrap(),
            Some(note("kept"))
        );
        // each restart is well past the last, whatever the clock says
        let first = recovered.repo_mut().restart_seq().await.unwrap();
        let second = recovered.repo_mut().restart_seq().await.unwrap();
        assert!(second >= first + 1_000_000);
    });
}

/// The spec keeps a seq under 2^53. Past it is refused, and nothing moves.
#[test]
fn a_seq_never_passes_the_specs_limit() {
    run(async {
        let storage = Storage::memory();
        let did = "did:web:alice.example";
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let repo = fastatp::repo::Repo::create(did, pen, storage.clone());
        drop(repo.await.unwrap());
        let held = storage.heads.load(did).await.unwrap().unwrap();
        let mut last = held.clone();
        last.seq = (1 << 53) - 2;
        assert!(storage.heads.swap(did, Some(&held), &last).await.unwrap());
        let mut repo = fastatp::repo::Repo::open(did, None, storage).await.unwrap();
        assert!(repo.restart_seq().await.is_err());
        assert_eq!(repo.advance_seq().await.unwrap(), (1 << 53) - 1);
        assert!(repo.advance_seq().await.is_err());
        assert_eq!(repo.seq(), (1 << 53) - 1);
    });
}

/// Whether it goes by its domain's DID or the chain's, the identity is
/// named by the chain, and `identity.json` is made again as it was.
#[test]
fn the_chain_says_all_that_identity_json_did() {
    run(async {
        for (shelved, lost) in [(false, true), (true, true), (false, false), (true, false)] {
            let dir = tempfile::tempdir().unwrap();
            let (old, new) = (dir.path().join("old"), dir.path().join("new"));
            let minted = web(&old).shelved(shelved).bootstrap().await;
            let mut identity = minted.unwrap();
            let cold = identity.take_rotation_private_key().unwrap();
            let did = identity.did().to_owned();
            let domain = identity.domain().map(str::to_owned);
            let kept = identity.repo_mut().put_record(NOTE, "a", note("before"));
            kept.await.unwrap();
            drop(identity);
            if lost {
                fs::create_dir_all(&new).unwrap();
                fs::copy(old.join("chain.json"), new.join("chain.json")).unwrap();
            } else {
                bring_without_pen(&old, &new);
                fs::remove_file(new.join("identity.json")).unwrap();
            }

            // a directory with no identity.json still opens as nothing
            assert!(matches!(
                web(&new).load().await,
                Err(IdentityError::NoIdentity(_))
            ));
            let (stranger, next) = cold_key();
            let before = snapshot(&new);
            let next = std::slice::from_ref(&next);
            let wrong = web(&new).empty_repo_ok(true).recover(&stranger, next).await;
            assert!(matches!(wrong.unwrap_err(), IdentityError::Continuity(_)));
            assert_eq!(snapshot(&new), before);

            let recovered = web(&new).empty_repo_ok(lost).recover(&cold, next).await;
            let recovered = recovered.unwrap();
            let held = recovered.repo().get_record(NOTE, "a").unwrap();
            assert_eq!(held, (!lost).then(|| note("before")));
            assert_eq!(recovered.did(), did);
            assert_eq!(recovered.domain(), domain.as_deref());
            let (mut was, mut now) = (meta(&old), meta(&new));
            for file in [&mut was, &mut now] {
                file["public_key"] = "the pen's own".into();
            }
            assert_eq!(was, now);
            drop(recovered);
            assert_eq!(web(&new).load().await.unwrap().did(), did);
        }
    });
}
