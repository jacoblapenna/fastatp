//! docs/HOSTED-PEERS.md, "A pen in hardware": a signer over a TPM.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use fastatp::crypto::{sign_message, Curve, PrivateKey};
use fastatp::dagcbor::Value;
use fastatp::proof::{self, Expect};
use fastatp::resolver::KeyResolver;

/// The name a key has inside the device.
#[derive(Clone, Copy, PartialEq, Debug)]
struct KeyHandle(u32);

/// Stands in for the device and its driver: one P-256 key that is made
/// here and never handed out, and a blocking `sign` that hashes the message
/// with SHA-256 and signs the digest, as a TPM's driver does.
#[derive(Clone)]
struct Tpm {
    key: Arc<PrivateKey>,
    signed: Arc<AtomicUsize>,
}

impl Tpm {
    const HANDLE: KeyHandle = KeyHandle(0x8100_0001);

    fn new() -> Self {
        Tpm {
            key: Arc::new(PrivateKey::generate(Curve::P256)),
            signed: Arc::default(),
        }
    }

    fn sign(&self, handle: KeyHandle, message: &[u8]) -> Result<Vec<u8>, String> {
        if handle != Self::HANDLE {
            return Err(format!("no key at {handle:?}"));
        }
        self.signed.fetch_add(1, Ordering::SeqCst);
        Ok(sign_message(&self.key, message).to_vec())
    }
}

#[tokio::test]
async fn the_device_signs_every_commit_and_anyone_verifies(
) -> Result<(), Box<dyn std::error::Error>> {
    let tpm = Tpm::new();
    let (handle, public_key) = (Tpm::HANDLE, tpm.key.public_key());
    let did = fastatp::crypto::encode_did_key(&public_key);
    let device = tpm.clone();

    // docs: begin
    use fastatp::crypto::{CryptoError, HardwareSigner, PublicKey, Signer};
    use fastatp::repo::Repo;
    use fastatp::storage::Storage;
    use fastatp::BoxFuture;

    struct TpmSigner {
        tpm: Tpm, // the key never leaves the TPM
        handle: KeyHandle,
        public_key: PublicKey,
    }

    impl HardwareSigner for TpmSigner {
        fn public_key(&self) -> PublicKey {
            self.public_key.clone()
        }

        fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, CryptoError>> {
            Box::pin(async move {
                // the TPM call blocks for ~20-50 ms; run it off the async workers
                // and hand back exactly what the device returned (raw r||s, any S)
                let (tpm, handle, message) = (self.tpm.clone(), self.handle, message.to_vec());
                let signing = tokio::task::spawn_blocking(move || tpm.sign(handle, &message));
                match signing.await {
                    Ok(Ok(signature)) => Ok(signature),
                    Ok(Err(refused)) => Err(CryptoError::SigningFailed(refused)),
                    Err(stopped) => Err(CryptoError::SigningFailed(stopped.to_string())),
                }
            })
        }
    }

    let signer = Signer::hardware(TpmSigner {
        tpm,
        handle,
        public_key,
    });
    let mut repo = Repo::create(did.as_str(), signer, Storage::memory()).await?;
    // docs: end

    // the genesis commit was signed by the device, and so is every write
    assert_eq!(device.signed.load(Ordering::SeqCst), 1);
    let reading = Value::map(vec![
        ("$type", Value::from("com.example.telemetry.reading")),
        ("pressure_psi", Value::from(1450)),
    ]);
    repo.put_record("com.example.telemetry.reading", "boot", reading.clone())
        .await?;
    assert_eq!(device.signed.load(Ordering::SeqCst), 2);
    // anyone can check what it signed with the public key alone
    let proof = repo.prove("com.example.telemetry.reading", "boot")?;
    let expect = Expect::any().signer(did.as_str());
    let verified = proof::verify(&proof, &KeyResolver, expect).await?;
    assert_eq!(verified.record, reading);
    Ok(())
}
