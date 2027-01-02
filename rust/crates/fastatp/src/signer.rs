//! The signer: the key a peer signs its records with, wherever it lives. The
//! rest of FastATP calls that key the pen.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use fastatp_core::crypto::{
    commit_context, encode_did_key, encode_multikey, normalize_signature, sign_any,
    verify_signature, Algorithm, AnyPrivateKey, AnyPublicKey, CryptoError, PublicKey,
    Signer as CoreSigner,
};

/// A boxed future that can move between threads: what an async method of a
/// trait object returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A signing key this process cannot hold: a TPM, an HSM, a secure element,
/// a remote signing service.
///
/// For the TPM of a Linux machine there is one already, `tpm::TpmKey`, with
/// the `tpm` feature.
///
/// Implement it to put a peer's pen in any other hardware, and hand it to
/// [`Signer::hardware`]. [`PublicKey::from_sec1`] makes the public key from its
/// curve and the SEC1 point, compressed or not, which is how most devices give
/// it. `sign` is awaited, so a device that takes tens of milliseconds never
/// stalls the peer. Return the signature exactly as the
/// device gives it, DER or raw `r||s`, low-S or not: the [`Signer`] normalizes
/// and verifies it before anything is committed, so a misbehaving device
/// fails at the write and not at a follower.
///
/// ```
/// use fastatp::crypto::{CryptoError, HardwareSigner, Signer, PrivateKey, PublicKey, SIGNING_ALGORITHM};
/// use fastatp::BoxFuture;
///
/// /// Stands in for a device: the key never leaves this struct.
/// struct Device(PrivateKey);
///
/// impl HardwareSigner for Device {
///     fn public_key(&self) -> PublicKey {
///         self.0.public_key()
///     }
///
///     fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, CryptoError>> {
///         Box::pin(async move { Ok(fastatp::crypto::sign_message(&self.0, message).to_vec()) })
///     }
/// }
///
/// let signer = Signer::hardware(Device(PrivateKey::generate(SIGNING_ALGORITHM)));
/// assert!(signer.software_key().is_none());
/// ```
pub trait HardwareSigner: Send + Sync + 'static {
    /// The verifying half: what a DID document or `did:key` carries.
    fn public_key(&self) -> PublicKey;

    /// ECDSA-SHA256 over `message`, in whatever encoding the device returns.
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, CryptoError>>;
}

enum Inner {
    Software(AnyPrivateKey),
    Hardware(Box<dyn HardwareSigner>),
}

/// The key a peer signs with: a software key in memory, or a
/// [`HardwareSigner`] whose key this process never sees.
///
/// FastATP's guides call this key the peer's *pen*. Python's name for it is
/// `Signer` too.
///
/// A `Signer` is a cheap handle; clones share the one key. An ECDSA signature
/// it gives is compact and low-S, and what a device answered has been
/// verified against the pen's own public key.
///
/// ```
/// use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
///
/// let signer = Signer::generate(SIGNING_ALGORITHM);
/// let signature = pollster::block_on(signer.sign(b"hello")).unwrap();
/// assert_eq!(signature.len(), 64);
/// assert!(signer.public_key().verify_commit(b"hello", &signature));
/// assert!(signer.did_key().starts_with("did:key:z"));
/// ```
///
/// The pen's algorithm is the builder's choice among those the core
/// implements (ADR 0009). The default is atproto's; a post-quantum pen
/// signs a repo that only peers which chose to accept its algorithm will
/// read. Every pen is asked the same way, whatever its algorithm:
///
/// ```
/// use fastatp::crypto::{Signer, POST_QUANTUM_SIGNING_ALGORITHM};
///
/// let signer = Signer::generate(POST_QUANTUM_SIGNING_ALGORITHM);
/// assert_eq!(signer.algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
/// let signature = pollster::block_on(signer.sign(b"hello")).unwrap();
/// assert!(signer.public_key().verify_commit(b"hello", &signature));
/// ```
#[derive(Clone)]
pub struct Signer {
    inner: Arc<Inner>,
    public: AnyPublicKey,
}

impl Signer {
    /// A new software pen from OS randomness, of a curve or of any other
    /// algorithm the core implements.
    pub fn generate(algorithm: impl Into<Algorithm>) -> Signer {
        Signer::software(AnyPrivateKey::generate(algorithm.into()))
    }

    /// A pen over a private key held in memory.
    pub fn software(key: impl Into<AnyPrivateKey>) -> Signer {
        let key = key.into();
        let public = key.public_key();
        Signer {
            inner: Arc::new(Inner::Software(key)),
            public,
        }
    }

    /// A pen whose key lives in a device. Its public key is read once, here.
    pub fn hardware(signer: impl HardwareSigner) -> Signer {
        let public = signer.public_key().into();
        Signer {
            inner: Arc::new(Inner::Hardware(Box::new(signer))),
            public,
        }
    }

    /// The verifying half, whatever the pen's algorithm.
    pub fn public_key(&self) -> AnyPublicKey {
        self.public.clone()
    }

    /// The pen's algorithm: a curve, or any other the core implements.
    pub fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }

    /// The public key as a Multikey, the form a DID document carries.
    pub fn multikey(&self) -> String {
        encode_multikey(&self.public)
    }

    /// The public key as a `did:key`. For an algorithm whose keys are
    /// large this is longer than a DID may be, so it names the key and is
    /// never an identity (ADR 0009, decision 5).
    pub fn did_key(&self) -> String {
        encode_did_key(&self.public)
    }

    /// The private key, when the pen is a software one; `None` for a pen
    /// in hardware.
    pub fn software_key(&self) -> Option<&AnyPrivateKey> {
        match &*self.inner {
            Inner::Software(key) => Some(key),
            Inner::Hardware(_) => None,
        }
    }

    /// Sign a commit's bytes, whatever the pen's algorithm. An ECDSA pen
    /// gives the compact 64-byte low-S signature atproto verifies. A pen
    /// of an algorithm that signs under a context signs under the commit
    /// context, so its signature can never pass for one made in another
    /// role (ADR 0009). [`AnyPublicKey::verify_commit`] checks either.
    ///
    /// What a device answers is normalized and verified against this
    /// pen's public key before it is returned, so a misbehaving device
    /// fails at the write and not at a follower.
    pub async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &*self.inner {
            Inner::Software(key) => sign_any(key, message, commit_context(key.algorithm())),
            Inner::Hardware(device) => {
                // the hardware seam is ECDSA: its public key says so
                let AnyPublicKey::Ecdsa(public) = &self.public else {
                    unreachable!("a hardware pen's public key is ECDSA");
                };
                let raw = device.sign(message).await?;
                let signature = normalize_signature(public.curve(), &raw)?;
                if !verify_signature(public, message, &signature) {
                    return Err(CryptoError::SigningFailed(format!(
                        "signer {} returned a signature that does not verify against its own \
                         public key; nothing was committed",
                        self.did_key()
                    )));
                }
                Ok(signature.to_vec())
            }
        }
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &*self.inner {
            Inner::Software(_) => "software",
            Inner::Hardware(_) => "hardware",
        };
        // a large key is not printed whole
        let name = self.did_key();
        match name.get(..64) {
            Some(start) if name.len() > 64 => {
                write!(f, "Signer({kind}, {}, {start}...)", self.algorithm().name())
            }
            _ => write!(f, "Signer({kind}, {name})"),
        }
    }
}

impl CoreSigner for Signer {
    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<Vec<u8>, CryptoError>> + '_ {
        // the seam's future may not borrow the message
        let message = message.to_vec();
        async move { Signer::sign(self, &message).await }
    }

    fn public_multikey(&self) -> String {
        self.multikey()
    }

    fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }
}
