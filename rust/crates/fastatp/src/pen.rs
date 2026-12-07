//! The pen: the key a peer signs its records with, wherever it lives.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use fastatp_core::crypto::{
    commit_context, encode_any_did_key, encode_any_multikey, normalize_signature, sign_any,
    verify_signature, Algorithm, AnyPrivateKey, AnyPublicKey, CryptoError, Curve, PrivateKey,
    PublicKey, Signer,
};

/// A boxed future that can move between threads: what an async method of a
/// trait object returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A signing key this process cannot hold: a TPM, an HSM, a secure element,
/// a remote signing service.
///
/// Implement it to put a peer's pen in hardware, and hand it to
/// [`Pen::hardware`]. `sign` is awaited, so a device that takes tens of
/// milliseconds never stalls the peer. Return the signature exactly as the
/// device gives it, DER or raw `r||s`, low-S or not: the [`Pen`] normalizes
/// and verifies it before anything is committed, so a misbehaving device
/// fails at the write and not at a follower.
///
/// ```
/// use fastatp::crypto::{CryptoError, HardwareSigner, Pen, PrivateKey, PublicKey, SIGNING_ALGORITHM};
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
/// let pen = Pen::hardware(Device(PrivateKey::generate(SIGNING_ALGORITHM)));
/// assert!(pen.software_key().is_none());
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
/// A `Pen` is a cheap handle; clones share the one key. An ECDSA signature
/// it gives is compact and low-S, and what a device answered has been
/// verified against the pen's own public key.
///
/// ```
/// use fastatp::crypto::{verify_signature, Pen, SIGNING_ALGORITHM};
///
/// let pen = Pen::generate(SIGNING_ALGORITHM);
/// let signature = pollster::block_on(pen.sign(b"hello")).unwrap();
/// assert!(verify_signature(&pen.public_key(), b"hello", &signature));
/// assert!(pen.did_key().starts_with("did:key:z"));
/// ```
///
/// The pen's algorithm is the builder's choice among those the core
/// implements (ADR 0009). The default is atproto's; a post-quantum pen
/// signs a repo that only peers which chose to accept its algorithm will
/// read. Ask such a pen for [`Pen::any_public_key`] and
/// [`Pen::sign_commit`]: the ECDSA-typed [`Pen::public_key`],
/// [`Pen::curve`] and [`Pen::sign`] cannot describe it.
///
/// ```
/// use fastatp::crypto::{Pen, POST_QUANTUM_SIGNING_ALGORITHM};
///
/// let pen = Pen::generate(POST_QUANTUM_SIGNING_ALGORITHM);
/// assert_eq!(pen.algorithm(), POST_QUANTUM_SIGNING_ALGORITHM);
/// let signature = pollster::block_on(pen.sign_commit(b"hello")).unwrap();
/// assert!(pen.any_public_key().verify_commit(b"hello", &signature));
/// ```
#[derive(Clone)]
pub struct Pen {
    inner: Arc<Inner>,
    public: AnyPublicKey,
}

impl Pen {
    /// A new software pen from OS randomness, of a curve or of any other
    /// algorithm the core implements.
    pub fn generate(algorithm: impl Into<Algorithm>) -> Pen {
        Pen::software(AnyPrivateKey::generate(algorithm.into()))
    }

    /// A pen over a private key held in memory.
    pub fn software(key: impl Into<AnyPrivateKey>) -> Pen {
        let key = key.into();
        let public = key.public_key();
        Pen {
            inner: Arc::new(Inner::Software(key)),
            public,
        }
    }

    /// A pen whose key lives in a device. Its public key is read once, here.
    pub fn hardware(signer: impl HardwareSigner) -> Pen {
        let public = signer.public_key().into();
        Pen {
            inner: Arc::new(Inner::Hardware(Box::new(signer))),
            public,
        }
    }

    /// The verifying half of an ECDSA pen.
    ///
    /// # Panics
    ///
    /// If the pen is not ECDSA. [`Pen::any_public_key`] answers for every
    /// pen.
    pub fn public_key(&self) -> PublicKey {
        match &self.public {
            AnyPublicKey::Ecdsa(key) => key.clone(),
            _ => panic!(
                "a {} pen has no ECDSA public key: ask for any_public_key()",
                self.algorithm().name()
            ),
        }
    }

    /// The verifying half, whatever the pen's algorithm.
    pub fn any_public_key(&self) -> AnyPublicKey {
        self.public.clone()
    }

    /// The curve of an ECDSA pen.
    ///
    /// # Panics
    ///
    /// If the pen is not ECDSA. [`Pen::algorithm`] answers for every pen.
    pub fn curve(&self) -> Curve {
        match self.algorithm() {
            Algorithm::Ecdsa(curve) => curve,
            other => panic!("a {} pen has no curve: ask for algorithm()", other.name()),
        }
    }

    /// The pen's algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }

    /// The public key as a Multikey, the form a DID document carries.
    pub fn multikey(&self) -> String {
        encode_any_multikey(&self.public)
    }

    /// The public key as a `did:key`. For an algorithm whose keys are
    /// large this is longer than a DID may be, so it names the key and is
    /// never an identity (ADR 0009, decision 5).
    pub fn did_key(&self) -> String {
        encode_any_did_key(&self.public)
    }

    /// The private key, when the pen is a software ECDSA one; `None` for a
    /// pen in hardware, and for a software pen of another algorithm, which
    /// [`Pen::software_any_key`] gives.
    pub fn software_key(&self) -> Option<&PrivateKey> {
        match &*self.inner {
            Inner::Software(AnyPrivateKey::Ecdsa(key)) => Some(key),
            _ => None,
        }
    }

    /// The private key, when the pen is a software one of any algorithm;
    /// `None` for a pen in hardware.
    pub fn software_any_key(&self) -> Option<&AnyPrivateKey> {
        match &*self.inner {
            Inner::Software(key) => Some(key),
            Inner::Hardware(_) => None,
        }
    }

    /// Sign `message` with an ECDSA pen: a compact 64-byte low-S
    /// signature, verified against this pen's public key before it is
    /// returned. A device that answers with anything else is a
    /// [`CryptoError`], and so is a pen that is not ECDSA:
    /// [`Pen::sign_commit`] signs with every pen.
    pub async fn sign(&self, message: &[u8]) -> Result<[u8; 64], CryptoError> {
        if !matches!(self.public, AnyPublicKey::Ecdsa(_)) {
            return Err(CryptoError::SigningFailed(format!(
                "a {} pen gives no 64-byte ECDSA signature: sign with sign_commit()",
                self.algorithm().name()
            )));
        }
        let signature = self.sign_commit(message).await?;
        signature.as_slice().try_into().map_err(|_| {
            CryptoError::SigningFailed("an ECDSA signature that is not 64 bytes".into())
        })
    }

    /// Sign a commit's bytes, whatever the pen's algorithm: what
    /// [`Pen::sign`] gives for an ECDSA pen, and for any other a signature
    /// made under the commit context, which
    /// [`AnyPublicKey::verify_commit`] checks. What a device answers is
    /// verified against this pen's public key before it is returned.
    pub async fn sign_commit(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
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

impl fmt::Debug for Pen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &*self.inner {
            Inner::Software(_) => "software",
            Inner::Hardware(_) => "hardware",
        };
        // a large key is not printed whole
        let name = self.did_key();
        match name.get(..64) {
            Some(start) if name.len() > 64 => {
                write!(f, "Pen({kind}, {}, {start}...)", self.algorithm().name())
            }
            _ => write!(f, "Pen({kind}, {name})"),
        }
    }
}

impl Signer for Pen {
    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<Vec<u8>, CryptoError>> + '_ {
        // the seam's future may not borrow the message
        let message = message.to_vec();
        async move { Pen::sign_commit(self, &message).await }
    }

    fn public_multikey(&self) -> String {
        self.multikey()
    }

    fn algorithm(&self) -> Algorithm {
        self.public.algorithm()
    }
}
