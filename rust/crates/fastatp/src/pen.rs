//! The pen: the key a peer signs its records with, wherever it lives.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use fastatp_core::crypto::{
    encode_did_key, encode_multikey, normalize_signature, sign_message, verify_signature,
    CryptoError, Curve, PrivateKey, PublicKey, Signer,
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
    Software(PrivateKey),
    Hardware(Box<dyn HardwareSigner>),
}

/// The key a peer signs with: a software key in memory, or a
/// [`HardwareSigner`] whose key this process never sees.
///
/// A `Pen` is a cheap handle; clones share the one key. Every signature it
/// gives is compact, low-S, and has been verified against its own public
/// key.
///
/// ```
/// use fastatp::crypto::{verify_signature, Pen, SIGNING_ALGORITHM};
///
/// let pen = Pen::generate(SIGNING_ALGORITHM);
/// let signature = pollster::block_on(pen.sign(b"hello")).unwrap();
/// assert!(verify_signature(&pen.public_key(), b"hello", &signature));
/// assert!(pen.did_key().starts_with("did:key:z"));
/// ```
#[derive(Clone)]
pub struct Pen {
    inner: Arc<Inner>,
    public: PublicKey,
}

impl Pen {
    /// A new software pen from OS randomness.
    pub fn generate(curve: Curve) -> Pen {
        Pen::software(PrivateKey::generate(curve))
    }

    /// A pen over a private key held in memory.
    pub fn software(key: PrivateKey) -> Pen {
        let public = key.public_key();
        Pen {
            inner: Arc::new(Inner::Software(key)),
            public,
        }
    }

    /// A pen whose key lives in a device. Its public key is read once, here.
    pub fn hardware(signer: impl HardwareSigner) -> Pen {
        let public = signer.public_key();
        Pen {
            inner: Arc::new(Inner::Hardware(Box::new(signer))),
            public,
        }
    }

    /// The verifying half.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// The pen's curve.
    pub fn curve(&self) -> Curve {
        self.public.curve()
    }

    /// The public key as a Multikey, the form a DID document carries.
    pub fn multikey(&self) -> String {
        encode_multikey(&self.public)
    }

    /// The public key as a `did:key`.
    pub fn did_key(&self) -> String {
        encode_did_key(&self.public)
    }

    /// The private key, when the pen is a software one; `None` for a pen in
    /// hardware.
    pub fn software_key(&self) -> Option<&PrivateKey> {
        match &*self.inner {
            Inner::Software(key) => Some(key),
            Inner::Hardware(_) => None,
        }
    }

    /// Sign `message`: a compact 64-byte low-S signature, verified against
    /// this pen's public key before it is returned. A device that answers
    /// with anything else is a [`CryptoError`].
    pub async fn sign(&self, message: &[u8]) -> Result<[u8; 64], CryptoError> {
        match &*self.inner {
            Inner::Software(key) => Ok(sign_message(key, message)),
            Inner::Hardware(device) => {
                let raw = device.sign(message).await?;
                let signature = normalize_signature(self.public.curve(), &raw)?;
                if !verify_signature(&self.public, message, &signature) {
                    return Err(CryptoError::SigningFailed(format!(
                        "signer {} returned a signature that does not verify against its own \
                         public key; nothing was committed",
                        self.did_key()
                    )));
                }
                Ok(signature)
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
        write!(f, "Pen({kind}, {})", self.did_key())
    }
}

impl Signer for Pen {
    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<[u8; 64], CryptoError>> + '_ {
        // the seam's future may not borrow the message
        let message = message.to_vec();
        async move { Pen::sign(self, &message).await }
    }

    fn public_multikey(&self) -> String {
        self.multikey()
    }

    fn curve(&self) -> Curve {
        self.public.curve()
    }
}
