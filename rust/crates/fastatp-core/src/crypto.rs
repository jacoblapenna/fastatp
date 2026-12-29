//! Key handling, Multikey/did:key encoding, and low-S ECDSA signing.
//!
//! Interop-critical rules (mirrored from `fastatp/crypto.py`):
//!
//! - Curves: secp256k1 ("k256") and NIST P-256 ("p256").
//! - Signatures: ECDSA over SHA-256, low-S normalized, compact 64-byte R||S.
//!   Verification rejects high-S and DER-encoded signatures.
//! - Public keys travel as Multikey / did:key multibase (base58btc, "z"
//!   prefix) with the per-curve multicodec prefix over the compressed point.
//!
//! All primitives come from the RustCrypto crates; nothing is hand-rolled.
//! Signing goes through the [`Signer`] trait so the browser bindings can
//! substitute WebCrypto (non-extractable pens): the trait is
//! async-capable, and [`normalize_low_s`] is exposed on its own because
//! WebCrypto's raw P1363 output is not low-S guaranteed.

use core::fmt;
use core::future::Future;
use std::borrow::Cow;

use k256::ecdsa::signature::hazmat::PrehashVerifier;
use k256::ecdsa::signature::{Signer as _, Verifier as _};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CryptoError {
    #[error("unsupported curve {0:?}")]
    UnsupportedCurve(String),
    #[error("private key must be 32 bytes")]
    BadPrivateKeyLength,
    #[error("invalid private key")]
    BadPrivateKey,
    #[error("invalid multikey: {0}")]
    BadMultikey(String),
    #[error("invalid public key point")]
    BadPoint,
    #[error("invalid signature")]
    BadSignature,
    #[error("signing failed: {0}")]
    SigningFailed(String),
    #[error("signature is neither raw 64-byte r||s nor DER ({0} bytes)")]
    SignatureEncoding(usize),
    #[error("signature r or s is out of range for the curve")]
    SignatureRange,
    #[error("an ML-DSA context is at most 255 bytes")]
    ContextTooLong,
    #[error("an ECDSA signature carries no context")]
    EcdsaContext,
    #[error("an ML-DSA-87 public key is {MLDSA87_PUBLIC_KEY_LEN} bytes, not {0}")]
    BadMlDsaPublicKeyLength(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Curve {
    K256,
    P256,
}

impl Curve {
    /// Normalize a curve name to a [`Curve`] (accepts the same aliases as the
    /// Python `curve_name`).
    pub fn parse(name: &str) -> Result<Self, CryptoError> {
        match name.to_ascii_lowercase().as_str() {
            "k256" | "secp256k1" | "es256k" => Ok(Self::K256),
            "p256" | "secp256r1" | "prime256v1" | "es256" => Ok(Self::P256),
            other => Err(CryptoError::UnsupportedCurve(other.to_string())),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::K256 => "k256",
            Self::P256 => "p256",
        }
    }

    /// The multicodec prefix (unsigned-varint bytes) for this curve's
    /// compressed public keys.
    fn multicodec_prefix(self) -> [u8; 2] {
        match self {
            Self::K256 => [0xe7, 0x01], // secp256k1-pub (0xe7)
            Self::P256 => [0x80, 0x24], // p256-pub (0x1200)
        }
    }
}

/// Any algorithm a key can use: an ECDSA curve, or ML-DSA-87 (FIPS 204).
///
/// A signing key is ECDSA unless its builder chose otherwise (ADR 0009),
/// because atproto verifies those; rotation keys may be either, because the
/// continuity chain is FastATP's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    Ecdsa(Curve),
    MlDsa87,
}

impl Algorithm {
    /// Parse an algorithm name: a curve name, or "mldsa-87".
    pub fn parse(name: &str) -> Result<Self, CryptoError> {
        if name.eq_ignore_ascii_case("mldsa-87") {
            return Ok(Self::MlDsa87);
        }
        Curve::parse(name).map(Self::Ecdsa)
    }

    /// The canonical name: "k256", "p256" or "mldsa-87".
    pub fn name(self) -> &'static str {
        match self {
            Self::Ecdsa(curve) => curve.name(),
            Self::MlDsa87 => "mldsa-87",
        }
    }

    /// The algorithm that replaces this one, if it is on its way out
    /// (see [`DEPRECATED`]).
    pub fn deprecated_successor(self) -> Option<Algorithm> {
        successor_in(DEPRECATED, self)
    }
}

impl From<Curve> for Algorithm {
    fn from(curve: Curve) -> Self {
        Self::Ecdsa(curve)
    }
}

// --- the algorithm seam ------------------------------------------------------
//
// Every algorithm FastATP signs with is chosen here and nowhere else (ADR 0004,
// mirrored from `fastatp/crypto.py`). Outside this module only the browser's
// WebCrypto key names a curve: P-256, the one atproto curve WebCrypto offers.

/// The default algorithm of a peer's signing key: the key that signs every
/// commit and sits in did.json as `#atproto`. atproto accepts only k256 and
/// p256, so the default follows atproto, never FastATP's own choice. A builder
/// may choose [`POST_QUANTUM_SIGNING_ALGORITHM`] in its place.
// Replace here when atproto moves to post-quantum signing.
pub const SIGNING_ALGORITHM: Curve = Curve::K256;

/// The algorithm of a rotation key: the cold key that signs a new page of an
/// identity's continuity chain. The chain is FastATP's own, so this is
/// FastATP's choice; the browser mints its paper root with it.
// Replace here to change the rotation-key algorithm.
pub const ROTATION_ALGORITHM: Algorithm = Algorithm::MlDsa87;

/// The post-quantum algorithm a builder may choose for a peer's signing key
/// in place of [`SIGNING_ALGORITHM`] (ADR 0009). A repo signed with it is not
/// on atproto, and only peers that chose to accept it verify its records.
// Replace here to change the post-quantum record-signing algorithm.
pub const POST_QUANTUM_SIGNING_ALGORITHM: Algorithm = Algorithm::MlDsa87;

/// The record-signing algorithms atproto verifies: what a peer accepts
/// unless its builder says otherwise.
// Replace here when atproto moves to post-quantum signing.
const ATPROTO_SIGNING_ALGORITHMS: &[Algorithm] =
    &[Algorithm::Ecdsa(Curve::K256), Algorithm::Ecdsa(Curve::P256)];

/// The FIPS 204 context an ML-DSA signing key signs a commit under. The
/// rotation key signs under its own (`fastatp/continuity`), so a signature
/// made in one role is never one in the other.
pub const COMMIT_CONTEXT: &[u8] = b"fastatp/commit";

/// The context a commit signature of `algorithm` is made and verified under:
/// [`COMMIT_CONTEXT`], or none for ECDSA, which has no context.
pub fn commit_context(algorithm: Algorithm) -> &'static [u8] {
    match algorithm {
        Algorithm::Ecdsa(_) => b"",
        Algorithm::MlDsa87 => COMMIT_CONTEXT,
    }
}

/// The record-signing algorithms a peer accepts (ADR 0009, decision 4).
///
/// A key of an algorithm outside the set is never tried, so a signature made
/// with one is refused however sound it is. The default is what atproto
/// verifies. It is a setting of the peer that verifies, fixed when the peer
/// is built: nothing widens it for one record.
///
/// ```
/// use fastatp_core::crypto::{
///     AcceptedAlgorithms, POST_QUANTUM_SIGNING_ALGORITHM, SIGNING_ALGORITHM,
/// };
///
/// let default = AcceptedAlgorithms::default();
/// assert!(default.accepts(SIGNING_ALGORITHM.into()));
/// assert!(!default.accepts(POST_QUANTUM_SIGNING_ALGORITHM));
///
/// let both = AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM);
/// assert!(both.accepts(POST_QUANTUM_SIGNING_ALGORITHM));
///
/// let only = AcceptedAlgorithms::only([POST_QUANTUM_SIGNING_ALGORITHM]);
/// assert!(!only.accepts(SIGNING_ALGORITHM.into()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedAlgorithms(Vec<Algorithm>);

impl AcceptedAlgorithms {
    /// The algorithms atproto verifies, and no others: the default.
    pub fn atproto() -> Self {
        Self(ATPROTO_SIGNING_ALGORITHMS.to_vec())
    }

    /// These algorithms and no others. An empty set accepts nothing.
    pub fn only(algorithms: impl IntoIterator<Item = Algorithm>) -> Self {
        let mut set = Self(Vec::new());
        for algorithm in algorithms {
            set = set.and(algorithm);
        }
        set
    }

    /// This set, and `algorithm` too.
    pub fn and(mut self, algorithm: Algorithm) -> Self {
        if !self.0.contains(&algorithm) {
            self.0.push(algorithm);
        }
        self
    }

    /// The set named by `names` ("k256", "p256", "mldsa-87"), as a binding
    /// passes it.
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Result<Self, CryptoError> {
        let mut set = Self(Vec::new());
        for name in names {
            set = set.and(Algorithm::parse(name.as_ref())?);
        }
        Ok(set)
    }

    /// Whether a signature made with `algorithm` may be accepted.
    pub fn accepts(&self, algorithm: Algorithm) -> bool {
        self.0.contains(&algorithm)
    }

    /// The accepted algorithms, in the order they were named.
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.0
    }
}

impl Default for AcceptedAlgorithms {
    fn default() -> Self {
        Self::atproto()
    }
}

/// Algorithms on their way out, each paired with the one that replaces it.
/// Nothing is refused. Rust has no warning channel, so a caller that loads or
/// verifies a key asks [`Algorithm::deprecated_successor`] and tells its user
/// to rotate; Python raises a `DeprecationWarning` from this same table. A
/// knock ([`crate::challenge::verify_knock`]) answers with the pen's algorithm
/// so a host can ask at the first sight of a key.
pub const DEPRECATED: &[(Algorithm, Algorithm)] = &[];

fn successor_in(table: &[(Algorithm, Algorithm)], algorithm: Algorithm) -> Option<Algorithm> {
    table
        .iter()
        .find(|(old, _)| *old == algorithm)
        .map(|(_, successor)| *successor)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKey {
    K256(k256::ecdsa::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
}

impl PublicKey {
    pub fn curve(&self) -> Curve {
        match self {
            Self::K256(_) => Curve::K256,
            Self::P256(_) => Curve::P256,
        }
    }

    /// SEC1 compressed point bytes (33 bytes).
    pub fn compressed_point(&self) -> Vec<u8> {
        match self {
            Self::K256(vk) => vk.to_sec1_point(true).as_bytes().to_vec(),
            Self::P256(vk) => vk.to_sec1_point(true).as_bytes().to_vec(),
        }
    }

    /// A public key from its SEC1 point bytes, compressed or not.
    pub fn from_sec1(curve: Curve, point: &[u8]) -> Result<Self, CryptoError> {
        match curve {
            Curve::K256 => k256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map(Self::K256)
                .map_err(|_| CryptoError::BadPoint),
            Curve::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
                .map(Self::P256)
                .map_err(|_| CryptoError::BadPoint),
        }
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum PrivateKey {
    K256(k256::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

impl PrivateKey {
    pub fn curve(&self) -> Curve {
        match self {
            Self::K256(_) => Curve::K256,
            Self::P256(_) => Curve::P256,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::K256(sk) => PublicKey::K256(*sk.verifying_key()),
            Self::P256(sk) => PublicKey::P256(*sk.verifying_key()),
        }
    }

    /// Load a raw 32-byte private scalar (mirrors `load_private_key_bytes`).
    pub fn from_secret_bytes(data: &[u8], curve: Curve) -> Result<Self, CryptoError> {
        if data.len() != 32 {
            return Err(CryptoError::BadPrivateKeyLength);
        }
        match curve {
            Curve::K256 => k256::ecdsa::SigningKey::from_slice(data)
                .map(Self::K256)
                .map_err(|_| CryptoError::BadPrivateKey),
            Curve::P256 => p256::ecdsa::SigningKey::from_slice(data)
                .map(Self::P256)
                .map_err(|_| CryptoError::BadPrivateKey),
        }
    }

    /// Generate a new private key from OS randomness (native builds; browser
    /// pens are minted by WebCrypto and never exist in this address space).
    #[cfg(feature = "rand")]
    pub fn generate(curve: Curve) -> Self {
        use k256::elliptic_curve::Generate;
        match curve {
            Curve::K256 => Self::K256(k256::ecdsa::SigningKey::generate()),
            Curve::P256 => Self::P256(p256::ecdsa::SigningKey::generate()),
        }
    }

    /// Load a raw 32-byte private scalar as the key one of `multikeys`
    /// names, on whichever curve that is; `None` when it is none of them.
    ///
    /// A stored key is read this way when what it must be is known (a DID
    /// document names it): the bytes are then checked against the name, not
    /// trusted to be on a curve recorded beside them.
    pub fn from_secret_bytes_matching(data: &[u8], multikeys: &[&str]) -> Option<Self> {
        [Curve::K256, Curve::P256]
            .into_iter()
            .filter_map(|curve| Self::from_secret_bytes(data, curve).ok())
            .find(|key| multikeys.contains(&encode_multikey(&key.public_key()).as_str()))
    }

    /// The raw 32-byte private scalar, as [`PrivateKey::from_secret_bytes`]
    /// reads it (mirrors `private_key_bytes`). Wiped when dropped.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(match self {
            Self::K256(sk) => sk.to_bytes().into(),
            Self::P256(sk) => sk.to_bytes().into(),
        })
    }
}

// --- Multikey / did:key -------------------------------------------------------

/// The length of a SEC1 compressed point on either of atproto's curves.
const COMPRESSED_POINT_LEN: usize = 33;

/// Decode a Multikey that must be an ECDSA key: what a place that stays on
/// atproto's two curves reads its keys with, so a key of another algorithm
/// never passes for one there (ADR 0009, decision 5). [`decode_multikey`]
/// reads a key of any algorithm.
pub fn decode_ecdsa_multikey(multikey: &str) -> Result<PublicKey, CryptoError> {
    if multikey.len() > MAX_MULTIKEY_LEN {
        return Err(CryptoError::BadMultikey(format!(
            "a multikey is at most {MAX_MULTIKEY_LEN} characters, this is {}",
            multikey.len()
        )));
    }
    let rest = multikey
        .strip_prefix('z')
        .ok_or_else(|| CryptoError::BadMultikey("must be base58btc ('z' prefix)".into()))?;
    let data = bs58::decode(rest)
        .into_vec()
        .map_err(|e| CryptoError::BadMultikey(e.to_string()))?;
    if data.starts_with(&MLDSA87_PREFIX) {
        return Err(CryptoError::BadMultikey(
            "an ML-DSA key where an ECDSA key is required".into(),
        ));
    }
    for curve in [Curve::K256, Curve::P256] {
        let prefix = curve.multicodec_prefix();
        if let Some(point) = data.strip_prefix(prefix.as_slice()) {
            // a Multikey holds the compressed point and nothing else. The
            // uncompressed form names the same key, so reading it would
            // give one key two did:key spellings, and a peer that compares
            // the strings would take them for two keys. The 2019 key types
            // are the place an uncompressed point is read
            if point.len() != COMPRESSED_POINT_LEN {
                return Err(CryptoError::BadMultikey(format!(
                    "a Multikey holds a compressed point of {COMPRESSED_POINT_LEN} bytes, not {}",
                    point.len()
                )));
            }
            return PublicKey::from_sec1(curve, point);
        }
    }
    Err(CryptoError::BadMultikey(
        "unsupported multicodec prefix".into(),
    ))
}

/// The key of a verification method of one of the 2019 key types
/// (`EcdsaSecp256k1VerificationKey2019`, `EcdsaSecp256r1VerificationKey2019`),
/// which carry the bare curve point in base58btc where a Multikey carries a
/// tagged one. `None` when `kind` is not one of those types.
pub fn decode_legacy_2019_key(
    kind: &str,
    multibase: &str,
) -> Option<Result<PublicKey, CryptoError>> {
    let curve = match kind {
        "EcdsaSecp256k1VerificationKey2019" => Curve::K256,
        "EcdsaSecp256r1VerificationKey2019" => Curve::P256,
        _ => return None,
    };
    let point = multibase
        .strip_prefix('z')
        .and_then(|rest| bs58::decode(rest).into_vec().ok())
        .ok_or_else(|| {
            CryptoError::BadMultikey("a 2019 verification key is a base58btc curve point".into())
        });
    Some(point.and_then(|point| PublicKey::from_sec1(curve, &point)))
}

/// Decode a `did:key` that must name an ECDSA key
/// ([`decode_ecdsa_multikey`]). [`decode_did_key`] reads any.
pub fn decode_ecdsa_did_key(did_key: &str) -> Result<PublicKey, CryptoError> {
    let multikey = did_key
        .strip_prefix("did:key:")
        .ok_or_else(|| CryptoError::BadMultikey("not a did:key".into()))?;
    decode_ecdsa_multikey(multikey)
}

// --- keys of any algorithm ----------------------------------------------------
//
// Rotation keys may be ECDSA or ML-DSA-87, and so may a signing key whose
// builder chose a post-quantum pen (ADR 0009; mirrors the same section of
// `fastatp/crypto.py`). Each job has one function, which takes a key of
// any algorithm. The two `decode_ecdsa_*` functions above are a different
// job, not a second copy: they are what a place that stays on atproto's
// curves reads its keys with, so a post-quantum key never passes for an
// ECDSA one there. Whether a peer accepts an algorithm at all is its own
// setting ([`AcceptedAlgorithms`]).

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};

/// mldsa-87-pub (0x1212) as an unsigned varint.
const MLDSA87_PREFIX: [u8; 2] = [0x92, 0x24];
/// The raw size of an ML-DSA-87 public key.
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// The size of an ML-DSA-87 signature.
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;

/// A public key of any algorithm FastATP knows.
#[derive(Clone)]
#[non_exhaustive]
pub enum AnyPublicKey {
    Ecdsa(PublicKey),
    MlDsa87(Box<ml_dsa::VerifyingKey<MlDsa87>>),
}

impl AnyPublicKey {
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ecdsa(key) => Algorithm::Ecdsa(key.curve()),
            Self::MlDsa87(_) => Algorithm::MlDsa87,
        }
    }

    /// The key as an ECDSA key, when it is one: what the functions typed
    /// to atproto's two curves take.
    pub fn ecdsa(&self) -> Option<&PublicKey> {
        match self {
            Self::Ecdsa(key) => Some(key),
            _ => None,
        }
    }

    /// The bytes a Multikey carries after its prefix: an ECDSA key's
    /// compressed point, or an ML-DSA key's raw encoding.
    pub fn public_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ecdsa(key) => key.compressed_point(),
            Self::MlDsa87(key) => key.encode().to_vec(),
        }
    }

    /// The reverse of [`AnyPublicKey::public_bytes`].
    pub fn from_public_bytes(algorithm: Algorithm, data: &[u8]) -> Result<Self, CryptoError> {
        match algorithm {
            Algorithm::Ecdsa(curve) => PublicKey::from_sec1(curve, data).map(Self::Ecdsa),
            Algorithm::MlDsa87 => {
                let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(data)
                    .map_err(|_| CryptoError::BadMlDsaPublicKeyLength(data.len()))?;
                Ok(Self::MlDsa87(with_room(|| {
                    Box::new(ml_dsa::VerifyingKey::decode(&encoded))
                })))
            }
        }
    }
}

/// A key prints as its algorithm and the first bytes of the key in hex: a
/// large key is not printed whole, nor encoded whole to print a part.
impl std::fmt::Debug for AnyPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bytes = self.public_bytes();
        write!(f, "AnyPublicKey({}, ", self.algorithm().name())?;
        for byte in bytes.iter().take(12) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(if bytes.len() > 12 { "...)" } else { ")" })
    }
}

/// Two keys are the same key when they are of one algorithm and one value.
impl PartialEq for AnyPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.public_bytes() == other.public_bytes()
    }
}

impl Eq for AnyPublicKey {}

impl PartialEq<PublicKey> for AnyPublicKey {
    fn eq(&self, other: &PublicKey) -> bool {
        self.ecdsa() == Some(other)
    }
}

impl PartialEq<AnyPublicKey> for PublicKey {
    fn eq(&self, other: &AnyPublicKey) -> bool {
        other == self
    }
}

impl From<PublicKey> for AnyPublicKey {
    fn from(key: PublicKey) -> Self {
        Self::Ecdsa(key)
    }
}

impl AnyPublicKey {
    /// Verify a commit's signature over `message`: under the commit context
    /// for an algorithm that has one, and compact low-S for ECDSA.
    pub fn verify_commit(&self, message: &[u8], signature: &[u8]) -> bool {
        verify_any(self, message, signature, commit_context(self.algorithm()))
    }
}

/// Build an ML-DSA key with stack enough for it.
///
/// Building one passes its matrices about by value: 1150 KB of stack in a
/// debug build, and 431 KB in a release one, for a new key. Windows gives a
/// program's main thread 1 MB, so there it is done on a thread of its own.
/// Everywhere else the stacks in use hold it: 8 MB for a main thread, and
/// 2 MB for one that Rust starts. Signing and verifying need a third of it.
fn with_room<T: Send>(build: impl FnOnce() -> T + Send) -> T {
    if cfg!(windows) {
        on_a_thread(build)
    } else {
        build()
    }
}

fn on_a_thread<T: Send>(build: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        let built = std::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn_scoped(scope, build)
            .expect("the OS starts a thread")
            .join();
        built.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// A private key of any algorithm FastATP knows. Both kinds wipe themselves
/// when dropped.
#[derive(Clone)]
#[non_exhaustive]
pub enum AnyPrivateKey {
    Ecdsa(PrivateKey),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
}

impl From<PrivateKey> for AnyPrivateKey {
    fn from(key: PrivateKey) -> Self {
        Self::Ecdsa(key)
    }
}

impl fmt::Debug for AnyPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // never the key: only what kind it is
        write!(f, "AnyPrivateKey({})", self.algorithm().name())
    }
}

impl AnyPrivateKey {
    /// Load the 32 bytes a private key is kept as: an ML-DSA seed, or an
    /// ECDSA scalar (mirrors `load_key`).
    pub fn from_secret_bytes(data: &[u8], algorithm: Algorithm) -> Result<Self, CryptoError> {
        match algorithm {
            Algorithm::Ecdsa(curve) => PrivateKey::from_secret_bytes(data, curve).map(Self::Ecdsa),
            Algorithm::MlDsa87 => {
                let seed =
                    ml_dsa::Seed::try_from(data).map_err(|_| CryptoError::BadPrivateKeyLength)?;
                Ok(Self::MlDsa87(with_room(|| {
                    Box::new(ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed))
                })))
            }
        }
    }

    /// Load the 32 bytes a private key is kept as, as the key one of
    /// `multikeys` names, of whichever algorithm that is; `None` when it is
    /// none of them. The any-algorithm form of
    /// [`PrivateKey::from_secret_bytes_matching`].
    pub fn from_secret_bytes_matching(data: &[u8], multikeys: &[&str]) -> Option<Self> {
        if let Some(key) = PrivateKey::from_secret_bytes_matching(data, multikeys) {
            return Some(Self::Ecdsa(key));
        }
        // an ML-DSA key is derived only when a name could be one: deriving
        // it costs far more than comparing lengths
        let named = multikeys.iter().any(|multikey| {
            decode_multikey(multikey).is_ok_and(|key| key.algorithm() == Algorithm::MlDsa87)
        });
        if !named {
            return None;
        }
        let key = Self::from_secret_bytes(data, Algorithm::MlDsa87).ok()?;
        multikeys
            .contains(&encode_multikey(&key.public_key()).as_str())
            .then_some(key)
    }

    /// Generate a new private key of any algorithm from OS randomness
    /// (mirrors `generate_key`). Like [`PrivateKey::generate`], it panics if
    /// the operating system has no randomness to give.
    #[cfg(feature = "rand")]
    pub fn generate(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Ecdsa(curve) => Self::Ecdsa(PrivateKey::generate(curve)),
            Algorithm::MlDsa87 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                getrandom::fill(seed.as_mut_slice()).expect("the OS gives randomness");
                Self::from_secret_bytes(seed.as_slice(), algorithm)
                    .expect("32 bytes are an ML-DSA seed")
            }
        }
    }

    /// The 32 bytes a private key is kept as: an ML-DSA seed, or an ECDSA
    /// scalar (mirrors `private_key_bytes`). Wiped when dropped.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        match self {
            Self::Ecdsa(key) => key.secret_bytes(),
            Self::MlDsa87(key) => Zeroizing::new(key.to_seed().into()),
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Ecdsa(key) => Algorithm::Ecdsa(key.curve()),
            Self::MlDsa87(_) => Algorithm::MlDsa87,
        }
    }

    pub fn public_key(&self) -> AnyPublicKey {
        match self {
            Self::Ecdsa(key) => AnyPublicKey::Ecdsa(key.public_key()),
            Self::MlDsa87(key) => {
                AnyPublicKey::MlDsa87(with_room(|| Box::new(key.expanded_key().verifying_key())))
            }
        }
    }
}

/// A public key as a Multikey: multibase (base58btc), with the multicodec
/// prefix of its algorithm. Takes a key of any algorithm by reference, an
/// [`AnyPublicKey`] or an ECDSA [`PublicKey`] alike.
pub fn encode_multikey<'a>(public_key: impl Into<Cow<'a, AnyPublicKey>>) -> String {
    let data = match &*public_key.into() {
        AnyPublicKey::Ecdsa(key) => {
            let mut data = key.curve().multicodec_prefix().to_vec();
            data.extend_from_slice(&key.compressed_point());
            data
        }
        AnyPublicKey::MlDsa87(key) => {
            let mut data = MLDSA87_PREFIX.to_vec();
            data.extend_from_slice(&key.encode());
            data
        }
    };
    format!("z{}", bs58::encode(data).into_string())
}

/// A key of any algorithm, taken by reference without a copy.
impl<'a> From<&'a AnyPublicKey> for Cow<'a, AnyPublicKey> {
    fn from(key: &'a AnyPublicKey) -> Self {
        Cow::Borrowed(key)
    }
}

/// An ECDSA key where a key of any algorithm is taken by reference.
impl<'a> From<&'a PublicKey> for Cow<'a, AnyPublicKey> {
    fn from(key: &'a PublicKey) -> Self {
        Cow::Owned(AnyPublicKey::Ecdsa(key.clone()))
    }
}

/// The longest multikey string read, refused before it is decoded.
pub const MAX_MULTIKEY_LEN: usize = 4096;

/// Decode a Multikey of any algorithm FastATP knows.
pub fn decode_multikey(multikey: &str) -> Result<AnyPublicKey, CryptoError> {
    // FASTATP-CONFLICT: the TypeScript reference refuses a multikey over 128
    // characters before decoding it, and Go over 4096. An ML-DSA-87 key
    // (ADR 0009) is about 3,550 characters, so the Go limit is the one kept.
    if multikey.len() > MAX_MULTIKEY_LEN {
        return Err(CryptoError::BadMultikey(format!(
            "a multikey is at most {MAX_MULTIKEY_LEN} characters, this is {}",
            multikey.len()
        )));
    }
    let rest = multikey
        .strip_prefix('z')
        .ok_or_else(|| CryptoError::BadMultikey("must be base58btc ('z' prefix)".into()))?;
    let data = bs58::decode(rest)
        .into_vec()
        .map_err(|e| CryptoError::BadMultikey(e.to_string()))?;
    let Some(raw) = data.strip_prefix(MLDSA87_PREFIX.as_slice()) else {
        return decode_ecdsa_multikey(multikey).map(AnyPublicKey::Ecdsa);
    };
    let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(raw).map_err(|_| {
        CryptoError::BadMultikey(format!(
            "an ML-DSA-87 public key is {MLDSA87_PUBLIC_KEY_LEN} bytes, not {}",
            raw.len()
        ))
    })?;
    Ok(AnyPublicKey::MlDsa87(with_room(|| {
        Box::new(ml_dsa::VerifyingKey::decode(&encoded))
    })))
}

/// A public key as a `did:key`, whatever its algorithm.
pub fn encode_did_key<'a>(public_key: impl Into<Cow<'a, AnyPublicKey>>) -> String {
    format!("did:key:{}", encode_multikey(public_key))
}

pub fn decode_did_key(did_key: &str) -> Result<AnyPublicKey, CryptoError> {
    let multikey = did_key
        .strip_prefix("did:key:")
        .ok_or_else(|| CryptoError::BadMultikey("not a did:key".into()))?;
    decode_multikey(multikey)
}

/// Sign with a key of any algorithm. ML-DSA signs deterministically with
/// `context` (FIPS 204 domain separation, at most 255 bytes); an ECDSA
/// signature has no context, so a non-empty one is refused rather than
/// silently dropped.
pub fn sign_any(
    private_key: &AnyPrivateKey,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match private_key {
        AnyPrivateKey::Ecdsa(key) => {
            if !context.is_empty() {
                return Err(CryptoError::EcdsaContext);
            }
            Ok(sign_message(key, message).to_vec())
        }
        AnyPrivateKey::MlDsa87(key) => key
            .expanded_key()
            .sign_deterministic(message, context)
            .map(|signature| signature.encode().to_vec())
            .map_err(|_| CryptoError::ContextTooLong),
    }
}

/// Verify a signature from a key of any algorithm, under the same `context`
/// it was signed with. ECDSA signatures must be compact low-S.
pub fn verify_any(
    public_key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    match public_key {
        AnyPublicKey::Ecdsa(key) => context.is_empty() && verify_signature(key, message, signature),
        AnyPublicKey::MlDsa87(key) => {
            let Ok(encoded) = EncodedSignature::<MlDsa87>::try_from(signature) else {
                return false;
            };
            let Some(signature) = ml_dsa::Signature::decode(&encoded) else {
                return false;
            };
            key.verify_with_context(message, context, &signature)
        }
    }
}

// --- compact low-S ECDSA ------------------------------------------------------

/// ECDSA-SHA256 over `message`, low-S normalized, compact 64-byte R||S.
/// (RFC 6979 deterministic nonces — interoperable with the Python side's
/// randomized nonces; both verify identically.)
pub fn sign_message(private_key: &PrivateKey, message: &[u8]) -> [u8; 64] {
    match private_key {
        PrivateKey::K256(sk) => {
            let sig: k256::ecdsa::Signature = sk.sign(message);
            let sig = sig.normalize_s();
            sig.to_bytes().into()
        }
        PrivateKey::P256(sk) => {
            let sig: p256::ecdsa::Signature = sk.sign(message);
            let sig = sig.normalize_s();
            sig.to_bytes().into()
        }
    }
}

/// Verify a compact 64-byte signature; rejects high-S and non-compact forms
/// (a DER signature is never 64 bytes of valid R||S scalars).
pub fn verify_signature(public_key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }
    match public_key {
        PublicKey::K256(vk) => {
            let Ok(sig) = k256::ecdsa::Signature::from_slice(signature) else {
                return false; // zero or non-canonical r/s fails closed
            };
            // normalize_s() changes a signature only when s is high.
            if sig.normalize_s() != sig {
                return false; // high-S MUST be rejected
            }
            vk.verify(message, &sig).is_ok()
        }
        PublicKey::P256(vk) => {
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            if sig.normalize_s() != sig {
                return false;
            }
            vk.verify(message, &sig).is_ok()
        }
    }
}

/// Verify a compact signature over an externally computed SHA-256 digest.
/// Same rejection rules as [`verify_signature`].
pub fn verify_prehashed(public_key: &PublicKey, digest: &[u8; 32], signature: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }
    match public_key {
        PublicKey::K256(vk) => {
            let Ok(sig) = k256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            if sig.normalize_s() != sig {
                return false;
            }
            vk.verify_prehash(digest, &sig).is_ok()
        }
        PublicKey::P256(vk) => {
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            if sig.normalize_s() != sig {
                return false;
            }
            vk.verify_prehash(digest, &sig).is_ok()
        }
    }
}

/// Low-S normalize a compact 64-byte R||S signature (`s' = n - s` when
/// `s > n/2`). WebCrypto returns raw P1363 with no low-S guarantee; the
/// browser signer runs its output through this — it needs no private key.
pub fn normalize_low_s(curve: Curve, signature: &[u8]) -> Result<[u8; 64], CryptoError> {
    if signature.len() != 64 {
        return Err(CryptoError::BadSignature);
    }
    match curve {
        Curve::K256 => {
            let sig = k256::ecdsa::Signature::from_slice(signature)
                .map_err(|_| CryptoError::BadSignature)?;
            Ok(sig.normalize_s().to_bytes().into())
        }
        Curve::P256 => {
            let sig = p256::ecdsa::Signature::from_slice(signature)
                .map_err(|_| CryptoError::BadSignature)?;
            Ok(sig.normalize_s().to_bytes().into())
        }
    }
}

/// Turn a signature as a device gives it into compact low-S 64-byte R||S.
///
/// Accepts DER (what PKCS#11 and most HSMs return) or raw `r||s` (what a
/// TPM or WebCrypto returns), low-S or not. Length decides the encoding:
/// exactly 64 bytes is raw, anything else is parsed as DER. A raw signature
/// whose `r` happens to start with the DER tag byte is still raw, and a
/// 64-byte DER signature cannot occur for a 256-bit curve in practice.
///
/// This is the one place low-S normalization is applied: hardware signers
/// don't, and [`verify_signature`] rejects high-S.
pub fn normalize_signature(curve: Curve, signature: &[u8]) -> Result<[u8; 64], CryptoError> {
    if signature.len() == 64 {
        return normalize_low_s(curve, signature).map_err(|_| CryptoError::SignatureRange);
    }
    let encoding = |_| CryptoError::SignatureEncoding(signature.len());
    match curve {
        Curve::K256 => {
            let sig = k256::ecdsa::Signature::from_der(signature).map_err(encoding)?;
            Ok(sig.normalize_s().to_bytes().into())
        }
        Curve::P256 => {
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(encoding)?;
            Ok(sig.normalize_s().to_bytes().into())
        }
    }
}

/// SHA-256 helper shared by CID hashing and prehashed verification.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// --- the signer seam -------------------------------------------------

/// Where the pen lives is a deployment property, not an architecture fork:
/// natively a [`SoftwareSigner`] holds the key in memory; in the browser a
/// WebCrypto signer awaits `crypto.subtle.sign` on a non-extractable key and
/// low-S-normalizes the result. Async-capable for exactly that reason.
///
/// (RPITIT rather than a boxed future: signers are used generically, not as
/// `dyn Signer`; the wasm bindings wrap their own concrete signer type.)
pub trait Signer {
    /// Sign a commit's bytes. An ECDSA signer returns a low-S compact
    /// 64-byte R||S signature; an ML-DSA one signs under
    /// [`COMMIT_CONTEXT`] (ADR 0009).
    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<Vec<u8>, CryptoError>> + '_;

    /// The Multikey of the verifying half (what a DID document carries).
    fn public_multikey(&self) -> String;

    /// The signer's algorithm.
    fn algorithm(&self) -> Algorithm;
}

/// An in-memory signer for native peers and tests.
#[derive(Debug, Clone)]
pub struct SoftwareSigner {
    key: AnyPrivateKey,
}

impl SoftwareSigner {
    pub fn new(key: impl Into<AnyPrivateKey>) -> Self {
        Self { key: key.into() }
    }

    pub fn public_key(&self) -> AnyPublicKey {
        self.key.public_key()
    }
}

impl Signer for SoftwareSigner {
    fn sign(&self, message: &[u8]) -> impl Future<Output = Result<Vec<u8>, CryptoError>> + '_ {
        core::future::ready(sign_any(
            &self.key,
            message,
            commit_context(self.key.algorithm()),
        ))
    }

    fn public_multikey(&self) -> String {
        encode_multikey(&self.key.public_key())
    }

    fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_multikey_over_the_limit_is_refused_before_it_is_decoded() {
        let long = format!("z{}", "1".repeat(MAX_MULTIKEY_LEN));
        for refused in [
            decode_multikey(&long).err().map(|e| e.to_string()),
            decode_ecdsa_multikey(&long).err().map(|e| e.to_string()),
        ] {
            assert!(refused.unwrap().contains("at most 4096"));
        }
    }

    use super::*;

    const K256: Algorithm = Algorithm::Ecdsa(Curve::K256);
    const P256: Algorithm = Algorithm::Ecdsa(Curve::P256);

    #[test]
    fn a_2019_verification_key_is_its_bare_curve_point() {
        for (curve, kind) in [
            (Curve::K256, "EcdsaSecp256k1VerificationKey2019"),
            (Curve::P256, "EcdsaSecp256r1VerificationKey2019"),
        ] {
            let key = PrivateKey::generate(curve).public_key();
            let bare = format!("z{}", bs58::encode(key.compressed_point()).into_string());
            let read = decode_legacy_2019_key(kind, &bare).unwrap().unwrap();
            assert_eq!(encode_multikey(&read), encode_multikey(&key));
            // a Multikey carries a prefix the bare point does not
            assert!(decode_legacy_2019_key(kind, &encode_multikey(&key))
                .unwrap()
                .is_err());
        }
        assert!(decode_legacy_2019_key("Multikey", "z").is_none());
    }

    #[test]
    fn a_private_key_of_any_algorithm_round_trips_through_its_32_bytes() {
        for algorithm in [K256, P256, Algorithm::MlDsa87] {
            let key = AnyPrivateKey::generate(algorithm);
            let bytes = key.secret_bytes();
            let again = AnyPrivateKey::from_secret_bytes(bytes.as_slice(), algorithm).unwrap();
            assert_eq!(
                encode_multikey(&again.public_key()),
                encode_multikey(&key.public_key())
            );
        }
    }

    #[test]
    fn a_stored_key_is_read_as_the_key_it_is_named_to_be() {
        for curve in [Curve::K256, Curve::P256] {
            let key = PrivateKey::generate(curve);
            let name = encode_multikey(&key.public_key());
            let other = encode_multikey(&PrivateKey::generate(curve).public_key());
            let bytes = key.secret_bytes();
            let read = PrivateKey::from_secret_bytes_matching(bytes.as_slice(), &[&other, &name]);
            assert_eq!(read.unwrap().curve(), curve);
            assert!(PrivateKey::from_secret_bytes_matching(bytes.as_slice(), &[&other]).is_none());
            assert!(PrivateKey::from_secret_bytes_matching(&bytes[..31], &[&name]).is_none());
        }
    }

    #[test]
    fn nothing_is_deprecated_today() {
        for algorithm in [K256, P256, Algorithm::MlDsa87] {
            assert_eq!(algorithm.deprecated_successor(), None);
        }
    }

    #[test]
    fn a_deprecated_algorithm_names_its_successor() {
        // a dummy retirement: p256 on its way out, ML-DSA-87 its successor
        let table = [(P256, Algorithm::MlDsa87)];
        assert_eq!(successor_in(&table, P256), Some(Algorithm::MlDsa87));
        assert_eq!(successor_in(&table, K256), None);
    }

    #[test]
    fn algorithm_names_round_trip() {
        for algorithm in [K256, P256, Algorithm::MlDsa87] {
            assert_eq!(Algorithm::parse(algorithm.name()).unwrap(), algorithm);
        }
    }

    fn any_keys() -> Vec<AnyPrivateKey> {
        [K256, P256, Algorithm::MlDsa87]
            .into_iter()
            .map(|algorithm| AnyPrivateKey::from_secret_bytes(&[7u8; 32], algorithm).unwrap())
            .collect()
    }

    #[test]
    fn any_key_did_key_round_trip() {
        for key in any_keys() {
            let did = encode_did_key(&key.public_key());
            let decoded = decode_did_key(&did).unwrap();
            assert_eq!(decoded.algorithm(), key.algorithm());
            assert_eq!(encode_did_key(&decoded), did);
        }
    }

    #[test]
    fn an_mldsa_key_is_refused_where_an_ecdsa_key_is_required() {
        let key = AnyPrivateKey::from_secret_bytes(&[7u8; 32], Algorithm::MlDsa87).unwrap();
        let did = encode_did_key(&key.public_key());
        assert!(decode_ecdsa_did_key(&did).is_err());
    }

    #[test]
    fn mldsa_signs_and_verifies_under_its_context() {
        let key = AnyPrivateKey::from_secret_bytes(&[7u8; 32], Algorithm::MlDsa87).unwrap();
        let public = key.public_key();
        let signature = sign_any(&key, b"page", b"fastatp/continuity").unwrap();
        assert_eq!(signature.len(), MLDSA87_SIGNATURE_LEN);
        assert!(verify_any(
            &public,
            b"page",
            &signature,
            b"fastatp/continuity"
        ));
        assert!(!verify_any(
            &public,
            b"page",
            &signature,
            b"another/context"
        ));
        assert!(!verify_any(
            &public,
            b"tampered",
            &signature,
            b"fastatp/continuity"
        ));
        assert!(!verify_any(
            &public,
            b"page",
            &signature[1..],
            b"fastatp/continuity"
        ));
    }

    #[test]
    fn an_ecdsa_key_refuses_a_context() {
        let key = AnyPrivateKey::from_secret_bytes(&[7u8; 32], K256).unwrap();
        assert!(sign_any(&key, b"page", b"fastatp/continuity").is_err());
        let signature = sign_any(&key, b"page", b"").unwrap();
        assert!(verify_any(&key.public_key(), b"page", &signature, b""));
        assert!(!verify_any(
            &key.public_key(),
            b"page",
            &signature,
            b"fastatp/continuity"
        ));
    }

    #[test]
    fn an_mldsa_seed_must_be_32_bytes() {
        assert!(AnyPrivateKey::from_secret_bytes(&[7u8; 31], Algorithm::MlDsa87).is_err());
    }

    fn keys() -> Vec<PrivateKey> {
        vec![
            PrivateKey::from_secret_bytes(&[7u8; 32], Curve::K256).unwrap(),
            PrivateKey::from_secret_bytes(&[7u8; 32], Curve::P256).unwrap(),
        ]
    }

    #[test]
    fn a_post_quantum_key_is_built_from_a_thread_too_small_for_it() {
        // smaller than either build of the arithmetic needs
        let small = std::thread::Builder::new().stack_size(128 * 1024);
        let built = small.spawn(|| {
            on_a_thread(|| {
                let seed = ml_dsa::Seed::from([7u8; 32]);
                Box::new(ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed))
            })
        });
        let built = AnyPrivateKey::MlDsa87(built.unwrap().join().unwrap());
        assert_eq!(*built.secret_bytes(), [7u8; 32]);
    }

    #[test]
    fn sign_verify_round_trip_and_high_s_rejected() {
        for key in keys() {
            let public = key.public_key();
            let sig = sign_message(&key, b"hello world");
            assert!(verify_signature(&public, b"hello world", &sig));
            assert!(!verify_signature(&public, b"tampered", &sig));

            // the complement (high-S) form must be rejected
            let high_s = complement_s(key.curve(), &sig);
            assert!(!verify_signature(&public, b"hello world", &high_s));
            // and normalize_low_s maps it back to the accepted form
            let renormalized = normalize_low_s(key.curve(), &high_s).unwrap();
            assert_eq!(renormalized, sig);
        }
    }

    fn complement_s(curve: Curve, sig: &[u8; 64]) -> [u8; 64] {
        // s' = n - s computed through the scalar arithmetic of each curve
        let mut out = *sig;
        let mut s_bytes = [0u8; 32];
        s_bytes.copy_from_slice(&sig[32..]);
        match curve {
            Curve::K256 => {
                use k256::elliptic_curve::PrimeField;
                let s = k256::Scalar::from_repr(s_bytes.into()).unwrap();
                out[32..].copy_from_slice(&(-s).to_repr());
            }
            Curve::P256 => {
                use p256::elliptic_curve::PrimeField;
                let s = p256::Scalar::from_repr(s_bytes.into()).unwrap();
                out[32..].copy_from_slice(&(-s).to_repr());
            }
        }
        out
    }

    #[test]
    fn multikey_round_trip() {
        for key in keys() {
            let public = key.public_key();
            let multikey = encode_multikey(&public);
            assert!(multikey.starts_with('z'));
            let decoded = decode_ecdsa_multikey(&multikey).unwrap();
            assert_eq!(encode_multikey(&decoded), multikey);
            let did = encode_did_key(&public);
            assert!(did.starts_with("did:key:z"));
            assert_eq!(
                encode_multikey(&decode_ecdsa_did_key(&did).unwrap()),
                multikey
            );
        }
    }

    #[test]
    fn a_multikey_is_the_compressed_point_and_nothing_else() {
        for key in keys() {
            let public = key.public_key();
            let curve = match &public {
                PublicKey::K256(_) => Curve::K256,
                PublicKey::P256(_) => Curve::P256,
            };
            let tagged = |point: &[u8]| {
                let mut data = curve.multicodec_prefix().to_vec();
                data.extend_from_slice(point);
                format!("z{}", bs58::encode(data).into_string())
            };
            let compressed = public.compressed_point();
            assert_eq!(tagged(&compressed), encode_multikey(&public));
            // the same key, spelled with the uncompressed point: read as
            // a point, refused as a Multikey
            let uncompressed = match &public {
                PublicKey::K256(key) => key.to_sec1_point(false).as_bytes().to_vec(),
                PublicKey::P256(key) => key.to_sec1_point(false).as_bytes().to_vec(),
            };
            assert_eq!(uncompressed.len(), 65);
            assert!(PublicKey::from_sec1(curve, &uncompressed).is_ok());
            let mut wrong = vec![uncompressed, [compressed.clone(), vec![0]].concat()];
            wrong.extend((0..compressed.len()).map(|length| compressed[..length].to_vec()));
            for point in wrong {
                let multikey = tagged(&point);
                for refused in [
                    decode_ecdsa_multikey(&multikey).map(drop),
                    decode_multikey(&multikey).map(drop),
                    decode_did_key(&format!("did:key:{multikey}")).map(drop),
                ] {
                    assert!(
                        matches!(refused, Err(CryptoError::BadMultikey(_))),
                        "{} bytes",
                        point.len()
                    );
                }
            }
        }
    }

    #[test]
    fn wrong_length_and_garbage_signatures_fail_closed() {
        let key = &keys()[0];
        let public = key.public_key();
        assert!(!verify_signature(&public, b"m", &[0u8; 63]));
        assert!(!verify_signature(&public, b"m", &[0u8; 65]));
        assert!(!verify_signature(&public, b"m", &[0u8; 64])); // zero scalars
        assert!(!verify_signature(&public, b"m", &[0xFFu8; 64])); // non-canonical
    }

    #[test]
    fn software_signer_signs_low_s() {
        for key in keys() {
            let signer = SoftwareSigner::new(key);
            let sig = pollster::block_on(signer.sign(b"the pen writes")).unwrap();
            let public = decode_ecdsa_multikey(&signer.public_multikey()).unwrap();
            assert!(verify_signature(&public, b"the pen writes", &sig));
        }
    }

    #[test]
    fn normalize_signature_takes_der_or_raw() {
        for curve in [Curve::K256, Curve::P256] {
            let key = PrivateKey::from_secret_bytes(&[7u8; 32], curve).unwrap();
            let compact = sign_message(&key, b"message");
            let der = match curve {
                Curve::K256 => k256::ecdsa::Signature::from_slice(&compact)
                    .unwrap()
                    .to_der()
                    .as_bytes()
                    .to_vec(),
                Curve::P256 => p256::ecdsa::Signature::from_slice(&compact)
                    .unwrap()
                    .to_der()
                    .as_bytes()
                    .to_vec(),
            };
            assert_eq!(normalize_signature(curve, &der).unwrap(), compact);
            assert_eq!(normalize_signature(curve, &compact).unwrap(), compact);
            assert!(matches!(
                normalize_signature(curve, &der[..der.len() - 1]),
                Err(CryptoError::SignatureEncoding(_))
            ));
            assert!(matches!(
                normalize_signature(curve, &[0u8; 64]),
                Err(CryptoError::SignatureRange)
            ));
        }
    }

    #[test]
    fn public_keys_round_trip_through_their_bytes() {
        for algorithm in [
            Algorithm::Ecdsa(Curve::K256),
            Algorithm::Ecdsa(Curve::P256),
            Algorithm::MlDsa87,
        ] {
            let key = AnyPrivateKey::from_secret_bytes(&[9u8; 32], algorithm)
                .unwrap()
                .public_key();
            let again = AnyPublicKey::from_public_bytes(algorithm, &key.public_bytes()).unwrap();
            assert_eq!(encode_multikey(&again), encode_multikey(&key));
        }
        assert!(matches!(
            AnyPublicKey::from_public_bytes(Algorithm::MlDsa87, &[0u8; 100]),
            Err(CryptoError::BadMlDsaPublicKeyLength(100))
        ));
        assert!(
            AnyPublicKey::from_public_bytes(Algorithm::Ecdsa(Curve::K256), &[0u8; 33]).is_err()
        );
    }
}
