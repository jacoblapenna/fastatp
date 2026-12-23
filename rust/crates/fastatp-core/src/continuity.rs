//! Self-certifying did:web continuity — the twin/chain convention (the
//! twin-only shelved shape), byte-exact with the Python
//! implementation: the slug hashes the canonical DAG-CBOR of a placeholder
//! genesis, so both implementations must build the *identical* document
//! structure. This module is what lets a browser peer run connection zero
//! client-side (mint its identity's name locally) and POST the result to any
//! shelf intake.
//!
//! No OS entropy or clock lives here: key material is always passed in, so
//! the wasm32 no-default-features build carries the whole module.
//!
//! Pre-rotation (ADR 0004): a page lists `nextRotationKeyHashes`, never a
//! rotation public key. A page after the genesis reveals the key that signs it
//! (`rotationKey`), whose hash the previous page listed, and signs
//! `{"document": <page document>, "prev": <CID of the previous document>}`
//! under the context `fastatp/continuity`. A key that has signed is spent and
//! may never be listed again.

use data_encoding::BASE32;
use thiserror::Error;

use crate::cid::Cid;
use crate::crypto::{
    decode_did_key, decode_legacy_2019_key, decode_multikey, encode_did_key, encode_multikey,
    sha256, sign_any, verify_any, AnyPrivateKey, AnyPublicKey, CryptoError,
};
use crate::dagcbor::{self, DagCborError, Value};

pub const DID_CONTEXT: &str = "https://www.w3.org/ns/did/v1";
pub const MULTIKEY_CONTEXT: &str = "https://w3id.org/security/multikey/v1";

/// The fixed base32-shaped token hashed in the slug position ("scid" * 8).
pub const SCID_PLACEHOLDER: &str = "scidscidscidscidscidscidscidscid";

/// The ML-DSA context every rotation signature is made under.
pub const ROTATION_CONTEXT: &[u8] = b"fastatp/continuity";

const SLUG_HASH_BYTES: usize = 20; // 160 bits -> exactly 32 base32 chars

/// multihash sha2-256 (0x12), 32-byte digest (0x20)
const SHA256_MULTIHASH: [u8; 2] = [0x12, 0x20];

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ContinuityError {
    #[error("a continuity genesis requires at least one rotation key hash")]
    NoRotationKeys,
    #[error("continuity chain has no pages")]
    Empty,
    #[error(
        "this chain lists public rotationKeys: it is the format before FastATP 0.4.0, which a \
         quantum computer could take over. 0.4.0 refuses it; move the identity to a new one \
         minted on 0.4.0 (ADR 0004)"
    )]
    OldFormat,
    #[error("genesis page must not carry a rotation key or signature")]
    GenesisSigned,
    #[error("twin id '{0}' is not a did:web with a slug segment")]
    BadTwinId(String),
    #[error("twin id '{0}' carries no domain")]
    NoDomain(String),
    #[error("{0}: no verificationMethod entries")]
    NoVerificationMethod(String),
    #[error("twin id '{twin}' is not a path segment under its pretty DID '{pretty}'")]
    NotUnderPretty { twin: String, pretty: String },
    #[error(
        "slug '{found}' does not match the genesis hash '{expected}' (forged or tampered genesis)"
    )]
    SlugMismatch { found: String, expected: String },
    #[error(
        "the genesis document is not the one its slug certifies (something was added or changed \
         after it was minted)"
    )]
    GenesisAltered,
    #[error("chain page {page} changed the twin id to '{id}'")]
    TwinIdChanged { page: usize, id: String },
    #[error("chain page {0} is missing its rotation key or signature")]
    MissingSignature(usize),
    #[error(
        "chain page {page} is signed by a key page {} does not list \
         (broken chain / unauthorized page)",
        .page - 1
    )]
    UnlistedKey { page: usize },
    #[error("chain page {page}: bad rotation key: {error}")]
    BadRotationKey { page: usize, error: CryptoError },
    #[error("chain page {0} is signed by a spent rotation key")]
    SpentKey(usize),
    #[error("chain page {0}'s signature does not verify (broken chain / unauthorized page)")]
    UnauthorizedPage(usize),
    #[error("chain page {0} lists no next rotation key hash")]
    NoNextKeys(usize),
    #[error("the genesis lists no rotation key hash")]
    GenesisListsNoKeys,
    #[error("a chain page must list the hash of at least one next rotation key")]
    AppendListsNoKeys,
    #[error("chain page {0} lists a spent rotation key again")]
    RelistedKey(usize),
    #[error("'{0}' is not a rotation key hash (a base58btc sha2-256 multihash)")]
    BadKeyHash(String),
    #[error("the supplied rotation key is not one the current head lists")]
    WrongPen,
    #[error("a rotation key that has signed a page can never be listed again")]
    SpentKeyRelisted,
    #[error("a chain page must keep the twin id '{expected}', got '{got}'")]
    NotTwin { expected: String, got: String },
    #[error("malformed document: {0}")]
    BadDocument(String),
    #[error("{0}")]
    Crypto(#[from] CryptoError),
    #[error("{0}")]
    Encode(#[from] DagCborError),
}

/// The hash a page lists for a rotation key: a base58btc multihash
/// (sha2-256) of the key's multicodec-tagged bytes (mirrors Python's
/// `rotation_key_hash`).
pub fn rotation_key_hash(public_key: &AnyPublicKey) -> String {
    let multikey = encode_multikey(public_key);
    let tagged = bs58::decode(&multikey[1..])
        .into_vec()
        .expect("a multikey we just encoded decodes");
    let mut multihash = SHA256_MULTIHASH.to_vec();
    multihash.extend_from_slice(&sha256(&tagged));
    format!("z{}", bs58::encode(multihash).into_string())
}

/// Refuse anything but the shape [`rotation_key_hash`] gives: `z` + base58btc
/// of a sha2-256 multihash (`0x12 0x20` + 32 bytes). A `did:key` or any other
/// string in a hash list is refused, so a page can't list a key nobody could
/// ever match (mirrors Python's `check_rotation_key_hash`).
pub fn check_rotation_key_hash(value: &str) -> Result<(), ContinuityError> {
    let digest = value
        .strip_prefix('z')
        .and_then(|rest| bs58::decode(rest).into_vec().ok())
        .unwrap_or_default();
    if digest.len() == SHA256_MULTIHASH.len() + 32 && digest.starts_with(&SHA256_MULTIHASH) {
        Ok(())
    } else {
        Err(ContinuityError::BadKeyHash(
            value.chars().take(60).collect(),
        ))
    }
}

fn strings(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::from(s.as_str())).collect())
}

/// One entry of a DID document's `service` list: something the DID's
/// owner can be reached at, and what kind of thing answers there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The entry's id, a fragment such as `#atproto_pds`.
    pub id: String,
    /// What answers at the endpoint (the document's `type`).
    pub kind: String,
    /// Where it answers (the document's `serviceEndpoint`).
    pub endpoint: String,
}

impl Service {
    /// The entry read from a document's `service` list, or `None` if it
    /// is not three strings.
    pub fn from_value(entry: &Value) -> Option<Self> {
        let text = |name: &str| entry.get(name).and_then(Value::as_str);
        Some(Self::new(
            text("id")?,
            text("type")?,
            text("serviceEndpoint")?,
        ))
    }

    /// The entry with this id, type and endpoint.
    pub fn new(
        id: impl Into<String>,
        kind: impl Into<String>,
        endpoint: impl Into<String>,
    ) -> Self {
        Service {
            id: id.into(),
            kind: kind.into(),
            endpoint: endpoint.into(),
        }
    }

    /// The entry as it is written in a document.
    pub fn value(&self) -> Value {
        Value::map(vec![
            ("id", Value::from(self.id.as_str())),
            ("type", Value::from(self.kind.as_str())),
            ("serviceEndpoint", Value::from(self.endpoint.as_str())),
        ])
    }
}

/// The id of the service entry that says where a DID's repo is served.
pub const PDS_SERVICE_ID: &str = "#atproto_pds";
/// The type of the service entry that says where a DID's repo is served.
pub const PDS_SERVICE_TYPE: &str = "AtprotoPersonalDataServer";

/// One entry of a DID document's `verificationMethod` list: a key the DID
/// signs with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerificationMethod {
    /// The entry's id, such as `did:web:example.com#atproto`.
    pub id: String,
    /// How the key is written (the document's `type`), `Multikey` in
    /// every document FastATP writes.
    pub kind: String,
    /// The DID that controls the key.
    pub controller: String,
    /// The key, as the document writes it.
    pub public_key_multibase: String,
}

impl VerificationMethod {
    /// The key this entry names, whatever its algorithm. A method of one of
    /// the 2019 key types carries the bare curve point and is read as that.
    pub fn public_key(&self) -> Result<AnyPublicKey, ContinuityError> {
        // FASTATP-CONFLICT: atproto's signing key is k256 or p256. A builder
        // may have chosen another algorithm the core implements (ADR 0009),
        // so the key is read as whatever its multicodec says it is.
        Ok(
            match decode_legacy_2019_key(&self.kind, &self.public_key_multibase) {
                Some(key) => AnyPublicKey::Ecdsa(key?),
                None => decode_multikey(&self.public_key_multibase)?,
            },
        )
    }
}

/// A DID document, read: what a resolver hands back as a
/// [`Value`](crate::dagcbor::Value), with its fields typed.
///
/// It is a view, not a second copy of the document: the [`Value`] is still
/// what is served, signed and compared, and reading one never changes it.
/// A list the document leaves out reads as empty, `@context` included:
/// the view says what the document holds, and fills nothing in. A
/// `service` entry whose endpoint is not a string (the DID spec allows a
/// map) is skipped rather than refused, because a document is read for
/// the services its reader knows; its id and type must still be strings,
/// and every other field must have the shape atproto gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Document {
    /// The JSON-LD contexts (`@context`).
    pub context: Vec<String>,
    /// The DID the document is for.
    pub id: String,
    /// The names the DID also goes by (`alsoKnownAs`), its handle among
    /// them as `at://handle`.
    pub also_known_as: Vec<String>,
    /// The keys the DID signs with, the first being its signing key.
    pub verification_method: Vec<VerificationMethod>,
    /// The `rotationKeys` a `did:plc` document lists.
    pub rotation_keys: Vec<String>,
    /// The hashes of the keys that may sign a continuity chain's next page
    /// (ADR 0004).
    pub next_rotation_key_hashes: Vec<String>,
    /// Where the DID's owner can be reached.
    pub service: Vec<Service>,
}

impl Document {
    /// The document `value` is, or why it is not one.
    pub fn from_value(value: &Value) -> Result<Self, ContinuityError> {
        let id = doc_str(value, "id")?;
        crate::syntax::did(&id)
            .map_err(|error| ContinuityError::BadDocument(format!("id {id:?}: {error}")))?;
        let context = match value.get("@context") {
            None => Vec::new(),
            Some(Value::String(one)) => vec![one.clone()],
            Some(_) => doc_str_list(value, "@context")?,
        };
        let verification_method = match value.get("verificationMethod") {
            None => Vec::new(),
            Some(methods) => methods
                .as_array()
                .ok_or_else(|| bad("verificationMethod is not a list"))?
                .iter()
                .map(|method| {
                    Ok(VerificationMethod {
                        id: doc_str(method, "id")?,
                        kind: method
                            .get("type")
                            .map(|kind| kind.as_str().map(str::to_owned))
                            .unwrap_or(Some("Multikey".into()))
                            .ok_or_else(|| bad("verificationMethod type is not a string"))?,
                        controller: doc_str(method, "controller")?,
                        public_key_multibase: doc_str(method, "publicKeyMultibase")?,
                    })
                })
                .collect::<Result<_, ContinuityError>>()?,
        };
        let service = match value.get("service") {
            None => Vec::new(),
            Some(entries) => entries
                .as_array()
                .ok_or_else(|| bad("service is not a list"))?
                .iter()
                .filter_map(|entry| {
                    let text = |name: &str| {
                        entry
                            .get(name)
                            .and_then(Value::as_str)
                            .ok_or_else(|| bad(&format!("a service's {name} is not a string")))
                    };
                    let (id, kind) = match (text("id"), text("type")) {
                        (Ok(id), Ok(kind)) => (id, kind),
                        (Err(error), _) | (_, Err(error)) => return Some(Err(error)),
                    };
                    // an endpoint the DID spec allows as a map or a list is
                    // a service this view does not read: skipped
                    let endpoint = entry.get("serviceEndpoint")?.as_str()?;
                    Some(Ok(Service::new(id, kind, endpoint)))
                })
                .collect::<Result<_, ContinuityError>>()?,
        };
        Ok(Document {
            context,
            id,
            also_known_as: doc_optional_str_list(value, "alsoKnownAs")?,
            verification_method,
            rotation_keys: doc_optional_str_list(value, "rotationKeys")?,
            next_rotation_key_hashes: next_rotation_key_hashes(value)?,
            service,
        })
    }

    /// The key the DID signs with: its first verification method's.
    pub fn signing_key(&self) -> Result<AnyPublicKey, ContinuityError> {
        self.verification_method
            .first()
            .ok_or_else(|| ContinuityError::NoVerificationMethod(self.id.clone()))?
            .public_key()
    }

    /// The verification method whose id is `id`, written in full, as the
    /// fragment after the DID (`#atproto`), or as the bare fragment
    /// (`atproto`).
    pub fn verification_method(&self, id: &str) -> Option<&VerificationMethod> {
        self.verification_method
            .iter()
            .find(|method| self.same_entry(&method.id, id))
    }

    /// The service entry whose id is `id`, written in full, as the
    /// fragment after the DID (`#atproto_pds`), or as the bare fragment
    /// (`atproto_pds`).
    pub fn service(&self, id: &str) -> Option<&Service> {
        self.service
            .iter()
            .find(|service| self.same_entry(&service.id, id))
    }

    /// Where the DID's repo is served: its `#atproto_pds` service's
    /// endpoint, if it names one.
    pub fn pds_endpoint(&self) -> Option<&str> {
        self.service(PDS_SERVICE_ID)
            .map(|service| service.endpoint.as_str())
    }

    /// The handle the document claims: its first `at://` name that is a
    /// valid handle, normalized (the DID spec ignores the rest). A claim
    /// only: a handle is the DID's when the handle's own domain says so
    /// too ([`crate::handle`]).
    pub fn handle(&self) -> Option<String> {
        crate::handle::claimed_handle_among(self.also_known_as.iter().map(String::as_str))
    }

    fn same_entry(&self, written: &str, asked: &str) -> bool {
        let fragment = |id: &'_ str| -> String {
            match id.strip_prefix(self.id.as_str()) {
                Some(rest) if rest.starts_with('#') => rest.to_owned(),
                // a bare fragment: no `#`, and not a DID or a URL
                _ if !id.contains(['#', ':']) => format!("#{id}"),
                _ => id.to_owned(),
            }
        };
        fragment(written) == fragment(asked)
    }
}

impl TryFrom<&Value> for Document {
    type Error = ContinuityError;

    fn try_from(value: &Value) -> Result<Self, Self::Error> {
        Document::from_value(value)
    }
}

fn bad(reason: &str) -> ContinuityError {
    ContinuityError::BadDocument(reason.into())
}

/// Builds an atproto-shaped DID document: the DID, the public key that
/// signs for it, and whatever else its owner publishes. The caller stores
/// and serves the result; nothing here opens a socket.
///
/// Every field is present in what [`build`](Self::build) gives, empty
/// lists included, except `nextRotationKeyHashes`, which is left out when
/// empty: the same document, byte for byte, in every language.
#[derive(Debug, Clone)]
pub struct DocumentBuilder {
    did: String,
    signing_multikey: String,
    fragment: String,
    also_known_as: Vec<String>,
    handles: Vec<String>,
    handle_policy: crate::handle::HandlePolicy,
    rotation_keys: Vec<String>,
    next_rotation_key_hashes: Vec<String>,
    pds_endpoint: Option<String>,
    services: Vec<Service>,
}

impl DocumentBuilder {
    /// A document for `did` whose records `signing_key` signs. Only the
    /// public half of a key ever goes in a document.
    pub fn new(did: impl Into<String>, signing_key: &AnyPublicKey) -> Self {
        Self::with_multikey(did, encode_multikey(signing_key))
    }

    /// The same, from a signing key already written as a multikey.
    pub fn with_multikey(did: impl Into<String>, signing_multikey: impl Into<String>) -> Self {
        DocumentBuilder {
            did: did.into(),
            signing_multikey: signing_multikey.into(),
            fragment: "atproto".to_owned(),
            also_known_as: Vec::new(),
            handles: Vec::new(),
            handle_policy: crate::handle::HandlePolicy::atproto(),
            rotation_keys: Vec::new(),
            next_rotation_key_hashes: Vec::new(),
            pds_endpoint: None,
            services: Vec::new(),
        }
    }

    /// The fragment the signing key is listed under (`atproto` unless
    /// said otherwise).
    pub fn fragment(mut self, fragment: impl Into<String>) -> Self {
        self.fragment = fragment.into();
        self
    }

    /// The other names this DID goes by, such as its twin.
    pub fn also_known_as<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.also_known_as = names.into_iter().map(Into::into).collect();
        self
    }

    /// A handle this DID claims, listed as `at://<handle>` ahead of the
    /// other names in `alsoKnownAs`. The claim is half of a handle: the
    /// domain must also point at this DID (a DNS TXT record or
    /// `/.well-known/atproto-did`). [`build`](Self::build) refuses one that
    /// is not a handle, and writes it lower-cased.
    pub fn handle(mut self, handle: impl Into<String>) -> Self {
        self.handles.push(handle.into());
        self
    }

    /// The rules [`handle`](Self::handle) is checked by: atproto's unless
    /// given, and given only by an app whose peers resolve each other on a
    /// private network ([`HandlePolicy`](crate::handle::HandlePolicy)).
    pub fn handle_policy(mut self, policy: crate::handle::HandlePolicy) -> Self {
        self.handle_policy = policy;
        self
    }

    /// The document's `rotationKeys`. A continuity chain page never lists
    /// any (ADR 0004); this is for a document that is not one.
    pub fn rotation_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rotation_keys = keys.into_iter().map(Into::into).collect();
        self
    }

    /// The hashes of the rotation keys allowed to sign the next page of a
    /// continuity chain.
    pub fn next_rotation_key_hashes<I, S>(mut self, hashes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.next_rotation_key_hashes = hashes.into_iter().map(Into::into).collect();
        self
    }

    /// Where the DID's repo is served: the first entry of `service`.
    pub fn pds_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.pds_endpoint = Some(endpoint.into());
        self
    }

    /// One more service entry, after the ones already given.
    pub fn service(mut self, service: Service) -> Self {
        self.services.push(service);
        self
    }

    /// The document, or why `did` is not a DID.
    pub fn build(self) -> Result<Value, ContinuityError> {
        crate::syntax::did(&self.did)
            .map_err(|e| ContinuityError::BadDocument(format!("DID document id: {e}")))?;
        let mut names = Vec::with_capacity(self.handles.len() + self.also_known_as.len());
        for handle in &self.handles {
            let handle = self
                .handle_policy
                .normalize(handle)
                .map_err(|e| ContinuityError::BadDocument(format!("alsoKnownAs: {e}")))?;
            names.push(format!("at://{handle}"));
        }
        names.extend(self.also_known_as.iter().cloned());
        Ok(DocumentBuilder {
            also_known_as: names,
            handles: Vec::new(),
            ..self
        }
        .document())
    }

    fn document(&self) -> Value {
        let did = self.did.as_str();
        let pds = self
            .pds_endpoint
            .as_deref()
            .map(|endpoint| Service::new(PDS_SERVICE_ID, PDS_SERVICE_TYPE, endpoint));
        let services = pds.iter().chain(&self.services).map(Service::value);
        let mut fields = vec![
            (
                "@context",
                Value::Array(vec![
                    Value::from(DID_CONTEXT),
                    Value::from(MULTIKEY_CONTEXT),
                ]),
            ),
            ("id", Value::from(did)),
            ("alsoKnownAs", strings(&self.also_known_as)),
            (
                "verificationMethod",
                Value::Array(vec![Value::map(vec![
                    ("id", Value::from(format!("{did}#{}", self.fragment))),
                    ("type", Value::from("Multikey")),
                    ("controller", Value::from(did)),
                    (
                        "publicKeyMultibase",
                        Value::from(self.signing_multikey.as_str()),
                    ),
                ])]),
            ),
            ("rotationKeys", strings(&self.rotation_keys)),
            ("service", Value::Array(services.collect())),
        ];
        if !self.next_rotation_key_hashes.is_empty() {
            fields.push((
                "nextRotationKeyHashes",
                strings(&self.next_rotation_key_hashes),
            ));
        }
        Value::map(fields)
    }
}

/// The document of a continuity chain page: the DID, its signing key, its
/// other names and the hashes of its next rotation keys, with no rotation
/// key and no service. The slug hashes these bytes, so this is
/// [`DocumentBuilder`] with nothing else set. `did` is taken as given.
pub fn build_document(
    did: &str,
    signing_multikey: &str,
    also_known_as: &[String],
    next_rotation_key_hashes: &[String],
) -> Value {
    DocumentBuilder::with_multikey(did, signing_multikey)
        .also_known_as(also_known_as.iter().cloned())
        .next_rotation_key_hashes(next_rotation_key_hashes.iter().cloned())
        .document()
}

/// Canonical DAG-CBOR bytes of a document (the slug's hash input).
pub fn canonical_document_bytes(document: &Value) -> Result<Vec<u8>, DagCborError> {
    dagcbor::encode(document)
}

/// The bytes a page's rotation key signs: the page's document, tied to the
/// exact page before it by that document's CID.
pub fn page_payload(document: &Value, previous: &Value) -> Result<Vec<u8>, DagCborError> {
    let prev = Cid::from_dag_cbor(&canonical_document_bytes(previous)?);
    dagcbor::encode(&Value::map(vec![
        ("document", document.clone()),
        ("prev", Value::Link(prev)),
    ]))
}

/// `base32-lower(sha256(canonical DAG-CBOR of the placeholder genesis)[:20])`.
pub fn derive_slug(placeholder_doc: &Value) -> Result<String, DagCborError> {
    let digest = sha256(&canonical_document_bytes(placeholder_doc)?);
    Ok(BASE32.encode(&digest[..SLUG_HASH_BYTES]).to_lowercase())
}

/// The self-certifying genesis for `domain`; returns `(twin_did, genesis)`.
///
/// `bind_pretty = false` is the twin-only shelved shape — the one
/// a browser peer mints at connection zero.
pub fn build_genesis(
    domain: &str,
    signing_multikey: &str,
    next_rotation_key_hashes: &[String],
    bind_pretty: bool,
) -> Result<(String, Value), ContinuityError> {
    if next_rotation_key_hashes.is_empty() {
        return Err(ContinuityError::NoRotationKeys);
    }
    for hash in next_rotation_key_hashes {
        check_rotation_key_hash(hash)?;
    }
    // refused here, before a name is minted that no document can be
    // built for and no resolver would take
    crate::syntax::did(&format!("did:web:{domain}")).map_err(|e| {
        ContinuityError::BadDocument(format!("domain {domain:?} does not make a did:web: {e}"))
    })?;
    let also_known_as: Vec<String> = if bind_pretty {
        vec![format!("did:web:{domain}")]
    } else {
        Vec::new()
    };
    let placeholder = build_document(
        &format!("did:web:{domain}:{SCID_PLACEHOLDER}"),
        signing_multikey,
        &also_known_as,
        next_rotation_key_hashes,
    );
    let slug = derive_slug(&placeholder)?;
    let twin = format!("did:web:{domain}:{slug}");
    let genesis = build_document(
        &twin,
        signing_multikey,
        &also_known_as,
        next_rotation_key_hashes,
    );
    Ok((twin, genesis))
}

/// One document the identity has had. The genesis carries no rotation key
/// and no signature (the slug certifies it); every later page carries the
/// `did:key` of the rotation key that signed it.
#[derive(Clone, Debug)]
pub struct ChainPage {
    pub document: Value,
    pub rotation_key: Option<String>,
    pub signature: Option<Vec<u8>>,
}

/// An append-only, rotation-signed log of an identity's DID documents.
#[derive(Clone, Debug)]
pub struct Chain {
    pub pages: Vec<ChainPage>,
}

fn doc_str(document: &Value, key: &str) -> Result<String, ContinuityError> {
    document
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ContinuityError::BadDocument(format!("missing string field {key:?}")))
}

fn doc_str_list(document: &Value, key: &str) -> Result<Vec<String>, ContinuityError> {
    document
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| ContinuityError::BadDocument(format!("missing list field {key:?}")))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| ContinuityError::BadDocument(format!("non-string in {key:?}")))
        })
        .collect()
}

/// A list field that Python omits when empty (`nextRotationKeyHashes`).
fn doc_optional_str_list(document: &Value, key: &str) -> Result<Vec<String>, ContinuityError> {
    if document.get(key).is_none() {
        return Ok(Vec::new());
    }
    doc_str_list(document, key)
}

/// The hashes a document lists for the keys that may sign the next page,
/// each checked to be a rotation key hash.
pub fn next_rotation_key_hashes(document: &Value) -> Result<Vec<String>, ContinuityError> {
    let hashes = doc_optional_str_list(document, "nextRotationKeyHashes")?;
    for hash in &hashes {
        check_rotation_key_hash(hash)?;
    }
    Ok(hashes)
}

/// The signing key of a document's first verification method, re-encoded as
/// a Multikey.
///
/// Decoding and encoding again means a key written another way cannot
/// smuggle in a mismatch. A method of one of the 2019 key types carries the
/// bare curve point, so it is read as that, as `fastatp.did.document` reads
/// it.
pub fn doc_signing_multikey(document: &Value) -> Result<String, ContinuityError> {
    let methods = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or_else(|| ContinuityError::BadDocument("missing verificationMethod".into()))?;
    let first = methods.first().ok_or_else(|| {
        ContinuityError::NoVerificationMethod(doc_str(document, "id").unwrap_or_default())
    })?;
    let multibase = doc_str(first, "publicKeyMultibase")?;
    let kind = first
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("Multikey");
    // FASTATP-CONFLICT: atproto's signing key is k256 or p256. A builder
    // may have chosen another algorithm the core implements (ADR 0009), so
    // the key is read as whatever its multicodec says it is.
    let key = match decode_legacy_2019_key(kind, &multibase) {
        Some(key) => AnyPublicKey::Ecdsa(key?),
        None => decode_multikey(&multibase)?,
    };
    Ok(encode_multikey(&key))
}

fn has_public_rotation_keys(document: &Value) -> Result<bool, ContinuityError> {
    Ok(!doc_optional_str_list(document, "rotationKeys")?.is_empty())
}

impl Chain {
    pub fn create(
        domain: &str,
        signing_multikey: &str,
        next_rotation_key_hashes: &[String],
        bind_pretty: bool,
    ) -> Result<Chain, ContinuityError> {
        let (_twin, genesis) = build_genesis(
            domain,
            signing_multikey,
            next_rotation_key_hashes,
            bind_pretty,
        )?;
        Ok(Chain {
            pages: vec![ChainPage {
                document: genesis,
                rotation_key: None,
                signature: None,
            }],
        })
    }

    pub fn genesis(&self) -> &Value {
        &self.pages[0].document
    }

    pub fn head(&self) -> &Value {
        &self.pages[self.pages.len() - 1].document
    }

    pub fn twin_did(&self) -> Result<String, ContinuityError> {
        doc_str(self.genesis(), "id")
    }

    pub fn slug(&self) -> Result<String, ContinuityError> {
        let twin = self.twin_did()?;
        Ok(twin.rsplit(':').next().unwrap_or_default().to_owned())
    }

    /// Hashes of every rotation key that has signed a page.
    pub fn spent_rotation_key_hashes(&self) -> Result<Vec<String>, ContinuityError> {
        self.pages
            .iter()
            .skip(1)
            .filter_map(|page| page.rotation_key.as_deref())
            .map(|did| Ok(rotation_key_hash(&decode_did_key(did)?)))
            .collect()
    }

    /// Check that `new_document` may be the next page, signed by the rotation
    /// key `public` is the public half of, and answer with the bytes that
    /// key must sign. Nothing changes: a caller whose key lives somewhere
    /// this code cannot reach signs the bytes and adds the page itself.
    ///
    /// The key is spent by signing: `new_document` must list the hashes of
    /// the next keys, none of them a key that has already signed.
    pub fn prepare_append(
        &self,
        new_document: &Value,
        public: &AnyPublicKey,
    ) -> Result<Vec<u8>, ContinuityError> {
        if self.pages.is_empty() {
            return Err(ContinuityError::Empty);
        }
        let twin = self.twin_did()?;
        let new_id = doc_str(new_document, "id")?;
        if new_id != twin {
            return Err(ContinuityError::NotTwin {
                expected: twin,
                got: new_id,
            });
        }
        if has_public_rotation_keys(new_document)? {
            return Err(ContinuityError::OldFormat);
        }
        let next = next_rotation_key_hashes(new_document)?;
        if next.is_empty() {
            return Err(ContinuityError::AppendListsNoKeys);
        }
        let used = rotation_key_hash(public);
        if !doc_optional_str_list(self.head(), "nextRotationKeyHashes")?.contains(&used) {
            return Err(ContinuityError::WrongPen);
        }
        let mut spent = self.spent_rotation_key_hashes()?;
        spent.push(used);
        if next.iter().any(|hash| spent.contains(hash)) {
            return Err(ContinuityError::SpentKeyRelisted);
        }
        Ok(page_payload(new_document, self.head())?)
    }

    /// Turn the page: sign `new_document` with a rotation key the current
    /// head lists, and append it. Every check of [`Chain::prepare_append`]
    /// runs before anything changes.
    pub fn append(
        &mut self,
        new_document: Value,
        rotation_private_key: &AnyPrivateKey,
    ) -> Result<(), ContinuityError> {
        let public = rotation_private_key.public_key();
        let payload = self.prepare_append(&new_document, &public)?;
        let signature = sign_any(rotation_private_key, &payload, ROTATION_CONTEXT)?;
        self.pages.push(ChainPage {
            document: new_document,
            rotation_key: Some(encode_did_key(&public)),
            signature: Some(signature),
        });
        Ok(())
    }

    /// Fail-closed verification, mirroring the Python `ContinuityChain.verify`
    /// including the twin-only branch.
    pub fn verify(&self) -> Result<(), ContinuityError> {
        if self.pages.is_empty() {
            return Err(ContinuityError::Empty);
        }
        for page in &self.pages {
            if has_public_rotation_keys(&page.document)? {
                return Err(ContinuityError::OldFormat);
            }
            next_rotation_key_hashes(&page.document)?; // every entry is a hash
        }
        let genesis = self.genesis();
        if self.pages[0].signature.is_some() || self.pages[0].rotation_key.is_some() {
            return Err(ContinuityError::GenesisSigned);
        }
        let twin = doc_str(genesis, "id")?;
        let also_known_as = doc_str_list(genesis, "alsoKnownAs")?;
        let domain = if let Some(pretty) = also_known_as.first() {
            if !twin.starts_with(&format!("{pretty}:")) {
                return Err(ContinuityError::NotUnderPretty {
                    twin,
                    pretty: pretty.clone(),
                });
            }
            let domain = pretty
                .strip_prefix("did:web:")
                .ok_or_else(|| ContinuityError::BadTwinId(twin.clone()))?;
            if domain.is_empty() {
                return Err(ContinuityError::NoDomain(twin.clone()));
            }
            domain.to_owned()
        } else {
            // twin-only: the domain comes from the twin id itself
            let (prefix, slug_part) = twin
                .rsplit_once(':')
                .ok_or_else(|| ContinuityError::BadTwinId(twin.clone()))?;
            let domain = prefix
                .strip_prefix("did:web:")
                .filter(|_| !slug_part.is_empty())
                .ok_or_else(|| ContinuityError::BadTwinId(twin.clone()))?;
            if domain.is_empty() {
                return Err(ContinuityError::NoDomain(twin.clone()));
            }
            domain.to_owned()
        };

        // 1. the slug self-certifies the genesis (decode/re-encode the
        //    multikey so a non-canonical encoding cannot smuggle a mismatch,
        //    exactly as Python round-trips through PublicKey)
        let signing_multikey = doc_signing_multikey(genesis)?;
        let genesis_next = next_rotation_key_hashes(genesis)?;
        let placeholder = build_document(
            &format!("did:web:{domain}:{SCID_PLACEHOLDER}"),
            &signing_multikey,
            &also_known_as,
            &genesis_next,
        );
        let expected = derive_slug(&placeholder)?;
        let found = twin.rsplit(':').next().unwrap_or_default().to_owned();
        if expected != found {
            return Err(ContinuityError::SlugMismatch { found, expected });
        }
        if genesis_next.is_empty() {
            return Err(ContinuityError::GenesisListsNoKeys);
        }
        // The slug is a hash of four things read out of the genesis. Whatever
        // else the served document says (a service, a context, the key's id
        // or type) is in no hash and under no signature until a second page
        // commits to this one, so nothing else may be there: the genesis is
        // exactly the document those four things make, or it is not genuine.
        let minted = build_document(&twin, &signing_multikey, &also_known_as, &genesis_next);
        if canonical_document_bytes(genesis)? != canonical_document_bytes(&minted)? {
            return Err(ContinuityError::GenesisAltered);
        }

        // 2. every later page is signed by a key its predecessor listed, never
        //    by a spent one, and lists the next keys, under an unchanged twin id
        let mut spent: Vec<String> = Vec::new();
        for i in 1..self.pages.len() {
            let prev = &self.pages[i - 1].document;
            let page = &self.pages[i];
            let id = doc_str(&page.document, "id")?;
            if id != twin {
                return Err(ContinuityError::TwinIdChanged { page: i, id });
            }
            let (Some(rotation_key), Some(signature)) =
                (page.rotation_key.as_deref(), page.signature.as_deref())
            else {
                return Err(ContinuityError::MissingSignature(i));
            };
            let key = decode_did_key(rotation_key)
                .map_err(|error| ContinuityError::BadRotationKey { page: i, error })?;
            let used = rotation_key_hash(&key);
            if !next_rotation_key_hashes(prev)?.contains(&used) {
                return Err(ContinuityError::UnlistedKey { page: i });
            }
            if spent.contains(&used) {
                return Err(ContinuityError::SpentKey(i));
            }
            let payload = page_payload(&page.document, prev)?;
            if !verify_any(&key, &payload, signature, ROTATION_CONTEXT) {
                return Err(ContinuityError::UnauthorizedPage(i));
            }
            spent.push(used);
            let next = next_rotation_key_hashes(&page.document)?;
            if next.is_empty() {
                return Err(ContinuityError::NoNextKeys(i));
            }
            if next.iter().any(|hash| spent.contains(hash)) {
                return Err(ContinuityError::RelistedKey(i));
            }
        }
        Ok(())
    }

    /// The Python `ContinuityChain.to_json` shape as a data-model `Value`
    /// (`{"chain": [{"document": ..., "rotationKey": did-or-null,
    /// "signature": b64-or-null}]}`); the JSON
    /// face lives in the callers (fastatp-cross / fastatp-wasm convert).
    pub fn to_value(&self) -> Value {
        Value::map(vec![(
            "chain",
            Value::Array(
                self.pages
                    .iter()
                    .map(|page| {
                        Value::map(vec![
                            ("document", page.document.clone()),
                            (
                                "rotationKey",
                                match &page.rotation_key {
                                    Some(did) => Value::from(did.as_str()),
                                    None => Value::Null,
                                },
                            ),
                            (
                                "signature",
                                match &page.signature {
                                    Some(sig) => Value::from(data_encoding::BASE64.encode(sig)),
                                    None => Value::Null,
                                },
                            ),
                        ])
                    })
                    .collect(),
            ),
        )])
    }

    pub fn from_value(value: &Value) -> Result<Chain, ContinuityError> {
        let entries = value
            .get("chain")
            .and_then(Value::as_array)
            .ok_or_else(|| ContinuityError::BadDocument("missing chain list".into()))?;
        let mut pages = Vec::with_capacity(entries.len());
        for entry in entries {
            let document = entry
                .get("document")
                .cloned()
                .ok_or_else(|| ContinuityError::BadDocument("page missing document".into()))?;
            let signature = match entry.get("signature") {
                None | Some(Value::Null) => None,
                Some(Value::String(b64)) => Some(
                    data_encoding::BASE64
                        .decode(b64.as_bytes())
                        .map_err(|e| ContinuityError::BadDocument(format!("bad signature: {e}")))?,
                ),
                Some(_) => {
                    return Err(ContinuityError::BadDocument(
                        "signature must be b64/null".into(),
                    ))
                }
            };
            let rotation_key = match entry.get("rotationKey") {
                None | Some(Value::Null) => None,
                Some(Value::String(did)) => Some(did.clone()),
                Some(_) => {
                    return Err(ContinuityError::BadDocument(
                        "rotationKey must be a did:key string or null".into(),
                    ))
                }
            };
            pages.push(ChainPage {
                document,
                rotation_key,
                signature,
            });
        }
        if pages.is_empty() {
            return Err(ContinuityError::Empty);
        }
        Ok(Chain { pages })
    }
}
