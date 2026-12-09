//! DID resolvers: from a DID to the document that names its keys.
//!
//! A [`Resolver`] is the whole contract: given a DID, answer its document
//! or say why not. Bring your own (a database lookup, a fixed table), use
//! the ones here, or [`chain`] several so the first that knows the DID
//! answers.
//!
//! - [`KeyResolver`]: a `did:key` is its own document; nothing is fetched.
//! - [`WebResolver`]: a `did:web` over HTTPS, cached as long as the server
//!   allows and no longer than you allow.
//! - [`PlcResolver`]: a `did:plc` from a PLC directory you name, verified
//!   from its audit log by default, so the directory's word is not taken.
//! - [`ContinuityResolver`]: wraps another resolver and refuses a
//!   `did:web` whose continuity twin does not back the served keys.
//!
//! The resolvers decide and do not fetch: a [`Fetch`] makes the one HTTP
//! GET they need. The `http` feature (on by default) brings one built on `reqwest`
//! (`HttpFetch`); without it, implement the one-method trait over the
//! client you already have. No resolver is configured with a hostname by
//! this crate: which directory to ask is the operator's to say.
//!
//! A document is a data-model [`Value`], as it is everywhere in this crate;
//! [`signing_key`] reads the key a document names.
//!
//! ```
//! use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
//! use fastatp::resolver::{signing_key, KeyResolver, Resolver};
//!
//! # pollster::block_on(async {
//! let signer = Signer::generate(SIGNING_ALGORITHM);
//! let document = KeyResolver.resolve(&signer.did_key()).await.unwrap();
//! assert_eq!(signing_key(&document).unwrap(), signer.public_key());
//! # });
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fastatp_core::continuity::{doc_signing_multikey, Chain};
use fastatp_core::crypto::{decode_multikey, AcceptedAlgorithms, Algorithm, AnyPublicKey};
use fastatp_core::dagcbor::Value;
use fastatp_core::plc::{self, PlcError};
use fastatp_core::resolve;
pub use fastatp_core::resolve::is_public_address;
use thiserror::Error;

use crate::json::{self, JsonError};
use crate::signer::BoxFuture;

/// Why a DID did not resolve.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// What a resolver decided about the DID or about what was fetched:
    /// not a DID of its method, a status that is not a document, a
    /// document for another DID, a continuity twin that does not back it.
    #[error(transparent)]
    Refused(#[from] resolve::ResolveError),
    /// The fetch did not answer in time. Not a verdict on the DID: it may
    /// resolve a moment later.
    #[error("{did}: {reason}")]
    Timeout {
        /// The DID being resolved.
        did: String,
        /// What the client said.
        reason: String,
    },
    /// The fetch failed before any answer came.
    #[error("{did}: {reason}")]
    Unreachable {
        /// The DID being resolved.
        did: String,
        /// What the client said.
        reason: String,
    },
    /// The body served is not JSON, or not JSON the data model can hold.
    #[error("{did}: response is not a JSON document: {reason}")]
    NotJson {
        /// The DID being resolved.
        did: String,
        /// What was wrong with it.
        reason: String,
    },
    /// A document with no usable signing key.
    #[error("{0}")]
    BadDocument(String),
    /// A `did:plc` whose audit log does not hold together, or that is not
    /// a `did:plc` at all.
    #[error("{did}: {error}")]
    Plc {
        /// The DID being resolved.
        did: String,
        /// What the log check found.
        #[source]
        error: PlcError,
    },
    /// A `did:plc` whose log ends in a tombstone: it was deactivated.
    #[error("{0}: tombstoned (deactivated)")]
    Deactivated(String),
    /// No resolver in a chain knew the DID.
    #[error("no resolver produced a document for {0}")]
    NoResolver(String),
}

impl ResolveError {
    /// True when the DID has no document (a miss), as opposed to having
    /// one that cannot be trusted or a fetch that timed out. A [`chain`]
    /// moves on to its next resolver after a miss and only after a miss.
    pub fn is_not_found(&self) -> bool {
        match self {
            ResolveError::Refused(inner) => inner.is_not_found(),
            ResolveError::Plc { error, .. } => matches!(error, PlcError::NotDidPlc(_)),
            ResolveError::Unreachable { .. }
            | ResolveError::Deactivated(_)
            | ResolveError::NoResolver(_) => true,
            _ => false,
        }
    }
}

/// The signing key a document names, its first verification method's,
/// whatever its algorithm: an ECDSA key, or the key of a peer whose
/// builder chose a post-quantum pen (ADR 0009). Ask the key for
/// [`AnyPublicKey::ecdsa`] where only an ECDSA key will do.
pub fn signing_key(document: &Value) -> Result<AnyPublicKey, ResolveError> {
    let bad = |error: &dyn std::fmt::Display| ResolveError::BadDocument(error.to_string());
    let multikey = doc_signing_multikey(document).map_err(|error| bad(&error))?;
    decode_multikey(&multikey).map_err(|error| bad(&error))
}

/// Why a DID's signing keys could not be had.
pub(crate) enum KeysError {
    Unresolved(ResolveError),
    BadDocument(String),
    /// The DID signs with an algorithm the caller has not chosen to accept.
    NotAccepted(Algorithm),
}

/// The keys that may have signed a record or a commit for `did`, in the
/// order to try them, among the algorithms `accepted`. A `did:key` is read
/// from its own name; anything else is asked of `resolver`, and the
/// document that comes back must be for the DID that was asked.
pub(crate) async fn signing_keys<R: Resolver + ?Sized>(
    resolver: &R,
    did: &str,
    accepted: &AcceptedAlgorithms,
) -> Result<Vec<AnyPublicKey>, KeysError> {
    let document = if did.starts_with("did:key:") {
        KeyResolver.resolve(did).await
    } else {
        resolver.resolve(did).await
    }
    .map_err(KeysError::Unresolved)?;
    let id = document.get("id").and_then(Value::as_str);
    if id != Some(did) {
        return Err(KeysError::BadDocument(format!(
            "resolved document id {:?} does not match {did:?}",
            id.unwrap_or_default()
        )));
    }
    resolve::record_signing_keys(&document, accepted).map_err(|error| match error {
        resolve::ResolveError::AlgorithmNotAccepted { algorithm, .. } => {
            KeysError::NotAccepted(algorithm)
        }
        error => KeysError::BadDocument(error.to_string()),
    })
}

/// From a DID to its document.
///
/// Implement it over whatever knows your peers' documents. A resolver is
/// shared between tasks, so it is `Send + Sync` and its future is `Send`.
pub trait Resolver: Send + Sync {
    /// The document for `did`.
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>>;

    /// Forget anything cached for `did`, so the next resolve asks again.
    /// A follower calls this when a peer announces that its identity
    /// changed: waiting out a cache would check signatures against a key
    /// that was rotated away. A resolver with no cache does nothing.
    fn invalidate(&self, did: &str) {
        let _ = did;
    }
}

impl<R: Resolver + ?Sized> Resolver for Arc<R> {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        (**self).resolve(did)
    }
    fn invalidate(&self, did: &str) {
        (**self).invalidate(did)
    }
}

/// What an HTTP GET answered.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The `Cache-Control` header, when there was one.
    pub cache_control: Option<String>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// An answer with a status and a body, and no `Cache-Control` header.
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Response {
            status,
            cache_control: None,
            body: body.into(),
        }
    }

    /// Set the `Cache-Control` header the server sent.
    pub fn cache_control(mut self, value: impl Into<String>) -> Self {
        self.cache_control = Some(value.into());
        self
    }
}

/// Why an HTTP GET gave no answer.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FetchError {
    /// No answer in time.
    #[error("timed out: {0}")]
    Timeout(String),
    /// The request failed (no route, a refused connection, a bad
    /// certificate, a body cut short).
    #[error("{0}")]
    Failed(String),
    /// The host is, or its name points at, an address that is not on the
    /// public internet, and the client was told to reach only those
    /// (`HttpFetch::public_addresses_only`).
    #[error("{host} is at {address}, which is not a public address")]
    NotPublic {
        /// The host that was asked for.
        host: String,
        /// The address that is not public.
        address: std::net::IpAddr,
    },
}

/// The one thing a resolver needs from the network: an HTTP GET.
///
/// Do not follow redirects: a `did:web` names the host its document is
/// served from, and a redirect would let that host hand the answer to
/// another. Bound the time and the size of what you read.
pub trait Fetch: Send + Sync {
    /// GET `url`.
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>>;
}

impl<F: Fetch + ?Sized> Fetch for Arc<F> {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>> {
        (**self).get(url)
    }
}

async fn get(fetch: &dyn Fetch, did: &str, url: &str) -> Result<Response, ResolveError> {
    let did = did.to_owned();
    fetch.get(url).await.map_err(|error| match error {
        FetchError::Timeout(reason) => ResolveError::Timeout { did, reason },
        other => ResolveError::Unreachable {
            did,
            reason: other.to_string(),
        },
    })
}

fn read_json(did: &str, body: &[u8]) -> Result<Value, ResolveError> {
    let not_json = |reason: String| ResolveError::NotJson {
        did: did.to_owned(),
        reason,
    };
    let parsed: serde_json::Value =
        serde_json::from_slice(body).map_err(|error| not_json(error.to_string()))?;
    json::to_value(&parsed).map_err(|error: JsonError| not_json(error.to_string()))
}

/// Documents kept until a moment each, the least recently used dropped
/// first when there are too many.
struct Cache {
    size: usize,
    held: HashMap<String, (Instant, u64, Value)>,
    clock: u64,
}

impl Cache {
    fn new(size: usize) -> Mutex<Self> {
        Mutex::new(Cache {
            size,
            held: HashMap::new(),
            clock: 0,
        })
    }

    fn get(&mut self, did: &str) -> Option<Value> {
        self.clock += 1;
        match self.held.get_mut(did) {
            Some((expires, used, document)) if Instant::now() < *expires => {
                *used = self.clock;
                Some(document.clone())
            }
            Some(_) => {
                self.held.remove(did);
                None
            }
            None => None,
        }
    }

    fn put(&mut self, did: &str, document: &Value, seconds: f64) {
        if seconds.is_nan() || seconds <= 0.0 || self.size == 0 {
            return;
        }
        // a time too far off to name (an age of `Duration::MAX`) is as far
        // as the clock goes
        let far = Duration::from_secs(u32::MAX as u64);
        let age = Duration::try_from_secs_f64(seconds).unwrap_or(far).min(far);
        let Some(expires) = Instant::now().checked_add(age) else {
            return;
        };
        self.clock += 1;
        self.held
            .insert(did.to_owned(), (expires, self.clock, document.clone()));
        while self.held.len() > self.size {
            let oldest = self
                .held
                .iter()
                .min_by_key(|(_, (_, used, _))| *used)
                .map(|(did, _)| did.clone());
            match oldest {
                Some(did) => self.held.remove(&did),
                None => break,
            };
        }
    }
}

fn locked(cache: &Mutex<Cache>) -> std::sync::MutexGuard<'_, Cache> {
    // a cache is still a cache after a panic elsewhere
    cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A `did:key` resolved from the key itself: its document is derived from
/// its name, and nothing is fetched.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyResolver;

impl Resolver for KeyResolver {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move { Ok(resolve::did_key_document(did)?) })
    }
}

type HostPolicy = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// A `did:web` resolved over HTTPS.
///
/// Resolving a DID means a request to a host the DID's author chose. On a
/// private network that is the product working as designed; a verifier
/// that untrusted peers can reach should set a [`host_policy`] to say
/// which hosts it will fetch from (allow one domain, say). A host policy
/// sees the name and not where the name points: to keep every fetch off
/// loopback and private addresses, give the resolver an `HttpFetch` built
/// with `public_addresses_only`, or check [`is_public_address`] in a
/// [`Fetch`] of your own.
///
/// A document is cached for as long as its server's `Cache-Control:
/// max-age` says, and never longer than [`max_cache_age`], so a key
/// rotation is seen in bounded time whatever the server claims.
///
/// [`host_policy`]: WebResolver::host_policy
/// [`max_cache_age`]: WebResolver::max_cache_age
pub struct WebResolver {
    fetch: Arc<dyn Fetch>,
    host_policy: Option<HostPolicy>,
    max_cache_age: Duration,
    cache: Mutex<Cache>,
}

impl WebResolver {
    /// A resolver that fetches with `fetch`, caching up to 1024 documents
    /// for up to an hour each.
    pub fn new(fetch: impl Fetch + 'static) -> Self {
        WebResolver {
            fetch: Arc::new(fetch),
            host_policy: None,
            max_cache_age: Duration::from_secs(3600),
            cache: Cache::new(1024),
        }
    }

    /// Ask `allowed` about each host (lower case, no port) before fetching
    /// from it; a host it refuses does not resolve.
    pub fn host_policy(mut self, allowed: impl Fn(&str) -> bool + Send + Sync + 'static) -> Self {
        self.host_policy = Some(Box::new(allowed));
        self
    }

    /// The longest a document is cached, whatever its server allows.
    pub fn max_cache_age(mut self, age: Duration) -> Self {
        self.max_cache_age = age;
        self
    }

    /// How many documents the cache holds; zero turns it off.
    pub fn cache_size(mut self, size: usize) -> Self {
        self.cache = Cache::new(size);
        self
    }
}

impl Resolver for WebResolver {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            if let Some(document) = locked(&self.cache).get(did) {
                return Ok(document);
            }
            let url = resolve::did_web_url(did)?;
            if let Some(allowed) = &self.host_policy {
                let host = resolve::did_web_host(did)?;
                if !allowed(&host) {
                    return Err(resolve::ResolveError::HostRefused {
                        did: did.to_owned(),
                        host,
                    }
                    .into());
                }
            }
            let response = get(&*self.fetch, did, &url).await?;
            resolve::document_status(did, &url, response.status, false)?;
            let document = read_json(did, &response.body)?;
            resolve::check_document_id(did, &document)?;
            let seconds = resolve::cache_seconds(
                response.cache_control.as_deref().unwrap_or(""),
                self.max_cache_age.as_secs_f64(),
            );
            locked(&self.cache).put(did, &document, seconds);
            Ok(document)
        })
    }

    fn invalidate(&self, did: &str) {
        locked(&self.cache).held.remove(did);
    }
}

/// A `did:plc` resolved from a PLC directory.
///
/// By default each resolution fetches the DID's audit log and verifies it
/// from its genesis, so the document comes from the self-certified chain
/// and not from the directory's word. With [`verify(false)`] the
/// directory's rendered document is fetched and trusted, as most of the
/// ecosystem does.
///
/// The directory is yours to name: this crate ships no hostname. A
/// directory sets no useful cache headers, so a document is cached for
/// [`cache_ttl`] (five minutes unless you say otherwise).
///
/// [`verify(false)`]: PlcResolver::verify
/// [`cache_ttl`]: PlcResolver::cache_ttl
pub struct PlcResolver {
    fetch: Arc<dyn Fetch>,
    directory: String,
    verify: bool,
    cache_ttl: Duration,
    cache: Mutex<Cache>,
}

impl PlcResolver {
    /// A resolver that asks the directory at `directory` (its base URL).
    pub fn new(directory: impl Into<String>, fetch: impl Fetch + 'static) -> Self {
        PlcResolver {
            fetch: Arc::new(fetch),
            directory: directory.into().trim_end_matches('/').to_owned(),
            verify: true,
            cache_ttl: Duration::from_secs(300),
            cache: Cache::new(1024),
        }
    }

    /// Whether the audit log is verified (the default) or the directory's
    /// rendered document is trusted.
    pub fn verify(mut self, verify: bool) -> Self {
        self.verify = verify;
        self
    }

    /// How long a document is cached; zero turns the cache off.
    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// How many documents the cache holds; zero turns it off.
    pub fn cache_size(mut self, size: usize) -> Self {
        self.cache = Cache::new(size);
        self
    }

    async fn fetch_json(&self, did: &str, url: &str) -> Result<Value, ResolveError> {
        let response = get(&*self.fetch, did, url).await?;
        resolve::document_status(did, url, response.status, true)?;
        read_json(did, &response.body)
    }
}

impl Resolver for PlcResolver {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            let plc = |error: PlcError| ResolveError::Plc {
                did: did.to_owned(),
                error,
            };
            let did = &plc::require_did_plc(did).map_err(plc)?;
            if let Some(document) = locked(&self.cache).get(did) {
                return Ok(document);
            }
            let document = if self.verify {
                let url = format!("{}/{did}/log/audit", self.directory);
                let log = self.fetch_json(did, &url).await?;
                let entries = log.as_array().ok_or_else(|| ResolveError::NotJson {
                    did: did.clone(),
                    reason: "the audit log is not a JSON array".into(),
                })?;
                match plc::verify_audit_log(did, entries).map_err(plc)? {
                    Some(head) => plc::document_from_op(did, &head).map_err(plc)?,
                    None => return Err(ResolveError::Deactivated(did.clone())),
                }
            } else {
                let url = format!("{}/{did}", self.directory);
                let document = self.fetch_json(did, &url).await?;
                resolve::check_document_id(did, &document)?;
                document
            };
            locked(&self.cache).put(did, &document, self.cache_ttl.as_secs_f64());
            Ok(document)
        })
    }

    fn invalidate(&self, did: &str) {
        locked(&self.cache).held.remove(&did.to_lowercase());
    }
}

/// Self-certifying `did:web` resolution.
///
/// Wraps a base resolver. When the document it resolves advertises a
/// continuity twin (an `alsoKnownAs` entry `<did>:<slug>`), the twin's
/// append-only chain is fetched and verified before the document is
/// trusted, and anything that does not hold fails closed:
///
/// - the chain does not verify (its slug does not commit to its genesis,
///   or a page is not signed by a rotation key the page before listed);
/// - the chain's genesis does not bind back to this DID;
/// - the served signing key is not the one at the chain's head (someone
///   who took the domain can swap the key, and cannot extend the chain).
///
/// A document with no twin is a plain `did:web` and is returned as it is:
/// adopting continuity is a choice and never punished. With
/// [`strict(true)`], a document with no twin is refused.
///
/// [`strict(true)`]: ContinuityResolver::strict
pub struct ContinuityResolver {
    base: Arc<dyn Resolver>,
    fetch: Arc<dyn Fetch>,
    strict: bool,
}

impl ContinuityResolver {
    /// Check what `base` resolves, fetching chains with `fetch`.
    pub fn new(base: impl Resolver + 'static, fetch: impl Fetch + 'static) -> Self {
        ContinuityResolver {
            base: Arc::new(base),
            fetch: Arc::new(fetch),
            strict: false,
        }
    }

    /// Require a continuity twin of every DID resolved.
    pub fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    async fn fetch_chain(&self, did: &str, twin: &str) -> Result<Option<Chain>, ResolveError> {
        let url = resolve::chain_url(twin)?;
        let response = get(&*self.fetch, did, &url).await?;
        if !resolve::chain_status(&url, response.status)? {
            return Ok(None);
        }
        let log = read_json(did, &response.body)?;
        let chain = Chain::from_value(&log).map_err(resolve::ResolveError::from)?;
        Ok(Some(chain))
    }
}

impl Resolver for ContinuityResolver {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            let document = self.base.resolve(did).await?;
            let Some(twin) = resolve::twin_to_check(did, &document, self.strict)? else {
                return Ok(document);
            };
            let chain = self.fetch_chain(did, &twin).await?;
            resolve::check_twin(did, &document, &twin, chain.as_ref())?;
            Ok(document)
        })
    }

    fn invalidate(&self, did: &str) {
        self.base.invalidate(did);
    }
}

/// Resolvers tried in order: the first with a document answers.
///
/// A resolver that does not know the DID (see
/// [`ResolveError::is_not_found`]) passes it on. One that knows it and
/// refuses the document, or times out, ends the search with that error: a
/// later resolver must not paper over a document that failed a check.
pub struct ChainResolver(Vec<Arc<dyn Resolver>>);

/// Compose resolvers: the first with a document answers. See
/// [`ChainResolver`].
pub fn chain(resolvers: Vec<Arc<dyn Resolver>>) -> ChainResolver {
    ChainResolver(resolvers)
}

impl Resolver for ChainResolver {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            for resolver in &self.0 {
                match resolver.resolve(did).await {
                    Err(error) if error.is_not_found() => continue,
                    answer => return answer,
                }
            }
            Err(ResolveError::NoResolver(did.to_owned()))
        })
    }

    fn invalidate(&self, did: &str) {
        for resolver in &self.0 {
            resolver.invalidate(did);
        }
    }
}

#[cfg(feature = "http")]
mod http {
    use std::net::{IpAddr, SocketAddr};

    use super::*;

    /// A [`Fetch`] built on `reqwest`: no redirects followed, a time limit
    /// on each request, and a cap on the size of a body. The client is
    /// built here, so a redirect cannot be turned back on; an application
    /// that needs its own client (a proxy, pinned certificates) implements
    /// [`Fetch`] over it, and owns that choice.
    ///
    /// `reqwest` runs on tokio, so futures of a resolver using this are
    /// awaited on a tokio runtime.
    ///
    /// A resolver fetches from a host the DID's author chose, and where
    /// that host's name points is the author's choice too. A peer that
    /// resolves DIDs for strangers and has services of its own beside it
    /// (a database, a cloud metadata address) should build this with
    /// [`public_addresses_only`](HttpFetch::public_addresses_only).
    #[derive(Debug, Clone)]
    pub struct HttpFetch {
        client: reqwest::Client,
        timeout: Duration,
        public_only: bool,
        max_body: usize,
    }

    /// The address a name resolved to is not public: what the DNS step of
    /// a public-only client fails with, found again in the request's error.
    #[derive(Debug)]
    struct NotPublic {
        host: String,
        address: IpAddr,
    }

    impl std::fmt::Display for NotPublic {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "{} is at {}, not a public address",
                self.host, self.address
            )
        }
    }

    impl std::error::Error for NotPublic {}

    /// Looks a name up and gives the connection its addresses only when
    /// every one is public, so the address checked is the address dialled.
    struct PublicOnly;

    impl reqwest::dns::Resolve for PublicOnly {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            Box::pin(async move {
                let host = name.as_str().to_owned();
                let found: Vec<SocketAddr> =
                    tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
                if let Some(inside) = found.iter().find(|a| !is_public_address(a.ip())) {
                    return Err(Box::new(NotPublic {
                        host,
                        address: inside.ip(),
                    })
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
            })
        }
    }

    fn client(timeout: Duration, public_only: bool) -> Result<reqwest::Client, FetchError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout);
        if public_only {
            // a proxy would do the lookup itself, where it cannot be checked
            builder = builder.no_proxy().dns_resolver(Arc::new(PublicOnly));
        }
        builder
            .build()
            .map_err(|error| FetchError::Failed(error.to_string()))
    }

    impl HttpFetch {
        /// A client that gives each request ten seconds and reads at most
        /// eight megabytes.
        pub fn new() -> Result<Self, FetchError> {
            Self::with_timeout(Duration::from_secs(10))
        }

        /// A client that gives each request `timeout`.
        pub fn with_timeout(timeout: Duration) -> Result<Self, FetchError> {
            Ok(HttpFetch {
                client: client(timeout, false)?,
                timeout,
                public_only: false,
                max_body: 8 << 20,
            })
        }

        /// Reach only addresses on the public internet
        /// ([`is_public_address`]): a host that is, or whose name points
        /// at, a loopback, private or link-local address is not fetched
        /// from, and the fetch fails with [`FetchError::NotPublic`]. The
        /// check is made on the addresses the connection is then opened
        /// to, so a name cannot pass it and be dialled somewhere else. A
        /// name with any address that is not public is refused whole.
        ///
        /// A refused host does not resolve, which a [`chain`] reads as a
        /// miss, as it does a host a `host_policy` refuses: it moves on
        /// to its next resolver. So give every resolver that fetches a
        /// client built this way (one `HttpFetch` can be cloned into
        /// each); a resolver left with a plain client still fetches from
        /// anywhere.
        ///
        /// It is off unless asked for: peers on one private network
        /// resolve each other at private addresses, and that is the
        /// product working as designed. Turn it on where strangers choose
        /// the DIDs. Proxies from the environment are not used with it,
        /// because a proxy would look the name up out of reach of the
        /// check.
        pub fn public_addresses_only(mut self) -> Result<Self, FetchError> {
            self.client = client(self.timeout, true)?;
            self.public_only = true;
            Ok(self)
        }

        /// The most bytes of a body that are read; a longer one fails.
        pub fn max_body(mut self, bytes: usize) -> Self {
            self.max_body = bytes;
            self
        }
    }

    fn failed(error: reqwest::Error) -> FetchError {
        let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&error);
        while let Some(inner) = cause {
            if let Some(refused) = inner.downcast_ref::<NotPublic>() {
                return FetchError::NotPublic {
                    host: refused.host.clone(),
                    address: refused.address,
                };
            }
            cause = inner.source();
        }
        if error.is_timeout() {
            FetchError::Timeout(error.to_string())
        } else {
            FetchError::Failed(error.to_string())
        }
    }

    impl Fetch for HttpFetch {
        fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>> {
            Box::pin(async move {
                if self.public_only {
                    // a host written as an address is never looked up, so
                    // it is checked here
                    let parsed = reqwest::Url::parse(url)
                        .map_err(|error| FetchError::Failed(error.to_string()))?;
                    let address = parsed.host_str().and_then(|host| {
                        host.trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<IpAddr>()
                            .ok()
                    });
                    if let Some(address) = address.filter(|a| !is_public_address(*a)) {
                        return Err(FetchError::NotPublic {
                            host: address.to_string(),
                            address,
                        });
                    }
                }
                let mut response = self.client.get(url).send().await.map_err(failed)?;
                let status = response.status().as_u16();
                let cache_control = response
                    .headers()
                    .get(reqwest::header::CACHE_CONTROL)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(failed)? {
                    if body.len() + chunk.len() > self.max_body {
                        return Err(FetchError::Failed(format!(
                            "the body is longer than {} bytes",
                            self.max_body
                        )));
                    }
                    body.extend_from_slice(&chunk);
                }
                let mut answer = Response::new(status, body);
                answer.cache_control = cache_control;
                Ok(answer)
            })
        }
    }
}

#[cfg(feature = "http")]
pub use http::HttpFetch;
