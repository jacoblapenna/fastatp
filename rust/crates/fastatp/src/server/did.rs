//! [`DidServer`]: DID documents and continuity chains over HTTP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use fastatp_core::continuity::Chain;
use fastatp_core::dagcbor::Value;
use fastatp_core::shelf::{self, DidRoute, ShelfRefusal, CACHE_CONTROL, SHELF_INTAKE_PATH};

use super::{Method, Request, Response};
use crate::identity::{Identity, IdentityError};
use crate::json;
use crate::signer::BoxFuture;
use crate::storage::StorageError;

/// Where a DID server reads what it serves: your database, a directory, a
/// table in memory ([`Documents`]).
///
/// A slug is the one path segment a DID is served under: `""` for the
/// domain's root DID (`did:web:<domain>`), `<slug>` for
/// `did:web:<domain>:<slug>`.
pub trait DidSource: Send + Sync {
    /// The DID document served under `slug`, if there is one.
    fn document<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Value>, StorageError>>;

    /// The continuity chain of the twin with this slug, if there is one.
    /// A source with no chains leaves this as it is.
    fn chain<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Chain>, StorageError>> {
        let _ = slug;
        Box::pin(async { Ok(None) })
    }
}

/// Where a shelf keeps the chains it takes in.
pub trait ShelfStore: Send + Sync {
    /// The shelf's own admission policy (a rate limit, a size cap, known
    /// users, payment): business at the edge, asked only about a chain
    /// that has already certified itself. Everything is admitted unless
    /// this says otherwise.
    fn accept<'a>(&'a self, slug: &'a str, chain: &'a Chain) -> BoxFuture<'a, bool> {
        let _ = (slug, chain);
        Box::pin(async { true })
    }

    /// Keep an accepted chain, so the server's [`DidSource`] serves it.
    /// Called only after the chain has certified itself for this domain,
    /// is not a rollback, and was accepted.
    fn store<'a>(
        &'a self,
        slug: &'a str,
        chain: &'a Chain,
    ) -> BoxFuture<'a, Result<(), StorageError>>;
}

/// Documents and chains in memory: a [`DidSource`] for one peer's own
/// identity, and a [`ShelfStore`] for a small shelf or a test.
#[derive(Default)]
pub struct Documents {
    held: RwLock<Held>,
}

#[derive(Default)]
struct Held {
    documents: HashMap<String, Value>,
    chains: HashMap<String, Chain>,
}

impl Documents {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Serve `document` under `slug` (`""` for the root DID).
    pub fn put_document(&self, slug: &str, document: Value) {
        self.write().documents.insert(slug.to_owned(), document);
    }

    /// Serve a twin's chain, and its head as the twin's document.
    pub fn put_chain(&self, slug: &str, chain: Chain) {
        let mut held = self.write();
        held.documents.insert(slug.to_owned(), chain.head().clone());
        held.chains.insert(slug.to_owned(), chain);
    }

    /// Serve everything `identity`'s domain serves for it: the document of
    /// its `did:web` at the root, and its twin's document and chain under
    /// the twin's slug. Call it again after a rotation.
    pub fn publish(&self, identity: &Identity) -> Result<(), IdentityError> {
        let pretty = identity.pretty_document()?;
        let twin = match identity.chain() {
            Some(chain) => Some((chain.slug().map_err(IdentityError::from)?, chain.clone())),
            None => None,
        };
        // one write: a reader never sees the new key beside the old chain
        let mut held = self.write();
        held.documents.insert(String::new(), pretty);
        if let Some((slug, chain)) = twin {
            held.documents.insert(slug.clone(), chain.head().clone());
            held.chains.insert(slug, chain);
        }
        Ok(())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Held> {
        self.held
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Held> {
        self.held
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl DidSource for Documents {
    fn document<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Value>, StorageError>> {
        Box::pin(async move { Ok(self.read().documents.get(slug).cloned()) })
    }

    fn chain<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Chain>, StorageError>> {
        Box::pin(async move { Ok(self.read().chains.get(slug).cloned()) })
    }
}

impl ShelfStore for Documents {
    fn store<'a>(
        &'a self,
        slug: &'a str,
        chain: &'a Chain,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            self.put_chain(slug, chain.clone());
            Ok(())
        })
    }
}

impl<S: DidSource + ?Sized> DidSource for Arc<S> {
    fn document<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Value>, StorageError>> {
        (**self).document(slug)
    }
    fn chain<'a>(&'a self, slug: &'a str) -> BoxFuture<'a, Result<Option<Chain>, StorageError>> {
        (**self).chain(slug)
    }
}

impl<S: ShelfStore + ?Sized> ShelfStore for Arc<S> {
    fn accept<'a>(&'a self, slug: &'a str, chain: &'a Chain) -> BoxFuture<'a, bool> {
        (**self).accept(slug, chain)
    }
    fn store<'a>(
        &'a self,
        slug: &'a str,
        chain: &'a Chain,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        (**self).store(slug, chain)
    }
}

/// Serves `/.well-known/did.json` (the domain's root DID) and
/// `/{slug}/did.json` from a [`DidSource`], and `/{slug}/chain.json`, the
/// append-only continuity chain beside a twin's document.
///
/// Registering, rotating and revoking are the operator's own provisioning:
/// the server reads through the source and writes nothing, with one
/// exception that is off unless asked for. [`shelf`](DidServer::shelf)
/// turns on the **shelf intake**: a POST to [`SHELF_INTAKE_PATH`] of a
/// chain document. The chain must certify itself for this server's domain
/// (its slug commits to its genesis, every page is signed by a rotation
/// key the page before listed), must not be shorter than the chain served
/// now, and must pass the shelf's own policy; then it is stored. Anyone
/// can run a neutral identity shelf this way, and the crate names no
/// shelf: the domain is the operator's.
///
/// ```
/// use fastatp::identity::Identity;
/// use fastatp::server::{DidServer, Documents, Request};
/// use std::sync::Arc;
///
/// # pollster::block_on(async {
/// let alice = Identity::builder()
///     .domain("alice.example")
///     .ephemeral_ok(true) // a test: no state directory
///     .bootstrap()
///     .await
///     .unwrap();
/// let documents = Arc::new(Documents::new());
/// documents.publish(&alice).unwrap();
///
/// let server = DidServer::new("alice.example", documents);
/// let answer = server.handle(Request::get("/.well-known/did.json")).await;
/// assert_eq!(answer.status, 200);
/// # });
/// ```
pub struct DidServer {
    domain: String,
    source: Arc<dyn DidSource>,
    shelf: Option<Arc<dyn ShelfStore>>,
    // rollback check, policy and store are one critical section for a
    // slug: two posts at once could both pass the length check and the
    // shorter chain could be stored last. A slug's lock is here only while
    // someone holds or waits for it.
    intake: Mutex<HashMap<String, Arc<async_lock::Mutex<()>>>>,
}

impl DidServer {
    /// A server for the DIDs of `domain`, read from `source`.
    pub fn new(domain: impl Into<String>, source: impl DidSource + 'static) -> Self {
        DidServer {
            domain: domain.into(),
            source: Arc::new(source),
            shelf: None,
            intake: Mutex::new(HashMap::new()),
        }
    }

    /// Turn the shelf intake on, storing accepted chains in `store`.
    pub fn shelf(mut self, store: impl ShelfStore + 'static) -> Self {
        self.shelf = Some(Arc::new(store));
        self
    }

    /// The domain whose DIDs this serves.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Answer one request.
    pub async fn handle(&self, request: Request) -> Response {
        match request.method {
            Method::Get => match shelf::did_route(&request.path) {
                Some(DidRoute::Document(slug)) => self.document(&slug).await,
                Some(DidRoute::Chain(slug)) => self.chain(&slug).await,
                None => not_found("nothing is served at this path"),
            },
            Method::Post if request.path == SHELF_INTAKE_PATH && self.shelf.is_some() => {
                match self.intake(&request.body).await {
                    Ok(answer) => answer,
                    Err(refused) => {
                        Response::error(refused.status(), refused.name(), &refused.to_string())
                    }
                }
            }
            Method::Post => not_found("nothing is served at this path"),
            _ => Response::error(405, "MethodNotAllowed", "only GET and POST are answered"),
        }
    }

    async fn document(&self, slug: &str) -> Response {
        match self.source.document(slug).await {
            Ok(Some(document)) => Response::json(200, &json::from_value(&document))
                .with_header("cache-control", CACHE_CONTROL),
            Ok(None) => not_found("no DID document for this path"),
            Err(error) => unavailable(&error),
        }
    }

    async fn chain(&self, slug: &str) -> Response {
        match self.source.chain(slug).await {
            Ok(Some(chain)) => Response::json(200, &json::from_value(&chain.to_value()))
                .with_header("cache-control", CACHE_CONTROL),
            Ok(None) => not_found("no continuity chain for this path"),
            Err(error) => unavailable(&error),
        }
    }

    /// Take in a self-certifying genesis and chain, and nothing else.
    async fn intake(&self, body: &[u8]) -> Result<Response, ShelfRefusal> {
        let Some(store) = &self.shelf else {
            return Ok(not_found("nothing is served at this path"));
        };
        shelf::check_size(body.len())?;
        let malformed = |reason: String| ShelfRefusal::Malformed(reason);
        let parsed: serde_json::Value =
            serde_json::from_slice(body).map_err(|error| malformed(error.to_string()))?;
        let log = json::to_value(&parsed).map_err(|error| malformed(error.to_string()))?;
        let chain = Chain::from_value(&log).map_err(|error| malformed(error.to_string()))?;
        let slug = shelf::admit(&self.domain, &chain)
            .map_err(|error| ShelfRefusal::Invalid(error.to_string()))??;

        let lock = self.slug_lock(&slug);
        let taken = {
            let _one_at_a_time = lock.lock().await;
            self.shelve(&**store, &slug, &chain).await
        };
        self.release(&slug, lock);
        taken
    }

    async fn shelve(
        &self,
        store: &dyn ShelfStore,
        slug: &str,
        chain: &Chain,
    ) -> Result<Response, ShelfRefusal> {
        let served = match self.source.chain(slug).await {
            Ok(served) => served.map(|chain| chain.pages.len()),
            Err(error) => return Ok(unavailable(&error)),
        };
        shelf::check_rollback(served, chain.pages.len())?;
        if !store.accept(slug, chain).await {
            return Err(ShelfRefusal::NotAccepted);
        }
        if let Err(error) = store.store(slug, chain).await {
            return Ok(unavailable(&error));
        }
        let twin = format!("did:web:{}:{slug}", self.domain);
        Ok(Response::json(
            201,
            &serde_json::json!({"twin": twin, "slug": slug}),
        ))
    }

    fn locks(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<async_lock::Mutex<()>>>> {
        self.intake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn slug_lock(&self, slug: &str) -> Arc<async_lock::Mutex<()>> {
        self.locks().entry(slug.to_owned()).or_default().clone()
    }

    /// Forget a slug's lock once nobody else holds or waits for it, so
    /// posts for many slugs do not grow the table.
    fn release(&self, slug: &str, lock: Arc<async_lock::Mutex<()>>) {
        let mut locks = self.locks();
        drop(lock);
        if locks
            .get(slug)
            .is_some_and(|held| Arc::strong_count(held) == 1)
        {
            locks.remove(slug);
        }
    }
}

fn not_found(message: &str) -> Response {
    Response::error(404, "not_found", message).with_header("cache-control", CACHE_CONTROL)
}

fn unavailable(error: &StorageError) -> Response {
    log::error!(target: "fastatp::server", "the DID server's storage failed: {error}");
    Response::error(503, "Unavailable", "the server could not use its storage")
}

#[cfg(feature = "axum")]
impl DidServer {
    /// This server as an `axum::Router`: serve it, or nest it in your own
    /// application. Every path goes to [`handle`](DidServer::handle).
    pub fn router(self) -> axum::Router {
        let server = Arc::new(self);
        axum::Router::new().fallback(move |incoming: axum::extract::Request| {
            let server = server.clone();
            async move {
                match super::carry::request(incoming).await {
                    Ok(request) => super::carry::response(server.handle(request).await),
                    Err(refused) => refused,
                }
            }
        })
    }
}
