//! [`DidServer`]: DID documents and continuity chains over HTTP.

use std::collections::HashMap;
use std::path::PathBuf;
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

    /// The DID `/.well-known/atproto-did` answers with, when the domain's
    /// DID claims a handle. A source with no handle leaves this as it is.
    fn handle(&self) -> BoxFuture<'_, Result<Option<String>, StorageError>> {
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
    handle: Option<String>,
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
        self.publish_with(identity, identity.pretty_document()?)
    }

    /// [`publish`](Self::publish), with the root document built by the
    /// caller from [`Identity::document_builder`]: one that names where the
    /// repo is served (`pds_endpoint`) or claims a handle (`handle`). When
    /// it claims a handle, `/.well-known/atproto-did` answers with the DID.
    /// Call it again after a rotation, with the document built again.
    pub fn publish_with(&self, identity: &Identity, pretty: Value) -> Result<(), IdentityError> {
        let handle = shelf::handle_answer(&pretty);
        let twin = match identity.chain() {
            Some(chain) => Some((chain.slug().map_err(IdentityError::from)?, chain.clone())),
            None => None,
        };
        // one write: a reader never sees the new key beside the old chain
        let mut held = self.write();
        held.documents.insert(String::new(), pretty);
        held.handle = handle;
        if let Some((slug, chain)) = twin {
            held.documents.insert(slug.clone(), chain.head().clone());
            held.chains.insert(slug, chain);
        }
        Ok(())
    }

    /// Write every file this table serves into `dir`, at the paths a server
    /// answers them under and with the same bytes: `.well-known/did.json`,
    /// `<slug>/did.json`, `<slug>/chain.json`, and
    /// `.well-known/atproto-did` when the domain's DID claims a handle. A
    /// static host serving `dir` answers every identity lookup as the peer
    /// would, so a peer behind something private can keep its DID lookups
    /// off its own network. Export again after a rotation. Answers the
    /// files written, and removes a handle file the domain's DID no
    /// longer claims. A path that is not plain name segments (ASCII
    /// letters, digits, `.`, `_`, `-`; never `.` or `..`) is
    /// [`std::io::ErrorKind::InvalidInput`], and nothing is written. A
    /// directory inside `dir` that is a link is the operator's own layout,
    /// and is followed; a file is written whole and moved into place, so a
    /// file that was a link becomes a file.
    pub fn export(&self, dir: impl AsRef<std::path::Path>) -> std::io::Result<Vec<PathBuf>> {
        let files: Vec<(String, Vec<u8>)> = {
            let held = self.read();
            let documents = held.documents.iter().map(|(slug, document)| {
                let path = shelf::route_path(&DidRoute::Document(slug.clone()));
                (path, shelf::document_json(document))
            });
            let chains = held.chains.iter().map(|(slug, chain)| {
                let path = shelf::route_path(&DidRoute::Chain(slug.clone()));
                (path, shelf::document_json(&chain.to_value()))
            });
            let handle = held.handle.iter().map(|did| {
                let path = shelf::route_path(&DidRoute::Handle);
                (path, did.clone().into_bytes())
            });
            documents.chain(chains).chain(handle).collect()
        };
        let dir = dir.as_ref();
        // every path is plain name segments, so no slug can name a parent,
        // a root or a drive on any platform
        let plain = |segment: &str| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        let crooked = files
            .iter()
            .find(|(path, _)| !path.trim_start_matches('/').split('/').all(plain));
        if let Some((path, _)) = crooked {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{path} is not plain name segments"),
            ));
        }
        let mut written = Vec::with_capacity(files.len());
        for (path, bytes) in files {
            let file = dir.join(path.trim_start_matches('/'));
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // written whole, then moved into place: a static host serving
            // `dir` never hands out half a document
            let partial = file.with_extension("partial");
            std::fs::write(&partial, bytes)?;
            std::fs::rename(&partial, &file)?;
            written.push(file);
        }
        // a handle no longer claimed must not go on being answered by a
        // static host, as the live server stops answering it
        let handle_path = shelf::route_path(&DidRoute::Handle);
        let handle_file = dir.join(handle_path.trim_start_matches('/'));
        if !written.contains(&handle_file) {
            match std::fs::remove_file(&handle_file) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        written.sort();
        Ok(written)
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

    fn handle(&self) -> BoxFuture<'_, Result<Option<String>, StorageError>> {
        Box::pin(async move { Ok(self.read().handle.clone()) })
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
    fn handle(&self) -> BoxFuture<'_, Result<Option<String>, StorageError>> {
        (**self).handle()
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
                Some(DidRoute::Handle) => self.handle_did().await,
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

    /// The document this server holds of `did`, wherever it serves it.
    pub(super) async fn document_of(&self, did: &str) -> Result<Option<Value>, StorageError> {
        // a did:web of a path is served under that path's last segment
        for slug in ["", did.rsplit(':').next().unwrap_or_default()] {
            let held = self.source.document(slug).await?;
            let own = |document: &Value| document.get("id").and_then(Value::as_str) == Some(did);
            if let Some(document) = held.filter(own) {
                return Ok(Some(document));
            }
        }
        Ok(None)
    }

    /// The document at the root: this domain's own.
    pub(super) async fn root_document(&self) -> Result<Option<Value>, StorageError> {
        self.source.document("").await
    }

    async fn document(&self, slug: &str) -> Response {
        match self.source.document(slug).await {
            Ok(Some(document)) => served(&document),
            Ok(None) => not_found("no DID document for this path"),
            Err(error) => unavailable(&error),
        }
    }

    async fn chain(&self, slug: &str) -> Response {
        match self.source.chain(slug).await {
            Ok(Some(chain)) => served(&chain.to_value()),
            Ok(None) => not_found("no continuity chain for this path"),
            Err(error) => unavailable(&error),
        }
    }

    async fn handle_did(&self) -> Response {
        match self.source.handle().await {
            Ok(Some(did)) => Response {
                status: 200,
                headers: vec![("content-type", "text/plain; charset=utf-8".to_owned())],
                body: did.into_bytes(),
            }
            .with_header("cache-control", CACHE_CONTROL),
            Ok(None) => not_found("this domain's DID claims no handle"),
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

/// A document or a chain log, as every server and export writes it.
fn served(value: &Value) -> Response {
    Response {
        status: 200,
        headers: vec![("content-type", "application/json".to_owned())],
        body: shelf::document_json(value),
    }
    .with_header("cache-control", CACHE_CONTROL)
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
        self.routes()
    }

    /// Serve this server at `addr` (`"127.0.0.1:8000"`, or port 0 for any
    /// free one) until it stops, which it does only on an error. A builder
    /// serving the [`router`](Self::router) on their own stack does not
    /// need it.
    pub async fn serve(self, addr: impl tokio::net::ToSocketAddrs) -> std::io::Result<()> {
        self.start(addr).await?.wait().await
    }

    /// As [`serve`](Self::serve), in the background: what comes back says
    /// where it is served and stops it.
    pub async fn start(
        self,
        addr: impl tokio::net::ToSocketAddrs,
    ) -> std::io::Result<super::Serving> {
        super::Serving::start(self.router(), addr).await
    }

    fn routes(self) -> axum::Router {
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
