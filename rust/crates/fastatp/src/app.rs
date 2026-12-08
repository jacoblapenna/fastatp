//! A peer as an application: write records, follow other peers, and have
//! their verified records handed to your handlers.
//!
//! A [`PeerApp`] wraps a [`PeerServer`] and adds the following half. For
//! each peer it follows it keeps a [`RepoMirror`], feeds it from a
//! [`FrameSource`], and passes the records that verified to the handler
//! registered for the record's `$type`. A handler never sees a record
//! that failed a check, and nothing is called on the other peer: what
//! arrives is signed mail, and an answer is a record of your own.
//!
//! ```no_run
//! use fastatp::app::PeerApp;
//! use fastatp::dagcbor::Value;
//! use fastatp::identity::Identity;
//! use fastatp::repo::Repo;
//! use fastatp::resolver::KeyResolver;
//! use fastatp::server::PeerServer;
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let me = Identity::builder().state_dir("state").bootstrap().await?;
//! let repo = Repo::open(me.did(), Some(me.signer().clone()), me.storage().clone()).await?;
//! let app = PeerApp::new(PeerServer::new(repo), KeyResolver);
//!
//! // every verified note from a peer this app follows
//! let replies = app.clone();
//! app.on("com.example.note", move |mail| {
//!     let replies = replies.clone();
//!     async move {
//!         let thanks = Value::map(vec![
//!             ("$type", Value::from("com.example.thanks")),
//!             ("to", Value::from(mail.issuer_did.as_str())),
//!         ]);
//!         replies.emit("com.example.thanks", &mail.rkey, thanks).await?;
//!         Ok(())
//!     }
//! });
//!
//! // the firehose to read is yours to name: the crate ships no hostname
//! let alice = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";
//! app.follow_url(alice, "wss://alice.example/xrpc/com.atproto.sync.subscribeRepos").await?;
//! # Ok(())
//! # }
//! ```
//!
//! A handler can be registered by the record type itself, a struct with
//! `#[derive(Lexicon)]`, in place of its name: [`PeerApp::on_record`]
//! hands it the struct, and never a record the type's lexicon refuses.
//! [`PeerApp::publish_schemas`] writes the lexicons the app chose to
//! advertise into its repo.
//!
//! An app built with a WireGuard interface
//! ([`PeerAppBuilder::wireguard`]) lets other peers in and cuts them off:
//! [`PeerApp::admit`] signs a capability into the app's repo and adds the
//! peer to the interface, and [`PeerApp::evict`] deletes the record and
//! removes it. [`PeerApp::attest`] publishes a signed pointer to a repo,
//! and [`PeerApp::follow_attested`] follows one.
//!
//! [`PeerApp::call`] is a request and its reply as two records: it
//! writes the request in this app's repo and waits for the record of the
//! peer's that answers it. An app that calls
//! [`PeerApp::enable_push_intake`] also takes records nobody is followed
//! for: a peer that hosts nothing pushes one proof ([`push_proof`]), and
//! [`PeerApp::handle`] (or [`PeerApp::router`]) is what receives it.
//!
//! The app runs on tokio: each follow is a task, and so is each handler
//! call. It is here with the `http` feature, which is on by default.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::Duration;

use fastatp_core::sync::decode_frame;
use futures_util::FutureExt;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

use crate::authz::{
    Attestation, AuthzError, Capability, Grant, Reconciler, Revocation, WireGuardInterface,
    WireGuardPeer, ATTESTATION_COLLECTION,
};
use crate::cid::Cid;
use crate::crypto::AcceptedAlgorithms;
use crate::dagcbor::Value;
use crate::lexicon::Lexicon;
use crate::mirror::{MirrorError, RepoMirror};
use crate::policy::{
    DeprecatedKey, DeprecatedKeyHandler, DroppedHandler, Ended, FollowEnded, FollowEndedHandler,
    Next, Refusal, RefusalHandler, Refused, Seen,
};
use crate::proof::{self, Expect, VerifyError};
use crate::repo::CommitEvent;
use crate::resolver::Resolver;
use crate::server::{
    now_iso, now_micros, Method, PeerServer, PeerServerError, Request, Response, FIREHOSE_PATH,
};
use crate::signer::BoxFuture;
use crate::source::{FrameSource, SourceError, WebSocketSource};

/// A verified record, as a handler receives it.
///
/// By the time a handler runs, the commit that carries the record has
/// verified under a signing key of the issuer's DID document, and the
/// record's place in the signed tree has been checked.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Envelope {
    /// Whose repo the record is in: who signed for it.
    pub issuer_did: String,
    /// The record's CID.
    pub record_cid: Cid,
    /// When this app took it in, as atproto writes a time.
    pub received_at: String,
    /// The record.
    pub record: Value,
    /// The collection it is in.
    pub collection: String,
    /// Its key in that collection.
    pub rkey: String,
}

impl Envelope {
    /// The record's `$type`: the name handlers are registered for.
    pub fn record_type(&self) -> Option<&str> {
        self.record.get("$type").and_then(Value::as_str)
    }

    /// The record's `context_id`, when it has one: what ties a reply to
    /// the request it answers. The app assumes nothing else of a record's
    /// shape.
    pub fn context_id(&self) -> Option<&str> {
        self.record.get("context_id").and_then(Value::as_str)
    }
}

/// The collection atproto publishes lexicon documents in.
const SCHEMA_COLLECTION: &str = "com.atproto.lexicon.schema";

/// A handler of the type `L` as a handler of envelopes: the record is
/// read as `L`, and one `L`'s lexicon refuses goes no further.
fn typed<L, F, Fut>(
    handler: F,
) -> impl Fn(Envelope) -> BoxFuture<'static, HandlerResult> + Send + Sync + 'static
where
    L: Lexicon + Send + 'static,
    F: Fn(L, Envelope) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HandlerResult> + Send + 'static,
{
    move |envelope| match L::from_value(&envelope.record) {
        Ok(record) => Box::pin(handler(record, envelope)),
        Err(refused) => {
            log::debug!(
                "{} {} from {} is not a valid {}: {refused}",
                envelope.collection,
                envelope.rkey,
                envelope.issuer_did,
                L::NSID
            );
            Box::pin(async { Ok(()) })
        }
    }
}

/// What a handler answers with. An error is logged and the app carries
/// on: one record a handler could not deal with does not stop a follow.
pub type HandlerResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

type Handler = Arc<dyn Fn(Envelope) -> BoxFuture<'static, HandlerResult> + Send + Sync>;

#[derive(Clone)]
struct Registration {
    handler: Handler,
    ordered: bool,
}

/// Why the app could not do what was asked.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AppError {
    /// The subscription to a producer could not be opened.
    #[error(transparent)]
    Source(#[from] SourceError),
    /// This app's own server refused a write.
    #[error(transparent)]
    Server(#[from] PeerServerError),
    /// A handler was registered for a place this app never sees a key.
    #[error("a PeerApp sees a key at a commit or a pushed proof, not at a {}", .0.name())]
    NotSeenHere(Seen),
    /// The app was closed.
    #[error("the app is closed")]
    Closed,
    /// A grant, a revocation or the WireGuard interface failed.
    #[error(transparent)]
    Authz(#[from] AuthzError),
    /// The app was asked to admit or evict, and was built without a
    /// WireGuard interface ([`PeerAppBuilder::wireguard`]).
    #[error(
        "this app has no WireGuard interface: build it with PeerApp::builder(..).wireguard(..)"
    )]
    NoWireGuard,
    /// An attestation whose time has passed.
    #[error("the attestation for {0:?} has expired")]
    AttestationExpired(String),
    /// An attestation that names no host, and no URL was given in its
    /// place.
    #[error("the attestation for {0:?} names no host: give the firehose URL")]
    NoEndpoint(String),
    /// A request to [`call`](PeerApp::call) with: it has no text in the
    /// field a reply is matched to it by.
    #[error("the request has no text in {0:?} to match a reply to it by")]
    NoCorrelation(String),
    /// A request to [`call`](PeerApp::call) with that names no `$type`,
    /// and no collection was given to write it in.
    #[error("the request names no $type: say which collection it is written in")]
    Untyped,
    /// This app is already waiting for that reply to another call.
    #[error("a call is already waiting for a {reply_type} that answers {correlation:?}")]
    CallPending {
        /// The record type waited for.
        reply_type: String,
        /// What ties the reply to its request.
        correlation: String,
    },
    /// No reply came in the time the caller gave. Nothing was cancelled
    /// on the peer: the request is still in this app's repo, and a reply
    /// may still be written.
    #[error("no reply came in {0:?}; nothing was cancelled on the peer")]
    CallTimedOut(Duration),
    /// A proof could not be pushed: the host could not be reached, or it
    /// answered that it did not take it.
    #[error("the proof was not taken: {0}")]
    PushFailed(String),
}

/// Why a pushed proof was not taken in.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PushError {
    /// This app takes in no pushed proofs
    /// ([`PeerApp::enable_push_intake`]).
    #[error("this app takes in no pushed proofs")]
    NotEnabled,
    /// The proof is not sound, or its signer could not be checked.
    #[error(transparent)]
    Invalid(#[from] VerifyError),
    /// The proof is sound, and its record names no `$type`: there is
    /// nothing to hand it to.
    #[error("the pushed record names no $type")]
    Untyped,
    /// The proof verified and was admitted, and the queue its record
    /// leaves by was full: the record was shed. Push it again.
    #[error("the app has too much waiting to take this in now")]
    Full,
    /// The app was closed.
    #[error("the app is closed")]
    Closed,
}

/// Where an app that takes pushed proofs takes them: a POST of one proof.
pub const PUSH_INTAKE_PATH: &str = "/xrpc/dev.fastatp.repo.pushProof";

/// Whether a pushed proof that has verified is taken in.
///
/// It is asked after the proof verified, so it decides policy and never
/// validity: who may push, which record types, how large. A function from
/// the signer's DID, the record's `$type` and the proof's size in bytes
/// to a `bool` is a policy.
pub trait PushPolicy: Send + Sync {
    /// True to take the record in.
    fn admit(&self, issuer_did: &str, record_type: &str, proof_bytes: usize) -> bool;
}

impl<F> PushPolicy for F
where
    F: Fn(&str, &str, usize) -> bool + Send + Sync,
{
    fn admit(&self, issuer_did: &str, record_type: &str, proof_bytes: usize) -> bool {
        self(issuer_did, record_type, proof_bytes)
    }
}

/// What a [`call`](PeerApp::call) waits for, and how its request is
/// written.
#[derive(Debug, Clone)]
pub struct Call {
    reply_type: String,
    correlation: String,
    collection: Option<String>,
    rkey: Option<String>,
    timeout: Option<Duration>,
}

impl Call {
    /// Wait for a record of `reply_type` whose `context_id` is the
    /// request's.
    pub fn reply(reply_type: impl Into<String>) -> Self {
        Call {
            reply_type: reply_type.into(),
            correlation: "context_id".into(),
            collection: None,
            rkey: None,
            timeout: None,
        }
    }

    /// Read what ties the two together from this field of the request,
    /// in place of `context_id`. The reply still carries it as
    /// `context_id`.
    pub fn correlation(mut self, field: impl Into<String>) -> Self {
        self.correlation = field.into();
        self
    }

    /// Write the request in this collection, in place of the one its
    /// `$type` names.
    pub fn collection(mut self, collection: impl Into<String>) -> Self {
        self.collection = Some(collection.into());
        self
    }

    /// Write the request under this key, in place of a new one.
    pub fn rkey(mut self, rkey: impl Into<String>) -> Self {
        self.rkey = Some(rkey.into());
        self
    }

    /// Stop waiting after this long. It is this app giving up, and
    /// cancels nothing on the peer. Without it the call waits until the
    /// reply comes or the app is closed.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

/// A call waiting for its reply.
struct Waiter {
    /// The peer whose reply it is: nobody else's record answers.
    from: String,
    reply: oneshot::Sender<Envelope>,
}

/// Takes a waiting call off the books when the call is over, however it
/// ends.
struct Waiting<'a> {
    app: &'a Inner,
    key: (String, String),
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        lock(&self.app.waiters).remove(&self.key);
    }
}

/// The settings of a [`PeerApp`], before it is built.
pub struct PeerAppBuilder {
    server: PeerServer,
    resolver: Arc<dyn Resolver>,
    max_concurrency: usize,
    queue_size: usize,
    dedupe: bool,
    dedupe_limit: usize,
    accepted: AcceptedAlgorithms,
    wireguard: Option<Arc<dyn WireGuardInterface>>,
    pinned: BTreeSet<String>,
}

impl PeerAppBuilder {
    /// WireGuard public keys this app never takes off its interface,
    /// whatever its records say: peers that are there for another reason.
    pub fn pinned_peers<K: Into<String>>(
        mut self,
        public_keys: impl IntoIterator<Item = K>,
    ) -> Self {
        self.pinned.extend(public_keys.into_iter().map(Into::into));
        self
    }

    /// The WireGuard interface this app admits and evicts on
    /// ([`PeerApp::admit`], [`PeerApp::evict`]) and adds a channel's peer
    /// to ([`PeerApp::follow_attested`]). Which interface is the
    /// operator's to say: [`WgTool`](crate::authz::WgTool) drives a real
    /// one, [`MemoryWireGuard`](crate::authz::MemoryWireGuard) is for
    /// tests.
    ///
    /// The interface is the enforcement. For the app's own server to tell
    /// an admitted caller from a stranger, build it with
    /// [`PeerServerBuilder::tunnel_callers`](crate::server::PeerServerBuilder::tunnel_callers).
    pub fn wireguard(mut self, interface: impl WireGuardInterface + 'static) -> Self {
        self.wireguard = Some(Arc::new(interface));
        self
    }

    /// The record-signing algorithms this peer accepts from the peers it
    /// follows, in place of the default, which is what atproto verifies
    /// (ADR 0009). A peer whose own pen is post-quantum still accepts only
    /// what it is told to here.
    pub fn accepting(mut self, algorithms: AcceptedAlgorithms) -> Self {
        self.accepted = algorithms;
        self
    }

    /// The most handler calls running at once, across every peer
    /// followed; 32 unless set. Handlers registered with
    /// [`PeerApp::on_ordered`] run one at a time per producer besides.
    pub fn max_concurrency(mut self, calls: usize) -> Self {
        self.max_concurrency = calls.max(1);
        self
    }

    /// How many verified records may wait for a handler, per producer;
    /// 256 unless set. When the queue is full a record is dropped and
    /// logged, never held: the mirror still has it.
    pub fn queue_size(mut self, records: usize) -> Self {
        self.queue_size = records.max(1);
        self
    }

    /// Whether a record already handed to a handler is skipped when it
    /// comes again, by its CID; on unless set. What was seen is kept in
    /// memory and forgotten when the process ends.
    pub fn dedupe(mut self, dedupe: bool) -> Self {
        self.dedupe = dedupe;
        self
    }

    /// How many record CIDs are remembered for [`dedupe`](Self::dedupe);
    /// 100,000 unless set.
    pub fn dedupe_limit(mut self, records: usize) -> Self {
        self.dedupe_limit = records.max(1);
        self
    }

    /// Build the app.
    pub fn build(self) -> PeerApp {
        PeerApp {
            inner: Arc::new(Inner {
                server: self.server,
                resolver: self.resolver,
                handlers: RwLock::new(HashMap::new()),
                wireguard: self.wireguard,
                pinned: self.pinned,
                attested: Mutex::new(BTreeMap::new()),
                advertised: Mutex::new(BTreeMap::new()),
                on_refusal: RwLock::new(HashMap::new()),
                on_deprecated_key: RwLock::new(HashMap::new()),
                waiters: Mutex::new(HashMap::new()),
                push: RwLock::new(None),
                on_follow_ended: RwLock::new(None),
                on_dropped: RwLock::new(None),
                followed: Mutex::new(Followed::default()),
                seen: Mutex::new(Recent::new(self.dedupe_limit)),
                permits: Arc::new(Semaphore::new(self.max_concurrency)),
                queue_size: self.queue_size,
                dedupe: self.dedupe,
                accepted: self.accepted,
                next_follow: AtomicU64::new(0),
            }),
        }
    }
}

struct Inner {
    server: PeerServer,
    resolver: Arc<dyn Resolver>,
    handlers: RwLock<HashMap<String, Registration>>,
    wireguard: Option<Arc<dyn WireGuardInterface>>,
    /// Keys the app never takes off its interface.
    pinned: BTreeSet<String>,
    /// The key of each attested peer this app follows, by the DID
    /// followed.
    attested: Mutex<BTreeMap<String, String>>,
    /// The lexicon documents to publish, by NSID.
    advertised: Mutex<BTreeMap<&'static str, Value>>,
    on_refusal: RwLock<HashMap<Refusal, Arc<dyn RefusalHandler>>>,
    on_deprecated_key: RwLock<HashMap<Seen, Arc<dyn DeprecatedKeyHandler>>>,
    /// The calls waiting, by the reply's type and what ties it to its
    /// request.
    waiters: Mutex<HashMap<(String, String), Waiter>>,
    /// Set when the app takes pushed proofs: the policy, if it has one.
    push: RwLock<Option<Option<Arc<dyn PushPolicy>>>>,
    on_follow_ended: RwLock<Option<Arc<dyn FollowEndedHandler>>>,
    on_dropped: RwLock<Option<Arc<dyn DroppedHandler>>>,
    followed: Mutex<Followed>,
    seen: Mutex<Recent>,
    permits: Arc<Semaphore>,
    queue_size: usize,
    dedupe: bool,
    accepted: AcceptedAlgorithms,
    next_follow: AtomicU64,
}

impl Inner {
    /// Ask the builder's handler for the place `key` was seen. True, the
    /// default, when there is none or it panics.
    async fn ask_deprecated_key(&self, key: &DeprecatedKey) -> bool {
        let handler = self
            .on_deprecated_key
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&key.seen)
            .cloned();
        let Some(handler) = handler else {
            return true;
        };
        match AssertUnwindSafe(async { handler.admit(key).await })
            .catch_unwind()
            .await
        {
            Ok(answer) => answer,
            Err(_) => {
                log::error!(
                    "the deprecated-key handler panicked for {}; admitting, the default",
                    key.did
                );
                true
            }
        }
    }

    /// Hand a verified record to the call waiting for it, if one is.
    /// Only the peer that was called answers: a record of the same type
    /// and the same `context_id` from anyone else is not the reply.
    fn answer(&self, envelope: &Envelope) {
        let (Some(record_type), Some(correlation)) =
            (envelope.record_type(), envelope.context_id())
        else {
            return;
        };
        let key = (record_type.to_owned(), correlation.to_owned());
        let mut waiters = lock(&self.waiters);
        if waiters
            .get(&key)
            .is_some_and(|waiter| waiter.from == envelope.issuer_did)
        {
            if let Some(waiter) = waiters.remove(&key) {
                // the caller gave up at this moment: nobody to tell
                let _ = waiter.reply.send(envelope.clone());
            }
        }
    }

    /// Tell the builder a verified record was shed.
    async fn tell_dropped(&self, dropped: &Envelope) {
        let handler = self
            .on_dropped
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(handler) = handler else {
            return;
        };
        if AssertUnwindSafe(async { handler.dropped(dropped).await })
            .catch_unwind()
            .await
            .is_err()
        {
            log::error!(
                "the dropped-record handler panicked for {} {}; nothing else changes",
                dropped.collection,
                dropped.rkey
            );
        }
    }

    /// The reconciler over this app's repo and interface, if it has an
    /// interface.
    fn reconciler(&self) -> Option<Reconciler> {
        let interface = self.wireguard.clone()?;
        let attested: BTreeSet<String> = lock(&self.attested).values().cloned().collect();
        Some(
            Reconciler::shared(self.server.primary(), interface, self.resolver.clone())
                .pinned(self.pinned.iter().cloned())
                .pinned(attested),
        )
    }

    /// The follow of `did` is over: if it was an attested peer's, its key
    /// comes off the interface, unless something else still explains it.
    ///
    /// The caller holds the primary repo's authz lock, and took the
    /// follow off the books under it: a grant, a revoke, a reconcile and
    /// another attested follow each see the follow there with its peer,
    /// or gone with it.
    async fn let_go_attested(&self, did: &str) {
        let Some(key) = lock(&self.attested).remove(did) else {
            return;
        };
        // made after the removal, so the key is no longer pinned by it
        let Some(reconciler) = self.reconciler() else {
            return;
        };
        if let Err(left) = reconciler.forget(&key).await {
            log::error!("the peer of a follow that ended is still on the interface: {left}");
        }
    }
}

impl Drop for Inner {
    /// The last handle on the app is gone without a `close`: stop what
    /// it started, since nothing can reach it to stop it later.
    fn drop(&mut self) {
        let followed = self
            .followed
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for follow in followed.live.values() {
            follow.stop.notify_one();
            follow.worker.abort();
        }
        for worker in &followed.draining {
            worker.abort();
        }
        if let Some((_, worker)) = &followed.pushed {
            worker.abort();
        }
    }
}

/// The follows that are running, and the handler queues still draining
/// after theirs ended.
#[derive(Default)]
struct Followed {
    closed: bool,
    live: HashMap<String, Follow>,
    draining: Vec<AbortHandle>,
    /// The queue pushed records leave by and its worker, once one came.
    pushed: Option<(mpsc::Sender<Envelope>, AbortHandle)>,
}

struct Follow {
    id: u64,
    stop: Arc<Notify>,
    ingest: JoinHandle<()>,
    worker: AbortHandle,
}

/// The CIDs of the records most recently handed on.
struct Recent {
    limit: usize,
    order: VecDeque<Vec<u8>>,
    held: HashSet<Vec<u8>>,
}

impl Recent {
    fn new(limit: usize) -> Self {
        Recent {
            limit,
            order: VecDeque::new(),
            held: HashSet::new(),
        }
    }

    /// Whether `cid` is new; it is remembered either way.
    fn first_sight(&mut self, cid: &Cid) -> bool {
        let key = cid.to_bytes();
        if !self.held.insert(key.clone()) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > self.limit {
            if let Some(oldest) = self.order.pop_front() {
                self.held.remove(&oldest);
            }
        }
        true
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // a handler that panicked while holding nothing of ours cannot have
    // left this state half-written
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One DID's peer server, the peers it follows and the handlers their
/// records go to. Cloning it gives another handle on the same app, which
/// is how a handler holds the app it replies through.
#[derive(Clone)]
pub struct PeerApp {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for PeerApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerApp")
            .field("did", &self.did())
            .field("following", &self.following())
            .finish_non_exhaustive()
    }
}

impl PeerApp {
    /// An app over `server`, with `resolver` to find the documents of the
    /// peers it follows.
    pub fn new(server: PeerServer, resolver: impl Resolver + 'static) -> Self {
        Self::builder(server, resolver).build()
    }

    /// An app whose queues and limits are set before it is built.
    pub fn builder(server: PeerServer, resolver: impl Resolver + 'static) -> PeerAppBuilder {
        PeerAppBuilder {
            server,
            resolver: Arc::new(resolver),
            max_concurrency: 32,
            queue_size: 256,
            dedupe: true,
            dedupe_limit: 100_000,
            accepted: AcceptedAlgorithms::default(),
            wireguard: None,
            pinned: BTreeSet::new(),
        }
    }

    /// The DID this app writes as.
    pub fn did(&self) -> String {
        self.inner.server.primary().did().to_owned()
    }

    /// The server this app writes through: its sync routes and firehose
    /// are what other peers follow.
    pub fn server(&self) -> &PeerServer {
        &self.inner.server
    }

    // --- registration ---------------------------------------------------

    /// Hand verified records whose `$type` is `record_type` to
    /// `handler`. Calls run side by side, up to the app's limit. A later
    /// registration for the same type replaces the earlier one.
    ///
    /// Only what verified is handed on, and two things keep a verified
    /// record from a handler: it was handed on before (see
    /// [`PeerAppBuilder::dedupe`]), or the handler queue was full (see
    /// [`PeerAppBuilder::queue_size`]). The mirror holds it either way.
    pub fn on<F, Fut>(&self, record_type: impl Into<String>, handler: F)
    where
        F: Fn(Envelope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HandlerResult> + Send + 'static,
    {
        self.register(record_type.into(), handler, false);
    }

    /// As [`on`](Self::on), with each producer's records handled one at
    /// a time in the order that producer committed them. Records that
    /// arrive by a checkpoint (after a gap, or a `#sync`) come in the
    /// order of their paths: a repo fetched whole says what it holds,
    /// not in what order it was written.
    pub fn on_ordered<F, Fut>(&self, record_type: impl Into<String>, handler: F)
    where
        F: Fn(Envelope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HandlerResult> + Send + 'static,
    {
        self.register(record_type.into(), handler, true);
    }

    /// Hand verified records of the record type `L` to `handler`, each as
    /// the type itself, beside the envelope it came in. The handler's
    /// first argument says which type:
    ///
    /// ```no_run
    /// # #[cfg(feature = "derive")]
    /// # mod example {
    /// # use fastatp::app::{Envelope, PeerApp};
    /// use fastatp::lexicon::Lexicon;
    ///
    /// #[derive(Lexicon)]
    /// #[lexicon(nsid = "com.example.note")]
    /// struct Note {
    ///     #[lexicon(max_graphemes = 300)]
    ///     text: String,
    /// }
    ///
    /// # fn register(app: &PeerApp) {
    /// app.on_record(|note: Note, mail: Envelope| async move {
    ///     println!("{} wrote {}", mail.issuer_did, note.text);
    ///     Ok(())
    /// });
    /// # }
    /// # }
    /// ```
    ///
    /// It is [`on`](Self::on) for `L::NSID`, with one more thing kept
    /// from the handler: a record that verified but that `L`'s lexicon
    /// refuses. A signature says who wrote a record, not that it is
    /// well formed. Such a record is passed over without a word, as one
    /// of a type nobody registered for is; the mirror holds it either
    /// way.
    pub fn on_record<L, F, Fut>(&self, handler: F)
    where
        L: Lexicon + Send + 'static,
        F: Fn(L, Envelope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HandlerResult> + Send + 'static,
    {
        self.register(L::NSID.to_owned(), typed(handler), false);
    }

    /// As [`on_record`](Self::on_record), with each producer's records
    /// handled one at a time in the order that producer committed them
    /// (see [`on_ordered`](Self::on_ordered)).
    pub fn on_record_ordered<L, F, Fut>(&self, handler: F)
    where
        L: Lexicon + Send + 'static,
        F: Fn(L, Envelope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HandlerResult> + Send + 'static,
    {
        self.register(L::NSID.to_owned(), typed(handler), true);
    }

    /// Choose to publish `L`'s lexicon document: the next
    /// [`publish_schemas`](Self::publish_schemas) writes it. Nothing is
    /// published that was not chosen here, one type at a time.
    pub fn advertise<L: Lexicon>(&self) {
        lock(&self.inner.advertised).insert(L::NSID, L::lexicon_doc());
    }

    /// Write the lexicon document of every advertised type into this
    /// app's repo, as atproto publishes a lexicon: a
    /// `com.atproto.lexicon.schema` record whose key is the lexicon's
    /// NSID. Publishing again replaces the record. Gives the documents,
    /// so they can be handed on some other way too.
    ///
    /// Publishing puts the document where a reader of this repo finds
    /// it. Proving that this repo speaks for the NSID's domain is DNS's
    /// part, and the operator's to set up.
    pub async fn publish_schemas(&self) -> Result<Vec<Value>, AppError> {
        let documents: Vec<_> = lock(&self.inner.advertised)
            .iter()
            .map(|(nsid, document)| (*nsid, document.clone()))
            .collect();
        let mut published = Vec::new();
        for (nsid, document) in documents {
            let mut record = document.clone();
            if let Value::Map(fields) = &mut record {
                fields.push(("$type".to_owned(), Value::from(SCHEMA_COLLECTION)));
            }
            self.emit(SCHEMA_COLLECTION, nsid, record).await?;
            published.push(document);
        }
        Ok(published)
    }

    fn register<F, Fut>(&self, record_type: String, handler: F, ordered: bool)
    where
        F: Fn(Envelope) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HandlerResult> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |envelope| Box::pin(handler(envelope)));
        let registration = Registration { handler, ordered };
        self.inner
            .handlers
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(record_type, registration);
    }

    /// Decide what follows when a followed peer's event is refused for
    /// the reason `kind` names. Without a handler a gap is closed by
    /// fetching the producer's repo and anything else is dropped
    /// ([`Refusal::default_next`]).
    ///
    /// [`Refusal::AlgorithmNotAccepted`] is worth a handler of its own:
    /// the producer's document offers no signing key of an algorithm
    /// this app has chosen to accept, so every commit from it is refused
    /// the same way until that changes, and by default each is dropped
    /// and the follow goes on hearing nothing.
    ///
    /// Two kinds are not about an event this app refused:
    ///
    /// - [`Refusal::ProducerError`]: the producer sent its own error in
    ///   place of an event (`FutureCursor`, `ConsumerTooSlow`), or a
    ///   frame too large to read. Its repo is fetched by default; the
    ///   answers are [`Next::Recover`] and [`Next::Unfollow`], since
    ///   there is no event to ignore.
    ///   [`MirrorError::producer_error`] gives the producer's error name.
    /// - [`Refusal::RecoveryFailed`]: a recovery did not work. The repo
    ///   could not be fetched, the frame source has no way to fetch one,
    ///   or what was fetched did not verify. The copy held stays as it
    ///   was, and by default nothing more is done. [`Next::Recover`]
    ///   tries once more, and the handler is asked again if that fails
    ///   too, so a handler that always answers it should wait first.
    ///
    /// A handler decides policy, never validity: every answer leaves the
    /// event refused. It is told of one refusal at the time it happens,
    /// and the app keeps no record of earlier ones. A builder who wants
    /// to act on a run of them keeps that count. A handler that panics,
    /// or answers what its kind does not take ([`Refusal::answers`]),
    /// gets the default.
    ///
    /// ```no_run
    /// # use fastatp::app::PeerApp;
    /// use fastatp::policy::{Next, Refusal, Refused};
    /// # fn register(app: &PeerApp) {
    /// // let go of a producer that dropped this app for being slow
    /// app.on_refusal(Refusal::ProducerError, |refused: &Refused<'_>| {
    ///     match refused.error.producer_error() {
    ///         Some(("ConsumerTooSlow", _)) => Next::Unfollow,
    ///         _ => Next::Recover,
    ///     }
    /// });
    /// # }
    /// ```
    pub fn on_refusal(&self, kind: Refusal, handler: impl RefusalHandler + 'static) {
        self.inner
            .on_refusal
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(kind, Arc::new(handler));
    }

    /// Decide whether a peer whose signing key is of a deprecated type is
    /// still listened to. `seen` is where the key proved itself:
    /// [`Seen::Commit`], on a followed peer's commit, or
    /// [`Seen::PushedProof`], on a proof pushed to this app
    /// ([`enable_push_intake`](Self::enable_push_intake)). Each place has
    /// its own handler. An app is never knocked on, so it answers
    /// [`AppError::NotSeenHere`] for [`Seen::Knock`].
    ///
    /// The handler is asked once the commit or the proof has verified and
    /// before anything is done with it. A deprecated key is still a valid
    /// key: without a handler the record is taken, and the handler exists
    /// so a builder can be stricter. A commit it refuses becomes a
    /// [`Refusal::DeprecatedKey`] refusal, and a pushed proof it refuses
    /// is answered as one the policy turned away. It applies to follows
    /// already running as well as later ones.
    pub fn on_deprecated_key(
        &self,
        seen: Seen,
        handler: impl DeprecatedKeyHandler + 'static,
    ) -> Result<(), AppError> {
        if !matches!(seen, Seen::Commit | Seen::PushedProof) {
            return Err(AppError::NotSeenHere(seen));
        }
        self.inner
            .on_deprecated_key
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(seen, Arc::new(handler));
        Ok(())
    }

    /// Be told when a follow ends without this app asking it to.
    ///
    /// A follow is a task, so nothing returns or fails when it stops.
    /// The handler is given the producer and the cause:
    /// [`Ended::Closed`] when the producer closed its firehose,
    /// [`Ended::Failed`] with the error when the source failed in a way
    /// it does not retry. A dropped connection the source reconnects is
    /// not an ending.
    ///
    /// By the time the handler runs the app has let go of the follow, so
    /// [`follow`](Self::follow) on the same producer starts a new one. It
    /// is not called for an ending the builder chose:
    /// [`unfollow`](Self::unfollow), [`close`](Self::close), or a
    /// [`Next::Unfollow`] from a refusal handler.
    ///
    /// ```no_run
    /// # use fastatp::app::PeerApp;
    /// use fastatp::policy::{Ended, FollowEnded};
    /// # fn register(app: &PeerApp) {
    /// app.on_follow_ended(|ended: &FollowEnded| {
    ///     if ended.cause == Ended::Closed {
    ///         eprintln!("{} closed its firehose", ended.did);
    ///     }
    /// });
    /// # }
    /// ```
    ///
    /// It is a notification: there is nothing to answer, and a handler
    /// that panics is logged. Registering again replaces the handler.
    pub fn on_follow_ended(&self, handler: impl FollowEndedHandler + 'static) {
        *self
            .inner
            .on_follow_ended
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(handler));
    }

    /// Be told when a verified record is dropped before its handler ran.
    ///
    /// Verified records wait for their handlers in a queue per producer
    /// ([`PeerAppBuilder::queue_size`]). When it is full the next record
    /// is dropped, so a slow handler cannot make the app grow without
    /// bound. The handler here is given that record's [`Envelope`]: the
    /// record itself, verified, with who signed it and where it lives. It
    /// is given every record shed, whether or not a handler is registered
    /// for its type.
    ///
    /// It reports a loss and promises nothing more. It does not make
    /// delivery at-least-once: a record seen before is still skipped when
    /// [`dedupe`](PeerAppBuilder::dedupe) is on. The follow waits while
    /// the handler runs, so keep it short.
    ///
    /// ```no_run
    /// # use fastatp::app::{Envelope, PeerApp};
    /// # fn register(app: &PeerApp, later: std::sync::mpsc::Sender<Envelope>) {
    /// app.on_dropped(move |shed: &Envelope| {
    ///     let _ = later.send(shed.clone());
    /// });
    /// # }
    /// ```
    ///
    /// It is a notification: there is nothing to answer, and a handler
    /// that panics is logged. Registering again replaces the handler.
    pub fn on_dropped(&self, handler: impl DroppedHandler + 'static) {
        *self
            .inner
            .on_dropped
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(handler));
    }

    // --- producing ------------------------------------------------------

    /// Write a record into this app's repo and announce it on the
    /// firehose. None means another writer on the same storage had
    /// already made exactly this change.
    pub async fn emit(
        &self,
        collection: &str,
        rkey: &str,
        record: Value,
    ) -> Result<Option<CommitEvent>, AppError> {
        let primary = self.inner.server.primary();
        Ok(primary.put_record(collection, rkey, record).await?)
    }

    // --- admission ------------------------------------------------------

    /// The reconciler behind [`admit`](Self::admit) and
    /// [`evict`](Self::evict): capabilities in this app's repo, enforced
    /// on its WireGuard interface. Call its
    /// [`reconcile`](Reconciler::reconcile) on a timer of your own for
    /// grants that expire to be ended when they do.
    ///
    /// It never removes a key the app was built to keep
    /// ([`PeerAppBuilder::pinned_peers`]) or the peer of an attestation
    /// the app is following: no capability in this repo explains either,
    /// and a reconcile would otherwise take them off the interface. The
    /// attested peer is kept for as long as the follow lasts, and no
    /// longer: see [`follow_attested`](Self::follow_attested).
    pub fn reconciler(&self) -> Result<Reconciler, AppError> {
        self.inner.reconciler().ok_or(AppError::NoWireGuard)
    }

    /// Let `did` reach this app: sign a capability into this app's repo,
    /// then add its WireGuard key to the interface. The record is the
    /// authorization and there is no token: `did` is admitted for as long
    /// as the record is there and has not expired. See
    /// [`Reconciler::grant`].
    pub async fn admit(&self, did: &str, grant: Grant) -> Result<(String, Capability), AppError> {
        Ok(self.reconciler()?.grant(did, grant).await?)
    }

    /// Cut `did` off: delete its capability, leaving a signed revocation
    /// that says so, then take its key off the interface. Gives the
    /// revocation, or `None` when `did` held no live grant. See
    /// [`Reconciler::revoke`].
    pub async fn evict(&self, did: &str) -> Result<Option<Revocation>, AppError> {
        Ok(self.reconciler()?.revoke(did, "revoked").await?)
    }

    /// Publish `attestation` in this app's repo, under a new key, and
    /// give the key. The app's signature over it is what ties the repo it
    /// points at to this app: nobody else can write one in this repo.
    pub async fn attest(&self, attestation: &Attestation) -> Result<String, AppError> {
        let rkey = fastatp_core::tid::generate_tid();
        self.emit(ATTESTATION_COLLECTION, &rkey, attestation.to_value())
            .await?;
        Ok(rkey)
    }

    /// Reach the repo an attestation points at and follow it, reading its
    /// firehose from `source`. Gives the DID now followed.
    ///
    /// The attested peer's key is added to this app's WireGuard interface
    /// first, so it can be reached, and taken off again if the follow
    /// does not open. An app built without an interface adds nothing and
    /// goes on, for a source that needs no tunnel. An attestation whose
    /// time has passed is refused.
    ///
    /// The peer is on the interface for as long as the follow lasts.
    /// When it ends ([`unfollow`](Self::unfollow), [`close`](Self::close),
    /// or the firehose ending) the key comes off again, unless a live
    /// capability in this app's repo names it or the app was built to
    /// keep it. The attestation's expiry is asked once, here: a follow
    /// that is open when it passes stays open.
    ///
    /// Whose word the attestation is, is the caller's to know. One read
    /// from a record a handler was given ([`Envelope::issuer_did`] signed
    /// it) is that peer's word. One built from anything else is nobody's,
    /// and following it puts a key of somebody's choosing on the
    /// interface. Adding a key lets its holder reach this machine over
    /// the tunnel; it opens no gated repo, which still takes a capability.
    pub async fn follow_attested(
        &self,
        attestation: &Attestation,
        source: impl FrameSource + 'static,
    ) -> Result<String, AppError> {
        let peer = self.attested_peer(attestation)?;
        self.follow_reached(attestation, &peer, source).await
    }

    /// As [`follow_attested`](Self::follow_attested), over a WebSocket,
    /// from the first event the firehose still holds. With no `url`, the
    /// firehose is the one at the host the attestation names.
    pub async fn follow_attested_url(
        &self,
        attestation: &Attestation,
        url: Option<&str>,
    ) -> Result<String, AppError> {
        // everything that can be refused is, before the interface changes
        let peer = self.attested_peer(attestation)?;
        let url = match (url, &peer.endpoint) {
            (Some(url), _) => url.to_owned(),
            (None, Some(host)) => format!("ws://{host}{FIREHOSE_PATH}"),
            (None, None) => return Err(AppError::NoEndpoint(attestation.context_id.clone())),
        };
        // the host may serve several repos: say which
        let joiner = if url.contains('?') { '&' } else { '?' };
        let url = format!("{url}{joiner}did={}", attestation.ephemeral_did);
        let source = WebSocketSource::new(url).start_cursor(0);
        self.follow_reached(attestation, &peer, source).await
    }

    /// The peer an attestation points at, if the attestation is still
    /// good. Changes nothing.
    fn attested_peer(&self, attestation: &Attestation) -> Result<WireGuardPeer, AppError> {
        if attestation.is_expired(now_micros()) {
            return Err(AppError::AttestationExpired(attestation.context_id.clone()));
        }
        Ok(attestation.peer()?)
    }

    /// Add `peer` to the interface, if this app has one, and follow the
    /// attested repo. If the follow does not open, the interface is put
    /// back as it was: a peer this call added is removed, and one that
    /// was already there gets back the addresses it had.
    async fn follow_reached(
        &self,
        attestation: &Attestation,
        peer: &WireGuardPeer,
        source: impl FrameSource + 'static,
    ) -> Result<String, AppError> {
        let did = &attestation.ephemeral_did;
        let writer = self.inner.server.primary();
        // what the interface held for this key before, if anything, and
        // the peer this DID was followed by before, if any
        let mut before = None;
        let was;
        {
            let _one_at_a_time = writer.authz_lock().await;
            // already followed: nothing opens, so nothing changes
            if lock(&self.inner.followed).live.contains_key(did) {
                return Ok(did.clone());
            }
            if let Some(interface) = &self.inner.wireguard {
                let allowed_ips = peer.allowed_ips().map_err(AuthzError::from)?;
                before = interface.peers()?.remove(&peer.public_key);
                interface.add_peer(&peer.public_key, &allowed_ips)?;
            }
            // kept through a reconcile: no capability here explains it
            was = lock(&self.inner.attested).insert(did.clone(), peer.public_key.clone());
        }
        if let Err(error) = self.follow(did, source).await {
            let _one_at_a_time = writer.authz_lock().await;
            {
                let mut attested = lock(&self.inner.attested);
                match was {
                    Some(key) => attested.insert(did.clone(), key),
                    None => attested.remove(did),
                };
            }
            if let Some(interface) = &self.inner.wireguard {
                let undone = match &before {
                    Some(allowed_ips) => interface.add_peer(&peer.public_key, allowed_ips),
                    None => interface.remove_peer(&peer.public_key),
                };
                if let Err(left) = undone {
                    log::error!("a peer changed for a follow that failed is still so: {left}");
                }
            }
            return Err(error);
        }
        Ok(attestation.ephemeral_did.clone())
    }

    // --- following ------------------------------------------------------

    /// Follow `producer_did` on the firehose at `url`, over a WebSocket.
    /// See [`follow`](Self::follow).
    pub async fn follow_url(
        &self,
        producer_did: &str,
        url: impl Into<String>,
    ) -> Result<(), AppError> {
        self.follow(producer_did, WebSocketSource::new(url)).await
    }

    /// Follow `producer_did`, reading its firehose from `source`.
    ///
    /// When this answers, the subscription is open: a record the
    /// producer writes afterwards is not missed. Following a producer
    /// that is already followed does nothing, and `source` is dropped
    /// unopened.
    pub async fn follow(
        &self,
        producer_did: &str,
        source: impl FrameSource + 'static,
    ) -> Result<(), AppError> {
        {
            let followed = lock(&self.inner.followed);
            if followed.closed {
                return Err(AppError::Closed);
            }
            if followed.live.contains_key(producer_did) {
                return Ok(());
            }
        }
        let mut source: Box<dyn FrameSource> = Box::new(source);
        source.open().await?;

        let mirror = RepoMirror::new(producer_did, self.inner.resolver.clone())
            .accepting(self.inner.accepted.clone())
            // asked through the app at that moment, so a handler
            // registered after the follow began still counts
            .on_deprecated_key(AskApp(Arc::downgrade(&self.inner)));
        let id = self.inner.next_follow.fetch_add(1, Ordering::Relaxed);
        let stop = Arc::new(Notify::new());
        let (queue, waiting) = mpsc::channel(self.inner.queue_size);

        let following = Following {
            app: Arc::downgrade(&self.inner),
            id,
            did: producer_did.to_owned(),
            source,
            mirror,
            queue,
            stop: stop.clone(),
        };
        // the lock is held across both spawns: the follow is on the books
        // before its task can ask to be taken off them
        let lost = {
            let mut followed = lock(&self.inner.followed);
            if followed.closed || followed.live.contains_key(producer_did) {
                Some((following, followed.closed))
            } else {
                let worker =
                    tokio::spawn(work(Arc::downgrade(&self.inner), waiting)).abort_handle();
                let ingest = tokio::spawn(following.run());
                followed.live.insert(
                    producer_did.to_owned(),
                    Follow {
                        id,
                        stop,
                        ingest,
                        worker,
                    },
                );
                None
            }
        };
        match lost {
            None => Ok(()),
            // a close, or another follow of the same producer, got there
            // first
            Some((mut following, closed)) => {
                following.source.close().await;
                if closed {
                    Err(AppError::Closed)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Stop following `producer_did`. Records already verified and
    /// waiting for a handler are still handled.
    pub async fn unfollow(&self, producer_did: &str) {
        let follow = {
            let writer = self.inner.server.primary();
            let _one_at_a_time = writer.authz_lock().await;
            let follow = {
                let mut followed = lock(&self.inner.followed);
                let follow = followed.live.remove(producer_did);
                if let Some(follow) = &follow {
                    followed.draining.retain(|worker| !worker.is_finished());
                    followed.draining.push(follow.worker.clone());
                }
                follow
            };
            self.inner.let_go_attested(producer_did).await;
            follow
        };
        if let Some(follow) = follow {
            follow.stop.notify_one();
            // the task closes its source on the way out
            let _ = follow.ingest.await;
        }
    }

    /// The DIDs this app is following.
    pub fn following(&self) -> Vec<String> {
        let mut dids: Vec<String> = lock(&self.inner.followed).live.keys().cloned().collect();
        dids.sort();
        dids
    }

    /// Stop every follow and every handler call. The server is left as
    /// it is: what serves it is the application's to stop.
    pub async fn close(&self) {
        let (follows, draining) = {
            let writer = self.inner.server.primary();
            let _one_at_a_time = writer.authz_lock().await;
            let (follows, draining) = {
                let mut followed = lock(&self.inner.followed);
                followed.closed = true;
                let follows: Vec<(String, Follow)> = followed.live.drain().collect();
                let mut draining = std::mem::take(&mut followed.draining);
                draining.extend(followed.pushed.take().map(|(_, worker)| worker));
                (follows, draining)
            };
            for (did, _) in &follows {
                self.inner.let_go_attested(did).await;
            }
            (follows, draining)
        };
        for (_, follow) in follows {
            follow.stop.notify_one();
            let _ = follow.ingest.await;
            follow.worker.abort();
        }
        for worker in draining {
            worker.abort();
        }
        // a call still waiting is told the app closed
        lock(&self.inner.waiters).clear();
    }

    // --- request and reply ----------------------------------------------

    /// Write `request` in this app's repo and wait for the record of
    /// `peer_did`'s that answers it: the first of [`Call::reply`]'s type
    /// whose `context_id` is the request's.
    ///
    /// Nothing is called on the peer and no connection is held for the
    /// answer. The request is a signed record the peer reads off this
    /// app's firehose if it follows it, and the reply is a signed record
    /// in the peer's repo, verified like any other before this returns
    /// it. The peer is followed on `source` before the request is
    /// written, so a quick reply is not missed; if it is followed already
    /// `source` is dropped unopened. A handler registered for the reply's
    /// type is called with it as well.
    ///
    /// Only `peer_did`'s record answers. Another followed peer that
    /// writes the same type with the same `context_id` is not the reply.
    pub async fn call(
        &self,
        peer_did: &str,
        request: Value,
        source: impl FrameSource + 'static,
        call: Call,
    ) -> Result<Envelope, AppError> {
        let correlation = request
            .get(&call.correlation)
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::NoCorrelation(call.correlation.clone()))?
            .to_owned();
        let collection = match &call.collection {
            Some(collection) => collection.clone(),
            None => request
                .get("$type")
                .and_then(Value::as_str)
                .ok_or(AppError::Untyped)?
                .to_owned(),
        };
        let rkey = call
            .rkey
            .clone()
            .unwrap_or_else(fastatp_core::tid::generate_tid);

        // following before the request goes out
        self.follow(peer_did, source).await?;

        let key = (call.reply_type.clone(), correlation);
        let (reply, waiting) = oneshot::channel();
        {
            let mut waiters = lock(&self.inner.waiters);
            if waiters.contains_key(&key) {
                return Err(AppError::CallPending {
                    reply_type: key.0,
                    correlation: key.1,
                });
            }
            let from = peer_did.to_owned();
            waiters.insert(key.clone(), Waiter { from, reply });
        }
        // off the books however this ends: answered, timed out, dropped
        let _waiting = Waiting {
            app: &self.inner,
            key,
        };
        self.emit(&collection, &rkey, request).await?;
        let answered = match call.timeout {
            Some(limit) => tokio::time::timeout(limit, waiting)
                .await
                .map_err(|_| AppError::CallTimedOut(limit))?,
            None => waiting.await,
        };
        // the sender goes only when the app closes
        answered.map_err(|_| AppError::Closed)
    }

    /// As [`call`](Self::call), following the peer on the firehose at
    /// `url`, over a WebSocket.
    pub async fn call_url(
        &self,
        peer_did: &str,
        request: Value,
        url: impl Into<String>,
        call: Call,
    ) -> Result<Envelope, AppError> {
        self.call(peer_did, request, WebSocketSource::new(url), call)
            .await
    }

    // --- push intake ----------------------------------------------------

    /// Take in record proofs pushed to this app, every one that verifies.
    /// See [`enable_push_intake_with`](Self::enable_push_intake_with).
    pub fn enable_push_intake(&self) {
        *self
            .inner
            .push
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(None);
    }

    /// Take in record proofs pushed to this app, those `policy` admits.
    ///
    /// This is how a peer that hosts nothing (a `did:key` with one record
    /// to post) reaches an app that would otherwise have to follow it: it
    /// pushes one proof ([`Repo::prove`](crate::repo::Repo::prove)). The
    /// proof is verified as any proof is, against its signer's DID, and
    /// the record then goes to the same handlers a followed peer's would.
    /// It is off unless this is called: a private peer never calls it,
    /// and [`handle`](Self::handle) then answers a push as it answers any
    /// path it does not serve.
    ///
    /// `policy` is asked after the proof verified, and after the handler
    /// for a deprecated key if the signer's is one: it decides who may
    /// push and what, never whether a proof is sound.
    pub fn enable_push_intake_with(&self, policy: impl PushPolicy + 'static) {
        *self
            .inner
            .push
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Some(Arc::new(policy)));
    }

    /// Take in one pushed proof. True when its record was handed on,
    /// false when the proof is sound and the policy, or the handler for
    /// a deprecated key ([`Seen::PushedProof`]), turned it away. A proof
    /// that does not verify is an error.
    pub async fn take_pushed(&self, pushed: &[u8]) -> Result<bool, PushError> {
        let policy = self
            .inner
            .push
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .ok_or(PushError::NotEnabled)?;
        // the gate: nothing below runs for a proof that does not verify
        let expect = Expect::any().accepting(&self.inner.accepted);
        let (verified, algorithm) =
            proof::verify_detailed(pushed, &*self.inner.resolver, expect).await?;
        let record_type = verified
            .record
            .get("$type")
            .and_then(Value::as_str)
            .ok_or(PushError::Untyped)?
            .to_owned();
        // the key proved itself; if its type is on the way out, say so
        // and let the builder refuse it
        if let Some(successor) = algorithm.deprecated_successor() {
            log::warn!(
                "{}: proof signed with a {} key, which is deprecated; its owner should rotate \
                 to {}",
                verified.did,
                algorithm.name(),
                successor.name()
            );
            let seen = DeprecatedKey {
                seen: Seen::PushedProof,
                did: verified.did.clone(),
                algorithm,
                successor,
            };
            if !self.inner.ask_deprecated_key(&seen).await {
                return Ok(false);
            }
        }
        if let Some(policy) = policy {
            if !policy.admit(&verified.did, &record_type, pushed.len()) {
                return Ok(false);
            }
        }
        let envelope = Envelope {
            issuer_did: verified.did,
            record_cid: verified.record_cid,
            received_at: now_iso(),
            record: verified.record,
            collection: verified.collection,
            rkey: verified.rkey,
        };
        let queue = {
            let mut followed = lock(&self.inner.followed);
            if followed.closed {
                return Err(PushError::Closed);
            }
            match &followed.pushed {
                Some((queue, _)) => queue.clone(),
                None => {
                    let (queue, waiting) = mpsc::channel(self.inner.queue_size);
                    let worker =
                        tokio::spawn(work(Arc::downgrade(&self.inner), waiting)).abort_handle();
                    followed.pushed = Some((queue.clone(), worker));
                    queue
                }
            }
        };
        self.inner.answer(&envelope);
        match queue.try_send(envelope) {
            Ok(()) => Ok(true),
            // shed, never grow without bound, and say so: to the builder,
            // and to the pusher, who can push it again
            Err(mpsc::error::TrySendError::Full(dropped)) => {
                log::warn!(
                    "the handler queue for pushed records is full; dropping {} {}",
                    dropped.collection,
                    dropped.rkey
                );
                self.inner.tell_dropped(&dropped).await;
                Err(PushError::Full)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(PushError::Closed),
        }
    }

    /// Answer a request: a pushed proof when this app takes them
    /// ([`PUSH_INTAKE_PATH`]), and everything else as this app's server
    /// does ([`PeerServer::handle`]). A proof taken in is answered 202,
    /// one turned away 403, one that does not verify 400, and one there
    /// was no room for 503.
    pub async fn handle(&self, request: Request) -> Response {
        let takes = self
            .inner
            .push
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        if !(takes && request.method == Method::Post && request.path == PUSH_INTAKE_PATH) {
            return self.inner.server.handle(request).await;
        }
        match self.take_pushed(&request.body).await {
            Ok(true) => Response::new(202),
            Ok(false) => Response::error(403, "rejected", "the proof was not taken in"),
            Err(PushError::Closed) => Response::error(503, "Unavailable", "the app is closed"),
            Err(error @ PushError::Full) => Response::error(503, "overloaded", &error.to_string()),
            Err(error) => Response::error(400, "invalid", &error.to_string()),
        }
    }
}

#[cfg(feature = "axum")]
impl PeerApp {
    /// This app as an `axum::Router`: its server's
    /// ([`PeerServer::router`]), with pushed proofs taken at
    /// [`PUSH_INTAKE_PATH`] once
    /// [`enable_push_intake`](Self::enable_push_intake) has been called.
    pub fn router(&self) -> axum::Router {
        use crate::server::carry;

        let app = self.clone();
        let intake = move |incoming: axum::extract::Request| {
            let app = app.clone();
            async move {
                match carry::request(incoming).await {
                    Ok(request) => carry::response(app.handle(request).await),
                    Err(refused) => refused,
                }
            }
        };
        self.inner
            .server
            .clone()
            .router()
            .route(PUSH_INTAKE_PATH, axum::routing::any(intake))
    }
}

/// Push one record proof ([`Repo::prove`](crate::repo::Repo::prove)) to
/// the app at `url`, its [`PUSH_INTAKE_PATH`]. It is the one thing a peer
/// that hosts nothing sends: the proof stands on its own, and whoever
/// takes it verifies it against the signer's DID. No redirect is
/// followed.
pub async fn push_proof(url: &str, proof: &[u8]) -> Result<(), AppError> {
    let failed = |error: reqwest::Error| AppError::PushFailed(error.without_url().to_string());
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(failed)?;
    let answer = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/vnd.ipld.car")
        .body(proof.to_vec())
        .send()
        .await
        .map_err(failed)?;
    if !answer.status().is_success() {
        return Err(AppError::PushFailed(format!(
            "the host answered {}",
            answer.status().as_u16()
        )));
    }
    Ok(())
}

/// The app's deprecated-key handler, looked up when a key is seen.
struct AskApp(Weak<Inner>);

impl DeprecatedKeyHandler for AskApp {
    fn admit<'a>(&'a self, key: &'a DeprecatedKey) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            match self.0.upgrade() {
                Some(app) => app.ask_deprecated_key(key).await,
                None => true,
            }
        })
    }
}

/// One follow: a source, the mirror it feeds, and the queue its verified
/// records leave by.
struct Following {
    app: Weak<Inner>,
    id: u64,
    did: String,
    source: Box<dyn FrameSource>,
    mirror: RepoMirror,
    queue: mpsc::Sender<Envelope>,
    stop: Arc<Notify>,
}

impl Following {
    async fn run(mut self) {
        // set when the follow ends and nobody asked it to
        let mut ended: Option<(Ended, Option<SourceError>)> = None;
        loop {
            let frame = tokio::select! {
                biased;
                () = self.stop.notified() => break,
                frame = self.source.next() => frame,
            };
            match frame {
                Ok(Some(frame)) => {
                    if !self.take(&frame).await {
                        break;
                    }
                }
                Ok(None) => {
                    log::warn!("{} ended its firehose; no longer following", self.did);
                    if self.forget().await {
                        ended = Some((Ended::Closed, None));
                    }
                    break;
                }
                Err(SourceError::FrameTooLarge { limit }) => {
                    // the frame cannot be read, so what it said is had
                    // from a checkpoint, which also moves the cursor past
                    let unread = MirrorError::FrameTooLarge {
                        did: self.did.clone(),
                        limit,
                    };
                    if !self.refused(unread).await {
                        break;
                    }
                }
                Err(error) => {
                    log::warn!("following {} ended: {error}", self.did);
                    if self.forget().await {
                        ended = Some((Ended::Failed, Some(error)));
                    }
                    break;
                }
            }
        }
        self.source.close().await;
        if let Some((cause, error)) = ended {
            self.tell_ended(cause, error.as_ref()).await;
        }
    }

    /// Take the follow off the app's books, if it is still this one.
    /// False when it was already off them: the app was closed or dropped,
    /// or the builder unfollowed first.
    async fn forget(&mut self) -> bool {
        let Some(app) = self.app.upgrade() else {
            return false;
        };
        let writer = app.server.primary();
        let _one_at_a_time = writer.authz_lock().await;
        let forgotten = {
            let mut followed = lock(&app.followed);
            let mine = followed
                .live
                .get(&self.did)
                .is_some_and(|f| f.id == self.id);
            // only its own: a follow of the same DID begun since stays
            match mine.then(|| followed.live.remove(&self.did)).flatten() {
                Some(follow) => {
                    followed.draining.retain(|worker| !worker.is_finished());
                    followed.draining.push(follow.worker);
                    true
                }
                None => false,
            }
        };
        if forgotten {
            // an attested peer was there for this follow, which is over
            app.let_go_attested(&self.did).await;
        }
        forgotten
    }

    /// Tell the builder the follow ended. The app has let go of it, so
    /// the handler can follow the producer again.
    async fn tell_ended(&mut self, cause: Ended, error: Option<&SourceError>) {
        let handler = self.app.upgrade().and_then(|app| {
            app.on_follow_ended
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        });
        let Some(handler) = handler else {
            return;
        };
        let ended = FollowEnded {
            did: &self.did,
            cause,
            error,
        };
        if AssertUnwindSafe(async { handler.ended(&ended).await })
            .catch_unwind()
            .await
            .is_err()
        {
            log::error!(
                "the follow-ended handler panicked for {}; nothing else changes",
                self.did
            );
        }
    }

    /// Take in one frame. False when the follow is over.
    async fn take(&mut self, frame: &[u8]) -> bool {
        // a #sync can bring records without naming them, so what is held
        // is compared before and after
        let is_sync = decode_frame(frame)
            .is_ok_and(|(header, _)| header.get("t").and_then(Value::as_str) == Some("#sync"));
        let before: Option<BTreeMap<String, Cid>> = is_sync.then(|| self.mirror.entries().clone());

        let mut found: Vec<(String, Cid, Value)> = match self.mirror.handle_frame(frame).await {
            Ok(records) => records
                .into_iter()
                .map(|new| (new.path, new.cid, new.record))
                .collect(),
            // an event that was refused, or the producer's own word that
            // the stream cannot be followed from here (a cursor it no
            // longer has, a consumer it dropped)
            Err(error) => return self.refused(error).await,
        };

        if self.mirror.resync_target().is_some() {
            // what this brings is counted below, against what was held
            // before the #sync
            if self.recover().await.is_none() {
                return false;
            }
        }
        if let Some(before) = before {
            found.extend(self.learned_since(&before));
        }
        // the resume point follows verification: a reconnect replays
        // from the last event applied
        if let Some(seq) = self.mirror.seq() {
            self.source.advance(seq);
        }

        self.deliver(found).await;
        true
    }

    /// The records held now that were not held in `before`, or were
    /// another version there.
    fn learned_since(&self, before: &BTreeMap<String, Cid>) -> Vec<(String, Cid, Value)> {
        let mut learned = Vec::new();
        for (path, cid) in self.mirror.entries() {
            if before.get(path) == Some(cid) {
                continue;
            }
            let Some((collection, rkey)) = path.split_once('/') else {
                continue;
            };
            if let Ok(Some(record)) = self.mirror.get_record(collection, rkey) {
                learned.push((path.clone(), cid.clone(), record));
            }
        }
        learned
    }

    /// Queue verified records for their handlers.
    async fn deliver(&mut self, found: Vec<(String, Cid, Value)>) {
        let received_at = now_iso();
        for (path, record_cid, record) in found {
            let Some((collection, rkey)) = path.split_once('/') else {
                continue;
            };
            let envelope = Envelope {
                issuer_did: self.did.clone(),
                record_cid,
                received_at: received_at.clone(),
                record,
                collection: collection.to_owned(),
                rkey: rkey.to_owned(),
            };
            // a call waiting for this record has it now: before the
            // queue, so a full one cannot cost a call its reply
            if let Some(app) = self.app.upgrade() {
                app.answer(&envelope);
            }
            match self.queue.try_send(envelope) {
                Ok(()) => {}
                // shed, never grow without bound, and say so
                Err(mpsc::error::TrySendError::Full(dropped)) => {
                    log::warn!(
                        "the handler queue for {} is full; dropping {} {}",
                        self.did,
                        dropped.collection,
                        dropped.rkey
                    );
                    self.tell_dropped(&dropped).await;
                }
                // the app closed or was dropped, and this follow is
                // being stopped: there is nobody to hand it to
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
    }

    /// Tell the builder a verified record was shed.
    async fn tell_dropped(&mut self, dropped: &Envelope) {
        if let Some(app) = self.app.upgrade() {
            app.tell_dropped(dropped).await;
        }
    }

    /// Ask what follows a refusal of `kind`: the builder's handler, or
    /// the kind's default when there is none, it panics, or it answers
    /// something the kind does not take.
    async fn ask(&mut self, kind: Refusal, error: &MirrorError) -> Next {
        let default = kind.default_next();
        let handler = self.app.upgrade().and_then(|app| {
            app.on_refusal
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&kind)
                .cloned()
        });
        let Some(handler) = handler else {
            return default;
        };
        let refused = Refused {
            kind,
            did: &self.did,
            error,
        };
        // inside the guard: a plain function answers when called
        match AssertUnwindSafe(async { handler.decide(&refused).await })
            .catch_unwind()
            .await
        {
            Ok(next) if kind.answers().contains(&next) => next,
            Ok(next) => {
                log::error!(
                    "the {} refusal handler answered {} for {}, which that kind does not \
                     take; doing the default ({})",
                    kind.name(),
                    next.name(),
                    self.did,
                    default.name()
                );
                default
            }
            Err(_) => {
                log::error!(
                    "the {} refusal handler panicked for {}; doing the default ({})",
                    kind.name(),
                    self.did,
                    default.name()
                );
                default
            }
        }
    }

    /// An event was refused, or the producer sent its own error in place
    /// of one: ask what follows. False when the follow is over.
    async fn refused(&mut self, error: MirrorError) -> bool {
        let kind = error.refusal();
        let next = self.ask(kind, &error).await;
        if kind == Refusal::ProducerError {
            log::warn!("{error}; {}", next.name());
        } else {
            log::warn!(
                "refused an event from {} ({}: {error}); {}",
                self.did,
                kind.name(),
                next.name()
            );
        }
        match next {
            Next::Recover => match self.recover().await {
                Some(learned) => self.deliver(learned).await,
                None => return false,
            },
            Next::Unfollow => {
                self.forget().await;
                return false;
            }
            // dropped: the copy held is as it was before the event
            _ => {}
        }
        true
    }

    /// Fetch the producer's whole repo, verify it and adopt it. Answers
    /// with the records that brought which were not held before: they
    /// are as verified as any that came by a commit, and a handler is
    /// owed them.
    ///
    /// A fetch that fails or a repo that does not verify leaves the
    /// mirror as it was, and the builder's `RecoveryFailed` handler says
    /// what follows: nothing by default (the next gap or `#sync` asks
    /// again), another try, or the end of the follow, which is None.
    async fn recover(&mut self) -> Option<Vec<(String, Cid, Value)>> {
        loop {
            let error = match self.fetch_and_adopt().await {
                Ok(learned) => return Some(learned),
                Err(error) => error,
            };
            let next = self.ask(Refusal::RecoveryFailed, &error).await;
            log::warn!(
                "recovering {} failed ({error}); {}",
                self.did,
                match next {
                    Next::Recover => "trying once more",
                    Next::Unfollow => "unfollowing",
                    _ => "the copy held stays out of date",
                }
            );
            match next {
                Next::Recover => {}
                Next::Unfollow => {
                    self.forget().await;
                    return None;
                }
                _ => return Some(Vec::new()),
            }
        }
    }

    /// One try at a recovery. The mirror is unchanged when it fails.
    async fn fetch_and_adopt(&mut self) -> Result<Vec<(String, Cid, Value)>, MirrorError> {
        let not_fetched = |did: &str, reason: String| MirrorError::NotFetched {
            did: did.to_owned(),
            reason,
        };
        let fetched = match self.source.checkpoint(&self.did).await {
            Ok(Some(fetched)) => fetched,
            Ok(None) => {
                return Err(not_fetched(
                    &self.did,
                    "this frame source has no way to fetch a repo".to_owned(),
                ))
            }
            Err(error) => return Err(not_fetched(&self.did, error.to_string())),
        };
        let before = self.mirror.entries().clone();
        self.mirror.load_checkpoint(&fetched.car).await?;
        if let Some(seq) = fetched.seq {
            self.mirror.resume_from(seq);
            self.source.advance(seq);
        }
        Ok(self.learned_since(&before))
    }
}

/// Hand one producer's verified records to their handlers, in the order
/// they were verified.
async fn work(app: Weak<Inner>, mut waiting: mpsc::Receiver<Envelope>) {
    // dropped with this task, which stops every call still running
    let mut running = JoinSet::new();
    while let Some(envelope) = waiting.recv().await {
        while running.try_join_next().is_some() {}
        let Some(app) = app.upgrade() else {
            break;
        };
        let registration = envelope.record_type().and_then(|record_type| {
            app.handlers
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(record_type)
                .cloned()
        });
        // a type nobody registered for is not this app's business
        let Some(registration) = registration else {
            continue;
        };
        // counted as seen only once there is a handler to give it to, so
        // a type registered later still gets a record that comes again
        if app.dedupe && !lock(&app.seen).first_sight(&envelope.record_cid) {
            continue;
        }
        let Ok(permit) = app.permits.clone().acquire_owned().await else {
            break;
        };
        drop(app);
        if registration.ordered {
            call(registration.handler, envelope).await;
            drop(permit);
        } else {
            running.spawn(async move {
                call(registration.handler, envelope).await;
                drop(permit);
            });
        }
    }
    // the follow ended: let what is running finish
    while running.join_next().await.is_some() {}
}

/// Call one handler. Its error, or its panic, is logged and goes no
/// further.
async fn call(handler: Handler, envelope: Envelope) {
    let (collection, rkey) = (envelope.collection.clone(), envelope.rkey.clone());
    let outcome = AssertUnwindSafe(async move { handler(envelope).await })
        .catch_unwind()
        .await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(error)) => log::error!("the handler for {collection} {rkey} failed: {error}"),
        Err(_) => log::error!("the handler for {collection} {rkey} panicked"),
    }
}
