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
//! use fastatp::resolver::KeyResolver;
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let mut me = Identity::builder().state_dir("state").bootstrap().await?;
//! let app = PeerApp::new(me.create_server().await?, KeyResolver);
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
//! for: a peer that hosts nothing pushes one proof ([`push_proof`], or [`Push`]
//! through a tunnel of its own), and
//! [`PeerApp::handle`] (or [`PeerApp::router`]) is what receives it.
//!
//! The app runs on tokio: each follow is a task, and so is each handler
//! call. It is here with the `http` feature, which is on by default.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, SystemTime};

use fastatp_core::sync::{decode_frame, SyncError};
use futures_util::FutureExt;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch, Notify, Semaphore};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

use crate::authz::{
    live_delegations_in, walk_delegation_chain, Attestation, AuthzError, Capability, Delegation,
    DelegationSource, Grant, Reconciler, Revocation, WireGuardInterface, WireGuardPeer,
    ATTESTATION_COLLECTION,
};
use crate::cid::Cid;
use crate::crypto::{AcceptedAlgorithms, Signer, SIGNING_ALGORITHM};
use crate::dagcbor::Value;
use crate::lexicon::Lexicon;
use crate::mirror::{FollowStatus, MirrorError, RepoMirror};
use crate::policy::{
    DeprecatedKey, DeprecatedKeyHandler, DroppedHandler, Ended, FollowEnded, FollowEndedHandler,
    Next, Refusal, RefusalHandler, Refused, Seen,
};
use crate::proof::{self, Expect, VerifyError};
use crate::repo::{CommitEvent, Repo};
use crate::resolver::{ResolveError, Resolver};
use crate::server::{
    iso, now_iso, now_micros, Hosting, Method, PeerServer, PeerServerError, RepoHandle, Request,
    Response, FIREHOSE_PATH,
};
use crate::signer::BoxFuture;
use crate::source::{FrameSource, Health, HealthWatch, SourceError, WebSocketSource};
use crate::storage::Storage;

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
    /// The rev of the commit this app saw the record in: a pushed proof's
    /// own, or the followed repo's when the record arrived, which for one
    /// caught up on is later than the commit that wrote it. Revs sort as
    /// text, so it orders this record against a proof that the same path
    /// holds none
    /// ([`VerifiedAbsence::rev`](crate::proof::VerifiedAbsence)).
    pub rev: String,
}

impl Envelope {
    /// The record's `$type`: the name handlers are registered for.
    pub fn record_type(&self) -> Option<&str> {
        self.record.get("$type").and_then(Value::as_str)
    }

    /// The record's `context_id` (or `contextId`, as an attestation and any
    /// lexicon in atproto's style spells it), when it has one: what ties a reply to
    /// the request it answers. The app assumes nothing else of a record's
    /// shape.
    pub fn context_id(&self) -> Option<&str> {
        let named = |field| self.record.get(field).and_then(Value::as_str);
        named("context_id").or_else(|| named("contextId"))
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
    /// A saved copy given to
    /// [`follow_saved_copy`](PeerApp::follow_saved_copy) did not verify:
    /// not signed by the producer's key, a tree that does not match its
    /// commit, or older than the state it was given with.
    #[error("the saved copy was refused: {0}")]
    CopyRefused(MirrorError),
    /// A saved copy given to
    /// [`follow_saved_copy`](PeerApp::follow_saved_copy) could not be
    /// checked, because no DID document could be had for the producer.
    /// The copy may be sound: the cause may pass, and the same copy may
    /// verify a moment later.
    #[error("the saved copy could not be checked: {0}")]
    CopyUnchecked(ResolveError),
    /// A saved copy that verified, at another state than the one it was
    /// given with: the copy and its status were not saved together.
    #[error("the saved copy is at rev {held}, not at {given} as its status says")]
    CopyNotAt {
        /// The rev the copy holds.
        held: String,
        /// The rev its status names.
        given: String,
    },
    /// A private channel was asked for a `did:key`, which has no DID
    /// document, and its WireGuard key was not said
    /// ([`Channel::issuer_key`]).
    #[error("{0} has no DID document to read a WireGuard key from: say the key it is admitted by")]
    NoIssuerKey(String),
    /// A private reply needs the requester's own attestation, which says
    /// the WireGuard key to admit it by, and none came.
    #[error(
        "no attestation from {issuer} for {context:?}: the requester publishes the \
         WireGuard key it is reached by before it can be admitted by it"
    )]
    NoSelfAttestation {
        /// Who asked.
        issuer: String,
        /// What it asked under.
        context: String,
    },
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
    /// A proof could not be pushed: the host could not be reached, or did
    /// not answer. One that answered no is
    /// [`PushRefused`](Self::PushRefused).
    #[error("the proof was not pushed: {0}")]
    PushFailed(String),
    /// The host a proof was pushed to answered that it did not take it.
    /// An app's own intake answers 503 when it has no room, and the same
    /// proof may be pushed again; its 400 and 403 are a no to this proof.
    #[error("the proof was not taken: the host answered {status}{}", said(.reason))]
    PushRefused {
        /// The HTTP status it answered.
        status: u16,
        /// What it said, as text: the first 4 KiB of the body, and empty
        /// if it said nothing. These are the host's own words, unsigned,
        /// for a person or a log. The error's message escapes the control
        /// characters in them; this field does not.
        reason: String,
    },
    /// The DID document of a producer followed by its DID alone could not
    /// be had.
    #[error("{did}'s DID document: {error}")]
    NoDocument {
        /// The producer.
        did: String,
        /// Why the resolver could not answer.
        error: ResolveError,
    },
    /// The producer's DID document names no repo host this app may
    /// follow: no `#atproto_pds` service (a `did:key`, or a document that
    /// says nothing of where its repo is), or one this app does not take,
    /// such as plain HTTP on a host the operator did not name
    /// ([`PeerAppBuilder::plain_http_hosts`]). Give the firehose instead.
    #[error(
        "{0}'s DID document names no repo host this app follows (none, or plain HTTP \
         on a host not in plain_http_hosts): give its firehose"
    )]
    NoRepoHost(String),
}

/// The end of [`AppError::PushRefused`]'s message: the host's words, with
/// its control characters escaped, so none reaches a terminal.
fn said(reason: &str) -> String {
    let mut said = String::new();
    for c in reason.trim().chars() {
        if said.is_empty() {
            said.push_str(": ");
        }
        if c.is_control() {
            said.extend(c.escape_default());
        } else {
            said.push(c);
        }
    }
    said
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
pub const PUSH_INTAKE_PATH: &str = "/xrpc/com.fastatp.repo.pushProof";

/// What a pusher is told when its signer's document could not be fetched.
const NOT_FETCHED: &str = "the signer's DID document could not be fetched";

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

/// How a private channel is opened ([`PeerApp::open_private_channel`]).
#[derive(Debug, Clone)]
pub struct Channel {
    issuer_key: Option<String>,
    endpoint: Option<String>,
    ttl: Duration,
    pq_tunnel: bool,
}

impl Default for Channel {
    fn default() -> Self {
        Channel::new()
    }
}

impl Channel {
    /// A channel that lasts ten minutes, for a counterpart whose
    /// WireGuard key is read from its DID document.
    pub fn new() -> Self {
        Channel {
            issuer_key: None,
            endpoint: None,
            ttl: Duration::from_secs(600),
            pq_tunnel: true,
        }
    }

    /// Whether the channel is served only over the post-quantum tunnel
    /// ([`Hosting::pq_tunnel`]), as it is unless this says `false`. A
    /// counterpart that follows it at its address in the tunnel, as
    /// [`PeerApp::follow_attested_url`] does, reads it that way by itself;
    /// for a channel with this off it needs a source told so
    /// ([`WebSocketSource::pq_tunnel`](crate::source::WebSocketSource::pq_tunnel),
    /// given to [`PeerApp::follow_attested`]).
    pub fn pq_tunnel(mut self, on: bool) -> Self {
        self.pq_tunnel = on;
        self
    }

    /// The WireGuard key a `did:key` counterpart is admitted by. It has
    /// no DID document to read one from, so the key comes from the
    /// attestation it published of itself. A counterpart with a document
    /// is admitted by the key in its document, and this is not read.
    pub fn issuer_key(mut self, wg_public_key: impl Into<String>) -> Self {
        self.issuer_key = Some(wg_public_key.into());
        self
    }

    /// Where this host's WireGuard interface is sent to, as `host:port`,
    /// for the attestation to say, in place of the app's own
    /// ([`PeerAppBuilder::channel_endpoint`]).
    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// How long the channel lasts. When the time has passed the host
    /// stops serving it, to its counterpart as to anyone.
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }
}

/// A private repo opened for one counterpart: a new `did:key` and repo,
/// hosted gated beside the app's own for a time, that only the
/// counterpart may read.
///
/// The channel has a signing key and no WireGuard key (ADR 0012). It is
/// reached through its host's interface, under the host's key, and told
/// apart from the host's other repos by its DID. Write to it with
/// [`put_record`](Self::put_record); say where it is with
/// [`attestation`](Self::attestation) and [`PeerApp::attest`].
pub struct PrivateChannel {
    handle: RepoHandle,
    wg_public_key: String,
    endpoint: Option<String>,
    expires_at: String,
    issuer_did: String,
    /// The app the channel is part of, kept for as long as the channel
    /// is held: closing it takes its counterpart off the app's interface.
    app: Arc<Inner>,
}

impl std::fmt::Debug for PrivateChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateChannel")
            .field("did", &self.did())
            .field("wg_public_key", &self.wg_public_key)
            .field("endpoint", &self.endpoint)
            .field("expires_at", &self.expires_at)
            .field("issuer_did", &self.issuer_did)
            .finish()
    }
}

impl PrivateChannel {
    /// The channel's DID: a `did:key`, made for it.
    pub fn did(&self) -> &str {
        self.handle.did()
    }

    /// The channel's repo as the server hosts it.
    pub fn handle(&self) -> &RepoHandle {
        &self.handle
    }

    /// The WireGuard key the channel is reached through: its host's
    /// interface's.
    pub fn wg_public_key(&self) -> &str {
        &self.wg_public_key
    }

    /// When the host stops serving the channel, as atproto writes a time.
    pub fn expires_at(&self) -> &str {
        &self.expires_at
    }

    /// The one counterpart the channel admits.
    pub fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    /// Write a record in the channel.
    pub async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        record: Value,
    ) -> Result<Option<CommitEvent>, AppError> {
        Ok(self.handle.put_record(collection, rkey, record).await?)
    }

    /// The pointer to this channel for `context_id`: its DID, the key and
    /// the endpoint of the interface it is reached through, and when it
    /// ends. It is nobody's word until an app signs it into its repo
    /// ([`PeerApp::attest`]).
    pub fn attestation(&self, context_id: impl Into<String>) -> Result<Attestation, AppError> {
        Attestation::new(
            context_id,
            self.did(),
            &self.wg_public_key,
            &self.expires_at,
            self.endpoint.as_deref(),
        )
        .map_err(|error| AuthzError::from(error).into())
    }

    /// End the channel now, before its time: the host stops serving it,
    /// and its counterpart's key comes off the interface unless a
    /// capability in the app's own repo, or another open channel, still
    /// names it.
    pub async fn close(&self) -> Result<(), AppError> {
        self.handle.unregister().await?;
        let writer = self.app.server.primary();
        let _one_at_a_time = writer.authz_lock().await;
        self.app.let_go_channel(self.did()).await;
        Ok(())
    }
}

/// A channel this app has open: the key its counterpart was admitted
/// by, and when the host stops serving it.
struct OpenChannel {
    key: Option<String>,
    until: SystemTime,
}

/// How a private reply is made ([`PeerApp::reply_private`]).
#[derive(Debug, Clone)]
pub struct Reply {
    ttl: Duration,
    to: Option<String>,
    wait: Duration,
    pq_tunnel: bool,
}

impl Default for Reply {
    fn default() -> Self {
        Reply::new()
    }
}

impl Reply {
    /// A reply in a channel that lasts ten minutes, waiting up to two
    /// seconds for the requester's own attestation.
    pub fn new() -> Self {
        Reply {
            ttl: Duration::from_secs(600),
            to: None,
            wait: Duration::from_secs(2),
            pq_tunnel: true,
        }
    }

    /// Whether the reply's channel is served only over the post-quantum
    /// tunnel, as it is unless this says `false` ([`Channel::pq_tunnel`]).
    pub fn pq_tunnel(mut self, on: bool) -> Self {
        self.pq_tunnel = on;
        self
    }

    /// How long the reply's channel lasts.
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Push the signed attestation to this push intake as well as
    /// publishing it: how a peer with no public firehose answers on a
    /// board the requester watches.
    pub fn to(mut self, url: impl Into<String>) -> Self {
        self.to = Some(url.into());
        self
    }

    /// How long to wait for the requester's attestation of itself when
    /// it has not come yet. It is often pushed beside the request, and
    /// the two may arrive in either order.
    pub fn self_attestation_timeout(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }
}

/// What a private call adds to a call ([`PeerApp::call_private`]).
#[derive(Debug, Clone)]
pub struct PrivateCall {
    self_attestation: Attestation,
    push_url: Option<String>,
}

impl PrivateCall {
    /// A private call by a requester reached as `self_attestation` says:
    /// its own DID and the WireGuard key of its own interface, so the
    /// peer can admit it by that key.
    pub fn new(self_attestation: Attestation) -> Self {
        PrivateCall {
            self_attestation,
            push_url: None,
        }
    }

    /// Push the request and the attestation to this push intake as well
    /// as publishing them: for a requester the peer does not follow.
    pub fn push_to(mut self, url: impl Into<String>) -> Self {
        self.push_url = Some(url.into());
        self
    }
}

/// The most contexts attestations are remembered for. Past it the one
/// heard of longest ago is forgotten.
const ATTESTATIONS_KEPT: usize = 4096;

/// The attestations this app has taken in, by what they belong to, and
/// who is waiting for one.
#[derive(Default)]
struct Attestations {
    /// The contexts, the one heard of longest ago first.
    order: VecDeque<String>,
    /// `context -> (who signed it, the attestation)`, newest last.
    held: HashMap<String, Vec<(String, Attestation)>>,
    /// Everyone waiting for one, by `(context, who signs it)`: two
    /// requests may wait for the same attestation.
    waiting: HashMap<(String, String), Vec<oneshot::Sender<Attestation>>>,
}

impl Attestations {
    fn keep(&mut self, issuer: &str, attestation: Attestation) {
        let context = attestation.context_id.clone();
        self.order.retain(|known| *known != context);
        self.order.push_back(context.clone());
        let from = self.held.entry(context.clone()).or_default();
        // one from each signer: the newest
        from.retain(|(signer, _)| signer != issuer);
        from.push((issuer.to_owned(), attestation.clone()));
        while self.order.len() > ATTESTATIONS_KEPT {
            if let Some(oldest) = self.order.pop_front() {
                self.held.remove(&oldest);
            }
        }
        for waiter in self
            .waiting
            .remove(&(context, issuer.to_owned()))
            .unwrap_or_default()
        {
            // one that gave up at this moment: nobody to tell
            let _ = waiter.send(attestation.clone());
        }
    }

    /// The newest attestation for `context` signed by `issuer` whose
    /// time has not passed.
    fn find(&self, context: &str, issuer: &str) -> Option<Attestation> {
        let now = now_micros();
        let from = self.held.get(context)?.iter().rev();
        from.filter(|(signer, _)| signer == issuer)
            .map(|(_, attestation)| attestation)
            .find(|attestation| !attestation.is_expired(now))
            .cloned()
    }
}

/// What a call writes and what it waits by, read from its request.
struct Asked {
    correlation: String,
    collection: String,
    rkey: String,
}

impl Asked {
    fn of(request: &Value, call: &Call) -> Result<Self, AppError> {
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
        Ok(Asked {
            correlation,
            collection,
            rkey,
        })
    }
}

/// A private call whose peer has answered with a channel: what is left
/// is to follow the channel and wait for the reply in it.
struct Engaged<'a> {
    attestation: Attestation,
    waiting: oneshot::Receiver<Envelope>,
    deadline: Option<tokio::time::Instant>,
    _on_the_books: Waiting<'a>,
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
    channel_endpoint: Option<String>,
    plain_http_hosts: Vec<String>,
}

impl PeerAppBuilder {
    /// Hosts where a followed peer's DID document may name its repo over
    /// plain HTTP, for a follow by DID alone
    /// ([`PeerApp::follow_resolved`], and the devices a delegation
    /// names): a private network the operator runs, from a home lab to a
    /// plant floor. A name (`alice.lan`), an address (`10.0.0.5`,
    /// `fd00::5`), or a name with a leading dot for every host under it
    /// (`.plant.lan` takes `pump.plant.lan`, not `plant.lan`), whatever
    /// the case and port.
    ///
    /// None unless set: otherwise a document's plain HTTP is taken on the
    /// local host only, so a fetched document can never move a follow
    /// onto a connection anyone between could read and rewrite. Records
    /// are still verified against the producer's key, so plain HTTP
    /// exposes what is read, not who signed it; how the DID document
    /// itself is fetched is the resolver's.
    pub fn plain_http_hosts<H: Into<String>>(mut self, hosts: impl IntoIterator<Item = H>) -> Self {
        self.plain_http_hosts
            .extend(hosts.into_iter().map(Into::into));
        self
    }

    /// Where this host's WireGuard interface is sent to, as `host:port`:
    /// what the attestation of a private channel says, so a counterpart
    /// that has never reached this host knows where to send its first
    /// packet. It is the operator's to say; the app has no way to know
    /// what address the world sees it at.
    pub fn channel_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.channel_endpoint = Some(endpoint.into());
        self
    }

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
    /// The interface is this app's alone. Its reconciler takes off every
    /// peer that no live grant in a repo its server hosts names, that no
    /// open channel uses and that is not pinned. So two apps on one
    /// machine each need an interface of their own: sharing one, they
    /// would keep taking each other's readers off.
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
                channel_endpoint: self.channel_endpoint,
                plain_http_hosts: self.plain_http_hosts,
                channels: Mutex::new(BTreeMap::new()),
                attestations: Mutex::new(Attestations::default()),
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
    /// What a private channel's attestation says of where to send.
    channel_endpoint: Option<String>,
    /// The private channels this app has open, by their DID.
    channels: Mutex<BTreeMap<String, OpenChannel>>,
    /// The attestations taken in, and who waits for one.
    attestations: Mutex<Attestations>,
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
    /// Where a document's plain HTTP is taken besides the local host.
    plain_http_hosts: Vec<String>,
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
                .pinned(attested)
                .pinned(self.channel_keys()),
        )
    }

    /// The keys the counterparts of open channels were admitted by. The
    /// capability that explains each is in its channel's repo and not in
    /// the app's own, so a reconcile of the app's repo would take the key
    /// off the interface while the channel is being read. A channel whose
    /// time has passed is no longer open, and is forgotten here.
    fn channel_keys(&self) -> BTreeSet<String> {
        let now = SystemTime::now();
        let mut channels = lock(&self.channels);
        channels.retain(|_, channel| channel.until > now);
        let keys = channels.values().filter_map(|channel| channel.key.clone());
        keys.collect()
    }

    /// The channel `did` is over: its counterpart's key comes off the
    /// interface, unless something else still explains it. The caller
    /// holds the primary repo's authz lock.
    async fn let_go_channel(&self, did: &str) {
        let Some(OpenChannel { key: Some(key), .. }) = lock(&self.channels).remove(did) else {
            return;
        };
        // made after the removal, so the key is no longer pinned by it
        let Some(reconciler) = self.reconciler() else {
            return;
        };
        if let Err(left) = reconciler.forget(&key).await {
            log::error!("the peer of a channel that closed is still on the interface: {left}");
        }
    }

    /// Remember an attestation that came in, whether or not a handler is
    /// registered for it: it is how a private reply finds its requester
    /// and a private call finds its reply.
    fn note_attestation(&self, envelope: &Envelope) {
        if envelope.record_type() != Some(ATTESTATION_COLLECTION) {
            return;
        }
        if let Some(attestation) = Attestation::from_value(&envelope.record) {
            lock(&self.attestations).keep(&envelope.issuer_did, attestation);
        }
    }

    /// The attestation for `context` that `issuer` signed: one already
    /// taken in, or the next to come within `limit`.
    async fn await_attestation(
        &self,
        context: &str,
        issuer: &str,
        limit: Option<Duration>,
    ) -> Option<Attestation> {
        let key = (context.to_owned(), issuer.to_owned());
        let waiting = {
            let mut attestations = lock(&self.attestations);
            if let Some(held) = attestations.find(context, issuer) {
                return Some(held);
            }
            let (found, waiting) = oneshot::channel();
            attestations
                .waiting
                .entry(key.clone())
                .or_default()
                .push(found);
            waiting
        };
        let found = match limit {
            Some(limit) => tokio::time::timeout(limit, waiting).await.ok(),
            None => Some(waiting.await),
        };
        let found = found.and_then(Result::ok);
        if found.is_none() {
            // this one gave up: the others waiting for the same stay
            let mut attestations = lock(&self.attestations);
            if let Some(still) = attestations.waiting.get_mut(&key) {
                still.retain(|waiter| !waiter.is_closed());
                if still.is_empty() {
                    attestations.waiting.remove(&key);
                }
            }
        }
        found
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
        if let Some(watch) = &followed.delegates {
            watch.abort();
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
    /// The follows `follow_delegates` began, each with the address its
    /// delegation named when it began (`None`: found in its document).
    delegated: BTreeMap<String, Option<String>>,
    /// The task that keeps those in step with this app's delegations, once
    /// `follow_delegates` started it. It holds the tries still under way,
    /// so ending it ends them.
    delegates: Option<AbortHandle>,
}

/// The longest wait between two tries at a delegated device that could
/// not be followed: a [`WebSocketSource`]'s own, unless told otherwise.
const LONGEST_DELEGATE_WAIT: Duration = Duration::from_secs(64);

/// A delegated device not followed yet: the task that tries it until it
/// is. Dropped, it stops trying.
struct Trying {
    /// The address its delegation named when the tries began.
    served_at: Option<String>,
    task: JoinHandle<()>,
}

impl Drop for Trying {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Follow {
    id: u64,
    /// where its mirror is, kept current by the task that owns the mirror
    status: Held,
    /// the mirror itself, written only by that task
    mirror: Arc<async_lock::RwLock<RepoMirror>>,
    /// what the source says of its connection, when it says
    health: Option<HealthWatch>,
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
            channel_endpoint: None,
            plain_http_hosts: Vec::new(),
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
    /// does not open. A peer added here is sent to the endpoint the
    /// attestation names, when it names one. An app built without an interface adds nothing and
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
    /// firehose is the one at the overlay address the attested key
    /// derives: the host, inside the tunnel, on port 80. Give the URL for
    /// a host that serves somewhere else. The attestation's endpoint is
    /// where WireGuard sends, and never was where HTTP is asked.
    pub async fn follow_attested_url(
        &self,
        attestation: &Attestation,
        url: Option<&str>,
    ) -> Result<String, AppError> {
        // everything that can be refused is, before the interface changes
        let peer = self.attested_peer(attestation)?;
        let url = match url {
            Some(url) => url.to_owned(),
            None => {
                let address =
                    crate::authz::overlay_address(&peer.public_key).map_err(AuthzError::from)?;
                format!("ws://[{address}]{FIREHOSE_PATH}")
            }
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
                // this side sends the first packet, so it needs somewhere
                // to send it. Only for a peer this call added: one that
                // was here keeps the address it had, whatever a record
                // says about its key
                if let (None, Some(endpoint)) = (&before, &peer.endpoint) {
                    if let Err(refused) = interface.set_endpoint(&peer.public_key, endpoint) {
                        interface.remove_peer(&peer.public_key)?;
                        return Err(refused.into());
                    }
                }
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

    // --- private channels -----------------------------------------------

    /// Open a private channel that only `issuer_did` may read: a new
    /// `did:key` and repo, hosted gated on this app's server for
    /// `channel`'s time, with a capability for `issuer_did` in it and
    /// that peer's WireGuard key on this app's interface.
    ///
    /// The channel is reached through this host's own interface, under
    /// the interface's own key (ADR 0012): that key is what the channel's
    /// [`attestation`](PrivateChannel::attestation) says, and the channel
    /// is told apart from the host's other repos by its DID. For the
    /// server to let the counterpart in, build it with
    /// [`PeerServerBuilder::tunnel_callers`](crate::server::PeerServerBuilder::tunnel_callers).
    ///
    /// The counterpart's key stays on the interface while the channel is
    /// open, through a [`reconcile`](Reconciler::reconcile) of the app's
    /// own repo, which holds no capability that explains it. Closing the
    /// channel takes it off; a channel left to run out leaves it until
    /// the next reconcile.
    ///
    /// Fails, before anything is made, for an app built without an
    /// interface, an interface that cannot say its key, and a `did:key`
    /// counterpart whose key was not given ([`Channel::issuer_key`]).
    pub async fn open_private_channel(
        &self,
        issuer_did: &str,
        channel: Channel,
    ) -> Result<PrivateChannel, AppError> {
        let interface = self.inner.wireguard.clone();
        let interface = interface.ok_or(AppError::NoWireGuard)?;
        let wg_public_key = interface.public_key()?;
        let documentless = issuer_did.starts_with("did:key:");
        let grant = match &channel.issuer_key {
            Some(key) if documentless => Grant::by_key(key),
            None if documentless => return Err(AppError::NoIssuerKey(issuer_did.to_owned())),
            // a DID with a document: the key is read from it, whatever
            // key came with the request
            _ => Grant::default(),
        };
        let until = SystemTime::now().checked_add(channel.ttl);
        let until =
            until.ok_or_else(|| AuthzError::Enforcement("the channel never ends".into()))?;
        let ttl_micros = i64::try_from(channel.ttl.as_micros()).unwrap_or(i64::MAX);
        let expires_at = iso(now_micros().saturating_add(ttl_micros));

        // the channel signs as the app's own repo does: a follower that
        // accepts the one accepts the other
        let primary = self.inner.server.primary();
        let algorithm = {
            let repo = primary.repo().await;
            repo.signer()
                .map_or(SIGNING_ALGORITHM.into(), Signer::algorithm)
        };
        let pen = Signer::generate(algorithm);
        let repo = Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .map_err(PeerServerError::from)?;
        let hosting = Hosting::gated()
            .pq_tunnel(channel.pq_tunnel)
            .expires_at(until);
        let handle = self.inner.server.register(repo, hosting).await?;

        let granted = {
            // one change to the interface at a time, the app's own included
            let _one_at_a_time = primary.authz_lock().await;
            let reconciler =
                Reconciler::shared(handle.clone(), interface, self.inner.resolver.clone());
            let granted = reconciler.grant(issuer_did, grant).await;
            if let Ok((_, capability)) = &granted {
                let open = OpenChannel {
                    key: capability.wg_public_key.clone(),
                    until,
                };
                lock(&self.inner.channels).insert(handle.did().to_owned(), open);
            }
            granted
        };
        if let Err(refused) = granted {
            // nobody can read it, so it is not left hosted
            if let Err(left) = handle.unregister().await {
                log::error!("a channel that admitted nobody is still hosted: {left}");
            }
            return Err(refused.into());
        }
        Ok(PrivateChannel {
            handle,
            wg_public_key,
            endpoint: channel
                .endpoint
                .or_else(|| self.inner.channel_endpoint.clone()),
            expires_at,
            issuer_did: issuer_did.to_owned(),
            app: Arc::clone(&self.inner),
        })
    }

    /// Answer a request privately: open a channel only the requester may
    /// read, write `record` in it, and publish a signed attestation that
    /// ties the channel to the request's `context_id`. Gives the channel.
    ///
    /// The requester is admitted by the WireGuard key in the attestation
    /// it published of itself for that `context_id`, which this app took
    /// in from the firehose it follows or from a push. If none has come,
    /// one is waited for, for as long as `reply` says.
    pub async fn reply_private(
        &self,
        request: &Envelope,
        record: Value,
        reply: Reply,
    ) -> Result<PrivateChannel, AppError> {
        let context = request.context_id();
        let context = context.ok_or_else(|| AppError::NoCorrelation("context_id".into()))?;
        let collection = record.get("$type").and_then(Value::as_str);
        let collection = collection.ok_or(AppError::Untyped)?.to_owned();
        let issuer = &request.issuer_did;
        let wait = Some(reply.wait);
        let of_itself = self.inner.await_attestation(context, issuer, wait).await;
        let of_itself = of_itself.ok_or_else(|| AppError::NoSelfAttestation {
            issuer: issuer.clone(),
            context: context.to_owned(),
        })?;
        let opened = Channel::new()
            .issuer_key(of_itself.peer()?.public_key)
            .ttl(reply.ttl)
            .pq_tunnel(reply.pq_tunnel);
        let channel = self.open_private_channel(issuer, opened).await?;
        let published = async {
            let rkey = fastatp_core::tid::generate_tid();
            channel.put_record(&collection, &rkey, record).await?;
            self.attest_to(&channel.attestation(context)?, reply.to.as_deref())
                .await
        };
        if let Err(failed) = published.await {
            // a channel nobody was told of is not left open
            if let Err(left) = channel.close().await {
                log::error!("a channel that was never attested is still open: {left}");
            }
            return Err(failed);
        }
        Ok(channel)
    }

    /// [`attest`](Self::attest), and push the signed record to the push
    /// intake at `to` as well when there is one.
    async fn attest_to(&self, attestation: &Attestation, to: Option<&str>) -> Result<(), AppError> {
        let rkey = self.attest(attestation).await?;
        if let Some(url) = to {
            self.push_own(url, ATTESTATION_COLLECTION, &rkey).await?;
        }
        Ok(())
    }

    /// Push the proof of a record in this app's own repo to `url`.
    async fn push_own(&self, url: &str, collection: &str, rkey: &str) -> Result<(), AppError> {
        let proof = {
            let primary = self.inner.server.primary();
            let repo = primary.repo().await;
            repo.prove(collection, rkey)
                .map_err(PeerServerError::from)?
        };
        push_proof(url, &proof).await
    }

    /// [`call`](Self::call), with the reply read from a private channel
    /// that only this app is admitted to.
    ///
    /// The request is published beside this app's attestation of itself
    /// (`private`), which says the WireGuard key the peer admits it by.
    /// The peer answers with an attestation of its own for the same
    /// `context_id`, pointing at a channel; this app follows that channel
    /// from `channel` ([`follow_attested`](Self::follow_attested)), and
    /// the first record of the reply type in it that carries the
    /// request's `context_id` is the reply. Only the peer's attestation
    /// is waited for, and only the channel it points at answers.
    ///
    /// The call's timeout covers both waits, the attestation and the
    /// reply, as one.
    pub async fn call_private(
        &self,
        peer_did: &str,
        request: Value,
        source: impl FrameSource + 'static,
        channel: impl FrameSource + 'static,
        call: Call,
        private: PrivateCall,
    ) -> Result<Envelope, AppError> {
        let engaged = self
            .ask_privately(peer_did, request, source, &call, &private)
            .await?;
        let Engaged {
            attestation,
            waiting,
            deadline,
            _on_the_books,
        } = engaged;
        self.follow_attested(&attestation, channel).await?;
        self.answered(waiting, deadline, call.timeout).await
    }

    /// As [`call_private`](Self::call_private), over WebSockets: the peer
    /// is followed at `url`, and the channel at `channel_url`, or where
    /// its attestation says when that is `None`
    /// ([`follow_attested_url`](Self::follow_attested_url)).
    pub async fn call_private_url(
        &self,
        peer_did: &str,
        request: Value,
        url: impl Into<String>,
        channel_url: Option<&str>,
        call: Call,
        private: PrivateCall,
    ) -> Result<Envelope, AppError> {
        let source = WebSocketSource::new(url);
        let engaged = self
            .ask_privately(peer_did, request, source, &call, &private)
            .await?;
        let Engaged {
            attestation,
            waiting,
            deadline,
            _on_the_books,
        } = engaged;
        self.follow_attested_url(&attestation, channel_url).await?;
        self.answered(waiting, deadline, call.timeout).await
    }

    /// The first half of a private call: follow the peer, publish the
    /// request and this app's attestation of itself, and wait for the
    /// peer's attestation of a channel. The reply is then waited for from
    /// that channel and from nowhere else.
    async fn ask_privately(
        &self,
        peer_did: &str,
        request: Value,
        source: impl FrameSource + 'static,
        call: &Call,
        private: &PrivateCall,
    ) -> Result<Engaged<'_>, AppError> {
        let asked = Asked::of(&request, call)?;
        let deadline = call
            .timeout
            .map(|limit| tokio::time::Instant::now() + limit);
        let timed_out = || AppError::CallTimedOut(call.timeout.unwrap_or_default());

        // watching the peer before this app says anything
        self.follow(peer_did, source).await?;
        self.emit(&asked.collection, &asked.rkey, request).await?;
        let of_itself = self.attest(&private.self_attestation).await?;
        if let Some(url) = &private.push_url {
            self.push_own(url, &asked.collection, &asked.rkey).await?;
            self.push_own(url, ATTESTATION_COLLECTION, &of_itself)
                .await?;
        }

        let left = deadline.map(|at| at.saturating_duration_since(tokio::time::Instant::now()));
        let attestation = self
            .inner
            .await_attestation(&asked.correlation, peer_did, left)
            .await
            .ok_or_else(timed_out)?;
        // the reply is the channel's: the repo the peer's signed
        // attestation points at
        let key = (call.reply_type.clone(), asked.correlation);
        let (waiting, on_the_books) = self.wait_for(key, &attestation.ephemeral_did)?;
        Ok(Engaged {
            attestation,
            waiting,
            deadline,
            _on_the_books: on_the_books,
        })
    }

    /// Put a call on the books: the next record of this type and context
    /// from `from` is its reply.
    fn wait_for(
        &self,
        key: (String, String),
        from: &str,
    ) -> Result<(oneshot::Receiver<Envelope>, Waiting<'_>), AppError> {
        let (reply, waiting) = oneshot::channel();
        let mut waiters = lock(&self.inner.waiters);
        if waiters.contains_key(&key) {
            return Err(AppError::CallPending {
                reply_type: key.0,
                correlation: key.1,
            });
        }
        let from = from.to_owned();
        waiters.insert(key.clone(), Waiter { from, reply });
        // off the books however this ends: answered, timed out, dropped
        Ok((
            waiting,
            Waiting {
                app: &self.inner,
                key,
            },
        ))
    }

    /// Wait for a call's reply until `deadline`. `limit` is the whole
    /// time the call was given, for the error to say.
    async fn answered(
        &self,
        waiting: oneshot::Receiver<Envelope>,
        deadline: Option<tokio::time::Instant>,
        limit: Option<Duration>,
    ) -> Result<Envelope, AppError> {
        let answered = match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, waiting)
                .await
                .map_err(|_| AppError::CallTimedOut(limit.unwrap_or_default()))?,
            None => waiting.await,
        };
        // the sender goes only when the app closes
        answered.map_err(|_| AppError::Closed)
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

    /// Follow `producer_did` from its DID alone, at the firehose its DID
    /// document's `#atproto_pds` service points to: a mesh peer finds
    /// another this way, from nothing but the DID. The document is read
    /// with this app's resolver, so a strict one checks it against its
    /// chain first. See [`follow`](Self::follow).
    pub async fn follow_resolved(&self, producer_did: &str) -> Result<(), AppError> {
        if lock(&self.inner.followed).live.contains_key(producer_did) {
            return Ok(()); // followed already: nothing to resolve
        }
        let document = self
            .inner
            .resolver
            .resolve(producer_did)
            .await
            .map_err(|error| AppError::NoDocument {
                did: producer_did.to_owned(),
                error,
            })?;
        let url = fastatp_core::resolve::firehose_url(
            &document,
            producer_did,
            &self.inner.plain_http_hosts,
        )
        .ok_or_else(|| AppError::NoRepoHost(producer_did.to_owned()))?;
        self.follow_url(producer_did, url).await
    }

    /// Follow `producer_did`, reading its firehose from `source`.
    ///
    /// When this answers, the subscription is open: a record the
    /// producer writes afterwards is not missed. A producer that is not
    /// there is an error, unless the source waits for it
    /// ([`WebSocketSource::keep_trying`]). Following a producer
    /// that is already followed does nothing, and `source` is dropped
    /// unopened.
    pub async fn follow(
        &self,
        producer_did: &str,
        source: impl FrameSource + 'static,
    ) -> Result<(), AppError> {
        self.follow_from(producer_did, Box::new(source), None, None, None)
            .await
    }

    /// Follow `producer_did` as [`follow`](Self::follow) does, refusing
    /// any state of its repo older than `newer_than` from the first event
    /// on ([`RepoMirror::newer_than`]).
    ///
    /// A follow keeps what it holds in memory, so one begun after a
    /// restart holds nothing and would take the first state it is shown,
    /// however old: a signed commit stays validly signed for ever. Save
    /// [`follow_status`](Self::follow_status) (its `rev` and `data`)
    /// while following, and give it back here. A state older than it is
    /// refused as stale and reaches the refusal handler like any other
    /// refusal; the very state it names is taken.
    ///
    /// The repo is still fetched and its records are handed to the
    /// handlers again: this bounds how old a state can be, and keeps
    /// nothing. An application that must not act twice on a record keys
    /// what it did on the record's CID.
    pub async fn follow_newer_than(
        &self,
        producer_did: &str,
        source: impl FrameSource + 'static,
        newer_than: &FollowStatus,
    ) -> Result<(), AppError> {
        self.follow_from(producer_did, Box::new(source), Some(newer_than), None, None)
            .await
    }

    /// Follow `producer_did` from a copy of its repo saved earlier, as
    /// [`follow`](Self::follow) does from nothing: `car` is what
    /// [`RepoMirror::export_car`] wrote, and `at` the
    /// [`follow_status`](Self::follow_status) saved beside it.
    ///
    /// The copy is checked as any copy is (the producer's signature over
    /// its commit, the tree against the commit), and must be the very
    /// state `at` names: refused otherwise
    /// ([`AppError::CopyRefused`], [`AppError::CopyNotAt`]), and nothing
    /// is followed. Checking it needs the producer's DID document, which
    /// a `did:key` carries in itself.
    ///
    /// Then the follow holds the copy from the start, in
    /// [`mirror`](Self::mirror) and [`follow_status`](Self::follow_status),
    /// whether the producer can be reached or not: if the source cannot
    /// open, the follow keeps the copy and the source keeps trying, and
    /// [`follow_health`](Self::follow_health) says so. The firehose is
    /// resumed from `at`'s seq without fetching the repo, anything older
    /// than the copy is refused as in
    /// [`follow_newer_than`](Self::follow_newer_than), and the handlers
    /// hear only of records written after it. Where and how the copy is
    /// kept is the application's.
    ///
    /// A copy that cannot be checked yet, because the producer's DID
    /// document cannot be had, is [`AppError::CopyUnchecked`], not
    /// refused: keep it and try again.
    ///
    /// Keeping the copy through an unreachable producer is the source's
    /// part: [`WebSocketSource`] that failed to open tries again as it
    /// does after a lost connection. A source of the application's own
    /// that ends instead ends the follow, as any end of its stream does.
    pub async fn follow_saved_copy(
        &self,
        producer_did: &str,
        source: impl FrameSource + 'static,
        car: &[u8],
        at: &FollowStatus,
    ) -> Result<(), AppError> {
        self.follow_from(
            producer_did,
            Box::new(source),
            Some(at),
            Some((car, at)),
            None,
        )
        .await
    }

    /// Where the follow of `producer_did` is: the commit its mirror
    /// holds, the seq of the last event taken in, and how many records
    /// it holds. None when the producer is not followed, or nothing of
    /// its repo has been adopted yet.
    ///
    /// Save `rev` and `data` to give a later follow through
    /// [`follow_newer_than`](Self::follow_newer_than).
    pub fn follow_status(&self, producer_did: &str) -> Option<FollowStatus> {
        let followed = lock(&self.inner.followed);
        let status = followed.live.get(producer_did)?.status.get();
        status
    }

    /// What the source of the follow of `producer_did` says of its
    /// connection: connected since when, or lost since when, how many
    /// tries have failed and why the last one did. None when the
    /// producer is not followed, or its source keeps no
    /// [`HealthWatch`] ([`WebSocketSource`] keeps one).
    ///
    /// [`follow_status`](Self::follow_status) says what is held, which is
    /// as true of a producer that has written nothing as of one that
    /// cannot be reached; this tells them apart. The source still keeps
    /// trying: what to do about a producer lost for long is the
    /// builder's.
    ///
    /// A follow that has ended, its source closed by the producer or by
    /// an error it could not get past, is no longer followed, so this
    /// answers None for it as for a producer never followed;
    /// [`on_follow_ended`](Self::on_follow_ended) is where its end is told.
    pub fn follow_health(&self, producer_did: &str) -> Option<Health> {
        let followed = lock(&self.inner.followed);
        followed
            .live
            .get(producer_did)?
            .health
            .as_ref()
            .map(HealthWatch::get)
    }

    /// Wait until the health of the follow of `producer_did` is no longer
    /// `seen`, and answer with what it is then, as
    /// [`HealthWatch::changed_from`] does: a driver waits on this and on
    /// whatever else it waits for, with no timer to look again. None at
    /// once when the producer is not followed or its source keeps no
    /// health.
    ///
    /// A follow that ends, however it ends (unfollowed, the app closed,
    /// or an error it could not get past), reads [`Health::Closed`], so a
    /// wait on it is woken; after that the follow is gone and this
    /// answers None.
    pub async fn follow_health_changed(&self, producer_did: &str, seen: &Health) -> Option<Health> {
        let watch = {
            let followed = lock(&self.inner.followed);
            followed.live.get(producer_did)?.health.clone()?
        };
        Some(watch.changed_from(seen).await)
    }

    /// Wait until the copy the follow of `producer_did` holds is no
    /// longer at `since`, the rev a driver last saw (None for a follow
    /// that held nothing yet), and answer with the rev it holds then: at
    /// once if it already differs, so a change between reading and
    /// waiting is never missed. A driver waits on this and on whatever
    /// else it waits for, with no timer to look again. A follow that holds
    /// nothing yet answers once it adopts a state, whatever `since` is.
    ///
    /// It is woken by every state the follow adopts, whatever brought it
    /// (an event, a `#sync`, a checkpoint), and so by a record deleted as
    /// much as by one written, which no handler hears of. Compare
    /// [`mirror`](Self::mirror)'s entries before and after to see what
    /// changed: a deleted record shows as absent.
    ///
    /// None at once when the producer is not followed, and when the
    /// follow ends, however it ends (unfollowed, the app closed, or an
    /// error it could not get past): a wait on it is woken.
    pub async fn follow_changed(&self, producer_did: &str, since: Option<&str>) -> Option<String> {
        let held = {
            let followed = lock(&self.inner.followed);
            followed.live.get(producer_did)?.status.clone()
        };
        held.changed_from(since).await
    }

    /// The verified copy of `producer_did`'s repo this app keeps while
    /// it follows it: every record it holds
    /// ([`entries`](RepoMirror::entries)), each one
    /// ([`get_record`](RepoMirror::get_record)), and where it is. None
    /// when the producer is not followed.
    ///
    /// It is the latest state the follow has verified, which is not
    /// always the producer's present one: a new follow may begin from an
    /// older valid copy, and [`follow_newer_than`](Self::follow_newer_than)
    /// refuses one older than a state already held. Handlers are told of
    /// records created or updated, except those shed to `on_dropped` when
    /// the queue is full and a CID already seen; the copy is how a builder
    /// sees the rest, such as a record its owner deleted: keep a clone of
    /// `entries` and compare it with a later read, which
    /// [`follow_changed`](Self::follow_changed) says when to make.
    ///
    /// The follow waits to apply its next frame while a read is held, so
    /// take what you need and let it go. Drop it before
    /// [`unfollow`](Self::unfollow) or [`close`](Self::close), which wait
    /// for the follow to stop. Never call this from a deprecated-key
    /// handler: the follow calls that handler while it applies a frame,
    /// holding the copy, so the read would wait for itself.
    pub async fn mirror(&self, producer_did: &str) -> Option<MirrorRead> {
        let mirror = {
            let followed = lock(&self.inner.followed);
            followed.live.get(producer_did)?.mirror.clone()
        };
        Some(MirrorRead(mirror.read_arc().await))
    }

    /// Whether `writer` speaks for `did` now: an unbroken chain of
    /// delegation records, each in its delegator's repo as this app holds
    /// it now, runs from `did` down to `writer`. `did` speaks for itself.
    ///
    /// The repos read are the ones this app holds: those its server hosts
    /// and the copies of the producers it follows. A delegator whose repo
    /// it holds neither way breaks the chain, as a deleted record does. A
    /// delegation deleted from a hosted repo refuses its device at the next
    /// ask; one deleted from a followed repo, once the copy has the deleting
    /// commit, so a chain through a followed repo is as fresh as its follow.
    ///
    /// Acting on a request from a delegated device is one `on` and one
    /// `if`; what a request means and what to write is the handler's:
    ///
    /// ```no_run
    /// # use fastatp::app::PeerApp;
    /// # use fastatp::dagcbor::Value;
    /// # use fastatp::tid::generate_tid;
    /// # fn register(app: &PeerApp) {
    /// let pi = app.clone();
    /// app.on("com.example.request", move |mail| {
    ///     let pi = pi.clone();
    ///     async move {
    ///         if pi.speaks_for(&mail.issuer_did, &pi.did()).await {
    ///             let text = mail.record.get("text").cloned().unwrap_or(Value::Null);
    ///             let note = Value::map(vec![("text", text), ("asked_by", Value::from(mail.issuer_did.as_str()))]);
    ///             pi.emit("com.example.note", &generate_tid(), note).await?;
    ///         }
    ///         Ok(())
    ///     }
    /// });
    /// # }
    /// ```
    pub async fn speaks_for(&self, writer: &str, did: &str) -> bool {
        walk_delegation_chain(writer, did, &HeldRepos(self), now_micros())
            .await
            .is_some()
    }

    /// `delegated`: the follow is `follow_delegates`' own, claimed in the
    /// same lock that puts it on the books, so a follow the builder began
    /// first is never claimed (and never ended by a revocation).
    async fn follow_from(
        &self,
        producer_did: &str,
        mut source: Box<dyn FrameSource>,
        newer_than: Option<&FollowStatus>,
        saved: Option<(&[u8], &FollowStatus)>,
        delegated: Option<Option<&String>>,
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
        let mut mirror = RepoMirror::new(producer_did, self.inner.resolver.clone())
            .accepting(self.inner.accepted.clone())
            // asked through the app at that moment, so a handler
            // registered after the follow began still counts
            .on_deprecated_key(AskApp(Arc::downgrade(&self.inner)));
        if let Some(newer_than) = newer_than {
            mirror = mirror.newer_than(newer_than);
        }
        // a saved copy is checked before anything is opened, and the
        // firehose resumes after it
        if let Some((car, at)) = saved {
            mirror
                .load_checkpoint(car)
                .await
                .map_err(|error| match error {
                    MirrorError::Unresolved(unresolved) => AppError::CopyUnchecked(unresolved),
                    refused => AppError::CopyRefused(refused),
                })?;
            let held = mirror.status().map(|status| (status.rev, status.data));
            if held.as_ref() != Some(&(at.rev.clone(), at.data.clone())) {
                return Err(AppError::CopyNotAt {
                    held: held.map(|(rev, _)| rev).unwrap_or_default(),
                    given: at.rev.clone(),
                });
            }
            if let Some(seq) = at.seq {
                mirror.resume_from(seq);
                source.advance(seq);
            }
        }
        match source.open().await {
            Ok(()) => {}
            // with a copy held, an unreachable producer is a follow that
            // waits for it: the source keeps trying, and says so
            Err(error) if saved.is_some() => {
                log::warn!("following {producer_did} from a saved copy: {error}; trying again");
            }
            Err(error) => return Err(error.into()),
        }
        // a follow that holds nothing, on a stream that starts at the
        // live tail, fetches the repo first: what was written before it
        // began would otherwise wait for the producer's next write
        let first_copy = saved.is_none() && source.starts_live();
        let health = source.health();
        let status = Held::new(mirror.status());
        let mirror = Arc::new(async_lock::RwLock::new(mirror));
        let id = self.inner.next_follow.fetch_add(1, Ordering::Relaxed);
        let stop = Arc::new(Notify::new());
        let (queue, waiting) = mpsc::channel(self.inner.queue_size);

        let following = Following {
            app: Arc::downgrade(&self.inner),
            id,
            did: producer_did.to_owned(),
            source,
            mirror: mirror.clone(),
            status: status.clone(),
            queue,
            stop: stop.clone(),
            overlap: first_copy,
            owed: false,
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
                // with where its delegation says it is, in the same step:
                // one without would look like a device that has moved
                if let Some(served_at) = delegated {
                    let served_at = served_at.cloned();
                    followed
                        .delegated
                        .insert(producer_did.to_owned(), served_at);
                }
                followed.live.insert(
                    producer_did.to_owned(),
                    Follow {
                        id,
                        status,
                        mirror,
                        health,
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
            // and says the follow is over; this is for a task that could
            // not, having panicked
            if let Some(health) = &follow.health {
                health.set(Health::Closed);
            }
            follow.status.end();
        }
    }

    /// The DIDs this app is following.
    pub fn following(&self) -> Vec<String> {
        let mut dids: Vec<String> = lock(&self.inner.followed).live.keys().cloned().collect();
        dids.sort();
        dids
    }

    /// Follow every device this app delegates to, for as long as it does.
    ///
    /// A delegation record in this app's own repo (`issuer` this app's
    /// DID, `subject` the device's) is what a device is added with, and
    /// deleting it is how it is removed. Once this is called, the app
    /// follows each device a live delegation names, and unfollows it when
    /// its delegation is deleted. Nothing else is needed to add or remove
    /// a device. Following decides only what the app hears: it grants
    /// nothing.
    ///
    /// Where a device is followed: at the origin its delegation names
    /// ([`served_at`](crate::authz::Delegation::served_at)), when it names
    /// one, and otherwise at the firehose the device's DID document's
    /// `#atproto_pds` service points to. A `did:key` has no such service,
    /// so `served_at` is how one is followed. The record is this app's
    /// own, so plain `http` is taken there on any host; a delegation
    /// written again with a new `served_at` moves the follow.
    ///
    /// A device found nowhere is not followed: a `did:key` whose
    /// delegation names no origin, a `served_at` that is not an origin,
    /// or a document that names no repo host. A device
    /// that serves no repo pushes its records to the app instead
    /// ([`take_pushed`](Self::take_pushed)). A delegation that expires
    /// without being deleted ends its follow at the next change too, and
    /// [`speaks_for`](Self::speaks_for), not the follow, is what decides
    /// whether a device's request is acted on. A producer the builder
    /// followed itself is left to the builder.
    ///
    /// Answers once each device delegated to now has been tried. One that
    /// could not be followed (its document unread, its host unreachable)
    /// is tried again on its own, after a second and then after waits that
    /// double up to about a minute, for as long as its delegation lives:
    /// the app and its devices can start in any order. Why it was not
    /// followed is logged, the first time as a warning. Calling this again
    /// does nothing more; [`close`](Self::close) stops it.
    pub async fn follow_delegates(&self) -> Result<(), AppError> {
        {
            let followed = lock(&self.inner.followed);
            if followed.closed {
                return Err(AppError::Closed);
            }
            if followed.delegates.is_some() {
                return Ok(());
            }
        }
        let since = self.inner.server.grants().count();
        let mut trying = HashMap::new();
        let first_tries = self.mind_delegates(&mut trying).await;
        let app = Arc::downgrade(&self.inner);
        let server = self.inner.server.clone();
        let watch = tokio::spawn(async move {
            let mut since = since;
            loop {
                since = server.grants().changed_from(since).await;
                let Some(inner) = app.upgrade() else {
                    return;
                };
                PeerApp { inner }.mind_delegates(&mut trying).await;
            }
        });
        {
            let mut followed = lock(&self.inner.followed);
            if followed.closed || followed.delegates.is_some() {
                watch.abort();
            } else {
                followed.delegates = Some(watch.abort_handle());
            }
        }
        for tried in first_tries {
            // nothing is ever sent: the sender goes once the first try is
            // over, or the tries were ended
            let _ = tried.await;
        }
        Ok(())
    }

    /// Each device a live delegation of this app's names, with where the
    /// delegation says it is served.
    async fn delegated_now(&self) -> BTreeMap<String, Option<String>> {
        let own = self.inner.server.primary();
        let repo = own.repo().await;
        crate::authz::live_delegations(&repo, now_micros(), Some(&self.did()))
            .into_iter()
            .map(|(device, (_, delegation))| (device, delegation.served_at))
            .collect()
    }

    /// Bring the follows in step with the delegations there are now:
    /// unfollow, and stop trying, the devices whose delegation is gone, and
    /// start trying those that are not followed. What comes back resolves
    /// as each device started here has been tried once.
    async fn mind_delegates(
        &self,
        trying: &mut HashMap<String, Trying>,
    ) -> Vec<oneshot::Receiver<()>> {
        let me = self.did();
        let live = self.delegated_now().await;
        // tries that are over, or whose delegation is gone or moved. Each is
        // waited for, so none begins a follow after the look at them below
        let over: Vec<String> = trying
            .iter()
            .filter(|(device, tries)| {
                tries.task.is_finished() || live.get(*device) != Some(&tries.served_at)
            })
            .map(|(device, _)| device.clone())
            .collect();
        for device in over {
            if let Some(mut tries) = trying.remove(&device) {
                tries.task.abort();
                let _ = (&mut tries.task).await;
            }
        }
        // gone, or moved: a follow begun at an address its delegation no
        // longer names is ended, and begun again below at the new one
        let gone: Vec<String> = {
            let followed = lock(&self.inner.followed);
            followed
                .delegated
                .iter()
                .filter(|(device, at)| live.get(*device) != Some(*at))
                .map(|(device, _)| device.clone())
                .collect()
        };
        for device in gone {
            lock(&self.inner.followed).delegated.remove(&device);
            self.unfollow(&device).await;
        }
        let mut first_tries = Vec::new();
        for (device, served_at) in live {
            let known = lock(&self.inner.followed).live.contains_key(&device);
            if known || device == me || trying.contains_key(&device) {
                continue;
            }
            let (tried, first_try) = oneshot::channel();
            let task = tokio::spawn(keep_trying(
                Arc::downgrade(&self.inner),
                device.clone(),
                served_at.clone(),
                tried,
            ));
            trying.insert(device, Trying { served_at, task });
            first_tries.push(first_try);
        }
        first_tries
    }

    /// Try once to follow a device this app delegates to. An error is a
    /// reason to try again: a device with nowhere to follow it is none.
    async fn follow_delegate(
        &self,
        device: &str,
        served_at: Option<&String>,
    ) -> Result<(), String> {
        let url = if let Some(origin) = served_at {
            // this app's own record says where: an address of its
            // operator's choosing, so plain HTTP is taken on any host
            let Some(url) = fastatp_core::resolve::firehose_at(origin, device, true) else {
                log::warn!(
                    "not following delegated {device}: its delegation's served_at is not an origin"
                );
                return Ok(());
            };
            url
        } else if device.starts_with("did:key:") {
            // its document is derived from the key and names no repo
            // host: its delegation can say where, or it can push
            log::debug!("not following delegated {device}: a did:key names no repo host");
            return Ok(());
        } else {
            let document = self
                .inner
                .resolver
                .resolve(device)
                .await
                .map_err(|error| format!("its DID document: {error}"))?;
            let Some(url) = fastatp_core::resolve::firehose_url(
                &document,
                device,
                &self.inner.plain_http_hosts,
            ) else {
                log::info!(
                    "not following delegated {device}: its document names no repo host this \
                     app follows (none, or plain HTTP on a host not in plain_http_hosts)"
                );
                return Ok(());
            };
            url
        };
        let source = Box::new(WebSocketSource::new(url));
        let following = self.follow_from(device, source, None, None, Some(served_at));
        match following.await {
            Ok(()) | Err(AppError::Closed) => Ok(()),
            Err(error) => Err(error.to_string()),
        }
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
                draining.extend(followed.delegates.take());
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
            if let Some(health) = &follow.health {
                health.set(Health::Closed);
            }
            follow.status.end();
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
        let asked = Asked::of(&request, &call)?;
        let deadline = call
            .timeout
            .map(|limit| tokio::time::Instant::now() + limit);

        // following before the request goes out
        self.follow(peer_did, source).await?;

        let key = (call.reply_type.clone(), asked.correlation);
        let (waiting, _on_the_books) = self.wait_for(key, peer_did)?;
        self.emit(&asked.collection, &asked.rkey, request).await?;
        self.answered(waiting, deadline, call.timeout).await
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
            rev: verified.rev,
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
        self.inner.note_attestation(&envelope);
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
            // a stranger chose the address, so why it did not answer is for
            // this log: in the answer it would describe this network to them
            Err(PushError::Invalid(VerifyError::Unresolved(why)))
                if why.is_not_found() || matches!(why, ResolveError::Timeout { .. }) =>
            {
                log::debug!("a pushed proof was not checked: {why}");
                Response::error(400, "invalid", NOT_FETCHED)
            }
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

    /// Serve this app at `addr` (`"127.0.0.1:8001"`, or port 0 for any
    /// free one) until it stops, which it does only on an error. Its
    /// server's account is announced first. A builder serving the
    /// [`router`](Self::router) on their own stack does not need it.
    pub async fn serve(&self, addr: impl tokio::net::ToSocketAddrs) -> Result<(), AppError> {
        Ok(self
            .start(addr)
            .await?
            .wait()
            .await
            .map_err(PeerServerError::from)?)
    }

    /// As [`serve`](Self::serve), in the background: what comes back says
    /// where it is served ([`Serving::firehose_url`](crate::server::Serving::firehose_url)
    /// is what a follower is given) and stops it.
    pub async fn start(
        &self,
        addr: impl tokio::net::ToSocketAddrs,
    ) -> Result<crate::server::Serving, AppError> {
        // bound first: a port that cannot be had announces nothing
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(PeerServerError::from)?;
        self.inner.server.announce().await?;
        Ok(crate::server::Serving::on(listener, self.router()).map_err(PeerServerError::from)?)
    }
}

/// The most of a refusal's body that [`push_proof`] keeps.
const REASON_BYTES: usize = 4096;

/// How long a push may take, from the first byte to the answer.
const PUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Push one record proof ([`Repo::prove`](crate::repo::Repo::prove)) to
/// the app at `url`, its [`PUSH_INTAKE_PATH`]. It is the one thing a peer
/// that hosts nothing sends: the proof stands on its own, and whoever
/// takes it verifies it against the signer's DID. No redirect is
/// followed. A host that does not take it is
/// [`AppError::PushRefused`], with the status and the reason it gave.
///
/// At an `http://` address a WireGuard key derives, the proof goes over the
/// post-quantum tunnel, as a private repo is read
/// ([`WebSocketSource::pq_tunnel`](crate::source::WebSocketSource::pq_tunnel)),
/// and an app there that does not speak it is an error.
///
/// It goes through the operating system's network. For a tunnel that lives
/// inside the program, use [`Push`].
pub async fn push_proof(url: &str, proof: &[u8]) -> Result<(), AppError> {
    Push::to(url).send(proof).await
}

/// [`push_proof`] with a say in how it gets there.
///
/// ```no_run
/// use fastatp::app::Push;
///
/// # async fn push(proof: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
/// Push::to("http://[fd5a::1]:8000/xrpc/com.fastatp.repo.pushProof")
///     .connector(|host: String, port: u16| async move {
///         // a stream through the program's own tunnel goes here
///         tokio::net::TcpStream::connect((host.as_str(), port)).await
///     })
///     .send(proof)
///     .await?;
/// # Ok(())
/// # }
/// ```
///
/// With `fastatp::tunnel` the connector is `tunnel.connector()`.
#[derive(Clone)]
pub struct Push {
    url: String,
    dial: Option<crate::source::Dial>,
    pq_tunnel: Option<bool>,
}

impl std::fmt::Debug for Push {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Push")
            .field("url", &self.url)
            .field("connector", &self.dial.is_some())
            .field("pq_tunnel", &self.pq_tunnel)
            .finish()
    }
}

impl Push {
    /// To the app at `url`: its [`PUSH_INTAKE_PATH`], or a route of its own.
    pub fn to(url: impl Into<String>) -> Push {
        Push {
            url: url.into(),
            dial: None,
            pq_tunnel: None,
        }
    }

    /// Open the connection with `dial`, given the host (an IPv6 address
    /// without brackets) and the port, instead of through the operating
    /// system: what a
    /// [`WebSocketSource`](crate::source::WebSocketSource::connector) takes.
    /// At an `https://` address TLS is still spoken over it.
    pub fn connector<F, Fut, S>(mut self, dial: F) -> Self
    where
        F: Fn(String, u16) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<S>> + Send + 'static,
        S: crate::source::Connection,
    {
        self.dial = Some(crate::source::dial_with(dial));
        self
    }

    /// Push over the post-quantum tunnel, or not. Unset, it is used at an
    /// `http://` address a WireGuard key derives and nowhere else, so set it
    /// as you do for a source that reads from the same host
    /// ([`WebSocketSource::pq_tunnel`](crate::source::WebSocketSource::pq_tunnel)).
    /// At an `https://` address it is an error.
    pub fn pq_tunnel(mut self, on: bool) -> Self {
        self.pq_tunnel = Some(on);
        self
    }

    /// Push one proof, as [`push_proof`] does: in ten seconds, following no
    /// redirect.
    pub async fn send(&self, proof: &[u8]) -> Result<(), AppError> {
        let (status, said) = tokio::time::timeout(PUSH_TIMEOUT, self.post(proof))
            .await
            .map_err(|_| AppError::PushFailed(format!("no answer in {PUSH_TIMEOUT:?}")))?
            .map_err(AppError::PushFailed)?;
        if !(200..300).contains(&status) {
            return Err(AppError::PushRefused {
                status,
                reason: String::from_utf8_lossy(&said).into_owned(),
            });
        }
        Ok(())
    }

    /// POST a proof: the status, and the start of what was answered.
    async fn post(&self, proof: &[u8]) -> Result<(u16, Vec<u8>), String> {
        const CAR: &str = "application/vnd.ipld.car";
        let (dial, pq_tunnel) = (self.dial.as_ref(), self.pq_tunnel);
        let dialed =
            crate::source::post_dialed(&self.url, dial, pq_tunnel, CAR, proof, REASON_BYTES);
        match dialed.await {
            Some(answered) => answered,
            None => post(&self.url, CAR, proof).await,
        }
    }
}

/// POST a proof to `url` through the operating system's network.
async fn post(
    url: &str,
    content_type: &'static str,
    proof: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let client = crate::http_client::Client::build(|builder| {
        builder.redirect(reqwest::redirect::Policy::none())
    })?;
    let mut answer = client
        .to(url)?
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .body(proof.to_vec())
        .send()
        .await
        .map_err(|error| crate::http_client::why(&error.without_url()))?;
    // what was read before the body ended, broke off or ran long
    let mut said = Vec::new();
    if answer.status().is_success() {
        return Ok((answer.status().as_u16(), said)); // nothing it adds is waited for
    }
    while let Ok(Some(chunk)) = answer.chunk().await {
        said.extend_from_slice(&chunk);
        if said.len() >= REASON_BYTES {
            said.truncate(REASON_BYTES);
            break;
        }
    }
    Ok((answer.status().as_u16(), said))
}

/// Try to follow a device `app` delegates to until it is followed, or
/// there is nowhere to follow it. `tried` is dropped after the first try.
/// The app is not held between tries, so waiting never keeps it alive.
async fn keep_trying(
    app: Weak<Inner>,
    device: String,
    served_at: Option<String>,
    tried: oneshot::Sender<()>,
) {
    let mut tried = Some(tried);
    for attempt in 0u32.. {
        let Some(inner) = app.upgrade() else {
            return;
        };
        let app = PeerApp { inner };
        // a delegation that is deleted ends these tries; one that expires
        // changes nothing in the repo, so it is looked for here
        if attempt > 0 && app.delegated_now().await.get(&device) != Some(&served_at) {
            return;
        }
        let outcome = app.follow_delegate(&device, served_at.as_ref()).await;
        drop(app);
        drop(tried.take());
        let Err(why) = outcome else {
            return;
        };
        if attempt == 0 {
            log::warn!("not following delegated {device}: {why}; trying again until it answers");
        } else {
            log::debug!("not following delegated {device} yet: {why}");
        }
        tokio::time::sleep(crate::source::backoff(attempt, LONGEST_DELEGATE_WAIT)).await;
    }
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

/// The repos an app holds, as a delegation walk reads them: the ones its
/// server hosts, then the copies it follows.
struct HeldRepos<'a>(&'a PeerApp);

impl DelegationSource for HeldRepos<'_> {
    fn delegations<'a>(
        &'a self,
        did: &'a str,
        now_micros: i64,
    ) -> BoxFuture<'a, Option<Vec<(String, Delegation)>>> {
        Box::pin(async move {
            if let Some(handle) = self.0.server().hosted(did).await {
                let repo = handle.repo().await;
                return Some(live_delegations_in(&*repo, now_micros, Some(did)));
            }
            let mirror = self.0.mirror(did).await?;
            Some(live_delegations_in(&*mirror, now_micros, Some(did)))
        })
    }
}

/// A read of the verified copy of a followed repo, from
/// [`PeerApp::mirror`]. It derefs to the [`RepoMirror`], so everything
/// it offers to read is here; nothing can change it. The follow applies
/// no frame while one is held.
pub struct MirrorRead(async_lock::RwLockReadGuardArc<RepoMirror>);

impl std::ops::Deref for MirrorRead {
    type Target = RepoMirror;

    fn deref(&self) -> &RepoMirror {
        &self.0
    }
}

impl std::fmt::Debug for MirrorRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MirrorRead").field(&**self).finish()
    }
}

/// Where a follow's mirror is, and whether the follow is over, with a
/// wait on either changing.
#[derive(Clone)]
struct Held(Arc<watch::Sender<HeldNow>>);

#[derive(Default)]
struct HeldNow {
    status: Option<FollowStatus>,
    over: bool,
}

impl Held {
    fn new(status: Option<FollowStatus>) -> Self {
        Held(Arc::new(watch::Sender::new(HeldNow {
            status,
            over: false,
        })))
    }

    fn get(&self) -> Option<FollowStatus> {
        self.0.borrow().status.clone()
    }

    /// Wakes a wait only when the status changed.
    fn set(&self, status: Option<FollowStatus>) {
        self.0.send_if_modified(|now| {
            let changed = now.status != status;
            now.status = status;
            changed
        });
    }

    fn end(&self) {
        self.0
            .send_if_modified(|now| !std::mem::replace(&mut now.over, true));
    }

    async fn changed_from(&self, since: Option<&str>) -> Option<String> {
        let mut seen = self.0.subscribe();
        let now = seen
            .wait_for(|now| {
                // a follow that holds nothing yet has nothing to answer
                // with, whatever rev was seen before
                now.over
                    || now
                        .status
                        .as_ref()
                        .is_some_and(|status| Some(status.rev.as_str()) != since)
            })
            .await
            .ok()?;
        if now.over {
            return None;
        }
        now.status.as_ref().map(|status| status.rev.clone())
    }
}

/// One follow: a source, the mirror it feeds, and the queue its verified
/// records leave by.
struct Following {
    app: Weak<Inner>,
    id: u64,
    did: String,
    source: Box<dyn FrameSource>,
    /// written only here, each time for no longer than a frame or a
    /// checkpoint takes to apply; read by [`PeerApp::mirror`]
    mirror: Arc<async_lock::RwLock<RepoMirror>>,
    /// where the mirror is, for the app to answer `follow_status` with
    status: Held,
    queue: mpsc::Sender<Envelope>,
    stop: Arc<Notify>,
    /// Set while the repo fetched when the follow began may already hold
    /// the events the stream sends first. The subscription was open
    /// before the fetch, so nothing written meanwhile is missed: such an
    /// event is not news, and only tells the follow where the stream is.
    overlap: bool,
    /// Set while the repo is still to be fetched for the first time,
    /// because the producer would not give it: each new connection asks.
    owed: bool,
}

impl Following {
    async fn run(mut self) {
        // set when the follow ends and nobody asked it to
        let mut ended: Option<(Ended, Option<SourceError>)> = None;
        let mut carry_on = true;
        let first_copy = self.overlap;
        if self.overlap {
            // a source may wait a long time for a producer that is not there
            // yet, and an unfollow does not wait with it
            let stop = self.stop.clone();
            let first = tokio::select! {
                biased;
                () = stop.notified() => None,
                learned = self.recover() => learned,
            };
            match first {
                Some(learned) => {
                    // a copy that was not adopted (refused as older than
                    // the floor, or not fetched) holds nothing to overlap
                    self.overlap = self.mirror.read().await.status().is_some();
                    self.deliver(learned).await;
                }
                None => carry_on = false,
            }
        }
        let watch = self.source.health();
        let mut seen = watch.as_ref().map(HealthWatch::get);
        loop {
            // a first copy that ended the follow leaves nothing to read
            if !carry_on {
                break;
            }
            // the first fetch failed, as it does for a reader not let in yet
            self.owed =
                first_copy && watch.is_some() && self.mirror.read().await.status().is_none();
            let frame = tokio::select! {
                biased;
                () = self.stop.notified() => break,
                // before a frame that is ready too, or a busy source would
                // put the repo off
                now = reconnected(watch.as_ref(), seen.as_ref()), if self.owed => {
                    // connected again and holding nothing: ask for the repo
                    // again, or it would wait for the producer's next write
                    seen = Some(now);
                    let stop = self.stop.clone();
                    let learned = tokio::select! {
                        biased;
                        () = stop.notified() => None,
                        learned = self.recover() => learned,
                    };
                    let Some(learned) = learned else { break };
                    self.status.set(self.mirror.read().await.status());
                    self.overlap = self.mirror.read().await.status().is_some();
                    self.deliver(learned).await;
                    continue;
                }
                frame = self.source.next() => frame,
            };
            match frame {
                Ok(Some(frame)) => {
                    let carry_on = self.take(&frame).await;
                    self.status.set(self.mirror.read().await.status());
                    if !carry_on {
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
                    let carry_on = self.refused(unread).await;
                    self.status.set(self.mirror.read().await.status());
                    if !carry_on {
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
        // over, whatever the source does on close, and before a close
        // that may take its time: a wait on its health is woken
        if let Some(health) = self.source.health() {
            health.set(Health::Closed);
        }
        self.status.end();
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
        let before: Option<BTreeMap<String, Cid>> = match is_sync {
            true => Some(self.mirror.read().await.entries().clone()),
            false => None,
        };

        let handled = self.mirror.write().await.handle_frame(frame).await;
        let mut found: Vec<(String, Cid, Value)> = match handled {
            Ok(records) => records
                .into_iter()
                .map(|new| (new.path, new.cid, new.record))
                .collect(),
            // an event the repo fetched at the start already holds
            Err(MirrorError::Event(SyncError::Stale { .. })) if self.overlap => {
                let seq = decode_frame(frame)
                    .ok()
                    .and_then(|(_, body)| body.get("seq").and_then(Value::as_integer));
                if let Some(seq) = seq {
                    let mut mirror = self.mirror.write().await;
                    if mirror.seq().is_none_or(|held| seq > held) {
                        mirror.resume_from(seq);
                        drop(mirror);
                        self.source.advance(seq);
                    }
                }
                return true;
            }
            // an event that was refused, or the producer's own word that
            // the stream cannot be followed from here (a cursor it no
            // longer has, a consumer it dropped)
            Err(error) => return self.refused(error).await,
        };
        // only an event that moved the repo ends the overlap: an
        // #identity, #account or #info between says nothing of it
        if self.overlap
            && decode_frame(frame).is_ok_and(|(header, _)| {
                matches!(
                    header.get("t").and_then(Value::as_str),
                    Some("#commit" | "#sync")
                )
            })
        {
            self.overlap = false;
        }

        let resync = self.mirror.read().await.resync_target().is_some();
        if resync {
            // what this brings is counted below, against what was held
            // before the #sync
            if self.recover().await.is_none() {
                return false;
            }
        }
        if let Some(before) = before {
            found.extend(learned_since(&self.mirror, &before).await);
        }
        // the resume point follows verification: a reconnect replays
        // from the last event applied
        let seq = self.mirror.read().await.seq();
        if let Some(seq) = seq {
            self.source.advance(seq);
        }

        self.deliver(found).await;
        true
    }

    /// Queue verified records for their handlers.
    async fn deliver(&mut self, found: Vec<(String, Cid, Value)>) {
        // before the records go to their handlers, whichever way they
        // came (an event, a #sync, a checkpoint after a refusal), so a
        // handler that saves the status saves the one its record came with
        let status = self.mirror.read().await.status();
        self.status.set(status.clone());
        let Some(FollowStatus { rev, .. }) = status else {
            return; // a mirror with no commit yet holds no records
        };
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
                rev: rev.clone(),
            };
            // a call waiting for this record has it now: before the
            // queue, so a full one cannot cost a call its reply
            if let Some(app) = self.app.upgrade() {
                app.answer(&envelope);
                app.note_attestation(&envelope);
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
            // a refusal, and nothing held: the repo is asked for when the
            // source is connected again
            Next::Recover if kind == Refusal::ProducerError && self.owed => {}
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
        let before = {
            let mut mirror = self.mirror.write().await;
            let before = mirror.entries().clone();
            mirror.load_checkpoint(&fetched.car).await?;
            if let Some(seq) = fetched.seq {
                mirror.resume_from(seq);
            }
            before
        };
        if let Some(seq) = fetched.seq {
            self.source.advance(seq);
        }
        Ok(learned_since(&self.mirror, &before).await)
    }
}

/// Wait until `watch` tells of a connection later than the one in `seen`,
/// and answer with it.
async fn reconnected(watch: Option<&HealthWatch>, seen: Option<&Health>) -> Health {
    let Some(watch) = watch else {
        return std::future::pending().await;
    };
    let mut now = watch.get();
    while !matches!(now, Health::Connected { .. }) || Some(&now) == seen {
        now = watch.changed_from(&now).await;
    }
    now
}

/// The records held now that were not held in `before`, or were
/// another version there.
async fn learned_since(
    mirror: &async_lock::RwLock<RepoMirror>,
    before: &BTreeMap<String, Cid>,
) -> Vec<(String, Cid, Value)> {
    let mirror = mirror.read().await;
    let mut learned = Vec::new();
    for (path, cid) in mirror.entries() {
        if before.get(path) == Some(cid) {
            continue;
        }
        let Some((collection, rkey)) = path.split_once('/') else {
            continue;
        };
        if let Ok(Some(record)) = mirror.get_record(collection, rkey) {
            learned.push((path.clone(), cid.clone(), record));
        }
    }
    learned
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

#[cfg(test)]
mod delegate_tests {
    use super::*;
    use crate::authz::DELEGATION_COLLECTION;

    /// Knows nobody, and counts who asked.
    #[derive(Clone, Default)]
    struct Nobody(Arc<AtomicU64>);

    impl Resolver for Nobody {
        fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move { Err(ResolveError::NoResolver(did.to_owned())) })
        }
    }

    // an expiry changes nothing in the repo, so the tries look for it
    #[tokio::test]
    async fn a_device_is_not_tried_past_its_delegations_end() {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let repo = Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap();
        let asked = Nobody::default();
        let app = PeerApp::new(PeerServer::new(repo), asked.clone());
        let brief = "did:web:brief.example";
        let vouch = Delegation::new(app.did(), brief).expires_at(iso(now_micros() + 900_000));
        app.emit(DELEGATION_COLLECTION, "brief", vouch.to_value())
            .await
            .unwrap();

        let mut trying = HashMap::new();
        for tried in app.mind_delegates(&mut trying).await {
            let _ = tried.await;
        }
        assert_eq!(asked.0.load(Ordering::Relaxed), 1);
        let tries = &mut trying.get_mut(brief).unwrap().task;
        tokio::time::timeout(Duration::from_secs(5), tries)
            .await
            .expect("the tries ended with the delegation")
            .unwrap();
        // not asked for again
        assert_eq!(asked.0.load(Ordering::Relaxed), 1);
        app.close().await;
    }
}
