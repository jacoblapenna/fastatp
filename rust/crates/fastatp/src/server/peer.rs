//! The peer server: hosts repos, and serves them over the
//! `com.atproto.sync` routes and a firehose.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fastatp_core::challenge::Speaker;
use fastatp_core::cid::Cid;
use fastatp_core::crypto::decode_ecdsa_did_key;
use fastatp_core::dagcbor::{DagCborError, Value};
use fastatp_core::doorman::{self, Caller, CatchUp, OwnerClaim, Standing, Verdict};
use fastatp_core::serve::{self, Hosted, Listing, Refusal, SyncRoute};
use fastatp_core::sync::{self, CommitFrame};
use fastatp_core::unsigned::{self, UnsignedRoute};
use thiserror::Error;

use super::gate::BrowserGate;
use super::{Method, Request, Response};
use crate::authz::{live_capabilities, DELEGATION_COLLECTION};
use crate::json;
use crate::policy::{RefusedRead, RefusedReadHandler, Unadmitted};
use crate::repo::{CommitEvent, Repo, RepoError, WriteOp};
use crate::BoxFuture;

/// The collection a repo keeps its capability records in.
pub const CAPABILITY_COLLECTION: &str = "com.fastatp.auth.capability";

const DEFAULT_BACKFILL: usize = 512;

/// Why a peer server could not do what it was asked.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PeerServerError {
    /// The repo failed: its storage, its pen, or the write itself.
    #[error(transparent)]
    Repo(#[from] RepoError),
    /// A frame could not be encoded.
    #[error("could not encode a firehose frame: {0}")]
    Frame(#[from] DagCborError),
    /// A repo for this DID is already hosted.
    #[error("already hosting a repo for {0:?}")]
    AlreadyHosting(String),
    /// Owner pull was asked for a repo this host holds the pen of.
    #[error(
        "owner pull for {0:?} needs a frozen repo (one opened with no pen): a host serving a \
         repo to its own pen never holds that pen"
    )]
    OwnerPullNeedsFrozen(String),
    /// The primary repo is the peer's own and stays hosted.
    #[error("cannot unregister the primary repo")]
    PrimaryStays,
    /// The host's DID given to describe the server is not a DID.
    #[error("the host's DID {0:?} is not a DID")]
    NotADid(String),
    /// The port could not be opened, or serving on it failed.
    #[error("could not serve: {0}")]
    Io(#[from] std::io::Error),
}

/// Who is asking, and what proved it.
///
/// The proof is the scope of the evidence. A caller that signed a
/// challenge with the key its `did:key` names is proved by
/// [`signature`](ResolvedCaller::signature). One whose identity was
/// established by records in a repo (a tunnel bound by a capability there,
/// or a delegation chain rooted there) is proved
/// [`by that repo`](ResolvedCaller::by_repo). The capability rule needs
/// only the DID. The owner rule needs the proof to be a signature or to
/// come from the repo being read, because any hosted repo's records can
/// name any DID, and a record in another repo must never make someone the
/// owner of this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCaller {
    did: String,
    proof: Option<String>,
}

impl ResolvedCaller {
    /// A DID with no stated proof: good for the capability rule, never for
    /// owner pull.
    pub fn unscoped(did: impl Into<String>) -> Self {
        ResolvedCaller {
            did: did.into(),
            proof: None,
        }
    }

    /// A `did:key` that signed a challenge with the key it names.
    pub fn signature(did: impl Into<String>) -> Self {
        ResolvedCaller {
            did: did.into(),
            proof: Some("signature".to_owned()),
        }
    }

    /// A DID established by records in the repo of `repo_did`.
    pub fn by_repo(did: impl Into<String>, repo_did: &str) -> Self {
        ResolvedCaller {
            did: did.into(),
            proof: Some(format!("repo:{repo_did}")),
        }
    }

    /// The caller's DID.
    pub fn did(&self) -> &str {
        &self.did
    }
}

/// The doorman's identity seam: maps a request to the caller it comes
/// from, or `None` when it cannot be tied to one.
///
/// A gated repo is read only by a caller this names. A server with no
/// resolver names nobody, so its gated repos refuse everyone: the doorman
/// fails closed. [`PeerServerBuilder::tunnel_callers`] is the resolver
/// for a peer that admits over WireGuard. The resolver says who is asking. Whether that caller may
/// read is never its call: that is read from the repo's own records.
pub trait CallerResolver: Send + Sync {
    /// Who this request comes from.
    fn resolve<'a>(&'a self, request: &'a Request) -> BoxFuture<'a, Option<ResolvedCaller>>;
}

/// A builder's index for the tunnel doorman: which hosted repo granted
/// the key behind an overlay address, and to whom.
///
/// Without one, the doorman reads every hosted repo's capabilities to
/// name a caller, which suits a peer hosting a few repos and not a host
/// of many. That host keeps "this address is this DID, granted in this
/// repo" in its own database, updated as owners write and delete
/// capabilities in the repos it hosts, and answers from it here.
///
/// The index decides nothing. It only says where to look first: an
/// answer is used once the named repo, read then and there, still holds a
/// live capability for that DID whose key derives this very address. A
/// miss, or an answer the repo no longer backs, falls back to reading the
/// repos. So a stale index costs time and never admits anyone.
pub trait AddressLookup: Send + Sync {
    /// The DID an overlay address belongs to and the DID of the repo
    /// whose capability granted its key, or `None` for a miss.
    fn lookup(&self, address: std::net::Ipv6Addr) -> BoxFuture<'_, Option<(String, String)>>;
}

/// How a server learns who is asking.
#[derive(Clone)]
enum Callers {
    /// It does not: a gated repo refuses everyone.
    Nobody,
    /// By the tunnel address the request came from.
    Tunnel,
    /// By the builder's own resolver.
    Resolver(Arc<dyn CallerResolver>),
}

type OwnerRule = Arc<dyn Fn(&Repo) -> Option<String> + Send + Sync>;

#[derive(Clone)]
enum OwnerPull {
    Off,
    HeadCommit,
    Rule(OwnerRule),
    /// The pen the identity's shelved chain head names, read again on
    /// every ask: what a [`RepoIntake`](super::RepoIntake) hosts with.
    Chain(Arc<dyn super::DidSource>),
}

/// How a repo is hosted: who may read it, and for how long.
///
/// [`Hosting::gated`] is the default shape: the doorman admits a reader
/// only when the repo's own records hold a live capability for it.
/// [`Hosting::public`] opens reads to anyone.
#[derive(Clone)]
pub struct Hosting {
    public: bool,
    pq_tunnel: bool,
    owner: OwnerPull,
    backfill_window: Option<usize>,
    expires_at: Option<SystemTime>,
}

impl fmt::Debug for Hosting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hosting")
            .field("public", &self.public)
            .field("pq_tunnel", &self.pq_tunnel)
            .field("owner_pull", &!matches!(self.owner, OwnerPull::Off))
            .field("backfill_window", &self.backfill_window)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Hosting {
    /// Readable only by callers the doorman admits.
    pub fn gated() -> Self {
        Hosting {
            public: false,
            pq_tunnel: true,
            owner: OwnerPull::Off,
            backfill_window: None,
            expires_at: None,
        }
    }

    /// Readable by anyone.
    pub fn public() -> Self {
        Hosting {
            public: true,
            ..Hosting::gated()
        }
    }

    /// Whether a gated repo is served only to a reader on the post-quantum
    /// tunnel: TLS 1.3 with ML-KEM, inside WireGuard (ADR 0018). It is
    /// required unless this says `false`. WireGuard's own key exchange is one a
    /// quantum computer breaks, so without it, traffic recorded today can
    /// be read by whoever has one later.
    ///
    /// A reader at an address a WireGuard key derives asks for it by
    /// itself; at any other address it says so
    /// ([`WebSocketSource::pq_tunnel`](crate::source::WebSocketSource::pq_tunnel)).
    /// One that is let in and does not is told so
    /// ([`Refusal::PostQuantumRequired`](super::Refusal::PostQuantumRequired));
    /// a stranger is told what a stranger always is. [`Serving`](super::Serving)
    /// takes both kinds on one port, so nothing else is set up. A router
    /// served some other way has not seen the exchange, so it refuses:
    /// such a carrier says so itself
    /// ([`Request::with_pq_tunnel`](super::Request::with_pq_tunnel), or
    /// `OverPqTunnel` in the extensions of a request to its router).
    ///
    /// A browser that a [`BrowserGate`] named may still read from outside
    /// the tunnel: it comes over the web's own HTTPS, which is its host's
    /// to set up. On a public repo this changes nothing.
    pub fn pq_tunnel(mut self, on: bool) -> Self {
        self.pq_tunnel = on;
        self
    }

    /// Let the pen that writes a gated repo, and the identity itself
    /// through a delegated device, read it back with no capability record:
    /// a host serving a repo to its own pen is that peer reaching its own
    /// storage, not a subscriber.
    ///
    /// The caller is the owner when it is a `did:key` whose key verifies
    /// the head commit. That admits a rotated-out pen until the new one
    /// pushes; use [`owner_rule`](Hosting::owner_rule) when the host knows
    /// the current signer. The repo must be frozen (opened with no signer): a
    /// host holding the pen of a repo it serves to that pen is the custody
    /// shape FastATP forbids.
    pub fn owner_pull(mut self) -> Self {
        self.owner = OwnerPull::HeadCommit;
        self
    }

    /// Owner pull, with the host's own answer to "which pen writes this
    /// repo right now" (a `did:key`), for a host that knows better than
    /// the head commit: from the identity's chain head, say, which names a
    /// freshly rotated pen before it has signed anything.
    pub fn owner_rule(
        mut self,
        rule: impl Fn(&Repo) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.owner = OwnerPull::Rule(Arc::new(rule));
        self
    }

    /// Owner pull by the pen the identity's shelved chain head names.
    pub(crate) fn owner_chain(mut self, shelf: Arc<dyn super::DidSource>) -> Self {
        self.owner = OwnerPull::Chain(shelf);
        self
    }

    /// How many frames to keep for subscribers that resume with a cursor.
    /// The server's own window when not set.
    pub fn backfill_window(mut self, frames: usize) -> Self {
        self.backfill_window = Some(frames);
        self
    }

    /// Retire the repo this long from now.
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.expires_at = SystemTime::now().checked_add(ttl);
        self
    }

    /// Retire the repo at this time. Past it the repo is not routed
    /// (`RepoNotFound`) and its subscribers are cut.
    pub fn expires_at(mut self, at: SystemTime) -> Self {
        self.expires_at = Some(at);
        self
    }
}

type Frame = (u64, Arc<[u8]>);

/// One repo's firehose: the frames kept for resuming subscribers, and the
/// subscribers listening now.
#[derive(Default)]
struct Stream {
    backfill: VecDeque<Frame>,
    subscribers: Vec<(u64, async_channel::Sender<Frame>)>,
    next_id: u64,
}

/// A server's count of changes that may have changed who is admitted, or
/// who a caller is, shared by every repo it hosts: a commit touching a
/// capability or a delegation, a head replaced whole, a repo no longer
/// hosted. An open subscriber is checked again when it moves, and a task
/// can wait for it to move.
#[derive(Default)]
pub(crate) struct Grants {
    count: AtomicU64,
    moved: event_listener::Event,
}

impl Grants {
    fn changed(&self) {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.moved.notify(usize::MAX);
    }

    pub(crate) fn count(&self) -> u64 {
        self.count.load(Ordering::SeqCst)
    }

    /// Wait until the count is no longer `since`, and answer what it is:
    /// what `PeerApp::follow_delegates` waits on, so built with the app's
    /// `http` feature.
    #[cfg(feature = "http")]
    pub(crate) async fn changed_from(&self, since: u64) -> u64 {
        loop {
            let listener = self.moved.listen();
            let now = self.count();
            if now != since {
                return now;
            }
            listener.await;
        }
    }
}

/// One hosted repo with its own seq, backfill and subscribers.
///
/// Each repo carries its own position: a repo that is retired must not
/// tear its numbers out of a sequence other followers still read, so
/// its seq, backfill and subscribers are its own (the server's
/// [`Grants`] count is what repos share).
struct Host {
    did: String,
    repo: async_lock::RwLock<Repo>,
    public: bool,
    pq_tunnel: bool,
    owner: OwnerPull,
    expires_at: Option<SystemTime>,
    window: usize,
    stream: Mutex<Stream>,
    /// The hosting status the last `#account` frame announced.
    hosted: Mutex<Hosted>,
    announced: async_lock::Mutex<bool>,
    /// Held across a grant or a revocation in this repo: each reads the
    /// live capabilities and then writes, and two must not interleave.
    authz: async_lock::Mutex<()>,
    /// The server's count of changes that may have changed who is
    /// admitted, shared by every repo it hosts: a commit touching a
    /// capability or a delegation, a head replaced whole, a repo no longer
    /// hosted. A subscriber admitted under one count is checked again when
    /// it moves.
    grants: Arc<Grants>,
}

impl Host {
    fn new(repo: Repo, hosting: Hosting, window: usize, grants: Arc<Grants>) -> Host {
        Host {
            did: repo.did().to_owned(),
            repo: async_lock::RwLock::new(repo),
            public: hosting.public,
            pq_tunnel: hosting.pq_tunnel,
            owner: hosting.owner,
            expires_at: hosting.expires_at,
            window: hosting.backfill_window.unwrap_or(window),
            stream: Mutex::new(Stream::default()),
            hosted: Mutex::new(Hosted::active()),
            announced: async_lock::Mutex::new(false),
            authz: async_lock::Mutex::new(()),
            grants,
        }
    }

    /// Who is admitted may have changed: open subscribers ask again before
    /// their next frame.
    fn grants_changed(&self) {
        self.grants.changed();
    }

    fn stream(&self) -> MutexGuard<'_, Stream> {
        self.stream
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The hosting status the last `#account` frame announced: active
    /// until one says otherwise.
    fn hosted(&self) -> Hosted {
        self.hosted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Whether a caller let in has to come over the post-quantum tunnel
    /// first. A browser comes over the web, unless it is in the tunnel too.
    fn wants_sealed(&self, request: &Request, naming: &Naming) -> bool {
        let over_the_web = matches!(naming, Naming::Pen | Naming::Chain { .. })
            && !request.remote.is_some_and(crate::authz::in_overlay);
        !self.public && self.pq_tunnel && !request.pq_tunnel && !over_the_web
    }

    fn is_expired(&self, now: SystemTime) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }

    /// Keep a frame whose seq is already durable, in seq order, and hand
    /// it to every subscriber. A subscriber whose queue is full is
    /// dropped: it reads what it was already given and is then told it
    /// fell behind.
    fn emit_frame(&self, seq: u64, frame: Vec<u8>) {
        let frame: Arc<[u8]> = frame.into();
        let mut stream = self.stream();
        let at = stream.backfill.partition_point(|(kept, _)| *kept <= seq);
        stream.backfill.insert(at, (seq, frame.clone()));
        while stream.backfill.len() > self.window {
            stream.backfill.pop_front();
        }
        stream.subscribers.retain(|(_, queue)| {
            let kept = queue.try_send((seq, frame.clone())).is_ok();
            if !kept {
                queue.close();
            }
            kept
        });
    }

    /// A host announces the account before its commits: relays ignore
    /// commit and sync events for accounts they do not know to be active.
    /// Once per hosting; every emit and every write makes sure it happened
    /// first, and it counts as done only when both frames have landed.
    async fn announce(&self) -> Result<(), PeerServerError> {
        let mut announced = self.announced.lock().await;
        if *announced {
            return Ok(());
        }
        let mut repo = self.repo.write().await;
        self.identity_frame(&mut repo, None).await?;
        self.account_frame(&mut repo, true, None).await?;
        *announced = true;
        Ok(())
    }

    fn emit_commit(&self, event: &CommitEvent) -> Result<(), PeerServerError> {
        // who is admitted, or who a caller is, may have changed
        let grants = [CAPABILITY_COLLECTION, DELEGATION_COLLECTION];
        let touches = |path: &str| {
            grants.iter().any(|collection| {
                path.strip_prefix(collection)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        if event.ops.iter().any(|op| touches(&op.path)) {
            self.grants_changed();
        }
        let ops = event
            .ops
            .iter()
            .map(|op| sync::op_value(op.action, &op.path, op.cid.as_ref(), op.prev.as_ref()))
            .collect();
        let body = sync::commit_frame_body(CommitFrame {
            did: &self.did,
            seq: event.seq as i64,
            commit: &event.commit_cid,
            rev: &event.rev,
            since: event.since.as_deref(),
            blocks: &event.blocks_car(),
            ops,
            time: &now_iso(),
            prev_data: event.prev_data.as_ref(),
        });
        self.emit_frame(event.seq, sync::encode_frame("#commit", &body)?);
        Ok(())
    }

    async fn account_frame(
        &self,
        repo: &mut Repo,
        active: bool,
        status: Option<&str>,
    ) -> Result<(), PeerServerError> {
        let seq = repo.advance_seq().await?;
        let body = sync::account_frame_body(&self.did, seq as i64, &now_iso(), active, status);
        self.emit_frame(seq, sync::encode_frame("#account", &body)?);
        // what getRepoStatus and listRepos answer is what was announced
        *self
            .hosted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Hosted {
            active,
            reason: status.map(str::to_owned),
        };
        Ok(())
    }

    async fn identity_frame(
        &self,
        repo: &mut Repo,
        handle: Option<&str>,
    ) -> Result<(), PeerServerError> {
        let seq = repo.advance_seq().await?;
        let body = sync::identity_frame_body(&self.did, seq as i64, &now_iso(), handle);
        self.emit_frame(seq, sync::encode_frame("#identity", &body)?);
        Ok(())
    }

    /// A `#sync` frame of the current head at `seq`. Per the spec it
    /// carries the commit block only; a consumer that needs the contents
    /// fetches the checkpoint.
    fn sync_frame(&self, repo: &Repo, seq: u64) -> Result<Vec<u8>, PeerServerError> {
        let car = repo.commit_car()?;
        let body = sync::sync_frame_body(&self.did, seq as i64, repo.rev(), &car, &now_iso());
        Ok(sync::encode_frame("#sync", &body)?)
    }

    /// Cut every subscriber. Each reads what it was already given, and is
    /// then told to reconnect.
    fn close_subscribers(&self) {
        for (_, queue) in self.stream().subscribers.drain(..) {
            queue.close();
        }
    }

    /// Tell subscribers the account is no longer hosted here, then cut
    /// them. They are cut whatever becomes of the frame.
    async fn retire(&self) {
        // its delegations vouch for nobody now
        self.grants_changed();
        let told = async {
            self.announce().await?;
            let mut repo = self.repo.write().await;
            self.account_frame(&mut repo, false, Some("deactivated"))
                .await
        };
        if let Err(error) = told.await {
            log::warn!(
                target: "fastatp::server",
                "could not announce that {} is no longer hosted: {error}", self.did
            );
        }
        self.close_subscribers();
    }
}

struct Inner {
    primary: Arc<Host>,
    hosts: RwLock<HashMap<String, Arc<Host>>>,
    backfill_window: usize,
    resolver: Callers,
    /// Where the tunnel doorman looks first, when the builder keeps an index.
    tunnel_lookup: Option<Arc<dyn AddressLookup>>,
    /// Names browser callers, when the server has one.
    gate: Option<BrowserGate>,
    on_refused_read: RwLock<Option<Arc<dyn RefusedReadHandler>>>,
    /// The count every hosted repo moves when who is admitted may change.
    grants: Arc<Grants>,
    /// The host's own DID, when its operator turned `describeServer` on.
    host_did: Option<String>,
    /// Whether the unsigned reads are answered.
    unsigned_reads: bool,
    /// The identity documents it serves beside its repos, when given.
    identity: Option<super::DidServer>,
    /// Takes in pushed repos, when given.
    intake: Option<super::RepoIntake>,
}

impl Inner {
    fn host(&self, did: &str) -> Option<Arc<Host>> {
        self.hosts
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(did)
            .cloned()
    }

    fn remove(&self, did: &str) -> Option<Arc<Host>> {
        self.hosts
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(did)
    }

    /// Stop routing to this very host. Answers whether it was still the
    /// one hosted: a repo registered again under the same DID since it was
    /// looked up is another host, and stays.
    fn remove_host(&self, host: &Arc<Host>) -> bool {
        let mut hosts = self
            .hosts
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let same = hosts
            .get(&host.did)
            .is_some_and(|hosted| Arc::ptr_eq(hosted, host));
        if same {
            hosts.remove(&host.did);
        }
        same
    }

    fn dids(&self) -> Vec<String> {
        let mut dids: Vec<String> = self
            .hosts
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .keys()
            .cloned()
            .collect();
        dids.sort();
        dids
    }

    async fn unregister(&self, did: &str) -> Result<(), PeerServerError> {
        if did == self.primary.did {
            return Err(PeerServerError::PrimaryStays);
        }
        if let Some(host) = self.remove(did) {
            host.retire().await;
        }
        Ok(())
    }
}

/// Builds a [`PeerServer`].
pub struct PeerServerBuilder {
    repo: Repo,
    primary: Hosting,
    backfill_window: usize,
    resolver: Callers,
    tunnel_lookup: Option<Arc<dyn AddressLookup>>,
    gate: Option<BrowserGate>,
    host_did: Option<String>,
    unsigned_reads: bool,
    identity: Option<Arc<super::Documents>>,
    intake: Option<super::RepoIntake>,
}

impl PeerServerBuilder {
    /// How many frames each repo keeps for subscribers that resume with a
    /// cursor (512 when not set). The window is yours to size.
    pub fn backfill_window(mut self, frames: usize) -> Self {
        self.backfill_window = frames;
        self
    }

    /// The doorman's identity seam for gated repos. Without one, and
    /// without [`tunnel_callers`](Self::tunnel_callers), a gated repo
    /// refuses everyone.
    pub fn caller_resolver(mut self, resolver: impl CallerResolver + 'static) -> Self {
        self.resolver = Callers::Resolver(Arc::new(resolver));
        self
    }

    /// Name a caller by the tunnel address its request came from: the
    /// subject of a live capability, in a repo hosted here, whose
    /// WireGuard key derives that address
    /// ([`PeerServer::tunnel_caller`]). This is the doorman for a peer
    /// that admits with [`Reconciler::grant`](crate::authz::Reconciler::grant).
    ///
    /// Choosing it is saying that an overlay address can only reach this
    /// server through its WireGuard interface, where the kernel has
    /// already checked the key. That holds when the interface owns the
    /// overlay prefix, as a configured one does. Do not choose it for a
    /// server whose carrier would hand over a source address somebody
    /// else could have written, such as a forwarded-for header.
    pub fn tunnel_callers(mut self) -> Self {
        self.resolver = Callers::Tunnel;
        // the last choice is the whole choice: no index from an earlier one
        self.tunnel_lookup = None;
        self
    }

    /// [`tunnel_callers`](Self::tunnel_callers), asking `lookup` where to
    /// look before reading every hosted repo: the doorman for a host of
    /// many repos. See [`AddressLookup`] for what the index is trusted
    /// with, which is nothing.
    pub fn tunnel_callers_with(mut self, lookup: impl AddressLookup + 'static) -> Self {
        self.resolver = Callers::Tunnel;
        self.tunnel_lookup = Some(Arc::new(lookup));
        self
    }

    /// Host the primary repo gated: readable only by callers the doorman
    /// admits, by a live capability in its own records, as any
    /// other gated repo. Without this it is public: anyone who reaches the
    /// server reads it, admitted to a hosted repo or not. That is right for
    /// a server hosting one repo behind a tunnel, where reaching the server
    /// is the admission.
    pub fn gated(mut self) -> Self {
        self.primary.public = false;
        self
    }

    /// [`Hosting::pq_tunnel`], for the primary repo.
    pub fn pq_tunnel(mut self, on: bool) -> Self {
        self.primary.pq_tunnel = on;
        self
    }

    /// Let browsers read gated repos here: the server answers
    /// [`CHALLENGE_PATH`](super::CHALLENGE_PATH) with a nonce, and a
    /// request that carries a pen's signed answer is named by `gate`
    /// ([`PeerServer::browser_caller`]) when the server's own resolver
    /// names nobody. A caller with a tunnel address or one your resolver
    /// knows is still named that way first.
    pub fn browser_gate(mut self, gate: BrowserGate) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Answer `com.atproto.server.describeServer` with `host_did`, the
    /// host's own DID, and no domains to make an account under.
    ///
    /// A relay asks a host this before it crawls one, and refuses a host
    /// that does not answer. It is off unless turned on, so a peer that
    /// never asks a relay to crawl it says nothing about itself; and only
    /// the operator knows which DID is the host's, so turning it on is
    /// giving it. The answer is an open read with no login behind it.
    pub fn describe_server(mut self, host_did: &str) -> Result<Self, PeerServerError> {
        if fastatp_core::syntax::did(host_did).is_err() {
            return Err(PeerServerError::NotADid(host_did.to_owned()));
        }
        self.host_did = Some(host_did.to_owned());
        Ok(self)
    }

    /// Answer `com.atproto.repo.describeRepo`, `getRecord` and
    /// `listRecords` for the public repos here, so ordinary atproto tools
    /// can read them. Off unless turned on.
    ///
    /// **Nothing in these answers is signed.** They are plain JSON, and
    /// whoever reads one is taking this host's word for it. FastATP never
    /// asks these itself. A program that relies on a record reads it with
    /// its proof instead ([`GET_RECORD_PATH`](super::GET_RECORD_PATH),
    /// [`GET_NEWEST_RECORDS_PATH`](super::GET_NEWEST_RECORDS_PATH)) and
    /// checks that ([`proof`](crate::proof)).
    ///
    /// They only read, and take no login. A private repo is answered as
    /// one that was never here, whoever asks, even a reader it admits.
    /// `describeRepo` gives the DID document and handle from
    /// [`identity_documents`](Self::identity_documents), when it is on.
    pub fn unsigned_reads(mut self, on: bool) -> Self {
        self.unsigned_reads = on;
        self
    }

    /// Serve the peer's own identity documents beside its repos:
    /// `/.well-known/did.json`, the twin's `/<slug>/did.json` and
    /// `/<slug>/chain.json`, and `/.well-known/atproto-did` when the DID
    /// claims a handle. A public peer then answers every lookup of who it
    /// is itself, with no other website. What is served is what
    /// `documents` holds now: publish the identity into it again after a
    /// rotation ([`Documents::publish`](super::Documents::publish)), and
    /// the server answers the new documents without a restart.
    /// [`Documents::export`](super::Documents::export) writes the same
    /// files, byte for byte, for a static host instead.
    pub fn identity_documents(mut self, documents: Arc<super::Documents>) -> Self {
        self.identity = Some(documents);
        self
    }

    /// Take in repos that peers push, checked against their chains, and
    /// host them here: the route a peer that holds nothing but a pen keeps
    /// its repo through. See [`RepoIntake`](super::RepoIntake).
    pub fn repo_intake(mut self, intake: super::RepoIntake) -> Self {
        self.intake = Some(intake);
        self
    }

    /// The server.
    pub fn build(self) -> PeerServer {
        let grants = Arc::new(Grants::default());
        let primary = Arc::new(Host::new(
            self.repo,
            self.primary,
            self.backfill_window,
            grants.clone(),
        ));
        let hosts = HashMap::from([(primary.did.clone(), primary.clone())]);
        PeerServer {
            inner: Arc::new(Inner {
                primary,
                hosts: RwLock::new(hosts),
                backfill_window: self.backfill_window,
                resolver: self.resolver,
                tunnel_lookup: self.tunnel_lookup,
                gate: self.gate,
                on_refused_read: RwLock::new(None),
                grants,
                host_did: self.host_did,
                unsigned_reads: self.unsigned_reads,
                identity: self
                    .identity
                    .map(|documents| super::DidServer::new(String::new(), documents)),
                intake: self.intake,
            }),
        }
    }
}

/// Hosts a peer's repos and answers the sync routes and the firehose.
///
/// Writes go through the server ([`primary`](PeerServer::primary) and the
/// handle [`register`](PeerServer::register) returns), so every commit is
/// announced to subscribers in commit order under the seq its head swap
/// assigned.
///
/// One server hosts many repos, routed by DID: `getRepo?did=X` and
/// `subscribeRepos?did=X` select one, and with no `did` the primary repo
/// answers. Each repo carries its own seq, cursor and backfill window.
///
/// A subscriber resumes with `?cursor=<seq>`: the events after it are
/// replayed from the backfill window. A cursor older than the window gets
/// an `OutdatedCursor` info frame and a `#sync` checkpoint to resume from;
/// one ahead of the stream gets a `FutureCursor` error.
///
/// The server opens no socket: [`handle`](PeerServer::handle) answers a
/// request and [`subscribe`](PeerServer::subscribe) hands out a stream of
/// frames. The `axum` feature carries both for you, and
/// [`serve`](PeerServer::serve) puts them on a port.
///
/// ```
/// use fastatp::dagcbor::Value;
/// use fastatp::identity::Identity;
/// use fastatp::server::Request;
///
/// # pollster::block_on(async {
/// let mut alice = Identity::builder().bootstrap().await?;
/// let server = alice.create_server().await?;
///
/// let mut feed = server.subscribe(&Request::get("/")).await;
/// let note = Value::map(vec![("text", Value::from("hello"))]);
/// server.primary().put_record("com.example.note", "first", note).await?;
///
/// // a subscriber with no cursor hears what is committed from now on
/// let frame = feed.next().await.expect("the stream is open");
/// # assert!(!frame.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
#[derive(Clone)]
pub struct PeerServer {
    inner: Arc<Inner>,
}

impl PeerServer {
    /// A server whose primary repo is `repo`, read by anyone: the peer's
    /// own repo is its public firehose.
    pub fn new(repo: Repo) -> PeerServer {
        PeerServer::builder(repo).build()
    }

    /// A builder, for a server with its own backfill window or a doorman.
    pub fn builder(repo: Repo) -> PeerServerBuilder {
        PeerServerBuilder {
            repo,
            primary: Hosting::public(),
            backfill_window: DEFAULT_BACKFILL,
            resolver: Callers::Nobody,
            tunnel_lookup: None,
            gate: None,
            host_did: None,
            unsigned_reads: false,
            identity: None,
            intake: None,
        }
    }

    /// The count of changes that may have changed who is admitted, to
    /// wait on.
    // what `PeerApp::follow_delegates` waits on; the app needs `http`
    #[cfg(feature = "http")]
    pub(crate) fn grants(&self) -> &Grants {
        &self.inner.grants
    }

    /// The handle to the primary repo.
    pub fn primary(&self) -> RepoHandle {
        RepoHandle {
            inner: self.inner.clone(),
            host: self.inner.primary.clone(),
        }
    }

    /// Announce the primary repo's account on its firehose now. It is
    /// announced on the first write or subscriber otherwise.
    pub async fn announce(&self) -> Result<(), PeerServerError> {
        self.inner.primary.announce().await
    }

    /// Host `repo`, routed by its DID, and return its handle.
    ///
    /// Writes go only through the returned handle. There is no write that
    /// names a repo by a DID string: a confused or swapped string could
    /// put a record in the wrong repo, signed under the wrong identity or
    /// shown to the wrong subscribers.
    pub async fn register(
        &self,
        repo: Repo,
        hosting: Hosting,
    ) -> Result<RepoHandle, PeerServerError> {
        if !matches!(hosting.owner, OwnerPull::Off) && !repo.frozen() {
            return Err(PeerServerError::OwnerPullNeedsFrozen(repo.did().to_owned()));
        }
        let host = Arc::new(Host::new(
            repo,
            hosting,
            self.inner.backfill_window,
            self.inner.grants.clone(),
        ));
        {
            let mut hosts = self
                .inner
                .hosts
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if hosts.contains_key(&host.did) {
                return Err(PeerServerError::AlreadyHosting(host.did.clone()));
            }
            hosts.insert(host.did.clone(), host.clone());
        }
        // a repo that could not be announced is not hosted: nothing is
        // left behind to block registering it again
        if let Err(error) = host.announce().await {
            self.inner.remove_host(&host);
            return Err(error);
        }
        Ok(RepoHandle {
            inner: self.inner.clone(),
            host,
        })
    }

    /// Stop hosting `did`'s repo and cut its subscribers. A DID that is
    /// not hosted is nothing to do; the primary repo cannot be removed.
    pub async fn unregister(&self, did: &str) -> Result<(), PeerServerError> {
        self.inner.unregister(did).await
    }

    /// Retire every repo whose time has passed, and answer with their
    /// DIDs. An expired repo is already not routed; this reclaims one
    /// that nobody has asked for since.
    pub async fn reap_expired(&self) -> Vec<String> {
        let now = SystemTime::now();
        let mut reaped = Vec::new();
        for did in self.inner.dids() {
            let expired = self.inner.host(&did).filter(|host| host.is_expired(now));
            if let Some(host) = expired {
                if self.inner.remove_host(&host) {
                    host.retire().await;
                    reaped.push(did);
                }
            }
        }
        reaped
    }

    /// The DIDs of the repos hosted now, sorted.
    pub fn hosts(&self) -> Vec<String> {
        self.inner.dids()
    }

    /// The handle of the repo hosted for `did`, or none if no such repo
    /// is hosted or its time has passed: an expired repo is retired here.
    pub async fn hosted(&self, did: &str) -> Option<RepoHandle> {
        let host = self.resolve_host(Some(did)).await?;
        Some(RepoHandle {
            inner: self.inner.clone(),
            host,
        })
    }

    /// The host for `did` (the primary for none), unless its time has
    /// passed: an expired repo is retired here, on the next request for it.
    async fn resolve_host(&self, did: Option<&str>) -> Option<Arc<Host>> {
        let host = match did {
            None => self.inner.primary.clone(),
            Some(did) => self.inner.host(did)?,
        };
        if host.is_expired(SystemTime::now()) {
            if self.inner.remove_host(&host) {
                host.retire().await;
            }
            return None;
        }
        Some(host)
    }

    /// Who a request comes from, and what the name rests on, so a stream that goes on after the request can prove it again.
    async fn name_caller(&self, request: &Request) -> Option<(ResolvedCaller, Naming)> {
        let named = match &self.inner.resolver {
            Callers::Resolver(resolver) => resolver
                .resolve(request)
                .await
                .map(|caller| (caller, Naming::Kept)),
            Callers::Tunnel => self
                .tunnel_caller(request)
                .await
                .map(|caller| (caller, Naming::Tunnel(request.clone()))),
            Callers::Nobody => None,
        };
        match named {
            Some(named) => Some(named),
            // a caller the first plane has no name for may be a browser
            None => self.name_browser_caller(request).await,
        }
    }

    /// Is `caller` still who `naming` said it was? A tunnel address is
    /// looked up again and a delegation chain walked again, both from the
    /// repos as they stand. A name the builder's resolver gave is kept:
    /// it is the builder's, and may have rested on a proof good once.
    /// Answers whether it holds and whether it can expire.
    async fn still_named(&self, caller: &ResolvedCaller, naming: &Naming) -> (bool, bool) {
        match naming {
            Naming::Kept | Naming::Pen => (true, false),
            Naming::Tunnel(request) => {
                let again = self.tunnel_caller(request).await;
                let holds = again.as_ref() == Some(caller);
                (holds, holds && self.binding_expires(caller).await)
            }
            Naming::Chain { pen, issuer } => {
                let chain =
                    crate::authz::walk_delegation_chain(pen, issuer, self, now_micros()).await;
                let expires = chain.as_ref().is_some_and(|links| {
                    links
                        .iter()
                        .any(|link| link.delegation.expires_at.is_some())
                });
                (chain.is_some(), expires)
            }
        }
    }

    /// Can what names a tunnel caller run out: the capability, in the
    /// repo the caller's proof names, or that repo's own time to live?
    async fn binding_expires(&self, caller: &ResolvedCaller) -> bool {
        let Some(repo_did) = caller
            .proof
            .as_deref()
            .and_then(|proof| proof.strip_prefix("repo:"))
        else {
            return false;
        };
        let Some(host) = self.inner.host(repo_did) else {
            return false;
        };
        if host.expires_at.is_some() {
            return true;
        }
        let repo = host.repo.read().await;
        live_capabilities(&repo, now_micros())
            .get(&caller.did)
            .is_some_and(|(_, grant)| grant.expires_at.is_some())
    }

    /// Who `request` comes from, going by the signed challenge it
    /// carries: the answer of this server's browser gate
    /// ([`PeerServerBuilder::browser_gate`]), for a resolver of your own
    /// to fall back on. `None` without a gate, and for every knock that
    /// fails.
    ///
    /// A pen that names no issuer is itself, proved by its signature. One
    /// that names an issuer is that issuer only while a chain of
    /// delegation records, each present now in its issuer's repo hosted
    /// here, runs from the issuer down to the pen. A repo this server
    /// does not host, or one whose hosting has run out, vouches for
    /// nobody.
    ///
    /// The knock names one repo (`did`), and its nonce is spent by the
    /// asking: call this once for a request.
    pub async fn browser_caller(&self, request: &Request) -> Option<ResolvedCaller> {
        self.name_browser_caller(request)
            .await
            .map(|(caller, _)| caller)
    }

    async fn name_browser_caller(&self, request: &Request) -> Option<(ResolvedCaller, Naming)> {
        let knock = self.inner.gate.as_ref()?.knock(request).await?;
        let issuer = match knock.speaker {
            // a documentless did:key speaks only for itself, and proved it
            Speaker::Pen => return Some((ResolvedCaller::signature(knock.pen), Naming::Pen)),
            Speaker::Issuer(issuer) => issuer,
        };
        // rooted in the issuer's own repo: that repo's word
        crate::authz::walk_delegation_chain(&knock.pen, &issuer, self, now_micros()).await?;
        let caller = ResolvedCaller::by_repo(issuer.clone(), &issuer);
        Some((
            caller,
            Naming::Chain {
                pen: knock.pen,
                issuer,
            },
        ))
    }

    /// Who `request` comes from, going by the tunnel address it came
    /// from: the subject of a live capability, in a repo hosted here,
    /// whose WireGuard key derives exactly that address
    /// ([`overlay_address`](crate::authz::overlay_address)). `None` when
    /// the address is not known or no such capability is held.
    ///
    /// It is what [`PeerServerBuilder::tunnel_callers`] asks, here for a
    /// [`CallerResolver`] of your own to fall back on. The answer is read
    /// from the repos each time, so a revoked grant names nobody the
    /// moment its record is gone. The caller is proved by the repo that
    /// granted it and by no other: a grant makes nobody an owner of
    /// another repo. When one key is granted in several repos here, the
    /// repo the request asks for is the one that says who the caller is.
    ///
    /// Every hosted repo's capabilities are read on each call, which
    /// suits a peer hosting a few repos. A host of many gives the server
    /// an index of address to repo
    /// ([`PeerServerBuilder::tunnel_callers_with`]): the repo asked for is
    /// read first, then the repo the index names, and the rest only when
    /// neither names the caller.
    pub async fn tunnel_caller(&self, request: &Request) -> Option<ResolvedCaller> {
        let std::net::IpAddr::V6(address) = request.remote? else {
            return None;
        };
        let asked = request.query.iter().find(|(name, _)| name == "did");
        let asked = asked.map_or(self.inner.primary.did.as_str(), |(_, did)| did.as_str());
        if let Some(lookup) = &self.inner.tunnel_lookup {
            // the repo being asked for speaks first, with or without an
            // index: what the index says must never change who that repo
            // says the caller is
            if let Some(caller) = self.granted_in(asked, address, None).await {
                return Some(caller);
            }
            if let Some((did, repo)) = lookup.lookup(address).await {
                // a hit is only where to look: the repo it names must
                // still say so, for this DID and this address
                if let Some(caller) = self.granted_in(&repo, address, Some(&did)).await {
                    return Some(caller);
                }
            }
        }
        let mut hosts: Vec<Arc<Host>> = {
            let hosts = self.inner.hosts.read();
            let hosts = hosts.unwrap_or_else(|poisoned| poisoned.into_inner());
            hosts.values().cloned().collect()
        };
        // the repo being asked for speaks first: one key may be granted
        // under different DIDs in different repos, and the caller is
        // whoever the repo it is reading says it is
        hosts.sort_by_key(|host| host.did != asked);
        let now = SystemTime::now();
        for host in hosts.iter().filter(|host| !host.is_expired(now)) {
            let repo = host.repo.read().await;
            let held = crate::authz::live_capabilities(&repo, now_micros());
            let granted = held.into_iter().find(|(_, (_, capability))| {
                // a key that is not one grants nobody
                let key = capability.wg_public_key.as_deref();
                key.and_then(|key| crate::authz::overlay_address(key).ok()) == Some(address)
            });
            if let Some((subject, _)) = granted {
                return Some(ResolvedCaller::by_repo(subject, &host.did));
            }
        }
        None
    }

    /// The caller the repo `repo_did`, hosted here and not expired, names
    /// for an overlay address: the subject of a live capability whose key
    /// derives it. With `only`, no other subject will do.
    async fn granted_in(
        &self,
        repo_did: &str,
        address: std::net::Ipv6Addr,
        only: Option<&str>,
    ) -> Option<ResolvedCaller> {
        let host = self.inner.host(repo_did)?;
        if host.is_expired(SystemTime::now()) {
            return None;
        }
        let repo = host.repo.read().await;
        let held = crate::authz::live_capabilities(&repo, now_micros());
        let (subject, _) = held.into_iter().find(|(subject, (_, capability))| {
            let key = capability.wg_public_key.as_deref();
            only.is_none_or(|only| only == subject)
                && key.and_then(|key| crate::authz::overlay_address(key).ok()) == Some(address)
        })?;
        Some(ResolvedCaller::by_repo(subject, &host.did))
    }

    /// The doorman's answer for a read of `host` by `caller`. A public
    /// repo is open. A gated one admits its owner when the host chose
    /// owner pull, and otherwise only a caller with a live capability
    /// in that repo's own records. Every other case is refused.
    async fn admits(&self, caller: Option<&ResolvedCaller>, host: &Host) -> Verdict {
        admits(caller, host).await.0
    }

    /// Be told when the doorman refuses a read of a gated repo.
    ///
    /// A caller with no live capability is answered exactly as if the
    /// repo were not hosted here, so a gated repo's existence does not
    /// leak. The doorman knows more than it says, and this is where the
    /// operator hears it: a peer revoked yesterday whose software still
    /// tries, a peer whose capability expired, a stranger probing. The
    /// handler is given the repo asked for, the caller's DID when the
    /// request could be tied to one, and why:
    /// [`Unadmitted::NoIdentity`](crate::policy::Unadmitted::NoIdentity)
    /// or
    /// [`Unadmitted::NotAdmitted`](crate::policy::Unadmitted::NotAdmitted),
    /// or, for a caller that is let in and only came the wrong way,
    /// [`Unadmitted::PostQuantumRequired`](crate::policy::Unadmitted::PostQuantumRequired).
    ///
    /// It covers a read that names one repo: its records, blobs,
    /// checkpoint and firehose. A repo left out of a listing is not a
    /// refused read, and neither is a request for a DID this server does
    /// not host.
    ///
    /// The read stays refused, and the answer sent is the same with or
    /// without a handler. The handler is called before that answer goes
    /// out and is not awaited, so time spent in it is time a caller can
    /// measure: hand the read to a channel and return. It is called for
    /// callers that proved nothing, as often as they ask.
    ///
    /// ```
    /// # use fastatp::server::PeerServer;
    /// use fastatp::policy::RefusedRead;
    /// # fn register(server: &PeerServer, seen: std::sync::mpsc::Sender<RefusedRead>) {
    /// server.on_refused_read(move |read: &RefusedRead| {
    ///     let _ = seen.send(read.clone());
    /// });
    /// # }
    /// ```
    ///
    /// It is a notification: there is nothing to answer, and a handler
    /// that panics is logged. Registering again replaces the handler.
    pub fn on_refused_read(&self, handler: impl RefusedReadHandler + 'static) {
        *self
            .inner
            .on_refused_read
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(handler));
    }

    /// Tell the builder a read of `host` was refused.
    fn tell_refused(&self, host: &Host, caller: Option<&ResolvedCaller>, why: Option<Unadmitted>) {
        let Some(why) = why else {
            return;
        };
        let handler = self
            .inner
            .on_refused_read
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(handler) = handler else {
            return;
        };
        let read = RefusedRead {
            repo: host.did.clone(),
            caller: caller.map(|caller| caller.did.clone()),
            why,
        };
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler.refused(&read)))
            .is_err()
        {
            log::error!(
                target: "fastatp::server",
                "the refused-read handler panicked for {}; nothing else changes",
                read.repo
            );
        }
    }

    /// The host a read of `did` may go ahead against. `None` is both "not
    /// hosted here" and "hosted, gated, and this caller is refused".
    ///
    /// For a gated or an absent DID the caller is resolved first, so the
    /// two run the same checks and answer alike: a gated repo's existence
    /// is never told to a stranger, and a single-use proof presented for a
    /// DID this server does not host is still spent.
    async fn open_read(&self, request: &Request, did: Option<&str>) -> Result<Arc<Host>, Refusal> {
        self.open_read_as(request, did, false)
            .await
            .map(|admitted| admitted.host)
    }

    /// [`open_read`](Self::open_read), and, when the read goes on after
    /// this answer (`stream`, a firehose), who the caller was admitted as.
    /// A one-off read skips what only a stream needs: when its naming
    /// runs out.
    async fn open_read_as(
        &self,
        request: &Request,
        did: Option<&str>,
        stream: bool,
    ) -> Result<Admitted, Refusal> {
        let not_here = || Refusal::RepoNotFound(did.map(str::to_owned));
        let host = self.resolve_host(did).await;
        if let Some(host) = host.as_ref().filter(|host| host.public) {
            return Ok(Admitted {
                host: host.clone(),
                reader: None,
            });
        }
        // read before the caller is named: a change landing from here on
        // moves the count, and the first frame checks again
        let generation = self.inner.grants.count();
        let named = self.name_caller(request).await;
        let host = host.ok_or_else(not_here)?;
        let caller = named.as_ref().map(|(caller, _)| caller);
        let (verdict, granted_expires) = admits(caller, &host).await;
        if verdict.admits() {
            // only one who is let in is told what is missing
            if named
                .as_ref()
                .is_some_and(|(_, naming)| host.wants_sealed(request, naming))
            {
                self.tell_refused(&host, caller, Some(Unadmitted::PostQuantumRequired));
                return Err(Refusal::PostQuantumRequired(host.did.clone()));
            }
            let mut reader = None;
            if let Some((caller, naming)) = named.filter(|_| stream) {
                let naming_expires = match &naming {
                    Naming::Chain { .. } => self.still_named(&caller, &naming).await.1,
                    Naming::Tunnel(_) => self.binding_expires(&caller).await,
                    Naming::Kept | Naming::Pen => false,
                };
                reader = Some(Reader {
                    server: self.clone(),
                    caller,
                    naming,
                    generation,
                    expires: granted_expires || naming_expires,
                });
            }
            return Ok(Admitted { host, reader });
        }
        self.tell_refused(&host, caller, verdict.unadmitted());
        Err(not_here())
    }

    /// Answer one request for a sync route.
    pub async fn handle(&self, request: Request) -> Response {
        if let Some(intake) = &self.inner.intake {
            if request.path == intake.route_path() {
                if request.method != Method::Post {
                    return Response::error(405, "MethodNotAllowed", "a repo is pushed by POST");
                }
                return intake.take(self, &request).await;
            }
        }
        if request.method != Method::Get {
            return Response::error(405, "MethodNotAllowed", "only GET is answered");
        }
        if let Some(gate) = &self.inner.gate {
            if request.path == super::CHALLENGE_PATH {
                return gate.challenge();
            }
        }
        if let Some(identity) = &self.inner.identity {
            if fastatp_core::shelf::did_route(&request.path).is_some() {
                return identity.handle(request).await;
            }
        }
        if request.path == serve::DESCRIBE_SERVER_PATH {
            if let Some(host_did) = &self.inner.host_did {
                return json_answer(&serve::describe_server_body(host_did));
            }
        }
        if self.inner.unsigned_reads {
            if let Some(route) = unsigned::unsigned_route(&request.path) {
                return match self.unsigned(route, &request).await {
                    Err(Answer::Refused(refused)) => {
                        Response::error(unsigned::REFUSED, refused.name(), &refused.to_string())
                    }
                    answer => answered(answer),
                };
            }
        }
        let answer = match serve::sync_route(&request.path) {
            Some(SyncRoute::GetRepo) => self.get_repo(&request).await,
            Some(SyncRoute::ListRepos) => self.list_repos(&request).await,
            Some(SyncRoute::GetLatestCommit) => self.get_latest_commit(&request).await,
            Some(SyncRoute::GetRepoStatus) => self.get_repo_status(&request).await,
            Some(SyncRoute::GetRecord) => self.get_record(&request).await,
            Some(SyncRoute::GetNewestRecords) => self.get_newest_records(&request).await,
            Some(SyncRoute::GetBlob) => self.get_blob(&request).await,
            Some(SyncRoute::ListBlobs) => self.list_blobs(&request).await,
            Some(SyncRoute::Subscribe) => {
                return Response::error(
                    400,
                    "InvalidRequest",
                    "the firehose is a WebSocket: subscribe to it",
                )
            }
            None => return Response::error(404, "not_found", "nothing is served at this path"),
        };
        answered(answer)
    }

    /// Answer one of the unsigned reads of a public repo
    /// ([`PeerServerBuilder::unsigned_reads`]).
    async fn unsigned(&self, route: UnsignedRoute, request: &Request) -> Result<Response, Answer> {
        let asked = request.param("repo");
        // what the question lacks is said before whose repo it is about
        let listed = match route {
            UnsignedRoute::ListRecords => Some(unsigned::list_asked(
                asked,
                request.param("collection"),
                request.param("limit"),
                request.param("cursor"),
                request.param("reverse"),
            )?),
            UnsignedRoute::GetRecord => {
                serve::require(&[
                    ("repo", asked.is_some()),
                    ("collection", request.param("collection").is_some()),
                    ("rkey", request.param("rkey").is_some()),
                ])?;
                None
            }
            UnsignedRoute::DescribeRepo => None,
        };
        let documents = self.inner.identity.as_ref();
        let root = match documents {
            Some(documents) => documents.root_document().await,
            None => None,
        };
        let did = unsigned::repo_did(asked, root.as_ref())?;
        // one answer for a repo that is not here and one that is private,
        // and the doorman is not asked: nobody reads a private repo this way
        let host = self
            .resolve_host(Some(&did))
            .await
            .filter(|host| host.public)
            .ok_or_else(|| Refusal::RepoNotFound(asked.map(str::to_owned)))?;
        if route == UnsignedRoute::DescribeRepo {
            let document = match documents {
                Some(documents) => documents.document_of(&did).await,
                None => None,
            };
            let collections = host.repo.read().await.collections();
            let body = unsigned::describe_repo_body(&did, document, collections);
            return Ok(json_answer(&body));
        }
        let repo = host.repo.read().await;
        if let Some(listed) = listed {
            let (page, next) = unsigned::page(repo.records_of(listed.collection), &listed);
            let mut records = Vec::new();
            for (rkey, cid) in page {
                let record = repo
                    .get_record(listed.collection, &rkey)?
                    .ok_or_else(|| RepoError::MissingBlock(cid.clone()))?;
                records.push(unsigned::record_body(
                    &did,
                    listed.collection,
                    &rkey,
                    &cid.to_string(),
                    record,
                ));
            }
            return Ok(json_answer(&unsigned::list_records_body(records, next)));
        }
        let collection = request.param("collection").unwrap_or_default();
        let rkey = request.param("rkey").unwrap_or_default();
        let missing = || Refusal::RecordNotFound {
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
        };
        let cid = repo.record_cid(collection, rkey).ok_or_else(missing)?;
        if let Some(version) = request.param("cid") {
            // only the version the repo holds now can be given
            if Cid::parse(version).map_err(|_| Refusal::BadCid)? != *cid {
                return Err(missing().into());
            }
        }
        let record = repo.get_record(collection, rkey)?.ok_or_else(missing)?;
        let body = unsigned::record_body(&did, collection, rkey, &cid.to_string(), record);
        Ok(json_answer(&body))
    }

    async fn readable(&self, request: &Request) -> Result<Arc<Host>, Answer> {
        Ok(self.open_read(request, request.param("did")).await?)
    }

    async fn get_repo(&self, request: &Request) -> Result<Response, Answer> {
        let host = self.readable(request).await?;
        let repo = host.repo.read().await;
        let mut response = Response::new(200)
            .with_header("content-type", serve::CAR_MEDIA_TYPE)
            .with_header(serve::SEQ_HEADER, repo.seq().to_string())
            .with_header(serve::REV_HEADER, repo.rev());
        response.body = repo.export_car()?;
        Ok(response)
    }

    /// The doorman applies to each repo: a caller sees the public repos
    /// and any gated repo it is admitted to.
    async fn list_repos(&self, request: &Request) -> Result<Response, Answer> {
        let limit = serve::limit(request.param("limit"))?;
        let cursor = request.param("cursor");
        // resolved once for the whole list: a proof may be single-use, and
        // resolving it for each repo would spend it on the first
        let named = self.name_caller(request).await;
        let caller = named.as_ref().map(|(caller, _)| caller);
        let mut visible = HashMap::new();
        let mut dids = Vec::new();
        for did in self.inner.dids() {
            if cursor.is_some_and(|cursor| did.as_str() <= cursor) {
                continue;
            }
            let Some(host) = self.resolve_host(Some(&did)).await else {
                continue;
            };
            if !self.admits(caller, &host).await.admits() {
                continue;
            }
            if named
                .as_ref()
                .is_some_and(|(_, naming)| host.wants_sealed(request, naming))
            {
                continue;
            }
            let repo = host.repo.read().await;
            let listing = Listing {
                did: did.clone(),
                head: repo.commit_cid().to_string(),
                rev: repo.rev().to_owned(),
                status: host.hosted(),
            };
            visible.insert(did.clone(), listing);
            dids.push(did);
        }
        let (page, next) = serve::page_after(dids, cursor, limit);
        let listed = page.iter().filter_map(|did| visible.remove(did)).collect();
        Ok(json_answer(&serve::list_repos_body(listed, next)))
    }

    async fn get_latest_commit(&self, request: &Request) -> Result<Response, Answer> {
        serve::require(&[("did", request.param("did").is_some())])?;
        let host = self.readable(request).await?;
        let repo = host.repo.read().await;
        Ok(json_answer(&serve::latest_commit_body(
            &repo.commit_cid().to_string(),
            repo.rev(),
        )))
    }

    /// Whether the repo is active here, as its last `#account` frame said,
    /// and its rev while it is. Read through the doorman like the repo's
    /// other routes: a gated repo's status is its readers' business.
    async fn get_repo_status(&self, request: &Request) -> Result<Response, Answer> {
        serve::require(&[("did", request.param("did").is_some())])?;
        let host = self.readable(request).await?;
        let repo = host.repo.read().await;
        Ok(json_answer(&serve::repo_status_body(
            &host.did,
            &host.hosted(),
            repo.rev(),
        )))
    }

    /// A record with the proof that it is in the repo: the commit, the
    /// path through the tree and the record, as a CAR.
    async fn get_record(&self, request: &Request) -> Result<Response, Answer> {
        let (collection, rkey) = (request.param("collection"), request.param("rkey"));
        serve::require(&[
            ("did", request.param("did").is_some()),
            ("collection", collection.is_some()),
            ("rkey", rkey.is_some()),
        ])?;
        let (collection, rkey) = (collection.unwrap_or_default(), rkey.unwrap_or_default());
        let host = self.readable(request).await?;
        let repo = host.repo.read().await;
        let missing = || Refusal::RecordNotFound {
            collection: collection.to_owned(),
            rkey: rkey.to_owned(),
        };
        if repo.get_record(collection, rkey)?.is_none() {
            return Err(missing().into());
        }
        let mut response = Response::new(200).with_header("content-type", serve::CAR_MEDIA_TYPE);
        response.body = repo.prove(collection, rkey)?;
        Ok(response)
    }

    /// The newest records of a collection with the proof that none was left
    /// out: the body is [`Repo::prove_newest`]'s.
    async fn get_newest_records(&self, request: &Request) -> Result<Response, Answer> {
        let (collection, limit, before) = serve::newest_asked(
            request.param("did"),
            request.param("collection"),
            request.param("limit"),
            request.param("before"),
        )?;
        let host = self.readable(request).await?;
        let repo = host.repo.read().await;
        let mut response = Response::new(200).with_header("content-type", serve::CAR_MEDIA_TYPE);
        response.body = repo.prove_newest(collection, limit, before)?;
        Ok(response)
    }

    async fn get_blob(&self, request: &Request) -> Result<Response, Answer> {
        let asked = request.param("cid");
        serve::require(&[
            ("did", request.param("did").is_some()),
            ("cid", asked.is_some()),
        ])?;
        let asked = asked.unwrap_or_default();
        let host = self.readable(request).await?;
        let cid = Cid::parse(asked).map_err(|_| Refusal::BadCid)?;
        let repo = host.repo.read().await;
        let missing = || Refusal::BlobNotFound(asked.to_owned());
        let data = match repo.get_blob(&cid) {
            Ok(Some(data)) => data,
            // a repo with no blob store holds no blob
            Ok(None) | Err(RepoError::NoBlobStore) => return Err(missing().into()),
            Err(error) => return Err(error.into()),
        };
        let media = repo
            .blob_info(&cid)?
            .and_then(|info| info.mime_type)
            .filter(|media| !media.is_empty())
            .unwrap_or_else(|| serve::BLOB_MEDIA_TYPE.to_owned());
        let mut response = Response::new(200).with_header("content-type", media);
        response.body = data;
        Ok(response)
    }

    async fn list_blobs(&self, request: &Request) -> Result<Response, Answer> {
        serve::require(&[("did", request.param("did").is_some())])?;
        let host = self.readable(request).await?;
        let limit = serve::limit(request.param("limit"))?;
        let repo = host.repo.read().await;
        let blobs = match repo.list_blobs() {
            Ok(blobs) => blobs,
            Err(RepoError::NoBlobStore) => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let mut blobs: Vec<(String, Option<String>)> = blobs
            .into_iter()
            .map(|blob| (blob.cid.to_string(), blob.rev))
            .collect();
        blobs.sort();
        let cids = serve::blobs_since(blobs, request.param("since"));
        let (page, next) = serve::page_after(cids, request.param("cursor"), limit);
        Ok(json_answer(&serve::list_blobs_body(page, next)))
    }

    /// Subscribe to a hosted repo's firehose.
    ///
    /// The request names the repo (`did`, the primary when absent) and
    /// where to resume (`cursor`). The answer is always a stream of
    /// frames to send as they come. A subscriber that is refused gets a
    /// stream holding one error frame; the refusal for a repo that is not
    /// hosted and for one this caller may not read is the same frame.
    pub async fn subscribe(&self, request: &Request) -> Subscription {
        let did = request.param("did");
        let admitted = match self.open_read_as(request, did, true).await {
            Ok(admitted) => admitted,
            Err(refused) => return Subscription::refused(&refused),
        };
        let cursor = match serve::cursor(request.param("cursor")) {
            Ok(cursor) => cursor,
            Err(refused) => return Subscription::refused(&refused),
        };
        match open_stream(admitted, cursor).await {
            Ok(subscription) => subscription,
            Err(error) => {
                log::error!(target: "fastatp::server", "could not open a firehose: {error}");
                Subscription::ended()
            }
        }
    }
}

/// A server answers a walk from the repos it hosts: one it does not
/// host, or one whose hosting has run out, vouches for nobody.
impl crate::authz::DelegationSource for PeerServer {
    fn delegations<'a>(
        &'a self,
        did: &'a str,
        now_micros: i64,
    ) -> BoxFuture<'a, Option<Vec<(String, crate::authz::Delegation)>>> {
        Box::pin(async move {
            let host = {
                let hosts = self.inner.hosts.read();
                let hosts = hosts.unwrap_or_else(|poisoned| poisoned.into_inner());
                hosts.get(did).cloned()
            }?;
            if host.is_expired(SystemTime::now()) {
                return None;
            }
            let repo = host.repo.read().await;
            Some(crate::authz::live_delegations_in(
                &*repo,
                now_micros,
                Some(did),
            ))
        })
    }
}

/// A read the doorman let through: the repo, and who it admitted to a
/// gated one.
struct Admitted {
    host: Arc<Host>,
    reader: Option<Reader>,
}

/// What a caller's name rests on.
enum Naming {
    /// The builder's resolver named it: kept.
    Kept,
    /// A pen proved itself to the browser gate: kept.
    Pen,
    /// A capability whose WireGuard key derives the address it came from.
    Tunnel(Request),
    /// A chain of delegation records from `issuer` down to `pen`.
    Chain { pen: String, issuer: String },
}

/// Who a gated repo's subscriber was admitted as, kept so the doorman can
/// be asked again while the stream runs.
struct Reader {
    server: PeerServer,
    caller: ResolvedCaller,
    naming: Naming,
    /// The server's count of admission changes when it was last checked.
    generation: u64,
    /// A capability or a delegation it rests on can expire, so every frame
    /// checks.
    expires: bool,
}

/// Start a subscriber's stream: what it missed, then the live tail.
async fn open_stream(
    admitted: Admitted,
    cursor: Option<i64>,
) -> Result<Subscription, PeerServerError> {
    let Admitted { host, reader } = admitted;
    // a subscriber is the first thing some hosts hear
    host.announce().await?;
    let (opening, last_sent, id, queue) = {
        // A writer holds the repo to commit and to emit, so while this
        // holds it for reading the seq stands still: the frames read from
        // the backfill and the queue joined below meet with no gap.
        let repo = host.repo.read().await;
        let seq = repo.seq() as i64;
        let oldest = host.stream().backfill.front().map(|(seq, _)| *seq as i64);
        let mut opening = VecDeque::new();
        let last_sent = match doorman::catch_up(cursor, seq, oldest) {
            CatchUp::Live => seq,
            CatchUp::Future => {
                let cursor = cursor.unwrap_or(seq);
                return Ok(Subscription::refused(&Refusal::FutureCursor {
                    cursor,
                    seq,
                }));
            }
            CatchUp::Checkpoint => {
                let (name, message) = serve::OUTDATED_CURSOR;
                opening.push_back(sync::encode_info_frame(name, message)?);
                opening.push_back(host.sync_frame(&repo, seq as u64)?);
                seq
            }
            CatchUp::Replay => {
                let after = cursor.unwrap_or(seq);
                let mut last = after;
                for (seq, frame) in &host.stream().backfill {
                    if *seq as i64 > after {
                        opening.push_back(frame.to_vec());
                        last = *seq as i64;
                    }
                }
                last
            }
        };
        let (sender, queue) = async_channel::bounded(host.window.max(8));
        let mut stream = host.stream();
        let id = stream.next_id;
        stream.next_id += 1;
        stream.subscribers.push((id, sender));
        (opening, last_sent, id, queue)
    };
    Ok(Subscription {
        opening,
        last_sent,
        refused: None,
        live: Some(Live {
            host,
            id,
            queue,
            reader,
        }),
    })
}

/// What a route answers when it does not answer with the thing asked for.
enum Answer {
    Refused(Refusal),
    Failed(RepoError),
}

impl From<Refusal> for Answer {
    fn from(refused: Refusal) -> Self {
        Answer::Refused(refused)
    }
}

impl From<RepoError> for Answer {
    fn from(error: RepoError) -> Self {
        Answer::Failed(error)
    }
}

fn answered(answer: Result<Response, Answer>) -> Response {
    match answer {
        Ok(response) => response,
        Err(Answer::Refused(refused)) => {
            Response::error(refused.status(), refused.name(), &refused.to_string())
        }
        Err(Answer::Failed(error)) => {
            log::error!(target: "fastatp::server", "the peer server's repo failed: {error}");
            Response::error(503, "Unavailable", "the server could not use its storage")
        }
    }
}

fn json_answer(body: &Value) -> Response {
    Response::json(200, &json::from_value(body))
}

/// Is `caller` the owner of `host`'s repo: the pen that writes it, or the
/// identity itself? What its proof is worth is the core's rule; whether a
/// pen is the one that writes this repo is checked here.
/// Is `caller` the owner of `host`'s repo? A chain owner is looked up on
/// the shelf with no lock on the repo held, so a slow shelf never holds up
/// a write; the other rules read the repo under a short read lock.
async fn is_owner(caller: &ResolvedCaller, host: &Host) -> bool {
    if matches!(host.owner, OwnerPull::Off) {
        return false;
    }
    let asking = Caller {
        did: &caller.did,
        proof: caller.proof.as_deref(),
    };
    match doorman::owner_claim(asking, &host.did) {
        OwnerClaim::Identity => true,
        OwnerClaim::Stranger => false,
        OwnerClaim::Pen => match &host.owner {
            OwnerPull::Off => false,
            OwnerPull::Rule(rule) => {
                rule(&*host.repo.read().await).as_deref() == Some(caller.did.as_str())
            }
            OwnerPull::Chain(shelf) => {
                super::intake::chain_pen(&**shelf, &host.did)
                    .await
                    .as_deref()
                    == Some(caller.did.as_str())
            }
            // not a key at all is not an owner, and not an error
            OwnerPull::HeadCommit => {
                let Ok(key) = decode_ecdsa_did_key(&caller.did) else {
                    return false;
                };
                host.repo.read().await.commit().verify(&key)
            }
        },
    }
}

/// The doorman's answer for a read of `host` by `caller`, and whether it
/// rests on a capability that can expire. A public repo is open. A gated
/// one admits its owner when the host chose owner pull, and otherwise only
/// a caller with a live capability in that repo's own records.
/// Every other case is refused.
async fn admits(caller: Option<&ResolvedCaller>, host: &Host) -> (Verdict, bool) {
    if host.public {
        return (Verdict::Public, false);
    }
    let owner = match caller {
        Some(caller) => is_owner(caller, host).await,
        None => false,
    };
    let repo = host.repo.read().await;
    // presence is authorization and absence is revocation, so this is read
    // from the repo each time it is asked
    let held = match caller {
        Some(caller) if !owner => live_capabilities(&repo, now_micros()).remove(&caller.did),
        _ => None,
    };
    let standing = caller.map(|_| Standing {
        owner,
        granted: held.is_some(),
    });
    let expires = held.is_some_and(|(_, grant)| grant.expires_at.is_some());
    (doorman::admit(false, standing), expires)
}

struct Live {
    host: Arc<Host>,
    id: u64,
    queue: async_channel::Receiver<Frame>,
    /// `None` for a public repo, where there is nobody to ask about.
    reader: Option<Reader>,
}

impl Live {
    /// Is the reader still admitted? Asked before each live frame of a
    /// gated repo, and answered from the doorman again only when a change
    /// that could move it has landed, or when the capability can expire.
    async fn still_admitted(&mut self) -> bool {
        let Some(reader) = self.reader.as_mut() else {
            return true;
        };
        let generation = self.host.grants.count();
        if generation == reader.generation && !reader.expires {
            return true;
        }
        let (named, naming_expires) = reader
            .server
            .still_named(&reader.caller, &reader.naming)
            .await;
        let (verdict, granted_expires) = admits(Some(&reader.caller), &self.host).await;
        reader.generation = generation;
        reader.expires = naming_expires || granted_expires;
        named && verdict.admits()
    }

    /// Stop handing this subscriber frames.
    fn leave(self) {
        self.host
            .stream()
            .subscribers
            .retain(|(id, _)| *id != self.id);
    }
}

/// One subscriber's stream of firehose frames.
///
/// Send each frame [`next`](Subscription::next) gives as one binary
/// WebSocket message (or over whatever carries your firehose). When it
/// gives `None` the stream is over: close the connection, with code 1008 if
/// it ended on a [`refusal`](Subscription::refusal). Dropping the
/// subscription unsubscribes.
///
/// A subscriber that reads too slowly is dropped by the server, not held
/// for: it gets the frames it was already given, then a `ConsumerTooSlow`
/// error frame, and reconnects with its cursor.
///
/// Absence is revocation, for a stream as for a request. A subscriber to a
/// gated repo whose capability is deleted, or expires, gets no frame after
/// that: it is told `RepoNotFound`, the frame a refused subscriber gets,
/// and the stream ends. This holds however the caller was named (a tunnel,
/// a resolver, the browser gate), and whether or not anything else takes
/// its tunnel down.
pub struct Subscription {
    opening: VecDeque<Vec<u8>>,
    last_sent: i64,
    live: Option<Live>,
    refused: Option<&'static str>,
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subscription")
            .field("last_sent", &self.last_sent)
            .field("live", &self.live.is_some())
            .finish_non_exhaustive()
    }
}

impl Subscription {
    fn ended() -> Subscription {
        Subscription {
            opening: VecDeque::new(),
            last_sent: 0,
            live: None,
            refused: None,
        }
    }

    fn refused(refusal: &Refusal) -> Subscription {
        let mut subscription = Subscription::ended();
        let frame = subscription.refuse(refusal);
        subscription.opening.extend(frame);
        subscription
    }

    fn refuse(&mut self, refusal: &Refusal) -> Option<Vec<u8>> {
        self.refused = Some(refusal.name());
        sync::encode_error_frame(refusal.name(), Some(&refusal.to_string())).ok()
    }

    /// The error this stream ended on, once [`next`](Self::next) has given
    /// `None`: `RepoNotFound` for a reader that is not let in,
    /// `ConsumerTooSlow` for one that fell behind. Close the connection with
    /// WebSocket code 1008 (policy) then, as atproto does: a normal closure
    /// (1000) tells the reader the producer is done, and it does not come
    /// back.
    pub fn refusal(&self) -> Option<&'static str> {
        self.refused
    }

    /// The next frame to send, or `None` when the stream is over.
    ///
    /// This waits for the next event. It may be dropped while waiting (in
    /// a `select!`, say) without losing a frame.
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        if let Some(frame) = self.opening.pop_front() {
            return Some(frame);
        }
        loop {
            let live = self.live.as_mut()?;
            match live.queue.recv().await {
                // already sent while catching up
                Ok((seq, _)) if seq as i64 <= self.last_sent => continue,
                Ok((seq, frame)) => {
                    if !live.still_admitted().await {
                        let live = self.live.take()?;
                        let did = live.host.did.clone();
                        live.leave();
                        return self.refuse(&Refusal::RepoNotFound(Some(did)));
                    }
                    self.last_sent = seq as i64;
                    return Some(frame.to_vec());
                }
                // the server dropped this subscriber: it fell behind, or
                // the repo is no longer hosted
                Err(_) => {
                    self.live = None;
                    return self.refuse(&Refusal::ConsumerTooSlow);
                }
            }
        }
    }

    /// The seq of the last event handed out, or where the stream started.
    pub fn last_seq(&self) -> i64 {
        self.last_sent
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(live) = self.live.take() {
            live.leave();
        }
    }
}

/// A hosted repo, held for reading.
pub struct RepoRead<'a>(async_lock::RwLockReadGuard<'a, Repo>);

impl Deref for RepoRead<'_> {
    type Target = Repo;

    fn deref(&self) -> &Repo {
        &self.0
    }
}

/// A hosted repo, held for writing. Nothing written through this is
/// announced: it is for what a handle does not offer, such as
/// [`Repo::import_car`], followed by [`RepoHandle::emit_sync`].
pub struct RepoWrite<'a>(async_lock::RwLockWriteGuard<'a, Repo>);

impl Deref for RepoWrite<'_> {
    type Target = Repo;

    fn deref(&self) -> &Repo {
        &self.0
    }
}

impl DerefMut for RepoWrite<'_> {
    fn deref_mut(&mut self) -> &mut Repo {
        &mut self.0
    }
}

/// The handle to one hosted repo: its writes and its announcements.
///
/// This is the only way to write to a hosted repo, and a handle cannot be
/// mistaken for another repo's.
#[derive(Clone)]
pub struct RepoHandle {
    inner: Arc<Inner>,
    host: Arc<Host>,
}

impl fmt::Debug for RepoHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoHandle")
            .field("did", &self.host.did)
            .field("public", &self.host.public)
            .finish_non_exhaustive()
    }
}

impl RepoHandle {
    /// The repo's DID.
    pub fn did(&self) -> &str {
        &self.host.did
    }

    /// Whether anyone may read the repo.
    pub fn public(&self) -> bool {
        self.host.public
    }

    /// Whether a gated repo's readers have to come over the post-quantum
    /// tunnel ([`Hosting::pq_tunnel`]).
    pub fn pq_tunnel(&self) -> bool {
        !self.host.public && self.host.pq_tunnel
    }

    /// When the repo is retired, if it is hosted for a time.
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.host.expires_at
    }

    /// Held across one grant or revocation in this repo.
    pub(crate) async fn authz_lock(&self) -> async_lock::MutexGuard<'_, ()> {
        self.host.authz.lock().await
    }

    /// Handles to every other repo the server hosts now, whose hosting has
    /// not run out: the repos that share this one's interface. In order of
    /// DID, so what is read from them comes out the same each time.
    pub(crate) fn hosted_beside(&self) -> Vec<RepoHandle> {
        let now = SystemTime::now();
        let hosts = self
            .inner
            .hosts
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut beside: Vec<(&String, &Arc<Host>)> = hosts
            .iter()
            .filter(|(_, host)| !Arc::ptr_eq(host, &self.host) && !host.is_expired(now))
            .collect();
        beside.sort_by(|a, b| a.0.cmp(b.0));
        beside
            .into_iter()
            .map(|(_, host)| RepoHandle {
                inner: self.inner.clone(),
                host: host.clone(),
            })
            .collect()
    }

    /// The repo, to read. Writers wait while this is held.
    pub async fn repo(&self) -> RepoRead<'_> {
        RepoRead(self.host.repo.read().await)
    }

    /// The repo, to change without announcing. See [`RepoWrite`].
    pub async fn repo_mut(&self) -> RepoWrite<'_> {
        RepoWrite(self.host.repo.write().await)
    }

    /// The repo's last firehose seq.
    pub async fn seq(&self) -> u64 {
        self.host.repo.read().await.seq()
    }

    async fn write(&self, writes: Vec<WriteOp>) -> Result<Option<CommitEvent>, PeerServerError> {
        // before the commit takes its seq
        self.host.announce().await?;
        let mut repo = self.host.repo.write().await;
        let event = repo.apply_writes(writes).await?;
        // `None` is a write another process already made, byte for byte:
        // its own frame announced it
        if let Some(event) = &event {
            self.host.emit_commit(event)?;
        }
        Ok(event)
    }

    /// Write a record and announce the commit: a create when the path is
    /// free, an update when it holds one.
    pub async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        record: Value,
    ) -> Result<Option<CommitEvent>, PeerServerError> {
        self.host.announce().await?;
        let mut repo = self.host.repo.write().await;
        let event = repo.put_record(collection, rkey, record).await?;
        if let Some(event) = &event {
            self.host.emit_commit(event)?;
        }
        Ok(event)
    }

    /// Delete a record and announce the commit.
    pub async fn delete_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<CommitEvent>, PeerServerError> {
        self.write(vec![WriteOp::delete(collection, rkey)]).await
    }

    /// Commit `writes` as one signed change and announce it.
    pub async fn apply_writes(
        &self,
        writes: Vec<WriteOp>,
    ) -> Result<Option<CommitEvent>, PeerServerError> {
        self.write(writes).await
    }

    /// Announce the repo's hosting status again (`#account`).
    pub async fn emit_account(
        &self,
        active: bool,
        status: Option<&str>,
    ) -> Result<(), PeerServerError> {
        self.host.announce().await?;
        let mut repo = self.host.repo.write().await;
        self.host.account_frame(&mut repo, active, status).await
    }

    /// Prod subscribers to refresh what they hold about this DID
    /// (`#identity`).
    pub async fn emit_identity(&self, handle: Option<&str>) -> Result<(), PeerServerError> {
        self.host.announce().await?;
        let mut repo = self.host.repo.write().await;
        self.host.identity_frame(&mut repo, handle).await
    }

    /// Announce the current head (`#sync`): what a host does after a push
    /// landed through [`Repo::import_car`], which commits nothing and so
    /// announces nothing.
    pub async fn emit_sync(&self) -> Result<(), PeerServerError> {
        self.host.announce().await?;
        let mut repo = self.host.repo.write().await;
        let seq = repo.advance_seq().await?;
        let frame = self.host.sync_frame(&repo, seq)?;
        // a head replaced whole may hold other capabilities than before
        self.host.grants_changed();
        self.host.emit_frame(seq, frame);
        Ok(())
    }

    /// Stop hosting this repo and cut its subscribers.
    pub async fn unregister(&self) -> Result<(), PeerServerError> {
        self.inner.unregister(&self.host.did).await
    }
}

pub(crate) fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_micros().min(i64::MAX as u128) as i64)
}

/// The time now as atproto writes one: UTC, to the microsecond, with `Z`.
pub(crate) fn now_iso() -> String {
    iso(now_micros())
}

/// A time, in microseconds since 1970, as atproto writes one.
pub(crate) fn iso(micros: i64) -> String {
    let (seconds, fraction) = (micros.div_euclid(1_000_000), micros.rem_euclid(1_000_000));
    let (days, second_of_day) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{fraction:06}Z",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60,
    )
}

#[cfg(feature = "axum")]
impl PeerServer {
    /// This server as an `axum::Router`: serve it, or nest it in your own
    /// application. The firehose path is a WebSocket, and every other path
    /// goes to [`handle`](PeerServer::handle).
    ///
    /// A doorman that names callers by address needs the application to
    /// serve with connect info
    /// (`into_make_service_with_connect_info::<SocketAddr>()`); without it
    /// a request carries no address.
    pub fn router(self) -> axum::Router {
        self.routes()
    }

    /// Serve this server at `addr` (`"127.0.0.1:8001"`, or port 0 for any
    /// free one) until it stops, which it does only on an error. Its
    /// account is announced first, as a host's must be before relays take
    /// its commits.
    ///
    /// The listener and its task are this call's; a builder serving the
    /// [`router`](Self::router) on their own stack does not need it.
    pub async fn serve(self, addr: impl tokio::net::ToSocketAddrs) -> Result<(), PeerServerError> {
        Ok(self.start(addr).await?.wait().await?)
    }

    /// As [`serve`](Self::serve), in the background: what comes back says
    /// where it is served ([`Serving::firehose_url`](super::Serving::firehose_url)
    /// is what a follower is given) and stops it.
    pub async fn start(
        self,
        addr: impl tokio::net::ToSocketAddrs,
    ) -> Result<super::Serving, PeerServerError> {
        // bound first: a port that cannot be had announces nothing
        let listener = tokio::net::TcpListener::bind(addr).await?;
        self.announce().await?;
        Ok(super::Serving::on(listener, self.router())?)
    }

    fn routes(self) -> axum::Router {
        use axum::extract::ws::WebSocketUpgrade;
        use axum::extract::Request as Incoming;
        use axum::http::{Extensions, Uri};

        let firehose = {
            let server = self.clone();
            move |upgrade: WebSocketUpgrade, uri: Uri, extensions: Extensions| {
                let server = server.clone();
                async move {
                    let request = super::carry::head(Method::Get, &uri, &extensions);
                    // Joined before the handshake is answered: a subscriber
                    // that has connected is one the next commit reaches.
                    // Joining after it left a moment in which a follower
                    // was connected and a record written then passed it by.
                    let subscription = server.subscribe(&request).await;
                    upgrade.on_upgrade(move |socket| carry_firehose(subscription, socket))
                }
            }
        };
        let mut router =
            axum::Router::new().route(serve::FIREHOSE_PATH, axum::routing::get(firehose));
        if let Some(intake) = &self.inner.intake {
            // a pushed repo is read up to the intake's own limit, past the
            // server's limit for everything else
            let server = self.clone();
            let limit = intake.max_push_bytes().saturating_add(1);
            let take = move |incoming: Incoming| {
                let server = server.clone();
                async move {
                    match super::carry::request_up_to(incoming, limit).await {
                        Ok(request) => super::carry::response(server.handle(request).await),
                        Err(refused) => refused,
                    }
                }
            };
            router = router.route(intake.route_path(), axum::routing::post(take));
        }
        router.fallback(move |incoming: Incoming| {
            let server = self.clone();
            async move {
                match super::carry::request(incoming).await {
                    Ok(request) => super::carry::response(server.handle(request).await),
                    Err(refused) => refused,
                }
            }
        })
    }
}

/// Send a subscriber its frames until the stream ends or it goes away.
#[cfg(feature = "axum")]
async fn carry_firehose(mut subscription: Subscription, mut socket: axum::extract::ws::WebSocket) {
    use axum::extract::ws::{CloseFrame, Message};

    loop {
        tokio::select! {
            frame = subscription.next() => match frame {
                Some(frame) => {
                    if socket.send(Message::Binary(frame.into())).await.is_err() {
                        return;
                    }
                }
                None => break,
            },
            // a subscriber only listens: anything but a close is ignored
            incoming = socket.recv() => match incoming {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            },
        }
    }
    let why = subscription.refusal().map(|name| CloseFrame {
        code: sync::REFUSED_CLOSE_CODE,
        reason: name.into(),
    });
    let _ = socket.send(Message::Close(why)).await;
}

#[cfg(test)]
mod tests {
    use super::iso;

    #[test]
    fn a_time_is_written_in_utc_to_the_microsecond() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(iso(951_782_400_000_000), "2000-02-29T00:00:00.000000Z");
        assert_eq!(iso(1_796_599_567_133_460), "2026-12-06T23:26:07.133460Z");
        assert_eq!(iso(4_102_444_799_999_999), "2099-12-31T23:59:59.999999Z");
    }
}
