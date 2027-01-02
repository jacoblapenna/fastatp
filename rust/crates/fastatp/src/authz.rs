//! Who may reach a peer, as signed records, and the WireGuard peer list
//! that enforces them.
//!
//! A [`Capability`] is the grantor's signed word that a DID may reach it:
//! committed to the grantor's repo, announced on its firehose, and
//! checkable by anyone. There is no token. A capability is live while its
//! record exists and has not expired, so deleting the record is the
//! revocation; a [`Revocation`] is written beside it as the audit trail
//! that outlasts the deletion.
//!
//! The record is the reason; the teeth are WireGuard. A static public key
//! that is not on the interface is unreachable: the kernel drops its
//! packets before any handshake. The [`Reconciler`] keeps the two the
//! same: [`grant`](Reconciler::grant) writes the record and then adds the
//! peer, [`revoke`](Reconciler::revoke) deletes the record and then
//! removes it, and [`reconcile`](Reconciler::reconcile) makes the
//! interface match the live records again after a crash or an expiry.
//! Call `reconcile` on a timer of your own (every thirty seconds, say)
//! for grants that expire to be ended when they do.
//!
//! Nothing here opens a tunnel or ships an address. A peer's overlay
//! address is derived from its key ([`overlay_address`]), the interface
//! is whatever implements [`WireGuardInterface`] ([`WgTool`] drives the
//! `wg` tool; [`MemoryWireGuard`] is for tests and dry runs), and which
//! interface to use is the operator's to say.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

use fastatp_core::authz::{self, Grant as CoreGrant};
use fastatp_core::tid::generate_tid;
use fastatp_core::wireguard;
use thiserror::Error;

use crate::cid::Cid;
use crate::dagcbor::Value;
use crate::did::Service;
use crate::mirror::RepoMirror;
use crate::repo::{Repo, WriteOp};
use crate::resolver::{ResolveError, Resolver};
use crate::server::{now_iso, now_micros, PeerServerError, RepoHandle};
use crate::BoxFuture;

pub use crate::server::CAPABILITY_COLLECTION;
pub use fastatp_core::wireguard::{WireGuardError, OVERLAY_PREFIX};

/// The collection a repo keeps its revocation records in.
pub const REVOCATION_COLLECTION: &str = "com.fastatp.auth.revocation";
/// The collection a repo keeps its attestation records in.
pub const ATTESTATION_COLLECTION: &str = "com.fastatp.auth.attestation";
/// The collection delegations are written in.
pub const DELEGATION_COLLECTION: &str = "com.fastatp.auth.delegation";
/// The type of the DID document service that carries a peer's WireGuard
/// public key.
pub const WIREGUARD_SERVICE_TYPE: &str = "WireGuardFirehose";
/// The id of that service in the document.
pub const WIREGUARD_SERVICE_ID: &str = "#wireguard";

/// Why a grant, a revocation or the interface could not do what was asked.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuthzError {
    /// What was asked for is not something a capability can say.
    #[error("{0}")]
    Invalid(String),
    /// A key or a `wg://` URI is not what WireGuard takes.
    #[error(transparent)]
    WireGuard(#[from] WireGuardError),
    /// The interface could not be read or changed.
    #[error("{0}")]
    Enforcement(String),
    /// The grantee's DID document could not be had.
    #[error("cannot grant: no DID document for {did}: {source}")]
    Unresolved {
        /// The grantee.
        did: String,
        /// Why not.
        source: ResolveError,
    },
    /// The record could not be written.
    #[error(transparent)]
    Server(#[from] PeerServerError),
}

fn invalid<T>(message: impl Into<String>) -> Result<T, AuthzError> {
    Err(AuthzError::Invalid(message.into()))
}

/// The overlay address a WireGuard public key derives: the well-known
/// prefix and the first 64 bits of the key's SHA-256. Every peer computes
/// the same one, so no address is ever assigned, recorded or published.
pub fn overlay_address(wg_public_key: &str) -> Result<Ipv6Addr, WireGuardError> {
    wireguard::overlay_address(wg_public_key)
}

/// Whether an address is one inside the tunnel.
pub(crate) fn in_overlay(address: std::net::IpAddr) -> bool {
    matches!(address, std::net::IpAddr::V6(at) if at.octets().starts_with(&OVERLAY_PREFIX))
}

/// A peer's WireGuard identity: its static public key and, when it
/// published one, the host it can be reached at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardPeer {
    /// The static public key.
    pub public_key: String,
    /// The host and port, when the peer named one. WireGuard learns a
    /// peer's endpoint from its handshake, so this is not needed to admit
    /// it, only to reach out to it first.
    pub endpoint: Option<String>,
}

impl WireGuardPeer {
    /// The peer with this key, checked to be one.
    pub fn new(public_key: impl Into<String>) -> Result<Self, WireGuardError> {
        let public_key = public_key.into();
        wireguard::key_bytes(&public_key)?;
        Ok(WireGuardPeer {
            public_key,
            endpoint: None,
        })
    }

    /// The peer a `wg://[host]?pubkey=..` URI names.
    pub fn from_uri(uri: &str) -> Result<Self, WireGuardError> {
        let (public_key, endpoint) = wireguard::parse_uri(uri, "endpoint")?;
        Ok(WireGuardPeer {
            public_key,
            endpoint,
        })
    }

    /// The `wg://[host]?pubkey=..` URI that names this peer.
    pub fn uri(&self) -> Result<String, WireGuardError> {
        wireguard::build_uri(&self.public_key, self.endpoint.as_deref())
    }

    /// The peer with this key, reachable at `endpoint` (a host and port).
    pub fn at(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// The DID document service entry that publishes this peer: pass it to
    /// [`DocumentBuilder::service`](crate::did::DocumentBuilder::service).
    /// The key is the public one, and publishing it is the point. The
    /// overlay address it derives is not in the entry, because anyone can
    /// compute it.
    pub fn service(&self) -> Result<Service, WireGuardError> {
        Ok(Service::new(
            WIREGUARD_SERVICE_ID,
            WIREGUARD_SERVICE_TYPE,
            self.uri()?,
        ))
    }

    /// The peer a DID document names in its `WireGuardFirehose` service.
    pub fn from_document(document: &Value) -> Result<Self, AuthzError> {
        let id = document.get("id").and_then(Value::as_str).unwrap_or("?");
        let services = document.get("service").and_then(Value::as_array);
        let endpoint = services.into_iter().flatten().find_map(|service| {
            let named = service.get("type").and_then(Value::as_str);
            (named == Some(WIREGUARD_SERVICE_TYPE))
                .then(|| service.get("serviceEndpoint").and_then(Value::as_str))
        });
        let Some(endpoint) = endpoint else {
            return Err(AuthzError::Enforcement(format!(
                "{id}: document has no {WIREGUARD_SERVICE_TYPE} service"
            )));
        };
        let context = format!("{id}: {WIREGUARD_SERVICE_TYPE} endpoint");
        let (public_key, endpoint) = wireguard::parse_uri(endpoint.unwrap_or_default(), &context)?;
        Ok(WireGuardPeer {
            public_key,
            endpoint,
        })
    }

    /// Its overlay address, derived from the key.
    pub fn tunnel_ip(&self) -> Result<Ipv6Addr, WireGuardError> {
        wireguard::overlay_address(&self.public_key)
    }

    /// What its tunnel may carry: that one address.
    pub fn allowed_ips(&self) -> Result<String, WireGuardError> {
        wireguard::allowed_ips(&self.public_key)
    }
}

fn text(record: &Value, field: &str) -> Option<String> {
    record.get(field).and_then(Value::as_str).map(str::to_owned)
}

/// A record of `collection` as a value: its `$type` and the fields that
/// are there.
fn record(collection: &str, fields: Vec<(&str, Option<Value>)>) -> Value {
    let mut entries = vec![("$type", Value::from(collection))];
    entries.extend(
        fields
            .into_iter()
            .filter_map(|(name, value)| Some((name, value?))),
    );
    Value::map(entries)
}

/// A record that says it is of another type is not this one, whatever
/// collection it sits in. One that does not say is taken for what its
/// collection holds.
///
/// Nor is one that has a field in `old`: the names up to 0.5, such as
/// `expires_at` where the lexicon has `expiresAt`. Passed over, that one
/// would turn a grant that ends into one that never does. Python refuses
/// the same ones.
fn is_a(value: &Value, collection: &str, old: &[&str]) -> bool {
    let named = match value.get("$type") {
        None => true,
        Some(named) => named.as_str() == Some(collection),
    };
    named && old.iter().all(|field| value.get(field).is_none())
}

/// An optional field: `Some(None)` when it is not there, and `None` when it
/// is there and is not text (a null included). Such a record is not the
/// lexicon's, so it is not read at all: an expiry that cannot be read is
/// never "no expiry". Both languages read a record alike.
fn optional(record: &Value, field: &str) -> Option<Option<String>> {
    match record.get(field) {
        None => Some(None),
        Some(found) => found.as_str().map(|text| Some(text.to_owned())),
    }
}

/// A signed grant: `subject` may read the repo that holds this record.
///
/// The record is the access, and it is for the whole repo (ADR 0016). A peer that shows different things to
/// different peers hosts a repo for each audience.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// The DID that is granted.
    pub subject: String,
    /// When the grant ends, as atproto writes a time. `None` never ends.
    pub expires_at: Option<String>,
    /// A note for whoever reads the record.
    pub note: Option<String>,
    /// The grantee's WireGuard key. The doorman derives the grantee's
    /// overlay address from it, so a record without it admits nobody over
    /// a tunnel. A grantee that rotates its key is a stranger until
    /// granted again: the record is what the grantor signed.
    pub wg_public_key: Option<String>,
}

impl Capability {
    /// The record.
    pub fn to_value(&self) -> Value {
        record(
            CAPABILITY_COLLECTION,
            vec![
                ("subject", Some(Value::from(self.subject.as_str()))),
                ("expiresAt", self.expires_at.as_deref().map(Value::from)),
                ("note", self.note.as_deref().map(Value::from)),
                (
                    "wgPublicKey",
                    self.wg_public_key.as_deref().map(Value::from),
                ),
            ],
        )
    }

    /// The capability a record is, or `None` when it is not one. A record
    /// that names `collections` or `actions`, as one could up to 0.5, is
    /// not one: read without them it would grant more than it said.
    pub fn from_value(value: &Value) -> Option<Self> {
        let old = ["expires_at", "wg_public_key", "collections", "actions"];
        if !is_a(value, CAPABILITY_COLLECTION, &old) {
            return None;
        }
        Some(Capability {
            subject: text(value, "subject")?,
            expires_at: optional(value, "expiresAt")?,
            note: optional(value, "note")?,
            wg_public_key: optional(value, "wgPublicKey")?,
        })
    }

    /// Whether the grant has ended at `now_micros` (microseconds since
    /// the Unix epoch). An expiry that cannot be read has passed.
    pub fn is_expired(&self, now_micros: i64) -> bool {
        authz::is_expired(self.expires_at.as_deref(), now_micros)
    }

    /// The peer the grant admits, when the record names its key.
    fn peer(&self) -> Option<WireGuardPeer> {
        self.wg_public_key.as_ref().map(|key| WireGuardPeer {
            public_key: key.clone(),
            endpoint: None,
        })
    }
}

/// The audit record left when a capability ends. A repo keeps only its
/// present state, so this is how "why was this removed" stays answerable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// The DID whose grant ended.
    pub subject: String,
    /// The key the capability record had.
    pub capability_rkey: String,
    /// The CID the capability record had.
    pub capability_cid: String,
    /// When it ended.
    pub revoked_at: String,
    /// Why: the reconciler writes `revoked`, `expired` and `superseded`.
    pub reason: Option<String>,
}

impl Revocation {
    /// The record.
    pub fn to_value(&self) -> Value {
        record(
            REVOCATION_COLLECTION,
            vec![
                ("subject", Some(Value::from(self.subject.as_str()))),
                (
                    "capabilityRkey",
                    Some(Value::from(self.capability_rkey.as_str())),
                ),
                (
                    "capabilityCid",
                    Some(Value::from(self.capability_cid.as_str())),
                ),
                ("revokedAt", Some(Value::from(self.revoked_at.as_str()))),
                ("reason", self.reason.as_deref().map(Value::from)),
            ],
        )
    }

    /// The revocation a record is, or `None` when it is not one.
    pub fn from_value(value: &Value) -> Option<Self> {
        let old = ["capability_rkey", "capability_cid", "revoked_at"];
        if !is_a(value, REVOCATION_COLLECTION, &old) {
            return None;
        }
        Some(Revocation {
            subject: text(value, "subject")?,
            capability_rkey: text(value, "capabilityRkey")?,
            capability_cid: text(value, "capabilityCid")?,
            revoked_at: text(value, "revokedAt")?,
            reason: optional(value, "reason")?,
        })
    }
}

/// "I vouch for this pen": `issuer` names `subject`, and no more than that.
///
/// The record lists nothing the pen may do. A handler that asks
/// `PeerApp::speaks_for` decides which of its requests to act on, and a
/// browser gate lets it read what `issuer` may read.
///
/// A pen is vouched for only while an unbroken chain of these
/// records is present, each in its issuer's own repo, from the identity
/// down to the pen. Deleting one is the revocation, and cuts off
/// everything below it. A record whose `issuer` is not the DID of the
/// repo it sits in vouches for nobody: a repo cannot vouch in another's
/// name.
///
/// Build one with [`Delegation::new`] and its builder methods; the record
/// may gain optional fields, so it is not built as a struct literal
/// outside this crate. Its fields stay public to read and to set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Delegation {
    /// The pen, or the DID, vouched for.
    pub subject: String,
    /// Who vouches: the DID of the repo the record is in.
    pub issuer: String,
    /// When it stops counting. A record past this is treated as absent.
    pub expires_at: Option<String>,
    /// Reserved, and not read.
    pub scope: Option<String>,
    /// A note for people.
    pub note: Option<String>,
    /// Where the subject's repo is served, as an origin
    /// (`https://host`, `http://host:port`), when the issuer says:
    /// `PeerApp::follow_delegates` follows the subject there. It is where to connect and nothing
    /// more: it vouches for nothing, and anyone who can read the issuer's
    /// repo can read it.
    pub served_at: Option<String>,
}

impl Delegation {
    /// `issuer` vouching for `subject`, with no expiry.
    pub fn new(issuer: impl Into<String>, subject: impl Into<String>) -> Self {
        Delegation {
            subject: subject.into(),
            issuer: issuer.into(),
            expires_at: None,
            scope: None,
            note: None,
            served_at: None,
        }
    }

    /// The same delegation, ending at `datetime` (an atproto datetime,
    /// such as `2027-01-01T00:00:00.000Z`).
    pub fn expires_at(mut self, datetime: impl Into<String>) -> Self {
        self.expires_at = Some(datetime.into());
        self
    }

    /// The same delegation, with a note for people.
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// The same delegation, saying where the subject's repo is served.
    pub fn served_at(mut self, origin: impl Into<String>) -> Self {
        self.served_at = Some(origin.into());
        self
    }

    /// Whether the delegation has ended at `now_micros` (microseconds
    /// since the Unix epoch). One with no expiry has not, and an expiry
    /// that cannot be read has passed.
    pub fn is_expired(&self, now_micros: i64) -> bool {
        authz::is_expired(self.expires_at.as_deref(), now_micros)
    }

    /// The record.
    pub fn to_value(&self) -> Value {
        record(
            DELEGATION_COLLECTION,
            vec![
                ("subject", Some(Value::from(self.subject.as_str()))),
                ("issuer", Some(Value::from(self.issuer.as_str()))),
                ("expiresAt", self.expires_at.as_deref().map(Value::from)),
                ("scope", self.scope.as_deref().map(Value::from)),
                ("note", self.note.as_deref().map(Value::from)),
                ("servedAt", self.served_at.as_deref().map(Value::from)),
            ],
        )
    }

    /// The delegation a record is, or `None` when it is not one.
    pub fn from_value(value: &Value) -> Option<Self> {
        if !is_a(value, DELEGATION_COLLECTION, &["expires_at", "served_at"]) {
            return None;
        }
        Some(Delegation {
            subject: text(value, "subject")?,
            issuer: text(value, "issuer")?,
            expires_at: optional(value, "expiresAt")?,
            scope: optional(value, "scope")?,
            note: optional(value, "note")?,
            served_at: optional(value, "servedAt")?,
        })
    }
}

/// A repo whose records can be read: a [`Repo`] held here, or a
/// [`RepoMirror`] of somebody else's. Delegations are read the same way
/// from either.
pub(crate) trait Records {
    /// The DID the repo belongs to.
    fn repo_did(&self) -> &str;
    /// The keys of a collection's records, with each record's CID.
    fn record_keys(&self, collection: &str) -> Vec<(String, Cid)>;
    /// The record at `collection/rkey`, or `None` when there is none or
    /// it cannot be read.
    fn record(&self, collection: &str, rkey: &str) -> Option<Value>;
}

impl Records for Repo {
    fn repo_did(&self) -> &str {
        self.did()
    }

    fn record_keys(&self, collection: &str) -> Vec<(String, Cid)> {
        self.list_records(collection)
    }

    fn record(&self, collection: &str, rkey: &str) -> Option<Value> {
        self.get_record(collection, rkey).ok()?
    }
}

impl Records for RepoMirror {
    fn repo_did(&self) -> &str {
        self.did()
    }

    fn record_keys(&self, collection: &str) -> Vec<(String, Cid)> {
        self.list_records(collection)
    }

    fn record(&self, collection: &str, rkey: &str) -> Option<Value> {
        self.get_record(collection, rkey).ok()?
    }
}

/// The delegation that speaks for each subject in `repo` at `now_micros`:
/// `subject -> (rkey, delegation)`. An expired record is treated as
/// absent, and of several for one subject the newest key wins. With
/// `issuer`, a record that names another issuer is dropped first, so one
/// written in somebody else's name cannot hide an older good one. Pass
/// the repo's own DID: that is the only issuer its records can speak for.
pub fn live_delegations(
    repo: &Repo,
    now_micros: i64,
    issuer: Option<&str>,
) -> BTreeMap<String, (String, Delegation)> {
    live_delegations_in(repo, now_micros, issuer)
        .into_iter()
        .map(|(rkey, delegation)| (delegation.subject.clone(), (rkey, delegation)))
        .collect()
}

/// The same, as `(rkey, delegation)` in the repo's own order: each subject
/// where it first appears among the live records. A walk follows this
/// order, so every implementation finds the same chain where two exist.
pub(crate) fn live_delegations_in(
    repo: &impl Records,
    now_micros: i64,
    issuer: Option<&str>,
) -> Vec<(String, Delegation)> {
    let found: Vec<(String, Delegation)> = repo
        .record_keys(DELEGATION_COLLECTION)
        .into_iter()
        .filter_map(|(rkey, _)| {
            let value = repo.record(DELEGATION_COLLECTION, &rkey)?;
            Some((rkey, Delegation::from_value(&value)?))
        })
        .collect();
    let grants: Vec<CoreGrant<'_>> = found
        .iter()
        .map(|(rkey, delegation)| CoreGrant {
            rkey,
            subject: &delegation.subject,
            issuer: Some(&delegation.issuer),
            expires_at: delegation.expires_at.as_deref(),
        })
        .collect();
    authz::newest_live(&grants, now_micros, issuer)
        .into_iter()
        .map(|at| found[at].clone())
        .collect()
}

/// One link of a chain: `issuer` vouches, now, for the delegation's
/// subject, with the record at `rkey` in its own repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    /// Who vouches: the DID whose repo the record is in.
    pub issuer: String,
    /// The record's key in that repo.
    pub rkey: String,
    /// The record.
    pub delegation: Delegation,
}

/// Where a walk reads a DID's delegations: the repos a host holds, or
/// whatever repos a counterparty can really read.
///
/// `None` is "this repo cannot be read", and the walk does not ask why:
/// offline, refused and no such repo all fail closed.
pub trait DelegationSource: Send + Sync {
    /// The delegations live at `now_micros` in the repo of `did`, as
    /// `(rkey, delegation)`: what [`live_delegations`] gives with `did`
    /// as the issuer, one for each subject, in the order the subjects
    /// first appear in the repo. The walk follows that order.
    fn delegations<'a>(
        &'a self,
        did: &'a str,
        now_micros: i64,
    ) -> BoxFuture<'a, Option<Vec<(String, Delegation)>>>;
}

fn own_delegations<'a>(
    repo: &'a impl Records,
    did: &'a str,
    now_micros: i64,
) -> BoxFuture<'a, Option<Vec<(String, Delegation)>>> {
    let live = (repo.repo_did() == did).then(|| live_delegations_in(repo, now_micros, Some(did)));
    Box::pin(std::future::ready(live))
}

/// A repo answers for its own DID and for no other.
impl DelegationSource for Repo {
    fn delegations<'a>(
        &'a self,
        did: &'a str,
        now_micros: i64,
    ) -> BoxFuture<'a, Option<Vec<(String, Delegation)>>> {
        own_delegations(self, did, now_micros)
    }
}

/// A mirror answers for the DID it mirrors, with what it has verified.
impl DelegationSource for RepoMirror {
    fn delegations<'a>(
        &'a self,
        did: &'a str,
        now_micros: i64,
    ) -> BoxFuture<'a, Option<Vec<(String, Delegation)>>> {
        own_delegations(self, did, now_micros)
    }
}

/// Several repos answer as one.
impl<S: DelegationSource> DelegationSource for Vec<S> {
    fn delegations<'a>(
        &'a self,
        did: &'a str,
        now_micros: i64,
    ) -> BoxFuture<'a, Option<Vec<(String, Delegation)>>> {
        self.as_slice().delegations(did, now_micros)
    }
}

/// Several repos answer as one: the first that can be read for a DID.
impl<S: DelegationSource> DelegationSource for [S] {
    fn delegations<'a>(
        &'a self,
        did: &'a str,
        now_micros: i64,
    ) -> BoxFuture<'a, Option<Vec<(String, Delegation)>>> {
        Box::pin(async move {
            for source in self {
                if let Some(live) = source.delegations(did, now_micros).await {
                    return Some(live);
                }
            }
            None
        })
    }
}

/// The presence walk: is `pen` vouched for by `root` at `now_micros`?
///
/// The answer is the chain of links from `root` down to `pen`, empty when
/// `pen` is `root` itself (presenting the root's own key is not a
/// delegation question), or `None` when no live chain exists. `None` is
/// the only way it fails: a missing record, an expired one, a repo that
/// cannot be read and a refusal are not told apart.
///
/// It goes depth first, in each repo's own order, and reads no repo
/// twice, so a cycle ends it and the number of delegators bounds it.
pub async fn walk_delegation_chain(
    pen: &str,
    root: &str,
    source: &(impl DelegationSource + ?Sized),
    now_micros: i64,
) -> Option<Vec<ChainLink>> {
    // the core walks; this reads the repo it names, one at a time
    let mut walk = authz::DelegationWalk::new(pen, root);
    let mut read: BTreeMap<String, Vec<(String, Delegation)>> = BTreeMap::new();
    loop {
        match walk.step().clone() {
            authz::Step::Wanted(issuer) => {
                let live = source.delegations(&issuer, now_micros).await;
                let supplied = live.as_ref().map(|live| {
                    let held = live.iter();
                    held.map(|(rkey, delegation)| (rkey.clone(), delegation.subject.clone()))
                        .collect()
                });
                read.insert(issuer, live.unwrap_or_default());
                walk.supply(supplied);
            }
            authz::Step::Vouched(chain) => {
                let links = chain.into_iter().map(|link| {
                    let held = read.get(&link.issuer)?.iter();
                    let (_, delegation) = held.into_iter().find(|(rkey, _)| *rkey == link.rkey)?;
                    Some(ChainLink {
                        issuer: link.issuer,
                        rkey: link.rkey,
                        delegation: delegation.clone(),
                    })
                });
                return links.collect();
            }
            authz::Step::Refused => return None,
        }
    }
}

/// A signed pointer to a WireGuard-reachable repo, tied to a context.
///
/// It is signed by its poster's stable DID, in that DID's repo, so nobody
/// can forge a channel that claims to come from a given peer. It says
/// where a repo is and for how long; who may read that repo is still the
/// repo's own capability records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// What this answers or belongs to: a request's key, say.
    pub context_id: String,
    /// The DID of the repo pointed at.
    pub ephemeral_did: String,
    /// The WireGuard public key the repo is reached through.
    pub wg_public_key: String,
    /// The same key as a `wg://[host]?pubkey=..` URI, with the host when
    /// there is one.
    pub endpoint: String,
    /// When the pointer stops being good.
    pub expires_at: String,
}

impl Attestation {
    /// An attestation with a well-formed endpoint. The overlay address is
    /// not carried; it is derived from the key.
    pub fn new(
        context_id: impl Into<String>,
        ephemeral_did: impl Into<String>,
        wg_public_key: impl Into<String>,
        expires_at: impl Into<String>,
        host: Option<&str>,
    ) -> Result<Self, WireGuardError> {
        let wg_public_key = wg_public_key.into();
        let endpoint = wireguard::build_uri(&wg_public_key, host)?;
        Ok(Attestation {
            context_id: context_id.into(),
            ephemeral_did: ephemeral_did.into(),
            wg_public_key,
            endpoint,
            expires_at: expires_at.into(),
        })
    }

    /// The record.
    pub fn to_value(&self) -> Value {
        let field = |text: &String| Some(Value::from(text.as_str()));
        record(
            ATTESTATION_COLLECTION,
            vec![
                ("contextId", field(&self.context_id)),
                ("ephemeralDid", field(&self.ephemeral_did)),
                ("wgPublicKey", field(&self.wg_public_key)),
                ("endpoint", field(&self.endpoint)),
                ("expiresAt", field(&self.expires_at)),
            ],
        )
    }

    /// The attestation a record is, or `None` when it is not one.
    pub fn from_value(value: &Value) -> Option<Self> {
        let old = ["context_id", "ephemeral_did", "wg_public_key", "expires_at"];
        if !is_a(value, ATTESTATION_COLLECTION, &old) {
            return None;
        }
        Some(Attestation {
            context_id: text(value, "contextId")?,
            ephemeral_did: text(value, "ephemeralDid")?,
            wg_public_key: text(value, "wgPublicKey")?,
            endpoint: text(value, "endpoint")?,
            expires_at: text(value, "expiresAt")?,
        })
    }

    /// The attested peer: its key and its host. The key written at the
    /// top and the key in the endpoint must be the same key; one that
    /// disagrees with itself is refused.
    pub fn peer(&self) -> Result<WireGuardPeer, AuthzError> {
        let context = format!("attestation '{}' endpoint", self.context_id);
        let (public_key, endpoint) = wireguard::parse_uri(&self.endpoint, &context)?;
        if public_key != self.wg_public_key {
            return Err(AuthzError::Enforcement(format!(
                "attestation '{}': wg_public_key disagrees with endpoint",
                self.context_id
            )));
        }
        Ok(WireGuardPeer {
            public_key,
            endpoint,
        })
    }

    /// Whether the pointer has stopped being good at `now_micros`. An
    /// expiry that cannot be read has passed.
    pub fn is_expired(&self, now_micros: i64) -> bool {
        authz::is_expired(Some(&self.expires_at), now_micros)
    }
}

/// Every capability record in `repo`, with its key and CID. A record in
/// the collection that is not a capability is not one, and is left out.
fn capabilities(repo: &Repo) -> Vec<(String, String, Capability)> {
    repo.list_records(CAPABILITY_COLLECTION)
        .into_iter()
        .filter_map(|(rkey, cid)| {
            let value = repo.get_record(CAPABILITY_COLLECTION, &rkey).ok()??;
            Some((rkey, cid.to_string(), Capability::from_value(&value)?))
        })
        .collect()
}

/// The capability that speaks for each subject in `repo` at `now_micros`:
/// `subject -> (rkey, capability)`. When a subject has several unexpired
/// records, the newest key wins.
pub fn live_capabilities(repo: &Repo, now_micros: i64) -> BTreeMap<String, (String, Capability)> {
    live(capabilities(repo), now_micros)
        .into_iter()
        .map(|(rkey, _, capability)| (capability.subject.clone(), (rkey, capability)))
        .collect()
}

fn live(
    found: Vec<(String, String, Capability)>,
    now_micros: i64,
) -> Vec<(String, String, Capability)> {
    let grants: Vec<CoreGrant<'_>> = found
        .iter()
        .map(|(rkey, _, capability)| CoreGrant {
            rkey,
            subject: &capability.subject,
            issuer: None,
            expires_at: capability.expires_at.as_deref(),
        })
        .collect();
    let keep: BTreeSet<usize> = authz::newest_live(&grants, now_micros, None)
        .into_iter()
        .collect();
    found
        .into_iter()
        .enumerate()
        .filter_map(|(at, entry)| keep.contains(&at).then_some(entry))
        .collect()
}

/// The enforcement backend: a live WireGuard peer list.
///
/// An interface belongs to one server and the repos it hosts. A second
/// app on the same machine needs its own.
pub trait WireGuardInterface: Send + Sync {
    /// The peers now on the interface: `public key -> allowed ips`.
    fn peers(&self) -> Result<BTreeMap<String, String>, AuthzError>;

    /// Put a peer on the interface, or change what its tunnel may carry.
    fn add_peer(&self, public_key: &str, allowed_ips: &str) -> Result<(), AuthzError>;

    /// Take a peer off the interface. One that is not there is not an
    /// error.
    fn remove_peer(&self, public_key: &str) -> Result<(), AuthzError>;

    /// This interface's own public key. An interface has one, and every
    /// tunnel to the server it belongs to is addressed to it, whichever of
    /// that server's repos is being read (ADR 0012).
    fn public_key(&self) -> Result<String, AuthzError>;

    /// Say where a peer is sent to, as `host:port`. The side that sends
    /// the first packet needs it; the other side learns it from that
    /// packet.
    fn set_endpoint(&self, public_key: &str, endpoint: &str) -> Result<(), AuthzError>;
}

impl<T: WireGuardInterface + ?Sized> WireGuardInterface for Arc<T> {
    fn peers(&self) -> Result<BTreeMap<String, String>, AuthzError> {
        (**self).peers()
    }

    fn add_peer(&self, public_key: &str, allowed_ips: &str) -> Result<(), AuthzError> {
        (**self).add_peer(public_key, allowed_ips)
    }

    fn public_key(&self) -> Result<String, AuthzError> {
        (**self).public_key()
    }

    fn set_endpoint(&self, public_key: &str, endpoint: &str) -> Result<(), AuthzError> {
        (**self).set_endpoint(public_key, endpoint)
    }

    fn remove_peer(&self, public_key: &str) -> Result<(), AuthzError> {
        (**self).remove_peer(public_key)
    }
}

/// A peer list held in memory: for tests, dry runs and planning a change.
///
/// It has a public key of its own, as every interface does. Nothing
/// holds the private half, because nothing here shakes hands.
#[derive(Debug)]
pub struct MemoryWireGuard {
    public_key: String,
    peers: Mutex<BTreeMap<String, String>>,
    endpoints: Mutex<BTreeMap<String, String>>,
}

impl Default for MemoryWireGuard {
    fn default() -> Self {
        MemoryWireGuard::new()
    }
}

impl MemoryWireGuard {
    /// An interface with no peers and a key made up for it.
    pub fn new() -> Self {
        MemoryWireGuard {
            public_key: wireguard::stand_in_key(),
            peers: Mutex::default(),
            endpoints: Mutex::default(),
        }
    }

    /// An interface with no peers whose own key is `public_key`.
    pub fn with_public_key(public_key: impl Into<String>) -> Result<Self, AuthzError> {
        let public_key = public_key.into();
        wireguard::key_bytes(&public_key)?;
        Ok(MemoryWireGuard {
            public_key,
            ..MemoryWireGuard::new()
        })
    }

    /// Where each peer is sent to, for those it was said of:
    /// `public key -> host:port`.
    pub fn endpoints(&self) -> BTreeMap<String, String> {
        self.sent_to().clone()
    }

    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, String>> {
        self.peers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn sent_to(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, String>> {
        self.endpoints
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl WireGuardInterface for MemoryWireGuard {
    fn peers(&self) -> Result<BTreeMap<String, String>, AuthzError> {
        Ok(self.held().clone())
    }

    fn add_peer(&self, public_key: &str, allowed_ips: &str) -> Result<(), AuthzError> {
        wireguard::key_bytes(public_key)?;
        self.held()
            .insert(public_key.to_owned(), allowed_ips.to_owned());
        Ok(())
    }

    fn remove_peer(&self, public_key: &str) -> Result<(), AuthzError> {
        self.held().remove(public_key);
        self.sent_to().remove(public_key);
        Ok(())
    }

    fn public_key(&self) -> Result<String, AuthzError> {
        Ok(self.public_key.clone())
    }

    fn set_endpoint(&self, public_key: &str, endpoint: &str) -> Result<(), AuthzError> {
        wireguard::key_bytes(public_key)?;
        let endpoint = wireguard::check_endpoint(endpoint)?;
        if !self.peers()?.contains_key(public_key) {
            return Err(no_such_peer(public_key));
        }
        self.sent_to()
            .insert(public_key.to_owned(), endpoint.to_owned());
        Ok(())
    }
}

/// Fail, with the fix, when this kernel will not put an IPv6 address on
/// `ifname`. The one real way to be locked out of the overlay is
/// `disable_ipv6=1` (some hardened servers; containers by default), whose
/// symptom otherwise is an unhelpful "Permission denied". Passes where the
/// setting cannot be seen: another network namespace, a kernel that is
/// not Linux, an interface not yet made. `proc_root` is `/proc`.
pub fn check_overlay_support(ifname: &str, proc_root: &std::path::Path) -> Result<(), AuthzError> {
    for scope in [ifname, "all"] {
        let knob = proc_root
            .join("sys/net/ipv6/conf")
            .join(scope)
            .join("disable_ipv6");
        let Ok(setting) = std::fs::read_to_string(knob) else {
            continue;
        };
        if setting.trim() == "1" {
            return Err(AuthzError::Enforcement(format!(
                "IPv6 is disabled on '{scope}' (net.ipv6.conf.{scope}.disable_ipv6=1), so the \
                 overlay address cannot be assigned to '{ifname}'. Fix: sysctl -w \
                 net.ipv6.conf.{scope}.disable_ipv6=0 (in a container, start it with IPv6 \
                 enabled). Only the local kernel needs IPv6; the transport does not."
            )));
        }
    }
    Ok(())
}

type Runner = dyn Fn(&[String]) -> Result<String, String> + Send + Sync;

/// A real interface, through the `wg` tool.
///
/// `wg set <ifname> peer <key> allowed-ips <ips>` and `wg set <ifname>
/// peer <key> remove` change the live interface, with no config file
/// rewritten and no restart: on removal the kernel drops the session and
/// its routes at once, and the peer cannot shake hands again. It needs
/// root, or `CAP_NET_ADMIN`.
pub struct WgTool {
    ifname: String,
    run: Box<Runner>,
}

impl WgTool {
    /// The interface named `ifname`, driven by the `wg` on the `PATH`.
    /// Fails, with the fix, when IPv6 is turned off here
    /// ([`check_overlay_support`]).
    pub fn new(ifname: impl Into<String>) -> Result<Self, AuthzError> {
        let ifname = ifname.into();
        check_overlay_support(&ifname, std::path::Path::new("/proc"))?;
        Ok(WgTool::with_runner(ifname, run_wg))
    }

    /// The interface named `ifname`, with each `wg` command line handed
    /// to `run`, which gives the command's output or says why it failed:
    /// for a test without root, or a `wg` that runs somewhere else.
    pub fn with_runner(
        ifname: impl Into<String>,
        run: impl Fn(&[String]) -> Result<String, String> + Send + Sync + 'static,
    ) -> Self {
        WgTool {
            ifname: ifname.into(),
            run: Box::new(run),
        }
    }

    fn invoke(&self, arguments: &[&str]) -> Result<String, AuthzError> {
        let argv: Vec<String> = arguments.iter().map(|part| (*part).to_owned()).collect();
        (self.run)(&argv)
            .map_err(|why| AuthzError::Enforcement(format!("{}: {why}", argv.join(" "))))
    }
}

fn run_wg(argv: &[String]) -> Result<String, String> {
    let (program, arguments) = argv.split_first().ok_or("nothing to run")?;
    let output = std::process::Command::new(program)
        .args(arguments)
        .output()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => "not found; install wireguard-tools".to_owned(),
            _ => error.to_string(),
        })?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let said = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    Err(if said.is_empty() {
        output.status.to_string()
    } else {
        said
    })
}

impl WireGuardInterface for WgTool {
    fn peers(&self) -> Result<BTreeMap<String, String>, AuthzError> {
        let output = self.invoke(&["wg", "show", &self.ifname, "allowed-ips"])?;
        // a TAB between the key and its ips, spaces between several ips,
        // and the word "(none)" for a peer with no ips at all
        Ok(output
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .map(|(key, ips)| {
                let ips = ips.split('\t').next().unwrap_or_default().trim();
                let ips = if ips == "(none)" {
                    String::new()
                } else {
                    ips.replace(' ', ",")
                };
                (key.to_owned(), ips)
            })
            .collect())
    }

    fn add_peer(&self, public_key: &str, allowed_ips: &str) -> Result<(), AuthzError> {
        wireguard::key_bytes(public_key)?;
        // `wg set` takes a comma-separated list: either form is taken here
        let ips: Vec<&str> = ips_of(allowed_ips).into_iter().collect();
        let ips = ips.join(",");
        self.invoke(&[
            "wg",
            "set",
            &self.ifname,
            "peer",
            public_key,
            "allowed-ips",
            &ips,
        ])?;
        Ok(())
    }

    fn remove_peer(&self, public_key: &str) -> Result<(), AuthzError> {
        wireguard::key_bytes(public_key)?;
        self.invoke(&["wg", "set", &self.ifname, "peer", public_key, "remove"])?;
        Ok(())
    }

    fn public_key(&self) -> Result<String, AuthzError> {
        let said = self.invoke(&["wg", "show", &self.ifname, "public-key"])?;
        let key = said.trim();
        if key == "(none)" {
            return Err(AuthzError::Enforcement(format!(
                "{:?} has no private key, so no public key to be reached by: set one \
                 (wg set {} private-key <file>)",
                self.ifname, self.ifname
            )));
        }
        wireguard::key_bytes(key)?;
        Ok(key.to_owned())
    }

    fn set_endpoint(&self, public_key: &str, endpoint: &str) -> Result<(), AuthzError> {
        wireguard::key_bytes(public_key)?;
        let endpoint = wireguard::check_endpoint(endpoint)?;
        // `wg set peer K endpoint E` makes K a peer if it is not one, and a
        // peer is a key that may shake hands: an endpoint never admits
        if !self.peers()?.contains_key(public_key) {
            return Err(no_such_peer(public_key));
        }
        self.invoke(&[
            "wg",
            "set",
            &self.ifname,
            "peer",
            public_key,
            "endpoint",
            endpoint,
        ])?;
        Ok(())
    }
}

fn no_such_peer(public_key: &str) -> AuthzError {
    AuthzError::Enforcement(format!(
        "no peer {public_key:?} to set an endpoint for: add it first"
    ))
}

/// An allowed-ips value as the set it is, written with commas or spaces,
/// so the same list in another order is not a change.
fn ips_of(allowed_ips: &str) -> BTreeSet<&str> {
    allowed_ips
        .split([',', ' ', '\t'])
        .filter(|part| !part.is_empty())
        .collect()
}

/// What a grant says beyond who it is for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grant {
    /// When the grant ends. `None` never ends.
    pub expires_at: Option<String>,
    /// A note for whoever reads the record.
    pub note: Option<String>,
    /// The grantee's WireGuard key, for a `did:key` grantee, which has no
    /// document to read it from. A grantee with a document is admitted by
    /// resolving it, and giving a key for one is refused: nobody else can
    /// say which key is theirs.
    pub wg_public_key: Option<String>,
}

impl Grant {
    /// A grant for a `did:key` grantee with this WireGuard
    /// key.
    pub fn by_key(wg_public_key: impl Into<String>) -> Self {
        Grant {
            wg_public_key: Some(wg_public_key.into()),
            ..Grant::default()
        }
    }

    /// End the grant at this time, as atproto writes one.
    pub fn expires_at(mut self, expires_at: impl Into<String>) -> Self {
        self.expires_at = Some(expires_at.into());
        self
    }
}

/// What a [`reconcile`](Reconciler::reconcile) did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// The subjects whose peers were put on the interface.
    pub added: Vec<String>,
    /// The public keys taken off it.
    pub removed: Vec<String>,
    /// The subjects whose peers were already right.
    pub kept: Vec<String>,
    /// The subjects whose grants had expired and were ended.
    pub expired: Vec<String>,
    /// What could not be settled, and why.
    pub failed: BTreeMap<String, String>,
}

impl ReconcileReport {
    /// Whether anything changed.
    pub fn changed(&self) -> bool {
        !(self.added.is_empty() && self.removed.is_empty() && self.expired.is_empty())
    }
}

/// The shortest interval [`Reconciler::run`] waits between reconciles:
/// one reconcile reads every hosted repo, and a loop with no wait would
/// do nothing else.
pub const MIN_RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Grant, revoke, reconcile: capability records in, kernel enforcement
/// out.
///
/// The record is written first and the interface changed second, both
/// ways. A crash in between can then only leave a peer the next
/// [`reconcile`](Self::reconcile) removes, never a revoked peer that
/// could come back.
///
/// The interface belongs to one server. Two apps on one machine each need
/// an interface of their own: a reconcile takes off every peer that no
/// live grant in its own server's repos names and nobody pinned, so on a
/// shared one each app would keep taking the other's readers off. It logs
/// each peer it takes off.
///
/// The repos one server hosts share its interface: the doorman names a
/// tunnel caller from the capabilities of any of them. So a reconciler
/// writes records only to its own repo, and reads the others before it
/// takes a peer off: a key that a live capability in any repo the server
/// hosts names stays, and a reconcile puts every such peer on. Revoking a
/// reader in one repo leaves it reading the others, with nothing pinned,
/// and one reconcile settles the interface for all of them. How many
/// repos to keep, and who reads which, is the builder's.
#[derive(Clone)]
pub struct Reconciler {
    writer: RepoHandle,
    interface: Arc<dyn WireGuardInterface>,
    resolver: Arc<dyn Resolver>,
    pinned: Arc<BTreeSet<String>>,
}

impl Reconciler {
    /// A reconciler that writes capabilities into `writer`'s repo and
    /// enforces them on `interface`. `resolver` is asked for a grantee's
    /// DID document, once, when it is granted. `interface` is for the
    /// server `writer` belongs to and no other.
    pub fn new(
        writer: RepoHandle,
        interface: impl WireGuardInterface + 'static,
        resolver: impl Resolver + 'static,
    ) -> Self {
        Reconciler::shared(writer, Arc::new(interface), Arc::new(resolver))
    }

    pub(crate) fn shared(
        writer: RepoHandle,
        interface: Arc<dyn WireGuardInterface>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Reconciler {
            writer,
            interface,
            resolver,
            pinned: Arc::default(),
        }
    }

    /// Never take these public keys off the interface, whatever the
    /// records say: peers that are there for another reason. Added to
    /// any already pinned.
    pub fn pinned<K: Into<String>>(mut self, public_keys: impl IntoIterator<Item = K>) -> Self {
        let mut pinned = (*self.pinned).clone();
        pinned.extend(public_keys.into_iter().map(Into::into));
        self.pinned = Arc::new(pinned);
        self
    }

    /// The interface this enforces on.
    pub fn interface(&self) -> &Arc<dyn WireGuardInterface> {
        &self.interface
    }

    async fn document_peer(&self, did: &str) -> Result<WireGuardPeer, AuthzError> {
        let document =
            self.resolver
                .resolve(did)
                .await
                .map_err(|source| AuthzError::Unresolved {
                    did: did.to_owned(),
                    source,
                })?;
        WireGuardPeer::from_document(&document)
    }

    async fn live_now(&self) -> Vec<(String, String, Capability)> {
        let repo = self.writer.repo().await;
        live(capabilities(&repo), now_micros())
    }

    /// The peers the live capabilities of every other repo the server
    /// hosts name: `public key -> (allowed ips, subject)`. Those repos
    /// share this one's interface, so a key one of them names belongs on
    /// it whatever this repo says. A record there that names no key is
    /// not this reconciler's to settle, and holds nothing back.
    async fn named_beside(&self, now_micros: i64) -> BTreeMap<String, (String, String)> {
        let mut named = BTreeMap::new();
        for handle in self.writer.hosted_beside() {
            let held = {
                let repo = handle.repo().await;
                live(capabilities(&repo), now_micros)
            };
            for (_, _, capability) in held {
                let peer = capability
                    .peer()
                    .and_then(|peer| Some((peer.allowed_ips().ok()?, peer.public_key)));
                if let Some((ips, key)) = peer {
                    named.entry(key).or_insert((ips, capability.subject));
                }
            }
        }
        named
    }

    /// Authorize `did`: sign a capability, then open the tunnel.
    ///
    /// The capability always carries the grantee's WireGuard key, since
    /// that is what the doorman derives its overlay address from. The key
    /// comes from the grantee's DID document (its `WireGuardFirehose`
    /// service), read here and never again, or from
    /// [`Grant::wg_public_key`] for a `did:key` grantee. Either way a
    /// grantee that later rotates its key is a stranger until granted
    /// again: nothing follows a document on its own.
    ///
    /// A grant the subject already holds is superseded in the same
    /// commit: the old record is deleted and a revocation with the reason
    /// `superseded` is written. Gives the new record's key and the
    /// capability.
    pub async fn grant(&self, did: &str, grant: Grant) -> Result<(String, Capability), AuthzError> {
        if let Err(error) = fastatp_core::syntax::did(did) {
            return invalid(format!("cannot grant: {error}"));
        }
        let peer = match &grant.wg_public_key {
            Some(_) if !did.starts_with("did:key:") => {
                return invalid(
                    "grant by public key is only for documentless did:key subjects; a \
                     document-backed DID (e.g. did:web) is admitted by resolving it",
                )
            }
            Some(key) => WireGuardPeer::new(key.as_str())?,
            // resolved before anything is committed
            None => self.document_peer(did).await?,
        };
        let allowed_ips = peer.allowed_ips()?;
        // one grant or revocation in this repo at a time: two that read
        // "no grant yet" together would each write one
        let _one_at_a_time = self.writer.authz_lock().await;
        let capability = Capability {
            subject: did.to_owned(),
            expires_at: grant.expires_at,
            note: grant.note,
            wg_public_key: Some(peer.public_key.clone()),
        };
        let rkey = generate_tid();
        let existing = self
            .live_now()
            .await
            .into_iter()
            .find(|(_, _, held)| held.subject == did);
        let mut writes = Vec::new();
        if let Some((old_rkey, old_cid, _)) = &existing {
            writes.extend(end(did, old_rkey, old_cid, "superseded"));
        }
        writes.push(WriteOp::create(
            CAPABILITY_COLLECTION,
            &rkey,
            capability.to_value(),
        ));
        // the record first: it is the source of truth
        self.writer.apply_writes(writes).await?;
        // then the teeth
        self.interface.add_peer(&peer.public_key, &allowed_ips)?;

        if let Some((_, _, old)) = existing {
            if old.wg_public_key.as_deref() != Some(&peer.public_key) {
                self.release(old.wg_public_key.as_deref()).await?;
            }
        }
        Ok((rkey, capability))
    }

    /// Take the peer of a record that has just ended off the interface.
    ///
    /// A key another live grant still names stays: two DIDs on one
    /// machine share a key, and ending one's grant must not cut off the
    /// other. So does a pinned key, and so does every peer while a live
    /// record names no key. A record that named no key cannot say
    /// which peer it opened, and no document is asked: a key the document
    /// names today is not one the grantor signed for. What no live record
    /// explains is pruned in its place.
    async fn release(&self, key: Option<&str>) -> Result<(), AuthzError> {
        let Some(key) = key else {
            return self.apply_desired(&mut ReconcileReport::default()).await;
        };
        if self.pinned.contains(key) {
            return Ok(());
        }
        let live = self.live_now().await;
        // while a live record names no key, any peer may be the one it
        // opened, so none is removed: the same rule a reconcile keeps
        let explained = live.iter().any(|(_, _, held)| {
            held.wg_public_key.is_none() || held.wg_public_key.as_deref() == Some(key)
        });
        if explained || self.named_beside(now_micros()).await.contains_key(key) {
            return Ok(());
        }
        self.interface.remove_peer(key)?;
        // a grant in another repo may have landed since it was read: its
        // record came first, so asking again finds it, and its peer goes
        // back on
        if let Some((ips, _)) = self.named_beside(now_micros()).await.get(key) {
            self.interface.add_peer(key, ips)?;
        }
        Ok(())
    }

    /// Take `key` off the interface if nothing explains it any more: for
    /// a peer that was there for a reason of the app's own, which is over.
    /// The caller holds the repo's authz lock, and made this reconciler
    /// under it, so its pins are the ones that hold now.
    #[cfg(feature = "http")]
    pub(crate) async fn forget(&self, key: &str) -> Result<(), AuthzError> {
        self.release(Some(key)).await
    }

    /// Withdraw `did`'s authorization: end the record, then the tunnel.
    /// Gives the revocation, or `None` when `did` held no live grant.
    /// The peer stays on the interface when another live grant names the
    /// same key, in this repo or another the server hosts, or the key is
    /// [`pinned`](Self::pinned).
    pub async fn revoke(&self, did: &str, reason: &str) -> Result<Option<Revocation>, AuthzError> {
        let _one_at_a_time = self.writer.authz_lock().await;
        let held = self
            .live_now()
            .await
            .into_iter()
            .find(|(_, _, held)| held.subject == did);
        let Some((rkey, cid, capability)) = held else {
            return Ok(None);
        };
        let revocation = revocation(did, &rkey, &cid, reason);
        self.writer
            .apply_writes(vec![
                WriteOp::delete(CAPABILITY_COLLECTION, &rkey),
                WriteOp::create(
                    REVOCATION_COLLECTION,
                    &generate_tid(),
                    revocation.to_value(),
                ),
            ])
            .await?;

        self.release(capability.wg_public_key.as_deref()).await?;
        Ok(Some(revocation))
    }

    /// Make the interface's peers the ones the live capabilities name.
    ///
    /// First the expired capabilities in this repo are ended, each with a
    /// revocation whose reason is `expired`. Then the interface is compared
    /// with the keys the live records carry, in this repo and every other
    /// the server hosts: a missing peer is added, and a peer no record
    /// explains is removed unless it is pinned. The report names the
    /// subjects of every repo it settled. No DID document is read, so a
    /// grantee whose document changed is not followed and a DNS failure
    /// cannot touch who is connected. A record in this repo
    /// that carries no key is reported in `failed`, and while there is one
    /// nothing is removed: its peer cannot be told from a stray.
    pub async fn reconcile(&self) -> Result<ReconcileReport, AuthzError> {
        self.reconcile_at(now_micros()).await
    }

    /// [`Reconcile`](Self::reconcile) now and every `interval` after, for
    /// as long as the future is polled. Spawned beside the server, it runs
    /// until the task is aborted (`JoinHandle::abort`): dropping the
    /// handle detaches the task and leaves it running. A reconcile that
    /// fails is logged and tried again at the next interval, so one
    /// storage hiccup never stops expiry or healing for good. An interval
    /// under [`MIN_RECONCILE_INTERVAL`] is taken as that, so a zero never
    /// spins.
    #[cfg(any(feature = "http", feature = "axum"))]
    pub async fn run(&self, interval: std::time::Duration) {
        let interval = interval.max(MIN_RECONCILE_INTERVAL);
        loop {
            if let Err(error) = self.reconcile().await {
                log::warn!(target: "fastatp::authz", "reconcile failed, trying again: {error}");
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// As [`reconcile`](Self::reconcile), with the time given
    /// (microseconds since the Unix epoch).
    pub async fn reconcile_at(&self, now_micros: i64) -> Result<ReconcileReport, AuthzError> {
        let _one_at_a_time = self.writer.authz_lock().await;
        let mut report = ReconcileReport::default();
        let expired: Vec<_> = {
            let repo = self.writer.repo().await;
            capabilities(&repo)
                .into_iter()
                .filter(|(_, _, capability)| capability.is_expired(now_micros))
                .collect()
        };
        if !expired.is_empty() {
            let writes = expired
                .iter()
                .flat_map(|(rkey, cid, capability)| end(&capability.subject, rkey, cid, "expired"))
                .collect();
            // one commit: if it fails, nothing below runs, so an expired
            // record still in the repo is never opened as a tunnel
            self.writer.apply_writes(writes).await?;
            report
                .expired
                .extend(expired.into_iter().map(|(_, _, held)| held.subject));
        }
        self.apply_desired_at(&mut report, now_micros).await?;
        Ok(report)
    }

    async fn apply_desired(&self, report: &mut ReconcileReport) -> Result<(), AuthzError> {
        self.apply_desired_at(report, now_micros()).await
    }

    async fn apply_desired_at(
        &self,
        report: &mut ReconcileReport,
        now_micros: i64,
    ) -> Result<(), AuthzError> {
        // the interface is read before the records: a peer another repo's
        // grant put on it since is then explained by a record that landed
        // before it did, and is not taken for a stray
        let current = self.interface.peers()?;
        let held = {
            let repo = self.writer.repo().await;
            live(capabilities(&repo), now_micros)
        };
        // public key -> (allowed ips, subject)
        let mut desired: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut keyless = false;
        for (_, _, capability) in held {
            let named = capability
                .peer()
                .and_then(|peer| Some((peer.allowed_ips().ok()?, peer.public_key)));
            match named {
                Some((ips, key)) => {
                    desired.insert(key, (ips, capability.subject));
                }
                None => {
                    report.failed.insert(
                        capability.subject,
                        "capability carries no WireGuard key; grant again".to_owned(),
                    );
                    keyless = true;
                }
            }
        }
        for (key, named) in self.named_beside(now_micros).await {
            desired.entry(key).or_insert(named);
        }
        for (key, (ips, subject)) in &desired {
            let there = current.get(key).map(|now| ips_of(now));
            if there == Some(ips_of(ips)) {
                report.kept.push(subject.clone());
            } else {
                self.interface.add_peer(key, ips)?;
                report.added.push(subject.clone());
            }
        }
        let strays = current
            .keys()
            .filter(|key| !desired.contains_key(*key) && !self.pinned.contains(*key));
        for key in strays {
            if keyless {
                // it may be the peer of a record that names no key: keep
                // everything sooner than cut off a live grantee
                report
                    .failed
                    .entry(format!("peer:{key}"))
                    .or_insert_with(|| "kept: unresolved subjects present".to_owned());
            } else {
                self.interface.remove_peer(key)?;
                // said at once: a failure further on returns no report
                log::info!(
                    target: "fastatp::authz",
                    "took peer {key} off the interface: no live grant names it"
                );
                report.removed.push(key.clone());
            }
        }
        if !report.removed.is_empty() {
            // another repo has its own lock, so a grant there may have
            // landed after it was read: its record came first, so asking
            // again finds it, and its peer goes back on
            let named = self.named_beside(now_micros).await;
            let mut removed = Vec::new();
            for key in std::mem::take(&mut report.removed) {
                match named.get(&key) {
                    Some((ips, subject)) => {
                        self.interface.add_peer(&key, ips)?;
                        report.added.push(subject.clone());
                    }
                    None => removed.push(key),
                }
            }
            report.removed = removed;
        }
        Ok(())
    }
}

fn revocation(subject: &str, rkey: &str, cid: &str, reason: &str) -> Revocation {
    Revocation {
        subject: subject.to_owned(),
        capability_rkey: rkey.to_owned(),
        capability_cid: cid.to_owned(),
        revoked_at: now_iso(),
        reason: Some(reason.to_owned()),
    }
}

/// The two writes that end a capability: its record deleted, and the
/// revocation that says why.
fn end(subject: &str, rkey: &str, cid: &str, reason: &str) -> [WriteOp; 2] {
    [
        WriteOp::delete(CAPABILITY_COLLECTION, rkey),
        WriteOp::create(
            REVOCATION_COLLECTION,
            &generate_tid(),
            revocation(subject, rkey, cid, reason).to_value(),
        ),
    ]
}
