//! The browser gate: a second way for the doorman to learn who is asking.
//!
//! A browser cannot join a WireGuard network, so a host that names its
//! callers by tunnel address has no name for one. The gate gives it one
//! without a login: the host hands out a nonce that is good once, the
//! browser's pen signs a message naming that nonce and the repo it wants,
//! and the host checks the signature. Nothing is issued and nothing
//! outlives the request: no token, no session, no cookie.
//!
//! 1. `GET` [`CHALLENGE_PATH`] answers `{"nonce": ...}`.
//! 2. The pen signs the challenge message for the repo it wants
//!    ([`challenge_message`]).
//! 3. The gated read carries `pen`, `nonce`, `sig` (base64url) and, when
//!    the pen speaks for an identity, `iss`, beside the usual `did`.
//!    They are query parameters because a browser's WebSocket cannot set
//!    headers, and none of them is a secret.
//! 4. The host takes the nonce back (once), checks the signature for
//!    this request's `did`, and, when an issuer is named, looks for a
//!    live chain of delegation records from that issuer down to the pen
//!    in the repos it hosts. Anything that fails names nobody, and the
//!    doorman refuses.
//!
//! The gate only says who is asking. Whether that caller may read is
//! still read from the repo's own capability records. It is admission by
//! signature over TLS, which is weaker than WireGuard: a caller who is
//! not admitted is refused, not unreachable. Put HTTPS in front of it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use fastatp_core::challenge::{self, Speaker};
use thiserror::Error;

use super::{Request, Response};
use crate::policy::{DeprecatedKey, DeprecatedKeyHandler, Seen};

pub use fastatp_core::challenge::{
    challenge_message, ChallengeError, CHALLENGE_LABEL, MAX_NONCE_LEN,
};

/// Where a host with a browser gate hands out a nonce.
pub const CHALLENGE_PATH: &str = "/xrpc/dev.fastatp.auth.getChallenge";

/// How long a nonce nobody answered stays good, when not set.
const DEFAULT_TTL: Duration = Duration::from_secs(60);
/// The most nonces kept waiting. Past it the oldest is forgotten, so a
/// flood of requests costs a waiting browser its nonce and nothing else.
const MAX_PENDING: usize = 4096;

/// Why a gate would not take a handler.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GateError {
    /// A handler was registered for a place this gate never sees a key.
    #[error("a BrowserGate sees a key at a knock, not at a {}", .0.name())]
    NotSeenHere(Seen),
}

/// The nonces handed out and not yet taken back, oldest first.
#[derive(Default)]
struct Pending {
    order: VecDeque<String>,
    deadline: HashMap<String, Instant>,
}

impl Pending {
    /// Forget the nonces whose time has passed. They were minted in
    /// order with one lifetime, so the old ones are at the front.
    fn prune(&mut self, now: Instant) {
        while let Some(oldest) = self.order.front() {
            match self.deadline.get(oldest) {
                Some(deadline) if *deadline > now => break,
                _ => {
                    let gone = self.order.pop_front().unwrap_or_default();
                    self.deadline.remove(&gone);
                }
            }
        }
    }
}

struct Inner {
    ttl: Duration,
    pending: Mutex<Pending>,
    on_deprecated_key: RwLock<Option<Arc<dyn DeprecatedKeyHandler>>>,
}

/// A pen that answered a challenge, and who it says it speaks for.
pub(crate) struct Knock {
    pub pen: String,
    pub speaker: Speaker,
}

/// Hands out single-use nonces and checks the knocks that answer them.
///
/// Give it to a server with
/// [`PeerServerBuilder::browser_gate`](super::PeerServerBuilder::browser_gate):
/// the server then answers [`CHALLENGE_PATH`], and names a caller the
/// gate vouches for when its own resolver names nobody.
///
/// ```
/// use fastatp::identity::Identity;
/// use fastatp::repo::Repo;
/// use fastatp::server::{BrowserGate, PeerServer, Request, CHALLENGE_PATH};
///
/// # pollster::block_on(async {
/// let me = Identity::builder().bootstrap().await?;
/// let repo = Repo::open(me.did(), Some(me.signer().clone()), me.storage().clone()).await?;
/// let server = PeerServer::builder(repo).browser_gate(BrowserGate::new()).build();
///
/// let answer = server.handle(Request::get(CHALLENGE_PATH)).await;
/// assert_eq!(answer.status, 200);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// # }).unwrap();
/// ```
#[derive(Clone)]
pub struct BrowserGate {
    inner: Arc<Inner>,
}

impl Default for BrowserGate {
    fn default() -> Self {
        BrowserGate::new()
    }
}

impl std::fmt::Debug for BrowserGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserGate")
            .field("ttl", &self.inner.ttl)
            .finish_non_exhaustive()
    }
}

impl BrowserGate {
    /// A gate whose nonces are good for a minute.
    pub fn new() -> Self {
        BrowserGate::with_ttl(DEFAULT_TTL)
    }

    /// A gate whose nonces are good for `ttl` when nobody answers them.
    pub fn with_ttl(ttl: Duration) -> Self {
        BrowserGate {
            inner: Arc::new(Inner {
                ttl,
                pending: Mutex::default(),
                on_deprecated_key: RwLock::new(None),
            }),
        }
    }

    /// Decide whether a pen whose key is of a deprecated type may knock.
    /// `seen` is [`Seen::Knock`], the one place a gate sees a key.
    ///
    /// The handler is asked once a knock has verified and before anything
    /// is read. A deprecated key is still a valid key: without a handler
    /// the pen is admitted, and the handler exists so a builder can be
    /// stricter. A pen it refuses gets the same silent no as any knock
    /// that failed.
    pub fn on_deprecated_key(
        &self,
        seen: Seen,
        handler: impl DeprecatedKeyHandler + 'static,
    ) -> Result<(), GateError> {
        if seen != Seen::Knock {
            return Err(GateError::NotSeenHere(seen));
        }
        *self
            .inner
            .on_deprecated_key
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(handler));
        Ok(())
    }

    /// Mint a nonce that is good once, for as long as the gate's lifetime
    /// for one.
    pub fn issue(&self) -> String {
        let now = Instant::now();
        let nonce = challenge::fresh_nonce();
        let mut pending = self.pending();
        pending.prune(now);
        pending.order.push_back(nonce.clone());
        pending.deadline.insert(nonce.clone(), now + self.inner.ttl);
        while pending.order.len() > MAX_PENDING {
            if let Some(oldest) = pending.order.pop_front() {
                pending.deadline.remove(&oldest);
            }
        }
        nonce
    }

    /// The answer to a request for a challenge: a new nonce, never
    /// cached.
    pub fn challenge(&self) -> Response {
        Response::json(200, &serde_json::json!({ "nonce": self.issue() }))
            .with_header("cache-control", "no-store")
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.inner
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// True exactly once for a nonce that is still good. One that is
    /// unknown, spent or too old is false.
    fn consume(&self, nonce: &str) -> bool {
        let mut pending = self.pending();
        let deadline = pending.deadline.remove(nonce);
        if deadline.is_some() {
            // a spent nonce gives up its place at once, so only nonces
            // still waiting count toward the most that are kept
            pending.order.retain(|waiting| waiting != nonce);
        }
        deadline.is_some_and(|deadline| deadline > Instant::now())
    }

    /// Check the knock a request carries. `None` for every way it can
    /// fail (a missing parameter, a nonce that is not good, a signature
    /// that does not verify, a pen the builder refused), with nothing
    /// said about which.
    pub(crate) async fn knock(&self, request: &Request) -> Option<Knock> {
        let repo_did = request.param("did").filter(|did| !did.is_empty())?;
        let pen = request.param("pen").filter(|pen| !pen.is_empty())?;
        let nonce = request.param("nonce").filter(|nonce| !nonce.is_empty())?;
        let signature = request.param("sig").filter(|sig| !sig.is_empty())?;
        // taken back first: a bad signature still spends it
        if !self.consume(nonce) {
            return None;
        }
        let signature = data_encoding::BASE64URL_NOPAD
            .decode(signature.trim_end_matches('=').as_bytes())
            .ok()?;
        // the signature must be the pen's, over the challenge for the
        // repo this request asks for
        let algorithm = challenge::verify_knock(repo_did, nonce, pen, &signature)?;
        // a knock is the first this host sees of the pen's key: the
        // moment to say its type is on the way out, and to let the
        // builder refuse it
        if let Some(successor) = algorithm.deprecated_successor() {
            log::warn!(
                "{pen}: knocked with a {} key, which is deprecated; its owner should rotate to {}",
                algorithm.name(),
                successor.name()
            );
            let handler = self
                .inner
                .on_deprecated_key
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(handler) = handler {
                let seen = DeprecatedKey {
                    seen: Seen::Knock,
                    did: pen.to_owned(),
                    algorithm,
                    successor,
                };
                if !handler.admit(&seen).await {
                    return None;
                }
            }
        }
        Some(Knock {
            pen: pen.to_owned(),
            speaker: challenge::speaker(pen, request.param("iss")),
        })
    }
}
