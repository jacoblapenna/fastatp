//! Repo intake: a host takes in a peer's pushed repo, checked against its
//! chain.
//!
//! A peer that holds nothing but a pen (a browser, a phone, a hardware
//! key) keeps its repo on a host. It signs every commit itself and pushes
//! the whole repo, as a CAR, to the host's intake route; the host checks
//! the push and serves what it took in. The host never holds the pen, so
//! it can drop or delay what it serves, and never forge it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fastatp_core::crypto::{decode_did_key, encode_did_key, AnyPublicKey};
use fastatp_core::repo::read_car;

use super::did::DidSource;
use super::peer::{Hosting, PeerServer, PeerServerError};
use super::{Request, Response};
use crate::repo::{Import, Repo, RepoError};
use crate::resolver::signing_key;
use crate::storage::{Storage, StorageError};
use crate::BoxFuture;

/// Where the intake route is served unless the builder names another.
pub const REPO_INTAKE_PATH: &str = "/push-car";

/// The largest CAR taken in unless the builder sizes it: 16 MiB.
pub const DEFAULT_MAX_PUSH_BYTES: usize = 16 * 1024 * 1024;

/// A push that passed every check, as the builder's rule sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Push {
    /// The DID the repo is for.
    pub did: String,
    /// The rev of the pushed head.
    pub rev: String,
    /// The CAR's size in bytes.
    pub size: usize,
    /// The DID is on this host's shelf: its chain head names it.
    pub shelved: bool,
    /// A repo for the DID is hosted here already: this push updates it.
    pub hosted: bool,
}

/// The builder's own say over a push that passed every check: any closure
/// `Fn(&Push) -> bool` is one, and a type of your own can answer
/// asynchronously.
pub trait AcceptPush: Send + Sync {
    /// Take this push, or refuse it.
    fn accept<'a>(&'a self, push: &'a Push) -> BoxFuture<'a, bool>;
}

impl<F> AcceptPush for F
where
    F: Fn(&Push) -> bool + Send + Sync,
{
    fn accept<'a>(&'a self, push: &'a Push) -> BoxFuture<'a, bool> {
        let verdict = self(push);
        Box::pin(async move { verdict })
    }
}

/// The default rule: a DID on this host's shelf.
pub fn shelved_only(push: &Push) -> bool {
    push.shelved
}

type Locks = Mutex<HashMap<String, Arc<async_lock::Mutex<()>>>>;

/// Makes the storage one DID's repo is kept in: called once per DID.
type StorageFor = dyn Fn(&str) -> Result<Storage, StorageError> + Send + Sync;

/// A host's intake route for pushed repos, served by the [`PeerServer`]
/// it is given to ([`PeerServerBuilder::repo_intake`](super::PeerServerBuilder::repo_intake)).
///
/// Every push is checked, and none of these checks is the builder's to
/// turn off:
///
/// - **Signed by the right key.** For a DID on this host's shelf, the key
///   the head of its continuity chain names, read again on every push, so
///   a rotation counts at once. For a `did:key`, the key the DID is.
/// - **For the right DID.** The commit names the DID pushed for.
/// - **Newer than what is held.** A signed checkpoint can be replayed;
///   one that is not newer than the head held here is refused, so the
///   hosted state never rolls back. With durable storage that holds
///   across a restart. What is held binds only while the key that signed
///   it still writes the repo: after a rotation, the new pen's first push
///   replaces it, so a pen that was lost or stolen cannot shut the owner
///   out with a checkpoint whose rev runs far ahead.
///
/// Then the builder's rule ([`accept`](Self::accept)) says yes or no. By
/// default it takes only DIDs on this host's shelf: a host that keeps any
/// repo posted to it is free storage for strangers. (For a repo taken in
/// before a restart and not hosted again yet, the rev is checked against
/// storage just after the rule says yes: storage is opened only for a DID
/// the builder takes.)
///
/// Each repo is kept in a storage of its own, since a [`Storage`] serves
/// one repo: process memory unless [`state_dir`](Self::state_dir) or
/// [`storage`](Self::storage) says otherwise.
///
/// A repo is hosted on its first accepted push: frozen (no pen on this
/// host), gated, with owner pull (or public, when the builder says so). For a shelved DID the owner is the pen
/// its chain head names, read again on every read, and the identity
/// itself through its delegations; for a `did:key`, the pen that signed
/// the head.
///
/// Answers: `201 {"hosting", "rev"}` for a first push, `200
/// {"accepted"}` for an update, and the errors `MissingDid`, `BadDid`,
/// `BadCar` (400), `Refused` (403), `NotShelved` (404), `Stale` (409),
/// `TooLarge` (413) and `Unavailable` (503, when the shelf or the storage
/// cannot be read: try again later). A first push whose hosting failed
/// after its repo was stored is hosted when the same push comes again.
#[derive(Clone)]
pub struct RepoIntake {
    shelf: Arc<dyn DidSource>,
    rule: Arc<dyn AcceptPush>,
    storage: Arc<StorageFor>,
    storages: Arc<Mutex<HashMap<String, Storage>>>,
    path: String,
    max_bytes: usize,
    public: bool,
    pq_tunnel: bool,
    locks: Arc<Locks>,
}

impl std::fmt::Debug for RepoIntake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoIntake")
            .field("path", &self.path)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

/// A refusal, in the route's words.
struct Refused(u16, &'static str, String);

impl From<Refused> for Response {
    fn from(Refused(status, error, message): Refused) -> Self {
        Response::error(status, error, &message)
    }
}

impl RepoIntake {
    /// An intake whose shelf is `shelf`: where the host keeps continuity
    /// chains, as its [`DidServer`](super::DidServer) serves them.
    pub fn new(shelf: impl DidSource + 'static) -> Self {
        RepoIntake {
            shelf: Arc::new(shelf),
            rule: Arc::new(shelved_only),
            storage: Arc::new(|_: &str| Ok(Storage::memory())),
            storages: Arc::default(),
            path: REPO_INTAKE_PATH.to_owned(),
            max_bytes: DEFAULT_MAX_PUSH_BYTES,
            public: false,
            pq_tunnel: true,
            locks: Arc::default(),
        }
    }

    /// The builder's rule, in place of [`shelved_only`]. It is asked only
    /// about a push that passed every check.
    pub fn accept(mut self, rule: impl AcceptPush + 'static) -> Self {
        self.rule = Arc::new(rule);
        self
    }

    /// Where each hosted repo is kept: `storage(did)` makes the storage
    /// for one DID, and is called once per DID. A [`Storage`] serves one
    /// repo, so one shared by many would mix their blocks. Process memory
    /// unless given.
    pub fn storage(
        mut self,
        storage: impl Fn(&str) -> Result<Storage, StorageError> + Send + Sync + 'static,
    ) -> Self {
        self.storage = Arc::new(storage);
        self
    }

    /// Keep each hosted repo in a SQLite directory of its own under
    /// `directory`, named for the DID with every byte but letters, digits
    /// and `-._~` percent-encoded: what a restart needs.
    #[cfg(feature = "sqlite")]
    pub fn state_dir(self, directory: impl Into<std::path::PathBuf>) -> Self {
        let root = directory.into();
        self.storage(move |did| Storage::sqlite(root.join(repo_dir_name(did))))
    }

    /// The route's path, [`REPO_INTAKE_PATH`] unless given.
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// The largest CAR taken in, [`DEFAULT_MAX_PUSH_BYTES`] unless given
    /// (at least one byte).
    pub fn max_bytes(mut self, bytes: usize) -> Self {
        self.max_bytes = bytes.max(1);
        self
    }

    /// Host what it takes in open to every reader, for a host whose
    /// network is the admission (a fleet's private network). By default
    /// each repo is gated with owner pull.
    pub fn public(mut self) -> Self {
        self.public = true;
        self
    }

    /// Whether the readers of the gated repos it takes in are asked for the
    /// post-quantum tunnel, as they are unless this says `false`. It is
    /// [`Hosting::pq_tunnel`], with the same exception: a
    /// browser the gate named may still read from outside the tunnel. Hosted
    /// [`public`](Self::public), the repos stay open to everyone. Pushing a
    /// repo here is not changed.
    pub fn pq_tunnel(mut self, on: bool) -> Self {
        self.pq_tunnel = on;
        self
    }

    /// The route's path.
    pub fn route_path(&self) -> &str {
        &self.path
    }

    /// The largest CAR this intake takes in.
    pub fn max_push_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Host again on `server` a repo taken in before a restart, from this
    /// intake's storage: true when it is hosted now, false when the
    /// storage holds nothing for `did` or its key can no longer be found.
    pub async fn restore(&self, server: &PeerServer, did: &str) -> Result<bool, PeerServerError> {
        if server.hosted(did).await.is_some() {
            return Ok(true);
        }
        let Ok((_key, shelved)) = self.key(did).await else {
            return Ok(false);
        };
        let _held = self.hold(did).await;
        if server.hosted(did).await.is_some() {
            return Ok(true);
        }
        let Some(repo) = self.stored(did).await? else {
            return Ok(false);
        };
        self.host(server, repo, shelved).await?;
        Ok(true)
    }

    /// The key a push for `did` must be signed by, and whether the DID is
    /// shelved here.
    async fn key(&self, did: &str) -> Result<(AnyPublicKey, bool), Refused> {
        let shelved = shelf_key(&*self.shelf, did).await.map_err(|error| {
            log::error!(target: "fastatp::server", "the repo intake could not read the shelf for {did}: {error}");
            Refused(503, "Unavailable", "the host could not read its shelf".into())
        })?;
        if let Some(key) = shelved {
            return Ok((key, true));
        }
        if did.starts_with("did:key:") {
            return decode_did_key(did).map(|key| (key, false)).map_err(|_| {
                Refused(
                    400,
                    "BadDid",
                    format!("{did} is not a did:key FastATP reads"),
                )
            });
        }
        Err(Refused(
            404,
            "NotShelved",
            format!("{did} is not on this host's shelf"),
        ))
    }

    /// This DID's lock, held until the guard drops; the lock is kept only
    /// while someone holds or waits for it.
    async fn hold(&self, did: &str) -> Held {
        let lock = {
            let mut locks = self.locks.lock().unwrap_or_else(|p| p.into_inner());
            locks.entry(did.to_owned()).or_default().clone()
        };
        let guard = lock.lock_arc().await;
        Held {
            locks: self.locks.clone(),
            did: did.to_owned(),
            lock: Some((lock, guard)),
        }
    }

    /// Host `repo`, gated with owner pull unless this intake hosts in
    /// public, and announce its head.
    async fn host(
        &self,
        server: &PeerServer,
        repo: Repo,
        shelved: bool,
    ) -> Result<(), PeerServerError> {
        let hosting = if self.public {
            Hosting::public()
        } else if shelved {
            Hosting::gated().owner_chain(self.shelf.clone())
        } else {
            Hosting::gated().owner_pull()
        };
        let hosting = hosting.pq_tunnel(self.pq_tunnel);
        let handle = server.register(repo, hosting).await?;
        handle.emit_sync().await
    }

    /// Answer a push.
    pub(crate) async fn take(&self, server: &PeerServer, request: &Request) -> Response {
        match self.take_checked(server, request).await {
            Ok(response) => response,
            Err(refused) => refused.into(),
        }
    }

    async fn take_checked(
        &self,
        server: &PeerServer,
        request: &Request,
    ) -> Result<Response, Refused> {
        let did = request.param("did").unwrap_or_default();
        if did.is_empty() {
            return Err(Refused(
                400,
                "MissingDid",
                "name the repo's DID: ?did=".into(),
            ));
        }
        let car = request.body.as_slice();
        if car.len() > self.max_bytes {
            let message = format!("a pushed repo is at most {} bytes", self.max_bytes);
            return Err(Refused(413, "TooLarge", message));
        }
        let _held = self.hold(did).await;
        // read under the lock, as close to the import as it can be
        let (key, shelved) = self.key(did).await?;
        let hosted = server.hosted(did).await;
        let held = match &hosted {
            Some(handle) => {
                let repo = handle.repo().await;
                if !repo.frozen() {
                    return Err(Refused(
                        403,
                        "Refused",
                        format!("this host writes {did} itself"),
                    ));
                }
                binding(&repo, &key)
            }
            None => None,
        };
        let (commit, _entries, _blocks) =
            read_car(car, Some(&key)).map_err(|error| refused(&error.into()))?;
        if commit.did != did {
            let message = format!("the CAR is for {}, not {did}", commit.did);
            return Err(Refused(400, "BadCar", message));
        }
        stale(&commit.rev, held.as_deref())?;
        let push = Push {
            did: did.to_owned(),
            rev: commit.rev.clone(),
            size: car.len(),
            shelved,
            hosted: hosted.is_some(),
        };
        if !self.rule.accept(&push).await {
            return Err(Refused(
                403,
                "Refused",
                format!("this host does not take {did}"),
            ));
        }
        if let Some(handle) = hosted {
            let import = Import {
                verify_key: Some(&key),
                newer_than: held.as_deref(),
                ..Import::default()
            };
            let rev = {
                let mut repo = handle.repo_mut().await;
                repo.import_car(car, import)
                    .await
                    .map_err(|error| refused(&error))?;
                repo.rev().to_owned()
            };
            // subscribers learn the new head
            handle.emit_sync().await.map_err(|e| unavailable(did, e))?;
            let body = serde_json::json!({ "accepted": rev });
            return Ok(Response::json(200, &body));
        }
        // taken in before a restart (or a first push whose hosting
        // failed), and not hosted again yet
        let stored = self.stored(did).await.map_err(|e| unavailable(did, e))?;
        let repo = match stored {
            // this very push, retried: host what was stored
            Some(repo)
                if binding(&repo, &key).as_deref() == Some(commit.rev.as_str())
                    && *repo.commit_cid() == commit.cid() =>
            {
                repo
            }
            Some(mut repo) => {
                let held = binding(&repo, &key);
                stale(&commit.rev, held.as_deref())?;
                let import = Import {
                    verify_key: Some(&key),
                    newer_than: held.as_deref(),
                    ..Import::default()
                };
                repo.import_car(car, import)
                    .await
                    .map_err(|error| refused(&error))?;
                repo
            }
            // frozen: this host never holds the pen
            None => {
                let storage = self
                    .storage_for(did)
                    .map_err(|e| unavailable(did, RepoError::from(e).into()))?;
                Repo::from_car(did, car, &key, storage)
                    .await
                    .map_err(|error| refused(&error))?
            }
        };
        let rev = repo.rev().to_owned();
        self.host(server, repo, shelved)
            .await
            .map_err(|e| unavailable(did, e))?;
        let body = serde_json::json!({ "hosting": did, "rev": rev });
        Ok(Response::json(201, &body))
    }

    /// `did`'s own storage, made once.
    fn storage_for(&self, did: &str) -> Result<Storage, StorageError> {
        let mut storages = self.storages.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(storage) = storages.get(did) {
            return Ok(storage.clone());
        }
        let storage = (self.storage)(did)?;
        storages.insert(did.to_owned(), storage.clone());
        Ok(storage)
    }

    /// The repo `did`'s storage holds, or none when it holds none.
    async fn stored(&self, did: &str) -> Result<Option<Repo>, PeerServerError> {
        let storage = self.storage_for(did).map_err(RepoError::from)?;
        match Repo::open(did, None, storage).await {
            Ok(repo) => Ok(Some(repo)),
            Err(RepoError::NoHead(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

/// A push refused for what it is, or, when the host's storage failed
/// under it, a 503 to try again: the push may be fine.
fn refused(error: &RepoError) -> Refused {
    match error {
        RepoError::StaleCheckpoint { .. } => Refused(409, "Stale", error.to_string()),
        RepoError::Storage(_) | RepoError::HeadMoved(_) | RepoError::Frozen => {
            log::error!(target: "fastatp::server", "the repo intake could not use its storage: {error}");
            Refused(
                503,
                "Unavailable",
                "the host could not use its storage".into(),
            )
        }
        _ => Refused(400, "BadCar", error.to_string()),
    }
}

fn unavailable(did: &str, error: PeerServerError) -> Refused {
    log::error!(target: "fastatp::server", "the repo intake could not host {did}: {error}");
    Refused(
        503,
        "Unavailable",
        "the host could not use its storage".into(),
    )
}

fn stale(rev: &str, held: Option<&str>) -> Result<(), Refused> {
    match held {
        Some(held) if rev <= held => Err(Refused(
            409,
            "Stale",
            format!("checkpoint rev {rev} is not newer than {held}"),
        )),
        _ => Ok(()),
    }
}

/// The directory [`RepoIntake::state_dir`] keeps `did`'s repo in.
#[cfg(feature = "sqlite")]
fn repo_dir_name(did: &str) -> String {
    let mut name = String::with_capacity(did.len());
    for byte in did.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            name.push(byte as char);
        } else {
            name.push_str(&format!("%{byte:02X}"));
        }
    }
    name
}

/// The rev a push must pass: what is held, while the key that signed it
/// still writes the repo. Once a rotation takes that key back, the new
/// pen's push replaces it whatever its rev, or a checkpoint the lost pen
/// signed with a rev far ahead would shut the owner out.
fn binding(repo: &Repo, key: &AnyPublicKey) -> Option<String> {
    repo.commit().verify(key).then(|| repo.rev().to_owned())
}

/// A DID's lock while held. Dropping it lets the lock go, and takes it out
/// of the table when nobody else holds or waits for it.
struct Held {
    locks: Arc<Locks>,
    did: String,
    lock: Option<(Arc<async_lock::Mutex<()>>, async_lock::MutexGuardArc<()>)>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut locks = self.locks.lock().unwrap_or_else(|p| p.into_inner());
        // the guard and this clone go first: then the table's is the last
        drop(self.lock.take());
        if locks
            .get(&self.did)
            .is_some_and(|lock| Arc::strong_count(lock) == 1)
        {
            locks.remove(&self.did);
        }
    }
}

/// The key the head of `did`'s shelved chain names, or none when the
/// chain is not on the shelf or its head is another DID's: the chain is
/// found by the DID's last part, and a DID of another domain that only
/// ends the same way is not shelved here.
async fn shelf_key(shelf: &dyn DidSource, did: &str) -> Result<Option<AnyPublicKey>, StorageError> {
    let Some(slug) = did
        .strip_prefix("did:web:")
        .and_then(|rest| rest.rsplit(':').next())
    else {
        return Ok(None);
    };
    let Some(chain) = shelf.chain(slug).await? else {
        return Ok(None);
    };
    let head = chain.head();
    let named = head.get("id").and_then(|id| id.as_str());
    Ok((named == Some(did))
        .then(|| signing_key(head).ok())
        .flatten())
}

/// The pen a shelved DID's chain head names now, as a `did:key`: owner
/// pull for a repo this intake hosts, read again on every ask. A shelf it
/// cannot read names no owner.
pub(crate) async fn chain_pen(shelf: &dyn DidSource, did: &str) -> Option<String> {
    match shelf_key(shelf, did).await {
        Ok(key) => key.map(|key| encode_did_key(&key)),
        Err(error) => {
            log::warn!(target: "fastatp::server", "the shelf could not name {did}'s pen: {error}");
            None
        }
    }
}
