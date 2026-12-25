//! Identity: mint once, load forever, and the durability contract.
//!
//! [`Identity::builder`] is how a durable peer is stood up. Its
//! [`bootstrap`](IdentityBuilder::bootstrap) mints on the first call and
//! loads on every later one, and it enforces the durability contract:
//!
//! - **No domain: a `did:key` peer.** The name is the key, so no durability
//!   is required. A state directory is optional (it makes the same
//!   `did:key` survive restarts).
//! - **A domain: durable state is required.** A domain is a promise of
//!   continuity, a name others resolve again and pin against, so ephemeral
//!   keys under it are the self-inflicted "new occupant looks like a
//!   rotation" event. Without a state directory (and without
//!   [`ephemeral_ok`](IdentityBuilder::ephemeral_ok), for tests) bootstrap
//!   fails loudly; it never silently mints a genesis under a durable name.
//!
//! Where the repo lives is one decision: the builder's own
//! [`Storage`], else the built-in SQLite in the state directory, else
//! memory. The identity's small files (the document chain, the pen when it
//! is a software key, `identity.json`) always live in the state directory.
//! They are the files the Python package writes, so a device can switch
//! between a Python peer and a Rust one with no migration.
//!
//! The pen may live in hardware: give the builder a [`Signer::hardware`], and
//! nothing is minted, no key bytes are written, and the state directory
//! records only the pen's public key. Loading such an identity needs the
//! pen again, and one whose public key is not the recorded one is refused.
//!
//! The rotation key is post-quantum and external by default. Only its hash
//! goes into the genesis; the private half is handed back once
//! ([`Identity::take_rotation_private_key`]) and never written to the state
//! directory unless [`persist_rotation_key`](IdentityBuilder::persist_rotation_key)
//! says so. Or give [`next_rotation_keys`](IdentityBuilder::next_rotation_keys)
//! minted off the box, so the secret never touches the serving machine. A
//! rotation key signs one page and is spent.
//!
//! ```
//! use fastatp::identity::Identity;
//!
//! # #[cfg(feature = "sqlite")]
//! # pollster::block_on(async {
//! let state = tempfile::tempdir().unwrap();
//!
//! // first boot: mint
//! let mut minted = Identity::builder()
//!     .domain("alice.example")
//!     .state_dir(state.path())
//!     .bootstrap()
//!     .await?;
//! assert_eq!(minted.did(), "did:web:alice.example");
//! let cold_key = minted.take_rotation_private_key().expect("handed back once");
//! # drop(cold_key);
//!
//! // every later boot: load the same identity
//! let loaded = Identity::builder()
//!     .domain("alice.example")
//!     .state_dir(state.path())
//!     .bootstrap()
//!     .await?;
//! assert_eq!(loaded.signer().multikey(), minted.signer().multikey());
//! # Ok::<(), fastatp::identity::IdentityError>(())
//! # }).unwrap();
//! ```

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use fastatp_core::cid::Cid;
use fastatp_core::continuity::{
    check_rotation_key_hash, doc_signing_multikey, rotation_key_hash, Chain, ContinuityError,
    DocumentBuilder, Service,
};
use fastatp_core::crypto::{
    decode_did_key, decode_multikey, Algorithm, AnyPrivateKey, AnyPublicKey, CryptoError, Curve,
    ROTATION_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp_core::dagcbor::Value;
use fastatp_core::tid::TidClock;
use thiserror::Error;

use crate::json;
use crate::repo::{Import, Repo, RepoError};
use crate::server::{PeerServer, PeerServerBuilder, PeerServerError};
use crate::signer::Signer;
use crate::storage::{Head, Storage, StorageError};

const META: &str = "identity.json";
const SIGNING_KEY: &str = "signing.key";
const ROTATION_KEY: &str = "rotation.key";
const CHAIN: &str = "chain.json";
/// The head file from before 0.3, folded into the head store on first load.
const LEGACY_HEAD: &str = "repo_head";

/// Why an identity could not be minted, loaded or rotated.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// A domain was given with nowhere durable to keep its keys.
    #[error(
        "domain {0:?} promises continuity, which requires a durable state_dir (keys, genesis \
         and chain). Refusing to mint an ephemeral genesis under a durable name: that is the \
         'new occupant looks like rotation' event this gate prevents. Give a state_dir, or \
         ephemeral_ok(true) for tests only."
    )]
    DurabilityRequired(String),
    /// A pen whose `did:key` would be longer than a DID may be was given,
    /// or asked for, with no domain to make a `did:web` of.
    #[error(
        "a {} pen needs a did:web identity: a did:key of its public key is longer than a DID \
         may be. Give the builder a domain.",
        .0.name()
    )]
    DomainRequired(Algorithm),
    /// [`load`](IdentityBuilder::load) found no identity in the state
    /// directory.
    #[error(
        "state_dir {0} holds no identity; refusing to mint one. Check the path (a typo, an \
         unmounted volume), or bootstrap() to mint a new identity on purpose."
    )]
    NoIdentity(PathBuf),
    /// Adoption found an identity already in the state directory.
    #[error(
        "state_dir {0} already holds an identity; refusing to clobber. Adoption is a one-time \
         migration; bootstrap() loads it from now on."
    )]
    AlreadyAdopted(PathBuf),
    /// The identity's pen is in hardware and none was given to load it.
    #[error(
        "{did}'s pen is in hardware (recorded public key {recorded}); its state_dir holds no \
         key. Give the builder the pen to load it."
    )]
    PenNeeded {
        /// The identity.
        did: String,
        /// The public key its state directory recorded.
        recorded: String,
    },
    /// The pen given is not the one the identity recorded.
    #[error("the pen given for {did} is not its pen: it holds {given}, the identity recorded {recorded}")]
    WrongPen {
        /// The identity.
        did: String,
        /// The public key of the pen that was given.
        given: String,
        /// The public key its state directory recorded.
        recorded: String,
    },
    /// A hardware pen was given for an identity whose pen is a software key.
    #[error(
        "{0}'s pen is a software key in its state_dir; a hardware pen does not apply. To move \
         the pen into hardware, rotate() onto it."
    )]
    SoftwarePen(String),
    /// The key in the state directory is not the identity's.
    #[error(
        "{did}'s state_dir is inconsistent: the key in signing.key is not the one {named} \
         names"
    )]
    Inconsistent {
        /// The identity.
        did: String,
        /// What names the key it had to be: the DID, or the chain's pages.
        named: String,
    },
    /// Rotation was asked of a `did:key`, whose name is its key.
    #[error(
        "only a did:web identity rotates; a did:key's name is its key (a lost did:key is a \
         new did:key, which is a new identity)"
    )]
    NotDidWeb,
    /// The `did:web:<domain>` document was asked of an identity minted
    /// under its slug alone: it has no such DID.
    #[error(
        "{0} is the identity's only DID: there is no did:web:<domain> document beside it. \
         Its document is the head of its chain (twin_document), served by its shelf"
    )]
    Shelved(String),
    /// Services were to be named on the chain of an identity that has a
    /// `did:web:<domain>` document to name them in.
    #[error(
        "{0} names its services in its own document (document_builder); only a shelved \
         identity, whose document is its chain's head, names them on its chain"
    )]
    NotShelved(String),
    /// An operation needed a field the builder was not given.
    #[error("{0}")]
    Missing(&'static str),
    /// No next rotation key was given.
    #[error("at least one next rotation key is needed")]
    NoRotationKeys,
    /// A next rotation key is not a rotation key's `did:key` or its hash.
    #[error("next rotation key {0}")]
    BadRotationKey(String),
    /// A file in the state directory is not what this library writes.
    #[error("{file} in the state_dir is malformed: {why}")]
    BadState {
        /// The file.
        file: &'static str,
        /// What is wrong with it.
        why: String,
    },
    /// The built-in storage was asked for and the `sqlite` feature is off.
    #[error(
        "a state_dir keeps its repo in SQLite, and this build has the `sqlite` feature off: \
         give the builder a storage"
    )]
    NoSqlite,
    /// The state directory could not be read or written.
    #[error("state_dir: {0}")]
    Io(#[from] io::Error),
    /// A key could not be read, made or used.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The continuity chain refused.
    #[error(transparent)]
    Continuity(#[from] ContinuityError),
    /// Recovery found no repo in the state directory to recover.
    #[error(
        "state_dir {0} holds no repo to recover: bring blocks.sqlite (and blobs.sqlite, with \
         their -wal files), or give the builder the storage that holds it. If no copy of it is \
         left, empty_repo_ok(true) begins an empty one"
    )]
    NoRepo(PathBuf),
    /// The repo brought for a recovery is not one the identity's pen signed.
    #[error(
        "the repo brought to recover {did} does not verify under the pen its chain names: \
         {why}; nothing was written"
    )]
    RepoUnverified {
        /// The identity.
        did: String,
        /// Why the repo did not verify.
        why: String,
    },
    /// The repo refused.
    #[error(transparent)]
    Repo(#[from] RepoError),
    /// The storage failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The server this identity made could not be brought up to date.
    #[error(transparent)]
    Server(#[from] crate::server::PeerServerError),
}

/// The signing key a chain page names.
fn page_key(document: &Value) -> Result<AnyPublicKey, IdentityError> {
    Ok(decode_multikey(&doc_signing_multikey(document)?)?)
}

/// A rotation or a recovery that wrote its chain page and stopped before
/// re-signing the repo head leaves the head signed by the pen the page
/// before names: re-sign it under the pen the chain names now. A head
/// neither pen signed is left as it is, for its readers to refuse.
async fn finish_resign(
    did: &str,
    chain: &Chain,
    signer: &Signer,
    repo: &mut Repo,
) -> Result<(), IdentityError> {
    let pages = &chain.pages;
    if pages.len() < 2 || repo.commit().verify(&signer.public_key()) {
        return Ok(());
    }
    let before = page_key(&pages[pages.len() - 2].document)?;
    if repo.commit().verify(&before) {
        repo.recommit().await?;
        log::warn!(
            target: "fastatp::identity",
            "{did}: the repo head was still signed by the pen before the chain's last page \
             (a rotation or recovery interrupted before re-signing it); re-signed it now"
        );
    }
    Ok(())
}

fn bad_state(file: &'static str, why: impl ToString) -> IdentityError {
    IdentityError::BadState {
        file,
        why: why.to_string(),
    }
}

/// Next-rotation-key entries as the hashes a chain page lists. Each entry is
/// a rotation key's `did:key` (hashed here) or that hash itself, made off
/// the box so the key never reaches it. Anything else is refused, and so is
/// a `did:key` of an algorithm that cannot sign a chain page.
fn rotation_hashes(keys: &[String]) -> Result<Vec<String>, IdentityError> {
    let mut hashes = Vec::with_capacity(keys.len());
    for entry in keys {
        let short: String = entry.chars().take(40).collect();
        if !entry.starts_with("did:key:") {
            check_rotation_key_hash(entry).map_err(|e| {
                IdentityError::BadRotationKey(format!("{short}: {e}; give a did:key or its hash"))
            })?;
            hashes.push(entry.clone());
            continue;
        }
        let key = decode_did_key(entry)
            .map_err(|e| IdentityError::BadRotationKey(format!("{short}... is bad: {e}")))?;
        if key.algorithm() != ROTATION_ALGORITHM {
            return Err(IdentityError::BadRotationKey(format!(
                "{short}... is {}; a rotation key must be {}",
                key.algorithm().name(),
                ROTATION_ALGORITHM.name()
            )));
        }
        hashes.push(rotation_key_hash(&key));
    }
    Ok(hashes)
}

/// Create the file readable by its owner alone from the start: writing it
/// and tightening it afterwards would leave a private key readable under the
/// default umask for the moment in between.
fn write_secret(path: &Path, raw: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(raw)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // tighten again, in case the file was already there and looser
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn remove_if_there(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

type Meta = serde_json::Map<String, serde_json::Value>;

fn read_meta(sdir: &Path) -> Result<Meta, IdentityError> {
    let text = fs::read_to_string(sdir.join(META))?;
    match serde_json::from_str(&text) {
        Ok(serde_json::Value::Object(meta)) => Ok(meta),
        Ok(_) => Err(bad_state(META, "not a JSON object")),
        Err(e) => Err(bad_state(META, e)),
    }
}

fn meta_str<'a>(meta: &'a Meta, key: &str) -> Option<&'a str> {
    meta.get(key).and_then(serde_json::Value::as_str)
}

/// What `identity.json` said of the identity a verified chain is for. The
/// chain's DID is its domain and a slug. The first page also names the
/// domain's own DID, unless the identity goes by the chain's DID alone.
fn meta_from_chain(chain: &Chain) -> Result<Meta, IdentityError> {
    let twin = chain.twin_did()?;
    let under = twin.rsplit_once(':').map_or("", |(under, _slug)| under);
    let names = match chain.genesis().get("alsoKnownAs") {
        Some(Value::Array(names)) => names.as_slice(),
        _ => &[],
    };
    let did = if names.is_empty() { &twin } else { under };
    let domain = under.strip_prefix("did:web:");
    Ok(new_meta(
        "did:web",
        did,
        domain,
        page_key(chain.head())?.algorithm(),
    ))
}

fn new_meta(kind: &str, did: &str, domain: Option<&str>, algorithm: Algorithm) -> Meta {
    let mut meta = Meta::new();
    meta.insert("kind".into(), kind.into());
    meta.insert("did".into(), did.into());
    meta.insert("domain".into(), domain.into());
    // the field is named for the day every pen was on a curve; it holds
    // the pen's algorithm, whatever that is
    meta.insert("curve".into(), algorithm.name().into());
    meta
}

/// Persist the pen the only way it can be: a software key as bytes, a
/// hardware pen as its public key alone (the application brings the pen
/// back on the next load). `meta` is updated and written.
fn write_signer(sdir: &Path, signer: &Signer, meta: &mut Meta) -> Result<(), IdentityError> {
    let key = signer.software_key();
    let kind = if key.is_some() {
        "software"
    } else {
        "external"
    };
    meta.insert("pen".into(), kind.into());
    meta.insert("public_key".into(), signer.multikey().into());
    // a rotation may move to a key of another algorithm
    meta.insert("curve".into(), signer.algorithm().name().into());
    if let Some(key) = key {
        write_secret(&sdir.join(SIGNING_KEY), key.secret_bytes().as_slice())?;
    }
    // the marker is durable before...
    fs::write(
        sdir.join(META),
        serde_json::Value::Object(meta.clone()).to_string(),
    )?;
    if key.is_none() {
        remove_if_there(&sdir.join(SIGNING_KEY))?; // ...the old software signer goes
    }
    Ok(())
}

fn write_chain(sdir: &Path, chain: &Chain) -> io::Result<()> {
    fs::write(
        sdir.join(CHAIN),
        json::from_value(&chain.to_value()).to_string(),
    )
}

fn read_chain(sdir: &Path) -> Result<Chain, IdentityError> {
    let text = fs::read_to_string(sdir.join(CHAIN))?;
    let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|e| bad_state(CHAIN, e))?;
    let value = json::to_value(&parsed).map_err(|e| bad_state(CHAIN, e))?;
    let chain = Chain::from_value(&value)?;
    chain.verify()?; // fail closed on a corrupt or tampered persisted chain
    Ok(chain)
}

/// The one storage decision: the builder's own database, else the built-in
/// SQLite in the state directory, else memory (an ephemeral peer).
fn storage_for(sdir: Option<&Path>, storage: Option<Storage>) -> Result<Storage, IdentityError> {
    match (storage, sdir) {
        (Some(storage), _) => Ok(storage),
        #[cfg(feature = "sqlite")]
        (None, Some(sdir)) => Ok(Storage::sqlite(sdir)?),
        #[cfg(not(feature = "sqlite"))]
        (None, Some(_)) => Err(IdentityError::NoSqlite),
        (None, None) => Ok(Storage::memory()),
    }
}

/// A `repo_head` file from before 0.3 is read once and folded into the head
/// store (its seq starts at 0).
async fn fold_legacy_head(sdir: &Path, did: &str, storage: &Storage) -> Result<(), IdentityError> {
    let legacy = sdir.join(LEGACY_HEAD);
    if !legacy.exists() || storage.heads.load(did).await?.is_some() {
        return Ok(());
    }
    let cid =
        Cid::parse(fs::read_to_string(&legacy)?.trim()).map_err(|e| bad_state(LEGACY_HEAD, e))?;
    storage.heads.swap(did, None, &Head { cid, seq: 0 }).await?;
    Ok(())
}

/// What a peer needs to stand up an identity. Made by
/// [`Identity::builder`]; finished by [`bootstrap`](Self::bootstrap) or
/// [`adopt_web`](Self::adopt_web).
#[derive(Debug, Default)]
pub struct IdentityBuilder {
    domain: Option<String>,
    state_dir: Option<PathBuf>,
    ephemeral_ok: bool,
    shelved: bool,
    services: Option<Vec<Service>>,
    next_rotation_keys: Option<Vec<String>>,
    persist_rotation_key: bool,
    empty_repo_ok: bool,
    algorithm: Option<Algorithm>,
    signer: Option<Signer>,
    storage: Option<Storage>,
}

impl IdentityBuilder {
    /// The domain of a `did:web` identity. Without one the identity is a
    /// `did:key`.
    pub fn domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Where the identity's files live, and (unless a storage is given)
    /// its repo. Required with a domain.
    pub fn state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }

    /// Allow a domain with no state directory: everything in memory,
    /// nothing persisted. For tests only.
    pub fn ephemeral_ok(mut self, ephemeral_ok: bool) -> Self {
        self.ephemeral_ok = ephemeral_ok;
        self
    }

    /// The keys that may sign the first rotation, as `did:key` strings or
    /// their hashes, minted off the box so the secret never reaches it.
    /// Without this a rotation key is generated and handed back once.
    pub fn next_rotation_keys<K: Into<String>>(
        mut self,
        keys: impl IntoIterator<Item = K>,
    ) -> Self {
        self.next_rotation_keys = Some(keys.into_iter().map(Into::into).collect());
        self
    }

    /// Write the generated rotation private key into the state directory.
    /// A loud, explicit opt-in: a compromise of the box is then also a
    /// compromise of the authority to rotate.
    pub fn persist_rotation_key(mut self, persist: bool) -> Self {
        self.persist_rotation_key = persist;
        self
    }

    /// Let [`recover`](Self::recover) begin an empty repo when none was
    /// brought, because no copy of it is left. The records are gone; the
    /// DID and its chain go on. A repo that was brought is recovered as
    /// without this. Blobs that were brought are kept, as they may be the
    /// only copy left: [`Repo::gc_blobs`] deletes those no record names.
    /// Nothing but `recover` reads this.
    pub fn empty_repo_ok(mut self, empty_repo_ok: bool) -> Self {
        self.empty_repo_ok = empty_repo_ok;
        self
    }

    /// The curve of a pen minted here. A pen that is given decides its own.
    pub fn curve(mut self, curve: Curve) -> Self {
        self.algorithm = Some(curve.into());
        self
    }

    /// The algorithm of a pen minted here, among those the core implements
    /// (ADR 0009): a curve, as [`IdentityBuilder::curve`] sets, or
    /// [`POST_QUANTUM_SIGNING_ALGORITHM`](crate::crypto::POST_QUANTUM_SIGNING_ALGORITHM).
    /// A pen that is given decides its own.
    ///
    /// The default is what atproto verifies. A post-quantum pen signs a
    /// repo atproto does not read, and that only peers which chose to
    /// accept its algorithm will. It needs a `did:web` identity, so a
    /// domain: its `did:key` is longer than a DID may be.
    pub fn algorithm(mut self, algorithm: impl Into<Algorithm>) -> Self {
        self.algorithm = Some(algorithm.into());
        self
    }

    /// The pen to sign with, in place of a minted key. For a pen in
    /// hardware, nothing secret is written, and it must be given again on
    /// every load.
    pub fn signer(mut self, signer: Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Mint the identity under its slug alone: its DID is
    /// `did:web:<domain>:<slug>`, the name a shelf at `domain` serves it
    /// by, and there is no `did:web:<domain>` beside it. This is the
    /// identity of a peer whose domain is someone else's: a device in a
    /// fleet, a user of an app. The slug is a hash of the chain's first
    /// page, so the DID is self-certifying and
    /// [`ContinuityResolver`](crate::resolver::ContinuityResolver) checks
    /// its document against its chain. Everything else is the same: the
    /// state directory, [`rotate`](Identity::rotate) and
    /// [`recover`](Self::recover).
    ///
    /// It decides what is minted and is ignored on a load, as the domain
    /// is: the state directory says which kind lives there.
    pub fn shelved(mut self, shelved: bool) -> Self {
        self.shelved = shelved;
        self
    }

    /// Name the services of a [`shelved`](Self::shelved) identity as it is
    /// minted: where its repo is served
    /// ([`Service::new`] with `#atproto_pds`), a WireGuard key, anything a
    /// peer must find from the DID alone.
    ///
    /// A shelved identity's document is its chain's head, and the first
    /// page cannot carry services: the slug in the DID is that page's
    /// hash, and is fixed before the identity knows where it will be
    /// served. So the mint writes two pages. The first is the DID; the
    /// second, signed at once by the first rotation key, names the
    /// services. That rotation key is spent by it, and the one handed back
    /// ([`Identity::take_rotation_private_key`]) is the second, which
    /// signs the page after. This needs the rotation key to be minted
    /// here: with [`next_rotation_keys`](Self::next_rotation_keys), mint
    /// without services and call [`Identity::name_services`] with your
    /// own key.
    pub fn services(mut self, services: impl IntoIterator<Item = Service>) -> Self {
        self.services = Some(services.into_iter().collect());
        self
    }

    /// Keep the repo in the builder's own database. It must be given again
    /// on every load; without it the repo lives in the state directory's
    /// SQLite.
    pub fn storage(mut self, storage: Storage) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Stand up the identity: mint on the first call, load on every later
    /// one.
    pub async fn bootstrap(self) -> Result<Identity, IdentityError> {
        let Some(domain) = self.domain.clone() else {
            // only a mint is refused: a load ignores it, as it does the domain
            let loads = matches!(&self.state_dir, Some(sdir) if sdir.join(META).exists());
            if self.shelved && !loads {
                return Err(IdentityError::Missing("a shelved identity needs a domain"));
            }
            if self.services.is_some() && !loads {
                return Err(IdentityError::Missing(
                    "services are named on the chain of a shelved identity: a did:key has no \
                     document to name them in. Give a domain, and shelved(true)",
                ));
            }
            return self.bootstrap_did_key().await;
        };
        let Some(sdir) = self.state_dir.clone() else {
            if !self.ephemeral_ok {
                return Err(IdentityError::DurabilityRequired(domain));
            }
            return self.mint_did_web(&domain, None, None).await;
        };
        if sdir.join(META).exists() {
            return load(&sdir, self.signer, self.storage).await;
        }
        fs::create_dir_all(&sdir)?;
        self.mint_did_web(&domain, Some(&sdir), None).await
    }

    /// Open the identity already in the state directory, and never mint
    /// one.
    ///
    /// [`bootstrap`](Self::bootstrap) mints when the directory holds no
    /// identity (no `identity.json`), so a command pointed at the wrong
    /// one (a typo, an unmounted volume, a container without its volume)
    /// would stand up a new identity. A peer that must already exist opens
    /// itself with this instead: a directory that holds no identity, or
    /// does not exist, is refused and left as it was, and one that cannot
    /// be read says why.
    ///
    /// Loading uses the builder's [`signer`](Self::signer) and
    /// [`storage`](Self::storage), as `bootstrap` does when it loads. The
    /// builder's domain and its minting settings are ignored.
    pub async fn load(self) -> Result<Identity, IdentityError> {
        let sdir = self
            .state_dir
            .ok_or(IdentityError::Missing("load needs a state_dir"))?;
        if !sdir.join(META).try_exists()? {
            return Err(IdentityError::NoIdentity(sdir));
        }
        load(&sdir, self.signer, self.storage).await
    }

    /// Recover the identity in the state directory onto a new pen, with
    /// its rotation key, when the old pen is gone: a TPM that bricked, a
    /// machine that died, a `signing.key` that was not copied.
    ///
    /// The state directory holds the identity's state (none of it the pen),
    /// brought to the new machine: `chain.json` and the repo (its SQLite
    /// file, or the builder's [`storage`](Self::storage) holding it).
    /// `identity.json` is read when it is there, and made again from the
    /// chain when it is not. The chain is public: a copy comes from wherever
    /// the identity's documents were served, if it is from after the last
    /// rotation. The old pen is never needed and never read. The new pen is the
    /// builder's [`signer`](Self::signer) (a hardware pen), or one minted
    /// here; a page naming it is added to the chain, signed by
    /// `rotation_private_key` (the key kept off the machine), and the repo
    /// head is re-signed under it. Followers accept the recovery as they
    /// accept any rotation, from the chain. The rotation key is spent, and
    /// `next_rotation_keys` names the keys that may sign the page after
    /// this one, as in [`Identity::rotate`].
    ///
    /// The rotation key is enough when every copy of the repo is lost: with
    /// [`empty_repo_ok`](Self::empty_repo_ok) the repo begins again, empty,
    /// under the same DID. The repo's firehose seq is moved well past the
    /// copy's ([`Repo::restart_seq`]), so a follower that saw more than the
    /// copy holds is not refused.
    ///
    /// Every check runs before anything is written. A `did:key` cannot be
    /// recovered (its name is its key); a wrong or spent rotation key, a
    /// directory with no repo ([`IdentityError::NoRepo`]), and a repo whose
    /// blocks the old pen did not sign ([`IdentityError::RepoUnverified`])
    /// are refused, with the state directory as it was. The new pen is
    /// written before the chain page, so a recovery interrupted between
    /// the two leaves the old chain, and recovering again finishes it; one
    /// interrupted after the chain page and before the head was re-signed
    /// is finished by the next [`load`](Self::load).
    pub async fn recover(
        self,
        rotation_private_key: &AnyPrivateKey,
        next_rotation_keys: &[String],
    ) -> Result<Identity, IdentityError> {
        let sdir = self
            .state_dir
            .clone()
            .ok_or(IdentityError::Missing("recover needs a state_dir"))?;
        let mut meta = if sdir.join(META).try_exists()? {
            read_meta(&sdir)?
        } else if sdir.join(CHAIN).try_exists()? {
            meta_from_chain(&read_chain(&sdir)?)?
        } else {
            return Err(IdentityError::NoIdentity(sdir));
        };
        if meta_str(&meta, "kind") != Some("did:web") {
            return Err(IdentityError::NotDidWeb);
        }
        let did = meta_str(&meta, "did")
            .ok_or_else(|| bad_state(META, "no did"))?
            .to_owned();
        if next_rotation_keys.is_empty() {
            return Err(IdentityError::NoRotationKeys);
        }
        let mut chain = read_chain(&sdir)?;
        // the pen whose signature the brought repo must carry: the chain's
        // head before this recovery adds a page
        let old_pen = page_key(chain.head())?;
        #[cfg(feature = "sqlite")]
        if self.storage.is_none()
            && !self.empty_repo_ok
            && !sdir.join(crate::storage::BLOCKS_FILE).try_exists()?
        {
            // checked before the store is opened, which would create it
            return Err(IdentityError::NoRepo(sdir));
        }
        let signer = self.signer.clone().unwrap_or_else(|| self.mint_signer());
        // a hardware pen that is unavailable fails here, with nothing written
        signer.sign(b"fastatp: rotation probe").await?;
        let new_document = next_page(&chain, &signer.multikey(), next_rotation_keys, None)?;
        chain.append(new_document, rotation_private_key)?; // refuses a wrong or spent key
        let storage = storage_for(Some(&sdir), self.storage)?;
        fold_legacy_head(&sdir, &did, &storage).await?;
        // the repo is opened before anything is written: one that was not
        // brought is refused with the state directory as it was
        let mut repo = if self.empty_repo_ok && storage.heads.load(&did).await?.is_none() {
            Repo::create(&*did, signer.clone(), storage).await?
        } else {
            Repo::open(&*did, Some(signer.clone()), storage).await?
        };
        // an empty repo is what a recovery interrupted after beginning one
        // left, signed by a pen that was never kept: nothing in it to endorse
        // but its rev, which every later one must pass, so not a future one
        let begun = self.empty_repo_ok
            && repo.record_count(None) == 0
            && *repo.rev() <= *TidClock::random().now();
        if !begun {
            // the whole repo, every block, must be what the old pen signed:
            // re-signing a head endorses everything under it
            let car = repo.export_car()?;
            if let Err(error) = Repo::from_car(&*did, &car, &old_pen, Storage::memory()).await {
                return Err(IdentityError::RepoUnverified {
                    did,
                    why: error.to_string(),
                });
            }
        }

        // before the chain page, which cannot be added twice: a recovery
        // interrupted here is run again
        repo.restart_seq().await?;

        // the new pen first, then the page that names it: a crash between
        // them leaves the old chain, which this can recover again; a crash
        // after the page and before the head is re-signed is finished by
        // the next load
        write_signer(&sdir, &signer, &mut meta)?;
        write_chain(&sdir, &chain)?;
        let persisted = sdir.join(ROTATION_KEY);
        let spent = rotation_private_key.secret_bytes();
        if fs::read(&persisted).is_ok_and(|held| held.as_slice() == spent.as_slice()) {
            // the persisted rotation key is the one that just signed
            fs::remove_file(&persisted)?;
            log::warn!(
                target: "fastatp::identity",
                "{did}: the persisted rotation key was spent by this recovery and removed \
                 from the state_dir; the next one is wherever you minted it"
            );
        }
        repo.recommit().await?; // re-sign the head under the new pen
        Ok(Identity {
            did,
            signer,
            repo,
            domain: meta_str(&meta, "domain").map(str::to_owned),
            chain: Some(chain),
            state_dir: Some(sdir),
            rotation_private_key: None,
            served: None,
        })
    }

    /// Adopt an existing `did:web` into FastATP: same DID, same signing
    /// key.
    ///
    /// The one difference from a fresh mint is that the signing key is
    /// brought, not generated. A fresh continuity chain binds the domain to
    /// the current key, a fresh rotation key is handed back once (or
    /// [`next_rotation_keys`](Self::next_rotation_keys) are given), and an
    /// empty repo is created ([`Identity::import_repo_car`] brings an
    /// existing one across).
    ///
    /// Because the key is unchanged, ordinary `did:web` resolvers observe
    /// nothing: old records keep verifying. The chain certifies custody from
    /// adoption forward; it cannot attest what came before, and whoever
    /// holds this key at adoption is who the chain binds. Adopt with a key
    /// you still exclusively control.
    ///
    /// Needs a domain and a state directory, and refuses a state directory
    /// that already holds an identity: adoption is a one-time migration.
    pub async fn adopt_web(self, signer: Signer) -> Result<Identity, IdentityError> {
        let domain = self
            .domain
            .clone()
            .ok_or(IdentityError::Missing("adopt_web needs a domain"))?;
        let sdir = self
            .state_dir
            .clone()
            .ok_or(IdentityError::Missing("adopt_web needs a state_dir"))?;
        if sdir.join(META).exists() {
            return Err(IdentityError::AlreadyAdopted(sdir));
        }
        fs::create_dir_all(&sdir)?;
        self.mint_did_web(&domain, Some(&sdir), Some(signer)).await
    }

    fn mint_signer(&self) -> Signer {
        Signer::generate(self.algorithm.unwrap_or(SIGNING_ALGORITHM.into()))
    }

    async fn bootstrap_did_key(self) -> Result<Identity, IdentityError> {
        let sdir = self.state_dir.clone();
        if let Some(sdir) = &sdir {
            if sdir.join(META).exists() {
                return load(sdir, self.signer, self.storage).await;
            }
        }
        let signer = self.signer.clone().unwrap_or_else(|| self.mint_signer());
        if !matches!(signer.algorithm(), Algorithm::Ecdsa(_)) {
            return Err(IdentityError::DomainRequired(signer.algorithm()));
        }
        let did = signer.did_key();
        let storage = storage_for(sdir.as_deref(), self.storage)?;
        let repo = match &sdir {
            // no state directory means no marker file: the storage itself
            // says whether this pen's repo exists already (a hardware pen
            // on a durable storage boots this way every time)
            None if storage.heads.load(&did).await?.is_some() => {
                Repo::open(&*did, Some(signer.clone()), storage).await?
            }
            _ => Repo::create(&*did, signer.clone(), storage).await?,
        };
        if let Some(sdir) = &sdir {
            let written = fs::create_dir_all(sdir)
                .map_err(IdentityError::from)
                .and_then(|()| {
                    write_signer(
                        sdir,
                        &signer,
                        &mut new_meta("did:key", &did, None, signer.algorithm()),
                    )
                });
            if let Err(error) = written {
                undo_mint(&repo).await;
                return Err(error);
            }
        }
        Ok(Identity {
            did,
            signer,
            repo,
            domain: None,
            chain: None,
            state_dir: sdir,
            rotation_private_key: None,
            served: None,
        })
    }

    async fn mint_did_web(
        self,
        domain: &str,
        sdir: Option<&Path>,
        brought: Option<Signer>,
    ) -> Result<Identity, IdentityError> {
        let signer = brought
            .or_else(|| self.signer.clone())
            .unwrap_or_else(|| self.mint_signer());
        let mut rotation_private = None;
        let hashes = match &self.next_rotation_keys {
            Some(keys) if keys.is_empty() => return Err(IdentityError::NoRotationKeys),
            // minted off the box; the secret is never here
            Some(keys) => rotation_hashes(keys)?,
            None => {
                let key = AnyPrivateKey::generate(ROTATION_ALGORITHM);
                let hash = rotation_key_hash(&key.public_key());
                rotation_private = Some(key);
                vec![hash]
            }
        };
        let mut chain = Chain::create(domain, &signer.multikey(), &hashes, !self.shelved)?;
        if let Some(services) = &self.services {
            if !self.shelved {
                return Err(IdentityError::NotShelved(format!("did:web:{domain}")));
            }
            // the first rotation key signs the page that names them, and
            // the one handed back is the key after it
            let Some(first) = rotation_private.take() else {
                return Err(IdentityError::Missing(
                    "naming services at the mint needs the rotation key minted here: mint \
                     without services, then call name_services with your own key",
                ));
            };
            let second = AnyPrivateKey::generate(ROTATION_ALGORITHM);
            let after = [rotation_key_hash(&second.public_key())];
            let page = next_page(&chain, &signer.multikey(), &after, Some(services))?;
            chain.append(page, &first)?;
            rotation_private = Some(second);
        }
        let did = match self.shelved {
            true => chain.twin_did()?,
            false => format!("did:web:{domain}"),
        };
        let storage = storage_for(sdir, self.storage)?;
        let repo = Repo::create(&*did, signer.clone(), storage).await?;
        if let Some(sdir) = sdir {
            let write = || -> Result<(), IdentityError> {
                write_chain(sdir, &chain)?;
                if let (true, Some(key)) = (self.persist_rotation_key, &rotation_private) {
                    log::warn!(
                        target: "fastatp::identity",
                        "persist_rotation_key writes the rotation private key (the recovery \
                         pen) onto the serving box. The durability model recommends holding \
                         it colder than the box; a box compromise is now also a \
                         rotation-authority compromise. Prefer the key handed back, or \
                         next_rotation_keys."
                    );
                    write_secret(&sdir.join(ROTATION_KEY), key.secret_bytes().as_slice())?;
                }
                // identity.json last: it is what bootstrap treats as "an
                // identity lives here", so nothing is loadable until
                // everything is written
                write_signer(
                    sdir,
                    &signer,
                    &mut new_meta("did:web", &did, Some(domain), signer.algorithm()),
                )
            };
            if let Err(error) = write() {
                undo_mint(&repo).await;
                return Err(error);
            }
        }
        Ok(Identity {
            did,
            signer,
            repo,
            domain: Some(domain.to_owned()),
            chain: Some(chain),
            state_dir: sdir.map(Path::to_owned),
            rotation_private_key: rotation_private,
            served: None,
        })
    }
}

/// The document of the page after a chain's head: the same DID and
/// aliases under `signing_multikey`, listing the keys that may sign the
/// page after it. It names `services`, or with `None` the ones the head
/// names, so a rotation keeps them.
fn next_page(
    chain: &Chain,
    signing_multikey: &str,
    next_rotation_keys: &[String],
    services: Option<&[Service]>,
) -> Result<Value, IdentityError> {
    let head = chain.head();
    let listed = |name: &str| head.get(name).and_then(Value::as_array).unwrap_or_default();
    let also_known_as = listed("alsoKnownAs")
        .iter()
        .filter_map(|aka| aka.as_str().map(str::to_owned));
    let carried: Vec<Service> = match services {
        Some(services) => services.to_vec(),
        None => listed("service")
            .iter()
            .filter_map(Service::from_value)
            .collect(),
    };
    let mut page = DocumentBuilder::with_multikey(chain.twin_did()?, signing_multikey)
        .also_known_as(also_known_as)
        .next_rotation_key_hashes(rotation_hashes(next_rotation_keys)?);
    for service in carried {
        page = page.service(service);
    }
    Ok(page.build()?)
}

/// A mint whose files could not be written leaves no repo behind: the head
/// it just made would otherwise turn every later bootstrap into "this repo
/// already exists", for an identity nothing can load. Best effort, since
/// the write's own error is the one to report.
async fn undo_mint(repo: &Repo) {
    let storage = repo.storage();
    // only the genesis this mint made: a head that has moved on is someone
    // else's commit and stays
    let ours = match storage.heads.load(repo.did()).await {
        Ok(Some(head)) => head.seq == 0 && &head.cid == repo.commit_cid(),
        _ => false,
    };
    if ours && storage.heads.delete(repo.did()).await.is_ok() {
        let _ = storage.blocks.delete(repo.commit_cid());
    }
}

async fn load(
    sdir: &Path,
    given: Option<Signer>,
    storage: Option<Storage>,
) -> Result<Identity, IdentityError> {
    let mut meta = read_meta(sdir)?;
    let did = meta_str(&meta, "did")
        .ok_or_else(|| bad_state(META, "no did"))?
        .to_owned();
    let recorded = meta_str(&meta, "public_key").map(str::to_owned);
    let mut chain = match meta_str(&meta, "kind") {
        Some("did:web") => Some(read_chain(sdir)?),
        _ => None,
    };
    let head_key = chain
        .as_ref()
        .map(|chain| doc_signing_multikey(chain.head()))
        .transpose()?;

    let signer = if meta_str(&meta, "pen") == Some("external") {
        let recorded = recorded.clone().unwrap_or_default();
        let Some(signer) = given else {
            return Err(IdentityError::PenNeeded { did, recorded });
        };
        if signer.multikey() != recorded {
            return Err(IdentityError::WrongPen {
                did,
                given: signer.multikey(),
                recorded,
            });
        }
        // a rotation onto hardware writes the marker before removing the old
        // software key; a crash between the two leaves that key here
        remove_if_there(&sdir.join(SIGNING_KEY))?;
        signer
    } else if let Some(signer) = given {
        if signer.software_key().is_some() || head_key.as_deref() != Some(&signer.multikey()) {
            return Err(IdentityError::SoftwarePen(did));
        }
        // a rotation onto this hardware pen was interrupted after the chain
        // named it and before the pen was recorded: the pen is in hand, so
        // finish the rotation now
        write_signer(sdir, &signer, &mut meta)?;
        signer
    } else {
        // The key is read as the key it must be, never as whatever the
        // bytes happen to be on a curve recorded beside them: the chain
        // names it (its head, or the page before, when a rotation was
        // interrupted), and a did:key is its own name.
        let previous = match chain.as_ref().map(|chain| chain.pages.len()) {
            Some(n) if n > 1 => {
                let pages = &chain.as_ref().expect("counted above").pages;
                Some(doc_signing_multikey(&pages[n - 2].document)?)
            }
            _ => None,
        };
        let own_name = did
            .strip_prefix("did:key:")
            .map(str::to_owned)
            .or(recorded.clone());
        let names: Vec<&str> = match &head_key {
            Some(head_key) => std::iter::once(head_key.as_str())
                .chain(previous.as_deref())
                .collect(),
            None => own_name.as_deref().into_iter().collect(),
        };
        let raw = fs::read(sdir.join(SIGNING_KEY))?;
        let Some(key) = AnyPrivateKey::from_secret_bytes_matching(&raw, &names) else {
            let named = match &head_key {
                Some(_) => "the chain's head, or the page before it,".to_owned(),
                None => "the DID".to_owned(),
            };
            return Err(IdentityError::Inconsistent { did, named });
        };
        Signer::software(key)
    };
    if chain.is_none() && !matches!(signer.algorithm(), Algorithm::Ecdsa(_)) {
        // no mint writes such a state: a did:key of this pen is longer
        // than a DID may be
        return Err(IdentityError::DomainRequired(signer.algorithm()));
    }

    let pen_key = signer.multikey();
    if let (Some(pages), Some(head_key)) = (&mut chain, &head_key) {
        if head_key != &pen_key {
            // the chain was extended but the pen it names was never
            // persisted: a rotation interrupted between its two writes. The
            // page was never served (the pen that would sign under it was
            // lost with the crash), so drop it and carry on with the pen
            // the box holds, which the page before must name.
            let before = match pages.pages.len() {
                n if n > 1 => Some(doc_signing_multikey(&pages.pages[n - 2].document)?),
                _ => None,
            };
            if before.as_deref() != Some(pen_key.as_str()) {
                return Err(IdentityError::Inconsistent {
                    did,
                    named: "the chain's head, or the page before it,".to_owned(),
                });
            }
            pages.pages.pop();
            write_chain(sdir, pages)?;
            log::warn!(
                target: "fastatp::identity",
                "{did}: a rotation onto {head_key} was interrupted before that pen was \
                 persisted; its chain page was dropped and the identity continues on \
                 {pen_key}. Rotate again."
            );
        }
    }
    if recorded.as_deref() != Some(pen_key.as_str()) {
        // the pen's key was written and its marker was not (a rotation
        // interrupted between the two), or the marker predates recording
        // it: finish the record
        write_signer(sdir, &signer, &mut meta)?;
        if recorded.is_some() && head_key.as_deref() == Some(pen_key.as_str()) {
            // another pen was recorded and the chain has moved to this one:
            // the rotation finished here spent the rotation key, and
            // stopped before removing a persisted one
            remove_if_there(&sdir.join(ROTATION_KEY))?;
        }
    }

    let storage = storage_for(Some(sdir), storage)?;
    fold_legacy_head(sdir, &did, &storage).await?;
    let mut repo = Repo::open(&*did, Some(signer.clone()), storage).await?;
    if let Some(chain) = &chain {
        finish_resign(&did, chain, &signer, &mut repo).await?;
    }
    Ok(Identity {
        did,
        signer,
        repo,
        domain: meta_str(&meta, "domain").map(str::to_owned),
        chain,
        state_dir: Some(sdir.to_owned()),
        rotation_private_key: None,
        served: None,
    })
}

/// A bootstrapped identity: its DID, its pen, its durable repo, and (for a
/// `did:web` identity) its self-certifying continuity chain.
pub struct Identity {
    did: String,
    signer: Signer,
    repo: Repo,
    domain: Option<String>,
    chain: Option<Chain>,
    state_dir: Option<PathBuf>,
    rotation_private_key: Option<AnyPrivateKey>,
    /// The server [`create_server`](Self::create_server) made, kept so a
    /// rotation reaches the repo it serves.
    served: Option<PeerServer>,
}

impl Identity {
    /// Start describing an identity to mint or load.
    pub fn builder() -> IdentityBuilder {
        IdentityBuilder::default()
    }

    /// The identity's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// What this identity signs with.
    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    /// The identity's repo.
    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    /// The identity's repo, to write to.
    pub fn repo_mut(&mut self) -> &mut Repo {
        &mut self.repo
    }

    /// Where the repo is kept.
    pub fn storage(&self) -> &Storage {
        self.repo.storage()
    }

    /// The domain of a `did:web` identity; `None` for a `did:key`.
    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    /// The continuity chain of a `did:web` identity; `None` for a `did:key`.
    pub fn chain(&self) -> Option<&Chain> {
        self.chain.as_ref()
    }

    /// Send this identity's chain to the shelf at `shelf`, the origin of
    /// the host that serves its documents
    /// ([`shelve_chain`](crate::did::shelve_chain)). Call it again after
    /// [`rotate`](Self::rotate): a rotation reaches the shelf as the
    /// longer chain, and `rotate` does not send it.
    #[cfg(feature = "http")]
    pub async fn shelve_to(&self, shelf: &str) -> Result<(), crate::did::ShelveError> {
        let chain = self.chain().ok_or(crate::did::ShelveError::NoChain)?;
        crate::did::shelve_chain(shelf, chain).await
    }

    /// Where the identity's files live, when it has anywhere.
    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    /// The freshly generated rotation private key, handed over exactly once
    /// at mint: store it cold, it is the recovery key. `None` when the next
    /// rotation keys were given, when the identity was loaded, or once this
    /// has been called.
    pub fn take_rotation_private_key(&mut self) -> Option<AnyPrivateKey> {
        self.rotation_private_key.take()
    }

    // --- served documents ----------------------------------------------------

    fn web(&self) -> Result<(&str, &Chain), IdentityError> {
        match (&self.domain, &self.chain) {
            (Some(domain), Some(chain)) => Ok((domain, chain)),
            _ => Err(IdentityError::NotDidWeb),
        }
    }

    /// The `did:web:<domain>` document: the signing key, and `alsoKnownAs`
    /// pointing at the twin. Its key must match the chain head, which a
    /// resolver enforces.
    pub fn pretty_document(&self) -> Result<Value, IdentityError> {
        Ok(self.document_builder()?.build()?)
    }

    /// The `did:web:<domain>` document, open for adding to: where the repo
    /// is served, or a service entry such as the one a WireGuard key is
    /// published in. Serve what it builds in place of
    /// [`pretty_document`](Self::pretty_document), and build it again after
    /// a rotation, because the signing key in it is the one held now.
    pub fn document_builder(&self) -> Result<DocumentBuilder, IdentityError> {
        let (domain, chain) = self.web()?;
        let pretty = format!("did:web:{domain}");
        if self.did != pretty {
            return Err(IdentityError::Shelved(self.did.clone()));
        }
        Ok(
            DocumentBuilder::with_multikey(pretty, self.signer.multikey())
                .also_known_as([chain.twin_did()?]),
        )
    }

    /// The twin's current document: the head of the continuity chain. For
    /// a [`shelved`](IdentityBuilder::shelved) identity this is its one
    /// document, the one its shelf serves.
    pub fn twin_document(&self) -> Result<&Value, IdentityError> {
        Ok(self.web()?.1.head())
    }

    // --- rotation ------------------------------------------------------------

    /// Turn the page: sign a new document (naming the new signer) with the cold
    /// rotation key, append it to the chain, switch the serving pen, and
    /// re-sign the repo head under it.
    ///
    /// The rotation key is spent by this: it can never sign again.
    /// `next_rotation_keys` names the keys that may sign the next page, as
    /// `did:key` strings or their hashes. Mint and store the next cold key
    /// before rotating, so a crash can never leave an identity no key can
    /// rotate. Every check runs before anything changes. `new_signer` may be a
    /// hardware pen: an identity can rotate onto one, or off one.
    ///
    /// The identity turns its page before the repo head is re-signed, and a
    /// page once written is not taken back (its rotation key is spent). If
    /// the re-signing then fails, the error is returned with the identity
    /// on the new pen and the head still under the old key: the repo reads
    /// as before, and the next commit, or `repo_mut().recommit()`, signs
    /// under the new one.
    ///
    /// Rotating sends nothing. Where a shelf serves this identity's chain,
    /// send it the longer one afterwards (`shelve_to`, with the `http`
    /// feature): until then the shelf serves the old key.
    pub async fn rotate(
        &mut self,
        new_signer: Signer,
        rotation_private_key: &AnyPrivateKey,
        next_rotation_keys: &[String],
    ) -> Result<(), IdentityError> {
        let Some(current) = &self.chain else {
            return Err(IdentityError::NotDidWeb);
        };
        // the page is added to a copy: the identity keeps the chain it had
        // unless everything below succeeds
        let mut chain = current.clone();
        // prove the new pen before anything changes: a hardware pen that is
        // unavailable, or signs with a key other than the one it reports,
        // fails here, with the chain, the state_dir and the head untouched
        new_signer.sign(b"fastatp: rotation probe").await?;
        if next_rotation_keys.is_empty() {
            return Err(IdentityError::NoRotationKeys);
        }
        let new_document = next_page(&chain, &new_signer.multikey(), next_rotation_keys, None)?;
        chain.append(new_document, rotation_private_key)?; // refuses a wrong or spent key

        // Persist the identity state (the extended chain, then the new pen)
        // before re-signing the repo head, so a crash mid-rotation always
        // reloads a consistent identity. The chain goes first and the pen's
        // marker last: a crash between them leaves a chain whose head names
        // a pen the box does not hold, which a load recognises and either
        // completes (the pen is handed in) or rolls back (the page is
        // dropped). The repo head loads by content address either way.
        if let Some(sdir) = &self.state_dir {
            write_chain(sdir, &chain)?;
            write_signer(sdir, &new_signer, &mut read_meta(sdir)?)?;
            let persisted = sdir.join(ROTATION_KEY);
            if persisted.exists() {
                // the persisted rotation key just signed: it is spent, and
                // the next one never came through here to replace it
                fs::remove_file(&persisted)?;
                log::warn!(
                    target: "fastatp::identity",
                    "the persisted rotation key was spent by this rotation and removed from \
                     the state_dir; the next one is wherever you minted it"
                );
            }
        }
        self.chain = Some(chain);
        self.rotation_private_key = None;
        self.signer = new_signer.clone();
        self.repo.set_signer(Some(new_signer));
        self.repo.recommit().await?; // re-sign the head under the new key
        self.sync_served().await?;
        Ok(())
    }

    /// Name the services of a [shelved](IdentityBuilder::shelved)
    /// identity: add a page to its chain that keeps the pen and carries
    /// `services` in place of any the head named. An empty list names
    /// none.
    ///
    /// The page is signed by `rotation_private_key`, which is spent by
    /// it, and `next_rotation_keys` names the keys that may sign the page
    /// after, as in [`rotate`](Self::rotate). The services are part of
    /// the document from then on: a rotation or a recovery carries them
    /// to its own page. Serve the longer chain (send it to the shelf) for
    /// followers to see them. Every check runs before anything changes.
    pub fn name_services(
        &mut self,
        services: &[Service],
        rotation_private_key: &AnyPrivateKey,
        next_rotation_keys: &[String],
    ) -> Result<(), IdentityError> {
        let Some(current) = &self.chain else {
            return Err(IdentityError::NotDidWeb);
        };
        if self.did != current.twin_did()? {
            return Err(IdentityError::NotShelved(self.did.clone()));
        }
        if next_rotation_keys.is_empty() {
            return Err(IdentityError::NoRotationKeys);
        }
        let mut chain = current.clone();
        let page = next_page(
            &chain,
            &self.signer.multikey(),
            next_rotation_keys,
            Some(services),
        )?;
        chain.append(page, rotation_private_key)?; // refuses a wrong or spent key
        if let Some(sdir) = &self.state_dir {
            write_chain(sdir, &chain)?;
            let persisted = sdir.join(ROTATION_KEY);
            let spent = rotation_private_key.secret_bytes();
            if fs::read(&persisted).is_ok_and(|held| held.as_slice() == spent.as_slice()) {
                // the persisted rotation key is the one that just signed
                fs::remove_file(&persisted)?;
            }
        }
        self.chain = Some(chain);
        self.rotation_private_key = None;
        Ok(())
    }

    // --- repo migration ------------------------------------------------------

    /// Bring an existing repo's full CAR into this identity. With `verify`
    /// the CAR's head commit must verify against this identity's pen: the
    /// adopt-your-did:web story, where the key is the same, so the existing
    /// commit is already valid and nothing needs re-signing.
    pub async fn import_repo_car(
        &mut self,
        data: &[u8],
        verify: bool,
    ) -> Result<(), IdentityError> {
        if self.served.is_some() {
            // the server writes over the same storage: start from the head
            // it left, or the swap below finds the head moved
            self.repo.reload().await?;
        }
        if verify {
            let key = self.signer.public_key();
            let signed = Import {
                verify_key: Some(&key),
                ..Import::default()
            };
            self.repo.import_car(data, signed).await?;
        } else {
            self.repo.import_car(data, Import::default()).await?;
        }
        self.sync_served().await
    }

    // --- serving -------------------------------------------------------------

    /// A [`PeerServer`] hosting this identity's repo, signing with its pen.
    ///
    /// The identity keeps the server, so what changes the repo through the
    /// identity reaches it: after [`rotate`](Self::rotate) the server signs
    /// with the new pen and announces the re-signed head, and a CAR taken
    /// in by [`import_repo_car`](Self::import_repo_car) is served at once.
    /// Asked again, it answers with the same server. Write records through
    /// the server once there is one: a write through
    /// [`repo_mut`](Self::repo_mut) is kept, but the server's subscribers
    /// hear of it only at the next change.
    pub async fn create_server(&mut self) -> Result<PeerServer, IdentityError> {
        self.create_server_with(|server| server).await
    }

    /// [`create_server`](Self::create_server), with the server's builder
    /// handed to `configure` first: a browser gate, a caller resolver, a
    /// repo intake.
    ///
    /// ```
    /// use fastatp::identity::Identity;
    /// use fastatp::server::BrowserGate;
    ///
    /// # pollster::block_on(async {
    /// let mut me = Identity::builder().bootstrap().await?;
    /// let server = me
    ///     .create_server_with(|server| server.browser_gate(BrowserGate::new()))
    ///     .await?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// # }).unwrap();
    /// ```
    ///
    /// The identity keeps one server: asked again, it answers with that
    /// one and `configure` is not called.
    pub async fn create_server_with(
        &mut self,
        configure: impl FnOnce(PeerServerBuilder) -> PeerServerBuilder,
    ) -> Result<PeerServer, IdentityError> {
        self.try_create_server_with(|server| Ok(configure(server)))
            .await
    }

    /// [`create_server_with`](Self::create_server_with), for a setup that
    /// can fail: `configure` returns the builder or the builder's error,
    /// which reaches the caller as [`IdentityError::Server`]. An option
    /// that checks what it is given, such as
    /// [`describe_server`](PeerServerBuilder::describe_server), is then
    /// turned on with `?`.
    ///
    /// ```
    /// use fastatp::identity::Identity;
    ///
    /// # pollster::block_on(async {
    /// let mut me = Identity::builder().bootstrap().await?;
    /// let did = me.did().to_owned();
    /// let server = me
    ///     .try_create_server_with(|server| server.describe_server(&did))
    ///     .await?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// # }).unwrap();
    /// ```
    ///
    /// A setup that fails leaves no server kept, so the next call makes
    /// one afresh. Once there is one, asked again it answers with that one
    /// and `configure` is not called.
    pub async fn try_create_server_with(
        &mut self,
        configure: impl FnOnce(PeerServerBuilder) -> Result<PeerServerBuilder, PeerServerError>,
    ) -> Result<PeerServer, IdentityError> {
        if let Some(server) = &self.served {
            return Ok(server.clone());
        }
        let mut repo = Repo::open(
            self.did.clone(),
            Some(self.signer.clone()),
            self.repo.storage().clone(),
        )
        .await?;
        repo.allow_as(&self.repo);
        let server = configure(PeerServer::builder(repo))?.build();
        self.served = Some(server.clone());
        Ok(server)
    }

    /// Bring the served repo to what this identity's repo holds: its pen
    /// and its head, announced to the server's subscribers.
    async fn sync_served(&self) -> Result<(), IdentityError> {
        let Some(server) = &self.served else {
            return Ok(());
        };
        let handle = server.primary();
        {
            let mut repo = handle.repo_mut().await;
            repo.set_signer(Some(self.signer.clone()));
            repo.reload().await?;
        }
        handle.emit_sync().await?;
        Ok(())
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the rotation key: only whether one is waiting to be taken
        f.debug_struct("Identity")
            .field("did", &self.did)
            .field("signer", &self.signer)
            .field("state_dir", &self.state_dir)
            .field("holds_rotation_key", &self.rotation_private_key.is_some())
            .finish_non_exhaustive()
    }
}
