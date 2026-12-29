//! One place for everything a peer keeps: blocks, heads and blobs.
//!
//! A deployment picks one database. Blocks (the repo's content) and heads
//! (its pointer and firehose seq) must share it: the compare-and-swap on a
//! head only protects a repo whose blocks every process can see. Blobs (its
//! media) are referenced by CID and collected on their own, so they may live
//! beside or elsewhere.
//!
//! Two storages ship. `Storage::sqlite` is the built-in durable one: a
//! directory with `blocks.sqlite` (blocks and heads in one file) and
//! `blobs.sqlite`. They are the same files, with the same tables, that the
//! Python package's `SqliteStorage` keeps, so a peer's database opens from
//! either language. [`Storage::memory`] is for ephemeral peers and tests.
//!
//! Bringing your own database is three small traits ([`BlockStore`],
//! [`HeadStore`], [`BlobStore`]) over your own driver, handed to
//! [`Storage::new`]. This crate depends on no database driver but SQLite's,
//! and that one is a feature you can turn off.
//!
//! A `Storage` serves one repo. A head store is keyed by DID and may be
//! shared by every repo in the database, but a block store is a flat
//! content-addressed space: an adapter for a database that holds many repos
//! keys blocks by `(did, cid)` and is made once per repo.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use fastatp_core::cid::Cid;

use crate::signer::BoxFuture;

#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(feature = "sqlite")]
pub use sqlite::{SqliteBlobStore, SqliteStore, BLOBS_FILE, BLOCKS_FILE};

/// A storage backend failed: the disk, the database, the connection.
///
/// It wraps whatever error the backend raised, so a store over any driver
/// can report through the one type.
#[derive(Debug)]
pub struct StorageError(Box<dyn std::error::Error + Send + Sync>);

impl StorageError {
    /// Wrap a backend's own error.
    pub fn new(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        StorageError(error.into())
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "storage failed: {}", self.0)
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

/// Content-addressed block storage for a repo: `CID -> bytes`.
///
/// A repo collects what each commit orphans, so on-disk size tracks current
/// records, never total writes.
pub trait BlockStore: Send + Sync {
    /// The block at `cid`, or `None` when the store does not hold it.
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError>;

    /// Store a block. Storing one that is already there changes nothing.
    fn put(&self, cid: &Cid, data: &[u8]) -> Result<(), StorageError>;

    /// Forget a block. Deleting one that is not there is not an error.
    fn delete(&self, cid: &Cid) -> Result<(), StorageError>;

    /// Whether the store holds `cid`.
    fn has(&self, cid: &Cid) -> Result<bool, StorageError> {
        Ok(self.get(cid)?.is_some())
    }

    /// Every CID the store holds.
    fn cids(&self) -> Result<Vec<Cid>, StorageError>;
}

/// What a repo's pointer holds: the head commit and the last firehose seq
/// used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The head commit's CID.
    pub cid: Cid,
    /// The last firehose sequence number used on this repo.
    pub seq: u64,
}

/// Where a repo's head lives. Implement this to put it in your database.
///
/// `swap` is the whole contract: advance `did`'s head from `expected` to
/// `new` in one atomic step, and say whether it took. `expected` is `None`
/// for a repo that has no head yet (a genesis), and the swap must then fail
/// if one exists. In SQL that is one conditional `UPDATE` (or an `INSERT`
/// that tolerates a conflict) and reading the affected row count.
///
/// It is the per-repo write lock in compare-and-swap form: several processes
/// behind one database can never fork a repo, because one commit per head
/// wins and the loser learns the current head and retries on it. Nothing is
/// locked while a commit is being signed.
///
/// The methods are async because a head lives where the commit path already
/// waits: one round-trip per commit. Each returns a [`BoxFuture`]; write the
/// body as `Box::pin(async move { ... })`.
pub trait HeadStore: Send + Sync {
    /// The current head, or `None` when this store has none for `did`.
    fn load<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Option<Head>, StorageError>>;

    /// Move the head from `expected` to `new` only if it still is
    /// `expected`; `true` if it took, `false` if the head is something else.
    fn swap<'a>(
        &'a self,
        did: &'a str,
        expected: Option<&'a Head>,
        new: &'a Head,
    ) -> BoxFuture<'a, Result<bool, StorageError>>;

    /// Forget `did`'s head (a retired channel, a dropped repo).
    fn delete<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<(), StorageError>>;
}

/// What a blob store knows about one blob (the bytes are behind
/// [`BlobStore::get`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobInfo {
    /// The blob's CID: raw codec and sha-256, never dag-cbor.
    pub cid: Cid,
    /// Its size in bytes.
    pub size: u64,
    /// The content type it was added with.
    pub mime_type: Option<String>,
    /// The repo's head rev when the blob was added.
    pub rev: Option<String>,
}

/// Blob storage: a repo's optional media. Blobs ride outside the tree:
/// records embed a typed reference, the bytes live here. A peer with no
/// media has no blob store and pays nothing.
pub trait BlobStore: Send + Sync {
    /// The blob's bytes, or `None` when the store does not hold it.
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError>;

    /// What the store knows about the blob, without reading its bytes.
    fn info(&self, cid: &Cid) -> Result<Option<BlobInfo>, StorageError>;

    /// Store a blob with its content type and the repo rev it was added at.
    fn put(
        &self,
        cid: &Cid,
        data: &[u8],
        mime_type: Option<&str>,
        rev: Option<&str>,
    ) -> Result<(), StorageError>;

    /// Forget a blob.
    fn delete(&self, cid: &Cid) -> Result<(), StorageError>;

    /// Every blob the store holds.
    fn infos(&self) -> Result<Vec<BlobInfo>, StorageError>;
}

/// Everything a peer's repo keeps, in one database of the builder's choice.
///
/// A cheap handle: clones share the same stores.
///
/// ```
/// use fastatp::storage::Storage;
///
/// let storage = Storage::memory();
/// assert!(storage.blobs.is_none()); // a peer with no media
/// assert!(Storage::memory_with_blobs().blobs.is_some());
/// ```
#[derive(Clone)]
pub struct Storage {
    /// The repo's blocks.
    pub blocks: Arc<dyn BlockStore>,
    /// The repo's head and firehose seq.
    pub heads: Arc<dyn HeadStore>,
    /// Media, when the peer serves any; `None` for a media-free peer.
    pub blobs: Option<Arc<dyn BlobStore>>,
}

impl Storage {
    /// A storage over your own stores. Blocks and heads must be in one
    /// database.
    pub fn new(
        blocks: Arc<dyn BlockStore>,
        heads: Arc<dyn HeadStore>,
        blobs: Option<Arc<dyn BlobStore>>,
    ) -> Storage {
        Storage {
            blocks,
            heads,
            blobs,
        }
    }

    /// Everything in process memory, with no blob store: ephemeral peers,
    /// tests.
    pub fn memory() -> Storage {
        Storage {
            blocks: Arc::new(MemoryBlockStore::default()),
            heads: Arc::new(MemoryHeadStore::default()),
            blobs: None,
        }
    }

    /// Everything in process memory, blobs included.
    pub fn memory_with_blobs() -> Storage {
        Storage {
            blobs: Some(Arc::new(MemoryBlobStore::default())),
            ..Storage::memory()
        }
    }

    /// The built-in durable storage: `directory` holding `blocks.sqlite`
    /// (blocks and heads, one file, so a consistent copy of it is the whole
    /// repo) and `blobs.sqlite`. The directory is created if it is missing.
    /// Several processes may open the same directory; SQLite serializes the
    /// writers and the head swap decides who wins.
    #[cfg(feature = "sqlite")]
    pub fn sqlite(directory: impl AsRef<std::path::Path>) -> Result<Storage, StorageError> {
        let directory = directory.as_ref();
        crate::durable::create_dir_all(directory).map_err(StorageError::new)?;
        let store = Arc::new(SqliteStore::open(directory.join(BLOCKS_FILE))?);
        Ok(Storage {
            blocks: store.clone(),
            heads: store,
            blobs: Some(Arc::new(SqliteBlobStore::open(directory.join(BLOBS_FILE))?)),
        })
    }
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("blobs", &self.blobs.is_some())
            .finish_non_exhaustive()
    }
}

/// A lock a panicking writer left poisoned still guards sound data here:
/// every store method leaves its map consistent before it can panic.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Blocks in a map.
#[derive(Default)]
pub struct MemoryBlockStore {
    blocks: Mutex<HashMap<Cid, Vec<u8>>>,
}

impl MemoryBlockStore {
    /// How many blocks it holds.
    pub fn len(&self) -> usize {
        locked(&self.blocks).len()
    }

    /// Whether it holds no blocks.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes of every block together.
    pub fn total_bytes(&self) -> usize {
        locked(&self.blocks).values().map(Vec::len).sum()
    }
}

impl BlockStore for MemoryBlockStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(locked(&self.blocks).get(cid).cloned())
    }

    fn put(&self, cid: &Cid, data: &[u8]) -> Result<(), StorageError> {
        locked(&self.blocks).insert(cid.clone(), data.to_vec());
        Ok(())
    }

    fn delete(&self, cid: &Cid) -> Result<(), StorageError> {
        locked(&self.blocks).remove(cid);
        Ok(())
    }

    fn has(&self, cid: &Cid) -> Result<bool, StorageError> {
        Ok(locked(&self.blocks).contains_key(cid))
    }

    fn cids(&self) -> Result<Vec<Cid>, StorageError> {
        Ok(locked(&self.blocks).keys().cloned().collect())
    }
}

/// Heads in a map. Atomic because nothing in it waits.
#[derive(Default)]
pub struct MemoryHeadStore {
    heads: Mutex<HashMap<String, Head>>,
}

impl HeadStore for MemoryHeadStore {
    fn load<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Option<Head>, StorageError>> {
        Box::pin(async move { Ok(locked(&self.heads).get(did).cloned()) })
    }

    fn swap<'a>(
        &'a self,
        did: &'a str,
        expected: Option<&'a Head>,
        new: &'a Head,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        Box::pin(async move {
            let mut heads = locked(&self.heads);
            if heads.get(did) != expected {
                return Ok(false);
            }
            heads.insert(did.to_owned(), new.clone());
            Ok(true)
        })
    }

    fn delete<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            locked(&self.heads).remove(did);
            Ok(())
        })
    }
}

/// Blobs in a map.
#[derive(Default)]
pub struct MemoryBlobStore {
    #[allow(clippy::type_complexity)]
    blobs: Mutex<HashMap<Cid, (Vec<u8>, Option<String>, Option<String>)>>,
}

impl BlobStore for MemoryBlobStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(locked(&self.blobs).get(cid).map(|entry| entry.0.clone()))
    }

    fn info(&self, cid: &Cid) -> Result<Option<BlobInfo>, StorageError> {
        Ok(locked(&self.blobs)
            .get(cid)
            .map(|(data, mime, rev)| BlobInfo {
                cid: cid.clone(),
                size: data.len() as u64,
                mime_type: mime.clone(),
                rev: rev.clone(),
            }))
    }

    fn put(
        &self,
        cid: &Cid,
        data: &[u8],
        mime_type: Option<&str>,
        rev: Option<&str>,
    ) -> Result<(), StorageError> {
        locked(&self.blobs).insert(
            cid.clone(),
            (
                data.to_vec(),
                mime_type.map(str::to_owned),
                rev.map(str::to_owned),
            ),
        );
        Ok(())
    }

    fn delete(&self, cid: &Cid) -> Result<(), StorageError> {
        locked(&self.blobs).remove(cid);
        Ok(())
    }

    fn infos(&self) -> Result<Vec<BlobInfo>, StorageError> {
        Ok(locked(&self.blobs)
            .iter()
            .map(|(cid, (data, mime, rev))| BlobInfo {
                cid: cid.clone(),
                size: data.len() as u64,
                mime_type: mime.clone(),
                rev: rev.clone(),
            })
            .collect())
    }
}
