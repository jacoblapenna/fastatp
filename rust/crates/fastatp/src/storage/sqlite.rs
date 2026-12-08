//! The built-in SQLite stores. Their files and tables are the ones the
//! Python package's `SqliteBlockStore`, `SqliteHeadStore` and
//! `SqliteBlobStore` keep, so either language opens the other's database.

use std::path::Path;
use std::sync::Mutex;

use fastatp_core::cid::Cid;
use rusqlite::{params, Connection, OptionalExtension};

use super::{locked, BlobInfo, BlobStore, BlockStore, Head, HeadStore, StorageError};
use crate::signer::BoxFuture;

/// The file a [`SqliteStore`] keeps blocks and heads in.
pub const BLOCKS_FILE: &str = "blocks.sqlite";
/// The file a [`SqliteBlobStore`] keeps blobs in.
pub const BLOBS_FILE: &str = "blobs.sqlite";

fn failed(error: rusqlite::Error) -> StorageError {
    StorageError::new(error)
}

fn stored_cid(raw: &[u8]) -> Result<Cid, StorageError> {
    Cid::from_bytes(raw).map_err(StorageError::new)
}

/// A sequence number as the `heads` table keeps it: SQLite's integer is
/// signed, so one past its range is refused, never wrapped.
fn seq_column(seq: u64) -> Result<i64, StorageError> {
    i64::try_from(seq)
        .map_err(|_| StorageError::new(format!("sequence {seq} is past what the table holds")))
}

/// A sequence number read back: a negative one was never written by a peer.
fn stored_seq(seq: i64) -> Result<u64, StorageError> {
    u64::try_from(seq).map_err(|_| StorageError::new(format!("stored sequence {seq} is negative")))
}

fn open(path: &Path) -> Result<Connection, StorageError> {
    let db = Connection::open(path).map_err(failed)?;
    // write-ahead logging, so a crash mid-write cannot corrupt the file
    db.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))
        .map_err(failed)?;
    Ok(db)
}

/// Durable blocks and heads in one SQLite file: one row per block keyed by
/// its binary CID, one row per DID for the head, whose swap is one
/// conditional `UPDATE`.
///
/// The calls are synchronous inside (microseconds on a local file). Several
/// processes may open the same file: SQLite serializes the writers, and the
/// conditional update decides who wins a head.
pub struct SqliteStore {
    db: Mutex<Connection>,
}

impl SqliteStore {
    /// Open the file at `path`, creating it and its tables if they are
    /// missing. `":memory:"` is a transient store.
    pub fn open(path: impl AsRef<Path>) -> Result<SqliteStore, StorageError> {
        let db = open(path.as_ref())?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS blocks (cid BLOB PRIMARY KEY, data BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS heads
               (did TEXT PRIMARY KEY, cid BLOB NOT NULL, seq INTEGER NOT NULL);",
        )
        .map_err(failed)?;
        Ok(SqliteStore { db: Mutex::new(db) })
    }

    /// The bytes of every block together.
    pub fn total_bytes(&self) -> Result<u64, StorageError> {
        locked(&self.db)
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM blocks",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map(|total| total as u64)
            .map_err(failed)
    }
}

impl BlockStore for SqliteStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> {
        locked(&self.db)
            .query_row(
                "SELECT data FROM blocks WHERE cid = ?",
                params![cid.as_bytes()],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)
    }

    fn put(&self, cid: &Cid, data: &[u8]) -> Result<(), StorageError> {
        locked(&self.db)
            .execute(
                "INSERT OR REPLACE INTO blocks (cid, data) VALUES (?, ?)",
                params![cid.as_bytes(), data],
            )
            .map(|_| ())
            .map_err(failed)
    }

    fn delete(&self, cid: &Cid) -> Result<(), StorageError> {
        locked(&self.db)
            .execute("DELETE FROM blocks WHERE cid = ?", params![cid.as_bytes()])
            .map(|_| ())
            .map_err(failed)
    }

    fn has(&self, cid: &Cid) -> Result<bool, StorageError> {
        locked(&self.db)
            .query_row(
                "SELECT 1 FROM blocks WHERE cid = ?",
                params![cid.as_bytes()],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(failed)
    }

    fn cids(&self) -> Result<Vec<Cid>, StorageError> {
        let db = locked(&self.db);
        let mut statement = db.prepare("SELECT cid FROM blocks").map_err(failed)?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(failed)?;
        let mut cids = Vec::new();
        for raw in rows {
            cids.push(stored_cid(&raw.map_err(failed)?)?);
        }
        Ok(cids)
    }
}

impl SqliteStore {
    fn load_head(&self, did: &str) -> Result<Option<Head>, StorageError> {
        let row = locked(&self.db)
            .query_row(
                "SELECT cid, seq FROM heads WHERE did = ?",
                params![did],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(failed)?;
        row.map(|(cid, seq)| {
            Ok(Head {
                cid: stored_cid(&cid)?,
                seq: stored_seq(seq)?,
            })
        })
        .transpose()
    }

    fn swap_head(
        &self,
        did: &str,
        expected: Option<&Head>,
        new: &Head,
    ) -> Result<bool, StorageError> {
        let new_seq = seq_column(new.seq)?;
        let db = locked(&self.db);
        let changed = match expected {
            None => db.execute(
                "INSERT OR IGNORE INTO heads (did, cid, seq) VALUES (?, ?, ?)",
                params![did, new.cid.as_bytes(), new_seq],
            ),
            Some(expected) => db.execute(
                "UPDATE heads SET cid = ?, seq = ? WHERE did = ? AND cid = ? AND seq = ?",
                params![
                    new.cid.as_bytes(),
                    new_seq,
                    did,
                    expected.cid.as_bytes(),
                    seq_column(expected.seq)?
                ],
            ),
        }
        .map_err(failed)?;
        Ok(changed == 1)
    }
}

impl HeadStore for SqliteStore {
    fn load<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Option<Head>, StorageError>> {
        Box::pin(async move { self.load_head(did) })
    }

    fn swap<'a>(
        &'a self,
        did: &'a str,
        expected: Option<&'a Head>,
        new: &'a Head,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        Box::pin(async move { self.swap_head(did, expected, new) })
    }

    fn delete<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            locked(&self.db)
                .execute("DELETE FROM heads WHERE did = ?", params![did])
                .map(|_| ())
                .map_err(failed)
        })
    }
}

/// Durable blobs in a SQLite file: the bytes, the content type and the repo
/// rev each was added at, keyed by binary CID.
pub struct SqliteBlobStore {
    db: Mutex<Connection>,
}

impl SqliteBlobStore {
    /// Open the file at `path`, creating it and its table if they are
    /// missing.
    pub fn open(path: impl AsRef<Path>) -> Result<SqliteBlobStore, StorageError> {
        let db = open(path.as_ref())?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS blobs
               (cid BLOB PRIMARY KEY, data BLOB NOT NULL, mime TEXT, rev TEXT);",
        )
        .map_err(failed)?;
        Ok(SqliteBlobStore { db: Mutex::new(db) })
    }
}

type BlobRow = (i64, Option<String>, Option<String>);

impl BlobStore for SqliteBlobStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> {
        locked(&self.db)
            .query_row(
                "SELECT data FROM blobs WHERE cid = ?",
                params![cid.as_bytes()],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)
    }

    fn info(&self, cid: &Cid) -> Result<Option<BlobInfo>, StorageError> {
        let row: Option<BlobRow> = locked(&self.db)
            .query_row(
                "SELECT LENGTH(data), mime, rev FROM blobs WHERE cid = ?",
                params![cid.as_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(failed)?;
        Ok(row.map(|(size, mime_type, rev)| BlobInfo {
            cid: cid.clone(),
            size: size as u64,
            mime_type,
            rev,
        }))
    }

    fn put(
        &self,
        cid: &Cid,
        data: &[u8],
        mime_type: Option<&str>,
        rev: Option<&str>,
    ) -> Result<(), StorageError> {
        locked(&self.db)
            .execute(
                "INSERT OR REPLACE INTO blobs (cid, data, mime, rev) VALUES (?, ?, ?, ?)",
                params![cid.as_bytes(), data, mime_type, rev],
            )
            .map(|_| ())
            .map_err(failed)
    }

    fn delete(&self, cid: &Cid) -> Result<(), StorageError> {
        locked(&self.db)
            .execute("DELETE FROM blobs WHERE cid = ?", params![cid.as_bytes()])
            .map(|_| ())
            .map_err(failed)
    }

    fn infos(&self) -> Result<Vec<BlobInfo>, StorageError> {
        let db = locked(&self.db);
        let mut statement = db
            .prepare("SELECT cid, LENGTH(data), mime, rev FROM blobs")
            .map_err(failed)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(failed)?;
        let mut infos = Vec::new();
        for row in rows {
            let (cid, size, mime_type, rev) = row.map_err(failed)?;
            infos.push(BlobInfo {
                cid: stored_cid(&cid)?,
                size: size as u64,
                mime_type,
                rev,
            });
        }
        Ok(infos)
    }
}
