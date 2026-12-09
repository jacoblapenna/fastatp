//! docs/HOSTED-PEERS.md, "Many processes, one database": a repo in your
//! own database.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fastatp::cid::Cid;
use fastatp::dagcbor::Value;
use fastatp::storage::{BlobInfo, BlobStore, BlockStore, StorageError};
use rusqlite::types::{FromSql, ToSql, Value as Sql, ValueRef};

/// The tables the page gives, as it gives them.
const SCHEMA: &str = "
CREATE TABLE repo_blocks (did TEXT, cid BYTEA, data BYTEA NOT NULL, PRIMARY KEY (did, cid));
CREATE TABLE repo_heads  (did TEXT PRIMARY KEY, cid BYTEA NOT NULL, seq BIGINT NOT NULL);
CREATE TABLE repo_blobs  (did TEXT, cid BYTEA, data BYTEA NOT NULL, mime TEXT NOT NULL,
                          rev TEXT, PRIMARY KEY (did, cid));
";

type Param<'a> = &'a (dyn ToSql + Sync);

/// One row of an answer, by column name.
struct Row(HashMap<String, Sql>);

impl Row {
    fn get<T: FromSql>(&self, column: &str) -> T {
        T::column_result(ValueRef::from(&self.0[column])).unwrap()
    }
}

/// Stands in for a Postgres database. The SQL it is given is really run,
/// by an in-memory SQLite database, with Postgres's `$1` placeholders.
#[derive(Clone)]
struct Database(Arc<Mutex<rusqlite::Connection>>);

impl Database {
    fn new() -> Self {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        Database(Arc::new(Mutex::new(connection)))
    }

    fn rows(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, rusqlite::Error> {
        let connection = self.0.lock().unwrap();
        let mut statement = connection.prepare(&sql.replace('$', "?"))?;
        let columns: Vec<String> = statement.column_names().map(Into::into).collect();
        let mut rows = statement.query(rusqlite::params_from_iter(params.iter()))?;
        let mut answer = Vec::new();
        while let Some(row) = rows.next()? {
            let cells = columns.iter().enumerate();
            let cells = cells.map(|(n, column)| Ok((column.clone(), row.get::<_, Sql>(n)?)));
            answer.push(Row(cells.collect::<Result<_, rusqlite::Error>>()?));
        }
        Ok(answer)
    }

    /// Run a statement, and say how many rows it changed.
    fn run(&self, sql: &str, params: &[Param<'_>]) -> Result<u64, rusqlite::Error> {
        let connection = self.0.lock().unwrap();
        let changed = connection.execute(
            &sql.replace('$', "?"),
            rusqlite::params_from_iter(params.iter()),
        )?;
        Ok(changed as u64)
    }

    fn count(&self, table: &str, did: &str) -> i64 {
        let sql = format!("SELECT COUNT(*) AS n FROM {table} WHERE did = $1");
        self.rows(&sql, &[&did]).unwrap()[0].get("n")
    }
}

/// The asynchronous handle to the database: a pool, as an async Postgres
/// client gives one.
#[derive(Clone)]
struct Pool(Database);

impl Pool {
    async fn query_opt(
        &self,
        sql: &str,
        params: &[Param<'_>],
    ) -> Result<Option<Row>, rusqlite::Error> {
        Ok(self.0.rows(sql, params)?.into_iter().next())
    }

    async fn execute(&self, sql: &str, params: &[Param<'_>]) -> Result<u64, rusqlite::Error> {
        self.0.run(sql, params)
    }
}

/// A repo's blocks in `repo_blocks`, over a synchronous connection.
struct PostgresBlockStore {
    db: Database,
    did: String,
}

impl PostgresBlockStore {
    fn new(db: &Database, did: &str) -> Self {
        PostgresBlockStore {
            db: db.clone(),
            did: did.to_owned(),
        }
    }
}

impl BlockStore for PostgresBlockStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> {
        let sql = "SELECT data FROM repo_blocks WHERE did = $1 AND cid = $2";
        let rows = self.db.rows(sql, &[&self.did, &cid.to_bytes()]);
        let row = rows.map_err(StorageError::new)?.into_iter().next();
        Ok(row.map(|row| row.get("data")))
    }

    fn put(&self, cid: &Cid, data: &[u8]) -> Result<(), StorageError> {
        let sql = "INSERT INTO repo_blocks (did, cid, data) VALUES ($1, $2, $3) \
                   ON CONFLICT DO NOTHING";
        let stored = self.db.run(sql, &[&self.did, &cid.to_bytes(), &data]);
        stored.map(drop).map_err(StorageError::new)
    }

    fn delete(&self, cid: &Cid) -> Result<(), StorageError> {
        let sql = "DELETE FROM repo_blocks WHERE did = $1 AND cid = $2";
        let deleted = self.db.run(sql, &[&self.did, &cid.to_bytes()]);
        deleted.map(drop).map_err(StorageError::new)
    }

    fn cids(&self) -> Result<Vec<Cid>, StorageError> {
        let sql = "SELECT cid FROM repo_blocks WHERE did = $1";
        let rows = self.db.rows(sql, &[&self.did]).map_err(StorageError::new)?;
        let cids = rows
            .iter()
            .map(|row| Cid::from_bytes(&row.get::<Vec<u8>>("cid")));
        cids.collect::<Result<_, _>>().map_err(StorageError::new)
    }
}

/// A repo's blobs in `repo_blobs`, over a synchronous connection.
struct PostgresBlobStore {
    db: Database,
    did: String,
}

impl PostgresBlobStore {
    fn new(db: &Database, did: &str) -> Self {
        PostgresBlobStore {
            db: db.clone(),
            did: did.to_owned(),
        }
    }

    fn held(&self, cid: Option<&Cid>) -> Result<Vec<(BlobInfo, Vec<u8>)>, StorageError> {
        let sql = "SELECT cid, data, mime, rev FROM repo_blobs \
                   WHERE did = $1 AND ($2 IS NULL OR cid = $2)";
        let cid = cid.map(Cid::to_bytes);
        let rows = self.db.rows(sql, &[&self.did, &cid]);
        let rows = rows.map_err(StorageError::new)?.into_iter();
        let blobs = rows.map(|row| {
            let data: Vec<u8> = row.get("data");
            let info = BlobInfo {
                cid: Cid::from_bytes(&row.get::<Vec<u8>>("cid")).map_err(StorageError::new)?,
                size: data.len() as u64,
                mime_type: row.get("mime"),
                rev: row.get("rev"),
            };
            Ok((info, data))
        });
        blobs.collect()
    }
}

impl BlobStore for PostgresBlobStore {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.held(Some(cid))?.pop().map(|(_info, data)| data))
    }

    fn info(&self, cid: &Cid) -> Result<Option<BlobInfo>, StorageError> {
        Ok(self.held(Some(cid))?.pop().map(|(info, _data)| info))
    }

    fn put(
        &self,
        cid: &Cid,
        data: &[u8],
        mime_type: Option<&str>,
        rev: Option<&str>,
    ) -> Result<(), StorageError> {
        let sql = "INSERT INTO repo_blobs (did, cid, data, mime, rev) \
                   VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING";
        let mime = mime_type.unwrap_or("application/octet-stream");
        let stored = self
            .db
            .run(sql, &[&self.did, &cid.to_bytes(), &data, &mime, &rev]);
        stored.map(drop).map_err(StorageError::new)
    }

    fn delete(&self, cid: &Cid) -> Result<(), StorageError> {
        let sql = "DELETE FROM repo_blobs WHERE did = $1 AND cid = $2";
        let deleted = self.db.run(sql, &[&self.did, &cid.to_bytes()]);
        deleted.map(drop).map_err(StorageError::new)
    }

    fn infos(&self) -> Result<Vec<BlobInfo>, StorageError> {
        Ok(self.held(None)?.into_iter().map(|(info, _)| info).collect())
    }
}

const NOTE: &str = "com.example.note";

#[tokio::test]
async fn the_repo_is_kept_in_the_database_and_the_swap_is_conditional(
) -> Result<(), Box<dyn std::error::Error>> {
    // the page keeps its identity in "state": make that a directory that
    // goes away with this test, the only one in this process
    let scratch = tempfile::tempdir()?;
    std::env::set_current_dir(scratch.path())?;
    // one database, and the two handles to it the page speaks of
    let sync_conn = Database::new();
    let async_pool = Pool(sync_conn.clone());
    let did = "did:web:alice.example";

    // docs: begin
    use std::sync::Arc;

    use fastatp::cid::Cid;
    use fastatp::identity::Identity;
    use fastatp::storage::{Head, HeadStore, Storage, StorageError};
    use fastatp::BoxFuture;

    struct PostgresHeadStore {
        pool: Pool,
    }

    impl HeadStore for PostgresHeadStore {
        fn load<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Option<Head>, StorageError>> {
            Box::pin(async move {
                let sql = "SELECT cid, seq FROM repo_heads WHERE did = $1";
                let row = self.pool.query_opt(sql, &[&did]).await;
                let Some(row) = row.map_err(StorageError::new)? else {
                    return Ok(None);
                };
                let cid = Cid::from_bytes(&row.get::<Vec<u8>>("cid")).map_err(StorageError::new)?;
                let seq = u64::try_from(row.get::<i64>("seq")).map_err(StorageError::new)?;
                Ok(Some(Head { cid, seq }))
            })
        }

        fn swap<'a>(
            &'a self,
            did: &'a str,
            expected: Option<&'a Head>,
            new: &'a Head,
        ) -> BoxFuture<'a, Result<bool, StorageError>> {
            Box::pin(async move {
                let cid = new.cid.to_bytes();
                let seq = i64::try_from(new.seq).map_err(StorageError::new)?;
                let changed = match expected {
                    // a genesis: only if nothing is there yet
                    None => {
                        let sql = "INSERT INTO repo_heads (did, cid, seq) VALUES ($1, $2, $3) \
                                   ON CONFLICT DO NOTHING";
                        self.pool.execute(sql, &[&did, &cid, &seq]).await
                    }
                    // the swap: only if the head is still the expected one
                    Some(expected) => {
                        let sql = "UPDATE repo_heads SET cid = $2, seq = $3 \
                                   WHERE did = $1 AND cid = $4 AND seq = $5";
                        let was = expected.cid.to_bytes();
                        let at = i64::try_from(expected.seq).map_err(StorageError::new)?;
                        self.pool.execute(sql, &[&did, &cid, &seq, &was, &at]).await
                    }
                };
                Ok(changed.map_err(StorageError::new)? == 1) // exactly one row changed
            })
        }

        fn delete<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
            Box::pin(async move {
                let sql = "DELETE FROM repo_heads WHERE did = $1";
                let deleted = self.pool.execute(sql, &[&did]).await;
                deleted.map(drop).map_err(StorageError::new)
            })
        }
    }

    // one per repo. Blocks and blobs are synchronous traits: a blocking
    // connection; heads is async: a pool. Two handles to one database.
    let storage = Storage::new(
        Arc::new(PostgresBlockStore::new(&sync_conn, did)), // rows WHERE did = $1
        Arc::new(PostgresHeadStore {
            pool: async_pool.clone(), // keyed by DID already
        }),
        Some(Arc::new(PostgresBlobStore::new(&sync_conn, did))), // or None
    );

    let mut identity = Identity::builder()
        .domain("alice.example")
        .state_dir("state")
        .storage(storage.clone())
        .bootstrap()
        .await?;
    // docs: end

    assert_eq!(identity.did(), did);
    // the repo is in the database: its head, and the blocks of its genesis
    let heads = PostgresHeadStore {
        pool: async_pool.clone(),
    };
    let genesis = heads.load(did).await?.expect("a head");
    assert_eq!(&genesis.cid, identity.repo().commit_cid());
    assert!(sync_conn.count("repo_blocks", did) > 0);

    // a write moves the head, by the conditional update
    let note = Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from("hello")),
    ]);
    identity
        .repo_mut()
        .put_record(NOTE, "first", note.clone())
        .await?;
    let written = heads.load(did).await?.expect("a head");
    assert_eq!(&written.cid, identity.repo().commit_cid());
    assert_ne!(written.cid, genesis.cid);
    // a writer that built on the old head loses the swap, and a second
    // genesis is refused: the head is as the winner left it
    let late = Head {
        cid: genesis.cid.clone(),
        seq: 99,
    };
    assert!(!heads.swap(did, Some(&genesis), &late).await?);
    assert!(!heads.swap(did, None, &late).await?);
    assert_eq!(heads.load(did).await?, Some(written));

    // media goes to the same database
    identity.repo().add_blob(b"\x89PNG...", "image/png")?;
    assert_eq!(sync_conn.count("repo_blobs", did), 1);
    let held = identity.repo().get_blob(&Cid::from_raw(b"\x89PNG..."))?;
    assert_eq!(held.as_deref(), Some(&b"\x89PNG..."[..]));

    // another process on the same database opens the same repo
    let again = Identity::builder()
        .domain("alice.example")
        .state_dir("state")
        .storage(storage)
        .bootstrap()
        .await?;
    assert_eq!(again.repo().get_record(NOTE, "first")?, Some(note));
    Ok(())
}
