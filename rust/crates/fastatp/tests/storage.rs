//! The storages: the memory one and the SQLite one hold to one contract,
//! and the SQLite files are the ones the Python package keeps.

use fastatp::cid::Cid;
use fastatp::storage::{Head, Storage};

fn cid(text: &str) -> Cid {
    Cid::from_raw(text.as_bytes())
}

async fn holds_the_contract(storage: Storage) {
    // blocks
    let (a, b) = (cid("a"), cid("b"));
    assert_eq!(storage.blocks.get(&a).unwrap(), None);
    assert!(!storage.blocks.has(&a).unwrap());
    storage.blocks.put(&a, b"alpha").unwrap();
    storage.blocks.put(&a, b"alpha").unwrap(); // again changes nothing
    storage.blocks.put(&b, b"beta").unwrap();
    assert_eq!(
        storage.blocks.get(&a).unwrap().as_deref(),
        Some(&b"alpha"[..])
    );
    assert!(storage.blocks.has(&b).unwrap());
    let mut cids = storage.blocks.cids().unwrap();
    cids.sort_by_key(Cid::to_string);
    let mut both = vec![a.clone(), b.clone()];
    both.sort_by_key(Cid::to_string);
    assert_eq!(cids, both);
    storage.blocks.delete(&a).unwrap();
    storage.blocks.delete(&a).unwrap(); // a missing block is not an error
    assert_eq!(storage.blocks.get(&a).unwrap(), None);

    // heads: the swap is the whole contract
    let did = "did:web:alice.example";
    let first = Head {
        cid: cid("1"),
        seq: 0,
    };
    let second = Head {
        cid: cid("2"),
        seq: 1,
    };
    assert_eq!(storage.heads.load(did).await.unwrap(), None);
    assert!(!storage
        .heads
        .swap(did, Some(&first), &second)
        .await
        .unwrap());
    assert!(storage.heads.swap(did, None, &first).await.unwrap());
    // a genesis must fail when a head exists
    assert!(!storage.heads.swap(did, None, &second).await.unwrap());
    assert_eq!(storage.heads.load(did).await.unwrap(), Some(first.clone()));
    assert!(storage
        .heads
        .swap(did, Some(&first), &second)
        .await
        .unwrap());
    // the loser built on a head that is gone
    assert!(!storage
        .heads
        .swap(did, Some(&first), &second)
        .await
        .unwrap());
    // the same commit at another seq is another head
    let same_commit = Head {
        cid: cid("2"),
        seq: 2,
    };
    assert!(!storage
        .heads
        .swap(did, Some(&same_commit), &first)
        .await
        .unwrap());
    assert!(storage
        .heads
        .swap(did, Some(&second), &same_commit)
        .await
        .unwrap());
    // heads are per DID
    assert_eq!(
        storage.heads.load("did:web:bob.example").await.unwrap(),
        None
    );
    storage.heads.delete(did).await.unwrap();
    assert_eq!(storage.heads.load(did).await.unwrap(), None);

    // blobs
    let blobs = storage.blobs.expect("this storage has blobs");
    let picture = cid("picture");
    assert_eq!(blobs.info(&picture).unwrap(), None);
    blobs
        .put(&picture, b"picture", Some("image/png"), Some("3kabc"))
        .unwrap();
    blobs.put(&b, b"bare", None, None).unwrap();
    assert_eq!(
        blobs.get(&picture).unwrap().as_deref(),
        Some(&b"picture"[..])
    );
    let info = blobs.info(&picture).unwrap().unwrap();
    assert_eq!(
        (info.size, info.mime_type.as_deref(), info.rev.as_deref()),
        (7, Some("image/png"), Some("3kabc"))
    );
    let bare = blobs.info(&b).unwrap().unwrap();
    assert_eq!((bare.mime_type, bare.rev), (None, None));
    assert_eq!(blobs.infos().unwrap().len(), 2);
    blobs.delete(&picture).unwrap();
    assert_eq!(blobs.get(&picture).unwrap(), None);
}

#[test]
fn the_memory_storage_holds_the_contract() {
    pollster::block_on(holds_the_contract(Storage::memory_with_blobs()));
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use fastatp::storage::{BLOBS_FILE, BLOCKS_FILE};

    #[test]
    fn the_sqlite_storage_holds_the_contract() {
        let dir = tempfile::tempdir().unwrap();
        pollster::block_on(holds_the_contract(Storage::sqlite(dir.path()).unwrap()));
    }

    #[test]
    fn what_it_stores_is_there_when_the_directory_is_opened_again() {
        let dir = tempfile::tempdir().unwrap();
        let head = Head {
            cid: cid("head"),
            seq: 7,
        };
        pollster::block_on(async {
            let storage = Storage::sqlite(dir.path()).unwrap();
            storage.blocks.put(&cid("a"), b"alpha").unwrap();
            assert!(storage
                .heads
                .swap("did:web:a.example", None, &head)
                .await
                .unwrap());
        });
        pollster::block_on(async {
            let storage = Storage::sqlite(dir.path()).unwrap();
            assert_eq!(
                storage.blocks.get(&cid("a")).unwrap().as_deref(),
                Some(&b"alpha"[..])
            );
            assert_eq!(
                storage.heads.load("did:web:a.example").await.unwrap(),
                Some(head)
            );
        });
    }

    /// The tables as SQLite recorded them. `tests/test_cross_storage.py`
    /// holds the Python side to the same text, which is what lets one
    /// peer's database open from either language.
    #[test]
    fn its_files_and_tables_are_the_ones_python_keeps() {
        let dir = tempfile::tempdir().unwrap();
        Storage::sqlite(dir.path().join("made/on/the/way")).unwrap();
        Storage::sqlite(dir.path()).unwrap();
        let tables = |file: &str| -> Vec<(String, String)> {
            let db = rusqlite::Connection::open(dir.path().join(file)).unwrap();
            let mode: String = db
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .unwrap();
            assert_eq!(mode, "wal");
            let mut statement = db
                .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get::<_, String>(1)?)))
                .unwrap();
            rows.map(|row| {
                let (name, sql): (String, String) = row.unwrap();
                (name, sql.split_whitespace().collect::<Vec<_>>().join(" "))
            })
            .collect()
        };
        assert_eq!(
            tables(BLOCKS_FILE),
            [
                (
                    "blocks".to_owned(),
                    "CREATE TABLE blocks (cid BLOB PRIMARY KEY, data BLOB NOT NULL)".to_owned()
                ),
                (
                    "heads".to_owned(),
                    "CREATE TABLE heads (did TEXT PRIMARY KEY, cid BLOB NOT NULL, seq INTEGER NOT NULL)"
                        .to_owned()
                ),
            ]
        );
        assert_eq!(
            tables(BLOBS_FILE),
            [(
                "blobs".to_owned(),
                "CREATE TABLE blobs (cid BLOB PRIMARY KEY, data BLOB NOT NULL, mime TEXT, rev TEXT)"
                    .to_owned()
            )]
        );
    }
}
