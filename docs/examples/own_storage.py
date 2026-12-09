"""docs/HOSTED-PEERS.md, "Many processes, one database": a repo in your own database."""

# ruff: noqa: E501
# The page's two SQL statements are a line each. They fit the page, and sit
# one indent deeper here.

import asyncio
import contextlib
import re
import sqlite3
import tempfile
from collections.abc import Iterator

from fastatp import Identity, Lexicon
from fastatp.repo.blobs import BlobInfo

# the tables the page gives, as it gives them
SCHEMA = """
CREATE TABLE repo_blocks (did TEXT, cid BYTEA, data BYTEA NOT NULL, PRIMARY KEY (did, cid));
CREATE TABLE repo_heads  (did TEXT PRIMARY KEY, cid BYTEA NOT NULL, seq BIGINT NOT NULL);
CREATE TABLE repo_blobs  (did TEXT, cid BYTEA, data BYTEA NOT NULL, mime TEXT NOT NULL,
                          rev TEXT, PRIMARY KEY (did, cid));
"""


class FakePool:
    """Stands in for an asyncpg pool. The SQL it is given is really run, by
    an in-memory SQLite database, and it answers with the status tags
    Postgres gives."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db

    def _run(self, sql: str, args: tuple) -> sqlite3.Cursor:
        return self._db.execute(re.sub(r"\$(\d+)", r"?\1", sql), args)

    async def fetchrow(self, sql: str, *args):
        return self._run(sql, args).fetchone()

    async def execute(self, sql: str, *args) -> str:
        changed = self._run(sql, args).rowcount
        verb = sql.split()[0]
        return f"INSERT 0 {changed}" if verb == "INSERT" else f"{verb} {changed}"


class PostgresBlockStore:
    """A repo's blocks in ``repo_blocks``, over a synchronous connection."""

    def __init__(self, conn: sqlite3.Connection, did: str) -> None:
        self._conn, self._did = conn, did

    def get(self, cid) -> bytes | None:
        sql = "SELECT data FROM repo_blocks WHERE did = ? AND cid = ?"
        row = self._conn.execute(sql, (self._did, bytes(cid))).fetchone()
        return bytes(row[0]) if row else None

    def put(self, cid, data: bytes) -> None:
        sql = "INSERT OR IGNORE INTO repo_blocks (did, cid, data) VALUES (?, ?, ?)"
        self._conn.execute(sql, (self._did, bytes(cid), data))

    def delete(self, cid) -> None:
        sql = "DELETE FROM repo_blocks WHERE did = ? AND cid = ?"
        self._conn.execute(sql, (self._did, bytes(cid)))

    def __contains__(self, cid) -> bool:
        return self.get(cid) is not None

    def cids(self) -> Iterator:
        from fastatp.cid import CID

        rows = self._conn.execute("SELECT cid FROM repo_blocks WHERE did = ?", (self._did,))
        return iter([CID.decode(bytes(row[0])) for row in rows])

    def __len__(self) -> int:
        sql = "SELECT COUNT(*) FROM repo_blocks WHERE did = ?"
        return int(self._conn.execute(sql, (self._did,)).fetchone()[0])


class PostgresBlobStore:
    """A repo's blobs in ``repo_blobs``, over a synchronous connection."""

    def __init__(self, conn: sqlite3.Connection, did: str) -> None:
        self._conn, self._did = conn, did

    def _row(self, cid):
        sql = "SELECT data, mime, rev FROM repo_blobs WHERE did = ? AND cid = ?"
        return self._conn.execute(sql, (self._did, bytes(cid))).fetchone()

    def get(self, cid) -> bytes | None:
        row = self._row(cid)
        return bytes(row[0]) if row else None

    def info(self, cid) -> BlobInfo | None:
        row = self._row(cid)
        return BlobInfo(cid, len(row[0]), row[1], row[2]) if row else None

    def put(self, cid, data: bytes, *, mime_type: str | None = None, rev: str | None = None):
        sql = "INSERT OR IGNORE INTO repo_blobs (did, cid, data, mime, rev) VALUES (?, ?, ?, ?, ?)"
        mime = mime_type or "application/octet-stream"
        self._conn.execute(sql, (self._did, bytes(cid), data, mime, rev))

    def delete(self, cid) -> None:
        sql = "DELETE FROM repo_blobs WHERE did = ? AND cid = ?"
        self._conn.execute(sql, (self._did, bytes(cid)))

    def __contains__(self, cid) -> bool:
        return self._row(cid) is not None

    def infos(self) -> Iterator[BlobInfo]:
        from fastatp.cid import CID

        sql = "SELECT cid, data, mime, rev FROM repo_blobs WHERE did = ?"
        rows = self._conn.execute(sql, (self._did,)).fetchall()
        return iter([BlobInfo(CID.decode(bytes(r[0])), len(r[1]), r[2], r[3]) for r in rows])

    def __len__(self) -> int:
        sql = "SELECT COUNT(*) FROM repo_blobs WHERE did = ?"
        return int(self._conn.execute(sql, (self._did,)).fetchone()[0])


class Note(Lexicon):
    nsid = "com.example.note"
    text: str


async def main() -> None:
    # one database, and the two handles to it the page speaks of
    sync_conn = sqlite3.connect(":memory:", isolation_level=None)
    sync_conn.row_factory = sqlite3.Row
    sync_conn.executescript(SCHEMA)
    async_pool = FakePool(sync_conn)

    # docs: begin
    from fastatp.cid import CID
    from fastatp.repo.head import Head

    class PostgresHeadStore:  # satisfies fastatp.repo.head.HeadStore
        def __init__(self, pool):
            self._pool = pool

        async def load(self, did):
            row = await self._pool.fetchrow("SELECT cid, seq FROM repo_heads WHERE did = $1", did)
            return Head(CID.decode(bytes(row["cid"])), row["seq"]) if row else None

        async def swap(self, did, expected, new):
            if expected is None:  # a genesis: only if nothing is there yet
                tag = await self._pool.execute(
                    "INSERT INTO repo_heads (did, cid, seq) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                    did,
                    bytes(new.cid),
                    new.seq,
                )
            else:  # the swap: only if the head is still the expected one
                tag = await self._pool.execute(
                    "UPDATE repo_heads SET cid = $2, seq = $3 WHERE did = $1 AND cid = $4 AND seq = $5",
                    did,
                    bytes(new.cid),
                    new.seq,
                    bytes(expected.cid),
                    expected.seq,
                )
            return tag.endswith(" 1")  # exactly one row changed

        async def delete(self, did):
            await self._pool.execute("DELETE FROM repo_heads WHERE did = $1", did)

    class PostgresStorage:  # satisfies fastatp.Storage; one per repo
        def __init__(self, sync_conn, async_pool, did):
            # blocks and blobs are synchronous protocols: a psycopg connection;
            # heads is async: an asyncpg pool. Two handles to one database.
            self.blocks = PostgresBlockStore(sync_conn, did)  # rows WHERE did = %s
            self.heads = PostgresHeadStore(async_pool)  # keyed by DID already
            self.blobs = PostgresBlobStore(sync_conn, did)  # or None

    identity = await Identity.bootstrap(
        domain="alice.example",
        state_dir="state",
        storage=PostgresStorage(sync_conn, async_pool, "did:web:alice.example"),
    )
    # docs: end

    did = "did:web:alice.example"
    count = "SELECT COUNT(*) FROM {} WHERE did = ?"
    assert identity.did == did
    # the repo is in the database: its head, and the blocks of its genesis
    heads = PostgresHeadStore(async_pool)
    genesis = await heads.load(did)
    assert genesis is not None and genesis.cid == identity.repo.commit_cid
    assert sync_conn.execute(count.format("repo_blocks"), (did,)).fetchone()[0] > 0

    # a write moves the head, by the conditional update
    await identity.repo.put_record(Note.nsid, "first", Note(text="hello"))
    written = await heads.load(did)
    assert written is not None and written.cid == identity.repo.commit_cid != genesis.cid
    # a writer that built on the old head loses the swap, and a second
    # genesis is refused: the head is as the winner left it
    assert not await heads.swap(did, genesis, Head(genesis.cid, 99))
    assert not await heads.swap(did, None, Head(genesis.cid, 99))
    assert await heads.load(did) == written

    # media goes to the same database
    identity.repo.add_blob(b"\x89PNG...", "image/png")
    assert sync_conn.execute(count.format("repo_blobs"), (did,)).fetchone()[0] == 1
    assert identity.repo.get_blob(CID.for_raw(b"\x89PNG...")) == b"\x89PNG..."

    # another process on the same database opens the same repo
    again = await Identity.bootstrap(
        domain="alice.example",
        state_dir="state",
        storage=PostgresStorage(sync_conn, async_pool, did),
    )
    assert again.repo.get_record(Note.nsid, "first")["text"] == "hello"


# the page keeps its identity in "state"
with tempfile.TemporaryDirectory() as scratch, contextlib.chdir(scratch):
    asyncio.run(main())
