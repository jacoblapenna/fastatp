"""A Python follower syncs from a Rust peer server over real sockets.

The Rust side is ``fastatp-cross``'s ``serve-peer``: a ``PeerServer`` from
the ``fastatp`` crate behind its axum router, its firehose a WebSocket. The
Python side is what any follower runs: a ``RepoMirror`` fed the frames, the
checkpoint from ``getRepo``, a record proof from ``getRecord``. The two
must agree on every byte for the mirror to end where the repo is, through
a disconnect and a cursor resume. Skips cleanly without a Rust toolchain.
"""

import asyncio
import json
from urllib.parse import urlencode

import httpx
import pytest
import websockets

from fastatp import Peer, RepoMirror
from fastatp.exceptions import FirehoseErrorFrame
from fastatp.lexicon import Lexicon
from fastatp.repo.sync import decode_frame
from fastatp.server.peer_server import (
    FIREHOSE_PATH,
    GET_BLOB_PATH,
    GET_LATEST_COMMIT_PATH,
    GET_RECORD_PATH,
    GET_REPO_PATH,
    LIST_BLOBS_PATH,
    LIST_REPOS_PATH,
)
from tests._ports import free_port
from tests.test_cross_net import cross_bin  # noqa: F401

NOTE = "com.example.crossSyncNote"


class Note(Lexicon):
    nsid = NOTE
    text: str


class RustPeer:
    """A Rust peer server in a child process, told what to write on stdin."""

    def __init__(self, process, port: int, started: dict) -> None:
        self._process = process
        self.port = port
        self.did: str = started["did"]
        self.seq: int = started["seq"]
        self.rev: str = started["rev"]

    @property
    def http(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def firehose(self, **query) -> str:
        suffix = f"?{urlencode(query)}" if query else ""
        return f"ws://127.0.0.1:{self.port}{FIREHOSE_PATH}{suffix}"

    async def tell(self, command: str) -> dict:
        self._process.stdin.write(command.encode() + b"\n")
        await self._process.stdin.drain()
        line = await asyncio.wait_for(self._process.stdout.readline(), timeout=30)
        if not line:
            raise AssertionError((await self._process.stderr.read()).decode())
        said = json.loads(line)
        self.seq, self.rev = said["seq"], said["rev"]
        return said


async def _start(cross_bin, state, window: int) -> RustPeer:  # noqa: F811
    port = free_port()
    process = await asyncio.create_subprocess_exec(
        str(cross_bin),
        "serve-peer",
        str(state),
        str(port),
        str(window),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    line = await asyncio.wait_for(process.stdout.readline(), timeout=60)
    if not line:
        raise AssertionError((await process.stderr.read()).decode())
    return RustPeer(process, port, json.loads(line))


async def _stop(peer: RustPeer) -> None:
    peer._process.kill()
    await peer._process.wait()


@pytest.fixture()
async def rust_peer(cross_bin, tmp_path):  # noqa: F811
    peer = await _start(cross_bin, tmp_path / "rust-state", 4)
    yield peer
    await _stop(peer)


async def _recv(ws, timeout: float = 10.0) -> bytes:
    return await asyncio.wait_for(ws.recv(), timeout)


async def _quiet(ws, wait: float = 0.3) -> bool:
    """Nothing more is coming on this socket."""
    try:
        await asyncio.wait_for(ws.recv(), wait)
    except TimeoutError:
        return True
    return False


async def test_a_python_mirror_follows_a_rust_firehose_through_a_cursor_resume(rust_peer):
    mirror = RepoMirror(rust_peer.did)  # a did:key: its key is its name
    # the account was announced when the server started: identity 1, account 2
    assert rust_peer.seq == 2

    async with websockets.connect(rust_peer.firehose(cursor=0)) as ws:
        kinds = []
        for _ in range(2):
            frame = await _recv(ws)
            header, body = decode_frame(frame)
            kinds.append((header["t"], body["seq"], body["did"]))
            assert await mirror.handle_frame(frame) == []
        assert kinds == [("#identity", 1, rust_peer.did), ("#account", 2, rust_peer.did)]

        await rust_peer.tell("put one hello from rust")
        await rust_peer.tell("put two and again")
        for rkey, text in (("one", "hello from rust"), ("two", "and again")):
            (seen,) = await mirror.handle_frame(await _recv(ws))
            assert (seen["path"], seen["action"]) == (f"{NOTE}/{rkey}", "create")
            assert seen["record"] == {"$type": NOTE, "text": text}
        assert (mirror.seq, mirror.rev) == (4, rust_peer.rev)
        assert await _quiet(ws)

    # the follower is away while the peer keeps writing
    await rust_peer.tell("put one changed while you were out")
    await rust_peer.tell("delete two")
    await rust_peer.tell("put three new")
    assert rust_peer.seq == 7

    # it comes back with its cursor, and hears exactly what it missed
    async with websockets.connect(rust_peer.firehose(cursor=mirror.seq)) as ws:
        for expected in (5, 6, 7):
            frame = await _recv(ws)
            assert decode_frame(frame)[1]["seq"] == expected
            await mirror.handle_frame(frame)
        assert await _quiet(ws)
        # and then the live tail, with nothing sent twice
        await rust_peer.tell("put four live")
        await mirror.handle_frame(await _recv(ws))
        assert await _quiet(ws)

    assert (mirror.seq, mirror.rev) == (rust_peer.seq, rust_peer.rev)
    assert mirror.get_record(NOTE, "one") == {
        "$type": NOTE,
        "text": "changed while you were out",
    }
    assert mirror.get_record(NOTE, "two") is None
    assert mirror.get_record(NOTE, "three") == {"$type": NOTE, "text": "new"}
    assert mirror.get_record(NOTE, "four") == {"$type": NOTE, "text": "live"}


async def test_a_cursor_past_the_window_is_sent_to_the_checkpoint(rust_peer):
    for n in range(8):
        await rust_peer.tell(f"put r{n} note {n}")
    assert rust_peer.seq == 10  # the window keeps the last four

    mirror = RepoMirror(rust_peer.did)
    async with websockets.connect(rust_peer.firehose(cursor=3)) as ws:
        header, body = decode_frame(await _recv(ws))
        assert (header["t"], body["name"]) == ("#info", "OutdatedCursor")
        frame = await _recv(ws)
        assert decode_frame(frame)[0]["t"] == "#sync"
        await mirror.handle_frame(frame)
        # the #sync names the head and carries the commit alone: the
        # contents come from the checkpoint route
        assert mirror.seq == 10 and mirror.resync_target is not None
        async with httpx.AsyncClient() as client:
            checkpoint = await client.get(f"{rust_peer.http}{GET_REPO_PATH}")
        assert checkpoint.headers["content-type"] == "application/vnd.ipld.car"
        assert checkpoint.headers["x-fastatp-seq"] == "10"
        assert checkpoint.headers["x-fastatp-rev"] == rust_peer.rev
        await mirror.load_checkpoint(checkpoint.content)
        assert mirror.resync_target is None
        # the stream carries on from the checkpoint
        await rust_peer.tell("put after the checkpoint")
        (seen,) = await mirror.handle_frame(await _recv(ws))
        assert seen["path"] == f"{NOTE}/after"
    assert mirror.rev == rust_peer.rev
    assert mirror.get_record(NOTE, "r7") == {"$type": NOTE, "text": "note 7"}

    # a cursor inside the window replays; one ahead of the stream is refused
    async with websockets.connect(rust_peer.firehose(cursor=9)) as ws:
        assert [decode_frame(await _recv(ws))[1]["seq"] for _ in range(2)] == [10, 11]
    async with websockets.connect(rust_peer.firehose(cursor=99)) as ws:
        with pytest.raises(FirehoseErrorFrame, match="FutureCursor"):
            decode_frame(await _recv(ws))
    async with websockets.connect(rust_peer.firehose(did="did:web:nobody.example")) as ws:
        with pytest.raises(FirehoseErrorFrame, match="RepoNotFound"):
            decode_frame(await _recv(ws))


async def test_the_rust_sync_routes_answer_what_a_python_peer_reads(rust_peer):
    await rust_peer.tell("put one proved")
    blob = await rust_peer.tell("blob some bytes")
    async with httpx.AsyncClient(base_url=rust_peer.http) as client:
        listed = (await client.get(LIST_REPOS_PATH)).json()
        (repo,) = listed["repos"]
        assert (repo["did"], repo["rev"], repo["active"]) == (rust_peer.did, rust_peer.rev, True)
        latest = await client.get(GET_LATEST_COMMIT_PATH, params={"did": rust_peer.did})
        assert latest.json() == {"cid": repo["head"], "rev": rust_peer.rev}

        # signed mail: a record with its proof, checked with the key alone
        params = {"did": rust_peer.did, "collection": NOTE, "rkey": "one"}
        proof = await client.get(GET_RECORD_PATH, params=params)
        verified = await Peer().verify_detailed(proof.content, expected_signer=rust_peer.did)
        assert (verified.issuer_did, verified.path) == (rust_peer.did, f"{NOTE}/one")
        assert isinstance(verified.record, Note) and verified.record.text == "proved"

        got = await client.get(GET_BLOB_PATH, params={"did": rust_peer.did, "cid": blob["cid"]})
        assert (got.content, got.headers["content-type"]) == (b"some bytes", "text/plain")
        blobs = await client.get(LIST_BLOBS_PATH, params={"did": rust_peer.did})
        assert blobs.json() == {"cids": [blob["cid"]]}

        # and where there is none, the proof of that
        missing = await client.get(GET_RECORD_PATH, params={**params, "rkey": "absent"})
        gone = await Peer().verify_absent(
            missing.content, f"{NOTE}/absent", expected_signer=rust_peer.did
        )
        assert (missing.status_code, gone.rev) == (200, rust_peer.rev)

        # refusals are worded as a Python peer server words them
        nobody = await client.get(GET_REPO_PATH, params={"did": "did:web:nobody.example"})
        assert (nobody.status_code, nobody.json()["error"]) == (404, "RepoNotFound")
        assert (await client.get(GET_LATEST_COMMIT_PATH)).json() == {
            "error": "InvalidRequest",
            "message": "did is required",
        }


async def test_a_restarted_rust_peer_resumes_its_seq(cross_bin, tmp_path):  # noqa: F811
    state = tmp_path / "rust-state"
    first = await _start(cross_bin, state, 16)
    try:
        await first.tell("put one before the restart")
        did, cursor = first.did, first.seq
        assert cursor == 3
    finally:
        await _stop(first)

    # the same state directory: the same identity, and the stream goes on
    again = await _start(cross_bin, state, 16)
    try:
        assert again.did == did
        assert again.seq == 5  # announced again: 4 and 5; nothing started over
        mirror = RepoMirror(did)
        async with httpx.AsyncClient() as client:
            checkpoint = await client.get(f"{again.http}{GET_REPO_PATH}")
        await mirror.load_checkpoint(checkpoint.content)
        assert mirror.get_record(NOTE, "one") == {"$type": NOTE, "text": "before the restart"}
        await again.tell("put two after it")
        async with websockets.connect(again.firehose(cursor=cursor)) as ws:
            seen = []
            for _ in range(3):
                frame = await _recv(ws)
                header, body = decode_frame(frame)
                seen.append((header["t"], body["seq"]))
                await mirror.handle_frame(frame)
        assert seen == [("#identity", 4), ("#account", 5), ("#commit", 6)]
        assert mirror.get_record(NOTE, "two") == {"$type": NOTE, "text": "after it"}
    finally:
        await _stop(again)
