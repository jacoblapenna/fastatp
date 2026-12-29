"""A Rust follower syncs from a Python peer server over real sockets.

The Python side is a ``PeerServer`` behind uvicorn. The Rust side is
``fastatp-cross``'s ``follow``: a ``RepoMirror`` from the ``fastatp`` crate
fed by a ``WebSocketSource``, which is what a Rust peer follows with. The
mirror must end where the repo is, through a cursor too old to replay
(the checkpoint fallback), a server that goes away and comes back, and a
resume from the cursor it had reached. Skips cleanly without a Rust
toolchain.
"""

import asyncio
import json

import pytest
import uvicorn

from fastatp import Peer, PeerServer, build_did_document
from fastatp.crypto import generate_keypair
from fastatp.server.peer_server import FIREHOSE_PATH
from tests._ports import held, held_port
from tests.test_cross_net import cross_bin  # noqa: F401

NOTE = "com.example.crossSyncNote"
DID = "did:web:alice.example"


def _note(text: str) -> dict:
    # the Rust tool watches one collection; the record is a plain dict so
    # no second Lexicon claims a $type another test module registered
    return {"$type": NOTE, "text": text}


async def _serve(server: PeerServer, port: int) -> tuple[uvicorn.Server, asyncio.Task]:
    uv = uvicorn.Server(uvicorn.Config(server.app, log_level="error"))
    task = asyncio.create_task(uv.serve(sockets=held(port)))
    while not uv.started:
        if task.done():
            task.result()
            raise AssertionError("the server stopped before it started")
        await asyncio.sleep(0.01)
    return uv, task


async def _stop(uv: uvicorn.Server, task: asyncio.Task) -> None:
    uv.should_exit = True
    await task


class Follower:
    """The Rust follower in a child process, read a line at a time."""

    def __init__(self, process) -> None:
        self._process = process
        self.lines: list[dict] = []

    async def line(self, timeout: float = 30.0) -> dict:
        raw = await asyncio.wait_for(self._process.stdout.readline(), timeout=timeout)
        if not raw:
            raise AssertionError((await self._process.stderr.read()).decode())
        said = json.loads(raw)
        self.lines.append(said)
        return said

    async def until(self, key: str, timeout: float = 30.0) -> dict:
        """Read on to the first line that has ``key``."""
        while True:
            said = await self.line(timeout)
            if key in said:
                return said

    async def until_record(self, path: str) -> dict:
        while True:
            said = await self.until("records")
            if path in said["records"]:
                return said

    async def end(self) -> int:
        return await asyncio.wait_for(self._process.wait(), timeout=30)


@pytest.fixture()
async def follower_of(cross_bin, tmp_path):  # noqa: F811
    started: list = []

    async def start(
        port: int,
        document: dict,
        until: str,
        cursor: int | None = None,
        max_frame: int | None = None,
    ) -> Follower:
        doc_path = tmp_path / "did.json"
        doc_path.write_text(json.dumps(document), encoding="utf-8")
        args = [f"ws://127.0.0.1:{port}{FIREHOSE_PATH}", DID, str(doc_path), until]
        if cursor is not None or max_frame is not None:
            args.append("-" if cursor is None else str(cursor))
        if max_frame is not None:
            args.append(str(max_frame))
        process = await asyncio.create_subprocess_exec(
            str(cross_bin),
            "follow",
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        started.append(process)
        follower = Follower(process)
        assert await follower.line() == {"listening": True}
        return follower

    yield start
    for process in started:
        if process.returncode is None:
            process.kill()
            await process.wait()


async def test_a_rust_mirror_follows_a_python_firehose_through_a_restart(follower_of):
    key = generate_keypair("k256")
    document = build_did_document(DID, key.public_key()).to_json_dict()
    server = await PeerServer.create(Peer(did=DID, signing_key=key), backfill_window=4)
    port = held_port()
    uv, task = await _serve(server, port)
    try:
        for i in range(8):
            await server.put_record(NOTE, f"early-{i}", _note(f"early {i}"))

        # a cursor from before the window: told so, sent a #sync, and the
        # whole repo is fetched over HTTP from the same host
        follower = await follower_of(port, document, "last", cursor=1)
        recovered = await follower.until("recovered")
        assert recovered["recovered"] == server.repo.rev
        # the answer said which event the repo is current to
        assert recovered["seq"] == server.seq

        # live: a commit arrives and is verified against what was fetched
        await server.put_record(NOTE, "live", _note("live"))
        assert (await follower.until_record(f"{NOTE}/live"))["seq"] == server.seq
        reached = server.seq

        # the server goes away; the producer keeps committing
        await _stop(uv, task)
        await server.put_record(NOTE, "while-away", _note("while away"))
        await server.put_record(NOTE, "last", _note("last"))
        uv, task = await _serve(server, port)

        # it reconnects from the cursor it had reached and replays the rest
        done = await follower.until("done")
        assert await follower.end() == 0
    finally:
        await _stop(uv, task)

    assert done["rev"] == server.repo.rev
    assert done["seq"] == server.seq
    assert done["entries"] == sorted(f"{NOTE}/{rkey}" for rkey, _ in server.repo.list_records(NOTE))
    # the two missed commits came as commits, in order, after the cursor:
    # a resume, not a second checkpoint
    after = follower.lines[follower.lines.index(recovered) + 1 :]
    assert [said for said in after if "recovered" in said or "refused" in said] == []
    replayed = [said for said in after if "records" in said and said["seq"] > reached]
    assert [said["records"] for said in replayed] == [[f"{NOTE}/while-away"], [f"{NOTE}/last"]]


async def test_a_frame_too_large_to_take_in_is_closed_by_a_checkpoint(follower_of):
    key = generate_keypair("k256")
    document = build_did_document(DID, key.public_key()).to_json_dict()
    server = await PeerServer.create(Peer(did=DID, signing_key=key))
    port = held_port()
    uv, task = await _serve(server, port)
    try:
        follower = await follower_of(port, document, "last", max_frame=4000)
        await server.put_record(NOTE, "small", _note("small"))
        await follower.until_record(f"{NOTE}/small")

        # a commit the follower will not read: it says so, fetches the
        # repo, and resumes after it instead of asking for the frame again
        await server.put_record(NOTE, "big", _note("x" * 8000))
        refused = await follower.until("refused")
        assert refused["refused"] == "too-large"
        recovered = await follower.until("recovered")
        assert (recovered["recovered"], recovered["seq"]) == (server.repo.rev, server.seq)

        await server.put_record(NOTE, "last", _note("last"))
        done = await follower.until("done")
        assert await follower.end() == 0
    finally:
        await _stop(uv, task)

    assert done["rev"] == server.repo.rev
    assert f"{NOTE}/big" in done["entries"]
    # one refusal and one checkpoint: the big frame did not come again
    assert sum("refused" in said for said in follower.lines) == 1
    assert sum("recovered" in said for said in follower.lines) == 1


async def test_a_rust_mirror_refuses_a_python_firehose_signed_by_another_key(follower_of):
    key = generate_keypair("k256")
    stranger = build_did_document(DID, generate_keypair("k256").public_key()).to_json_dict()
    server = await PeerServer.create(Peer(did=DID, signing_key=key))
    port = held_port()
    uv, task = await _serve(server, port)
    try:
        follower = await follower_of(port, stranger, "never")
        await server.put_record(NOTE, "a", _note("a"))
        refused = await follower.until("refused")
        assert refused["refused"] == "bad-signature"
    finally:
        await _stop(uv, task)
