"""A Rust peer and a Python peer follow each other and exchange signed
records both ways, over real sockets.

Each side is a ``PeerApp``: the Python one from this package, the Rust one
from the ``fastatp`` crate (``fastatp-cross app``). Each serves its repo,
follows the other's firehose over a WebSocket, verifies what it hears, and
answers a note with a record of its own. Nothing is called on either peer.
Skips cleanly without a Rust toolchain.
"""

import asyncio
import json

import pytest
import uvicorn

from fastatp import Peer, PeerApp, PeerServer
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.lexicon import Lexicon
from fastatp.server.peer_server import FIREHOSE_PATH
from tests.test_cross_net import _free_port, cross_bin  # noqa: F401
from tests.test_cross_sync import Note


class Thanks(Lexicon):
    nsid = "com.example.crossSyncThanks"
    to: str
    context_id: str


def _firehose(port: int) -> str:
    return f"ws://127.0.0.1:{port}{FIREHOSE_PATH}"


class RustApp:
    """The Rust peer app in a child process."""

    def __init__(self, process) -> None:
        self._process = process
        self.did = ""

    async def line(self, timeout: float = 30.0) -> dict:
        raw = await asyncio.wait_for(self._process.stdout.readline(), timeout=timeout)
        if not raw:
            raise AssertionError((await self._process.stderr.read()).decode())
        return json.loads(raw)

    async def until(self, key: str) -> dict:
        while True:
            said = await self.line()
            if key in said:
                return said

    async def tell(self, command: str) -> None:
        self._process.stdin.write(command.encode() + b"\n")
        await self._process.stdin.drain()


@pytest.fixture()
async def peers(cross_bin, tmp_path):  # noqa: F811
    """A Python app and a Rust app, each serving and following the other."""
    key = generate_keypair("k256")
    did = encode_did_key(key.public_key())
    server = await PeerServer.create(Peer(did=did, signing_key=key))
    py_port, rust_port = _free_port(), _free_port()
    uv = uvicorn.Server(
        uvicorn.Config(server.app, host="127.0.0.1", port=py_port, log_level="error")
    )
    serving = asyncio.create_task(uv.serve())
    while not uv.started:
        if serving.done():
            serving.result()
        await asyncio.sleep(0.01)

    process = None
    app = None
    try:
        process = await asyncio.create_subprocess_exec(
            str(cross_bin),
            "app",
            str(tmp_path / "rust-state"),
            str(rust_port),
            did,
            _firehose(py_port),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        rust = RustApp(process)
        rust.did = (await rust.until("did"))["did"]
        assert (await rust.until("following"))["following"] == did

        # a did:key resolves from its own name: the mirror never asks this
        async def resolver(_did: str):
            return None

        app = PeerApp(server, resolver=resolver)
        await app.follow(rust.did, firehose_url=_firehose(rust_port))
        yield app, rust
    finally:
        # whatever started is stopped, wherever the setup got to
        if app is not None:
            await app.aclose()
        if process is not None:
            process.kill()
            await process.wait()
        uv.should_exit = True
        await serving


async def test_a_python_note_is_thanked_by_a_rust_peer(peers):
    app, rust = peers
    thanked: asyncio.Queue = asyncio.Queue()

    @app.on(Thanks)
    async def on_thanks(record, envelope):
        await thanked.put((record, envelope))

    await app.emit(Note.nsid, "from-python", Note(text="hello from python"))

    # the Rust app verified the note and answered in its own repo
    noted = await rust.until("noted")
    assert noted == {"noted": "from-python", "from": app.did}
    # and the Python app verified that answer off the Rust firehose
    record, envelope = await asyncio.wait_for(thanked.get(), timeout=30)
    assert envelope.issuer_did == rust.did
    assert (envelope.collection, envelope.rkey) == (Thanks.nsid, "from-python")
    assert (record.to, record.context_id) == (app.did, "from-python")


async def test_a_rust_note_is_thanked_by_a_python_peer(peers):
    app, rust = peers

    @app.on(Note)
    async def on_note(record, envelope):
        await app.emit(
            Thanks.nsid, envelope.rkey, Thanks(to=envelope.issuer_did, context_id=envelope.rkey)
        )

    await rust.tell("put from-rust hello from rust")

    thanked = await rust.until("thanked")
    assert (thanked["thanked"], thanked["by"]) == ("from-rust", app.did)
    # the CID the Rust handler was given is the one in the Python repo
    held = dict(app.server.repo.list_records(Thanks.nsid))
    assert thanked["cid"] == str(held["from-rust"])
