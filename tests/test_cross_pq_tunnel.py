"""A Python peer and a Rust peer read each other's private repos over the
post-quantum tunnel (ADR 0018), and each refuses what the other would.

The Rust side is ``fastatp-cross``. Skips cleanly without a Rust toolchain.
"""

import asyncio
import json

import httpx
import pytest

from fastatp.repo.sync import RepoMirror
from fastatp.server.peer_server import FIREHOSE_PATH, GET_REPO_PATH
from tests._ports import free_port
from tests.test_cross_net import cross_bin  # noqa: F401
from tests.test_pq_tunnel import READER, _admit, _server, _serving, _source

NOTE = "com.example.crossSyncNote"


async def _run(binary, *args) -> tuple[int, list[dict], str]:
    process = await asyncio.create_subprocess_exec(
        str(binary),
        *map(str, args),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(process.communicate(), 60)
    assert process.returncode is not None
    return process.returncode, [json.loads(line) for line in out.splitlines()], err.decode()


@pytest.fixture()
async def rust_host(cross_bin, tmp_path):  # noqa: F811
    """A Rust peer whose repo is read over the post-quantum tunnel only."""
    port = free_port()
    process = await asyncio.create_subprocess_exec(
        str(cross_bin),
        *("serve-peer", str(tmp_path / "rust"), str(port), "4", READER),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )

    async def ask(line: str) -> dict:
        process.stdin.write(f"{line}\n".encode())
        return json.loads(await asyncio.wait_for(process.stdout.readline(), 30))

    did = json.loads(await asyncio.wait_for(process.stdout.readline(), 30))["did"]
    yield did, port, ask
    process.kill()
    await process.wait()


class _At:
    """What ``_source`` reads of a server: whose repo is there."""

    def __init__(self, did: str) -> None:
        self.repo = self
        self.did = did


async def test_python_reads_a_rust_peers_private_repo(rust_host):
    did, port, ask = rust_host
    for i in range(6):
        await ask(f"put early-{i} {i}")
    async with asyncio.timeout(30):
        source = _source(_At(did), port)
        await source.open()
        mirror = RepoMirror(did)
        await mirror.load_checkpoint(await source.checkpoint(did))
        assert f"{NOTE}/early-5" in mirror.entries
        said = await ask("put live now")
        async for frame in source:
            if (mirror.seq or 0) < said["seq"]:
                await mirror.handle_frame(frame)
            if f"{NOTE}/live" in mirror.entries:
                break
        await source.close()


async def test_rust_reads_a_python_peers_private_repo(cross_bin):  # noqa: F811
    server = await _server(backfill_window=4)
    await _admit(server)
    for i in range(8):
        await server.put_record(NOTE, f"early-{i}", {"$type": NOTE, "text": str(i)})
    await server.put_record(NOTE, "last", {"$type": NOTE, "text": "last"})
    did = server.repo.did
    async with _serving(server) as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={did}"
        # a cursor too old to replay, so the checkpoint is fetched too
        args = ("follow", url, did, "-", "last", "1", "-")
        code, said, err = await _run(cross_bin, *args, "pq-tunnel")
        assert code == 0, err
        assert said[-1]["rev"] == server.repo.rev
        assert any("recovered" in line for line in said)


async def test_a_rust_host_refuses_a_python_reader_without_it(rust_host):
    did, port, _ask = rust_host
    async with httpx.AsyncClient() as client:
        url = f"http://127.0.0.1:{port}{GET_REPO_PATH}"
        answer = await client.get(url, params={"did": did})
    assert answer.status_code == 403
    assert answer.json()["error"] == "PostQuantumRequired"


async def test_a_python_host_refuses_a_rust_reader_without_it(cross_bin):  # noqa: F811
    server = await _server()
    await _admit(server)
    did = server.repo.did
    async with _serving(server) as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={did}"
        code, said, err = await _run(cross_bin, "follow", url, did, "-", "never", "0")
    assert code != 0
    assert "PostQuantumRequired" in json.dumps(said) + err or "403" in err


async def test_a_rust_reader_is_told_when_a_python_host_does_not_speak_it(cross_bin):  # noqa: F811
    server = await _server(pq_tunnel=False)
    await _admit(server)
    did = server.repo.did
    async with _serving(server, http="auto") as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={did}"
        args = ("follow", url, did, "-", "never", "0", "-", "pq-tunnel")
        code, _said, err = await _run(cross_bin, *args)
    assert code != 0
    assert "does not speak the post-quantum tunnel" in err


async def test_both_hosts_refuse_the_old_exchange_and_agree_on_the_new(cross_bin, rust_host):  # noqa: F811
    server = await _server()
    async with _serving(server) as python_port:
        for port in (python_port, rust_host[1]):
            _code, (said,), _err = await _run(cross_bin, "old-exchange", port, "x25519")
            assert "HandshakeFailure" in said["refused"]
            _code, (said,), _err = await _run(cross_bin, "old-exchange", port, "both")
            assert said == {"agreed": "X25519MLKEM768"}
