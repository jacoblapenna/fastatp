"""A Python peer and a Rust peer find each other's keys over real sockets.

One side serves a ``did:web`` identity's documents and continuity chain on
localhost; the other resolves it, twin checked, and must come back with the
key the first side signs with. Then the roles swap. A shelf run by either
language takes in a chain minted by the other.

The Rust side is ``fastatp-cross``'s ``serve-did`` and ``resolve``, written
against the ``fastatp`` crate alone (its ``axum`` and ``http`` features).
Skips cleanly without a Rust toolchain.
"""

import asyncio
import json
import os
import shutil
import socket
import subprocess
from pathlib import Path

import httpx
import pytest
import uvicorn

from fastatp import crypto
from fastatp.did.resolver import ContinuityResolver, WebResolver
from fastatp.exceptions import DIDDocumentInvalid, DIDNotFound
from fastatp.identity import Identity
from fastatp.server.did_server import SHELF_INTAKE_PATH, DIDServer

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

if not (Path(CARGO).exists() and RUST_DIR.exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def cross_bin() -> Path:
    env = dict(os.environ, PATH=f"{Path(CARGO).parent}:{os.environ.get('PATH', '')}")
    subprocess.run(
        [CARGO, "build", "-q", "-p", "fastatp-cross"],
        cwd=RUST_DIR,
        env=env,
        check=True,
        timeout=900,
    )
    return RUST_DIR / "target" / "debug" / "fastatp-cross"


@pytest.fixture()
async def rust_server(cross_bin, tmp_path):
    """A Rust peer serving its did:web identity on localhost."""
    port = _free_port()
    domain = f"localhost%3A{port}"
    process = await asyncio.create_subprocess_exec(
        str(cross_bin),
        "serve-did",
        str(tmp_path / "rust-state"),
        domain,
        str(port),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert process.stdout is not None
    line = await asyncio.wait_for(process.stdout.readline(), timeout=60)
    if not line:
        assert process.stderr is not None
        raise AssertionError((await process.stderr.read()).decode())
    yield {"port": port, "domain": domain, **json.loads(line)}
    process.kill()
    await process.wait()


@pytest.fixture()
async def python_server(tmp_path):
    """A Python peer serving its did:web identity on localhost, shelf on."""
    port = _free_port()
    domain = f"localhost%3A{port}"
    identity = await Identity.bootstrap(domain=domain, state_dir=tmp_path / "py-state")
    assert identity.chain is not None
    documents = {"": identity.pretty_document(), identity.chain.slug: identity.twin_document()}
    chains = {identity.chain.slug: identity.chain.to_json()}

    async def resolver(slug: str):
        return documents.get(slug)

    async def chain_resolver(slug: str):
        return chains.get(slug)

    def store(slug, chain):
        documents[slug] = chain.head
        chains[slug] = chain.to_json()

    server = DIDServer(domain, resolver, chain_resolver=chain_resolver, shelf_store=store)
    uv = uvicorn.Server(uvicorn.Config(server.app, host="127.0.0.1", port=port, log_level="error"))
    task = asyncio.create_task(uv.serve())
    while not uv.started:
        if task.done():
            task.result()  # the server failed to start: say why
            raise AssertionError("the server stopped before it started")
        await asyncio.sleep(0.01)
    yield {"port": port, "domain": domain, "identity": identity, "chains": chains}
    uv.should_exit = True
    await task


async def _rust_resolve(cross_bin, did: str, *flags: str) -> tuple[int, str, str]:
    process = await asyncio.create_subprocess_exec(
        str(cross_bin),
        "resolve",
        did,
        *flags,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await asyncio.wait_for(process.communicate(), timeout=60)
    assert process.returncode is not None
    return process.returncode, out.decode(), err.decode()


async def test_python_resolves_a_did_a_rust_peer_serves(rust_server):
    web = WebResolver()
    try:
        resolver = ContinuityResolver(web, strict=True)
        document = await resolver(rust_server["did"])
        assert document is not None
        served = document.get_verification_method().public_key()
        assert crypto.encode_multikey(served) == rust_server["key"]
        # the twin and its chain are where a resolver looks for them
        twin = await web(f"{rust_server['did']}:{rust_server['slug']}")
        assert rust_server["did"] in twin.also_known_as
        with pytest.raises(DIDNotFound):
            await web(f"{rust_server['did']}:nobody")
    finally:
        await web.aclose()


async def test_rust_resolves_a_did_a_python_peer_serves(python_server, cross_bin):
    identity = python_server["identity"]
    code, out, err = await _rust_resolve(cross_bin, identity.did, "strict")
    assert code == 0, err
    document = json.loads(out)
    assert document["id"] == identity.did
    key = document["verificationMethod"][0]["publicKeyMultibase"]
    assert key == crypto.encode_multikey(identity.signer.public_key)
    # the twin resolves too; a DID nobody serves does not
    code, out, err = await _rust_resolve(cross_bin, identity.chain.twin_did)
    assert code == 0, err
    code, _out, err = await _rust_resolve(cross_bin, f"{identity.did}:nobody")
    assert code == 1 and f"{identity.did}:nobody: 404 from" in err


async def test_rust_refuses_a_python_served_did_whose_chain_is_gone(python_server, cross_bin):
    identity = python_server["identity"]
    python_server["chains"].clear()
    code, _out, err = await _rust_resolve(cross_bin, identity.did)
    assert code == 1
    assert "chain log is unreachable" in err


async def test_python_refuses_a_rust_served_did_under_another_name(rust_server):
    """The same server answers on 127.0.0.1 too, where its document is for
    another DID: a resolver that asked for that name must not accept it."""
    web = WebResolver()
    try:
        with pytest.raises(DIDDocumentInvalid, match="document id mismatch"):
            await web(f"did:web:127.0.0.1%3A{rust_server['port']}")
    finally:
        await web.aclose()


async def test_each_shelf_takes_a_chain_the_other_language_minted(
    rust_server, python_server, cross_bin, tmp_path
):
    # a Python-minted chain onto the Rust shelf
    mine = await Identity.bootstrap(domain=rust_server["domain"], state_dir=tmp_path / "mine")
    assert mine.chain is not None
    async with httpx.AsyncClient() as client:
        base = f"http://localhost:{rust_server['port']}"
        taken = await client.post(base + SHELF_INTAKE_PATH, json=mine.chain.to_json())
        assert taken.status_code == 201, taken.text
        assert taken.json() == {"twin": mine.chain.twin_did, "slug": mine.chain.slug}
        served = await client.get(f"{base}/{mine.chain.slug}/chain.json")
        assert served.json() == mine.chain.to_json()
        # a chain for another shelf is refused in the same words Python uses
        other = await Identity.bootstrap(domain="other.example", state_dir=tmp_path / "other")
        assert other.chain is not None
        wrong = await client.post(base + SHELF_INTAKE_PATH, json=other.chain.to_json())
        assert (wrong.status_code, wrong.json()["error"]) == (422, "WrongDomain")

        # the Rust peer's chain onto the Python shelf
        theirs = (await client.get(f"{base}/{rust_server['slug']}/chain.json")).json()
        shelf = f"http://localhost:{python_server['port']}"
        refused = await client.post(shelf + SHELF_INTAKE_PATH, json=theirs)
        # minted for the Rust peer's own domain, so the Python shelf says no
        assert (refused.status_code, refused.json()["error"]) == (422, "WrongDomain")
