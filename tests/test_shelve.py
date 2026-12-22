"""``ContinuityChain.shelve_to`` and ``Identity.shelve_to`` against a real
shelf: a chain is taken, a rotation is taken as the longer chain, and each
refusal comes back as the shelf named it."""

import asyncio
import contextlib
import socket

import pytest
import uvicorn

from fastatp import build_did_document, crypto
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.did.document import DIDDocument
from fastatp.exceptions import IdentityError, ShelfRefused, ShelfUnreachable
from fastatp.identity import Identity
from fastatp.server.did_server import DIDServer


def _bind() -> tuple[socket.socket, str]:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock, f"http://127.0.0.1:{sock.getsockname()[1]}"


@contextlib.asynccontextmanager
async def _shelf(domain: str):
    """A shelf for ``domain`` on a local port: its origin, and what it holds."""
    store: dict[str, dict] = {}

    async def document(slug: str) -> DIDDocument | None:
        entry = store.get(slug)
        return None if entry is None else DIDDocument.from_json_dict(entry["chain"][-1]["document"])

    async def chain(slug: str) -> dict | None:
        return store.get(slug)

    server = DIDServer(
        domain,
        document,
        chain_resolver=chain,
        shelf_store=lambda slug, taken: store.__setitem__(slug, taken.to_json()),
    )
    sock, origin = _bind()
    serving = uvicorn.Server(uvicorn.Config(server.app, log_level="error"))
    task = asyncio.create_task(serving.serve(sockets=[sock]))
    while not serving.started:
        await asyncio.sleep(0.01)
    try:
        yield origin, store
    finally:
        serving.should_exit = True
        await task


def _mint(domain: str) -> tuple[ContinuityChain, crypto.AnyPrivateKey]:
    rotation = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    chain = ContinuityChain.create(
        domain,
        crypto.generate_keypair().public_key(),
        [rotation_key_hash(rotation.public_key())],
        bind_pretty=False,
    )
    return chain, rotation


async def test_a_chain_is_shelved_and_again_after_a_rotation() -> None:
    chain, rotation = _mint("fleet.example")
    genesis_only = ContinuityChain.from_json(chain.to_json())
    async with _shelf("fleet.example") as (origin, store):
        # with a trailing slash or without, and the same chain twice
        await chain.shelve_to(origin)
        await chain.shelve_to(origin + "/")
        assert len(store[chain.slug]["chain"]) == 1

        # a rotation is the longer chain, sent the same way
        following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
        chain.append(
            build_did_document(
                did=chain.twin_did,
                signing_key=crypto.generate_keypair().public_key(),
                also_known_as=[],
                next_rotation_key_hashes=[rotation_key_hash(following.public_key())],
            ),
            rotation,
        )
        await chain.shelve_to(origin)
        assert len(store[chain.slug]["chain"]) == 2

        # the shorter chain is refused, as the shelf names it
        with pytest.raises(ShelfRefused) as rollback:
            await genesis_only.shelve_to(origin)
        assert (rollback.value.status, rollback.value.error) == (409, "ChainRollback")
        assert rollback.value.message and rollback.value.message in str(rollback.value)

        # a chain minted for another domain
        elsewhere, _ = _mint("other.example")
        with pytest.raises(ShelfRefused) as wrong:
            await elsewhere.shelve_to(origin)
        assert (wrong.value.status, wrong.value.error) == (422, "WrongDomain")


async def test_a_chain_that_reaches_no_shelf_says_so() -> None:
    chain, _ = _mint("fleet.example")
    # nothing listens here
    sock, dead = _bind()
    sock.close()
    with pytest.raises(ShelfUnreachable):
        await chain.shelve_to(dead, timeout=2.0)

    # a host that is not a shelf: its answer is no shelf's refusal
    says: dict = {"status": 404, "body": b"nothing here"}

    async def not_a_shelf(scope, receive, send) -> None:
        await send({"type": "http.response.start", "status": says["status"], "headers": []})
        await send({"type": "http.response.body", "body": says["body"]})

    sock, origin = _bind()
    serving = uvicorn.Server(uvicorn.Config(not_a_shelf, log_level="error", lifespan="off"))
    task = asyncio.create_task(serving.serve(sockets=[sock]))
    while not serving.started:
        await asyncio.sleep(0.01)
    try:
        with pytest.raises(ShelfUnreachable, match="404"):
            await chain.shelve_to(origin)
        # a success that is not the intake's, an error that names nothing,
        # and an answer too long to be a refusal
        for status, body in (
            (200, b"{}"),
            (204, b""),
            (200, b'{"error": "InvalidChain"}'),
            (502, b'{"error": {"proxy": "down"}}'),
            (502, b'{"error": ""}'),
            (409, b'{"error": "ChainRollback", "message": "' + b"x" * 70_000 + b'"}'),
        ):
            says.update(status=status, body=body)
            with pytest.raises(ShelfUnreachable, match=str(status)):
                await chain.shelve_to(origin)
    finally:
        serving.should_exit = True
        await task


async def test_an_identity_shelves_its_own_chain() -> None:
    async with _shelf("alice.example") as (origin, store):
        identity = await Identity.bootstrap(domain="alice.example", ephemeral_ok=True)
        await identity.shelve_to(origin)
        assert identity.chain is not None
        assert identity.chain.slug in store

        keyed = await Identity.bootstrap(ephemeral_ok=True)
        with pytest.raises(IdentityError, match="no continuity chain"):
            await keyed.shelve_to(origin)
