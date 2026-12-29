"""Owner pull: a host serves a gated repo to the pen that writes it.

The owner is not a subscriber. When a repo is registered with
``owner_pull``, the pen that signs its commits reads it back with no
capability record — the peer reaching its own storage. Off by default, the
caller still has to prove the pen, and everyone else goes through the
capability rule exactly as before.
"""

import asyncio
import base64
from collections.abc import Awaitable
from types import SimpleNamespace
from typing import cast
from urllib.parse import urlencode

import httpx
import pytest
import websockets

from fastatp import Peer, PeerServer, crypto
from fastatp.authz.capability import Capability
from fastatp.authz.wireguard import generate_wireguard_keypair, overlay_address
from fastatp.exceptions import RepoError
from fastatp.repo.repo import Repo
from fastatp.repo.sync import decode_frame
from fastatp.server.browser_gate import CHALLENGE_PATH, BrowserGate, challenge_message
from fastatp.server.peer_server import (
    FIREHOSE_PATH,
    GET_REPO_PATH,
    ResolvedCaller,
    TunnelIdentityResolver,
)
from fastatp.tid import generate_tid

ROOT = "did:web:user.shelf.example:aaaabbbbccccddddeeeeffffgggghhhh"


def _pen(curve: str = "p256"):
    key = crypto.generate_keypair(curve)
    return key, crypto.encode_did_key(key.public_key())


async def _server(caller: str | None, proof: str | None = "signature") -> PeerServer:
    """A server whose doorman identity is whatever the test says it is: by
    default a pen that signed a challenge, the browser gate's strongest
    proof. ``proof=None`` injects a bare, unscoped DID."""
    builder_key = crypto.generate_keypair("k256")
    resolved: str | ResolvedCaller | None = caller
    if caller is not None and proof is not None:
        resolved = ResolvedCaller(caller, proof)
    return await PeerServer.create(
        Peer(did="did:web:builder.example", signing_key=builder_key),
        identity_resolver=lambda conn: resolved,
    )


async def _hosted(did: str, key) -> tuple[Repo, Repo]:
    """The pen's own repo and the host's frozen copy of it: the host only
    ever imports what the pen signed, and never holds the pen."""
    pen = await Repo.create(did, key)
    frozen = Repo(did, None)
    await frozen.import_car(pen.export_car(), verify_key=key.public_key())
    return pen, frozen


async def _push(pen: Repo, handle) -> None:
    """The pen pushes its head to the host, which re-hosts and announces it."""
    assert pen.signer is not None
    await handle.repo.import_car(
        pen.export_car(), verify_key=pen.signer.public_key, newer_than=handle.repo.rev
    )
    await handle.emit_sync()


async def _get_repo(port: int, did: str, extra: dict[str, str] | None = None) -> httpx.Response:
    async with httpx.AsyncClient() as client:
        return await client.get(
            f"http://127.0.0.1:{port}{GET_REPO_PATH}", params={"did": did, **(extra or {})}
        )


async def _first_frame(port: int, did: str, kind: str):
    query = urlencode({"did": did, "cursor": 0})
    async with websockets.connect(f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?{query}") as ws:
        for _ in range(8):
            header, body = decode_frame(
                await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
            )
            if header.get("t") == kind:
                return header, body
        raise AssertionError(f"no {kind} frame within 8 frames")


# --- the rule ---------------------------------------------------------------------


async def test_off_by_default_the_owner_is_just_another_stranger(serve_app):
    pen_key, pen_did = _pen()
    srv = await _server(caller=pen_did)
    await srv.register(
        await Repo.create(ROOT, pen_key), pq_tunnel=False
    )  # gated, no owner_pull, no capability

    async with serve_app(srv.app) as port:
        response = await _get_repo(port, ROOT)
        assert response.status_code == 404
        assert response.json()["error"] == "RepoNotFound"


async def test_owner_pull_requires_a_frozen_repo():
    """A host serving a repo to its own pen never holds that pen: the package
    refuses the custody shape at registration, for the default rule and a
    builder's rule alike. Without owner pull a penned repo is still fine."""
    pen_key, _ = _pen()
    srv = await _server(caller=None)
    penned = await Repo.create(ROOT, pen_key)
    with pytest.raises(ValueError, match="frozen"):
        await srv.register(penned, pq_tunnel=False, owner_pull=True)
    with pytest.raises(ValueError, match="frozen"):
        await srv.register(penned, pq_tunnel=False, owner_pull=lambda repo: None)
    assert (await srv.register(penned, pq_tunnel=False)).owner_pull is False


async def test_the_pen_that_signed_the_head_reads_with_no_capability(serve_app):
    pen_key, pen_did = _pen()
    srv = await _server(caller=pen_did)
    pen, frozen = await _hosted(ROOT, pen_key)
    handle = await srv.register(frozen, pq_tunnel=False, owner_pull=True)
    await pen.put_record("com.example.note", "n", {"$type": "com.example.note", "text": "mine"})
    await _push(pen, handle)
    assert handle.owner_pull is True

    async with serve_app(srv.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 200
        header, body = await _first_frame(port, ROOT, "#sync")
        assert header["t"] == "#sync" and body["did"] == ROOT and body["rev"] == pen.rev


async def test_a_different_pen_is_refused_and_so_is_no_identity(serve_app):
    pen_key, _ = _pen()
    _other_key, other_did = _pen()
    _pen_repo, frozen = await _hosted(ROOT, pen_key)
    refused = await _server(caller=other_did)
    await refused.register(frozen, pq_tunnel=False, owner_pull=True)
    nobody = await _server(caller=None)
    await nobody.register(frozen, pq_tunnel=False, owner_pull=True)

    async with serve_app(refused.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404
        with pytest.raises(RepoError, match="RepoNotFound"):
            await _first_frame(port, ROOT, "#sync")
    async with serve_app(nobody.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404


async def test_the_identity_itself_is_an_owner_of_its_own_repo(serve_app):
    """A caller resolved to the repo's own DID got there through a delegation
    record in this repo (a device speaking for the identity), so it reads
    with no capability. Only when owner pull is on."""
    pen_key, _ = _pen()
    _pen_repo, frozen = await _hosted(ROOT, pen_key)
    on = await _server(caller=ROOT, proof=f"repo:{ROOT}")  # a delegation in ROOT's own repo
    await on.register(frozen, pq_tunnel=False, owner_pull=True)
    off = await _server(caller=ROOT, proof=f"repo:{ROOT}")
    await off.register(frozen, pq_tunnel=False)

    async with serve_app(on.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 200
    async with serve_app(off.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404


async def test_another_identity_is_never_an_owner_but_capabilities_still_work(serve_app):
    """A did:web caller that is not this repo's DID is some other identity: it
    falls through to the capability rule like any reader."""
    pen_key, _ = _pen()
    other = "did:web:other.example:x"
    srv = await _server(caller=other)
    pen, frozen = await _hosted(ROOT, pen_key)
    handle = await srv.register(frozen, pq_tunnel=False, owner_pull=True)

    async with serve_app(srv.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404
        await pen.put_record(Capability.nsid, generate_tid(), Capability(subject=other))
        await _push(pen, handle)  # the owner's word, pushed; the host could not have written it
        assert (await _get_repo(port, ROOT)).status_code == 200


async def test_a_builder_rule_names_the_current_pen_before_it_has_signed(serve_app):
    """After a recovery the chain head names the new pen, but the hosted
    head commit still carries the old pen's signature until the new pen
    pushes. The host's rule answers from the chain, so the new pen pulls and
    the old one is out at once."""
    old_key, old_did = _pen()
    _new_key, new_did = _pen()
    current = {"pen": old_did}  # the host's chain head, mutable like a shelf

    def from_chain(repo: Repo) -> str | None:
        assert repo.did == ROOT
        return current["pen"]

    _pen_repo, frozen = await _hosted(ROOT, old_key)
    new_pen_calls = await _server(caller=new_did)
    await new_pen_calls.register(frozen, pq_tunnel=False, owner_pull=from_chain)
    old_pen_calls = await _server(caller=old_did)
    await old_pen_calls.register(frozen, pq_tunnel=False, owner_pull=from_chain)

    async with serve_app(new_pen_calls.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404  # not rotated yet
        current["pen"] = new_did  # rotation lands on the shelf
        assert (await _get_repo(port, ROOT)).status_code == 200  # before any push
    async with serve_app(old_pen_calls.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404  # the head still bears its sig


async def test_the_default_rule_keeps_a_rotated_out_pen_until_the_new_one_pushes(serve_app):
    """Documented limit of ``owner_pull=True``: the head commit is the only
    evidence, so the old pen reads until the new pen's first push. A host
    that holds the chain passes a rule instead."""
    old_key, old_did = _pen()
    new_key, _ = _pen()
    srv = await _server(caller=old_did)
    pen, frozen = await _hosted(ROOT, old_key)
    handle = await srv.register(frozen, pq_tunnel=False, owner_pull=True)

    async with serve_app(srv.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 200
        pen.signer = crypto.as_signer(new_key)  # the new pen's first commit lands
        await pen.put_record("com.example.note", "n", {"$type": "com.example.note", "text": "new"})
        await _push(pen, handle)
        assert (await _get_repo(port, ROOT)).status_code == 404


async def test_a_non_did_key_caller_and_a_malformed_did_key_are_not_owners():
    pen_key, pen_did = _pen()
    host = SimpleNamespace(repo=await Repo.create(ROOT, pen_key), owner_pull=True, did=ROOT)
    here = f"repo:{ROOT}"
    is_owner = PeerServer._is_owner
    assert await is_owner(ResolvedCaller(pen_did, "signature"), host) is True  # type: ignore[arg-type]
    assert await is_owner(ResolvedCaller(pen_did, here), host) is True  # type: ignore[arg-type]
    assert await is_owner(ResolvedCaller(ROOT, here), host) is True  # type: ignore[arg-type]
    assert await is_owner(ResolvedCaller("did:web:x", here), host) is False  # type: ignore[arg-type]
    assert await is_owner(ResolvedCaller("did:key:zNotAKey", "signature"), host) is False  # type: ignore[arg-type]


# --- through the browser gate: the knock with no iss is the owner's ----------------


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


async def _nonce(port: int) -> str:
    async with httpx.AsyncClient() as client:
        return (await client.get(f"http://127.0.0.1:{port}{CHALLENGE_PATH}")).json()["nonce"]


async def test_the_browser_pen_pulls_its_own_repo_with_no_record_naming_it(serve_app):
    """A device's pen gets its repo back from the host: knock naming the repo,
    ``iss`` omitted (the pen is the caller), no capability, no delegation."""
    pen_key, pen_did = _pen()
    builder_key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did="did:web:builder.example", signing_key=builder_key))
    gate = BrowserGate(ttl=5.0)
    gate.install(srv)
    device_repo = pen_did  # a device repo: its DID is its pen
    _pen_repo, frozen = await _hosted(device_repo, pen_key)
    await srv.register(frozen, pq_tunnel=False, owner_pull=True)
    stranger_key, stranger_did = _pen()

    def knock(key, as_pen: str, nonce: str) -> dict[str, str]:
        sig = _b64url(crypto.sign_message(key, challenge_message(device_repo, nonce)))
        return {"pen": as_pen, "nonce": nonce, "sig": sig}

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        owner = knock(pen_key, pen_did, nonce)
        assert (await _get_repo(port, device_repo, owner)).status_code == 200
        replay = await _get_repo(port, device_repo, owner)
        assert replay.status_code == 404  # the nonce was spent
        nonce = await _nonce(port)
        stranger = knock(stranger_key, stranger_did, nonce)
        assert (await _get_repo(port, device_repo, stranger)).status_code == 404
        nonce = await _nonce(port)
        forged = knock(stranger_key, pen_did, nonce)  # claims the pen, can't sign for it
        assert (await _get_repo(port, device_repo, forged)).status_code == 404


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


# --- the proof must be this repo's own ---------------------------------------------


async def test_an_unscoped_identity_is_never_an_owner(serve_app):
    """A resolver that returns a bare DID has not said how it knows. That is
    enough for the capability rule, never for owner pull."""
    pen_key, pen_did = _pen()
    srv = await _server(caller=pen_did, proof=None)
    pen, frozen = await _hosted(ROOT, pen_key)
    handle = await srv.register(frozen, pq_tunnel=False, owner_pull=True)

    async with serve_app(srv.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404
        await pen.put_record(Capability.nsid, generate_tid(), Capability(subject=pen_did))
        await _push(pen, handle)
        assert (await _get_repo(port, ROOT)).status_code == 200  # capability rule still works


async def test_a_binding_in_another_repo_never_makes_an_owner_here(serve_app):
    """The P1 the reviewer caught: the tunnel map is the union of every
    hosted repo's capabilities, so a host of some OTHER repo could write a
    capability naming this repo's DID (or its pen) with their own tunnel IP
    and read this repo as its owner. The binding's repo is the proof's
    scope; only this repo's own binding counts."""
    pen_key, pen_did = _pen()
    builder_key = crypto.generate_keypair("k256")
    _priv, attacker_wg = generate_wireguard_keypair()
    # the real TunnelIdentityResolver, with the attacker arriving from the
    # overlay address its own key derives (what the kernel would enforce)
    srv = await PeerServer.create(Peer(did="did:web:builder.example", signing_key=builder_key))
    srv.identity_resolver = TunnelIdentityResolver(
        srv, source_address=lambda conn: overlay_address(attacker_wg)
    )
    pen, frozen = await _hosted(ROOT, pen_key)
    victim = await srv.register(frozen, pq_tunnel=False, owner_pull=True)
    attacker = await srv.register(
        await Repo.create("did:web:attacker.example:x", crypto.generate_keypair("k256")),
        pq_tunnel=False,
    )
    for claimed in (ROOT, pen_did):
        await attacker.put_record(
            Capability.nsid,
            generate_tid(),
            Capability(subject=claimed, wg_public_key=attacker_wg),
        )

    async with serve_app(srv.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 404  # resolved as ROOT/pen, not owner

    # the same record written into the repo itself admits its subject
    await attacker.unregister()
    await pen.put_record(
        Capability.nsid,
        generate_tid(),
        Capability(subject=pen_did, wg_public_key=attacker_wg),
    )
    await _push(pen, victim)
    async with serve_app(srv.app) as port:
        assert (await _get_repo(port, ROOT)).status_code == 200
