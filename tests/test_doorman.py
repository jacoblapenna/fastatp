"""The doorman — per-repo read gating.

A gated repo admits a reader only when the connection resolves to a DID that
holds a live ``subscribe`` capability in that repo's own records. Public repos
(the primary firehose, a board) are open. Both failure modes — no tunnel
identity, and a resolved-but-unadmitted caller — fail closed.
"""

import asyncio
import base64
import json
import logging
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from typing import cast

import httpx
import pytest
import websockets

from fastatp import Peer, PeerServer, crypto
from fastatp.authz.capability import ACTION_SEND, ACTION_SUBSCRIBE, Capability
from fastatp.authz.wireguard import overlay_address
from fastatp.exceptions import RepoError
from fastatp.repo.repo import Repo
from fastatp.repo.sync import decode_frame
from fastatp.server.peer_server import FIREHOSE_PATH, GET_REPO_PATH, TunnelIdentityResolver
from fastatp.tid import generate_tid

PRIMARY_DID = "did:web:hub.example"
ALICE = "did:key:zAlice"
BOB = "did:key:zBob"
WG_KEY = base64.b64encode(bytes(range(32))).decode()  # a valid 32-byte WG key


async def _channel_repo() -> Repo:
    key = crypto.generate_keypair("k256")
    return await Repo.create(crypto.encode_did_key(key.public_key()), key)


async def _admit(handle, subject, *, actions=(ACTION_SUBSCRIBE,), wg_key=None):
    """Write a live capability admitting ``subject`` into the handle's repo,
    optionally by WireGuard key (whose overlay address is derived)."""
    cap = Capability(subject=subject, actions=list(actions), wg_public_key=wg_key)
    await handle.put_record(Capability.nsid, generate_tid(), cap)


def _arriving_from(key: str):
    """A source-address seam presenting the overlay address ``key`` derives,
    standing in for the kernel's cryptokey routing on a real tunnel."""
    return lambda conn: overlay_address(key)


def _peer():
    key = crypto.generate_keypair("k256")
    return Peer(did=PRIMARY_DID, signing_key=key)


async def _get(port, did=None):
    async with httpx.AsyncClient() as client:
        params = {"did": did} if did else {}
        return await client.get(f"http://127.0.0.1:{port}{GET_REPO_PATH}", params=params)


async def _first_frame(port, did, cursor=0):
    # cursor=0 replays from the backfill so a commit written before connecting
    # is delivered (a live-tail subscription would only see future commits);
    # skips the #identity/#account announcement frames
    url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={did}&cursor={cursor}"
    async with websockets.connect(url) as ws:
        for _ in range(8):
            # the server only sends binary frames on this socket
            header, body = decode_frame(
                await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
            )
            if header.get("t") == "#commit":
                return header, body
        raise AssertionError("no #commit frame within 8 frames")


# --- the required gate test ---------------------------------------------------


async def _next_event(ws) -> dict:
    """The next frame's header on a live stream, past any #identity or
    #account. An error frame raises, as ``decode_frame`` raises it."""
    for _ in range(8):
        header, _body = decode_frame(
            await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
        )
        if header.get("t") not in ("#identity", "#account"):
            return header
    raise AssertionError("no event within 8 frames")


async def _note(handle, rkey: str) -> None:
    await handle.put_record("com.example.note", rkey, {"$type": "com.example.note", "text": rkey})


async def test_a_capability_that_names_a_limit_nobody_applies_admits_nobody(serve_app):
    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: ALICE)
    a = await srv.register(await _channel_repo())
    whole = Capability(subject=ALICE, actions=[ACTION_SUBSCRIBE]).to_json_dict()
    limited = {**whole, "collections": ["com.example.note"]}
    async with serve_app(srv.app) as port:
        await a.put_record(Capability.nsid, generate_tid(), limited)
        refused = await _get(port, a.did)
        assert (refused.status_code, refused.json()["error"]) == (404, "RepoNotFound")
        await a.put_record(Capability.nsid, generate_tid(), whole)
        assert (await _get(port, a.did)).status_code == 200


async def test_a_stream_open_when_its_capability_goes_gets_no_frame_after_it(serve_app):
    """Absence is revocation for a stream already open: the commit that
    deletes the reader's capability does not reach it, the refusal a
    stranger gets does, and the resolver is not asked again."""
    asked = []

    def resolver(conn):
        asked.append(conn)
        return ALICE

    srv = await PeerServer.create(_peer(), identity_resolver=resolver)
    a = await srv.register(await _channel_repo())
    rkey = generate_tid()
    await a.put_record(Capability.nsid, rkey, Capability(subject=ALICE, actions=[ACTION_SUBSCRIBE]))

    async with serve_app(srv.app) as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={a.did}"
        async with websockets.connect(url) as ws:
            await _note(a, "first")
            assert (await _next_event(ws))["t"] == "#commit"
            await _admit(a, BOB)  # a grant to someone else changes nothing for alice
            assert (await _next_event(ws))["t"] == "#commit"
            await a.delete_record(Capability.nsid, rkey)
            with pytest.raises(RepoError, match="RepoNotFound"):
                await _next_event(ws)
        assert len(asked) == 1


async def test_a_stream_ends_when_its_capability_runs_out(serve_app):
    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: ALICE)
    a = await srv.register(await _channel_repo())
    # to the second, so at least two seconds from now and at most three
    soon = (datetime.now(UTC) + timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    await a.put_record(
        Capability.nsid,
        generate_tid(),
        Capability(subject=ALICE, actions=[ACTION_SUBSCRIBE], expires_at=soon),
    )

    async with serve_app(srv.app) as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={a.did}"
        async with websockets.connect(url) as ws:
            await _note(a, "in-time")
            assert (await _next_event(ws))["t"] == "#commit"
            await asyncio.sleep(3.2)
            await _note(a, "too-late")  # nothing touched the capability
            with pytest.raises(RepoError, match="RepoNotFound"):
                await _next_event(ws)


async def test_a_tunnel_stream_ends_when_the_capability_naming_its_address_runs_out(serve_app):
    """The stream's repo admits alice with no end, but the address is hers
    only by a capability in another repo, which runs out. Then the address
    names nobody, and the stream ends with no write to either record."""
    srv = await PeerServer.create(
        _peer(), identity_resolver=TunnelIdentityResolver(source_address=_arriving_from(WG_KEY))
    )
    a = await srv.register(await _channel_repo())
    b = await srv.register(await _channel_repo())
    await _admit(a, ALICE)  # no key: a admits alice, and names no address
    # to the second, so at least two seconds from now and at most three
    soon = (datetime.now(UTC) + timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    binding = Capability(
        subject=ALICE, actions=[ACTION_SUBSCRIBE], wg_public_key=WG_KEY, expires_at=soon
    )
    await b.put_record(Capability.nsid, generate_tid(), binding)

    async with serve_app(srv.app) as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={a.did}"
        async with websockets.connect(url) as ws:
            await _note(a, "in-time")
            assert (await _next_event(ws))["t"] == "#commit"
            await asyncio.sleep(3.2)
            await _note(a, "too-late")
            with pytest.raises(RepoError, match="RepoNotFound"):
                await _next_event(ws)


async def test_a_tunnel_stream_ends_when_the_repo_naming_its_address_runs_out(serve_app):
    """The capability that makes the address alice's never runs out, but the
    repo it sits in has a time to live. When that passes the address names
    nobody, reaped or not, and the stream ends; a new connection from the
    address is not admitted either."""
    srv = await PeerServer.create(
        _peer(), identity_resolver=TunnelIdentityResolver(source_address=_arriving_from(WG_KEY))
    )
    a = await srv.register(await _channel_repo())
    # wide enough that the setup below never reaches it
    b = await srv.register(await _channel_repo(), ttl=3.0)
    await _admit(a, ALICE)  # no key: a admits alice, and names no address
    binding = Capability(subject=ALICE, actions=[ACTION_SUBSCRIBE], wg_public_key=WG_KEY)
    await b.put_record(Capability.nsid, generate_tid(), binding)

    async with serve_app(srv.app) as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={a.did}"
        async with websockets.connect(url) as ws:
            await _note(a, "in-time")
            assert (await _next_event(ws))["t"] == "#commit"
            await asyncio.sleep(3.3)
            await _note(a, "too-late")
            with pytest.raises(RepoError, match="RepoNotFound"):
                await _next_event(ws)
        async with websockets.connect(url) as ws:
            with pytest.raises(RepoError, match="RepoNotFound"):
                await _next_event(ws)


async def test_a_tunnel_stream_ends_when_its_capability_goes_though_another_repo_admits_it(
    serve_app,
):
    """The reader is admitted to two repos on one interface, so revoking it
    in one leaves its key, and its tunnel, in place. The stream it opened
    on that one ends all the same."""
    srv = await PeerServer.create(
        _peer(), identity_resolver=TunnelIdentityResolver(source_address=_arriving_from(WG_KEY))
    )
    a = await srv.register(await _channel_repo())
    b = await srv.register(await _channel_repo())
    rkey = generate_tid()
    cap = Capability(subject=ALICE, actions=[ACTION_SUBSCRIBE], wg_public_key=WG_KEY)
    await a.put_record(Capability.nsid, rkey, cap)
    await _admit(b, ALICE, wg_key=WG_KEY)

    async with serve_app(srv.app) as port:
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={a.did}"
        async with websockets.connect(url) as ws:
            await _note(a, "first")
            assert (await _next_event(ws))["t"] == "#commit"
            await a.delete_record(Capability.nsid, rkey)
            await _note(a, "after")
            with pytest.raises(RepoError, match="RepoNotFound"):
                await _next_event(ws)
        assert (await _get(port, b.did)).status_code == 200  # and still reads the other repo


async def test_admitted_to_a_is_refused_b(serve_app):
    """Injected identity = Alice. Alice is admitted to A only. getRepo and the
    firehose both admit A and refuse B; a B-holder (Bob) would be admitted."""
    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: ALICE)
    a = await srv.register(await _channel_repo())  # gated by default
    b = await srv.register(await _channel_repo())
    await _admit(a, ALICE)
    await _admit(b, BOB)  # Bob holds B, Alice does not

    async with serve_app(srv.app) as port:
        # getRepo: A allowed, B refused
        assert (await _get(port, a.did)).status_code == 200
        rb = await _get(port, b.did)
        assert rb.status_code == 404
        assert rb.json()["error"] == "RepoNotFound"

        # firehose: B refuses with a RepoNotFound error frame (a gated repo a
        # stranger cannot read does not exist for them); A delivers its
        # commit (Alice, a live subscribe-holder, is admitted)
        with pytest.raises(RepoError, match="RepoNotFound"):
            await _first_frame(port, b.did)

        await a.put_record("com.example.note", "n", {"$type": "com.example.note", "text": "hi"})
        header, body = await _first_frame(port, a.did)
        assert header["t"] == "#commit" and body["repo"] == a.did


async def test_a_gated_primary_is_read_only_by_whom_its_own_records_admit(serve_app):
    """``public=False``: a caller admitted only to another hosted repo does
    not read the primary; one its own records admit does."""
    caller = {"did": BOB}
    srv = await PeerServer.create(
        _peer(), identity_resolver=lambda conn: caller["did"], public=False
    )
    other = await srv.register(await _channel_repo())
    await _admit(other, BOB)
    await srv.put_record(
        Capability.nsid, generate_tid(), Capability(subject=ALICE, actions=[ACTION_SUBSCRIBE])
    )

    async with serve_app(srv.app) as port:
        assert (await _get(port, other.did)).status_code == 200
        assert (await _get(port, PRIMARY_DID)).status_code == 404
        assert (await _get(port)).status_code == 404
        caller["did"] = ALICE
        assert (await _get(port, PRIMARY_DID)).status_code == 200
        assert (await _get(port)).status_code == 200
        assert (await _get(port, other.did)).status_code == 404


async def test_fail_closed_when_no_tunnel_identity(serve_app):
    """A caller the resolver cannot place (None) is refused every gated repo,
    but the public primary firehose stays open."""
    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: None)
    a = await srv.register(await _channel_repo())
    await _admit(a, ALICE)

    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 404  # gated: refused
        assert (await _get(port)).status_code == 200  # primary: public
        with pytest.raises(RepoError, match="RepoNotFound"):
            await _first_frame(port, a.did)


async def test_send_only_capability_does_not_confer_read(serve_app):
    """A 'send' grant (push intake) must not open the firehose."""
    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: ALICE)
    a = await srv.register(await _channel_repo())
    await _admit(a, ALICE, actions=(ACTION_SEND,))  # send, not subscribe

    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 404


async def test_a_server_with_no_doorman_refuses_every_gated_read(serve_app, caplog):
    """A server names no callers until the builder says how. Left unset, a
    gated repo refuses everyone, a caller with a live capability included,
    and the log says why, once. A public repo needs no caller and is read."""
    srv = await PeerServer.create(_peer())  # no identity_resolver
    a = await srv.register(await _channel_repo())
    await _admit(a, ALICE, wg_key=WG_KEY)

    async with serve_app(srv.app) as port:
        with caplog.at_level(logging.WARNING, logger="fastatp.peerserver"):
            assert (await _get(port, a.did)).status_code == 404
            assert (await _get(port, a.did)).status_code == 404
        assert (await _get(port)).status_code == 200  # the server's own repo is public

    said = [r.getMessage() for r in caplog.records if "names no callers" in r.getMessage()]
    assert len(said) == 1
    assert "identity_resolver=TunnelIdentityResolver()" in said[0]
    assert not [r for r in caplog.records if "behind a proxy" in r.getMessage()]


async def test_the_tunnel_doorman_is_handed_over_without_its_server(serve_app):
    """`identity_resolver=TunnelIdentityResolver()` is how a peer that admits
    over WireGuard asks for it: the server it is handed to is the one whose
    repos it reads. One resolver serves one server."""
    doorman = TunnelIdentityResolver(source_address=_arriving_from(WG_KEY))
    srv = await PeerServer.create(_peer(), identity_resolver=doorman)
    assert srv.identity_resolver is doorman
    a = await srv.register(await _channel_repo())
    await _admit(a, ALICE, wg_key=WG_KEY)

    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 200

    # a second server would be naming callers from the first one's grants
    with pytest.raises(ValueError, match="already serves another PeerServer"):
        await PeerServer.create(_peer(), identity_resolver=doorman)
    other = await PeerServer.create(_peer())
    with pytest.raises(ValueError, match="already serves another PeerServer"):
        other.identity_resolver = doorman
    # set on a server later, it is told the same way
    other.identity_resolver = TunnelIdentityResolver(source_address=_arriving_from(WG_KEY))
    b = await other.register(await _channel_repo())
    await _admit(b, ALICE, wg_key=WG_KEY)
    async with serve_app(other.app) as port:
        assert (await _get(port, b.did)).status_code == 200


async def test_tunnel_identity_resolver_maps_source_address(serve_app):
    """The tunnel resolver ties the source overlay address to Alice via A's
    signed capability: the address is derived from the granted key, never
    read from a record."""
    srv = await PeerServer.create(_peer())
    srv.identity_resolver = TunnelIdentityResolver(srv, source_address=_arriving_from(WG_KEY))
    a = await srv.register(await _channel_repo())
    b = await srv.register(await _channel_repo())
    await _admit(a, ALICE, wg_key=WG_KEY)  # Alice's key -> her address -> Alice, admitted to A

    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 200  # Alice admitted to A
        assert (await _get(port, b.did)).status_code == 404  # Alice not in B


async def test_a_did_web_grantee_admitted_through_the_reconciler_is_named_at_the_door(serve_app):
    """The helper writes the same record the tutorial writes by hand: the
    grantee's key, read from its DID document, is in the capability, so the
    doorman derives the address the kernel admitted and names the caller.
    (Before 0.3 the helper left the key out, and a did:web grantee was
    admitted by the kernel and refused at the door.)"""
    from fastatp import build_did_document
    from fastatp.authz import MemoryWireGuardInterface, WireGuardReconciler, build_wireguard_service

    bob = "did:web:bob.example"
    bob_doc = build_did_document(
        did=bob,
        signing_key=crypto.generate_keypair("k256").public_key(),
        extra_services=[build_wireguard_service(WG_KEY)],
    )

    async def resolver(did: str):
        return bob_doc if did == bob else None

    srv = await PeerServer.create(_peer())
    srv.identity_resolver = TunnelIdentityResolver(srv, source_address=_arriving_from(WG_KEY))
    channel = await srv.register(await _channel_repo())
    interface = MemoryWireGuardInterface()
    await WireGuardReconciler(channel, interface, resolver).grant(bob)
    assert WG_KEY in interface.peers()  # the kernel admits bob's key...

    async with serve_app(srv.app) as port:
        assert (await _get(port, channel.did)).status_code == 200  # ...and the door names him


async def test_proxy_warning_on_unidentifiable_loopback_read(serve_app, caplog):
    """A gated read that can't be tied to a tunnel identity, from loopback, logs
    a loud proxy-misconfiguration diagnosis (once)."""
    # the tunnel doorman, reading the real client address: loopback
    srv = await PeerServer.create(_peer(), identity_resolver=TunnelIdentityResolver())
    a = await srv.register(await _channel_repo())
    await _admit(a, ALICE, wg_key=WG_KEY)  # Alice's derived address is on the overlay, not loopback

    async with serve_app(srv.app) as port:
        with caplog.at_level(logging.WARNING, logger="fastatp.peerserver"):
            assert (await _get(port, a.did)).status_code == 404
            # a second refused read must not re-warn for the same source
            assert (await _get(port, a.did)).status_code == 404

    warnings = [r for r in caplog.records if "behind a proxy" in r.getMessage()]
    assert len(warnings) == 1
    assert "loopback source" in warnings[0].getMessage()


async def test_a_refused_gated_repo_is_indistinguishable_from_an_absent_one(serve_app):
    """Every single-repo sync route and the firehose answer a stranger the
    same way for a gated repo they may not read as for a DID this server
    does not host: RepoNotFound, same status, same body. Existence is never
    leaked by the status code."""
    from fastatp.server.peer_server import (
        GET_BLOB_PATH,
        GET_LATEST_COMMIT_PATH,
        GET_RECORD_PATH,
        LIST_BLOBS_PATH,
    )

    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: ALICE)
    gated = await srv.register(await _channel_repo())
    await _admit(gated, BOB)  # Alice is not admitted
    absent = "did:web:nobody.example"
    routes = [
        (GET_REPO_PATH, {}),
        (GET_LATEST_COMMIT_PATH, {}),
        (GET_RECORD_PATH, {"collection": "com.example.note", "rkey": "n"}),
        (GET_BLOB_PATH, {"cid": "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"}),
        (LIST_BLOBS_PATH, {}),
    ]
    async with serve_app(srv.app) as port, httpx.AsyncClient() as client:
        for path, extra in routes:
            answers = []
            for did in (gated.did, absent):
                r = await client.get(f"http://127.0.0.1:{port}{path}", params={"did": did, **extra})
                # the whole payload, with the only thing that may differ — the
                # DID the caller asked about — normalized away
                body = json.loads(r.text.replace(json.dumps(did)[1:-1], "<did>"))
                answers.append((r.status_code, body))
            assert answers[0] == answers[1], path
            assert answers[0][1]["error"] == "RepoNotFound", path
        for did in (gated.did, absent):
            with pytest.raises(RepoError, match="RepoNotFound"):
                await _first_frame(port, did)


# --- the lookup seam: a builder's cache in front of the walk -----------------------


async def _gated_with_alice(lookup):
    """A server whose doorman consults ``lookup`` first; Alice is admitted to
    repo A by her key, and repo B admits nobody."""
    srv = await PeerServer.create(_peer())
    srv.identity_resolver = TunnelIdentityResolver(
        srv, source_address=_arriving_from(WG_KEY), lookup=lookup
    )
    a = await srv.register(await _channel_repo())
    b = await srv.register(await _channel_repo())
    await _admit(a, ALICE, wg_key=WG_KEY)
    return srv, a, b


async def test_a_lookup_hit_skips_the_walk(serve_app):
    calls = []

    def lookup(address):
        calls.append(address)
        return (ALICE, a.did)

    srv, a, _b = await _gated_with_alice(lookup)

    def never_walk():
        raise AssertionError("the walk ran on a confirmed hit")

    srv._ip_to_did = never_walk  # type: ignore[method-assign]
    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 200
    assert calls == [overlay_address(WG_KEY)]


async def test_a_lookup_miss_falls_back_to_the_walk(serve_app):
    async def lookup(address):  # async is fine too
        return None

    srv, a, b = await _gated_with_alice(lookup)
    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 200  # the walk found her
        assert (await _get(port, b.did)).status_code == 404


async def test_a_stale_hit_naming_a_revoked_capability_cannot_admit(serve_app):
    """The cache still says Alice; the repo no longer does. The hit fails
    confirmation, the walk finds nothing, and the door stays shut."""
    srv, a, _b = await _gated_with_alice(lambda address: (ALICE, a.did))
    from fastatp.authz.capability import live_capabilities

    rkey, _cap = live_capabilities(a.repo)[ALICE]
    await a.delete_record(Capability.nsid, rkey)  # the owner revokes
    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 404


async def test_a_stale_hit_after_a_key_rotation_cannot_admit_the_old_key(serve_app):
    """Alice re-granted with a new key: the cache still maps her OLD address
    to her. Whoever still holds the old key is a stranger at the door."""
    new_key = base64.b64encode(bytes(range(32, 64))).decode()
    stale = {overlay_address(WG_KEY): (ALICE, None)}  # filled in below

    def lookup(address):
        hit = stale.get(address)
        return (hit[0], a.did) if hit else None

    srv, a, _b = await _gated_with_alice(lookup)
    from fastatp.authz.capability import live_capabilities

    rkey, _cap = live_capabilities(a.repo)[ALICE]
    await a.delete_record(Capability.nsid, rkey)
    await _admit(a, ALICE, wg_key=new_key)  # rotated: the record names the new key

    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 404  # arriving from the old address
    srv.identity_resolver = TunnelIdentityResolver(
        srv, source_address=_arriving_from(new_key), lookup=lookup
    )
    async with serve_app(srv.app) as port:
        assert (await _get(port, a.did)).status_code == 200  # cache miss, the walk finds her


async def test_a_wrong_hit_naming_another_repo_is_just_a_miss(serve_app):
    srv, a, b = await _gated_with_alice(lambda address: (ALICE, b.did))  # B never granted her
    async with serve_app(srv.app) as port:
        assert (await _get(port, b.did)).status_code == 404
        assert (await _get(port, a.did)).status_code == 200  # the walk still finds the truth


# --- the builder hears who was turned away (ADR 0010) --------------------------------


async def _told(told: list, count: int) -> None:
    """Wait for the doorman's notifications, which run after the answer."""
    for _ in range(200):
        if len(told) >= count:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"told of {len(told)} refused reads, expected {count}")


async def test_the_builder_is_told_of_a_refused_read_and_the_answer_is_the_same(serve_app):
    from fastatp import hooks

    who: dict[str, str | None] = {"caller": ALICE}
    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: who["caller"])
    gated = await srv.register(await _channel_repo())
    await _admit(gated, BOB)  # Alice is not admitted
    told: list[hooks.RefusedRead] = []

    async with serve_app(srv.app) as port:
        before = await _get(port, gated.did)

        @srv.on_refused_read
        async def turned_away(read):
            told.append(read)

        # a known caller the repo grants nothing
        after = await _get(port, gated.did)
        await _told(told, 1)
        assert told[0] == hooks.RefusedRead(gated.did, ALICE, "not-admitted")
        # the wire says what it said with no handler
        assert (after.status_code, after.text) == (before.status_code, before.text)

        # a connection that names nobody
        who["caller"] = None
        assert (await _get(port, gated.did)).status_code == 404
        await _told(told, 2)
        assert told[1] == hooks.RefusedRead(gated.did, None, "no-identity")

        # the firehose is a read too
        with pytest.raises(RepoError, match="RepoNotFound"):
            await _first_frame(port, gated.did)
        await _told(told, 3)
        assert told[2].repo == gated.did

        # an admitted caller, a public repo and an absent DID are not refusals
        who["caller"] = BOB
        assert (await _get(port, gated.did)).status_code == 200
        assert (await _get(port)).status_code == 200
        assert (await _get(port, "did:web:nobody.example")).status_code == 404
        await asyncio.sleep(0.05)
        assert len(told) == 3


async def test_a_refused_read_handler_that_raises_changes_nothing(serve_app, caplog):
    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: ALICE)
    gated = await srv.register(await _channel_repo())
    called = asyncio.Event()

    @srv.on_refused_read
    def broken(read):  # a plain function works
        called.set()
        raise RuntimeError("the builder's bug")

    async with serve_app(srv.app) as port:
        with caplog.at_level(logging.ERROR, logger="fastatp.hooks"):
            assert (await _get(port, gated.did)).status_code == 404
            await asyncio.wait_for(called.wait(), 5)
            await asyncio.sleep(0.05)
    assert "on_refused_read handler raised" in caplog.text


async def test_refused_read_notifications_are_bounded(serve_app, caplog):
    """A handler that never returns cannot make the server grow: past the
    cap a refused read is not reported, and the server says so once."""
    from fastatp.server import peer_server

    srv = await PeerServer.create(_peer(), identity_resolver=lambda conn: ALICE)
    gated = await srv.register(await _channel_repo())
    started = 0
    stuck = asyncio.Event()

    @srv.on_refused_read
    async def never_returns(read):
        nonlocal started
        started += 1
        await stuck.wait()

    cap = 3
    original, peer_server._TELLING_MAX = peer_server._TELLING_MAX, cap
    try:
        async with serve_app(srv.app) as port:
            with caplog.at_level(logging.WARNING, logger="fastatp.peerserver"):
                for _ in range(cap + 2):
                    assert (await _get(port, gated.did)).status_code == 404
                for _ in range(500):
                    if started == cap:
                        break
                    await asyncio.sleep(0.01)
            assert started == cap
            assert len(srv._telling) == cap
            assert caplog.text.count("are not reported until some finish") == 1
            stuck.set()
            for _ in range(200):
                if not srv._telling:
                    break
                await asyncio.sleep(0.01)
            # room again: the next refusal is reported
            assert (await _get(port, gated.did)).status_code == 404
            for _ in range(200):
                if started == cap + 1:
                    break
                await asyncio.sleep(0.01)
            assert started == cap + 1
    finally:
        stuck.set()
        peer_server._TELLING_MAX = original
