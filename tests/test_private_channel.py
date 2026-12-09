"""open_private_channel + attest (producer mechanism).

An ephemeral did:key channel admits exactly its one issuer (the doorman lets
that peer in and refuses everyone else), the reply lives only in the channel
repo, and a signed attestation — under the tool's stable DID — points at it.
The channel expires per its TTL.

Doorman identity on loopback is simulated by an injected resolver that reads a
``?as=<did>`` query param (standing in for WireGuard cryptokey routing, which
gives each peer a distinct source tunnel IP that loopback cannot)."""

import asyncio
from collections.abc import Awaitable
from datetime import UTC
from typing import cast

import pytest
import websockets

from fastatp import Peer, PeerServer, crypto
from fastatp.authz import MemoryWireGuardInterface
from fastatp.authz.attestation import Attestation
from fastatp.authz.capability import ACTION_SUBSCRIBE, live_capabilities
from fastatp.authz.wireguard import generate_wireguard_keypair, overlay_address
from fastatp.exceptions import RepoError
from fastatp.peerapp import PeerApp
from fastatp.repo.sync import decode_frame
from fastatp.server.peer_server import FIREHOSE_PATH

TOOL_DID = "did:web:tool.example"


def _as_resolver(conn):
    # simulate cryptokey routing: this connection's identity is whatever DID it
    # claims via ?as= (in real WG this is the unspoofable source tunnel IP)
    return conn.query_params.get("as")


async def _tool_app():
    key = crypto.generate_keypair("k256")
    server = await PeerServer.create(
        Peer(did=TOOL_DID, signing_key=key), identity_resolver=_as_resolver
    )
    return PeerApp(server, wg_interface=MemoryWireGuardInterface()), server, key


def _issuer():
    key = crypto.generate_keypair("k256")
    did = crypto.encode_did_key(key.public_key())
    _priv, wg = generate_wireguard_keypair()
    return did, wg


async def _open(app, issuer_did, issuer_wg, *, ttl=60):
    return await app.open_private_channel(
        issuer_did,
        issuer_wg_public_key=issuer_wg,
        endpoint_host="tool.example:51820",
        ttl=ttl,
    )


async def test_channel_admits_only_its_issuer(serve_app):
    app, server, _key = await _tool_app()
    issuer_did, issuer_wg = _issuer()
    channel = await _open(app, issuer_did, issuer_wg)

    # a live subscribe capability for the issuer lives in the CHANNEL repo
    caps = live_capabilities(channel.handle.repo)
    assert issuer_did in caps
    assert ACTION_SUBSCRIBE in caps[issuer_did][1].actions
    assert channel.did in server.hosts()  # gated repo is hosted

    await channel.put_record("com.x.reply", "r", {"$type": "com.x.reply", "text": "secret"})

    async with serve_app(server.app) as port:
        base = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={channel.did}&cursor=0"
        # the issuer is admitted and reads the private reply (skipping the
        # #identity/#account announcement frames)
        async with websockets.connect(f"{base}&as={issuer_did}") as ws:
            for _ in range(8):
                # the server only sends binary frames on this socket
                header, body = decode_frame(
                    await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
                )
                if header["t"] == "#commit":
                    break
            assert header["t"] == "#commit"
            assert body["repo"] == channel.did
        # anyone else is refused by the doorman
        with pytest.raises(RepoError, match="RepoNotFound"):
            async with websockets.connect(f"{base}&as=did:key:zIntruder") as ws2:
                decode_frame(await asyncio.wait_for(cast("Awaitable[bytes]", ws2.recv()), 5.0))


async def test_a_subscriber_that_has_connected_hears_the_next_commit(serve_app):
    """The server joins a subscriber to the firehose before it answers the
    handshake, however long its doorman takes. Joining after it left a
    moment in which a follower was connected and a record written then
    passed it by: a call whose reply never came."""

    async def slow(conn):
        await asyncio.sleep(0.2)
        return conn.query_params.get("as")

    key = crypto.generate_keypair("k256")
    server = await PeerServer.create(Peer(did=TOOL_DID, signing_key=key), identity_resolver=slow)
    app = PeerApp(server, wg_interface=MemoryWireGuardInterface())
    issuer_did, issuer_wg = _issuer()
    channel = await _open(app, issuer_did, issuer_wg)

    async with serve_app(server.app) as port:
        # no cursor: only what is written from here on
        url = f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?did={channel.did}&as={issuer_did}"
        async with websockets.connect(url) as ws:
            # written the moment the handshake is over
            written = await channel.put_record("com.x.reply", "r", {"$type": "com.x.reply"})
            assert written is not None
            for _ in range(8):
                header, body = decode_frame(
                    await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
                )
                if header["t"] == "#commit":
                    break
            assert (header["t"], body["seq"]) == ("#commit", written.seq)
    await app.aclose()


async def test_an_app_with_no_interface_opens_and_follows_no_private_channel():
    """A private channel is reached through a WireGuard interface. An app
    given none refuses, before anything is made: it does not make an
    interface up and attest to a key nobody can reach. An in-process setup
    passes MemoryWireGuardInterface() itself, as every other test here does."""
    from fastatp.authz.attestation import build_attestation
    from fastatp.exceptions import EnforcementError
    from fastatp.peerapp import Envelope

    key = crypto.generate_keypair("k256")
    server = await PeerServer.create(Peer(did=TOOL_DID, signing_key=key))
    app = PeerApp(server)
    issuer_did, issuer_wg = _issuer()
    hosted = set(server.hosts())

    with pytest.raises(EnforcementError, match="pass wg_interface to PeerApp"):
        app.wg_public_key()
    with pytest.raises(EnforcementError, match="pass wg_interface to PeerApp"):
        await _open(app, issuer_did, issuer_wg)
    # told a key and given no interface: still nothing to reach it through
    _priv, told = generate_wireguard_keypair()
    with pytest.raises(EnforcementError, match="pass wg_interface to PeerApp"):
        await _open(PeerApp(server, wg_public_key=told), issuer_did, issuer_wg)
    with pytest.raises(EnforcementError, match="pass wg_interface to PeerApp"):
        await app.reply_private(cast("Envelope", None), {"$type": "com.example.reply"})
    attestation = build_attestation(
        context_id="ctx",
        ephemeral_did=issuer_did,
        wg_public_key=issuer_wg,
        expires_at="2999-01-01T00:00:00Z",
        host="x:1",
    )
    with pytest.raises(EnforcementError, match="pass wg_interface to PeerApp"):
        await app.follow_attested(attestation)
    assert set(server.hosts()) == hosted  # no channel repo was made on the way
    await app.aclose()

    # a reconciler's interface is the app's, as before
    from fastatp.authz import WireGuardReconciler

    interface = MemoryWireGuardInterface()
    with_reconciler = PeerApp(server, WireGuardReconciler(server, interface, None))
    assert with_reconciler.wg_public_key() == interface.public_key()
    await with_reconciler.aclose()


async def test_a_channel_is_reached_through_its_hosts_interface_key():
    """ADR 0012: a channel has a signing key and no WireGuard key. What its
    attestation points at is the key the host's interface really holds."""
    from fastatp.exceptions import EnforcementError

    key = crypto.generate_keypair("k256")
    server = await PeerServer.create(Peer(did=TOOL_DID, signing_key=key))
    _priv, host_wg = generate_wireguard_keypair()
    interface = MemoryWireGuardInterface(public_key=host_wg)
    app = PeerApp(server, wg_interface=interface)
    issuer_did, issuer_wg = _issuer()

    channel = await _open(app, issuer_did, issuer_wg)
    assert channel.wg_public_key == host_wg == app.wg_public_key()
    assert channel.tunnel_ip == overlay_address(host_wg)
    # nothing private is made, kept or shown
    assert channel.wg_private_key == ""
    assert "wg_private_key" not in repr(channel)
    # the issuer is on the interface, and the host's own key is not a peer
    assert set(interface.peers()) == {issuer_wg}

    # an app told its key says that one, whatever its interface says
    _priv, told = generate_wireguard_keypair()
    assert PeerApp(server, wg_interface=interface, wg_public_key=told).wg_public_key() == told

    # an interface that cannot say its key, and an app that was not told:
    # no channel, and nothing was made on the way to finding out
    class Silent:
        def __init__(self) -> None:
            self.held: dict[str, str] = {}

        def peers(self) -> dict[str, str]:
            return dict(self.held)

        def add_peer(self, public_key: str, allowed_ips: str) -> None:
            self.held[public_key] = allowed_ips

        def remove_peer(self, public_key: str) -> None:
            self.held.pop(public_key, None)

    silent = Silent()
    hosted = set(server.hosts())
    with pytest.raises(EnforcementError, match="pass wg_public_key to PeerApp"):
        await _open(PeerApp(server, wg_interface=silent), issuer_did, issuer_wg)
    assert set(server.hosts()) == hosted
    assert silent.held == {}
    # told the key, the same interface serves
    spoken = PeerApp(server, wg_interface=silent, wg_public_key=host_wg)
    assert (await _open(spoken, issuer_did, issuer_wg)).wg_public_key == host_wg
    # what is not a key is refused when it is given, not at the first channel
    with pytest.raises(EnforcementError, match="not a valid WireGuard key"):
        PeerApp(server, wg_interface=silent, wg_public_key="not a key")


async def test_an_open_channels_counterpart_stays_through_a_reconcile():
    """The capability that explains a channel counterpart's key is in the
    channel's repo, not the app's own, so the app's reconciler would take
    the key off on its next pass. It is kept while a channel needs it."""
    from fastatp.authz import WireGuardReconciler

    key = crypto.generate_keypair("k256")
    server = await PeerServer.create(Peer(did=TOOL_DID, signing_key=key))
    interface = MemoryWireGuardInterface()
    reconciler = WireGuardReconciler(server, interface, resolver=None)
    app = PeerApp(server, reconciler=reconciler)
    issuer_did, issuer_wg = _issuer()

    channel = await _open(app, issuer_did, issuer_wg)
    other = await _open(app, issuer_did, issuer_wg)
    await reconciler.reconcile()
    assert set(interface.peers()) == {issuer_wg}

    # closing one channel leaves the key the other still needs...
    await channel.close()
    await reconciler.reconcile()
    assert set(interface.peers()) == {issuer_wg}
    # ...and closing the last takes it off, and the pin with it
    await other.close()
    assert interface.peers() == {}
    assert issuer_wg not in reconciler.pinned_pubkeys

    # a channel left to end at its TTL stops being held then: the next
    # reconcile takes the key off
    await _open(app, issuer_did, issuer_wg, ttl=0.05)
    await reconciler.reconcile()
    assert set(interface.peers()) == {issuer_wg}
    await asyncio.sleep(0.15)
    await reconciler.reconcile()
    assert interface.peers() == {}

    # a key the operator pinned is the operator's: a channel never unpins it
    reconciler.pinned_pubkeys.add(issuer_wg)
    await (await _open(app, issuer_did, issuer_wg)).close()
    assert issuer_wg in reconciler.pinned_pubkeys
    assert set(interface.peers()) == {issuer_wg}
    await app.aclose()


async def test_did_key_issuer_requires_coordinates():
    app, _server, _key = await _tool_app()
    issuer_did, _wg = _issuer()
    with pytest.raises(ValueError, match="admitted by public key"):
        await app.open_private_channel(issuer_did, ttl=60)


async def test_attest_posts_signed_attestation_under_stable_did():
    from fastatp import build_did_document

    app, server, key = await _tool_app()
    issuer_did, issuer_wg = _issuer()
    channel = await _open(app, issuer_did, issuer_wg)

    att = await app.attest(channel, "ctx-42")
    assert isinstance(att, Attestation)
    assert att.context_id == "ctx-42"
    assert att.ephemeral_did == channel.did
    assert att.peer_info().tunnel_ip == channel.tunnel_ip == overlay_address(channel.wg_public_key)

    # the attestation is in the tool's public repo, signed by the tool's DID
    records = server.repo.list_records(Attestation.nsid)
    assert len(records) == 1
    rkey, _cid = records[0]
    proof = server.repo.prove(Attestation.nsid, rkey)

    doc = build_did_document(did=TOOL_DID, signing_key=key.public_key())

    async def resolver(did):
        return doc if did == TOOL_DID else None

    recovered = await Peer(resolver=resolver).verify(proof, expected_signer=TOOL_DID)
    assert isinstance(recovered, Attestation)
    assert recovered.context_id == "ctx-42"


async def test_channel_expires_and_becomes_unroutable():
    from datetime import datetime, timedelta

    app, server, _key = await _tool_app()
    issuer_did, issuer_wg = _issuer()
    channel = await _open(app, issuer_did, issuer_wg, ttl=3600)
    assert channel.did in server.hosts()

    channel.handle._host.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert await server.reap_expired() == [channel.did]
    assert server._resolve_host(channel.did) is None
