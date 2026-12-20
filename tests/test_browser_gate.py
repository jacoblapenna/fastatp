"""The browser admission gate.

A single-use signed nonce challenge resolves a browser pen to a DID through
the live delegation chain; the doorman's membership check is unchanged. The
required gate tests: an admitted pen subscribes; a severed pen is refused at
its next connect; a replayed nonce is refused; no identity is refused.
"""

import asyncio
import base64
import time
from collections.abc import Awaitable
from typing import cast
from urllib.parse import urlencode

import httpx
import pytest
import websockets
from starlette.requests import HTTPConnection

from fastatp import Peer, PeerServer, crypto
from fastatp.authz.capability import Capability
from fastatp.authz.delegation import Delegation
from fastatp.exceptions import RepoError
from fastatp.repo.repo import Repo
from fastatp.repo.sync import decode_frame
from fastatp.server.browser_gate import (
    CHALLENGE_LABEL,
    CHALLENGE_PATH,
    MAX_NONCE_LEN,
    BrowserGate,
    challenge_message,
    compose_caller_resolvers,
)
from fastatp.server.peer_server import FIREHOSE_PATH, GET_REPO_PATH
from fastatp.tid import generate_tid

ROOT = "did:web:user.shelf.example:aaaabbbbccccddddeeeeffffgggghhhh"


async def _server_with_gate() -> tuple[PeerServer, BrowserGate]:
    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did="did:web:builder.example", signing_key=key))
    gate = BrowserGate(ttl=5.0)
    gate.install(srv)
    return srv, gate


def _pen() -> tuple[object, str]:
    key = crypto.generate_keypair("p256")  # browser pens are p256
    return key, crypto.encode_did_key(key.public_key())


async def _user_repo(srv: PeerServer, *, subject: str = ROOT):
    """Host ROOT's gated repo, holding its own subscribe capability."""
    repo = await Repo.create(ROOT, crypto.generate_keypair("k256"))
    handle = await srv.register(repo)  # gated by default
    await handle.put_record(
        Capability.nsid, generate_tid(), Capability(subject=subject, actions=["subscribe"])
    )
    return handle


async def _delegate(handle, pen_did: str) -> str:
    rkey = generate_tid()
    await handle.put_record(Delegation.nsid, rkey, Delegation(issuer=ROOT, subject=pen_did))
    return rkey


async def _nonce(port: int) -> str:
    async with httpx.AsyncClient() as client:
        response = await client.get(f"http://127.0.0.1:{port}{CHALLENGE_PATH}")
        assert response.status_code == 200
        return response.json()["nonce"]


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _sign(pen_key, nonce: str, *, repo_did: str = ROOT) -> str:
    """The knock, as the bundle's ``sign_challenge(pen, nonce, repo_did)`` makes it."""
    return _b64url(crypto.sign_message(pen_key, challenge_message(repo_did, nonce)))


def _params(pen_did: str, nonce: str, sig: str, *, iss: str | None = ROOT) -> dict[str, str]:
    params = {"pen": pen_did, "nonce": nonce, "sig": sig}
    if iss is not None:
        params["iss"] = iss
    return params


async def _subscribe_first_frame(port: int, did: str, extra: dict[str, str]):
    """First #commit frame (skipping the #identity/#account announcements)."""
    query = urlencode({"did": did, "cursor": 0, **extra})
    async with websockets.connect(f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?{query}") as ws:
        for _ in range(8):
            header, body = decode_frame(
                await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
            )
            if header.get("t") == "#commit":
                return header, body
        raise AssertionError("no #commit frame within 8 frames")


async def _get_repo(port: int, did: str, extra: dict[str, str]) -> httpx.Response:
    async with httpx.AsyncClient() as client:
        return await client.get(
            f"http://127.0.0.1:{port}{GET_REPO_PATH}", params={"did": did, **extra}
        )


# --- the required gate tests ----------------------------------------------------


async def test_admitted_pen_subscribes_and_severed_pen_is_refused(serve_app):
    """The full loop: delegated pen passes the challenge and receives frames;
    after its delegation record is DELETED, the same pen with a fresh, valid
    challenge is refused at its next connect — absence is revocation."""
    srv, _gate = await _server_with_gate()
    handle = await _user_repo(srv)
    pen_key, pen_did = _pen()
    rkey = await _delegate(handle, pen_did)
    await handle.put_record("com.example.note", "n", {"$type": "com.example.note", "text": "hi"})

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        header, body = await _subscribe_first_frame(
            port, ROOT, _params(pen_did, nonce, _sign(pen_key, nonce))
        )
        assert header["t"] == "#commit" and body["repo"] == ROOT

        await handle.delete_record(Delegation.nsid, rkey)  # sever: the revocation act
        nonce = await _nonce(port)  # fresh, valid challenge — chain is what fails
        with pytest.raises(RepoError, match="RepoNotFound"):
            await _subscribe_first_frame(port, ROOT, _params(pen_did, nonce, _sign(pen_key, nonce)))


async def test_a_stream_open_when_its_pen_is_severed_gets_no_frame_after_it(serve_app):
    """The capability still names ROOT, but the pen that opened the stream
    no longer speaks for ROOT, so the stream ends with the refusal."""
    srv, _gate = await _server_with_gate()
    handle = await _user_repo(srv)
    pen_key, pen_did = _pen()
    rkey = await _delegate(handle, pen_did)

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        query = urlencode({"did": ROOT, **_params(pen_did, nonce, _sign(pen_key, nonce))})
        async with websockets.connect(f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?{query}") as ws:

            async def next_event() -> dict:
                for _ in range(8):
                    header, _body = decode_frame(
                        await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
                    )
                    if header.get("t") not in ("#identity", "#account"):
                        return header
                raise AssertionError("no event within 8 frames")

            await handle.put_record(
                "com.example.note", "n", {"$type": "com.example.note", "text": "hi"}
            )
            assert (await next_event())["t"] == "#commit"
            await handle.delete_record(Delegation.nsid, rkey)
            with pytest.raises(RepoError, match="RepoNotFound"):
                await next_event()


async def test_a_chain_read_from_repos_not_hosted_here_is_walked_again_each_frame(serve_app):
    """A gate given its own source of delegations reads repos the server
    does not host, whose changes the server never hears of. A stream its pen
    opened ends at the next frame after the delegation goes all the same."""
    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did="did:web:builder.example", signing_key=key))
    elsewhere = await Repo.create(ROOT, crypto.generate_keypair("k256"))
    gate = BrowserGate(lambda did: elsewhere if did == ROOT else None, ttl=5.0)
    gate.install(srv)
    handle = await _user_repo(srv)
    pen_key, pen_did = _pen()
    rkey = generate_tid()
    await elsewhere.put_record(Delegation.nsid, rkey, Delegation(issuer=ROOT, subject=pen_did))

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        query = urlencode({"did": ROOT, **_params(pen_did, nonce, _sign(pen_key, nonce))})
        async with websockets.connect(f"ws://127.0.0.1:{port}{FIREHOSE_PATH}?{query}") as ws:

            async def next_event() -> dict:
                for _ in range(8):
                    header, _body = decode_frame(
                        await asyncio.wait_for(cast("Awaitable[bytes]", ws.recv()), 5.0)
                    )
                    if header.get("t") not in ("#identity", "#account"):
                        return header
                raise AssertionError("no event within 8 frames")

            note = {"$type": "com.example.note", "text": "hi"}
            await handle.put_record("com.example.note", "a", note)
            assert (await next_event())["t"] == "#commit"
            await elsewhere.delete_record(Delegation.nsid, rkey)  # the server hears nothing
            await handle.put_record("com.example.note", "b", note)
            with pytest.raises(RepoError, match="RepoNotFound"):
                await next_event()


async def test_replayed_nonce_is_refused(serve_app):
    srv, _gate = await _server_with_gate()
    handle = await _user_repo(srv)
    pen_key, pen_did = _pen()
    await _delegate(handle, pen_did)

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        sig = _sign(pen_key, nonce)
        assert (await _get_repo(port, ROOT, _params(pen_did, nonce, sig))).status_code == 200
        replay = await _get_repo(port, ROOT, _params(pen_did, nonce, sig))
        assert replay.status_code == 404
        assert replay.json()["error"] == "RepoNotFound"


async def test_no_identity_is_refused_and_bad_signature_burns_the_nonce(serve_app):
    srv, _gate = await _server_with_gate()
    await _user_repo(srv)
    pen_key, pen_did = _pen()
    other_key, _ = _pen()

    async with serve_app(srv.app) as port:
        # no challenge params at all → the doorman sees no identity
        assert (await _get_repo(port, ROOT, {})).status_code == 404
        # signature by the wrong key → refused, and the nonce is consumed
        nonce = await _nonce(port)
        forged = _params(pen_did, nonce, _sign(other_key, nonce))
        assert (await _get_repo(port, ROOT, forged)).status_code == 404
        honest = _params(pen_did, nonce, _sign(pen_key, nonce))
        assert (await _get_repo(port, ROOT, honest)).status_code == 404  # burned


async def test_undelegated_pen_is_refused_even_with_valid_challenge(serve_app):
    srv, _gate = await _server_with_gate()
    await _user_repo(srv)  # no delegation for this pen
    pen_key, pen_did = _pen()

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        response = await _get_repo(port, ROOT, _params(pen_did, nonce, _sign(pen_key, nonce)))
        assert response.status_code == 404


async def test_documentless_pen_speaks_for_itself(serve_app):
    """With ``iss`` omitted the pen IS the caller: a did:key holding its own
    capability needs no delegation chain (by-key grants compose)."""
    srv, _gate = await _server_with_gate()
    pen_key, pen_did = _pen()
    await _user_repo(srv, subject=pen_did)  # capability granted directly to the pen

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        params = _params(pen_did, nonce, _sign(pen_key, nonce), iss=None)
        assert (await _get_repo(port, ROOT, params)).status_code == 200


async def test_challenge_route_is_opt_in(serve_app):
    """A PeerServer without an installed gate serves no challenge route and
    keeps refusing browser-shaped presentations (nothing resolves them)."""
    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did="did:web:builder.example", signing_key=key))

    async with serve_app(srv.app) as port, httpx.AsyncClient() as client:
        assert (await client.get(f"http://127.0.0.1:{port}{CHALLENGE_PATH}")).status_code == 404


async def test_signature_is_bound_to_the_requested_repo(serve_app):
    """A knock names the repo it wants. The bare nonce (the 0.2 message) and a
    signature made for another repo's DID both fail against this repo."""
    srv, _gate = await _server_with_gate()
    handle = await _user_repo(srv)
    pen_key, pen_did = _pen()
    await _delegate(handle, pen_did)

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        bare = _b64url(crypto.sign_message(pen_key, nonce.encode("ascii")))
        assert (await _get_repo(port, ROOT, _params(pen_did, nonce, bare))).status_code == 404
        nonce = await _nonce(port)
        elsewhere = _sign(pen_key, nonce, repo_did="did:web:other.example:x")
        assert (await _get_repo(port, ROOT, _params(pen_did, nonce, elsewhere))).status_code == 404
        nonce = await _nonce(port)
        honest = _params(pen_did, nonce, _sign(pen_key, nonce))
        assert (await _get_repo(port, ROOT, honest)).status_code == 200


async def test_a_knock_for_an_unhosted_did_still_burns_its_nonce(serve_app):
    """The caller is resolved BEFORE the host is looked up, so a stranger
    probing DIDs runs the same checks whether or not the repo exists: the
    nonce is spent either way, and the answer is RepoNotFound either way."""
    srv, _gate = await _server_with_gate()
    handle = await _user_repo(srv)
    pen_key, pen_did = _pen()
    await _delegate(handle, pen_did)
    absent = "did:web:nobody.example"

    async with serve_app(srv.app) as port:
        nonce = await _nonce(port)
        elsewhere = _params(pen_did, nonce, _sign(pen_key, nonce, repo_did=absent))
        probe = await _get_repo(port, absent, elsewhere)
        assert probe.status_code == 404 and probe.json()["error"] == "RepoNotFound"
        # the same nonce, now for the repo this pen IS admitted to: already spent
        reuse = await _get_repo(port, ROOT, _params(pen_did, nonce, _sign(pen_key, nonce)))
        assert reuse.status_code == 404 and reuse.json()["error"] == "RepoNotFound"
        nonce = await _nonce(port)
        fresh = _params(pen_did, nonce, _sign(pen_key, nonce))
        assert (await _get_repo(port, ROOT, fresh)).status_code == 200


async def test_list_repos_resolves_a_knock_once_and_lists_what_the_pen_holds(serve_app):
    """A knock is single-use. listRepos resolves the caller once for the whole
    listing (not per repo, which would spend the nonce on the first), then
    applies the capability rule per repo: the pen sees every gated repo its
    identity is admitted to, naming its own root as ``did``."""
    from fastatp.server.peer_server import LIST_REPOS_PATH

    srv, _gate = await _server_with_gate()
    handle = await _user_repo(srv)
    other = await srv.register(
        await Repo.create("did:web:other.example:x", crypto.generate_keypair("k256"))
    )
    await other.put_record(
        Capability.nsid, generate_tid(), Capability(subject=ROOT, actions=["subscribe"])
    )
    hidden = await srv.register(
        await Repo.create("did:web:hidden.example:x", crypto.generate_keypair("k256"))
    )
    pen_key, pen_did = _pen()
    await _delegate(handle, pen_did)

    async with serve_app(srv.app) as port, httpx.AsyncClient() as client:
        anonymous = await client.get(f"http://127.0.0.1:{port}{LIST_REPOS_PATH}")
        assert [r["did"] for r in anonymous.json()["repos"]] == ["did:web:builder.example"]
        nonce = await _nonce(port)
        params = {"did": ROOT, **_params(pen_did, nonce, _sign(pen_key, nonce))}
        listed = await client.get(f"http://127.0.0.1:{port}{LIST_REPOS_PATH}", params=params)
        dids = {r["did"] for r in listed.json()["repos"]}
        assert ROOT in dids and other.did in dids
        assert hidden.did not in dids


# --- unit: the challenge message, nonce lifecycle and composition -------------------


def test_challenge_message_matches_the_rust_vector():
    # pinned in rust/crates/fastatp-core/src/challenge.rs; both sides must agree
    assert (
        challenge_message("did:web:shelf.example:abc", "n0nce_-A")
        == b"fastatp-challenge-v1\ndid:web:shelf.example:abc\nn0nce_-A"
    )
    assert CHALLENGE_LABEL == "fastatp-challenge-v1"


def test_challenge_message_can_never_look_like_dag_cbor():
    # a commit is a dag-cbor map; its first byte is 0xa0..=0xbf, never ASCII
    assert challenge_message("did:key:zDnaeABC", "nonce")[0:1].isalpha()


@pytest.mark.parametrize(
    "did",
    [
        "",
        "shelf.example",
        "did:",
        "did:web:",
        "did:Web:x",
        "did:web:x:",
        "did:web:x%",
        "did:web:x\n",
    ],
)
def test_challenge_message_refuses_bad_dids(did):
    with pytest.raises(ValueError, match="DID"):
        challenge_message(did, "nonce")
    with pytest.raises(ValueError, match="DID"):
        challenge_message("did:web:" + "a" * 2048, "nonce")


@pytest.mark.parametrize(
    "nonce",
    ["", "has space", "has\nnewline", "nonce\n", "padded==", "plus+slash/", "did:web:x"],
)
def test_challenge_message_refuses_bad_nonces(nonce):
    with pytest.raises(ValueError, match="nonce"):
        challenge_message("did:web:x", nonce)
    assert challenge_message("did:web:x", "A" * MAX_NONCE_LEN)
    with pytest.raises(ValueError, match="nonce"):
        challenge_message("did:web:x", "A" * (MAX_NONCE_LEN + 1))


def test_issued_nonces_are_valid_challenge_nonces():
    assert challenge_message("did:web:x", BrowserGate().issue())


def test_expired_nonce_is_refused():
    gate = BrowserGate(ttl=0.01)
    nonce = gate.issue()
    time.sleep(0.03)
    assert gate._consume(nonce) is False


def test_consume_is_single_use():
    gate = BrowserGate()
    nonce = gate.issue()
    assert gate._consume(nonce) is True
    assert gate._consume(nonce) is False


async def test_install_is_once_per_gate():
    key = crypto.generate_keypair("k256")
    srv = await PeerServer.create(Peer(did="did:web:builder.example", signing_key=key))
    gate = BrowserGate()
    gate.install(srv)
    with pytest.raises(ValueError, match="already installed"):
        gate.install(srv)


async def test_challenge_route_is_get_only(serve_app):
    srv, _gate = await _server_with_gate()
    async with serve_app(srv.app) as port, httpx.AsyncClient() as client:
        assert (await client.post(f"http://127.0.0.1:{port}{CHALLENGE_PATH}")).status_code == 405


async def test_resolver_composition_first_identity_wins():
    conn = cast("HTTPConnection", None)  # composed resolvers never touch it here
    resolver = compose_caller_resolvers(lambda conn: None, lambda conn: "did:key:zWins")
    assert await cast("Awaitable[str | None]", resolver(conn)) == "did:key:zWins"
    silent = compose_caller_resolvers(lambda conn: None, lambda conn: None)
    assert await cast("Awaitable[str | None]", silent(conn)) is None


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


def _knock_conn(gate: BrowserGate, pen_key, *, sig: str | None = None) -> HTTPConnection:
    """A request carrying a documentless pen's knock for ROOT."""
    nonce = gate.issue()
    pen = crypto.encode_did_key(pen_key.public_key())
    query = urlencode({"did": ROOT, **_params(pen, nonce, sig or _sign(pen_key, nonce), iss=None)})
    return HTTPConnection({"type": "http", "query_string": query.encode(), "headers": []})


async def test_a_knock_by_a_deprecated_key_warns_and_is_still_resolved(monkeypatch):
    """A knock is the first a host sees of the pen's key, and may be the
    last: a browser that only reads never signs anything else. So this is
    where the operator is told, and the knock is not refused for it."""
    gate = BrowserGate()
    pen_key = crypto.generate_keypair("p256")
    conn = _knock_conn(gate, pen_key)
    monkeypatch.setattr(crypto, "_successor", {"p256": "k256"}.get)
    with pytest.warns(DeprecationWarning, match="p256 keys are deprecated: rotate onto a k256"):
        caller = await gate.resolve(conn)
    assert caller is not None
    assert caller.did == crypto.encode_did_key(pen_key.public_key())


async def test_a_knock_that_fails_or_uses_a_current_key_is_silent(monkeypatch, recwarn):
    gate = BrowserGate()
    monkeypatch.setattr(crypto, "_successor", {"p256": "k256"}.get)
    # a current key
    assert await gate.resolve(_knock_conn(gate, crypto.generate_keypair("k256"))) is not None
    # a deprecated key whose knock does not verify: nothing is said for a
    # key nobody proved they hold
    pen_key = crypto.generate_keypair("p256")
    recwarn.clear()  # generating the key warned; the knock must not
    forged = _sign(crypto.generate_keypair("k256"), "n0nce")
    assert await gate.resolve(_knock_conn(gate, pen_key, sig=forged)) is None
    assert not [w for w in recwarn if issubclass(w.category, DeprecationWarning)]
