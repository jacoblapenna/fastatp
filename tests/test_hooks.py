"""Handlers: a builder takes over a decision the library makes (ADR 0006).

Every test here asks the same two things of a hook: with nothing
registered, does the library do what it did before; and with a handler,
does the builder's answer decide. None of them can make the library accept
what it refused, because no answer says so.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from typing import Any
from urllib.parse import urlencode

import pytest
from starlette.requests import HTTPConnection

from fastatp import Peer, PeerServer, build_did_document, crypto, dagcbor, hooks
from fastatp.cid import CID
from fastatp.exceptions import (
    CommitGap,
    CommitSignatureInvalid,
    DeprecatedKeyRefused,
    DIDError,
    DIDNotFound,
    DIDResolutionTimeout,
    MalformedTree,
    RepoError,
)
from fastatp.peerapp import FrameSource, PeerApp
from fastatp.repo.car import encode_car
from fastatp.repo.commit import Commit
from fastatp.repo.repo import Repo
from fastatp.repo.sync import commit_frame_body, encode_frame, sync_frame_body
from fastatp.server.browser_gate import BrowserGate, challenge_message
from fastatp.tid import generate_tid

DID = "did:web:producer.example"
NSID = "com.example.hooks.note"


@pytest.fixture(autouse=True)
def _nothing_reported_yet():
    hooks._reported.clear()
    yield
    hooks._reported.clear()


def _note(i: int) -> dict[str, Any]:
    return {"$type": NSID, "text": f"note {i}"}


class _Scripted(FrameSource):
    """Yields scripted frames, serves a checkpoint, and remembers what it
    was asked."""

    def __init__(self, frames: list[bytes], checkpoint_car: bytes | None = None) -> None:
        self.frames = frames
        self.checkpoint_car = checkpoint_car
        self.checkpoint_calls = 0
        self.advanced: list[int] = []
        self.closed = False

    async def open(self) -> None: ...

    async def close(self) -> None:
        self.closed = True

    def advance(self, cursor: int) -> None:
        self.advanced.append(cursor)

    async def checkpoint(self, did: str) -> bytes | None:
        self.checkpoint_calls += 1
        return self.checkpoint_car

    async def __aiter__(self):
        for frame in self.frames:
            yield frame


async def _app(doc_key) -> PeerApp:
    """A consumer whose resolver knows the producer by ``doc_key``."""
    doc = build_did_document(did=DID, signing_key=doc_key.public_key())

    async def resolver(did):
        return doc if did == DID else None

    server = await PeerServer.create(
        Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair())
    )
    return PeerApp(server, resolver=resolver)


async def _run(app: PeerApp, source: _Scripted) -> None:
    """Follow the producer over ``source`` until its frames run out."""
    await app.follow(DID, source=source)
    entry = app._followed.get(DID)
    if entry is not None:
        await asyncio.wait_for(entry[0], 5)


async def _gapped() -> tuple[Any, list[bytes], bytes]:
    """A producer's key, two commits with one missing between them, and a
    checkpoint of where it ended up."""
    key = crypto.generate_keypair()
    repo = await Repo.create(DID, key)
    first = await repo.put_record(NSID, "a", _note(0))
    await repo.put_record(NSID, "b", _note(1))  # never sent: the gap
    third = await repo.put_record(NSID, "c", _note(2))
    frames = [
        encode_frame("#commit", commit_frame_body(DID, 1, first)),
        encode_frame("#commit", commit_frame_body(DID, 3, third)),
    ]
    return key, frames, repo.export_car()


# --- the vocabulary is the core's ----------------------------------------------


def test_the_kinds_answers_and_places_are_the_cores():
    assert hooks.REFUSALS == {
        "commit-gap": "recover",
        "malformed-tree": "ignore",
        "bad-signature": "ignore",
        "deprecated-key": "ignore",
        "unresolved": "ignore",
        "bad-event": "ignore",
    }
    assert hooks.ANSWERS == ("recover", "unfollow", "ignore")
    assert hooks.KEY_PLACES == ("knock", "commit")
    # nothing unfollows unless a builder says so, and nothing accepts
    assert "unfollow" not in hooks.REFUSALS.values()
    assert not {"accept", "admit", "apply"} & set(hooks.ANSWERS)


def test_each_exception_is_its_kind_and_still_a_repo_error():
    kinds = {
        CommitGap("x"): "commit-gap",
        MalformedTree("x"): "malformed-tree",
        CommitSignatureInvalid("x"): "bad-signature",
        DeprecatedKeyRefused("x"): "deprecated-key",
        DIDNotFound("x"): "unresolved",
        DIDResolutionTimeout("x"): "unresolved",
        RepoError("x"): "bad-event",
        ValueError("x"): "bad-event",
    }
    for error, kind in kinds.items():
        assert hooks.refusal_kind(error) == kind
        assert kind in hooks.REFUSALS
    for cls in (MalformedTree, CommitSignatureInvalid, DeprecatedKeyRefused):
        assert issubclass(cls, RepoError)


# --- registering -----------------------------------------------------------------


async def test_a_handler_is_registered_for_one_thing_by_name():
    app = await _app(crypto.generate_keypair())
    gate = BrowserGate()

    with pytest.raises(ValueError, match=r"'gap' is not a kind of refusal.*'commit-gap'"):
        app.on_refusal("gap")
    with pytest.raises(TypeError):
        app.on_refusal()  # type: ignore[call-arg]  # no catch-all
    with pytest.raises(ValueError, match="choose one of"):
        app.on_refusal(None)  # type: ignore[arg-type]
    # each object takes the places it sees a key, and no others
    with pytest.raises(ValueError, match=r"'knock' is not a place a PeerApp sees a key.*'commit'"):
        app.on_deprecated_key("knock")
    with pytest.raises(ValueError, match=r"'commit' is not a place a BrowserGate.*'knock'"):
        gate.on_deprecated_key("commit")

    async def first(refusal):
        return "ignore"

    async def second(refusal):
        return "ignore"

    assert app.on_refusal("commit-gap")(first) is first  # usable as a decorator
    app.on_refusal("commit-gap")(second)
    assert app._refusal_handlers == {"commit-gap": second}  # the later one replaces


# --- a refused event ---------------------------------------------------------------


async def test_with_no_handler_a_gap_recovers_as_it_always_did():
    key, frames, checkpoint = await _gapped()
    source = _Scripted(frames, checkpoint)
    app = await _app(key)
    await _run(app, source)
    assert source.checkpoint_calls == 1
    assert DID in app._followed


async def test_a_handler_decides_what_a_gap_leads_to():
    key, frames, checkpoint = await _gapped()
    seen: list[hooks.Refusal] = []

    # ignore: the event is dropped, nothing is fetched, the follow goes on
    source = _Scripted(frames, checkpoint)
    app = await _app(key)

    @app.on_refusal("commit-gap")
    async def ignore(refusal):
        seen.append(refusal)
        return "ignore"

    await _run(app, source)
    assert source.checkpoint_calls == 0
    assert source.advanced == [1]  # only the first commit was applied
    assert DID in app._followed
    (refusal,) = seen
    assert refusal.kind == "commit-gap"
    assert refusal.did == DID
    assert isinstance(refusal.error, CommitGap)

    # unfollow: the follow ends there, and the source is let go of
    key, frames, checkpoint = await _gapped()
    extra = encode_frame("#info", {"name": "after"})
    source = _Scripted([*frames, extra], checkpoint)
    app = await _app(key)
    app.on_refusal("commit-gap")(lambda refusal: "unfollow")  # a plain function works
    await app.follow(DID, source=source)
    for _ in range(100):
        if DID not in app._followed:
            break
        await asyncio.sleep(0.01)
    assert DID not in app._followed
    assert source.closed
    assert source.checkpoint_calls == 0


async def test_a_handler_for_one_kind_is_not_asked_about_another():
    key, frames, checkpoint = await _gapped()
    source = _Scripted(frames, checkpoint)
    app = await _app(key)
    asked: list[str] = []

    @app.on_refusal("bad-event")
    async def other(refusal):
        asked.append(refusal.kind)
        return "unfollow"

    await _run(app, source)
    assert asked == []
    assert source.checkpoint_calls == 1  # the gap's own default


async def test_a_commit_that_does_not_verify_is_a_bad_signature():
    _, frames, checkpoint = await _gapped()
    source = _Scripted(frames[:1], checkpoint)
    app = await _app(crypto.generate_keypair())  # the resolver names another key
    seen: list[hooks.Refusal] = []

    @app.on_refusal("bad-signature")
    async def react(refusal):
        seen.append(refusal)
        return "recover"

    await _run(app, source)
    (refusal,) = seen
    assert isinstance(refusal.error, CommitSignatureInvalid)
    assert "signature does not verify" in str(refusal.error)
    # recover was asked for and tried; the checkpoint fails the same check,
    # so nothing was adopted: a handler chooses what is tried, not what holds
    assert source.checkpoint_calls == 1
    assert source.advanced == []


async def test_a_sync_with_a_malformed_tree_reaches_its_handler():
    key = crypto.generate_keypair()
    junk = dagcbor.encode({"not": "a node"})
    junk_cid = CID.for_dag_cbor(junk)
    commit = await Commit.create(DID, junk_cid, generate_tid(), key)
    commit_cid = commit.cid()
    car = encode_car([commit_cid], {commit_cid: commit.to_dag_cbor(), junk_cid: junk})
    frame = encode_frame("#sync", sync_frame_body(DID, 1, commit.rev, car, "2026-12-06T00:00:00Z"))
    source = _Scripted([frame])
    app = await _app(key)
    seen: list[hooks.Refusal] = []

    @app.on_refusal("malformed-tree")
    async def react(refusal):
        seen.append(refusal)
        return "ignore"

    await _run(app, source)
    (refusal,) = seen
    assert isinstance(refusal.error, MalformedTree)
    assert source.checkpoint_calls == 0
    assert DID in app._followed  # the library never unfollows on its own


async def _flaky() -> tuple[PeerApp, _Scripted]:
    """Three commits in order, and a resolver that is down for the second."""
    key = crypto.generate_keypair()
    repo = await Repo.create(DID, key)
    events = [await repo.put_record(NSID, rkey, _note(i)) for i, rkey in enumerate("abc")]
    frames = [
        encode_frame("#commit", commit_frame_body(DID, seq, event))
        for seq, event in enumerate(events, 1)
    ]
    app = await _app(key)
    doc = build_did_document(did=DID, signing_key=key.public_key())
    lookups = 0

    async def flaky(did):
        nonlocal lookups
        lookups += 1
        return None if lookups == 2 else doc

    app.resolver = flaky
    return app, _Scripted(frames, repo.export_car())


async def test_an_event_that_could_not_be_checked_is_its_own_kind():
    """The library says what happened and keeps no record: the unresolved
    event is one refusal, and the gap it leaves is another."""
    app, source = await _flaky()
    asked: list[hooks.Refusal] = []
    for kind in hooks.REFUSALS:
        app.on_refusal(kind)(lambda refusal: asked.append(refusal) or hooks.REFUSALS[refusal.kind])
    await _run(app, source)
    assert [refusal.kind for refusal in asked] == ["unresolved", "commit-gap"]
    assert isinstance(asked[0].error, DIDError)
    assert source.checkpoint_calls == 1  # the gap's default
    assert DID in app._followed


async def test_a_builder_who_carries_the_state_tells_a_blip_from_a_gap():
    """The handler from the ``on_refusal`` docstring: unfollow on a gap, but
    not on the gap a network fault left behind."""

    def careful(app: PeerApp) -> None:
        last: dict[str, str] = {}

        @app.on_refusal("unresolved")
        async def note(refusal):
            last[refusal.did] = "unresolved"
            return "ignore"

        @app.on_refusal("commit-gap")
        async def on_gap(refusal):
            before = last.pop(refusal.did, None)
            return "recover" if before == "unresolved" else "unfollow"

    app, source = await _flaky()
    careful(app)
    await _run(app, source)
    assert DID in app._followed  # the blip's gap was recovered from
    assert source.checkpoint_calls == 1

    key, frames, checkpoint = await _gapped()
    app = await _app(key)
    careful(app)
    source = _Scripted(frames, checkpoint)
    await app.follow(DID, source=source)
    for _ in range(100):
        if DID not in app._followed:
            break
        await asyncio.sleep(0.01)
    assert DID not in app._followed  # a gap nothing explains: unfollowed


@pytest.mark.parametrize("answer", ["accept", None, True, "RECOVER"])
async def test_an_answer_that_is_not_one_gets_the_default(answer, caplog):
    key, frames, checkpoint = await _gapped()
    source = _Scripted(frames, checkpoint)
    app = await _app(key)
    app.on_refusal("commit-gap")(lambda refusal: answer)
    with caplog.at_level(logging.ERROR, logger="fastatp.hooks"):
        await _run(app, source)
    assert source.checkpoint_calls == 1  # the default for a gap: recover
    assert "is not one of recover, unfollow, ignore" in caplog.text


async def test_a_handler_that_raises_does_not_stop_the_follow(caplog):
    key, frames, checkpoint = await _gapped()
    source = _Scripted(frames, checkpoint)
    app = await _app(key)

    @app.on_refusal("commit-gap")
    async def broken(refusal):
        raise RuntimeError("the builder's bug")

    with caplog.at_level(logging.ERROR, logger="fastatp.hooks"):
        await _run(app, source)
    assert source.checkpoint_calls == 1
    assert DID in app._followed
    assert "refusal handler raised" in caplog.text


# --- a deprecated key on a followed peer's commit ---------------------------------


@pytest.fixture
def signing_type_deprecated(monkeypatch):
    """The day the producer's key type is on its way out."""
    algorithm = crypto.SIGNING_ALGORITHM
    monkeypatch.setattr(crypto, "_successor", {algorithm: "the-next-one"}.get)
    return algorithm


async def _two_commits() -> tuple[Any, list[bytes]]:
    key = crypto.generate_keypair()
    repo = await Repo.create(DID, key)
    events = [await repo.put_record(NSID, rkey, _note(i)) for i, rkey in enumerate("ab")]
    frames = [
        encode_frame("#commit", commit_frame_body(DID, seq, event))
        for seq, event in enumerate(events, 1)
    ]
    return key, frames


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_a_deprecated_key_is_admitted_and_reported_once(signing_type_deprecated, caplog):
    key, frames = await _two_commits()
    source = _Scripted(frames)
    app = await _app(key)
    with caplog.at_level(logging.WARNING, logger="fastatp.hooks"):
        await _run(app, source)
    assert source.advanced == [1, 2]  # both commits applied: nothing is refused
    reports = [r for r in caplog.records if "keys are deprecated" in r.getMessage()]
    assert len(reports) == 1  # once per key, not once per commit
    message = reports[0].getMessage()
    assert DID in message and signing_type_deprecated in message and "the-next-one" in message


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_a_builder_can_refuse_a_deprecated_key_and_then_choose(signing_type_deprecated):
    key, frames = await _two_commits()
    source = _Scripted(frames)
    app = await _app(key)
    keys: list[hooks.DeprecatedKey] = []
    refusals: list[hooks.Refusal] = []

    @app.on_deprecated_key("commit")
    async def decide(seen):
        keys.append(seen)
        return False

    @app.on_refusal("deprecated-key")
    async def react(refusal):
        refusals.append(refusal)
        return "ignore"

    await _run(app, source)
    assert source.advanced == []  # no commit signed with that key was applied
    assert keys[0] == hooks.DeprecatedKey("commit", DID, signing_type_deprecated, "the-next-one")
    assert len(keys) == 2  # asked for each commit: the builder may change its mind
    assert [r.kind for r in refusals] == ["deprecated-key", "deprecated-key"]
    assert isinstance(refusals[0].error, DeprecatedKeyRefused)
    assert DID in app._followed  # refusing the key does not unfollow

    # the same refusal, and a builder who does not want to wait for a rotation
    source = _Scripted(frames)
    app = await _app(key)
    app.on_deprecated_key("commit")(lambda seen: False)
    app.on_refusal("deprecated-key")(lambda refusal: "unfollow")
    await app.follow(DID, source=source)
    for _ in range(100):
        if DID not in app._followed:
            break
        await asyncio.sleep(0.01)
    assert DID not in app._followed


async def test_a_current_key_never_reaches_the_key_handler():
    key, frames = await _two_commits()
    source = _Scripted(frames)
    app = await _app(key)
    asked: list[hooks.DeprecatedKey] = []

    @app.on_deprecated_key("commit")
    async def decide(seen):
        asked.append(seen)
        return False

    await _run(app, source)
    assert asked == []
    assert source.advanced == [1, 2]


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_a_key_handler_that_raises_or_misanswers_admits(signing_type_deprecated, caplog):
    for handler in (lambda seen: "no", lambda seen: 1 / 0):
        key, frames = await _two_commits()
        source = _Scripted(frames)
        app = await _app(key)
        app.on_deprecated_key("commit")(handler)
        with caplog.at_level(logging.ERROR, logger="fastatp.hooks"):
            await _run(app, source)
        assert source.advanced == [1, 2]
    assert "neither True nor False" in caplog.text
    assert "deprecated-key handler raised" in caplog.text


# --- a deprecated key at a knock -------------------------------------------------


def _knock(gate: BrowserGate, pen_key, *, signer=None) -> HTTPConnection:
    nonce = gate.issue()
    pen = crypto.encode_did_key(pen_key.public_key())
    signature = crypto.sign_message(signer or pen_key, challenge_message(DID, nonce))
    sig = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    query = urlencode({"did": DID, "pen": pen, "nonce": nonce, "sig": sig})
    return HTTPConnection({"type": "http", "query_string": query.encode(), "headers": []})


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_a_builder_can_refuse_a_deprecated_key_at_the_knock(monkeypatch, caplog):
    old, current = "p256", "k256"
    old_key = crypto.generate_keypair(old)
    pen = crypto.encode_did_key(old_key.public_key())
    monkeypatch.setattr(crypto, "_successor", {old: current}.get)

    # no handler: admitted, and the library says so once
    gate = BrowserGate()
    with caplog.at_level(logging.WARNING, logger="fastatp.hooks"):
        assert (await gate.resolve(_knock(gate, old_key))) is not None
        assert (await gate.resolve(_knock(gate, old_key))) is not None
    assert len([r for r in caplog.records if "keys are deprecated" in r.getMessage()]) == 1

    # a handler that refuses: the same silent no as any failed knock
    asked: list[hooks.DeprecatedKey] = []

    @gate.on_deprecated_key("knock")
    async def decide(seen):
        asked.append(seen)
        return False

    assert (await gate.resolve(_knock(gate, old_key))) is None
    assert asked == [hooks.DeprecatedKey("knock", pen, old, current)]

    # it is asked only about a key that proved itself, and only a deprecated one
    asked.clear()
    forger = crypto.generate_keypair(current)
    assert (await gate.resolve(_knock(gate, old_key, signer=forger))) is None
    assert (await gate.resolve(_knock(gate, crypto.generate_keypair(current)))) is not None
    assert asked == []

    # and a handler that admits changes nothing
    gate.on_deprecated_key("knock")(lambda seen: True)
    assert (await gate.resolve(_knock(gate, old_key))) is not None
