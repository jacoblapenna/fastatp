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
    AlgorithmNotAccepted,
    CommitGap,
    CommitSignatureInvalid,
    DeprecatedKeyRefused,
    DIDError,
    DIDNotFound,
    DIDResolutionTimeout,
    FirehoseErrorFrame,
    MalformedTree,
    RepoError,
)
from fastatp.lexicon import Lexicon
from fastatp.peerapp import FrameSource, PeerApp
from fastatp.repo.car import encode_car
from fastatp.repo.commit import Commit
from fastatp.repo.repo import Repo
from fastatp.repo.sync import commit_frame_body, encode_frame, sync_frame_body
from fastatp.server.browser_gate import BrowserGate, challenge_message
from fastatp.tid import generate_tid

DID = "did:web:producer.example"
NSID = "com.example.hooks.note"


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
    app = PeerApp(server, resolver=resolver)
    # a scripted firehose runs out, which ends the follow as "closed"; a
    # follow the app let go of on a handler's word reports no ending
    app.endings = []  # type: ignore[attr-defined]
    app.on_follow_ended(lambda ended: app.endings.append(ended.cause))  # type: ignore[attr-defined]
    return app


def _followed_to_the_end(app: PeerApp) -> bool:
    """The follow lasted until the producer's frames ran out."""
    return app.endings == ["closed"]  # type: ignore[attr-defined]


def _was_unfollowed(app: PeerApp) -> bool:
    """The app let go of the producer, and not because its frames ran out."""
    return DID not in app._followed and app.endings == []  # type: ignore[attr-defined]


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
        "algorithm-not-accepted": "ignore",
        "deprecated-key": "ignore",
        "unresolved": "ignore",
        "bad-event": "ignore",
        "producer-error": "recover",
        "recovery-failed": "ignore",
    }
    assert hooks.answers_for("commit-gap") == hooks.ANSWERS
    assert hooks.answers_for("producer-error") == ("recover", "unfollow")
    assert hooks.answers_for("no-such-kind") == ()
    assert hooks.FOLLOW_ENDINGS == ("closed", "failed")
    assert hooks.READ_REFUSALS == (
        "no-identity",
        "not-admitted",
        "post-quantum-required",
    )
    assert hooks.ANSWERS == ("recover", "unfollow", "ignore")
    assert hooks.KEY_PLACES == ("knock", "commit", "pushed-proof")
    # nothing unfollows unless a builder says so, and nothing accepts
    assert "unfollow" not in hooks.REFUSALS.values()
    assert not {"accept", "admit", "apply"} & set(hooks.ANSWERS)


def test_each_exception_is_its_kind_and_still_a_repo_error():
    kinds = {
        CommitGap("x"): "commit-gap",
        MalformedTree("x"): "malformed-tree",
        CommitSignatureInvalid("x"): "bad-signature",
        AlgorithmNotAccepted("x", "mldsa87"): "algorithm-not-accepted",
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
    assert _followed_to_the_end(app)


async def _handled(app: PeerApp, source: _Scripted, expected: int) -> list[str]:
    """Follow to the end and answer with the rkeys the note handler was
    given, in the order it was given them."""

    class Note(Lexicon):
        nsid = NSID
        text: str

    handled: list[str] = []

    @app.on(Note, ordered=True)
    async def note(record, envelope):
        assert envelope.issuer_did == DID and record.text.startswith("note ")
        handled.append(envelope.rkey)

    try:
        await _run(app, source)
        for _ in range(200):
            if len(handled) >= expected:
                break
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)  # anything delivered twice would land here
    finally:
        await app.aclose()
    return handled


@pytest.mark.parametrize("dedupe", [True, False])
async def test_what_a_recovery_learned_reaches_the_handler_once(dedupe):
    """The record in the gap and the one whose commit was refused arrive
    by the fetched repo, in path order. The one already delivered is not
    delivered again, and that is not the dedupe's doing."""
    key, frames, checkpoint = await _gapped()
    app = await _app(key)
    app._dedupe = dedupe
    assert await _handled(app, _Scripted(frames, checkpoint), 3) == ["a", "b", "c"]


async def test_a_gap_that_is_ignored_delivers_nothing_it_did_not_verify():
    key, frames, checkpoint = await _gapped()
    app = await _app(key)

    @app.on_refusal("commit-gap")
    async def ignore(refusal):
        return "ignore"

    assert await _handled(app, _Scripted(frames, checkpoint), 1) == ["a"]


async def test_a_recovery_asked_for_again_delivers_what_it_learned():
    """The first fetch fails, the builder says to try once more, and what
    the second brings reaches the handler."""
    key, frames, checkpoint = await _gapped()

    class _FailsOnce(_Scripted):
        async def checkpoint(self, did: str) -> bytes | None:
            self.checkpoint_calls += 1
            if self.checkpoint_calls == 1:
                raise OSError("the producer's host did not answer")
            return self.checkpoint_car

    app = await _app(key)

    @app.on_refusal("recovery-failed")
    async def again(refusal):
        return "recover"

    assert await _handled(app, _FailsOnce(frames, checkpoint), 3) == ["a", "b", "c"]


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
    assert _followed_to_the_end(app)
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
    assert _was_unfollowed(app)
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
    assert _followed_to_the_end(app)  # the library never unfollows on its own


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
    assert _followed_to_the_end(app)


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
    assert _followed_to_the_end(app)  # the blip's gap was recovered from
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
    assert _was_unfollowed(app)  # a gap nothing explains: unfollowed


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
    assert _followed_to_the_end(app)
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
async def test_a_deprecated_key_is_admitted_and_every_sighting_logged(
    signing_type_deprecated, caplog
):
    key, frames = await _two_commits()
    source = _Scripted(frames)
    app = await _app(key)
    with caplog.at_level(logging.WARNING, logger="fastatp.hooks"):
        await _run(app, source)
    assert source.advanced == [1, 2]  # both commits applied: nothing is refused
    reports = [r for r in caplog.records if "keys are deprecated" in r.getMessage()]
    assert len(reports) == 2  # one line a commit: how often is the operator's to count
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
    assert _followed_to_the_end(app)  # refusing the key does not unfollow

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
    assert _was_unfollowed(app)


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

    # no handler: admitted, and the library says so each time
    gate = BrowserGate()
    with caplog.at_level(logging.WARNING, logger="fastatp.hooks"):
        assert (await gate.resolve(_knock(gate, old_key))) is not None
        assert (await gate.resolve(_knock(gate, old_key))) is not None
    assert len([r for r in caplog.records if "keys are deprecated" in r.getMessage()]) == 2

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


# --- the hooks the audit added (ADR 0010) -------------------------------------------


def _producer_error(name: str = "ConsumerTooSlow") -> bytes:
    """The producer's own error frame, sent in place of an event."""
    return dagcbor.encode({"op": -1}) + dagcbor.encode({"error": name, "message": "evicted"})


async def _one_commit() -> tuple[Any, bytes, bytes]:
    """A producer's key, its first commit as a frame, and a checkpoint."""
    key = crypto.generate_keypair()
    repo = await Repo.create(DID, key)
    first = await repo.put_record(NSID, "a", _note(0))
    return key, encode_frame("#commit", commit_frame_body(DID, 1, first)), repo.export_car()


async def test_a_producers_error_recovers_unless_the_builder_lets_go(caplog):
    key, _frame, checkpoint = await _one_commit()

    # no handler: the producer's whole repo is fetched, as it always was
    source = _Scripted([_producer_error()], checkpoint)
    app = await _app(key)
    await _run(app, source)
    assert source.checkpoint_calls == 1
    assert _followed_to_the_end(app)

    # a handler is told which error it was, and can let go of the producer
    seen: list[hooks.Refusal] = []
    source = _Scripted([_producer_error(), encode_frame("#info", {"name": "after"})], checkpoint)
    app = await _app(key)

    @app.on_refusal("producer-error")
    async def dropped_by(refusal):
        seen.append(refusal)
        return "unfollow" if refusal.error.error == "ConsumerTooSlow" else "recover"

    await _run(app, source)
    (refusal,) = seen
    assert refusal.kind == "producer-error"
    assert isinstance(refusal.error, FirehoseErrorFrame)
    assert source.checkpoint_calls == 0
    assert source.closed
    assert _was_unfollowed(app)

    # it cannot be ignored: there is no event to drop, so that is no answer
    source = _Scripted([_producer_error("FutureCursor")], checkpoint)
    app = await _app(key)
    app.on_refusal("producer-error")(lambda refusal: "ignore")
    with caplog.at_level(logging.ERROR, logger="fastatp.hooks"):
        await _run(app, source)
    assert "not one of recover, unfollow" in caplog.text
    assert source.checkpoint_calls == 1


async def test_a_bad_event_handler_is_not_asked_about_a_producers_error():
    key, _frame, checkpoint = await _one_commit()
    source = _Scripted([_producer_error()], checkpoint)
    app = await _app(key)
    app.on_refusal("bad-event")(lambda refusal: pytest.fail("asked about another kind"))
    await _run(app, source)
    assert source.checkpoint_calls == 1


class _Unfetchable(_Scripted):
    """A source whose checkpoint fetch fails ``failures`` times, then works."""

    def __init__(self, frames: list[bytes], checkpoint_car: bytes | None, failures: int) -> None:
        super().__init__(frames, checkpoint_car)
        self.failures = failures

    async def checkpoint(self, did: str) -> bytes | None:
        self.checkpoint_calls += 1
        if self.checkpoint_calls <= self.failures:
            raise OSError("the shelf is down")
        return self.checkpoint_car


async def test_a_recovery_that_fails_is_ignored_unless_the_builder_says():
    key, frames, checkpoint = await _gapped()

    # no handler: the copy stays as it was and the follow goes on
    source = _Unfetchable(frames, checkpoint, failures=1)
    app = await _app(key)
    await _run(app, source)
    assert source.checkpoint_calls == 1
    assert source.advanced == [1]  # still at the first commit
    assert _followed_to_the_end(app)

    # a handler hears why, and "recover" tries once more
    seen: list[hooks.Refusal] = []
    source = _Unfetchable(frames, checkpoint, failures=2)
    app = await _app(key)

    @app.on_refusal("recovery-failed")
    async def again(refusal):
        seen.append(refusal)
        return "recover"

    await _run(app, source)
    assert [refusal.kind for refusal in seen] == ["recovery-failed", "recovery-failed"]
    assert all(isinstance(refusal.error, OSError) for refusal in seen)
    assert source.checkpoint_calls == 3  # asked again after each failure
    assert _followed_to_the_end(app)

    # and "unfollow" lets go of the producer
    source = _Unfetchable(frames, checkpoint, failures=1)
    app = await _app(key)
    app.on_refusal("recovery-failed")(lambda refusal: "unfollow")
    await _run(app, source)
    assert source.closed
    assert _was_unfollowed(app)


async def test_a_recovery_fails_when_nothing_can_be_fetched_or_it_does_not_verify():
    key, frames, _checkpoint = await _gapped()

    # a frame source with no way to fetch
    seen: list[hooks.Refusal] = []
    source = _Scripted(frames, None)
    app = await _app(key)

    @app.on_refusal("recovery-failed")
    async def note(refusal):
        seen.append(refusal)
        return "ignore"

    await _run(app, source)
    (refusal,) = seen
    assert isinstance(refusal.error, RepoError)
    assert "cannot fetch a checkpoint" in str(refusal.error)

    # a fetched repo signed by somebody else: refused, and nothing adopted
    seen.clear()
    _other_key, _frames, forged = await _gapped()
    source = _Scripted(frames, forged)
    app = await _app(key)
    app.on_refusal("recovery-failed")(note)
    await _run(app, source)
    (refusal,) = seen
    assert isinstance(refusal.error, CommitSignatureInvalid)
    assert source.advanced == [1]  # the copy is as it was
    assert _followed_to_the_end(app)


async def _announced_elsewhere() -> tuple[Any, bytes]:
    """A producer's key and a ``#sync`` announcing a state nobody was sent."""
    key = crypto.generate_keypair()
    repo = await Repo.create(DID, key)
    await repo.put_record(NSID, "a", _note(0))
    body = sync_frame_body(DID, 1, repo.rev, repo.commit_car(), "2026-12-06T00:00:00Z")
    return key, encode_frame("#sync", body)


async def test_a_sync_whose_state_cannot_be_fetched_is_a_failed_recovery():
    key, frame = await _announced_elsewhere()
    seen: list[hooks.Refusal] = []
    source = _Scripted([frame], None)
    app = await _app(key)

    @app.on_refusal("recovery-failed")
    async def note(refusal):
        seen.append(refusal)
        return "ignore"

    await _run(app, source)
    (refusal,) = seen
    assert refusal.kind == "recovery-failed"
    assert _followed_to_the_end(app)


async def test_a_handler_written_before_the_kind_existed_still_hears_a_failed_resync():
    """A fetch that failed during a ``#sync`` was a ``"bad-event"`` before it
    had a kind of its own, and a handler for that goes on being asked until
    the builder registers one for ``"recovery-failed"`` (ADR 0006)."""
    key, frame = await _announced_elsewhere()
    seen: list[str] = []
    source = _Unfetchable([frame], None, failures=1)
    app = await _app(key)

    @app.on_refusal("bad-event")
    async def old(refusal):
        seen.append(refusal.kind)
        return "ignore"

    await _run(app, source)
    assert seen == ["bad-event"]

    seen.clear()
    source = _Unfetchable([frame], None, failures=1)
    app = await _app(key)
    app.on_refusal("bad-event")(old)

    @app.on_refusal("recovery-failed")
    async def new(refusal):
        seen.append(refusal.kind)
        return "ignore"

    await _run(app, source)
    assert seen == ["recovery-failed"]

    # the old handler is asked again when the retry it chose fails too
    seen.clear()
    source = _Unfetchable([frame], None, failures=2)
    app = await _app(key)

    @app.on_refusal("bad-event")
    async def retry_once(refusal):
        seen.append(refusal.kind)
        return "recover" if len(seen) == 1 else "ignore"

    await _run(app, source)
    assert seen == ["bad-event", "bad-event"]
    assert source.checkpoint_calls == 2


class _Broken(_Scripted):
    """A source that fails for good after its frames."""

    async def __aiter__(self):
        for frame in self.frames:
            yield frame
        raise RuntimeError("the line is cut")


async def test_the_builder_is_told_when_a_follow_ends_and_can_follow_again():
    key, frame, checkpoint = await _one_commit()
    server = await PeerServer.create(
        Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair())
    )
    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc

    app = PeerApp(server, resolver=resolver)
    ended: list[hooks.FollowEnded] = []
    let_go: list[bool] = []  # an assert in the handler would only be logged
    second = _Broken([frame], checkpoint)
    following_again = asyncio.Event()

    @app.on_follow_ended
    async def again(follow):
        ended.append(follow)
        let_go.append(follow.did not in app._followed)
        if follow.cause == "closed":
            await app.follow(follow.did, source=second)  # no longer a no-op
            following_again.set()

    first = _Scripted([frame], checkpoint)
    await app.follow(DID, source=first)
    await asyncio.wait_for(following_again.wait(), 5)
    for _ in range(200):
        if len(ended) == 2:
            break
        await asyncio.sleep(0.01)
    closed, failed = ended
    assert let_go == [True, True]  # already let go of, both times
    assert (closed.did, closed.cause, closed.error) == (DID, "closed", None)
    assert failed.cause == "failed"
    assert isinstance(failed.error, RuntimeError)
    assert first.closed and second.closed
    assert DID not in app._followed
    await app.aclose()


async def test_an_ending_the_builder_chose_is_not_reported(caplog):
    key, frame, checkpoint = await _one_commit()

    class _Waiting(_Scripted):
        async def __aiter__(self):
            for each in self.frames:
                yield each
            await asyncio.Event().wait()  # a live firehose with nothing to say

    app = await _app(key)
    source = _Waiting([frame], checkpoint)
    await app.follow(DID, source=source)
    await app.unfollow(DID)
    assert source.closed
    assert app.endings == []  # type: ignore[attr-defined]

    # and a handler that raises changes nothing
    app = await _app(key)

    @app.on_follow_ended
    async def broken(follow):
        raise RuntimeError("the builder's bug")

    with caplog.at_level(logging.ERROR, logger="fastatp.hooks"):
        await _run(app, _Scripted([frame], checkpoint))
    assert "on_follow_ended handler raised" in caplog.text
    assert DID not in app._followed


async def test_the_builder_is_told_of_a_record_the_queue_shed():
    key = crypto.generate_keypair()
    repo = await Repo.create(DID, key)
    frames = []
    for i, rkey in enumerate("abc"):
        event = await repo.put_record(NSID, rkey, _note(i))
        frames.append(encode_frame("#commit", commit_frame_body(DID, i + 1, event)))

    class Note(Lexicon):
        nsid = NSID
        text: str

    doc = build_did_document(did=DID, signing_key=key.public_key())

    async def resolver(did):
        return doc

    server = await PeerServer.create(
        Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair())
    )
    app = PeerApp(server, resolver=resolver, queue_size=1, max_concurrency=1)
    release = asyncio.Event()
    handled: list[str] = []
    shed: list[Any] = []

    @app.on(Note)
    async def slow(note, envelope):
        await release.wait()
        handled.append(envelope.rkey)

    @app.on_dropped
    async def dropped(envelope):
        shed.append(envelope)

    try:
        await _run(app, _Scripted(frames))
        assert shed, "three records through a queue of one must shed"
        for envelope in shed:
            assert envelope.issuer_did == DID
            assert envelope.collection == NSID
            assert envelope.record.text.startswith("note ")  # the record itself, verified
        release.set()
        for _ in range(200):
            if len(handled) + len(shed) == 3:
                break
            await asyncio.sleep(0.01)
        assert sorted([*handled, *(envelope.rkey for envelope in shed)]) == ["a", "b", "c"]
    finally:
        release.set()
        await app.aclose()


# --- a deprecated key on a pushed proof (ADR 0010) ----------------------------------


class _Pushed(Lexicon):
    nsid = "com.example.hooks.pushed"
    text: str


async def _pushed_proof() -> tuple[str, bytes]:
    """A did:key issuer and a proof of one record in its repo."""
    key = crypto.generate_keypair()
    did = crypto.encode_did_key(key.public_key())
    repo = await Repo.create(did, key)
    await repo.put_record(_Pushed.nsid, "a", _Pushed(text="pushed"))
    return did, repo.prove(_Pushed.nsid, "a")


async def _intake(**kwargs: Any) -> tuple[PeerApp, list[str]]:
    server = await PeerServer.create(
        Peer(did="did:web:board.example", signing_key=crypto.generate_keypair())
    )
    app = PeerApp(server)
    app.enable_push_intake(**kwargs)
    heard: list[str] = []

    @app.on(_Pushed)
    async def on_pushed(record, envelope):
        heard.append(envelope.issuer_did)

    return app, heard


async def _heard(heard: list[str], count: int) -> None:
    for _ in range(200):
        if len(heard) >= count:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"heard {len(heard)} pushed records, expected {count}")


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_a_deprecated_key_on_a_pushed_proof_is_admitted_and_logged(
    signing_type_deprecated, caplog
):
    did, proof = await _pushed_proof()
    app, heard = await _intake()
    try:
        with caplog.at_level(logging.WARNING, logger="fastatp.hooks"):
            assert await app._ingest_pushed_proof(proof) is True
        await _heard(heard, 1)
        assert f"{did} uses a {signing_type_deprecated} key, seen at a pushed proof" in caplog.text
    finally:
        await app.aclose()


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_a_builder_can_refuse_a_deprecated_key_at_the_push_intake(signing_type_deprecated):
    import httpx

    from fastatp.peerapp import PUSH_INTAKE_PATH

    did, proof = await _pushed_proof()
    asked_policy: list[str] = []
    app, heard = await _intake(policy=lambda issuer, nsid, size: not asked_policy.append(issuer))
    seen: list[hooks.DeprecatedKey] = []

    # a handler for commits is not asked about a pushed proof
    @app.on_deprecated_key("commit")
    async def commits(key):
        seen.append(key)
        return False

    try:
        assert await app._ingest_pushed_proof(proof) is True
        await _heard(heard, 1)
        assert seen == []
        assert asked_policy == [did]

        @app.on_deprecated_key("pushed-proof")
        async def refuse(key):
            seen.append(key)
            return False

        # refused before the policy is asked, and answered as a rejection.
        # Nothing is queued for a handler: counted at the queue, since
        # waiting to see nothing arrive proves little
        queued: list[Any] = []
        enqueue = app._enqueue

        async def counting(producer_did, envelope):
            queued.append(envelope)
            await enqueue(producer_did, envelope)

        app._enqueue = counting  # type: ignore[method-assign]
        transport = httpx.ASGITransport(app=app.server.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://board") as client:
            answer = await client.post(PUSH_INTAKE_PATH, content=proof)
        assert (answer.status_code, answer.json()) == (403, {"error": "rejected"})
        (key,) = seen
        assert key == hooks.DeprecatedKey(
            "pushed-proof", did, signing_type_deprecated, "the-next-one"
        )
        assert asked_policy == [did]  # not asked again
        assert queued == []  # the refused record reaches no handler
        assert heard == [did]
    finally:
        await app.aclose()


async def test_a_current_key_on_a_pushed_proof_never_reaches_the_key_handler():
    _did, proof = await _pushed_proof()
    app, heard = await _intake()
    asked: list[hooks.DeprecatedKey] = []
    app.on_deprecated_key("pushed-proof")(lambda key: asked.append(key) or False)
    try:
        assert await app._ingest_pushed_proof(proof) is True
        await _heard(heard, 1)
        assert asked == []
    finally:
        await app.aclose()


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
async def test_a_saved_copy_signed_with_a_deprecated_key_is_asked_about(signing_type_deprecated):
    from fastatp.repo.sync import FollowStatus

    key = crypto.generate_keypair()
    repo = await Repo.create(DID, key)
    await repo.put_record(NSID, "a", _note(0))
    at = FollowStatus(repo.rev, repo.commit.data)
    app = await _app(key)
    asked: list[hooks.DeprecatedKey] = []

    @app.on_deprecated_key("commit")
    async def decide(seen):
        asked.append(seen)
        return False

    with pytest.raises(DeprecatedKeyRefused):
        await app.follow(DID, source=_Scripted([]), saved_copy=repo.export_car(), newer_than=at)
    assert asked == [hooks.DeprecatedKey("commit", DID, signing_type_deprecated, "the-next-one")]
    assert app.mirror(DID) is None
    await app.aclose()
