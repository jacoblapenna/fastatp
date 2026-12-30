"""The builder chooses the algorithm that signs records (ADR 0009).

A peer signs with atproto's curves unless its builder chooses otherwise. A
builder who chooses the post-quantum algorithm gets a peer whose every
record is signed with it; peers that chose to accept that algorithm read
it, and a default peer refuses it and says why. The default peer is what it
was before the choice existed.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from fastatp import Peer, PeerServer, _core, build_did_document, crypto, hooks
from fastatp.exceptions import (
    AlgorithmNotAccepted,
    CryptoError,
    IdentityError,
    RepoError,
    VerificationError,
)
from fastatp.identity import Identity
from fastatp.lexicon import Lexicon
from fastatp.peerapp import Envelope, FrameSource, PeerApp
from fastatp.repo.commit import Commit
from fastatp.repo.repo import CommitEvent, Repo
from fastatp.repo.sync import RepoMirror, commit_frame_body, encode_frame, sync_frame_body

PQ = crypto.POST_QUANTUM_SIGNING_ALGORITHM
BOTH = (*crypto.ATPROTO_SIGNING_ALGORITHMS, PQ)
#: An ML-DSA-87 signature (FIPS 204), where an ECDSA one is 64 bytes.
PQ_SIGNATURE = 4627


class Note(Lexicon):
    nsid = "com.example.signing.note"
    text: str


class Thanks(Lexicon):
    nsid = "com.example.signing.thanks"
    to: str


async def _post_quantum(domain: str = "alice.example") -> Identity:
    return await Identity.bootstrap(domain=domain, ephemeral_ok=True, algorithm=PQ)


def _resolver(*identities: Identity) -> Callable[[str], Awaitable[Any]]:
    documents = {identity.did: identity.pretty_document() for identity in identities}

    async def resolve(did: str) -> Any:
        return documents.get(did)

    return resolve


# --- the names -----------------------------------------------------------------


def test_the_algorithms_are_named_once_and_the_core_agrees():
    assert _core.crypto_post_quantum_signing_algorithm() == PQ
    assert crypto.ATPROTO_SIGNING_ALGORITHMS == ("k256", "p256")
    assert crypto.SIGNING_ALGORITHM in crypto.ATPROTO_SIGNING_ALGORITHMS
    assert PQ not in crypto.ATPROTO_SIGNING_ALGORITHMS


def test_the_accepted_set_defaults_to_atproto_and_refuses_what_is_no_algorithm():
    assert crypto.accepted_algorithms() == crypto.ATPROTO_SIGNING_ALGORITHMS
    assert crypto.accepted_algorithms(None) == crypto.ATPROTO_SIGNING_ALGORITHMS
    assert crypto.accepted_algorithms(BOTH) == BOTH
    assert crypto.accepted_algorithms([PQ]) == (PQ,)
    assert crypto.accepted_algorithms([PQ, PQ]) == (PQ,)
    assert crypto.accepted_algorithms([]) == ()  # accepts nothing
    with pytest.raises(CryptoError):
        crypto.accepted_algorithms(["rsa"])
    # one name is not a list of names: "mldsa-87" must not read as letters
    with pytest.raises(CryptoError, match="list of algorithm names"):
        crypto.accepted_algorithms(PQ)
    # a typo fails when the peer is built, not at the first record
    with pytest.raises(CryptoError):
        Peer(accept_algorithms=["mldsa87"])
    with pytest.raises(CryptoError):
        RepoMirror("did:web:a.example", accept_algorithms=["mldsa87"])


# --- signing ---------------------------------------------------------------------


async def test_the_default_peer_signs_what_it_always_signed():
    identity = await Identity.bootstrap()
    await identity.repo.put_record(Note.nsid, "first", Note(text="hello"))
    assert identity.curve == crypto.SIGNING_ALGORITHM
    assert len(identity.repo.commit.sig) == 64
    assert identity.did.startswith("did:key:zQ3s")
    assert identity.peer().accept_algorithms == crypto.ATPROTO_SIGNING_ALGORITHMS


async def test_a_post_quantum_peer_signs_every_commit_with_its_pen():
    alice = await _post_quantum()
    assert alice.did == "did:web:alice.example"
    assert alice.curve == PQ
    assert crypto.algorithm_of(alice.signer.public_key) == PQ
    await alice.repo.put_record(Note.nsid, "first", Note(text="hello"))
    await alice.repo.put_record(Note.nsid, "second", Note(text="again"))
    commit = alice.repo.commit
    # the same commit, with a different signature in the same field
    assert commit.version == 3
    assert len(commit.sig) == PQ_SIGNATURE
    read = Commit.from_dag_cbor(commit.to_dag_cbor())
    assert read.verify(alice.signer.public_key)
    assert not read.verify(crypto.generate_key(PQ).public_key())
    assert not read.verify(crypto.generate_keypair().public_key())

    # the document names the key where it names any signing key
    document = alice.pretty_document().to_json_dict()
    method = document["verificationMethod"][0]
    assert method["id"].endswith("#atproto") and method["type"] == "Multikey"
    named = crypto.decode_multikey(method["publicKeyMultibase"])
    assert crypto.algorithm_of(named) == PQ
    # and a reader of atproto's two curves finds no key it knows there
    with pytest.raises(CryptoError):
        crypto.decode_ecdsa_multikey(method["publicKeyMultibase"])


async def test_a_commit_signature_is_never_a_rotation_signature():
    # one key used in both roles: what it signs in one is refused in the other
    key = crypto.generate_key(PQ)
    repo = await Repo.create("did:web:alice.example", key)
    commit = repo.commit
    payload = Commit.from_dag_cbor(commit.to_dag_cbor()).unsigned_map()
    from fastatp import dagcbor

    message = dagcbor.encode(payload)
    public = key.public_key()
    assert crypto.verify_any(public, message, commit.sig, context=b"fastatp/commit")
    assert not crypto.verify_any(public, message, commit.sig, context=b"fastatp/continuity")
    assert not crypto.verify_any(public, message, commit.sig)
    page = crypto.sign_any(key, message, context=b"fastatp/continuity")
    forged = Commit(did=commit.did, data=commit.data, rev=commit.rev, sig=page, prev=commit.prev)
    assert not forged.verify(public)


async def test_a_post_quantum_peer_needs_a_domain():
    with pytest.raises(IdentityError, match="needs a did:web identity"):
        await Identity.bootstrap(algorithm=PQ)
    with pytest.raises(IdentityError, match="needs a did:web identity"):
        await Identity.bootstrap(signer=crypto.as_signer(crypto.generate_key(PQ)))
    with pytest.raises(IdentityError, match="disagree"):
        await Identity.bootstrap(domain="a.example", ephemeral_ok=True, curve="k256", algorithm=PQ)
    # the two names for a curve agree, by whichever alias
    identity = await Identity.bootstrap(curve="secp256r1", algorithm="p256")
    assert identity.curve == "p256"


async def test_a_post_quantum_identity_is_minted_once_and_loaded_from_then_on(tmp_path):
    alice = await Identity.bootstrap(domain="alice.example", state_dir=tmp_path, algorithm=PQ)
    await alice.repo.put_record(Note.nsid, "first", Note(text="hello"))
    head = alice.repo.commit.cid()
    pen = crypto.encode_multikey(alice.signer.public_key)
    alice.storage.close()
    meta = json.loads((tmp_path / "identity.json").read_text(encoding="utf-8"))
    assert meta["curve"] == PQ and meta["public_key"] == pen
    assert len((tmp_path / "signing.key").read_bytes()) == 32

    # the same state loads without being told the algorithm again
    again = await Identity.bootstrap(domain="alice.example", state_dir=tmp_path)
    assert crypto.encode_multikey(again.signer.public_key) == pen
    assert again.curve == PQ
    assert again.repo.commit.cid() == head
    await again.repo.put_record(Note.nsid, "second", Note(text="again"))
    assert len(again.repo.commit.sig) == PQ_SIGNATURE
    again.storage.close()


async def test_changing_algorithm_is_a_rotation(tmp_path):
    cold = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    alice = await Identity.bootstrap(
        domain="alice.example",
        state_dir=tmp_path,
        next_rotation_keys=[crypto.encode_did_key(cold.public_key())],
    )
    await alice.repo.put_record(Note.nsid, "first", Note(text="hello"))
    assert len(alice.repo.commit.sig) == 64
    before = alice.repo.export_car()
    follower = RepoMirror(alice.did, resolver=_resolver(alice))
    await follower.load_checkpoint(before)

    new_pen = crypto.generate_key(PQ)
    await alice.rotate(
        new_pen,
        cold,
        next_rotation_keys=[crypto.encode_did_key(following.public_key())],
    )
    # one commit re-vouches for the whole repo under the new key
    assert alice.curve == PQ
    assert len(alice.repo.commit.sig) == PQ_SIGNATURE
    assert alice.repo.commit.verify(new_pen.public_key())
    assert alice.repo.get_record(Note.nsid, "first") is not None
    alice.chain.verify()

    # a follower that does not accept the new algorithm refuses the repo
    # from here on; one that does carries on
    after = alice.repo.export_car()
    follower.resolver = _resolver(alice)
    with pytest.raises(AlgorithmNotAccepted):
        await follower.load_checkpoint(after)
    follower = RepoMirror(alice.did, resolver=_resolver(alice), accept_algorithms=BOTH)
    await follower.load_checkpoint(after)

    head = alice.repo.commit.cid()
    alice.storage.close()
    again = await Identity.bootstrap(domain="alice.example", state_dir=tmp_path)
    assert crypto.algorithm_of(again.signer.public_key) == PQ
    assert again.repo.commit.cid() == head
    again.storage.close()


# --- verifying -------------------------------------------------------------------


async def test_a_proof_is_read_only_by_a_peer_that_accepts_its_algorithm():
    alice = await _post_quantum()
    await alice.repo.put_record(Note.nsid, "first", Note(text="hello"))
    mail = alice.repo.prove(Note.nsid, "first")
    resolver = _resolver(alice)

    accepting = Peer(resolver=resolver, accept_algorithms=BOTH)
    record = await accepting.verify(mail, expected_signer=alice.did)
    assert isinstance(record, Note) and record.text == "hello"

    # the default peer refuses, and says why
    with pytest.raises(AlgorithmNotAccepted) as refused:
        await Peer(resolver=resolver).verify(mail)
    assert refused.value.algorithm == PQ
    said = str(refused.value)
    assert alice.did in said and PQ in said and "not chosen to accept" in said
    assert isinstance(refused.value, VerificationError)

    # a peer that accepts post-quantum only refuses an ECDSA peer, did:key
    # or not; the default and a peer that accepts both still read it
    bob = await Identity.bootstrap()
    await bob.repo.put_record(Note.nsid, "first", Note(text="hi"))
    old = bob.repo.prove(Note.nsid, "first")
    with pytest.raises(AlgorithmNotAccepted) as refused:
        await Peer(accept_algorithms=[PQ]).verify(old)
    assert refused.value.algorithm == crypto.SIGNING_ALGORITHM
    assert (await Peer().verify(old)).text == "hi"
    assert (await Peer(accept_algorithms=BOTH).verify(old)).text == "hi"


async def test_a_mirror_follows_a_post_quantum_repo_only_when_told_to_accept_it():
    alice = await _post_quantum()
    await alice.repo.put_record(Note.nsid, "first", Note(text="hello"))
    car = alice.repo.export_car()
    resolver = _resolver(alice)

    copy = RepoMirror(alice.did, resolver=resolver, accept_algorithms=BOTH)
    await copy.load_checkpoint(car)
    assert f"{Note.nsid}/first" in copy.entries

    default = RepoMirror(alice.did, resolver=resolver)
    with pytest.raises(AlgorithmNotAccepted) as refused:
        await default.load_checkpoint(car)
    assert refused.value.algorithm == PQ
    assert isinstance(refused.value, RepoError)
    assert hooks.refusal_kind(refused.value) == "algorithm-not-accepted"
    assert default.commit is None


# --- two peers ---------------------------------------------------------------------


class _Live(FrameSource):
    """A producer's firehose in the same process: a ``#sync`` of where it
    stands, then every commit it makes."""

    def __init__(self, producer: PeerServer) -> None:
        self._producer = producer
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._seq = 0
        self._original: Any = None

    async def open(self) -> None:
        repo = self._producer.repo
        body = sync_frame_body(
            repo.did, self._producer.seq, repo.rev, repo.export_car(), "2026-12-06T12:00:00Z"
        )
        self._queue.put_nowait(encode_frame("#sync", body))
        original = self._producer._emit

        async def hook(event: CommitEvent) -> CommitEvent:
            result = await original(event)
            self._seq += 1
            body = commit_frame_body(self._producer.repo.did, self._seq, event)
            self._queue.put_nowait(encode_frame("#commit", body))
            return result

        self._producer._emit = hook  # type: ignore[method-assign]
        self._original = original

    async def __aiter__(self):
        while True:
            yield await self._queue.get()

    async def close(self) -> None:
        if self._original is not None:
            self._producer._emit = self._original  # type: ignore[method-assign]


async def _until(what: str, holds: Callable[[], bool]) -> None:
    for _ in range(500):
        if holds():
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"{what} did not come about")


async def test_two_post_quantum_peers_follow_each_other_and_a_default_peer_refuses_them():
    alice, bob = await _post_quantum("alice.example"), await _post_quantum("bob.example")
    carol = await Identity.bootstrap(domain="carol.example", ephemeral_ok=True)
    resolver = _resolver(alice, bob, carol)

    def app(identity: Identity, accept: Any = None) -> PeerApp:
        server = identity.create_server(resolver=resolver, accept_algorithms=accept)
        return PeerApp(server, resolver=resolver)

    # the setting is the peer's, and the app built on it takes it up
    a, b, c = app(alice, BOTH), app(bob, BOTH), app(carol)
    assert a.accept_algorithms == BOTH and c.accept_algorithms == ("k256", "p256")

    thanked: list[tuple[str, str]] = []
    heard: list[str] = []
    told: list[hooks.Refusal] = []

    @b.on(Note)
    async def thank(note: Note, mail: Envelope) -> None:
        await b.emit(Thanks.nsid, "first", Thanks(to=mail.issuer_did))

    @a.on(Thanks)
    async def note_thanks(thanks: Thanks, mail: Envelope) -> None:
        thanked.append((mail.issuer_did, thanks.to))

    @c.on(Note)
    async def never(note: Note, mail: Envelope) -> None:
        heard.append(note.text)

    c.on_refusal("bad-event")(lambda refusal: pytest.fail("it has a kind of its own"))

    @c.on_refusal("algorithm-not-accepted")
    async def why(refusal: hooks.Refusal) -> str:
        told.append(refusal)
        return "ignore"

    try:
        await b.follow(alice.did, source=_Live(a.server))
        await a.follow(bob.did, source=_Live(b.server))
        await c.follow(alice.did, source=_Live(a.server))
        await a.emit(Note.nsid, "first", Note(text="hello"))

        await _until("bob's thanks to reach alice", lambda: bool(thanked))
        assert thanked == [(bob.did, alice.did)]
        # every commit either peer wrote carries its post-quantum signature
        assert len(alice.repo.commit.sig) == PQ_SIGNATURE
        assert len(bob.repo.commit.sig) == PQ_SIGNATURE

        # the default peer hears nothing, and is told why
        await _until("the default peer to refuse", lambda: bool(told))
        assert all(isinstance(refusal.error, AlgorithmNotAccepted) for refusal in told)
        assert told[0].did == alice.did
        assert PQ in str(told[0].error) and "not chosen to accept" in str(told[0].error)
        assert heard == []
    finally:
        for running in (a, b, c):
            await running.aclose()


async def test_an_app_can_be_told_what_to_accept_whatever_its_servers_peer_says():
    alice = await _post_quantum()
    server = await PeerServer.create(
        Peer(did="did:web:consumer.example", signing_key=crypto.generate_keypair())
    )
    assert PeerApp(server).accept_algorithms == crypto.ATPROTO_SIGNING_ALGORITHMS
    app = PeerApp(server, resolver=_resolver(alice), accept_algorithms=BOTH)
    assert app.accept_algorithms == BOTH
    await app.aclose()


def test_a_built_document_names_a_post_quantum_key_as_a_multikey():
    key = crypto.generate_key(PQ)
    document = build_did_document("did:web:alice.example", key.public_key())
    method = document.verification_method[0]
    assert method.id == "did:web:alice.example#atproto"
    assert crypto.algorithm_of(method.public_key()) == PQ
