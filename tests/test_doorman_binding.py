"""The decisions inside PeerApp and PeerServer are made by the Rust core.

The peer, browser-gate, owner-pull, doorman and firehose tests hold the
behaviour, unchanged from when this was Python. These pin the rules at the
seam: which record a proof witnesses, whether a knock is good, who owns a
repo, who the doorman admits and where a subscriber's stream starts.
"""

from __future__ import annotations

import base64

import pytest

from fastatp import Peer, PeerServer, _core, build_did_document, crypto
from fastatp.exceptions import SignatureInvalid
from fastatp.lexicon import Lexicon
from fastatp.repo.car import decode_car, encode_car
from fastatp.server.browser_gate import BrowserGate, challenge_message

REPO = "did:web:doorman.example"
OTHER = "did:web:mallory.example"
KEY = crypto.generate_keypair("p256")
PEN = crypto.encode_did_key(KEY.public_key())
HERE = f"repo:{REPO}"


class Note(Lexicon):
    nsid = "com.example.test.doormanNote"
    text: str


@pytest.mark.parametrize(
    ("did", "proof", "claim"),
    [
        (PEN, "signature", "pen"),
        (PEN, HERE, "pen"),
        (PEN, None, None),
        (PEN, f"repo:{OTHER}", None),  # another repo's word is not this repo's
        (REPO, HERE, "identity"),
        (REPO, "signature", None),  # a signature proves a did:key, never a document DID
        (REPO, None, None),
        (REPO, f"repo:{OTHER}", None),
        (OTHER, HERE, None),  # another identity is never the owner
    ],
)
def test_a_caller_owns_a_repo_only_on_that_repos_word_or_its_own_signature(
    did: str, proof: str | None, claim: str | None
) -> None:
    assert _core.doorman_owner_claim(did, proof, REPO) == claim


def test_the_doorman_fails_closed() -> None:
    admit = _core.doorman_admit
    assert admit(True, False, False, None, "subscribe") == "public"
    assert admit(False, False, False, None, "subscribe") == "no-identity"
    assert admit(False, True, False, None, "subscribe") == "not-admitted"
    assert admit(False, True, False, [], "subscribe") == "not-admitted"
    assert admit(False, True, False, ["send"], "subscribe") == "not-admitted"
    assert admit(False, True, False, ["send", "subscribe"], "subscribe") == "granted"
    assert admit(False, True, True, None, "subscribe") == "owner"
    # an owner flag without an identity is still nobody
    assert admit(False, False, True, ["subscribe"], "subscribe") == "no-identity"


def test_a_cursor_says_where_the_stream_starts() -> None:
    plan = _core.doorman_catch_up
    assert plan(None, 10, 5) == "live"
    assert plan(11, 10, 5) == "future"
    assert plan(10, 10, 5) == "replay"
    assert plan(4, 10, 5) == "replay"
    assert plan(3, 10, 5) == "checkpoint"
    assert plan(9, 10, None) == "checkpoint"
    assert plan(10, 10, None) == "replay"
    # a cursor no stream could reach is still an answer, not an overflow
    assert plan(2**70, 10, 5) == "future"
    assert plan(-(2**70), 10, 5) == "checkpoint"
    # nor is a stream that has outgrown 64 bits
    far = 2**70
    assert plan(far, far, far - 2) == "replay"
    assert plan(far - 3, far, far - 2) == "replay"
    assert plan(far - 4, far, far - 2) == "checkpoint"
    assert plan(far - 1, far, None) == "checkpoint"
    assert plan(far + 1, far, far - 2) == "future"
    assert plan(2**63 - 2, 2**63 - 1, None) == "checkpoint"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_a_knock_is_good_only_for_its_repo_nonce_and_pen() -> None:
    nonce = "n0nce_-A"
    signature = crypto.sign_message(KEY, challenge_message(REPO, nonce))
    assert _core.knock_verify(REPO, nonce, PEN, signature)
    assert not _core.knock_verify(OTHER, nonce, PEN, signature)
    assert not _core.knock_verify(REPO, "other", PEN, signature)
    stranger = crypto.encode_did_key(crypto.generate_keypair("p256").public_key())
    assert not _core.knock_verify(REPO, nonce, stranger, signature)
    assert not _core.knock_verify(REPO, nonce, PEN, signature[:-1])
    for bad in ("", "did:key:", "did:key:zNope", "did:web:alice.example", PEN + "\t"):
        assert not _core.knock_verify(REPO, nonce, bad, signature)
    assert _core.knock_speaker(PEN, None) is None
    assert _core.knock_speaker(PEN, PEN) is None
    assert _core.knock_speaker(PEN, REPO) == REPO


class _Conn:
    def __init__(self, **params: str) -> None:
        self.query_params = params


async def test_a_pen_that_is_not_a_key_is_refused_not_an_error() -> None:
    # the gate promises that every failure is the same silent None; a pen
    # that did not decode used to raise CryptoError out of the resolver
    gate = BrowserGate()
    nonce = gate.issue()
    sig = _b64(crypto.sign_message(KEY, challenge_message(REPO, nonce)))
    for pen in ("did:key:zNope", PEN[:-3] + "\t" + PEN[-2:], "did:web:alice.example"):
        nonce = gate.issue()
        assert await gate.resolve(_Conn(did=REPO, pen=pen, nonce=nonce, sig=sig)) is None  # type: ignore[arg-type]
    nonce = gate.issue()
    sig = _b64(crypto.sign_message(KEY, challenge_message(REPO, nonce)))
    caller = await gate.resolve(_Conn(did=REPO, pen=PEN, nonce=nonce, sig=sig))  # type: ignore[arg-type]
    assert caller is not None
    assert (caller.did, caller.proof) == (PEN, "signature")


def test_the_challenge_message_says_what_was_passed() -> None:
    assert challenge_message("did:web:shelf.example:abc", "n0nce_-A") == (
        b"fastatp-challenge-v1\ndid:web:shelf.example:abc\nn0nce_-A"
    )
    with pytest.raises(ValueError, match=r"not a valid DID: 'did:web:x\\n'"):
        challenge_message("did:web:x\n", "nonce")
    with pytest.raises(ValueError, match=r"1\.\.=256 chars\): 'has space'"):
        challenge_message("did:web:x", "has space")
    with pytest.raises(ValueError, match="not a valid DID"):
        challenge_message("did:web:\ud800", "nonce")


async def test_a_proof_names_its_commit_before_it_is_trusted() -> None:
    signing = crypto.generate_keypair("k256")
    doc = build_did_document(did=REPO, signing_key=signing.public_key())

    async def resolver(did: str):
        return doc if did == REPO else None

    server = await PeerServer.create(Peer(did=REPO, signing_key=signing))
    for rkey in ("a", "b"):
        await server.put_record(Note.nsid, rkey, Note(text=rkey))
    proof = server.repo.prove(Note.nsid, "a")
    opened = _core.proof_open(proof)
    did, data, rev, _sig, _prev = opened.commit()
    assert (did, data, rev) == (REPO, server.repo.commit.data, server.repo.rev)
    path, cid, record = opened.record()
    assert path == f"{Note.nsid}/a"
    assert record == {"$type": Note.nsid, "text": "a"}
    assert opened.record(path)[1] == cid

    peer = Peer(resolver=resolver)
    verified = await peer.verify_detailed(proof)
    assert (verified.issuer_did, verified.path, verified.record_cid) == (REPO, path, cid)
    with pytest.raises(SignatureInvalid, match="does not witness a record at 'nope/x'"):
        await peer.verify(proof, path="nope/x")
    # two records' blocks in one proof: say which
    roots, blocks = decode_car(proof)
    both = encode_car(roots, {**blocks, **decode_car(server.repo.prove(Note.nsid, "b"))[1]})
    with pytest.raises(SignatureInvalid, match="witnesses 2 records; pass path="):
        await peer.verify(both)
    assert (await peer.verify(both, path=f"{Note.nsid}/b")).text == "b"  # type: ignore[attr-defined]
    with pytest.raises(SignatureInvalid, match="rooted at its commit block"):
        await peer.verify(encode_car([], blocks))
    with pytest.raises(SignatureInvalid, match="malformed proof"):
        await peer.verify(proof[:-1])
