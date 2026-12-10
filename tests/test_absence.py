"""A proof that a record is not in a repo: Repo.prove_absent() makes it
(signed commit + the tree path down to where the record would be), and
Peer.verify_absent() checks it with nothing but a DID resolver."""

import pytest

from fastatp import (
    FastATPError,
    Lexicon,
    Peer,
    Repo,
    RepoError,
    SignatureInvalid,
    SignerMismatch,
    build_did_document,
)
from fastatp.crypto import generate_keypair
from fastatp.peer import VerifiedAbsence
from fastatp.repo.car import decode_car, encode_car


class Note(Lexicon):
    nsid = "com.example.test.note"
    text: str


DID = "did:web:devices.example:device-1"
COLL = Note.nsid


@pytest.fixture(params=["k256", "p256"])
def keypair(request):
    return generate_keypair(request.param)


@pytest.fixture
def verifier(keypair):
    doc = build_did_document(did=DID, signing_key=keypair.public_key())

    async def resolver(did):
        return doc if did == DID else None

    return Peer(resolver=resolver)


async def _repo(keypair, count: int) -> Repo:
    repo = await Peer(did=DID, signing_key=keypair).create_repo()
    for index in range(count):
        await repo.put_record(COLL, f"n{index:04d}", Note(text=str(index)))
    return repo


async def test_a_record_that_is_gone_is_proved_gone_to_anyone(keypair, verifier):
    repo = await _repo(keypair, 2)
    await repo.delete_record(COLL, "n0000")
    gone = repo.prove_absent(COLL, "n0000")
    absent = await verifier.verify_absent(gone, f"{COLL}/n0000", expected_signer=DID)
    assert isinstance(absent, VerifiedAbsence)
    assert (absent.issuer_did, absent.rev, absent.path) == (DID, repo.rev, f"{COLL}/n0000")
    assert absent.algorithm is not None
    # a path nothing was ever written at is absent the same way
    never = repo.prove_absent(COLL, "never")
    assert (await verifier.verify_absent(never, f"{COLL}/never")).rev == repo.rev


async def test_an_empty_repo_proves_any_path_absent(keypair, verifier):
    repo = await _repo(keypair, 0)
    gone = repo.prove_absent(COLL, "one")
    assert (await verifier.verify_absent(gone, f"{COLL}/one")).issuer_did == DID


async def test_a_record_that_is_there_is_never_proved_gone(keypair, verifier):
    repo = await _repo(keypair, 120)
    with pytest.raises(RepoError, match="record already exists"):
        repo.prove_absent(COLL, "n0007")
    there = repo.prove(COLL, "n0007")
    with pytest.raises(SignatureInvalid, match="proof shows a record at"):
        await verifier.verify_absent(there, f"{COLL}/n0007")
    # a proof that one path is absent proves no present path absent
    gone = repo.prove_absent(COLL, "n0007x")
    for index in range(120):
        with pytest.raises(SignatureInvalid, match=r"proof shows a record|does not reach"):
            await verifier.verify_absent(gone, f"{COLL}/n{index:04d}")


async def test_a_missing_block_is_never_read_as_absence(keypair, verifier):
    """Leaving a block out must not be a way to say a record is gone."""
    repo = await _repo(keypair, 300)
    path = f"{COLL}/n0150x"
    roots, blocks = decode_car(repo.prove_absent(COLL, "n0150x"))
    assert len(blocks) > 2, "the tree has one layer; the test proves nothing"
    for dropped in blocks:
        if dropped == roots[0]:
            continue
        cut = encode_car(roots, {cid: data for cid, data in blocks.items() if cid != dropped})
        with pytest.raises(SignatureInvalid, match="proof does not reach where"):
            await verifier.verify_absent(cut, path)


async def test_a_proof_of_absence_is_held_to_its_signer_and_its_bytes(keypair, verifier):
    repo = await _repo(keypair, 2)
    gone = repo.prove_absent(COLL, "three")
    path = f"{COLL}/three"
    with pytest.raises(SignerMismatch):
        await verifier.verify_absent(gone, path, expected_signer="did:web:bob.example")

    other = build_did_document(did=DID, signing_key=generate_keypair("k256").public_key())

    async def stranger(did):
        return other

    with pytest.raises(SignatureInvalid, match="commit signature does not verify"):
        await Peer(resolver=stranger).verify_absent(gone, path)

    for index in range(len(gone)):
        bent = bytearray(gone)
        bent[index] ^= 0x01
        with pytest.raises(FastATPError):
            await verifier.verify_absent(bytes(bent), path)

    with pytest.raises(SignatureInvalid, match="'no-slash' is not a record path"):
        await verifier.verify_absent(gone, "no-slash")


async def test_a_proof_of_absence_speaks_for_its_commit_only(keypair, verifier):
    repo = await _repo(keypair, 2)
    gone = repo.prove_absent(COLL, "three")
    then = repo.rev
    await repo.put_record(COLL, "three", Note(text="three"))
    absent = await verifier.verify_absent(gone, f"{COLL}/three")
    assert absent.rev == then < repo.rev
