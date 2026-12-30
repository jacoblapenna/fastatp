"""The newest records of a collection, signed: Repo.prove_newest() makes the
proof, a host answers with it, and Peer.verify_newest() checks that nothing
was left out."""

import httpx
import pytest

from fastatp import (
    Lexicon,
    NotAuthorized,
    Peer,
    PeerServer,
    Repo,
    SignatureInvalid,
    SignerMismatch,
    parse_record,
)
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.exceptions import LexiconValidationError
from fastatp.peer import VerifiedNewest
from fastatp.repo.car import decode_car, encode_car
from fastatp.server.peer_server import GET_NEWEST_RECORDS_PATH


class Post(Lexicon):
    nsid = "com.example.test.newestPost"
    text: str


COLL = Post.nsid
# collections that sort right beside it, before and after
BESIDE = [COLL[:-1], f"{COLL}-x.sub", f"{COLL}.sub", f"{COLL}s"]


async def _repo(posts: int) -> Repo:
    key = generate_keypair()
    repo = await Peer(did=encode_did_key(key.public_key()), signing_key=key).create_repo()
    for index in range(posts):
        # `-` and `~` are the first and last characters a key may start with
        rkey = {0: "-", 1: "~~"}.get(index, f"n{index:04d}")
        await repo.put_record(COLL, rkey, Post(text=str(index)))
        await repo.put_record(BESIDE[index % 4], rkey, {"$type": BESIDE[index % 4], "n": index})
    return repo


@pytest.mark.parametrize("posts", [0, 1, 7, 60])
async def test_they_are_what_the_repo_holds_and_never_fewer(posts):
    repo = await _repo(posts)
    held = [rkey for rkey, _cid in repo.list_records(COLL)][::-1]
    for limit in (1, 5, 100):
        for before in (None, "n0040"):
            car = repo.prove_newest(COLL, limit, before=before)
            read = await Peer().verify_newest(
                car, COLL, limit, before=before, expected_signer=repo.did
            )
            assert isinstance(read, VerifiedNewest)
            older = [rkey for rkey in held if before is None or rkey < before]
            assert [one.rkey for one in read.records] == older[:limit]
            assert read.more == (len(older) > limit)
            assert (read.issuer_did, read.rev, read.collection) == (repo.did, repo.rev, COLL)
            assert read.algorithm is not None
            for one in read.records:
                assert one.record == repo.get_record(COLL, one.rkey)
                assert isinstance(parse_record(one.record), Post)
            # whichever block is left out, that is an error, never fewer
            roots, blocks = decode_car(car)
            for dropped in blocks:
                cut = encode_car(roots, {cid: b for cid, b in blocks.items() if cid != dropped})
                with pytest.raises(SignatureInvalid, match=r"^proof"):
                    await Peer().verify_newest(cut, COLL, limit, before=before)


async def test_a_page_at_a_time_reads_them_all():
    repo = await _repo(60)
    read, before = [], None
    while True:
        car = repo.prove_newest(COLL, 7, before=before)
        page = await Peer().verify_newest(car, COLL, 7, before=before)
        read += [one.rkey for one in page.records]
        if not page.more:
            break
        before = page.records[-1].rkey
    assert read == [rkey for rkey, _cid in repo.list_records(COLL)][::-1]


async def test_a_proof_is_held_to_its_signer_its_question_and_its_commit():
    repo = await _repo(20)
    then = repo.rev
    car = repo.prove_newest(COLL, 3)
    with pytest.raises(SignerMismatch):
        await Peer().verify_newest(car, COLL, 3, expected_signer="did:web:bob.example")
    with pytest.raises(SignatureInvalid, match=r"leaves out|does not bring"):
        await Peer().verify_newest(car, COLL, 10)
    with pytest.raises(SignatureInvalid, match="is not a record path"):
        await Peer().verify_newest(car, "a/b", 3)
    with pytest.raises(ValueError, match="invalid MST key: 'a/b'"):
        repo.prove_newest("a/b", 3)
    # an old one is sound, and its rev says how old
    await repo.put_record(COLL, "~~~", Post(text="the last"))
    assert (await Peer().verify_newest(car, COLL, 3)).rev == then < repo.rev


async def test_the_authorize_hook_is_asked_for_every_type_found():
    repo = await _repo(3)
    await repo.put_record(COLL, "~~~", {"$type": "com.example.test.admin", "do": "it"})
    car = repo.prove_newest(COLL, 3)
    asked = []

    async def authorize(issuer, nsid, context):
        asked.append((issuer, nsid, context))
        return nsid == COLL

    with pytest.raises(NotAuthorized, match=r"com\.example\.test\.admin"):
        await Peer(authorize=authorize).verify_newest(car, COLL, 3, context="here")
    assert asked == [(repo.did, COLL, "here"), (repo.did, "com.example.test.admin", "here")]
    # and for the collection even when there is nothing in it
    empty = repo.prove_newest("com.example.test.none", 3)
    with pytest.raises(NotAuthorized):
        await Peer(authorize=authorize).verify_newest(empty, "com.example.test.none", 3)


async def test_one_bad_record_does_not_spoil_the_others():
    repo = await _repo(3)
    await repo.put_record(COLL, "~~~", {"$type": COLL, "text": 7})
    car = repo.prove_newest(COLL, 2)
    read = await Peer(authorize=lambda *_: True).verify_newest(car, COLL, 2)
    with pytest.raises(LexiconValidationError):
        parse_record(read.records[0].record)
    assert isinstance(parse_record(read.records[1].record), Post)


async def test_a_host_answers_with_the_proof_and_only_to_who_may_read():
    key = generate_keypair()
    peer = Peer(did=encode_did_key(key.public_key()), signing_key=key)
    server = await PeerServer.create(peer)
    for index in range(5):
        await server.put_record(COLL, f"n{index}", Post(text=str(index)))
    private = await _repo(2)
    await server.register(private)
    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://alice") as client:

        async def ask(**params):
            answer = await client.get(GET_NEWEST_RECORDS_PATH, params=params)
            if answer.status_code == 200:
                return answer
            return answer.status_code, answer.json()["error"], answer.json()["message"]

        answer = await ask(did=peer.did, collection=COLL, limit=2)
        assert answer.headers["content-type"] == "application/vnd.ipld.car"
        read = await Peer().verify_newest(answer.content, COLL, 2, expected_signer=peer.did)
        assert [one.rkey for one in read.records] == ["n4", "n3"] and read.more
        answer = await ask(did=peer.did, collection=COLL, limit=9, before="n3")
        read = await Peer().verify_newest(answer.content, COLL, 9, before="n3")
        assert [one.rkey for one in read.records] == ["n2", "n1", "n0"] and not read.more

        bad = (400, "InvalidRequest")
        assert await ask(did=peer.did) == (*bad, "did, collection, and limit are required")
        assert await ask(did=peer.did, collection=COLL, limit="many") == (
            *bad,
            "limit must be an integer",
        )
        assert await ask(did=peer.did, collection=COLL, limit=1001) == (
            *bad,
            "limit must be from 1 to 1000",
        )
        assert await ask(did=peer.did, collection="a/b", limit=1) == (
            *bad,
            "'a/b' is not a record path a repo could hold",
        )
        # a private repo is answered as one that was never here
        never = await ask(did="did:web:nobody.example", collection=COLL, limit=1)
        hidden = await ask(did=private.did, collection=COLL, limit=1)
        assert never[:2] == hidden[:2] == (404, "RepoNotFound")
        assert hidden[2].replace(private.did, "did:web:nobody.example") == never[2]
