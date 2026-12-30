"""The public reads of com.atproto.repo, for other people's tools: off
unless turned on, never of a repo that is not public, and the same answers
from a Python host and a Rust one."""

import httpx

from fastatp import Peer, PeerServer
from fastatp.crypto import encode_did_key, generate_keypair
from fastatp.identity import Identity
from fastatp.repo.repo import WriteOp
from fastatp.server.did_server import IdentityDocuments
from fastatp.server.peer_server import (
    UNSIGNED_DESCRIBE_REPO_PATH,
    UNSIGNED_GET_RECORD_PATH,
    UNSIGNED_LIST_RECORDS_PATH,
)

NOTE = "com.example.unsigned.note"
READS = (UNSIGNED_DESCRIBE_REPO_PATH, UNSIGNED_GET_RECORD_PATH, UNSIGNED_LIST_RECORDS_PATH)


def _client(server: PeerServer) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=server.app, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://alice")


async def _peer() -> Peer:
    key = generate_keypair()
    return Peer(did=encode_did_key(key.public_key()), signing_key=key)


def _notes(*rkeys: str) -> list[WriteOp]:
    return [WriteOp("create", NOTE, rkey, {"$type": NOTE, "text": rkey}) for rkey in rkeys]


async def test_they_are_off_unless_turned_on():
    server = await PeerServer.create(await _peer())
    await server.apply_writes(_notes("a"))
    async with _client(server) as client:
        for path in READS:
            asked = {"repo": server.repo.did, "collection": NOTE, "rkey": "a"}
            assert (await client.get(path, params=asked)).status_code == 404


async def test_a_public_peer_told_to_answers_them(tmp_path):
    identity = await Identity.bootstrap(domain="alice.example.com", state_dir=tmp_path)
    documents = IdentityDocuments()
    document = identity.pretty_document(handle="alice.example.com")
    documents.publish(identity, document)
    server = identity.create_server(identity_documents=documents, unsigned_reads=True)
    await server.apply_writes(_notes("a", "b", "c"))
    await server.put_record("com.example.unsigned.zoo", "one", {"n": 1})
    await server.put_record(f"{NOTE}.sub", "one", {"n": 1})  # its path sorts before NOTE's
    did = identity.did
    held = dict(server.repo.list_records(NOTE))

    async with _client(server) as client:

        async def ask(path, **params):
            answer = await client.get(path, params=params)
            return answer.status_code, answer.json()

        for who in (did, "alice.example.com", "Alice.Example.Com"):
            status, body = await ask(UNSIGNED_DESCRIBE_REPO_PATH, repo=who)
            assert status == 200
            assert body == {
                "handle": "alice.example.com",
                "did": did,
                "didDoc": document.to_json_dict(),
                "collections": server.repo.collections(),
                "handleIsCorrect": True,
            }
        assert body["collections"] == [NOTE, f"{NOTE}.sub", "com.example.unsigned.zoo"]

        def one(rkey):
            value = {"$type": NOTE, "text": rkey}
            return {"uri": f"at://{did}/{NOTE}/{rkey}", "cid": str(held[rkey]), "value": value}

        of = {"repo": did, "collection": NOTE}
        assert await ask(UNSIGNED_LIST_RECORDS_PATH, **of, limit=2) == (
            200,
            {"records": [one("c"), one("b")], "cursor": "b"},
        )
        assert await ask(UNSIGNED_LIST_RECORDS_PATH, **of, limit=2, cursor="b") == (
            200,
            {"records": [one("a")]},
        )
        assert await ask(UNSIGNED_LIST_RECORDS_PATH, **of, reverse="true", cursor="a") == (
            200,
            {"records": [one("b"), one("c")]},
        )
        nothing = {"repo": did, "collection": "com.example.unsigned.none"}
        assert await ask(UNSIGNED_LIST_RECORDS_PATH, **nothing) == (200, {"records": []})

        assert await ask(UNSIGNED_GET_RECORD_PATH, **of, rkey="a") == (200, one("a"))
        now = str(held["a"])
        assert await ask(UNSIGNED_GET_RECORD_PATH, **of, rkey="a", cid=now) == (200, one("a"))
        gone = (400, {"error": "RecordNotFound", "message": f"no record at {NOTE}/a"})
        old = str(held["b"])
        assert await ask(UNSIGNED_GET_RECORD_PATH, **of, rkey="a", cid=old) == gone

        def bad(message):
            return 400, {"error": "InvalidRequest", "message": message}

        assert await ask(UNSIGNED_DESCRIBE_REPO_PATH) == bad("repo is required")
        assert await ask(UNSIGNED_LIST_RECORDS_PATH, repo=did) == bad(
            "repo and collection are required"
        )
        assert await ask(UNSIGNED_GET_RECORD_PATH, **of) == bad(
            "repo, collection, and rkey are required"
        )
        assert await ask(UNSIGNED_GET_RECORD_PATH, **of, rkey="a", cid="x") == bad(
            "cid is not a valid CID"
        )
        # said of the question, whether or not there is such a record
        assert await ask(UNSIGNED_GET_RECORD_PATH, **of, rkey="z", cid="x") == bad(
            "cid is not a valid CID"
        )
        assert await ask(UNSIGNED_GET_RECORD_PATH, **of, rkey="a b") == bad(
            f"'{NOTE}/a b' is not a record path a repo could hold"
        )
        assert await ask(UNSIGNED_LIST_RECORDS_PATH, **of, limit="x") == bad(
            "limit must be an integer"
        )
        for limit in (0, 101):
            assert await ask(UNSIGNED_LIST_RECORDS_PATH, **of, limit=limit) == bad(
                "limit must be from 1 to 100"
            )
        for who in ("did:web:nobody.example", "nobody.example", "not a name"):
            status, body = await ask(UNSIGNED_DESCRIBE_REPO_PATH, repo=who)
            assert (status, body["error"]) == (400, "RepoNotFound")


async def test_every_public_repo_here_is_read_and_no_private_one():
    server = await PeerServer.create(await _peer(), unsigned_reads=True)
    boards = await (await _peer()).create_repo()
    await boards.apply_writes(_notes("a"))
    await server.register(boards, public=True)
    private = await (await _peer()).create_repo()
    await private.apply_writes(_notes("a"))
    await server.register(private)

    async with _client(server) as client:
        body = (await client.get(UNSIGNED_DESCRIBE_REPO_PATH, params={"repo": boards.did})).json()
        assert body["collections"] == [NOTE] and body["didDoc"]["id"] == boards.did
        assert body["didDoc"]["verificationMethod"]  # a did:key's document is in its name
        assert (body["handle"], body["handleIsCorrect"]) == ("handle.invalid", False)

        # byte for byte what a repo that was never here is answered with
        never = "did:key:zNobody"
        for path in READS:
            asked = {"collection": NOTE, "rkey": "a"}
            hidden = await client.get(path, params={"repo": private.did, **asked})
            missing = await client.get(path, params={"repo": never, **asked})
            assert hidden.status_code == missing.status_code == 400
            assert hidden.content.replace(private.did.encode(), never.encode()) == missing.content
            assert hidden.json()["error"] == "RepoNotFound"


async def test_nothing_there_writes():
    server = await PeerServer.create(await _peer(), unsigned_reads=True)
    async with _client(server) as client:
        for path in READS:
            assert (await client.post(path, json={})).status_code == 405
        for write in ("createRecord", "putRecord", "deleteRecord", "applyWrites"):
            answer = await client.post(f"/xrpc/com.atproto.repo.{write}", json={})
            assert answer.status_code == 404


async def test_a_record_that_cannot_be_read_is_not_called_missing():
    server = await PeerServer.create(await _peer(), unsigned_reads=True)
    await server.apply_writes(_notes("a"))
    ((_rkey, cid),) = server.repo.list_records(NOTE)
    server.repo.store.delete(cid)
    async with _client(server) as client:
        for path in READS[1:]:
            asked = {"repo": server.repo.did, "collection": NOTE, "rkey": "a"}
            assert (await client.get(path, params=asked)).status_code == 500
