"""What a peer server answers is decided in the Rust core.

`tests/test_firehose.py`, `tests/test_blobs.py`, `tests/test_doorman.py` and
`tests/test_multirepo.py` hold the behaviour, unchanged from when this was
Python. These pin the seam: the routes, the parameters each needs, the
paging and the words of every refusal come from the core, and they are the
words the Python server has always used.
"""

from __future__ import annotations

import httpx
import pytest

from fastatp import Peer, PeerServer, _core, crypto
from fastatp.server import peer_server

DID = "did:web:servebinding.example"
KEY = crypto.generate_keypair("k256")


async def _client() -> httpx.AsyncClient:
    server = await PeerServer.create(Peer(did=DID, signing_key=KEY))
    await server.put_record("com.example.note", "one", {"$type": "com.example.note", "n": 1})
    transport = httpx.ASGITransport(app=server.app)
    return httpx.AsyncClient(transport=transport, base_url="http://peer.test")


def test_the_routes_are_the_cores() -> None:
    constants = _core.serve_constants()
    assert peer_server.FIREHOSE_PATH == "/xrpc/com.atproto.sync.subscribeRepos"
    assert peer_server.GET_REPO_PATH == "/xrpc/com.atproto.sync.getRepo"
    assert peer_server.LIST_REPOS_PATH == "/xrpc/com.atproto.sync.listRepos"
    assert peer_server.GET_LATEST_COMMIT_PATH == "/xrpc/com.atproto.sync.getLatestCommit"
    assert peer_server.GET_RECORD_PATH == "/xrpc/com.atproto.sync.getRecord"
    assert peer_server.GET_BLOB_PATH == "/xrpc/com.atproto.sync.getBlob"
    assert peer_server.LIST_BLOBS_PATH == "/xrpc/com.atproto.sync.listBlobs"
    assert constants["CAR_MEDIA_TYPE"] == "application/vnd.ipld.car"
    assert constants["SEQ_HEADER"] == "x-fastatp-seq"
    assert constants["REV_HEADER"] == "x-fastatp-rev"


def test_a_refusal_is_worded_as_python_always_worded_it() -> None:
    # a DID is quoted as Python quotes it, and no DID is None
    assert _core.serve_refusal("repo-not-found", "did:web:a.example") == (
        404,
        "RepoNotFound",
        "no repo 'did:web:a.example' is served to this caller",
    )
    assert _core.serve_refusal("repo-not-found")[2] == "no repo None is served to this caller"
    assert _core.serve_refusal("record-not-found", "com.example.note", "two") == (
        404,
        "RecordNotFound",
        "no record at com.example.note/two",
    )
    assert _core.serve_refusal("blob-not-found", "bafy") == (404, "BlobNotFound", "no blob bafy")
    assert _core.serve_refusal("bad-cid") == (400, "InvalidRequest", "cid is not a valid CID")
    assert _core.serve_refusal("too-slow")[1:] == (
        "ConsumerTooSlow",
        "subscriber fell behind; reconnect with cursor",
    )
    assert _core.serve_future_cursor(9, 4)[1:] == (
        "FutureCursor",
        "cursor 9 is ahead of the stream (4)",
    )
    with pytest.raises(ValueError, match="unknown peer server refusal"):
        _core.serve_refusal("nope")


def test_missing_parameters_are_named_together() -> None:
    assert _core.serve_require([("did", True)]) is None
    assert _core.serve_require([("did", False)]) == (400, "InvalidRequest", "did is required")
    assert _core.serve_require([("did", True), ("cid", False)])[2] == "did and cid are required"
    need = [("did", False), ("collection", True), ("rkey", True)]
    assert _core.serve_require(need)[2] == "did, collection, and rkey are required"


def test_a_limit_is_a_whole_number_kept_in_range() -> None:
    assert _core.serve_limit(None) == 500
    assert _core.serve_limit("2") == 2
    assert _core.serve_limit(" 2 ") == 2
    assert _core.serve_limit("0") == 1
    assert _core.serve_limit("-3") == 1
    assert _core.serve_limit("9" * 40) == 1000
    for bad in ("", "two", "1.5", "0x10"):
        assert _core.serve_limit(bad) == (400, "InvalidRequest", "limit must be an integer")


def test_a_cursor_is_a_whole_number_or_refused() -> None:
    assert _core.serve_cursor(None) is None
    assert _core.serve_cursor("12") == 12
    assert _core.serve_cursor("0") == 0
    assert _core.serve_cursor("later") == (400, "InvalidRequest", "cursor must be an integer")


def test_a_page_says_when_more_follow() -> None:
    assert _core.serve_page_after(["a", "b", "c"], None, 2) == (["a", "b"], "b")
    assert _core.serve_page_after(["a", "b", "c"], "b", 2) == (["c"], None)
    # a blob stamped with exactly `since` has not been seen yet: it is listed
    blobs = [("bafa", "3k"), ("bafb", "3m"), ("bafc", None)]
    assert _core.serve_blobs_since(blobs, "3m") == ["bafb"]
    assert _core.serve_blobs_since(blobs, None) == ["bafa", "bafb", "bafc"]


async def test_the_server_answers_with_the_cores_words() -> None:
    async with await _client() as client:
        r = await client.get(peer_server.GET_LATEST_COMMIT_PATH)
        assert (r.status_code, r.json()) == (
            400,
            {"error": "InvalidRequest", "message": "did is required"},
        )
        r = await client.get(peer_server.GET_RECORD_PATH, params={"did": DID})
        assert r.json()["message"] == "did, collection, and rkey are required"
        r = await client.get(peer_server.GET_BLOB_PATH, params={"did": DID})
        assert r.json()["message"] == "did and cid are required"
        r = await client.get(peer_server.GET_BLOB_PATH, params={"did": DID, "cid": "nope"})
        assert (r.status_code, r.json()["message"]) == (400, "cid is not a valid CID")

        other = "did:web:nobody.example"
        r = await client.get(peer_server.GET_REPO_PATH, params={"did": other})
        assert (r.status_code, r.json()) == (
            404,
            {"error": "RepoNotFound", "message": f"no repo {other!r} is served to this caller"},
        )
        r = await client.get(
            peer_server.GET_RECORD_PATH,
            params={"did": DID, "collection": "com.example.note", "rkey": "a b"},
        )
        assert (r.status_code, r.json()) == (
            400,
            {
                "error": "InvalidRequest",
                "message": "'com.example.note/a b' is not a record path a repo could hold",
            },
        )
        for path in (peer_server.LIST_REPOS_PATH, peer_server.LIST_BLOBS_PATH):
            r = await client.get(path, params={"did": DID, "limit": "many"})
            assert (r.status_code, r.json()["message"]) == (400, "limit must be an integer"), path

        r = await client.get(peer_server.GET_REPO_PATH)
        assert r.status_code == 200
        assert r.headers["content-type"] == "application/vnd.ipld.car"
        assert r.headers["x-fastatp-seq"].isdigit() and r.headers["x-fastatp-rev"]
        r = await client.get(peer_server.LIST_REPOS_PATH)
        (listed,) = r.json()["repos"]
        assert listed["did"] == DID and listed["active"] is True and "cursor" not in r.json()
        r = await client.get(peer_server.GET_LATEST_COMMIT_PATH, params={"did": DID})
        assert r.json() == {"cid": listed["head"], "rev": listed["rev"]}
