"""The repo intake route: a host takes in a pushed repo, checked against
the pusher's chain (todo 0204). The Rust twin is
``rust/crates/fastatp/tests/repo_intake.rs``."""

from __future__ import annotations

import httpx
import pytest

from fastatp import Peer, PeerServer, crypto
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.did.document import build_did_document
from fastatp.repo.repo import Repo
from fastatp.repo.storage import MemoryStorage
from fastatp.server.peer_server import ResolvedCaller
from fastatp.server.repo_intake import Push, RepoIntake

DOMAIN = "shelf.example"
NOTE = "com.example.note"


def _hash(key) -> str:
    return rotation_key_hash(key.public_key())


class Shelf:
    """One identity's chain on a host's shelf, and the pen it names."""

    def __init__(self) -> None:
        self.pen = crypto.generate_keypair("k256")
        self.rotation = crypto.generate_key(crypto.ROTATION_ALGORITHM)
        self.chain = ContinuityChain.create(DOMAIN, self.pen.public_key(), [_hash(self.rotation)])
        self.did = self.chain.twin_did

    async def chains(self, slug: str) -> dict | None:
        return self.chain.to_json() if slug == self.chain.slug else None

    def rotate(self, pen=None) -> None:
        """A new pen, named by a longer chain on the shelf."""
        spent, self.rotation = self.rotation, crypto.generate_key(crypto.ROTATION_ALGORITHM)
        self.pen = pen if pen is not None else crypto.generate_keypair("k256")
        page = build_did_document(
            did=self.did,
            signing_key=self.pen.public_key(),
            also_known_as=[f"did:web:{DOMAIN}"],
            next_rotation_key_hashes=[_hash(self.rotation)],
        )
        self.chain.append(page, spent)


async def _server(intake: RepoIntake) -> PeerServer:
    server = await PeerServer.create(
        Peer(did="did:web:host.example", signing_key=crypto.generate_keypair("k256"))
    )
    intake.install(server)
    return server


async def _push(server: PeerServer, did: str, car: bytes, path: str = "/push-car"):
    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://host") as client:
        return await client.post(path, params={"did": did} if did else {}, content=car)


async def _written(did: str, pen, *texts: str) -> tuple[Repo, list[bytes]]:
    """A repo the pen writes, and a checkpoint CAR after each write."""
    repo = await Repo.create(did, pen)
    cars = [repo.export_car()]
    for i, text in enumerate(texts):
        await repo.put_record(NOTE, f"n{i}", {"$type": NOTE, "text": text})
        cars.append(repo.export_car())
    return repo, cars


async def test_a_push_is_hosted_then_updated_and_a_replay_is_refused():
    shelf = Shelf()
    server = await _server(RepoIntake(shelf.chains))
    _repo, cars = await _written(shelf.did, shelf.pen, "one")

    first = await _push(server, shelf.did, cars[0])
    assert first.status_code == 201 and first.json()["hosting"] == shelf.did
    hosted = server.hosted_repo(shelf.did)
    assert hosted is not None and hosted.frozen  # the host never holds the pen

    update = await _push(server, shelf.did, cars[1])
    assert update.status_code == 200 and update.json()["accepted"] == hosted.rev
    assert hosted.get_record(NOTE, "n0") is not None

    for old in cars:  # the same checkpoint again, or an older one
        replay = await _push(server, shelf.did, old)
        assert replay.status_code == 409 and replay.json()["error"] == "Stale"


async def test_a_foreign_repo_and_a_wrong_signature_are_refused():
    shelf, stranger = Shelf(), Shelf()
    server = await _server(RepoIntake(shelf.chains))

    # a DID this host's shelf does not hold
    _repo, cars = await _written(stranger.did, stranger.pen)
    refused = await _push(server, stranger.did, cars[0])
    assert refused.status_code == 404 and refused.json()["error"] == "NotShelved"
    elsewhere = "did:web:elsewhere.example:" + shelf.chain.slug  # ends the same way
    assert (await _push(server, elsewhere, cars[0])).status_code == 404

    # a shelved DID, signed by a pen its chain does not name
    _repo, forged = await _written(shelf.did, crypto.generate_keypair("k256"))
    bad = await _push(server, shelf.did, forged[0])
    assert bad.status_code == 400 and bad.json()["error"] == "BadCar"

    # signed by the right pen, but another DID's repo
    _repo, other = await _written(stranger.did, shelf.pen)
    assert (await _push(server, shelf.did, other[0])).status_code == 400

    assert server.hosted_repo(shelf.did) is None
    assert (await _push(server, "", b"")).json()["error"] == "MissingDid"


async def test_a_did_key_is_refused_by_default_and_taken_by_a_rule_that_says_so():
    shelf = Shelf()
    device = crypto.generate_keypair("p256")
    device_did = crypto.encode_did_key(device.public_key())
    _repo, cars = await _written(device_did, device, "from the device")

    server = await _server(RepoIntake(shelf.chains))
    refused = await _push(server, device_did, cars[0])
    assert refused.status_code == 403 and refused.json()["error"] == "Refused"

    seen: list[Push] = []

    async def devices_too(push: Push) -> bool:
        seen.append(push)
        return push.shelved or push.did.startswith("did:key:")

    server = await _server(RepoIntake(shelf.chains, accept=devices_too))
    assert (await _push(server, device_did, cars[0])).status_code == 201
    assert (await _push(server, device_did, cars[1])).status_code == 200
    assert [(p.shelved, p.hosted) for p in seen] == [(False, False), (False, True)]
    assert seen[1].size == len(cars[1]) and seen[1].rev == server.hosted_repo(device_did).rev
    bad = await _push(server, "did:key:zNotAKey", cars[0])
    assert bad.status_code == 400 and bad.json()["error"] == "BadDid"


async def test_the_owner_is_the_pen_the_chain_head_names_now():
    shelf = Shelf()
    server = await _server(RepoIntake(shelf.chains))
    _repo, cars = await _written(shelf.did, shelf.pen)
    assert (await _push(server, shelf.did, cars[0])).status_code == 201
    host = server._resolve_host(shelf.did)
    assert host is not None

    def pen_of(key) -> ResolvedCaller:
        return ResolvedCaller(crypto.encode_did_key(key.public_key()), "signature")

    old = shelf.pen
    assert await PeerServer._is_owner(pen_of(old), host)
    shelf.rotate()  # a longer chain lands on the shelf: nothing pushed yet
    assert not await PeerServer._is_owner(pen_of(old), host)
    assert await PeerServer._is_owner(pen_of(shelf.pen), host)


async def test_a_push_after_rotation_must_be_signed_by_the_new_pen():
    shelf = Shelf()
    server = await _server(RepoIntake(shelf.chains))
    repo, cars = await _written(shelf.did, shelf.pen)
    assert (await _push(server, shelf.did, cars[0])).status_code == 201
    old = shelf.pen
    shelf.rotate()
    await repo.put_record(NOTE, "late", {"$type": NOTE, "text": "old pen"})
    assert (await _push(server, shelf.did, repo.export_car())).status_code == 400
    repo.signer = crypto.as_signer(shelf.pen)
    await repo.put_record(NOTE, "new", {"$type": NOTE, "text": "new pen"})
    assert (await _push(server, shelf.did, repo.export_car())).status_code == 200
    assert old is not shelf.pen


async def test_a_stolen_pen_cannot_shut_the_owner_out_with_a_later_rev():
    """What is held binds a push only while the key that signed it still
    writes the repo. A thief with the old pen pushes a checkpoint whose rev
    is ahead of the owner's; after the rotation the owner's push lands
    anyway, the thief's is refused, and a replay of the owner's is Stale."""
    shelf = Shelf()
    server = await _server(RepoIntake(shelf.chains))
    stolen, cars = await _written(shelf.did, shelf.pen)
    assert (await _push(server, shelf.did, cars[0])).status_code == 201

    new_pen = crypto.generate_keypair("k256")
    _owner, owned = await _written(shelf.did, new_pen, "mine")  # signed first
    await stolen.put_record(NOTE, "x", {"$type": NOTE, "text": "the thief's"})
    thief = stolen.export_car()  # signed later: its rev is ahead
    assert (await _push(server, shelf.did, thief)).status_code == 200

    shelf.rotate(new_pen)
    landed = await _push(server, shelf.did, owned[-1])
    assert landed.status_code == 200, landed.json()
    assert (await _push(server, shelf.did, thief)).status_code == 400
    again = await _push(server, shelf.did, owned[-1])
    assert again.status_code == 409 and again.json()["error"] == "Stale"
    hosted = server.hosted_repo(shelf.did)
    assert hosted is not None and hosted.get_record(NOTE, "x") is None


async def test_a_restart_with_durable_storage_still_refuses_a_replay():
    shelf = Shelf()
    storage = MemoryStorage()  # stands in for a durable store across the restart
    server = await _server(RepoIntake(shelf.chains, storage=storage))
    _repo, cars = await _written(shelf.did, shelf.pen, "one", "two")
    assert (await _push(server, shelf.did, cars[0])).status_code == 201
    assert (await _push(server, shelf.did, cars[2])).status_code == 200

    intake = RepoIntake(shelf.chains, storage=storage)
    restarted = await _server(intake)
    assert (await _push(restarted, shelf.did, cars[1])).status_code == 409
    assert await intake.restore(shelf.did)
    assert restarted.hosted_repo(shelf.did).rev == server.hosted_repo(shelf.did).rev
    assert not await intake.restore(Shelf().did)  # nothing stored for it


async def test_a_push_over_the_size_limit_is_refused():
    shelf = Shelf()
    server = await _server(RepoIntake(shelf.chains, max_bytes=64, path="/repo"))
    _repo, cars = await _written(shelf.did, shelf.pen)
    too_large = await _push(server, shelf.did, cars[0], path="/repo")
    assert too_large.status_code == 413 and too_large.json()["error"] == "TooLarge"


async def test_an_intake_is_installed_once():
    intake = RepoIntake(Shelf().chains)
    await _server(intake)
    with pytest.raises(ValueError, match="already installed"):
        await _server(intake)
