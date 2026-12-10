"""A repo CAR is the whole repo: one that lacks a record the signed tree
names is refused by everything that reads a whole repo, and is never taken
for a smaller one."""

from __future__ import annotations

import pytest

from fastatp import Peer, PeerServer, RepoError, RepoMirror, build_did_document, crypto
from fastatp.lexicon import Lexicon
from fastatp.repo.car import decode_car, encode_car
from fastatp.repo.repo import Repo
from fastatp.repo.sync import sync_frame_body

DID = "did:web:whole.example"
KEY = crypto.generate_keypair("k256")
DOC = build_did_document(did=DID, signing_key=KEY.public_key())


class Note(Lexicon):
    nsid = "com.example.test.wholeNote"
    text: str


async def _resolver(did: str):
    return DOC if did == DID else None


async def _cut_cars() -> tuple[bytes, list[bytes], str]:
    """A repo's CAR, the same CAR with each record's block left out in
    turn, and the repo's rev."""
    server = await PeerServer.create(Peer(did=DID, signing_key=KEY))
    for index in range(3):
        await server.put_record(Note.nsid, f"n{index}", Note(text=str(index)))
    full = server.repo.export_car()
    roots, blocks = decode_car(full)
    _, entries, _ = Repo.read_car(full, KEY.public_key())
    assert len(entries) == 3
    cut = [
        encode_car(roots, {cid: data for cid, data in blocks.items() if cid != absent})
        for absent in entries.values()
    ]
    return full, cut, server.repo.rev


async def test_a_repo_car_without_one_of_its_records_is_not_read_as_the_repo():
    full, cut, _ = await _cut_cars()
    Repo.read_car(full, KEY.public_key())
    for car in cut:
        with pytest.raises(RepoError, match="missing"):
            Repo.read_car(car, KEY.public_key())


async def test_a_follower_does_not_adopt_a_repo_cut_short():
    full, cut, _ = await _cut_cars()
    for car in cut:
        mirror = RepoMirror(DID, resolver=_resolver)
        with pytest.raises(RepoError, match="missing"):
            await mirror.load_checkpoint(car)
        assert mirror.status is None and mirror.entries == {}
        # and the whole one is taken
        await mirror.load_checkpoint(full)
        assert len(mirror.entries) == 3


async def test_a_sync_that_brings_the_tree_and_not_the_records_asks_for_the_repo():
    _, cut, rev = await _cut_cars()
    mirror = RepoMirror(DID, resolver=_resolver)
    await mirror.apply_sync(sync_frame_body(DID, 1, rev, cut[0], "2026-12-10T00:00:00Z"))
    # nothing adopted; the state is one to fetch
    assert mirror.commit is None and mirror.status is None
    assert mirror.entries == {} and mirror.resync_target is not None
