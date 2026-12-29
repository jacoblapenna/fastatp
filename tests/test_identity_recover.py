"""An identity whose pen is gone recovers on new metal with its rotation key.

The new machine is given the identity's public state (identity.json,
chain.json and the repo) and the rotation key the person kept off the old
one. It mints a pen, or is handed a hardware one; the old pen is never
needed. A follower that held the old chain accepts the new one from the
chain alone.
"""

import json
import shutil
import time

import pytest
from starlette.testclient import TestClient

from fastatp import Identity, PeerServer, SoftwareSigner, _core, crypto
from fastatp.did.continuity import ContinuityChain
from fastatp.exceptions import DIDDocumentInvalid, IdentityError, RepoError
from fastatp.repo.repo import Repo
from fastatp.repo.storage import SqliteStorage
from fastatp.repo.sync import decode_frame
from fastatp.server.peer_server import FIREHOSE_PATH
from fastatp.tid import TidClock, encode_tid

DOMAIN = "alice.example"
NOTE = "com.example.note"


def _cold_key():
    return crypto.generate_key(crypto.ROTATION_ALGORITHM)


def _next():
    return [crypto.encode_did_key(_cold_key().public_key())]


class _HardwareSigner:
    """A pen the process cannot hold: not a PrivateKey, signs on request."""

    def __init__(self) -> None:
        self._inner = SoftwareSigner(crypto.generate_keypair("p256"))

    @property
    def public_key(self):
        return self._inner.public_key

    async def sign(self, message: bytes) -> bytes:
        return await self._inner.sign(message)


def _extends(held: ContinuityChain, now: ContinuityChain) -> None:
    """A follower's check of a recovery: the chain certifies itself, keeps
    its twin, and extends the one the follower held."""
    now.verify()
    assert now.twin_did == held.twin_did
    assert now.to_json()["chain"][: len(held.pages)] == held.to_json()["chain"]


async def test_an_identity_whose_software_pen_is_gone_recovers(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    await identity.repo.put_record(NOTE, "a", {"text": "before"})
    cold = identity.rotation_private_key
    assert cold is not None and identity.chain is not None
    old_pen = identity.signer.public_key
    held = ContinuityChain.from_json(identity.chain.to_json())
    # the new metal: the public state, without the pen
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    with pytest.raises(FileNotFoundError):
        await Identity.load(state_dir=new)

    # a wrong rotation key, or no next one, is refused, and nothing is written
    before = (new / "chain.json").read_bytes()
    with pytest.raises(DIDDocumentInvalid):
        await Identity.recover(
            state_dir=new, rotation_private_key=_cold_key(), next_rotation_keys=_next()
        )
    with pytest.raises(IdentityError, match="next rotation key"):
        await Identity.recover(state_dir=new, rotation_private_key=cold, next_rotation_keys=[])
    assert (new / "chain.json").read_bytes() == before
    assert not (new / "signing.key").exists()

    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=cold, next_rotation_keys=_next()
    )
    assert recovered.did == identity.did
    assert recovered.chain is not None
    _extends(held, recovered.chain)
    assert len(recovered.chain.pages) == 2
    pen = recovered.signer.public_key
    assert crypto.encode_multikey(pen) != crypto.encode_multikey(old_pen)
    # the head is signed by the new pen, and the old one signs for nothing
    assert recovered.repo.commit.verify(pen)
    assert not recovered.repo.commit.verify(old_pen)
    assert recovered.repo.get_record(NOTE, "a") == {"text": "before"}
    assert recovered.pretty_document().get_verification_method().public_key() == pen

    # the rotation key is spent, and the recovered identity loads
    with pytest.raises(DIDDocumentInvalid):
        await Identity.recover(state_dir=new, rotation_private_key=cold, next_rotation_keys=_next())
    loaded = await Identity.load(state_dir=new)
    assert crypto.encode_multikey(loaded.signer.public_key) == crypto.encode_multikey(pen)
    await loaded.repo.put_record(NOTE, "b", {"text": "after"})


async def test_an_identity_whose_hardware_pen_is_gone_recovers_onto_a_new_one(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    bricked = _HardwareSigner()
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old, signer=bricked)
    cold = identity.rotation_private_key
    assert cold is not None and identity.chain is not None
    held = ContinuityChain.from_json(identity.chain.to_json())
    shutil.copytree(old, new)

    fresh = _HardwareSigner()
    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=cold, next_rotation_keys=_next(), signer=fresh
    )
    assert recovered.chain is not None
    _extends(held, recovered.chain)
    assert recovered.repo.commit.verify(fresh.public_key)
    assert not recovered.repo.commit.verify(bricked.public_key)
    meta = json.loads((new / "identity.json").read_text(encoding="utf-8"))
    assert meta["pen"] == "external"
    assert meta["public_key"] == crypto.encode_multikey(fresh.public_key)
    assert not (new / "signing.key").exists()
    with pytest.raises(IdentityError, match="hardware"):
        await Identity.load(state_dir=new)
    await Identity.load(state_dir=new, signer=fresh)


async def test_a_persisted_rotation_key_that_signed_the_recovery_is_removed(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    with pytest.warns(UserWarning):
        identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old, persist_rotation_key=True)
    cold = identity.rotation_private_key
    assert cold is not None
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    with pytest.warns(UserWarning, match="spent by this recovery"):
        await Identity.recover(state_dir=new, rotation_private_key=cold, next_rotation_keys=_next())
    assert not (new / "rotation.key").exists()


async def test_what_cannot_be_recovered_is_refused(tmp_path):
    cold = _cold_key()
    with pytest.raises(IdentityError, match="holds no identity"):
        await Identity.recover(
            state_dir=tmp_path / "nothing", rotation_private_key=cold, next_rotation_keys=_next()
        )
    # a did:key's name is its key: there is nothing to recover it to
    await Identity.bootstrap(state_dir=tmp_path / "key")
    with pytest.raises(IdentityError, match="did:key"):
        await Identity.recover(
            state_dir=tmp_path / "key", rotation_private_key=cold, next_rotation_keys=_next()
        )


def _snapshot(directory) -> dict[str, bytes]:
    return {
        str(path.relative_to(directory)): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


async def test_a_refused_recovery_leaves_the_state_as_it_was(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    before = _snapshot(new)

    # a rotation key the chain does not list
    with pytest.raises(DIDDocumentInvalid):
        await Identity.recover(
            state_dir=new, rotation_private_key=_cold_key(), next_rotation_keys=_next()
        )
    assert _snapshot(new) == before
    # no next rotation key: the chain would end with nothing to recover it
    with pytest.raises(IdentityError, match="rotation key"):
        await Identity.recover(state_dir=new, rotation_private_key=cold, next_rotation_keys=[])
    assert _snapshot(new) == before


async def test_what_was_not_brought_is_refused_with_the_state_as_it_was(tmp_path):
    old, bare = tmp_path / "old", tmp_path / "bare"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    bare.mkdir()
    shutil.copy(old / "identity.json", bare / "identity.json")
    # no chain
    with pytest.raises(IdentityError, match=r"chain\.json"):
        await Identity.recover(
            state_dir=bare, rotation_private_key=cold, next_rotation_keys=_next()
        )
    # a chain and no repo: refused before a database is created
    shutil.copy(old / "chain.json", bare / "chain.json")
    before = _snapshot(bare)
    with pytest.raises(IdentityError, match="no repo"):
        await Identity.recover(
            state_dir=bare, rotation_private_key=cold, next_rotation_keys=_next()
        )
    assert _snapshot(bare) == before


async def test_a_repo_the_old_pen_did_not_sign_is_not_recovered(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    new.mkdir()
    for name in ("identity.json", "chain.json"):
        shutil.copy(old / name, new / name)
    # the repo brought is one a stranger signed as this DID
    storage = SqliteStorage(new)
    forged = await Repo.create(identity.did, crypto.generate_keypair(), storage=storage)
    await forged.put_record(NOTE, "a", {"text": "forged"})
    storage.close()
    chain = (new / "chain.json").read_bytes()
    with pytest.raises(IdentityError, match="does not verify"):
        await Identity.recover(state_dir=new, rotation_private_key=cold, next_rotation_keys=_next())
    assert (new / "chain.json").read_bytes() == chain
    assert not (new / "signing.key").exists()


async def test_a_rotation_key_that_did_not_sign_the_recovery_stays(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    other = crypto.private_key_bytes(_cold_key())
    (new / "rotation.key").write_bytes(other)
    await Identity.recover(state_dir=new, rotation_private_key=cold, next_rotation_keys=_next())
    assert (new / "rotation.key").read_bytes() == other


async def test_a_recovery_interrupted_before_the_head_was_re_signed_is_finished_by_load(tmp_path):
    old, new, saved = tmp_path / "old", tmp_path / "new", tmp_path / "saved"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    old_pen = identity.signer.public_key
    assert cold is not None
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    shutil.copytree(new, saved)
    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=cold, next_rotation_keys=_next()
    )
    new_pen = recovered.signer.public_key
    # the crash: the chain and the pen were written, the repo was not
    for running in (identity, recovered):  # Windows deletes no open file
        assert isinstance(running.storage, SqliteStorage)
        running.storage.close()
    for name in ("blocks.sqlite", "blocks.sqlite-wal", "blocks.sqlite-shm"):
        (new / name).unlink(missing_ok=True)
        if (saved / name).exists():
            shutil.copy(saved / name, new / name)
    with pytest.warns(UserWarning, match="re-signed"):
        loaded = await Identity.load(state_dir=new)
    assert loaded.repo.commit.verify(new_pen)
    assert not loaded.repo.commit.verify(old_pen)


async def test_a_shelved_identity_mints_reopens_rotates_and_recovers(tmp_path):
    """An identity minted under its slug alone: the slug DID is the DID, and
    the state directory, rotation and recovery work as for any other."""
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old, shelved=True)
    assert identity.chain is not None
    did = identity.did
    assert did == identity.chain.twin_did == f"did:web:{DOMAIN}:{identity.chain.slug}"
    # one DID, one document: the head of its chain, which names nothing else
    assert identity.twin_document().id == did
    assert identity.twin_document().also_known_as == []
    with pytest.raises(IdentityError, match="only DID"):
        identity.pretty_document()
    assert identity.repo.did == did
    await identity.repo.put_record(NOTE, "a", {"text": "before"})
    first_cold = identity.rotation_private_key
    assert first_cold is not None

    # reopened: bootstrap loads what is there, whatever it is asked to mint
    for shelved in (True, False):
        again = await Identity.bootstrap(domain=DOMAIN, state_dir=old, shelved=shelved)
        assert again.did == did

    # rotated: the page is the same DID under a new pen
    second_cold = _cold_key()
    new_pen = crypto.generate_keypair()
    await again.rotate(
        new_pen, first_cold, next_rotation_keys=[crypto.encode_did_key(second_cold.public_key())]
    )
    assert again.did == did and again.chain is not None
    again.chain.verify()
    assert again.chain.twin_did == did and again.twin_document().id == did
    assert again.twin_document().also_known_as == []
    held = ContinuityChain.from_json(again.chain.to_json())

    # recovered onto a new pen, with the pen gone
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=second_cold, next_rotation_keys=_next()
    )
    assert recovered.did == did and recovered.chain is not None
    _extends(held, recovered.chain)
    assert len(recovered.chain.pages) == 3
    assert recovered.repo.get_record(NOTE, "a") == {"text": "before"}
    loaded = await Identity.load(state_dir=new)
    assert loaded.did == did

    # with no domain it mints nothing, and still opens what is there
    with pytest.raises(IdentityError, match="needs a domain"):
        await Identity.bootstrap(state_dir=tmp_path / "none", shelved=True)
    assert (await Identity.bootstrap(state_dir=new, shelved=True)).did == did


async def test_a_shelved_identity_names_its_services_on_its_chain(tmp_path):
    """Services sit on a page after the first, signed by a rotation key, and
    every later page keeps them."""
    from fastatp.did.document import Service

    def repo_at(endpoint: str) -> Service:
        return Service(
            id="#atproto_pds", type="AtprotoPersonalDataServer", service_endpoint=endpoint
        )

    def named(identity: Identity) -> list[str]:
        entries = identity.twin_document().service
        assert all(
            (entry.id, entry.type) == ("#atproto_pds", "AtprotoPersonalDataServer")
            for entry in entries
        )
        return [entry.service_endpoint for entry in entries]

    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(
        domain=DOMAIN, state_dir=old, shelved=True, services=[repo_at("https://pump.example")]
    )
    assert identity.chain is not None
    # two pages: the DID, then the page that names the services
    assert len(identity.chain.pages) == 2
    identity.chain.verify()
    assert identity.chain.pages[0].document.service == []
    assert identity.did == identity.chain.twin_did
    assert named(identity) == ["https://pump.example"]
    second_cold = identity.rotation_private_key
    assert second_cold is not None

    # a rotation keeps them; the key handed back at the mint signs it
    third_cold = _cold_key()
    await identity.rotate(
        crypto.generate_keypair(),
        second_cold,
        next_rotation_keys=[crypto.encode_did_key(third_cold.public_key())],
    )
    assert named(identity) == ["https://pump.example"]

    # naming them again replaces them, keeps the pen, and spends a key
    pen = crypto.encode_multikey(identity.signer.public_key)
    fourth_cold = _cold_key()
    fourth = [crypto.encode_did_key(fourth_cold.public_key())]
    with pytest.raises(IdentityError, match="next rotation key"):
        identity.name_services([], third_cold, next_rotation_keys=[])
    with pytest.raises(DIDDocumentInvalid):
        identity.name_services([], _cold_key(), next_rotation_keys=fourth)
    assert len(identity.chain.pages) == 3
    identity.name_services(
        [repo_at("https://moved.example")], third_cold, next_rotation_keys=fourth
    )
    identity.chain.verify()
    assert len(identity.chain.pages) == 4
    assert named(identity) == ["https://moved.example"]
    assert crypto.encode_multikey(identity.signer.public_key) == pen
    assert named(await Identity.load(state_dir=old)) == ["https://moved.example"]

    # a recovery keeps them too
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=fourth_cold, next_rotation_keys=_next()
    )
    assert named(recovered) == ["https://moved.example"]

    # a persisted rotation key is removed only when it is the one spent
    kept = tmp_path / "kept"
    with pytest.warns(UserWarning, match="persist_rotation_key"):
        holder = await Identity.bootstrap(
            domain=DOMAIN, state_dir=kept, shelved=True, persist_rotation_key=True
        )
    first = holder.rotation_private_key
    assert first is not None and (kept / "rotation.key").exists()
    holder.name_services([], first, next_rotation_keys=_next())
    assert not (kept / "rotation.key").exists()
    (kept / "rotation.key").write_bytes(b"another key, not the one that signs")
    with pytest.raises(DIDDocumentInvalid):
        holder.name_services([], first, next_rotation_keys=_next())
    assert (kept / "rotation.key").exists()

    # only a shelved identity, and only with the rotation key minted here
    with pytest.raises(IdentityError, match="shelved identity"):
        await Identity.bootstrap(state_dir=tmp_path / "bare", services=[])
    with pytest.raises(IdentityError, match="only a shelved"):
        await Identity.bootstrap(domain=DOMAIN, ephemeral_ok=True, services=[])
    with pytest.raises(IdentityError, match="minted here"):
        await Identity.bootstrap(
            domain=DOMAIN, ephemeral_ok=True, shelved=True, services=[], next_rotation_keys=_next()
        )
    pretty = await Identity.bootstrap(domain=DOMAIN, ephemeral_ok=True)
    assert pretty.rotation_private_key is not None
    with pytest.raises(IdentityError, match="only a shelved"):
        pretty.name_services([], pretty.rotation_private_key, next_rotation_keys=_next())


def _bring_no_repo(old, new) -> None:
    new.mkdir()
    for name in ("identity.json", "chain.json"):
        shutil.copy(old / name, new / name)


async def test_the_rotation_key_is_enough_when_the_repo_is_lost(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    await identity.repo.put_record(NOTE, "a", {"text": "lost"})
    cold = identity.rotation_private_key
    assert cold is not None and identity.chain is not None
    held = ContinuityChain.from_json(identity.chain.to_json())
    _bring_no_repo(old, new)

    # asked for or not, a wrong rotation key writes nothing
    before = _snapshot(new)
    with pytest.raises(DIDDocumentInvalid):
        await Identity.recover(
            state_dir=new,
            rotation_private_key=_cold_key(),
            next_rotation_keys=_next(),
            empty_repo_ok=True,
        )
    assert _snapshot(new) == before

    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=cold, next_rotation_keys=_next(), empty_repo_ok=True
    )
    assert recovered.did == identity.did and recovered.chain is not None
    _extends(held, recovered.chain)
    assert recovered.repo.record_count() == 0
    # a follower takes the empty repo: its rev and its seq are both later
    assert recovered.repo.rev > identity.repo.rev
    assert recovered.repo.seq > identity.repo.seq + 1_000_000
    await recovered.repo.put_record(NOTE, "b", {"text": "after"})
    loaded = await Identity.load(state_dir=new)
    assert loaded.repo.get_record(NOTE, "b") == {"text": "after"}


async def test_a_repo_that_was_brought_is_recovered_though_an_empty_one_would_do(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    await identity.repo.put_record(NOTE, "a", {"text": "kept"})
    cold = identity.rotation_private_key
    assert cold is not None
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=cold, next_rotation_keys=_next(), empty_repo_ok=True
    )
    assert recovered.repo.get_record(NOTE, "a") == {"text": "kept"}

    # and one a stranger signed is refused as ever
    other, forged_dir = tmp_path / "other", tmp_path / "forged"
    victim = await Identity.bootstrap(domain=DOMAIN, state_dir=other)
    cold = victim.rotation_private_key
    assert cold is not None
    _bring_no_repo(other, forged_dir)
    storage = SqliteStorage(forged_dir)
    forged = await Repo.create(victim.did, crypto.generate_keypair(), storage=storage)
    await forged.put_record(NOTE, "a", {"text": "forged"})
    storage.close()
    with pytest.raises(IdentityError, match="does not verify"):
        await Identity.recover(
            state_dir=forged_dir,
            rotation_private_key=cold,
            next_rotation_keys=_next(),
            empty_repo_ok=True,
        )


async def test_beginning_an_empty_repo_can_be_interrupted_and_run_again(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    _bring_no_repo(old, new)
    # the crash: the empty repo was made, under a pen that was never kept
    storage = SqliteStorage(new)
    await Repo.create(identity.did, crypto.generate_keypair(), storage=storage)
    storage.close()
    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=cold, next_rotation_keys=_next(), empty_repo_ok=True
    )
    assert recovered.repo.commit.verify(recovered.signer.public_key)
    assert (await Identity.load(state_dir=new)).did == identity.did


async def test_a_follower_ahead_of_the_copy_is_served_after_a_recovery(tmp_path):
    """The copy is older than what a follower, such as a relay, has seen. It
    asks to resume from the seq it holds, which must not be in the future."""
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    shutil.copytree(old, new)
    (new / "signing.key").unlink()
    for i in range(20):  # written after the copy was made
        await identity.repo.put_record(NOTE, f"r{i}", {"n": i})
    seen = identity.repo.seq
    copied = await Repo.open(identity.did, None, storage=SqliteStorage(new))
    assert _core.doorman_catch_up(seen, copied.seq, None) == "future"

    recovered = await Identity.recover(
        state_dir=new, rotation_private_key=cold, next_rotation_keys=_next()
    )
    server = await PeerServer.create(recovered.peer(), recovered.repo)
    with TestClient(server.app).websocket_connect(f"{FIREHOSE_PATH}?cursor={seen}") as ws:
        header, body = decode_frame(ws.receive_bytes())
        assert header["t"] == "#info" and body["name"] == "OutdatedCursor"
        header, body = decode_frame(ws.receive_bytes())
        assert header["t"] == "#sync" and body["seq"] > seen


async def test_a_seq_the_clock_is_behind_still_moves_well_past(tmp_path, monkeypatch):
    identity = await Identity.bootstrap(domain=DOMAIN, ephemeral_ok=True)
    first = await identity.repo.restart_seq()
    assert abs(first - time.time() * 1000) < 60_000
    monkeypatch.setattr("fastatp.repo.repo.time.time_ns", lambda: 0)
    assert await identity.repo.restart_seq() == first + 1_000_000
    assert first + 1_000_000 < 2**53  # the spec's bound on a seq


async def test_a_seq_never_passes_the_specs_limit(monkeypatch):
    identity = await Identity.bootstrap(domain=DOMAIN, ephemeral_ok=True)
    seq = identity.repo.seq
    monkeypatch.setattr("fastatp.repo.repo.time.time_ns", lambda: 2**53 * 1_000_000)
    with pytest.raises(RepoError, match="limit"):
        await identity.repo.restart_seq()
    assert identity.repo.seq == seq


async def test_an_empty_repo_from_the_future_is_not_endorsed(tmp_path):
    """Its rev would be under every later one, and followers refuse those."""
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    _bring_no_repo(old, new)
    ahead = TidClock()
    ahead.observe(encode_tid(int((time.time() + 86_400) * 1_000_000), 0))
    storage = SqliteStorage(new)
    await Repo.create(identity.did, crypto.generate_keypair(), clock=ahead, storage=storage)
    storage.close()
    with pytest.raises(IdentityError, match="does not verify"):
        await Identity.recover(
            state_dir=new, rotation_private_key=cold, next_rotation_keys=_next(), empty_repo_ok=True
        )


@pytest.mark.parametrize("shelved", [False, True])
@pytest.mark.parametrize("repo", ["brought", "lost"])
async def test_the_chain_says_all_that_identity_json_did(tmp_path, shelved, repo):
    """Whether it goes by its domain's DID or the chain's, the identity is
    named by the chain, and the file is made again as it was."""
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old, shelved=shelved)
    await identity.repo.put_record(NOTE, "a", {"text": "before"})
    cold = identity.rotation_private_key
    assert cold is not None
    if repo == "brought":
        shutil.copytree(old, new)
        for name in ("signing.key", "identity.json"):
            (new / name).unlink()
    else:
        new.mkdir()
        shutil.copy(old / "chain.json", new / "chain.json")

    # a directory with no identity.json still opens as nothing
    with pytest.raises(IdentityError):
        await Identity.load(state_dir=new)
    # and a key the chain does not list writes nothing
    before = _snapshot(new)
    with pytest.raises(DIDDocumentInvalid):
        await Identity.recover(
            state_dir=new,
            rotation_private_key=_cold_key(),
            next_rotation_keys=_next(),
            empty_repo_ok=True,
        )
    assert _snapshot(new) == before

    recovered = await Identity.recover(
        state_dir=new,
        rotation_private_key=cold,
        next_rotation_keys=_next(),
        empty_repo_ok=repo == "lost",
    )
    assert (recovered.did, recovered.domain) == (identity.did, identity.domain)
    assert recovered.repo.record_count() == (1 if repo == "brought" else 0)
    was, now = (json.loads((d / "identity.json").read_text(encoding="utf-8")) for d in (old, new))
    assert was.keys() == now.keys()
    for field in was.keys() - {"public_key"}:
        assert was[field] == now[field], field
    assert (await Identity.load(state_dir=new)).did == identity.did


async def test_a_lost_repo_is_begun_again_within_one_tick_of_the_clock(tmp_path, monkeypatch):
    """Windows' clock may stand still for 16 ms, and the new repo's rev is
    then of the same moment it is compared with. Their clocks' random ids
    made half of those revs look like the future's."""
    now = time.time_ns()
    monkeypatch.setattr(time, "time_ns", lambda: now)
    for n in range(8):
        old, new = tmp_path / f"old{n}", tmp_path / f"new{n}"
        identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
        assert identity.rotation_private_key is not None
        new.mkdir()
        shutil.copy(old / "chain.json", new / "chain.json")
        recovered = await Identity.recover(
            state_dir=new,
            rotation_private_key=identity.rotation_private_key,
            next_rotation_keys=_next(),
            empty_repo_ok=True,
        )
        assert recovered.did == identity.did


async def test_a_chain_that_does_not_verify_names_nobody(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    identity = await Identity.bootstrap(domain=DOMAIN, state_dir=old)
    cold = identity.rotation_private_key
    assert cold is not None
    new.mkdir()
    chain = (old / "chain.json").read_text(encoding="utf-8")
    (new / "chain.json").write_text(chain.replace(DOMAIN, "mallory.example"), encoding="utf-8")
    before = _snapshot(new)
    with pytest.raises(DIDDocumentInvalid):
        await Identity.recover(
            state_dir=new, rotation_private_key=cold, next_rotation_keys=_next(), empty_repo_ok=True
        )
    assert _snapshot(new) == before
