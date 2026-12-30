"""Identity bootstrap (create-once/load-forever) + durability.

The durability contract: no domain -> ephemeral did:key; domain= ->
durable state_dir REQUIRED or fail loudly; rotation key external by default;
restart preserves identity (same DID, keys, chain, repo); key loss is a visible
rebirth, never a quiet substitution."""

import os

import pytest

from fastatp import crypto
from fastatp.did.continuity import rotation_key_hash
from fastatp.exceptions import DIDDocumentInvalid, IdentityError, RepoError
from fastatp.identity import Identity
from fastatp.repo.store import SqliteBlockStore

DOMAIN = "svc.example"


def _next_cold_key():
    return crypto.generate_key(crypto.ROTATION_ALGORITHM)


def _did(key):
    return crypto.encode_did_key(key.public_key())


class _Rec:
    # a tiny record the repo can hold (dict form; no Lexicon registration needed)
    @staticmethod
    def make(text):
        return {"$type": "com.example.state", "text": text}


# --- the durability contract --------------------------------------------------


async def test_no_domain_is_ephemeral_did_key():
    ident = await Identity.bootstrap()
    assert ident.did.startswith("did:key:")
    assert ident.chain is None
    assert ident.domain is None
    assert ident.state_dir is None


async def test_domain_without_state_dir_fails_loudly():
    with pytest.raises(IdentityError, match="requires a durable state_dir"):
        await Identity.bootstrap(domain=DOMAIN)


async def test_domain_ephemeral_ok_escape_for_tests():
    ident = await Identity.bootstrap(domain=DOMAIN, ephemeral_ok=True)
    assert ident.did == f"did:web:{DOMAIN}"
    assert ident.chain is not None
    ident.chain.verify()
    assert ident.state_dir is None  # nothing persisted


# --- create-once / load-forever ----------------------------------------------


async def test_didweb_restart_preserves_identity(tmp_path):
    sdir = tmp_path / "id"
    first = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    first_did = first.did
    assert first.chain is not None
    twin = first.chain.twin_did
    await first.repo.put_record("com.example.state", "s", _Rec.make("hello"))
    signing_pub = crypto.encode_multikey(first.signing_key.public_key())

    # a fresh "process": same state_dir, no mint — load-forever
    reloaded = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert reloaded.did == first_did  # same DID
    assert crypto.encode_multikey(reloaded.signing_key.public_key()) == signing_pub  # same keys
    assert reloaded.chain is not None
    assert reloaded.chain.twin_did == twin  # same chain / slug
    reloaded.chain.verify()
    rec = reloaded.repo.get_record("com.example.state", "s")
    assert rec is not None
    assert rec["text"] == "hello"  # repo intact


async def test_did_key_with_state_dir_is_stable_across_restart(tmp_path):
    sdir = tmp_path / "k"
    first = await Identity.bootstrap(state_dir=sdir)  # no domain -> did:key, persistent
    did = first.did
    await first.repo.put_record("com.example.state", "s", _Rec.make("kept"))
    reloaded = await Identity.bootstrap(state_dir=sdir)
    assert reloaded.did == did
    rec = reloaded.repo.get_record("com.example.state", "s")
    assert rec is not None
    assert rec["text"] == "kept"


# --- rotation-key custody -----------------------------------------------------


async def test_rotation_key_is_external_by_default(tmp_path):
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "id")
    # the private pen is returned once, NOT written to the state_dir
    assert ident.rotation_private_key is not None
    assert not (tmp_path / "id" / "rotation.key").exists()


async def test_persist_rotation_key_warns_and_writes(tmp_path):
    with pytest.warns(UserWarning, match="rotation PRIVATE key"):
        ident = await Identity.bootstrap(
            domain=DOMAIN, state_dir=tmp_path / "id", persist_rotation_key=True
        )
    assert (tmp_path / "id" / "rotation.key").exists()
    assert ident.rotation_private_key is not None


async def test_supplied_next_rotation_keys_keep_secret_off_box(tmp_path):
    cold = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    cold_did = crypto.encode_did_key(cold.public_key())
    ident = await Identity.bootstrap(
        domain=DOMAIN, state_dir=tmp_path / "id", next_rotation_keys=[cold_did]
    )
    assert ident.rotation_private_key is None  # we never had it
    assert ident.chain is not None
    # only the hash reaches the chain: the public key stays unseen until it signs
    assert ident.chain.head.rotation_keys == []
    assert ident.chain.head.next_rotation_key_hashes == [rotation_key_hash(cold.public_key())]
    assert cold_did not in (tmp_path / "id" / "chain.json").read_text(encoding="utf-8")
    assert not (tmp_path / "id" / "rotation.key").exists()


async def test_a_supplied_hash_is_listed_as_given(tmp_path):
    # an operator can hand over only the hash, computed off the box
    digest = rotation_key_hash(crypto.generate_key(crypto.ROTATION_ALGORITHM).public_key())
    ident = await Identity.bootstrap(
        domain=DOMAIN, state_dir=tmp_path / "id", next_rotation_keys=[digest]
    )
    assert ident.chain is not None
    assert ident.chain.head.next_rotation_key_hashes == [digest]


async def test_a_next_rotation_key_that_is_neither_did_key_nor_hash_is_refused(tmp_path):
    multikey = crypto.encode_multikey(_next_cold_key().public_key())
    with pytest.raises(IdentityError, match="give a did:key or its hash"):
        await Identity.bootstrap(
            domain=DOMAIN, state_dir=tmp_path / "id", next_rotation_keys=[multikey]
        )
    assert not (tmp_path / "id" / "identity.json").exists()  # nothing minted


async def test_an_ecdsa_next_rotation_key_is_refused(tmp_path):
    # an ECDSA key can't sign a chain page (no signature context), so a chain
    # committed only to one could never rotate
    ecdsa = crypto.encode_did_key(crypto.generate_keypair().public_key())
    with pytest.raises(IdentityError, match="a rotation key must be"):
        await Identity.bootstrap(
            domain=DOMAIN, state_dir=tmp_path / "id", next_rotation_keys=[ecdsa]
        )
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "ok")
    assert ident.rotation_private_key is not None
    with pytest.raises(IdentityError, match="a rotation key must be"):
        await ident.rotate(
            crypto.generate_keypair(), ident.rotation_private_key, next_rotation_keys=[ecdsa]
        )
    assert ident.chain is not None and len(ident.chain.pages) == 1


async def test_an_empty_next_rotation_keys_is_refused_not_ignored(tmp_path):
    with pytest.raises(IdentityError, match="at least one key"):
        await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "id", next_rotation_keys=[])
    assert not (tmp_path / "id" / "identity.json").exists()


async def test_the_minted_rotation_key_is_post_quantum(tmp_path):
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "id")
    assert ident.rotation_private_key is not None
    assert crypto.algorithm_of(ident.rotation_private_key) == crypto.ROTATION_ALGORITHM


# --- rotation -----------------------------------------------------------------


async def test_rotate_appends_a_page_and_survives_restart(tmp_path):
    sdir = tmp_path / "id"
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    pen = ident.rotation_private_key
    assert pen is not None
    new_signing = crypto.generate_keypair("k256")

    following = _next_cold_key()
    await ident.rotate(new_signing, pen, next_rotation_keys=[_did(following)])
    assert ident.chain is not None
    ident.chain.verify()
    assert len(ident.chain.pages) == 2
    assert ident.rotation_private_key is None  # spent
    new_pub = crypto.encode_multikey(new_signing.public_key())
    assert crypto.encode_multikey(ident.signing_key.public_key()) == new_pub

    # restart: the rotated key + extended chain persist, and the repo head
    # (re-signed under the new key) still loads
    reloaded = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert crypto.encode_multikey(reloaded.signing_key.public_key()) == new_pub
    assert reloaded.chain is not None
    assert len(reloaded.chain.pages) == 2
    reloaded.chain.verify()

    # the next rotation uses the key the last one committed to; the spent one is refused
    with pytest.raises(DIDDocumentInvalid, match="not one the current head lists"):
        await reloaded.rotate(
            crypto.generate_keypair(), pen, next_rotation_keys=[_did(_next_cold_key())]
        )
    await reloaded.rotate(
        crypto.generate_keypair(), following, next_rotation_keys=[_did(_next_cold_key())]
    )
    assert reloaded.chain is not None
    assert len(reloaded.chain.pages) == 3
    reloaded.chain.verify()


async def test_rotate_with_wrong_pen_fails_early(tmp_path):
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "id")
    with pytest.raises(DIDDocumentInvalid, match="not one the current head lists"):
        await ident.rotate(
            crypto.generate_keypair(), _next_cold_key(), next_rotation_keys=[_did(_next_cold_key())]
        )
    assert ident.chain is not None
    assert len(ident.chain.pages) == 1  # nothing appended


async def test_rotate_needs_a_next_key(tmp_path):
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "id")
    assert ident.rotation_private_key is not None
    with pytest.raises(IdentityError, match="next rotation key"):
        await ident.rotate(
            crypto.generate_keypair(), ident.rotation_private_key, next_rotation_keys=[]
        )
    assert ident.chain is not None
    assert len(ident.chain.pages) == 1


async def test_rotating_spends_a_persisted_rotation_key(tmp_path):
    sdir = tmp_path / "id"
    with pytest.warns(UserWarning):
        ident = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir, persist_rotation_key=True)
    assert ident.rotation_private_key is not None
    with pytest.warns(UserWarning, match="spent"):
        await ident.rotate(
            crypto.generate_keypair(),
            ident.rotation_private_key,
            next_rotation_keys=[_did(_next_cold_key())],
        )
    assert not (sdir / "rotation.key").exists()
    reloaded = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert reloaded.rotation_private_key is None


async def test_a_did_key_whose_stored_key_is_not_its_own_is_refused(tmp_path):
    sdir = tmp_path / "id"
    ident = await Identity.bootstrap(state_dir=sdir)
    other = await Identity.bootstrap(state_dir=tmp_path / "other")
    (sdir / "signing.key").write_bytes((tmp_path / "other" / "signing.key").read_bytes())
    assert other.did != ident.did
    with pytest.raises(IdentityError, match="not the key the DID names"):
        await Identity.bootstrap(state_dir=sdir)


async def test_did_key_cannot_rotate():
    ident = await Identity.bootstrap()
    with pytest.raises(IdentityError, match="did:key"):
        await ident.rotate(
            crypto.generate_keypair(), _next_cold_key(), next_rotation_keys=[_did(_next_cold_key())]
        )


# --- visible rebirth ----------------------------------------------------------


async def test_lost_state_is_a_visible_rebirth(tmp_path):
    """Losing the state_dir and re-bootstrapping under the same domain mints a
    NEW genesis -> NEW slug/twin: a visible rebirth, never a silent swap."""
    first = await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "a")
    reborn = await Identity.bootstrap(domain=DOMAIN, state_dir=tmp_path / "b")  # amnesia
    assert first.did == reborn.did  # same pretty DID (same domain)
    assert first.chain is not None
    assert reborn.chain is not None
    assert first.chain.twin_did != reborn.chain.twin_did  # DIFFERENT twin/slug


async def _head_cid(sdir):
    """The durable head: in the state dir's sqlite, beside the blocks."""
    from fastatp.repo.head import SqliteHeadStore

    head = await SqliteHeadStore(sdir / "blocks.sqlite").load(f"did:web:{DOMAIN}")
    assert head is not None
    return head.cid


async def test_repo_head_always_names_a_present_block(tmp_path):
    """The durable head pointer must always name a block still in the store —
    the persist-before-GC ordering guarantees it, even across a rotation."""
    sdir = tmp_path / "id"
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert ident.store.get(await _head_cid(sdir)) is not None  # genesis head
    await ident.repo.put_record("com.example.state", "s", _Rec.make("x"))
    assert ident.store.get(await _head_cid(sdir)) is not None  # after a write + GC
    assert ident.rotation_private_key is not None
    await ident.rotate(
        crypto.generate_keypair(),
        ident.rotation_private_key,
        next_rotation_keys=[_did(_next_cold_key())],
    )
    assert ident.store.get(await _head_cid(sdir)) is not None  # after a rotation recommit


@pytest.mark.skipif(os.name == "nt", reason="Windows files have no such modes")
async def test_persisted_keys_are_not_world_readable(tmp_path):
    import stat

    sdir = tmp_path / "id"
    with pytest.warns(UserWarning):
        await Identity.bootstrap(domain=DOMAIN, state_dir=sdir, persist_rotation_key=True)
    for name in ("signing.key", "rotation.key"):
        mode = stat.S_IMODE((sdir / name).stat().st_mode)
        assert mode == 0o600, f"{name} is {oct(mode)}, not 0o600"


async def test_load_fails_closed_on_corrupt_head_block(tmp_path):
    sdir = tmp_path / "id"
    ident = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    head = await _head_cid(sdir)
    ident.store.put(head, b"\xde\xad\xbe\xef not a commit")  # corrupt under the same key
    assert isinstance(ident.store, SqliteBlockStore)
    ident.store.close()
    with pytest.raises(RepoError, match="does not hash"):
        await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)


async def test_tampered_persisted_chain_fails_closed_on_load(tmp_path):
    import json

    sdir = tmp_path / "id"
    await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    # a tamperer edits the persisted chain (swaps in their next key) but keeps the slug
    data = json.loads((sdir / "chain.json").read_text(encoding="utf-8"))
    attacker = _next_cold_key()
    data["chain"][0]["document"]["nextRotationKeyHashes"] = [
        rotation_key_hash(attacker.public_key())
    ]
    (sdir / "chain.json").write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DIDDocumentInvalid, match="genesis hash"):
        await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)


# --- adopting an existing did:web ----------------------------------------------


async def test_adopt_web_keeps_did_and_key(tmp_path):
    existing = crypto.generate_keypair("p256")  # the key they already serve
    ident = await Identity.adopt_web(DOMAIN, existing, tmp_path / "id")
    assert ident.did == f"did:web:{DOMAIN}"
    assert ident.curve == "p256"  # inferred from the imported key, no curve= param
    assert crypto.encode_did_key(ident.signing_key.public_key()) == crypto.encode_did_key(
        existing.public_key()
    )
    ident.chain.verify()
    # chain genesis and served pretty doc both bind the EXISTING key
    multikey = crypto.encode_multikey(existing.public_key())
    assert ident.chain.head.get_verification_method().public_key_multibase == multikey
    assert ident.pretty_document().get_verification_method().public_key_multibase == multikey
    assert ident.rotation_private_key is not None  # the pen, returned once


async def test_adopt_web_reloads_via_plain_bootstrap(tmp_path):
    existing = crypto.generate_keypair()
    sdir = tmp_path / "id"
    adopted = await Identity.adopt_web(DOMAIN, existing, sdir)
    loaded = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert loaded.did == adopted.did
    assert crypto.encode_did_key(loaded.signing_key.public_key()) == crypto.encode_did_key(
        existing.public_key()
    )
    assert loaded.chain is not None and loaded.chain.twin_did == adopted.chain.twin_did


async def test_adopt_web_refuses_to_clobber(tmp_path):
    sdir = tmp_path / "id"
    first = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert isinstance(first.store, SqliteBlockStore)
    first.store.close()
    with pytest.raises(IdentityError, match="refusing to clobber"):
        await Identity.adopt_web(DOMAIN, crypto.generate_keypair(), sdir)


async def test_adopted_repo_migrates_without_resigning(tmp_path):
    """The bring-your-repo story: same key, so the old repo's commit chain is
    already valid — import_repo_car verifies and adopts it, nothing re-signed,
    and the head survives a restart."""
    from fastatp.repo.repo import Repo

    key = crypto.generate_keypair()
    old = await Repo.create(f"did:web:{DOMAIN}", key)  # their previous host's repo
    await old.put_record("com.example.state", "one", _Rec.make("carried over"))
    old_head = old.commit_cid
    car = old.export_car()

    sdir = tmp_path / "id"
    ident = await Identity.adopt_web(DOMAIN, key, sdir)
    await ident.import_repo_car(car)  # verifies against the SAME key
    assert ident.repo.commit_cid == old_head  # the identical signed commit
    assert ident.repo.get_record("com.example.state", "one")["text"] == "carried over"

    loaded = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert loaded.repo.commit_cid == old_head  # durable head followed the import
    assert loaded.repo.get_record("com.example.state", "one")["text"] == "carried over"


async def test_import_repo_car_rejects_foreign_repo(tmp_path):
    from fastatp.repo.repo import Repo

    key = crypto.generate_keypair()
    ident = await Identity.adopt_web(DOMAIN, key, tmp_path / "id")

    # a CAR signed by a DIFFERENT key under the same DID must not import
    thief = await Repo.create(f"did:web:{DOMAIN}", crypto.generate_keypair())
    with pytest.raises(RepoError):
        await ident.import_repo_car(thief.export_car())

    # a CAR for a different DID must not import either
    other = await Repo.create("did:web:other.example", key)
    with pytest.raises(RepoError, match="CAR is for"):
        await ident.import_repo_car(other.export_car())


async def test_import_gc_false_preserves_old_head_until_collected(tmp_path):
    """The persist-head-before-GC ordering seam: with gc=False both the old
    and imported heads are loadable; collect_garbage() then drops the old."""
    from fastatp.repo.repo import Repo

    key = crypto.generate_keypair()
    old = await Repo.create(f"did:web:{DOMAIN}", key)
    await old.put_record("com.example.state", "one", _Rec.make("x"))
    car = old.export_car()

    target = await Repo.create(f"did:web:{DOMAIN}", key)
    genesis_head = target.commit_cid
    await target.import_car(car, verify_key=key.public_key(), gc=False)
    assert target.store.get(genesis_head) is not None  # old head still loadable
    target.collect_garbage()
    assert target.store.get(genesis_head) is None  # now (and only now) dropped


async def test_import_crash_before_head_write_keeps_identity_loadable(tmp_path, monkeypatch):
    """A crash between the blocks landing and the head swap must leave the
    OLD head loadable — never a head naming a GC'd block."""
    from fastatp.repo.repo import Repo

    key = crypto.generate_keypair()
    old = await Repo.create(f"did:web:{DOMAIN}", key)
    await old.put_record("com.example.state", "one", _Rec.make("carried over"))
    car = old.export_car()

    sdir = tmp_path / "id"
    ident = await Identity.adopt_web(DOMAIN, key, sdir)
    genesis_head = ident.repo.commit_cid

    async def crash(*args, **kwargs):
        raise RuntimeError("simulated crash before head write")

    monkeypatch.setattr(ident.repo.head_store, "swap", crash)
    with pytest.raises(RuntimeError, match="simulated crash"):
        await ident.import_repo_car(car)
    monkeypatch.undo()
    assert isinstance(ident.store, SqliteBlockStore)
    ident.store.close()

    # reload: the stored head still names the genesis head, whose block must exist
    reloaded = await Identity.bootstrap(domain=DOMAIN, state_dir=sdir)
    assert reloaded.repo.commit_cid == genesis_head
    await reloaded.import_repo_car(car)  # the migration simply retries
    assert reloaded.repo.get_record("com.example.state", "one")["text"] == "carried over"


async def test_load_opens_an_identity_and_never_mints_one(tmp_path):
    """Identity.load refuses an empty or missing state dir and leaves it as
    it was; bootstrap would mint there. A minted one loads to the same DID
    and pen, did:web and did:key alike."""
    missing, empty = tmp_path / "missing", tmp_path / "empty"
    empty.mkdir()
    for sdir in (missing, empty):
        with pytest.raises(IdentityError, match="holds no identity; refusing to mint"):
            await Identity.load(state_dir=sdir)
    assert not missing.exists()
    assert list(empty.iterdir()) == []

    for domain, sdir in ((DOMAIN, tmp_path / "web"), (None, tmp_path / "key")):
        minted = await Identity.bootstrap(domain=domain, state_dir=sdir)
        pen = crypto.encode_did_key(minted.signing_key.public_key())
        minted.store.close()
        loaded = await Identity.load(state_dir=sdir)
        assert loaded.did == minted.did
        assert crypto.encode_did_key(loaded.signing_key.public_key()) == pen
        loaded.store.close()
