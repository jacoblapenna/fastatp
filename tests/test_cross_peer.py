"""A Python peer and a Rust peer on one state directory.

The Rust front end (the ``fastatp`` crate) reads the Python peer's
``identity.json``, chain, keys and SQLite files as they are, and writes ones
Python reads: switching language needs no migration. Each test hands one
state directory back and forth and checks what the other side then holds.

The Rust side is the ``peer`` command of ``fastatp-cross``, written against
the ``fastatp`` crate alone. Skips cleanly without a Rust toolchain.
"""

import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from fastatp import crypto
from fastatp.cid import CID
from fastatp.identity import Identity
from fastatp.repo.storage import BLOBS_FILE, BLOCKS_FILE, SqliteStorage

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

if not (Path(CARGO).exists() and RUST_DIR.exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)

DOMAIN = "alice.example"
NOTE = "com.example.note"


@pytest.fixture(scope="session")
def cross_bin() -> Path:
    env = dict(os.environ, PATH=f"{Path(CARGO).parent}{os.pathsep}{os.environ.get('PATH', '')}")
    subprocess.run(
        [CARGO, "build", "-q", "-p", "fastatp-cross"],
        cwd=RUST_DIR,
        env=env,
        check=True,
        timeout=600,
    )
    return RUST_DIR / "target" / "debug" / "fastatp-cross"


@pytest.fixture()
def rust(cross_bin):
    """Run the Rust peer on a state directory; its answer is what it holds."""

    def peer(state: Path, domain: str | None, *action: str) -> dict:
        result = subprocess.run(
            [str(cross_bin), "peer", str(state), domain or "-", *action],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def refused(state: Path, domain: str | None, *action: str) -> str:
        result = subprocess.run(
            [str(cross_bin), "peer", str(state), domain or "-", *action],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode != 0, result.stdout
        return result.stderr

    peer.refused = refused
    return peer


async def python(state: Path, domain: str | None = DOMAIN) -> Identity:
    return await Identity.bootstrap(domain=domain, state_dir=state)


def done(identity: Identity) -> None:
    """Let go of the database, as a peer that has stopped does."""
    identity.storage.close()


def cold_key() -> tuple[crypto.AnyPrivateKey, str]:
    key = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    return key, crypto.encode_did_key(key.public_key())


def multikey(identity: Identity) -> str:
    return crypto.encode_multikey(identity.signer.public_key)


# --- a Rust identity, in Python ------------------------------------------------


async def test_python_loads_the_identity_a_rust_peer_minted(rust, tmp_path):
    minted = rust(tmp_path, DOMAIN, "put", NOTE, "first", '{"text": "from rust"}')
    assert minted["did"] == f"did:web:{DOMAIN}"

    identity = await python(tmp_path)
    assert identity.did == minted["did"]
    assert multikey(identity) == minted["pen"]
    assert identity.rotation_private_key is None  # a load mints nothing
    # the Done-when: a Rust identity's DID document and chain verify in Python
    assert identity.chain is not None
    identity.chain.verify()
    assert identity.chain.twin_did == minted["twin"]
    assert identity.pretty_document().to_json_dict() == minted["pretty"]
    # and its repo is the same repo
    assert identity.repo.get_record(NOTE, "first") == {"text": "from rust"}
    assert identity.repo.rev == minted["rev"]
    assert identity.repo.seq == minted["seq"] == 1
    assert identity.repo.commit.verify(identity.signer.public_key)

    await identity.repo.put_record(NOTE, "second", {"text": "from python"})
    done(identity)

    seen = rust(tmp_path, DOMAIN, "show")
    assert seen["records"] == {
        f"{NOTE}/first": {"text": "from rust"},
        f"{NOTE}/second": {"text": "from python"},
    }
    assert seen["seq"] == 2 and seen["head_verifies"]


async def test_python_rotates_an_identity_a_rust_peer_minted(rust, tmp_path):
    minted = rust(tmp_path, DOMAIN, "put", NOTE, "a", '{"text": "before"}')
    cold = crypto.load_key(bytes.fromhex(minted["minted_rotation_key"]), crypto.ROTATION_ALGORITHM)
    next_cold, next_did = cold_key()

    identity = await python(tmp_path)
    await identity.rotate(crypto.generate_keypair(), cold, next_rotation_keys=[next_did])
    new_pen = multikey(identity)
    assert new_pen != minted["pen"]
    done(identity)

    # Rust loads the rotated identity: the new pen, a two-page chain it
    # verified on the way in, and a head signed by the new key
    seen = rust(tmp_path, DOMAIN, "put", NOTE, "b", '{"text": "after"}')
    assert (seen["pen"], seen["pages"], seen["head_verifies"]) == (new_pen, 2, True)
    assert seen["minted_rotation_key"] is None
    assert seen["pretty"]["verificationMethod"][0]["publicKeyMultibase"] == new_pen

    # and rotates it again itself, with the key Python listed
    third_cold, third_did = cold_key()
    rotated = rust(tmp_path, DOMAIN, "rotate", crypto.private_key_bytes(next_cold).hex(), third_did)
    assert rotated["pages"] == 3 and rotated["pen"] != new_pen

    identity = await python(tmp_path)
    assert identity.chain is not None
    identity.chain.verify()
    assert len(identity.chain.pages) == 3
    assert multikey(identity) == rotated["pen"]
    assert identity.repo.commit.verify(identity.signer.public_key)
    assert identity.repo.get_record(NOTE, "b") == {"text": "after"}
    # the keys that signed are spent, in either language
    with pytest.raises(Exception, match="not one the current head lists"):
        await identity.rotate(crypto.generate_keypair(), cold, next_rotation_keys=[third_did])
    done(identity)
    spent = rust.refused(
        tmp_path, DOMAIN, "rotate", crypto.private_key_bytes(next_cold).hex(), third_did
    )
    assert "not one the current head lists" in spent
    del third_cold


# --- a Python identity, in Rust ------------------------------------------------


async def test_rust_loads_the_identity_a_python_peer_minted(rust, tmp_path):
    identity = await python(tmp_path)
    cold = identity.rotation_private_key
    assert cold is not None and identity.chain is not None
    await identity.repo.put_record(NOTE, "first", {"text": "from python", "n": 1})
    await identity.repo.put_record(NOTE, "gone", {"text": "deleted before rust looks"})
    await identity.repo.delete_record(NOTE, "gone")
    minted = {
        "pen": multikey(identity),
        "twin": identity.chain.twin_did,
        "pretty": identity.pretty_document().to_json_dict(),
        "rev": identity.repo.rev,
    }
    done(identity)

    # the Done-when, the other way: a Python identity's verify in Rust (a
    # Rust load verifies the chain, and refuses one that does not)
    seen = rust(tmp_path, DOMAIN, "show")
    assert seen["did"] == f"did:web:{DOMAIN}"
    assert (seen["pen"], seen["twin"], seen["pretty"]) == (
        minted["pen"],
        minted["twin"],
        minted["pretty"],
    )
    assert (seen["rev"], seen["seq"], seen["pages"]) == (minted["rev"], 3, 1)
    assert seen["records"] == {f"{NOTE}/first": {"text": "from python", "n": 1}}
    assert seen["head_verifies"] and seen["minted_rotation_key"] is None

    rust(tmp_path, DOMAIN, "put", NOTE, "second", '{"text": "from rust"}')
    rust(tmp_path, DOMAIN, "delete", NOTE, "first")
    _, next_did = cold_key()
    rotated = rust(tmp_path, DOMAIN, "rotate", crypto.private_key_bytes(cold).hex(), next_did)

    identity = await python(tmp_path)
    assert identity.chain is not None
    identity.chain.verify()
    assert len(identity.chain.pages) == 2
    assert multikey(identity) == rotated["pen"] != minted["pen"]
    assert identity.repo.commit.verify(identity.signer.public_key)
    assert identity.repo.list_records(NOTE) == [("second", identity.repo.list_records(NOTE)[0][1])]
    assert identity.repo.get_record(NOTE, "second") == {"text": "from rust"}
    assert identity.repo.seq == rotated["seq"]
    # nothing either side orphaned is left in the store
    before = len(identity.store)
    identity.repo.collect_garbage()
    assert len(identity.store) == before
    done(identity)


async def test_a_did_key_peer_survives_a_change_of_language(rust, tmp_path):
    python_first, rust_first = tmp_path / "python", tmp_path / "rust"

    identity = await python(python_first, None)
    await identity.repo.put_record(NOTE, "a", {"text": "python"})
    did = identity.did
    done(identity)
    seen = rust(python_first, None, "put", NOTE, "b", '{"text": "rust"}')
    assert seen["did"] == did and seen["pages"] is None
    assert set(seen["records"]) == {f"{NOTE}/a", f"{NOTE}/b"}

    minted = rust(rust_first, None, "put", NOTE, "a", '{"text": "rust"}')
    identity = await python(rust_first, None)
    assert identity.did == minted["did"] == crypto.encode_did_key(identity.signer.public_key)
    assert identity.repo.get_record(NOTE, "a") == {"text": "rust"}
    await identity.repo.put_record(NOTE, "b", {"text": "python"})
    done(identity)
    assert rust(rust_first, None, "show")["seq"] == 2


async def test_a_tampered_chain_is_refused_by_both(rust, tmp_path):
    rust(tmp_path, DOMAIN, "show")
    chain = tmp_path / "chain.json"
    chain.write_text(
        chain.read_text(encoding="utf-8").replace(DOMAIN, "mallory.example"), encoding="utf-8"
    )
    assert "slug" in rust.refused(tmp_path, DOMAIN, "show")
    with pytest.raises(Exception, match="slug"):
        await python(tmp_path)


# --- media ---------------------------------------------------------------------


async def test_blobs_cross_with_their_type_and_rev(rust, tmp_path):
    added = rust(tmp_path, DOMAIN, "blob", "image/png", b"rust picture".hex())
    blob = added["blob"]
    assert blob["$type"] == "blob" and blob["size"] == 12
    rust(tmp_path, DOMAIN, "put", NOTE, "with-picture", json.dumps({"embed": blob}))

    identity = await python(tmp_path)
    cid = CID.decode(blob["ref"]["$link"])
    assert cid == CID.for_raw(b"rust picture")
    assert identity.repo.get_blob(cid) == b"rust picture"
    info = identity.repo.blob_info(cid)
    assert info is not None
    assert (info.size, info.mime_type, info.rev) == (12, "image/png", added["rev"])
    assert identity.repo.blob_refs() == {cid}

    mine = identity.repo.add_blob(b"python picture", "image/jpeg")
    unreferenced = identity.repo.add_blob(b"nobody points here", "text/plain")
    rev = identity.repo.rev
    await identity.repo.put_record(
        NOTE, "python-picture", {"embed": mine.model_dump(by_alias=True)}
    )
    done(identity)

    seen = rust(tmp_path, DOMAIN, "gc-blobs")
    assert seen["dropped"] == 1  # the one no record references
    kept = {entry["cid"]: entry for entry in seen["blobs"]}
    assert set(kept) == {cid.encode(), mine.ref.ref}
    assert kept[mine.ref.ref] == {
        "cid": mine.ref.ref,
        "size": 14,
        "mime_type": "image/jpeg",
        "rev": rev,
    }
    assert unreferenced.ref.ref not in kept


# --- the files themselves ------------------------------------------------------


def _tables(path: Path) -> list[tuple[str, str]]:
    db = sqlite3.connect(path)
    try:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        rows = db.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name"
        ).fetchall()
    finally:
        db.close()
    return [(name, " ".join(sql.split())) for name, sql in rows]


def test_both_languages_make_the_same_database(rust, tmp_path):
    """The schema is the contract that lets one database open from either
    side. ``rust/crates/fastatp/tests/storage.rs`` pins the Rust side's text;
    this holds the two equal."""
    rust(tmp_path / "rust", None, "show")
    storage = SqliteStorage(tmp_path / "python")
    assert storage.blobs is not None
    storage.close()
    for file in (BLOCKS_FILE, BLOBS_FILE):
        made_by_rust = _tables(tmp_path / "rust" / file)
        assert made_by_rust == _tables(tmp_path / "python" / file), file
        assert made_by_rust


def test_both_languages_keep_the_same_state_directory(rust, tmp_path):
    rust(tmp_path / "rust", DOMAIN, "show")

    async def mint() -> None:
        done(await python(tmp_path / "python"))

    asyncio.run(mint())
    files = {
        side: sorted(p.name for p in (tmp_path / side).iterdir() if "-" not in p.name)
        for side in ("rust", "python")
    }
    assert files["rust"] == files["python"]
    metas = {
        side: json.loads((tmp_path / side / "identity.json").read_text(encoding="utf-8"))
        for side in ("rust", "python")
    }
    assert metas["rust"].keys() == metas["python"].keys()
    for field in ("kind", "did", "domain", "curve", "pen"):
        assert metas["rust"][field] == metas["python"][field], field
    for side in ("rust", "python"):
        key = tmp_path / side / "signing.key"
        assert key.stat().st_size == 32
        if os.name == "posix":
            assert key.stat().st_mode & 0o777 == 0o600, side


# --- a post-quantum pen, chosen by the builder (ADR 0009) -----------------------


async def test_a_post_quantum_identity_goes_back_and_forth(cross_bin, tmp_path):
    pq = crypto.POST_QUANTUM_SIGNING_ALGORITHM

    def rust_peer(*action: str, mint: bool = False) -> dict:
        # the algorithm is asked for at the mint only: after that it is
        # read from the state directory, with nothing said
        env = dict(os.environ)
        env.pop("FASTATP_CROSS_ALGORITHM", None)
        if mint:
            env["FASTATP_CROSS_ALGORITHM"] = pq
        result = subprocess.run(
            [str(cross_bin), "peer", str(tmp_path), DOMAIN, *action],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    minted = rust_peer("put", NOTE, "first", '{"text": "from rust"}', mint=True)
    assert minted["algorithm"] == pq and minted["signature_bytes"] == 4627
    assert minted["head_verifies"] is True

    # Python loads the Rust peer's post-quantum pen without being told
    identity = await python(tmp_path)
    assert crypto.algorithm_of(identity.signer.public_key) == pq
    assert crypto.encode_multikey(identity.signer.public_key) == minted["pen"]
    assert identity.repo.commit.verify(identity.signer.public_key)
    identity.chain.verify()
    await identity.repo.put_record(NOTE, "second", {"text": "from python"})
    assert len(identity.repo.commit.sig) == 4627
    done(identity)

    # and Rust carries on from what Python wrote, under the same pen
    shown = rust_peer("show")
    assert shown["pen"] == minted["pen"]
    assert shown["head_verifies"] is True and shown["signature_bytes"] == 4627
    assert set(shown["records"]) >= {f"{NOTE}/first", f"{NOTE}/second"}
