"""Cross-implementation round-trips.

The Rust core and the Python package must verify each other's bytes: a
Rust-produced repo CAR and record proof verify under Python ``Peer.verify()``
/ ``Repo.import_car()``, and Python-produced artifacts verify under Rust.
Identities are ``did:key`` throughout — both sides short-circuit resolution.

Skips cleanly when no Rust toolchain is present (plain-pip installs stay
green; the toolchain is a contributor concern).
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from fastatp import Peer, crypto
from fastatp.exceptions import FastATPError, SignatureInvalid
from fastatp.lexicon import Lexicon
from fastatp.repo.repo import Repo

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

if not (Path(CARGO).exists() and RUST_DIR.exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)


class CrossNote(Lexicon):
    nsid = "com.example.crossNote"

    text: str
    n: int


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


def _run(cross_bin: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(cross_bin), *args], capture_output=True, text=True, timeout=60)


def _rust_artifacts(cross_bin: Path, out_dir: Path, curve: str = "k256") -> dict:
    record = json.dumps({"$type": CrossNote.nsid, "text": "from rust", "n": 7})
    result = _run(cross_bin, "make-proof", str(out_dir), curve, CrossNote.nsid, "note-1", record)
    assert result.returncode == 0, result.stderr
    return json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))


# --- direction 1: Rust bytes verified by Python ---------------------------------


@pytest.mark.parametrize("curve", ["k256", "p256"])
async def test_rust_proof_verifies_under_python_peer(cross_bin, tmp_path, curve):
    manifest = _rust_artifacts(cross_bin, tmp_path, curve)
    proof = (tmp_path / "proof.car").read_bytes()

    record = await Peer().verify(proof, expected_signer=manifest["did"])
    assert isinstance(record, CrossNote)
    assert record.text == "from rust" and record.n == 7


async def test_tampered_rust_proof_is_refused_by_python(cross_bin, tmp_path):
    manifest = _rust_artifacts(cross_bin, tmp_path)
    proof = bytearray((tmp_path / "proof.car").read_bytes())
    proof[-1] ^= 0x01  # flip one bit in the record block
    with pytest.raises(FastATPError):
        await Peer().verify(bytes(proof), expected_signer=manifest["did"])


async def test_rust_repo_car_imports_into_python(cross_bin, tmp_path):
    manifest = _rust_artifacts(cross_bin, tmp_path)
    verify_key = crypto.decode_ecdsa_multikey(manifest["multikey"])

    target = await Repo.create(manifest["did"], crypto.generate_keypair("k256"))
    await target.import_car((tmp_path / "repo.car").read_bytes(), verify_key=verify_key)
    record = target.get_record(CrossNote.nsid, "note-1")
    assert record is not None and record["text"] == "from rust"
    assert target.rev == manifest["rev"]


# --- direction 2: Python bytes verified by Rust ---------------------------------


async def _python_repo(curve: str = "k256") -> tuple[Repo, str, str]:
    key = crypto.generate_keypair(curve)
    did = crypto.encode_did_key(key.public_key())
    repo = await Repo.create(did, key)
    for i in range(4):
        await repo.put_record(
            "com.example.filler", f"fill-{i}", {"$type": "com.example.filler", "n": i}
        )
    await repo.put_record(CrossNote.nsid, "note-1", CrossNote(text="from python", n=11))
    return repo, did, crypto.encode_multikey(key.public_key())


@pytest.mark.parametrize("curve", ["k256", "p256"])
async def test_python_proof_verifies_under_rust(cross_bin, tmp_path, curve):
    repo, did, _multikey = await _python_repo(curve)
    proof_path = tmp_path / "py-proof.car"
    proof_path.write_bytes(repo.prove(CrossNote.nsid, "note-1"))

    result = _run(cross_bin, "verify-proof", str(proof_path), did)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["did"] == did
    assert report["collection"] == CrossNote.nsid and report["rkey"] == "note-1"
    assert report["record"]["text"] == "from python" and report["record"]["n"] == 11


async def test_the_newest_records_read_the_same_in_both(cross_bin, tmp_path):
    """One CAR, one answer, whichever language made it and whichever reads
    it: and the CAR itself is the same bytes."""
    manifest = _rust_artifacts(cross_bin, tmp_path)
    from_rust = (tmp_path / "newest.car").read_bytes()
    copy = await Repo.create(manifest["did"], crypto.generate_keypair("k256"))
    await copy.import_car((tmp_path / "repo.car").read_bytes())
    assert copy.prove_newest("com.example.filler", 2) == from_rust
    read = await Peer().verify_newest(
        from_rust, "com.example.filler", 2, expected_signer=manifest["did"]
    )
    assert [one.rkey for one in read.records] == ["fill-3", "fill-2"] and read.more

    repo, did, _multikey = await _python_repo()
    path = tmp_path / "py-newest.car"
    for limit, before in [(2, None), (9, None), (2, "fill-1"), (2, "fill-0")]:
        car = repo.prove_newest("com.example.filler", limit, before=before)
        path.write_bytes(car)
        asked = [str(path), did, "com.example.filler", str(limit), *([before] if before else [])]
        result = _run(cross_bin, "verify-newest", *asked)
        assert result.returncode == 0, result.stderr
        here = await Peer().verify_newest(car, "com.example.filler", limit, before=before)
        assert json.loads(result.stdout) == {
            "did": here.issuer_did,
            "rev": here.rev,
            "more": here.more,
            "records": [
                {"rkey": one.rkey, "cid": str(one.record_cid), "record": one.record}
                for one in here.records
            ],
        }
    # and what one refuses, so does the other
    path.write_bytes(repo.prove_newest("com.example.filler", 1))
    refused = _run(cross_bin, "verify-newest", str(path), did, "com.example.filler", "4")
    assert refused.returncode == 1 and "refused: proof" in refused.stderr
    with pytest.raises(FastATPError, match=r"^proof"):
        await Peer().verify_newest(path.read_bytes(), "com.example.filler", 4)


async def test_a_rust_record_that_is_no_object_does_not_spoil_the_newest(cross_bin, tmp_path):
    """Python will not write one, and still reads the records beside it."""
    asked = [str(tmp_path), "k256", "com.example.filler", "z", '"not an object"']
    assert _run(cross_bin, "make-proof", *asked).returncode == 0
    read = await Peer(authorize=lambda *_: True).verify_newest(
        (tmp_path / "newest.car").read_bytes(), "com.example.filler", 2
    )
    assert [one.rkey for one in read.records] == ["z", "fill-3"]
    assert read.records[0].record == "not an object" and read.records[1].record["n"] == 3


async def test_tampered_python_proof_is_refused_by_rust(cross_bin, tmp_path):
    repo, did, _multikey = await _python_repo()
    proof = bytearray(repo.prove(CrossNote.nsid, "note-1"))
    proof[-1] ^= 0x01
    proof_path = tmp_path / "tampered.car"
    proof_path.write_bytes(bytes(proof))

    result = _run(cross_bin, "verify-proof", str(proof_path), did)
    assert result.returncode != 0
    assert "refused" in result.stderr or "fastatp-cross" in result.stderr


async def test_wrong_key_is_refused_by_rust(cross_bin, tmp_path):
    repo, _did, _multikey = await _python_repo()
    proof_path = tmp_path / "py-proof.car"
    proof_path.write_bytes(repo.prove(CrossNote.nsid, "note-1"))
    stranger = crypto.encode_did_key(crypto.generate_keypair("k256").public_key())

    result = _run(cross_bin, "verify-proof", str(proof_path), stranger)
    assert result.returncode != 0


async def test_python_repo_car_imports_into_rust(cross_bin, tmp_path):
    repo, did, _multikey = await _python_repo()
    car_path = tmp_path / "py-repo.car"
    car_path.write_bytes(repo.export_car())

    result = _run(cross_bin, "import-car", str(car_path), did)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["did"] == did
    assert report["records"] == 5
    assert report["rev"] == repo.rev


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


# --- a proof checked as an application does: through a resolver -----------------


async def _web_proof(tmp_path, *, rotation: bool = False) -> tuple[Path, Path, str]:
    """A proof from a did:web repo, and its DID document on disk. With
    ``rotation``, the key that signed is listed as a rotation key and
    another key signs for the document."""
    from fastatp.did.document import build_did_document

    did = "did:web:alice.example"
    key = crypto.generate_keypair("k256")
    repo = await Repo.create(did, key)
    await repo.put_record(CrossNote.nsid, "note-1", CrossNote(text="from python", n=11))
    proof_path = tmp_path / "web-proof.car"
    proof_path.write_bytes(repo.prove(CrossNote.nsid, "note-1"))

    if rotation:
        other = crypto.generate_keypair("k256")
        doc = build_did_document(
            did,
            other.public_key(),
            rotation_keys=[crypto.encode_did_key(key.public_key())],
        ).to_json_dict()
        # the signer is still in the document, as a method of its own
        doc["verificationMethod"].append(
            {
                "id": f"{did}#cold",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": crypto.encode_multikey(key.public_key()),
            }
        )
    else:
        doc = build_did_document(did, key.public_key()).to_json_dict()
    doc_path = tmp_path / "did.json"
    doc_path.write_text(json.dumps(doc), encoding="utf-8")
    return proof_path, doc_path, did


async def test_python_proof_verifies_in_rust_through_a_resolver(cross_bin, tmp_path):
    proof_path, doc_path, did = await _web_proof(tmp_path)

    result = _run(cross_bin, "verify-resolved", str(proof_path), str(doc_path), did)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["did"] == did
    assert report["collection"] == CrossNote.nsid and report["rkey"] == "note-1"
    assert report["record"] == {"$type": CrossNote.nsid, "text": "from python", "n": 11}

    # with no signer expected, the answer still names who signed
    result = _run(cross_bin, "verify-resolved", str(proof_path), str(doc_path), "-")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["did"] == did


async def test_rust_refuses_a_tampered_proof_a_wrong_signer_and_a_rotation_key(cross_bin, tmp_path):
    proof_path, doc_path, did = await _web_proof(tmp_path)

    bent = bytearray(proof_path.read_bytes())
    bent[-1] ^= 0x01
    bent_path = tmp_path / "bent.car"
    bent_path.write_bytes(bytes(bent))
    result = _run(cross_bin, "verify-resolved", str(bent_path), str(doc_path), did)
    assert result.returncode != 0 and "refused" in result.stderr

    result = _run(
        cross_bin, "verify-resolved", str(proof_path), str(doc_path), "did:web:bob.example"
    )
    assert result.returncode != 0 and "expected signer" in result.stderr

    # the key that signed is in the document, but as a rotation key: Rust
    # and Python refuse it alike
    proof_path, doc_path, did = await _web_proof(tmp_path, rotation=True)
    result = _run(cross_bin, "verify-resolved", str(proof_path), str(doc_path), did)
    assert result.returncode != 0 and "signature does not verify" in result.stderr

    from fastatp.did.document import DIDDocument

    doc = DIDDocument.from_json_dict(json.loads(doc_path.read_text(encoding="utf-8")))

    async def resolver(_did: str) -> DIDDocument:
        return doc

    with pytest.raises(SignatureInvalid):
        await Peer(resolver=resolver).verify(proof_path.read_bytes())


# --- a post-quantum signing key, chosen by the builder (ADR 0009) ---------------


async def test_rust_reads_a_python_post_quantum_proof_only_when_it_accepts_the_algorithm(
    cross_bin, tmp_path
):
    from fastatp.did.document import build_did_document

    did = "did:web:alice.example"
    key = crypto.generate_key(crypto.POST_QUANTUM_SIGNING_ALGORITHM)
    repo = await Repo.create(did, key)
    await repo.put_record(CrossNote.nsid, "note-1", CrossNote(text="from python", n=11))
    assert len(repo.commit.sig) == 4627
    proof_path = tmp_path / "pq-proof.car"
    proof_path.write_bytes(repo.prove(CrossNote.nsid, "note-1"))
    doc_path = tmp_path / "did.json"
    doc_path.write_text(
        json.dumps(build_did_document(did, key.public_key()).to_json_dict()), encoding="utf-8"
    )
    args = (cross_bin, "verify-resolved", str(proof_path), str(doc_path), did)

    # a default Rust peer refuses, and says why
    result = _run(*args)
    assert result.returncode != 0
    assert "mldsa-87" in result.stderr and "not chosen to accept" in result.stderr

    # one that chose to accept the algorithm reads the record
    result = _run(*args, "-", "k256,p256,mldsa-87")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["did"] == did
    assert report["record"] == {"$type": CrossNote.nsid, "text": "from python", "n": 11}

    # and a bent proof is still refused by it
    bent = bytearray(proof_path.read_bytes())
    bent[-1] ^= 0x01
    bent_path = tmp_path / "bent.car"
    bent_path.write_bytes(bytes(bent))
    result = _run(cross_bin, "verify-resolved", str(bent_path), str(doc_path), did, "-", "mldsa-87")
    assert result.returncode != 0
