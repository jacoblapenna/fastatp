"""Continuity cross-implementation proof (in Rust).

A Rust-minted twin-only genesis + chain must verify under the Python
``ContinuityChain`` byte-exactly (the slug re-derivation is the byte-exactness
oracle) and pass the shelf intake; a Python-minted chain must verify
under the Rust side. Skips cleanly without a Rust toolchain.
"""

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from fastatp import crypto
from fastatp.did.continuity import (
    ROTATION_CONTEXT,
    ChainPage,
    ContinuityChain,
    page_payload,
    rotation_key_hash,
)
from fastatp.did.document import DIDDocument, build_did_document
from fastatp.exceptions import DIDDocumentInvalid
from fastatp.server.did_server import SHELF_INTAKE_PATH, DIDServer

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

if not (Path(CARGO).exists() and RUST_DIR.exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)

DOMAIN = "shelf.example"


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


@pytest.fixture()
def rust_genesis(cross_bin, tmp_path) -> dict:
    result = _run(cross_bin, "make-genesis", str(tmp_path), DOMAIN)
    assert result.returncode == 0, result.stderr
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    manifest["dir"] = tmp_path
    return manifest


# --- direction 1: Rust-minted chains verified by Python --------------------------


def test_rust_genesis_verifies_under_python(rust_genesis):
    chain = ContinuityChain.from_json(
        json.loads((rust_genesis["dir"] / "chain.json").read_text(encoding="utf-8"))
    )
    chain.verify()  # slug re-derivation = the byte-exactness oracle
    assert chain.slug == rust_genesis["slug"]
    assert chain.twin_did == rust_genesis["twin_did"]
    assert chain.genesis.also_known_as == []  # twin-only


def test_rust_rotated_chain_verifies_under_python(rust_genesis):
    chain = ContinuityChain.from_json(
        json.loads((rust_genesis["dir"] / "chain2.json").read_text(encoding="utf-8"))
    )
    chain.verify()
    assert len(chain.pages) == 2
    # the post-quantum rotation key Rust revealed is the one its genesis hashed
    assert chain.pages[1].rotation_key == rust_genesis["rotation_did"]
    assert crypto.algorithm_of(crypto.decode_did_key(rust_genesis["rotation_did"])) == "mldsa-87"
    genesis_key = chain.genesis.get_verification_method().public_key_multibase
    head_key = chain.head.get_verification_method().public_key_multibase
    assert genesis_key != head_key  # page two rotated the signing key


async def test_rust_chain_passes_the_shelf_intake(rust_genesis):
    """Connection zero's identity half, cross-implementation: a chain minted
    by the Rust core is accepted by the shelf and served back."""
    store: dict[str, dict] = {}

    async def resolver(slug: str) -> DIDDocument | None:
        entry = store.get(slug)
        if entry is None:
            return None
        return DIDDocument.from_json_dict(entry["chain"][-1]["document"])

    async def chain_resolver(slug: str):
        return store.get(slug)

    server = DIDServer(
        DOMAIN,
        resolver,
        chain_resolver=chain_resolver,
        shelf_store=lambda slug, chain: store.__setitem__(slug, chain.to_json()),
    )
    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url=f"http://{DOMAIN}") as client:
        payload = json.loads((rust_genesis["dir"] / "chain.json").read_text(encoding="utf-8"))
        response = await client.post(SHELF_INTAKE_PATH, json=payload)
        assert response.status_code == 201, response.text
        assert response.json()["twin"] == rust_genesis["twin_did"]

        served = await client.get(f"/{rust_genesis['slug']}/did.json")
        assert served.status_code == 200
        assert served.json()["id"] == rust_genesis["twin_did"]

        # rotation arrives as a LONGER chain — also minted by Rust
        rotated = json.loads((rust_genesis["dir"] / "chain2.json").read_text(encoding="utf-8"))
        assert (await client.post(SHELF_INTAKE_PATH, json=rotated)).status_code == 201


# --- direction 2: Python-minted chains verified by Rust --------------------------


def _next_hash() -> str:
    return rotation_key_hash(crypto.generate_key(crypto.ROTATION_ALGORITHM).public_key())


def _python_chain(pages: int = 1) -> ContinuityChain:
    """A Python-minted twin-only chain, turned ``pages - 1`` times."""
    signing = crypto.generate_keypair("p256")
    rotation = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    chain = ContinuityChain.create(
        DOMAIN, signing.public_key(), [rotation_key_hash(rotation.public_key())], bind_pretty=False
    )
    for _ in range(pages - 1):
        following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
        chain.append(
            build_did_document(
                did=chain.twin_did,
                signing_key=crypto.generate_keypair("p256").public_key(),
                also_known_as=[],
                next_rotation_key_hashes=[rotation_key_hash(following.public_key())],
            ),
            rotation,
        )
        rotation = following
    return chain


@pytest.mark.parametrize("pages", [1, 3])
def test_python_chain_verifies_under_rust(cross_bin, tmp_path, pages):
    chain = _python_chain(pages)
    path = tmp_path / "py-chain.json"
    path.write_text(json.dumps(chain.to_json()), encoding="utf-8")

    result = _run(cross_bin, "verify-chain", str(path))
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["twin"] == chain.twin_did
    assert report["slug"] == chain.slug
    assert report["pages"] == pages


def _refused_by_both(cross_bin, tmp_path, payload: dict, match: str) -> None:
    with pytest.raises(DIDDocumentInvalid, match=match):
        ContinuityChain.from_json(payload).verify()
    path = tmp_path / "tampered.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    result = _run(cross_bin, "verify-chain", str(path))
    assert result.returncode != 0
    assert "refused" in result.stderr


def test_tampered_python_chain_is_refused_by_both(cross_bin, tmp_path):
    payload = _python_chain().to_json()
    payload["chain"][0]["document"]["nextRotationKeyHashes"] = [_next_hash()]
    _refused_by_both(cross_bin, tmp_path, payload, "genesis hash")


def test_an_unlisted_key_is_refused_by_both(cross_bin, tmp_path):
    # page two re-signed by a key nobody listed, the reveal swapped to match
    payload = _python_chain(2).to_json()
    thief = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    chain = ContinuityChain.from_json(payload)
    payload["chain"][1]["rotationKey"] = crypto.encode_did_key(thief.public_key())
    payload["chain"][1]["signature"] = base64.b64encode(
        crypto.sign_any(
            thief,
            page_payload(chain.pages[1].document, chain.genesis),
            context=ROTATION_CONTEXT,
        )
    ).decode()
    _refused_by_both(cross_bin, tmp_path, payload, "does not list")


def test_a_spent_key_listed_again_is_refused_by_both(cross_bin, tmp_path):
    # page one is properly signed by the genesis's key, and lists that same
    # key again: the only way a spent key could ever sign twice
    signing = crypto.generate_keypair("p256")
    rotation = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    chain = ContinuityChain.create(
        DOMAIN, signing.public_key(), [rotation_key_hash(rotation.public_key())], bind_pretty=False
    )
    doc = build_did_document(
        did=chain.twin_did,
        signing_key=crypto.generate_keypair("p256").public_key(),
        also_known_as=[],
        next_rotation_key_hashes=[rotation_key_hash(rotation.public_key())],
    )
    signature = crypto.sign_any(rotation, page_payload(doc, chain.head), context=ROTATION_CONTEXT)
    chain.pages.append(ChainPage(doc, signature, crypto.encode_did_key(rotation.public_key())))
    _refused_by_both(cross_bin, tmp_path, chain.to_json(), "lists a spent rotation key again")


def test_a_spent_key_signing_without_a_listing_is_refused_by_both(cross_bin, tmp_path):
    # page two carries page one's key: unlisted, since nothing relisted it
    payload = _python_chain(3).to_json()
    payload["chain"][2]["rotationKey"] = payload["chain"][1]["rotationKey"]
    _refused_by_both(cross_bin, tmp_path, payload, "does not list")


def test_a_non_hash_in_a_hash_list_is_refused_by_both(cross_bin, tmp_path):
    payload = _python_chain(2).to_json()
    payload["chain"][1]["document"]["nextRotationKeyHashes"] = [
        crypto.encode_did_key(crypto.generate_key(crypto.ROTATION_ALGORITHM).public_key())
    ]
    _refused_by_both(cross_bin, tmp_path, payload, "not a rotation key hash")


def test_an_old_format_chain_is_refused_by_both(cross_bin, tmp_path):
    payload = _python_chain().to_json()
    payload["chain"][0]["document"]["rotationKeys"] = [
        crypto.encode_did_key(crypto.generate_keypair().public_key())
    ]
    _refused_by_both(cross_bin, tmp_path, payload, "0.4.0")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
