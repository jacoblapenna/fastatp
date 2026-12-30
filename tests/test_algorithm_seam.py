"""The algorithm seam (ADR 0004, decision 4).

The signing algorithm is named in one place, ``crypto.SIGNING_ALGORITHM``, and
every default follows it. An algorithm can be deprecated, which warns and
names its successor on every load, generate and verify, and refuses nothing.
"""

import json
import re
import warnings
from pathlib import Path

import pytest

from fastatp import crypto
from fastatp.identity import Identity

PACKAGE = Path(crypto.__file__).parent

# did:key multibase starts: k256 keys begin zQ3s, p256 keys begin zDn
K256_DID_KEY = "did:key:zQ3s"
P256_DID_KEY = "did:key:zDn"


@pytest.fixture
def p256_by_default(monkeypatch):
    """What the day atproto changes looks like: one line in crypto.py."""
    monkeypatch.setattr(crypto, "SIGNING_ALGORITHM", "p256")


@pytest.fixture
def p256_deprecated(monkeypatch):
    """A dummy retirement: p256 on its way out, k256 its successor."""
    monkeypatch.setattr(crypto, "_successor", {"p256": "k256"}.get)


# --- one place names the signing algorithm -----------------------------------


def test_the_default_signing_algorithm_is_k256():
    assert crypto.SIGNING_ALGORITHM == "k256"
    assert crypto.curve_name(crypto.generate_keypair().curve) == "k256"


def test_generate_keypair_follows_the_seam(p256_by_default):
    assert crypto.curve_name(crypto.generate_keypair().curve) == "p256"


async def test_a_did_key_peer_follows_the_seam(p256_by_default):
    identity = await Identity.bootstrap()
    assert identity.did.startswith(P256_DID_KEY)
    assert identity.curve == "p256"


async def test_a_did_web_peer_follows_the_seam(p256_by_default):
    identity = await Identity.bootstrap(domain="example.com", ephemeral_ok=True)
    assert identity.curve == "p256"
    assert crypto.encode_did_key(identity.signer.public_key).startswith(P256_DID_KEY)


async def test_an_identity_without_a_recorded_curve_still_loads_as_k256(tmp_path, monkeypatch):
    # identity.json files from before the curve was recorded were all k256;
    # moving the default must not change how they load
    await Identity.bootstrap(domain="example.com", state_dir=tmp_path)
    meta_path = tmp_path / "identity.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    del meta["curve"]
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    monkeypatch.setattr(crypto, "SIGNING_ALGORITHM", "p256")
    reloaded = await Identity.bootstrap(domain="example.com", state_dir=tmp_path)
    assert reloaded.curve == "k256"


def test_no_other_module_names_a_curve():
    # Outside crypto.py only history names a curve: the 2019-style
    # verification-method reader and identity.json files that predate the
    # recorded curve.
    allowed = {
        "crypto.py": None,
        "did/document.py": None,
        "identity.py": {'_UNRECORDED_CURVE = "k256"'},
    }
    literal = re.compile(r"""["'](k256|p256)["']""")
    offenders = []
    for path in sorted(PACKAGE.rglob("*.py")):
        rel = path.relative_to(PACKAGE).as_posix()
        if rel in allowed and allowed[rel] is None:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if literal.search(line) and line.strip() not in allowed.get(rel, set()):
                offenders.append(f"{rel}:{number}: {line.strip()}")
    assert offenders == []


# --- a deprecated algorithm warns and names its successor --------------------


def test_generating_a_deprecated_key_warns(p256_deprecated):
    with pytest.warns(DeprecationWarning, match="p256 keys are deprecated: rotate onto a k256"):
        crypto.generate_keypair("p256")


def test_loading_a_deprecated_key_warns(p256_deprecated):
    with pytest.warns(DeprecationWarning, match="rotate onto a k256"):
        crypto.load_private_key_bytes(b"\x01" * 32, "p256")


def test_decoding_a_deprecated_public_key_warns(p256_deprecated):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        did = crypto.encode_did_key(crypto.generate_keypair("p256").public_key())
    with pytest.warns(DeprecationWarning, match="rotate onto a k256"):
        crypto.decode_ecdsa_did_key(did)


def test_verifying_with_a_deprecated_key_warns_and_still_verifies(p256_deprecated):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        key = crypto.generate_keypair("p256")
        signature = crypto.sign_message(key, b"hello")
    with pytest.warns(DeprecationWarning, match="rotate onto a k256"):
        assert crypto.verify_signature(key.public_key(), b"hello", signature)


def test_an_algorithm_that_is_not_deprecated_is_silent(p256_deprecated):
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        key = crypto.generate_keypair("k256")
        did = crypto.encode_did_key(key.public_key())
        crypto.decode_ecdsa_did_key(did)
        signature = crypto.sign_message(key, b"hello")
        assert crypto.verify_signature(key.public_key(), b"hello", signature)


def test_the_deprecated_list_is_the_cores_and_is_empty():
    """One list, in the Rust core, so a Rust peer and a Python one agree.
    Nothing is deprecated today, and a name that is no algorithm is not."""
    from fastatp import _core

    for algorithm in ("k256", "p256", crypto.MLDSA87, "rsa", ""):
        assert _core.crypto_deprecated_successor(algorithm) is None
        assert crypto._successor(algorithm) is None
    assert not hasattr(crypto, "_DEPRECATED")
