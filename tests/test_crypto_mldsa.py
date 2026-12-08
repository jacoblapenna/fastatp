"""ML-DSA-87 keys and the any-algorithm key functions (ADR 0004).

Rotation keys may be ECDSA or ML-DSA-87; signing keys stay ECDSA. A post-quantum
key never passes where an ECDSA key is required.
"""

import pytest

from fastatp import crypto
from fastatp.exceptions import CryptoError
from fastatp.lex.types import base58btc_decode, base58btc_encode

SEED = bytes(range(32))
CONTEXT = b"fastatp/continuity"


@pytest.fixture
def key():
    return crypto.load_key(SEED, crypto.MLDSA87)


def test_a_seed_loads_the_same_key_every_time(key):
    again = crypto.load_key(SEED, crypto.MLDSA87)
    assert crypto.encode_did_key(again.public_key()) == crypto.encode_did_key(key.public_key())
    assert crypto.private_key_bytes(key) == SEED
    assert crypto.algorithm_of(key) == crypto.MLDSA87
    assert crypto.algorithm_of(key.public_key()) == crypto.MLDSA87


def test_did_key_round_trip(key):
    did = crypto.encode_did_key(key.public_key())
    assert did.startswith("did:key:z")
    decoded = crypto.decode_any_did_key(did)
    assert crypto.encode_did_key(decoded) == did


def test_sign_and_verify_under_a_context(key):
    public = key.public_key()
    signature = crypto.sign_any(key, b"page", context=CONTEXT)
    assert len(signature) == 4627
    assert crypto.verify_any(public, b"page", signature, context=CONTEXT)
    assert not crypto.verify_any(public, b"page", signature, context=b"another/context")
    assert not crypto.verify_any(public, b"page", signature)
    assert not crypto.verify_any(public, b"tampered", signature, context=CONTEXT)
    assert not crypto.verify_any(public, b"page", signature[1:], context=CONTEXT)


def test_a_context_longer_than_255_bytes_is_refused(key):
    with pytest.raises(CryptoError, match="255"):
        crypto.sign_any(key, b"page", context=b"x" * 256)


def test_an_ecdsa_key_refuses_a_context():
    ecdsa = crypto.generate_keypair()
    with pytest.raises(CryptoError, match="no context"):
        crypto.sign_any(ecdsa, b"page", context=CONTEXT)
    signature = crypto.sign_any(ecdsa, b"page")
    assert crypto.verify_any(ecdsa.public_key(), b"page", signature)
    assert not crypto.verify_any(ecdsa.public_key(), b"page", signature, context=CONTEXT)


@pytest.mark.parametrize("curve", ["k256", "p256"])
def test_any_functions_round_trip_ecdsa_keys(curve):
    ecdsa = crypto.generate_key(curve)
    loaded = crypto.load_key(crypto.private_key_bytes(ecdsa), curve)
    assert crypto.algorithm_of(loaded) == curve
    did = crypto.encode_did_key(ecdsa.public_key())
    assert crypto.algorithm_of(crypto.decode_any_did_key(did)) == curve
    assert crypto.algorithm_of(crypto.decode_ecdsa_did_key(did)) == curve


def test_an_mldsa_key_is_refused_where_an_ecdsa_key_is_required(key):
    did = crypto.encode_did_key(key.public_key())
    with pytest.raises(CryptoError, match="ML-DSA key where an ECDSA key is required"):
        crypto.decode_ecdsa_did_key(did)


def test_a_seed_must_be_32_bytes():
    with pytest.raises(CryptoError, match="32 bytes"):
        crypto.load_key(SEED[:31], crypto.MLDSA87)


def test_a_truncated_public_key_is_refused(key):
    did = crypto.encode_did_key(key.public_key())
    data = base58btc_decode(did[len("did:key:z") :])
    short = "did:key:z" + base58btc_encode(data[:-1])
    with pytest.raises(CryptoError, match="2592 bytes"):
        crypto.decode_any_did_key(short)


def test_a_generated_key_is_mldsa():
    assert crypto.algorithm_of(crypto.generate_key(crypto.MLDSA87)) == crypto.MLDSA87


def test_deprecating_mldsa_warns(monkeypatch, key):
    did = crypto.encode_did_key(key.public_key())
    signature = crypto.sign_any(key, b"page", context=CONTEXT)
    monkeypatch.setattr(crypto, "_successor", {crypto.MLDSA87: "slhdsa"}.get)
    with pytest.warns(
        DeprecationWarning, match="mldsa-87 keys are deprecated: rotate onto a slhdsa"
    ):
        crypto.load_key(SEED, crypto.MLDSA87)
    with pytest.warns(DeprecationWarning):
        crypto.decode_any_did_key(did)
    with pytest.warns(DeprecationWarning):
        assert crypto.verify_any(key.public_key(), b"page", signature, context=CONTEXT)


# --- the names these functions had before one function did each job ----------
def test_the_earlier_encoder_names_still_work_and_say_what_to_use(key):
    public = key.public_key()
    with pytest.warns(DeprecationWarning, match="encode_any_multikey is deprecated: use encode_m"):
        assert crypto.encode_any_multikey(public) == crypto.encode_multikey(public)
    with pytest.warns(DeprecationWarning, match="encode_any_did_key is deprecated: use encode_d"):
        assert crypto.encode_any_did_key(public) == crypto.encode_did_key(public)


def test_the_earlier_reader_names_still_read_an_ecdsa_key():
    public = crypto.generate_key("k256").public_key()
    multikey, did = crypto.encode_multikey(public), crypto.encode_did_key(public)
    with pytest.warns(DeprecationWarning, match="use decode_ecdsa_multikey"):
        assert crypto.encode_multikey(crypto.decode_multikey(multikey)) == multikey
    with pytest.warns(DeprecationWarning, match="use decode_ecdsa_did_key"):
        assert crypto.encode_did_key(crypto.decode_did_key(did)) == did


def test_the_earlier_reader_names_still_refuse_a_post_quantum_key(key):
    """The name stays as strict as it was released: what it lets through
    never widens under a caller that has not asked for it."""
    public = key.public_key()
    for old, text in (
        (crypto.decode_multikey, crypto.encode_multikey(public)),
        (crypto.decode_did_key, crypto.encode_did_key(public)),
    ):
        with (
            pytest.warns(DeprecationWarning),
            pytest.raises(CryptoError, match="ML-DSA key where an ECDSA key is required"),
        ):
            old(text)


def test_the_library_itself_uses_none_of_the_earlier_names():
    import pathlib

    import fastatp

    old = ("encode_any_multikey", "encode_any_did_key", "decode_multikey(", "decode_did_key(")
    for path in pathlib.Path(fastatp.__file__).parent.rglob("*.py"):
        if path.name == "crypto.py":
            continue
        source = path.read_text()
        for name in old:
            assert name not in source.replace("crypto_" + name, ""), f"{path.name} uses {name}"
