"""The binding under ``fastatp.crypto``: signing, verification, signature
normalization and Multikeys run in the Rust core, and keys stay
``cryptography`` objects.

``cryptography`` is the independent check here: what the core signs it must
verify, and what it signs the core must verify.
"""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from fastatp import crypto
from fastatp.exceptions import CryptoError
from fastatp.lex.types import base58btc_encode

CURVES = ["k256", "p256"]
MESSAGE = b"a signed record"


def _high_s(signature: bytes, curve: str) -> bytes:
    order = crypto.curve_order(curve)
    s = int.from_bytes(signature[32:], "big")
    return signature[:32] + (order - s).to_bytes(32, "big")


@pytest.mark.parametrize("curve", CURVES)
def test_what_the_core_signs_cryptography_verifies(curve):
    key = crypto.generate_keypair(curve)
    signature = crypto.sign_message(key, MESSAGE)
    assert len(signature) == 64
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    assert s <= crypto.curve_order(curve) // 2
    key.public_key().verify(encode_dss_signature(r, s), MESSAGE, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("curve", CURVES)
def test_what_cryptography_signs_the_core_normalizes_and_verifies(curve):
    key = crypto.generate_keypair(curve)
    public = key.public_key()
    for _ in range(8):  # about half of these come back high-S
        der = key.sign(MESSAGE, ec.ECDSA(hashes.SHA256()))
        assert not crypto.verify_signature(public, MESSAGE, der)  # DER is not the wire form
        compact = crypto.normalize_signature(der, curve)
        assert crypto.verify_signature(public, MESSAGE, compact)
        r, s = decode_dss_signature(der)
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        assert crypto.normalize_signature(raw, curve) == compact
        assert crypto.normalize_signature(_high_s(compact, curve), curve) == compact
        assert crypto.normalize_signature(compact, public.curve) == compact


@pytest.mark.parametrize("curve", CURVES)
def test_verification_refuses_everything_but_the_signature(curve):
    key = crypto.generate_keypair(curve)
    public = key.public_key()
    signature = crypto.sign_message(key, MESSAGE)
    assert crypto.verify_signature(public, MESSAGE, signature)
    assert crypto.verify_signature(public, bytearray(MESSAGE), memoryview(signature))
    assert not crypto.verify_signature(public, MESSAGE + b"!", signature)
    assert not crypto.verify_signature(public, MESSAGE, _high_s(signature, curve))
    assert not crypto.verify_signature(public, MESSAGE, signature[:-1])
    assert not crypto.verify_signature(public, MESSAGE, signature + b"\x00")
    assert not crypto.verify_signature(public, MESSAGE, bytes(64))
    assert not crypto.verify_signature(public, MESSAGE, b"")
    other = crypto.generate_keypair(curve).public_key()
    assert not crypto.verify_signature(other, MESSAGE, signature)
    wrong_curve = crypto.generate_keypair("p256" if curve == "k256" else "k256").public_key()
    assert not crypto.verify_signature(wrong_curve, MESSAGE, signature)
    assert not crypto.verify_any(public, MESSAGE, signature, context=b"context")


def test_signing_is_deterministic():
    # RFC 6979 for ECDSA, the deterministic variant of FIPS 204 for ML-DSA:
    # the same key and message always give the same signature
    for key in (crypto.generate_keypair("k256"), crypto.generate_keypair("p256")):
        assert crypto.sign_message(key, MESSAGE) == crypto.sign_message(key, MESSAGE)
    cold = crypto.generate_key(crypto.MLDSA87)
    assert crypto.sign_any(cold, MESSAGE, context=b"c") == crypto.sign_any(
        cold, MESSAGE, context=b"c"
    )


def test_normalize_refuses_what_is_not_a_signature():
    for bad in (b"", b"\x30\x00", b"not a signature", b"\x00" * 63, b"\x00" * 65):
        with pytest.raises(CryptoError, match="neither raw 64-byte"):
            crypto.normalize_signature(bad, "k256")
    for bad in (bytes(64), b"\xff" * 64):
        with pytest.raises(CryptoError, match="out of range"):
            crypto.normalize_signature(bad, "p256")
    with pytest.raises(CryptoError, match="unsupported curve"):
        crypto.normalize_signature(bytes(64), "ed25519")


def test_a_post_quantum_key_never_passes_as_a_signing_key():
    cold = crypto.generate_key(crypto.MLDSA87)
    signature = crypto.sign_any(cold, MESSAGE)
    assert crypto.verify_any(cold.public_key(), MESSAGE, signature)
    # the ECDSA-only functions are what signing keys go through
    assert not crypto.verify_signature(cold.public_key(), MESSAGE, signature)
    assert not crypto.verify_signature(cold.public_key(), MESSAGE, bytes(64))
    with pytest.raises(CryptoError, match="ML-DSA key where an ECDSA key"):
        crypto.decode_ecdsa_multikey(crypto.encode_multikey(cold.public_key()))
    with pytest.raises(AttributeError):
        crypto.sign_message(cold, MESSAGE)


def test_mldsa_signatures_agree_with_cryptography_both_ways():
    cold = crypto.generate_key(crypto.MLDSA87)
    assert isinstance(cold, mldsa.MLDSA87PrivateKey)
    public = cold.public_key()
    for context in (b"", b"fastatp", b"x" * 255):
        ours = crypto.sign_any(cold, MESSAGE, context=context)
        public.verify(ours, MESSAGE, context)
        theirs = cold.sign(MESSAGE, context)
        assert crypto.verify_any(public, MESSAGE, theirs, context=context)
        assert not crypto.verify_any(public, MESSAGE, ours, context=context + b"!")
        assert not crypto.verify_any(public, MESSAGE, ours[:-1], context=context)
        with pytest.raises(InvalidSignature):
            public.verify(ours, MESSAGE + b"!", context)
    with pytest.raises(CryptoError, match="at most 255 bytes"):
        crypto.sign_any(cold, MESSAGE, context=b"x" * 256)
    assert not crypto.verify_any(public, MESSAGE, ours, context=b"x" * 256)
    with pytest.raises(CryptoError, match="carries no context"):
        crypto.sign_any(crypto.generate_keypair(), MESSAGE, context=b"c")


def test_multikeys_come_back_as_cryptography_keys():
    for curve in CURVES:
        public = crypto.generate_keypair(curve).public_key()
        multikey = crypto.encode_multikey(public)
        for decoded in (
            crypto.decode_ecdsa_multikey(multikey),
            crypto.decode_multikey(multikey),
        ):
            assert isinstance(decoded, ec.EllipticCurvePublicKey)
            assert crypto.curve_name(decoded.curve) == curve
            assert decoded.public_numbers() == public.public_numbers()
        assert crypto.decode_ecdsa_did_key(crypto.encode_did_key(public)).public_numbers() == (
            public.public_numbers()
        )
    cold = crypto.generate_key(crypto.MLDSA87).public_key()
    decoded = crypto.decode_multikey(crypto.encode_multikey(cold))
    assert isinstance(decoded, mldsa.MLDSA87PublicKey)
    assert decoded.public_bytes_raw() == cold.public_bytes_raw()


@pytest.mark.parametrize(
    ("multikey", "message"),
    [
        ("", "base58btc"),
        ("mAAAA", "base58btc"),
        ("z0OIl", "invalid multikey"),
        ("z2", "unsupported multicodec prefix"),
    ],
)
def test_bad_multikeys_are_crypto_errors(multikey, message):
    for decode in (crypto.decode_ecdsa_multikey, crypto.decode_multikey):
        with pytest.raises(CryptoError, match=message):
            decode(multikey)
    with pytest.raises(CryptoError, match="not a did:key"):
        crypto.decode_ecdsa_did_key(multikey)


@pytest.mark.parametrize(("curve", "prefix"), [("k256", b"\xe7\x01"), ("p256", b"\x80\x24")])
def test_a_multikey_over_a_point_off_the_curve_is_refused(curve, prefix):
    # a well-formed Multikey: right prefix, 33 bytes, valid base58, but the
    # x coordinate has no point on the curve (about half of all x do not)
    off_curve = None
    for x in range(1, 50):
        point = b"\x02" + x.to_bytes(32, "big")
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(crypto._CURVES[curve](), point)
        except ValueError:
            off_curve = point
            break
    assert off_curve is not None
    multikey = "z" + base58btc_encode(prefix + off_curve)
    for decode in (crypto.decode_ecdsa_multikey, crypto.decode_multikey):
        with pytest.raises(CryptoError, match="invalid public key point"):
            decode(multikey)
    with pytest.raises(CryptoError, match="invalid public key point"):
        crypto.decode_ecdsa_did_key("did:key:" + multikey)


async def test_the_software_signer_goes_through_the_checked_seam():
    key = crypto.generate_keypair("p256")
    signer = crypto.as_signer(key)
    raw = await signer.sign(MESSAGE)
    assert crypto.verify_signature(key.public_key(), MESSAGE, raw)
    assert await crypto.sign_with(signer, MESSAGE) == raw

    class DerDevice:
        """A device that hands back DER, high-S or not, as an HSM does."""

        public_key = key.public_key()

        async def sign(self, message: bytes) -> bytes:
            return key.sign(message, ec.ECDSA(hashes.SHA256()))

    signature = await crypto.sign_with(DerDevice(), MESSAGE)
    assert len(signature) == 64 and crypto.verify_signature(key.public_key(), MESSAGE, signature)

    class LyingDevice(DerDevice):
        async def sign(self, message: bytes) -> bytes:
            return await super().sign(message + b"something else")

    with pytest.raises(CryptoError, match=r"does not\s+verify"):
        await crypto.sign_with(LyingDevice(), MESSAGE)


@pytest.mark.parametrize(("curve", "prefix"), [("k256", b"\xe7\x01"), ("p256", b"\x80\x24")])
def test_a_multikey_is_the_compressed_point_and_nothing_else(curve, prefix):
    """The uncompressed point names the same key, so reading it would give
    one key two ``did:key`` spellings. atproto's cryptography spec, and the
    reference, take the compressed point only."""
    public = crypto.generate_keypair(curve).public_key()
    compressed = public.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    uncompressed = public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    assert "z" + base58btc_encode(prefix + compressed) == crypto.encode_multikey(public)

    def refused(payload: bytes) -> None:
        multikey = "z" + base58btc_encode(prefix + payload)
        for decode in (crypto.decode_ecdsa_multikey, crypto.decode_multikey):
            with pytest.raises(CryptoError, match="compressed point of 33 bytes"):
                decode(multikey)
        with pytest.raises(CryptoError, match="compressed point of 33 bytes"):
            crypto.decode_ecdsa_did_key("did:key:" + multikey)

    refused(uncompressed)
    # every other length too: a point cut short, and one with a byte after it
    for length in range(len(compressed)):
        refused(compressed[:length])
    refused(compressed + b"\x00")
