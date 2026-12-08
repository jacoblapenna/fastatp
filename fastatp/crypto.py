"""Key handling, Multikey/did:key encoding, and low-S ECDSA signing.

Interop-critical rules:

- Curves: secp256k1 ("k256") and NIST P-256 ("p256").
- Signatures: ECDSA over SHA-256, low-S normalized, compact 64-byte R||S.
  Verification rejects high-S and DER-encoded signatures.
- Public keys travel as Multikey / did:key multibase (base58btc, "z" prefix)
  with the per-curve multicodec prefix over the compressed point.

Signing, verification, signature normalization and Multikey encoding run
in the Rust core (RustCrypto; ADR 0005). Keys are ``cryptography`` key
objects here: generating and loading them is ``cryptography``'s work, and a
key is turned into bytes only for the length of the call that uses it.
Nothing is hand-rolled.

The signer seam: where the pen lives is a deployment property, not an
architecture fork. A :class:`Signer` signs through a handle, so a key locked
in a TPM, an HSM or a secure element can sign commits without its bytes ever
entering process memory; :class:`SoftwareSigner` holds the key in memory for
native peers and tests. The seam returns whatever the device gives back, and
fastatp owns the wire form: :func:`normalize_signature` turns DER or raw
``r||s`` into compact low-S in one place, and :func:`sign_with` verifies every
signature against the signer's public key before a caller commits it. This is
the Python half of the Rust ``Signer`` trait in ``fastatp-core``.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterable
from typing import Protocol, runtime_checkable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from fastatp import _core
from fastatp.exceptions import CryptoError

__all__ = [
    "ATPROTO_SIGNING_ALGORITHMS",
    "MLDSA87",
    "POST_QUANTUM_SIGNING_ALGORITHM",
    "ROTATION_ALGORITHM",
    "SIGNING_ALGORITHM",
    "AnyPrivateKey",
    "AnyPublicKey",
    "Signer",
    "SoftwareSigner",
    "accepted_algorithms",
    "algorithm_of",
    "as_signer",
    "curve_name",
    "curve_order",
    "decode_any_did_key",
    "decode_any_multikey",
    "decode_did_key",
    "decode_ecdsa_did_key",
    "decode_ecdsa_multikey",
    "decode_multikey",
    "encode_any_did_key",
    "encode_any_multikey",
    "encode_did_key",
    "encode_multikey",
    "generate_key",
    "generate_keypair",
    "load_key",
    "load_private_key_bytes",
    "normalize_signature",
    "private_key_bytes",
    "sign_any",
    "sign_message",
    "sign_with",
    "verify_any",
    "verify_commit_signature",
    "verify_signature",
]

#: An ECDSA key: what signs commits, pens and delegations by default
#: (atproto's curves).
PrivateKey = ec.EllipticCurvePrivateKey
PublicKey = ec.EllipticCurvePublicKey

#: ML-DSA-87 (FIPS 204), the post-quantum algorithm of rotation keys.
MLDSA87 = "mldsa-87"

#: A key of any algorithm FastATP knows: an ECDSA key or an ML-DSA-87 key.
#: Rotation keys are typed this way, because the chain is FastATP's own and
#: its algorithm can change. So is a signing key: it is ECDSA unless the
#: builder chose otherwise (ADR 0009).
AnyPrivateKey = ec.EllipticCurvePrivateKey | mldsa.MLDSA87PrivateKey
AnyPublicKey = ec.EllipticCurvePublicKey | mldsa.MLDSA87PublicKey

# --- the algorithm seam ------------------------------------------------------
#
# Every algorithm FastATP signs with is chosen in this section, and nowhere
# else (ADR 0004). Outside it, only two places name a curve: the browser's
# WebCrypto key (P-256, the one atproto curve WebCrypto offers) and the reader
# for 2019-style verification methods in did/document.py, which is history.

#: The default algorithm of a peer's signing key: the key that signs every
#: commit and sits in did.json as ``#atproto``. atproto accepts only "k256"
#: and "p256", so the default follows atproto, never FastATP's own choice. A
#: builder may choose :data:`POST_QUANTUM_SIGNING_ALGORITHM` in its place.
# Replace here when atproto moves to post-quantum signing.
SIGNING_ALGORITHM = "k256"

#: The algorithm of a rotation key: the cold key that signs a new page of an
#: identity's continuity chain. The chain is FastATP's own, so this is
#: FastATP's choice (ADR 0004).
# Replace here to change the rotation-key algorithm.
ROTATION_ALGORITHM = "mldsa-87"

#: The post-quantum algorithm a builder may choose for a peer's signing key
#: in place of :data:`SIGNING_ALGORITHM` (ADR 0009). A repo signed with it is
#: not on atproto, and only peers that chose to accept it verify its records.
# Replace here to change the post-quantum record-signing algorithm.
POST_QUANTUM_SIGNING_ALGORITHM = "mldsa-87"

#: The record-signing algorithms atproto verifies: what a peer accepts unless
#: its builder says otherwise. The list is the core's.
ATPROTO_SIGNING_ALGORITHMS: tuple[str, ...] = tuple(_core.crypto_accepted_algorithms())


def accepted_algorithms(accept: Iterable[str] | None = None) -> tuple[str, ...]:
    """The record-signing algorithms a peer accepts, by their canonical
    names: ``accept``, or what atproto verifies when it is None.

    A key of an algorithm outside the set is never tried, so a signature
    made with one is refused however sound it is (ADR 0009). Widen the set
    to read post-quantum peers, ``(*ATPROTO_SIGNING_ALGORITHMS,
    POST_QUANTUM_SIGNING_ALGORITHM)``, or replace it to refuse atproto's
    curves, ``(POST_QUANTUM_SIGNING_ALGORITHM,)``. Raises
    :class:`CryptoError` for a name that is no algorithm, and for a bare
    string, which is one name and not a list of them."""
    if accept is None:
        return ATPROTO_SIGNING_ALGORITHMS
    if isinstance(accept, str):
        raise CryptoError(
            f"accept_algorithms takes a list of algorithm names, not the string {accept!r}"
        )
    return tuple(_core.crypto_accepted_algorithms(list(accept)))


def _successor(algorithm: str) -> str | None:
    """The algorithm that replaces ``algorithm``, if it is on its way out.

    The list is the core's, the one place an algorithm is retired (the
    ``DEPRECATED`` table in ``fastatp-core``'s ``crypto.rs``), so a Rust
    peer and a Python one give the same answer. Retiring an algorithm is a
    release that adds it there, then each operator's next rotation (ADR
    0004, decision 4)."""
    return _core.crypto_deprecated_successor(algorithm)


def _warn_if_deprecated(algorithm: str, *, stacklevel: int = 3) -> None:
    """Warn that keys of ``algorithm`` are deprecated, if they are.

    Loading, generating or verifying a key of a deprecated algorithm warns
    and says to rotate; nothing is refused."""
    successor = _successor(algorithm)
    if successor is not None:
        warnings.warn(
            f"{algorithm} keys are deprecated: rotate onto a {successor} key",
            DeprecationWarning,
            stacklevel=stacklevel,
        )


_CURVES: dict[str, type[ec.EllipticCurve]] = {
    "k256": ec.SECP256K1,
    "p256": ec.SECP256R1,
}

_CURVE_ORDERS = {
    "k256": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    "p256": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
}

_SEED_LEN = 32


def curve_name(curve: ec.EllipticCurve | str) -> str:
    """Normalize a curve object or name to "k256" / "p256"."""
    if isinstance(curve, str):
        name = curve.lower()
        if name in ("k256", "secp256k1", "es256k"):
            return "k256"
        if name in ("p256", "secp256r1", "prime256v1", "es256"):
            return "p256"
        raise CryptoError(f"unsupported curve {curve!r}")
    if isinstance(curve, ec.SECP256K1):
        return "k256"
    if isinstance(curve, ec.SECP256R1):
        return "p256"
    raise CryptoError(f"unsupported curve {curve.name!r}")


def curve_order(curve: ec.EllipticCurve | str) -> int:
    return _CURVE_ORDERS[curve_name(curve)]


def generate_keypair(curve: str | None = None) -> PrivateKey:
    """Generate a new private key on "k256" or "p256" (default:
    :data:`SIGNING_ALGORITHM`)."""
    name = curve_name(curve or SIGNING_ALGORITHM)
    _warn_if_deprecated(name)
    return ec.generate_private_key(_CURVES[name]())


def load_private_key_bytes(data: bytes, curve: str) -> PrivateKey:
    """Load a raw 32-byte private scalar."""
    if len(data) != 32:
        raise CryptoError("private key must be 32 bytes")
    name = curve_name(curve)
    _warn_if_deprecated(name)
    return ec.derive_private_key(int.from_bytes(data, "big"), _CURVES[name]())


# --- keys as bytes, for the length of one call into the core -----------------


def _public_bytes(public_key: AnyPublicKey) -> tuple[str, bytes]:
    """A public key as the core takes it: its algorithm, and the bytes a
    Multikey carries (a compressed point, or a raw ML-DSA key)."""
    if isinstance(public_key, mldsa.MLDSA87PublicKey):
        return MLDSA87, public_key.public_bytes_raw()
    point = public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    return curve_name(public_key.curve), point


def _public_key(algorithm: str, raw: bytes) -> AnyPublicKey:
    """The reverse: a ``cryptography`` key object from what the core decoded."""
    if algorithm == MLDSA87:
        return mldsa.MLDSA87PublicKey.from_public_bytes(raw)
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(_CURVES[algorithm](), raw)
    except ValueError as e:
        raise CryptoError(f"invalid public key point: {e}") from None


# --- Multikey / did:key -------------------------------------------------------


def encode_multikey(public_key: AnyPublicKey) -> str:
    """Multibase (base58btc) multicodec-prefixed public key, of any algorithm
    FastATP knows."""
    return _core.crypto_encode_multikey(*_public_bytes(public_key))


def encode_did_key(public_key: AnyPublicKey) -> str:
    """The ``did:key`` that names a public key, of any algorithm FastATP knows."""
    return "did:key:" + encode_multikey(public_key)


def decode_any_multikey(multikey: str) -> AnyPublicKey:
    """Decode a Multikey of any algorithm FastATP knows."""
    name, raw = _core.crypto_decode_multikey(multikey, False)
    _warn_if_deprecated(name)
    return _public_key(name, raw)


def decode_any_did_key(did_key: str) -> AnyPublicKey:
    """Decode a ``did:key`` of any algorithm FastATP knows."""
    return decode_any_multikey(_did_key_multikey(did_key))


def decode_ecdsa_multikey(multikey: str) -> PublicKey:
    """Decode a Multikey that must name an ECDSA key on one of atproto's two
    curves; a key of any other algorithm is refused.

    The places that stay ECDSA (a ``did:key`` identity, a delegated key, a
    browser pen: ADR 0009, decision 5) read keys through this."""
    name, point = _core.crypto_decode_multikey(multikey, True)
    _warn_if_deprecated(name)
    key = _public_key(name, point)
    assert isinstance(key, ec.EllipticCurvePublicKey)
    return key


def decode_ecdsa_did_key(did_key: str) -> PublicKey:
    """Decode a ``did:key`` that must name an ECDSA key on one of atproto's
    two curves; a key of any other algorithm is refused."""
    return decode_ecdsa_multikey(_did_key_multikey(did_key))


def _did_key_multikey(did_key: str) -> str:
    if not did_key.startswith("did:key:"):
        raise CryptoError("not a did:key")
    return did_key[len("did:key:") :]


# --- earlier names, kept so nothing that imports them breaks -----------------
def _renamed(old: str, new: str, why: str = "") -> None:
    warnings.warn(
        f"fastatp.crypto.{old} is deprecated: use {new}{why}",
        DeprecationWarning,
        stacklevel=3,
    )


def decode_multikey(multikey: str) -> PublicKey:
    """Deprecated: :func:`decode_ecdsa_multikey` under its earlier name.

    The name does not say that it refuses every key but an ECDSA one, and in
    the Rust crate the same name reads a key of any algorithm. Here it keeps
    refusing: say which reader is meant with :func:`decode_ecdsa_multikey`
    or :func:`decode_any_multikey`."""
    _renamed("decode_multikey", "decode_ecdsa_multikey", _WHICH_READER)
    return decode_ecdsa_multikey(multikey)


def decode_did_key(did_key: str) -> PublicKey:
    """Deprecated: :func:`decode_ecdsa_did_key` under its earlier name (see
    :func:`decode_multikey`)."""
    _renamed("decode_did_key", "decode_ecdsa_did_key", _WHICH_READER)
    return decode_ecdsa_did_key(did_key)


_WHICH_READER = (
    ", which refuses the same keys, or the decode_any_ reader for a key of any algorithm"
)


def encode_any_multikey(public_key: AnyPublicKey) -> str:
    """Deprecated: :func:`encode_multikey`, which takes a key of any algorithm."""
    _renamed("encode_any_multikey", "encode_multikey")
    return encode_multikey(public_key)


def encode_any_did_key(public_key: AnyPublicKey) -> str:
    """Deprecated: :func:`encode_did_key`, which takes a key of any algorithm."""
    _renamed("encode_any_did_key", "encode_did_key")
    return encode_did_key(public_key)


def algorithm_of(key: AnyPrivateKey | AnyPublicKey) -> str:
    """The algorithm name of any key: "k256", "p256" or "mldsa-87"."""
    if isinstance(key, mldsa.MLDSA87PrivateKey | mldsa.MLDSA87PublicKey):
        return MLDSA87
    return curve_name(key.curve)


def _algorithm_name(name: str) -> str:
    """The canonical name of an algorithm given by any name it goes by
    (a curve's aliases included), so two names for one are seen as one."""
    return MLDSA87 if name == MLDSA87 else curve_name(name)


def generate_key(algorithm: str) -> AnyPrivateKey:
    """Generate a new private key of any algorithm FastATP knows."""
    if algorithm == MLDSA87:
        _warn_if_deprecated(MLDSA87)
        return mldsa.MLDSA87PrivateKey.generate()
    return generate_keypair(algorithm)


def load_key(data: bytes, algorithm: str) -> AnyPrivateKey:
    """Load a 32-byte private key of any algorithm: an ML-DSA seed or an
    ECDSA scalar (the bytes :func:`private_key_bytes` gives back)."""
    if algorithm != MLDSA87:
        return load_private_key_bytes(data, algorithm)
    if len(data) != _SEED_LEN:
        raise CryptoError("an ML-DSA-87 seed must be 32 bytes")
    _warn_if_deprecated(MLDSA87)
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(data)


def private_key_bytes(private_key: AnyPrivateKey) -> bytes:
    """The 32 bytes a private key is kept as: an ML-DSA seed, or an ECDSA
    scalar. :func:`load_key` with :func:`algorithm_of` reverses it."""
    if isinstance(private_key, mldsa.MLDSA87PrivateKey):
        return private_key.private_bytes_raw()
    return private_key.private_numbers().private_value.to_bytes(32, "big")


def sign_any(private_key: AnyPrivateKey, message: bytes, *, context: bytes = b"") -> bytes:
    """Sign with a key of any algorithm. ML-DSA signs with ``context`` (FIPS
    204 domain separation, at most 255 bytes); an ECDSA signature has no
    context, so a non-empty one is refused rather than silently dropped."""
    return _core.crypto_sign(
        algorithm_of(private_key), private_key_bytes(private_key), message, context
    )


def verify_any(
    public_key: AnyPublicKey, message: bytes, signature: bytes, *, context: bytes = b""
) -> bool:
    """Verify a signature from a key of any algorithm, under the same
    ``context`` it was signed with. ECDSA signatures must be compact low-S."""
    algorithm, raw = _public_bytes(public_key)
    _warn_if_deprecated(algorithm)
    return _core.crypto_verify(algorithm, raw, message, signature, context)


def verify_commit_signature(public_key: AnyPublicKey, message: bytes, signature: bytes) -> bool:
    """Verify a commit's signature over ``message`` under a key of any
    algorithm: compact low-S for an ECDSA key, and under the commit context
    for an ML-DSA one, so a rotation signature is never a commit's.

    Whether the key's algorithm is one the caller accepts is decided before
    this, where the key is chosen (:func:`accepted_algorithms`)."""
    context = _core.crypto_commit_context(algorithm_of(public_key))
    return verify_any(public_key, message, signature, context=context)


# --- compact low-S ECDSA ------------------------------------------------------


def sign_message(private_key: PrivateKey, message: bytes) -> bytes:
    """ECDSA-SHA256 over message, low-S normalized, compact 64-byte R||S."""
    return _core.crypto_sign(
        curve_name(private_key.curve), private_key_bytes(private_key), message, b""
    )


def normalize_signature(signature: bytes, curve: ec.EllipticCurve | str) -> bytes:
    """Turn a signature as a device gives it into compact low-S 64-byte R||S.

    Accepts DER (what ``cryptography``, PKCS#11 and most HSMs return) or raw
    ``r||s`` (what a TPM returns), low-S or not. Length decides the encoding:
    exactly 64 bytes is raw, anything else is parsed as DER. A raw signature
    whose ``r`` happens to start with the DER tag byte is still raw, and a
    64-byte DER signature cannot occur for a 256-bit curve in practice.

    This is the one place fastatp applies low-S normalization: hardware
    signers don't, and :func:`verify_signature` rejects high-S, so every
    signer goes through here.
    """
    return _core.crypto_normalize_signature(curve_name(curve), signature)


def verify_signature(public_key: PublicKey, message: bytes, signature: bytes) -> bool:
    """Verify a compact 64-byte signature; rejects high-S and non-compact forms."""
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        # ECDSA only: a post-quantum key never passes for an ECDSA one
        # (verify_commit_signature checks a commit under either)
        return False
    name, point = _public_bytes(public_key)
    _warn_if_deprecated(name)
    return _core.crypto_verify(name, point, message, signature, b"")


# --- the signer seam ---------------------------------------------------------


@runtime_checkable
class Signer(Protocol):
    """Something that signs with a key it may not be able to hand over.

    Implement this to put a peer's pen in a TPM, an HSM, a secure element or
    a remote signing service: ``sign`` is awaited so a device that takes tens
    of milliseconds never stalls the peer's event loop. Return the signature
    exactly as the device gives it, DER or raw ``r||s``, low-S or not; fastatp
    normalizes and verifies it (:func:`sign_with`) before anything is
    committed, so a misbehaving device fails at the write, not at a mirror.

    A device's curves are k256 and p256. TPM 2.0 parts generally offer only
    p256. A signer whose public key is ML-DSA-87 (ADR 0009) signs under the
    commit context, as :class:`SoftwareSigner` does, and returns the raw
    signature; it is verified the same way before anything is committed.
    """

    @property
    def public_key(self) -> AnyPublicKey:
        """The verifying half: what a DID document or ``did:key`` carries."""
        ...

    async def sign(self, message: bytes) -> bytes:
        """The signature over ``message``: ECDSA-SHA256 in whatever encoding
        the device returns, or ML-DSA under the commit context."""
        ...


class SoftwareSigner:
    """A :class:`Signer` holding a ``cryptography`` private key in memory.

    The in-memory pen for native peers and tests; every API that takes a
    private key wraps it in one of these (:func:`as_signer`). The key is
    ECDSA, or ML-DSA-87 when the builder chose a post-quantum pen (ADR 0009).
    """

    def __init__(self, private_key: AnyPrivateKey) -> None:
        algorithm_of(private_key)  # refuse unsupported curves at construction
        self._private_key = private_key

    @property
    def public_key(self) -> AnyPublicKey:
        return self._private_key.public_key()

    async def sign(self, message: bytes) -> bytes:
        # FASTATP-CONFLICT: atproto signs a commit with k256 or p256 only.
        # The pen's algorithm is the builder's choice (ADR 0009); an ML-DSA
        # signature here is a repo atproto does not read.
        algorithm = algorithm_of(self._private_key)
        context = _core.crypto_commit_context(algorithm)
        return sign_any(self._private_key, message, context=context)

    def __repr__(self) -> str:
        name = encode_did_key(self.public_key)
        # a large key is not printed whole
        return f"SoftwareSigner({name if len(name) <= 80 else name[:64] + '...'})"


def as_signer(key: AnyPrivateKey | Signer) -> Signer:
    """Accept a private key or a signer; return a signer."""
    if isinstance(key, ec.EllipticCurvePrivateKey | mldsa.MLDSA87PrivateKey):
        return SoftwareSigner(key)
    return key


async def sign_with(signer: Signer, message: bytes) -> bytes:
    """Sign through the seam: normalize to compact low-S and verify before use.

    The one checked path for every commit signature, whatever the pen's
    algorithm. Raises
    :class:`CryptoError` when the device returns something that is not a
    signature over ``message`` by ``signer.public_key``.
    """
    public_key = signer.public_key
    raw = await signer.sign(message)
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        signature = normalize_signature(raw, public_key.curve)
    else:
        # only ECDSA has encodings to settle; any other signature is
        # taken as it is and checked
        signature = bytes(raw)
    if not verify_commit_signature(public_key, message, signature):
        name = encode_did_key(public_key)
        raise CryptoError(
            f"signer {name if len(name) <= 80 else name[:64] + '...'} returned a signature"
            " that does not verify against its own public key; nothing was committed"
        )
    return signature
