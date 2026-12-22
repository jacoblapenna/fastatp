"""DIDDocument model and build_did_document().

Documents are atproto-shaped (Multikey verification methods, optional
AtprotoPersonalDataServer service). FastATP never writes documents anywhere:
callers store and serve them.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from fastatp import _core
from fastatp.crypto import (
    AnyPublicKey,
    PublicKey,
    accepted_algorithms,
    decode_multikey,
    encode_multikey,
)
from fastatp.exceptions import CryptoError, DIDDocumentInvalid
from fastatp.lex.types import base58btc_decode, validate_did

DID_CONTEXT = "https://www.w3.org/ns/did/v1"
MULTIKEY_CONTEXT = "https://w3id.org/security/multikey/v1"


# legacy 2019 verification-method types: bare base58btc multibase of an
# UNCOMPRESSED point, no multicodec prefix. The did spec sanctions READING
# them during the transition period; FastATP never writes them (decode
# pattern from MarshalX/atproto@d2e4214 atproto_crypto/did.py).
_LEGACY_2019_CURVES = {
    "EcdsaSecp256k1VerificationKey2019": "k256",
    "EcdsaSecp256r1VerificationKey2019": "p256",
}


def _decode_legacy_2019(multibase: str, curve: str) -> PublicKey:
    from cryptography.hazmat.primitives.asymmetric import ec

    if not multibase.startswith("z"):
        raise CryptoError("legacy verification key must be base58btc ('z' prefix)")
    try:
        point = base58btc_decode(multibase[1:])
        curve_obj = ec.SECP256K1() if curve == "k256" else ec.SECP256R1()
        return ec.EllipticCurvePublicKey.from_encoded_point(curve_obj, point)
    except (ValueError, TypeError) as e:
        raise CryptoError(f"invalid legacy 2019 verification key: {e}") from None


class VerificationMethod(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    type: str = "Multikey"
    controller: str
    public_key_multibase: str = Field(alias="publicKeyMultibase")

    def public_key(self) -> AnyPublicKey:
        legacy_curve = _LEGACY_2019_CURVES.get(self.type)
        if legacy_curve is not None:
            return _decode_legacy_2019(self.public_key_multibase, legacy_curve)
        # FASTATP-CONFLICT: atproto's signing key is k256 or p256. A builder
        # may have chosen another algorithm the core implements (ADR 0009),
        # so the key is read as whatever its multicodec says it is.
        return decode_multikey(self.public_key_multibase)


class Service(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    type: str
    service_endpoint: str = Field(alias="serviceEndpoint")


class DIDDocument(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    context: list[str] = Field(
        alias="@context", default_factory=lambda: [DID_CONTEXT, MULTIKEY_CONTEXT]
    )
    id: str
    also_known_as: list[str] = Field(alias="alsoKnownAs", default_factory=list)
    verification_method: list[VerificationMethod] = Field(
        alias="verificationMethod", default_factory=list
    )
    rotation_keys: list[str] = Field(alias="rotationKeys", default_factory=list)
    #: continuity-chain pages only (ADR 0004): hashes of the rotation keys
    #: allowed to sign the next page. Omitted from the JSON when empty, so
    #: every other document is byte-for-byte what it was.
    next_rotation_key_hashes: list[str] = Field(alias="nextRotationKeyHashes", default_factory=list)
    service: list[Service] = Field(default_factory=list)
    # the JSON this document was read from, exactly as served: a check that
    # must compare what was served (a self-certifying DID's document against
    # its chain's head) compares this, not the model, which drops fields it
    # does not know and fills in ones that were missing
    _served: dict[str, Any] | None = PrivateAttr(default=None)

    def __eq__(self, other: object) -> bool:
        # two documents are equal by their fields; where each was read from
        # is not part of the document
        if not isinstance(other, DIDDocument):
            return NotImplemented
        return self.to_json_dict() == other.to_json_dict()

    @model_validator(mode="after")
    def _check_id(self) -> DIDDocument:
        try:
            validate_did(self.id)
        except ValueError as e:
            raise ValueError(f"DID document id: {e}") from None
        return self

    def get_verification_method(self, kid: str | None = None) -> VerificationMethod:
        """Find the verification method matching ``kid`` (or the single default).

        ``kid`` may be a full URI (``did:...#frag``) or a bare fragment
        (``#frag`` / ``frag``); both match against the method ids.
        """
        methods = self.verification_method
        if not methods:
            raise DIDDocumentInvalid(f"{self.id}: no verificationMethod entries")
        if kid is None:
            return methods[0]
        for m in methods:
            if m.id == kid:
                return m
            frag = m.id.split("#", 1)[-1]
            if kid.lstrip("#") == frag and (kid.startswith("#") or "#" not in kid):
                return m
        raise DIDDocumentInvalid(f"{self.id}: no verification method matching {kid!r}")

    def to_json_dict(self) -> dict[str, Any]:
        data = self.model_dump(by_alias=True)
        if not data["nextRotationKeyHashes"]:
            del data["nextRotationKeyHashes"]
        return data

    @classmethod
    def from_json_dict(cls, data: Any) -> DIDDocument:
        try:
            doc = cls.model_validate(data)
        except Exception as e:
            raise DIDDocumentInvalid(str(e)) from None
        if isinstance(data, dict):
            doc._served = copy.deepcopy(data)
        return doc

    def _served_json(self) -> dict[str, Any]:
        """The JSON this document was read from, exactly as served, or
        :meth:`to_json_dict` for one built in code."""
        return copy.deepcopy(self._served) if self._served is not None else self.to_json_dict()


def build_did_document(
    did: str,
    signing_key: AnyPublicKey,
    *,
    fragment: str = "atproto",
    also_known_as: list[str] | None = None,
    rotation_keys: list[str] | None = None,
    next_rotation_key_hashes: list[str] | None = None,
    pds_endpoint: str | None = None,
    extra_services: list[Service] | None = None,
) -> DIDDocument:
    """Construct a valid atproto-shaped DID document.

    The caller stores and serves the result; FastATP only builds it.
    ``rotationKeys`` / ``alsoKnownAs`` default to empty (v0.1 placeholders,
    forward-compatible fields).
    """
    validate_did(did)
    services: list[Service] = []
    if pds_endpoint is not None:
        services.append(
            Service(
                id="#atproto_pds",
                type="AtprotoPersonalDataServer",
                service_endpoint=pds_endpoint,
            )
        )
    if extra_services:
        services.extend(extra_services)
    return DIDDocument(
        id=did,
        also_known_as=list(also_known_as or []),
        verification_method=[
            VerificationMethod(
                id=f"{did}#{fragment}",
                controller=did,
                public_key_multibase=encode_multikey(signing_key),
            )
        ],
        rotation_keys=list(rotation_keys or []),
        next_rotation_key_hashes=list(next_rotation_key_hashes or []),
        service=services,
    )


def canonical_document_bytes(doc: DIDDocument) -> bytes:
    """Canonical DAG-CBOR bytes of a DID document (rotation-signing payload)."""
    from fastatp import dagcbor, datamodel

    return dagcbor.encode(datamodel.from_json(doc.to_json_dict()))


def signing_key_candidates(
    doc: DIDDocument, accept: Iterable[str] | None = None
) -> list[AnyPublicKey]:
    """Candidate record-signing keys for a document, in preference order.

    The ``#atproto``-fragment method (the atproto signing-key convention)
    comes first; other verification methods follow so multi-method documents
    still verify. Keys listed in ``rotationKeys`` are excluded — rotation
    keys manage the identity itself and must never sign records.

    ``accept`` names the record-signing algorithms the caller accepts
    (:func:`fastatp.crypto.accepted_algorithms`; what atproto verifies when
    it is None). A key of any other is never a candidate, and a document
    that offers no other raises :class:`AlgorithmNotAccepted`, which names
    the algorithm (ADR 0009).
    """
    # which methods count, and in what order, is the core's rule, so a
    # Rust peer tries the same keys
    accepted = list(accepted_algorithms(accept))
    return [
        decode_multikey(multikey)
        for multikey in _core.resolve_signing_key_candidates(doc.to_json_dict(), accepted)
    ]
