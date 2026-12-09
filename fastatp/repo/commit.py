"""Signed repository commits.

A commit is the signed root of the repo: ``{did, version: 3, data: <MST root
CID>, rev: <TID>, prev: null}`` plus ``sig``, the signature over the
canonical DAG-CBOR of the unsigned object: compact low-S ECDSA, as atproto
requires, or an ML-DSA-87 signature made under the commit context when the
builder chose a post-quantum pen (ADR 0009). Present-state repos never point
``prev`` at an older commit — there is no walkable history chain.

The checks that make a block or a decoded map a commit are FastATP's Rust
core, as is the DAG-CBOR a commit is written in. Signing stays here, with
the :class:`~fastatp.crypto.Signer`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastatp import _core, dagcbor
from fastatp.cid import CID
from fastatp.crypto import (
    AnyPrivateKey,
    AnyPublicKey,
    Signer,
    as_signer,
    sign_with,
    verify_commit_signature,
)
from fastatp.lex.types import validate_did, validate_tid

COMMIT_VERSION = 3


@dataclass(frozen=True)
class Commit:
    did: str
    data: CID
    rev: str
    sig: bytes
    version: int = COMMIT_VERSION
    prev: CID | None = None

    def unsigned_map(self) -> dict[str, Any]:
        return {
            "did": self.did,
            "rev": self.rev,
            "data": self.data,
            "prev": self.prev,
            "version": self.version,
        }

    def to_map(self) -> dict[str, Any]:
        return {**self.unsigned_map(), "sig": self.sig}

    def to_dag_cbor(self) -> bytes:
        return dagcbor.encode(self.to_map())

    def cid(self) -> CID:
        return CID.for_dag_cbor(self.to_dag_cbor())

    def verify(self, public_key: AnyPublicKey) -> bool:
        return verify_commit_signature(public_key, dagcbor.encode(self.unsigned_map()), self.sig)

    @classmethod
    async def create(
        cls, did: str, data: CID, rev: str, signing_key: AnyPrivateKey | Signer
    ) -> Commit:
        """Sign a commit through the signer seam.

        ``signing_key`` is a private key or any :class:`Signer` (a TPM, an
        HSM, a secure element). An ECDSA signature is normalized to compact
        low-S; an ML-DSA one is taken as it is. Either is verified against
        the signer's public key before the commit exists.
        """
        validate_did(did)
        validate_tid(rev)
        unsigned = cls(did=did, data=data, rev=rev, sig=b"").unsigned_map()
        sig = await sign_with(as_signer(signing_key), dagcbor.encode(unsigned))
        return cls(did=did, data=data, rev=rev, sig=sig)

    @classmethod
    def from_map(cls, obj: Any) -> Commit:
        """A commit from its fields in a map. The map may hold other keys,
        and may leave ``prev`` out, which reads as ``None``: a map is not
        a block. :meth:`from_dag_cbor` reads a block, and refuses one that
        lacks ``prev`` or holds a field a commit does not define."""
        # crafted commit maps fail here, as RepoError, not later
        did, data, rev, sig, prev = _core.commit_from_map(obj)
        return cls(did=did, data=data, rev=rev, sig=sig, prev=prev)

    @classmethod
    def from_dag_cbor(cls, data: bytes) -> Commit:
        did, commit_data, rev, sig, prev = _core.commit_from_dag_cbor(data)
        return cls(did=did, data=commit_data, rev=rev, sig=sig, prev=prev)
