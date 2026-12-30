"""The symmetric Peer: commits signed records, verifies others' proofs.

Every participant — device, cloud service, agent, human session — is a peer
with a DID. Records live in the peer's repo (see ``fastatp.repo``); a record
travels as a **proof slice** (``Repo.prove()``: signed commit + MST path +
record block, as CAR bytes) that any peer can verify with nothing but a DID
resolver. The core is transport-agnostic: proof bytes ride any transport;
``Peer.verify()`` takes them back to a typed record.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from fastatp.cid import CID
from fastatp.crypto import (
    AnyPrivateKey,
    Signer,
    accepted_algorithms,
    algorithm_of,
    as_signer,
)
from fastatp.did.document import DIDDocument
from fastatp.did.resolver import DIDResolver, chain, default_resolver
from fastatp.exceptions import (
    DIDNotFound,
    LexiconValidationError,
    NotAuthorized,
    SignatureInvalid,
    SignerMismatch,
)
from fastatp.lexicon import Lexicon, parse_record

__all__ = [
    "AuthorizeHook",
    "NewestRecord",
    "Peer",
    "VerifiedAbsence",
    "VerifiedNewest",
    "VerifiedRecord",
    "chain",
]


@dataclass(frozen=True)
class VerifiedRecord:
    """A fully verified record plus the metadata computed during verification.

    Returned by :meth:`Peer.verify_detailed` so callers get the issuer, the
    record CID, its ``collection/rkey`` path and the commit's rev without re-decoding the proof.
    """

    record: Lexicon
    issuer_did: str
    record_cid: CID
    path: str
    #: The rev of the commit the proof is rooted at. Of two proofs about one
    #: path, a record's or its absence, the later rev is the newer word.
    rev: str
    #: The type of the key the commit verified under, as
    #: :func:`fastatp.crypto.algorithm_of` names it.
    algorithm: str | None = None


@dataclass(frozen=True)
class VerifiedAbsence:
    """A path verified to hold no record, and whose word that is.

    Returned by :meth:`Peer.verify_absent`. It is the state of one commit:
    the repo ``issuer_did`` signed, at ``rev``, held no record at ``path``.
    Whether that repo has a newer commit, and what it holds, this does not
    say; compare ``rev`` with the one a record was seen at, and with how
    recent the word needs to be.
    """

    issuer_did: str
    #: The rev of the commit the proof is rooted at.
    rev: str
    #: The ``collection/rkey`` that holds no record.
    path: str
    #: The type of the key the commit verified under, as
    #: :func:`fastatp.crypto.algorithm_of` names it.
    algorithm: str | None = None


@dataclass(frozen=True)
class NewestRecord:
    """One of the records of a :class:`VerifiedNewest`."""

    rkey: str
    record_cid: CID
    #: As it was written, not yet held to a lexicon:
    #: ``fastatp.parse_record`` makes the typed record of it. A dict, unless
    #: its author wrote something that is no record at all.
    record: Any


@dataclass(frozen=True)
class VerifiedNewest:
    """The newest records of one collection, verified to be all of them, and
    whose word that is.

    Returned by :meth:`Peer.verify_newest`. It is the state of one commit of
    the repo ``issuer_did`` signed, the one at ``rev``. Whether that repo has
    a newer commit this does not say; compare ``rev`` with the last one seen.
    """

    issuer_did: str
    #: The rev of the commit the proof is rooted at.
    rev: str
    collection: str
    #: The last record key first.
    records: tuple[NewestRecord, ...]
    #: Whether the collection holds records before these. It is read from the
    #: signed tree: when it is False there are none.
    more: bool
    #: The type of the key the commit verified under, as
    #: :func:`fastatp.crypto.algorithm_of` names it.
    algorithm: str | None = None


AuthorizeHook = Callable[[str, str, Any], Any]
"""``authorize(issuer_did, nsid, context) -> bool`` (sync or async).

The reserved authorization seam: run after signature and schema checks,
defaulting to allow-all. Deployments on a private network (tailnet ACLs)
never need to touch it; enterprise policy drops in without a breaking
change. The v0.4 model is signed delegation (capability) records under the
reserved ``*.auth.capability`` lexicon namespace."""

CAPABILITY_NSID_SUFFIX = "auth.capability"
"""Reserved lexicon name suffix for v0.4 signed-delegation (capability)
records, e.g. ``com.yourorg.auth.capability``."""


class Peer:
    """Symmetric participant: a DID, optionally a signing key, a resolver.

    ``did`` + ``signing_key`` let the peer own repos (``PeerServer`` hosts
    them); ``resolver`` (default: ``default_resolver``, strict continuity, ADR
    0014) lets it verify other peers' records. Either side can be omitted.

    ``accept_algorithms`` names the record-signing algorithms this peer
    accepts when it verifies (:func:`fastatp.crypto.accepted_algorithms`):
    what atproto verifies unless set, whatever this peer's own key is. A
    record signed with any other is refused with
    :class:`AlgorithmNotAccepted`, its signature never looked at (ADR 0009).
    """

    def __init__(
        self,
        did: str | None = None,
        signing_key: AnyPrivateKey | Signer | None = None,
        *,
        resolver: DIDResolver | None = None,
        authorize: AuthorizeHook | None = None,
        accept_algorithms: Iterable[str] | None = None,
    ) -> None:
        self.did = did
        #: The record-signing algorithms this peer accepts, fixed here.
        self.accept_algorithms: tuple[str, ...] = accepted_algorithms(accept_algorithms)
        # a private key or any Signer (a TPM, an HSM, a secure element): the
        # pen is a handle, and where it lives is a deployment property
        self.signer: Signer | None = as_signer(signing_key) if signing_key is not None else None
        self.resolver: DIDResolver = resolver if resolver is not None else default_resolver
        self.authorize = authorize

    # --- producing ------------------------------------------------------------

    async def create_repo(self, store: Any = None, *, storage: Any = None) -> Any:
        """A signed present-state repo for this peer's DID, over ``storage``
        (one database for blocks, heads and blobs) or a bare block ``store``."""
        from fastatp.repo.repo import Repo

        if self.did is None or self.signer is None:
            raise ValueError("a repo requires this Peer to have a did and a signing_key")
        return await Repo.create(self.did, self.signer, store=store, storage=storage)

    # --- verification ---------------------------------------------------------

    async def verify(
        self,
        proof: bytes,
        *,
        expected_signer: str | None = None,
        path: str | None = None,
        context: Any = None,
    ) -> Lexicon:
        """Verify a record proof and return the typed Lexicon instance.

        Flow: parse the proof CAR -> commit ``did`` (issuer) -> resolve DID
        document -> verify commit signature (rotation keys rejected) ->
        re-derive the record's membership in the signed MST root -> parse the
        record by ``$type`` -> run the ``authorize()`` hook.

        A proof normally witnesses exactly one record; pass ``path``
        (``collection/rkey``) to select one from a multi-record slice.

        The check is against the DID document as the resolver gives it now.
        After the signer replaces its key, a proof saved earlier is refused
        under its new document. To check it later, save the document with the
        proof and give a resolver that returns it (docs/KEEPING-PROOFS.md).

        Raises ``VerificationError`` subclasses (SignatureInvalid,
        SignerMismatch, NotAuthorized, UnknownLexicon) for anything wrong
        with the proof or the resolved document. Resolution failures
        propagate as themselves so callers can retry: ``DIDNotFound``
        (miss) and ``DIDResolutionTimeout`` (transient network failure —
        deliberately NOT wrapped as a verification failure).
        """
        return (
            await self.verify_detailed(
                proof, expected_signer=expected_signer, path=path, context=context
            )
        ).record

    async def verify_detailed(
        self,
        proof: bytes,
        *,
        expected_signer: str | None = None,
        path: str | None = None,
        context: Any = None,
    ) -> VerifiedRecord:
        """Like :meth:`verify`, but also returns the issuer DID, the record's
        CID, and its ``collection/rkey`` path — all computed in the single CAR
        decode ``verify`` already does. Callers that need this metadata (e.g.
        push intake building an Envelope) use this to avoid a redundant decode.
        """
        from fastatp import datamodel

        opened, commit, proved = await self._signed(proof, expected_signer)
        issuer = commit.did

        # which record the proof witnesses under the signed root is the
        # core's answer: the one at `path`, or the only one that came along
        resolved_path, record_cid, value = opened.record(path)
        record_json = datamodel.to_json(value)
        try:
            record = parse_record(record_json)
        except LexiconValidationError as e:
            # structurally-not-a-record blocks in crafted proofs land here;
            # UnknownLexicon (an unregistered $type) stays its own signal
            raise SignatureInvalid(f"proof does not carry a valid record: {e}") from None

        await self._authorized(issuer, type(record).nsid, context)
        return VerifiedRecord(
            record=record,
            issuer_did=issuer,
            record_cid=record_cid,
            path=resolved_path,
            rev=commit.rev,
            algorithm=algorithm_of(proved),
        )

    async def verify_absent(
        self,
        proof: bytes,
        path: str,
        *,
        expected_signer: str | None = None,
    ) -> VerifiedAbsence:
        """Verify a proof that a repo holds no record at ``path``
        (``collection/rkey``), made by ``Repo.prove_absent()``.

        The commit is checked exactly as :meth:`verify` checks it: the
        issuer's DID document is resolved and the signature must verify
        under one of its signing keys. Then the tree is followed from the
        signed root down to where the record would be, and every node on
        the way must have come with the proof. A node that did not is an
        error, never absence: leaving a block out is not a way to say a
        record is gone.

        The answer is about one commit, and names its ``rev``. It does not
        say the repo has no newer commit. The ``authorize()`` hook is not
        run: there is no record for it to judge.

        Raises ``SignatureInvalid`` when the proof shows a record at the
        path, or does not reach where it would be, and otherwise what
        :meth:`verify` raises.
        """
        opened, commit, proved = await self._signed(proof, expected_signer)
        opened.absent(path)
        return VerifiedAbsence(
            issuer_did=commit.did,
            rev=commit.rev,
            path=path,
            algorithm=algorithm_of(proved),
        )

    async def verify_newest(
        self,
        proof: bytes,
        collection: str,
        limit: int,
        *,
        before: str | None = None,
        expected_signer: str | None = None,
        context: Any = None,
    ) -> VerifiedNewest:
        """Verify a proof of the newest ``limit`` records of ``collection``,
        made by ``Repo.prove_newest()`` or answered by a host's
        ``com.fastatp.sync.getNewestRecords``. Ask with the ``limit`` and
        ``before`` the proof was asked for with.

        The commit is checked exactly as :meth:`verify` checks it. Then the
        signed tree is read from its last key back, and the answer holds
        what a read of the whole repo would find: a record left out, or a
        tree node where one could be, is an error, never a shorter answer.
        ``more`` comes from the tree too, not from whoever sent the proof.

        "Newest" is by record key, the last first, which is by time when the
        keys are TIDs and not otherwise. And the answer is about one commit:
        a host can still give an old one. Keep the ``rev`` of what was read
        last and compare.

        The records are plain data, not typed, so one that its author got wrong does
        not cost the reader the others: hand each to ``parse_record``. The
        ``authorize()`` hook is asked once for the collection, and once for
        each other ``$type`` found in it.

        Raises ``SignatureInvalid`` when something was left out, and
        otherwise what :meth:`verify` raises for the commit and the hook.
        """
        from fastatp import datamodel

        opened, commit, proved = await self._signed(proof, expected_signer)
        found, more = opened.newest(collection, limit, before)
        records = [
            NewestRecord(rkey=rkey, record_cid=cid, record=datamodel.to_json(value))
            for rkey, cid, value in found
        ]
        named = (one.record.get("$type") for one in records if isinstance(one.record, dict))
        for nsid in dict.fromkeys([collection, *(t for t in named if isinstance(t, str))]):
            await self._authorized(commit.did, nsid, context)
        return VerifiedNewest(
            issuer_did=commit.did,
            rev=commit.rev,
            collection=collection,
            records=tuple(records),
            more=more,
            algorithm=algorithm_of(proved),
        )

    async def _authorized(self, issuer: str, nsid: str, context: Any) -> None:
        """Ask the ``authorize()`` hook; NotAuthorized when it says no."""
        if self.authorize is None:
            return
        allowed = self.authorize(issuer, nsid, context)
        if inspect.isawaitable(allowed):
            allowed = await allowed
        if not allowed:
            raise NotAuthorized(f"{issuer} is not authorized to send {nsid}")

    async def _signed(self, proof: bytes, expected_signer: str | None) -> tuple[Any, Any, Any]:
        """Open a proof and verify its commit's signature under a signing
        key of the DID the commit names: ``(opened, commit, key)``. What
        the tree under that commit holds is the caller's next question."""
        from fastatp import _core
        from fastatp.repo.commit import Commit

        # the core opens the proof and names its commit; nothing is trusted
        # until that commit's signature verifies against a resolved key
        opened = _core.proof_open(proof)
        did, data, rev, sig, prev = opened.commit()
        commit = Commit(did=did, data=data, rev=rev, sig=sig, prev=prev)

        issuer = commit.did
        if expected_signer is not None and issuer != expected_signer:
            raise SignerMismatch(f"expected signer {expected_signer!r}, proof signed by {issuer!r}")
        # the commit carries no key hint, so try the document's candidate
        # signing keys (#atproto-fragment method first) until one verifies
        candidate_keys = await self._resolve_keys(issuer)
        proved = next((key for key in candidate_keys if commit.verify(key)), None)
        if proved is None:
            raise SignatureInvalid(f"{issuer}: commit signature does not verify")
        return opened, commit, proved

    async def _resolve_keys(self, issuer: str) -> list[Any]:
        """Candidate record-signing keys for a DID, in preference order.

        The ``#atproto``-fragment method (the atproto signing-key convention)
        is tried first; other verification methods follow so multi-method
        documents still verify. Keys listed in ``rotationKeys`` are excluded:
        rotation keys manage the identity itself and must never sign records.
        """
        from fastatp.did.document import signing_key_candidates
        from fastatp.did.resolver import did_key_resolver
        from fastatp.exceptions import CryptoError, DIDDocumentInvalid

        try:
            if issuer.startswith("did:key:"):
                # a did:key is read from its own name, and its algorithm
                # is one this peer accepts or it is refused like any other
                doc: Any = await did_key_resolver(issuer)
            else:
                doc = await self.resolver(issuer)
            if doc is None:
                raise DIDNotFound(f"resolver returned no document for {issuer}")
            if not isinstance(doc, DIDDocument):
                doc = DIDDocument.from_json_dict(doc)
            if doc.id != issuer:
                raise SignatureInvalid(
                    f"resolved document id {doc.id!r} does not match issuer {issuer!r}"
                )
            return signing_key_candidates(doc, self.accept_algorithms)
        except (DIDDocumentInvalid, CryptoError) as e:
            # exception contract: verify() raises VerificationError subclasses
            # for anything wrong with the proof or the document, and DIDNotFound
            # only for a resolution miss
            raise SignatureInvalid(f"{issuer}: unusable DID document: {e}") from None
