"""FastATP exception hierarchy.

Everything raised by FastATP derives from :class:`FastATPError`, so callers can
catch one type at the boundary. Resolution, verification, and lexicon errors
have their own branches because they are handled differently in practice
(retry / reject / fix-your-schema).
"""

from __future__ import annotations


class FastATPError(Exception):
    """Base class for all FastATP errors."""


# --- DID resolution ---------------------------------------------------------


class DIDError(FastATPError):
    """Base class for DID-related errors."""


class DIDNotFound(DIDError):
    """No resolver could produce a document for the DID."""


class DIDDocumentInvalid(DIDError):
    """A document was found but is not a valid (atproto-shaped) DID document."""


class DIDResolutionTimeout(DIDError):
    """Resolution did not complete within the configured timeout."""


class ShelfRefused(DIDError):
    """A shelf read a continuity chain and refused it.

    ``error`` is the refusal's name as the shelf gave it (``InvalidChain``,
    ``WrongDomain``, ``ChainRollback``, ...), ``message`` what it said about
    it, and ``status`` its HTTP status.
    """

    def __init__(self, status: int, error: str, message: str) -> None:
        super().__init__(f"the shelf refused the chain ({status} {error}): {message}")
        self.status = status
        self.error = error
        self.message = message


class ShelfUnreachable(DIDError):
    """A continuity chain did not reach a shelf: the address could not be
    reached, or what answered there is not a shelf's intake."""


# --- Handles ----------------------------------------------------------------


class HandleError(FastATPError):
    """A handle did not resolve to a DID: not a handle, a reserved top-level
    domain, two DIDs named for it, or one of the subclasses below."""


class HandleNotFound(HandleError):
    """The domain names no DID for the handle: every lookup answered, and
    neither a ``did=`` TXT record at ``_atproto.<handle>`` nor
    ``https://<handle>/.well-known/atproto-did`` named one."""


class HandleUnreachable(HandleError):
    """DNS or HTTPS could not be asked (no answer, a refused connection, an
    answer too long to read) and nothing else named a DID: not a verdict on
    the handle, which may resolve a moment later."""


class HandleNotClaimed(HandleError):
    """The domain names a DID whose document does not list ``at://<handle>``
    in ``alsoKnownAs``: anyone can point a domain at a DID, so this is not
    that DID's handle."""


# --- Verification -----------------------------------------------------------


class VerificationError(FastATPError):
    """Base class for signed-record verification failures."""


class SignatureInvalid(VerificationError):
    """The signature does not verify against the resolved public key."""


class SignerMismatch(VerificationError):
    """The record's issuer does not match ``expected_signer``."""


class NotAuthorized(VerificationError):
    """The ``authorize()`` hook rejected the (issuer, nsid) pair."""


class UnknownLexicon(VerificationError):
    """The record's ``$type`` is not present in the Lexicon registry."""


# --- Lexicon / schema -------------------------------------------------------


class LexiconError(FastATPError):
    """Base class for Lexicon schema errors."""


class LexiconValidationError(LexiconError):
    """Record data does not conform to its Lexicon schema."""


class LexiconExportError(LexiconError):
    """A Pydantic construct has no Lexicon equivalent and cannot be exported."""


# --- Crypto -----------------------------------------------------------------


class CryptoError(FastATPError):
    """Key parsing, encoding, or signing failure."""


class TpmError(CryptoError):
    """A key in the TPM (:class:`fastatp.tpm.TpmKey`) could not be made or
    opened, and the message says why: another TPM made the file, the file does
    not hold a key, the chip refused, or the file or the chip could not be read
    or written. A file that is there is never replaced: a new key would be
    another identity."""


class TpmNotFound(TpmError):
    """There is no TPM where it was looked for. For the machine's own, this
    machine has none or it is off in the firmware's settings."""


class TpmNotAllowed(TpmError):
    """There is a TPM and this user may not open it. The message names the
    group whose members may, when there is one."""


# --- Repo / sync (v0.3) -----------------------------------------------------


class RepoError(FastATPError):
    """Base class for repository errors."""


class HeadMoved(RepoError):
    """The repo's head in its :class:`~fastatp.repo.head.HeadStore` is no
    longer the one this commit or import was built on: another process got
    there first. Nothing became visible. ``head`` is the current head, and
    the repo has already reloaded to it, so the caller re-reads and retries
    on the same object; ``Repo.apply_writes`` retries a few times by itself
    before letting this out. ``head`` is ``None`` when the store no longer
    holds a head for this DID at all (it was deleted): then there is nothing
    to reload, the repo object is stale, and the caller reopens or recreates
    the repo instead of retrying."""

    def __init__(self, head: object, message: str | None = None) -> None:
        super().__init__(message or f"the head moved under this write; it is now {head}")
        self.head = head


class StaleCheckpoint(RepoError):
    """A checkpoint CAR older than the state already held: a replay, or an
    older copy. Refused before any state changes.

    ``Repo.import_car(..., newer_than=...)`` refuses any head rev that is
    not strictly newer. A follower's ``RepoMirror.load_checkpoint`` refuses
    an older rev, and the same rev over another tree; the very state it
    holds, loaded again, is taken and changes nothing."""


class CommitTooLarge(RepoError):
    """A commit over one of the sync spec's limits: more than 200 record
    operations, a record block over 1,000,000 bytes, or blocks over
    2,000,000 bytes as the CAR they are sent as.

    A repo raises it for writes that would make such a commit, and nothing
    is committed: send the writes as several commits, and put data too
    large for a record in a blob. A follower raises it for an event that
    is over the limits, which it refuses as a bad event: what a peer may
    not send, a peer does not accept."""


class RecordTypeNotAllowed(RepoError):
    """A record of a type the app did not let into this repo
    (:meth:`~fastatp.repo.repo.Repo.allow_only`), written, imported, or
    already there when the list was given. Nothing was changed.
    ``collection`` is the type."""

    def __init__(self, collection: str) -> None:
        super().__init__(
            f"this repo does not take {collection} records: the app limited it with "
            "allow_only(). Put the type on its list, or write the record to another repo"
        )
        self.collection = collection


class StaleEvent(RepoError):
    """A ``#sync`` or ``#commit`` from before the state a follower holds:
    an old event sent again. Its signature is as good as the day it was
    made, which is why the rev is checked: adopting it would bring back
    records the producer has since deleted, and a deleted record is how a
    capability is revoked. Nothing changes, and nothing is fetched.

    A ``#commit`` is stale at the rev held or any before it. A ``#sync``
    is stale at an older rev, or at the same rev over another tree; the
    very state held, sent again, is taken. A ``#commit`` that is newer and
    does not build on the commit held is a :class:`CommitGap`, not this."""


class FirehoseErrorFrame(RepoError):
    """The producer sent an event-stream error frame (``op: -1``).

    Unlike a malformed frame (skip it) or a transport failure (reconnect),
    an error frame is a deliberate protocol signal — ``FutureCursor``,
    ``ConsumerTooSlow`` — that the consumer should recover from explicitly
    (checkpoint refetch / cursor reset), never silently drop. The three-way
    triage is a production lesson (see docs/COMPARISON-ATPROTO-SDK.md).
    """

    def __init__(self, error: str, message: str = "") -> None:
        super().__init__(f"firehose error frame: {error}: {message}")
        self.error = error


class CommitGap(RepoError):
    """A verified commit does not extend this consumer's local state.

    The event itself is internally consistent — the mismatch is between its
    ``since``/``prevData`` and what this mirror holds, i.e. events were
    missed. The remedy is state recovery (checkpoint refetch), not skipping:
    every subsequent commit would fail the same way.
    """


class MalformedTree(RepoError):
    """A ``#sync`` event whose tree holds a block that is present and cannot
    be read as a tree node.

    The block's bytes hash to the CID the signed commit leads to, so the
    commit's signer vouched for them and fetching the repo would return
    them again. Nothing is adopted. A block that was simply not sent is not
    this: that leads to a checkpoint fetch.
    """


class CommitSignatureInvalid(RepoError):
    """A followed peer's commit does not verify under its current signing
    keys, or names another DID than the one being followed.

    A producer that has just rotated its key fails this way until the
    follower's cached DID document refreshes, so it is not by itself a
    sign of a bad producer.
    """


class AlgorithmNotAccepted(VerificationError, RepoError):
    """A record or commit is signed with an algorithm this peer has not
    chosen to accept, so its signature was not looked at (ADR 0009).

    A peer accepts what atproto verifies unless its builder says otherwise
    (``accept_algorithms=``). ``algorithm`` names the one the signer uses.
    It is a :class:`VerificationError` where a proof is verified and a
    :class:`RepoError` where a followed peer's commit is.
    """

    def __init__(self, message: str = "", algorithm: str | None = None) -> None:
        super().__init__(message)
        #: The signer's algorithm, as :func:`fastatp.crypto.algorithm_of` names it.
        self.algorithm = algorithm


class DeprecatedKeyRefused(RepoError):
    """A followed peer's commit verified, under a key whose type is
    deprecated, and the builder's ``on_deprecated_key("commit")`` handler
    refused it. The library never raises this on its own: with no handler
    a deprecated key is admitted.
    """


class DataModelError(FastATPError):
    """Data violates the atproto data model (floats, bad compound types, ...)."""


class IdentityError(FastATPError):
    """Identity bootstrap / durability-contract failure: a durable
    name (``domain=``) without durable state, a corrupt state_dir, etc."""


# --- Authorization / enforcement (v0.4) --------------------------------------


class AuthzError(FastATPError):
    """Authorization-plane failure (granting, revoking, capability state)."""


class EnforcementError(AuthzError):
    """Enforcement-plane failure (WireGuard interface, keys, service entries)."""
