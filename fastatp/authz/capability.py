"""The authorization plane: signed capability and revocation records.

A capability answers "why is this DID allowed" — signed by the granting
peer, committed to its repo, broadcast on its firehose, verifiable and
replayable by anyone. It is provenance, not enforcement; the teeth live in
``fastatp.authz.wireguard``.

Present-state lifecycle: a capability is **live** while its record exists
and is unexpired. Deleting the record is the revocation act; a
``Revocation`` record is written alongside as the audit trail that survives
deletion (present-state repos keep no history, so revocations are how "why
was this removed" stays answerable).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import model_validator

from fastatp import _core
from fastatp.authz.record import AuthRecord
from fastatp.exceptions import FastATPError
from fastatp.lex.types import Cid, Datetime, Did, RecordKey

AUTH_NAMESPACE = "com.fastatp.auth"
"""Namespace for the shipped capability lexicons.
Organizations may define their own conforming ``*.auth.capability`` lexicons;
these are FastATP's canonical ones."""


class Capability(AuthRecord):
    """A signed grant: ``subject`` may read the repo this record is in.

    The record is the access, and it is for the whole repo (ADR 0016). A peer
    that shows different things to different peers hosts a repo for each
    audience."""

    nsid = f"{AUTH_NAMESPACE}.capability"

    subject: Did
    expires_at: Datetime | None = None
    note: str | None = None
    # the grantee's WireGuard key. The doorman derives the grantee's overlay
    # address from it, so a record without it admits nobody over a tunnel.
    # Given by hand for a documentless did:key grantee; read from the DID
    # document for a did:web grantee, once, at grant time. A grantee that
    # rotates its key is a stranger until granted again: the record is what
    # the grantor signed, and nothing follows a document on its own. The
    # overlay address is never recorded: it is derived from the key. Optional
    # so a capability that is not about a tunnel at all (a browser-gate
    # grant) can omit it; a tunnel record without it (written by 0.2 for a
    # did:web grantee) still parses, and admits nobody until granted again.
    wg_public_key: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _names_no_limit(cls, data: Any) -> Any:
        # Up to 0.5 a grant could name collections, which nothing held a reader
        # to, and listed actions, where ``["send"]`` was no leave to read. A
        # record type keeps fields it does not know, so without this either
        # would now be read as a grant of the whole repo.
        if isinstance(data, dict):
            for limit in ("collections", "actions"):
                if limit in data:
                    raise ValueError(
                        f"a capability has no {limit!r}: it lets its subject read the "
                        "whole repo, and says nothing else. Host a repo for each "
                        "audience instead."
                    )
        return data

    def is_expired(self, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return False
        # an expiry that cannot be read fails closed
        return _core.authz_is_expired(self.expires_at, micros(now))


class Revocation(AuthRecord):
    """The audit record left behind when a capability ends.

    ``reason`` is free text; the reconciler uses "revoked", "expired", and
    "superseded" for its own lifecycle events.
    """

    nsid = f"{AUTH_NAMESPACE}.revocation"

    subject: Did
    capability_rkey: RecordKey
    capability_cid: Cid
    revoked_at: Datetime
    reason: str | None = None


def live_capabilities(
    repo_like: object, now: datetime | None = None
) -> dict[str, tuple[str, Capability]]:
    """Newest live capability per subject: ``{subject: (rkey, Capability)}``.

    ``repo_like`` needs ``list_records(collection)`` and
    ``get_record(collection, rkey)`` (both ``Repo`` and ``PeerServer.repo``
    qualify). Supersession: when several unexpired capabilities exist for one
    subject, the newest rkey (TIDs sort chronologically) wins.
    """
    found: list[tuple[str, Capability]] = []
    for rkey, _cid in repo_like.list_records(Capability.nsid):  # type: ignore[attr-defined]
        data = repo_like.get_record(Capability.nsid, rkey)  # type: ignore[attr-defined]
        if data is None:
            continue
        try:
            found.append((rkey, Capability.from_json_dict(data)))
        except FastATPError:  # a record that is not a capability grants nobody
            continue
    grants = [(rkey, cap.subject, None, cap.expires_at) for rkey, cap in found]
    return {found[at][1].subject: found[at] for at in newest_live(grants, now)}


def newest_live(
    grants: Sequence[tuple[str, str, str | None, str | None]],
    now: datetime | None,
    issuer: str | None = None,
) -> list[int]:
    """Which of ``grants`` (``(rkey, subject, issuer, expires_at)``, in the
    repo's order) speak for their subjects: positions, one per subject. The
    core decides; the clock is only read when a grant can expire."""
    can_expire = any(expires_at is not None for _r, _s, _i, expires_at in grants)
    return _core.authz_newest_live(grants, micros(now) if can_expire else 0, issuer)


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def micros(now: datetime | None) -> int:
    """``now`` (or the present moment) as microseconds since the Unix epoch,
    which is how the core is told the time."""
    return ((now or datetime.now(UTC)) - _EPOCH) // timedelta(microseconds=1)


def rkey_sort_key(rkey: str) -> tuple[int, str]:
    """TIDs sort by timestamp; non-TID rkeys fall back to string order.

    Shared supersession order for record lifecycles (capabilities,
    delegations): newest rkey wins."""
    return (_core.authz_rkey_minted(rkey), rkey)


def now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")
