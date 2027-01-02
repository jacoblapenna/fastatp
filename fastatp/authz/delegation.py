"""Presence-based pen delegation: absence is revocation.

A :class:`Delegation` says "I vouch for this pen." A pen is valid **iff an
unbroken chain of delegation records is present right now**, walked from the
pen back to the durable identity's root, each link a record currently in its
delegator's repo. Revoking = deleting the record: the repo is a present-state
MST, so a membership proof for a deleted record cannot be constructed against
the current signed root, and deleting any link severs the whole subtree below
it. Comms failure is authn failure — every unresolvable step fails closed.

There is deliberately NO freshness or traveling-proof machinery here. The only
verification question is "can I see the delegation record in the delegator's
repo right now?", and who may ask is decided by repo visibility (public repo →
anyone; gated repo → admitted parties; no access → fail closed). An app that
wants stranger-verifiable pens composes it with a public delegation repo.

This is the doorman authorization pattern extended to pens: the doorman
consults *currently present* capabilities (``live_capabilities``), and
``Revocation`` is audit trail, never enforcement.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime

from fastatp import _core
from fastatp.authz.capability import AUTH_NAMESPACE, micros, newest_live
from fastatp.authz.record import AuthRecord
from fastatp.exceptions import FastATPError
from fastatp.lex.types import Datetime, Did


class Delegation(AuthRecord):
    """ "I vouch for this pen": ``issuer`` names ``subject``, and no more than that.

    The record lists nothing the pen may do. A handler that asks
    ``PeerApp.speaks_for`` decides which of its requests to act on, and a
    ``BrowserGate`` lets it read what ``issuer`` may read.

    ``subject`` is the delegated pen or sub-DID — typically a ``did:key``
    (the pen's Multikey rides inside the DID). ``issuer`` must equal the DID
    of the repo the record lives in; the chain walk ignores records whose
    issuer disagrees with their shelf (a repo cannot vouch in someone else's
    name). ``scope`` is reserved (unused in v1). An expiry is
    belt-and-suspenders: an expired-but-present record is treated as absent —
    deletion, not expiry, is the revocation mechanism.

    The record can also say where the subject's repo is served, as an origin
    (``https://host``, ``http://host:port``): ``PeerApp.follow_delegates``
    follows the subject there. It is where to connect and nothing more: it
    vouches for nothing, and anyone who can read the issuer's repo can read
    it.
    """

    nsid = f"{AUTH_NAMESPACE}.delegation"

    subject: Did
    issuer: Did
    expires_at: Datetime | None = None
    scope: str | None = None  # reserved for future narrowing; ignored in v1
    note: str | None = None
    served_at: str | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return False
        # an expiry that cannot be read fails closed
        return _core.authz_is_expired(self.expires_at, micros(now))


RepoLike = object
"""Anything with ``list_records(collection)`` and ``get_record(collection,
rkey)`` — ``Repo``, ``RepoMirror``, and ``PeerServer.repo`` all qualify."""

RepoSource = Callable[[str], "RepoLike | Awaitable[RepoLike | None] | None"]
"""``repo_source(did) -> repo_like | None`` (sync or async): read access to a
DID's repo, or ``None`` when it cannot be reached or the caller is not allowed
to see it. ``None`` always fails closed — the walk makes no distinction between
"offline", "refused", and "no such repo". Injectable: a host passes its hosted
repos; a counterparty passes whatever repos it can actually read."""


@dataclass
class ChainLink:
    """One presence-checked link: ``issuer`` currently vouches for
    ``delegation.subject`` via the record at ``rkey`` in issuer's repo."""

    issuer: str
    rkey: str
    delegation: Delegation


def live_delegations(
    repo_like: RepoLike, now: datetime | None = None, *, issuer: str | None = None
) -> dict[str, tuple[str, Delegation]]:
    """Newest live delegation per subject: ``{subject: (rkey, Delegation)}``.

    Mirrors ``live_capabilities``: expired records are treated as absent, and
    when several unexpired delegations exist for one subject the newest rkey
    (TIDs sort chronologically) wins. With ``issuer`` given, records naming a
    different issuer are dropped BEFORE supersession — a malformed newer
    record in someone else's name must not shadow an older valid one.
    """
    found: list[tuple[str, Delegation]] = []
    for rkey, _cid in repo_like.list_records(Delegation.nsid):  # type: ignore[attr-defined]
        data = repo_like.get_record(Delegation.nsid, rkey)  # type: ignore[attr-defined]
        if data is None:
            continue
        try:
            found.append((rkey, Delegation.from_json_dict(data)))
        except FastATPError:  # a record that is not a delegation grants nobody
            continue
    grants = [(rkey, d.subject, d.issuer, d.expires_at) for rkey, d in found]
    return {found[at][1].subject: found[at] for at in newest_live(grants, now, issuer)}


async def walk_delegation_chain(
    pen: str,
    root: str,
    repo_source: RepoSource,
    *,
    now: datetime | None = None,
) -> list[ChainLink] | None:
    """The presence walk: is ``pen`` currently vouched for by ``root``?

    Returns the chain of links root → … → pen (``[]`` when ``pen`` *is*
    ``root`` — presenting the root's own key is not a delegation question), or
    ``None`` when no live chain exists. ``None`` is the only failure mode:
    absent record, expired record, unreachable repo, and refused access are
    indistinguishable by design — all fail closed.

    Depth is unbounded; a visited set makes cycles terminate and
    bounds the walk by the number of distinct delegator DIDs.
    """
    # the core walks; this reads the repo it names, one at a time
    walk = _core.DelegationWalk(pen, root)
    read: dict[str, dict[str, tuple[str, Delegation]]] = {}
    while (issuer := walk.wanted()) is not None:
        repo = repo_source(issuer)
        if inspect.isawaitable(repo):
            repo = await repo
        if repo is None:
            walk.supply(None)  # unreachable / refused / unknown: fail closed
            continue
        live = live_delegations(repo, now, issuer=issuer)
        read[issuer] = live
        walk.supply([(rkey, subject) for subject, (rkey, _delegation) in live.items()])
    chain = walk.chain()
    if chain is None:
        return None
    return [ChainLink(issuer, rkey, read[issuer][subject][1]) for issuer, rkey, subject in chain]
