"""The reconciler: keeps the WireGuard peer list equal to the live grants.

This is the decentralized replacement for a coordination server, running
locally on every peer. The capability records in the peer's own repo are the
source of truth (the authorization plane); the WireGuard interface follows
(the enforcement plane). Records always move first, WireGuard second, so a
crash between the two steps always heals in the safe direction at the next
``reconcile()``:

- grant crash: capability exists, peer missing  -> reconcile adds the peer
- revoke crash: capability gone, peer lingering -> reconcile removes it

A revoked peer can never be resurrected, because revocation deletes the
record before touching the interface.

The reconciler assumes it OWNS its interface (run it on a dedicated one,
e.g. ``wg-fastatp``): any peer on the interface that no live capability
explains is removed at the next ``reconcile()``, which logs each one it
takes off. ``pinned_pubkeys`` exempts keys the reconciler must never touch.

An interface therefore belongs to one server. Two apps on one machine each
need an interface of their own: on a shared one, each app's reconcile takes
the other's readers off, and they come and go for as long as both run.

The repos one server hosts share its interface: the doorman names a tunnel
caller from the capabilities of any of them. So a reconciler writing through
a ``PeerServer``, or a ``RepoHandle`` it gave, writes records only to its
own repo, and reads the others before it takes a peer off: a key that a live
capability in any repo the server hosts names stays, and a reconcile puts
every such peer on. Revoking a reader in one repo leaves it reading the
others, with nothing pinned, and one reconcile settles the interface for all
of them. How many repos to keep, and who reads which, is the builder's.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from fastatp.authz.capability import (
    Capability,
    Revocation,
    live_capabilities,
    now_iso,
)
from fastatp.authz.wireguard import (
    WireGuardInterface,
    WireGuardPeerInfo,
    parse_wireguard_service,
    validate_wireguard_key,
)
from fastatp.did.resolver import DIDResolver
from fastatp.exceptions import AuthzError, FastATPError
from fastatp.lex.types import validate_did
from fastatp.repo.repo import CommitEvent, RecordLike, WriteOp
from fastatp.tid import generate_tid

log = logging.getLogger("fastatp.authz")


class RepoWriter(Protocol):
    """The write surface shared by ``Repo`` and ``PeerServer``.

    Commit grants through a ``PeerServer`` and the capability lifecycle
    broadcasts on the firehose — the audit trail replays to every subscriber.
    """

    async def put_record(
        self, collection: str, rkey: str, record: RecordLike
    ) -> CommitEvent | None: ...

    async def delete_record(self, collection: str, rkey: str) -> CommitEvent | None: ...

    async def apply_writes(self, writes: list[WriteOp]) -> CommitEvent | None: ...


def _repo_of(writer: RepoWriter) -> object:
    return getattr(writer, "repo", writer)  # PeerServer wraps; Repo is itself


def _repos_beside(writer: RepoWriter) -> list[object]:
    """Every other repo the writer's server hosts now: the repos that share
    its interface. None for a bare ``Repo``, which no server hosts."""
    server: Any = writer if hasattr(writer, "hosted_repo") else getattr(writer, "_server", None)
    if server is None:
        return []
    own = _repo_of(writer)
    beside: list[object] = []
    for did in server.hosts():
        repo = server.hosted_repo(did)
        if repo is not None and repo is not own:
            beside.append(repo)
    return beside


def _ips_key(allowed_ips: str | None) -> frozenset[str]:
    """Order-insensitive comparison key for a WireGuard allowed-ips value
    (comma- or space-separated), so equivalent lists don't churn add_peer."""
    if not allowed_ips:
        return frozenset()
    return frozenset(part for part in allowed_ips.replace(",", " ").split() if part)


@dataclass
class ReconcileReport:
    added: list[str] = field(default_factory=list)  # DIDs (or pubkeys for unknowns)
    removed: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    expired: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)  # did -> reason

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed or self.expired)


class WireGuardReconciler:
    """grant / revoke / reconcile: capabilities in, kernel enforcement out.

    ``interface`` belongs to the one server ``writer`` is part of. A
    reconcile takes off every peer that no live grant in that server's repos
    names and ``pinned_pubkeys`` does not list, so a second app on the
    machine needs an interface of its own.
    """

    def __init__(
        self,
        writer: RepoWriter,
        interface: WireGuardInterface,
        resolver: DIDResolver,
        *,
        pinned_pubkeys: set[str] | None = None,
    ) -> None:
        self.writer = writer
        self.interface = interface
        self.resolver = resolver
        self.pinned_pubkeys = set(pinned_pubkeys or ())

    # --- resolution -----------------------------------------------------------

    async def _peer_info(self, did: str) -> WireGuardPeerInfo:
        doc = await self.resolver(did)
        if doc is None:
            raise AuthzError(f"cannot grant: no DID document for {did}")
        return parse_wireguard_service(doc)

    @staticmethod
    def _peer_info_from_cap(cap: Capability) -> WireGuardPeerInfo | None:
        """The WG key the capability carries, if any.

        Every grant written since 0.3 carries one. A record written by an
        older reconciler for a ``did:web`` grantee does not; the grantor
        grants again.
        """
        if cap.wg_public_key:
            return WireGuardPeerInfo(public_key=cap.wg_public_key)
        return None

    def _named_beside(self, now: datetime | None = None) -> dict[str, tuple[str, str]]:
        """The peers the live capabilities of every other repo the server
        hosts name: ``{public key: (allowed ips, subject)}``. Those repos share
        this one's interface, so a key one of them names belongs on it
        whatever this repo says. A record there that names no key is not this
        reconciler's to settle, and holds nothing back."""
        named: dict[str, tuple[str, str]] = {}
        for repo in _repos_beside(self.writer):
            for subject, (_rkey, cap) in live_capabilities(repo, now).items():
                info = self._peer_info_from_cap(cap)
                if info is not None:
                    named.setdefault(info.public_key, (info.allowed_ips, subject))
        return named

    @staticmethod
    def _has_document(did: str) -> bool:
        return not did.startswith("did:key:")

    # --- grant ------------------------------------------------------------------

    async def grant(
        self,
        did: str,
        *,
        expires_at: str | None = None,
        note: str | None = None,
        wg_public_key: str | None = None,
    ) -> tuple[str, Capability]:
        """Authorize ``did``: sign a capability, then open the tunnel.

        The capability always carries the grantee's WireGuard key: it is what
        the doorman derives the grantee's overlay address from, so a record
        without it admits nobody. Two sources for that key:

        - **by DID document** (default): resolve ``did`` and read its
          ``WireGuardFirehose`` service — for ``did:web`` grantees. Strict at
          grant time (an unresolvable grantee is an error). The document is
          consulted here and never again: the record is what the grantor
          signed, and ``reconcile()`` enforces the record.
        - **by public key**: pass ``wg_public_key`` directly — for documentless
          ``did:key`` grantees whose key rides in the request / attestation.

        Either way a grantee that rotates its WireGuard key is a stranger
        until the grantor grants again; the reconciler never follows a key
        change on its own. An app that watches grantees' documents can tell
        the grantor "bob rotated his key, admit him again?", and that is the
        app's call to make, out of band.

        An existing grant for the subject is superseded in the same commit
        (old record deleted + revocation reason="superseded"). Returns
        ``(rkey, capability)``.
        """
        validate_did(did)
        if wg_public_key is not None:
            if self._has_document(did):
                # by-public-key is for documentless subjects only. A did:web
                # grantee's document is the one source for its key: nobody
                # else can say which key is theirs.
                raise AuthzError(
                    "grant by public key is only for documentless did:key subjects; "
                    "a document-backed DID (e.g. did:web) is admitted by resolving it"
                )
            validate_wireguard_key(wg_public_key)
            info = WireGuardPeerInfo(public_key=wg_public_key)
        else:
            info = await self._peer_info(did)  # resolve BEFORE committing anything

        capability = Capability(
            subject=did,
            expires_at=expires_at,
            note=note,
            wg_public_key=info.public_key,  # the record names the key the doorman admits
        )
        rkey = generate_tid()
        writes: list[WriteOp] = []
        existing = live_capabilities(_repo_of(self.writer)).get(did)
        if existing is not None:
            old_rkey, old_cap = existing
            writes.append(WriteOp("delete", Capability.nsid, old_rkey))
            writes.append(
                WriteOp(
                    "create",
                    Revocation.nsid,
                    generate_tid(),
                    Revocation(
                        subject=did,
                        capability_rkey=old_rkey,
                        capability_cid=old_cap.cid().encode(),
                        revoked_at=now_iso(),
                        reason="superseded",
                    ),
                )
            )
        writes.append(WriteOp("create", Capability.nsid, rkey, capability))
        await self.writer.apply_writes(writes)  # record first: the source of truth

        self.interface.add_peer(info.public_key, info.allowed_ips)  # then the teeth
        if existing is not None:
            old_key = existing[1].wg_public_key
            if old_key and old_key != info.public_key:
                # the superseded key goes with its record, unless another live
                # grant still names it, here (two DIDs on one machine share a
                # key) or in another repo the server hosts, or it is pinned
                await self._forget_peer(old_key)
            elif not old_key:
                # the superseded record (written by 0.2) named no key, so the
                # peer it once opened cannot be named either: prune whatever
                # no live record explains, as revoke does for such a record
                await self._apply_desired(ReconcileReport())
        return rkey, capability

    # --- revoke ------------------------------------------------------------------

    async def revoke(self, did: str, *, reason: str = "revoked") -> Revocation | None:
        """Withdraw authorization: kill the record, then the tunnel.

        Returns the revocation record, or None if no live grant existed. The
        peer stays on the interface when another live grant names its key, in
        this repo or another the server hosts, or the key is pinned.
        Record deletion happens before peer removal so a crash in between
        can only leave a peer that the next reconcile() removes — never a
        revoked peer that could be resurrected.
        """
        existing = live_capabilities(_repo_of(self.writer)).get(did)
        if existing is None:
            return None
        rkey, capability = existing
        revocation = Revocation(
            subject=did,
            capability_rkey=rkey,
            capability_cid=capability.cid().encode(),
            revoked_at=now_iso(),
            reason=reason,
        )
        await self.writer.apply_writes(
            [
                WriteOp("delete", Capability.nsid, rkey),
                WriteOp("create", Revocation.nsid, generate_tid(), revocation),
            ]
        )
        await self._remove_subject_peer(did, capability)
        return revocation

    async def _remove_subject_peer(self, did: str, cap: Capability | None = None) -> None:
        """Take the peer of a record that has just ended off the interface.

        A key another live grant still names stays: two DIDs on one machine
        share a key, and ending one's grant must not cut off the other. So
        does a pinned key, and so does every peer while a live record names
        no key. A record that named no key (written before 0.3)
        cannot say which peer it opened, and no document is asked: a key the
        document names today is not one the grantor signed for. What no live
        record explains is pruned in its place. That is the enforcement diff
        only (no expiry sweep, no record writes), so it is not re-entrant
        with the revoke that already committed the deletion.
        """
        info = self._peer_info_from_cap(cap) if cap is not None else None
        if info is None:
            await self._apply_desired(ReconcileReport())
            return
        await self._forget_peer(info.public_key)

    async def _forget_peer(self, public_key: str) -> None:
        """Take ``public_key`` off the interface if nothing explains it."""
        # while a live record names no key, any peer may be the one it
        # opened, so none is removed: the same rule a reconcile keeps
        explained = (
            any(
                live.wg_public_key is None or live.wg_public_key == public_key
                for _rkey, live in live_capabilities(_repo_of(self.writer)).values()
            )
            or public_key in self._named_beside()
        )
        if not explained and public_key not in self.pinned_pubkeys:
            self.interface.remove_peer(public_key)

    # --- reconcile -----------------------------------------------------------------

    async def reconcile(self, now: datetime | None = None) -> ReconcileReport:
        """Make the interface peer set equal the live capability set.

        1. Expiry sweep: expired capabilities in this repo become lifecycle
           revocations (record delete + revocation reason="expired").
        2. Diff the interface against the keys the live capabilities carry,
           in this repo and every other the server hosts: add missing peers,
           remove peers no capability explains (except pinned). The report
           names the subjects of every repo it settled. No DID document is
           consulted: the record is what the grantor signed, so a grantee
           whose document changed its key is not followed, and a DNS blip
           cannot touch connectivity. A record in this repo that carries no
           key (written before 0.3) is reported in ``failed`` and its peer,
           if any, is left alone until the grantor grants again.
        """
        report = ReconcileReport()
        await self._sweep_expired(report, now or datetime.now(UTC))
        await self._apply_desired(report, now)
        return report

    async def _sweep_expired(self, report: ReconcileReport, moment: datetime) -> None:
        repo = _repo_of(self.writer)
        expired_writes: list[WriteOp] = []
        expired_subjects: list[str] = []
        for rkey, _cid in list(repo.list_records(Capability.nsid)):  # type: ignore[attr-defined]
            data = repo.get_record(Capability.nsid, rkey)  # type: ignore[attr-defined]
            if data is None:
                continue
            try:
                cap = Capability.from_json_dict(data)
            except FastATPError:
                # not a capability: it admits nobody, so there is no grant to
                # end, and it must not keep the others from being settled
                continue
            if cap.is_expired(moment):
                expired_writes.append(WriteOp("delete", Capability.nsid, rkey))
                expired_writes.append(
                    WriteOp(
                        "create",
                        Revocation.nsid,
                        generate_tid(),
                        Revocation(
                            subject=cap.subject,
                            capability_rkey=rkey,
                            capability_cid=cap.cid().encode(),
                            revoked_at=now_iso(),
                            reason="expired",
                        ),
                    )
                )
                expired_subjects.append(cap.subject)
        if expired_writes:
            # atomic commit: if it raises, the exception aborts reconcile
            # BEFORE the desired-set diff, so still-present expired records
            # can never be re-opened as tunnels. report.expired reflects only
            # a committed sweep.
            await self.writer.apply_writes(expired_writes)
            report.expired.extend(expired_subjects)

    async def _apply_desired(self, report: ReconcileReport, now: datetime | None = None) -> None:
        repo = _repo_of(self.writer)
        moment = now or datetime.now(UTC)

        desired: dict[str, str] = {}  # pubkey -> allowed_ips
        pubkey_to_did: dict[str, str] = {}
        unresolved_subjects: list[str] = []
        for subject, (_rkey, cap) in live_capabilities(repo, moment).items():
            info = self._peer_info_from_cap(cap)
            if info is None:
                # a record written before 0.3 for a did:web grantee carries no
                # key. The reconciler does not resolve documents; the grantor
                # grants again and the new record says who is admitted.
                report.failed[subject] = "capability carries no WireGuard key; grant again"
                unresolved_subjects.append(subject)
                continue
            desired[info.public_key] = info.allowed_ips
            pubkey_to_did[info.public_key] = subject
        for pubkey, (allowed_ips, subject) in self._named_beside(moment).items():
            if pubkey not in desired:
                desired[pubkey] = allowed_ips
                pubkey_to_did[pubkey] = subject

        current = self.interface.peers()
        for pubkey, allowed_ips in desired.items():
            if _ips_key(current.get(pubkey)) != _ips_key(allowed_ips):
                self.interface.add_peer(pubkey, allowed_ips)
                report.added.append(pubkey_to_did[pubkey])
            else:
                report.kept.append(pubkey_to_did[pubkey])
        removable = set(current) - set(desired) - self.pinned_pubkeys
        if unresolved_subjects:
            # cannot prove these interface peers aren't the unresolved
            # subjects' keys; keep everything rather than cut a live grantee
            for pubkey in removable:
                report.failed.setdefault(f"peer:{pubkey}", "kept: unresolved subjects present")
        else:
            for pubkey in removable:
                self.interface.remove_peer(pubkey)
                report.removed.append(pubkey)
                log.info("took peer %s off the interface: no live grant names it", pubkey)

    async def run(self, interval: float = 30.0) -> None:
        """Reconcile forever (expiry + drift healing). Cancel to stop."""
        while True:
            await self.reconcile()
            await asyncio.sleep(interval)
