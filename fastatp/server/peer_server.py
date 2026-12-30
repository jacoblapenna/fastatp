"""PeerServer: hosts one or more repos and a subscribeRepos-shaped firehose.

The message-layer analogue of DIDServer. Writes go through the server
(``put_record`` / ``delete_record`` / ``apply_writes``) so every commit is
broadcast to subscribers in commit order with a monotonically increasing
``seq``.

One server can host **many repos**, routed by DID: ``getRepo?did=X``
and ``subscribeRepos?did=X`` select a hosted repo; with ``did`` omitted the
server's primary repo answers (single-repo back-compat). Each hosted repo
carries its **own** ``seq``, cursor, and backfill window — a shared counter
across repos would tear holes in every follower's sequence. This is plain
atproto PDS shape (commit frames already carry ``did``; ``getRepo`` already
takes ``?did=``): zero wire change.

Resumable sync: subscribers pass ``?cursor=<seq>``; events after the cursor
replay from the in-memory backfill window (``backfill_window`` is yours to
size, not a relay's). A cursor older than the window gets an ``#info
OutdatedCursor`` followed by a ``#sync`` checkpoint (full current-state CAR)
to resume from; a cursor ahead of the stream gets a ``FutureCursor`` error.
A ``getRepo``-style HTTP route serves the same checkpoint on demand.
"""

from __future__ import annotations

import asyncio
import bisect
import contextlib
import inspect
import logging
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from starlette.applications import Starlette
from starlette.requests import HTTPConnection, Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from fastatp import _core, hooks
from fastatp.authz.capability import live_capabilities
from fastatp.authz.wireguard import _in_overlay, overlay_address
from fastatp.cid import CID
from fastatp.crypto import decode_ecdsa_did_key
from fastatp.exceptions import CryptoError, FastATPError, RepoError
from fastatp.peer import Peer
from fastatp.repo.repo import CommitEvent, RecordLike, Repo, WriteOp
from fastatp.repo.storage import Storage
from fastatp.repo.store import BlockStore
from fastatp.repo.sync import (
    account_frame_body,
    commit_frame_body,
    encode_error_frame,
    encode_frame,
    identity_frame_body,
    sync_frame_body,
)
from fastatp.server.did_server import IdentityDocuments
from fastatp.server.pq_tunnel import over_pq_tunnel, pq_tunnel_http

log = logging.getLogger("fastatp.peerserver")

# the routes, media types and headers are the core's, so a Rust peer server
# answers at the same paths
_SERVE = _core.serve_constants()
FIREHOSE_PATH: str = _SERVE["FIREHOSE_PATH"]
GET_REPO_PATH: str = _SERVE["GET_REPO_PATH"]
LIST_REPOS_PATH: str = _SERVE["LIST_REPOS_PATH"]
GET_LATEST_COMMIT_PATH: str = _SERVE["GET_LATEST_COMMIT_PATH"]
GET_REPO_STATUS_PATH: str = _SERVE["GET_REPO_STATUS_PATH"]
DESCRIBE_SERVER_PATH: str = _SERVE["DESCRIBE_SERVER_PATH"]
GET_RECORD_PATH: str = _SERVE["GET_RECORD_PATH"]
GET_NEWEST_RECORDS_PATH: str = _SERVE["GET_NEWEST_RECORDS_PATH"]
GET_BLOB_PATH: str = _SERVE["GET_BLOB_PATH"]
LIST_BLOBS_PATH: str = _SERVE["LIST_BLOBS_PATH"]
_UNSIGNED = _core.unsigned_constants()
UNSIGNED_DESCRIBE_REPO_PATH: str = _UNSIGNED["DESCRIBE_REPO_PATH"]
UNSIGNED_GET_RECORD_PATH: str = _UNSIGNED["GET_RECORD_PATH"]
UNSIGNED_LIST_RECORDS_PATH: str = _UNSIGNED["LIST_RECORDS_PATH"]
_CAR_MEDIA_TYPE: str = _SERVE["CAR_MEDIA_TYPE"]
_BLOB_MEDIA_TYPE: str = _SERVE["BLOB_MEDIA_TYPE"]
_SEQ_HEADER: str = _SERVE["SEQ_HEADER"]
_REV_HEADER: str = _SERVE["REV_HEADER"]

_EVICTED = -1  # queue sentinel: subscriber fell behind and was evicted
_LOOPBACK = frozenset({None, "127.0.0.1", "::1", "localhost"})
_PROXY_TRACK_MAX = 4096  # LRU cap on the diagnostic proxy-detection tracking
_TELLING_MAX = 256  # on_refused_read notifications running at once


@dataclass(frozen=True)
class ResolvedCaller:
    """Who is asking, and what proved it.

    ``proof`` is the scope of the evidence: ``"signature"`` when the caller
    signed a challenge with the key its ``did:key`` names; ``"repo:<did>"``
    when the identity was established by records in that repo (a WireGuard
    tunnel bound by a capability there, or a delegation chain rooted there);
    ``None`` when the resolver did not say. The capability rule needs only
    the DID. The owner rule needs the proof to be a signature or to come
    from the repo being read, because any hosted repo's records can name
    any DID, and a record in *another* repo must never make someone the
    owner of this one.
    """

    did: str
    proof: str | None = None
    #: How a stream that outlives the request proves this name again: the
    #: resolver that named the caller from records (a tunnel address, a
    #: delegation chain) leaves one; it answers whether the name still
    #: holds and whether what it rests on can expire. Not compared.
    _renew: Callable[[], Awaitable[tuple[bool, bool]]] | None = field(
        default=None, compare=False, repr=False
    )
    #: A browser proved who it is, so it came over the web's own HTTPS
    #: unless its address is inside the tunnel.
    _browser: bool = field(default=False, compare=False, repr=False)


#: The collections whose records decide who is admitted, or who a caller is.
_ADMISSION_COLLECTIONS = ("com.fastatp.auth.capability", "com.fastatp.auth.delegation")


class _Grants:
    """A server's count of changes that may have changed who is admitted,
    shared by every repo it hosts: a commit touching a capability or a
    delegation, a head replaced whole, a repo no longer hosted. A
    subscriber admitted under one count is checked again when it moves."""

    __slots__ = ("_moved", "count")

    def __init__(self) -> None:
        self.count = 0
        self._moved: asyncio.Event | None = None

    def changed(self) -> None:
        self.count += 1
        if self._moved is not None:
            self._moved.set()
            self._moved = None

    async def changed_from(self, since: int) -> int:
        """Wait until the count is no longer ``since``, and say what it is."""
        while self.count == since:
            if self._moved is None:
                self._moved = asyncio.Event()
            await self._moved.wait()
        return self.count


def _touches_admission(event: CommitEvent) -> bool:
    for op in event.ops:
        collection, _, _rkey = str(op.get("path", "")).partition("/")
        if collection in _ADMISSION_COLLECTIONS:
            return True
    return False


CallerResolver = Callable[
    [HTTPConnection],
    "str | ResolvedCaller | Awaitable[str | ResolvedCaller | None] | None",
]
"""``resolve(connection) -> did | ResolvedCaller | None`` (sync or async): the
doorman's identity seam. Maps an inbound firehose/getRepo connection to the
admitted caller's DID, or ``None`` if it cannot be tied to one. A bare DID is
an unscoped identity: good for the capability rule, never for owner pull.
A server given none names nobody, and its gated repos refuse everyone.
``TunnelIdentityResolver`` is the one for a peer that admits over WireGuard
(cryptokey routing — source tunnel IP -> DID, scoped to the repo whose
capability bound it); tests supply a fake and other enforcement planes (e.g.
a tailnet) supply their own."""

OwnerRule = Callable[[Repo], "str | None"]
"""``rule(repo) -> did:key | None``: a builder's answer to "which pen writes
this repo right now". Passed as ``owner_pull=`` to :meth:`PeerServer.register`
in place of the default rule (the caller's key verifies the head commit) when
the host knows better — e.g. from the identity's chain head, which names a
freshly rotated pen before it has signed anything."""


class _ChainOwner:
    """Owner pull by the identity's continuity chain, read again on every
    ask: the pen the chain head names writes the repo, so a freshly rotated
    pen pulls before it has pushed anything and the old one is out the
    moment the longer chain is shelved. What :class:`RepoIntake` hosts with;
    not a rule a builder passes (the lookup is async, which ``OwnerRule``
    is not)."""

    def __init__(self, pen: Callable[[str], Awaitable[str | None]]) -> None:
        self.pen = pen


Refusal = tuple[int, str, str]
"""A refusal as the core words it: HTTP status, error name, message."""


def _unsigned_refusal(kind: str, *about: str | None) -> Refusal:
    """A refusal of the unsigned reads: 400 for all of them, as Bluesky's
    server answers, where the signed ones say 404 for what is not there."""
    _status, name, message = _core.serve_refusal(kind, *about)
    return 400, name, message


def _refused(refusal: Refusal) -> JSONResponse:
    status, error, message = refusal
    return JSONResponse({"error": error, "message": message}, status_code=status)


async def _refuse_stream(websocket: WebSocket, refusal: Refusal) -> None:
    """Say why, and close with 1008 (policy), as atproto does. A normal
    closure (1000) would tell the reader this producer is done, and one that
    was only slow, or is let in later, would not come back."""
    _status, error, message = refusal
    await websocket.send_bytes(encode_error_frame(error, message))
    await websocket.close(_core.REFUSED_CLOSE_CODE, error)


def _repo_not_found(did: str | None) -> Refusal:
    """One answer for "not hosted" and "hosted, gated, refused": a gated
    repo's existence is never leaked to a stranger."""
    return _core.serve_refusal("repo-not-found", did)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class _HostedRepo:
    """Per-repo firehose state: one repo plus its own seq, backfill, subscribers.

    Splitting *server* from *repo* means each repo must carry its own
    **position** — a private-per-request repo that dies must not tear its page
    numbers out of a sequence other followers still read. Every hosted repo
    owns its ``seq``, backfill window, and subscriber queue set; fan-out never
    crosses repos.

    The seq is the repo's: a commit's comes from the head swap that landed it
    (``CommitEvent.seq``), and every other frame takes the next one through
    ``Repo.advance_seq``, so with a durable head store a restart resumes
    where the last delivered frame left off and followers' cursors keep
    working. A number is durable before its frame goes out; frames enter the
    backfill in seq order whatever order their coroutines finish in.
    """

    def __init__(
        self,
        repo: Repo,
        backfill_window: int,
        *,
        public: bool = False,
        owner_pull: bool | OwnerRule = False,
        expires_at: datetime | None = None,
        grants: _Grants | None = None,
        pq_tunnel: bool = True,
    ) -> None:
        self.repo = repo
        self.pq_tunnel = pq_tunnel
        self.grants = grants if grants is not None else _Grants()
        self.backfill_window = backfill_window
        self.public = public
        self.owner_pull = owner_pull
        self.expires_at = expires_at
        self._backfill: list[tuple[int, bytes]] = []
        self._queues: set[asyncio.Queue[tuple[int, bytes]]] = set()
        self._announced = False
        self._announce_lock = asyncio.Lock()
        # the hosting status the last #account frame announced: what
        # getRepoStatus and listRepos answer
        self.active = True
        self.status: str | None = None

    @property
    def did(self) -> str:
        return self.repo.did

    @property
    def seq(self) -> int:
        return self.repo.seq

    async def announce(self) -> None:
        """A host announces the account before its commits: relays ignore
        #commit/#sync events for accounts not known to be active (sync spec).
        Once per hosting; every emit and every write makes sure it happened
        first. Concurrent callers wait for the one announcement in flight,
        and it counts as done only once both frames have landed."""
        if self._announced:
            return
        async with self._announce_lock:
            if self._announced:
                return
            await self._identity_frame(handle=None)
            await self._account_frame(active=True, status=None)
            self._announced = True

    def is_expired(self, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return False
        return self.expires_at <= (now or datetime.now(UTC))

    def _emit_frame(self, seq: int, frame: bytes) -> None:
        """Backfill a frame whose seq is already durable, in seq order, and
        fan it out. No await in here: order is decided by the seq."""
        bisect.insort(self._backfill, (seq, frame))
        del self._backfill[: max(0, len(self._backfill) - self.backfill_window)]
        for queue in list(self._queues):
            try:
                queue.put_nowait((seq, frame))
            except asyncio.QueueFull:
                # slow consumer: evict rather than grow without bound
                self._queues.discard(queue)
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait((_EVICTED, b""))

    async def emit(self, event: CommitEvent) -> CommitEvent:
        """Announce a commit under the seq its head swap assigned."""
        await self.announce()
        frame = encode_frame("#commit", commit_frame_body(self.repo.did, event.seq, event))
        if _touches_admission(event):
            self.grants.changed()
        self._emit_frame(event.seq, frame)
        return event

    async def emit_if(self, event: CommitEvent | None) -> CommitEvent | None:
        """``emit``, unless the write turned out to be a no-op (``None``: a
        concurrent writer already made exactly this change; its own frame
        announced it)."""
        return await self.emit(event) if event is not None else None

    async def emit_account(self, *, active: bool, status: str | None = None) -> None:
        await self.announce()
        await self._account_frame(active=active, status=status)

    async def _account_frame(self, *, active: bool, status: str | None) -> None:
        seq = await self.repo.advance_seq()
        body = account_frame_body(self.did, seq, _now_iso(), active=active, status=status)
        self._emit_frame(seq, encode_frame("#account", body))
        self.active, self.status = active, status

    async def emit_sync(self) -> None:
        """Announce the current head as a ``#sync`` event: what a host does
        after a push lands in a frozen repo through ``import_car``, which
        commits nothing and so emits nothing by itself."""
        await self.announce()
        rev, car = self.repo.rev, self.repo.commit_car()
        seq = await self.repo.advance_seq()
        # a head replaced whole may hold other capabilities than before
        self.grants.changed()
        self._emit_frame(
            seq, encode_frame("#sync", sync_frame_body(self.did, seq, rev, car, _now_iso()))
        )

    async def emit_identity(self, *, handle: str | None = None) -> None:
        await self.announce()
        await self._identity_frame(handle=handle)

    async def _identity_frame(self, *, handle: str | None) -> None:
        seq = await self.repo.advance_seq()
        body = identity_frame_body(self.did, seq, _now_iso(), handle=handle)
        self._emit_frame(seq, encode_frame("#identity", body))

    def sync_frame(self) -> bytes:
        # spec: a #sync carries the commit block ONLY; consumers that need the
        # contents fetch getRepo (the checkpoint route serves the full CAR)
        return encode_frame(
            "#sync",
            sync_frame_body(
                self.repo.did, self.seq, self.repo.rev, self.repo.commit_car(), _now_iso()
            ),
        )

    def close_subscribers(self) -> None:
        """Poison every live subscriber (whole-repo teardown / expiry)."""
        for queue in list(self._queues):
            self._queues.discard(queue)
            if queue.full():  # make room: the marker must land, a frame may go
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait((_EVICTED, b""))

    async def catch_up(
        self, websocket: WebSocket, cursor: int | None, *, joined_at: int | None = None
    ) -> int | None:
        """Replay history for a cursor; returns the last seq sent (or None to stop).

        ``joined_at`` is the seq the stream stood at when the subscriber's
        queue was joined to it. A subscriber that asked for the live tail
        is owed everything after that, not everything after now: a commit
        that landed in between is in its queue, and must not be skipped.
        """
        await self.announce()  # a subscriber is the first thing some hosts hear
        # where the stream starts for this cursor is the core's rule
        plan = _core.doorman_catch_up(
            cursor, self.seq, self._backfill[0][0] if self._backfill else None
        )
        if plan == "live":
            # live tail only: from the join, or from the cursor when the
            # subscriber already holds what was written since
            return self.seq if joined_at is None else max(joined_at, cursor or 0)
        assert cursor is not None
        if plan == "future":
            await _refuse_stream(websocket, _core.serve_future_cursor(cursor, self.seq))
            return None
        if plan == "checkpoint":
            # gap beyond the retained window: checkpoint fallback
            await websocket.send_bytes(_core.frame_outdated_cursor())
            # capture the seq the frame was built at BEFORE any await: a
            # concurrent emit() during send would otherwise advance seq and
            # make the caller skip the very frame that emit enqueued
            sync_frame = self.sync_frame()
            checkpoint_seq = self.seq
            await websocket.send_bytes(sync_frame)
            return checkpoint_seq
        last = cursor
        for seq, frame in list(self._backfill):
            if seq > cursor:
                await websocket.send_bytes(frame)
                last = seq
        return last


def _source_ip(conn: HTTPConnection) -> str | None:
    return conn.client.host if conn.client is not None else None


AddressBinding = tuple[str, str]
"""What the doorman learns from an overlay address: ``(DID, the DID of the
repo whose capability granted the key)``."""

AddressLookup = Callable[[str], "AddressBinding | Awaitable[AddressBinding | None] | None"]
"""A builder's cache for the doorman: overlay address -> ``(DID, granting repo
DID)``, or ``None`` for a miss. Sync or async. It lives in the builder's own
store and is kept current as repo owners write and delete capabilities in the
repos this host serves (the commit path sees both). It is for speed, never
authority: a hit is checked against the capability currently in the named
repo before it names anyone, so a wrong or stale entry costs a lookup and can
never admit."""


def _no_callers(conn: HTTPConnection) -> None:
    """The doorman a server has until the builder chooses one: it names
    nobody, so a gated repo refuses everyone (fail closed)."""
    return None


def _binding_expires(repo: Repo, did: str) -> bool:
    """Can the capability binding ``did``'s address in ``repo`` run out?"""
    entry = live_capabilities(repo).get(did)
    return entry is not None and entry[1].expires_at is not None


class TunnelIdentityResolver:
    """The doorman for a peer that admits over WireGuard: source tunnel IP
    -> DID via signed capabilities. A server uses it when the builder asks
    for it: ``PeerServer.create(peer, identity_resolver=TunnelIdentityResolver())``.

    Choosing it is saying that an overlay address can only reach this server
    through its WireGuard interface, where the kernel has already checked
    the key. That holds when the interface owns the overlay prefix, as a
    configured one does. Do not choose it for a server whose carrier would
    hand over a source address somebody else could have written, such as a
    proxy in front of it.

    WireGuard binds each admitted peer's static public key to one overlay
    address (derived from the key: ``overlay_address``), so a connection's
    source address is an unspoofable identity *inside the tunnel*. The
    address -> DID map is derived from the keys in every hosted repo's live
    capabilities (signed data) — no new state and no address in any record.
    A caller whose source address derives from no granted key maps to
    ``None`` and is refused for gated repos (fail-closed).

    ``source_address`` is the seam for where the address comes from (the
    connection's client address by default); another enforcement plane, or a
    test presenting a derived address, supplies its own.

    ``lookup`` is the seam for scale: without one, every resolution walks
    every hosted repo's live capabilities (right for a peer with a few repos).
    With one, a hit is used after the doorman confirms the named repo still
    holds a live capability for that DID whose key derives this very address,
    and a miss or a failed confirmation falls back to the walk. So the cache
    decides nothing: it only says where to look first.
    """

    def __init__(
        self,
        server: PeerServer | None = None,
        *,
        source_address: Callable[[HTTPConnection], str | None] | None = None,
        lookup: AddressLookup | None = None,
    ) -> None:
        """``server`` is the one whose repos name the callers. Leave it out
        when handing the resolver to that server (``identity_resolver=``):
        the server says it is the one."""
        self._server = server
        self._source = source_address or _source_ip
        self._lookup = lookup

    def _bind(self, server: PeerServer) -> None:
        """Serve ``server``. One resolver reads one server's repos: a second
        server is refused, so no server names callers from another's grants."""
        if self._server is None:
            self._server = server
        elif self._server is not server:
            raise ValueError(
                "this TunnelIdentityResolver already serves another PeerServer: make one each"
            )

    async def __call__(self, conn: HTTPConnection) -> ResolvedCaller | None:
        ip = self._source(conn)
        if ip is None:
            return None
        bound = await self._bound(ip)
        if bound is None:
            return None
        did, repo_did = bound

        async def renew() -> tuple[bool, bool]:
            # the address names whoever the repos say it names now, and a
            # binding whose capability can run out is asked about each frame;
            # the granting repo is read without reaping it, and one past its
            # time binds nobody
            server = self._server
            host = server._hosts.get(repo_did) if server is not None else None
            holds = host is not None and not host.is_expired() and await self._bound(ip) == bound
            # a granting repo that has a time to live can run out too
            expires = host is not None and (
                host.expires_at is not None or _binding_expires(host.repo, did)
            )
            return holds, holds and expires

        return ResolvedCaller(did, proof=f"repo:{repo_did}", _renew=renew)

    async def _bound(self, ip: str) -> AddressBinding | None:
        if self._server is None:
            return None  # handed to no server: it has no repos to name anyone from
        bound: AddressBinding | None = None
        if self._lookup is not None:
            hit = self._lookup(ip)
            if inspect.isawaitable(hit):
                hit = await hit
            if hit is not None and self._server._binding_is_live(ip, hit[0], hit[1]):
                bound = hit
        if bound is None:
            bound = self._server._ip_to_did().get(ip)  # the walk: authoritative, slow
        return bound


def _sealed_enough(conn: HTTPConnection, caller: ResolvedCaller) -> bool:
    """Did ``caller`` come over the post-quantum tunnel, or over the web,
    where a browser cannot speak it?"""
    if over_pq_tunnel(conn.scope):
        return True
    return caller._browser and not _in_overlay(_source_ip(conn))


class RepoHandle:
    """A write + admin handle to one hosted repo.

    This is the **only** write path to a non-primary repo. There is
    deliberately no ``emit(did=...)`` string-target write API: a confused or
    swapped DID string could otherwise write a record into the wrong repo —
    signed under the wrong identity and/or exposed to the wrong subscribers. A
    handle cannot be confused with another repo's handle. Private
    channels are exactly ``server.register(...)`` handles.
    """

    def __init__(self, server: PeerServer, host: _HostedRepo) -> None:
        self._server = server
        self._host = host

    @property
    def did(self) -> str:
        return self._host.did

    @property
    def repo(self) -> Repo:
        return self._host.repo

    @property
    def seq(self) -> int:
        return self._host.seq

    @property
    def public(self) -> bool:
        return self._host.public

    @property
    def pq_tunnel(self) -> bool:
        """Whether a private repo is served only over the post-quantum
        tunnel."""
        return self._host.pq_tunnel and not self._host.public

    @property
    def owner_pull(self) -> bool | OwnerRule:
        return self._host.owner_pull

    @property
    def expires_at(self) -> datetime | None:
        return self._host.expires_at

    async def put_record(
        self, collection: str, rkey: str, record: RecordLike
    ) -> CommitEvent | None:
        await self._host.announce()  # before the commit takes its seq
        return await self._host.emit_if(await self._host.repo.put_record(collection, rkey, record))

    async def delete_record(self, collection: str, rkey: str) -> CommitEvent | None:
        await self._host.announce()
        return await self._host.emit_if(await self._host.repo.delete_record(collection, rkey))

    async def apply_writes(self, writes: list[WriteOp]) -> CommitEvent | None:
        await self._host.announce()
        return await self._host.emit_if(await self._host.repo.apply_writes(writes))

    async def emit_account(self, *, active: bool = True, status: str | None = None) -> None:
        """Re-announce this repo's hosting status (#account)."""
        await self._host.emit_account(active=active, status=status)

    async def emit_identity(self, *, handle: str | None = None) -> None:
        """Prod subscribers to refresh this DID's identity (#identity)."""
        await self._host.emit_identity(handle=handle)

    async def emit_sync(self) -> None:
        """Announce the head to subscribers after a push landed through
        ``repo.import_car`` (which emits nothing by itself)."""
        await self._host.emit_sync()

    async def unregister(self) -> None:
        """Stop hosting this repo and cut its live subscribers."""
        await self._server.unregister(self.did)


class PeerServer:
    """Hosts a peer's repos; exposes the firehose and checkpoint routes."""

    def __init__(
        self,
        peer: Peer,
        repo: Repo,
        backfill_window: int = 512,
        *,
        identity_resolver: CallerResolver | None = None,
        warn_on_proxy: bool = True,
        proxy_warn_threshold: int = 8,
        public: bool = True,
        describe_server: str | None = None,
        identity_documents: IdentityDocuments | None = None,
        pq_tunnel: bool = True,
        unsigned_reads: bool = False,
    ) -> None:
        """Host ``repo`` as ``peer``'s firehose. For a fresh repo use
        ``await PeerServer.create(peer)``, which signs the genesis commit.

        The primary repo is public unless ``public=False``: anyone who
        reaches the server reads it, admitted to a hosted repo or not. That
        is right for a server hosting one repo behind a tunnel, where
        reaching the server is the admission. ``public=False`` gates it like
        any repo ``register`` hosts: readable only by callers the doorman
        admits, over the post-quantum tunnel unless ``pq_tunnel=False`` is
        beside it, as in :meth:`register`.

        ``describe_server`` is the host's own DID. Given, the server answers
        ``com.atproto.server.describeServer`` with it and no domains to make
        an account under. A relay asks a host this before it crawls one, and
        refuses a host that does not answer. It is off unless given, so a
        peer that never asks a relay to crawl it says nothing about itself;
        and only the operator knows which DID is the host's. The answer is
        an open read with no login behind it.

        ``identity_documents`` serves the peer's own identity documents
        beside its repos (``/.well-known/did.json``, the twin's
        ``/<slug>/did.json`` and ``/<slug>/chain.json``, and
        ``/.well-known/atproto-did`` when the DID claims a handle), so a
        public peer answers every lookup of who it is itself. What is served
        is what it holds now: publish the identity into it again after a
        rotation, and the server answers the new documents without a
        restart.

        ``unsigned_reads=True`` answers ``com.atproto.repo.describeRepo``,
        ``getRecord`` and ``listRecords`` for the public repos here, so
        ordinary atproto tools can read them. Nothing in these answers is
        signed: they are plain JSON, and whoever reads one is taking this
        host's word for it. FastATP never asks these itself. A program that
        relies on a record reads it with its proof instead
        (``com.atproto.sync.getRecord``,
        ``com.fastatp.sync.getNewestRecords``) and checks that with
        :class:`Peer`. They only read, and take no login. A private repo is
        answered as one that was never here, whoever asks, even a reader it
        admits. ``describeRepo`` gives the DID document and handle from
        ``identity_documents``, when it is given.
        """
        if peer.did is None:
            raise ValueError("PeerServer requires a Peer with a did")
        if repo.did != peer.did:
            raise ValueError(f"the primary repo is for {repo.did}, not this peer's {peer.did}")
        if describe_server is not None:
            _core.syntax_did(describe_server)  # ValueError: not a DID
        self.peer = peer
        self.backfill_window = backfill_window
        self._host_did = describe_server
        self._identity_documents = identity_documents
        self._grants = _Grants()
        primary = _HostedRepo(
            repo,
            backfill_window,
            public=public,
            grants=self._grants,
            pq_tunnel=pq_tunnel,
        )
        self._primary = primary
        self._hosts: dict[str, _HostedRepo] = {primary.did: primary}
        self._retiring: set[asyncio.Task[None]] = set()
        self._refused_read_handler: hooks.RefusedReadHandler | None = None
        self._telling: set[asyncio.Task[None]] = set()
        self._telling_full = False
        # the doorman: gated repos consult identity_resolver on read. With
        # none chosen, nobody is named and every gated read is refused
        self._identity_resolver: CallerResolver = _no_callers
        self._no_doorman_warned = False
        if identity_resolver is not None:
            self.identity_resolver = identity_resolver
        self._warn_on_proxy = warn_on_proxy
        self._proxy_warn_threshold = proxy_warn_threshold
        # diagnostic-only, LRU-bounded so an exposed listener can't grow them
        # unboundedly (fail-closed still holds regardless of eviction)
        self._subs_by_ip: OrderedDict[str | None, set[str]] = OrderedDict()
        self._proxy_warned: OrderedDict[str | None, None] = OrderedDict()
        self.app = Starlette(
            routes=[
                WebSocketRoute(FIREHOSE_PATH, self._subscribe),
                Route(GET_REPO_PATH, self._get_repo),
                Route(LIST_REPOS_PATH, self._list_repos),
                Route(GET_LATEST_COMMIT_PATH, self._get_latest_commit),
                Route(GET_REPO_STATUS_PATH, self._get_repo_status),
                Route(GET_RECORD_PATH, self._get_record),
                Route(GET_NEWEST_RECORDS_PATH, self._get_newest_records),
                Route(GET_BLOB_PATH, self._get_blob),
                Route(LIST_BLOBS_PATH, self._list_blobs),
                *(
                    [Route(DESCRIBE_SERVER_PATH, self._describe_server)]
                    if describe_server is not None
                    else []
                ),
                *(
                    [
                        Route(UNSIGNED_DESCRIBE_REPO_PATH, self._unsigned_describe_repo),
                        Route(UNSIGNED_GET_RECORD_PATH, self._unsigned_get_record),
                        Route(UNSIGNED_LIST_RECORDS_PATH, self._unsigned_list_records),
                    ]
                    if unsigned_reads
                    else []
                ),
                *(
                    [
                        Route(_core.shelf_route_path(kind, slug), identity_documents.serve)
                        for kind, slug in (
                            ("document", ""),
                            ("handle", ""),
                            ("document", "{slug}"),
                            ("chain", "{slug}"),
                        )
                    ]
                    if identity_documents is not None
                    else []
                ),
            ]
        )

    # --- multi-repo registry ---------------------------------------------------

    @property
    def identity_resolver(self) -> CallerResolver:
        """The doorman's identity seam: who a connection is from. Unset, it
        names nobody, so gated repos refuse everyone; public repos need no
        caller and are unaffected. :class:`TunnelIdentityResolver` is the
        one for a peer that admits over WireGuard."""
        return self._identity_resolver

    @identity_resolver.setter
    def identity_resolver(self, resolver: CallerResolver) -> None:
        if isinstance(resolver, TunnelIdentityResolver):
            resolver._bind(self)
        self._identity_resolver = resolver

    @classmethod
    async def create(
        cls,
        peer: Peer,
        repo: Repo | None = None,
        *,
        repo_store: BlockStore | None = None,
        storage: Storage | None = None,
        backfill_window: int = 512,
        **kwargs: Any,
    ) -> PeerServer:
        """A server for ``peer``, announced on its firehose. Over ``repo`` if
        given, else over a fresh one whose genesis the peer's signer signs, in
        ``storage`` (one database for blocks, heads and blobs) or over a bare
        ``repo_store`` for its blocks. ``PeerServer(peer, repo)`` builds one
        without announcing; it announces on the first emit or subscriber."""
        if repo is None:
            repo = await peer.create_repo(store=repo_store, storage=storage)
        server = cls(peer, repo, backfill_window, **kwargs)
        await server._primary.announce()
        return server

    async def register(
        self,
        repo: Repo,
        *,
        public: bool = False,
        owner_pull: bool | OwnerRule = False,
        backfill_window: int | None = None,
        ttl: float | None = None,
        expires_at: datetime | None = None,
        pq_tunnel: bool = True,
    ) -> RepoHandle:
        """Host ``repo`` (routed by its DID) and return its write handle.

        ``public=False`` (the default — gated) marks the repo for the doorman;
        ``public=True`` opts it into open reads (a board). Writes go **only**
        through the returned handle — there is no string-DID write API (see
        ``RepoHandle``).

        A gated repo is served only to a reader on the post-quantum tunnel,
        unless ``pq_tunnel=False``: TLS 1.3 with ML-KEM, inside WireGuard (ADR
        0018). WireGuard's own key exchange is one a quantum computer
        breaks, so without it, traffic recorded today can be read by
        whoever has one later. A reader at an address a WireGuard key derives
        asks for it by itself; at any other address it says so, with
        ``WebSocketFrameSource(url, pq_tunnel=True)``. One that is let in and
        does not is told so (``PostQuantumRequired``); a stranger is told
        what a stranger always is. :meth:`run` and :meth:`serve` take both
        kinds of connection on one port. An ``app`` you hand to uvicorn
        yourself needs ``http=pq_tunnel_http()``
        (:mod:`fastatp.server.pq_tunnel`), and one served any other
        way refuses every reader of such a repo. A browser the
        :class:`~fastatp.server.browser_gate.BrowserGate` named may still
        read from outside the tunnel: it comes over the web's own HTTPS,
        which is its host's to set up. On a public repo this changes nothing.

        ``owner_pull`` lets the pen that writes a gated repo, and the identity
        itself through a delegated device, read it back with no capability
        record: a host serving a repo to its own pen is that peer reaching
        its own storage, not a subscriber. Off by default, so a host must
        choose it per repo. ``True`` uses the default rule — the
        caller is a ``did:key`` whose key verifies the head commit — which
        admits a rotated-out pen until the new one pushes; pass an
        :data:`OwnerRule` when the host knows the current pen (its chain
        head). The caller still has to prove the pen (WireGuard identity or
        the browser gate's signed knock); the capability rule applies to
        everyone else exactly as before.

        Owner pull decides who *reads*; frozen decides that this host cannot
        write. An ``owner_pull`` registration requires a frozen repo
        (``Repo(did, None, ...)``, see :attr:`Repo.frozen`): a repo served to
        its own pen is one whose pen lives elsewhere, and a host holding a
        pen for it is the custody shape the philosophy forbids, so the
        package says so at registration. The rule is one-way: a frozen repo
        may be registered without owner pull (a public mirror), and a penned
        repo without owner pull is this peer's own. Pushes land through
        ``repo.import_car`` with the owner's key, and :meth:`RepoHandle.emit_sync`
        announces the new head to subscribers.

        What keeps a hosted repo honest is the owner's signature, verified
        by every consumer, as on any atproto host; that is not FastATP's
        rule but atproto's. Frozen makes the same rule hold inside this
        host's code: with no pen there is no path here that makes a commit.

        A whole-repo TTL retires the repo automatically: pass ``ttl`` (seconds
        from now) or ``expires_at`` (an aware datetime). Past its expiry the
        repo is unroutable (``RepoNotFound``) and its subscribers are cut — the
        lifecycle of an ephemeral channel. Reaping is lazy (on the next
        access) and eager (:meth:`reap_expired`); the block store is released
        when the last reference to the retired repo drops.
        """
        if repo.did in self._hosts:
            raise ValueError(f"already hosting a repo for {repo.did!r}")
        if owner_pull and not repo.frozen:
            raise ValueError(
                f"owner_pull for {repo.did!r} needs a frozen repo (Repo(did, None, ...)): a "
                "host serving a repo to its own pen never holds that pen"
            )
        if ttl is not None and expires_at is not None:
            raise ValueError("pass ttl or expires_at, not both")
        if ttl is not None:
            expires_at = datetime.now(UTC) + timedelta(seconds=ttl)
        host = _HostedRepo(
            repo,
            backfill_window or self.backfill_window,
            public=public,
            owner_pull=owner_pull,
            expires_at=expires_at,
            grants=self._grants,
            pq_tunnel=pq_tunnel,
        )
        self._hosts[repo.did] = host
        await host.announce()
        return RepoHandle(self, host)

    async def unregister(self, did: str) -> None:
        """Stop hosting ``did``'s repo and poison its live subscribers.

        The primary repo cannot be unregistered (it is the peer's own repo).
        Unknown DIDs are a no-op.
        """
        host = self._hosts.get(did)
        if host is None:
            return
        if host is self._primary:
            raise ValueError("cannot unregister the primary repo")
        self._hosts.pop(host.did, None)
        self._grants.changed()  # its delegations vouch for nobody now
        await self._retire(host)

    def _drop(self, host: _HostedRepo) -> None:
        """Remove a hosted repo and cut its subscribers (the host, its repo, and
        its block store become unreferenced and are reclaimed).

        Each hosted repo keeps its OWN block store.
        Whole-repo GC is just dropping the reference: no cross-repo block
        refcounting, no way for one repo's teardown to corrupt a neighbor, and
        steady-state block count is bounded under churn because a retired
        ephemeral repo contributes zero. The trade — no cross-repo dedup of
        identical blocks — is permanently an app-composition concern (compose
        durable per-user repos / real storage infra if duplicate-block memory
        matters), never a substrate feature.
        """
        self._hosts.pop(host.did, None)
        self._grants.changed()  # its delegations vouch for nobody now
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # no loop: nobody to announce to
            host.close_subscribers()
            return
        # a sync lookup found it expired: retire it off the request's back
        task = loop.create_task(self._retire(host))
        self._retiring.add(task)
        task.add_done_callback(self._retiring.discard)

    async def _retire(self, host: _HostedRepo) -> None:
        # tell still-connected subscribers the account is no longer hosted
        # here before poisoning them (sync spec #account semantics); the repo
        # is already unrouted, so they are poisoned whatever the frame does
        try:
            await host.emit_account(active=False, status="deactivated")
        finally:
            host.close_subscribers()

    def _resolve_host(self, did: str | None) -> _HostedRepo | None:
        """Route to a live host, reaping it lazily if its TTL has passed."""
        host = self._primary if did is None else self._hosts.get(did)
        if host is None:
            return None
        if host.is_expired():
            self._drop(host)  # never the primary: it carries no expiry
            return None
        return host

    async def reap_expired(self, now: datetime | None = None) -> list[str]:
        """Retire every expired hosted repo now; returns the reaped DIDs.

        Lazy reaping already keeps expired repos unroutable, but a long-lived
        ephemeral repo with no further reads would otherwise linger until
        touched; call this periodically to reclaim eagerly.
        """
        moment = now or datetime.now(UTC)
        reaped = [h for h in self._hosts.values() if h.is_expired(moment)]
        for host in reaped:
            self._hosts.pop(host.did, None)
            self._grants.changed()  # its delegations vouch for nobody now
            await self._retire(host)
        return [h.did for h in reaped]

    def hosts(self) -> list[str]:
        """DIDs of every currently hosted repo (primary first is not implied)."""
        return list(self._hosts)

    def hosted_repo(self, did: str) -> Repo | None:
        """Read access to a hosted repo by DID; ``None`` if unknown or expired.

        The host-side ``RepoSource`` for delegation walks: a DID
        whose repo this server does not hold simply cannot be presence-checked
        here — fail closed falls out.
        """
        host = self._resolve_host(did) if did else None
        return host.repo if host is not None else None

    # --- primary-repo back-compat surface --------------------------------------

    @property
    def repo(self) -> Repo:
        return self._primary.repo

    @property
    def seq(self) -> int:
        return self._primary.seq

    @property
    def _backfill(self) -> list[tuple[int, bytes]]:
        return self._primary._backfill

    @property
    def _queues(self) -> set[asyncio.Queue[tuple[int, bytes]]]:
        return self._primary._queues

    def _sync_frame(self) -> bytes:
        return self._primary.sync_frame()

    async def _catch_up(self, websocket: WebSocket, cursor: int | None) -> int | None:
        return await self._primary.catch_up(websocket, cursor)

    # --- writes (broadcast on commit) ------------------------------------------

    async def put_record(
        self, collection: str, rkey: str, record: RecordLike
    ) -> CommitEvent | None:
        await self._primary.announce()  # before the commit takes its seq
        return await self._emit_if(await self.repo.put_record(collection, rkey, record))

    async def delete_record(self, collection: str, rkey: str) -> CommitEvent | None:
        await self._primary.announce()
        return await self._emit_if(await self.repo.delete_record(collection, rkey))

    async def apply_writes(self, writes: list[WriteOp]) -> CommitEvent | None:
        await self._primary.announce()
        return await self._emit_if(await self.repo.apply_writes(writes))

    async def _emit(self, event: CommitEvent) -> CommitEvent:
        return await self._primary.emit(event)

    async def _emit_if(self, event: CommitEvent | None) -> CommitEvent | None:
        return await self._emit(event) if event is not None else None

    async def emit_account(self, *, active: bool = True, status: str | None = None) -> None:
        """Re-announce the primary repo's hosting status (#account)."""
        await self._primary.emit_account(active=active, status=status)

    async def emit_identity(self, *, handle: str | None = None) -> None:
        """Prod subscribers to refresh the primary DID's identity (#identity)."""
        await self._primary.emit_identity(handle=handle)

    async def emit_sync(self) -> None:
        """Announce the primary repo's head (#sync) after it changed without
        a write through this server: a rotation's re-signed head, an
        imported CAR."""
        await self._primary.emit_sync()

    # --- the doorman (per-repo read gating) ------------------------------------

    def _ip_to_did(self) -> dict[str, tuple[str, str]]:
        """Source overlay address -> (DID, the repo whose capability granted
        the key), from every hosted repo's live capabilities.

        The address is derived from the capability's ``wg_public_key``; no
        record ever names an address, so a record cannot claim one it does
        not hold the key for. Rebuilt per lookup: repos are few and
        in-memory, and a stale map must never outlive a revocation. The repo
        is kept because a grant is only that repo's word: it admits the DID
        to repos that hold a capability for it, and makes it an *owner* only
        of the repo that wrote the grant.

        Scale note: this walk is O(all capabilities this host serves), which
        is right for a peer hosting a few repos and wrong for a host serving
        millions. That host runs several instances, each with its own
        WireGuard interface, and keeps "this address is this DID, granted in
        this repo" as a cache in its own database, updated as repo owners
        write and delete capabilities in the repos it hosts (the host never
        writes one), and hands it to :class:`TunnelIdentityResolver` as
        ``lookup``. The walk is then the fallback, and every hit is checked
        against the capability currently in the named repo
        (:meth:`_binding_is_live`) before it names anyone.
        """
        mapping: dict[str, tuple[str, str]] = {}
        now = datetime.now(UTC)
        # a repo past its time grants nothing, reaped or not
        for host in (h for h in self._hosts.values() if not h.is_expired(now)):
            for subject, (_rkey, cap) in live_capabilities(host.repo).items():
                if cap.wg_public_key:
                    try:
                        address = overlay_address(cap.wg_public_key)
                    except FastATPError:
                        continue  # a malformed key grants nobody
                    mapping[address] = (subject, host.did)
        return mapping

    def _binding_is_live(self, address: str, did: str, repo_did: str) -> bool:
        """Is "``address`` is ``did``, granted in ``repo_did``" what that repo
        says right now? The capability currently in the repo must name the
        DID and carry a key that derives exactly this address: a cache entry
        that survived a revocation or a key rotation fails here."""
        host = self._hosts.get(repo_did)
        if host is None or host.is_expired():
            return False
        entry = live_capabilities(host.repo).get(did)
        if entry is None or not entry[1].wg_public_key:
            return False
        try:
            return overlay_address(entry[1].wg_public_key) == address
        except FastATPError:
            return False

    async def _resolve_caller(self, conn: HTTPConnection) -> ResolvedCaller | None:
        result = self.identity_resolver(conn)
        if inspect.isawaitable(result):
            result = await result
        if result is None or isinstance(result, ResolvedCaller):
            return result
        return ResolvedCaller(result)  # a bare DID: identity without a stated proof

    async def _admit_read(self, conn: HTTPConnection, host: _HostedRepo) -> tuple[bool, str]:
        """Doorman verdict for a read of ``host``: ``(allowed, reason)``.

        Public repos are open. A gated repo admits its own pen when the host
        opted the repo into ``owner_pull``, and otherwise a caller only when
        the connection resolves to a DID that holds a live ``subscribe``
        capability in **that repo's own** records. Both failure modes (no
        identity, not admitted) fail closed.
        """
        if host.public:
            return True, ""
        return await self._admit_caller(conn, await self._resolve_caller(conn), host)

    async def _admit_caller(
        self, conn: HTTPConnection, caller: ResolvedCaller | None, host: _HostedRepo
    ) -> tuple[bool, str]:
        """:meth:`_admit_read` with the caller already resolved."""
        if host.public:
            return True, ""
        # what the host knows about the caller, found only as far as needed;
        # what that standing is worth is the core's rule
        owner = (
            caller is not None
            and host.owner_pull is not False
            and await self._is_owner(caller, host)
        )
        entry = None
        if caller is not None and not owner:
            entry = live_capabilities(host.repo).get(caller.did)
        verdict = _core.doorman_admit(
            False,
            caller is not None,
            owner,
            entry is not None,
        )
        if verdict == "no-identity":
            if self._identity_resolver is _no_callers:
                self._warn_no_doorman(host)
            else:
                self._warn_if_proxy(conn, host)
            return False, verdict
        if verdict == "not-admitted":
            return False, verdict
        # only one who is let in is told what is missing
        if host.pq_tunnel and caller is not None and not _sealed_enough(conn, caller):
            return False, "post-quantum-required"
        return True, ""

    async def _standing(self, caller: ResolvedCaller, host: _HostedRepo) -> tuple[bool, bool]:
        """Does ``host`` still admit ``caller``, and can what admits it
        expire? Asked again of a stream already open, so it warns nobody."""
        owner = host.owner_pull is not False and await self._is_owner(caller, host)
        entry = None if owner else live_capabilities(host.repo).get(caller.did)
        verdict = _core.doorman_admit(
            False,
            True,
            owner,
            entry is not None,
        )
        admitted = verdict not in ("no-identity", "not-admitted")
        return admitted, entry is not None and entry[1].expires_at is not None

    async def _open_read(self, conn: HTTPConnection, did: str | None) -> _HostedRepo | Refusal:
        """The host a single-repo read may proceed against, or the refusal.

        One refusal covers both "not hosted here" and "hosted, gated, and
        this caller is not let in". A public host returns at once, needing no caller.
        For a gated or an absent DID the caller is resolved first, so the two
        run the same checks and answer identically (``RepoNotFound``): a
        gated repo's existence is never leaked to a stranger by status code,
        and a knock for a DID this server does not host still burns its
        nonce. What remains is timing: a gated refusal also scans that repo's
        capabilities, work an absent DID has nothing to do, a difference of
        an in-memory scan that only a caller presenting an identity can
        measure. ``listRepos`` keeps the same rule per repo.
        """
        read = await self._open_read_as(conn, did)
        return read if isinstance(read[0], int) else read[0]

    async def _open_read_as(
        self, conn: HTTPConnection, did: str | None
    ) -> tuple[_HostedRepo, ResolvedCaller | None] | Refusal:
        """:meth:`_open_read`, and who the caller was admitted as (``None``
        for a public repo), for a read that goes on after this answer."""
        host = self._resolve_host(did)
        if host is not None and host.public:
            return host, None  # open to all: no caller to resolve, nothing to hide
        # gated or absent: resolve first, so both run the same checks
        caller = await self._resolve_caller(conn)
        if host is None:
            return _repo_not_found(did)
        allowed, reason = await self._admit_caller(conn, caller, host)
        if allowed:
            return host, caller
        self._tell_refused_read(host, caller, reason)
        if reason == "post-quantum-required":
            return _core.serve_refusal(reason, host.did)
        return _repo_not_found(did)

    def on_refused_read(self, handler: hooks.RefusedReadHandler) -> hooks.RefusedReadHandler:
        """Register ``handler`` to be told when the doorman refuses a read
        of a gated repo::

            @server.on_refused_read
            async def turned_away(read):
                log.info("%s was refused %s: %s", read.caller, read.repo, read.reason)

        A caller with no live capability is answered exactly as if the repo
        were not hosted here, so a gated repo's existence does not leak. The
        doorman knows more than it says, and this is where the operator
        hears it: a peer revoked yesterday whose software still tries, a
        peer whose capability expired, a stranger probing. The handler gets
        a :class:`fastatp.hooks.RefusedRead` with the ``repo`` asked for,
        the ``caller``'s DID when the connection could be tied to one, and
        the ``reason``:

        - ``"no-identity"``: the connection could not be tied to anyone.
          ``caller`` is None.
        - ``"not-admitted"``: the caller is known, and the repo grants it
          nothing for reading.
        - ``"post-quantum-required"``: the caller is let in and did not come
          over the post-quantum tunnel that the repo is hosted with.

        It covers a read that names one repo: its records, blobs,
        checkpoint and firehose. A repo left out of a listing is not a
        refused read, and neither is a request for a DID this server does
        not host.

        The read stays refused and the answer on the wire is the same with
        or without a handler. The handler runs in a task of its own and the
        doorman does not wait for it, so time it spends awaiting is not
        time a caller can measure. Code that blocks the event loop still
        holds up everything on it, this answer included: do slow work with
        ``await``, or hand the read to a queue and return.

        It is called for callers that proved nothing, as often as they
        ask: a handler that keeps what it is told decides how much to keep.
        At most 256 notifications run at once. One that arrives while that
        many are still running is not delivered, and a line is logged when
        that starts, so a slow handler cannot make the server grow without
        bound.

        It is a notification: what the handler returns is ignored, and one
        that raises is logged. Registering again replaces the handler.
        """
        self._refused_read_handler = handler
        return handler

    def _tell_refused_read(
        self, host: _HostedRepo, caller: ResolvedCaller | None, reason: str
    ) -> None:
        handler = self._refused_read_handler
        if handler is None:
            return
        if len(self._telling) >= _TELLING_MAX:
            if not self._telling_full:
                self._telling_full = True
                log.warning(
                    "peerserver: %d on_refused_read notifications are still running; "
                    "refused reads are not reported until some finish",
                    _TELLING_MAX,
                )
            return
        self._telling_full = False
        read = hooks.RefusedRead(host.did, caller.did if caller is not None else None, reason)
        task = asyncio.create_task(hooks.tell(handler, "on_refused_read", read))
        self._telling.add(task)
        task.add_done_callback(self._telling.discard)

    @staticmethod
    async def _is_owner(caller: ResolvedCaller, host: _HostedRepo) -> bool:
        """Is ``caller`` the owner of ``host``'s repo: the pen that writes it,
        or the identity itself?

        The proof must be this repo's own: a signature by the pen, or a
        binding or delegation chain rooted in **this** repo's records. An
        unscoped DID, or one established by another hosted repo's records,
        is never an owner here, whatever it says — any repo can write a
        record naming any DID. The identity itself (``caller.did ==
        host.did``) only ever resolves through a delegation in this repo,
        so with that proof it is the identity reading its own repo through
        one of its devices. Any other document DID is a different identity,
        never a pen.
        """
        claim = _core.doorman_owner_claim(caller.did, caller.proof, host.did)
        if claim == "pen":
            # a pen: is it the one that writes this repo? (a device repo's DID
            # is its own pen, so this covers a pen pulling its own repo too)
            if isinstance(host.owner_pull, _ChainOwner):
                try:
                    pen = await host.owner_pull.pen(host.did)
                except Exception:  # a shelf it cannot read names no owner
                    log.warning("peerserver: the shelf could not name %s's pen", host.did)
                    return False
                return pen == caller.did
            if callable(host.owner_pull):
                return host.owner_pull(host.repo) == caller.did
            try:
                return host.repo.commit.verify(decode_ecdsa_did_key(caller.did))
            except (CryptoError, ValueError):  # not a key at all: not an owner, not an error
                return False
        return claim == "identity"

    def _warn_no_doorman(self, host: _HostedRepo) -> None:
        """Say, once, why nobody can read a gated repo here: no doorman was
        chosen. In the log only; the caller is told what any stranger is."""
        if self._no_doorman_warned:
            return
        self._no_doorman_warned = True
        log.warning(
            "peerserver: a read of the gated repo %s was refused because this server "
            "names no callers: it was given no identity_resolver. Gated repos will "
            "refuse everyone. For a peer that admits over WireGuard, pass "
            "identity_resolver=TunnelIdentityResolver().",
            host.did,
        )

    def _warn_if_proxy(self, conn: HTTPConnection, host: _HostedRepo) -> None:
        """Loudly diagnose the likely cause of an unidentifiable gated read.

        A proxy/bridge in front of the tunnel rewrites the source address, so
        every gated read fails closed — a confusing "nobody can connect" outage.
        Warn (once per source) when the source is loopback or one source IP is
        fanning out to many distinct repos, both signatures of a shared front.
        """
        if not self._warn_on_proxy:
            return
        ip = _source_ip(conn)
        seen = self._subs_by_ip.setdefault(ip, set())
        self._subs_by_ip.move_to_end(ip)
        while len(self._subs_by_ip) > _PROXY_TRACK_MAX:
            self._subs_by_ip.popitem(last=False)  # evict least-recently-seen
        seen.add(host.did)
        if ip in self._proxy_warned:
            return
        loopback = ip in _LOOPBACK
        if not (loopback or len(seen) > self._proxy_warn_threshold):
            return
        self._proxy_warned[ip] = None
        while len(self._proxy_warned) > _PROXY_TRACK_MAX:
            self._proxy_warned.popitem(last=False)
        reason = "loopback source" if loopback else f"{len(seen)} distinct repos from one IP"
        log.warning(
            "peerserver: gated read from %s could not be tied to a WireGuard tunnel "
            "identity (%s). The gated listener may be behind a proxy/bridge that rewrites "
            "the source address, or not bound on the tunnel interface — gated repos will "
            "refuse everyone. Bind directly on the tunnel.",
            ip,
            reason,
        )

    # --- checkpoint ----------------------------------------------------------

    async def _get_repo(self, request: Request) -> Response:
        did = request.query_params.get("did")
        host = await self._open_read(request, did)
        if isinstance(host, tuple):
            return _refused(host)
        return Response(
            host.repo.export_car(),
            media_type=_CAR_MEDIA_TYPE,
            headers={_SEQ_HEADER: str(host.seq), _REV_HEADER: host.repo.rev},
        )

    # --- relay discovery / resync routes (com.atproto.sync) --------------------
    #
    # Which parameters a route needs, how a list is paged, the bodies and the
    # words of every refusal are the core's, so a Rust peer server answers
    # the same. What is here reads the repos and asks the doorman.

    async def _list_repos(self, request: Request) -> Response:
        """com.atproto.sync.listRepos: enumerate hosted repos.

        The doorman applies per repo: a caller sees public repos plus any
        gated repo it is admitted to — a gated repo's existence is never
        leaked to strangers.
        """
        limit = _core.serve_limit(request.query_params.get("limit"))
        if not isinstance(limit, int):
            return _refused(limit)
        cursor = request.query_params.get("cursor")
        # resolve the caller ONCE for the whole listing: a browser knock is a
        # single-use nonce, and resolving per repo would spend it on the first
        caller = await self._resolve_caller(request)
        visible: dict[str, _HostedRepo] = {}
        for did in sorted(self._hosts):
            if cursor is not None and did <= cursor:
                continue
            host = self._resolve_host(did)
            if host is None:
                continue
            allowed, _reason = await self._admit_caller(request, caller, host)
            if allowed:
                visible[did] = host
        page, next_cursor = _core.serve_page_after(list(visible), cursor, limit)
        listed = [
            (
                did,
                visible[did].repo.commit_cid.encode(),
                visible[did].repo.rev,
                visible[did].active,
                visible[did].status,
            )
            for did in page
        ]
        return JSONResponse(_core.serve_list_repos_body(listed, next_cursor))

    async def _get_latest_commit(self, request: Request) -> Response:
        """com.atproto.sync.getLatestCommit: current commit CID + rev."""
        did = request.query_params.get("did")
        if missing := _core.serve_require([("did", did is not None)]):
            return _refused(missing)
        host = await self._open_read(request, did)
        if isinstance(host, tuple):
            return _refused(host)
        return JSONResponse(
            _core.serve_latest_commit_body(host.repo.commit_cid.encode(), host.repo.rev)
        )

    async def _get_repo_status(self, request: Request) -> Response:
        """com.atproto.sync.getRepoStatus: whether the repo is active here,
        as its last ``#account`` frame said, and its rev while it is. Read
        through the doorman like the repo's other routes."""
        did = request.query_params.get("did")
        if missing := _core.serve_require([("did", did is not None)]):
            return _refused(missing)
        host = await self._open_read(request, did)
        if isinstance(host, tuple):
            return _refused(host)
        return JSONResponse(
            _core.serve_repo_status_body(host.did, host.active, host.status, host.repo.rev)
        )

    async def _describe_server(self, request: Request) -> Response:
        """com.atproto.server.describeServer: the host's own DID."""
        assert self._host_did is not None  # the route exists only when given
        return JSONResponse(_core.serve_describe_server_body(self._host_did))

    # --- unsigned reads (com.atproto.repo), when turned on ----------------------

    def _unsigned_host(self, asked: str | None) -> _HostedRepo | Refusal:
        """The public repo a caller names. One answer for a repo that is not
        here and one that is private, and the doorman is not asked: nobody
        reads a private repo this way."""
        documents = self._identity_documents
        root = documents._document_of(None) if documents is not None else None
        did = _core.unsigned_repo_did(asked, root)
        if isinstance(did, tuple):
            return did
        host = self._resolve_host(did)
        if host is None or not host.public:
            return _unsigned_refusal("repo-not-found", asked)
        return host

    async def _unsigned_describe_repo(self, request: Request) -> Response:
        """com.atproto.repo.describeRepo: whose repo, and what it holds."""
        host = self._unsigned_host(request.query_params.get("repo"))
        if isinstance(host, tuple):
            return _refused(host)
        documents = self._identity_documents
        document = documents._document_of(host.did) if documents is not None else None
        return JSONResponse(
            _core.unsigned_describe_repo_body(host.did, document, host.repo.collections())
        )

    async def _unsigned_get_record(self, request: Request) -> Response:
        """com.atproto.repo.getRecord: one record, as JSON nobody signed."""
        ask = request.query_params
        if missing := _core.serve_require([(n, n in ask) for n in ("repo", "collection", "rkey")]):
            return _refused(missing)
        host = self._unsigned_host(ask["repo"])
        if isinstance(host, tuple):
            return _refused(host)
        collection, rkey = ask["collection"], ask["rkey"]
        cid = host.repo._entries.get(f"{collection}/{rkey}")
        if "cid" in ask:
            try:
                version = CID.decode(ask["cid"])
            except ValueError:
                return _refused(_core.serve_refusal("bad-cid"))
            # only the version the repo holds now can be given
            cid = cid if cid == version else None
        record = host.repo.get_record(collection, rkey) if cid is not None else None
        if cid is None or record is None:
            return _refused(_unsigned_refusal("record-not-found", collection, rkey))
        return JSONResponse(
            _core.unsigned_record_body(host.did, collection, rkey, cid.encode(), record)
        )

    async def _unsigned_list_records(self, request: Request) -> Response:
        """com.atproto.repo.listRecords: a page of a collection, as JSON
        nobody signed."""
        names = ("repo", "collection", "limit", "cursor", "reverse")
        ask = _core.unsigned_list_asked(*(request.query_params.get(name) for name in names))
        if len(ask) == 3:
            return _refused(ask)
        collection, limit, cursor, reverse = ask
        host = self._unsigned_host(request.query_params["repo"])
        if isinstance(host, tuple):
            return _refused(host)
        held = dict(host.repo.list_records(collection))
        page, following = _core.unsigned_page(list(held), limit, cursor, reverse)
        records = []
        for rkey in page:
            record = host.repo.get_record(collection, rkey)
            assert record is not None  # listed above, and nothing has run since
            records.append(
                _core.unsigned_record_body(host.did, collection, rkey, held[rkey].encode(), record)
            )
        return JSONResponse(_core.unsigned_list_records_body(records, following))

    async def _get_record(self, request: Request) -> Response:
        """com.atproto.sync.getRecord: a record's existence proof — the body
        IS ``Repo.prove()``: commit + MST path + record block as a CAR."""
        did = request.query_params.get("did")
        collection = request.query_params.get("collection")
        rkey = request.query_params.get("rkey")
        need = [
            ("did", did is not None),
            ("collection", collection is not None),
            ("rkey", rkey is not None),
        ]
        if missing := _core.serve_require(need):
            return _refused(missing)
        assert collection is not None and rkey is not None
        host = await self._open_read(request, did)
        if isinstance(host, tuple):
            return _refused(host)
        try:
            car = host.repo.prove(collection, rkey)
        except RepoError:
            return _refused(_core.serve_refusal("record-not-found", collection, rkey))
        return Response(car, media_type=_CAR_MEDIA_TYPE)

    async def _get_newest_records(self, request: Request) -> Response:
        """com.fastatp.sync.getNewestRecords: the newest records of a
        collection with the proof that none was left out; the body IS
        ``Repo.prove_newest()``. atproto has no such route."""
        did = request.query_params.get("did")
        ask = _core.serve_newest_asked(
            did,
            request.query_params.get("collection"),
            request.query_params.get("limit"),
            request.query_params.get("before"),
        )
        if isinstance(ask[0], int):
            return _refused(ask)
        collection, limit, before = ask
        host = await self._open_read(request, did)
        if isinstance(host, tuple):
            return _refused(host)
        car = host.repo.prove_newest(collection, limit, before=before)
        return Response(car, media_type=_CAR_MEDIA_TYPE)

    async def _get_blob(self, request: Request) -> Response:
        """com.atproto.sync.getBlob: the full blob as originally stored."""
        did = request.query_params.get("did")
        cid_param = request.query_params.get("cid")
        need = [("did", did is not None), ("cid", cid_param is not None)]
        if missing := _core.serve_require(need):
            return _refused(missing)
        assert cid_param is not None
        host = await self._open_read(request, did)
        if isinstance(host, tuple):
            return _refused(host)
        try:
            cid = CID.decode(cid_param)
        except ValueError:
            return _refused(_core.serve_refusal("bad-cid"))
        data = host.repo.get_blob(cid)
        if data is None:
            return _refused(_core.serve_refusal("blob-not-found", cid_param))
        info = host.repo.blob_info(cid)
        media = _BLOB_MEDIA_TYPE
        if info is not None and info.mime_type:
            media = info.mime_type
        return Response(data, media_type=media)

    async def _list_blobs(self, request: Request) -> Response:
        """com.atproto.sync.listBlobs: blob CIDs, optionally since a rev.

        ``since`` filters on each blob's add-time rev stamp (the honest
        sovereign-peer approximation of "referenced since"); a blob stamped
        with exactly ``since`` is included, since that stamp is the head rev
        before the commit that references it.
        """
        did = request.query_params.get("did")
        if missing := _core.serve_require([("did", did is not None)]):
            return _refused(missing)
        host = await self._open_read(request, did)
        if isinstance(host, tuple):
            return _refused(host)
        limit = _core.serve_limit(request.query_params.get("limit"))
        if not isinstance(limit, int):
            return _refused(limit)
        blobs = [(b.cid.encode(), b.rev) for b in host.repo.list_blobs()]  # sorted by CID
        cids = _core.serve_blobs_since(blobs, request.query_params.get("since"))
        page, next_cursor = _core.serve_page_after(cids, request.query_params.get("cursor"), limit)
        return JSONResponse(_core.serve_list_blobs_body(page, next_cursor))

    # --- firehose --------------------------------------------------------------

    async def _subscribe(self, websocket: WebSocket) -> None:
        did = websocket.query_params.get("did")
        # read before the caller is named: a change landing from here on
        # moves the count, and the stream checks again
        seen = self._grants.count
        read = await self._open_read_as(websocket, did)
        cursor = _core.serve_cursor(websocket.query_params.get("cursor"))

        async def refuse(refusal: tuple[int, str, str]) -> None:
            await websocket.accept()
            await _refuse_stream(websocket, refusal)

        if len(read) == 3:
            return await refuse(read)
        host, reader = read
        if isinstance(cursor, tuple):
            return await refuse(cursor)

        queue: asyncio.Queue[tuple[int, bytes]] = asyncio.Queue(
            maxsize=max(host.backfill_window, 8)
        )
        # Joined before the handshake is answered: a subscriber that has
        # connected is one the next commit reaches. Joining after it left a
        # moment in which a follower was connected and a record written then
        # passed it by. The announcement comes first, so its frames are
        # history to this subscriber, and the seq is read in the same step
        # as the join: whatever is written from here on is in the queue.
        await host.announce()
        joined_at = host.seq
        host._queues.add(queue)
        try:
            await websocket.accept()
        except BaseException:
            host._queues.discard(queue)
            raise
        # listen for client disconnect (and server shutdown) concurrently:
        # a send-only loop would block on the queue forever and stall shutdown
        receiver = asyncio.create_task(self._wait_disconnect(websocket))
        # the first live frame checks, which also learns whether what the
        # reader rests on can expire
        recheck = True
        try:
            last_sent = await host.catch_up(websocket, cursor, joined_at=joined_at)
            if last_sent is None:
                return  # FutureCursor: closed
            while not receiver.done():
                getter = asyncio.create_task(queue.get())
                done, _pending = await asyncio.wait(
                    (getter, receiver), return_when=asyncio.FIRST_COMPLETED
                )
                if getter not in done:
                    getter.cancel()
                    break
                seq, frame = getter.result()
                if seq == _EVICTED:
                    await _refuse_stream(websocket, _core.serve_refusal("too-slow"))
                    break
                if seq <= last_sent:
                    continue
                # absence is revocation, for a stream as for a request: a
                # reader no longer admitted is told what a stranger is told
                if reader is not None and (recheck or self._grants.count != seen):
                    seen = self._grants.count
                    still, recheck = await self._still_reading(reader, host)
                    if not still:
                        await _refuse_stream(websocket, _repo_not_found(did))
                        break
                await websocket.send_bytes(frame)
                last_sent = seq
        except WebSocketDisconnect:
            pass
        finally:
            receiver.cancel()
            host._queues.discard(queue)
            with contextlib.suppress(Exception):
                await websocket.close()

    async def _still_reading(self, caller: ResolvedCaller, host: _HostedRepo) -> tuple[bool, bool]:
        """Is ``caller`` still who it was named as, and still admitted to
        ``host``? And can either expire, so the next frame asks again? A
        name the builder's resolver gave with no way to renew it is kept."""
        named, naming_expires = True, False
        if caller._renew is not None:
            named, naming_expires = await caller._renew()
        admitted, granted_expires = await self._standing(caller, host)
        return named and admitted, naming_expires or granted_expires

    @staticmethod
    async def _wait_disconnect(websocket: WebSocket) -> None:
        with contextlib.suppress(WebSocketDisconnect, RuntimeError):
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    return

    def run(self, host: str = "127.0.0.1", port: int = 8001, **kwargs: Any) -> None:
        """Run standalone under uvicorn (blocking), which takes ``kwargs``.
        A connection may speak the post-quantum tunnel or not, so one port
        serves every repo."""
        import uvicorn

        http = pq_tunnel_http(kwargs.pop("http", "auto"))
        uvicorn.run(self.app, host=host, port=port, http=http, **kwargs)

    async def serve(self, host: str = "127.0.0.1", port: int = 8001, **kwargs: Any) -> None:
        """Serve on the running event loop; :meth:`run` starts its own.

        The write path is async, so a program whose ``main`` awaits
        ``Repo.create`` or ``Identity.bootstrap`` serves with this.
        """
        import uvicorn

        http = pq_tunnel_http(kwargs.pop("http", "auto"))
        await self._primary.announce()
        config = uvicorn.Config(self.app, host=host, port=port, http=http, **kwargs)
        await uvicorn.Server(config).serve()
