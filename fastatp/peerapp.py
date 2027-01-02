"""PeerApp — the tool/agent/workload framework (v0.5).

A FastAPI-shaped layer over the shipped primitives (``Peer.verify``,
``PeerServer``, ``RepoMirror``, ``WireGuardReconciler``). It dispatches *any*
user-defined ``Lexicon`` to a handler, lets handlers reply with signed records,
and exposes admission (the bilateral kill switch) as ``admit`` / ``evict``.

It ships **mechanism, never application schemas** (see ``docs/PEERAPP.md`` and
``PHILOSOPHY.md``): the developer defines their own request/response lexicons
in their own namespace; PeerApp only routes and emits. One DID per app instance
(the DID/repo is the only enforceable listener boundary); run several PeerApps
in one process for several surfaces.

Design decisions:
- Handler execution is decoupled from firehose ingestion (a slow handler never
  stalls the mirror read loop, so it cannot trigger ``ConsumerTooSlow``
  eviction). Handlers run concurrently across producers; per-producer commit
  ordering is opt-in (``@app.on(..., ordered=True)``).
- Redelivery (cursor resume / checkpoint replay) is de-duplicated by record CID
  with an in-memory seen-set: **not durable, not exactly-once**. Durable dedup
  is the handler's job (the idempotency dial in ``docs/PEERAPP.md``).
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import logging
import random
import socket
from collections import OrderedDict
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    ItemsView,
    Iterable,
    Iterator,
    Mapping,
    ValuesView,
)
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from fastatp import _core, _sealed, hooks
from fastatp import crypto as _crypto
from fastatp.authz.attestation import Attestation, build_attestation
from fastatp.authz.delegation import walk_delegation_chain
from fastatp.authz.reconciler import WireGuardReconciler
from fastatp.authz.wireguard import _check_interface, _in_overlay, overlay_address
from fastatp.cid import CID
from fastatp.crypto import accepted_algorithms, encode_did_key, generate_keypair
from fastatp.exceptions import (
    DIDNotFound,
    DIDResolutionTimeout,
    EnforcementError,
    FastATPError,
    RepoError,
    StaleEvent,
)
from fastatp.lexicon import Lexicon, parse_record
from fastatp.repo.repo import CommitEvent, RecordLike, Repo
from fastatp.repo.sync import FollowStatus, RepoMirror, decode_frame

if TYPE_CHECKING:
    import httpx

    from fastatp.server.peer_server import RepoHandle

log = logging.getLogger("fastatp.peerapp")

Handler = Callable[["Lexicon", "Envelope"], Awaitable[None]]

# what the log says the app does next, for each answer to a refusal
_NEXT = {
    "recover": "recovering from a checkpoint",
    "unfollow": "unfollowing",
    "ignore": "dropping it",
}
_RECOVERY_NEXT = {
    "recover": "trying once more",
    "unfollow": "unfollowing",
    "ignore": "the copy stays out of sync until the next recovery signal",
}


def _kind_of(frame: bytes) -> str | None:
    """The type an event frame says it is (``#commit``, ``#sync``...)."""
    try:
        header, _ = decode_frame(frame)
    except Exception:
        return None
    kind = header.get("t") if isinstance(header, dict) else None
    return kind if isinstance(kind, str) else None


def _seq_of(frame: bytes) -> int | None:
    """The seq an event frame carries, if it carries one."""
    try:
        _, body = decode_frame(frame)
    except Exception:
        return None
    seq = body.get("seq") if isinstance(body, dict) else None
    return seq if isinstance(seq, int) else None


class _ResyncFailed(Exception):
    """A ``#sync`` announced state this app does not hold, and it could not
    be had. ``was`` is the kind of refusal this was before it had a kind of
    its own, or None when it was only logged."""

    def __init__(self, error: Exception, was: str | None) -> None:
        super().__init__(str(error))
        self.error = error
        self.was = was


PushPolicy = Callable[[str, str, int], bool]
"""``policy(issuer_did, nsid, proof_size) -> bool`` — a board's edge decision
to accept a pushed record (rate-limit / size-cap / filter). Default: accept."""

PUSH_INTAKE_PATH = "/xrpc/com.fastatp.repo.pushProof"


class _PushShed(Exception):
    """A pushed proof verified and was admitted, and the handler queue was
    full: the record was shed, and the pusher is told so."""


_ATTEST_CACHE_MAX = 4096  # LRU cap on the attestation discovery cache


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class Envelope:
    """Verified context handed to every handler.

    The record is already fully verified (commit signature, MST membership,
    rotation-key ban) and parsed to its Lexicon instance before a handler runs.
    ``context_id`` is read generically off the record if present — PeerApp
    never assumes a field shape.
    """

    issuer_did: str
    record_cid: CID
    received_at: str
    record: Lexicon
    collection: str
    rkey: str
    #: The rev of the commit this app saw the record in: a pushed proof's own,
    #: or the followed repo's when the record arrived, which for one caught up
    #: on is later than the commit that wrote it. Revs sort as text, so it
    #: orders this record against a proof that the same path holds none
    #: (``VerifiedAbsence.rev``).
    rev: str

    @property
    def context_id(self) -> str | None:
        return getattr(self.record, "context_id", None)


@dataclass
class PrivateChannel:
    """A live ephemeral private-response repo.

    A fresh ``did:key`` + repo, hosted gated with a TTL, admitting exactly one
    counterpart by public key. The reply is written into it and a signed
    :class:`Attestation` points at it; when the TTL passes the host makes it
    unroutable and cuts subscribers (producer-authoritative lifetime, ADR
    0015). Writes go only through this handle — never ``emit(did=...)``.

    The channel has a signing key and no WireGuard key of its own (ADR
    0012): it is reached through its host's interface, under the host's key,
    and told apart from the host's other repos by its DID.
    """

    handle: RepoHandle
    did: str
    # the key of the interface the channel is reached through: its host's
    wg_public_key: str
    endpoint_host: str | None
    expires_at: str
    issuer_did: str
    # what the app that opened the channel does when it closes
    _release: Callable[[], Awaitable[None]] | None = field(default=None, repr=False, compare=False)

    @property
    def tunnel_ip(self) -> str:
        """The overlay address the channel is reached at: its host's, derived
        from the host interface's key, never allocated."""
        return overlay_address(self.wg_public_key)

    async def put_record(
        self, collection: str, rkey: str, record: RecordLike
    ) -> CommitEvent | None:
        return await self.handle.put_record(collection, rkey, record)

    async def close(self) -> None:
        """Retire the channel now (before its TTL): the host stops serving
        it, and its counterpart's key comes off the interface unless a
        capability in the app's own repo, another open channel or an
        attested follow still needs it."""
        await self.handle.unregister()
        if self._release is not None:
            await self._release()


@dataclass
class _Registration:
    handler: Handler
    ordered: bool
    advertise: bool
    lexicon_cls: type[Lexicon]


@dataclass(frozen=True)
class SourceHealth:
    """What a source knows about its connection to the producer. A source
    that keeps going for ever, as :class:`WebSocketFrameSource` does, still
    knows whether it is getting anywhere: this is how it says so.

    ``state`` is ``"idle"`` (not opened yet), ``"connected"`` (since
    ``since``), ``"lost"`` (not connected and trying: since ``since``,
    ``attempts`` tries have failed, the last for ``reason``) or
    ``"closed"``. A producer that is only quiet never reads ``"lost"``: a
    source checking on a silent link stays ``"connected"`` unless the check
    fails.
    """

    state: str
    since: datetime | None = None
    attempts: int = 0
    reason: str | None = None

    def failed(self, reason: str) -> SourceHealth:
        """The health after a try that failed, or a connection lost: the
        first one starts the count, the rest add to it."""
        if self.state == "lost":
            return SourceHealth("lost", self.since, self.attempts + 1, reason)
        return SourceHealth("lost", datetime.now(UTC), 1, reason)


class FrameSource:
    """A source of firehose frame bytes for one producer.

    ``open()`` establishes the subscription (so callers can subscribe-before-
    emit); iterating yields raw frame bytes; ``close()`` tears it down. The
    default production source is ``WebSocketFrameSource``; tests inject an
    in-process source (optionally gated by a simulated WireGuard interface).
    """

    async def open(self) -> None:  # pragma: no cover - interface
        ...

    def __aiter__(self) -> AsyncIterator[bytes]:  # pragma: no cover - interface
        raise NotImplementedError

    async def close(self) -> None:  # pragma: no cover - interface
        ...

    @property
    def health(self) -> SourceHealth | None:
        """What the source knows of its connection, read while iteration
        waits for a frame. None unless the source keeps track;
        :meth:`PeerApp.follow_health` hands it on."""
        return None

    async def health_changed_from(self, seen: SourceHealth) -> SourceHealth | None:
        """Wait until :attr:`health` is no longer ``seen``, and answer with
        what it is then; at once if it already differs, so a change between
        reading ``seen`` and waiting is never missed. A driver waits on this
        and on the next frame together, with no timer to look again.

        None at once unless the source keeps track. A source that keeps
        track wakes the wait on every change; :class:`WebSocketFrameSource`
        does. A :class:`PeerApp` wakes a wait on a follow that ends itself,
        whatever the source does on close."""
        return None

    @property
    def starts_live(self) -> bool:
        """Whether the stream starts at the producer's live tail, with no
        cursor to replay from. A follow that holds nothing then fetches
        the repo first, through :meth:`checkpoint`, so records written
        before it began are not missed. False unless the source says so;
        :class:`WebSocketFrameSource` does when it was given no
        ``start_cursor``."""
        return False

    async def checkpoint(self, did: str) -> bytes | None:
        """Fetch a full current-state CAR for ``did`` (the ``getRepo`` body).

        A #sync frame carries the commit block only (sync spec); a consumer
        that finds itself behind re-fetches state through this seam. ``None``
        means this transport cannot (the mirror then stays flagged
        out-of-sync until a checkpoint arrives some other way).
        """
        return None

    def advance(self, cursor: int) -> None:
        """Record the last successfully processed seq as the resume point.

        The dispatcher calls this after each verified frame so a reconnecting
        source resumes from where verification actually got to, never from
        the construction-time cursor (the stale-cursor replay bug; pattern
        from MarshalX/atproto@071a6fb, made automatic here).
        """


class WebSocketFrameSource(FrameSource):
    """Production frame source: subscribe to a producer's firehose over WS.

    ``url`` is the ``subscribeRepos`` WebSocket endpoint. Operationally
    hardened along the lines production atproto consumers learned the hard
    way (patterns from MarshalX/atproto — see docs/COMPARISON-ATPROTO-SDK.md):

    - transport failures reconnect with capped exponential backoff + jitter
      (never on decode failures — reconnecting on a bad frame replays the
      same bad frame forever);
    - only a normal closure (WebSocket close code 1000) ends the stream, and
      so the follow. A producer that closes as going away (1001, which is
      what a server shutting down or restarting sends) or with no code is
      reconnected to like any lost connection, as the Rust source does. A
      builder who wants another rule gives ``follow`` a source of its own;
    - reconnects resume from the last :meth:`advance`'d cursor, not the
      construction-time one;
    - an inactivity timeout (``recv_timeout``) reconnects to a producer
      that has sent nothing for that long, to check it is still there, which
      WS pings cannot (the connection is healthy; the producer may have
      stopped). Silence is not a failure: :attr:`health` stays connected
      through the check and reads ``"lost"`` only if the reconnect fails;
    - ``max_size`` defaults to the sync spec's frame ceiling, not the
      websockets library's 1 MiB default (which drops legitimate commits and
      masquerades as decode errors).

    It reaches the producer through the operating system's network unless
    it is given a ``connector``: an async callable that takes the host (an
    IPv6 address without brackets) and the port and returns a connected
    ``socket.socket``. Then every connection, the stream's, each
    reconnect's and the checkpoint's, is one the builder opens, such as one
    end of a ``socket.socketpair()`` bridged into a tunnel that lives
    inside the program. For ``wss`` the source still speaks TLS over it and
    checks the certificate against the machine's store.

    ``pq_tunnel`` is whether it reads over the post-quantum tunnel: TLS 1.3
    with ML-KEM, inside WireGuard, which a private repo asks for unless its
    host turned it off (``register(..., pq_tunnel=False)``). A host that does
    not speak it is an error, and is never read some weaker way. Unset, it
    is used at a ``ws://`` address that is itself one a WireGuard key derives
    (under :data:`~fastatp.authz.wireguard.OVERLAY_PREFIX`), and nowhere
    else. So say ``True`` for a tunnel whose addresses are your own choice,
    or one reached by name, and ``False`` for a host in the tunnel that does
    not speak it. It is for an address inside the tunnel only: it keeps what
    is said from a quantum computer built later, and does not say who is at
    the other end, which WireGuard does. ``True`` at a ``wss://`` address
    raises ``ValueError``.

    With ``keep_trying`` a producer that is not there yet is waited for: a
    first connection that fails is logged and tried again as a lost one is,
    where ``open`` would raise. An address that is malformed raises either
    way. The follow is on the books meanwhile, its
    :attr:`health` reads ``"lost"`` with the reason, and it fetches the repo
    once it is connected, so nothing written before then is missed.
    """

    #: transport-shaped failures that warrant a backoff + reconnect; anything
    #: else propagates to the caller (a bug should be loud, not retried)
    _RECONNECT_ERRORS: tuple[type[BaseException], ...] = (
        ConnectionError,
        TimeoutError,
        OSError,
    )

    def __init__(
        self,
        url: str,
        start_cursor: int | None = None,
        *,
        max_size: int = 5 * 1024 * 1024,  # the sync spec's 5 MB frame ceiling
        recv_timeout: float | None = 300.0,
        max_backoff: float = 64.0,
        max_checkpoint: int = 64 * 1024 * 1024,
        connector: Callable[[str, int], Awaitable[socket.socket]] | None = None,
        connect_timeout: float = 10.0,
        keep_trying: bool = False,
        pq_tunnel: bool | None = None,
    ) -> None:
        if pq_tunnel and urlsplit(url).scheme.lower() == "wss":
            raise ValueError(
                f"{url}: the post-quantum tunnel is TLS already, inside WireGuard: "
                "read it at a ws:// address"
            )
        self.url = url
        self.pq_tunnel = _at_overlay_address(url) if pq_tunnel is None else pq_tunnel
        self.keep_trying = keep_trying
        self._reached = False  # connected at least once
        self._attempt = 0  # failed tries since the link was last live
        #: how long opening a connection may take, the connector's part and
        #: the WebSocket handshake together; a try that takes longer fails,
        #: and the source tries again as after any failure
        self.connect_timeout = connect_timeout
        self._health_woken = asyncio.Event()
        self._health = SourceHealth("idle")
        self.max_checkpoint = max_checkpoint
        self.connector = connector
        self.cursor = start_cursor
        self.max_size = max_size
        self.recv_timeout = recv_timeout
        self.max_backoff = max_backoff
        self._ws: Any = None
        self._closed = False

    @property
    def starts_live(self) -> bool:
        # a cursor written into the url resumes as one given does
        query = urlsplit(self.url).query
        written = any(part.split("=", 1)[0] == "cursor" for part in query.split("&"))
        return self.cursor is None and not written

    def _full_url(self) -> str:
        if self.cursor is None:
            return self.url
        sep = "&" if "?" in self.url else "?"
        return f"{self.url}{sep}cursor={self.cursor}"

    def advance(self, cursor: int) -> None:
        self.cursor = cursor

    @property
    def health(self) -> SourceHealth:
        return self._health

    @property
    def _health(self) -> SourceHealth:
        return self._health_now

    @_health.setter
    def _health(self, health: SourceHealth) -> None:
        # every change wakes every wait in health_changed_from
        self._health_now = health
        woken, self._health_woken = self._health_woken, asyncio.Event()
        woken.set()

    async def health_changed_from(self, seen: SourceHealth) -> SourceHealth:
        while self._health_now == seen:
            await self._health_woken.wait()
        return self._health_now

    async def _connect(self) -> None:
        try:
            # asyncio.timeout, not wait_for: on Python 3.11 wait_for loses
            # a cancel that lands as the wait finishes, and a follow being
            # let go would carry on
            async with asyncio.timeout(self.connect_timeout):
                await self._open_socket()
        except TimeoutError:
            self._health = self._health.failed(f"not open in {self.connect_timeout:g}s")
            raise
        except Exception as e:
            self._health = self._health.failed(str(e) or type(e).__name__)
            raise
        if self._closed:
            # closed while this was connecting: the close wins, and the
            # connection it did not see is let go
            self._drop()
            self._health = SourceHealth("closed")
            return
        self._reached = True
        self._health = SourceHealth("connected", datetime.now(UTC))

    def _connector(self) -> Callable[[str, int], Awaitable[socket.socket]] | None:
        """What opens every connection of this source, when that is not
        the websockets and httpx libraries' own business."""
        return _sealing(self.connector) if self.pq_tunnel else self.connector

    async def _open_socket(self) -> None:
        import websockets

        url = self._full_url()
        connector = self._connector()
        if connector is None:
            self._ws = await websockets.connect(url, max_size=self.max_size)
            return
        host, port, _secure = _host_port(url)
        sock = await connector(host, port)
        self._ws = await websockets.connect(url, sock=sock, max_size=self.max_size)

    async def open(self) -> None:
        from websockets.uri import parse_uri

        self._closed = False
        self._attempt = 0
        parse_uri(self.url)  # no wait makes a malformed address a good one
        try:
            await self._connect()
        except Exception as e:
            if not self.keep_trying:
                raise
            log.warning("peerapp: %s is not there yet (%s); trying again until it is", self.url, e)

    async def _reach(self) -> None:
        """Try until connected or closed: capped exponential backoff with
        jitter, resuming at ``self.cursor``, which advance() keeps fresh."""
        while not self._closed:
            delay = _backoff(self._attempt, self.max_backoff)
            self._attempt += 1
            await asyncio.sleep(delay)
            try:
                await self._connect()
                return
            except Exception as e:  # connect failures loop back into backoff
                log.warning("peerapp: firehose reconnect failed (%s); backing off", e)

    def _reconnectable(self, e: BaseException) -> bool:
        from websockets import exceptions as ws_exc

        return isinstance(
            e,
            (
                *self._RECONNECT_ERRORS,
                ws_exc.ConnectionClosedError,
                ws_exc.InvalidHandshake,
                ws_exc.ProtocolError,
                # an oversized frame closes the connection; resume past it
                # rather than dying (it will fail verification downstream if
                # it mattered — the checkpoint seam recovers state)
                getattr(ws_exc, "PayloadTooBig", ()),
            ),
        )

    async def __aiter__(self) -> AsyncIterator[bytes]:
        from websockets import exceptions as ws_exc

        # a source whose open() failed holds no connection, and starts by
        # trying again, as after one it lost
        while not self._closed:
            try:
                while not self._closed and self._ws is not None:
                    ws = self._ws
                    # asyncio.timeout, not wait_for: on Python 3.11 wait_for
                    # loses a cancel that lands as a frame arrives, and a
                    # follow being let go would read on for ever
                    async with asyncio.timeout(self.recv_timeout):
                        message = await ws.recv()
                    # a delivered frame proves the link is live. One that
                    # refuses this reader does not: it asks again after
                    # longer and longer waits
                    if not (isinstance(message, bytes) and _core.frame_is_error(message)):
                        self._attempt = 0
                    if isinstance(message, bytes):
                        yield message
            except ws_exc.ConnectionClosedOK as e:
                # only a normal closure (1000) says the producer is done. One
                # that is going away (1001: shutting down, restarting) or
                # that closes with no code comes back, and a follower should
                # be there when it does. The websockets library calls all
                # three "OK"; they are told apart here
                if self._closed or (e.rcvd is not None and e.rcvd.code == 1000):
                    self._health = SourceHealth("closed")
                    return
                self._health = self._health.failed(f"closed without saying it is done ({e})")
                log.warning(
                    "peerapp: %s closed its firehose without saying it is done (%s); reconnecting",
                    self.url,
                    e,
                )
            except TimeoutError:
                # silence is a reason to check, not a failure: the health
                # stays as it is, and only a reconnect that fails is a loss.
                # (alive-but-silent servers are invisible to WS pings)
                log.debug(
                    "peerapp: no frame from %s in %gs; reconnecting to check",
                    self.url,
                    self.recv_timeout,
                )
                # a link that held for a whole recv_timeout was not
                # failing, so the check waits as after a frame
                self._attempt = 0
            except Exception as e:
                if self._closed:
                    return
                if not self._reconnectable(e):
                    raise
                self._health = self._health.failed(str(e) or type(e).__name__)
                log.warning("peerapp: firehose transport error (%s); reconnecting", e)
            if self._closed:
                return
            # the lost connection is let go, never read again: a silent one
            # may still be open, and a failed reconnect must not fall back
            # to waiting on it
            self._drop()
            await self._reach()

    def _drop(self) -> None:
        """Let the open connection go at once, without a closing handshake a
        producer that went silent would never answer."""
        ws, self._ws = self._ws, None
        transport = getattr(ws, "transport", None)
        if transport is not None:
            transport.abort()

    async def close(self) -> None:
        self._closed = True  # wins over any pending backoff/reconnect
        self._health = SourceHealth("closed")
        if self._ws is not None:
            await self._ws.close()
            self._ws = None

    async def checkpoint(self, did: str) -> bytes | None:
        """Fetch getRepo over HTTP from the same host serving the firehose.
        A source that keeps trying connects first, so that nothing written
        after the fetch is missed."""
        import httpx

        if self.keep_trying and not self._reached:
            await self._reach()
        url = self._sync_url("getRepo")
        if url is None:
            return None
        transport = self._transport()
        if transport is None:
            making = httpx.AsyncClient()
            limit = None  # httpx's own, on each step
        else:
            making = httpx.AsyncClient(transport=transport, timeout=None)
            limit = 60.0
        async with (
            asyncio.timeout(limit),
            making as client,
            client.stream("GET", url, params={"did": did}) as resp,
        ):
            resp.raise_for_status()
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > self.max_checkpoint:
                    raise RepoError(f"the repo is longer than {self.max_checkpoint} bytes")
            return bytes(body)

    async def blob(self, did: str, cid: CID | str, *, max_bytes: int) -> bytes | None:
        """Fetch a blob of ``did``'s repo from the host that serves this
        firehose, over the same ``connector`` and the same post-quantum
        tunnel: the picture or file a private repo's record names. None when
        the host holds no such blob. ``cid`` is a :class:`~fastatp.cid.CID` or
        its text, as a record's blob has it.

        What comes back is what ``cid`` names: bytes that do not hash to it
        raise :class:`RepoError`, and so do more than ``max_bytes``, which
        are not read to the end. A refusal raises ``httpx.HTTPStatusError``
        with the host's own words, and a connection that fails raises
        ``httpx``'s own errors. When to fetch, and what to keep, is yours to
        decide.

        The source need not be open, and nothing here touches its
        subscription, so a source a follow is using can be asked too. It
        waits a minute for each piece; for a limit on the whole, use
        ``asyncio.timeout``."""
        import httpx

        if max_bytes < 0:
            raise ValueError("max_bytes must not be negative")
        named = CID.decode(cid) if isinstance(cid, str) else cid
        url = self._sync_url("getBlob")
        if url is None:
            raise RepoError(f"{self.url} is not a subscribeRepos address")
        async with (
            httpx.AsyncClient(transport=self._transport(), timeout=60.0) as client,
            client.stream("GET", url, params={"did": did, "cid": named.encode()}) as resp,
        ):
            taken = resp.status_code == 200
            most = max_bytes if taken else _MAX_REFUSAL
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > most:
                    if taken:
                        raise RepoError(f"the blob is longer than {max_bytes} bytes")
                    break
            if not taken:
                error, message = _refused_with(bytes(body[:most]))
                if error == "BlobNotFound":
                    return None
                said = "".join((f" {error}" if error else "", f": {message}" if message else ""))
                raise httpx.HTTPStatusError(
                    f"blob from {url}: status {resp.status_code}{said}",
                    request=resp.request,
                    response=resp,
                )
        if CID.for_raw(bytes(body)) != named:
            raise RepoError(f"what {url} sent is not what {named.encode()} names")
        return bytes(body)

    def _sync_url(self, route: str) -> str | None:
        """The address of ``route`` on the host that serves this firehose;
        None when this is not a ``subscribeRepos`` address."""
        url = self.url.split("?", 1)[0]
        if url.startswith("ws://"):
            url = "http://" + url[len("ws://") :]
        elif url.startswith("wss://"):
            url = "https://" + url[len("wss://") :]
        return url.replace("subscribeRepos", route) if "subscribeRepos" in url else None

    def _transport(self) -> httpx.AsyncBaseTransport | None:
        """What an httpx client reads through; None for httpx's own."""
        return _transport_over(self._connector())


def _sealing(
    connector: Callable[[str, int], Awaitable[socket.socket]] | None,
) -> Callable[[str, int], Awaitable[socket.socket]]:
    """``connector``, or the operating system's network, with the
    post-quantum tunnel over what it opens."""
    dial = connector or _sealed.dial

    async def sealed(host: str, port: int) -> socket.socket:
        return await _sealed.seal(await dial(host, port))

    return sealed


def _transport_over(
    connector: Callable[[str, int], Awaitable[socket.socket]] | None, *, secure: bool = True
) -> httpx.AsyncBaseTransport | None:
    """What an httpx client sends through ``connector``; None for httpx's own."""
    if connector is None:
        return None
    from fastatp.pq_tunnel import _Dialed

    return _Dialed(connector, secure=secure)


#: the most read of an answer that refuses
_MAX_REFUSAL = 4096


def _refused_with(body: bytes) -> tuple[str, str]:
    """The ``error`` and ``message`` of an XRPC refusal, each empty when the
    host did not say. They are the host's own words, so nothing in them can
    break out of a line of a log."""
    try:
        said = json.loads(body)
    except ValueError:
        return "", ""
    if not isinstance(said, dict):
        return "", ""
    words = (said.get("error"), said.get("message"))
    error, message = (
        "".join(c if c.isprintable() else " " for c in word) if isinstance(word, str) else ""
        for word in words
    )
    return error, message


class _LiveEntries(Mapping[str, CID]):
    """The records a mirror holds, read from it at each use: the mirror
    puts a new dict in place with each frame it applies, so a mapping kept
    from before would go on showing the old one."""

    __slots__ = ("_mirror",)

    def __init__(self, mirror: RepoMirror) -> None:
        self._mirror = mirror

    def __getitem__(self, path: str) -> CID:
        return self._mirror.entries[path]

    def __iter__(self) -> Iterator[str]:
        return iter(dict(self._mirror.entries))

    def __len__(self) -> int:
        return len(self._mirror.entries)

    def __contains__(self, path: object) -> bool:
        return path in self._mirror.entries

    # one dict throughout, so a frame applied while a loop awaits cannot
    # take a record out from under it
    def items(self) -> ItemsView[str, CID]:
        return dict(self._mirror.entries).items()

    def values(self) -> ValuesView[CID]:
        return dict(self._mirror.entries).values()


class MirrorView:
    """A read-only view of the verified copy of a followed repo, from
    :meth:`PeerApp.mirror`: what :class:`RepoMirror` offers to read, and
    nothing that changes it."""

    __slots__ = ("_mirror",)

    def __init__(self, mirror: RepoMirror) -> None:
        self._mirror = mirror

    @property
    def did(self) -> str:
        return self._mirror.did

    @property
    def entries(self) -> Mapping[str, CID]:
        """Every record held, ``collection/rkey`` to its CID. Read-only and
        live: a mapping kept from this shows each frame once it is applied.
        ``dict(view.entries)`` is a snapshot to compare against later."""
        return _LiveEntries(self._mirror)

    def list_records(self, collection: str) -> list[tuple[str, CID]]:
        """The keys and CIDs of the records held in ``collection``, in key
        order."""
        return self._mirror.list_records(collection)

    def get_record(self, collection: str, rkey: str) -> dict[str, Any] | None:
        """The record at ``collection/rkey``; None when the producer has no
        such record."""
        return self._mirror.get_record(collection, rkey)

    @property
    def rev(self) -> str | None:
        return self._mirror.rev

    @property
    def seq(self) -> int | None:
        return self._mirror.seq

    @property
    def status(self) -> FollowStatus | None:
        return self._mirror.status

    def export_car(self) -> bytes | None:
        """What is held, as a CAR, as :meth:`RepoMirror.export_car` writes
        it: save it with :attr:`status` to give a later
        ``PeerApp.follow(saved_copy=)``. None before a commit is held."""
        return self._mirror.export_car()

    def prove(self, collection: str, rkey: str) -> bytes:
        """A standalone proof of a record held, as :meth:`RepoMirror.prove`
        cuts it: what to keep beside something this app saves from another
        peer, so whoever reads it later can check who wrote it."""
        return self._mirror.prove(collection, rkey)

    def prove_absent(self, collection: str, rkey: str) -> bytes:
        """A standalone proof that the repo held has no such record, as
        :meth:`RepoMirror.prove_absent` cuts it."""
        return self._mirror.prove_absent(collection, rkey)

    def prove_newest(self, collection: str, limit: int, *, before: str | None = None) -> bytes:
        """A standalone proof of the newest records of a collection, as
        :meth:`RepoMirror.prove_newest` cuts it."""
        return self._mirror.prove_newest(collection, limit, before=before)

    def __repr__(self) -> str:
        return f"MirrorView({self.did!r}, rev={self.rev!r}, records={len(self._mirror.entries)})"


def _backoff(attempt: int, max_backoff: float) -> float:
    """How long to wait before try ``attempt`` (from 0): doubling from a
    second up to ``max_backoff``, with up to half a second of jitter. The
    doubling stops at 2**16, as the Rust source's does, so a producer out
    of reach for days never overflows it."""
    return min(2.0 ** min(attempt, 16), max_backoff) + random.uniform(0, 0.5)


#: the longest wait between two tries at a delegated device that could not be
#: followed: a :class:`WebSocketFrameSource`'s own, unless told otherwise
_LONGEST_DELEGATE_WAIT = 64.0


async def _reconnected(source: FrameSource, seen: SourceHealth | None) -> None:
    """Wait until ``source`` has a connection later than the one in ``seen``."""
    now = source.health
    while now is not None and (now.state != "connected" or now == seen):
        now = await source.health_changed_from(now)
    if now is None:  # it keeps no track, so there is nothing to wait for
        await asyncio.Event().wait()


async def _next(frames: AsyncIterator[bytes]) -> bytes:
    return await anext(frames)


async def _frames_and_reconnects(
    source: FrameSource, owed: Callable[[], bool]
) -> AsyncIterator[bytes | None]:
    """The frames of ``source``, and while ``owed()`` a None each time it is
    connected again."""
    frames = aiter(source)
    seen = source.health if owed() else None
    waiting: asyncio.Task[bytes] | None = None
    try:
        while owed():
            if waiting is None:
                waiting = asyncio.create_task(_next(frames))
            back = asyncio.create_task(_reconnected(source, seen))
            both: set[asyncio.Task[Any]] = {waiting, back}
            try:
                await asyncio.wait(both, return_when=asyncio.FIRST_COMPLETED)
            finally:
                came_back = back.done()
                back.cancel()
            # before a frame that is ready too, or a busy source would put
            # the repo off; the frame is kept for the next turn
            if came_back:
                back.result()
                seen = source.health
                yield None
                continue
            try:
                frame = waiting.result()
            except StopAsyncIteration:
                return
            waiting = None
            yield frame
        # nothing is owed any more, nor will be: read on with no task between
        if waiting is not None:
            try:
                frame = await waiting
            except StopAsyncIteration:
                return
            waiting = None
            yield frame
        async for frame in frames:
            yield frame
    finally:
        if waiting is not None:
            waiting.cancel()


def _at_overlay_address(url: str) -> bool:
    """Whether ``url`` is an address inside the tunnel, spoken to with no TLS
    of its own: its host is written as an address a WireGuard key derives. A
    name is not looked up, so what is asked of it never depends on what DNS
    answers."""
    try:
        parts = urlsplit(url)
        return parts.scheme in ("ws", "http") and _in_overlay(parts.hostname)
    except ValueError:  # malformed, which whoever opens it is told
        return False


def _host_port(url: str) -> tuple[str, int, bool]:
    """The host (an IPv6 address without brackets), the port (from the
    scheme when the address names none) and whether it is TLS."""
    parts = urlsplit(url)
    secure = parts.scheme in ("wss", "https")
    if parts.hostname is None:
        raise ValueError(f"{url} names no host")
    port = parts.port if parts.port is not None else (443 if secure else 80)
    return parts.hostname, port, secure


async def _end(task: asyncio.Task[None]) -> None:
    """Cancel ``task`` and wait for it to finish.

    Not ``await task`` with ``CancelledError`` suppressed: that also swallows
    a cancel meant for the caller, which would then carry on for ever.
    """
    task.cancel()
    await asyncio.wait({task})
    if not task.cancelled():
        task.result()  # a failure of its own is still raised


class PeerApp:
    """One DID's peer + PeerServer + reconciler, wrapped as a dispatch app.

    ``accept_algorithms`` names the record-signing algorithms this app
    accepts from the peers it follows and the records pushed to it
    (:func:`fastatp.crypto.accepted_algorithms`). Unset, it is the server's
    peer's setting, which is what atproto verifies unless that was set. A
    peer whose own key is post-quantum still accepts only what it is told
    to (ADR 0009).

    ``plain_http_hosts`` names hosts where a followed peer's DID document
    may name its repo over plain http, for a follow by DID alone
    (:meth:`follow` with neither ``source`` nor ``firehose_url``, and the
    devices a delegation names): a private network the operator runs,
    from a home lab to a plant floor. A name (``alice.lan``), an address
    (``10.0.0.5``, ``fd00::5``), or a name with a leading dot for every
    host under it (``.plant.lan`` takes ``pump.plant.lan``, not
    ``plant.lan``), whatever the case and port. None unless given:
    otherwise a document's plain http is taken on the local host only, so
    a fetched document can never move a follow onto a connection anyone
    between could read and rewrite. Records are still verified against
    the producer's key, so plain http exposes what is read, not who
    signed it; how the DID document itself is fetched is the resolver's.

    ``wg_interface`` is the WireGuard interface this app admits and evicts
    on, and it is this app's alone. Its reconciler takes off every peer that
    no live grant in a repo its server hosts names, that no open channel
    uses and that is not pinned. So two apps on one machine each need an
    interface of their own: sharing one, they would keep taking each other's
    readers off. A ``reconciler`` brings its own interface, which is then the
    one admitted and evicted on: given both, make them the same interface.
    """

    def __init__(
        self,
        server: Any,
        reconciler: Any = None,
        *,
        resolver: Any = None,
        max_concurrency: int = 32,
        queue_size: int = 256,
        dedupe: bool = True,
        dedupe_limit: int = 100_000,
        wg_interface: Any = None,
        channel_endpoint: str | None = None,
        accept_algorithms: Iterable[str] | None = None,
        plain_http_hosts: Iterable[str] = (),
    ) -> None:
        if isinstance(plain_http_hosts, str):
            raise TypeError("plain_http_hosts is a list of hosts, not one string")
        self.plain_http_hosts: tuple[str, ...] = tuple(plain_http_hosts)
        self.server = server
        self.peer = server.peer
        self.accept_algorithms: tuple[str, ...] = (
            accepted_algorithms(accept_algorithms)
            if accept_algorithms is not None
            else accepted_algorithms(getattr(self.peer, "accept_algorithms", None))
        )
        self.did = server.repo.did
        self.reconciler = reconciler
        # with none named, the app resolves as its peer does: by default a
        # strict continuity resolver (ADR 0014)
        if resolver is None and reconciler is not None:
            resolver = reconciler.resolver
        if resolver is None:
            resolver = getattr(self.peer, "resolver", None)
        self.resolver = resolver
        # shared WireGuard enforcement interface for private channels:
        # one interface, per-peer allowed-ips — never an interface per channel.
        # None when the app was given neither an interface nor a reconciler:
        # such an app opens and follows no private channel (_interface)
        self._wg_interface = (
            wg_interface
            if wg_interface is not None
            else (reconciler.interface if reconciler else None)
        )
        # refused here, not when the first channel is opened: the interface
        # the app was given, and its reconciler's, which admit and evict use
        for given in (wg_interface, reconciler.interface if reconciler else None):
            if given is not None:
                _check_interface(given)
        self._channel_endpoint = channel_endpoint
        # the channels this app has open, by DID: the key the counterpart was
        # let in by, and the timer that ends the hold when the channel does
        self._channels: dict[str, tuple[str, asyncio.TimerHandle]] = {}
        # the keys this app pinned on its reconciler for those channels
        self._channel_pins: set[str] = set()
        # discovery cache: shipped Attestations seen inbound, by context_id (0015),
        # LRU-bounded so a firehose of attestations can't grow it without bound
        self._attestations: OrderedDict[str, list[tuple[str, Attestation]]] = OrderedDict()
        self._attestation_waiters: dict[tuple[str, str], asyncio.Future[Attestation]] = {}
        self._registrations: dict[str, _Registration] = {}
        self._followed: dict[str, tuple[asyncio.Task[None], FrameSource]] = {}
        # the follows follow_delegates began, each with the address its
        # delegation named when it began (None: found in its document)
        self._delegated: dict[str, str | None] = {}
        # the delegated devices not followed yet, each with that address and
        # the task that tries it until it is
        self._trying: dict[str, tuple[str | None, asyncio.Task[None]]] = {}
        # keeps both in step with this app's delegations, once
        # follow_delegates started it
        self._delegates: asyncio.Task[None] | None = None
        # set when its follow ends, however it ends: what wakes a wait in
        # follow_health_changed whatever the source does on close
        self._follow_over: dict[str, asyncio.Event] = {}
        # set and replaced each time a follow's copy may have moved: what
        # wakes a wait in follow_changed
        self._copy_moved: dict[str, asyncio.Event] = {}
        # the mirror of each follow begun, read only while it is in _followed
        self._mirrors: dict[str, RepoMirror] = {}
        # the attested peers being followed, by the DID followed: the key,
        # and whether this app added it to the interface
        self._attested: dict[str, tuple[str, bool]] = {}
        # the keys this app pinned on its reconciler for those follows
        self._attested_pins: set[str] = set()
        self._refusal_handlers: dict[str, hooks.RefusalHandler] = {}
        self._deprecated_key_handlers: dict[str, hooks.DeprecatedKeyHandler] = {}
        self._follow_ended_handler: hooks.FollowEndedHandler | None = None
        self._dropped_handler: hooks.DroppedHandler | None = None
        self._workers: dict[str, asyncio.Task[None]] = {}
        self._queues: dict[str, asyncio.Queue[Envelope | None]] = {}
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._queue_size = queue_size
        self._dedupe = dedupe
        self._dedupe_limit = dedupe_limit
        self._seen: OrderedDict[bytes, None] = OrderedDict()
        self._waiters: dict[tuple[str, str], asyncio.Future[Lexicon]] = {}
        # whose record answers each waiting call: nobody else's does
        self._waiter_from: dict[tuple[str, str], str] = {}
        self._push_policy: PushPolicy | None = None
        self._push_verifier: Any = None
        self._closed = False

    # --- registration ---------------------------------------------------------

    def on(
        self,
        lexicon_cls: type[Lexicon],
        *,
        ordered: bool = False,
        advertise: bool = False,
    ) -> Callable[[Handler], Handler]:
        """Register ``handler`` for records of ``lexicon_cls`` (keyed on its
        ``$type``). Per-app, not the process-global registry."""
        nsid = lexicon_cls.nsid
        if not nsid:
            raise ValueError("@app.on requires a Lexicon subclass with an nsid")

        def decorator(handler: Handler) -> Handler:
            self._registrations[nsid] = _Registration(
                handler=handler,
                ordered=ordered,
                advertise=advertise,
                lexicon_cls=lexicon_cls,
            )
            return handler

        return decorator

    # --- the builder's say ------------------------------------------------------

    def on_refusal(self, kind: str) -> Callable[[hooks.RefusalHandler], hooks.RefusalHandler]:
        """Register ``handler`` to decide what happens when a followed
        peer's event is refused. ``kind`` names the refusal::

            @app.on_refusal("commit-gap")
            async def react(refusal):
                return "unfollow"

        The kinds, and what the app does about each with no handler:

        - ``"commit-gap"``: the event is sound but does not follow the
          commit this app holds: one in between never arrived, or arrived
          and was not applied. Recover.
        - ``"malformed-tree"``: a ``#sync`` whose tree cannot be read.
          Ignore.
        - ``"bad-signature"``: the commit does not verify under the
          producer's current keys. Ignore.
        - ``"algorithm-not-accepted"``: the producer's DID document
          offers no signing key of an algorithm this app has chosen to
          accept (``accept_algorithms``), so its signature was never
          looked at.
          Every commit from it is refused the same way until that
          changes; ``refusal.error`` is the
          :class:`~fastatp.exceptions.AlgorithmNotAccepted`, which names
          the algorithm. Ignore.
        - ``"deprecated-key"``: this app's own ``on_deprecated_key``
          handler refused the key that signed the commit. Ignore.
        - ``"unresolved"``: no DID document could be had for the producer,
          so the event could not be checked. The cause may pass (a network
          fault, a timeout) or may not (a DID that is unknown, or
          deactivated); ``refusal.error`` says which. Ignore.
        - ``"bad-event"``: any other refused event. Ignore.
        - ``"producer-error"``: the producer sent its own error in place of
          an event (``FutureCursor``, ``ConsumerTooSlow``): it cannot serve
          this app from where it asked. The one kind where the producer did
          the refusing; ``refusal.error`` is the
          :class:`~fastatp.exceptions.FirehoseErrorFrame`. Recover. It
          cannot be ignored, so its answers are ``"recover"`` and
          ``"unfollow"``.
        - ``"recovery-failed"``: a recovery did not work: the producer's
          repo could not be fetched, this frame source cannot fetch one, or
          what was fetched did not verify. This app's copy stays as it was
          and may be out of date. Ignore. Answering ``"recover"`` tries
          once more, and the handler is asked again if that fails too, so
          a handler that always answers ``"recover"`` should wait first.

        The handler gets a :class:`fastatp.hooks.Refusal` and answers with
        one of three words. All three leave the refused event refused:

        - ``"ignore"``: drop the event and keep following. This app's copy
          of the producer's repo stays as it was before the event, and the
          next event is checked against it.
        - ``"recover"``: fetch the producer's whole current repo, verify it
          in full, adopt it, and keep following from there. If the fetched
          repo does not verify, nothing is adopted. It means "try a full
          refetch", not "accept it after all".
        - ``"unfollow"``: stop following this producer.

        A ``"commit-gap"`` needs ``"recover"``: if the event is only
        ignored, every later one fails to follow the held commit in the
        same way. For the other kinds a refetch usually brings the same
        thing back, so they default to ``"ignore"``.

        After an ``"ignore"`` the producer's next event is a
        ``"commit-gap"``, however sound it is: an event carries one commit
        and names the one before it, so the next one follows the commit
        that was not applied, not the one this app holds. A gap therefore
        has several causes: an event lost while away, an event this app
        refused, and an event it could not check (``"unresolved"``, at times
        a passing network fault). The app keeps no record of which. A
        handler that treats them differently, say one that unfollows on a
        gap but not on a gap a network fault left, remembers what it was
        last asked about for that producer and decides from that.

        For example, to unfollow on a gap, but not on the gap a network
        fault left behind::

            last: dict[str, str] = {}  # per producer: the refusal before

            @app.on_refusal("unresolved")
            async def note(refusal):
                last[refusal.did] = "unresolved"
                return "ignore"

            @app.on_refusal("commit-gap")
            async def on_gap(refusal):
                before = last.pop(refusal.did, None)
                return "recover" if before == "unresolved" else "unfollow"

        A handler that unfollows on every gap without asking why will
        unfollow after a network blip.

        The app never unfollows on its own; that is always the handler's
        to choose. A handler that raises, or answers anything else, is
        logged and the default is done.

        To stop trusting a copy that could not be brought up to date, and
        let go of a producer that keeps dropping this app::

            stale: set[str] = set()

            @app.on_refusal("recovery-failed")
            async def out_of_date(refusal):
                stale.add(refusal.did)
                return "ignore"

            @app.on_refusal("producer-error")
            async def dropped_by(refusal):
                slow = refusal.error.error == "ConsumerTooSlow"
                return "unfollow" if slow else "recover"

        ``kind`` is required, and an unknown one is a ValueError: a kind
        added in a later release never reaches a handler written before it.
        """
        hooks.check_name(kind, hooks.REFUSALS, "a kind of refusal")

        def decorator(handler: hooks.RefusalHandler) -> hooks.RefusalHandler:
            self._refusal_handlers[kind] = handler
            return handler

        return decorator

    def on_deprecated_key(
        self, where: str
    ) -> Callable[[hooks.DeprecatedKeyHandler], hooks.DeprecatedKeyHandler]:
        """Register ``handler`` to decide whether a peer whose signing key
        is of a deprecated type is still listened to. ``where`` names one
        of the two places this app sees such a key::

            @app.on_deprecated_key("commit")
            async def decide(seen):
                return seen.did in TRUSTED  # True admits, False refuses

            @app.on_deprecated_key("pushed-proof")
            async def at_the_intake(seen):
                return False

        The handler gets a :class:`fastatp.hooks.DeprecatedKey`. A
        deprecated key is still a valid key: with no handler it is
        admitted, and the handler exists so a builder can be stricter.

        - ``"commit"``: a followed peer's commit has verified, and is not
          yet applied. A refused commit is not applied and becomes a
          ``"deprecated-key"`` refusal (see :meth:`on_refusal`), which by
          default drops the event and keeps following.
        - ``"pushed-proof"``: a proof pushed to this app's intake
          (:meth:`enable_push_intake`) has verified, and the push policy
          has not yet been asked. A refused proof is answered as one the
          policy rejected (403) and its record reaches no handler.

        Each place has its own handler: one registered for ``"commit"`` is
        not asked about a pushed proof. For a browser pen's knock, register
        on the :class:`~fastatp.server.browser_gate.BrowserGate`.
        """
        hooks.check_name(where, ("commit", "pushed-proof"), "a place a PeerApp sees a key")

        def decorator(handler: hooks.DeprecatedKeyHandler) -> hooks.DeprecatedKeyHandler:
            self._deprecated_key_handlers[where] = handler
            return handler

        return decorator

    def on_follow_ended(self, handler: hooks.FollowEndedHandler) -> hooks.FollowEndedHandler:
        """Register ``handler`` to be told when a follow ends without this
        app asking it to::

            @app.on_follow_ended
            async def ended(follow):
                if follow.cause == "closed":
                    await app.follow(follow.did, firehose_url=URLS[follow.did])

        A follow runs in a background task, so nothing returns or raises
        when it stops. The handler gets a :class:`fastatp.hooks.FollowEnded`
        with the producer's ``did``, the ``cause`` and, for a failure, the
        ``error``:

        - ``"closed"``: the producer closed its firehose.
        - ``"failed"``: the frame source failed in a way it does not retry.
          A dropped or silent connection is retried by the source and is
          not an ending.

        By the time the handler runs the app has let go of the follow, so
        :meth:`follow` on the same producer starts a new one. It is not
        called for an ending the builder chose: :meth:`unfollow`,
        :meth:`aclose`, or an ``"unfollow"`` answer from :meth:`on_refusal`.

        It is a notification: what the handler returns is ignored, and one
        that raises is logged. Registering again replaces the handler.
        """
        self._follow_ended_handler = handler
        return handler

    def on_dropped(self, handler: hooks.DroppedHandler) -> hooks.DroppedHandler:
        """Register ``handler`` to be told when a verified record is dropped
        before its handler ran::

            @app.on_dropped
            async def shed(envelope):
                await later.put(envelope)

        Verified records wait for their handlers in a queue per producer,
        ``queue_size`` long. When it is full the next record is dropped,
        so a slow handler cannot make the app grow without bound. The
        handler here gets that record's :class:`Envelope`: the record
        itself, verified, with who signed it and where it lives.

        It reports a loss and promises nothing more. Delivery is not made
        at-least-once by it: a record seen before is still skipped when
        ``dedupe`` is on. The follow waits while the handler runs, so keep
        it short: put the envelope somewhere and return.

        It is a notification: what the handler returns is ignored, and one
        that raises is logged. Registering again replaces the handler.
        """
        self._dropped_handler = handler
        return handler

    # --- producing ------------------------------------------------------------

    async def emit(self, collection: str, rkey: str, record: RecordLike) -> CommitEvent | None:
        """Write a record into this app's repo and broadcast it on the firehose.
        ``None`` means a concurrent writer on a shared head store already made
        exactly this change."""
        return await self.server.put_record(collection, rkey, record)

    async def admit(self, did: str, **grant_opts: Any) -> Any:
        """Let ``did`` reach this app's firehose (WireGuard grant + capability)."""
        if self.reconciler is None:
            raise ValueError("admit requires a reconciler")
        return await self.reconciler.grant(did, **grant_opts)

    async def evict(self, did: str, *, reason: str = "revoked") -> Any:
        """Cut ``did`` off — signed revocation + live WireGuard removal."""
        if self.reconciler is None:
            raise ValueError("evict requires a reconciler")
        return await self.reconciler.revoke(did, reason=reason)

    async def publish_schemas(self) -> list[dict[str, Any]]:
        """Publish a schema record for every ``advertise=True`` handler — and
        only those (per-lexicon opt-in, never publish-everything). Returns the
        emitted ``lexicon: 1`` docs so they can also be posted to a board.

        Each is written as atproto publishes a lexicon: a
        ``com.atproto.lexicon.schema`` record whose key is the lexicon's
        NSID, so publishing again replaces it."""
        published = []
        for nsid, reg in self._registrations.items():
            if not reg.advertise:
                continue
            doc = reg.lexicon_cls.to_lexicon_json()
            record = {**doc, "$type": "com.atproto.lexicon.schema"}
            await self.emit("com.atproto.lexicon.schema", nsid, record)
            published.append(doc)
        return published

    # --- private-response channels -----------------------------------------------

    def _interface(self) -> Any:
        """This app's WireGuard interface. Raises :class:`EnforcementError`
        when it was given none: a private channel is reached through a real
        interface, and a made-up one would attest to a key nobody can reach."""
        if self._wg_interface is None:
            raise EnforcementError(
                "this app has no WireGuard interface: pass wg_interface to PeerApp"
            )
        return self._wg_interface

    def wg_public_key(self) -> str:
        """The public key of this app's WireGuard interface: the one key
        every private channel it opens is reached through (ADR 0012).

        It is what the interface says. Raises :class:`EnforcementError`
        when the app has no interface.
        """
        key: str = self._interface().public_key()
        return key

    async def open_private_channel(
        self,
        issuer_did: str,
        *,
        issuer_wg_public_key: str | None = None,
        endpoint_host: str | None = None,
        ttl: float = 600.0,
        pq_tunnel: bool = True,
    ) -> PrivateChannel:
        """Spin an ephemeral ``did:key`` reply repo that admits only ``issuer_did``.

        Mints a fresh signing key + in-memory repo, registers it gated with
        ``ttl``, and admits the issuer **by public key** into the *channel*
        repo so the doorman lets exactly that one peer read it. The channel
        is reached through this host's own WireGuard interface (ADR 0012):
        what the attestation points at is that interface's key, and the
        channel is told apart by its DID. ``issuer_wg_public_key`` is the
        documentless requester's key (from its want ad / self-attestation).
        A ``did:web`` issuer is admitted by resolving its document instead
        (omit the key).

        The channel is served only over the post-quantum tunnel, as in
        :meth:`PeerServer.register`, and :meth:`follow_attested` reads it
        that way by itself. With ``pq_tunnel=False`` it is not, and the issuer
        follows it with a source told so: ``follow_attested(...,
        source=WebSocketFrameSource(..., pq_tunnel=False))``.

        Raises :class:`EnforcementError`, before anything is made, when the
        app was given no WireGuard interface: pass ``wg_interface`` to
        :class:`PeerApp`.
        """
        wg_public = self.wg_public_key()
        signing_key = generate_keypair()
        ephemeral_did = encode_did_key(signing_key.public_key())
        repo = await Repo.create(ephemeral_did, signing_key)
        handle = await self.server.register(repo, public=False, ttl=ttl, pq_tunnel=pq_tunnel)

        recon = WireGuardReconciler(handle, self._interface(), self._channel_resolver())
        if issuer_did.startswith("did:key:"):
            if issuer_wg_public_key is None:
                raise ValueError(
                    "a did:key issuer must be admitted by public key: pass issuer_wg_public_key"
                )
            _, granted = await recon.grant(issuer_did, wg_public_key=issuer_wg_public_key)
        else:
            # resolve the doc
            _, granted = await recon.grant(issuer_did)
        self._hold_channel_peer(ephemeral_did, granted.wg_public_key, ttl)

        expires_at = _iso(datetime.now(UTC) + timedelta(seconds=ttl))
        channel = PrivateChannel(
            handle=handle,
            did=ephemeral_did,
            wg_public_key=wg_public,
            endpoint_host=endpoint_host,
            expires_at=expires_at,
            issuer_did=issuer_did,
            _release=lambda: self._let_go_channel(ephemeral_did),
        )
        return channel

    def _hold_channel_peer(self, channel_did: str, key: str | None, ttl: float) -> None:
        """Keep an open channel's counterpart on the interface. The
        capability that explains its key is in the channel's repo, not this
        app's, so the app's reconciler would take the key off on its next
        pass: it is pinned for as long as the channel is open."""
        if key is None:
            return
        if self.reconciler is not None and key not in self.reconciler.pinned_pubkeys:
            self.reconciler.pinned_pubkeys.add(key)
            self._channel_pins.add(key)
        # the host stops serving the channel at its TTL: the hold ends with it
        timer = asyncio.get_running_loop().call_later(ttl, self._end_channel_hold, channel_did)
        self._channels[channel_did] = (key, timer)

    def _end_channel_hold(self, channel_did: str) -> str | None:
        """The channel is over: stop pinning its counterpart's key, unless
        another open channel or an attested follow is on the same key.
        Returns the key when nothing of this app's holds it any more."""
        held = self._channels.pop(channel_did, None)
        if held is None:
            return None
        key, timer = held
        timer.cancel()
        if any(other[0] == key for other in self._channels.values()):
            return None
        if key in self._channel_pins:
            self._channel_pins.discard(key)
            if any(followed[0] == key for followed in self._attested.values()):
                # the follow of that peer needs the pin now
                self._attested_pins.add(key)
                return None
            if self.reconciler is not None:
                self.reconciler.pinned_pubkeys.discard(key)
        return key

    async def _let_go_channel(self, channel_did: str) -> None:
        """A channel was closed: its counterpart's key comes off the
        interface, unless something else still explains it."""
        key = self._end_channel_hold(channel_did)
        if key is None or any(followed[0] == key for followed in self._attested.values()):
            return
        if self.reconciler is not None:
            await self.reconciler._forget_peer(key)

    async def attest(
        self, channel: PrivateChannel, context_id: str, *, to: str | None = None
    ) -> Attestation:
        """Publish a signed :class:`Attestation` pointing at ``channel``.

        Built and signed by this app's **stable** DID (its commit signature is
        the anti-spoof binding), it is emitted on the app's public firehose. If
        ``to`` (a board push-intake URL) is given, the same signed record is
        also pushed there — how a fully **private** service (no reachable public
        firehose) answers a board want ad. Returns the attestation.
        """
        from fastatp.tid import generate_tid

        attestation = build_attestation(
            context_id=context_id,
            ephemeral_did=channel.did,
            wg_public_key=channel.wg_public_key,
            expires_at=channel.expires_at,
            host=channel.endpoint_host,
        )
        rkey = generate_tid()
        await self.emit(Attestation.nsid, rkey, attestation)
        if to is not None:
            await push_proof(to, self.server.repo.prove(Attestation.nsid, rkey))
        return attestation

    async def reply_private(
        self,
        ctx: Envelope,
        record: RecordLike,
        *,
        ttl: float = 600.0,
        to: str | None = None,
        self_attestation_timeout: float = 2.0,
        pq_tunnel: bool = True,
    ) -> PrivateChannel:
        """Answer a request privately in one call.

        Spins an ephemeral channel that admits **only** ``ctx``'s issuer (by the
        WG coordinates in the requester's self-attestation, discovered from the
        cache), writes ``record`` into it, and publishes a signed attestation
        binding the reply channel to ``ctx.context_id``. The developer never
        touches ``did:key``, WireGuard, or attestations.

        ``to`` is an optional board push-intake URL: a fully private service
        (no reachable public firehose) pushes its engagement attestation to the
        board the requester is watching. ``pq_tunnel`` is
        :meth:`open_private_channel`'s. Returns the live channel.

        Raises :class:`EnforcementError`, before anything else, when the app
        was given no WireGuard interface.
        """
        from fastatp.tid import generate_tid

        self._interface()
        if ctx.context_id is None:
            raise ValueError("reply_private needs a request carrying a context_id to correlate on")
        self_att = self._find_attestation(ctx.context_id, issuer_did=ctx.issuer_did)
        if self_att is None and self_attestation_timeout > 0:
            # the self-attestation is often pushed alongside the request; give it
            # a moment to land rather than depending on cross-record arrival order
            with contextlib.suppress(TimeoutError):
                self_att = await self._await_attestation(
                    ctx.context_id, issuer_did=ctx.issuer_did, timeout=self_attestation_timeout
                )
        if self_att is None:
            raise ValueError(
                f"no self-attestation from {ctx.issuer_did!r} for context "
                f"{ctx.context_id!r}: the requester must publish its channel coordinates "
                "(WG key + reachability) before it can be admitted by key"
            )
        info = self_att.peer_info()
        channel = await self.open_private_channel(
            ctx.issuer_did,
            issuer_wg_public_key=info.public_key,
            endpoint_host=self._channel_endpoint,
            ttl=ttl,
            pq_tunnel=pq_tunnel,
        )
        collection = type(record).nsid if isinstance(record, Lexicon) else record["$type"]
        await channel.put_record(collection, generate_tid(), record)
        await self.attest(channel, ctx.context_id, to=to)
        return channel

    async def follow_attested(
        self,
        attestation: Attestation,
        *,
        firehose_url: str | None = None,
        source: FrameSource | None = None,
        start_cursor: int | None = 0,
    ) -> str:
        """Reach the channel an :class:`Attestation` points at, and follow it.

        Adds the channel's host as a WireGuard peer **by public key** (from
        the attestation) so it is reachable, sets where that peer is sent to
        when the attestation says and the peer is new here, then subscribes
        to the channel's firehose at the host's overlay address (routed by
        ``?did=``). ``firehose_url`` is for a host that serves somewhere
        else than port 80 of that address. The attestation was already
        verified against the poster's DID when it was received; here we only
        refuse an expired one (consumer-advisory TTL). Returns the
        ephemeral DID now being followed.

        The peer is on the interface for as long as the follow lasts. When
        it ends (``unfollow``, ``aclose``, or the firehose ending) the key
        comes off again, unless a live capability in this app's repo names
        it or it was pinned already. The expiry is asked once, here: a
        follow that is open when it passes stays open.

        Raises :class:`EnforcementError`, before anything else, when the app
        was given no WireGuard interface.
        """
        from fastatp.server.peer_server import FIREHOSE_PATH

        interface = self._interface()
        if attestation.is_expired():
            raise ValueError(f"attestation for {attestation.context_id!r} has expired")
        info = attestation.peer_info()

        # everything that can be refused is, before the interface changes
        if source is None:
            url = firehose_url
            if url is None:
                # the host's address inside the tunnel, which its key derives:
                # the attestation's endpoint is where WireGuard sends, not HTTP
                url = f"ws://[{info.tunnel_ip}]{FIREHOSE_PATH}"
            sep = "&" if "?" in url else "?"
            firehose_url = f"{url}{sep}did={attestation.ephemeral_did}"

        # already followed: nothing opens, so nothing changes
        if attestation.ephemeral_did in self._followed:
            return attestation.ephemeral_did

        # what the interface held for this key before, if anything
        before = interface.peers().get(info.public_key)
        interface.add_peer(info.public_key, info.allowed_ips)  # reachability
        # this side sends the first packet, so it needs somewhere to send it.
        # Only for a peer this call added: one that was here keeps the
        # address it had, whatever a record says about its key
        if before is None and info.endpoint:
            try:
                interface.set_endpoint(info.public_key, info.endpoint)
            except BaseException:
                interface.remove_peer(info.public_key)
                raise
        # no capability in this app's repo explains the channel's peer, so a
        # reconcile would take it off again: it is kept while the follow lasts
        pinned = self.reconciler is not None and (
            info.public_key not in self.reconciler.pinned_pubkeys
        )
        if pinned:
            self.reconciler.pinned_pubkeys.add(info.public_key)
            self._attested_pins.add(info.public_key)
        was = self._attested.get(attestation.ephemeral_did)
        self._attested[attestation.ephemeral_did] = (info.public_key, before is None)
        try:
            await self.follow(
                attestation.ephemeral_did,
                source=source,
                firehose_url=firehose_url,
                start_cursor=start_cursor,
            )
        except BaseException:
            # a follow that did not open leaves the interface as it was
            if was is None:
                del self._attested[attestation.ephemeral_did]
            else:
                self._attested[attestation.ephemeral_did] = was
            if pinned:
                self.reconciler.pinned_pubkeys.discard(info.public_key)
                self._attested_pins.discard(info.public_key)
            if before is None:
                interface.remove_peer(info.public_key)
            else:
                interface.add_peer(info.public_key, before)
            raise
        return attestation.ephemeral_did

    def _cache_attestation(self, issuer_did: str, attestation: Attestation) -> None:
        bucket = self._attestations.setdefault(attestation.context_id, [])
        self._attestations.move_to_end(attestation.context_id)
        # replace an existing entry from the same issuer (freshest wins)
        bucket[:] = [e for e in bucket if e[0] != issuer_did]
        bucket.append((issuer_did, attestation))
        while len(self._attestations) > _ATTEST_CACHE_MAX:
            self._attestations.popitem(last=False)
        # wake a call(private=True) waiting on this engagement
        waiter = self._attestation_waiters.get((attestation.context_id, issuer_did))
        if waiter is not None and not waiter.done():
            waiter.set_result(attestation)

    async def _await_attestation(
        self, context_id: str, *, issuer_did: str, timeout: float | None
    ) -> Attestation:
        existing = self._find_attestation(context_id, issuer_did=issuer_did)
        if existing is not None:
            return existing
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Attestation] = loop.create_future()
        self._attestation_waiters[(context_id, issuer_did)] = future
        try:
            return await asyncio.wait_for(future, timeout)
        finally:
            self._attestation_waiters.pop((context_id, issuer_did), None)

    def _find_attestation(
        self, context_id: str, *, issuer_did: str | None = None, now: datetime | None = None
    ) -> Attestation | None:
        """Newest unexpired attestation for ``context_id`` (optionally from a
        specific issuer). Discovery for both reply_private and call(private)."""
        moment = now or datetime.now(UTC)
        for cached_issuer, att in reversed(self._attestations.get(context_id, [])):
            if issuer_did is not None and cached_issuer != issuer_did:
                continue
            if att.is_expired(moment):
                continue
            return att
        return None

    async def _firehose_of(self, producer_did: str) -> str:
        """Where ``producer_did``'s repo is followed, from its DID alone: the
        firehose its document's ``#atproto_pds`` service points to, the
        document read with this app's resolver (a strict one checks it
        against its chain first)."""

        from fastatp.did.document import DIDDocument

        document = await self._channel_resolver()(producer_did)
        if isinstance(document, DIDDocument):
            document = document._served_json()
        url = (
            _core.resolve_firehose_url(document, producer_did, list(self.plain_http_hosts))
            if document
            else None
        )
        if url is None:
            raise ValueError(
                f"{producer_did}'s DID document names no repo host this app follows "
                "(no #atproto_pds service, or plain http on a host not in "
                "plain_http_hosts): give its firehose_url or a source"
            )
        return url

    def _channel_resolver(self) -> Any:
        if self.resolver is not None:
            return self.resolver
        from fastatp.did.resolver import default_resolver

        return default_resolver

    # --- push intake (opt-in; a board turns it on, a private peer never does) --

    def enable_push_intake(
        self, *, policy: PushPolicy | None = None, path: str = PUSH_INTAKE_PATH
    ) -> str:
        """Accept POSTed ``Repo.prove()`` proof slices at ``path``.

        This is how a documentless (``did:key``) peer that hosts nothing —
        e.g. a want-ad requester — posts a signed record to a public board: it
        pushes one proof instead of being subscribed-to. Each POST body is one
        proof slice; it is verified with ``Peer.verify`` (which short-circuits
        ``did:key`` with zero resolution) and then dispatched through the exact
        same Envelope + handler path as a firehose record. Off unless called —
        a private peer simply never enables it. Returns the route path.
        """
        from starlette.responses import JSONResponse, Response
        from starlette.routing import Route

        from fastatp.peer import Peer

        self._push_policy = policy
        self._push_verifier = Peer(resolver=self.resolver, accept_algorithms=self.accept_algorithms)

        async def route(request: Any) -> Any:
            body = await request.body()
            try:
                accepted = await self._ingest_pushed_proof(body)
            except (DIDNotFound, DIDResolutionTimeout) as e:
                # a stranger chose the address, so why it did not answer is for
                # this log: in the answer it would describe this network to them
                log.debug("a pushed proof was not checked: %s", e)
                message = "the signer's DID document could not be fetched"
                return JSONResponse({"error": "invalid", "message": message}, status_code=400)
            except FastATPError as e:
                return JSONResponse({"error": "invalid", "message": str(e)}, status_code=400)
            except _PushShed:
                # verified and admitted, and not handed on: say so, so the
                # pusher knows to try again
                return JSONResponse({"error": "overloaded"}, status_code=503)
            if not accepted:
                return JSONResponse({"error": "rejected"}, status_code=403)
            return Response(status_code=202)

        self.server.app.router.routes.append(Route(path, route, methods=["POST"]))
        return path

    async def _ingest_pushed_proof(self, proof: bytes) -> bool:
        """Verify a pushed proof and dispatch it; return False if policy rejects.

        Raises a ``FastATPError`` subclass (e.g. ``SignatureInvalid``) for an
        invalid/malformed proof — the route maps that to 400.
        """
        # the security gate (raises on a bad proof); it also says who signed
        # the proof and where in their repo the record sits
        verified = await self._push_verifier.verify_detailed(proof)
        record = verified.record
        issuer = verified.issuer_did
        record_cid = record.cid()
        # the key proved itself; if its type is on the way out, say so and
        # let the builder refuse it (ADR 0010)
        successor = _crypto._successor(verified.algorithm) if verified.algorithm else None
        if verified.algorithm is not None and successor is not None:
            seen = hooks.DeprecatedKey("pushed-proof", issuer, verified.algorithm, successor)
            hooks.report_deprecated_key(seen)
            if not await self._ask_deprecated_key(seen):
                return False
        if self._push_policy is not None and not self._push_policy(
            issuer, type(record).nsid, len(proof)
        ):
            return False

        collection, _, rkey = verified.path.partition("/")
        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        queued = await self._enqueue(
            issuer,
            Envelope(
                issuer_did=issuer,
                record_cid=record_cid,
                received_at=now,
                record=record,
                collection=collection,
                rkey=rkey,
                rev=verified.rev,
            ),
        )
        if not queued:
            raise _PushShed
        return True

    # --- following / ingestion --------------------------------------------------

    async def follow(
        self,
        producer_did: str,
        *,
        source: FrameSource | None = None,
        firehose_url: str | None = None,
        served_at: str | None = None,
        keep_trying: bool = False,
        start_cursor: int | None = None,
        newer_than: FollowStatus | None = None,
        saved_copy: bytes | None = None,
    ) -> None:
        """Subscribe to ``producer_did``'s firehose and dispatch its records.

        Returns once the subscription is established (subscribe-before-emit),
        so a caller can safely emit immediately after and not race the reply.
        Idempotent: following an already-followed producer is a no-op.

        A follow that begins holding nothing fetches the producer's repo as
        soon as the subscription is open, and hands the records it holds to
        the handlers, in the order of their paths, so one written before
        the follow began is not missed. Then it reads the stream. A
        ``start_cursor`` replays the stream from that event instead and
        fetches nothing first, and so does a ``source`` of your own, unless
        it says it starts at the live tail (:attr:`FrameSource.starts_live`).

        ``served_at`` is the origin the producer's repo is served at, such
        as ``http://100.64.0.5:8000``: an address you know, as a private
        repo's reader does, for a producer no document says where to find.
        It is your own word, so plain ``http`` is taken there on any host.
        Anything but an origin raises ``ValueError``. ``firehose_url`` is
        the whole address instead.

        With ``keep_trying`` the producer need not be there yet, so two
        machines can start in any order. This returns after the first try,
        and a producer that did not answer is tried again, after a second
        and then after waits that double up to about a minute, until it
        does or :meth:`unfollow` is called. :meth:`follow_health` says so
        meanwhile. Once connected it is a follow like any other: a producer
        that says it is done ends it. A ``source`` of your own decides this
        for itself (``WebSocketFrameSource(..., keep_trying=True)``), and
        an address that has to be read from the producer's DID document
        first still raises when the document cannot be had.

        With none of ``source``, ``firehose_url`` and ``served_at``, the
        producer is found from its DID alone: its DID document, read with
        this app's resolver (a strict one checks it against its chain
        first), names its repo host as an ``#atproto_pds`` service, and the follow reads the
        firehose there. A document that cannot be had raises the
        resolver's :class:`DIDError`; one that names no repo host (a
        ``did:key``) raises ``ValueError``: give its firehose then.

        ``newer_than`` refuses any state of the producer's repo older than
        it, from the first event on. A follow keeps what it holds in
        memory, so one begun after a restart holds nothing and would take
        the first state it is shown, however old: a signed commit stays
        validly signed for ever. Save :meth:`follow_status` while
        following (its ``rev``, and its ``data`` as text with
        ``data.encode()``), and give it back here as
        ``FollowStatus(rev, CID.decode(text))``. A state older than it is refused as
        stale and reaches the refusal handler like any other refusal; the
        very state it names is taken.

        The repo is still fetched and its records are handed to the
        handlers again: ``newer_than`` bounds how old a state can be, and
        keeps nothing. An application that must not act twice on a record
        keys what it did on the record's CID.

        ``saved_copy`` starts the follow from a copy of the repo saved
        earlier: what :meth:`MirrorView.export_car` wrote, with the
        :meth:`follow_status` saved beside it given as ``newer_than``
        (``seq`` included, to resume the stream where it was). The copy is
        checked as any copy is (the producer's signature over its commit,
        the tree against the commit), and must be the very state
        ``newer_than`` names: otherwise :class:`RepoError` is raised and
        nothing is followed. Checking it needs the producer's DID
        document, which a ``did:key`` carries in itself.

        Then the follow holds the copy from the start, in :meth:`mirror`
        and :meth:`follow_status`, whether the producer can be reached or
        not: if the source cannot open, the follow keeps the copy and the
        source keeps trying, and :meth:`follow_health` says so. The
        firehose is resumed from the saved seq without fetching the repo,
        anything older than the copy is refused, and the handlers hear
        only of records written after it. Where and how the copy is kept
        is the application's.

        A copy that cannot be checked yet, because the producer's DID
        document cannot be had, raises the resolver's :class:`DIDError`
        (``DIDNotFound``, ``DIDResolutionTimeout``), not ``RepoError``:
        keep it and try again. Keeping the copy through an unreachable
        producer is the source's part: a :class:`WebSocketFrameSource`
        that failed to open tries again as after a lost connection, and a
        source of your own that ends instead ends the follow, as any end
        of its stream does.
        """
        await self._follow(
            producer_did,
            source=source,
            firehose_url=firehose_url,
            served_at=served_at,
            keep_trying=keep_trying,
            start_cursor=start_cursor,
            newer_than=newer_than,
            saved_copy=saved_copy,
        )

    async def _follow(
        self,
        producer_did: str,
        *,
        source: FrameSource | None = None,
        firehose_url: str | None = None,
        served_at: str | None = None,
        keep_trying: bool = False,
        start_cursor: int | None = None,
        newer_than: FollowStatus | None = None,
        saved_copy: bytes | None = None,
    ) -> bool:
        """:meth:`follow`, answering whether this call began the follow:
        False when one was already running, or when another follow of the
        same producer got there while this one opened. A close that got
        there raises."""
        if sum(given is not None for given in (served_at, firehose_url, source)) > 1:
            raise ValueError("give one of served_at=, firehose_url= and source=")
        if served_at is not None:
            firehose_url = _core.resolve_firehose_at(served_at, producer_did)
            if firehose_url is None:
                raise ValueError(
                    f"served_at={served_at!r} is not an origin (https://host or http://host:port)"
                )
        if keep_trying and source is not None:
            raise ValueError("a source of your own decides whether it keeps trying")
        if producer_did in self._followed:
            return False
        if saved_copy is not None and newer_than is None:
            raise ValueError(
                "a saved copy is given with the follow_status saved beside it, as newer_than"
            )
        if source is None:
            if firehose_url is None:
                firehose_url = await self._firehose_of(producer_did)
            source = WebSocketFrameSource(firehose_url, start_cursor, keep_trying=keep_trying)
        mirror = RepoMirror(
            producer_did,
            resolver=self.resolver,
            accept_algorithms=self.accept_algorithms,
            # a saved copy is held instead, and is a floor of its own
            newer_than=newer_than if saved_copy is None else None,
        )
        # asked through the app at the time, so a handler registered after
        # the follow began still counts, and a saved copy is asked about
        mirror._on_deprecated_key = self._ask_deprecated_key
        if saved_copy is not None:
            assert newer_than is not None
            # checked before anything is opened, and the firehose resumes
            # after it
            await mirror.load_checkpoint(saved_copy)
            held = mirror.status
            if held is None or (held.rev, held.data) != (newer_than.rev, newer_than.data):
                raise RepoError(
                    f"the saved copy is at rev {held.rev if held else None}, "
                    f"not at {newer_than.rev} as its status says"
                )
            if newer_than.seq is not None:
                mirror.seq = newer_than.seq
                source.advance(newer_than.seq)
        try:
            await source.open()  # subscription live before we return
        except Exception as e:
            if saved_copy is None:
                raise
            # with a copy held, an unreachable producer is a follow that
            # waits for it: the source keeps trying, and says so
            log.warning(
                "peerapp: following %s from a saved copy: %s; trying again", producer_did, e
            )
        if self._closed or producer_did in self._followed:
            # a close, or another follow of the same producer, got there
            # while this one opened: this one is let go
            await source.close()
            if self._closed:
                raise RuntimeError("follow on a closed PeerApp")
            return False
        # a follow that holds nothing, on a stream that starts at the live
        # tail, fetches the repo first: what was written before it began
        # would otherwise wait for the producer's next write
        first_copy = saved_copy is None and getattr(source, "starts_live", False) is True
        task = asyncio.create_task(self._ingest(producer_did, source, mirror, first_copy))
        self._mirrors[producer_did] = mirror
        self._followed[producer_did] = (task, source)
        self._follow_over[producer_did] = asyncio.Event()
        self._copy_moved[producer_did] = asyncio.Event()
        return True

    def follow_status(self, producer_did: str) -> FollowStatus | None:
        """Where the follow of ``producer_did`` is: the commit its mirror
        holds, the seq of the last event taken in, and how many records it
        holds. None when the producer is not followed, or nothing of its
        repo has been adopted yet.

        Save ``rev`` and ``data.encode()`` (the tree root as text) to give
        a later follow as ``newer_than=FollowStatus(rev, CID.decode(text))``.
        """
        if producer_did not in self._followed:
            return None
        return self._mirrors[producer_did].status

    def follow_health(self, producer_did: str) -> SourceHealth | None:
        """What the source of the follow of ``producer_did`` says of its
        connection: connected since when, or lost since when, how many tries
        have failed and why the last one did. None when the producer is not
        followed, or its source keeps no health
        (:class:`WebSocketFrameSource` keeps one).

        :meth:`follow_status` says what is held, which is as true of a
        producer that has written nothing as of one that cannot be reached;
        this tells them apart. The source still keeps trying: what to do
        about a producer lost for long is the builder's.

        A follow that has ended, its source closed by the producer or by an
        error it could not get past, is no longer followed, so this answers
        None for it as for a producer never followed; :meth:`on_follow_ended`
        is where its end is told.
        """
        entry = self._followed.get(producer_did)
        return entry[1].health if entry is not None else None

    async def follow_health_changed(
        self, producer_did: str, seen: SourceHealth
    ) -> SourceHealth | None:
        """Wait until the health of the follow of ``producer_did`` is no
        longer ``seen``, and answer with what it is then, as
        :meth:`FrameSource.health_changed_from` does: a driver waits on this
        and on whatever else it waits for, with no timer to look again.
        None at once when the producer is not followed or its source keeps
        no health.

        A follow that ends, however it ends (unfollowed, the app closed, or
        an error it could not get past), reads ``"closed"``, whatever its
        source does on close, so a wait on it is woken; after that the
        follow is gone and this answers None.
        """
        entry = self._followed.get(producer_did)
        if entry is None:
            return None
        changed = asyncio.ensure_future(entry[1].health_changed_from(seen))
        over = asyncio.ensure_future(self._follow_over[producer_did].wait())
        try:
            await asyncio.wait({changed, over}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for waiting in (changed, over):
                waiting.cancel()
        if changed.done() and not changed.cancelled():
            return changed.result()
        return SourceHealth("closed")

    async def follow_changed(self, producer_did: str, since: str | None) -> str | None:
        """Wait until the copy the follow of ``producer_did`` holds is no
        longer at ``since``, the rev a driver last saw (None for a follow
        that held nothing yet), and answer with the rev it holds then: at
        once if it already differs, so a change between reading and
        waiting is never missed. A driver waits on this and on whatever
        else it waits for, with no timer to look again. A follow that holds
        nothing yet answers once it adopts a state, whatever ``since`` is.

        It is woken by every state the follow adopts, whatever brought it
        (an event, a ``#sync``, a checkpoint), and so by a record deleted
        as much as by one written, which no handler hears of. Compare
        :meth:`mirror`'s ``entries`` before and after to see what changed:
        a deleted record shows as absent.

        None at once when the producer is not followed, and when the
        follow ends, however it ends (unfollowed, the app closed, or an
        error it could not get past): a wait on it is woken.
        """
        if producer_did not in self._followed:
            return None
        # this follow's end, not that of one begun after it
        over = self._follow_over[producer_did]
        while True:
            if over.is_set():
                return None
            rev = self._mirrors[producer_did].rev
            # a follow that holds nothing yet has nothing to answer with,
            # whatever rev was seen before
            if rev is not None and rev != since:
                return rev
            moved = asyncio.ensure_future(self._copy_moved[producer_did].wait())
            ended = asyncio.ensure_future(over.wait())
            try:
                await asyncio.wait({moved, ended}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for waiting in (moved, ended):
                    waiting.cancel()

    def mirror(self, producer_did: str) -> MirrorView | None:
        """The verified copy of ``producer_did``'s repo this app keeps while
        it follows it: every record it holds (``entries``), each one
        (``get_record``), and where it is. None when the producer is not
        followed.

        It is the latest state the follow has verified, which is not always
        the producer's present one: a new follow may begin from an older
        valid copy, and ``follow(newer_than=)`` refuses one older than a
        state already held. Handlers are told of records created or
        updated, except those shed to ``on_dropped`` when the queue is full
        and a CID already seen; the copy is how a builder sees the rest,
        such as a record its owner deleted: keep ``dict(view.entries)``
        and compare it with ``entries`` later, which :meth:`follow_changed`
        says when to do. It is a live, read-only view:
        it shows each frame as soon as the follow has applied it, until the
        follow ends; a later follow of the same producer has a copy of its
        own, so ask ``mirror()`` again.
        """
        if producer_did not in self._followed:
            return None
        return MirrorView(self._mirrors[producer_did])

    async def speaks_for(self, writer: str, did: str) -> bool:
        """Whether ``writer`` speaks for ``did`` now: an unbroken chain of
        delegation records, each in its delegator's repo as this app holds
        it now, runs from ``did`` down to ``writer``. ``did`` speaks for itself.

        The repos read are the ones this app holds: those its server hosts
        and the copies of the producers it follows. A delegator whose repo
        it holds neither way breaks the chain, as a deleted record does. A
        delegation deleted from a hosted repo refuses its device at the next
        ask; one deleted from a followed repo, once the copy has the deleting
        commit, so a chain through a followed repo is as fresh as its follow.

        Acting on a request from a delegated device is one ``on`` and one
        ``if``; what a request means and what to write is the handler's::

            from fastatp.tid import generate_tid

            @app.on(Request)
            async def on_request(request: Request, mail: Envelope) -> None:
                if await app.speaks_for(mail.issuer_did, app.did):
                    note = Note(text=request.text, asked_by=mail.issuer_did)
                    await app.emit(Note.nsid, generate_tid(), note)
        """
        followed = self._followed
        mirrors = self._mirrors

        def held(issuer: str) -> Repo | RepoMirror | None:
            repo = self.server.hosted_repo(issuer)
            if repo is not None:
                return repo
            return mirrors[issuer] if issuer in followed else None

        return await walk_delegation_chain(writer, did, held) is not None

    async def unfollow(self, producer_did: str) -> None:
        entry = self._followed.pop(producer_did, None)
        if entry is None:
            return
        self._mirrors.pop(producer_did, None)
        self._over(producer_did)
        task, source = entry
        try:
            await _end(task)
        finally:  # the follow is already forgotten: nothing else would do this
            await source.close()
            await self._let_go_attested(producer_did)

    async def follow_delegates(self) -> None:
        """Follow every device this app delegates to, for as long as it does.

        A delegation record in this app's own repo (``issuer`` this app's
        DID, ``subject`` the device's) is what a device is added with, and
        deleting it is how it is removed. Once this is called, the app
        follows each device a live delegation names, and unfollows it when
        its delegation is deleted. Nothing else is needed to add or remove
        a device. Following decides only what the app hears: it grants
        nothing.

        Where a device is followed: at the origin its delegation names
        (``served_at``), when it names one, and otherwise at the firehose
        the device's DID document's ``#atproto_pds`` service points to. A
        ``did:key`` has no such service, so ``served_at`` is how one is
        followed. The record is this app's own, so plain ``http`` is taken
        there on any host; a delegation written again with a new
        ``served_at`` moves the follow.

        A device found nowhere is not followed: a ``did:key`` whose
        delegation names no origin, a ``served_at`` that is not an origin,
        or a document that names no repo host. A device
        that serves no repo pushes its records to the app instead
        (``enable_push_intake``). A delegation that expires
        without being deleted ends its follow at the next change too, and
        ``speaks_for``, not the follow, is what decides whether a device's
        request is acted on. A producer the builder followed itself is left
        to the builder.

        Returns once each device delegated to now has been tried. One that
        could not be followed (its document unread, its host unreachable) is
        tried again on its own, after a second and then after waits that
        double up to about a minute, for as long as its delegation lives:
        the app and its devices can start in any order. Why it was not
        followed is logged, the first time as a warning. Calling this again
        does nothing more; ``aclose`` stops it.
        """
        if self._closed:
            raise RuntimeError("follow_delegates on a closed PeerApp")
        if self._delegates is not None:
            return
        grants = self.server._grants
        since = grants.count
        first_tries: list[asyncio.Event] = []
        try:
            first_tries = await self._mind_delegates()
        except Exception:  # the watch below still starts, and looks again
            log.exception("following this app's delegates")
        if self._closed or self._delegates is not None:
            return

        async def keep() -> None:
            seen = since
            while True:
                seen = await grants.changed_from(seen)
                try:
                    await self._mind_delegates()
                except Exception:  # one bad look must not end the watch
                    log.exception("following this app's delegates")

        self._delegates = asyncio.create_task(keep())
        for tried in first_tries:
            await tried.wait()

    def _delegated_now(self) -> dict[str, str | None]:
        """Each device a live delegation of this app's names, with where the
        delegation says it is served."""
        from fastatp.authz.delegation import live_delegations

        live = live_delegations(self.server.repo, issuer=self.did)
        return {device: delegation.served_at for device, (_, delegation) in live.items()}

    async def _mind_delegates(self) -> list[asyncio.Event]:
        """Bring the follows in step with the delegations there are now:
        unfollow, and stop trying, the devices whose delegation is gone, and
        start trying those that are not followed. Each event is set once a
        device started here has been tried once."""
        me = self.did
        live = self._delegated_now()
        # tries that are over, or whose delegation is gone or moved. Each is
        # waited for, so none begins a follow after the look at them below
        for device, (at, tries) in list(self._trying.items()):
            if tries.done() or device not in live or live[device] != at:
                await _end(tries)
                self._trying.pop(device, None)
        # gone, or moved: a follow begun at an address its delegation no
        # longer names is ended, and begun again below at the new one
        gone = [d for d, at in self._delegated.items() if d not in live or live[d] != at]
        for device in sorted(gone):
            del self._delegated[device]
            await self.unfollow(device)
        first_tries: list[asyncio.Event] = []
        if self._closed:
            return first_tries
        for device in sorted(live):
            if device in self._followed or device in self._trying or device == me:
                continue
            tried = asyncio.Event()
            task = asyncio.create_task(self._keep_trying(device, live[device], tried))
            # also when it is cancelled before it began
            task.add_done_callback(lambda _task, tried=tried: tried.set())  # type: ignore[misc]
            self._trying[device] = (live[device], task)
            first_tries.append(tried)
        return first_tries

    async def _keep_trying(self, device: str, served_at: str | None, tried: asyncio.Event) -> None:
        """Try to follow a device this app delegates to until it is followed,
        or there is nowhere to follow it. ``tried`` is set after the first
        try."""
        for attempt in itertools.count():
            try:
                # a delegation that is deleted ends these tries; one that
                # expires changes nothing in the repo, so it is looked for here
                live = self._delegated_now()
                if device not in live or live[device] != served_at:
                    return
                await self._follow_delegate(device, served_at)
                return
            except Exception as exc:
                if self._closed:
                    return
                if attempt == 0:
                    log.warning(
                        "not following delegated %s: %s; trying again until it answers",
                        device,
                        exc,
                    )
                else:
                    log.debug("not following delegated %s yet: %s", device, exc)
            tried.set()
            await asyncio.sleep(_backoff(attempt, _LONGEST_DELEGATE_WAIT))

    async def _follow_delegate(self, device: str, served_at: str | None) -> None:
        """Try once to follow a device this app delegates to. Raising is a
        reason to try again; a device with nowhere to follow it is none."""

        from fastatp.did.document import DIDDocument

        if served_at is not None:
            # this app's own record says where: an address of its
            # operator's choosing, so plain HTTP is taken on any host
            url = _core.resolve_firehose_at(served_at, device)
            if url is None:
                log.warning(
                    "not following delegated %s: its delegation's served_at is not an origin",
                    device,
                )
                return
        elif device.startswith("did:key:"):
            # its document is derived from the key and names no repo
            # host: its delegation can say where, or it can push
            log.debug("not following delegated %s: a did:key names no repo host", device)
            return
        else:
            try:
                document = await self._channel_resolver()(device)
            except Exception as exc:
                raise RuntimeError(f"its DID document: {exc}") from exc
            if document is None:  # not there yet, as a resolver may also raise
                raise RuntimeError("its DID document was not found")
            if isinstance(document, DIDDocument):
                document = document._served_json()
            url = _core.resolve_firehose_url(document, device, list(self.plain_http_hosts))
            if url is None:
                log.info(
                    "not following delegated %s: its document names no repo host this app "
                    "follows (none, or plain http on a host not in plain_http_hosts)",
                    device,
                )
                return
        # claimed only when this try began it: a follow the builder began
        # meanwhile stays the builder's
        if await self._follow(device, firehose_url=url):
            self._delegated[device] = served_at

    async def _let_go_attested(self, producer_did: str) -> None:
        """The follow of ``producer_did`` is over: if it was an attested
        peer's, its key comes off the interface, unless something else
        still explains it."""
        held = self._attested.pop(producer_did, None)
        if held is None:
            return
        key, added = held
        if any(other[0] == key for other in self._attested.values()):
            return  # another follow is still on the same peer
        if any(channel[0] == key for channel in self._channels.values()):
            # an open channel's counterpart: the pin is the channel's now
            if key in self._attested_pins:
                self._attested_pins.discard(key)
                self._channel_pins.add(key)
            return
        if self.reconciler is None:
            if added:
                self._interface().remove_peer(key)
            return
        if key in self._attested_pins:
            self._attested_pins.discard(key)
            self.reconciler.pinned_pubkeys.discard(key)
        await self.reconciler._forget_peer(key)

    async def _ingest(
        self,
        producer_did: str,
        source: FrameSource,
        mirror: RepoMirror,
        first_copy: bool = False,
    ) -> None:
        # the subscription is already open when the repo is fetched, so
        # nothing written meanwhile is missed: the events the copy already
        # holds come first, and only tell the follow where the stream is
        overlap = first_copy

        def owed() -> bool:
            # the first fetch failed, as it does for a reader not let in yet
            # (a source written to the shape of one may have no health at all)
            tracked = getattr(source, "health", None) is not None
            return first_copy and tracked and mirror.status is None

        try:
            if first_copy:
                learned = await self._recover(producer_did, source, mirror)
                if learned is None:
                    return
                # a copy that was not adopted (refused as older than
                # newer_than, or not fetched) holds nothing to overlap
                overlap = mirror.status is not None
                await self._deliver(producer_did, learned)
            frames = _frames_and_reconnects(source, owed)
            async for frame in frames:
                if frame is None:
                    # connected again and holding nothing: ask for the repo
                    # again, or it would wait for the producer's next write
                    learned = await self._recover(producer_did, source, mirror)
                    if learned is None:
                        return
                    overlap = mirror.status is not None
                    await self._deliver(producer_did, learned)
                    continue
                try:
                    envelopes = await self._frame_to_envelopes(frame, mirror, source)
                    # only an event that moved the repo ends the overlap: an
                    # #identity, #account or #info between says nothing of it
                    if overlap and _kind_of(frame) in ("#commit", "#sync"):
                        overlap = False
                except _ResyncFailed as e:
                    answer = await self._ask_recovery_failed(producer_did, e.error, e.was)
                    if answer == "unfollow":
                        await self._let_go(producer_did, source)
                        return
                    if answer == "recover":
                        learned = await self._recover(producer_did, source, mirror, e.was)
                        if learned is None:
                            return
                        await self._deliver(producer_did, learned)
                    if mirror.seq is not None:
                        source.advance(mirror.seq)
                    continue
                except Exception as e:
                    # the event was refused, or the producer sent its own
                    # error in place of one (FutureCursor, ConsumerTooSlow).
                    # What happens next is the builder's to say (on_refusal);
                    # with no handler a gap or a producer's error is answered
                    # by refetching state, since every later commit would
                    # fail the same way, and anything else is dropped: a bad
                    # frame must not kill the loop
                    if overlap and isinstance(e, StaleEvent):
                        seq = _seq_of(frame)
                        if seq is not None and (mirror.seq is None or seq > mirror.seq):
                            mirror.seq = seq
                            source.advance(seq)
                        continue
                    kind = hooks.refusal_kind(e)
                    answer = await hooks.ask_refusal(
                        self._refusal_handlers.get(kind),
                        hooks.Refusal(kind, producer_did, e),
                    )
                    if kind == "producer-error":
                        log.warning("peerapp: %s sent %s; %s", producer_did, e, _NEXT[answer])
                    else:
                        log.warning(
                            "peerapp: refused an event from %s (%s: %s); %s",
                            producer_did,
                            kind,
                            e,
                            _NEXT[answer],
                        )
                    if answer == "recover" and kind == "producer-error" and owed():
                        # a refusal, and nothing held: the repo is asked for
                        # when the source is connected again
                        continue
                    if answer == "recover":
                        learned = await self._recover(producer_did, source, mirror)
                        if learned is None:
                            return
                        await self._deliver(producer_did, learned)
                    elif answer == "unfollow":
                        # this task is the follow: let go of it and end
                        await self._let_go(producer_did, source)
                        return
                    continue
                # resume point follows verification, not construction: a
                # reconnecting source replays from the last applied seq
                if mirror.seq is not None:
                    source.advance(mirror.seq)
                await self._deliver(producer_did, envelopes)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning("peerapp: ingest loop for %s ended: %s", producer_did, e)
            await self._follow_ended(source, hooks.FollowEnded(producer_did, "failed", e))
        else:
            log.warning("peerapp: %s closed its firehose; no longer following", producer_did)
            await self._follow_ended(source, hooks.FollowEnded(producer_did, "closed"))

    async def _deliver(self, producer_did: str, envelopes: list[Envelope]) -> None:
        """Queue verified records for their handlers."""
        # before the records go to their handlers, whichever way they came
        # (an event, a #sync, a checkpoint), even when there are none, as
        # after a deletion: every wait on the copy looks again
        moved = self._copy_moved.get(producer_did)
        if moved is not None:
            self._copy_moved[producer_did] = asyncio.Event()
            moved.set()
        for env in envelopes:
            await self._enqueue(producer_did, env)

    async def _let_go(self, producer_did: str, source: FrameSource) -> None:
        """Take a follow off the books from inside its own task."""
        if self._followed.pop(producer_did, None) is not None:
            self._mirrors.pop(producer_did, None)
            self._over(producer_did)
            await source.close()
            await self._let_go_attested(producer_did)

    def _over(self, producer_did: str) -> None:
        """Wake every wait on the health of the follow that just ended."""
        over = self._follow_over.pop(producer_did, None)
        if over is not None:
            over.set()
        self._copy_moved.pop(producer_did, None)

    async def _follow_ended(self, source: FrameSource, ended: hooks.FollowEnded) -> None:
        """A follow ended that nobody asked to end: forget it, so it can be
        followed again, and tell the builder."""
        entry = self._followed.get(ended.did)
        if entry is None or entry[1] is not source:
            return  # the builder let go of it first; that is not news
        del self._followed[ended.did]
        self._mirrors.pop(ended.did, None)
        self._over(ended.did)
        with contextlib.suppress(Exception):
            await source.close()
        await self._let_go_attested(ended.did)
        await hooks.tell(self._follow_ended_handler, "on_follow_ended", ended)

    async def _ask_deprecated_key(self, seen: hooks.DeprecatedKey) -> bool:
        return await hooks.ask_deprecated_key(self._deprecated_key_handlers.get(seen.where), seen)

    async def _recover(
        self,
        producer_did: str,
        source: FrameSource,
        mirror: RepoMirror,
        was: str | None = None,
    ) -> list[Envelope] | None:
        """State recovery: adopt a full checkpoint, then rejoin the live tail.
        Answers with the records the checkpoint brought that the mirror did
        not hold, for their handlers, in the order of their paths: a repo
        fetched whole says what it holds, not in what order it was written.
        None when the follow is over, because a handler said to unfollow.
        ``was`` is carried to :meth:`_ask_recovery_failed` on every try.

        Any events between the checkpoint fetch and the resubscribe are
        caught by the mirror's gap checks, which route back here — the loop
        converges because each pass adopts a strictly newer state.
        """
        # a failed fetch (HTTP error, malformed CAR) must degrade to
        # out-of-sync, never kill the ingest loop: with no handler the next
        # gap or #sync retriggers recovery
        before = set(mirror.entries.items())
        while True:
            try:
                car = await source.checkpoint(producer_did)
                if car is None:
                    raise RepoError("this frame source cannot fetch a checkpoint")
                await mirror.load_checkpoint(car)
            except Exception as e:
                answer = await self._ask_recovery_failed(producer_did, e, was)
                if answer == "recover":
                    continue
                if answer == "unfollow":
                    await self._let_go(producer_did, source)
                    return None
                return []
            if mirror.seq is not None:
                source.advance(mirror.seq)
            return self._learned_since(mirror, before)

    async def _ask_recovery_failed(
        self, producer_did: str, error: Exception, was: str | None
    ) -> str:
        """A recovery did not work: what next. ``was`` is the kind this
        failure had before ``"recovery-failed"`` existed: a handler for it
        goes on being asked until the builder registers one for the new
        kind (ADR 0006, decision 3)."""
        kind = "recovery-failed"
        handler = self._refusal_handlers.get(kind)
        if handler is None and was is not None:
            kind, handler = was, self._refusal_handlers.get(was)
            if handler is None:
                kind = "recovery-failed"
        answer = await hooks.ask_refusal(handler, hooks.Refusal(kind, producer_did, error))
        log.warning(
            "peerapp: recovery of %s failed (%s); %s",
            producer_did,
            error,
            _RECOVERY_NEXT[answer],
        )
        return answer

    async def _frame_to_envelopes(
        self, frame: bytes, mirror: RepoMirror, source: FrameSource
    ) -> list[Envelope]:
        header, body = decode_frame(frame)
        t = header.get("t")
        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        if t == "#commit":
            records = await mirror.apply_commit(body)
            out = []
            rev = mirror.rev  # the commit just applied: signed, not the frame's word
            for r in records:
                assert rev is not None  # a mirror that applied a commit holds it
                if r["action"] == "delete":
                    continue
                out.append(self._envelope(mirror.did, r["cid"], r["path"], r["record"], now, rev))
            return [e for e in out if e is not None]
        if t == "#sync":
            before = set(mirror.entries.items())
            await mirror.apply_sync(body)
            if mirror.resync_target is not None:
                # spec shape: #sync announced a state we don't hold; re-fetch
                try:
                    car = await source.checkpoint(mirror.did)
                    if car is not None:
                        await mirror.load_checkpoint(car)
                except Exception as e:
                    raise _ResyncFailed(e, hooks.refusal_kind(e)) from e
                if car is None:
                    raise _ResyncFailed(
                        RepoError("this frame source cannot fetch a checkpoint"), None
                    )
            return self._learned_since(mirror, before)
        if t == "#identity":
            # the producer's identity changed: drop any cached DID document so
            # the next verification re-resolves (pattern the #identity event
            # exists for; ties into WebResolver.invalidate)
            did = body.get("did")
            invalidate = getattr(self.resolver, "invalidate", None)
            if did and callable(invalidate):
                invalidate(did)
            return []
        return []  # #info, #account, and future frame types are non-dispatched

    def _learned_since(self, mirror: RepoMirror, before: set[tuple[str, CID]]) -> list[Envelope]:
        """The records the mirror holds now that it did not hold in
        ``before``, or held as another version: only those are news."""
        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        out = []
        rev = mirror.rev
        if rev is None:
            return []  # a mirror with no commit yet holds no records
        for path, cid in sorted(mirror.entries.items()):
            if (path, cid) in before:
                continue
            record_json = mirror.get_record(*path.split("/", 1))
            if record_json is not None:
                out.append(self._envelope(mirror.did, cid, path, record_json, now, rev))
        return [e for e in out if e is not None]

    def _envelope(
        self, issuer: str, cid: CID, path: str, record_json: dict[str, Any], now: str, rev: str
    ) -> Envelope | None:
        try:
            record = parse_record(record_json)
        except Exception:
            return None  # a $type this process has no Lexicon for -> ignore
        collection, _, rkey = path.partition("/")
        return Envelope(
            issuer_did=issuer,
            record_cid=cid,
            received_at=now,
            record=record,
            collection=collection,
            rkey=rkey,
            rev=rev,
        )

    # --- handler execution (decoupled from ingestion) --------------------------

    def _answer(self, env: Envelope) -> None:
        """Hand a verified record to the call waiting for it, if one is.

        Only the peer that was called answers: the same type and context
        from anyone else this app follows is not the reply. It is asked as
        the record arrives, before the handler queue and the de-duplication
        by CID, so neither a full queue nor another peer's record with the
        same content can cost a call its reply.
        """
        corr = env.context_id
        if corr is None:
            return
        waited = (type(env.record).nsid, corr)
        fut = self._waiters.get(waited)
        if fut is not None and not fut.done() and self._waiter_from.get(waited) == env.issuer_did:
            fut.set_result(env.record)

    def _wait_for(self, key: tuple[str, str], issuer_did: str) -> asyncio.Future[Lexicon]:
        """Put a call on the books: the reply ``key`` names, from
        ``issuer_did``. One call waits for a given reply at a time."""
        if key in self._waiters:
            raise ValueError(f"a call is already waiting for a {key[0]} that answers {key[1]!r}")
        future: asyncio.Future[Lexicon] = asyncio.get_running_loop().create_future()
        self._waiters[key] = future
        self._waiter_from[key] = issuer_did
        return future

    async def _enqueue(self, producer_did: str, env: Envelope) -> bool:
        """Queue a verified record for its handler. False when the queue was
        full and the record was shed."""
        self._answer(env)
        queue = self._queues.get(producer_did)
        if queue is None:
            queue = asyncio.Queue(maxsize=self._queue_size)
            self._queues[producer_did] = queue
            self._workers[producer_did] = asyncio.create_task(self._worker(producer_did, queue))
        try:
            queue.put_nowait(env)
        except asyncio.QueueFull:
            # bounded work queue: shed rather than grow without bound, and say so
            log.warning(
                "peerapp: handler queue for %s full; dropping %s %s",
                producer_did,
                env.collection,
                env.rkey,
            )
            await hooks.tell(self._dropped_handler, "on_dropped", env)
            return False
        return True

    async def _worker(self, producer_did: str, queue: asyncio.Queue[Envelope | None]) -> None:
        inflight: set[asyncio.Task[None]] = set()
        try:
            while True:
                env = await queue.get()
                if env is None:
                    break
                reg = self._registrations.get(type(env.record).nsid)
                if reg is not None and reg.ordered:
                    await self._dispatch(env, reg)  # serial: preserve commit order
                else:
                    # concurrent, but bounded for the handler's whole duration
                    task = asyncio.create_task(self._dispatch_bounded(env, reg))
                    inflight.add(task)
                    task.add_done_callback(inflight.discard)
        except asyncio.CancelledError:
            raise
        finally:
            for task in inflight:
                task.cancel()
            # await the cancellations so aclose() does not return while handler
            # tasks are still unwinding (and touching soon-torn-down resources)
            if inflight:
                await asyncio.gather(*inflight, return_exceptions=True)

    async def _dispatch_bounded(self, env: Envelope, reg: _Registration | None) -> None:
        async with self._semaphore:
            await self._dispatch(env, reg)

    async def _dispatch(self, env: Envelope, reg: _Registration | None) -> None:
        # de-dup redeliveries by record CID (in-memory, non-durable)
        if self._dedupe:
            key = bytes(env.record_cid)
            if key in self._seen:
                return
            self._seen[key] = None
            while len(self._seen) > self._dedupe_limit:
                self._seen.popitem(last=False)

        # the shipped Attestation is infra, not application: cache every inbound
        # one for private-path discovery, whether or not a handler exists (0015)
        if isinstance(env.record, Attestation):
            self._cache_attestation(env.issuer_did, env.record)

        if reg is None:
            return  # unknown $type for this app: ignored (waiter/cache may still have fired)
        try:
            await reg.handler(env.record, env)
        except Exception:
            log.exception("peerapp: handler for %s raised", type(env.record).nsid)

    # --- request/reply ---------------------------------------------------------

    async def call(
        self,
        peer_did: str,
        request: Lexicon,
        *,
        reply_type: type[Lexicon],
        correlation: str = "context_id",
        timeout: float | None = None,
        firehose_url: str | None = None,
        source: FrameSource | None = None,
        collection: str | None = None,
        rkey: str | None = None,
        private: bool = False,
        self_attestation: Attestation | None = None,
        push_url: str | None = None,
        channel_firehose_url: str | None = None,
        channel_source: FrameSource | None = None,
    ) -> Lexicon:
        """Emit ``request`` and await the first ``reply_type`` from ``peer_did``
        whose ``correlation`` field matches the request's.

        Not RPC-with-a-login: no connection is held; the reply is a durable
        signed record. Only ``peer_did``'s record answers (for a private
        call, the record in the channel it attested to): the same type and
        context from another peer this app follows is not the reply.
        ``timeout`` is a **local** give-up (raises
        ``asyncio.TimeoutError`` here, cancels nothing on the peer); a missing
        reply's *meaning* comes from the tool's published liveness contract,
        not this deadline. Subscribes to the peer BEFORE emitting so a fast
        reply is never missed.

        ``private=True`` runs the private-response path from the **same call
        site**: publish the request plus the requester's ``self_attestation``
        (its WG coordinates — so the service can admit it by key), discover the
        service's engagement attestation on ``peer_did``'s firehose, follow the
        ephemeral channel it points at, and return the private reply from
        there. The developer never touches ``did:key``, WireGuard, or
        attestations. ``push_url`` posts the request/self-attestation to a board
        (or the peer's push intake) when the requester hosts nothing.
        """
        from fastatp.tid import generate_tid

        corr_value = getattr(request, correlation, None)
        if corr_value is None:
            raise ValueError(f"request has no {correlation!r} field to correlate on")
        corr = str(corr_value)

        if private:
            self._interface()  # refused before the request is sent, not when the reply comes
            return await self._call_private(
                peer_did,
                request,
                reply_type=reply_type,
                corr=corr,
                timeout=timeout,
                firehose_url=firehose_url,
                source=source,
                collection=collection,
                rkey=rkey,
                self_attestation=self_attestation,
                push_url=push_url,
                channel_firehose_url=channel_firehose_url,
                channel_source=channel_source,
            )

        key = (reply_type.nsid, corr)

        # subscribe-before-emit: be following the peer before the request goes out
        await self.follow(peer_did, source=source, firehose_url=firehose_url)

        future = self._wait_for(key, peer_did)
        try:
            await self.emit(collection or request.nsid, rkey or generate_tid(), request)
            return await asyncio.wait_for(future, timeout)
        finally:
            self._waiters.pop(key, None)
            self._waiter_from.pop(key, None)

    async def _call_private(
        self,
        peer_did: str,
        request: Lexicon,
        *,
        reply_type: type[Lexicon],
        corr: str,
        timeout: float | None,
        firehose_url: str | None,
        source: FrameSource | None,
        collection: str | None,
        rkey: str | None,
        self_attestation: Attestation | None,
        push_url: str | None,
        channel_firehose_url: str | None,
        channel_source: FrameSource | None,
    ) -> Lexicon:
        from fastatp.tid import generate_tid

        if self_attestation is None:
            raise ValueError(
                "a private call needs self_attestation — the requester's WG coordinates, "
                "so the service can admit it by public key"
            )

        # be watching the service's public firehose before we announce ourselves
        await self.follow(peer_did, source=source, firehose_url=firehose_url)

        # publish the request + our self-attestation (emit locally so we can prove
        # them; push to the board/peer when we host no reachable firehose)
        req_rkey = rkey or generate_tid()
        await self.emit(collection or request.nsid, req_rkey, request)
        att_rkey = generate_tid()
        await self.emit(Attestation.nsid, att_rkey, self_attestation)
        if push_url is not None:
            await push_proof(push_url, self.server.repo.prove(collection or request.nsid, req_rkey))
            await push_proof(push_url, self.server.repo.prove(Attestation.nsid, att_rkey))

        # one shared deadline across BOTH waits (discover the engagement, then
        # await the reply): the caller's timeout is a single budget, not doubled
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout

        def _remaining() -> float | None:
            return None if deadline is None else max(0.0, deadline - loop.time())

        engagement = await self._await_attestation(corr, issuer_did=peer_did, timeout=_remaining())
        key = (reply_type.nsid, corr)
        # the private reply is the channel's: the repo the service's signed
        # attestation points at
        future = self._wait_for(key, engagement.ephemeral_did)
        try:
            await self.follow_attested(
                engagement, firehose_url=channel_firehose_url, source=channel_source
            )
            return await asyncio.wait_for(future, _remaining())
        finally:
            self._waiters.pop(key, None)
            self._waiter_from.pop(key, None)

    # --- lifecycle -------------------------------------------------------------

    async def aclose(self) -> None:
        self._closed = True
        if self._delegates is not None:
            await _end(self._delegates)
            self._delegates = None
        for _served_at, tries in list(self._trying.values()):
            await _end(tries)
        self._trying.clear()
        for did in list(self._followed):
            await self.unfollow(did)
        for queue in list(self._queues.values()):
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(None)  # sentinel: stop the worker
        for worker in list(self._workers.values()):
            await _end(worker)
        for fut in self._waiters.values():
            if not fut.done():
                fut.cancel()
        for att_fut in self._attestation_waiters.values():
            if not att_fut.done():
                att_fut.cancel()
        # no timer outlives the app; an open channel is the server's to end
        for _key, timer in self._channels.values():
            timer.cancel()


async def push_proof(
    url: str,
    proof: bytes,
    *,
    timeout: float = 10.0,
    connector: Callable[[str, int], Awaitable[socket.socket]] | None = None,
    pq_tunnel: bool | None = None,
) -> None:
    """Client side of push intake: POST a ``Repo.prove()`` slice to a board.

    The zero-infrastructure requester's one outbound write — a documentless
    ``did:key`` peer can post a signed want ad to a public board with just this
    (no hosted firehose). A non-2xx answer raises ``httpx.HTTPStatusError``;
    its ``response`` has the ``status_code`` and, in ``text``, the host's reason.

    At an ``http://`` address a WireGuard key derives, the proof goes over the
    post-quantum tunnel, as a private repo is read
    (:class:`WebSocketFrameSource`), and an app there that does not speak it
    is an ``httpx.ConnectError``. ``pq_tunnel`` says otherwise, either way, and
    ``connector`` opens the connection when the tunnel lives inside the
    program. Both are what :class:`WebSocketFrameSource` takes, so give a push
    what you give the source that reads from the same host.
    """
    import httpx

    sealed = _at_overlay_address(url) if pq_tunnel is None else pq_tunnel
    transport = _transport_over(_sealing(connector) if sealed else connector, secure=not sealed)
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.post(
            url,
            content=proof,
            headers={"content-type": "application/vnd.ipld.car"},
            timeout=timeout,
        )
        response.raise_for_status()
