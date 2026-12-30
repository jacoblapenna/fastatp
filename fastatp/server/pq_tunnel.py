"""The host's end of the post-quantum tunnel (ADR 0018): TLS 1.3 with a
post-quantum key exchange, inside the WireGuard tunnel, in front of uvicorn.

``PeerServer.run`` and ``PeerServer.serve`` use it already. It is here for a
program that runs uvicorn itself::

    from fastatp.server.pq_tunnel import pq_tunnel_http

    uvicorn.Config(server.app, http=pq_tunnel_http())

What the two ends agree on is the core's, one implementation for Python and
Rust (``rust/crates/fastatp-core/src/pq_tunnel.rs``). It proves nothing about who
is at the other end: WireGuard has done that already, so this is for use
inside a tunnel and nowhere else.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from typing import Any, cast

from fastatp import _core

__all__ = ["over_pq_tunnel", "pq_tunnel_http"]

log = logging.getLogger("fastatp.server")

#: where a request says it came over the post-quantum tunnel: a key of the
#: ASGI scope's ``state``, which the server writes and no request can
SEALED = "fastatp.pq_tunnel"

#: the first byte of a TLS connection, and of no HTTP request
_HANDSHAKE = 0x16


def over_pq_tunnel(scope: Mapping[str, Any]) -> bool:
    """Whether the request in ``scope`` came over the post-quantum tunnel."""
    state = scope.get("state")
    return isinstance(state, Mapping) and state.get(SEALED) is True


def pq_tunnel_http(http: Any = "auto") -> type[asyncio.Protocol]:
    """What lets a uvicorn you run yourself take readers over the
    post-quantum tunnel: ``uvicorn.Config(server.app,
    http=pq_tunnel_http())``. ``PeerServer.run`` and ``PeerServer.serve``
    do this already.

    Each connection speaks TLS or plain HTTP, as whoever connects chooses,
    so one port serves a public repo to anybody and a private one to the
    readers it asks this of. ``http`` is
    the ``http`` you would have given uvicorn. The key is made here and kept
    nowhere.
    """
    return cast("type[asyncio.Protocol]", _Front(http))


class _Front:
    """Makes the protocol of each connection. An object and not a class
    made here, because uvicorn pickles its config for the processes that
    ``reload`` and ``workers`` start; each of those makes a key of its own."""

    def __init__(self, http: Any) -> None:
        self._http = http
        self._host = _core.PqTunnelHost()
        self._speaks = http
        if isinstance(http, str):
            from uvicorn.config import HTTP_PROTOCOLS
            from uvicorn.importer import import_from_string

            self._speaks = import_from_string(HTTP_PROTOCOLS.get(http, http))

    def __reduce__(self) -> tuple[type[_Front], tuple[Any]]:
        return _Front, (self._http,)

    def __call__(self, **made_with: Any) -> _Sealing:
        return _Sealing(self._speaks, self._host, made_with)


class _Sealing(asyncio.Protocol):
    """A connection that becomes TLS if its first byte says so, in front of
    uvicorn's own protocol, which is made once that is known."""

    def __init__(self, speaks: Any, host: _core.PqTunnelHost, made_with: dict[str, Any]) -> None:
        self.speaks = speaks
        self.host = host
        self._made_with = made_with
        # uvicorn closes what is in here when it stops, and waits for it
        self._open: set[Any] = made_with["server_state"].connections
        self._transport: asyncio.Transport | None = None
        self._session: _core.PqTunnelSession | None = None
        self.inner: Any = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        # not asked whether it is an asyncio.Transport: uvloop's is not one
        self._transport = cast("asyncio.Transport", transport)
        self._open.add(self)

    def shutdown(self) -> None:
        """uvicorn calls this as it stops: nothing was asked here yet."""
        if self._transport is not None:
            self._transport.close()

    def data_received(self, data: bytes) -> None:
        transport = self._transport
        assert transport is not None
        if self._session is None:
            if data[0] != _HANDSHAKE:
                self._open.discard(self)
                plain = self.speaks(**self._made_with)
                transport.set_protocol(plain)
                plain.connection_made(transport)
                plain.data_received(data)
                return
            self._session = _core.PqTunnelSession(self.host)
        session = self._session
        try:
            # Python 3.11's event loop on Windows gives a bytearray
            said = session.receive(bytes(data))
        except ConnectionError as e:
            if self.inner is None:
                log.debug("a reader did not agree on the post-quantum tunnel: %s", e)
            transport.write(session.outgoing())  # which says why
            transport.close()
            return
        if wire := session.outgoing():
            transport.write(wire)
        if self.inner is None and session.agreed:
            self._open.discard(self)
            state = {**(self._made_with.get("app_state") or {}), SEALED: True}
            self.inner = self.speaks(**{**self._made_with, "app_state": state})
            self.inner.connection_made(_SealedTransport(self, transport, session))
        if said:
            self.inner.data_received(said)
        if session.ended:
            self.eof_received()
            transport.close()

    def eof_received(self) -> None:
        if self.inner is not None:
            self.inner.eof_received()

    def connection_lost(self, exc: Exception | None) -> None:
        self._open.discard(self)
        if self.inner is not None:
            self.inner.connection_lost(exc)

    def pause_writing(self) -> None:
        if self.inner is not None:
            self.inner.pause_writing()

    def resume_writing(self) -> None:
        if self.inner is not None:
            self.inner.resume_writing()


class _SealedTransport(asyncio.Transport):
    """What uvicorn writes to: ``carrier``, with everything said on it
    sealed first."""

    def __init__(
        self, sealing: _Sealing, carrier: asyncio.Transport, session: _core.PqTunnelSession
    ) -> None:
        super().__init__()
        self._sealing = sealing
        self._carrier = carrier
        self._session = session

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if data and not self._carrier.is_closing():
            self._session.send(bytes(data))
            self._carrier.write(self._session.outgoing())

    def can_write_eof(self) -> bool:
        return False

    def close(self) -> None:
        if not self._carrier.is_closing():
            self._session.finish()
            self._carrier.write(self._session.outgoing())
            self._carrier.close()

    def abort(self) -> None:
        self._carrier.abort()

    def is_closing(self) -> bool:
        return self._carrier.is_closing()

    # uvicorn hands a WebSocket's connection to another protocol
    def set_protocol(self, protocol: asyncio.BaseProtocol) -> None:
        self._sealing.inner = protocol

    def get_protocol(self) -> asyncio.BaseProtocol:
        protocol: asyncio.BaseProtocol = self._sealing.inner
        return protocol

    def is_reading(self) -> bool:
        return self._carrier.is_reading()

    def pause_reading(self) -> None:
        self._carrier.pause_reading()

    def resume_reading(self) -> None:
        self._carrier.resume_reading()

    def get_write_buffer_size(self) -> int:
        return self._carrier.get_write_buffer_size()

    def get_write_buffer_limits(self) -> tuple[int, int]:
        return self._carrier.get_write_buffer_limits()

    def set_write_buffer_limits(self, high: int | None = None, low: int | None = None) -> None:
        self._carrier.set_write_buffer_limits(high, low)

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return self._carrier.get_extra_info(name, default)
