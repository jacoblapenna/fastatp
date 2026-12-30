"""The reader's end of the post-quantum tunnel (ADR 0018), for a program
that reads a private repo with ``httpx`` or ``websockets`` of its own::

    from fastatp.pq_tunnel import pq_tunnel_connect, pq_tunnel_transport

    http = httpx.AsyncClient(transport=pq_tunnel_transport())
    ws = await websockets.connect(url, sock=await pq_tunnel_connect(host, 80))

A :class:`~fastatp.peerapp.PeerApp` and a
:class:`~fastatp.peerapp.WebSocketFrameSource` need none of this: they use it
already at an address inside the tunnel. ``fastatp.server.pq_tunnel`` is the
host's end.

It proves nothing about who is at the other end. WireGuard has done that
already, so this is for an address inside a tunnel and nowhere else.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable

import h11
import httpx

from fastatp import _sealed

__all__ = ["pq_tunnel_connect", "pq_tunnel_transport"]

_CHUNK = 65536


async def pq_tunnel_connect(host: str, port: int) -> socket.socket:
    """Connect to ``host`` (an IPv6 address without brackets) and agree on
    the post-quantum tunnel: a socket to speak plain HTTP over, such as
    ``websockets.connect(url, sock=...)`` takes. ``ConnectionError`` when
    the host does not speak it."""
    return await _sealed.seal(await _sealed.dial(host, port))


def pq_tunnel_transport() -> httpx.AsyncBaseTransport:
    """What makes an ``httpx.AsyncClient`` send every request over the
    post-quantum tunnel: ``httpx.AsyncClient(transport=pq_tunnel_transport())``.
    The addresses are ``http://`` ones. A host that does not speak it is an
    ``httpx.ConnectError``, and is never asked some weaker way."""
    return _Dialed(pq_tunnel_connect, secure=False)


class _Dialed(httpx.AsyncBaseTransport):
    """Sends each request over a connection of its own that ``connector``
    opens, speaking TLS over it for ``https`` unless ``secure`` is False,
    when the connection is private already and ``https`` is refused."""

    def __init__(
        self, connector: Callable[[str, int], Awaitable[socket.socket]], *, secure: bool = True
    ) -> None:
        self._connector = connector
        self._secure = secure

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if url.scheme not in ("http", "https"):
            raise httpx.UnsupportedProtocol(
                f"a request is made to an http:// or https:// address, not {url.scheme}://",
                request=request,
            )
        secure = url.scheme == "https"
        if secure and not self._secure:
            raise httpx.UnsupportedProtocol(
                "the post-quantum tunnel is TLS already, inside WireGuard: read it at an "
                "http:// address",
                request=request,
            )
        limits = request.extensions.get("timeout", {})
        try:
            async with asyncio.timeout(limits.get("connect")):
                port = url.port if url.port is not None else (443 if secure else 80)
                sock = await self._connector(url.host, port)
                reader, writer = await asyncio.open_connection(
                    sock=sock,
                    ssl=ssl.create_default_context() if secure else None,
                    server_hostname=url.host if secure else None,
                )
        except TimeoutError as e:
            raise httpx.ConnectTimeout(str(e), request=request) from e
        except OSError as e:
            raise httpx.ConnectError(str(e), request=request) from e
        answer = _Answer(request, reader, writer, limits)
        try:
            return await answer.head()
        except BaseException:
            await answer.aclose()
            raise


class _Answer(httpx.AsyncByteStream):
    """One request over one connection, and the body that comes back."""

    def __init__(
        self,
        request: httpx.Request,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        limits: dict[str, float | None],
    ) -> None:
        self._request = request
        self._reader = reader
        self._writer = writer
        self._limits = limits
        self._conn = h11.Connection(our_role=h11.CLIENT)

    async def head(self) -> httpx.Response:
        request = self._request
        asked = h11.Request(
            method=request.method, target=request.url.raw_path, headers=request.headers.raw
        )
        assert isinstance(request.stream, httpx.AsyncByteStream)
        try:
            self._writer.write(self._conn.send(asked) or b"")
            async for chunk in request.stream:
                self._writer.write(self._conn.send(h11.Data(data=chunk)) or b"")
                await self._sent()
            self._writer.write(self._conn.send(h11.EndOfMessage()) or b"")
            await self._sent()
        except TimeoutError as e:
            raise httpx.WriteTimeout(str(e), request=request) from e
        except OSError as e:
            raise httpx.WriteError(str(e), request=request) from e
        while not isinstance(event := await self._event(), h11.Response):
            if isinstance(event, h11.ConnectionClosed):
                raise httpx.RemoteProtocolError("closed without an answer", request=request)
        return httpx.Response(event.status_code, headers=event.headers.raw_items(), stream=self)

    async def _sent(self) -> None:
        async with asyncio.timeout(self._limits.get("write")):
            await self._writer.drain()

    async def _event(self) -> object:
        try:
            while (event := self._conn.next_event()) is h11.NEED_DATA:
                async with asyncio.timeout(self._limits.get("read")):
                    self._conn.receive_data(await self._reader.read(_CHUNK))
        except h11.RemoteProtocolError as e:
            raise httpx.RemoteProtocolError(str(e), request=self._request) from e
        except TimeoutError as e:
            raise httpx.ReadTimeout(str(e), request=self._request) from e
        except OSError as e:
            raise httpx.ReadError(str(e), request=self._request) from e
        return event

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while isinstance(event := await self._event(), h11.Data):
            yield bytes(event.data)

    async def aclose(self) -> None:
        self._writer.close()
        with contextlib.suppress(Exception):
            await self._writer.wait_closed()
