"""The post-quantum tunnel (ADR 0018) over asyncio: TLS 1.3 with a
post-quantum key exchange, inside the WireGuard tunnel.

What the two ends agree on is the core's, one implementation for Python and
Rust (``rust/crates/fastatp-core/src/pq_tunnel.rs``). This moves its bytes over a
socket for the reader; ``fastatp.server.pq_tunnel`` is the host's end.

It proves nothing about who is at the other end. WireGuard has done that
already, so this is for use inside a tunnel and nowhere else.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket

from fastatp import _core

log = logging.getLogger("fastatp.peerapp")

_CHUNK = 65536

#: a task nobody holds can be collected while it runs
_carrying: set[asyncio.Task[None]] = set()


async def dial(host: str, port: int) -> socket.socket:
    """A connection through the operating system's network."""
    loop = asyncio.get_running_loop()
    found = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    failed: OSError = OSError(f"{host} has no address")
    for family, kind, proto, _name, address in found:
        try:
            sock = socket.socket(family, kind, proto)
        except OSError as e:  # a family this machine does not have
            failed = e
            continue
        try:
            sock.setblocking(False)
            await loop.sock_connect(sock, address)
            return sock
        except OSError as e:
            sock.close()
            failed = e
        except BaseException:
            sock.close()
            raise
    raise failed


async def seal(sock: socket.socket) -> socket.socket:
    """Agree on the post-quantum tunnel over ``sock``, and return a socket
    that speaks through it. ``ConnectionError`` when the other end does not.
    ``sock`` is this function's from here on."""
    loop = asyncio.get_running_loop()
    try:
        sock.setblocking(False)
        with contextlib.suppress(OSError):  # not TCP: a pipe a builder made
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        session = _core.PqTunnelSession()
        await loop.sock_sendall(sock, session.outgoing())
        heard = b""
        while not session.agreed:
            wire = await loop.sock_recv(sock, _CHUNK)
            if not wire:
                raise ConnectionError(_core.pq_tunnel_not_spoken())
            try:
                heard += session.receive(wire)
            finally:  # what it says when it refuses, too
                await loop.sock_sendall(sock, session.outgoing())
        ours, theirs = socket.socketpair()
    except BaseException:
        sock.close()
        raise
    ours.setblocking(False)
    theirs.setblocking(False)
    task = asyncio.create_task(_carry(session, sock, ours, heard))
    _carrying.add(task)
    task.add_done_callback(_carrying.discard)
    return theirs


async def _carry(
    session: _core.PqTunnelSession, sock: socket.socket, ours: socket.socket, heard: bytes
) -> None:
    """Carry both ways between the tunnel and ``ours`` until either ends."""
    loop = asyncio.get_running_loop()

    async def say() -> None:
        while said := await loop.sock_recv(ours, _CHUNK):
            session.send(said)
            await loop.sock_sendall(sock, session.outgoing())
        session.finish()
        async with asyncio.timeout(5):  # nobody waits for this goodbye
            await loop.sock_sendall(sock, session.outgoing())

    async def hear() -> None:
        await loop.sock_sendall(ours, heard)
        while not session.ended and (wire := await loop.sock_recv(sock, _CHUNK)):
            await loop.sock_sendall(ours, session.receive(wire))

    ways = [asyncio.create_task(say()), asyncio.create_task(hear())]
    try:
        await asyncio.wait(ways, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for way in ways:
            way.cancel()
        # ended before the sockets are closed, so the loop is not left
        # watching one that is gone
        for ended in await asyncio.gather(*ways, return_exceptions=True):
            if isinstance(ended, Exception):
                log.debug("a post-quantum tunnel ended: %s", ended)
        ours.close()
        sock.close()
