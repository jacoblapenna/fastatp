"""Loopback ports for tests that serve on a real socket.

Picking a free port and letting go of it before the server binds leaves a
moment in which anything else on the machine can take it, and a test run
opens many sockets of its own. So a server in this process never lets go:
``held_port()`` binds a socket and keeps it, and ``held(port)`` hands that
socket to ``uvicorn.Server.serve(sockets=...)``.

A child process has to bind its port itself, so for one ``free_port()``
still picks and lets go. That moment is the child's start-up, and it is
what is left of the race.
"""

from __future__ import annotations

import socket

_HELD: dict[int, socket.socket] = {}


def _bind(port: int) -> socket.socket:
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    return sock


def held_port() -> int:
    """A free loopback port, bound and kept until ``held`` hands it over."""
    sock = _bind(0)
    # listening, not only bound: Linux lets a second socket that also set
    # SO_REUSEADDR bind a port that is bound and not yet listened on
    sock.listen()
    port: int = sock.getsockname()[1]
    _HELD[port] = sock
    return port


def held(port: int) -> list[socket.socket]:
    """The socket ``held_port`` bound, for ``uvicorn.Server.serve(sockets=)``.
    A server started again on a port it had before binds it again."""
    return [_HELD.pop(port, None) or _bind(port)]


def free_port() -> int:
    """A loopback port that was free a moment ago, for a child process that
    binds it itself."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port
