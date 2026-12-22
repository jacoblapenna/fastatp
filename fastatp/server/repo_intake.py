"""Repo intake: a host takes in a peer's pushed repo, checked against its chain.

A peer that holds nothing but a pen (a browser, a phone, a hardware key)
keeps its repo on a host. It signs every commit itself and pushes the whole
repo, as a CAR, to the host's intake route; the host checks the push and
serves what it took in. The host never holds the pen, so it can drop or
delay what it serves, and never forge it.

Every push is checked, and none of these checks is the builder's to turn
off:

- **Signed by the right key.** For a DID on this host's shelf, the key the
  head of its continuity chain names, read again on every push, so a
  rotation counts at once. For a ``did:key``, the key the DID is.
- **For the right DID.** The commit names the DID pushed for.
- **Newer than what is held.** A signed checkpoint can be replayed; one
  that is not newer than the head held here is refused, so the hosted
  state never rolls back. With durable storage that holds across a
  restart. What is held binds only while the key that signed it still
  writes the repo: after a rotation, the new pen's first push replaces
  it, so a pen that was lost or stolen cannot shut the owner out with a
  checkpoint whose rev runs far ahead.

Then the builder's rule (``accept``) says yes or no. By default it takes
only DIDs on this host's shelf: a host that keeps any repo posted to it is
free storage for strangers. A builder replaces the rule with any logic of
its own; it is asked only about a push that passed the checks.

A repo is hosted on its first accepted push: frozen (no pen on this host),
gated, with owner pull (or public, when the builder says so). For a shelved
DID the owner is the pen its chain head names, read again on every read,
and the identity itself through its delegations; for a ``did:key``, the pen
that signed the head.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from fastatp import crypto
from fastatp.crypto import AnyPublicKey
from fastatp.did.document import DIDDocument
from fastatp.exceptions import FastATPError, StaleCheckpoint
from fastatp.repo.repo import Repo
from fastatp.repo.storage import MemoryStorage, Storage
from fastatp.server.did_server import ChainResolver
from fastatp.server.peer_server import RepoHandle, _ChainOwner

if TYPE_CHECKING:
    from fastatp.server.peer_server import PeerServer

DEFAULT_PATH = "/push-car"
"""Where the intake route is served unless the builder names another."""

DEFAULT_MAX_BYTES = 16 * 1024 * 1024
"""The largest CAR taken in unless the builder sizes it: 16 MiB."""


@dataclass(frozen=True)
class Push:
    """A push that passed every check, as the builder's rule sees it."""

    did: str
    """The DID the repo is for."""
    rev: str
    """The rev of the pushed head."""
    size: int
    """The CAR's size in bytes."""
    shelved: bool
    """The DID is on this host's shelf: its chain head names it."""
    hosted: bool
    """A repo for the DID is hosted here already: this push updates it."""


PushRule = Callable[[Push], "bool | Awaitable[bool]"]
"""``accept(push) -> bool``: the builder's own say over a push that passed
every check. The default takes a DID on this host's shelf."""


def shelved_only(push: Push) -> bool:
    """The default rule: a DID on this host's shelf."""
    return push.shelved


class _Refused(Exception):
    def __init__(self, status: int, error: str, message: str) -> None:
        super().__init__(message)
        self.status, self.error, self.message = status, error, message

    def response(self) -> JSONResponse:
        return JSONResponse({"error": self.error, "message": self.message}, self.status)


class RepoIntake:
    """A host's intake route for pushed repos.

    ``chains`` is where the host's shelf keeps continuity chains, by slug:
    the same ``chain_resolver`` a :class:`~fastatp.server.did_server.DIDServer`
    serves them from. ``storage`` is where hosted repos are kept (process
    memory unless given). ``public`` hosts what it takes in open to every
    reader, for a host whose network is the admission (a fleet's private
    network); by default each repo is gated with owner pull. Install it on
    the server that serves the repos::

        intake = RepoIntake(chain_resolver)
        intake.install(server)
    """

    def __init__(
        self,
        chains: ChainResolver,
        *,
        accept: PushRule | None = None,
        storage: Storage | None = None,
        path: str = DEFAULT_PATH,
        max_bytes: int = DEFAULT_MAX_BYTES,
        public: bool = False,
    ) -> None:
        if max_bytes < 1:
            raise ValueError("max_bytes must be at least 1")
        self.chains = chains
        self.accept = accept if accept is not None else shelved_only
        self.storage = storage if storage is not None else MemoryStorage()
        self.path = path
        self.max_bytes = max_bytes
        self.public = public
        self._server: PeerServer | None = None
        # one push per DID at a time; a lock is dropped when nobody holds it
        self._locks: dict[str, tuple[asyncio.Lock, int]] = {}

    # --- wiring -------------------------------------------------------------------

    def install(self, server: PeerServer) -> None:
        """Serve the intake route on ``server``, which hosts what it takes
        in. One intake, one server: a second install refuses."""
        if self._server is not None:
            raise ValueError("this RepoIntake is already installed; create one per server")
        self._server = server
        server.app.router.routes.append(Route(self.path, self._route, methods=["POST"]))

    async def restore(self, did: str) -> bool:
        """Host again a repo taken in before a restart, from ``storage``:
        True when it is hosted now, False when the storage holds nothing
        for ``did`` or its key can no longer be found."""
        server = self._installed()
        if server.hosted_repo(did) is not None:
            return True
        try:
            _key, shelved = await self._key(did)
        except _Refused:
            return False
        async with self._lock(did):
            if server.hosted_repo(did) is not None:
                return True
            try:
                repo = await Repo.open(did, None, storage=self.storage)
            except FastATPError:
                return False
            await self._host(server, repo, shelved)
        return True

    # --- the checks -----------------------------------------------------------------

    async def _shelf_key(self, did: str) -> AnyPublicKey | None:
        """The key the head of ``did``'s shelved chain names, or None when
        the chain is not on the shelf or its head is another DID's: the
        chain is found by the DID's last part, and a DID of another domain
        that only ends the same way is not shelved here."""
        if not did.startswith("did:web:"):
            return None
        entry = await self.chains(did.rsplit(":", 1)[-1])
        if entry is None:
            return None
        try:
            head = DIDDocument.from_json_dict(entry["chain"][-1]["document"])
            if head.id != did:
                return None
            return head.get_verification_method().public_key()
        except (FastATPError, KeyError, IndexError, TypeError, ValueError):
            return None  # a head this host cannot read names no key

    async def _pen(self, did: str) -> str | None:
        """Owner pull for a shelved DID: the pen its chain head names now."""
        key = await self._shelf_key(did)
        return crypto.encode_did_key(key) if key is not None else None

    async def _key(self, did: str) -> tuple[AnyPublicKey, bool]:
        """The key a push for ``did`` must be signed by, and whether the
        DID is shelved here."""
        key = await self._shelf_key(did)
        if key is not None:
            return key, True
        if did.startswith("did:key:"):
            try:
                return crypto.decode_did_key(did), False
            except (FastATPError, ValueError):
                raise _Refused(400, "BadDid", f"{did} is not a did:key FastATP reads") from None
        raise _Refused(404, "NotShelved", f"{did} is not on this host's shelf")

    # --- one push -------------------------------------------------------------------

    async def _route(self, request: Request) -> Response:
        did = request.query_params.get("did") or ""
        try:
            if not did:
                raise _Refused(400, "MissingDid", "name the repo's DID: ?did=")
            car = await self._body(request)
            status, body = await self._take(did, car)
        except _Refused as refused:
            return refused.response()
        return JSONResponse(body, status)

    async def _body(self, request: Request) -> bytes:
        too_large = _Refused(413, "TooLarge", f"a pushed repo is at most {self.max_bytes} bytes")
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            raise too_large
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > self.max_bytes:
                raise too_large
        return bytes(body)

    async def _take(self, did: str, car: bytes) -> tuple[int, dict[str, Any]]:
        server = self._installed()
        async with self._lock(did):
            # read under the lock, as close to the import as it can be
            key, shelved = await self._key(did)
            host_repo = server.hosted_repo(did)
            repo = host_repo
            if repo is None:
                try:  # taken in before a restart, and not hosted again yet
                    repo = await Repo.open(did, None, storage=self.storage)
                except FastATPError:
                    repo = None
            elif not repo.frozen:
                raise _Refused(403, "Refused", f"this host writes {did} itself")
            # what is held binds a push only while the key that signed it
            # still writes the repo: once a rotation takes that key back, the
            # new pen's push replaces it whatever its rev, or a checkpoint the
            # lost pen signed with a rev far ahead would shut the owner out
            held = repo.rev if repo is not None and repo.commit.verify(key) else None
            try:
                commit, _entries, _blocks = Repo.read_car(car, key)
            except FastATPError as exc:
                raise _Refused(400, "BadCar", str(exc)) from None
            if commit.did != did:
                raise _Refused(400, "BadCar", f"the CAR is for {commit.did}, not {did}")
            if held is not None and commit.rev <= held:
                raise _Refused(
                    409, "Stale", f"checkpoint rev {commit.rev} is not newer than {held}"
                )
            push = Push(did, commit.rev, len(car), shelved, host_repo is not None)
            verdict = self.accept(push)
            if inspect.isawaitable(verdict):
                verdict = await verdict
            if not verdict:
                raise _Refused(403, "Refused", f"this host does not take {did}")
            if repo is None:
                repo = Repo(did, None, storage=self.storage)  # frozen: never the pen
            try:
                await repo.import_car(car, verify_key=key, newer_than=held)
            except StaleCheckpoint as exc:
                raise _Refused(409, "Stale", str(exc)) from None
            except FastATPError as exc:
                raise _Refused(400, "BadCar", str(exc)) from None
            if host_repo is None:
                await self._host(server, repo, shelved)
                return 201, {"hosting": did, "rev": repo.rev}
            host = server._resolve_host(did)
            if host is not None:  # subscribers learn the new head
                await RepoHandle(server, host).emit_sync()
            return 200, {"accepted": repo.rev}

    async def _host(self, server: PeerServer, repo: Repo, shelved: bool) -> None:
        """Host ``repo``, gated with owner pull unless the intake hosts in
        public, and announce its head."""
        if self.public:
            handle = await server.register(repo, public=True)
        else:
            owner = _ChainOwner(self._pen) if shelved else True
            handle = await server.register(repo, owner_pull=owner)  # type: ignore[arg-type]
        await handle.emit_sync()

    # --- housekeeping ---------------------------------------------------------------

    def _installed(self) -> PeerServer:
        if self._server is None:
            raise RuntimeError("install this RepoIntake on a PeerServer first")
        return self._server

    def _lock(self, did: str) -> _DidLock:
        return _DidLock(self._locks, did)


class _DidLock:
    """One DID's lock, kept only while someone holds or waits for it."""

    def __init__(self, locks: dict[str, tuple[asyncio.Lock, int]], did: str) -> None:
        self._locks, self._did = locks, did

    async def __aenter__(self) -> None:
        lock, users = self._locks.get(self._did, (asyncio.Lock(), 0))
        self._locks[self._did] = (lock, users + 1)
        await lock.acquire()

    async def __aexit__(self, *_exc: object) -> None:
        lock, users = self._locks[self._did]
        lock.release()
        if users == 1:
            del self._locks[self._did]
        else:
            self._locks[self._did] = (lock, users - 1)


__all__ = ["DEFAULT_MAX_BYTES", "DEFAULT_PATH", "Push", "PushRule", "RepoIntake", "shelved_only"]
