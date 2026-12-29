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
its own; it is asked only about a push that passed the checks. (For a repo
taken in before a restart and not hosted again yet, the rev is checked
against storage just after the rule says yes: storage is opened only for a
DID the builder takes.)

Each repo is kept in a storage of its own: a ``Storage`` serves one repo.
``state_dir`` keeps each in a SQLite directory under it, named for the
DID; ``storage`` is a factory of the builder's own, called once per DID.

A repo is hosted on its first accepted push: frozen (no pen on this host),
gated, with owner pull (or public, when the builder says so). For a shelved
DID the owner is the pen its chain head names, read again on every read,
and the identity itself through its delegations; for a ``did:key``, the pen
that signed the head.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from fastatp import crypto
from fastatp.crypto import AnyPublicKey
from fastatp.did.document import DIDDocument
from fastatp.exceptions import FastATPError, StaleCheckpoint
from fastatp.repo.repo import Repo
from fastatp.repo.storage import MemoryStorage, SqliteStorage, Storage
from fastatp.server.did_server import ChainResolver
from fastatp.server.peer_server import RepoHandle, _ChainOwner

if TYPE_CHECKING:
    from fastatp.server.peer_server import PeerServer

log = logging.getLogger("fastatp.repo_intake")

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


def _repo_dir_name(did: str) -> str:
    """The directory ``state_dir`` keeps ``did``'s repo in: the DID with
    every character but letters, digits and ``-._~`` percent-encoded, so
    two DIDs never share one and none climbs out of ``state_dir``."""
    return quote(did, safe="")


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
    serves them from. Hosted repos are kept in process memory unless the
    builder says otherwise: ``state_dir`` keeps each in a SQLite directory
    of its own under it, named for the DID with every character but
    letters, digits and ``-._~`` percent-encoded, which is what a restart
    needs, and ``storage`` is a factory of the builder's own, ``storage(did)
    -> Storage``, called once per DID (a ``Storage`` serves one repo, so
    one shared by many would mix their blocks). ``public`` hosts what it takes in open to every
    reader, for a host whose network is the admission (a fleet's private
    network); by default each repo is gated with owner pull.
    A gated repo's readers are asked for the post-quantum tunnel unless
    ``pq_tunnel=False``, as
    :meth:`PeerServer.register <fastatp.server.peer_server.PeerServer.register>` does. Install it on
    the server that serves the repos::

        intake = RepoIntake(chain_resolver)
        intake.install(server)
    """

    def __init__(
        self,
        chains: ChainResolver,
        *,
        accept: PushRule | None = None,
        storage: Callable[[str], Storage] | None = None,
        state_dir: str | Path | None = None,
        path: str = DEFAULT_PATH,
        max_bytes: int = DEFAULT_MAX_BYTES,
        public: bool = False,
        pq_tunnel: bool = True,
    ) -> None:
        if max_bytes < 1:
            raise ValueError("max_bytes must be at least 1")
        self.chains = chains
        self.accept = accept if accept is not None else shelved_only
        if storage is not None and state_dir is not None:
            raise ValueError("give storage or state_dir, not both")
        if state_dir is not None:
            root = Path(state_dir)
            self.storage: Callable[[str], Storage] = lambda did: SqliteStorage(
                root / _repo_dir_name(did)
            )
        else:
            self.storage = storage if storage is not None else (lambda _did: MemoryStorage())
        self._storages: dict[str, Storage] = {}
        self.path = path
        self.max_bytes = max_bytes
        self.public = public
        self.pq_tunnel = pq_tunnel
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
        """Host again a repo taken in before a restart, from its storage:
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
            repo = await self._stored(did)
            if repo is None:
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
        entry = await self.chains(did.rsplit(":", 1)[-1])  # a shelf outage raises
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
        try:
            key = await self._shelf_key(did)
        except Exception:
            log.exception("repo intake: the shelf could not be read for %s", did)
            raise _Refused(503, "Unavailable", "the host could not read its shelf") from None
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
            if len(body) + len(chunk) > self.max_bytes:
                raise too_large
            body.extend(chunk)
        return bytes(body)

    async def _take(self, did: str, car: bytes) -> tuple[int, dict[str, Any]]:
        server = self._installed()
        async with self._lock(did):
            # read under the lock, as close to the import as it can be
            key, shelved = await self._key(did)
            hosted = server.hosted_repo(did)
            if hosted is not None and not hosted.frozen:
                raise _Refused(403, "Refused", f"this host writes {did} itself")
            try:
                commit, _entries, _blocks = Repo.read_car(car, key)
            except FastATPError as exc:
                raise _Refused(400, "BadCar", str(exc)) from None
            if commit.did != did:
                raise _Refused(400, "BadCar", f"the CAR is for {commit.did}, not {did}")
            if hosted is not None:
                _stale(commit.rev, _binding(hosted, key))
            push = Push(did, commit.rev, len(car), shelved, hosted is not None)
            verdict = self.accept(push)
            if inspect.isawaitable(verdict):
                verdict = await verdict
            if not verdict:
                raise _Refused(403, "Refused", f"this host does not take {did}")
            if hosted is not None:
                await self._import(hosted, car, key, _binding(hosted, key))
                host = server._resolve_host(did)
                if host is not None:  # subscribers learn the new head
                    await RepoHandle(server, host).emit_sync()
                return 200, {"accepted": hosted.rev}
            # taken in before a restart (or a first push whose hosting
            # failed), and not hosted again yet
            repo = await self._stored(did)
            held = _binding(repo, key) if repo is not None else None
            if repo is not None and held == commit.rev and repo.commit_cid == commit.cid():
                pass  # this very push, retried: host what was stored
            else:
                _stale(commit.rev, held)
                if repo is None:  # frozen: this host never holds the pen
                    repo = Repo(did, None, storage=self._storage(did))
                await self._import(repo, car, key, held)
            try:
                await self._host(server, repo, shelved)
            except Exception:  # stored: the same push again hosts it
                log.exception("repo intake: could not host %s", did)
                raise _Refused(503, "Unavailable", "the host could not host the repo") from None
            return 201, {"hosting": did, "rev": repo.rev}

    async def _import(self, repo: Repo, car: bytes, key: AnyPublicKey, held: str | None) -> None:
        try:
            await repo.import_car(car, verify_key=key, newer_than=held)
        except StaleCheckpoint as exc:
            raise _Refused(409, "Stale", str(exc)) from None
        except FastATPError as exc:
            raise _Refused(400, "BadCar", str(exc)) from None
        except Exception:
            log.exception("repo intake: could not store %s", repo.did)
            raise _Refused(503, "Unavailable", "the host could not use its storage") from None

    def _storage(self, did: str) -> Storage:
        """``did``'s own storage, made once."""
        storage = self._storages.get(did)
        if storage is None:
            storage = self._storages[did] = self.storage(did)
        return storage

    async def _stored(self, did: str) -> Repo | None:
        """The repo ``did``'s storage holds, or None when it holds none."""
        try:
            storage = self._storage(did)
            if await storage.heads.load(did) is None:
                return None
            return await Repo.open(did, None, storage=storage)
        except Exception:
            log.exception("repo intake: could not read the stored repo of %s", did)
            raise _Refused(503, "Unavailable", "the host could not use its storage") from None

    async def _host(self, server: PeerServer, repo: Repo, shelved: bool) -> None:
        """Host ``repo``, gated with owner pull unless the intake hosts in
        public, and announce its head."""
        if self.public:
            handle = await server.register(repo, public=True)
        else:
            owner = _ChainOwner(self._pen) if shelved else True
            handle = await server.register(
                repo,
                owner_pull=owner,  # type: ignore[arg-type]
                pq_tunnel=self.pq_tunnel,
            )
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
        try:
            await lock.acquire()
        except BaseException:  # cancelled while waiting: no longer a user
            self._leave()
            raise

    async def __aexit__(self, *_exc: object) -> None:
        self._locks[self._did][0].release()
        self._leave()

    def _leave(self) -> None:
        lock, users = self._locks[self._did]
        if users == 1:
            del self._locks[self._did]
        else:
            self._locks[self._did] = (lock, users - 1)


def _binding(repo: Repo, key: AnyPublicKey) -> str | None:
    """The rev a push must pass: what is held, while the key that signed it
    still writes the repo. Once a rotation takes that key back, the new
    pen's push replaces it whatever its rev, or a checkpoint the lost pen
    signed with a rev far ahead would shut the owner out."""
    return repo.rev if repo.commit.verify(key) else None


def _stale(rev: str, held: str | None) -> None:
    if held is not None and rev <= held:
        raise _Refused(409, "Stale", f"checkpoint rev {rev} is not newer than {held}")


__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_PATH",
    "Push",
    "PushRule",
    "RepoIntake",
    "shelved_only",
]
