"""DIDServer: a Starlette app serving DID documents.

Register / rotate / revoke are the caller's provisioning concern; this app
reads through the supplied resolver. Run standalone with ``.run()`` or mount
``.app`` into any Starlette/FastAPI application.

One deliberate exception to "read-only": the opt-in,
off-by-default **shelf intake** route accepts exactly one artifact type — a
self-certifying genesis + continuity chain that fully validates
before the caller-supplied store ever sees it. Anyone can run a neutral
identity shelf with stock FastATP; the package never ships a default shelf
domain (the anti-registry rule).
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, cast

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from fastatp import _core
from fastatp.did.continuity import ContinuityChain
from fastatp.did.document import DIDDocument
from fastatp.exceptions import DIDDocumentInvalid

SlugResolver = Callable[[str], Awaitable[DIDDocument | None]]
ChainResolver = Callable[[str], Awaitable["dict[str, Any] | None"]]

ShelfStore = Callable[[str, ContinuityChain], "Awaitable[None] | None"]
"""``store(slug, verified_chain)`` — persist an accepted chain so the caller's
``resolver``/``chain_resolver`` can serve it. Called only after the chain fully
self-certifies, the domain matches, rollback is refused, and the accept policy
passes."""

ShelfAccept = Callable[[str, ContinuityChain], "bool | Awaitable[bool]"]
"""``accept(slug, chain) -> bool`` — the shelf's own sovereign admission policy
(rate limit, size cap, payment, known users). Edge business logic, never
substrate; default accepts everything that self-certifies."""

SHELF_INTAKE_PATH = "/xrpc/com.fastatp.shelf.putChain"

_PLAIN_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_CACHE_CONTROL = "max-age=60"
_MAX_INTAKE_LOCKS = 4096  # LRU cap on per-slug intake locks (spam bound)


class IdentityDocuments:
    """A peer's own identity documents, as it serves them and as it exports
    them for a static host: the same bytes at the same paths either way.

    :meth:`publish` takes an :class:`~fastatp.identity.Identity`: its
    ``did:web`` document at ``/.well-known/did.json``, its twin's document
    and chain at ``/<slug>/did.json`` and ``/<slug>/chain.json``, and, when
    the document claims a handle, the DID at ``/.well-known/atproto-did``.
    ``PeerServer(identity_documents=)`` answers them beside the repo, so a
    public peer is its own website; :meth:`export` writes them into a
    directory for a static host instead, keeping DID lookups off a peer
    that sits behind something private. Publish again after a rotation,
    and export again if exporting: a server answers the new documents at
    once. Nothing here is secret.
    """

    def __init__(self) -> None:
        self._files: dict[str, tuple[bytes, str]] = {}

    def publish(self, identity: Any, document: DIDDocument | None = None) -> None:
        """Serve ``identity``'s documents. ``document`` is its ``did:web``
        document when built by the caller, as
        ``identity.pretty_document(handle=, pds_endpoint=)``; by default the
        plain one."""
        pretty = (document if document is not None else identity.pretty_document()).to_json_dict()
        chain = identity.chain
        json_type = "application/json"
        root = _core.shelf_route_path("document", "")
        files = {root: (_core.shelf_document_json(pretty), json_type)}
        if chain is not None:
            slug = chain.slug
            head = _core.shelf_document_json(chain.head._served_json())
            log = _core.shelf_document_json(chain.to_json())
            files[_core.shelf_route_path("document", slug)] = (head, json_type)
            files[_core.shelf_route_path("chain", slug)] = (log, json_type)
        handle_did = _core.shelf_handle_answer(pretty)
        if handle_did is not None:
            handle_path = _core.shelf_route_path("handle", "")
            files[handle_path] = (handle_did.encode(), "text/plain; charset=utf-8")
        self._files = files  # one swap: no reader sees half a publish

    def answer(self, path: str) -> tuple[bytes, str] | None:
        """The bytes served at ``path`` and their content type, or ``None``."""
        return self._files.get(path)

    def _document_of(self, did: str | None) -> dict[str, Any] | None:
        """The document held of ``did``, or with None this domain's own."""
        # a did:web of a path is served under that path's last segment
        for slug in ("",) if did is None else ("", did.rsplit(":", 1)[-1]):
            held = self.answer(_core.shelf_route_path("document", slug))
            document = json.loads(held[0]) if held is not None else None
            if document is not None and did in (None, document.get("id")):
                return cast("dict[str, Any]", document)
        return None

    def export(self, directory: str | os.PathLike[str]) -> list[Path]:
        """Write every file into ``directory``, at the paths a server answers
        them under and with the same bytes, and removes a handle file this
        publication no longer claims. Returns the files written. Raises
        ``ValueError``, writing nothing, when a path is not plain name
        segments (letters, digits, ``.``, ``_``, ``-``; never ``.`` or
        ``..``). A directory inside ``directory`` that is a link is the
        operator's own layout, and is followed; a file is written whole and
        moved into place, so a file that was a link becomes a file."""
        root = Path(directory)
        # every path is plain name segments, so no slug can name a parent,
        # a root or a drive on any platform
        for path in self._files:
            parts = path.lstrip("/").split("/")
            if not all(
                _PLAIN_SEGMENT.fullmatch(part) and part not in (".", "..") for part in parts
            ):
                raise ValueError(f"{path} is not plain name segments")
        written = []
        for path, (body, _type) in self._files.items():
            file = root / path.lstrip("/")
            file.parent.mkdir(parents=True, exist_ok=True)
            # written whole, then moved into place: a static host serving
            # the directory never hands out half a document
            partial = file.with_suffix(".partial")
            partial.write_bytes(body)
            partial.replace(file)
            written.append(file)
        # a handle no longer claimed must not go on being answered by a
        # static host, as the live server stops answering it
        handle_file = root / _core.shelf_route_path("handle", "").lstrip("/")
        if handle_file not in written:
            handle_file.unlink(missing_ok=True)
        return sorted(written)

    async def serve(self, request: Request) -> Response:
        """A Starlette endpoint answering every identity path."""
        held = self.answer(request.url.path)
        if held is None:
            return JSONResponse(
                {"error": "not_found", "message": "nothing is served at this path"},
                status_code=404,
                headers={"Cache-Control": _CACHE_CONTROL},
            )
        body, media_type = held
        return Response(body, media_type=media_type, headers={"Cache-Control": _CACHE_CONTROL})


class DIDServer:
    """Serves ``/.well-known/did.json`` (root DID, slug ``""``) and
    ``/{slug}/did.json`` (path-segmented DIDs) from a caller-supplied resolver.

    For self-certifying did:web continuity an optional
    ``chain_resolver`` also serves ``/{slug}/chain.json`` — the append-only
    ContinuityChain log beside the twin's head document.

    Passing ``shelf_store`` opts in to the shelf-intake route:
    ``POST {SHELF_INTAKE_PATH}`` with a chain JSON body. The intake verifies
    the chain self-certifies for **this** server's domain (fail closed),
    refuses rollbacks when a ``chain_resolver`` can see the currently served
    chain, runs ``shelf_accept`` (default: accept), then hands the chain to
    ``shelf_store``. Without ``shelf_store`` the route does not exist.
    """

    def __init__(
        self,
        domain: str,
        resolver: SlugResolver,
        *,
        chain_resolver: ChainResolver | None = None,
        shelf_store: ShelfStore | None = None,
        shelf_accept: ShelfAccept | None = None,
    ) -> None:
        self.domain = domain
        self.resolver = resolver
        self.chain_resolver = chain_resolver
        self.shelf_store = shelf_store
        self.shelf_accept = shelf_accept
        self._intake_locks: OrderedDict[str, asyncio.Lock] = OrderedDict()
        routes = [
            Route("/.well-known/did.json", self._serve_root),
            Route("/{slug}/did.json", self._serve_slug),
        ]
        if chain_resolver is not None:
            routes.append(Route("/{slug}/chain.json", self._serve_chain))
        if shelf_store is not None:
            routes.append(Route(SHELF_INTAKE_PATH, self._shelf_intake, methods=["POST"]))
        self.app = Starlette(routes=routes)

    async def _serve_chain(self, request: Request) -> Response:
        assert self.chain_resolver is not None
        log = await self.chain_resolver(request.path_params["slug"])
        if log is None:
            return JSONResponse(
                {"error": "not_found", "message": "no continuity chain for this path"},
                status_code=404,
                headers={"Cache-Control": _CACHE_CONTROL},
            )
        return JSONResponse(log, headers={"Cache-Control": _CACHE_CONTROL})

    async def _respond(self, slug: str) -> Response:
        doc = await self.resolver(slug)
        if doc is None:
            return JSONResponse(
                {"error": "not_found", "message": "no DID document for this path"},
                status_code=404,
                headers={"Cache-Control": _CACHE_CONTROL},
            )
        return JSONResponse(
            doc._served_json(),
            media_type="application/json",
            headers={"Cache-Control": _CACHE_CONTROL},
        )

    async def _serve_root(self, request: Request) -> Response:
        return await self._respond("")

    async def _serve_slug(self, request: Request) -> Response:
        return await self._respond(request.path_params["slug"])

    # --- shelf intake (opt-in, off by default) ---------------------------------

    async def _shelf_intake(self, request: Request) -> Response:
        """Accept a self-certifying genesis + chain — and nothing else.

        The artifact carries its own proof (the slug commits to the genesis;
        every page turn is rotation-signed), so the shelf needs no trust in
        the poster. Every check fails closed; a rotation arrives as a LONGER
        chain for the same slug, never an in-place edit.
        """
        assert self.shelf_store is not None
        body = await request.body()
        if too_large := _core.shelf_size_refusal(len(body)):
            return _shelf_error(*too_large)
        try:
            # AttributeError: legal JSON that isn't an object (a bare array,
            # string, number, null); DIDDocumentInvalid: an empty chain —
            # both are malformed input, never a server error
            chain = ContinuityChain.from_json(json.loads(body))
        except (ValueError, KeyError, TypeError, AttributeError, DIDDocumentInvalid) as exc:
            return _shelf_error(*_core.shelf_refusal("malformed", str(exc)))
        try:
            # the self-certification, fail closed, then: is it this shelf's?
            wrong_shelf = _core.shelf_admit(self.domain, chain._pages())
        except DIDDocumentInvalid as exc:
            return _shelf_error(*_core.shelf_refusal("invalid", str(exc)))
        if wrong_shelf:
            return _shelf_error(*wrong_shelf)
        slug = chain.slug
        # rollback-check + accept + store are one critical section per slug:
        # without the lock, two concurrent posts could both pass the length
        # check and the shorter (older) chain could store last
        async with self._intake_lock(slug):
            if self.chain_resolver is not None:
                existing = await self.chain_resolver(slug)
                served = None if existing is None else len(existing.get("chain", []))
                if rollback := _core.shelf_rollback_refusal(served, len(chain.pages)):
                    return _shelf_error(*rollback)
            if self.shelf_accept is not None:
                verdict = self.shelf_accept(slug, chain)
                if inspect.isawaitable(verdict):
                    verdict = await verdict
                if not verdict:
                    return _shelf_error(*_core.shelf_refusal("not-accepted"))
            stored = self.shelf_store(slug, chain)
            if inspect.isawaitable(stored):
                await stored
        return JSONResponse({"twin": chain.twin_did, "slug": slug}, status_code=201)

    def _intake_lock(self, slug: str) -> asyncio.Lock:
        """Per-slug serialization for the intake's check-then-store window.

        The map is LRU-bounded so slug spam cannot grow it without limit;
        an in-flight (locked) entry is never evicted.
        """
        lock = self._intake_locks.get(slug)
        if lock is None:
            lock = asyncio.Lock()
            self._intake_locks[slug] = lock
        self._intake_locks.move_to_end(slug)
        while len(self._intake_locks) > _MAX_INTAKE_LOCKS:
            oldest_slug, oldest_lock = next(iter(self._intake_locks.items()))
            if oldest_lock.locked():
                break
            self._intake_locks.pop(oldest_slug, None)
        return lock

    def run(self, host: str = "127.0.0.1", port: int = 8000, **kwargs: Any) -> None:
        """Run standalone under uvicorn (blocking)."""
        import uvicorn

        uvicorn.run(self.app, host=host, port=port, **kwargs)


def _shelf_error(status: int, error: str, message: str) -> JSONResponse:
    return JSONResponse({"error": error, "message": message}, status_code=status)
