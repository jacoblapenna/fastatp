"""did:web resolution and resolver composition.

``DIDResolver`` is the whole storage contract: given a DID, return a
``DIDDocument`` (or None / raise ``DIDNotFound``). Callers plug in a DB
lookup, an HTTPS fetch, or a chain of both — FastATP never manages storage.
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable

import httpx

from fastatp import _core
from fastatp.did.document import DIDDocument
from fastatp.exceptions import (
    DIDDocumentInvalid,
    DIDNotFound,
    DIDResolutionTimeout,
)

DIDResolver = Callable[[str], Awaitable[DIDDocument | None]]


def did_web_url(did: str) -> str:
    """Map a did:web to its document URL per the W3C-CCG did:web spec.

    ``did:web:host`` -> ``https://host/.well-known/did.json``;
    ``did:web:host:a:b`` -> ``https://host/a/b/did.json``. Percent-encoding in
    the method-specific id is decoded (e.g. ``%3A`` for a port). Localhost
    hosts resolve over plain http so local development works.

    # FASTATP-CONFLICT: atproto supports hostname-level did:web ONLY (did
    # spec: path-based did:web are explicitly unsupported). FastATP resolves
    # a deliberate SUPERSET: path-form DIDs (``did:web:host:<slug>``) are the
    # continuity twins — self-certifying internal identities, never
    # announced to a relay. Segmentation rule: anything
    # atproto-visible gets its own hostname; slug twins stay FastATP-internal.
    """
    return _core.resolve_did_web_url(did)


class WebResolver:
    """Default ``DIDResolver`` for did:web over HTTPS.

    Respects ``Cache-Control: max-age`` via a small in-memory LRU and
    coalesces concurrent resolutions of the same DID.

    Resolving a DID means an outbound HTTP GET to a host the DID's
    *author* chose. For the DIDs a peer follows that is the product
    working as designed, on a private network as on the internet: the
    builder chose them.

    An app that resolves DIDs *strangers* choose (it checks any proof it
    is handed, say) makes those requests on their behalf, and guards that
    as it guards any public request that makes it do work:

    - **Where the request goes.** A DID that names loopback itself
      (``localhost``, ``127.0.0.1``, ``::1``) is fetched over plain HTTP,
      so from a stranger it is a GET to a port on this machine: refuse
      those names with ``host_policy`` (host -> bool). Every other name is
      fetched over HTTPS with the certificate checked against the name. A
      name's owner can point it at a private address, and what is there is
      sent a request only if it holds a certificate for that name;
      anything else gets a connection and a failed handshake. (A ``client``
      you pass checks certificates by its own settings.) ``host_policy``
      does not see the address a name points at; stop the connection at
      the network if it matters.
    - **How many.** Many peers handed one DID all GET the same host, and
      one stranger can hand an app many DIDs. Limit how much a stranger
      can make the app resolve. The cache here answers repeats of a DID it
      already holds, and nothing else.
    """

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        cache_size: int = 1024,
        client: httpx.AsyncClient | None = None,
        host_policy: Callable[[str], bool] | None = None,
        max_cache_age: float = 3600.0,
    ) -> None:
        self._timeout = timeout
        self._cache_size = cache_size
        self._host_policy = host_policy
        self._max_cache_age = max_cache_age
        self._cache: OrderedDict[str, tuple[float, DIDDocument]] = OrderedDict()
        self._inflight: dict[str, asyncio.Task[DIDDocument]] = {}
        self._client = client

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(follow_redirects=False)
        return self._client

    def invalidate(self, did: str) -> None:
        """Drop a cached document so the next resolve refetches.

        The explicit-invalidation seam a firehose consumer needs: an
        ``#identity`` event is precisely "your cache is stale" — waiting out
        the TTL would verify against a rotated-away key in the meantime.
        (Invalidation-API pattern from MarshalX/atproto's identity cache.)
        """
        self._cache.pop(did, None)

    async def __call__(self, did: str) -> DIDDocument:
        now = time.monotonic()
        cached = self._cache.get(did)
        if cached is not None:
            expires_at, doc = cached
            if now < expires_at:
                self._cache.move_to_end(did)
                return doc
            del self._cache[did]

        # coalesce concurrent lookups of the same DID onto one fetch
        task = self._inflight.get(did)
        if task is None:
            task = asyncio.create_task(self._fetch(did))
            self._inflight[did] = task
            task.add_done_callback(lambda _t: self._inflight.pop(did, None))
        return await asyncio.shield(task)

    async def _fetch(self, did: str) -> DIDDocument:
        url = did_web_url(did)
        if self._host_policy is not None:
            host = httpx.URL(url).host
            if not self._host_policy(host):
                raise DIDNotFound(f"{did}: host {host!r} refused by resolver host_policy")
        try:
            response = await self._get_client().get(url, timeout=self._timeout)
        except httpx.TimeoutException as e:
            raise DIDResolutionTimeout(f"{did}: {e}") from None
        except httpx.HTTPError as e:
            raise DIDNotFound(f"{did}: {e}") from None
        _core.resolve_document_status(did, url, response.status_code, False)
        try:
            doc = DIDDocument.from_json_dict(response.json())
        except ValueError as e:
            raise DIDDocumentInvalid(f"{did}: response is not JSON: {e}") from None
        if doc.id != did:
            raise DIDDocumentInvalid(f"{did}: document id mismatch ({doc.id!r})")
        self._store(did, doc, response.headers.get("cache-control", ""))
        return doc

    def _store(self, did: str, doc: DIDDocument, cache_control: str) -> None:
        # the author-controlled max-age is capped, so key rotation propagates
        # in bounded time even if a document server pins an enormous value
        capped_age = _core.resolve_cache_seconds(cache_control, self._max_cache_age)
        if capped_age <= 0:
            return
        self._cache[did] = (time.monotonic() + capped_age, doc)
        self._cache.move_to_end(did)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None


web_resolver: WebResolver = WebResolver()
"""Module-level ``did:web`` resolver (shared cache). It checks no continuity
chain: name it to read identities FastATP did not mint, unchecked."""


def chain(*resolvers: DIDResolver) -> DIDResolver:
    """Compose resolvers: first non-None document wins.

    Members may signal a miss by returning None or raising ``DIDNotFound``;
    the chain raises ``DIDNotFound`` only if every member misses.
    """

    return _Chained(resolvers)


class _Chained:
    """What :func:`chain` returns: its members in order, an ``invalidate``
    that reaches every member that caches, and an ``aclose`` that reaches
    every member that holds a client."""

    def __init__(self, resolvers: tuple[DIDResolver, ...]) -> None:
        self._resolvers = resolvers

    async def __call__(self, did: str) -> DIDDocument:
        for resolver in self._resolvers:
            try:
                doc = await resolver(did)
            except DIDNotFound:
                continue
            if doc is not None:
                return doc
        raise DIDNotFound(f"no resolver produced a document for {did}")

    def invalidate(self, did: str) -> None:
        for resolver in self._resolvers:
            invalidate = getattr(resolver, "invalidate", None)
            if invalidate is not None:
                invalidate(did)

    async def aclose(self) -> None:
        # every member is closed, even after one fails; the first failure
        # is raised once they all have been tried
        failed: BaseException | None = None
        for resolver in self._resolvers:
            aclose = getattr(resolver, "aclose", None)
            if aclose is None:
                continue
            try:
                await aclose()
            except Exception as e:
                failed = failed or e
        if failed is not None:
            raise failed


ChainFetch = Callable[[str], Awaitable["dict | None"]]
"""``fetch(chain_url) -> chain-log JSON | None``. Injectable for tests; the
default fetches ``https://.../{slug}/chain.json`` over HTTP."""


class ContinuityResolver:
    """Self-certifying did:web resolution.

    Wraps a base resolver. When the resolved document advertises a continuity
    **twin** (``alsoKnownAs`` entry ``<did>:<slug>``), the resolver fetches and
    **verifies** the twin's append-only chain before trusting the served
    document, and **fails closed** on any inconsistency:

    - genesis hash != slug, or a page not rotation-signed (``chain.verify()``);
    - the chain's genesis does not bind back to this DID;
    - the served signing keys do not match the chain head (a domain thief who
      swapped keys but cannot extend the chain).

    A DID that is **self-certifying** by its own name (a ``did:web`` whose
    last segment has the shape of a continuity slug, ``did:web:<host>:<slug>``)
    is its own twin: its chain is fetched from beside its document and
    verified, in every mode, and the document served must be that chain's
    head, whole. A host can neither swap its key nor add to its document.
    Such a DID with no chain to fetch is refused.

    It is **strict** unless told otherwise (ADR 0014): every DID must have
    a continuity chain, which refuses every ``did:web`` FastATP did not mint
    and every ``did:plc``. A ``did:key`` is taken, its document made from its
    name and never asked of ``base``: its key is its name.
    ``strict=False`` **verifies if present** and returns a document with no
    twin as a plain ``did:web``, so a peer can read the wider atproto
    network; a plain ``web_resolver`` checks no chain at all. Either is the
    builder's visible choice.
    """

    def __init__(
        self,
        base: DIDResolver | None = None,
        *,
        strict: bool = True,
        chain_fetch: ChainFetch | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._base = base if base is not None else web_resolver
        self.strict = strict
        self._chain_fetch = chain_fetch
        self._timeout = timeout

    def invalidate(self, did: str) -> None:
        """Drop what the base resolver has cached for ``did``."""
        invalidate = getattr(self._base, "invalidate", None)
        if invalidate is not None:
            invalidate(did)

    async def aclose(self) -> None:
        """Close the base resolver's HTTP client, when it holds one."""
        aclose = getattr(self._base, "aclose", None)
        if aclose is not None:
            await aclose()

    async def __call__(self, did: str) -> DIDDocument | None:
        if did.startswith("did:key:"):
            # its key is its name: there is no host to swap it, so no chain
            return await did_key_resolver(did)
        doc = await self._base(did)
        if doc is None:
            return None
        # a twin alias is an alsoKnownAs entry that is a path segment UNDER this
        # DID (did:web:host -> did:web:host:<slug>); absent, the document is a
        # plain did:web (adoption is never punished) unless strict
        served = _served(doc)
        twin = _core.resolve_twin_to_check(did, served, self.strict)
        if twin is None:
            return doc
        if twin == did:
            # a self-certifying DID: its document is its chain's head, so
            # the whole document is checked, not only its key
            served = doc._served_json()

        from fastatp.did.continuity import ContinuityChain

        chain_json = await self._fetch_chain(twin)
        chain = ContinuityChain.from_json(chain_json) if chain_json is not None else None
        # the chain verifies, binds back to this DID, is this twin's, and its
        # head carries the served signing key; anything else fails closed
        _core.resolve_check_twin(did, served, twin, None if chain is None else chain._pages())
        return doc

    async def _fetch_chain(self, twin: str) -> dict | None:
        if self._chain_fetch is not None:
            return await self._chain_fetch(twin)
        url = _core.resolve_chain_url(twin)
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            try:
                response = await client.get(url)
            except httpx.HTTPError as e:
                raise DIDResolutionTimeout(f"fetching chain {url}: {e}") from None
        if not _core.resolve_chain_status(url, response.status_code):
            return None
        return response.json()


async def did_key_resolver(did: str) -> DIDDocument:
    """Resolve a did:key by deriving its document from the key itself.

    did:key documents are self-certifying: the single verification method is
    the multikey embedded in the DID, with the multikey as its fragment.
    """
    return DIDDocument.from_json_dict(_core.resolve_did_key_document(did))


def _served(doc: DIDDocument) -> dict:
    """The parts of a served document the continuity check reads."""
    data = doc._served_json()
    return {key: data[key] for key in ("id", "alsoKnownAs", "verificationMethod") if key in data}


default_resolver: ContinuityResolver = ContinuityResolver()
"""The resolver a peer uses unless its builder names another (ADR 0014): a
strict :class:`ContinuityResolver` over ``web_resolver`` that reads a
``did:key`` from its name. It refuses every DID with no continuity chain other
than a ``did:key``: every ``did:web`` FastATP did not mint and every
``did:plc``. A peer that reads the wider atproto network names another:
``ContinuityResolver(strict=False)`` to still check the FastATP identities it
meets, or ``web_resolver`` to check none."""
