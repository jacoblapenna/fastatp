"""did:web resolution and resolver composition.

``DIDResolver`` is the whole storage contract: given a DID, return a
``DIDDocument`` (or None / raise ``DIDNotFound``). Callers plug in a DB
lookup, an HTTPS fetch, or a chain of both — FastATP never manages storage.
"""

from __future__ import annotations

import asyncio
import socket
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


class _NotPublic(Exception):
    """A host is, or its name points at, an address that is not public."""


async def _lookup(host: str, port: int) -> list[str]:
    """The addresses ``host`` resolves to (itself, when it is one)."""
    found = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(sockaddr[0]) for *_, sockaddr in found]


async def _public_get(client: httpx.AsyncClient, url: str, timeout: float) -> httpx.Response:
    """GET ``url`` only if every address its host resolves to is public.

    The request is then sent to the address that was checked, not to the
    name, so a name cannot pass the check and be dialled somewhere else.
    The name still goes in the ``Host`` header and, over TLS, is the name
    the certificate is checked against.
    """
    parsed = httpx.URL(url)
    host = parsed.host
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        addresses = await _lookup(host, port)
    except OSError as e:
        raise httpx.ConnectError(f"{host}: {e}") from None
    if not addresses:
        raise httpx.ConnectError(f"{host}: no address")
    for address in addresses:
        # a scoped link-local address ("fe80::1%eth0") is judged without its scope
        if not _core.resolve_is_public_address(address.partition("%")[0]):
            raise _NotPublic(f"host {host!r} is at {address}, which is not a public address")
    return await _pinned_get(client, parsed, addresses[0], timeout)


async def _pinned_get(
    client: httpx.AsyncClient, url: httpx.URL, address: str, timeout: float
) -> httpx.Response:
    """GET ``url`` from ``address``, as the host the URL names."""
    name = url.raw_host.decode("ascii")
    tls = url.scheme == "https"
    response = await client.get(
        url.copy_with(host=address),
        # a connection is opened for one name and not kept: the client pools
        # by address, and two names can share one
        headers={"Host": url.netloc.decode("ascii"), "Connection": "close"},
        extensions={"sni_hostname": name} if tls else {},
        timeout=timeout,
    )
    stream = response.extensions.get("network_stream")
    if tls and stream is not None:
        # the certificate was checked against the name the connection was
        # opened for; an HTTP/2 client can hand back one opened for another
        session = stream.get_extra_info("ssl_object")
        if session is None or session.server_hostname != name:
            raise httpx.ConnectError(f"{name}: the connection was not verified as this host")
    return response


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

    Resolving a DID means an outbound HTTP request to a host the DID's
    *author* chose. On a private network that is the product working as
    designed; a verifier reachable from untrusted peers should pass
    ``host_policy`` (host -> bool) to restrict which hosts it will fetch
    from (e.g. allowlist a domain). A host policy sees the name, not where
    the name points: ``public_addresses_only=True`` refuses a host that
    is, or whose name resolves to, a loopback, private or link-local
    address, and connects to the address it checked. It is off by default
    because peers on one private network resolve each other at private
    addresses; turn it on where strangers choose the DIDs.
    """

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        cache_size: int = 1024,
        client: httpx.AsyncClient | None = None,
        host_policy: Callable[[str], bool] | None = None,
        max_cache_age: float = 3600.0,
        public_addresses_only: bool = False,
    ) -> None:
        self._timeout = timeout
        self._cache_size = cache_size
        self._host_policy = host_policy
        self._public_addresses_only = public_addresses_only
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
            if self._public_addresses_only:
                response = await _public_get(self._get_client(), url, self._timeout)
            else:
                response = await self._get_client().get(url, timeout=self._timeout)
        except _NotPublic as e:
            raise DIDNotFound(f"{did}: {e}") from None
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
"""Module-level default resolver instance (shared cache)."""


def chain(*resolvers: DIDResolver) -> DIDResolver:
    """Compose resolvers: first non-None document wins.

    Members may signal a miss by returning None or raising ``DIDNotFound``;
    the chain raises ``DIDNotFound`` only if every member misses.
    """

    async def _chained(did: str) -> DIDDocument:
        for resolver in resolvers:
            try:
                doc = await resolver(did)
            except DIDNotFound:
                continue
            if doc is not None:
                return doc
        raise DIDNotFound(f"no resolver produced a document for {did}")

    return _chained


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

    Tiers (edge policy): a **vanilla** did:web resolver ignores the alias
    entirely (graceful degradation — never punished); this resolver **verifies
    if present** and, if the alias is **absent**, returns the plain document
    (adoption is opt-in); ``strict=True`` **requires** a continuity twin for
    every resolved DID (refuse strangers without one).
    """

    def __init__(
        self,
        base: DIDResolver | None = None,
        *,
        strict: bool = False,
        chain_fetch: ChainFetch | None = None,
        timeout: float = 10.0,
        public_addresses_only: bool = False,
    ) -> None:
        self._base = base or web_resolver
        self.strict = strict
        self._chain_fetch = chain_fetch
        self._timeout = timeout
        self._public_addresses_only = public_addresses_only

    async def __call__(self, did: str) -> DIDDocument | None:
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
                if self._public_addresses_only:
                    response = await _public_get(client, url, self._timeout)
                else:
                    response = await client.get(url)
            except _NotPublic as e:
                raise DIDNotFound(f"fetching chain {url}: {e}") from None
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
    data = doc.to_json_dict()
    return {key: data[key] for key in ("id", "alsoKnownAs", "verificationMethod") if key in data}
