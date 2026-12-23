"""Handles: from a human name such as ``alice.com`` to the DID it stands for,
checked both ways.

A handle is a domain name. Its owner points it at a DID with a DNS TXT
record at ``_atproto.<handle>`` (``did=<did>``) or an HTTPS answer at
``https://<handle>/.well-known/atproto-did``, and the DID's own document
names it back as ``at://<handle>`` in ``alsoKnownAs``. Either half alone
proves nothing: anyone can point a domain at a DID, and any document can
claim any name. :meth:`HandleResolver.resolve` answers a DID only when both
agree, and raises :class:`~fastatp.exceptions.HandleNotFound` or
:class:`~fastatp.exceptions.HandleNotClaimed` to say which half failed.

Nothing here names a server. DNS is asked through :func:`system_txt`, which
uses the servers the system is configured with, or through any lookup you
pass. What counts as an answer is decided in the Rust core, as it is for
the Rust crate's ``handle::HandleResolver``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from fastatp import _core
from fastatp.did.resolver import DIDResolver
from fastatp.exceptions import (
    DIDNotFound,
    DIDResolutionTimeout,
    HandleError,
    HandleUnreachable,
)

#: The most bytes of a ``.well-known/atproto-did`` answer that are read: a
#: DID is at most 2048 characters, so a longer answer is not one.
_MAX_BODY = 8192


class _TooLong(Exception):
    """An answer longer than ``_MAX_BODY``."""


#: A DNS TXT lookup: the records at a name, each one's strings joined; an
#: empty list for a name with none.
TxtLookup = Callable[[str], Awaitable[list[str]]]


async def system_txt(name: str) -> list[str]:
    """The TXT records at ``name``, asked of the DNS servers the system is
    configured with (``/etc/resolv.conf``, or the registry on Windows),
    never a server this package names."""
    resolver = dns.asyncresolver.Resolver()
    fqdn = name.rstrip(".") + "."
    try:
        answer = await resolver.resolve(fqdn, "TXT", search=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.Timeout as exc:
        raise DIDResolutionTimeout(f"DNS lookup of {name} timed out") from exc
    return [b"".join(record.strings).decode("utf-8", errors="replace") for record in answer]


class HandleResolver:
    """From a handle to its DID, and from a DID to the handle it claims, both
    checked both ways.

    It asks DNS first and HTTPS when DNS names no DID; when the two would
    disagree, DNS wins, as the atproto handle spec says. Then it resolves the
    DID with ``resolver`` and checks that its document claims the handle.

    ``dns`` is the TXT lookup, :func:`system_txt` unless you pass another;
    ``None`` asks HTTPS alone. ``client`` is the HTTP client (one that does
    not follow redirects is made if none is given).

    A handle is a name somebody else chose, and resolving it is a DNS
    question and an HTTPS GET to the host it names. ``timeout`` bounds the
    whole GET, its body included, and at most 8 KiB of the answer is read; a
    DNS lookup takes as long as the system's resolver configuration allows
    (pass your own ``dns`` to bound it otherwise). ``host_policy`` (host ->
    bool) says which handles may be asked over HTTPS; one it refuses is
    asked of DNS alone. It sees the handle, a name, and not the address the
    name points at, which can be anywhere, a private one included: refuse
    names with it, and keep the GET from private addresses at the network
    if it matters.

    ``allow_tlds`` names reserved top-level domains to allow for handles,
    which atproto refuses: only ``internal``, ``alt`` and ``local``, for
    peers that resolve each other on a private network. Such a handle is
    invalid to atproto, so a document claiming one must never be announced
    to a public relay. Any other raises ``ValueError``.
    """

    def __init__(
        self,
        resolver: DIDResolver,
        *,
        dns: TxtLookup | None = system_txt,
        client: httpx.AsyncClient | None = None,
        timeout: float = 10.0,
        host_policy: Callable[[str], bool] | None = None,
        allow_tlds: Iterable[str] = (),
    ) -> None:
        self._allow_tlds = _core.handle_allow_tlds(list(allow_tlds))
        self._resolver = resolver
        self._dns = dns
        self._client = client
        self._timeout = timeout
        self._host_policy = host_policy

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(follow_redirects=False)
        return self._client

    async def aclose(self) -> None:
        """Close the HTTP client."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _well_known(self, url: str) -> tuple[int, bytes]:
        """The status and body of a GET, reading at most ``_MAX_BODY`` bytes,
        all within ``timeout``: a server that trickles its answer is cut off."""
        async with (
            asyncio.timeout(self._timeout),
            self._get_client().stream("GET", url, timeout=self._timeout) as response,
        ):
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > _MAX_BODY:
                    raise _TooLong(f"the body is longer than {_MAX_BODY} bytes")
            return response.status_code, bytes(body)

    async def lookup(self, handle: str) -> str:
        """The DID the domain names for ``handle``, before the DID's
        document is asked: half the check. Use :meth:`resolve` unless you
        mean to do the other half yourself."""
        handle = _core.handle_normalize(handle, self._allow_tlds)
        tried: list[str] = []
        unreachable = False
        if self._dns is not None:
            name = _core.handle_dns_name(handle)
            try:
                records = await self._dns(name)
            except Exception as exc:  # an unreachable DNS falls through to HTTPS
                unreachable = True
                tried.append(f"{name}: {exc}")
            else:
                did = _core.handle_did_from_txt(name, records)
                if did is not None:
                    return did
                tried.append(f"{name} has no did= record")
        url = _core.handle_well_known_url(handle)
        if self._host_policy is not None and not self._host_policy(handle):
            tried.append(f"{url} not asked: the host policy refuses {handle}")
        else:
            try:
                status, body = await self._well_known(url)
            except TimeoutError:
                unreachable = True
                tried.append(f"{url}: no answer within {self._timeout} s")
            except (httpx.HTTPError, _TooLong) as exc:
                unreachable = True
                tried.append(f"{url}: {exc}")
            else:
                did = _core.handle_did_from_well_known(url, status, body)
                if did is not None:
                    return did
                tried.append(f"{url} answered {status}")
        _core.handle_lookup_failed(handle, "; ".join(tried), unreachable)

    async def _document(self, did: str) -> tuple[str, list[str]]:
        document = await self._resolver(did)
        if document is None:
            raise DIDNotFound(did)
        return document.id, list(document.also_known_as)

    async def resolve(self, handle: str) -> str:
        """The DID ``handle`` stands for: the one the domain names, and only
        if that DID's document claims the handle back."""
        handle = _core.handle_normalize(handle, self._allow_tlds)
        did = await self.lookup(handle)
        document_id, also_known_as = await self._document(did)
        _core.handle_check_claim(document_id, also_known_as, handle, did)
        return did

    async def handle_of(self, did: str) -> str | None:
        """The handle ``did`` goes by: the one its document claims (the first
        valid ``at://`` name in ``alsoKnownAs``; the DID spec ignores the
        rest), when that handle's domain names ``did`` back. ``None`` when it
        claims none, or its domain names no DID or another one. A domain that
        could not be asked raises ``HandleUnreachable``, since it may answer
        later."""
        document_id, also_known_as = await self._document(did)
        handle = _core.handle_claimed_handle(also_known_as)
        if handle is None:
            return None
        _core.handle_check_claim(document_id, also_known_as, handle, did)
        try:
            named = await self.lookup(handle)
        except HandleUnreachable:
            raise
        except HandleError:
            return None
        return handle if named == did else None
