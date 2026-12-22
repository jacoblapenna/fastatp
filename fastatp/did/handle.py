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

from collections.abc import Awaitable, Callable

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from fastatp import _core
from fastatp.did.resolver import DIDResolver
from fastatp.exceptions import DIDNotFound, DIDResolutionTimeout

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
    """

    def __init__(
        self,
        resolver: DIDResolver,
        *,
        dns: TxtLookup | None = system_txt,
        client: httpx.AsyncClient | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._resolver = resolver
        self._dns = dns
        self._client = client
        self._timeout = timeout

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(follow_redirects=False)
        return self._client

    async def aclose(self) -> None:
        """Close the HTTP client."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def lookup(self, handle: str) -> str:
        """The DID the domain names for ``handle``, before the DID's
        document is asked: half the check. Use :meth:`resolve` unless you
        mean to do the other half yourself."""
        handle = _core.handle_normalize(handle)
        tried: list[str] = []
        if self._dns is not None:
            name = _core.handle_dns_name(handle)
            try:
                records = await self._dns(name)
            except Exception as exc:  # an unreachable DNS falls through to HTTPS
                tried.append(f"{name}: {exc}")
            else:
                did = _core.handle_did_from_txt(name, records)
                if did is not None:
                    return did
                tried.append(f"{name} has no did= record")
        url = _core.handle_well_known_url(handle)
        try:
            response = await self._get_client().get(url, timeout=self._timeout)
        except httpx.HTTPError as exc:
            tried.append(f"{url}: {exc}")
        else:
            did = _core.handle_did_from_well_known(url, response.status_code, response.content)
            if did is not None:
                return did
            tried.append(f"{url} answered {response.status_code}")
        _core.handle_not_found(handle, "; ".join(tried))

    async def _also_known_as(self, did: str) -> list[str]:
        document = await self._resolver(did)
        if document is None:
            raise DIDNotFound(did)
        return list(document.also_known_as)

    async def resolve(self, handle: str) -> str:
        """The DID ``handle`` stands for: the one the domain names, and only
        if that DID's document claims the handle back."""
        handle = _core.handle_normalize(handle)
        did = await self.lookup(handle)
        _core.handle_check_claim(await self._also_known_as(did), handle, did)
        return did

    async def handle_of(self, did: str) -> str | None:
        """The handle ``did`` goes by: the first ``at://`` name its document
        claims whose domain names ``did`` back. ``None`` when it claims none,
        or none that checks out."""
        for handle in _core.handle_claimed_handles(await self._also_known_as(did)):
            try:
                named = await self.lookup(handle)
            except Exception:  # a claimed handle that does not check out is skipped
                continue
            if named == did:
                return handle
        return None
