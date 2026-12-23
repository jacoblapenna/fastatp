"""did:web resolution on this LAN.

Production verifiers fetch https://<domain>/.well-known/did.json, and a default
FastATP peer then checks the key history (the chain) the identity serves beside
it. This LAN has no certificate authority, so the same resolvers are handed an
HTTP client that speaks plain http to the same URLs. That is the only stand-in
in this lab: every script here checks chains, as a default peer does.
"""

import httpx

from fastatp import ContinuityResolver, WebResolver
from fastatp.did.resolver import did_web_url
from fastatp.exceptions import DIDError


class _PlainHTTP(httpx.AsyncHTTPTransport):
    # httpx lets you swap the layer that actually sends a request. This is the
    # normal sender with one change: whatever URL the resolver built, send it
    # over http instead of https. The resolver never knows and never cares.
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request.url = request.url.copy_with(scheme="http")
        return await super().handle_async_request(request)


def documents() -> WebResolver:
    # The DID document alone, checked against nothing: WebResolver() with no
    # arguments, but over plain http.
    #
    # Why https matters in production. A signature proves "signed by key K".
    # The DID document is what turns that into "signed by alice": it is where a
    # reader first learns that K is alice's key. If that one fetch goes over
    # plain http, anyone between the reader and alice (a bad router, a laptop on
    # the same Wi-Fi) can answer first with a document naming a public key
    # whose private half they hold. From then on the reader verifies the
    # impostor's records and rejects alice's, and every check passes honestly.
    # TLS makes that fetch untamperable. This lab has no one who tampers with
    # that fetch, which is the only reason the shortcut is safe here.
    return WebResolver(client=httpx.AsyncClient(transport=_PlainHTTP()))


async def fetch_chain(twin: str) -> dict | None:
    # did:web:alice.lan:<slug> is the document at alice.lan/<slug>/did.json,
    # and the chain sits beside it. The library fetches it over https; this
    # is the same fetch over plain http, for the same reason as above.
    beside = did_web_url(twin).replace("https://", "http://").removesuffix("did.json")
    try:
        async with httpx.AsyncClient(timeout=5) as http:
            response = await http.get(beside + "chain.json")
    except httpx.HTTPError as down:
        raise DIDError(f"no answer from {beside}chain.json: {down}") from None
    if response.status_code == 404:
        return None  # no chain there: the resolver refuses a DID without one
    if response.status_code != 200:
        raise DIDError(f"{beside}chain.json answered {response.status_code}")
    try:
        return response.json()
    except ValueError as malformed:
        raise DIDError(f"{beside}chain.json was not JSON: {malformed}") from None


def resolver() -> ContinuityResolver:
    # Every script in the lab calls this instead of ContinuityResolver()
    # directly, so the stand-in lives in exactly one place. ContinuityResolver()
    # with no arguments is the production behaviour: it resolves the document,
    # then refuses it unless the chain proves the pen in it, and refuses a DID
    # with no chain at all.
    return ContinuityResolver(documents(), chain_fetch=fetch_chain)
