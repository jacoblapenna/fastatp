"""A handle resolves to a DID only when the domain names the DID and the
DID's document claims the handle back (fastatp.did.handle)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from fastatp import HandleError, HandleResolver, build_did_document
from fastatp.crypto import generate_keypair
from fastatp.did.document import DIDDocument
from fastatp.exceptions import DIDNotFound, HandleNotClaimed, HandleNotFound, HandleUnreachable
from fastatp.identity import Identity

ALICE = "did:web:alice.com"
KEY = generate_keypair().public_key()


def documents(entries: dict[str, list[str]]):
    async def resolve(did: str) -> DIDDocument | None:
        if did not in entries:
            return None
        return build_did_document(
            did=did, signing_key=KEY, also_known_as=[f"at://{h}" for h in entries[did]]
        )

    return resolve


class Dns:
    def __init__(self, records: dict[str, list[str]] | None = None, down: bool = False) -> None:
        self.records = records or {}
        self.down = down
        self.asked: list[str] = []

    async def __call__(self, name: str) -> list[str]:
        self.asked.append(name)
        if self.down:
            raise TimeoutError("no DNS")
        return self.records.get(name, [])


def web(pages: dict[str, tuple[int, str]]) -> tuple[httpx.AsyncClient, list[str]]:
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        status, body = pages.get(str(request.url), (404, ""))
        return httpx.Response(status, text=body)

    return httpx.AsyncClient(transport=httpx.MockTransport(answer)), asked


WELL_KNOWN = "https://alice.com/.well-known/atproto-did"


async def test_a_dns_record_names_the_did_and_https_is_not_asked() -> None:
    client, asked = web({})
    handles = HandleResolver(
        documents({ALICE: ["alice.com"]}),
        dns=Dns({"_atproto.alice.com": ["did=did:web:alice.com"]}),
        client=client,
    )
    assert await handles.resolve("@Alice.com") == ALICE
    assert asked == []


async def test_a_well_known_answer_names_the_did_when_dns_has_none() -> None:
    dns = Dns({"_atproto.alice.com": ["v=spf1 -all"]})
    client, _ = web({WELL_KNOWN: (200, "did:web:alice.com\n")})
    handles = HandleResolver(documents({ALICE: ["alice.com"]}), dns=dns, client=client)
    assert await handles.resolve("alice.com") == ALICE
    assert dns.asked == ["_atproto.alice.com"]


async def test_https_answers_when_dns_is_unreachable_or_absent() -> None:
    client, _ = web({WELL_KNOWN: (200, "did:web:alice.com")})
    down = HandleResolver(documents({ALICE: ["alice.com"]}), dns=Dns(down=True), client=client)
    assert await down.resolve("alice.com") == ALICE
    no_dns = HandleResolver(documents({ALICE: ["alice.com"]}), dns=None, client=client)
    assert await no_dns.resolve("alice.com") == ALICE


async def test_when_dns_and_https_disagree_dns_wins() -> None:
    client, _ = web({WELL_KNOWN: (200, "did:web:eve.com")})
    handles = HandleResolver(
        documents({ALICE: ["alice.com"], "did:web:eve.com": ["alice.com"]}),
        dns=Dns({"_atproto.alice.com": ["did=did:web:alice.com"]}),
        client=client,
    )
    assert await handles.resolve("alice.com") == ALICE


async def test_a_document_that_does_not_claim_the_handle_refuses_it() -> None:
    client, _ = web({})
    handles = HandleResolver(
        documents({ALICE: ["other.com"]}),
        dns=Dns({"_atproto.alice.com": ["did=did:web:alice.com"]}),
        client=client,
    )
    with pytest.raises(HandleNotClaimed):
        await handles.resolve("alice.com")
    # the domain's half alone still answers, for a caller that checks the rest
    assert await handles.lookup("alice.com") == ALICE


async def test_a_handle_no_domain_names_is_not_found_and_says_what_was_asked() -> None:
    client, _ = web({})
    handles = HandleResolver(documents({ALICE: ["alice.com"]}), dns=Dns(), client=client)
    with pytest.raises(HandleNotFound) as caught:
        await handles.resolve("alice.com")
    assert "_atproto.alice.com" in str(caught.value)
    assert "404" in str(caught.value)


async def test_two_dids_in_dns_or_a_reserved_name_are_refused_before_anything_is_fetched() -> None:
    client, asked = web({})
    handles = HandleResolver(
        documents({}),
        dns=Dns({"_atproto.alice.com": ["did=did:web:alice.com", "did=did:web:eve.com"]}),
        client=client,
    )
    with pytest.raises(HandleError, match="more than one DID"):
        await handles.resolve("alice.com")
    with pytest.raises(HandleError, match=r"\.local"):
        await handles.resolve("alice.local")
    assert asked == []


async def test_a_handle_naming_an_unknown_did_raises_did_not_found() -> None:
    client, _ = web({})
    handles = HandleResolver(
        documents({}), dns=Dns({"_atproto.alice.com": ["did=did:web:alice.com"]}), client=client
    )
    with pytest.raises(DIDNotFound):
        await handles.resolve("alice.com")


async def test_a_did_goes_by_the_handle_it_claims_first_when_that_names_it_back() -> None:
    client, _ = web({})

    def alice() -> Dns:
        return Dns({"_atproto.alice.com": ["did=did:web:alice.com"]})

    handles = HandleResolver(
        documents({ALICE: ["Alice.com", "other.com"]}), dns=alice(), client=client
    )
    assert await handles.handle_of(ALICE) == "alice.com"
    # only the first claimed handle counts: a later one is never looked up
    dns = Dns(
        {
            "_atproto.stolen.com": ["did=did:web:eve.com"],
            "_atproto.alice.com": ["did=did:web:alice.com"],
        }
    )
    first_stolen = HandleResolver(
        documents({ALICE: ["stolen.com", "alice.com"]}), dns=dns, client=client
    )
    assert await first_stolen.handle_of(ALICE) is None
    assert dns.asked == ["_atproto.stolen.com"]
    none = HandleResolver(documents({ALICE: []}), dns=alice(), client=client)
    assert await none.handle_of(ALICE) is None


def down_web() -> httpx.AsyncClient:
    def answer(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("no answer", request=request)

    return httpx.AsyncClient(transport=httpx.MockTransport(answer))


async def test_a_lookup_that_could_not_ask_is_unreachable_not_absent() -> None:
    handles = HandleResolver(
        documents({ALICE: ["alice.com"]}), dns=Dns(down=True), client=down_web()
    )
    with pytest.raises(HandleUnreachable):
        await handles.resolve("alice.com")
    # DNS answered nothing and HTTPS could not be asked: still not a verdict
    half = HandleResolver(documents({ALICE: ["alice.com"]}), dns=Dns(), client=down_web())
    with pytest.raises(HandleUnreachable):
        await half.resolve("alice.com")
    # and handle_of says so, where a domain that answered "none" is None
    with pytest.raises(HandleUnreachable):
        await half.handle_of(ALICE)


async def test_an_answer_too_long_to_be_a_did_is_not_read_whole() -> None:
    client, _ = web({WELL_KNOWN: (200, "did:web:alice.com" + " " * 10_000)})
    handles = HandleResolver(documents({ALICE: ["alice.com"]}), dns=None, client=client)
    with pytest.raises(HandleUnreachable, match="longer than"):
        await handles.resolve("alice.com")


async def test_a_host_the_policy_refuses_is_asked_of_dns_alone() -> None:
    client, asked = web({WELL_KNOWN: (200, "did:web:alice.com")})
    dns = Dns()
    handles = HandleResolver(
        documents({ALICE: ["alice.com"]}),
        dns=dns,
        client=client,
        host_policy=lambda host: host != "alice.com",
    )
    with pytest.raises(HandleNotFound, match="host policy"):
        await handles.resolve("alice.com")
    assert asked == []
    assert dns.asked == ["_atproto.alice.com"]


async def test_an_answer_that_trickles_past_the_timeout_is_cut_off() -> None:
    async def slowly():
        yield b"did:web:"
        await asyncio.sleep(5)
        yield b"alice.com"

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=slowly())

    client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    handles = HandleResolver(
        documents({ALICE: ["alice.com"]}), dns=None, client=client, timeout=0.2
    )
    with pytest.raises(HandleUnreachable, match="no answer within"):
        await handles.resolve("alice.com")


async def test_a_document_for_another_did_claims_nothing() -> None:
    async def liar(did: str) -> DIDDocument:
        return build_did_document(
            did="did:web:eve.com", signing_key=KEY, also_known_as=["at://alice.com"]
        )

    client, _ = web({})
    handles = HandleResolver(
        liar, dns=Dns({"_atproto.alice.com": ["did=did:web:alice.com"]}), client=client
    )
    with pytest.raises(HandleError, match=r"eve\.com"):
        await handles.resolve("alice.com")
    with pytest.raises(HandleError):
        await handles.handle_of(ALICE)


async def test_an_identity_claims_its_handle_first_in_its_document() -> None:
    identity = await Identity.bootstrap(domain="alice.com", ephemeral_ok=True)
    plain = identity.pretty_document()
    named = identity.pretty_document(handle="Alice.COM")
    assert named.also_known_as == ["at://alice.com", *plain.also_known_as]
    with pytest.raises(HandleError):
        identity.pretty_document(handle="alice.local")


async def test_a_handle_under_a_private_name_resolves_where_the_app_allows_it() -> None:
    peer = "did:web:peer.plant.internal"
    identity = await Identity.bootstrap(domain="peer.plant.internal", ephemeral_ok=True)
    with pytest.raises(HandleError, match="may allow it"):
        identity.pretty_document(handle="alice.plant.internal")
    document = identity.pretty_document(handle="Alice.Plant.Internal", allow_tlds=["internal"])
    assert document.also_known_as[0] == "at://alice.plant.internal"

    async def resolve(did: str) -> DIDDocument | None:
        return document if did == peer else None

    over_dns = Dns({"_atproto.alice.plant.internal": [f"did={peer}"]})
    client, _ = web({})
    handles = HandleResolver(resolve, dns=over_dns, client=client, allow_tlds=["internal"])
    assert await handles.resolve("alice.plant.internal") == peer
    assert await handles.handle_of(peer) == "alice.plant.internal"
    client, _ = web({"https://alice.plant.internal/.well-known/atproto-did": (200, peer)})
    handles = HandleResolver(resolve, dns=None, client=client, allow_tlds=[".internal"])
    assert await handles.resolve("alice.plant.internal") == peer

    # with atproto's rules, nothing is asked of DNS or HTTPS
    dns, (client, asked) = Dns(), web({})
    with pytest.raises(HandleError):
        await HandleResolver(resolve, dns=dns, client=client).resolve("alice.plant.internal")
    assert dns.asked == [] and asked == []
    # and only the names a private network uses can be allowed
    for tld in ["onion", "localhost", "com"]:
        with pytest.raises(ValueError, match="cannot be allowed"):
            HandleResolver(resolve, allow_tlds=[tld])
        with pytest.raises(ValueError, match="cannot be allowed"):
            identity.pretty_document(handle="alice.plant.internal", allow_tlds=[tld])
        with pytest.raises(ValueError, match="cannot be allowed"):
            identity.pretty_document(allow_tlds=[tld])
