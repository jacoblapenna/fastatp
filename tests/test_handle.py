"""A handle resolves to a DID only when the domain names the DID and the
DID's document claims the handle back (fastatp.did.handle)."""

from __future__ import annotations

import httpx
import pytest

from fastatp import HandleError, HandleResolver, build_did_document
from fastatp.crypto import generate_keypair
from fastatp.did.document import DIDDocument
from fastatp.exceptions import DIDNotFound, HandleNotClaimed, HandleNotFound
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


async def test_a_did_goes_by_the_first_handle_it_claims_that_names_it_back() -> None:
    client, _ = web({})
    handles = HandleResolver(
        documents({ALICE: ["stolen.com", "alice.com"]}),
        dns=Dns(
            {
                "_atproto.stolen.com": ["did=did:web:eve.com"],
                "_atproto.alice.com": ["did=did:web:alice.com"],
            }
        ),
        client=client,
    )
    assert await handles.handle_of(ALICE) == "alice.com"
    unclaimed = HandleResolver(
        documents({ALICE: ["stolen.com"]}),
        dns=Dns({"_atproto.stolen.com": ["did=did:web:eve.com"]}),
        client=client,
    )
    assert await unclaimed.handle_of(ALICE) is None


async def test_an_identity_claims_its_handle_first_in_its_document() -> None:
    identity = await Identity.bootstrap(domain="alice.com", ephemeral_ok=True)
    plain = identity.pretty_document()
    named = identity.pretty_document(handle="Alice.COM")
    assert named.also_known_as == ["at://alice.com", *plain.also_known_as]
    with pytest.raises(HandleError):
        identity.pretty_document(handle="alice.local")
