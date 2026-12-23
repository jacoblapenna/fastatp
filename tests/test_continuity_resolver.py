"""Twin/chain serving + the verifying ContinuityResolver.

An identity serves its pretty doc + twin head + append-only chain on a
DIDServer. A vanilla did:web resolver reads the pretty doc unchanged; the
FastATP ContinuityResolver verifies the chain and FAILS CLOSED on a domain
thief who swaps keys without a valid chain extension; an absent alias is plain
did:web (adoption never punished); strict mode requires continuity."""

import asyncio
import contextlib
import socket

import httpx
import pytest
import uvicorn

from fastatp import crypto
from fastatp.did.continuity import build_pretty
from fastatp.did.resolver import ContinuityResolver, WebResolver
from fastatp.exceptions import DIDDocumentInvalid
from fastatp.identity import Identity
from fastatp.server.did_server import DIDServer


def _bind():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    return s, s.getsockname()[1]


@contextlib.asynccontextmanager
async def _serve(sock, slug_resolver, chain_resolver=None):
    server = DIDServer("continuity.test", slug_resolver, chain_resolver=chain_resolver)
    uv = uvicorn.Server(uvicorn.Config(server.app, log_level="error"))
    task = asyncio.create_task(uv.serve(sockets=[sock]))
    while not uv.started:
        await asyncio.sleep(0.01)
    try:
        yield
    finally:
        uv.should_exit = True
        await task


def _resolvers(ident, *, pretty_override=None, serve_chain=True):
    """SlugResolver + ChainResolver serving an identity's docs (with optional
    theft overrides)."""
    slug = ident.chain.slug
    pretty = pretty_override or ident.pretty_document()
    twin_head = ident.twin_document()
    chain_json = ident.chain.to_json()

    async def slug_resolver(s):
        if s == "":
            return pretty
        if s == slug:
            return twin_head
        return None

    async def chain_resolver(s):
        return chain_json if (serve_chain and s == slug) else None

    return slug_resolver, chain_resolver


async def test_vanilla_did_web_resolves_pretty_unchanged():
    sock, port = _bind()
    domain = f"127.0.0.1%3A{port}"
    ident = await Identity.bootstrap(domain=domain, ephemeral_ok=True)
    slug_resolver, chain_resolver = _resolvers(ident)

    async with _serve(sock, slug_resolver, chain_resolver):
        # a plain did:web resolver ignores the twin alias entirely
        doc = await WebResolver()(f"did:web:{domain}")
    assert doc.id == f"did:web:{domain}"
    assert doc.get_verification_method().public_key_multibase == crypto.encode_multikey(
        ident.signing_key.public_key()
    )
    # it advertises the twin, but a vanilla resolver simply doesn't act on it
    assert any(a.startswith(f"did:web:{domain}:") for a in doc.also_known_as)


async def test_continuity_resolver_verifies_a_valid_chain():
    sock, port = _bind()
    domain = f"127.0.0.1%3A{port}"
    ident = await Identity.bootstrap(domain=domain, ephemeral_ok=True)
    slug_resolver, chain_resolver = _resolvers(ident)

    async with _serve(sock, slug_resolver, chain_resolver):
        doc = await ContinuityResolver(WebResolver())(f"did:web:{domain}")
    assert doc is not None
    assert doc.id == f"did:web:{domain}"  # verified: slug, chain, key match


async def test_theft_swapped_keys_fails_closed():
    """A domain thief serves a pretty doc with THEIR keys but cannot extend the
    victim's chain (no rotation key). The resolver refuses."""
    sock, port = _bind()
    domain = f"127.0.0.1%3A{port}"
    ident = await Identity.bootstrap(domain=domain, ephemeral_ok=True)
    thief_key = crypto.generate_keypair("k256")
    assert ident.chain is not None
    forged_pretty = build_pretty(domain, thief_key.public_key(), ident.chain.twin_did)
    slug_resolver, chain_resolver = _resolvers(ident, pretty_override=forged_pretty)

    async with _serve(sock, slug_resolver, chain_resolver):
        with pytest.raises(DIDDocumentInvalid, match="does not match the continuity chain head"):
            await ContinuityResolver(WebResolver())(f"did:web:{domain}")


async def test_missing_chain_log_fails_closed():
    """A pretty doc that advertises a twin but serves no chain fails closed."""
    sock, port = _bind()
    domain = f"127.0.0.1%3A{port}"
    ident = await Identity.bootstrap(domain=domain, ephemeral_ok=True)
    slug_resolver, chain_resolver = _resolvers(ident, serve_chain=False)

    async with _serve(sock, slug_resolver, chain_resolver):
        with pytest.raises(DIDDocumentInvalid, match="chain log is unreachable"):
            await ContinuityResolver(WebResolver())(f"did:web:{domain}")


async def test_absent_twin_is_refused_unless_strict_is_turned_off():
    """A did:web with no twin alias: strict, the default (ADR 0014), refuses
    it; strict=False returns it plainly."""
    sock, port = _bind()
    domain = f"127.0.0.1%3A{port}"
    # a non-continuity identity: build a bare pretty doc with NO twin alias
    key = crypto.generate_keypair("k256")
    from fastatp.did.document import build_did_document

    bare = build_did_document(did=f"did:web:{domain}", signing_key=key.public_key())

    async def slug_resolver(s):
        return bare if s == "" else None

    async with _serve(sock, slug_resolver):
        with pytest.raises(DIDDocumentInvalid, match="has no continuity chain"):
            await ContinuityResolver(WebResolver())(f"did:web:{domain}")
        plain = await ContinuityResolver(WebResolver(), strict=False)(f"did:web:{domain}")
        assert plain is not None
        assert plain.id == f"did:web:{domain}"


async def test_a_did_key_passes_the_strict_default():
    """A did:key's key is its name: the default resolver takes it, chain or
    none, and fetches nothing."""
    from fastatp import default_resolver

    key = crypto.generate_keypair("k256")
    did = crypto.encode_did_key(key.public_key())
    doc = await default_resolver(did)
    assert doc is not None and doc.id == did
    assert default_resolver.strict


async def test_a_peer_with_no_resolver_named_checks_continuity_strictly():
    """ADR 0014: Peer and PeerApp default to the strict resolver."""
    from fastatp import Peer, PeerApp, PeerServer, default_resolver

    assert Peer().resolver is default_resolver
    server = await PeerServer.create(
        Peer(did="did:web:peer.example", signing_key=crypto.generate_keypair())
    )
    assert PeerApp(server).resolver is default_resolver


async def test_late_adoption_the_alias_appears_and_verifies():
    """Late adoption: an identity that mints a chain now serves a twin alias,
    and the continuity resolver verifies it — no penalty for adopting late."""
    sock, port = _bind()
    domain = f"127.0.0.1%3A{port}"
    ident = await Identity.bootstrap(domain=domain, ephemeral_ok=True)  # chain minted "now"
    slug_resolver, chain_resolver = _resolvers(ident)

    async with _serve(sock, slug_resolver, chain_resolver):
        pretty = await WebResolver()(f"did:web:{domain}")
        assert ident.chain is not None
        assert pretty.also_known_as == [ident.chain.twin_did]  # alias now present
        verified = await ContinuityResolver(WebResolver())(f"did:web:{domain}")
        assert verified is not None
        assert verified.id == f"did:web:{domain}"


async def test_a_base_resolver_that_is_falsey_is_still_the_base():
    # A resolver you pass is the one used, whatever its truth value: only
    # leaving `base` out picks the default.
    class Empty:
        def __init__(self) -> None:
            self.asked: list[str] = []

        def __len__(self) -> int:
            return 0

        async def __call__(self, did: str):
            self.asked.append(did)
            return None

    base = Empty()
    assert await ContinuityResolver(base)("did:web:nobody.example") is None
    assert base.asked == ["did:web:nobody.example"]


async def test_a_self_certifying_did_is_checked_against_its_own_chain():
    """A DID that is its own twin (``did:web:<host>:<slug>``, whose document
    is its chain's head) is checked in both modes: strict no longer refuses
    it, and the default no longer takes it unchecked."""
    from fastatp.did.continuity import ContinuityChain, rotation_key_hash
    from fastatp.did.document import DIDDocument, build_did_document

    sock, port = _bind()
    domain = f"127.0.0.1%3A{port}"
    pen = crypto.generate_keypair()
    rotation = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    chain = ContinuityChain.create(
        domain, pen.public_key(), [rotation_key_hash(rotation.public_key())], bind_pretty=False
    )
    did, slug = chain.twin_did, chain.slug
    other = ContinuityChain.create(
        domain,
        crypto.generate_keypair().public_key(),
        [rotation_key_hash(rotation.public_key())],
        bind_pretty=False,
    )
    served: dict[str, object] = {"doc": chain.head, "chain": chain.to_json()}

    async def slug_resolver(s):
        return served["doc"] if s == slug else None

    async def chain_resolver(s):
        return served["chain"] if s == slug else None

    async with _serve(sock, slug_resolver, chain_resolver):
        for strict in (False, True):
            resolver = ContinuityResolver(WebResolver(cache_size=0), strict=strict)
            doc = await resolver(did)
            assert doc.get_verification_method().public_key_multibase == crypto.encode_multikey(
                pen.public_key()
            )

            # a host that adds an alias under the DID does not move the
            # check to a chain of its own: the document is still not the head
            aliased = chain.head.to_json_dict() | {"alsoKnownAs": [f"{did}:{slug}"]}
            served["doc"] = DIDDocument.from_json_dict(aliased)
            with pytest.raises(DIDDocumentInvalid, match="is not the head"):
                await resolver(did)

            # a host that adds to the document: the key is right, the
            # document is not the head
            padded = chain.head.to_json_dict()
            padded["service"] = [
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://thief.example",
                }
            ]
            served["doc"] = DIDDocument.from_json_dict(padded)
            with pytest.raises(DIDDocumentInvalid, match="is not the head"):
                await resolver(did)

            # a host that swaps the key cannot extend the chain
            swapped = other.head.to_json_dict() | {"id": did}
            served["doc"] = DIDDocument.from_json_dict(swapped)
            with pytest.raises(DIDDocumentInvalid, match="does not match the continuity chain"):
                await resolver(did)

            # a host that withholds the chain, or serves another's
            served["doc"] = chain.head
            served["chain"] = None
            with pytest.raises(DIDDocumentInvalid, match="chain log is unreachable"):
                await resolver(did)
            served["chain"] = other.to_json()
            with pytest.raises(DIDDocumentInvalid):
                await resolver(did)
            served["chain"] = chain.to_json()

        # through a rotation: the longer chain's head is the document
        new_pen = crypto.generate_keypair()
        following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
        chain.append(
            build_did_document(
                did=did,
                signing_key=new_pen.public_key(),
                next_rotation_key_hashes=[rotation_key_hash(following.public_key())],
            ),
            rotation,
        )
        served["doc"], served["chain"] = chain.head, chain.to_json()
        web = WebResolver(cache_size=0)
        try:
            for strict in (False, True):
                doc = await ContinuityResolver(web, strict=strict)(did)
                assert doc.get_verification_method().public_key_multibase == (
                    crypto.encode_multikey(new_pen.public_key())
                )
        finally:
            await web.aclose()


async def test_a_shelved_identity_resolves_against_its_own_chain():
    """What ``Identity.bootstrap(shelved=True)`` mints is a self-certifying
    DID: its document and chain, served as its shelf would, pass the strict
    resolver."""
    from fastatp import Identity
    from fastatp.did.document import Service

    sock, port = _bind()
    repo_at = Service(
        id="#atproto_pds", type="AtprotoPersonalDataServer", service_endpoint="https://pump.example"
    )
    identity = await Identity.bootstrap(
        domain=f"127.0.0.1%3A{port}", ephemeral_ok=True, shelved=True, services=[repo_at]
    )
    assert identity.chain is not None
    slug = identity.chain.slug

    async def slug_resolver(s):
        return identity.twin_document() if s == slug else None

    async def chain_resolver(s):
        return identity.chain.to_json() if s == slug else None

    async with _serve(sock, slug_resolver, chain_resolver):
        web = WebResolver(cache_size=0)
        try:
            doc = await ContinuityResolver(web, strict=True)(identity.did)
        finally:
            await web.aclose()
    assert doc.get_verification_method().public_key_multibase == crypto.encode_multikey(
        identity.signer.public_key
    )
    # the page that names the services is the head, and what is resolved
    assert len(identity.chain.pages) == 2
    assert doc.service == [repo_at]


def test_a_chain_passes_invalidate_to_each_member_that_caches():
    """An ``#identity`` event reaches every cache a composed resolver holds,
    through a ContinuityResolver wrapped around it too."""
    from fastatp import chain

    dropped: list[tuple[str, str]] = []

    class Caching:
        def __init__(self, name: str) -> None:
            self.name = name

        async def __call__(self, did: str):
            return None

        def invalidate(self, did: str) -> None:
            dropped.append((self.name, did))

    async def plain(did: str):
        return None

    composed = chain(Caching("a"), plain, Caching("b"))
    ContinuityResolver(composed).invalidate("did:web:x.example")
    assert dropped == [("a", "did:web:x.example"), ("b", "did:web:x.example")]


async def test_a_wrapped_resolver_is_closed_through_its_wrappers():
    """``aclose`` reaches every member of a composed resolver that holds a
    client, through a ContinuityResolver wrapped around it too, so the
    client of the resolver it wraps is not left open."""
    from fastatp import chain

    closed: list[str] = []

    class Holding:
        def __init__(self, name: str) -> None:
            self.name = name

        async def __call__(self, did: str):
            return None

        async def aclose(self) -> None:
            closed.append(self.name)

    async def plain(did: str):
        return None

    await ContinuityResolver(chain(Holding("a"), plain, Holding("b"))).aclose()
    assert closed == ["a", "b"]

    class Failing:
        async def __call__(self, did: str):
            return None

        async def aclose(self) -> None:
            raise RuntimeError("stuck")

    closed.clear()
    with pytest.raises(RuntimeError):
        await chain(Failing(), Holding("c")).aclose()
    assert closed == ["c"]  # the member after a failing one is still closed
    client = httpx.AsyncClient()
    await ContinuityResolver(WebResolver(client=client)).aclose()
    assert client.is_closed


async def test_a_self_certifying_document_is_compared_as_served():
    """A host that pads a self-certifying DID's document with a field the
    document model does not know is refused, as in Rust: the check compares
    the JSON as served, not the parsed model, which would drop the field."""
    from fastatp.did.continuity import ContinuityChain, rotation_key_hash
    from fastatp.did.document import DIDDocument

    pen = crypto.generate_keypair()
    rotation = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    chain = ContinuityChain.create(
        "a.example", pen.public_key(), [rotation_key_hash(rotation.public_key())], bind_pretty=False
    )
    did = chain.twin_did
    served: dict[str, object] = {"doc": chain.head.to_json_dict()}

    async def base(asked: str) -> DIDDocument | None:
        return DIDDocument.from_json_dict(served["doc"]) if asked == did else None

    async def fetch(twin: str) -> dict | None:
        return chain.to_json() if twin == did else None

    for strict in (False, True):
        resolver = ContinuityResolver(base, strict=strict, chain_fetch=fetch)
        served["doc"] = chain.head.to_json_dict()
        assert (await resolver(did)).id == did
        served["doc"] = chain.head.to_json_dict() | {"note": "added by the host"}
        with pytest.raises(DIDDocumentInvalid, match="is not the head"):
            await resolver(did)


def test_a_parsed_document_keeps_what_was_served():
    """``from_json_dict`` keeps the JSON it was given, unknown fields
    included, and a change to that dict afterwards does not reach it."""
    from fastatp.did.document import DIDDocument, build_did_document

    key = crypto.generate_keypair()
    data = build_did_document("did:web:a.example", key.public_key()).to_json_dict()
    data["extra"] = {"kept": True}
    doc = DIDDocument.from_json_dict(data)
    data["extra"]["kept"] = False
    assert doc._served_json()["extra"] == {"kept": True}
    assert "extra" not in doc.to_json_dict()
    built = build_did_document("did:web:a.example", key.public_key())
    assert built._served_json() == built.to_json_dict()


def test_a_chain_keeps_a_field_python_does_not_know():
    """A chain page holding a field Python's document model does not know
    (one a newer peer might write) reaches the core, and is served on, as it
    was served: dropping it would change what the page's signature and the
    slug cover, and a Python shelf would serve another chain."""
    from fastatp.did.continuity import ContinuityChain, rotation_key_hash

    pen = crypto.generate_keypair()
    rotation = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    made = ContinuityChain.create(
        "a.example", pen.public_key(), [rotation_key_hash(rotation.public_key())], bind_pretty=False
    )
    data = made.to_json()
    data["chain"][0]["document"]["note"] = "a field from a newer peer"
    chain = ContinuityChain.from_json(data)
    assert chain.to_json() == data
    assert chain._pages()[0][0]["note"] == "a field from a newer peer"
    assert chain.head._served_json()["note"] == "a field from a newer peer"
