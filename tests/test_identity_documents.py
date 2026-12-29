"""A peer serves its own identity documents, and exports the same bytes.

A public peer answers every lookup of who it is itself: its did:web
document, its twin's document and chain, and the handle file. Exported for
a static host, the files are the same bytes at the same paths, so a
resolver cannot tell the two apart, before or after a rotation.
"""

from pathlib import Path

import httpx

from fastatp import ContinuityResolver, HandleResolver, Identity, IdentityDocuments, _core, crypto
from fastatp.did.resolver import WebResolver

DOMAIN = "alice.test"


async def _no_dns(name: str) -> list[str]:
    return []


async def _looked_up(transport: httpx.AsyncBaseTransport) -> tuple[crypto.AnyPublicKey, str]:
    """The signing key the domain's DID resolves to, through the continuity
    check, and the DID its handle names, both fetched through ``transport``."""
    client = httpx.AsyncClient(transport=transport, base_url=f"https://{DOMAIN}")

    async def chain_fetch(twin: str) -> dict | None:
        response = await client.get(_core.resolve_chain_url(twin))
        return response.json() if response.status_code == 200 else None

    resolver = ContinuityResolver(WebResolver(client=client), strict=True, chain_fetch=chain_fetch)
    document = await resolver(f"did:web:{DOMAIN}")
    assert document is not None
    handles = HandleResolver(resolver, dns=_no_dns, client=client)
    try:
        return document.get_verification_method().public_key(), await handles.resolve(DOMAIN)
    finally:
        await client.aclose()


def _files(directory: Path) -> httpx.MockTransport:
    """A static host serving ``directory``."""

    def answer(request: httpx.Request) -> httpx.Response:
        file = directory / request.url.path.lstrip("/")
        if file.is_file():
            return httpx.Response(200, content=file.read_bytes())
        return httpx.Response(404)

    return httpx.MockTransport(answer)


async def test_a_peer_serves_its_identity_documents_and_exports_the_same_bytes(tmp_path):
    alice = await Identity.bootstrap(domain=DOMAIN, ephemeral_ok=True)
    rotation = alice.rotation_private_key
    assert rotation is not None and alice.chain is not None

    def built():
        return alice.pretty_document(handle=DOMAIN, pds_endpoint=f"https://{DOMAIN}")

    documents = IdentityDocuments()
    documents.publish(alice, built())
    server = alice.create_server(identity_documents=documents)
    slug = alice.chain.slug
    paths = [
        "/.well-known/did.json",
        f"/{slug}/did.json",
        f"/{slug}/chain.json",
        "/.well-known/atproto-did",
    ]
    exported = tmp_path / "site"

    for round in ("minted", "rotated"):
        assert len(documents.export(exported)) == 4, round
        served = httpx.ASGITransport(app=server.app)
        async with httpx.AsyncClient(transport=served, base_url=f"https://{DOMAIN}") as peer:
            for path in paths:
                answer = await peer.get(path)
                assert answer.status_code == 200, (round, path)
                assert answer.headers["cache-control"] == "max-age=60"
                # served and exported, the same bytes at the same paths
                assert answer.content == (exported / path.lstrip("/")).read_bytes(), (round, path)
            handle = await peer.get("/.well-known/atproto-did")
            assert handle.text == alice.did
            assert (await peer.get("/nobody/did.json")).status_code == 404

        # and either resolves, checked against its chain
        for transport in (httpx.ASGITransport(app=server.app), _files(exported)):
            key, did = await _looked_up(transport)
            assert did == alice.did, round
            assert crypto.encode_multikey(key) == crypto.encode_multikey(alice.signer.public_key)

        if round == "minted":
            following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
            await alice.rotate(
                crypto.generate_keypair(),
                rotation,
                next_rotation_keys=[crypto.encode_did_key(following.public_key())],
            )
            # published again, the server answers the new pen at once
            documents.publish(alice, built())


def test_the_bytes_match_the_rust_servers():
    """Served bytes are the core's: compact JSON with its keys in order."""
    written = _core.shelf_document_json({"id": "did:web:a.test", "alsoKnownAs": ["at://a.test"]})
    assert written == b'{"alsoKnownAs":["at://a.test"],"id":"did:web:a.test"}'


async def test_an_export_drops_a_handle_the_document_no_longer_claims(tmp_path):
    alice = await Identity.bootstrap(domain=DOMAIN, ephemeral_ok=True)
    documents = IdentityDocuments()
    pds = f"https://{DOMAIN}"
    documents.publish(alice, alice.pretty_document(handle=DOMAIN, pds_endpoint=pds))
    handle_file = tmp_path / ".well-known" / "atproto-did"
    documents.export(tmp_path)
    assert handle_file.read_text(encoding="utf-8") == alice.did

    # the live server stops answering the handle, and so does the export
    documents.publish(alice, alice.pretty_document(pds_endpoint=pds))
    assert documents.answer("/.well-known/atproto-did") is None
    assert handle_file not in documents.export(tmp_path)
    assert not handle_file.exists()
