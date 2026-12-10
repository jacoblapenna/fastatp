"""A resolver told to reach only public addresses checks where a host's
name points, and connects to the address it checked.

A did:web names a host its author chose, and where that name points is the
author's choice too. ``host_policy`` sees only the name. These tests pin
what ``public_addresses_only`` adds, and that it is off unless asked for.
"""

import asyncio
import contextlib
import socket

import httpx
import pytest
import uvicorn

from fastatp import _core, build_did_document, crypto
from fastatp.did import resolver as resolver_module
from fastatp.did.resolver import ContinuityResolver, WebResolver
from fastatp.exceptions import DIDDocumentInvalid, DIDNotFound, DIDResolutionTimeout
from fastatp.identity import Identity
from fastatp.server.did_server import DIDServer
from tests._ports import held, held_port

KEY = crypto.generate_keypair("k256")


def _doc_for(did: str) -> dict:
    return build_did_document(did=did, signing_key=KEY.public_key()).to_json_dict()


def _points_at(monkeypatch, *addresses: str) -> None:
    async def lookup(host: str, port: int) -> list[str]:
        return list(addresses)

    monkeypatch.setattr(resolver_module, "_lookup", lookup)


def _resolver(seen: list[httpx.Request], **kwargs) -> WebResolver:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_doc_for("did:web:alice.example"))

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return WebResolver(client=client, **kwargs)


@pytest.mark.parametrize(
    "inside",
    [
        "127.0.0.1",
        "10.0.0.7",
        "172.16.4.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "fd00::1",
        "fe80::1",
        "fe80::1%eth0",
    ],
)
async def test_a_name_that_points_inside_the_network_is_not_fetched(monkeypatch, inside):
    _points_at(monkeypatch, inside)
    seen: list[httpx.Request] = []
    r = _resolver(seen, public_addresses_only=True)
    with pytest.raises(DIDNotFound, match="not a public address"):
        await r("did:web:alice.example")
    assert seen == []
    await r.aclose()


async def test_one_inside_address_among_public_ones_refuses_the_name(monkeypatch):
    _points_at(monkeypatch, "93.184.216.34", "10.0.0.7")
    seen: list[httpx.Request] = []
    r = _resolver(seen, public_addresses_only=True)
    with pytest.raises(DIDNotFound, match=r"10\.0\.0\.7"):
        await r("did:web:alice.example")
    assert seen == []
    await r.aclose()


async def test_the_request_goes_to_the_address_that_was_checked(monkeypatch):
    _points_at(monkeypatch, "93.184.216.34")
    seen: list[httpx.Request] = []
    r = _resolver(seen, public_addresses_only=True)
    doc = await r("did:web:alice.example")
    assert doc.id == "did:web:alice.example"
    (request,) = seen
    # dialled by address, so a second lookup cannot answer differently
    assert request.url.host == "93.184.216.34"
    # still asked for by name, and the certificate is checked against the name
    assert request.headers["host"] == "alice.example"
    assert request.extensions["sni_hostname"] == "alice.example"
    await r.aclose()


async def test_a_port_in_the_did_stays_in_the_host_header(monkeypatch):
    _points_at(monkeypatch, "2606:4700:4700::1111")
    seen: list[httpx.Request] = []
    r = _resolver(seen, public_addresses_only=True)
    with pytest.raises(DIDDocumentInvalid, match="mismatch"):
        await r("did:web:bob.example%3A8443")
    (request,) = seen
    assert request.url.host == "2606:4700:4700::1111"
    assert request.url.port == 8443
    assert request.headers["host"] == "bob.example:8443"
    await r.aclose()


async def test_a_host_written_as_an_inside_address_is_not_fetched():
    seen: list[httpx.Request] = []
    r = _resolver(seen, public_addresses_only=True)
    for did in ("did:web:127.0.0.1%3A8000", "did:web:10.0.0.7", "did:web:localhost%3A8000"):
        with pytest.raises(DIDNotFound, match="not a public address"):
            await r(did)
    assert seen == []
    await r.aclose()


async def test_a_name_that_does_not_resolve_is_not_found(monkeypatch):
    async def lookup(host: str, port: int) -> list[str]:
        raise socket.gaierror("no such name")

    monkeypatch.setattr(resolver_module, "_lookup", lookup)
    r = _resolver([], public_addresses_only=True)
    with pytest.raises(DIDNotFound, match="no such name"):
        await r("did:web:alice.example")
    await r.aclose()


async def test_a_redirect_is_not_followed_whatever_the_client_would_do(monkeypatch):
    """Where a redirect leads was never checked."""
    _points_at(monkeypatch, "93.184.216.34")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(302, headers={"location": "http://127.0.0.1:8000/did.json"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)
    r = WebResolver(client=client, public_addresses_only=True)
    with pytest.raises(DIDNotFound):
        await r("did:web:alice.example")
    assert [request.url.host for request in seen] == ["93.184.216.34"]
    await r.aclose()


async def test_a_checked_address_that_cannot_be_reached_is_passed_over(monkeypatch):
    _points_at(monkeypatch, "93.184.216.34", "93.184.216.35", "93.184.216.36")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        if request.url.host != "93.184.216.36":
            raise httpx.ConnectError("no route", request=request)
        return httpx.Response(200, json=_doc_for("did:web:alice.example"))

    r = WebResolver(
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        public_addresses_only=True,
    )
    doc = await r("did:web:alice.example")
    assert doc.id == "did:web:alice.example"
    assert seen == ["93.184.216.34", "93.184.216.35", "93.184.216.36"]
    await r.aclose()

    # when none answers, the DID does not resolve
    seen.clear()
    _points_at(monkeypatch, "93.184.216.34", "93.184.216.35")
    r = WebResolver(
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        public_addresses_only=True,
    )
    with pytest.raises(DIDNotFound, match="no route"):
        await r("did:web:alice.example")
    assert seen == ["93.184.216.34", "93.184.216.35"]
    await r.aclose()


async def test_every_address_tried_shares_one_time_budget(monkeypatch):
    """A name with many addresses that do not answer costs the timeout once."""
    _points_at(monkeypatch, *(f"93.184.216.{n}" for n in range(1, 40)))
    given: list[float] = []

    class Slow(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            given.append(request.extensions["timeout"]["connect"])
            await asyncio.sleep(0.05)
            raise httpx.ConnectTimeout("no answer", request=request)

    r = WebResolver(
        client=httpx.AsyncClient(transport=Slow()), public_addresses_only=True, timeout=0.2
    )
    started = asyncio.get_running_loop().time()
    with pytest.raises(DIDResolutionTimeout):
        await r("did:web:alice.example")
    assert asyncio.get_running_loop().time() - started < 1.0
    # each attempt was given what was left, and they stopped when it ran out
    assert len(given) < 10 and given == sorted(given, reverse=True)
    await r.aclose()


async def test_a_lookup_that_does_not_answer_in_time_is_a_timeout(monkeypatch):
    async def lookup(host: str, port: int) -> list[str]:
        await asyncio.sleep(30)
        return ["93.184.216.34"]

    monkeypatch.setattr(resolver_module, "_lookup", lookup)
    r = _resolver([], public_addresses_only=True, timeout=0.05)
    with pytest.raises(DIDResolutionTimeout, match="name lookup timed out"):
        await r("did:web:alice.example")
    await r.aclose()


async def test_a_continuity_resolver_asked_for_public_only_fetches_the_document_so_too():
    """With no base given, the default one must not be the shared resolver
    that fetches from anywhere."""
    checked = ContinuityResolver(public_addresses_only=True)
    with pytest.raises(DIDNotFound, match="not a public address"):
        await checked("did:web:127.0.0.1%3A8000")
    assert ContinuityResolver()._base is resolver_module.web_resolver

    # the resolver it made is its own to close; one it was given is not
    owned = ContinuityResolver(public_addresses_only=True)
    made = owned._base
    assert isinstance(made, WebResolver)
    held = made._get_client()
    await owned.aclose()
    assert held.is_closed
    given = WebResolver()
    kept = given._get_client()
    await ContinuityResolver(given, public_addresses_only=True).aclose()
    assert not kept.is_closed
    await given.aclose()
    await ContinuityResolver().aclose()  # nothing of its own: nothing happens


async def test_by_default_the_address_is_not_looked_at(monkeypatch):
    """Peers on one private network resolve each other at private addresses."""

    async def lookup(host: str, port: int) -> list[str]:
        raise AssertionError("looked up")

    monkeypatch.setattr(resolver_module, "_lookup", lookup)
    seen: list[httpx.Request] = []
    r = _resolver(seen)
    await r("did:web:alice.example")
    assert seen[0].url.host == "alice.example"
    await r.aclose()


def test_which_addresses_are_public():
    assert _core.resolve_is_public_address("1.1.1.1")
    assert not _core.resolve_is_public_address("192.168.0.1")
    with pytest.raises(ValueError, match="not an IP address"):
        _core.resolve_is_public_address("alice.example")


# --- against a real server on loopback ---------------------------------------


async def test_a_did_web_on_loopback_resolves_unless_told_public_only():
    port = held_port()
    domain = f"localhost%3A{port}"
    ident = await Identity.bootstrap(domain=domain, ephemeral_ok=True)
    did = f"did:web:{domain}"

    @contextlib.asynccontextmanager
    async def served():
        assert ident.chain is not None
        slug, chain_json = ident.chain.slug, ident.chain.to_json()

        async def slug_resolver(s):
            return {"": ident.pretty_document(), slug: ident.twin_document()}.get(s)

        async def chain_resolver(s):
            return chain_json if s == slug else None

        server = DIDServer("public.test", slug_resolver, chain_resolver=chain_resolver)
        uv = uvicorn.Server(uvicorn.Config(server.app, log_level="error"))
        task = asyncio.create_task(uv.serve(sockets=held(port)))
        while not uv.started:
            await asyncio.sleep(0.01)
        try:
            yield
        finally:
            uv.should_exit = True
            await task

    async with served():
        # the gap this closes: a name pointing at loopback is fetched
        doc = await ContinuityResolver(WebResolver())(did)
        assert doc is not None and doc.id == did

        strict_web = WebResolver(public_addresses_only=True)
        with pytest.raises(DIDNotFound, match="not a public address"):
            await strict_web(did)
        await strict_web.aclose()

        # the chain is fetched from an author-chosen host too
        checked = ContinuityResolver(WebResolver(), public_addresses_only=True)
        with pytest.raises(DIDNotFound, match=r"fetching chain .* not a public address"):
            await checked(did)


# --- the certificate is still checked against the name ------------------------


def _certificate(tmp_path, name: str):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file, key_file


@pytest.mark.parametrize(("asked", "verified"), [("alice.example", True), ("eve.example", False)])
async def test_a_request_sent_to_an_address_is_verified_as_the_name(tmp_path, asked, verified):
    """The server holds a certificate for alice.example only."""
    import ssl

    cert_file, key_file = _certificate(tmp_path, "alice.example")
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    hosts: list[str] = []

    async def app(scope, receive, send):
        assert scope["type"] == "http"
        hosts.append(dict(scope["headers"])[b"host"].decode())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"hello"})

    config = uvicorn.Config(
        app,
        log_level="error",
        ssl_certfile=str(cert_file),
        ssl_keyfile=str(key_file),
        lifespan="off",
    )
    uv = uvicorn.Server(config)
    task = asyncio.create_task(uv.serve(sockets=[sock]))
    while not uv.started:
        await asyncio.sleep(0.01)
    trust = ssl.create_default_context(cafile=str(cert_file))
    try:
        async with httpx.AsyncClient(verify=trust) as client:
            url = httpx.URL(f"https://{asked}:{port}/.well-known/did.json")
            if verified:
                response = await resolver_module._pinned_get(client, url, "127.0.0.1", 5.0)
                assert response.text == "hello"
                assert hosts == [f"alice.example:{port}"]
            else:
                with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    await resolver_module._pinned_get(client, url, "127.0.0.1", 5.0)
                assert hosts == []
    finally:
        uv.should_exit = True
        await task
