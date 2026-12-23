"""Self-certifying did:web continuity — the twin + chain convention.

did:web trusts whatever a domain serves *now*; a lapsed or hijacked domain lets
the new owner publish fresh keys that look exactly like routine rotation. This
module closes that first-contact hole **without a registry**: an
identity keeps a self-certifying **twin** ``did:web:<domain>:<slug>`` whose slug
commits to the hash of its genesis document, serving an append-only chain of
every document it has had. The domain is demoted from deed to shelf: the same
chain served anywhere verifies identically.

Slug recipe (pinned; **did:webvh-inspired, not interoperable** — one
canonicalizer in this codebase, DAG-CBOR):

    slug = base32_lower( sha256( canonical_dag_cbor(genesis WITH the {SCID}
           placeholder in its id) )[:20] )            # 20 bytes -> 32 chars

A document that names itself cannot hash itself, so the genesis is hashed with
a ``{SCID}`` placeholder standing in for the slug (the did:webvh trick), then
the real slug is substituted back. ``verify()`` re-derives the slug the same
way and fails closed on any mismatch. Records never carry any of this — it is
DID-document + resolver discipline only; no wire or Lexicon change.

Pre-rotation (ADR 0004). A page never publishes a rotation public key. Its
document lists ``nextRotationKeyHashes``: the hashes of the keys allowed to sign
the next page. A page after the genesis reveals the one key that signs it
(``rotationKey``), whose hash must be on the previous page, and signs

    canonical_dag_cbor({"document": <this page's document>,
                        "prev": <CID of the previous page's document>})

under the context ``fastatp/continuity``. A key that has signed is spent: no
later page may list its hash again. A key nobody has seen can't be derived, by
a quantum computer or anyone else, so the rotation keys are safe until the
moment they are used up.

The rules are FastATP's Rust core: the hash, the slug, the bytes a page
signs, and what makes a chain hold together. This module keeps the chain as
Pydantic documents, hands them to the core as plain data, and does the
signing, with a key the core never holds.
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from fastatp import _core
from fastatp.crypto import (
    AnyPrivateKey,
    AnyPublicKey,
    _public_bytes,
    decode_did_key,
    encode_did_key,
    sign_any,
)
from fastatp.did.document import DIDDocument, build_did_document
from fastatp.exceptions import DIDDocumentInvalid

# The genesis names itself (its id contains the slug), so it is hashed with a
# fixed placeholder in the slug position — the did:webvh {SCID} trick, but a
# real base32-shaped token (32 chars, all valid base32) so it passes did:web
# syntax validation. Astronomically un-collidable with a real sha256 slug.
SCID_PLACEHOLDER = "scid" * 8

#: The ML-DSA context every rotation signature is made under, so a rotation
#: signature can never be mistaken for any other signature the key could make.
ROTATION_CONTEXT = b"fastatp/continuity"

#: The most of a shelf's answer that is read: a refusal is a few words.
_SHELF_ANSWER_MAX = 64 * 1024


def rotation_key_hash(public_key: AnyPublicKey) -> str:
    """The hash a page lists for a rotation key: a base58btc multihash (sha2-256)
    of the key's multicodec-tagged bytes, the same bytes its ``did:key``
    carries. It names both algorithms, so either can change without a format
    change. Compute it off the serving box and only the hash ever reaches it."""
    return _core.continuity_rotation_key_hash(*_public_bytes(public_key))


def check_rotation_key_hash(value: str) -> None:
    """Raise ``DIDDocumentInvalid`` unless ``value`` has the shape
    :func:`rotation_key_hash` gives: ``z`` + base58btc of a sha2-256
    multihash (``0x12 0x20`` + 32 bytes). A ``did:key`` or any other string
    in a hash list is refused, so a page can't list a key nobody could ever
    match."""
    _core.continuity_check_rotation_key_hash(value)


def _check_hashes(hashes: list[str]) -> None:
    for value in hashes:
        check_rotation_key_hash(value)


def derive_slug(placeholder_doc: DIDDocument) -> str:
    """base32-lower(sha256(canonical DAG-CBOR of the placeholder genesis)[:20]).

    ``placeholder_doc`` MUST carry ``SCID_PLACEHOLDER`` where the slug will go
    (its ``id`` is ``did:web:<domain>:<placeholder>``); everything else is the
    final genesis.
    """
    return _core.continuity_derive_slug(placeholder_doc.to_json_dict())


def _pretty_did(domain: str) -> str:
    return f"did:web:{domain}"


def _placeholder_did(domain: str) -> str:
    return f"did:web:{domain}:{SCID_PLACEHOLDER}"


def _twin_did(domain: str, slug: str) -> str:
    return f"did:web:{domain}:{slug}"


def build_genesis(
    domain: str,
    signing_key: AnyPublicKey,
    next_rotation_key_hashes: list[str],
    *,
    bind_pretty: bool = True,
) -> tuple[str, DIDDocument]:
    """The self-certifying genesis document for ``domain`` and its twin DID.

    ``next_rotation_key_hashes`` are the :func:`rotation_key_hash` values of
    the cold keys allowed to sign page 1. Returns ``(twin_did, genesis_doc)``;
    the genesis binds ``alsoKnownAs -> pretty``.

    ``bind_pretty=False`` mints a **twin-only** genesis: no pretty
    alias — the slug DID *is* the identity. This is the shelved-identity shape:
    a multi-tenant neutral shelf hosts many identities under one domain, and
    the domain's own root document cannot alias to all of them.
    """
    if not next_rotation_key_hashes:
        raise DIDDocumentInvalid("a continuity genesis requires at least one rotation key hash")
    _check_hashes(next_rotation_key_hashes)
    also_known_as = [_pretty_did(domain)] if bind_pretty else []
    placeholder = build_did_document(
        did=_placeholder_did(domain),
        signing_key=signing_key,
        also_known_as=also_known_as,
        next_rotation_key_hashes=next_rotation_key_hashes,
    )
    slug = derive_slug(placeholder)
    twin = _twin_did(domain, slug)
    genesis = build_did_document(
        did=twin,
        signing_key=signing_key,
        also_known_as=also_known_as,
        next_rotation_key_hashes=next_rotation_key_hashes,
    )
    return twin, genesis


def build_pretty(
    domain: str,
    signing_key: AnyPublicKey,
    twin_did: str,
    *,
    handle: str | None = None,
    pds_endpoint: str | None = None,
    allow_tlds: Iterable[str] = (),
) -> DIDDocument:
    """The pretty ``did:web:<domain>`` document: same signing key, ``alsoKnownAs
    -> twin``. Its keys MUST match the chain head (the resolver enforces).

    ``handle`` is claimed ahead of the twin as ``at://<handle>``, lower-cased;
    a name that is not a handle raises ``HandleError``. ``pds_endpoint`` names
    where the DID's repo is served (its ``#atproto_pds`` service).
    ``allow_tlds`` allows a handle under a reserved top-level domain a private
    network uses (``internal``, ``alt`` or ``local``), as
    ``HandleResolver(allow_tlds=)`` does."""
    allowed = _core.handle_allow_tlds(list(allow_tlds))  # raises for one it cannot allow
    names = [twin_did]
    if handle is not None:
        names.insert(0, "at://" + _core.handle_normalize(handle, allowed))
    return build_did_document(
        did=_pretty_did(domain),
        signing_key=signing_key,
        also_known_as=names,
        pds_endpoint=pds_endpoint,
    )


def page_payload(document: DIDDocument, previous: DIDDocument) -> bytes:
    """The bytes a page's rotation key signs: the page's document, tied to the
    exact page before it by that document's CID."""
    return _core.continuity_page_payload(document._served_json(), previous._served_json())


@dataclass
class ChainPage:
    """One document the identity has had. The genesis (page 0) carries no
    ``rotation_key`` and no ``signature``: the slug certifies it. Every later
    page carries the rotation key that signed it, as a ``did:key``."""

    document: DIDDocument
    signature: bytes | None
    rotation_key: str | None = None


class ContinuityChain:
    """An append-only, rotation-signed log of an identity's DID documents."""

    def __init__(self, pages: list[ChainPage]) -> None:
        if not pages:
            raise DIDDocumentInvalid("a continuity chain has at least a genesis page")
        self.pages = pages

    # --- accessors ------------------------------------------------------------

    @property
    def genesis(self) -> DIDDocument:
        return self.pages[0].document

    @property
    def head(self) -> DIDDocument:
        return self.pages[-1].document

    @property
    def twin_did(self) -> str:
        return self.genesis.id

    @property
    def pretty_did(self) -> str:
        # the genesis binds alsoKnownAs -> pretty (verify() checks it is present)
        return self.genesis.also_known_as[0] if self.genesis.also_known_as else ""

    @property
    def slug(self) -> str:
        return self.twin_did.rsplit(":", 1)[-1]

    def spent_rotation_key_hashes(self) -> set[str]:
        """Hashes of every rotation key that has signed a page: none may be
        listed again."""
        return {
            rotation_key_hash(decode_did_key(page.rotation_key))
            for page in self.pages[1:]
            if page.rotation_key is not None
        }

    # --- construction ---------------------------------------------------------

    @classmethod
    def create(
        cls,
        domain: str,
        signing_key: AnyPublicKey,
        next_rotation_key_hashes: list[str],
        *,
        bind_pretty: bool = True,
    ) -> ContinuityChain:
        _twin, genesis = build_genesis(
            domain, signing_key, next_rotation_key_hashes, bind_pretty=bind_pretty
        )
        return cls([ChainPage(genesis, None)])

    def append(self, new_document: DIDDocument, rotation_private_key: AnyPrivateKey) -> ChainPage:
        """Turn the page: sign ``new_document`` with a rotation key the current
        head lists, and append it. The key is spent by this: ``new_document``
        must list the hashes of the next keys, and none of them may be a key
        that has already signed. Every check runs before anything changes."""
        public = rotation_private_key.public_key()
        payload = _core.continuity_prepare_append(
            self._pages(), new_document.to_json_dict(), *_public_bytes(public)
        )
        signature = sign_any(rotation_private_key, payload, context=ROTATION_CONTEXT)
        page = ChainPage(new_document, signature, encode_did_key(public))
        self.pages.append(page)
        return page

    # --- verification (fails closed) ------------------------------------------

    def verify(self) -> None:
        """Raise ``DIDDocumentInvalid`` on ANY inconsistency (fail closed): the
        slug commits to the genesis, the genesis binds to a pretty DID, and
        every later page is signed by a key the page before it listed, never by
        a key already spent, under a stable twin id. A valid chain returns
        None."""
        _core.continuity_verify(self._pages())

    def _pages(self) -> list[tuple[dict[str, Any], str | None, bytes | None]]:
        """The chain as the core takes it: plain data, a page at a time."""
        return [
            (page.document._served_json(), page.rotation_key, page.signature) for page in self.pages
        ]

    # --- serialization --------------------------------------------------------

    async def shelve_to(self, shelf: str, *, timeout: float = 10.0) -> None:
        """Send this chain to the shelf at ``shelf``, the origin of a
        ``DIDServer`` with its shelf intake on (``https://fleet.example``).

        The shelf verifies the chain itself and trusts nothing about the
        sender, so this sends no credential. A rotation is shelved the same
        way: send the longer chain. The same chain again is taken; a
        shorter one is refused. No redirect is followed.

        Raises ``ShelfRefused`` with the shelf's own refusal, and
        ``ShelfUnreachable`` when the chain did not reach a shelf.
        """
        import httpx

        from fastatp.exceptions import ShelfRefused, ShelfUnreachable
        from fastatp.server.did_server import SHELF_INTAKE_PATH

        url = shelf.rstrip("/") + SHELF_INTAKE_PATH
        body = b""
        try:
            # the whole call is bounded, not only each read of it
            async with (
                asyncio.timeout(timeout),
                httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client,
                client.stream("POST", url, json=self.to_json()) as answer,
            ):
                status = answer.status_code
                if status == 201:
                    return
                # a refusal is a few words: read no more than that
                async for chunk in answer.aiter_bytes():
                    body += chunk
                    if len(body) > _SHELF_ANSWER_MAX:
                        raise ShelfUnreachable(f"the host answered {status} at length")
        except httpx.HTTPError as exc:
            raise ShelfUnreachable(f"the chain did not reach the shelf: {exc}") from None
        except TimeoutError:
            raise ShelfUnreachable(f"the shelf did not answer in {timeout} seconds") from None
        # a shelf's refusal names itself; anything else at that address,
        # another success included, is not a shelf's intake
        try:
            said = json.loads(body)
        except ValueError:
            said = None
        error = said.get("error") if isinstance(said, dict) else None
        if not isinstance(error, str) or not error or 200 <= status < 300:
            raise ShelfUnreachable(f"the host answered {status}")
        message = said.get("message")
        raise ShelfRefused(status, error, message if isinstance(message, str) else "")

    def to_json(self) -> dict[str, Any]:
        return {
            "chain": [
                {
                    "document": page.document._served_json(),
                    "rotationKey": page.rotation_key,
                    "signature": (
                        base64.b64encode(page.signature).decode("ascii")
                        if page.signature is not None
                        else None
                    ),
                }
                for page in self.pages
            ]
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> ContinuityChain:
        """Parse a served chain. Anything malformed raises
        ``DIDDocumentInvalid``, so a resolver fails closed with the one error
        type it expects."""
        if not isinstance(data, dict) or not isinstance(data.get("chain", []), list):
            raise DIDDocumentInvalid('a chain is an object with a "chain" list')
        pages = []
        for i, entry in enumerate(data.get("chain", [])):
            if not isinstance(entry, dict) or not isinstance(entry.get("document"), dict):
                raise DIDDocumentInvalid(f"chain page {i} has no document")
            sig, rotation_key = entry.get("signature"), entry.get("rotationKey")
            for field, value in (("signature", sig), ("rotationKey", rotation_key)):
                if value is not None and not isinstance(value, str):
                    raise DIDDocumentInvalid(f"chain page {i}: {field} is not a string")
            try:
                document = DIDDocument.from_json_dict(entry["document"])
                signature = base64.b64decode(sig, validate=True) if sig is not None else None
            except (ValueError, TypeError) as e:
                raise DIDDocumentInvalid(f"chain page {i} is malformed: {e}") from None
            pages.append(ChainPage(document, signature, rotation_key))
        return cls(pages)
