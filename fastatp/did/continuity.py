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
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any

from fastatp import dagcbor, datamodel
from fastatp.cid import CID
from fastatp.crypto import (
    AnyPrivateKey,
    AnyPublicKey,
    PublicKey,
    decode_any_did_key,
    encode_any_did_key,
    encode_any_multikey,
    sign_any,
    verify_any,
)
from fastatp.did.document import (
    DIDDocument,
    build_did_document,
    canonical_document_bytes,
)
from fastatp.exceptions import CryptoError, DIDDocumentInvalid
from fastatp.lex.types import base58btc_decode, base58btc_encode

_SLUG_HASH_BYTES = 20  # 160 bits -> exactly 32 base32 chars, no padding
# The genesis names itself (its id contains the slug), so it is hashed with a
# fixed placeholder in the slug position — the did:webvh {SCID} trick, but a
# real base32-shaped token (32 chars, all valid base32) so it passes did:web
# syntax validation. Astronomically un-collidable with a real sha256 slug.
SCID_PLACEHOLDER = "scid" * 8

#: The ML-DSA context every rotation signature is made under, so a rotation
#: signature can never be mistaken for any other signature the key could make.
ROTATION_CONTEXT = b"fastatp/continuity"

# multihash sha2-256 (0x12), 32-byte digest (0x20)
_SHA256_MULTIHASH = b"\x12\x20"

_OLD_FORMAT = (
    "this chain lists public rotationKeys: it is the format before FastATP 0.4.0, "
    "which a quantum computer could take over. 0.4.0 refuses it; move the identity "
    "to a new one minted on 0.4.0 (ADR 0004)"
)


def rotation_key_hash(public_key: AnyPublicKey) -> str:
    """The hash a page lists for a rotation key: a base58btc multihash (sha2-256)
    of the key's multicodec-tagged bytes, the same bytes its ``did:key``
    carries. It names both algorithms, so either can change without a format
    change. Compute it off the serving box and only the hash ever reaches it."""
    tagged = base58btc_decode(encode_any_multikey(public_key)[1:])
    return "z" + base58btc_encode(_SHA256_MULTIHASH + hashlib.sha256(tagged).digest())


def check_rotation_key_hash(value: str) -> None:
    """Raise ``DIDDocumentInvalid`` unless ``value`` has the shape
    :func:`rotation_key_hash` gives: ``z`` + base58btc of a sha2-256
    multihash (``0x12 0x20`` + 32 bytes). A ``did:key`` or any other string
    in a hash list is refused, so a page can't list a key nobody could ever
    match."""
    try:
        digest = base58btc_decode(value[1:]) if value.startswith("z") else b""
    except ValueError:
        digest = b""
    if len(digest) != 2 + 32 or not digest.startswith(_SHA256_MULTIHASH):
        raise DIDDocumentInvalid(
            f"{value[:60]!r} is not a rotation key hash (a base58btc sha2-256 multihash)"
        )


def _check_hashes(hashes: list[str]) -> None:
    for value in hashes:
        check_rotation_key_hash(value)


def derive_slug(placeholder_doc: DIDDocument) -> str:
    """base32-lower(sha256(canonical DAG-CBOR of the placeholder genesis)[:20]).

    ``placeholder_doc`` MUST carry ``SCID_PLACEHOLDER`` where the slug will go
    (its ``id`` is ``did:web:<domain>:<placeholder>``); everything else is the
    final genesis.
    """
    digest = hashlib.sha256(canonical_document_bytes(placeholder_doc)).digest()
    return base64.b32encode(digest[:_SLUG_HASH_BYTES]).decode("ascii").rstrip("=").lower()


def _pretty_did(domain: str) -> str:
    return f"did:web:{domain}"


def _placeholder_did(domain: str) -> str:
    return f"did:web:{domain}:{SCID_PLACEHOLDER}"


def _twin_did(domain: str, slug: str) -> str:
    return f"did:web:{domain}:{slug}"


def build_genesis(
    domain: str,
    signing_key: PublicKey,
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


def build_pretty(domain: str, signing_key: PublicKey, twin_did: str) -> DIDDocument:
    """The pretty ``did:web:<domain>`` document: same signing key, ``alsoKnownAs
    -> twin``. Its keys MUST match the chain head (the resolver enforces)."""
    return build_did_document(
        did=_pretty_did(domain),
        signing_key=signing_key,
        also_known_as=[twin_did],
    )


def page_payload(document: DIDDocument, previous: DIDDocument) -> bytes:
    """The bytes a page's rotation key signs: the page's document, tied to the
    exact page before it by that document's CID."""
    prev = CID.for_dag_cbor(canonical_document_bytes(previous))
    return dagcbor.encode({"document": datamodel.from_json(document.to_json_dict()), "prev": prev})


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
            rotation_key_hash(decode_any_did_key(page.rotation_key))
            for page in self.pages[1:]
            if page.rotation_key is not None
        }

    # --- construction ---------------------------------------------------------

    @classmethod
    def create(
        cls,
        domain: str,
        signing_key: PublicKey,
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
        head = self.head
        if new_document.id != self.twin_did:
            raise DIDDocumentInvalid(
                f"a chain page must keep the twin id {self.twin_did!r}, got {new_document.id!r}"
            )
        if new_document.rotation_keys:
            raise DIDDocumentInvalid(_OLD_FORMAT)
        if not new_document.next_rotation_key_hashes:
            raise DIDDocumentInvalid(
                "a chain page must list the hash of at least one next rotation key"
            )
        _check_hashes(new_document.next_rotation_key_hashes)
        public = rotation_private_key.public_key()
        used = rotation_key_hash(public)
        if used not in head.next_rotation_key_hashes:
            raise DIDDocumentInvalid("the supplied rotation key is not one the current head lists")
        spent = self.spent_rotation_key_hashes() | {used}
        if spent & set(new_document.next_rotation_key_hashes):
            raise DIDDocumentInvalid(
                "a rotation key that has signed a page can never be listed again"
            )
        signature = sign_any(
            rotation_private_key, page_payload(new_document, head), context=ROTATION_CONTEXT
        )
        page = ChainPage(new_document, signature, encode_any_did_key(public))
        self.pages.append(page)
        return page

    # --- verification (fails closed) ------------------------------------------

    def verify(self) -> None:
        """Raise ``DIDDocumentInvalid`` on ANY inconsistency (fail closed): the
        slug commits to the genesis, the genesis binds to a pretty DID, and
        every later page is signed by a key the page before it listed, never by
        a key already spent, under a stable twin id. A valid chain returns
        None."""
        for page in self.pages:
            if page.document.rotation_keys:
                raise DIDDocumentInvalid(_OLD_FORMAT)
            _check_hashes(page.document.next_rotation_key_hashes)
        genesis = self.genesis
        if self.pages[0].signature is not None or self.pages[0].rotation_key is not None:
            raise DIDDocumentInvalid("genesis page must not carry a rotation key or signature")
        if genesis.also_known_as:
            pretty = genesis.also_known_as[0]
            if not genesis.id.startswith(pretty + ":"):
                raise DIDDocumentInvalid(
                    f"twin id {genesis.id!r} is not a path segment under its pretty DID {pretty!r}"
                )
            domain = pretty[len("did:web:") :]
        else:
            # twin-only: no pretty alias — the slug DID IS the
            # identity (shelved shape). The domain comes from the twin id.
            prefix, _, slug_part = genesis.id.rpartition(":")
            if not prefix.startswith("did:web:") or not slug_part:
                raise DIDDocumentInvalid(
                    f"twin id {genesis.id!r} is not a did:web with a slug segment"
                )
            domain = prefix[len("did:web:") :]
            if not domain:
                raise DIDDocumentInvalid(f"twin id {genesis.id!r} carries no domain")

        # 1. the slug self-certifies the genesis: recompute from the placeholder
        recomputed = derive_slug(
            build_did_document(
                did=_placeholder_did(domain),
                signing_key=genesis.get_verification_method().public_key(),
                also_known_as=list(genesis.also_known_as),
                next_rotation_key_hashes=list(genesis.next_rotation_key_hashes),
            )
        )
        if recomputed != self.slug:
            raise DIDDocumentInvalid(
                f"slug {self.slug!r} does not match the genesis hash {recomputed!r} "
                "(forged or tampered genesis)"
            )
        if not genesis.next_rotation_key_hashes:
            raise DIDDocumentInvalid("the genesis lists no rotation key hash")

        # 2. every later page is signed by a key its predecessor listed, never
        #    by a spent one, and lists the next keys, under an unchanged twin id
        spent: set[str] = set()
        for i in range(1, len(self.pages)):
            prev, page = self.pages[i - 1].document, self.pages[i]
            if page.document.id != genesis.id:
                raise DIDDocumentInvalid(
                    f"chain page {i} changed the twin id to {page.document.id!r}"
                )
            if page.signature is None or page.rotation_key is None:
                raise DIDDocumentInvalid(f"chain page {i} is missing its rotation key or signature")
            try:
                key = decode_any_did_key(page.rotation_key)
            except CryptoError as e:
                raise DIDDocumentInvalid(f"chain page {i}: bad rotation key: {e}") from None
            used = rotation_key_hash(key)
            if used not in prev.next_rotation_key_hashes:
                raise DIDDocumentInvalid(
                    f"chain page {i} is signed by a key page {i - 1} does not list "
                    "(broken chain / unauthorized page)"
                )
            if used in spent:
                raise DIDDocumentInvalid(f"chain page {i} is signed by a spent rotation key")
            if not verify_any(
                key, page_payload(page.document, prev), page.signature, context=ROTATION_CONTEXT
            ):
                raise DIDDocumentInvalid(
                    f"chain page {i}'s signature does not verify (broken chain / unauthorized page)"
                )
            spent.add(used)
            if not page.document.next_rotation_key_hashes:
                raise DIDDocumentInvalid(f"chain page {i} lists no next rotation key hash")
            if spent & set(page.document.next_rotation_key_hashes):
                raise DIDDocumentInvalid(f"chain page {i} lists a spent rotation key again")

    # --- serialization --------------------------------------------------------

    def to_json(self) -> dict[str, Any]:
        return {
            "chain": [
                {
                    "document": page.document.to_json_dict(),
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
