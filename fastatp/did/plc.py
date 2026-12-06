"""did:plc resolution: directory fetch (Tier 1) and audit-log verification (Tier 2).

FastATP never hosts or mints did:plc identities — the method requires a
central directory server, which is exactly the trusted third party the
philosophy forbids on core paths. This module exists so a peer can *verify*
records authored by did:plc identities (e.g. atproto/Bluesky-world users):
resolve-only, an edge adapter a verifier opts into via ``chain()``.

Trust model (be honest about it):

- ``verify=True`` (default): fetch the audit log and verify the
  self-certifying operation chain — the genesis operation must hash to the
  DID itself, every operation must be signed by a rotation key of its
  predecessor, and nullified forks must obey the recovery rules. The document
  is rendered from the *verified* chain head; the directory's own rendering
  is never trusted for keys. A compromised directory cannot forge history
  (that would require a SHA-256 preimage); it can only *withhold* the newest
  operations (freshness/availability), which no client-side check can detect.
- ``verify=False``: trust the directory's served document — what most
  atproto clients do today. One HTTP fetch, full trust in the directory
  and the TLS path to it.

Spec: ``reference/did-method-plc/spec/v0.1/did-plc.md``; validation rules
mirror the TypeScript reference (``packages/lib/src/data.ts``) and are
exercised against the vendored conformance vectors in ``tests/vectors/plc/``.

Verifying a log is FastATP's Rust core. This module fetches the log, hands
it over as the directory served it, and renders the verified head as a
:class:`DIDDocument`.
"""

from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any

import httpx

from fastatp import _core
from fastatp.did.document import DIDDocument, Service, VerificationMethod
from fastatp.exceptions import (
    DIDDocumentInvalid,
    DIDNotFound,
    DIDResolutionTimeout,
)

PLC_DIRECTORY = "https://plc.directory"


def _require_did_plc(did: str) -> str:
    """Validate did:plc syntax; identifiers are normalized to lower-case."""
    return _core.plc_require_did(did)


def derive_did(genesis_op: dict[str, Any]) -> str:
    """The DID a genesis operation self-certifies:
    ``did:plc:`` + base32(sha256(dag-cbor(op)))[:24]."""
    return _core.plc_derive_did(genesis_op)


# --- audit-log verification (Tier 2) ----------------------------------------------


def verify_audit_log(did: str, log: list[dict[str, Any]]) -> DIDDocument | None:
    """Verify a full PLC audit log and render the document from its head.

    Replays the directory's own acceptance rules over every entry —
    including nullified forks — and fails closed (``DIDDocumentInvalid``)
    on any inconsistency:

    - the genesis operation must hash to ``did`` (self-certification);
    - every entry's served ``cid`` must match the recomputed CID;
    - every operation must be signed by a rotation key of the operation its
      ``prev`` points to (or its own keys, for genesis) — low-S compact
      ECDSA over the sig-less DAG-CBOR, strict base64url;
    - a nullifying (recovery) fork must be signed by a strictly
      higher-authority key than the nullified branch's signer, within the
      72h recovery window (exactly 72h is allowed), with a monotonically
      increasing timestamp;
    - the served ``nullified`` flags must match the replay's outcome;
    - a tombstone can only ever sit at the head of the active chain.

    Returns ``None`` for a tombstoned (deactivated) DID.
    """
    did = _require_did_plc(did)
    head = _core.plc_verify_audit_log(did, log)
    if head is None:
        return None  # deactivated
    return _document_from_op(did, head)


def _document_from_op(did: str, op: dict[str, Any]) -> DIDDocument:
    """Render the verified chain head as an atproto-shaped DID document.

    Mirrors the spec's "Presentation as DID Document": ``rotationKeys`` are
    PLC-internal and never appear in the document; verification methods keep
    their map key as the fragment.
    """
    methods = []
    declared = op.get("verificationMethods")
    if declared is None:
        declared = {}
    if not isinstance(declared, dict):
        raise DIDDocumentInvalid(f"{did}: malformed document data in chain head")
    for fragment, did_key in declared.items():
        if not isinstance(did_key, str) or not did_key.startswith("did:key:z"):
            raise DIDDocumentInvalid(f"{did}: verification method {fragment!r} is not a did:key")
        methods.append(
            VerificationMethod(
                id=f"{did}#{fragment}",
                controller=did,
                public_key_multibase=did_key[len("did:key:") :],
            )
        )
    try:
        services = [
            Service(id=f"#{sid}", type=svc["type"], service_endpoint=svc["endpoint"])
            for sid, svc in dict(op.get("services") or {}).items()
        ]
        return DIDDocument(
            id=did,
            also_known_as=list(op.get("alsoKnownAs") or []),
            verification_method=methods,
            service=services,
        )
    except (KeyError, TypeError, ValueError):
        # fail closed on malformed structure, per the documented contract
        raise DIDDocumentInvalid(f"{did}: malformed document data in chain head") from None


# --- resolver (Tier 1 + Tier 2) ----------------------------------------------------


class PLCResolver:
    """``DIDResolver`` for did:plc via a PLC directory. Resolve-only.

    With ``verify=True`` (default) each resolution fetches
    ``{directory}/{did}/log/audit`` and runs :func:`verify_audit_log`, so the
    document comes from the self-certified chain, not the directory's word.
    With ``verify=False`` it fetches the directory's rendered document and
    trusts it (the ecosystem-typical posture).

    Results are cached in a small LRU for ``cache_ttl`` seconds (the PLC
    directory sets no meaningful cache headers, so the TTL is ours) with the
    same ``invalidate()`` seam as ``WebResolver`` — a firehose ``#identity``
    event should invalidate rather than wait out the TTL.
    """

    def __init__(
        self,
        *,
        directory: str = PLC_DIRECTORY,
        verify: bool = True,
        timeout: float = 10.0,
        cache_size: int = 1024,
        cache_ttl: float = 300.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._directory = directory.rstrip("/")
        self._verify = verify
        self._timeout = timeout
        self._cache_size = cache_size
        self._cache_ttl = cache_ttl
        self._cache: OrderedDict[str, tuple[float, DIDDocument]] = OrderedDict()
        self._inflight: dict[str, asyncio.Task[DIDDocument]] = {}
        self._client = client

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(follow_redirects=False)
        return self._client

    def invalidate(self, did: str) -> None:
        """Drop a cached document so the next resolve refetches."""
        self._cache.pop(did.lower(), None)

    async def __call__(self, did: str) -> DIDDocument:
        did = _require_did_plc(did)
        now = time.monotonic()
        cached = self._cache.get(did)
        if cached is not None:
            expires_at, doc = cached
            if now < expires_at:
                self._cache.move_to_end(did)
                return doc
            del self._cache[did]

        task = self._inflight.get(did)
        if task is None:
            task = asyncio.create_task(self._resolve(did))
            self._inflight[did] = task
            task.add_done_callback(lambda _t: self._inflight.pop(did, None))
        return await asyncio.shield(task)

    async def _resolve(self, did: str) -> DIDDocument:
        if self._verify:
            log = await self._fetch_json(did, f"{self._directory}/{did}/log/audit")
            if not isinstance(log, list):
                raise DIDDocumentInvalid(f"{did}: audit log is not a JSON array")
            doc = verify_audit_log(did, log)
            if doc is None:
                raise DIDNotFound(f"{did}: tombstoned (deactivated)")
        else:
            data = await self._fetch_json(did, f"{self._directory}/{did}")
            doc = DIDDocument.from_json_dict(data)
            if doc.id != did:
                raise DIDDocumentInvalid(f"{did}: document id mismatch ({doc.id!r})")
        if self._cache_ttl > 0:
            self._cache[did] = (time.monotonic() + self._cache_ttl, doc)
            self._cache.move_to_end(did)
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return doc

    async def _fetch_json(self, did: str, url: str) -> Any:
        try:
            response = await self._get_client().get(url, timeout=self._timeout)
        except httpx.TimeoutException as e:
            raise DIDResolutionTimeout(f"{did}: {e}") from None
        except httpx.HTTPError as e:
            raise DIDNotFound(f"{did}: {e}") from None
        if response.status_code == 404:
            raise DIDNotFound(f"{did}: 404 from {url}")
        if response.status_code == 410:
            raise DIDNotFound(f"{did}: tombstoned (410 from {url})")
        if response.status_code != 200:
            raise DIDNotFound(f"{did}: HTTP {response.status_code} from {url}")
        try:
            return response.json()
        except ValueError as e:
            raise DIDDocumentInvalid(f"{did}: response is not JSON: {e}") from None

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
