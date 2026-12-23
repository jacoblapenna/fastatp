"""The curator: an INTERNAL agent identity that selects what gets posted.

The curator is the other half of the segmentation rule: a
**twin-only slug DID** (``did:web:<domain>:<slug>`` — self-certifying, no
pretty alias, never announced to a relay) whose repo is hosted GATED on the
same process as the public persona repo. Its output is signed *records* in
its own repo — signed mail, not calls: the poster subscribes and reacts;
nobody invokes anybody.

Authorization is presence: the curator grants the persona a ``subscribe``
capability by committing a Capability record into its OWN repo. Deleting
that record is revocation; there is no token to leak or expire.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from fastatp.authz.capability import ACTION_SUBSCRIBE, Capability
from fastatp.did.document import DIDDocument
from fastatp.identity import Identity
from fastatp.server.peer_server import PeerServer, RepoHandle
from fastatp.tid import generate_tid

SELECTION_NSID = "com.example.curation.selection"


class Curator:
    """Mints its slug identity, hosts its gated repo, publishes selections."""

    def __init__(self, identity: Identity, handle: RepoHandle) -> None:
        self.identity = identity
        self.did = identity.did
        self.signing_key = identity.signing_key
        self.handle = handle

    @classmethod
    async def create(cls, server: PeerServer, domain: str, state_dir: str | Path) -> Curator:
        """Mint the curator's slug identity in ``state_dir`` (or load it on a
        later run) and register its repo, gated, on ``server``."""
        # shelved: the slug IS the identity, with no pretty did:web beside it.
        # Its rotation key is not persisted: an internal agent identity is
        # replaceable, so a curator whose pen is lost is a new curator under
        # a new slug, which is why slugs are unlimited and never announced
        identity = await Identity.bootstrap(domain=domain, state_dir=state_dir, shelved=True)
        handle = await server.register(identity.repo, public=False)  # gated
        return cls(identity, handle)

    def document(self) -> DIDDocument:
        """The self-certifying document from its chain (what a verifier resolves)."""
        return self.identity.twin_document()

    async def grant_subscribe(self, subject_did: str) -> None:
        """Presence IS authorization: commit the capability into OUR repo."""
        cap = Capability(subject=subject_did, actions=[ACTION_SUBSCRIBE])
        await self.handle.put_record(Capability.nsid, "persona-poster", cap)

    async def publish_selection(self, caption: str, image_png: bytes, alt: str) -> dict[str, Any]:
        """Sign one selection record into the gated repo; returns the record."""
        record: dict[str, Any] = {
            "$type": SELECTION_NSID,
            "caption": caption,
            # data-model bytes in JSON form (unpadded base64) -> dag-cbor
            # byte string on the wire; small demo image rides in the record
            "imagePng": {"$bytes": base64.b64encode(image_png).decode().rstrip("=")},
            "alt": alt,
        }
        # a TID rkey: unique under concurrent selections (a seq-derived name
        # could be allocated twice while a write awaits its signer)
        event = await self.handle.put_record(SELECTION_NSID, generate_tid(), record)
        assert event.commit.did == self.did
        return record
