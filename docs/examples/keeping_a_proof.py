"""docs/KEEPING-PROOFS.md: a proof kept with the DID document it was checked
under still checks after its author's key is replaced, and without that
document it does not."""

import asyncio
import json
import tempfile
from dataclasses import dataclass
from typing import Any

import pytest

from fastatp import DIDDocument, Identity, Lexicon, Peer
from fastatp.crypto import ROTATION_ALGORITHM, encode_did_key, generate_key, generate_keypair
from fastatp.exceptions import DIDNotFound, SignatureInvalid


class Note(Lexicon):
    nsid = "com.example.note"
    text: str


# docs: begin
@dataclass
class Kept:
    signer: str
    proof: bytes
    document: dict[str, Any]  # plain JSON: store it wherever the proof goes

    async def check(self) -> Lexicon:
        """Check the proof under the saved document, asking no one."""
        document = DIDDocument.from_json_dict(self.document)

        async def saved(did: str) -> DIDDocument | None:
            return document if did == self.signer else None

        return await Peer(resolver=saved).verify(self.proof, expected_signer=self.signer)


async def keep(proof: bytes, signer: str, resolver) -> Kept:
    """When a record arrives: resolve its author, check it, and keep both."""
    document = await resolver(signer)
    if document is None:
        raise DIDNotFound(signer)
    kept = Kept(signer, proof, document.to_json_dict())
    await kept.check()  # raises unless the record is good now
    return kept


# docs: end


async def main() -> None:
    with tempfile.TemporaryDirectory() as state:
        alice = await Identity.bootstrap(domain="alice.example", state_dir=state)

        async def now(did: str) -> DIDDocument | None:
            # what alice's domain serves at this moment
            return alice.pretty_document() if did == alice.did else None

        await alice.repo.put_record(Note.nsid, "first", Note(text="hello"))
        kept = await keep(alice.repo.prove(Note.nsid, "first"), alice.did, now)

        cold = alice.rotation_private_key
        assert cold is not None
        following = generate_key(ROTATION_ALGORITHM)
        await alice.rotate(
            generate_keypair(),
            cold,
            next_rotation_keys=[encode_did_key(following.public_key())],
        )

        # the saved proof is refused under the document served now
        with pytest.raises(SignatureInvalid):
            await Peer(resolver=now).verify(kept.proof, expected_signer=alice.did)
        with pytest.raises(SignatureInvalid):
            await keep(kept.proof, alice.did, now)

        # and good under the one kept with it, which survives a trip as JSON
        again = Kept(kept.signer, kept.proof, json.loads(json.dumps(kept.document)))
        assert (await again.check()).text == "hello"

        # the record is still in the repo, so a new proof of it checks now
        fresh = alice.repo.prove(Note.nsid, "first")
        assert (await Peer(resolver=now).verify(fresh, expected_signer=alice.did)).text == "hello"


asyncio.run(asyncio.wait_for(main(), 60))
