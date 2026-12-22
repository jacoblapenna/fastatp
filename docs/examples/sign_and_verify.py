"""README, "Quickstart": sign a record, hand over a proof, verify it."""

# docs: begin
import asyncio
from datetime import UTC, datetime

from fastatp import Lexicon, Peer, build_did_document
from fastatp.crypto import generate_keypair


class PressureReading(Lexicon):
    nsid = "com.example.telemetry.pressureReading"
    pressure_psi: int
    timestamp: datetime


async def main() -> None:
    key = generate_keypair("k256")
    did = "did:web:example.com:device-1"
    doc = build_did_document(did=did, signing_key=key.public_key())

    producer = Peer(did=did, signing_key=key)  # or any fastatp.Signer: a TPM, an HSM
    repo = await producer.create_repo()
    await repo.put_record(
        PressureReading.nsid,
        "boot",
        PressureReading(pressure_psi=1450, timestamp=datetime.now(UTC)),
    )
    proof = repo.prove(PressureReading.nsid, "boot")  # bytes; ride any transport

    # A stand-in that knows one document, so this runs offline and checks no
    # chain. In production, leave resolver out: Peer() resolves over HTTPS
    # and checks continuity chains strictly (default_resolver).
    async def resolver(d: str):
        return doc if d == did else None

    record = await Peer(resolver=resolver).verify(proof, expected_signer=did)
    print(record.pressure_psi)  # 1450, proven to come from device-1's key


asyncio.run(main())
# docs: end
