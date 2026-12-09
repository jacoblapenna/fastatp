"""docs/HOSTED-PEERS.md, "A pen in hardware": a signer over a TPM."""

import asyncio
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from fastatp import Lexicon
from fastatp.crypto import encode_did_key


class FakeTpm:
    """Stands in for the device and its ESAPI: one P-256 key that is made
    here and never handed out, and a blocking ``sign`` over a digest that
    answers in the shape ``tpm2-pytss`` does."""

    def __init__(self) -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.handle = object()
        self.signed = 0

    def public_key(self) -> ec.EllipticCurvePublicKey:
        return self._key.public_key()

    def sign(self, handle, digest: bytes, *scheme):
        assert handle is self.handle
        der = self._key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der)
        self.signed += 1
        return SimpleNamespace(
            signature=SimpleNamespace(
                ecdsa=SimpleNamespace(
                    signatureR=SimpleNamespace(buffer=r.to_bytes(32, "big")),
                    signatureS=SimpleNamespace(buffer=s.to_bytes(32, "big")),
                )
            )
        )


class Reading(Lexicon):
    nsid = "com.example.telemetry.reading"
    pressure_psi: int


async def main() -> None:
    esys = FakeTpm()
    handle, public_key = esys.handle, esys.public_key()
    did = encode_did_key(public_key)

    # docs: begin
    import asyncio
    import hashlib

    from fastatp import Peer, Repo

    class TpmSigner:  # satisfies fastatp.Signer
        def __init__(self, esys, handle, public_key):
            self._esys, self._handle = esys, handle  # the key never leaves the TPM
            self._public_key = public_key  # cryptography EllipticCurvePublicKey

        @property
        def public_key(self):
            return self._public_key

        async def sign(self, message: bytes) -> bytes:
            # the TPM call blocks for ~20-50 ms; run it off the event loop and
            # hand back exactly what the device returned (raw r||s, any S)
            return await asyncio.to_thread(self._sign_blocking, message)

        def _sign_blocking(self, message: bytes) -> bytes:
            digest = hashlib.sha256(message).digest()
            sig = self._esys.sign(self._handle, digest, ...)  # ESYS_TR + TPMT_SIG_SCHEME
            return sig.signature.ecdsa.signatureR.buffer + sig.signature.ecdsa.signatureS.buffer

    peer = Peer(did, signing_key=TpmSigner(esys, handle, public_key))
    repo = await Repo.create(did, peer.signer)
    # docs: end

    # the genesis commit was signed by the device, and so is every write
    assert esys.signed == 1
    await repo.put_record(Reading.nsid, "boot", Reading(pressure_psi=1450))
    assert esys.signed == 2
    # anyone can check what it signed with the public key alone
    proof = repo.prove(Reading.nsid, "boot")
    record = await Peer().verify(proof, expected_signer=did)
    assert record.pressure_psi == 1450


asyncio.run(main())
