"""Fetch one record with its proof and verify it, or check one saved earlier:
python verify.py <did> <host> <collection> <rkey> [--tamper] [--save FILE]
python verify.py --proof FILE [--offline]

With --tamper, one byte of the record is changed after the fetch and before
the check, to show what a verifier does with bytes that are not what was signed.
With --save, the proof and the DID document it was checked under are kept in
FILE. --proof checks a saved proof against the DID's document as it is now;
with --offline, against the document saved with it, asking no one anything.
An offline pass says the proof was signed under that saved document, not that
the document still counts: only a check against the document as it is now says that.
"""

import asyncio
import base64
import json
import sys
from pathlib import Path

import httpx
import lexicons  # noqa: F401  (registers Note/Reply so the verified record comes back typed)
from dids import resolver

from fastatp import Peer
from fastatp.did.document import DIDDocument
from fastatp.exceptions import DIDError, VerificationError

args = sys.argv[1:]
tamper = "--tamper" in args
offline = "--offline" in args
saved = args[args.index("--proof") + 1] if "--proof" in args else None
save_to = args[args.index("--save") + 1] if "--save" in args else None


async def check(proof, did, path, resolve) -> None:
    # verify() resolves the DID to find the public signing key, checks the commit's
    # signature, walks the hashes down to the record, and raises if any step
    # fails or if the signer is not the DID we expected. path names the record
    # we asked for, so a host cannot answer with a different one that DID also
    # signed. The host we fetched from plays no part in the trust. It could be
    # a stranger's cache.
    try:
        record = await Peer(resolver=resolve).verify(proof, expected_signer=did, path=path)
    except VerificationError as error:
        # Nothing is returned for bytes that fail: there is no "mostly valid" record.
        print(f"refused: {error}")
        sys.exit(0 if tamper else 1)  # with --tamper, refused is the right answer
    except DIDError as error:
        # No document to check against (the identity's host is down, say). That is
        # not a refusal: nothing was checked, so say so and stop.
        sys.exit(f"unchecked: {error}")
    if tamper:
        sys.exit("the changed bytes verified, which must never happen")
    print(f"verified, signed by {did}: {record!r}")


async def fetch() -> None:
    did, host, collection, rkey = args[0], args[1], args[2], args[3]
    # getRecord returns a proof slice, not just the record: the signed commit,
    # the tree nodes on the path from that commit down to this record, and the
    # record itself. That is enough to check one record without the rest of the repo.
    url = f"http://{host}/xrpc/com.atproto.sync.getRecord"
    response = httpx.get(url, params={"did": did, "collection": collection, "rkey": rkey})
    if response.status_code != 200:
        # No such record, or a repo this host does not serve. That is the host's
        # answer, not a failed proof, so say what it said.
        sys.exit(f"{host} answered {response.status_code}: {response.text.strip()}")
    proof = response.content
    print(f"proof slice: {len(proof)} bytes (signed commit + MST path + record)")
    if tamper:
        # Change one byte, as a failing disk or a dishonest mirror might. The record
        # is the last block in the slice, so the slice's last byte is the record's.
        changed = bytearray(proof)
        changed[-1] ^= 0x01
        print(f"changed one byte of the record: {proof[-9:]!r} -> {bytes(changed[-9:])!r}")
        proof = bytes(changed)
    resolve, used = resolver(), {}

    async def resolve_and_keep(asked):
        # the resolver as is, keeping the document it hands to the check
        used[asked] = await resolve(asked)
        return used[asked]

    await check(proof, did, f"{collection}/{rkey}", resolve_and_keep)
    if save_to:
        # Keep the proof and the very document it was just checked under, so
        # the proof can be checked again later without asking anyone anything.
        # (A did:key is its own document, so the check asked no one for it.)
        document = used.get(did) or await resolve(did)
        kept = {
            "did": did,
            "path": f"{collection}/{rkey}",
            "proof": base64.b64encode(proof).decode(),
            "document": document.to_json_dict(),
        }
        Path(save_to).write_text(json.dumps(kept))
        print(f"saved to {save_to}: the proof and the DID document it was checked under")


async def from_file() -> None:
    kept = json.loads(Path(saved).read_text())
    proof = base64.b64decode(kept["proof"])
    print(f"proof slice: {len(proof)} bytes, saved in {saved}")
    if offline:
        # The document saved beside the proof, as it was when the proof was
        # first checked: no DNS, no HTTP, nobody asked.
        document = DIDDocument.from_json_dict(kept["document"])

        async def resolve(did):
            return document if did == kept["did"] else None

        print("checking against the DID document saved with it, asking no one")
        # A pass here says the proof was signed under that document. Whether the
        # document still counts (no rotation since) only the online check says.
    else:
        # The DID's document as it is now. If the key changed since the proof
        # was saved, the proof was signed by a key that no longer counts.
        resolve = resolver()
        print(f"checking against {kept['did']}'s DID document as it is now")
    await check(proof, kept["did"], kept["path"], resolve)


asyncio.run(from_file() if saved else fetch())
