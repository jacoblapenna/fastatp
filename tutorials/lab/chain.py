"""Read a peer's key history, and check it: python chain.py <did>

Anyone can run this against anyone. It fetches the DID document, finds the
twin it names, fetches the chain the twin serves, and checks that every page
was signed by the rotation key the page before it named, and that the pen the
peer serves today is the one on the newest page. Then it prints the pages.
"""

import asyncio
import sys

import httpx
from dids import resolver

from fastatp import ContinuityResolver
from fastatp.crypto import decode_did_key
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.did.resolver import did_web_url
from fastatp.exceptions import DIDError

did = sys.argv[1]
fetched: dict = {}  # the chain as it was served, kept so it can be printed after the check


async def fetch_chain(twin: str) -> dict | None:
    # did:web:alice.lan:<slug> is the document at alice.lan/<slug>/did.json,
    # and the chain sits beside it. Plain http, like dids.py and for the same
    # reason: this LAN has no certificate authority.
    beside = did_web_url(twin).replace("https://", "http://").removesuffix("did.json")
    try:
        async with httpx.AsyncClient(timeout=5) as http:
            response = await http.get(beside + "chain.json")
    except httpx.HTTPError as down:
        raise DIDError(f"no answer from {beside}chain.json: {down}") from None
    if response.status_code == 404:
        return None  # no chain there: strict=True, below, refuses a DID without one
    if response.status_code != 200:
        raise DIDError(f"{beside}chain.json answered {response.status_code}")
    fetched.update(response.json())
    return fetched


async def main() -> None:
    # ContinuityResolver wraps the resolver every other script here uses. It
    # resolves the DID the same way, and then refuses the document unless the
    # chain proves the pen in it. strict=True also refuses a DID with no chain.
    check = ContinuityResolver(resolver(), strict=True, chain_fetch=fetch_chain)
    try:
        document = await check(did)
    except DIDError as wrong:
        sys.exit(f"refused: {wrong}")
    served = document.to_json_dict()["verificationMethod"][0]["publicKeyMultibase"]

    pages = ContinuityChain.from_json(fetched).pages
    print(f"{did}: {len(pages)} page{'s' if len(pages) > 1 else ''} of key history, checked")
    for number, page in enumerate(pages, 1):
        this = page.document.to_json_dict()
        print(f"page {number}")
        if page.rotation_key is None:
            # The first page is signed by nobody. The twin's name is the hash
            # of this page, so changing it would change the name.
            print("   signed by: nothing; the twin's name is this page's hash")
        else:
            # Every later page shows the rotation key that signed it. This is
            # the first time anyone sees that key, and it is already spent.
            named = rotation_key_hash(decode_did_key(page.rotation_key))
            print(f"   signed by: the rotation key {page.rotation_key[:32]}...")
            print(f"              which hashes to {named}, as page {number - 1} said")
        print(f"   pen: {this['verificationMethod'][0]['publicKeyMultibase']} (its public half)")
        for named in this["nextRotationKeyHashes"]:
            print(f"   next rotation key: {named} (a hash; the key is nowhere yet)")
    print(f"the pen {did} serves today: {served} (page {len(pages)}'s)")


asyncio.run(main())
