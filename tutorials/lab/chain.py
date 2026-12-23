"""Read a peer's key history, and check it: python chain.py <did>

Anyone can run this against anyone. It fetches the DID document, finds the
twin it names, fetches the chain the twin serves, and checks that every page
was signed by the rotation key the page before it named, and that the pen the
peer serves today is the one on the newest page. Then it prints the pages.
"""

import asyncio
import sys

import dids

from fastatp import ContinuityResolver
from fastatp.crypto import decode_did_key
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.exceptions import DIDError

did = sys.argv[1]
fetched: dict = {}  # the chain as it was served, kept so it can be printed after the check


async def fetch_chain(twin: str) -> dict | None:
    # The same fetch every script in the lab makes (dids.py), keeping a copy
    # of what came back so it can be printed after the check.
    served = await dids.fetch_chain(twin)
    if served is not None:
        fetched.update(served)
    return served


async def main() -> None:
    # The check every script in the lab makes, spelled out: resolve the DID
    # document, then refuse it unless the chain proves the pen in it. A DID
    # with no chain at all is refused too.
    check = ContinuityResolver(dids.documents(), chain_fetch=fetch_chain)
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
