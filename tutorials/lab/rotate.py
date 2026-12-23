"""Give this machine's identity a new pen: python rotate.py <domain>

The pen is the signing key in <domain>/signing.key. If that file may have been
copied, this replaces it, and the identity stays the same one: same DID, same
records, same twin. The only thing that can authorize it is the rotation key,
which is not on this machine. You give it here as its 24 words: typed when
asked, or piped in. (If the disk the pen was on is gone, this script cannot
help: examples/hygiene/recover.py turns the page with Identity.recover(),
which needs no old pen.)

A rotation key works once. So this script makes the next one first, shows
its words, and only then turns the page.
"""

import asyncio
import getpass
import sys
from pathlib import Path

from words import from_words, to_words

from fastatp import Identity
from fastatp.crypto import ROTATION_ALGORITHM, generate_key, load_key, private_key_bytes
from fastatp.did.continuity import rotation_key_hash
from fastatp.exceptions import IdentityError

domain = sys.argv[1]


async def main() -> None:
    try:
        # load() opens the identity in ./<domain>/ and never mints one, so a
        # typo here stops instead of making a new identity by mistake. Its
        # refusal says why: no identity there, or one it cannot open.
        identity = await Identity.load(state_dir=Path(domain))
    except IdentityError as why:
        sys.exit(f"refused, and nothing changed: {why}")
    if identity.chain is None:
        sys.exit(f"{identity.did} is a did:key: its name is its key, so nothing rotates")

    # Never on the command line: that is kept in the shell's history and shown
    # to every process on the machine. At a terminal the words are typed with
    # no echo; a script pipes them in.
    if sys.stdin.isatty():
        typed = getpass.getpass("the 24 words of the rotation key: ")
    else:
        typed = sys.stdin.read()
    try:
        rotation_key = load_key(from_words(typed), ROTATION_ALGORITHM)
    except ValueError as slip:
        sys.exit(f"refused, and nothing changed: {slip}")
    # The identity's chain names the one key that may sign its next page, by
    # hash. Check before making anything, so a wrong guess learns nothing.
    newest = identity.chain.head  # the newest page: the DID document in force now
    if rotation_key_hash(rotation_key.public_key()) not in newest.next_rotation_key_hashes:
        sys.exit(
            "refused, and nothing changed: these are not the words this identity's chain names"
        )

    # The next rotation key, shown before the rotation: if anything stops
    # between the two, the chain never names a key nobody saw.
    next_key = generate_key(ROTATION_ALGORITHM)
    print("THE NEXT ROTATION KEY, shown once:")
    print(f"  {to_words(private_key_bytes(next_key))}")
    print("Keep these 24 words in a password manager, away from this app and off this machine.")

    # One call: a new page naming the new pen and the hash of the next
    # rotation key, signed by the rotation key; signing.key replaced; and the
    # repo's newest commit signed again with the new pen. No record changes.
    await identity.rotate(
        generate_key(identity.curve),
        rotation_key,
        next_rotation_keys=[rotation_key_hash(next_key.public_key())],
    )
    print(
        f"rotated: {identity.did} has a new pen, and its chain has {len(identity.chain.pages)} pages"
    )
    print("The words you gave are spent. Delete them.")
    print("reboot the peer, so it signs and serves with the new pen")


asyncio.run(main())
