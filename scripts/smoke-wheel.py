"""Use an installed fastatp wheel, from outside the source tree.

    python scripts/smoke-wheel.py [32|64]

Run by a Python that has the wheel and its runtime dependencies and nothing
else, on a platform the test suite does not run on (the release runs it in an
Alpine container for the musl wheel, and in a 32-bit ARM one). It is no
substitute for the suite: it shows the wheel imports there and that the
compiled core signs, verifies, hashes and builds a repo on that processor.

With 32 or 64 it also fails unless this Python is of that width: a 32-bit
ARM container on a 64-bit ARM kernel still reports the machine as aarch64,
so the width of a pointer is the only proof of which wheel is running.
"""

import asyncio
import platform
import struct
import sys
from importlib import metadata

import fastatp
import fastatp._core
from fastatp import Repo
from fastatp.browser import browser_peer_assets, bundled_version
from fastatp.cid import CID
from fastatp.crypto import (
    MLDSA87,
    decode_any_did_key,
    encode_any_did_key,
    generate_key,
    generate_keypair,
    sign_any,
    verify_any,
)

assert "site-packages" in fastatp.__file__, f"not the installed wheel: {fastatp.__file__}"
version = metadata.version("fastatp")
assert bundled_version() == version, f"bundle {bundled_version()} != package {version}"
browser_peer_assets()

bits = struct.calcsize("P") * 8
if len(sys.argv) > 1:
    assert bits == int(sys.argv[1]), f"a {bits}-bit Python, not the {sys.argv[1]}-bit one asked for"

cid = CID.for_raw(b"compiled")
assert CID.decode(str(cid)) == cid

# every algorithm signs, and a signature verifies for its message alone
for algorithm in ("k256", "p256", MLDSA87):
    key = generate_key(algorithm)
    public = decode_any_did_key(encode_any_did_key(key.public_key()))
    signature = sign_any(key, b"signed mail")
    assert verify_any(public, b"signed mail", signature), algorithm
    assert not verify_any(public, b"signed male", signature), algorithm


async def repo() -> None:
    """A repo of enough records to build a tree several nodes deep."""
    key = generate_keypair("k256")
    repo = await Repo.create("did:web:smoke.example", key)
    for n in range(200):
        await repo.put_record("example.smoke.note", f"note{n:04d}", {"n": n})
    assert repo.record_count() == 200
    assert repo.get_record("example.smoke.note", "note0007") == {"n": 7}
    assert repo.commit.verify(key.public_key())
    await repo.delete_record("example.smoke.note", "note0007")
    assert repo.get_record("example.smoke.note", "note0007") is None
    assert repo.commit.verify(key.public_key())


asyncio.run(repo())
libc = platform.libc_ver()[0] or "musl"
print(f"wheel smoke OK: fastatp {version} on {platform.machine()} ({libc}, {bits}-bit), {cid}")
