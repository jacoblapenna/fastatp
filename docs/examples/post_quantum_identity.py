"""README, "The signing algorithm": a peer that signs with ML-DSA-87."""

# ruff: noqa: E402, F841
# The page shows a whole script: it imports after this file's setup, and it
# makes a server it does nothing more with.

import contextlib
import gc
import tempfile

from fastatp import Lexicon, Peer, exceptions

# the page keeps its identity in "state": make that a directory that goes
# away with this run, and put the working directory back when it does (the
# page's script is top-level code, so the two are left by hand at the end)
leaving = contextlib.ExitStack()
leaving.enter_context(contextlib.chdir(leaving.enter_context(tempfile.TemporaryDirectory())))

# docs: begin
import asyncio

from fastatp import Identity
from fastatp.crypto import ATPROTO_SIGNING_ALGORITHMS, POST_QUANTUM_SIGNING_ALGORITHM


async def main() -> None:
    alice = await Identity.bootstrap(
        domain="alice.example",
        state_dir="state",
        algorithm=POST_QUANTUM_SIGNING_ALGORITHM,  # the pen
    )
    server = alice.create_server(
        # what this peer reads: atproto's curves, and post-quantum peers too
        accept_algorithms=(*ATPROTO_SIGNING_ALGORITHMS, POST_QUANTUM_SIGNING_ALGORITHM),
    )


asyncio.run(main())
# docs: end


class Note(Lexicon):
    nsid = "com.example.note"
    text: str


async def check() -> None:
    # the second bootstrap loads what the first minted
    alice = await Identity.bootstrap(domain="alice.example", state_dir="state")
    assert alice.did == "did:web:alice.example"
    assert alice.curve == POST_QUANTUM_SIGNING_ALGORITHM
    accepting = (*ATPROTO_SIGNING_ALGORITHMS, POST_QUANTUM_SIGNING_ALGORITHM)
    server = alice.create_server(accept_algorithms=accepting)
    assert server.peer.accept_algorithms == accepting

    # what it signs verifies for a peer that accepts the algorithm, and a
    # default peer refuses it
    await server.put_record(Note.nsid, "first", Note(text="hello"))
    proof = alice.repo.prove(Note.nsid, "first")
    document = alice.pretty_document()

    async def resolver(did: str):
        return document if did == alice.did else None

    reader = Peer(resolver=resolver, accept_algorithms=accepting)
    await reader.verify(proof, expected_signer=alice.did)
    try:
        await Peer(resolver=resolver).verify(proof, expected_signer=alice.did)
    except exceptions.FastATPError as refused:
        assert POST_QUANTUM_SIGNING_ALGORITHM in str(refused)
    else:
        raise AssertionError("a default peer read a post-quantum repo")


try:
    asyncio.run(check())
finally:
    gc.collect()  # close what the run left open: Windows deletes no open database
    leaving.close()
