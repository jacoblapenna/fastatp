"""docs/HOSTED-PEERS.md, "A pen in this machine's TPM"."""

import asyncio
import os
import tempfile

from fastatp.exceptions import TpmNotAllowed, TpmNotFound


async def main() -> None:
    # docs: begin
    from fastatp.identity import Identity
    from fastatp.tpm import TpmKey

    pen = TpmKey.kept_in("pen.tpm")
    me = await Identity.bootstrap(state_dir="state", signer=pen)
    # docs: end
    assert me.did.startswith("did:key:zDn")  # a P-256 key, as a TPM's is


with tempfile.TemporaryDirectory() as home:
    os.chdir(home)
    try:
        asyncio.run(main())
    except (TpmNotFound, TpmNotAllowed) as error:
        # most machines that run this have no TPM: tests/test_tpm.py has one
        print(error)
    os.chdir("/")
