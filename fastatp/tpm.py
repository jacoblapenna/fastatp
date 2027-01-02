"""A signing key made in this machine's TPM, which never leaves it.

A TPM is a small chip most laptops and many servers have. It makes a key,
signs with it, and has no command that gives the private half out.
:class:`TpmKey` is such a key behind :class:`fastatp.Signer`, the seam any
device plugs into, so nothing else in FastATP knows it is there::

    from fastatp.identity import Identity
    from fastatp.tpm import TpmKey

    pen = TpmKey.kept_in("pen.tpm")
    me = await Identity.bootstrap(state_dir="state", signer=pen)

What it gives, and what it does not:

- **Nobody can copy the key**, not even the machine's administrator. The file
  holds the private half encrypted by the TPM that made it, and is of no use
  to another.
- **Whoever can run a program as this user can have it sign**, for as long as
  they can. The chip keeps the key and does not ask who is calling.
- **The key is gone with the chip**, or when the TPM is cleared (a setting in
  the firmware), or with the file. A ``did:key`` is gone with it. A
  ``did:web`` moves to a new pen with its rotation key, so keep that one
  somewhere else.

It is for Linux, where the kernel shares the TPM between programs at
``/dev/tpmrm0``. Elsewhere there is no TPM to find.
"""

from __future__ import annotations

import asyncio
from os import PathLike

from fastatp import _core
from fastatp.crypto import AnyPublicKey, decode_did_key

__all__ = ["TpmKey"]


class TpmKey:
    """A P-256 signing key that was made in a TPM and never leaves it: a
    :class:`fastatp.Signer`, made with :meth:`kept_in`."""

    def __init__(self, key: _core.TpmKey) -> None:
        self._key = key
        self._public_key = decode_did_key(key.did_key())

    @classmethod
    def kept_in(cls, path: str | PathLike[str]) -> TpmKey:
        """The key kept in the file at ``path``, made there first if there is
        no such file. Its folder is there already.

        The file is the key as its TPM encrypted it: only that TPM can use
        it, and losing it loses the key. It is never written over. This waits
        for the TPM, up to a few seconds, once: call it as the program starts.
        After that the chip works while the event loop goes on.

        Raises :class:`~fastatp.exceptions.TpmNotFound` when this machine has
        no TPM, :class:`~fastatp.exceptions.TpmNotAllowed` when this user may
        not open it, and :class:`~fastatp.exceptions.TpmError`, which both are,
        for anything else, such as a file another TPM made.
        """
        return cls(_core.TpmKey(None, path))

    @classmethod
    def on(cls, device: str | PathLike[str], path: str | PathLike[str]) -> TpmKey:
        """As :meth:`kept_in`, with the TPM at ``device`` and not the machine's
        own at ``/dev/tpmrm0``: another device, or the Unix socket of a
        software TPM, to try this where there is no chip."""
        return cls(_core.TpmKey(device, path))

    @property
    def public_key(self) -> AnyPublicKey:
        """The verifying half."""
        return self._public_key

    async def sign(self, message: bytes) -> bytes:
        """The TPM's signature over ``message``, as it gives it."""
        return await asyncio.to_thread(self._key.sign, message)

    def __repr__(self) -> str:
        return f"TpmKey({self._key.did_key()})"
