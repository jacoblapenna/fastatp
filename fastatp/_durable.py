"""Files that are still there, and still whole, after a power cut.

Syncing a file keeps its bytes. Its name is kept by its folder, which is
synced by itself: until it is, a power cut can leave the bytes with no name,
and the next start finds nothing where the key was.
"""

from __future__ import annotations

import errno
import itertools
import os
from pathlib import Path


def replace(path: Path, data: bytes, *, mode: int = 0o666) -> None:
    """Put ``data`` at ``path`` in place of what is there. A power cut leaves
    the old file or the new one, never half of either, and once this returns
    it leaves the new one. A ``path`` that is a link stays one: the file it
    names is replaced, or made if it is not there. ``mode`` is the file's from the moment it is made
    (less the umask), so a private key is never readable by others, not even
    for the moment before a ``chmod``."""
    path = path.resolve()
    fd, partial = _new_beside(path, mode)
    try:
        with open(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(partial, path)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    _sync_folder_of(path)


def _new_beside(path: Path, mode: int) -> tuple[int, Path]:
    """A new file beside ``path``, under a name that nobody else holds: not
    another writer, and not a write that a power cut left behind."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for count in itertools.count():
        partial = path.with_name(f"{path.name}.partial{count}")
        try:
            return os.open(partial, flags, mode), partial
        except FileExistsError:
            continue
    raise AssertionError("unreachable")


def make_folder(folder: Path) -> None:
    """Make ``folder`` and the folders above it that are missing, and keep
    their names."""
    missing = [above for above in (folder, *folder.parents) if not above.exists()]
    folder.mkdir(parents=True, exist_ok=True)
    for made in missing:
        _sync_folder_of(made)


def _sync_folder_of(path: Path) -> None:
    """Keep the name ``path`` has in its folder. Only Unix lets a folder be
    synced, and a filesystem that cannot do it is let be."""
    if os.name != "posix":
        return
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError as error:
        if error.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(fd)
