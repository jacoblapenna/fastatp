"""What an identity keeps is still there after a power cut.

No power is cut here: the test watches the calls that decide it. A file
outlives a cut once its bytes are synced and, after it is moved into place,
its folder is."""

import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from fastatp import _durable, crypto
from fastatp.identity import Identity

posix = pytest.mark.skipif(os.name != "posix", reason="only Unix lets a folder be synced")


@pytest.fixture
def calls(monkeypatch):
    """Every sync and every move into place, in order, by path."""
    seen: list[tuple[str, Path]] = []
    fsync, replace, opened, names = os.fsync, os.replace, os.open, {}

    def watched_open(path, *args, **kwargs):
        fd = opened(path, *args, **kwargs)
        names[fd] = Path(path)
        return fd

    def watched_fsync(fd):
        seen.append(("sync", names[fd]))
        fsync(fd)

    def watched_replace(source, target):
        seen.append(("move", Path(target)))
        replace(source, target)

    monkeypatch.setattr(os, "open", watched_open)
    monkeypatch.setattr(os, "fsync", watched_fsync)
    monkeypatch.setattr(os, "replace", watched_replace)
    return seen


def _kept(calls):
    """The names moved into place, each checked to be synced before the move
    and to have its folder synced right after it."""
    names = []
    for at, (what, path) in enumerate(calls):
        if what == "move":
            assert calls[at - 1] == ("sync", path.with_name(path.name + ".partial0"))
            assert calls[at + 1] == ("sync", path.parent)
            names.append(path.name)
    return names


@posix
async def test_every_file_of_an_identity_is_kept_and_so_is_its_folder(tmp_path, calls):
    sdir = tmp_path / "peers" / "alice"
    with pytest.warns(UserWarning, match="recovery"):
        ident = await Identity.bootstrap(
            domain="alice.example.com", state_dir=sdir, persist_rotation_key=True
        )
    assert _kept(calls) == ["chain.json", "rotation.key", "signing.key", "identity.json"]
    # the names of both folders that were made
    assert ("sync", tmp_path) in calls
    assert ("sync", tmp_path / "peers") in calls
    assert not list(sdir.glob("*.partial*"))

    calls.clear()
    following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    with pytest.warns(UserWarning, match="rotation"):
        await ident.rotate(
            crypto.generate_keypair(),
            ident.rotation_private_key,
            next_rotation_keys=[crypto.encode_did_key(following.public_key())],
        )
    assert _kept(calls) == ["chain.json", "signing.key", "identity.json"]


@posix
async def test_a_did_key_identity_keeps_its_folder_too(tmp_path, calls):
    await Identity.bootstrap(state_dir=tmp_path / "alice")
    assert _kept(calls) == ["signing.key", "identity.json"]
    assert ("sync", tmp_path) in calls


@posix
def test_a_file_is_replaced_whole_and_private_from_the_start(tmp_path, monkeypatch):
    key = tmp_path / "signing.key"
    key.write_bytes(b"the old one, and longer")
    key.chmod(0o644)
    # a cut's, or another writer's: not ours to touch
    other = tmp_path / "signing.key.partial0"
    other.write_bytes(b"hal")
    modes, opened = [], os.open

    def watched(path, *args, **kwargs):
        fd = opened(path, *args, **kwargs)
        if stat.S_ISREG(os.fstat(fd).st_mode):
            modes.append(stat.S_IMODE(os.fstat(fd).st_mode))  # still empty here
        return fd

    monkeypatch.setattr(os, "open", watched)
    _durable.replace(key, b"new", mode=0o600)
    assert modes == [0o600]
    assert key.read_bytes() == b"new"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert other.read_bytes() == b"hal"
    assert sorted(tmp_path.iterdir()) == [key, other]


@posix  # Windows refuses to move onto a file that another thread has open
def test_writers_at_once_never_mix_what_they_write(tmp_path):
    key = tmp_path / "signing.key"

    def write(writer):
        for _ in range(20):
            _durable.replace(key, bytes([writer]) * 4096)
            read = key.read_bytes()
            assert len(read) == 4096 and len(set(read)) == 1

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(write, range(8)))
    assert list(tmp_path.iterdir()) == [key]


def test_a_write_that_fails_leaves_the_old_file(tmp_path, monkeypatch):
    key = tmp_path / "signing.key"
    key.write_bytes(b"old")

    def full(fd):
        raise OSError("no space left on device")

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(OSError, match="no space"):
        _durable.replace(key, b"new")
    assert key.read_bytes() == b"old"
    assert list(tmp_path.iterdir()) == [key]


@posix
def test_a_link_stays_a_link(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(b"old")
    key = tmp_path / "signing.key"
    key.symlink_to(elsewhere)
    _durable.replace(key, b"new")
    assert key.is_symlink()
    assert elsewhere.read_bytes() == b"new"
    # also one whose file is not there yet
    link = tmp_path / "rotation.key"
    link.symlink_to("not-there-yet")
    _durable.replace(link, b"new")
    assert link.is_symlink()
    assert (tmp_path / "not-there-yet").read_bytes() == b"new"
