"""``fastatp.tpm.TpmKey`` against ``swtpm``, a whole TPM 2.0 in a program.

The key itself is the Rust crate's, and its own tests are in
``rust/crates/fastatp/tests/tpm.rs``. These hold what Python adds. Without
``swtpm`` they skip, unless ``FASTATP_NEEDS_SWTPM`` is set, as it is in CI.
"""

import asyncio
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

from fastatp import Lexicon, Peer, Signer
from fastatp.crypto import encode_did_key
from fastatp.exceptions import CryptoError, TpmError, TpmNotAllowed, TpmNotFound
from fastatp.identity import Identity
from fastatp.tpm import TpmKey


class Note(Lexicon):
    nsid = "com.example.tpm.note"
    text: str


@pytest.fixture
def soft_tpm(tmp_path_factory):
    if shutil.which("swtpm") is None and not os.environ.get("FASTATP_NEEDS_SWTPM"):
        pytest.skip("no swtpm")
    started = []

    def start():
        folder = tmp_path_factory.mktemp("tpm")
        line, control = folder / "socket", folder / "control"
        program = subprocess.Popen(
            [
                *("swtpm", "socket", "--tpm2", "--flags", "not-need-init,startup-clear"),
                *("--tpmstate", f"dir={folder}", "--server", f"type=unixio,path={line}"),
                *("--ctrl", f"type=unixio,path={control}"),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        started.append((program, control))
        give_up = time.monotonic() + 20
        while not line.exists():
            assert program.poll() is None and time.monotonic() < give_up, "swtpm is not listening"
            time.sleep(0.005)
        return line

    yield start
    for program, control in started:
        # asked, and not killed: Ubuntu's AppArmor profile for swtpm lets no
        # signal through from a confined program, such as an editor's terminal
        with socket.socket(socket.AF_UNIX) as line:
            line.connect(str(control))
            line.sendall((3).to_bytes(4, "big"))  # CMD_SHUTDOWN
            line.recv(4)
        program.wait(20)


async def test_an_identity_on_the_tpm_is_found_again_at_the_next_start(soft_tpm, tmp_path):
    tpm = soft_tpm()
    dids = []
    for start in range(2):
        pen = TpmKey.on(tpm, tmp_path / "pen.tpm")
        assert isinstance(pen, Signer)
        me = await Identity.bootstrap(state_dir=tmp_path / "state", signer=pen)
        await me.repo.put_record(Note.nsid, str(start), Note(text="hi"))
        proof = me.repo.prove(Note.nsid, str(start))
        # anyone checks what the chip signed with the public key alone
        record = await Peer().verify(proof, expected_signer=me.did)
        assert record.text == "hi"
        assert encode_did_key(pen.public_key) == me.did
        assert repr(pen) == f"TpmKey({me.did})"
        dids.append(me.did)
        del pen, me
    assert dids[0] == dids[1]


async def test_the_event_loop_goes_on_while_the_chip_signs(soft_tpm, tmp_path):
    pen = TpmKey.on(soft_tpm(), tmp_path / "pen.tpm")
    signatures = await asyncio.gather(*(pen.sign(b"%d" % n) for n in range(40)))
    assert all(len(signature) == 64 for signature in signatures)
    assert len(set(signatures)) == 40


def test_another_tpms_key_is_refused_and_never_replaced(soft_tpm, tmp_path):
    path = tmp_path / "pen.tpm"
    TpmKey.on(soft_tpm(), path)
    kept = path.read_bytes()
    with pytest.raises(TpmError, match="another TPM made it") as refused:
        TpmKey.on(soft_tpm(), path)
    assert type(refused.value) is TpmError
    assert path.read_bytes() == kept


def test_a_machine_without_a_tpm_is_told_so(tmp_path):
    with pytest.raises(TpmNotFound, match="there is no TPM at"):
        TpmKey.on(tmp_path / "none", tmp_path / "pen.tpm")
    assert not (tmp_path / "pen.tpm").exists()
    assert issubclass(TpmNotFound, TpmError) and issubclass(TpmError, CryptoError)


@pytest.mark.skipif(sys.platform == "win32", reason="Unix permissions")
def test_a_tpm_this_user_may_not_open_names_the_group_that_may(tmp_path):
    device = tmp_path / "tpm"
    device.touch()
    device.chmod(0o060)  # its group, and not its owner
    if os.access(device, os.R_OK):
        pytest.skip("root may open anything")
    with pytest.raises(TpmNotAllowed, match="may not use the TPM"):
        TpmKey.on(device, tmp_path / "pen.tpm")
