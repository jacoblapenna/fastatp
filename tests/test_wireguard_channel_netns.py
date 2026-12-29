"""A private channel between a Rust peer and a Python peer, on a real tunnel.

Runs tests/_wg_channel_scenario.py once each way: a Python ``PeerApp`` and
the Rust one (``fastatp-cross channel``) in two network namespaces, each on
a real ``wg`` interface that starts with its own key and no peer. One asks
privately, the other answers in a channel, and everything either interface
learns about the other it learns from a signed record (ADR 0012):

- a channel is a repo of its own behind its host's one interface key;
- the one that asks sends WireGuard where the attestation says, and reads
  the channel at the address the host's key derives;
- the channel is read over the post-quantum tunnel inside WireGuard, which
  neither peer was told to use, and from nowhere else.

Rootless under ``unshare``, like ``test_wireguard_rootless_netns``, and
skipped as cleanly: without ``wg``, the kernel module, user namespaces or a
Rust toolchain.
"""

import json
import subprocess
import sys

import pytest

from tests.test_cross_net import cross_bin  # noqa: F401
from tests.test_wireguard_rootless_netns import _IS_ROOT, _OK, _REPO_ROOT, _WHY

pytestmark = pytest.mark.skipif(not _OK, reason=f"real-wg netns unavailable: {_WHY}")


def _run_scenario(serves: str, cross: str) -> dict:
    # the interpreter running this test: the one with fastatp installed
    argv = [sys.executable, "-m", "tests._wg_channel_scenario", serves, cross]
    if not _IS_ROOT:
        argv = ["unshare", "--user", "--net", "--mount", "--map-root-user", *argv]
    proc = subprocess.run(argv, cwd=_REPO_ROOT, capture_output=True, text=True, timeout=300)
    line = next((ln for ln in proc.stdout.splitlines() if ln.startswith("RESULT: ")), None)
    if line is None:
        pytest.fail(f"scenario produced no RESULT (rc={proc.returncode}):\n{proc.stderr}")
    return json.loads(line[len("RESULT: ") :])


@pytest.mark.parametrize("serves", ["python", "rust"])
def test_a_private_call_crosses_a_real_tunnel_between_the_languages(serves, cross_bin):  # noqa: F811
    """The peer in one language asks, the peer in the other answers in a
    channel, and neither interface was told about the other by hand."""
    r = _run_scenario(serves, str(cross_bin))
    # each peer read its interface's own key, and that is the key it gave out
    assert r["keys_said"] is True
    # the reply is the channel's record, not one in the service's own repo
    assert r["channel"].startswith("did:key:") and r["channel"] != r["service"]
    assert r["answered"] == {"answered": "one", "by": r["channel"]}
    # the service let in the asker's interface key, at the address it derives
    assert r["admitted"] is True, "the asker's key is not the one peer on the service's interface"
    # the asker sends WireGuard where the service's attestation said
    assert r["sent_to"] is True, "the asker was not told where to send"
    # read through the tunnel, and refused the same request around it
    assert r["through_tunnel"] == 200
    assert r["wireguard_alone"] == 403
    assert r["around_tunnel"] == 404
