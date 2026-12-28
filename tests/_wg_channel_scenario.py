"""A private call between a Rust peer and a Python peer over a real tunnel.

    python -m tests._wg_channel_scenario <python|rust> <fastatp-cross>

Invoked by tests/test_wireguard_channel_netns.py under ``unshare --user
--net --mount --map-root-user``, like ``_wg_netns_scenario``. Two network
namespaces joined by a veth, a real ``wg`` interface in each with nothing
but its own key, and one peer process in each: the language named serves,
the other one asks. Nothing here tells either interface about the other.
The peers do, from signed records (ADR 0012):

- the one that asks says how it is reached: its interface's own key;
- the one that serves opens a channel, a repo of its own behind the
  interface it already has, admits that key, and attests to where it is;
- the one that asks adds the server's interface key, sends WireGuard where
  the attestation says, and reads the reply at the address the key derives.

Prints one ``RESULT: {json}`` line; exits 0 when the reply came from the
channel, through the tunnel and no other way.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile

from fastatp.authz import overlay_address
from fastatp.authz.wireguard import generate_wireguard_keypair
from fastatp.server.peer_server import FIREHOSE_PATH
from tests._wg_netns_scenario import run

GET_REPO = "/xrpc/com.atproto.sync.getRepo"
#: the namespace, veth end, interface, underlay address, WireGuard port and
#: HTTP port of the peer that serves, then of the one that asks
SERVES = ("a_chn", "vachn", "wgA", "192.168.98.1", 51820, 8081)
ASKS = ("b_chn", "vbchn", "wgB", "192.168.98.2", 51821, 8082)

# what a namespace sees when it asks for a repo: run inside it, since only a
# process there has its routes
_STATUS = """
import asyncio, sys, httpx
from fastatp.pq_tunnel import pq_tunnel_transport
async def ask(url, how):
    transport = pq_tunnel_transport() if how == "sealed" else None
    async with httpx.AsyncClient(transport=transport, timeout=10, trust_env=False) as http:
        print((await http.get(url)).status_code)
asyncio.run(ask(*sys.argv[1:]))
"""


class Process:
    """One peer in its namespace, told things on stdin, heard on stdout."""

    def __init__(self, process: asyncio.subprocess.Process) -> None:
        self._process = process

    @classmethod
    async def start(cls, ns: str, argv: list[str]) -> Process:
        return cls(
            await asyncio.create_subprocess_exec(
                "ip",
                "netns",
                "exec",
                ns,
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        )

    async def until(self, key: str, timeout: float = 90.0) -> dict:
        assert self._process.stdout is not None and self._process.stderr is not None
        while True:
            raw = await asyncio.wait_for(self._process.stdout.readline(), timeout=timeout)
            if not raw:
                raise RuntimeError((await self._process.stderr.read()).decode())
            said = json.loads(raw)
            if key in said:
                return said

    async def tell(self, command: str) -> None:
        assert self._process.stdin is not None
        self._process.stdin.write(command.encode() + b"\n")
        await self._process.stdin.drain()

    async def stop(self) -> None:
        if self._process.returncode is None:
            self._process.kill()
        await self._process.wait()


def peer_argv(language: str, cross: str, state: str, interface: str, port: int, endpoint: str):
    if language == "rust":
        return [cross, "channel", state, interface, str(port), endpoint]
    return [sys.executable, "-m", "tests._wg_channel_peer", interface, str(port), endpoint]


def status(ns: str, url: str, how: str = "plain") -> int:
    return int(run([sys.executable, "-c", _STATUS, url, how], ns=ns).stdout.strip())


async def scenario(serves: str, cross: str, state: str) -> dict:
    asks = "python" if serves == "rust" else "rust"
    keys = {}
    started: list[Process] = []
    try:
        for ns, _, _, _, _, _ in (SERVES, ASKS):
            run(["ip", "netns", "add", ns])
            run(["ip", "link", "set", "lo", "up"], ns=ns)
        run(["ip", "link", "add", SERVES[1], "type", "veth", "peer", "name", ASKS[1]])
        for ns, veth, interface, underlay, wg_port, _ in (SERVES, ASKS):
            run(["ip", "link", "set", veth, "netns", ns])
            run(["ip", "addr", "add", f"{underlay}/24", "dev", veth], ns=ns)
            run(["ip", "link", "set", veth, "up"], ns=ns)
            # an interface with its own key and no peer: who it talks to is
            # for the peers to say. The key goes in over stdin, never a file
            private, public = generate_wireguard_keypair()
            keys[ns] = public
            run(["ip", "link", "add", interface, "type", "wireguard"], ns=ns)
            run(
                ["wg", "set", interface, "private-key", "/dev/stdin", "listen-port", str(wg_port)],
                ns=ns,
                stdin=private,
            )
            run(["ip", "addr", "add", f"{overlay_address(public)}/64", "dev", interface], ns=ns)
            run(["ip", "link", "set", interface, "up"], ns=ns)
        served_key, asked_key = keys[SERVES[0]], keys[ASKS[0]]

        service = await Process.start(
            SERVES[0],
            peer_argv(
                serves, cross, f"{state}/serves", SERVES[2], SERVES[5], f"{SERVES[3]}:{SERVES[4]}"
            ),
        )
        started.append(service)
        requester = await Process.start(
            ASKS[0],
            peer_argv(asks, cross, f"{state}/asks", ASKS[2], ASKS[5], f"{ASKS[3]}:{ASKS[4]}"),
        )
        started.append(requester)
        serving, asking = await service.until("did"), await requester.until("did")

        # each follows the other's public repo, over the underlay
        await service.tell(f"follow {asking['did']} ws://{ASKS[3]}:{ASKS[5]}{FIREHOSE_PATH}")
        await service.until("following")
        # the channel is asked for at the address the server's key derives
        inside = f"[{overlay_address(served_key)}]:{SERVES[5]}"
        await requester.tell(
            f"call {serving['did']} ws://{SERVES[3]}:{SERVES[5]}{FIREHOSE_PATH} "
            f"ws://{inside}{FIREHOSE_PATH} one"
        )
        answered = await requester.until("answered")
        replied = await service.until("replied")

        channel = replied["channel"]
        admitted = run(["wg", "show", SERVES[2], "allowed-ips"], ns=SERVES[0]).stdout.split()
        sent_to = run(["wg", "show", ASKS[2], "endpoints"], ns=ASKS[0]).stdout.split()
        return {
            "serves": serves,
            "service": serving["did"],
            "channel": channel,
            # each peer said its interface's own key
            "keys_said": [serving["wg"], asking["wg"]] == [served_key, asked_key],
            "answered": answered,
            # the server let in the asker's key, at the address it derives
            "admitted": admitted == [asked_key, f"{overlay_address(asked_key)}/128"],
            # the asker sends where the server's attestation said
            "sent_to": sent_to == [served_key, f"{SERVES[3]}:{SERVES[4]}"],
            # the channel is read over the post-quantum tunnel inside
            # WireGuard, and no other way
            "through_tunnel": status(ASKS[0], f"http://{inside}{GET_REPO}?did={channel}", "sealed"),
            "wireguard_alone": status(ASKS[0], f"http://{inside}{GET_REPO}?did={channel}"),
            "around_tunnel": status(
                ASKS[0], f"http://{SERVES[3]}:{SERVES[5]}{GET_REPO}?did={channel}"
            ),
        }
    finally:
        for process in started:
            await process.stop()
        for ns in (SERVES[0], ASKS[0]):
            run(["ip", "netns", "del", ns], check=False)


async def main(serves: str, cross: str) -> int:
    subprocess.run(["mount", "-t", "tmpfs", "none", "/run"], check=False)
    subprocess.run(["mkdir", "-p", "/run/netns"], check=False)
    with tempfile.TemporaryDirectory() as state:
        try:
            r = await scenario(serves, cross, state)
        except Exception as e:  # setup failure on this host, or a peer that died
            print(f"SCENARIO-ERROR: {type(e).__name__}: {e}", file=sys.stderr)
            return 3
    print("RESULT: " + json.dumps(r))
    ok = (
        r["keys_said"]
        and r["answered"] == {"answered": "one", "by": r["channel"]}
        and r["channel"] != r["service"]
        and r["admitted"]
        and r["sent_to"]
        and r["through_tunnel"] == 200
        and r["wireguard_alone"] == 403
        and r["around_tunnel"] == 404
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2])))
