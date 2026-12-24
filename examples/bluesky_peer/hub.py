"""An optional peer between your devices and the account's.

Without it, the public repo names each device, and anyone can read that. With
it, the public repo names this hub and nothing else, and the hub's own repo,
which only your own machines can reach, names the devices.

It runs beside ``peer.py`` on the same box, with a key and a small repo of its
own. A device pushes to it as it would to the peer. The hub checks who signed,
and passes the same bytes on. It signs nothing for a device and cannot post:
the peer checks the device's own signature again, and that the public repo
vouches for the hub, and the hub for the device.

Usage:
  python device.py --state ./hub init          # its key, made like a device's
  python hub.py --state ./hub --device laptop=did:key:...
  python peer.py ... --hub did:key:THE-HUB --intake-port 8102

Never point the tunnel at it: whoever can reach it can read who your devices are.
"""

from __future__ import annotations

import argparse
import asyncio

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.routing import Mount, Route

from fastatp import Peer, PeerApp, PeerServer
from fastatp.authz import Delegation
from fastatp.identity import Identity
from fastatp.lex.types import validate_tid
from fastatp.peerapp import push_proof

try:
    from . import records
    from .intake import TAKE_BACK_PATH, WRITE_PATH, Refused, answering
    from .peer import a_device, delegate
except ImportError:  # run as a script, from its own folder
    import records
    from intake import TAKE_BACK_PATH, WRITE_PATH, Refused, answering
    from peer import a_device, delegate


class Hub:
    def __init__(self, server: PeerServer, peer: str) -> None:
        self.me = server.repo.did
        self.peer = peer.rstrip("/")
        self.trust = PeerApp(server)
        self.checker = Peer()  # it only checks: it has no key
        self.app = Starlette(
            routes=[
                Route(WRITE_PATH, answering(self.write), methods=["POST"]),
                Route(TAKE_BACK_PATH, answering(self.take_back), methods=["POST"]),
                # its repo, which the peer follows to learn who the devices are
                Mount("/", server.app),
            ]
        )

    async def write(self, proof: bytes, _: Request) -> str:
        asked = await self.checker.verify_detailed(proof)
        await self._only_a_device(asked.issuer_did)
        return await self._pass_on(WRITE_PATH, proof)

    async def take_back(self, proof: bytes, request: Request) -> str:
        rkey = request.query_params.get("rkey", "")
        validate_tid(rkey)
        gone = await self.checker.verify_absent(proof, f"{records.Post.nsid}/{rkey}")
        await self._only_a_device(gone.issuer_did)
        return await self._pass_on(f"{TAKE_BACK_PATH}?rkey={rkey}", proof)

    async def _only_a_device(self, did: str) -> None:
        if did == self.me or not await self.trust.speaks_for(did, self.me):
            raise Refused(f"{did} is not a device of this hub")

    async def _pass_on(self, path: str, proof: bytes) -> str:
        """The same bytes, to the peer. Its answer is the device's answer."""
        try:
            await push_proof(self.peer + path, proof)
        except httpx.HTTPStatusError as no:
            raise Refused(no.response.text, no.response.status_code) from no
        except httpx.HTTPError as error:
            raise Refused(f"the peer gave no answer ({type(error).__name__})", 502) from error
        return "passed on"


async def build_hub(state: str, devices: dict[str, str], peer: str) -> Hub:
    identity = await Identity.load(state_dir=state)
    # who the devices are, and nothing else: their posts are not kept here
    identity.repo.allow_only([Delegation.nsid])
    server = identity.create_server()
    await delegate(server, devices)
    return Hub(server, peer)


async def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--state", required=True, help="the hub's own folder (its key lives here)")
    ap.add_argument(
        "--device",
        action="append",
        type=a_device,
        default=[],
        metavar="NAME=DID",
        help="a device that may post, by the DID `device.py init` printed (repeatable)",
    )
    ap.add_argument("--port", type=int, default=8101, help="where devices push, on 127.0.0.1")
    ap.add_argument("--peer", default="http://127.0.0.1:8102", help="the peer's intake")
    args = ap.parse_args()
    hub = await build_hub(args.state, dict(args.device), args.peer)
    print(f"hub {hub.me} on http://127.0.0.1:{args.port}", flush=True)
    await uvicorn.Server(uvicorn.Config(hub.app, port=args.port, lifespan="off")).serve()


if __name__ == "__main__":
    asyncio.run(main())
