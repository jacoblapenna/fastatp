"""A device: a peer of its own that posts, without ever holding the account.

Your laptop has its own key and its own small repo. To post, it writes the post
there, signed with its own key, and pushes a proof of it to the peer that holds
the account (``peer.py``), which checks it and publishes the same post. The
account's key never leaves the peer, and the peer never stops.

Usage:
  python device.py --state ./laptop init
  python device.py --state ./laptop post "hello" --lang en
  python device.py --state ./laptop reply https://bsky.app/profile/WHO/post/KEY "hello"
  python device.py --state ./laptop delete KEY

``--peer`` is where the peer's intake is reached (default http://127.0.0.1:8101).
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
from urllib.parse import urlsplit

import httpx

from fastatp import (
    ContinuityResolver,
    FastATPError,
    HandleResolver,
    Identity,
    Peer,
    PLCResolver,
    chain,
    web_resolver,
)
from fastatp.peerapp import push_proof
from fastatp.tid import generate_tid

try:
    from . import records
    from .intake import TAKE_BACK_PATH, WRITE_PATH
except ImportError:  # run as a script, from its own folder
    import records
    from intake import TAKE_BACK_PATH, WRITE_PATH

POST = records.Post.nsid


class Device:
    def __init__(self, identity: Identity, peer: str) -> None:
        self.repo = identity.repo
        self.repo.allow_only([POST])
        self.peer = peer.rstrip("/")

    async def post(self, text: str, **more) -> str:
        """Write a post here, and push the proof. Gives the post's key, the
        same in both repos."""
        rkey = generate_tid()
        await self.repo.put_record(POST, rkey, records.post(text, **more))
        try:
            await push_proof(self.peer + WRITE_PATH, self.repo.prove(POST, rkey))
        except httpx.HTTPStatusError as error:
            if error.response.status_code < 500:  # it said no: keep no copy
                await self.repo.delete_record(POST, rkey)
                raise
            raise RuntimeError(self._unsure(rkey, error)) from error
        except httpx.HTTPError as error:
            raise RuntimeError(self._unsure(rkey, error)) from error
        return rkey

    async def take_back(self, rkey: str) -> None:
        """Delete a post here, and push the proof that it is gone. Safe to
        ask again if the peer could not be reached."""
        if self.repo.get_record(POST, rkey) is not None:
            await self.repo.delete_record(POST, rkey)
        proof = self.repo.prove_absent(POST, rkey)
        await push_proof(f"{self.peer}{TAKE_BACK_PATH}?rkey={rkey}", proof)

    @staticmethod
    def _unsure(rkey: str, error: Exception) -> str:
        why = str(error) or type(error).__name__
        return f"no clear answer ({why}). It may be public: `delete {rkey}` makes sure it is not"


async def read_post(address: str, resolver=None) -> tuple[str, str, records.Post]:
    """A post, read from its author's own host and checked against the
    author's key: its ``at://`` address, its hash, and itself. ``address`` is
    the one your browser shows, or an ``at://`` one."""
    found = re.fullmatch(r"https://bsky\.app/profile/([^/]+)/post/(\w+)/?(?:[?#].*)?", address)
    found = found or re.fullmatch(rf"at://([^/]+)/{re.escape(POST)}/(\w+)", address)
    if found is None:
        raise ValueError(f"not the address of a post: {address}")
    who, rkey = found.groups()
    # nearly everyone on Bluesky is a did:plc, which a peer's usual resolver
    # refuses: it asks for a FastATP identity's history. This one still checks
    # that history where there is one, and lets the others be read
    resolver = resolver or ContinuityResolver(chain(PLCResolver(), web_resolver), strict=False)
    did = who if who.startswith("did:") else await HandleResolver(resolver).resolve(who)
    document = await resolver(did)
    services = document.service if document else []
    named = ("#atproto_pds", f"{did}#atproto_pds")
    host = next((s.service_endpoint for s in services if s.id in named), None)
    if host is None:
        raise ValueError(f"{did} names no host for its repo")
    at = urlsplit(host)
    if at.scheme != "https" and at.hostname not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError(f"{did} serves its repo at {host}, which is not https")
    async with httpx.AsyncClient(timeout=10) as client:
        answer = await client.get(
            f"{host.rstrip('/')}/xrpc/com.atproto.sync.getRecord",
            params={"did": did, "collection": POST, "rkey": rkey},
        )
    answer.raise_for_status()
    path = f"{POST}/{rkey}"
    read = await Peer(resolver=resolver).verify_detailed(
        answer.content, expected_signer=did, path=path
    )
    if not isinstance(read.record, records.Post):
        raise ValueError(f"{address} is not a post")
    return f"at://{did}/{path}", str(read.record_cid), read.record


async def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--state", required=True, help="this device's own folder (its key lives here)")
    ap.add_argument("--peer", default="http://127.0.0.1:8101", help="where the intake is reached")
    does = ap.add_subparsers(dest="does", required=True)
    does.add_parser("init", help="make this device's key")
    for name in ("post", "reply"):
        one = does.add_parser(name)
        if name == "reply":
            one.add_argument("address", help="the post to answer, as your browser shows it")
        one.add_argument("text")
        one.add_argument("--lang", action="append", help="the language it is in, such as en")
    does.add_parser("delete").add_argument("rkey", help="the key that `post` printed")
    args = ap.parse_args()

    if args.does == "init":
        identity = await Identity.bootstrap(state_dir=args.state)
        print(f"device   : {identity.did}")
        return
    device = Device(await Identity.load(state_dir=args.state), args.peer)
    if args.does == "delete":
        await device.take_back(args.rkey)
        print("deleted")
        return
    answers = {}
    if args.does == "reply":
        answers["reply"] = records.answer_to(*await read_post(args.address))
    print(f"posted   : {await device.post(args.text, langs=args.lang, **answers)}")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except httpx.HTTPStatusError as error:
        sys.exit(f"refused: {error.response.text or error}")
    except (httpx.HTTPError, FastATPError, RuntimeError, ValueError) as error:
        sys.exit(f"failed: {error}")
