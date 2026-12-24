"""Where the peer takes what your devices signed, and decides.

A device writes a post in its own repo and pushes a proof of it here. A proof
is the record with the signatures that lead to it, so it needs no login and no
session: the peer checks who signed it, and then writes the same record in the
public repo with its own key. Nothing a caller sends is an instruction. It is
evidence, and the peer acts on it or does not.

What is refused:

- a proof from anyone the public repo does not delegate to;
- anything but a post, and a post with anything in it this example does not
  write (a picture, a link that goes somewhere other than it says);
- a post that was taken back, pushed again. A proof is sound for ever, so the
  peer remembers each one it has acted on.

Serve it on a port of its own, never the one behind the public tunnel. The
proofs would be checked there just the same, but strangers have no business
here, and each proof costs a signature check.
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from fastatp import FastATPError, Peer, PeerApp, PeerServer
from fastatp.lex.types import validate_tid

try:
    from . import records
except ImportError:  # run as a script, from its own folder
    import records

WRITE_PATH = "/post"
TAKE_BACK_PATH = "/take-back"
LONGEST_PROOF = 1 << 20  # bytes; a post's is a few thousand


class Refused(Exception):
    """The proof is sound, and the answer is no."""

    def __init__(self, why: str, status: int = 403) -> None:
        super().__init__(why)
        self.status = status


def answering(act):
    """A route that hands ``act`` the proof it was sent, and answers what came of it."""

    async def route(request: Request) -> Response:
        proof = b""
        async for chunk in request.stream():
            proof += chunk
            if len(proof) > LONGEST_PROOF:
                return PlainTextResponse("too long for a proof", 413)
        try:
            return PlainTextResponse(await act(proof, request))
        except Refused as why:
            print(f"refused: {why}", flush=True)
            return PlainTextResponse(str(why), why.status)
        except (FastATPError, ValueError) as why:
            return PlainTextResponse(f"not a sound proof: {why}", 400)

    return route


class Intake:
    def __init__(self, server: PeerServer, state: Path, hub: str | None = None) -> None:
        self.server = server
        self.me = server.repo.did
        self.hub = hub  # vouches for devices, and may ask for nothing itself
        self.trust = PeerApp(server)  # answers who speaks for this peer
        self.checker = Peer()  # it only checks: it has no key
        self.lock = asyncio.Lock()  # one post at a time
        self.ledger = sqlite3.connect(state / "devices.sqlite")
        self.ledger.execute(
            "CREATE TABLE IF NOT EXISTS written"
            " (rkey TEXT PRIMARY KEY, did TEXT, rev TEXT, gone INTEGER DEFAULT 0)"
        )
        self.app = Starlette(
            routes=[
                Route(WRITE_PATH, answering(self.write), methods=["POST"]),
                Route(TAKE_BACK_PATH, answering(self.take_back), methods=["POST"]),
            ]
        )

    async def write(self, proof: bytes, _: Request) -> str:
        asked = await self.checker.verify_detailed(proof)
        await self._only_a_device(asked.issuer_did)
        collection, _, rkey = asked.path.partition("/")
        post = asked.record
        if collection != records.Post.nsid or not isinstance(post, records.Post):
            raise Refused(f"{collection} is not something a device may ask for")
        validate_tid(rkey)
        record = post.to_json_dict()
        # made again from its parts, a post this example wrote comes out the
        # same, and one with anything else in it does not
        plain = records.post(
            post.text,
            created_at=record["createdAt"],
            langs=record.get("langs"),
            reply=post.reply.plain() if post.reply else None,
        )
        # and the hash is of what the device signed, so what is published is that
        same = record == plain and post.cid() == asked.record_cid
        if not post.text.strip() or not same:
            raise Refused("a device's post is text, its links, and what it answers")
        async with self.lock:
            known = self._known(rkey)
            held = self.server.repo.get_record(collection, rkey)
            if known is None and held is None:
                # noted first: if the peer stops before the post is written,
                # the device pushes again and it is written then
                self._note(
                    "INSERT INTO written VALUES (?, ?, ?, 0)", rkey, asked.issuer_did, asked.rev
                )
            elif known is None or known[0] != asked.issuer_did:
                raise Refused("that key is taken")
            elif known[2]:
                raise Refused("that post was taken back")
            elif held is not None:
                if held != record:
                    raise Refused("a post is written once: take it back and write another")
                return "written already"
            await self.server.put_record(collection, rkey, record)
        print(f"wrote at://{self.me}/{asked.path} for {asked.issuer_did}", flush=True)
        return "written"

    async def take_back(self, proof: bytes, request: Request) -> str:
        """Delete a post, on proof that the device's own repo no longer holds
        it. A device can prove that of any post it never wrote, so it counts
        only for one written here for that device, and only from a commit
        newer than the one the post came from."""
        rkey = request.query_params.get("rkey", "")
        validate_tid(rkey)
        gone = await self.checker.verify_absent(proof, f"{records.Post.nsid}/{rkey}")
        await self._only_a_device(gone.issuer_did)
        async with self.lock:
            known = self._known(rkey)
            if known is None or known[0] != gone.issuer_did:
                raise Refused("no post was written there for this device")
            if gone.rev <= known[1]:
                raise Refused("that proof is older than the post")
            self._note("UPDATE written SET gone = 1 WHERE rkey = ?", rkey)
            if self.server.repo.get_record(records.Post.nsid, rkey) is not None:
                await self.server.delete_record(records.Post.nsid, rkey)
        print(f"deleted {rkey} for {gone.issuer_did}", flush=True)
        return "deleted"

    async def _only_a_device(self, did: str) -> None:
        # asked of the repos each time: delete the delegation, and the device's
        # next proof is refused. With a hub, the public repo vouches for it and
        # its repo, which this peer follows, vouches for the device
        if did in (self.me, self.hub) or not await self.trust.speaks_for(did, self.me):
            raise Refused(f"{did} is not a device of this peer")

    def _known(self, rkey: str) -> tuple[str, str, int] | None:
        """Whose post ``rkey`` is, the rev it was proved at, and if it is gone."""
        found = self.ledger.execute("SELECT did, rev, gone FROM written WHERE rkey = ?", (rkey,))
        return found.fetchone()

    def _note(self, change: str, *values: str) -> None:
        with self.ledger:  # one transaction, on disk when this returns
            self.ledger.execute(change, values)
