"""A phone operates an assistant on a Pi at home.

The Pi holds the assistant's pen and never hands it out. A device asks by
writing a request in its own repo, signed with its own pen; the Pi acts only
when the device speaks for it, which is a delegation record in the Pi's own
repo. Deleting that record revokes the device: absence is revocation.

Two kinds of device reach the Pi, and both are here:

- A **phone** serves nothing. It is a ``did:key`` with a repo in memory, and
  it pushes each request's proof to the Pi (push intake).
- A **laptop** serves its repo. It is a ``did:web`` on the home network, and
  the Pi follows it while it is delegated (``follow_delegates``).

Following decides only what the Pi hears, and ``speaks_for`` decides what it
acts on, at the moment each request arrives. Deleting a delegation ends the
laptop's follow at once; one that expires without being deleted ends it at
the next change to the delegations, but ``speaks_for`` refuses the laptop
from the moment it expires.

The Pi's handler is the same for both: one ``on`` and one ``if``. What a
request means and what to write back are the example's own; its records
(``com.example.assistant.*``) are its own schema, not the library's.

Run ``python assistant.py`` for a local demo on 127.0.0.1, which stands in
for the home network.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable

import uvicorn

from fastatp import (
    ContinuityResolver,
    Identity,
    IdentityDocuments,
    Peer,
    PeerApp,
    PeerServer,
    crypto,
)
from fastatp.authz import Delegation
from fastatp.lexicon import Lexicon
from fastatp.peerapp import PUSH_INTAKE_PATH, Envelope, push_proof
from fastatp.repo.repo import Repo
from fastatp.tid import generate_tid


class Ask(Lexicon):
    """What a device asks the assistant to do."""

    nsid = "com.example.assistant.ask"
    text: str


class Done(Lexicon):
    """What the assistant did, written into the Pi's own repo."""

    nsid = "com.example.assistant.done"
    text: str
    asked_by: str


async def home_assistant(resolver: ContinuityResolver) -> tuple[PeerApp, list[str]]:
    """The Pi: its own pen, an app that hears its devices, and the handler
    that acts for the ones that speak for it. Answers the app and the list
    of writers it refused."""
    key = crypto.generate_keypair()
    server = await PeerServer.create(
        Peer(did=crypto.encode_did_key(key.public_key()), signing_key=key)
    )
    pi = PeerApp(server, resolver=resolver)
    refused: list[str] = []

    @pi.on(Ask)
    async def on_ask(ask: Lexicon, mail: Envelope) -> None:
        assert isinstance(ask, Ask)
        if await pi.speaks_for(mail.issuer_did, pi.did):
            done = Done(text=f"done: {ask.text}", asked_by=mail.issuer_did)
            await pi.emit(Done.nsid, generate_tid(), done)
        else:
            refused.append(mail.issuer_did)

    pi.enable_push_intake()  # the phone, which serves nothing, pushes
    await pi.follow_delegates()  # the laptop, which serves its repo, is followed
    return pi, refused


class Phone:
    """A device that serves nothing: a ``did:key`` and a repo in memory."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo

    @classmethod
    async def mint(cls) -> Phone:
        key = crypto.generate_keypair()
        return cls(await Repo.create(crypto.encode_did_key(key.public_key()), key))

    @property
    def did(self) -> str:
        return self.repo.did

    async def ask(self, pi_url: str, text: str) -> None:
        """Write the request in its own repo, and push its proof to the Pi."""
        rkey = generate_tid()
        await self.repo.put_record(Ask.nsid, rkey, Ask(text=text))
        await push_proof(pi_url + PUSH_INTAKE_PATH, self.repo.prove(Ask.nsid, rkey))


async def laptop(port: int) -> tuple[Identity, PeerServer]:
    """A device that serves its repo: a ``did:web`` on the home network,
    serving its own DID document, which names where its repo is."""
    identity = await Identity.bootstrap(domain=f"localhost%3A{port}", ephemeral_ok=True)
    documents = IdentityDocuments()
    documents.publish(identity, identity.pretty_document(pds_endpoint=f"http://localhost:{port}"))
    return identity, identity.create_server(identity_documents=documents)


def _bind() -> socket.socket:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock


async def _until(done: Callable[[], bool], timeout: float = 10.0) -> None:
    async with asyncio.timeout(timeout):
        while not done():
            await asyncio.sleep(0.02)


async def run_demo() -> dict[str, object]:
    """The Pi, a phone and a laptop: both devices ask and are answered, and
    once removed, neither is."""
    # bound here and kept, so each name is the one served
    pi_sock, laptop_sock = _bind(), _bind()
    pi, refused = await home_assistant(ContinuityResolver(strict=True))
    computer, computer_server = await laptop(laptop_sock.getsockname()[1])
    phone = await Phone.mint()
    servers = [
        uvicorn.Server(uvicorn.Config(app, log_level="error"))
        for app in (pi.server.app, computer_server.app)
    ]
    tasks = [
        asyncio.create_task(server.serve(sockets=[sock]))
        for server, sock in zip(servers, (pi_sock, laptop_sock), strict=True)
    ]
    pi_url = f"http://127.0.0.1:{pi_sock.getsockname()[1]}"

    def answered(did: str) -> list[str]:
        repo = pi.server.repo
        records = [repo.get_record(Done.nsid, rkey) for rkey, _ in repo.list_records(Done.nsid)]
        return [str(r["text"]) for r in records if r is not None and r["asked_by"] == did]

    try:
        await _until(lambda: all(server.started for server in servers))

        # each device is added by one record in the Pi's own repo
        for rkey, device in (("phone", phone.did), ("laptop", computer.did)):
            await pi.emit(Delegation.nsid, rkey, Delegation(issuer=pi.did, subject=device))
        await _until(lambda: pi.mirror(computer.did) is not None)

        # the phone pushes its request; the laptop writes its own, and the Pi,
        # following it, hears what it writes next
        await phone.ask(pi_url, "water the plants")
        await _until(lambda: bool(answered(phone.did)))
        async with asyncio.timeout(10):
            while not answered(computer.did):
                await computer_server.put_record(Ask.nsid, generate_tid(), Ask(text="lights off"))
                await asyncio.sleep(0.1)

        # removing a device is deleting its delegation
        await pi.server.delete_record(Delegation.nsid, "phone")
        await phone.ask(pi_url, "unlock the door")
        await _until(lambda: phone.did in refused)
        await pi.server.delete_record(Delegation.nsid, "laptop")
        await _until(lambda: pi.mirror(computer.did) is None)

        return {
            "phone": answered(phone.did),
            "laptop": sorted(set(answered(computer.did))),
            "refused": refused,
            "laptop_followed": pi.mirror(computer.did) is not None,
            "phone_did": phone.did,
        }
    finally:
        await pi.aclose()
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks)


if __name__ == "__main__":  # pragma: no cover - runnable demo
    print(asyncio.run(run_demo()))
