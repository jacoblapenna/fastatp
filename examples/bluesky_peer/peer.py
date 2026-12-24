"""The peer process: one PUBLIC persona repo + gated internal repos, one server.

This is the segmentation rule demonstrated, not just documented:

- the persona repo (``did:web:<domain>``) is PUBLIC: a repo a relay crawls
  is one anyone can read, since the relay's read path is unauthenticated
  (atproto's access-controlled spaces are kept outside the repo);
- internal agents (here: the curator) are slug-DID twins hosted GATED on the
  SAME process — the doorman admits only capability holders, and these DIDs
  are never announced to any relay.

Run it behind any https tunnel (Cloudflare Tunnel / Tailscale Funnel — the
DID doc's serviceEndpoint may point at any https host). WebSockets pass
through both. There is no login surface anywhere in this file: the pen lives
here, and reads are open (public repo) or capability-gated (internal repos).

Your devices post through it (``device.py``). Each ``--device`` is written into
the public repo as a delegation, and one left out next time is deleted, which
ends what it may do. What they sign arrives on a second port (``intake.py``),
on this machine alone. Never point the tunnel at that one.

Usage:
  python peer.py --domain alice.example.com --state ./state [--port 8100] [--pds URL]
      [--device laptop=did:key:... ] [--private-devices] [--profile profile.json]

``--private-devices`` keeps the list of devices in a hub, a second repo on this
same peer, and a private one. The public repo then vouches for the hub and names
no device.

``--profile`` is a file you write: {"name": "Alice", "bio": "...", "avatar":
"me.jpg"}. The peer publishes it when told to (SIGHUP) and not at its start,
because a relay does not hear what a host wrote before it was listening.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import mimetypes
import signal
from pathlib import Path

import uvicorn

from fastatp import IdentityDocuments, PeerServer, WriteOp
from fastatp.authz import Delegation
from fastatp.exceptions import IdentityError
from fastatp.identity import Identity
from fastatp.lex.types import validate_did, validate_record_key
from fastatp.repo.blobs import SqliteBlobStore
from fastatp.server.peer_server import RepoHandle

try:
    from . import records
    from .intake import Intake
except ImportError:  # run as a script, from its own folder
    import records
    from intake import Intake

# all this repo is for: a record of any other type is refused before it is signed
PUBLISHES = [records.PROFILE, records.MESSAGES, records.Post.nsid, Delegation.nsid]


async def build_server(
    domain: str,
    state: str | Path,
    *,
    identity_resolver=None,
    mint: bool = False,
    pds: str | None = None,
    **kwargs,
):
    """The composed server: persona identity + blob store, ready to host.

    The identity must already be in ``state`` (``bootstrap_identity.py``
    made it): a serve command pointed at the wrong directory is refused
    rather than minting a stranger. ``mint=True`` is for a demo that starts
    from nothing.

    The server answers the identity's own documents beside its repo
    (``/.well-known/did.json``, the handle file, the twin's document and
    chain), naming ``pds`` (default ``https://<domain>``) as where the repo
    is served: a public peer is its own website. A peer behind something
    private exports them for a static host instead
    (``bootstrap_identity.py --out``) and passes ``identity_documents=None``.

    Returns ``(identity, server)``. The gated curator repo is registered by
    the pipeline when it starts (see pipeline/demo.py) — a peer with no
    internal agents hosts just the public persona repo.
    """
    state = Path(state)
    if mint:
        identity = await Identity.bootstrap(domain=domain, state_dir=state)
    else:
        identity = await Identity.load(state_dir=state)
        if identity.domain != domain:
            raise IdentityError(
                f"{state} holds the identity of {identity.domain or identity.did}, not {domain}"
            )
    identity.repo.allow_only(PUBLISHES)
    # the media capability is optional wiring — a persona posts
    # images, so this peer wires a durable blob store into its repo
    identity.repo.blobs = SqliteBlobStore(state / "blobs.sqlite")
    # a relay asks describeServer before it crawls a host, and refuses a
    # host that does not answer; this host is the persona's, so it answers
    # with the persona's DID. Off unless given: only a peer that asks a
    # relay to crawl it needs it.
    kwargs.setdefault("describe_server", identity.did)
    if "identity_documents" not in kwargs:
        documents = IdentityDocuments()
        # named from the identity held, never from what was typed
        handle = identity.domain or domain
        pds = pds or f"https://{handle}"
        documents.publish(identity, identity.pretty_document(handle=handle, pds_endpoint=pds))
        kwargs["identity_documents"] = documents
    server = identity.create_server(identity_resolver=identity_resolver, **kwargs)
    return identity, server


async def delegate(host: PeerServer | RepoHandle, devices: dict[str, str]) -> None:
    """Make this repo delegate to these (name -> DID) and to nobody else. The
    record is the permission: there is no list beside it."""
    me = host.repo.did
    held = {
        name: (host.repo.get_record(Delegation.nsid, name) or {}).get("subject")
        for name, _ in host.repo.list_records(Delegation.nsid)
    }
    for name in held.keys() - devices.keys():
        await host.delete_record(Delegation.nsid, name)
        print(f"{name} no longer speaks for {me}")
    for name, did in devices.items():
        if held.get(name) != did:
            await host.put_record(Delegation.nsid, name, Delegation(issuer=me, subject=did))
            print(f"{name} speaks for {me}: {did}")


async def delegate_privately(
    server: PeerServer, state: Path, devices: dict[str, str]
) -> RepoHandle:
    """The same, with the devices named in the hub: a private repo on this
    server. The public repo delegates to the hub's key, and the hub to the
    devices. A stranger who asks for the hub's repo is told what they are told
    of one that is not here."""
    hub = await Identity.bootstrap(state_dir=state / "hub")
    hub.repo.allow_only([Delegation.nsid])  # it holds the list, and nothing else
    private = await server.register(hub.repo, public=False)
    await delegate(private, devices)
    await delegate(server, {"hub": hub.did})
    return private


# the usual signs of what a camera or an editor writes in a picture, which can
# say where it was taken. It catches a forgotten photo; stripping it is yours
CAMERA_NOTES = (b"Exif\x00\x00", b"eXIf", b"http://ns.adobe.com/xap/", b"Photoshop 3.0\x00")


async def publish_profile(server: PeerServer, file: Path) -> bool:
    """Make the account's profile say what ``file`` does. False when it did."""
    wanted = json.loads(file.read_text())
    avatar = None
    if "avatar" in wanted:
        picture = file.parent / wanted["avatar"]
        data = picture.read_bytes()
        if any(note in data for note in CAMERA_NOTES):
            raise ValueError(f"{picture} says things about how it was taken: strip it first")
        mime = mimetypes.guess_type(picture)[0]
        if mime not in ("image/jpeg", "image/png") or len(data) > 1_000_000:
            raise ValueError(f"{picture}: a JPEG or PNG of at most 1,000,000 bytes")
        avatar = server.repo.add_blob(data, mime).model_dump(by_alias=True)
    says = {
        records.PROFILE: records.profile(wanted["name"], wanted.get("bio"), avatar),
        records.MESSAGES: records.no_messages(),
    }
    writes = [
        WriteOp("create" if held is None else "update", collection, "self", record)
        for collection, record in says.items()
        if (held := server.repo.get_record(collection, "self")) != record
    ]
    if writes:
        await server.apply_writes(writes)
    return bool(writes)


def a_device(given: str) -> tuple[str, str]:
    name, _, did = given.partition("=")
    try:
        validate_record_key(name)  # the delegation is kept under it
        validate_did(did)
    except ValueError as why:
        raise argparse.ArgumentTypeError(f"a device is NAME=did:key:... ({why})") from None
    if not did.startswith("did:key:"):
        raise argparse.ArgumentTypeError("a device is NAME=did:key:...")
    return name, did


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--domain", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--host", default="127.0.0.1", help="bind address (tunnel origin)")
    ap.add_argument("--port", type=int, default=8100)
    ap.add_argument("--pds", help="public https URL of this peer (default: https://<domain>)")
    ap.add_argument(
        "--device",
        action="append",
        type=a_device,
        default=[],
        metavar="NAME=DID",
        help="a device that may post, by the DID `device.py init` printed (repeatable)",
    )
    ap.add_argument(
        "--private-devices",
        action="store_true",
        help="name the devices in a private repo on this peer, not in the public one",
    )
    ap.add_argument(
        "--intake-port",
        type=int,
        default=8101,
        help="where devices' proofs arrive, on 127.0.0.1 only: never behind the tunnel",
    )
    ap.add_argument("--profile", type=Path, help="the profile to publish on SIGHUP (JSON)")
    args = ap.parse_args()
    if args.device and args.intake_port == args.port:
        ap.error("--intake-port must not be --port: the tunnel reaches that one")
    if args.profile and not hasattr(signal, "SIGHUP"):
        ap.error("--profile is published on SIGHUP, which this system does not have")

    identity, server = await build_server(args.domain, args.state, pds=args.pds)
    hub = None
    if args.private_devices:
        private = await delegate_privately(server, Path(args.state), dict(args.device))
        hub = private.repo.did
    else:
        await delegate(server, dict(args.device))
    print(f"hosting {identity.did} (public) on {args.host}:{args.port}")
    print("firehose: /xrpc/com.atproto.sync.subscribeRepos")
    serving = [server.serve(host=args.host, port=args.port)]
    if args.device:
        intake = Intake(server, Path(args.state), hub=hub)
        print(f"devices push to http://127.0.0.1:{args.intake_port}", flush=True)
        config = uvicorn.Config(intake.app, port=args.intake_port, lifespan="off")
        serving.append(uvicorn.Server(config).serve())

    one_at_a_time = asyncio.Lock()

    async def show() -> None:
        try:
            async with one_at_a_time:
                changed = await publish_profile(server, args.profile)
            print("the profile is published" if changed else "the profile is as it was", flush=True)
        except (OSError, KeyError, ValueError) as why:
            print(f"the profile is left as it was: {why!r}", flush=True)

    if args.profile:
        shown = set()  # the loop alone does not keep a task alive

        def told() -> None:
            task = asyncio.create_task(show())
            shown.add(task)
            task.add_done_callback(shown.discard)

        asyncio.get_running_loop().add_signal_handler(signal.SIGHUP, told)
    await asyncio.gather(*serving)


if __name__ == "__main__":
    asyncio.run(main())
