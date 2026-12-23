# Getting started, part 1: a sovereign peer

<!-- @demo about Alice signs a note. Bob, who has never spoken to alice, checks it, and catches a single changed byte. -->

This is the first of the five parts of [Getting Started](GETTING_STARTED.md).
Alice boots, mints an identity and publishes one signed record. Bob reads
it from another machine, checks it, and catches a changed byte.

You need Docker and nothing else. [Getting Started](GETTING_STARTED.md#setup)
has the two checks to run first and says what is in `lab/`.

> 🤖 **Coding agents:** you can run this whole guide yourself, headless, and
> read what happened. [AGENTS.md](AGENTS.md) shows how.

## What you are building

<!-- @demo machines alice bob eve -->
<!-- @demo start -->
<!-- @demo chapter 1 "An identity of its own" -->
<!-- @demo blurb Three machines boot and mint identities. Alice's DID document, read from bob, and what it takes to take an identity over. -->

Three machines share one LAN, alice, bob and eve, each running the same
peer:

![alice, bob and eve on one LAN, each with its own peer and tunnel interface; a WireGuard tunnel between alice and bob opened by admission; eve's never handshakes](sketches/lan.svg)

<!-- @demo terminal -->In five parts:
1. **alice** publishes signed records to their own repo. Anyone on the LAN
   can read and verify them.
2. **bob** follows alice, verifying every commit, and answers from their own
   repo. Alice reboots and loses nothing.
3. **alice** replaces the key that signs, with a second key that is not
   kept on the machine, and is still alice to everyone who checks.
4. **eve** reads alice's public repo like anyone else. Alice opens a
   private channel, and eve can tell alice has one but not what is in it.
5. Alice admits bob, which opens a WireGuard tunnel to bob. Alice evicts
   bob and bob's tunnel dies mid-session.<!-- @demo /terminal -->

<!-- @demo end -->

One screen can show all of it at once: every machine's view side by side,
the whole picture none of them has, and the wire as an outsider sees it.
[Getting Started](GETTING_STARTED.md#watch-it-on-one-screen) says how to
watch a part played there.

<!-- @demo start -->

> 🔑 **Key concept: the words in this guide, one line each.**
>
> - **Peer**: one process with an identity of its own that hosts repos: its
>   own, and any others it registers, each with its own DID and signing key.
>   There is no client and no server; every participant is a peer.
> - **DID**: the identity's name. `did:web:alice.lan` means "the
>   document at `alice.lan/.well-known/did.json`".
> - **DID document**: public key plus service endpoints. What verifiers fetch.
>   Here it also carries the machine's WireGuard identity.
> - **Repo**: one signed tree of records per DID. Present state only.
> - **Record**: one typed object in the repo, addressed as
>   `at://<did>/<collection>/<rkey>`. The *collection* is the record's
>   lexicon name, and the *rkey* (record key) is the part that is unique
>   within it. Together they are the record's path in the repo.
> - **Commit**: the signed root of that tree, with a revision `rev`. Every
>   change is one: a create, an update, or a delete.

<!-- @demo glossary -->
The rest of the guide's words, each one line. On the conductor's screen a
dotted word shows its line when you hover it.

- **Identity**: a DID and the keys behind it.
- **Signature**: bytes that only the holder of a private key could have
  made over some data. Anyone with the matching public key can check them.
- **Twin**: a second DID beside the main one, `did:web:alice.lan:<slug>`,
  that serves the identity's key history. Only FastATP peers keep one.
- **Pen**: FastATP's name for the signing key, the private key that signs
  every commit. It stays on the machine that made it.
- **Rotation key**: a second private key, shown once when an identity is
  minted and kept off the machine. It alone can move the identity to a
  new pen.
- **Chain**: the identity's key history, served by its twin: every DID
  document it has had, each new one signed by a rotation key.
- **Tree**: the repo's sorted index, from each record's path to its CID.
  The commit signs the tree's root, so one signature covers every record.
- **Block**: one piece of stored bytes, named by its hash.
- **CID**: the hash of a block's bytes, which is also its address. A
  record, a tree node and a commit are each one block.
- **Op**: one change inside a commit: a create, an update or a delete of
  one path.
- **Lexicon**: the schema language. You write your own; FastATP ships none.
- **atproto**: the AT Protocol, the open protocol FastATP uses for DIDs,
  signed repos and lexicons.
- **Firehose**: the WebSocket stream of commits (`subscribeRepos`). Each
  frame on it is numbered by `seq`.
- **Frame**: one message on the firehose. Here each one carries one commit.
- **Checkpoint**: the whole repo as one CAR file (`getRepo`).
- **CAR**: a file format that holds a set of blocks. A whole repo travels
  as one CAR file.
- **Mirror**: a verified local copy of someone else's repo (`RepoMirror`).
- **Loopback**: the address a machine uses to talk to itself
  (`localhost`). Nothing outside the machine can reach it.
- **WireGuard**: the VPN built into the Linux kernel. It makes the
  tunnels, and it answers only the public keys it has been told about.
- **Kernel**: the core of the operating system. Here it runs WireGuard,
  so it is what lets a packet in or discards it.
- **Handshake**: the first exchange between two WireGuard keys. Until it
  completes, no tunnel exists.
- **Tunnel**: a WireGuard link. Inside it, the source address *is* the
  caller's identity, because the kernel bound that address to a key.
- **Wire**: what a request arrived on: the plain LAN, or one peer's tunnel.
<!-- @demo /glossary -->

Each machine runs one symmetric `peer.py`, which is a complete personal data server:
it mints or reloads an identity, serves that identity's DID document on
port 80, hosts its signed repo on the atproto sync surface
(`/xrpc/com.atproto.sync.*`), and takes new commits on a loopback-only
`/commit` route.

That is the same shape as the peer you would run on your own domain, with
`alice.lan` standing in for the public hostname.

<!-- @demo end -->

## The code

The Python files below are the app's own code: what someone building on
FastATP writes, with the library underneath. <!-- @demo terminal -->Read them before you boot
anything. They are short.<!-- @demo /terminal -->

### `lexicons.py`: your own record types

`lexicons.py` declares the two record types this guide uses, `Note` and
`Reply`, as Pydantic models: their fields, their limits, and the namespace
they belong to.

```python
"""Our own record types. FastATP ships none of these: the namespace is ours."""

from typing import Annotated

from fastatp import Lexicon
from fastatp.lex.types import AtUri, Datetime, MaxGraphemes

# A Lexicon is a record schema. Subclassing it does two jobs at once. The class
# becomes a validator: building a Note that breaks a rule raises, before anything
# is signed. And importing this module registers the nsid, so any script that
# imports lexicons can turn raw bytes off the wire back into a Note or a Reply.


class Note(Lexicon):
    # The nsid is the record type's name, reversed-domain style so two projects
    # never collide. Every Note in the repo is filed under this collection.
    nsid = "com.example.tutorial.note"
    # 300 grapheme clusters, not 300 Python characters: an emoji built from
    # several code points counts as one. This is a lexicon rule, checked on write.
    text: Annotated[str, MaxGraphemes(300)]
    created_at: Datetime  # must parse as an ISO-8601 timestamp; the type checks that


class Reply(Lexicon):
    nsid = "com.example.tutorial.reply"
    to: AtUri  # the at:// URI of the note being answered; its shape is checked, nothing is looked up
    text: Annotated[str, MaxGraphemes(300)]
    created_at: Datetime
```

Two things to notice. The namespace is yours (`com.example.tutorial.*`),
and `MaxGraphemes(300)` is a real lexicon constraint, counted in grapheme
clusters, not Python `len()`. It is enforced before anything is signed<!-- @demo terminal -->; you
will see it refuse a record in "Things to try"<!-- @demo /terminal -->.

### `dids.py`: how this LAN resolves did:web

`dids.py` is how every script on this LAN turns a `did:web` into its
document: the shipped resolvers, handed a plain-`http` client because the
lab has no certificate authority. They check the identity's key history
too, as a default FastATP peer does.

```python
"""did:web resolution on this LAN.

Production verifiers fetch https://<domain>/.well-known/did.json, and a default
FastATP peer then checks the key history (the chain) the identity serves beside
it. This LAN has no certificate authority, so the same resolvers are handed an
HTTP client that speaks plain http to the same URLs. That is the only stand-in
in this lab: every script here checks chains, as a default peer does.
"""

import httpx

from fastatp import ContinuityResolver, WebResolver
from fastatp.did.resolver import did_web_url
from fastatp.exceptions import DIDError


class _PlainHTTP(httpx.AsyncHTTPTransport):
    # httpx lets you swap the layer that actually sends a request. This is the
    # normal sender with one change: whatever URL the resolver built, send it
    # over http instead of https. The resolver never knows and never cares.
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request.url = request.url.copy_with(scheme="http")
        return await super().handle_async_request(request)


def documents() -> WebResolver:
    # The DID document alone, checked against nothing: WebResolver() with no
    # arguments, but over plain http.
    #
    # Why https matters in production. A signature proves "signed by key K".
    # The DID document is what turns that into "signed by alice": it is where a
    # reader first learns that K is alice's key. If that one fetch goes over
    # plain http, anyone between the reader and alice (a bad router, a laptop on
    # the same Wi-Fi) can answer first with a document naming a public key
    # whose private half they hold. From then on the reader verifies the
    # impostor's records and rejects alice's, and every check passes honestly.
    # TLS makes that fetch untamperable. This lab has no one who tampers with
    # that fetch, which is the only reason the shortcut is safe here.
    return WebResolver(client=httpx.AsyncClient(transport=_PlainHTTP()))


async def fetch_chain(twin: str) -> dict | None:
    # did:web:alice.lan:<slug> is the document at alice.lan/<slug>/did.json,
    # and the chain sits beside it. The library fetches it over https; this
    # is the same fetch over plain http, for the same reason as above.
    beside = did_web_url(twin).replace("https://", "http://").removesuffix("did.json")
    try:
        async with httpx.AsyncClient(timeout=5) as http:
            response = await http.get(beside + "chain.json")
    except httpx.HTTPError as down:
        raise DIDError(f"no answer from {beside}chain.json: {down}") from None
    if response.status_code == 404:
        return None  # no chain there: the resolver refuses a DID without one
    if response.status_code != 200:
        raise DIDError(f"{beside}chain.json answered {response.status_code}")
    try:
        return response.json()
    except ValueError as malformed:
        raise DIDError(f"{beside}chain.json was not JSON: {malformed}") from None


def resolver() -> ContinuityResolver:
    # Every script in the lab calls this instead of ContinuityResolver()
    # directly, so the stand-in lives in exactly one place. ContinuityResolver()
    # with no arguments is the production behaviour: it resolves the document,
    # then refuses it unless the chain proves the pen in it, and refuses a DID
    # with no chain at all.
    return ContinuityResolver(documents(), chain_fetch=fetch_chain)
```

This is the one stand-in in the lab, so look at it closely. `WebResolver`
is the production resolver: given `did:web:alice.lan` it fetches
`https://alice.lan/.well-known/did.json`, exactly as a relay or a stranger
would. Our LAN has hostnames and routing but no certificate authority, so
the resolver is handed an HTTP client that makes the same request over
plain `http`. Every other part of resolution (the URL, the document
checks, the caching rules) is the shipped code. The chain it serves beside
the document, and why, is a key concept in Part 1, where the document is
first read.


### `words.py`: a key a person can keep

`words.py` turns a 32-byte key into 24 ordinary words and back, with a
checksum at the end, so a key a person has to keep can be written down,
read out and typed in again.

```python
"""A 32-byte key as 24 words you can write down, and back again.

peer.py and rotate.py import this. Run by itself, `python words.py`, it
prints the words of a key it just made up, which nobody's chain names: part 3
uses that to play someone guessing. Hex is how a
program likes a key. A person copying 64 hex characters by hand gets one
wrong and never knows. Words are easier to read, to say and to check, and
the last word carries a checksum, so a slip is nearly always caught before
anything is signed (the check is one byte, so one random slip in 256 gets
past it, and is then refused for not being the key the chain names).

The list in words.txt is the BIP39 English list, the same 2048 words a
hardware wallet prints on its card. 2048 is 2 to the 11th, so each word
stands for 11 bits. A key is 32 bytes, 256 bits; one more byte, the first
byte of the key's SHA-256, makes 264 bits, which is 24 words exactly.

This is the app builder's code, not FastATP's: the library hands over the key
as bytes and has no opinion on how a person keeps it.
"""

import hashlib
from pathlib import Path

WORDS = (Path(__file__).parent / "words.txt").read_text().split()
NUMBER = {word: n for n, word in enumerate(WORDS)}  # each word's place in the list


def to_words(key: bytes) -> str:
    if len(key) != 32:
        raise ValueError(f"a key is 32 bytes, and this is {len(key)}")
    # the key, then one byte that depends on every bit of it
    bits = int.from_bytes(key + hashlib.sha256(key).digest()[:1], "big")
    # 264 bits, read 11 at a time from the left: 24 numbers below 2048, a word each
    return " ".join(WORDS[(bits >> (11 * place)) & 2047] for place in reversed(range(24)))


def from_words(text: str) -> bytes:
    """The key the words stand for. Raises ValueError, saying what is wrong,
    for anything that is not 24 words from the list that add up."""
    words = text.lower().split()
    if len(words) != 24:
        raise ValueError(f"a key is 24 words, and this is {len(words)}")
    bits = 0
    for place, word in enumerate(words, 1):
        if word not in NUMBER:
            raise ValueError(f"word {place}, {word!r}, is not on the list")
        bits = (bits << 11) | NUMBER[word]
    key, check = bits.to_bytes(33, "big")[:32], bits.to_bytes(33, "big")[32:]
    if hashlib.sha256(key).digest()[:1] != check:
        # a wrong word, or two words swapped: the last byte no longer matches the rest
        raise ValueError("the words do not add up: one is wrong, or two are swapped")
    return key


if __name__ == "__main__":
    import secrets

    print(to_words(secrets.token_bytes(32)))
```

One key in this guide is kept by a person and not by a machine: the
rotation key. `peer.py` prints it with `to_words`, and
[part 3](ROTATION.md) types the words back in.

### `peer.py`: one sovereign peer

`peer.py` is the whole peer: it mints or reloads an identity, serves the
DID document, hosts the public repo and a gated channel, and takes commits,
admissions and evictions on loopback-only routes.

```python
"""One sovereign peer, one machine: python peer.py <domain>

Mints (or reloads) did:web:<domain> in ./<domain>/, serves its DID document on
port 80, hosts its repo on the atproto sync surface, and takes local commits on
/commit. Its WireGuard public key is published in the DID document, and admitting a
peer to the gated channel opens that peer's tunnel.
"""

import asyncio
import ipaddress
import socket
import sys
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

import uvicorn
from dids import resolver
from lexicons import Note, Reply
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from words import to_words

from fastatp import Identity, IdentityDocuments, Repo, TunnelIdentityResolver
from fastatp.authz import WgToolInterface, build_wireguard_service
from fastatp.authz.capability import Capability, live_capabilities
from fastatp.authz.wireguard import overlay_address, parse_wireguard_service
from fastatp.crypto import encode_did_key, generate_keypair, private_key_bytes
from fastatp.did.document import build_did_document
from fastatp.tid import generate_tid

print = partial(print, flush=True)

domain = sys.argv[1]  # this machine's hostname on the LAN; the DID is did:web:<domain>

# --- this machine's tunnel: wg0 was brought up before we started -------------
# entrypoint.sh created wg0 and loaded its private key before Python ran. This
# process never sees that private key. It asks the kernel for the matching
# public key, because that is what goes in the DID document: "to reach me
# privately, talk to this key". The address inside the tunnel is not chosen
# and not configured anywhere: it is derived from the key, by this machine
# and by anyone who reads the document, so the two can never disagree.
wg = WgToolInterface("wg0")  # a thin wrapper over the `wg` command: add_peer and remove_peer
wg_public_key = wg.public_key()
tunnel_ip = overlay_address(wg_public_key)  # the same function entrypoint.sh used to put it on wg0

resolve = resolver()


async def boot() -> Starlette:
    """Identity, server, DID document, gated channel: the parts that sign or
    serve are awaited, so they live in one async function. Everything it
    makes is kept in module globals for the routes below to use."""
    global identity, server, channel

    # --- identity: who this machine is ----------------------------------------
    # bootstrap() looks in ./<domain>/ for an identity. First boot: it generates a
    # signing key and a rotation key, writes the signing key to signing.key, and
    # keeps the rotation key only in memory so it can be shown once. Every later
    # boot: it reloads the same signing key, so the DID and every old signature
    # stay valid. The directory is the identity; back it up and you keep the DID.
    identity = await Identity.bootstrap(domain=domain, state_dir=Path(domain))
    if identity.rotation_private_key is not None:
        # Only set on first boot. The rotation key is the one that can replace
        # the signing key if it ever leaks. FastATP hands it over once, here,
        # in memory, and neither logs it nor writes it to disk. Printing it is
        # this lab's own choice, a stand-in for copying it to cold storage. It
        # is printed as 24 words, not as hex, because a person has to keep it.
        print(f"[{domain}] minted {identity.did}")
        print(
            f"[{domain}] ROTATION KEY (printed by this lab, never by FastATP; cold storage for real):"
        )
        print(f"[{domain}]   {to_words(private_key_bytes(identity.rotation_private_key))}")
    else:
        print(f"[{domain}] reloaded {identity.did}")

    # The server hosts this identity's repo on the standard atproto sync routes
    # (getRepo, getRecord, subscribeRepos). Everything it serves was signed with
    # signing.key, so readers verify it themselves and never have to trust the server.
    # It gets a resolver because the doorman and the verifier inside it look up DIDs.
    # The doorman decides who may read a private repo, and it has to be told how
    # to know who is asking: a server told nothing names nobody and refuses every
    # private read. TunnelIdentityResolver knows a caller by the address inside
    # the WireGuard tunnel that the request came from.
    #
    # The same server answers this identity's DID documents too, beside the
    # repo: /.well-known/did.json is document() below, and the "twin" is a
    # second did:web under this domain, named by a hash, that FastATP keeps
    # alongside the pretty one. The twin serves the key history (chain.json),
    # so a verifier can tell a legitimate key rotation from a new occupant of
    # the domain. You do not need it for this guide; the library serves it.
    documents = IdentityDocuments()
    documents.publish(identity, document())
    server = identity.create_server(
        resolver=resolve,
        identity_resolver=TunnelIdentityResolver(),
        identity_documents=documents,
    )

    # --- a gated channel beside the public repo (part 4) ------------------------
    # A second repo with its own key, and therefore its own DID. A did:key needs no
    # hostname: the DID *is* the public key, so there is nothing to resolve.
    # public=False puts it behind the doorman. On every read the doorman takes the
    # request's source address, derives from each live Capability record's
    # WireGuard key the one address that key may send from, and looks for a
    # match. A LAN address matches nothing and is refused; a tunnel address
    # matches the DID that was admitted with that key. Nothing else is consulted.
    #
    # Both the key and the repo exist only in this process. The key is never
    # written to disk, and Repo.create() with no storage keeps its blocks in
    # memory. So a reboot makes a brand-new channel with a new DID and no
    # records: every private note and every admission is gone, and readers must
    # be admitted again. That is fine for this lab. A real peer would save
    # the key next to signing.key and give the repo a SqliteStorage, exactly as
    # the public repo already has.
    channel_key = generate_keypair("k256")
    channel = await server.register(
        await Repo.create(encode_did_key(channel_key.public_key()), channel_key), public=False
    )

    return Starlette(
        routes=[
            # Four routes of our own, then the server's. One process, one port,
            # serving the DID documents and the repo side by side.
            Route("/whoami", whoami),
            Route("/commit", commit, methods=["POST"]),
            Route("/admit", admit, methods=["POST"]),
            Route("/evict", evict, methods=["POST"]),
            # /xrpc/com.atproto.sync.*, the standard atproto sync surface, and
            # /.well-known/did.json, /<slug>/did.json, /<slug>/chain.json
            *server.app.routes,
        ]
    )


# A DID document is a DID's public business card. It is the first thing anyone
# fetches (http://<domain>/.well-known/did.json) and it answers three questions:
# which public key verifies this repo's signatures, where the repo is served,
# and, our addition, where the private tunnel is and which WireGuard public
# key answers there. Only public halves go in it; the private halves never leave
# the disk. No address is in it either: the key is enough to derive one.
def document():
    return build_did_document(
        did=identity.did,
        signing_key=identity.signer.public_key,  # the public half only
        also_known_as=[identity.chain.twin_did],
        pds_endpoint=f"http://{domain}",  # where the repo is served; https in production
        extra_services=[build_wireguard_service(wg_public_key, endpoint=f"{domain}:51820")],
    )


def now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def local_only(request: Request) -> JSONResponse | None:
    # The admin routes below have no login. The process holds the keys, so the
    # only question is "is the caller on this machine?", and a loopback source
    # address is the simplest way to ask it.
    #
    # Illustrative, not robust. A loopback source proves the caller is a process
    # on this machine, nothing more: any proxy or port mapping in front of the
    # peer makes every caller look local, and any local process, a browser
    # included, qualifies. Do not carry this check to a real host as is.
    #
    # The server listens on IPv4 and IPv6 (see main), so a loopback caller
    # shows up as 127.0.0.1 or as ::1.
    if request.client is None or not is_loopback(request.client.host):
        return JSONResponse({"error": "local only"}, status_code=403)
    return None


def is_loopback(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or (mapped is not None and mapped.is_loopback)


async def commit(request: Request) -> JSONResponse:
    """Write one signed commit to one repo. Only this machine may call it.

    {"repo": "public" | "channel", "text": "..."}        create a note
    {"repo": ..., "to": "at://...", "text": "..."}       create a reply
    {"repo": ..., "delete": "<collection>/<rkey>"}       delete a record
    """
    if (denied := local_only(request)) is not None:  # := assigns and tests in one step
        return denied
    body = await request.json()
    # Two repos live in this process, and the caller names which one, every
    # time. A write that has to guess its repo is a write that can land in the
    # wrong one, so there is no default.
    repos = {"public": server, "channel": channel}
    if body.get("repo") not in repos:
        return JSONResponse({"error": "repo must be 'public' or 'channel'"}, status_code=400)
    target = repos[body["repo"]]
    if "delete" in body:  # a delete is a write too
        collection, rkey = body["delete"].split("/")
        # delete_record writes a commit whose only op is "this path is gone". The
        # bytes may linger in blocks.sqlite until the next commit's garbage
        # collection, but the signed tree no longer reaches them.
        event = await target.delete_record(collection, rkey)
        return JSONResponse(
            {"deleted": f"{collection}/{rkey}", "rev": event.rev, "seq": target.seq}
        )
    rkey = generate_tid()  # a TID is a timestamp-based id, so rkeys sort in creation order
    if "to" in body:  # a reply names the note it answers; "to" is that note's at:// URI
        record = Reply(to=body["to"], text=body["text"], created_at=now())
    else:
        record = Note(text=body["text"], created_at=now())
    # Validation happened inside Note(...) / Reply(...): text over 300 graphemes
    # raised there, and nothing below ran. That is "enforced before signing".
    #
    # put_record is the whole write path in one call: encode the record to
    # DAG-CBOR, update the tree, sign a new commit, take the next seq, push a
    # frame to every subscriber, persist the new blocks. It is awaited because
    # signing may be slow when the pen is a hardware key; here it is not.
    event = await target.put_record(record.nsid, rkey, record)
    return JSONResponse(
        {
            "uri": f"at://{target.repo.did}/{record.nsid}/{rkey}",  # the record's permanent address
            "cid": event.commit_cid.encode(),  # hash of the new commit; changes on every write
            "rev": event.rev,  # the commit's own id, a TID; the repo's durable clock
            "seq": target.seq,  # position in this repo's firehose; readers resume from it
        }
    )


async def admit(request: Request) -> JSONResponse:
    """Admit a DID to the gated channel: read its tunnel identity from its DID
    document, write a capability record, open the tunnel. The record is the
    signed decision; the kernel peer is what enforces it."""
    if (denied := local_only(request)) is not None:
        return denied
    body = await request.json()
    # Step 1, who is this? Fetch their DID document, the same way anyone on the
    # LAN would, and read the WireGuard service out of it: their tunnel public
    # key. Their document is the right source for that key: nobody else can say
    # which public key is theirs. The address that key may send from is derived
    # from it, by us and by the kernel alike.
    info = parse_wireguard_service(await resolve(body["did"]))
    # Step 2, write it down. A Capability is just a record in the channel that
    # says "<did> may subscribe", and carries the key it was admitted with. It
    # is signed and part of the repo's history, so admitting and evicting are
    # both visible commits. The key is what the doorman keys on: a request
    # arriving from the address that key derives is this DID.
    #
    # One DID holds one live capability. Admitting someone who is already in
    # replaces their record, so /evict always has exactly one to delete. If
    # they changed tunnel keys since, the key they were admitted with before
    # is shut out here too.
    earlier = live_capabilities(channel.repo).get(body["did"])
    cap = Capability(subject=body["did"], actions=["subscribe"], wg_public_key=info.public_key)
    await channel.put_record(Capability.nsid, generate_tid(), cap)
    if earlier is not None:
        earlier_rkey, earlier_cap = earlier
        await channel.delete_record(Capability.nsid, earlier_rkey)
        if earlier_cap.wg_public_key != info.public_key:
            close_tunnel(earlier_cap.wg_public_key)
    # Step 3, open the door. Until this line the kernel drops their handshakes
    # unanswered. After it, their key is accepted, and only from their tunnel address.
    wg.add_peer(info.public_key, info.allowed_ips)
    return JSONResponse(
        {"admitted": body["did"], "tunnel_ip": info.tunnel_ip, "channel": channel.did}
    )


async def evict(request: Request) -> JSONResponse:
    """Evict a DID: delete its capability record, close its tunnel."""
    if (denied := local_only(request)) is not None:
        return denied
    body = await request.json()
    # live_capabilities walks the channel's current records and returns, per
    # subject, the capability still in force. /admit keeps that to one per
    # DID, and a deleted capability is gone from the tree, so it does not come
    # back.
    live = live_capabilities(channel.repo).get(body["did"])
    if live is None:
        # No record. Either they were never admitted, or an earlier /evict
        # deleted the record and stopped before it closed the tunnel. Their
        # document says which key to look for, so asking again finishes the job.
        nothing = JSONResponse(
            {"error": f"{body['did']} holds no live capability"}, status_code=404
        )
        try:
            key = parse_wireguard_service(await resolve(body["did"])).public_key
        except Exception:  # no document, or no tunnel key in it: there is nothing to close
            return nothing
        if key not in wg.peers():
            return nothing
        close_tunnel(key)
        return JSONResponse({"evicted": body["did"], "deleted": "already deleted"})
    rkey, cap = live
    # The same two steps as admit, undone in the same order: the decision
    # first, then the enforcement. If this stops between the two, what is
    # left is an open tunnel no record explains, which the next /evict (or,
    # in production, the next reconcile) closes. The other order could leave
    # a record with no tunnel, and a reconcile would open it again. Removing
    # the peer also ends any session in flight. Their next packet is dropped
    # unanswered.
    await channel.delete_record(Capability.nsid, rkey)
    close_tunnel(cap.wg_public_key)
    return JSONResponse({"evicted": body["did"], "deleted": f"{Capability.nsid}/{rkey}"})


def close_tunnel(key: str) -> None:
    """Remove a kernel peer, unless a live capability still names its key.

    The records decide. Two DIDs admitted with the same tunnel key share one
    kernel peer, and it closes when the last of their records is gone."""
    if all(cap.wg_public_key != key for _, cap in live_capabilities(channel.repo).values()):
        wg.remove_peer(key)


async def whoami(request: Request) -> JSONResponse:
    # A lab convenience, not an atproto route. The channel's DID is a did:key
    # made at boot, so nothing on disk or in any document names it; this is
    # how part 4 reads it, and how it reads this machine's tunnel address. Not
    # loopback-gated because nothing here is secret: the DID is in the
    # hostname, the address is derived from a published key, and knowing the
    # channel's DID gets a stranger nothing past the doorman.
    return JSONResponse(
        {"did": identity.did, "channel": channel.did, "seq": server.seq, "tunnel_ip": tunnel_ip}
    )


def listen(family: int, address: str) -> socket.socket:
    """One listening socket on port 80 for one address family."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)  # v4 has its own socket below
    sock.bind((address, 80))
    sock.listen(128)
    return sock


async def main() -> None:
    app = await boot()
    # Bind every interface, in both address families: the LAN is IPv4 and the
    # tunnel is IPv6, and both must land here, on the same routes. Public and
    # private are told apart by where a request comes from, not by which URL
    # it asks for. Binding wg0 directly matters: a proxy in between would hide
    # the source address from the doorman.
    print(f"[{domain}] serving on http://{domain} (LAN) and http://[{tunnel_ip}] (tunnel)")
    sockets = [listen(socket.AF_INET, "0.0.0.0"), listen(socket.AF_INET6, "::")]
    await uvicorn.Server(uvicorn.Config(app, port=80, log_level="warning")).serve(sockets=sockets)


if __name__ == "__main__":
    asyncio.run(main())
```

<!-- @demo terminal -->Read it top to bottom once.<!-- @demo /terminal --> The sequence is: this machine's tunnel identity
read off `wg0`, then, inside `boot()` because minting and registering are
awaited, an identity from a state directory, a server over that identity's
repo, a DID document that publishes the public half of the signing key plus
the PDS endpoint and the tunnel identity, and a gated side channel; then
three loopback-only admin routes. Nothing in it authenticates anyone,
because the process *is* the keyholder.

### `verify.py`: anyone, later, offline

`verify.py` fetches one record with its proof, the signed commit and the
tree path down to the record, and checks it with nothing but the DID
document. Anyone can run it, later, with no connection to the author.

```python
"""Fetch one record with its proof and verify it, or check one saved earlier:
python verify.py <did> <host> <collection> <rkey> [--tamper] [--save FILE]
python verify.py --proof FILE [--offline]

With --tamper, one byte of the record is changed after the fetch and before
the check, to show what a verifier does with bytes that are not what was signed.
With --save, the proof and the DID document it was checked under are kept in
FILE. --proof checks a saved proof against the DID's document as it is now;
with --offline, against the document saved with it, asking no one anything.
An offline pass says the proof was signed under that saved document, not that
the document still counts: only a check against the document as it is now says that.
"""

import asyncio
import base64
import json
import sys
from pathlib import Path

import httpx
import lexicons  # noqa: F401  (registers Note/Reply so the verified record comes back typed)
from dids import resolver

from fastatp import Peer
from fastatp.did.document import DIDDocument
from fastatp.exceptions import DIDError, VerificationError

args = sys.argv[1:]
tamper = "--tamper" in args
offline = "--offline" in args
saved = args[args.index("--proof") + 1] if "--proof" in args else None
save_to = args[args.index("--save") + 1] if "--save" in args else None


async def check(proof, did, path, resolve) -> None:
    # verify() resolves the DID to find the public signing key, checks the commit's
    # signature, walks the hashes down to the record, and raises if any step
    # fails or if the signer is not the DID we expected. path names the record
    # we asked for, so a host cannot answer with a different one that DID also
    # signed. The host we fetched from plays no part in the trust. It could be
    # a stranger's cache.
    try:
        record = await Peer(resolver=resolve).verify(proof, expected_signer=did, path=path)
    except VerificationError as error:
        # Nothing is returned for bytes that fail: there is no "mostly valid" record.
        print(f"refused: {error}")
        sys.exit(0 if tamper else 1)  # with --tamper, refused is the right answer
    except DIDError as error:
        # No document to check against (the identity's host is down, say). That is
        # not a refusal: nothing was checked, so say so and stop.
        sys.exit(f"unchecked: {error}")
    if tamper:
        sys.exit("the changed bytes verified, which must never happen")
    print(f"verified, signed by {did}: {record!r}")


async def fetch() -> None:
    did, host, collection, rkey = args[0], args[1], args[2], args[3]
    # getRecord returns a proof slice, not just the record: the signed commit,
    # the tree nodes on the path from that commit down to this record, and the
    # record itself. That is enough to check one record without the rest of the repo.
    url = f"http://{host}/xrpc/com.atproto.sync.getRecord"
    response = httpx.get(url, params={"did": did, "collection": collection, "rkey": rkey})
    if response.status_code != 200:
        # No such record, or a repo this host does not serve. That is the host's
        # answer, not a failed proof, so say what it said.
        sys.exit(f"{host} answered {response.status_code}: {response.text.strip()}")
    proof = response.content
    print(f"proof slice: {len(proof)} bytes (signed commit + MST path + record)")
    if tamper:
        # Change one byte, as a failing disk or a dishonest mirror might. The record
        # is the last block in the slice, so the slice's last byte is the record's.
        changed = bytearray(proof)
        changed[-1] ^= 0x01
        print(f"changed one byte of the record: {proof[-9:]!r} -> {bytes(changed[-9:])!r}")
        proof = bytes(changed)
    resolve, used = resolver(), {}

    async def resolve_and_keep(asked):
        # the resolver as is, keeping the document it hands to the check
        used[asked] = await resolve(asked)
        return used[asked]

    await check(proof, did, f"{collection}/{rkey}", resolve_and_keep)
    if save_to:
        # Keep the proof and the very document it was just checked under, so
        # the proof can be checked again later without asking anyone anything.
        # (A did:key is its own document, so the check asked no one for it.)
        document = used.get(did) or await resolve(did)
        kept = {
            "did": did,
            "path": f"{collection}/{rkey}",
            "proof": base64.b64encode(proof).decode(),
            "document": document.to_json_dict(),
        }
        Path(save_to).write_text(json.dumps(kept))
        print(f"saved to {save_to}: the proof and the DID document it was checked under")


async def from_file() -> None:
    kept = json.loads(Path(saved).read_text())
    proof = base64.b64decode(kept["proof"])
    print(f"proof slice: {len(proof)} bytes, saved in {saved}")
    if offline:
        # The document saved beside the proof, as it was when the proof was
        # first checked: no DNS, no HTTP, nobody asked.
        document = DIDDocument.from_json_dict(kept["document"])

        async def resolve(did):
            return document if did == kept["did"] else None

        print("checking against the DID document saved with it, asking no one")
        # A pass here says the proof was signed under that document. Whether the
        # document still counts (no rotation since) only the online check says.
    else:
        # The DID's document as it is now. If the key changed since the proof
        # was saved, the proof was signed by a key that no longer counts.
        resolve = resolver()
        print(f"checking against {kept['did']}'s DID document as it is now")
    await check(proof, kept["did"], kept["path"], resolve)


asyncio.run(from_file() if saved else fetch())
```

### `blocks.py`: what is actually in a repo

`blocks.py` opens a repo's SQLite file read-only and decodes every block in
it: the records, the tree nodes and the commit, each stored under the hash
of its bytes.

```python
"""What is actually in a repo: python blocks.py <state-dir>

Every block in blocks.sqlite, decoded. A repo is three kinds of block and
nothing else: one signed commit, the tree nodes, and the records. (The file
may also keep a block the commit no longer reaches, until it is collected.) All of it
is DAG-CBOR, a binary encoding of the same data model JSON uses. None of it
is encrypted; the only secret in the directory is signing.key.
"""

import sqlite3
import sys

from fastatp import dagcbor, datamodel
from fastatp.cid import CID

# Open read-only so a running peer is never disturbed. The whole store is one
# table: cid (the hash of the bytes) -> data (the bytes). The hash is the key,
# which is what "content-addressed" means.
db = sqlite3.connect(f"file:{sys.argv[1]}/blocks.sqlite?mode=ro", uri=True)
rows = db.execute("SELECT cid, data FROM blocks").fetchall()
print(f"{len(rows)} blocks")
raw = b""
for cid, data in rows:
    obj = dagcbor.decode(bytes(data))  # every block decodes to a plain dict
    # Three kinds of block, told apart by shape alone:
    if "sig" in obj:  # the commit: the only signed block; it names the tree root and a rev
        kind = f"commit     rev={obj['rev']} did={obj['did']}"
    elif "$type" in obj:  # a record: the same dict a Note or Reply validated, nothing added
        kind = f"record     {datamodel.to_json(obj)}"
        raw = bytes(data)  # keep one to show its stored form at the end
    else:  # a tree node: sorted entries pointing (by hash) at records and child nodes
        kind = f"tree node  {len(obj.get('e', []))} entries"
    print(f"  {CID.decode(bytes(cid)).encode()[:16]}...  {len(data):4d} bytes  {kind}")
if raw:
    print(f"one record, as stored: {raw[:56]!r}...")  # binary, but the field names are right there
```

### `tail.py`: the raw wire

`tail.py` is the opposite: it prints the firehose frames as they arrive and
verifies nothing, so you can see what the wire says before anything checks
it.

```python
"""Watch the raw wire: python tail.py <host> [--cursor N]  (decodes frames, verifies nothing)"""

import argparse
import asyncio

import websockets

from fastatp.exceptions import FirehoseErrorFrame, RepoError
from fastatp.repo.sync import decode_frame

# No RepoMirror, no resolver, no signature checks. This script shows what the
# bytes on the wire say and nothing more. follow.py is the one that checks.

args = argparse.ArgumentParser()
args.add_argument("host")
args.add_argument("--cursor", type=int, help="replay everything after this seq, then stay live")
opts = args.parse_args()

host = f"[{opts.host}]" if ":" in opts.host else opts.host  # an IPv6 literal goes in brackets
url = f"ws://{host}/xrpc/com.atproto.sync.subscribeRepos"
if opts.cursor is not None:
    url += f"?cursor={opts.cursor}"  # no cursor means "live only": nothing from before we connected


async def main() -> None:
    async with websockets.connect(url) as ws:
        print(f"on the wire at {url}")
        async for frame in ws:  # one frame per commit; the server pushes, we never poll
            try:
                header, body = decode_frame(frame)  # splits the binary frame into two dicts
            except FirehoseErrorFrame as e:
                print(f"error frame: {e}")  # the server's way of closing with a reason
                return
            except RepoError as e:
                print(f"unreadable frame: {e}")  # bytes that are not a frame: say so, keep watching
                continue
            kind = header.get("t")  # the frame type: #commit, #sync, ...
            summary = {k: v for k, v in body.items() if k not in ("blocks",)}
            if "blocks" in body:
                # blocks is the CAR payload, raw bytes. Show how big it is, not what is in it.
                summary["blocks"] = f"<{len(body['blocks'])} bytes of CAR>"
            print(f"{kind} {summary}")


asyncio.run(main())
```

<!-- @demo start -->
<!-- @demo chapter 1 "An identity of its own" -->

## Part 1: alice, a sovereign peer
<!-- @demo collapse eve -->

<!-- @demo terminal -->Boot the LAN:<!-- @demo /terminal -->

```bash
cd lab
./lab.sh up
```

<!-- @demo terminal -->The first run builds the image, which compiles FastATP's Rust core and
takes several minutes, longer on an older laptop; after that the lab boots in
seconds. Then:<!-- @demo /terminal -->

```text
 Container fastatp-lab-alice-1  Healthy
 Container fastatp-lab-bob-1  Healthy
 Container fastatp-lab-eve-1  Healthy
```

All three machines booted and all three minted an identity. Look at
alice's:

<!-- @demo code peer.py "async def boot(" -->
```bash
./lab.sh logs alice
```

```json
[alice.lan] minted did:web:alice.lan
[alice.lan] ROTATION KEY (printed by this lab, never by FastATP; cold storage for real):
[alice.lan]   skirt inform vault tornado orange fabric pulse denial earth salmon piano crumble lottery hazard velvet amount ridge spoil bicycle output canyon mimic stadium jelly
[alice.lan] serving on http://alice.lan (LAN) and http://[fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31] (tunnel)
```

Those 24 words are the rotation key. It was printed once and is not kept in
alice's folder.

Printing a secret into a log is something only a toy does, and it is this
lab's `peer.py` that prints it, so that you can see it exists. FastATP
never logs the rotation key and, unless a builder explicitly asks, never stores it:
the library hands it to your code once, in memory, and where it goes next
is the builder's choice. Pencil and paper in a safe, a hardware key, a
TPM: any of them works. A builder can also make the rotation key on another device
and give the library only its public half, so this machine never holds it.

With it, alice can move to a new signing key and prove they are the same
identity; without it, nobody can, including whoever gets alice's
disk. <!-- @demo terminal -->Ctrl-C to stop watching the log; the machine keeps running.

Look at what minting created:<!-- @demo /terminal -->

<!-- @demo run alice: ls -la alice.lan -->
```bash
ls -la state/alice.lan/
```

| File | What it is |
| --- | --- |
| `signing.key` | The private signing key. Mode 0600. The only secret that signs. |
| `wg.key` | The machine's WireGuard private key. Mode 0600. Its tunnel identity. |
| `identity.json` | DID, domain, curve. |
| `chain.json` | The continuity chain: a self-certifying twin DID and its rotation history. Only FastATP peers use it. |
| `blocks.sqlite` | The repo: every record and tree node, by content hash, plus the head (the latest commit) and the firehose position, so a reboot resumes where it left off. |

Two of these are secrets, `signing.key` and `wg.key`, and neither ever
leaves the machine. Nothing else in the directory is one.

Now read alice's DID document the way any verifier would, from a different
machine, over the LAN:

<!-- @demo ask Bob has never spoken to alice. What does bob need from alice to check anything alice signs, and what is deliberately not in it? -->

```bash
./lab.sh bob sh -c 'curl -s alice.lan/.well-known/did.json | python -m json.tool'
```

```json
{
    "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
    "alsoKnownAs": ["did:web:alice.lan:broycfibbyie3tzs7wmzs2nqtkwzbdfn"],
    "id": "did:web:alice.lan",
    "rotationKeys": [],
    "service": [
        {
            "id": "#atproto_pds",
            "serviceEndpoint": "http://alice.lan",
            "type": "AtprotoPersonalDataServer"
        },
        {
            "id": "#wireguard",
            "serviceEndpoint": "wg://alice.lan:51820?pubkey=Xz4BX2dBPJSHACFSjvNabZY57FhQjafxm5hIeWy0YwA%3D",
            "type": "WireGuardFirehose"
        }
    ],
    "verificationMethod": [
        {
            "controller": "did:web:alice.lan",
            "id": "did:web:alice.lan#atproto",
            "publicKeyMultibase": "zQ3shpMgtFpiZgXQForwAztGx9sRJGzxXeGMpSkcpHj7Cvv1d",
            "type": "Multikey"
        }
    ]
}
```

The `verificationMethod` with fragment `#atproto` is alice's public signing
key in Multikey form. `alsoKnownAs` names the twin. The first service is where alice's repo lives, the second
is alice's tunnel: the public WireGuard key and the address it answers on.

The address alice uses *inside* the tunnel is not in the document, because
anyone who has the public key can derive it, and the kernel on both ends does.
Publishing the WireGuard *public* key is the point; it lets anyone pair
with alice, and pairing grants nothing.

> 🔑 **Key concept: a did:web is a hostname you control.** `did:web:alice.lan`
> means nothing more than "fetch `alice.lan/.well-known/did.json`". Other
> kinds of DID exist: most Bluesky accounts use `did:plc`, which doesn't
> depend on a domain. The
> identity is permanent only as long as you control that name, so in
> production it is a domain you own, served over HTTPS, and the document is
> a static file there. Everything a stranger needs to verify you, or to
> reach your tunnel, is in that one file. `.lan` names work here because
> the lab provides DNS for them.

![did:web:alice.lan is a fetch of one document: the public signing key, the repo endpoint and the public tunnel key](sketches/did-hostname.svg)

<!-- @demo point bob.terminal diagram -->

<!-- @demo ask Whoever controls alice.lan can publish a new public key. What stops that from passing as alice rotating on purpose? -->

> 🔑 **Key concept: taking over a FastATP identity needs the domain *and* the
> rotation key.** Plain did:web has one weakness: whoever controls `alice.lan` can
> publish a new public key, and to every reader that looks like alice rotating on
> purpose. FastATP adds a chain. Beside `did:web:alice.lan` the peer keeps a
> twin, `did:web:alice.lan:<slug>`, whose slug is the hash of the first DID
> document, and the twin serves `chain.json`: every DID document the identity
> has had (its keys and endpoints, never its records), each new one signed by
> the rotation key the previous one named, the key printed once at boot and
> never kept on the server. A document names its next rotation key only by a
> hash, so nobody can work the key out from what the twin serves. A reader that checks the chain
> (`ContinuityResolver`, which wraps `WebResolver`) refuses any served public
> key that is not the chain's head. So a thief with the domain but not the
> rotation key cannot extend the chain, and their key fails closed. A thief
> with the rotation key but not the domain cannot publish a page, and alice
> rotates to a fresh one while they watch. Only both together are alice. One limit: ordinary atproto
> resolvers ignore the twin, so they still trust the domain alone. A
> FastATP peer checks the chain by default, and so does every script in
> this lab (`dids.py`); it refuses any DID without one.

<!-- @demo point bob.terminal -->

<!-- @demo chapter 2 "A signed record" -->
<!-- @demo blurb One note dropped into alice's repo, and the same call tried from bob's machine. -->

Drop the first record into alice's repo. `/commit` only answers on alice's own loopback, so the
command runs *on alice's machine*:

<!-- @demo code peer.py "async def commit(" -->
```bash
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' \
  -d '{"repo":"public","text":"hello, LAN"}'
```

```json
{"uri":"at://did:web:alice.lan/com.example.tutorial.note/3mz23h6bv4dmd",
 "cid":"bafyreifoptzpoxh2j5unvodufj6szfkedvrhsrl7u2upvk5shspca5kfwu","rev":"3mz23h6bwy242","seq":3}
```

<!-- @demo save rkey 3mz23h6bv4dmd -->

Four things happened inside the process: a `Note` was validated, written
into the tree, the new root was signed with `signing.key` into a commit
with revision `3mz23h6bwy242`, and a frame went out on the firehose as
sequence number 3. The `uri` is the record's permanent address.

<!-- @demo point alice.repo -->

> 🔑 **Key concept: a lexicon is a contract that can grow.** A record's
> `$type` names its lexicon, and that is the whole agreement between a
> writer and a reader: these fields, these limits, this namespace. Each
> side chooses what to honour. A reader that imports `lexicons.py` gets
> typed `Note` and `Reply` objects. A reader that never heard of them still
> receives every record, verified, as plain data, and `follow.py` shows how
> to carry on when a type is unknown. Changes that only add are backward
> compatible on their own: a writer who adds a `mood` field to notes
> tomorrow breaks no reader running today, because unknown fields are kept
> and passed through, not refused. Removing a field, renaming one, or
> tightening a limit is a new contract, and the honest move is a new nsid.
> A subscriber supports the lexicons it chooses, all of them, some of them,
> or none; the repo does not care, and the signatures hold either way.

<!-- @demo point alice.repo -->

Prove that the route really is local. The same call from bob's machine:

<!-- @demo ask Will alice's peer take a record for alice's repo from bob's machine? Bob has the route, the port and the same JSON. -->
<!-- @demo code peer.py "async def commit(" -->
```bash
./lab.sh bob curl -s -X POST alice.lan/commit -H 'content-type: application/json' -d '{"repo":"public","text":"nope"}'
```

```json
{"error":"local only"}
```

> 🔑 **Key concept: the write path is the key.** The private signing key is a
> file on alice's machine and nothing else can produce a valid commit. So
> the only thing `/commit` protects is *who may ask alice's process to sign*,
> and the answer is "this machine", enforced by listening on loopback. In
> production you reach it over your own VPN or from the box itself. There
> is no login because there is nothing to log in to.

![the signing key and the peer inside alice's machine; /commit answers loopback only, and bob's call is refused](sketches/write-path.svg)

<!-- @demo point alice.terminal bob.terminal -->

<!-- @demo chapter 3 "Inside the repo" -->
<!-- @demo blurb What the repo actually holds, one verify from bob, one changed byte, and the raw wire. -->

### Inside the repo

`ls -la` showed the repo as one SQLite file. It is not a folder of JSON
files, and it is worth seeing what it is instead. `blocks.py` opens the
file read-only and decodes every block in it:

<!-- @demo ask `ls` showed the repo as one SQLite file. How many kinds of block does it hold? -->

```bash
./lab.sh alice python blocks.py alice.lan
```

```text
3 blocks
  bafyreibm5yhvrug...    90 bytes  record     {'text': 'hello, LAN', '$type': 'com.example.tutorial.note', 'created_at': '2026-10-29T21:58:06.378398Z'}
  bafyreigygxirlnn...   100 bytes  tree node  1 entries
  bafyreia6nbnicxz...   172 bytes  commit     rev=3mz2b56hcz64m did=did:web:alice.lan
one record, as stored: b'\xa3dtextjhello, LANe$typex\x19com.example.tutorial.notejcreat'...
```

Three blocks, and there are only ever three kinds. The record is your
`Note`, encoded as DAG-CBOR: a binary form of the same data model JSON
uses, which is why the decoded block is exactly the JSON you dropped into the repo and
the raw bytes still read `hello, LAN`.

The tree node is the repo's index: it maps the record's path to the
record's CID. The commit holds the tree node's CID, the revision and the
DID, and carries the signature.

A CID is the hash of one block's bytes and nothing more. The commit's CID
is the one you saw in the commit response. Drawn as what holds what:

![a signed commit holds the tree node's CID, and the tree node holds the record's CID](sketches/block-store.svg)

A CID covers one block, but each block holds the CIDs of the blocks under
it. So the tree node's bytes depend on the record, and the commit's bytes
depend on the tree node.

The commit is the only block that is signed, and that one signature
covers everything under it. Change one byte of the record and its hash is
no longer the CID the tree node holds. That is all of the tree you need
to know here, and you will see it refuse a changed byte in a moment.

> 🔑 **Key concept: the repo is a content-addressed block store, and none
> of it is encrypted.** Every record sits in `blocks.sqlite` as readable
> bytes. Anyone who gets the disk, the file, or a CAR export has every
> record, which is fine, because the records are public. The only secret
> in the directory is `signing.key`, and what it protects is not reading
> but writing: without it, nobody can produce a commit that verifies as
> alice's. In production, keep private data in a gated repo and the disk
> encrypted like any other disk.

<!-- @demo point alice.repo -->

Ask alice's sync surface what it hosts, from eve, the way a relay (a
server that mirrors many repos) would:

```bash
./lab.sh eve sh -c 'curl -s alice.lan/xrpc/com.atproto.sync.listRepos | python -m json.tool'
./lab.sh eve curl -s 'alice.lan/xrpc/com.atproto.sync.getLatestCommit?did=did:web:alice.lan'
```

```json
{"repos": [{"did": "did:web:alice.lan", "head": "bafyreifoptz...", "rev": "3mz23h6bwy242", "active": true}]}
{"cid":"bafyreifoptzpoxh2j5unvodufj6szfkedvrhsrl7u2upvk5shspca5kfwu","rev":"3mz23h6bwy242"}
```

Fetch one record *with its proof* and verify it as a stranger would, on
bob's machine. `verify.py` takes four arguments, and three of them are the
parts of the record's URI. The commit response above returned
`at://did:web:alice.lan/com.example.tutorial.note/3mz23h6bv4dmd`, which
reads as `at://<did>/<collection>/<rkey>`:

| Argument | Meaning | From the URI above |
| --- | --- | --- |
| `did:web:alice.lan` | whose repo, and whose signature to expect | `<did>` |
| `alice.lan` | which host to fetch from; any mirror would do | not in the URI |
| `com.example.tutorial.note` | the collection, which is the lexicon name | `<collection>` |
| `3mz23h6bv4dmd` | the rkey, unique within that collection | `<rkey>` |

<!-- @demo terminal -->Your rkey will differ, because it is a timestamp. Copy it from your own
commit response:<!-- @demo /terminal -->

<!-- @demo ask Bob has never spoken to alice. What is the one thing bob needs to check alice's signature? -->

```bash
./lab.sh bob python verify.py did:web:alice.lan alice.lan com.example.tutorial.note 3mz23h6bv4dmd --save note.proof
```

```text
proof slice: 534 bytes (signed commit + MST path + record)
verified, signed by did:web:alice.lan: Note(text='hello, LAN', created_at='2026-10-29T20:16:19.303514Z')
saved to note.proof: the proof and the DID document it was checked under
```

Those 534 bytes, a proof slice, are the whole product: the signed commit,
the tree path from the root to this record, and the record itself. Bob's
machine resolved alice's DID document over the LAN, took the public key out
of it, and checked the signature. The document was the one thing bob
needed, and bob kept it with the proof in `note.proof`.

Now change one byte. Run the same check with `--tamper`, and `verify.py`
flips one byte of the record after fetching it, as a failing disk or a
dishonest mirror might:

<!-- @demo ask If one byte of the note changed on its way from alice to bob, what would bob's check say? -->

```bash
./lab.sh bob python verify.py did:web:alice.lan alice.lan com.example.tutorial.note 3mz23h6bv4dmd --tamper
```

```text
proof slice: 534 bytes (signed commit + MST path + record)
changed one byte of the record: b'9.303514Z' -> b'9.303514['
refused: malformed proof: CAR block does not hash to its CID (bafyreidf3vy5xl...)
```

One byte, and the record no longer hashes to the CID the tree node holds
for it, so the check refuses the whole slice. Bob needed nothing from
alice to notice.

![one byte of the record changed: its hash no longer matches the CID the tree node holds, and the check refuses it](sketches/tamper.svg)

To get a changed record past that check, a forger would have to put its
new CID in the tree node, put the tree node's new CID in the commit, and
then sign that commit. Signing it takes alice's signing key.

Now the wire itself, unverified, replayed from the beginning:

<!-- @demo ask The firehose replays from the beginning. Which frame carries the note, and what do the frames before it carry? -->

```bash
./lab.sh bob python tail.py alice.lan --cursor 0
```

```text
on the wire at ws://alice.lan/xrpc/com.atproto.sync.subscribeRepos?cursor=0
#identity {'did': 'did:web:alice.lan', 'seq': 1, 'time': '2026-10-29T20:16:04.065030Z'}
#account {'did': 'did:web:alice.lan', 'seq': 2, 'time': '2026-10-29T20:16:04.065064Z', 'active': True}
#commit {'ops': [{'cid': CID('bafyreidf3vy...'), 'path': 'com.example.tutorial.note/3mz23h6bv4dmd', 'action': 'create'}],
         'rev': '3mz23h6bwy242', 'seq': 3, 'repo': 'did:web:alice.lan', ..., 'since': '...', ..., 'blocks': '<... bytes of CAR>'}
```

Frames 1 and 2 announce the identity and that the account is active.
Relays ignore commits from accounts they never saw activate.

Frame 3 is
your note: the ops say what changed, `since` names the previous revision,
and `blocks` carries the record plus just enough tree nodes for a verifier
to check the new root.

The frame is long<!-- @demo terminal -->, so the listing above elides the
rest<!-- @demo /terminal -->: `commit` is the new commit's CID, `prevData` is the tree root before
this write, `blobs` is empty because notes carry no media, and `rebase` and
`tooBig` are always false here. <!-- @demo terminal -->Leave `tail.py` running in this terminal,
open a second one, and drop another note into the repo as alice; it appears live.<!-- @demo /terminal -->

`tail.py` verifies nothing. It shows you the bytes and trusts them. Never
build on it. <!-- @demo terminal -->Ctrl-C it.<!-- @demo /terminal --> One last thing:
switch alice off, so nothing on the LAN answers for alice any more.

<!-- @demo stop bob -->

<!-- @demo point alice -->

```bash
./lab.sh off alice
```

<!-- @demo ask Alice's machine is off. Can bob still check the note bob saved? -->

```bash
./lab.sh bob python verify.py --proof note.proof --offline
```

```text
proof slice: 534 bytes, saved in note.proof
checking against the DID document saved with it, asking no one
verified, signed by did:web:alice.lan: Note(text='hello, LAN', created_at='2026-10-29T20:16:19.303514Z')
```

Yes. Bob kept the note, its proof and alice's published key, and nobody
had to be home. Anyone handed `note.proof` can do the same. If alice
changes keys later, a proof saved before the change no longer counts, and
bob fetches a fresh one. Part 3 shows why. Now switch alice back on, on
the same disk, with the same repo:

```bash
./lab.sh restart alice
```

<!-- @demo end -->

## Things to try before moving on

- Drop a note longer than 300 graphemes into the repo. The `/commit` call returns a 500,
  `./lab.sh logs alice` shows `string exceeds 300 graphemes`, and
  `getLatestCommit` shows the `rev` did not move. The constraint is
  enforced before anything is signed.
- Edit the `verify()` call in `verify.py` to pass bob's DID as
  `expected_signer`, run `./lab.sh up` to rebuild, and run it against one
  of alice's records. You get `SignerMismatch: expected signer
  'did:web:bob.lan', proof signed by 'did:web:alice.lan'`. The proof names
  its author, and the check is against the key in the author's DID
  document.

## Where this leads

Alice has an identity, a repo and one signed note, and bob has checked
that note once. In [part 2](FOLLOWER.md) bob follows alice: every commit
alice makes from then on reaches bob verified, through a delete and a
reboot. `./lab.sh clean` removes everything if you stop here.
