# Getting started, part 2: a verified follower

<!-- @demo about Checking one note is easy. Here bob keeps up with everything alice writes, without taking anyone's word for it. -->

This is part 2 of [Getting Started](GETTING_STARTED.md). Bob follows
alice's repo and checks every commit as it arrives, then answers from
bob's own repo. Alice deletes a note and reboots, and bob's copy stays
right through both. The last section looks at the same traffic from
outside, as someone on the network would see it.

You need Docker and nothing else:
[Getting Started](GETTING_STARTED.md#setup) has the two checks to run
first. [Part 1](PEER.md) comes before this one and explains the peer
itself.

## Where this part starts

<!-- @demo machines alice bob eve -->
<!-- @demo start -->
<!-- @demo chapter 1 "Checkpoint, then tail" -->
<!-- @demo blurb Bob copies alice's repo, keeps up with every change, and answers from its own. -->

Checking one note is easy. How does bob keep up with everything alice
writes, without taking anyone's word for it?

Alice, bob and eve are three machines on one network, each running the same
peer. Bob will follow alice.

![alice, bob and eve on one LAN, each with its own peer and tunnel interface; a WireGuard tunnel between alice and bob opened by admission; eve's never handshakes](sketches/lan.svg)

> 🔑 **Key concept: the words in this guide, one line each.**
>
> - **Peer**: one program with an identity of its own. There is no client
>   and no server; every machine here runs a peer.
> - **DID**: an identity's name. `did:web:alice.lan` is alice.
> - **Record**: one typed thing somebody wrote, such as a note.
> - **Repo**: all of one identity's records, in one signed tree.
> - **Commit**: a signed statement of what that tree holds now. Every
>   create, update and delete makes a new one.

<!-- @demo glossary -->
The rest of the guide's words, each one line. On the conductor's screen a
dotted word shows its line when you hover it.

- **DID document**: what a DID points at: the public key that checks its
  signatures, and where to reach it. `did:web:alice.lan` means "the
  document at `alice.lan/.well-known/did.json`". Here it also carries the
  machine's WireGuard identity.
- **Path**: where a record is in its repo: `<collection>/<rkey>`. The
  *collection* is the record's type, and the *rkey* (record key) is the
  part that is unique within it. With the DID in front it is the record's
  address, `at://<did>/<collection>/<rkey>`.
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

Alice has published one note, `hello, LAN`, and nobody follows anybody
yet.

<!-- @demo terminal -->If you have just finished part 1, your machines are
already there. On fresh machines, boot them and drop the note in:<!-- @demo /terminal -->

<!-- @demo setup -->
```bash
cd lab
./lab.sh up
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' \
  -d '{"repo":"public","text":"hello, LAN"}'
```

<!-- @demo end -->

## The code

One file is new in this part, and it is quoted in full. The other two
come from part 1.

### `follow.py`: a verified reader

`follow.py` is a reader that trusts nothing it has not checked. It fetches a
repo as one checkpoint, verifies the commit's signature against the DID
document, then subscribes to the firehose and verifies every commit as it
arrives. It is what bob and eve run from here on.


```python
"""Follow a peer's repo: checkpoint it, then tail its firehose, verifying everything.
python follow.py <did> <host>

<host> is the wire to use: alice.lan reaches alice over the LAN, alice's tunnel
address reaches alice through the WireGuard tunnel. Both come from alice's DID
document: the first is its PDS endpoint, the second is derived from the
WireGuard public key in its service entry. Nobody has to be told either one.
"""

import argparse
import asyncio
from ipaddress import ip_address
from urllib.parse import quote

import httpx
import lexicons  # noqa: F401  (registers Note/Reply so parse_record knows them)
import websockets
from dids import resolver

from fastatp import RepoMirror
from fastatp.authz.wireguard import OVERLAY_PREFIX
from fastatp.exceptions import FirehoseErrorFrame, UnknownLexicon
from fastatp.lexicon import parse_record
from fastatp.pq_tunnel import pq_tunnel_connect, pq_tunnel_transport
from fastatp.repo.sync import decode_frame

args = argparse.ArgumentParser()
args.add_argument("did")
args.add_argument("host")
opts = args.parse_args()

# A tunnel address is IPv6, and an IPv6 literal goes in brackets in a URL.
HOST = f"[{opts.host}]" if ":" in opts.host else opts.host
IN_TUNNEL = ":" in opts.host and ip_address(opts.host) in OVERLAY_PREFIX
BASE = f"{HOST}/xrpc/com.atproto.sync"


def show(record: dict) -> object:
    # A record whose type this script never imported is still a verified,
    # well-formed record. Show it raw instead of dying: supporting a lexicon is
    # the reader's choice, not a condition of following the repo.
    try:
        return parse_record(record)
    except UnknownLexicon:
        return f"(unknown type {record['$type']}) {record}"


DID_PARAM = quote(opts.did, safe="")  # the %3A inside a did:web must survive the query string


class Unreachable(Exception):
    """The host did not answer, or is not ready to. Fatal on first contact, a retry later."""


async def checkpoint(mirror: RepoMirror) -> int:
    """getRepo: the whole current repo as one CAR, verified, adopted as our state."""
    # One request fetches a CAR file: every block the signed commit can reach
    # and nothing else. After this we hold the entire repo, not a feed of it.
    # Inside the WireGuard tunnel a private repo is read over a second lock, one a
    # quantum computer is not expected to open: FastATP's post-quantum tunnel.
    second_lock = pq_tunnel_transport() if IN_TUNNEL else None
    async with httpx.AsyncClient(timeout=5, transport=second_lock) as client:
        try:
            resp = await client.get(f"http://{BASE}.getRepo", params={"did": opts.did})
        except httpx.TransportError as e:
            # A tunnel address with no tunnel open fails like an unplugged cable:
            # no answer at all, not a refusal. That silence is the point of WireGuard.
            # A peer that is restarting fails the same way, part way through its answer.
            raise Unreachable(
                f"no route to {opts.host}: {type(e).__name__} (is there a tunnel?)"
            ) from None
    if resp.status_code == 404:
        # The host answered, but serves no repo by that DID to us. A typo, a
        # channel DID from before that peer rebooted (the lab's channel is new
        # each boot), or a gated repo and a wire the doorman does not admit:
        # the doorman answers exactly as if the repo did not exist, so a
        # stranger cannot even learn that it does.
        raise SystemExit(f"{opts.host} serves no repo {opts.did} on this wire")
    if resp.status_code >= 500:
        # The host is there but not serving yet, as a peer is for a moment while it boots.
        raise Unreachable(f"{opts.host} is not ready: HTTP {resp.status_code}")
    resp.raise_for_status()
    # This is where the trust happens. load_checkpoint resolves the DID (through
    # our resolver) to find the public signing key, checks the commit's signature,
    # rebuilds the tree, and confirms every block's hash. Only then is it our state.
    await mirror.load_checkpoint(resp.content)
    # The server also says which firehose position this snapshot matches, so we
    # can subscribe from exactly there: no gap, no duplicate.
    seq = int(resp.headers["x-fastatp-seq"])
    print(
        f"checkpoint: rev {mirror.rev}, {len(mirror.entries)} records, verified; stream at seq {seq}"
    )
    for key in sorted(
        mirror.entries
    ):  # entries is the tree flattened: "collection/rkey" -> record hash
        collection, rkey = key.split("/", 1)
        print(f"   {key}: {show(mirror.get_record(collection, rkey))!r}")
    return seq


async def main() -> None:
    # A RepoMirror is a verifying copy of one repo. It needs the resolver to find
    # the public signing key. It never trusts the server it reads from, only the signature.
    mirror = RepoMirror(opts.did, resolver=resolver())
    try:
        cursor = await checkpoint(mirror)
    except Unreachable as e:
        raise SystemExit(str(e)) from None  # never reached the host at all: say so and stop
    while True:
        # subscribeRepos is a websocket that pushes one frame per commit. cursor=N
        # means "start after seq N": the server replays what we missed, then stays live.
        url = f"ws://{BASE}.subscribeRepos?did={DID_PARAM}&cursor={cursor}"
        try:
            # the same second lock for the stream; None lets websockets connect by itself
            async with asyncio.timeout(5):
                inside = await pq_tunnel_connect(opts.host, 80) if IN_TUNNEL else None
            async with websockets.connect(url, sock=inside) as ws:
                print(f"tailing {opts.did} after seq {cursor}, via {opts.host}")
                async for frame in ws:
                    try:
                        header, _body = decode_frame(
                            frame
                        )  # only to show the frame type and ops; the checking is below
                    except FirehoseErrorFrame as refusal:
                        if refusal.error == "ConsumerTooSlow":
                            # We fell behind and the server let go of us. Nothing is
                            # lost: the checkpoint below brings us level again.
                            print(f"fell behind: {refusal}")
                            break
                        # Any other reason is a refusal, e.g. a cursor the server
                        # cannot honour. Exit 1, so a script can tell it from a clean end.
                        raise SystemExit(f"refused: {refusal}") from None
                    # handle_frame verifies the frame (signature, hashes, that it builds on
                    # the rev we hold) and applies it. It returns records created or updated.
                    # Deletes are applied too, but there is no record to return for them.
                    records = await mirror.handle_frame(frame)
                    if mirror.resync_target is not None:
                        # A #sync frame announces a new root without a full tree. If the
                        # mirror cannot connect it to what it holds, it refuses to guess
                        # and we fetch a fresh checkpoint instead. This socket may
                        # still hold frames from before that checkpoint, so we leave
                        # it: the loop below checkpoints, then subscribes again.
                        print("the mirror cannot place this frame; fetching a fresh checkpoint")
                        break
                    print(f"seq {mirror.seq}: {header['t']} rev={mirror.rev} verified")
                    for item in records:
                        print(f"   {item['action']} {item['path']}: {show(item['record'])!r}")
                    for op in _body.get(
                        "ops", []
                    ):  # deletes carry no record, only the path that is gone
                        if op["action"] == "delete":
                            print(f"   delete {op['path']}")
        except (websockets.exceptions.WebSocketException, OSError) as e:
            # The peer went away: a restart, a crash, a pulled cable. The server
            # says 1012 (service restart) when it can. Our cursor may now mean
            # nothing to a fresh process, so we do not resume from it. We go back
            # to the start of the protocol: checkpoint, then tail. That is all an
            # outage costs a follower, one getRepo, because the repo rev is the
            # durable clock and the mirror already holds everything up to it.
            print(f"connection lost: {e}")
        while True:
            await asyncio.sleep(2)
            try:
                cursor = await checkpoint(mirror)
                break
            except Unreachable as e:
                print(f"{e}; retrying")  # a production follower would back off, not hammer


asyncio.run(main())
```

### `peer.py`: one sovereign peer

`peer.py` is the whole peer: it mints or reloads an identity, serves the
DID document, hosts the public repo and a gated channel, and takes commits,
admissions and evictions on loopback-only routes.

[Part 1](PEER.md#peerpy-one-sovereign-peer) quotes it in full.

### `blocks.py`: what is actually in a repo

`blocks.py` opens a repo's SQLite file read-only and decodes every block in
it: the records, the tree nodes and the commit, each stored under the hash
of its bytes.

[Part 1](PEER.md#blockspy-what-is-actually-in-a-repo) quotes it in full.

<!-- @demo start -->
<!-- @demo chapter 1 "Checkpoint, then tail" -->

## Part 2: bob, a verified follower

Bob has a repo of its own, and a pen of its own: the pen is a machine's
signing key, and it never leaves the machine. This command has bob follow
alice. It names whose repo to follow, and the address to reach it at:

<!-- @demo ask A follower could just listen for what alice writes next. Why does `follow.py` fetch the whole repo first? -->

```bash
./lab.sh bob python follow.py did:web:alice.lan alice.lan
```

```text
checkpoint: rev 3mz23h6bwy242, 1 records, verified; stream at seq 3
   com.example.tutorial.note/3mz23h6bv4dmd: Note(text='hello, LAN', created_at='2026-10-29T20:16:19.303514Z')
tailing did:web:alice.lan after seq 3, via alice.lan
```

<!-- @demo terminal -->Read `follow.py` again with this output next to
it.<!-- @demo /terminal --> A follower does two things, in order:
1. **Checkpoint.** Take a copy of alice's whole repo, and check it. Bob
   looks up alice's DID document, the small file that holds alice's public
   key, checks the signature with it, and only then keeps the records.
2. **Tail.** Listen for every commit after that copy, and check each one
   the same way before applying it.

The copy has to come first. A commit only says what changed, so bob can't
check one without knowing what was there before it.

<!-- @demo terminal -->In the protocol's words: `getRepo` returns the whole repo as one CAR,
and its response header `x-fastatp-seq` says where the stream was when the
snapshot was taken. The follower subscribes with `cursor=<that seq>`, and
the server replays anything after it, then streams live. For each `#commit`
it checks the signature, and that the ops reproduce the signed root
exactly.<!-- @demo /terminal -->

<!-- @demo terminal -->Leave bob's follow running.<!-- @demo /terminal -->

Now alice writes two more notes<!-- @demo terminal -->, in a second terminal<!-- @demo /terminal -->:

<!-- @demo code peer.py "async def commit(" -->
```bash
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' -d '{"repo":"public","text":"second note"}'
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' -d '{"repo":"public","text":"third note"}'
```

<!-- @demo save rkey 3mz2b56vjjiqz from 1 -->
<!-- @demo save rkey 3mz23hzl5mgmd from 2 -->

They reach bob on their own, each one checked:

<!-- @demo point bob.terminal -->

```text
seq 4: #commit rev=3mz23hyixdp42 verified
   create com.example.tutorial.note/3mz23hyin3ymd: Note(text='second note', created_at='2026-10-29T20:16:46.787667Z')
seq 5: #commit rev=3mz23hzlhyz42 verified
   create com.example.tutorial.note/3mz23hzl5mgmd: Note(text='third note', created_at='2026-10-29T20:16:47.918683Z')
```

<!-- @demo terminal -->If you left `tail.py` from Part 1 running, it shows the same two commits
as raw `#commit` frames, each with `since` naming the rev before it. Same
two events, two layers: `tail.py` prints what the wire said, `follow.py`
prints what it could prove. Your revs, rkeys and times will differ from
the listings here, because every one of them is a timestamp.<!-- @demo /terminal -->

Now bob answers. A reply is a record that names what it answers, so this
one carries the address of alice's third note:

<!-- @demo ask Bob answers alice. Where does the reply live: in alice's repo, or in bob's own? -->

<!-- @demo code peer.py "async def commit(" -->
```bash
./lab.sh bob curl -s -X POST localhost/commit -H 'content-type: application/json' \
  -d '{"repo":"public","to":"at://did:web:alice.lan/com.example.tutorial.note/3mz23hzl5mgmd","text":"bob here"}'
```

And alice follows bob, the same way:

```bash
./lab.sh alice python follow.py did:web:bob.lan bob.lan
```

```text
checkpoint: rev 3mz23ib6rjwcy, 1 records, verified; stream at seq 3
   com.example.tutorial.reply/3mz23ib6pp3tk: Reply(to='at://did:web:alice.lan/com.example.tutorial.note/3mz23hzl5mgmd', text='bob here', ...)
tailing did:web:bob.lan after seq 3, via bob.lan
```

That is a conversation: two repos, each written only with its own pen, and
each followed by the other. Nobody logged in, and neither one waited on the
other to answer. Anyone can check either side from the records alone. <!-- @demo terminal -->Ctrl-C both follows.<!-- @demo /terminal -->

<!-- @demo stop bob -->
<!-- @demo stop alice -->

<!-- @demo chapter 2 "A delete, a reboot, and the wire" -->
<!-- @demo blurb Alice deletes a note, reboots, and loses nothing. Then the wire shows what an outsider saw of it. -->

### Alice deletes a note

Alice takes the second note back. Bob follows alice again first, to see
what arrives<!-- @demo terminal -->, with bob's follow of alice started again and left
running in another terminal<!-- @demo /terminal -->:

```bash
./lab.sh bob python follow.py did:web:alice.lan alice.lan
```

<!-- @demo ask Alice deletes a note. How can bob tell that alice did it, and that nothing else went with it? -->

<!-- @demo code peer.py "async def commit(" -->
```bash
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' \
  -d '{"repo":"public","delete":"com.example.tutorial.note/3mz2b56vjjiqz"}'
```

```text
{"deleted":"com.example.tutorial.note/3mz2b56vjjiqz","rev":"3mz2b5d2k4m4m","seq":6}
```

<!-- @demo terminal -->On bob's screen:<!-- @demo /terminal -->

<!-- @demo prints bob -->
```text
checkpoint: rev 3mz2b56z6py4m, 3 records, verified; stream at seq 5
   com.example.tutorial.note/3mz2b56gzgpqz: Note(text='hello, LAN', ...)
   com.example.tutorial.note/3mz2b56vjjiqz: Note(text='second note', ...)
   com.example.tutorial.note/3mz2b56z4spqz: Note(text='third note', ...)
tailing did:web:alice.lan after seq 5, via alice.lan
seq 6: #commit rev=3mz2b5d2k4m4m verified
   delete com.example.tutorial.note/3mz2b56vjjiqz
```

The delete reached bob as a commit like any other, with a signature bob
checked. It names the path that is gone, which is where the note was in the
repo, and bob's copy dropped the note too. Now look at what alice has left:

<!-- @demo point bob.terminal alice.repo -->

```bash
./lab.sh alice python blocks.py alice.lan
```

```text
  bafyreibm5yhvrug...    90 bytes  record     {'text': 'hello, LAN', ...}
  bafyreieper5pbqn...    90 bytes  record     {'text': 'third note', ...}
  ...  tree node  ...
  bafyreif32p4eyum...   172 bytes  commit     rev=3mz2b5d2k4m4m did=did:web:alice.lan
```

Before the delete there were three records, an index called the tree, and a
commit. Now there are two records, a *different* tree and a *different*
commit.

<!-- @demo point alice.repo -->

The second note is gone from the repo, and so are the old tree and the old
commit. Every commit ends by discarding whatever it no longer needs. <!-- @demo terminal -->Deleting the
same URI again returns a 500 and alice's log says
`RepoError: no record at com.example.tutorial.note/3mz2b56vjjiqz`.<!-- @demo /terminal -->

<!-- @demo point alice.repo -->

![before and after a delete: a new root and a new tree node, two records unchanged, one gone](sketches/delete-commit.svg)

The two notes that stayed were not touched, so their hashes are the same as
before. Everything above the deleted note was rebuilt, and signed again.

> 🔑 **Key concept: a delete is signed too.** Taking a record out changes the
> repo's tree, so alice has to sign again. Bob takes the same record out of
> its own copy and checks that the result is exactly the tree alice signed.
> If anything else had changed, bob would refuse it. Afterward, nothing in
> the repo says the note was ever there. A repo holds the present, not the
> past, and a delete is a commit.

<!-- @demo point bob.terminal alice.repo -->

<!-- @demo terminal -->If you need a record of the deletion itself, write
one. That is what the library's own `Revocation` record is for.<!-- @demo /terminal -->

<!-- @demo terminal -->One honest footnote. The block is gone from the store, but
`grep -a -c "second note" state/alice.lan/blocks.sqlite-wal` still finds
the bytes in SQLite's write-ahead log until the database recycles those
pages. Deleting from a database is not shredding a disk; that is true of
every database and has nothing to do with the protocol.<!-- @demo /terminal -->

### Reboot alice

<!-- @demo ask Bob is still following alice. What will bob have to do if alice reboots? -->

<!-- @demo code peer.py "async def boot(" -->
```bash
./lab.sh restart alice
./lab.sh logs alice
```

<!-- @demo wait 5 -->

```json
[alice.lan] minted did:web:alice.lan
[alice.lan] ROTATION KEY (printed by this lab, never by FastATP; cold storage for real):
[alice.lan]   skirt inform vault tornado orange fabric pulse denial earth salmon piano crumble lottery hazard velvet amount ridge spoil bicycle output canyon mimic stadium jelly
[alice.lan] serving on http://alice.lan (LAN) and http://[fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31] (tunnel)
[alice.lan] reloaded did:web:alice.lan
[alice.lan] serving on http://alice.lan (LAN) and http://[fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31] (tunnel)
```

The log holds both boots. The first time, alice minted its identity and
printed the rotation key, the second key that is kept off the machine. This
time it says `reloaded`, and prints no key, because alice never kept a copy
of it.

Alice is still alice, and the repo is where it was. Bob lost the connection
when alice went down, came back on its own, and has the same two notes as
before<!-- @demo terminal -->. The same is true of
`./lab.sh down` followed by `./lab.sh up`<!-- @demo /terminal -->.

<!-- @demo point bob.terminal -->

Every commit alice announces has a number, and the count carries on across a
reboot<!-- @demo terminal --> (`tail.py alice.lan --cursor 0` after the reboot shows them,
with two new announcement frames on top)<!-- @demo /terminal -->. It is stored with the repo,
so a follower can say "I have everything up to here" and carry on.

`follow.py` does the simplest safe thing instead. It printed `connection
lost`, waited two seconds, took a fresh copy, and listened again from
there.

<!-- @demo point bob.terminal -->

<!-- @demo terminal -->Stopping alice's process closes every open websocket with code 1012,
"service restart"; no follower can avoid seeing that. A production follower
would resume from its old cursor, with backoff between retries and a limit
on patience. The library's does: `PeerApp.follow`, through its
`WebSocketFrameSource`. The cost of the simple habit is one `getRepo`; the
mirror already held every record up to the rev that checkpoint returned, so
nothing was verified twice.<!-- @demo /terminal -->

<!-- @demo point bob.terminal -->
<!-- @demo stop bob -->

## The wire: what an outsider sees

<!-- @demo open wire -->

So far you have seen what alice sees and what bob sees. Now look at the
cable between them, as somebody would who can see all the traffic on it and
holds no key. On the internet that is your ISP, the shared Wi-Fi, or anyone
on the path between two peers.

<!-- @demo point wire -->

### The public side is public

When bob follows alice, all of it crosses in the clear: bob asks for
alice's DID document, then for alice's repo, and `hello, LAN` is there to
read in the answer.

<!-- @demo point wire -->

<!-- @demo ask Somebody is watching the cable. Could the observer read the note? Could it change it? -->

> 🔑 **Key concept: signed is not secret.** The observer can read every
> record, and can see who is reading whom. What the observer cannot do is
> change a byte: the signature would no longer match, and bob would refuse
> the copy. A public repo is signed so that anyone can check who wrote it
> and that nobody changed it. It is not encrypted, because it is public. In
> production this traffic goes over HTTPS, which hides the bytes on the way
> but still shows the hostname, the sizes and the timing.

![a public record: the observer reads it, cannot change a byte, and the reader checks the signature](sketches/signed-not-secret.svg)

<!-- @demo point wire -->

One file on that cable is not protected by any signature: the DID document,
where bob gets alice's public key.

> ⚠️ **Important: this is why `did:web` requires HTTPS.** Somebody who can
> change traffic on the way could hand bob, the first time it looks, a
> different public key and a made-up history to go with it. Every check bob
> made after that would be against the attacker's key. A signature
> cannot protect the file that says which key to trust. HTTPS protects it.
> The lab uses plain HTTP, in `dids.py`, which is exactly this hole, and it
> is acceptable only because this network is inside your own computer. Never
> carry it to a real one.

<!-- @demo point wire -->

<!-- @demo close wire -->
<!-- @demo end -->

## Things to try before moving on

- Change `Note` to add a required field, `./lab.sh up` to rebuild, and
  run `follow.py` against alice again. Old records no longer parse. Make
  the field optional and they do. That is schema evolution on a
  present-state repo, and it is your problem to manage, not the protocol's.

## Where this leads

<!-- @demo start -->
You can now:
- keep a checked copy of somebody else's repo, up to date
- take a delete or a reboot in stride, with nothing lost
- say what somebody watching the network can read, and what they can't change
<!-- @demo end -->

Bob holds a verified copy of alice's repo, and it stayed right through a
delete and a reboot. Every check bob made was against one key, the pen
in alice's DID document. [Part 3](ROTATION.md) is what happens when
that key has to change. `./lab.sh clean` removes everything if you stop
here.
