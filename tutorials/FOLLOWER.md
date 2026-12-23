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
<!-- @demo blurb Bob follows alice, checkpoint then tail, and replies from bob's own repo. -->

Three machines share one LAN, alice, bob and eve, each running the same
peer:

![alice, bob and eve on one LAN, each with its own peer and tunnel interface; a WireGuard tunnel between alice and bob opened by admission; eve's never handshakes](sketches/lan.svg)

> 🔑 **Key concept: the words in this guide, one line each.**
>
> - **Peer**: one process with an identity of its own that hosts repos: its
>   own, and any others it registers, each with its own DID and signing key.
>   There is no client and no server; every participant is a peer.
> - **DID**: the permanent identifier. `did:web:alice.lan` means "the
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

This part starts where part 1 ended: alice has published one note,
`hello, LAN`, and nobody follows anybody yet.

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
from urllib.parse import quote

import httpx
import lexicons  # noqa: F401  (registers Note/Reply so parse_record knows them)
import websockets
from dids import resolver

from fastatp import RepoMirror
from fastatp.exceptions import FirehoseErrorFrame, UnknownLexicon
from fastatp.lexicon import parse_record
from fastatp.repo.sync import decode_frame

args = argparse.ArgumentParser()
args.add_argument("did")
args.add_argument("host")
opts = args.parse_args()

# A tunnel address is IPv6, and an IPv6 literal goes in brackets in a URL.
HOST = f"[{opts.host}]" if ":" in opts.host else opts.host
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
    async with httpx.AsyncClient(timeout=5) as client:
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
            async with websockets.connect(url) as ws:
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

Bob is a second, independent machine with their own key, repo, and DID
document. Have bob follow alice over the LAN. The second argument is the
*wire* to use: `alice.lan` is alice's LAN address.

<!-- @demo ask A follower could just subscribe to the live stream. Why does `follow.py` fetch the whole repo first? -->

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
1. **Checkpoint.** `getRepo` returns alice's whole repo as one CAR. The
   mirror resolves alice's DID document, checks the commit signature
   against alice's key, rebuilds the tree, and only then adopts the records.
   The response header `x-fastatp-seq` says where the stream was when the
   snapshot was taken.
2. **Tail.** Subscribe with `cursor=<that seq>`. The server replays
   anything after it, then streams live. Every `#commit` is verified the
   same way: signature, then the ops must reproduce the signed root exactly.

A mirror cannot start from the live stream alone. A commit's ops only make
sense against the state before it, so checkpoint first is not an
optimization, it is the protocol. <!-- @demo terminal -->Leave bob's follow running.<!-- @demo /terminal -->

Drop two more notes into the repo as alice<!-- @demo terminal -->, in a second terminal<!-- @demo /terminal -->:

<!-- @demo code peer.py "async def commit(" -->
```bash
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' -d '{"repo":"public","text":"second note"}'
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' -d '{"repo":"public","text":"third note"}'
```

<!-- @demo save rkey 3mz2b56vjjiqz from 1 -->
<!-- @demo save rkey 3mz23hzl5mgmd from 2 -->

On bob's `follow.py` screen they arrive verified and parsed:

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

Now the other direction. Bob answers in *their own* repo; a reply is a record
that names what it answers. Use the `uri` of the third note:

<!-- @demo ask Bob answers alice. Where does the reply live: in alice's repo, or in bob's own? -->

<!-- @demo code peer.py "async def commit(" -->
```bash
./lab.sh bob curl -s -X POST localhost/commit -H 'content-type: application/json' \
  -d '{"repo":"public","to":"at://did:web:alice.lan/com.example.tutorial.note/3mz23hzl5mgmd","text":"bob here"}'
```

And alice follows bob:

```bash
./lab.sh alice python follow.py did:web:bob.lan bob.lan
```

```text
checkpoint: rev 3mz23ib6rjwcy, 1 records, verified; stream at seq 3
   com.example.tutorial.reply/3mz23ib6pp3tk: Reply(to='at://did:web:alice.lan/com.example.tutorial.note/3mz23hzl5mgmd', text='bob here', ...)
tailing did:web:bob.lan after seq 3, via bob.lan
```

That is a conversation: two repos, each written only by its own key, each
read by the other through an outbound subscription. Nobody logged in,
nobody held a connection open waiting, and either side can be verified by
a third party from the records alone. <!-- @demo terminal -->Ctrl-C both follows.<!-- @demo /terminal -->

<!-- @demo stop bob -->
<!-- @demo stop alice -->

<!-- @demo chapter 2 "A delete, a reboot, and the wire" -->
<!-- @demo blurb Alice deletes a note, reboots, and loses nothing. Then the wire shows what an outsider saw of it. -->

### Alice deletes a note

A delete is a write. Delete the second note by collection and rkey, the
tail of its URI<!-- @demo terminal -->, with bob's follow of alice started again and left
running in another terminal<!-- @demo /terminal -->:

```bash
./lab.sh bob python follow.py did:web:alice.lan alice.lan
```

<!-- @demo ask Deleting a record removes its bytes. What else in the repo has to change, and who has to sign it? -->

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

The deletion arrived as a commit like any other: a new `rev`, a new
sequence number, a signature bob verified, and an op that names the path
that is gone and carries no record. Bob's mirror removed the record. Now
look at alice's store again:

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

Before the delete there were three records, the tree and a commit.
After it there are two records, a *different* tree and a *different*
commit.

<!-- @demo point alice.repo -->

The second note's block is gone, and so are the old tree and
the old commit, because nothing reachable from the new commit refers to
them and every commit ends by discarding unreachable blocks. <!-- @demo terminal -->Deleting the
same URI again returns a 500 and alice's log says
`RepoError: no record at com.example.tutorial.note/3mz2b56vjjiqz`.<!-- @demo /terminal -->

<!-- @demo point alice.repo -->

![before and after a delete: a new root and a new tree node, two records unchanged, one gone](sketches/delete-commit.svg)

The two surviving records kept their CIDs, because their bytes did not
change. Everything on the path from the removed leaf to the root was
rebuilt and re-signed.

> 🔑 **Key concept: a delete is a commit.** You cannot remove a record by
> removing its bytes, because the tree node above it holds its hash and
> the commit holds the tree's. Removing it rewrites the path from that leaf
> to the root, produces a new root hash, and that root has to be signed
> and announced like any other change. That is what makes deletion
> verifiable: a follower checks that applying "delete this path" to the
> tree it had reproduces the root alice signed, and refuses anything else.
> It also means a repo has no history. After the commit, nothing in it
> remembers the record existed; the frame bob received is the only trace.
> If you need a record of the deletion itself, write one, which is what the
> reconciler's `Revocation` record is for.

<!-- @demo point bob.terminal alice.repo -->

<!-- @demo terminal -->One honest footnote. The block is gone from the store, but
`grep -a -c "second note" state/alice.lan/blocks.sqlite-wal` still finds
the bytes in SQLite's write-ahead log until the database recycles those
pages. Deleting from a database is not shredding a disk; that is true of
every database and has nothing to do with the protocol.<!-- @demo /terminal -->

### Reboot alice

<!-- @demo ask Alice reboots. What does bob's running follow see, and which carries on where it was: the rev, the seq, or both? -->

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

The log holds both boots. The first four lines are the first boot, the
ones you saw at the start: it minted the identity and printed the rotation key.
The last two are this boot, and it says `reloaded`, not `minted`. No rotation
key is printed this time because there is none to print: the library handed
it over once, at the first boot, and kept no copy.

No new rotation key, same DID, same WireGuard key, and the repo is where it was:
bob's follow, still running, lost its connection when alice went down and
came back on its own to the same two notes at the same `rev` as before.
The repo is durable<!-- @demo terminal -->, and the same is true of
`./lab.sh down` followed by `./lab.sh up`<!-- @demo /terminal -->.

<!-- @demo point bob.terminal -->

The sequence numbers carry on where they were too<!-- @demo terminal -->
(`tail.py alice.lan --cursor 0` after the reboot shows them, with two new
announcement frames on top)<!-- @demo /terminal -->. The stream position is
stored with the repo, in the same file as its blocks, so a reboot does not
start the count over and a follower that kept its cursor can resume from
it. The repo revision is still the durable clock; the seq is the stream's
place in it.

Look at how bob's follow recovered. Stopping alice's process closes every
open websocket with code 1012, "service restart"; no follower can avoid
seeing that.

<!-- @demo point bob.terminal -->

`follow.py` printed `connection lost` and then did the simplest
safe thing: waited two seconds, took a fresh checkpoint, and subscribed
again from the seq that checkpoint reported.

<!-- @demo point bob.terminal -->

It could have resumed from its
old cursor instead, since alice kept the count, and a production follower
would, with backoff between retries and a limit on patience. The library's
follower does: `PeerApp.follow`, through its `WebSocketFrameSource`, keeps
the cursor, backs off between retries, and resumes. The cost of
the simple habit is one `getRepo`, and the mirror already held every record
up to the rev that checkpoint returned, so nothing was re-verified that had
been verified before.

<!-- @demo point bob.terminal -->
<!-- @demo stop bob -->

## The wire: what an outsider sees

<!-- @demo open wire -->

Everything so far was seen by one party at a time: alice, bob or eve, each
in their own terminal.

The last view is the one none of them has: the
cable between them, as seen by an observer who sees every frame on the
LAN, holds no key, and is admitted to nothing. On the internet that is your
ISP, the shared Wi-Fi, or anyone on the path between two peers.

<!-- @demo point wire -->

### The public side is public

When bob follows alice, the wire's `http` rows are the whole
conversation, in the clear: `GET /.well-known/did.json`, alice's DID
document coming back, `GET /xrpc/com.atproto.sync.getRepo`, and the CAR
with `hello, LAN` readable inside it.

<!-- @demo point wire -->

<!-- @demo ask Everything bob verified crossed the LAN in the clear. Could the observer read the note? Could it change it? -->

> 🔑 **Key concept: signed is not secret.** The public repo is signed so that
> anyone can check *who wrote it* and that *nobody changed it*. It is not
> encrypted, because it is public. The observer can read every record, and
> can see who is reading whom. What the observer cannot do is change a
> byte: the record's CID and the commit signature would no longer match,
> and bob's `follow.py` would refuse the checkpoint. In production this
> traffic rides TLS, which hides the bytes from the path but still shows
> the hostname, the sizes and the timing, and the records were public
> anyway. The protocol's promise for public data is authenticity, not
> confidentiality.

![a public record: the observer reads it, cannot change a byte, and the reader checks the signature](sketches/signed-not-secret.svg)

<!-- @demo point wire -->

The DID document deserves one more word, because it is the exception:

> ⚠️ **Important: this is why `did:web` requires HTTPS.** A *passive* observer reading
> the DID document learns nothing it could not fetch itself. An *active*
> one on the path could rewrite it in flight and hand bob a different
> public key, and every signature check bob does afterwards would be
> against the attacker's key. Signatures cannot protect the document that
> says which key to trust. The lab's one stand-in, plain `http` in
> `dids.py`, is exactly this hole, and it is acceptable here only because
> the LAN is a bridge inside your own computer. Never carry it to a real
> network.

<!-- @demo point wire -->

<!-- @demo close wire -->
<!-- @demo end -->

## Things to try before moving on

- Change `Note` to add a required field, `./lab.sh up` to rebuild, and
  run `follow.py` against alice again. Old records no longer parse. Make
  the field optional and they do. That is schema evolution on a
  present-state repo, and it is your problem to manage, not the protocol's.

## Where this leads

Bob holds a verified copy of alice's repo, and it stayed right through a
delete and a reboot. Every check bob made was against one key, the pen
in alice's DID document. [Part 3](ROTATION.md) is what happens when
that key has to change. `./lab.sh clean` removes everything if you stop
here.
