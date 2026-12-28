# Getting started, part 5: admission and eviction

<!-- @demo about Alice lets bob in, and later puts bob out, with no password or token anywhere. -->

Alice wants to let bob in, and later to put bob out. What does that take
without a password? This is the last part of
[Getting Started](GETTING_STARTED.md). Alice admits bob to the private repo
with one signed record, and a WireGuard tunnel opens. Eve tries the same thing with the same public
facts and gets nothing. Alice evicts bob mid-session. Then the wire shows
what an outsider saw of all of it.

You need Docker and nothing else:
[Getting Started](GETTING_STARTED.md#setup) has the two checks to run
first. [Part 4](PRIVATE.md) comes before this one and explains the
private repo.

## Where this part starts

<!-- @demo machines alice bob eve -->
<!-- @demo start -->
<!-- @demo chapter 1 "Alice admits bob" -->
<!-- @demo blurb Alice admits bob with one call. A record is written, the tunnel opens, and the record is what decides. -->

Alice wants to let bob in, and later to put bob out. What does that take
without a password? Eve, a stranger on the same LAN, will try to follow bob
in.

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

> 🔑 **Key concept: the words for the private side.**
>
> - **Private repo**: a second repo beside the public one, with an identity
>   of its own. Everyone alice has not let in is told it isn't there.
> - **Channel**: what the lab's commands call alice's private repo.
> - **Gated repo**: what FastATP's code calls one: registered with
>   `public=False`.
> - **Doorman**: the check a private repo makes on every caller: whose
>   tunnel did this arrive through, and does a record let it in?
> - **Capability**: a signed record in the private repo that says who may
>   read it. Writing one is admission; deleting it is eviction.

Alice hosts a private repo that nobody is let into yet. Bob has pointed its
tunnel at alice and knocks every few seconds, unanswered.

<!-- @demo terminal -->If you have just finished part 4, your machines are
already there, with the channel's DID in `$CH` and alice's tunnel address
in `$AT`. On fresh machines, or in a new shell, boot them, pair bob, and
read the two values again. The channel is new every time alice boots, so
run the last two lines again after any restart of alice:<!-- @demo /terminal -->

<!-- @demo setup -->
```bash
cd lab
./lab.sh up
./lab.sh bob python pair.py did:web:alice.lan
CH=$(./lab.sh alice curl -s localhost/whoami | sed 's/.*"channel":"\([^"]*\)".*/\1/')
AT=$(./lab.sh alice curl -s localhost/whoami | sed 's/.*"tunnel_ip":"\([^"]*\)".*/\1/')
```

<!-- @demo end -->

## The code

Nothing is new in this part. It runs three files the earlier parts quote
in full, and two routes of `peer.py` do the work.

### `peer.py`: one sovereign peer

`peer.py` is the whole peer: it mints or reloads an identity, serves the
DID document, hosts the public repo and a gated channel, and takes commits,
admissions and evictions on loopback-only routes.

[Part 1](PEER.md#peerpy-one-sovereign-peer) quotes it in full.

`/admit` is worth a second look. It takes a DID and nothing else. It
resolves that DID's document, reads the `WireGuardFirehose` service out of
it, writes one `Capability` record into the channel naming the DID and its
public tunnel key, and tells the kernel to accept that key at the one address the
key derives.
`/evict` deletes the record and removes the kernel peer. The record is the
decision, signed and kept; the kernel peer is the enforcement, and it is
the only thing that lets a packet through. The two are written in that
order.

### `follow.py`: a verified reader

`follow.py` is a reader that trusts nothing it has not checked. It fetches a
repo as one checkpoint, verifies the commit's signature against the DID
document, then subscribes to the firehose and verifies every commit as it
arrives. It is what bob and eve run from here on.

[Part 2](FOLLOWER.md#followpy-a-verified-reader) quotes it in full.

### `pair.py`: point a machine's tunnel at another peer

`pair.py` points this machine's tunnel at another peer, using nothing but
that peer's DID document.

[Part 4](PRIVATE.md#pairpy-point-a-machines-tunnel-at-another-peer) quotes it in full.

<!-- @demo start -->
<!-- @demo chapter 1 "Alice admits bob" -->

## Part 5: admission and eviction

### Alice admits bob

Admission is one call with one argument, on alice's machine:

<!-- @demo ask Admission is one call with one argument. What does alice need to know about bob, and where does it come from? -->

<!-- @demo code peer.py "async def admit(" -->
```bash
./lab.sh alice curl -s -X POST localhost/admit -H 'content-type: application/json' -d '{"did":"did:web:bob.lan"}'
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' \
  -d '{"repo":"channel","text":"bob, this one is just for you"}'
```

```json
{"admitted":"did:web:bob.lan","tunnel_ip":"fd5a:7a7f:9c3e:0:e2a7:40c6:91b5:d7c","channel":"did:key:zQ3shrSrkz..."}
{"uri":"at://did:key:zQ3shrSrkz.../com.example.tutorial.note/3mz23jmnmz6iw","cid":"bafyreibqpg...","rev":"3mz23jmnnjwkm","seq":4}
```

Only bob's name. Alice fetched bob's DID document, the public file that
says which keys are bob's, and took bob's tunnel key from it. Then alice
wrote a capability record into the private repo, and told its own kernel
about that key. Give bob a few seconds to knock again:

<!-- @demo point alice.tunnel bob.tunnel -->

<!-- @demo wait 6 -->

```bash
./lab.sh alice wg show wg0
./lab.sh bob ping -c1 "$AT"
```

```text
interface: wg0
  public key: Xz4BX2dBPJSHACFSjvNabZY57FhQjafxm5hIeWy0YwA=
  listening port: 51820

peer: X3BOLJ7vKtSJJEXDlr7Cl2tr9Sgxae5x0hsF+D7bY18=
  endpoint: 192.168.77.12:51820
  allowed ips: fd5a:7a7f:9c3e:0:e2a7:40c6:91b5:d7c/128
  latest handshake: 7 seconds ago
  transfer: 212 B received, 92 B sent

1 packets transmitted, 1 received, 0% packet loss
```

The knock is answered. The `allowed ips` line says this key, and only this
key, may send from this one address, which is worked out from the key
itself. So inside the tunnel, an address says who is calling.

<!-- @demo point alice.tunnel -->

<!-- @demo ask Alice's kernel now lists bob. If the machine rebooted and lost that list, what would put it back? -->

> 🔑 **Key concept: authorization in FastATP is declarative.** The records
> would put it back. Bob may read because there is a record for bob in the
> private repo: no record, no way in. The kernel's list is a copy, worked
> out from those records, so comparing the two restores a lost list, or
> closes a tunnel no record explains. FastATP ships that as `WireGuardReconciler`; this lab does it by
> hand, one step at a time, so you can watch. It also means the list of who
> may read is signed, and that letting bob in for a day is one more field
> on the record.

<!-- @demo point alice.repo alice.tunnel -->

<!-- @demo chapter 2 "Through the tunnel" -->
<!-- @demo blurb Bob reads the private repo through the tunnel, and eve, with the same public facts, gets nothing. -->

> ⚠️ **Important: in production, end the tunnel at the peer.** Alice knows
> bob by the address inside the tunnel. Put a web proxy in between and every
> caller has the same address, so alice refuses them all. Something that
> only passes the locked packets along, a relay, is fine: it can't read them
> or sign anything. An edge peer, one that opens the tunnel itself and signs
> what it passes on, works too, but it can read what passes, so run it
> yourself.

![a relay passes one tunnel through and cannot read or sign; an edge peer ends the tunnel, signs on top, and can read what passes](sketches/relay-or-edge.svg)

<!-- @demo point alice.tunnel bob.tunnel -->

<!-- @demo terminal -->[Where a private repo's tunnel ends](../docs/TOPOLOGIES.md#where-a-private-repos-tunnel-ends)
says what may stand in front of a peer in production, and what the machine
needs.<!-- @demo /terminal -->

Bob reads the private repo through the tunnel:

```bash
./lab.sh bob python follow.py "$CH" "$AT"
```

```text
checkpoint: rev 3mz23jmnnjwkm, 2 records, verified; stream at seq 4
   com.example.tutorial.note/3mz23jmnmz6iw: Note(text='bob, this one is just for you', created_at='2026-10-29T20:17:41.477366Z')
   com.fastatp.auth.capability/3mz23jmkvekiw: Capability(subject='did:web:bob.lan', ..., wg_public_key='X3BOLJ7v...')
tailing did:key:zQ3shrSrkz... after seq 4, via fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31
```

Bob sees the private note. A capability is an ordinary record, so bob also
sees the one that let it in. <!-- @demo terminal -->Leave this follow running; it
matters in a moment.<!-- @demo /terminal -->

<!-- @demo point bob.terminal -->

The tunnel's lock is a good one today. But somebody on the network could
save every locked packet now, keep them, and wait for a computer that can
open them.

<!-- @demo point wire -->

<!-- @demo ask Alice's note may still matter in twenty years. What could alice do today about the packets somebody is saving today? -->

> 🔑 **Key concept: a second lock, for later.** Alice puts a second lock
> inside the first, one that a quantum computer is not expected to open.
> FastATP calls it the **post-quantum tunnel**. A private repo is read over
> it unless its owner says otherwise. WireGuard's lock says who is calling,
> and it is the one a large enough quantum computer could open. The second
> lock says nothing about who is calling; it only keeps what was said from
> being read, now or later. It is ordinary TLS 1.3, the lock web browsers
> use, with a newer way to agree on a key.

![two locks, one inside the other: WireGuard outside, which says who is calling; the post-quantum tunnel inside, which keeps the note from a later computer](sketches/second-lock.svg)

`follow.py` used both locks and said nothing about it. To see the second
one, bob asks for the private repo with plain `curl`, which goes through
WireGuard and no further:

```bash
./lab.sh bob curl -s "[$AT]/xrpc/com.atproto.sync.getRepo?did=$CH"
```

```json
{"error":"PostQuantumRequired","message":"the repo 'did:key:zQ3shrSrkz...' is served over the post-quantum tunnel only: read it with pq_tunnel, on FastATP 0.6 or later"}
```

Alice's peer says what is missing, and it says so only because bob is let
in. A stranger still hears there is no such repo.

<!-- @demo point bob.terminal -->

Now bob and eve ask alice's peer what repos it hosts, over the LAN:

```bash
./lab.sh bob curl -s alice.lan/xrpc/com.atproto.sync.listRepos     # bob: one repo
./lab.sh eve curl -s alice.lan/xrpc/com.atproto.sync.listRepos     # eve: one repo
```

One repo each, the public one, though bob is reading the other through the
tunnel right now. Bob over the LAN is nobody, same as eve. The private repo
isn't hidden from eve in particular, but from everyone who doesn't arrive
through a tunnel alice let in.

<!-- @demo point bob.terminal eve.terminal -->

### Eve tries

Eve can pair exactly as bob did, because alice's document is public:

<!-- @demo ask Will eve's ping get an answer? Eve has alice's public tunnel key and alice's tunnel address, the same as bob had. -->
<!-- @demo fails 2 3 -->
```bash
./lab.sh eve python pair.py did:web:alice.lan
./lab.sh eve ping -c1 -W3 "$AT"
./lab.sh eve python follow.py "$CH" "$AT"
```

```text
tunnel peer set: did:web:alice.lan is Xz4BX2dBPJSHACFSjvNabZY57FhQjafxm5hIeWy0YwA= at alice.lan:51820, tunnel ip fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31
1 packets transmitted, 0 received, 100% packet loss
no route to fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31: ConnectTimeout (is there a tunnel?)
```

Eve's knocks are dropped, eve's pings vanish, and the private repo does not
exist on eve's network. Eve can work out that alice runs a private side,
because alice's DID document publishes the tunnel's key and where to
send to it (the address inside is worked out from the key), but
cannot read the repo behind it. Nothing about this
depends on eve behaving: whatever eve sends to that door, the kernel
discards it before any of alice's code runs.

<!-- @demo point eve.terminal alice.tunnel -->

<!-- @demo chapter 3 "Eviction, and the wire" -->
<!-- @demo blurb Alice evicts bob mid-session, and then the wire shows what it saw of all of it. -->

### Alice evicts bob

<!-- @demo terminal -->Bob's follow from earlier is still running in its terminal. In another:<!-- @demo /terminal -->

<!-- @demo ask Bob's follow from earlier is still running. Alice evicts bob, then writes one more private note. Will bob's follow print the note? -->
<!-- @demo code peer.py "async def evict(" -->
```bash
./lab.sh alice curl -s -X POST localhost/evict -H 'content-type: application/json' -d '{"did":"did:web:bob.lan"}'
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' -d '{"repo":"channel","text":"after eviction"}'
```

```json
{"evicted":"did:web:bob.lan","deleted":"com.fastatp.auth.capability/3mz23jmkvekiw"}
```

Watch bob's terminal: nothing arrives. Alice wrote the second note and sent
it to everyone following, but bob's key is no longer on the kernel's list,
so the kernel dropped the packets.

<!-- @demo point bob.terminal -->

Bob's connection is not closed with an error. It goes silent, until it times
out. <!-- @demo terminal -->Ctrl-C it, and confirm:<!-- @demo /terminal -->

<!-- @demo point bob.terminal -->

<!-- @demo wait 5 -->
<!-- @demo stop bob -->

<!-- @demo fails 2 3 -->
```bash
./lab.sh alice wg show wg0 peers            # prints nothing
./lab.sh bob ping -c1 -W3 "$AT"             # 100% packet loss
./lab.sh bob python follow.py "$CH" "$AT"
```

```text
no route to fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31: ConnectTimeout (is there a tunnel?)
```

Alice deleted the record and bob is out. Bob keeps what it already read; the
door closes on what comes next. There was no pass to cancel and no login to
end, and the tunnel took the open connection with it. Absence is
revocation.

<!-- @demo ask Alice evicted bob by deleting one record. Did the record stop the packets, or did something else? -->

> 🔑 **Key concept: the record decides, the kernel enforces.** The kernel
> stopped the packets, and it stopped them because the record was gone. The
> record is signed data in the private repo, so everyone let in can see who
> else is, and check it later. On its own it lets no packet through. The
> kernel's entry moves or drops packets, and on its own nothing signed says
> why it is there. Letting bob in writes the record first; putting bob out
> deletes it first. If the two ever disagree, the record wins.

![admit: a capability record, then a kernel peer entry; evict: both removed, record first](sketches/record-kernel.svg)

<!-- @demo point alice.tunnel diagram -->

## The wire: what an outsider sees

<!-- @demo open wire -->

Everything so far was seen by one machine at a time: alice, bob or eve, each
in its own terminal.

The last view is the one none of them has: the cable between them, as seen
by an observer who sees every packet, holds no key, and is let in nowhere.
On the internet that is your ISP, the shared Wi-Fi, or anyone on the path
between two peers.

<!-- @demo point wire -->

### The private side is a shape

Now the `WireGuard` rows. When bob pairs, a 148-byte
`handshake initiation` goes out every five seconds and nothing comes back.

<!-- @demo point wire -->

The moment alice admits bob, a 92-byte `handshake response` answers, the
diagram's tunnel turns solid, and from then on every packet between them is
`transport data`: the inner packet plus 32 bytes, padded to a multiple
of 16. That is all the structure there is.

<!-- @demo point wire -->

No row of it names the private repo, or shows a word of the note. Eve's rows
are initiations every five seconds, never a response. So the observer can
tell that eve is knocking and alice is not answering.

<!-- @demo point wire -->

<!-- @demo ask Bob read the private repo through the tunnel. What could the observer on the LAN learn about that read? -->

> 🔑 **Key concept: what a network sees.** Of the private side, the observer
> gets who is talking to whom, that it is WireGuard, when it began, and the
> sizes and timing of what crossed. A patient one could guess "a whole repo,
> then one small change". Both machines publish their tunnel's key, so the
> tunnel itself is no secret. Which repo is behind it, and what it says,
> doesn't show. The public side is on the wire in full, on purpose: what
> protects it is that nobody can forge it.

![http rows the observer reads in full; WireGuard rows that are endpoints, sizes and timing](sketches/network-sees.svg)

<!-- @demo point wire diagram -->

| Flow | The observer sees | The observer cannot |
| --- | --- | --- |
| DID document fetch | All of it (hostname, sizes and timing under TLS) | Alter it undetected, *if* it is HTTPS |
| Public repo read | Who reads whom, and every record | Forge or alter a record |
| Private repo | Endpoints, timing, sizes, that it is WireGuard | Learn the repo's DID, contents, or inner protocol |
| Eve's attempts | That eve knocks and gets nothing | |

So anyone could check who wrote alice's public notes, and only bob could read
the private one. Those are two questions, and they had two answers:

<!-- @demo ask In this whole show, where did two machines share a password or a token? -->

> 🔑 **Key concept: who said this is a signature; who may read it is a
> record.** Nowhere. The signature says who wrote a record, and anyone can
> check it against the author's DID document, with no server to ask. A
> record in alice's private repo says who may read it: there is one for bob,
> or there isn't. The first is called *authentication*, the second
> *authorization*. Each machine kept its own private keys, and everything it
> handed over was public. A secret you never share is one nobody else can
> leak.

![who said this is a signature checked against the DID document; who may read this is a capability record the tunnel enforces](sketches/auth-vs-authz.svg)

<!-- @demo point diagram -->

<!-- @demo terminal -->
[Who may read: records, or a network you already have](../docs/TOPOLOGIES.md#who-may-read-records-or-a-network-you-already-have)
covers a VPN, Tailscale or an OAuth gateway in the tunnel's place.<!-- @demo /terminal -->

None of this is free, and the price is worth stating plainly:

<!-- @demo ask What did every party here have to run that a user of a login-based app does not? -->

> 🔑 **Key concept: the price is software on every end.** Everyone here ran
> a peer of its own: a process that holds a pen, a rotation key kept
> somewhere else, and a tunnel key to be let in anywhere private. Shared
> secrets are everywhere because they ask for almost nothing: the user
> carries a string, and runs only the browser everyone already has. For
> devices, services and people who run their own box, a peer is a process
> like `peer.py`. For everyone else, FastATP ships an experimental peer that
> runs in a browser tab.

<!-- @demo close wire -->

> 🔑 **Key concept: the demo is backstage, and only the typing is done for
> you.** The conductor, the program playing this show, runs each command of
> this guide on the machine the guide says, in order, and nothing else. The
> records, signatures, tunnels and refusals are the ones you would get by
> hand. It talks to the machines on a separate network, so the LAN carries
> only the traffic you would see without it. The wire view is each machine
> reporting the packets it sends there.

<!-- @demo point controls -->

> 💡 **Did you know: the engine playing this demo is FastATP too.** Each
> machine runs a second peer backstage, and so does the conductor. The
> conductor signs every step of this guide into its own repo, addressed to
> one machine. That machine follows the conductor, performs the step, and
> signs what happened into its own repo, which the conductor follows before
> it moves on. Every command you just watched was asked for, and answered,
> in signed records. The next guide takes the conductor apart and has the
> machines play a tune.

You can now:
- let someone in with one signed record, and out by deleting it
- tell who wrote a record from who may read it
- say what an onlooker learns from a tunnel, and what stays hidden

<!-- @demo end -->

## What is real here and what is not

| Real | Stand-in |
| --- | --- |
| Three network stacks, three disks, three keys, three hostnames | They are containers on one computer, not three boxes |
| The LAN: routed IP between machines, DNS for `*.lan` | A private bridge inside Docker, not your office network |
| WireGuard: kernel interfaces, real handshakes, cryptokey routing | Nothing |
| Admission and eviction changing the kernel's peer list | Nothing |
| `did:web` documents and key histories fetched over the network, and checked by `ContinuityResolver` (a `did:key` document is made from its name, with no fetch) | Fetched over `http`, because there is no CA on this LAN |
| A private repo behind the doorman, with its capability records | Its key and records live in memory, so a reboot makes a new private repo and forgets every admission |
| The tap: a passive observer of every frame on the LAN | Nothing; an ISP or a shared Wi-Fi sees exactly this |

In production, the DID document is a static file on `https://` under a
domain you own, the tunnel endpoint in it is a public address, and
`WireGuardReconciler` from `fastatp.authz` owns `wg0` instead of the two
direct calls in `/admit` and `/evict`: it writes the same capability
record, keeps the kernel peer list equal to the set of live capabilities
on a timer, sweeps expired grants, and leaves a signed revocation record
behind. `examples/wireguard_authz.py` in the fastatp repo runs that loop,
and `tests/test_wireguard_rootless_netns.py` proves it against a real
kernel interface.

`/admit` writes the same record the reconciler's `grant` writes: the
subject and the WireGuard public key it was admitted with, read once from its DID
document, and nothing else. The doorman derives the address from that key
on every read, so there is no address anywhere that could go stale or lie.
If bob ever rotates the WireGuard key, bob is a stranger until alice admits
bob again; that is a decision for alice, not something the reconciler does
on its own. The doorman's one question, "which DID is this connection?",
is also a seam: `create_server(identity_resolver=...)` takes any callable
from a connection to a DID, for hosts whose network already knows who its
addresses are.

## What you just ran, in "Bluesky" terms

| In this tutorial | On the live network |
| --- | --- |
| `peer.py` on `alice.lan` | Your PDS on your hostname. Same routes. |
| `state/alice.lan/` | The state dir on your peer box. Back it up, keep the rotation key cold. |
| `alice.lan/.well-known/did.json` | A static file on `https://<your domain>/`. |
| `/commit` | Your posting UI, whatever it is. Loopback or VPN only. |
| `follow.py` | What a relay does to you, and what your browser does to everyone you follow. |
| `tail.py` | Roughly what Jetstream shows you: the wire, unverified. |
| `verify.py` | Anyone, anywhere, checking one of your records against your DID document. |
| The private repo, through `wg0` | Agent-to-agent and private workflows. Never announced to a relay. The nearest thing on atproto is a permissioned space, also never on the firehose, but kept by hosts that check credentials, not reached through a tunnel. |
| `com.example.tutorial.note` | `app.bsky.feed.post`, which is just another lexicon in your repo. |

## Things to try before moving on

- Admit eve as well (`{"did":"did:web:eve.lan"}`), write a second private
  note into the private repo, read it from both machines through the tunnel, then evict
  both. Watch `wg show wg0` on alice as the peer list follows the
  capability records.
- Reboot bob (`./lab.sh restart bob`). Bob's tunnel comes back up with the
  same key but no peers; bob has to `pair.py` again, and if alice still
  holds the capability, bob is readmitted without alice doing anything. The
  record outlived bob's kernel state. That is the half the reconciler would
  automate on alice's side too.

## Where this leads

You can orchestrate workloads with signed records too. Everything the
conductor did to play these five parts, cueing three machines and waiting for each one's
signed answer, was asked for and answered in records, with no call held
open for any of it and no secret shared. The next tutorial,
[the conductor and the orchestra](CONDUCTOR_AND_ORCHESTRA.md), looks under
the hood at how these tutorials get orchestrated by FastATP, then puts the
engine to work: a task is a signed record in the asker's repo, its result a
signed record in the worker's, the same request-and-answer pattern as an
agent asking a tool for work, with no model in the way yet. After it come Hoot, where the agents
are real, and the browser app, where a person reaches an app without ever
sending a secret across the wire. Each guide builds on the one before it.

The next step up from here is `examples/` in this repository, in this
order: `two_peers.py` (what you just did, in one script), `workorder.py`
(request and reply as a framework, with `PeerApp` dispatching your
lexicons to handlers), `board_rendezvous.py` (a private reply channel
opened on demand and torn down by TTL), `wireguard_authz.py` (the
reconciler), and `bluesky_peer/` (the same `peer.py` shape pointed at the
real network).

## Cleanup

```bash
./lab.sh clean
```

That stops the three machines, removes the LAN, and deletes `state/`. The
image stays cached so the next `./lab.sh up` is fast; `docker image rm
fastatp-lab-alice` removes it. Nothing outside `lab/` was touched.
