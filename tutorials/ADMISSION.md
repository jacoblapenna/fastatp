# Getting started, part 5: admission and eviction

<!-- @demo about Alice lets bob in, and later puts bob out, with no password or token anywhere. -->

This is the last part of [Getting Started](GETTING_STARTED.md). Alice
admits bob to the private channel with one signed record, and a
WireGuard tunnel opens. Eve tries the same thing with the same public
facts and gets nothing. Alice evicts bob mid-session. Then the wire shows
what an outsider saw of all of it.

You need Docker and nothing else:
[Getting Started](GETTING_STARTED.md#setup) has the two checks to run
first. [Part 4](PRIVATE.md) comes before this one and explains the
private channel.

## Where this part starts

<!-- @demo machines alice bob eve -->
<!-- @demo start -->
<!-- @demo chapter 1 "Alice admits bob" -->
<!-- @demo blurb Alice admits bob with one call. A record is written, the tunnel opens, and the record is what decides. -->

Three machines share one LAN, alice, bob and eve, each running the same
peer:

![alice, bob and eve on one LAN, each with its own peer and tunnel interface; a WireGuard tunnel between alice and bob opened by admission; eve's never handshakes](sketches/lan.svg)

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

> 🔑 **Key concept: the words for the private side.**
>
> - **Channel**: this guide's name for alice's private repo: a second repo
>   with its own `did:key` identity, hosted by the same process.
> - **Gated repo**: a repo registered with `public=False`. It is served
>   only inside a tunnel, and to everyone else it does not exist. The
>   peer that hosts it decides who may read it.
> - **Doorman**: the check a gated repo runs on every caller: which wire
>   did this connection arrive on, and whose key does that wire belong to.
> - **Capability**: a signed record in the gated repo that says who may
>   read it. Writing one is admission; deleting it is eviction.

This part starts where part 4 ended. Alice hosts a private channel that
nobody is admitted to. Bob has pointed its tunnel at alice and knocks
every few seconds, unanswered.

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

Alice resolved `did:web:bob.lan`, read bob's tunnel identity out of *bob's*
DID document, wrote a capability record into the channel, and added bob's
public key to alice's kernel interface. Look at both ends. Give it five seconds for
bob's next keepalive to complete the handshake:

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

Notice what alice's side says: this key, and only this key, may send
packets claiming the one address its key derives. That line is why a
source address is an identity inside the tunnel, and why nobody had to
agree on the address: it was never chosen.

<!-- @demo point alice.tunnel -->

<!-- @demo ask Alice's kernel now lists bob. If the machine rebooted and lost that list, what would put it back? -->

> 🔑 **Key concept: authorization in FastATP is declarative.** Who may read
> the channel is not a setting in the process or a rule in a config file. It
> is the set of live `Capability` records in the channel's repo: there is a
> record for bob, or there is not. Everything else is derived from that set.
> The kernel's peer list is meant to be a cache of it, and in production
> `WireGuardReconciler.reconcile()` makes the two equal on every run: it
> adds peers the records call for, removes peers no record explains, and
> deletes records whose `expires_at` has passed. The lab's `/admit` and
> `/evict` do the two steps by hand so you can watch them. Three things fall
> out for free. The access list is a signed, readable record set, so an
> audit is a read. A reboot that lost the kernel state is repaired by one
> reconcile, because the repo was the truth all along. A time-boxed
> admission is one field on the record, not a cron job. The one thing you
> do not get is an instant cutoff: deleting the record is the decision, and
> nothing changes in the kernel until something reconciles. `/evict` does
> both in one request, which is why bob's packets stop within a second.

<!-- @demo point alice.repo alice.tunnel -->

<!-- @demo chapter 2 "Through the tunnel" -->
<!-- @demo blurb What may sit in front of a private repo. Bob reads the channel through the tunnel, and eve, with the same public facts, gets nothing. -->

> ⚠️ **Important: in production, a private repo's tunnel must end at the
> peer that serves it.** The doorman knows a caller by the address inside
> the tunnel, so nothing may sit between the tunnel and the peer. Anything
> that only carries the encrypted packets is fine in front: NAT, a UDP
> load balancer, a relay.
>
> - **What may not sit in front** is anything that opens the tunnel or
>   answers in the peer's place: nginx or any reverse proxy, an HTTP load
>   balancer, a subnet router, a Docker port mapping. Behind one of those
>   every caller arrives from the same address, and the doorman refuses
>   them all. FastATP logs a warning when it sees that pattern.
> - **Two more things that machine needs.** WireGuard's UDP port (51820
>   here) must be reachable by the peers you admit, with that address in
>   the `wg://` endpoint of your DID document. And the peer process must be
>   allowed to run `wg set`, which means root or `CAP_NET_ADMIN`.
> - **A relay in front** passes the encrypted packets on. It holds no key,
>   so it cannot read them. It cannot sign anything either, so it adds
>   nothing to the chain of custody. This lab's peer was tested behind one.
> - **An edge peer in front** ends the tunnel, verifies what arrives, and
>   publishes it onward with its own signature on top. A service inside
>   can check every hop back to the peer that first wrote the record, and
>   refuse anything that came another way. Faking that takes the signing
>   key of every peer in the chain.
> - **The cost of an edge peer** is that it can read what passes through
>   it. It cannot change who wrote it. So it is a peer you trust, part of
>   your own infrastructure.
> - **Which one is the builder's choice.** Either way you grow by adding
>   peers. You compose the hop from records today; the library does not
>   yet ship one ready-made.
> - **The public repo** can sit behind whatever you like.

![a relay passes one tunnel through and cannot read or sign; an edge peer ends the tunnel, signs on top, and can read what passes](sketches/relay-or-edge.svg)

<!-- @demo point alice.tunnel bob.tunnel -->

Bob reads the channel through it:

```bash
./lab.sh bob python follow.py "$CH" "$AT"
```

```text
checkpoint: rev 3mz23jmnnjwkm, 2 records, verified; stream at seq 4
   com.example.tutorial.note/3mz23jmnmz6iw: Note(text='bob, this one is just for you', created_at='2026-10-29T20:17:41.477366Z')
   dev.fastatp.auth.capability/3mz23jmkvekiw: Capability(subject='did:web:bob.lan', actions=['subscribe'], ..., wg_public_key='X3BOLJ7v...')
tailing did:key:zQ3shrSrkz... after seq 4, via fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31
```

Bob sees the private note and, because capabilities are ordinary records,
bob also sees the record that admitted them. <!-- @demo terminal -->Leave this follow running; it
matters in a moment.<!-- @demo /terminal -->

<!-- @demo point bob.terminal -->

The same server, asked what it hosts, answers according to the wire the
question arrives on:

```bash
./lab.sh bob curl -s "[$AT]/xrpc/com.atproto.sync.listRepos"      # bob, through the tunnel: two repos
./lab.sh bob curl -s alice.lan/xrpc/com.atproto.sync.listRepos     # bob, over the LAN: one repo
./lab.sh eve curl -s alice.lan/xrpc/com.atproto.sync.listRepos     # eve: one repo
```

Bob over the LAN is nobody, same as eve. The channel is not hidden from
"eve"; it is hidden from everyone who is not arriving through an admitted
tunnel.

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

Eve's handshakes are dropped, eve's pings vanish, and the channel does not
exist on eve's network. Eve can work out that alice runs a private side,
because alice's DID document publishes the tunnel's key and where to
send to it (the address inside is worked out from the key), but
cannot read the repo behind it. Nothing about this
depends on eve behaving; eve can send anything at all to
alice's port 51820 and the kernel discards it before any of alice's code
runs.

<!-- @demo point eve.terminal alice.tunnel -->

<!-- @demo chapter 3 "Eviction, and the wire" -->
<!-- @demo blurb Alice evicts bob mid-session, and then the wire shows what it saw of all of it. -->

### Alice evicts bob

Bob's follow from earlier is still running in its terminal. <!-- @demo terminal -->In another:<!-- @demo /terminal -->

<!-- @demo ask After alice evicts bob and drops one more private note into the channel, will bob's follow print it? Bob's WebSocket is still open. -->
<!-- @demo code peer.py "async def evict(" -->
```bash
./lab.sh alice curl -s -X POST localhost/evict -H 'content-type: application/json' -d '{"did":"did:web:bob.lan"}'
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' -d '{"repo":"channel","text":"after eviction"}'
```

```json
{"evicted":"did:web:bob.lan","deleted":"dev.fastatp.auth.capability/3mz23jmkvekiw"}
```

Watch bob's terminal: nothing arrives. The second private note was
committed and a frame went out on the channel's firehose, but the packets
carrying it to bob's address no longer match any peer on alice's
interface, so the kernel dropped them.

<!-- @demo point bob.terminal -->

Bob's WebSocket is not closed with
an error; it goes silent, and bob's keepalives go unanswered until the
connection times out. <!-- @demo terminal -->Ctrl-C it, and confirm:<!-- @demo /terminal -->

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

Bob keeps what bob already read; eviction closes the door on what comes
next. Presence of the record was admission. Absence is revocation. There is no
token to expire and no login session to invalidate, because neither ever
existed, and there is no live connection to hunt down, because the tunnel
it rode on is gone.

<!-- @demo ask Alice evicted bob by deleting one record. Did the record stop the packets, or did something else? -->

> 🔑 **Key concept: the record decides, the kernel enforces.** The
> capability record is signed data in the channel's own repo, so every
> admitted reader can see who else is admitted and audit it later. A record
> on its own lets no packet through. The kernel peer entry is what actually
> moves or drops packets, and on its own nothing signed says why it is
> there. Admission
> writes the record first and then opens the tunnel; eviction deletes the
> record first and then closes it. If the two ever disagree, the record
> wins and the kernel is brought back in line, which is the job
> `WireGuardReconciler` does for you in production.

![admit: a capability record, then a kernel peer entry; evict: both removed, record first](sketches/record-kernel.svg)

<!-- @demo point alice.tunnel diagram -->

## The wire: what an outsider sees

<!-- @demo open wire -->

Everything so far was seen by one party at a time: alice, bob or eve, each
in their own terminal.

The last view is the one none of them has: the
cable between them, as seen by an observer who sees every frame on the
LAN, holds no key, and is admitted to nothing. On the internet that is your
ISP, the shared Wi-Fi, or anyone on the path between two peers.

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

No row of it says `did:key`,
`getRepo`, `HTTP` or the note's text. Eve's rows are initiations every five
seconds, never a response. The observer can tell that eve is knocking and
alice is not answering, a fact eve only learns from the silence.

<!-- @demo point wire -->

<!-- @demo ask Bob read the channel through the tunnel. What could the observer on the LAN learn about that read? -->

> 🔑 **Key concept: what a network sees.** For the private side, the observer
> gets the endpoints, the fact that it is WireGuard, when a session began,
> and the sizes and timing of what crossed. A patient observer could guess
> "a checkpoint, then a small event" from the shape above. That is
> metadata, and it is all there is. Both ends publish their tunnel's
> address in their DID documents, so the observer can work out that alice
> and bob have a tunnel. It can't learn which repo is behind it, or what it
> says. For the public side,
> everything is on the wire, by design, and the protection is that none of
> it can be forged.

![http rows the observer reads in full; WireGuard rows that are endpoints, sizes and timing](sketches/network-sees.svg)

<!-- @demo point wire diagram -->

| Flow | The observer sees | The observer cannot |
| --- | --- | --- |
| DID document fetch | All of it (hostname, sizes and timing under TLS) | Alter it undetected, *if* it is HTTPS |
| Public repo read | Who reads whom, and every record | Forge or alter a record |
| Private channel | Endpoints, timing, sizes, that it is WireGuard | Learn the channel's DID, contents, or inner protocol |
| Eve's attempts | That eve knocks and gets nothing | |

Those are two different questions, who wrote this and who may read it,
and FastATP answers them separately:

<!-- @demo ask In this whole show, where was a password, a token or a session used? -->

> 🔑 **Key concept: authentication is a signature, authorization is a
> record, and neither needs a shared secret.** *Authentication* asks "who
> said this?" Every record answers it itself: it is signed, and any reader
> checks the signature against the public key in the author's DID
> document. No login, no session, no token, no server to ask. That is why
> the public side can be read by anyone and still not be forged.
> *Authorization* asks "who may read this?" The public repo answers
> "anyone", on purpose. The gated channel answers declaratively with a `Capability`
> record, and the tunnel enforces it. Nowhere in this guide did two
> parties share a password, an API key or a bearer token, and no identity
> provider or auth server sat between them. Each machine holds only its
> own private keys, and everything it hands to anyone else is public. That
> is deliberate: a secret you share is a secret someone else can leak, and
> a third party that decides access is a third party that can revoke it.
> WireGuard is the authorization plane FastATP ships with, not the only
> one it accepts. The simplest alternative involves no FastATP code at
> all: put the peer on your VPN, serve its repos as public, and let the
> network admin's ACLs decide who can reach it. Everything is "public" to
> whoever the ACLs let through, and FastATP never knows the ACLs exist.
> On Tailscale that is still WireGuard underneath; the difference is that
> access is decided centrally by the tailnet admin instead of peer to peer
> by records. If you want records to decide per repo, the doorman asks one
> question, "which DID is this connection?", through the
> `identity_resolver` you pass to `create_server(...)`, and a tailnet or a
> corporate VPN can answer it by mapping its addresses to DIDs. An OAuth
> gateway can answer it too, by vouching for the caller in a header,
> though then you are trusting that gateway, which is exactly the third
> party this design avoids by default. Authentication does not change with
> any of them: records are still signed and still checked by the reader.

![who said this is a signature checked against the DID document; who may read this is a capability record the tunnel enforces](sketches/auth-vs-authz.svg)

<!-- @demo point diagram -->

None of this is free, and the price is worth stating plainly:

<!-- @demo ask What did every party here have to run that a user of a login-based app does not? -->

> 🔑 **Key concept: the price is software on every end.** Every party in
> this guide ran a symmetric peer: a process holding a signing key to say
> who it is, a rotation key kept cold to recover it, and, to be admitted anywhere
> private, a tunnel key of its own. Shared secrets are everywhere because
> they ask for almost nothing. The user carries a string (a password, a
> token, a cookie) and the string travels the wire. Nothing has to run on
> the user's side except a browser, which everyone already has and nobody
> counts. FastATP asks for a peer on each end instead. For devices,
> services and people who run their own box, that is a process like
> `peer.py`. For everyone else, FastATP ships an experimental browser peer
> that runs in the tab they already have open; the browser app tutorial,
> later in this series, is the guide to it.

<!-- @demo close wire -->

> 🔑 **Key concept: the demo is backstage, and only the typing is done for
> you.** The conductor runs each command of this guide on the machine the
> guide says, in the guide's order, and nothing else. The records,
> signatures, tunnels and refusals you watch are the same ones you made by
> hand. The demo talks to the machines on a separate network, so the LAN,
> and the wire view, carry exactly the traffic you would see without it.
> The wire view is each machine reporting the packets it sends on the LAN,
> which together are what a tap on the switch would see.

<!-- @demo point controls -->

> 💡 **Did you know: the engine playing this demo is FastATP too.** Each
> machine runs a second peer backstage, and so does the conductor. The
> conductor turns this guide into a score and signs every step into its own
> repo, with the step's words, its targets and the code on show in the
> record, addressed to one machine. That machine follows the conductor,
> performs the step, and signs what happened into its own repo, which the
> conductor follows before it moves on. Every command you just watched was
> asked for, and answered, in signed records. The next guide, the
> conductor and the orchestra, takes the conductor apart and has the
> machines play a tune.

<!-- @demo end -->

## What is real here and what is not

| Real | Stand-in |
| --- | --- |
| Three network stacks, three disks, three keys, three hostnames | They are containers on one computer, not three boxes |
| The LAN: routed IP between machines, DNS for `*.lan` | A private bridge inside Docker, not your office network |
| WireGuard: kernel interfaces, real handshakes, cryptokey routing | Nothing |
| Admission and eviction changing the kernel's peer list | Nothing |
| `did:web` documents and key histories fetched over the network, and checked by `ContinuityResolver` (a `did:key` document is made from its name, with no fetch) | Fetched over `http`, because there is no CA on this LAN |
| A gated channel behind the doorman, with its capability records | Its key and records live in memory, so a reboot makes a new channel and forgets every admission |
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
| The gated channel, through `wg0` | Agent-to-agent and private workflows. Never announced to a relay. The nearest thing on atproto is a permissioned space, also never on the firehose, but kept by hosts that check credentials, not reached through a tunnel. |
| `com.example.tutorial.note` | `app.bsky.feed.post`, which is just another lexicon in your repo. |

## Things to try before moving on

- Admit eve as well (`{"did":"did:web:eve.lan"}`), drop a second private
  note into the channel, read the channel from both machines through the tunnel, then evict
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
