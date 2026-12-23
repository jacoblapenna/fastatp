# Getting started, part 4: the private side

<!-- @demo about Some things aren't for everyone. Alice keeps a second, private repo, and we see what eve can and can't tell. -->

This is part 4 of [Getting Started](GETTING_STARTED.md). Alice's public
repo is readable by anyone, and eve reads it. Beside it alice keeps a
second, private repo, and over the LAN neither bob nor eve can tell it
is there. Bob points a WireGuard tunnel at alice and knocks, and nothing
answers.

You need Docker and nothing else:
[Getting Started](GETTING_STARTED.md#setup) has the two checks to run
first. [Part 1](PEER.md) explains the peer and [part 2](FOLLOWER.md) the
follower this part uses.

## Where this part starts

<!-- @demo machines alice bob eve -->
<!-- @demo start -->
<!-- @demo chapter 1 "Public, and absent" -->
<!-- @demo blurb Eve reads the public repo like anyone, and the channel is absent over the LAN. -->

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

This part starts with one note in alice's public repo, `hello, LAN`, as
part 1 left it.

<!-- @demo terminal -->If your machines are still up from an earlier
part, they will do as they are. On fresh machines, boot them and drop the
note in:<!-- @demo /terminal -->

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
come from parts 1 and 2.

### `pair.py`: point a machine's tunnel at another peer

`pair.py` points this machine's tunnel at another peer, using nothing but
that peer's DID document.

```python
"""Point this machine's tunnel at another peer, using nothing but that peer's DID document:
python pair.py <peer-did>

This is not a request and not a subscribe. It changes this machine's own
kernel and sends nothing the other peer will answer. The ask ("admit my DID") happens
out of band; that peer's /admit is the other half; follow.py through the tunnel
is the subscribe. FastATP's WireGuard helpers cover the admitting half
(add_peer, remove_peer, the reconciler) and the DID-document service. The admitting peer
needs no endpoint, because WireGuard learns a peer's address from its
handshake. The reader is the asymmetric side: it must know where to send the
first packet and must keep knocking, so this one `wg set` is plain WireGuard.
"""

import asyncio
import subprocess
import sys

from dids import resolver

from fastatp.authz.wireguard import parse_wireguard_service

target = sys.argv[
    1
]  # a DID such as did:web:alice.lan, not an address; the address comes from the document


async def main() -> None:
    # Fetch the other peer's DID document, the same request anyone on the LAN can make,
    # and read the WireGuard service out of it: the public key that answers and
    # the UDP endpoint to send to. The tunnel address that key is allowed to use
    # is not in the document: it is derived from the key, here, by the same
    # function that peer used to put it on its own interface.
    info = parse_wireguard_service(await resolver()(target))
    if info.endpoint is None:
        # A WireGuard service may leave the address out. The reader is the side
        # that sends first, so without one there is nowhere to knock.
        raise SystemExit(f"{target}'s DID document names no WireGuard endpoint to send to")
    # Hand those to the kernel. This is the whole "client side" of a WireGuard
    # tunnel, four facts:
    #   peer <key>                trust this key
    #   endpoint <host>:51820     send to it here
    #   allowed-ips <addr>/128    packets from this key may only claim the one
    #                             address its key derives
    #   persistent-keepalive 5    knock every 5 s, so the tunnel comes up on its
    #                             own the moment that peer admits us
    subprocess.run(
        [
            "wg",
            "set",
            "wg0",
            "peer",
            info.public_key,
            "endpoint",
            info.endpoint,
            "allowed-ips",
            info.allowed_ips,
            "persistent-keepalive",
            "5",
        ],
        check=True,
    )
    print(
        f"tunnel peer set: {target} is {info.public_key} at {info.endpoint}, tunnel ip {info.tunnel_ip}"
    )
    # WireGuard is silent to strangers. Until the other peer adds our public key on its side,
    # our knocks get no reply at all, not even a refusal.
    print("nothing will handshake until that peer admits this machine")


asyncio.run(main())
```

A device that wants to read alice's private channel needs to know where
alice's tunnel is and which WireGuard public key answers there. Both are in
alice's DID document.
`pair.py` configures this machine's `wg0` with that one peer. It does not
ask alice for anything, and alice does not learn that it happened. No
handshake can complete until alice adds this machine's public key on alice's side,
which is what `/admit` does.

### `peer.py`: one sovereign peer

`peer.py` is the whole peer: it mints or reloads an identity, serves the
DID document, hosts the public repo and a gated channel, and takes commits,
admissions and evictions on loopback-only routes.

[Part 1](PEER.md#peerpy-one-sovereign-peer) quotes it in full.

### `follow.py`: a verified reader

`follow.py` is a reader that trusts nothing it has not checked. It fetches a
repo as one checkpoint, verifies the commit's signature against the DID
document, then subscribes to the firehose and verifies every commit as it
arrives. It is what bob and eve run from here on.

[Part 2](FOLLOWER.md#followpy-a-verified-reader) quotes it in full.

<!-- @demo start -->
<!-- @demo chapter 1 "Public, and absent" -->

## Part 4: eve, and the private side

<!-- @demo expand eve -->

Eve is just another machine. First, confirm what "public" means:

<!-- @demo ask Eve was never admitted to anything. Can eve read alice's public repo? -->

```bash
./lab.sh eve python follow.py did:web:alice.lan alice.lan
```

It works. Alice's main repo is alice's public persona, and a public repo is
readable by anyone who can reach alice, by protocol. There is no setting
that changes that. Privacy in FastATP is a *different repo*, not a flag on
a record. <!-- @demo terminal -->Ctrl-C it.<!-- @demo /terminal -->

<!-- @demo stop eve -->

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

`peer.py` registered a second repo beside the public one, with
`public=False`: the channel, with a fresh `did:key` identity, hosted by the
same process. Find its DID:

<!-- @demo code peer.py "async def whoami(" -->
```bash
./lab.sh alice curl -s localhost/whoami
```

```json
{"did":"did:web:alice.lan","channel":"did:key:zQ3shrSrkzQW7sV64uuQdoCbFd3TYxm8sDTouDjqkRa6pKRWh","seq":3,"tunnel_ip":"fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31"}
```

<!-- @demo terminal -->Put that channel DID in a shell variable, and alice's tunnel address in
another. The `sed` commands below pull them out of the JSON for you, so
nothing has to be copied by hand; `echo` them to check: a bare
`did:key:...`, and an IPv6 address starting `fd5a:`.<!-- @demo /terminal --> The channel is new
every time alice boots<!-- @demo terminal -->, so re-run this after any restart of alice<!-- @demo /terminal -->. Then,
with the channel DID in `$CH` and alice's tunnel address in `$AT`, try to
read the channel over the LAN, as bob and as eve:

<!-- @demo ask Will bob see the channel over the LAN? Bob has its DID, and alice's LAN address serves the public repo. -->
<!-- @demo fails 3 4 -->
```bash
CH=$(./lab.sh alice curl -s localhost/whoami | sed 's/.*"channel":"\([^"]*\)".*/\1/')
AT=$(./lab.sh alice curl -s localhost/whoami | sed 's/.*"tunnel_ip":"\([^"]*\)".*/\1/')
echo "$CH" "$AT"
./lab.sh bob python follow.py "$CH" alice.lan
./lab.sh eve python follow.py "$CH" alice.lan
```

```text
alice.lan serves no repo did:key:zQ3shrSrkz... on this wire
```

Both get the same answer a stranger gets for a repo alice does not host at
all: not refused, absent.

A gated repo identifies callers by the address
they arrive from *inside a tunnel*, and a LAN address is not one. The
doorman answers as if there were nothing to see, so nobody outside a tunnel
can even learn that the channel exists. The only way to read a gated repo
is through WireGuard.

> 🔑 **Key concept: private means a different repo behind a tunnel.** A public
> repo is readable by anyone who can reach the port, by protocol; there is
> no private flag on a record. Privacy is a second repo, registered with
> `public=False`, whose doorman only trusts a source address that WireGuard
> bound to a key. Outside a tunnel every caller is nobody.

![the public repo read by anyone; the channel read only through a tunnel, and absent over the LAN](sketches/private-repo.svg)

<!-- @demo point bob.terminal eve.terminal -->

That gate is what FastATP adds to the atproto repo:

> 🔑 **Key concept: an atproto repo is public, and private data lives outside it.**
> Every record in an atproto repo is readable by anyone, and the only thing
> that hides a transfer is the TLS on the connection. atproto's own private
> data, its permissioned spaces, sits outside the repo, on hosts that check
> who is asking. FastATP keeps the public rule for public repos and adds
> one thing: a repo whose gate is "which network did you arrive from". You do not have to learn WireGuard to use it safely. If you
> already have a VPN, a WireGuard mesh, Tailscale, or your office network,
> put the peer on it and write capability records naming the callers' VPN
> addresses. The gated repo is then public to the VPN, governed by the
> VPN's own access rules, and invisible to the rest of the world. That is
> this lab with the LAN replaced by your VPN. What `peer.py` adds in this
> part, opening a tunnel per admission, is the same idea with the VPN
> built in; remove the `wg.add_peer` line and the record alone is the gate.

<!-- @demo point diagram -->

<!-- @demo chapter 2 "Bob pairs, and knocks" -->
<!-- @demo blurb Bob points a tunnel at alice with nothing but alice's DID document, and knocks, unanswered. -->

### Bob pairs

<!-- @demo open diagram -->

Bob points their tunnel at alice. Everything bob needs is in alice's DID document:

<!-- @demo ask Bob points its tunnel at alice. Does alice learn that it happened? -->

```bash
./lab.sh bob python pair.py did:web:alice.lan
./lab.sh bob wg show wg0
```

```text
tunnel peer set: did:web:alice.lan is Xz4BX2dBPJSHACFSjvNabZY57FhQjafxm5hIeWy0YwA= at alice.lan:51820, tunnel ip fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31
nothing will handshake until that peer admits this machine

interface: wg0
  public key: X3BOLJ7vKtSJJEXDlr7Cl2tr9Sgxae5x0hsF+D7bY18=
  listening port: 51820

peer: Xz4BX2dBPJSHACFSjvNabZY57FhQjafxm5hIeWy0YwA=
  endpoint: 192.168.77.11:51820
  allowed ips: fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31/128
  transfer: 0 B received, 148 B sent
  persistent keepalive: every 5 seconds
```

The `allowed ips` line is the address bob derived from alice's public key, the
same one alice put on `wg0` at boot and the same one `$AT` holds. Bob is
sending handshake initiations every few seconds and alice is dropping them
on the floor, because alice's `wg0` has no peers. Try the tunnel:

<!-- @demo point bob.tunnel -->

<!-- @demo fails -->
```bash
./lab.sh bob python follow.py "$CH" "$AT"
```

```text
no route to fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31: ConnectTimeout (is there a tunnel?)
```

Not refused: unreachable. Before admission, alice's private side does not
exist on the network as far as bob can tell.

<!-- @demo ask FastATP ships no way for bob to ask alice to be admitted. Is that a gap, or a choice? -->

> 🔑 **Key concept: the subscriber's side is yours to build.** FastATP
> ships no pairing method for the reader and no protocol for asking to be
> admitted. That is deliberate, for now. The library owns the admitting
> peer's half, where enforcement lives, and leaves how a reader finds a
> peer to read from, asks for
> access, and gets an answer to the app builder. A bulletin board of DIDs,
> an invite link that carries one, a form on a website, a message in some
> other app: any of these works, because the whole ask is one sentence
> said outside the protocol, "I am knocking at your tunnel, and this is my
> DID." Everything that peer needs to answer is already published under that
> DID, and answering is writing one record. The market for that layer is
> meant to emerge, not be fixed by the library.

<!-- @demo point bob.tunnel -->

<!-- @demo end -->

## Where this leads

Bob is knocking at a tunnel that does not answer, and alice does not know
it. In [part 5](ADMISSION.md) alice admits bob with one record, the tunnel
opens, eve tries the same thing and gets nothing, and alice shuts bob out
again mid-session. `./lab.sh clean` removes everything if you stop here.
