# Getting started, part 4: the private side

<!-- @demo about Some things aren't for everyone. Alice keeps a second, private repo, and we see what eve can and can't tell. -->

Some things aren't for everyone. What does eve see when alice has something
to hide? This is part 4 of [Getting Started](GETTING_STARTED.md). Alice's
public repo is readable by anyone, and eve reads it. Beside it alice keeps a
second, private repo, and ask for it over the LAN and alice says there is no
such thing. Bob points a WireGuard tunnel at alice and knocks, and nothing
answers.

You need Docker and nothing else:
[Getting Started](GETTING_STARTED.md#setup) has the two checks to run
first. [Part 1](PEER.md) explains the peer and [part 2](FOLLOWER.md) the
follower this part uses.

## Where this part starts

<!-- @demo machines alice bob eve -->
<!-- @demo start -->
<!-- @demo chapter 1 "Public, and absent" -->
<!-- @demo blurb Eve reads the public repo like anyone. Alice's private repo, over the LAN, isn't there. -->

Some things aren't for everyone. What does eve see when alice has something
to hide? Three machines share one LAN: alice, with a secret; bob, a friend;
and eve, a stranger.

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

Alice's public repo holds one note, `hello, LAN`, as part 1 left it.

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

A device that wants to read alice's private repo needs to know where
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

Eve starts with what alice publishes to everyone:

<!-- @demo ask Eve was never admitted to anything. Can eve read alice's public repo? -->

```bash
./lab.sh eve python follow.py did:web:alice.lan alice.lan
```

It works. A public repo is readable by anyone who can reach alice, and no
setting changes that. So what alice wants to keep from eve has to live
somewhere else. <!-- @demo terminal -->Ctrl-C it.<!-- @demo /terminal -->

<!-- @demo stop eve -->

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

Alice's peer already hosts a private repo beside the public one, in the
same process. Its name is a `did:key`, a DID made from the key itself. Ask
alice for it, under `channel`:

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
`did:key:...`, and an IPv6 address starting `fd5a:`.
The channel is new every time alice boots, so re-run this after any restart
of alice.<!-- @demo /terminal --> Now bob and eve both try to read the private repo over the LAN.
Here `$CH` stands for its DID, and `$AT` for alice's tunnel address:

<!-- @demo ask Bob knows the private repo's DID, and alice serves the public repo at this same address. Will bob get to read it? -->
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

Both get the answer anyone gets for a repo alice does not host at all: not
refused, absent.

The doorman knows a caller by the tunnel it arrives through, and the LAN is
not a tunnel. So bob and eve are both nobody here, and nobody is told that
there is something to ask for.

> 🔑 **Key concept: private means a different repo.** There is no private
> switch on a record: every record in a public repo can be read by anyone.
> Alice keeps a second repo that answers only through a tunnel, and over
> the LAN it looks like it isn't there. WireGuard ties each address inside
> a tunnel to one key, so that address tells the doorman who is asking.
> Already have a VPN? You can put the peer on that instead.

![the public repo read by anyone; the channel read only through a tunnel, and absent over the LAN](sketches/private-repo.svg)

<!-- @demo point bob.terminal eve.terminal -->

<!-- @demo terminal -->
[Who may read: records, or a network you already have](../docs/TOPOLOGIES.md#who-may-read-records-or-a-network-you-already-have)
says how a VPN takes the tunnel's place. atproto's own private data, its
permissioned spaces, also lives outside the public repo, on hosts that check
who is asking.<!-- @demo /terminal -->

<!-- @demo chapter 2 "Bob pairs, and knocks" -->
<!-- @demo blurb Bob points a tunnel at alice with nothing but alice's DID document, and knocks, unanswered. -->

### Bob pairs

<!-- @demo open diagram -->

Bob wants in, so bob points its tunnel at alice. Everything it needs is in
alice's DID document, the small public file that says which keys are
alice's and where to reach alice:

<!-- @demo ask Bob points its tunnel at alice. Will alice's peer answer? -->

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

No answer: `0 B received`. Bob knocks every few seconds, and alice's kernel
drops each knock, because it has been told about no one. Alice isn't even
told. Bob tries to read through the tunnel anyway:

<!-- @demo point bob.tunnel -->

<!-- @demo fails -->
```bash
./lab.sh bob python follow.py "$CH" "$AT"
```

```text
no route to fd5a:7a7f:9c3e:0:5c0e:7a19:2bd4:8f31: ConnectTimeout (is there a tunnel?)
```

Not refused: unreachable. Until alice lets bob in, the private side does
not exist on bob's network.

<!-- @demo ask FastATP ships no way for bob to ask alice to be admitted. Is that a gap, or a choice? -->

> 🔑 **Key concept: how a reader asks is yours to build.** It's a choice.
> The whole ask is one sentence, said anywhere: "I am knocking at your
> tunnel, and this is my DID." An invite link, a form on a website, a
> message in some other app: any of them works. Everything alice needs to
> answer is already published under that DID, and the answer is one record.
> FastATP owns alice's half, where the door is enforced, and leaves the
> asking to whoever builds the app.

<!-- @demo point bob.tunnel -->

You can now:
- tell what alice publishes from what it keeps to itself
- explain why a stranger is told "no such repo", not "no"
- point a tunnel at a peer with nothing but its DID

<!-- @demo end -->

## Where this leads

Bob is knocking at a tunnel that does not answer, and alice's peer does not
know it. In [part 5](ADMISSION.md) alice admits bob with one record, the tunnel
opens, eve tries the same thing and gets nothing, and alice shuts bob out
again mid-session. `./lab.sh clean` removes everything if you stop here.
