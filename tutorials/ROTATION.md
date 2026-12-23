# Getting started, part 3: a new pen

<!-- @demo about Someone may have copied alice's key. Here alice changes it, and is still alice to everyone who checks. -->

This is part 3 of [Getting Started](GETTING_STARTED.md). Every commit
alice makes is signed with one key, the pen, and that key sits on alice's
disk. Here alice replaces it. What allows the change is a second key that
is not kept on the machine: a person keeps it, as 24 words. Afterwards alice
is still alice: the same DID, the same records, and bob can check the
change without being told about it.

You need Docker and nothing else:
[Getting Started](GETTING_STARTED.md#setup) has the two checks to run
first. [Part 1](PEER.md) comes before this one and explains the peer and
what it keeps on disk.

## Where this part starts

<!-- @demo machines alice bob -->
<!-- @demo start -->
<!-- @demo chapter 1 "Two keys" -->
<!-- @demo blurb Alice's identity has two keys with two jobs. Bob reads alice's key history and checks it. -->

Two machines this time, alice and bob, each running the same peer.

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
> - **Pen**: FastATP's name for the signing key, the private key that signs
>   every commit. It stays on the machine that made it.
> - **Rotation key**: a second private key, shown once when an identity is
>   minted and kept off the machine. It alone can move the identity to a
>   new pen.

<!-- @demo glossary -->
The rest of the guide's words, each one line. On the conductor's screen a
dotted word shows its line when you hover it.

- **Identity**: a DID and the keys behind it.
- **Signature**: bytes that only the holder of a private key could have
  made over some data. Anyone with the matching public key can check them.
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
`hello, LAN`. When alice first booted, the lab printed alice's rotation
key, and it is not on alice's disk.

<!-- @demo terminal -->If you have just finished part 1, your machines are
already there. On fresh machines, boot them and drop the note in:<!-- @demo /terminal -->

<!-- @demo setup -->
```bash
cd lab
./lab.sh up alice bob
./lab.sh alice curl -s -X POST localhost/commit -H 'content-type: application/json' \
  -d '{"repo":"public","text":"hello, LAN"}'
```

<!-- @demo save rkey 3mz23h6bv4dmd -->

<!-- @demo end -->

## The code

Two files are new in this part, and they are quoted in full. The other
three come from part 1.

### `rotate.py`: a new pen for this machine's identity

`rotate.py` gives this machine's identity a new pen. It asks for the 24
words of the rotation key, checks them against the identity's key history,
shows the words of the next rotation key once, and then makes the change.

```python
"""Give this machine's identity a new pen: python rotate.py <domain>

The pen is the signing key in <domain>/signing.key. If that file may have been
copied, this replaces it, and the identity stays the same one: same DID, same
records, same twin. The only thing that can authorize it is the rotation key,
which is not on this machine. You give it here as its 24 words: typed when
asked, or piped in. (If the disk the pen was on is gone, this script cannot
help: examples/hygiene/recover.py turns the page with Identity.recover(),
which needs no old pen.)

A rotation key works once. So this script makes the next one first, shows
its words, and only then turns the page.
"""

import asyncio
import getpass
import sys
from pathlib import Path

from words import from_words, to_words

from fastatp import Identity
from fastatp.crypto import ROTATION_ALGORITHM, generate_key, load_key, private_key_bytes
from fastatp.did.continuity import rotation_key_hash
from fastatp.exceptions import IdentityError

domain = sys.argv[1]


async def main() -> None:
    try:
        # load() opens the identity in ./<domain>/ and never mints one, so a
        # typo here stops instead of making a new identity by mistake. Its
        # refusal says why: no identity there, or one it cannot open.
        identity = await Identity.load(state_dir=Path(domain))
    except IdentityError as why:
        sys.exit(f"refused, and nothing changed: {why}")
    if identity.chain is None:
        sys.exit(f"{identity.did} is a did:key: its name is its key, so nothing rotates")

    # Never on the command line: that is kept in the shell's history and shown
    # to every process on the machine. At a terminal the words are typed with
    # no echo; a script pipes them in.
    if sys.stdin.isatty():
        typed = getpass.getpass("the 24 words of the rotation key: ")
    else:
        typed = sys.stdin.read()
    try:
        rotation_key = load_key(from_words(typed), ROTATION_ALGORITHM)
    except ValueError as slip:
        sys.exit(f"refused, and nothing changed: {slip}")
    # The identity's chain names the one key that may sign its next page, by
    # hash. Check before making anything, so a wrong guess learns nothing.
    newest = identity.chain.head  # the newest page: the DID document in force now
    if rotation_key_hash(rotation_key.public_key()) not in newest.next_rotation_key_hashes:
        sys.exit(
            "refused, and nothing changed: these are not the words this identity's chain names"
        )

    # The next rotation key, shown before the rotation: if anything stops
    # between the two, the chain never names a key nobody saw.
    next_key = generate_key(ROTATION_ALGORITHM)
    print("THE NEXT ROTATION KEY, shown once:")
    print(f"  {to_words(private_key_bytes(next_key))}")
    print("Keep these 24 words in a password manager, away from this app and off this machine.")

    # One call: a new page naming the new pen and the hash of the next
    # rotation key, signed by the rotation key; signing.key replaced; and the
    # repo's newest commit signed again with the new pen. No record changes.
    await identity.rotate(
        generate_key(identity.curve),
        rotation_key,
        next_rotation_keys=[rotation_key_hash(next_key.public_key())],
    )
    print(
        f"rotated: {identity.did} has a new pen, and its chain has {len(identity.chain.pages)} pages"
    )
    print("The words you gave are spent. Delete them.")
    print("reboot the peer, so it signs and serves with the new pen")


asyncio.run(main())
```

It is run on the machine whose identity it changes, like `/commit`, and it
takes no password. The words are the only thing that can authorize it, and
they are typed or piped in, never given on the command line.

### `chain.py`: a peer's key history, checked

`chain.py` fetches the key history a peer serves beside its DID document,
checks every page of it, and prints the pages. Anyone can run it against
anyone.

```python
"""Read a peer's key history, and check it: python chain.py <did>

Anyone can run this against anyone. It fetches the DID document, finds the
twin it names, fetches the chain the twin serves, and checks that every page
was signed by the rotation key the page before it named, and that the pen the
peer serves today is the one on the newest page. Then it prints the pages.
"""

import asyncio
import sys

import dids

from fastatp import ContinuityResolver
from fastatp.crypto import decode_did_key
from fastatp.did.continuity import ContinuityChain, rotation_key_hash
from fastatp.exceptions import DIDError

did = sys.argv[1]
fetched: dict = {}  # the chain as it was served, kept so it can be printed after the check


async def fetch_chain(twin: str) -> dict | None:
    # The same fetch every script in the lab makes (dids.py), keeping a copy
    # of what came back so it can be printed after the check.
    served = await dids.fetch_chain(twin)
    if served is not None:
        fetched.update(served)
    return served


async def main() -> None:
    # The check every script in the lab makes, spelled out: resolve the DID
    # document, then refuse it unless the chain proves the pen in it. A DID
    # with no chain at all is refused too.
    check = ContinuityResolver(dids.documents(), chain_fetch=fetch_chain)
    try:
        document = await check(did)
    except DIDError as wrong:
        sys.exit(f"refused: {wrong}")
    served = document.to_json_dict()["verificationMethod"][0]["publicKeyMultibase"]

    pages = ContinuityChain.from_json(fetched).pages
    print(f"{did}: {len(pages)} page{'s' if len(pages) > 1 else ''} of key history, checked")
    for number, page in enumerate(pages, 1):
        this = page.document.to_json_dict()
        print(f"page {number}")
        if page.rotation_key is None:
            # The first page is signed by nobody. The twin's name is the hash
            # of this page, so changing it would change the name.
            print("   signed by: nothing; the twin's name is this page's hash")
        else:
            # Every later page shows the rotation key that signed it. This is
            # the first time anyone sees that key, and it is already spent.
            named = rotation_key_hash(decode_did_key(page.rotation_key))
            print(f"   signed by: the rotation key {page.rotation_key[:32]}...")
            print(f"              which hashes to {named}, as page {number - 1} said")
        print(f"   pen: {this['verificationMethod'][0]['publicKeyMultibase']} (its public half)")
        for named in this["nextRotationKeyHashes"]:
            print(f"   next rotation key: {named} (a hash; the key is nowhere yet)")
    print(f"the pen {did} serves today: {served} (page {len(pages)}'s)")


asyncio.run(main())
```

### `words.py`: a key a person can keep

`words.py` turns a 32-byte key into 24 ordinary words and back, with a
checksum at the end, so a key a person has to keep can be written down,
read out and typed in again.

[Part 1](PEER.md#wordspy-a-key-a-person-can-keep) quotes it in full.

### `peer.py`: one sovereign peer

`peer.py` is the whole peer: it mints or reloads an identity, serves the
DID document, hosts the public repo and a gated channel, and takes commits,
admissions and evictions on loopback-only routes.

[Part 1](PEER.md#peerpy-one-sovereign-peer) quotes it in full.

### `verify.py`: anyone, later, offline

`verify.py` fetches one record with its proof, the signed commit and the
tree path down to the record, and checks it with nothing but the DID
document. Anyone can run it, later, with no connection to the author.

[Part 1](PEER.md#verifypy-anyone-later-offline) quotes it in full.

<!-- @demo start -->
<!-- @demo chapter 1 "Two keys" -->

## Part 3: alice, with a new pen

### Two keys, two jobs

Alice's identity was minted with two keys. Look at alice's log again:

<!-- @demo ask Alice signs every commit with one key. Why would an identity be given a second one? -->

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

The first key is the pen: the signing key, in the file `signing.key` on
alice's disk. It signs every commit, so it has to be on the machine and
ready, all day.

<!-- @demo point alice.terminal -->

The second is the rotation key, the 24 words in the log. It does one job:
it signs a change of pen. That happens once in a long while, so the key
does not need to be on the machine, and it must not be.

<!-- @demo point alice.terminal -->

> 🔑 **Key concept: two keys, two jobs.** The pen signs every commit, so
> it lives on the machine, and it is the key most likely to be copied. The
> rotation key signs one thing only, a change of pen, so it can be kept
> where no network reaches. Someone who copies alice's disk has the pen and
> can sign as alice until alice notices. Then alice uses the rotation key
> to name a new pen, and the copied one stops counting. The thief cannot do
> the same, because the rotation key was never on the disk.

![the pen on alice's machine signs every commit; the rotation key, kept off the machine as 24 words, signs only a change of pen](sketches/two-keys.svg)

<!-- @demo point alice.terminal -->

The lab printed the rotation key as words, and that is `words.py`, the
app's own code. The library hands the key over once, as 32 bytes, and
leaves how a person keeps it to whoever builds the app.

<!-- @demo ask A person has to keep this key for years and type it back without one mistake. What should an app hand them? -->

> 🔑 **Key concept: a key a person keeps is words, kept outside the app.**
> Copy 64 hex characters by hand and one will be wrong, and nothing says
> so until the day the key is needed. 24 words can be read out and checked,
> and the last one is a checksum, so a slip is nearly always caught when
> the words are typed and not after. Where they go is the user's choice, and a good app
> says it plainly: a password manager, or paper in a safe. Not a file
> beside the app, not a screenshot, not an email to yourself. The app shows
> the words once and keeps no copy.

![one key shown as 64 hex characters and as 24 words; the words go to a password manager or paper, never a file beside the app](sketches/key-as-words.svg)

### Bob reads alice's key history

A reader has to be able to tell alice changing pens from a stranger
taking alice's name. For that, alice's peer keeps a history of its keys
and serves it to anyone who asks.

> 🔑 **Key concept: the words for the key history.**
>
> - **Twin**: a second DID beside the main one, `did:web:alice.lan:<slug>`,
>   that serves the key history. Its slug is the hash of the history's
>   first page, so nobody can swap that page for another.
> - **Chain**: the key history itself: every DID document the identity has
>   had, one to a page, each new page signed by a rotation key.
> - **Page**: one entry in the chain. It names the pen in force and, by
>   hash only, the rotation key that may sign the next page.

Bob reads alice's chain. `chain.py` fetches it from alice, checks every
page, and prints what it found:

<!-- @demo ask Bob has never seen alice's rotation key. What can bob check about a key nobody has shown? -->

```bash
./lab.sh bob python chain.py did:web:alice.lan
```

```text
did:web:alice.lan: 1 page of key history, checked
page 1
   signed by: nothing; the twin's name is this page's hash
   pen: zQ3shpMgtFpiZgXQForwAztGx9sRJGzxXeGMpSkcpHj7Cvv1d (its public half)
   next rotation key: zQmWvbqT9Xv5ArN786e3TAZMnqKZuMDLDSqXjp53C1jiLNW (a hash; the key is nowhere yet)
the pen did:web:alice.lan serves today: zQ3shpMgtFpiZgXQForwAztGx9sRJGzxXeGMpSkcpHj7Cvv1d (page 1's)
```

One page so far. It names alice's pen by its public half, and that is the
same key bob finds in alice's DID document.

<!-- @demo point bob.terminal -->

It names the rotation key too, but only by a hash. The key itself is
nowhere: not in the chain, not in the DID document, not on alice's disk.

<!-- @demo point bob.terminal -->

<!-- @demo ask A public key is safe to publish. Why does the chain publish only a hash of the rotation key's? -->

> 🔑 **Key concept: the chain names the next rotation key by its hash,
> never the key.** A public key is safe to publish today. A large enough
> quantum computer would change that, because it could work a private key
> out from its public half. A hash gives it nothing to work on. So a
> rotation key stays unseen until the moment it signs, and by then it is
> spent: the page it signs names the hash of the next one. A rotation key
> works once. It is also a post-quantum key (ML-DSA), where the pen is an
> ordinary one that every atproto reader already understands.

![page 1 names a pen and the hash of a rotation key; page 2 is signed by that key, now shown, and names a new pen and the hash of the next one](sketches/chain-pages.svg)

<!-- @demo point bob.terminal -->

<!-- @demo chapter 2 "A new pen" -->
<!-- @demo blurb Made-up words are refused. The right ones give alice a new pen: every record in alice's repo still checks, and a proof bob saved before does not. -->

### Someone without the words

First, bob saves a proof of alice's note, as in part 1, to check again
once the pen has changed<!-- @demo terminal --> (use the rkey from your own commit
response)<!-- @demo /terminal -->:

```bash
./lab.sh bob python verify.py did:web:alice.lan alice.lan com.example.tutorial.note 3mz23h6bv4dmd --save note.proof
```

```text
saved to note.proof: the proof and the DID document it was checked under
```

Suppose someone has alice's disk, or alice's domain, and wants to move
alice's identity to a pen of their own. They run the script alice would
run. They do not have the words, so they make up 24 of their own:
`words.py`, run by itself, prints a fresh set.

<!-- @demo ask The made-up words are a well-formed set of 24, checksum and all. Will alice's identity take them? -->
<!-- @demo fails -->
<!-- @demo code rotate.py "not the words" -->
```bash
./lab.sh alice sh -c 'python words.py | python rotate.py alice.lan'
```

```text
refused, and nothing changed: these are not the words this identity's chain names
```

Refused, before anything was made or written. The chain names one key by
its hash, and no other key hashes to it.

<!-- @demo point alice.terminal -->

### Alice turns the page

Now alice. Alice thinks the pen may have been copied, takes the 24 words
out of the password manager, and gives them to `rotate.py`.

<!-- @demo terminal -->At a terminal, run it and paste alice's words from
`./lab.sh logs alice` when it asks; nothing is echoed as you paste.<!-- @demo /terminal -->

The show has no password manager, so it reads the words out of alice's
log, where this lab printed them, and pipes them in.

<!-- @demo ask The script is about to spend alice's only rotation key. What has to exist before it does? -->
<!-- @demo run alice: sed -n 's/^\[alice.lan\]   \([a-z ]*\)$/\1/p' /tmp/peer.log | python rotate.py alice.lan -->
```bash
./lab.sh alice python rotate.py alice.lan
```

```text
THE NEXT ROTATION KEY, shown once:
  tone expose laugh walnut print local hat vivid tunnel veteran blur must report live sadness base filter path chief craft aerobic poet shuffle parent
Keep these 24 words in a password manager, away from this app and off this machine.
rotated: did:web:alice.lan has a new pen, and its chain has 2 pages
The words you gave are spent. Delete them.
reboot the peer, so it signs and serves with the new pen
```

Before it changed anything, the script made the next rotation key and
showed its words, once. Those are the words to keep now. The ones alice
just used will never work again.

<!-- @demo point alice.terminal -->

Then it turned the page: a new pen in `signing.key`, a second page in the
chain signed by the rotation key, and alice's newest commit signed again
with the new pen. No record changed.

<!-- @demo point alice.terminal -->

Alice's peer is still running, with the old pen in memory. On a real host
you would stop it before rotating, so that one process at a time writes to
the identity. Here a reboot picks the new pen up:

<!-- @demo code peer.py "async def boot(" -->
```bash
./lab.sh restart alice
./lab.sh logs alice
```

```json
[alice.lan] reloaded did:web:alice.lan
```

`reloaded`, not `minted`: it is the same identity. No rotation key is
printed, because the peer never had the new one. `rotate.py` showed it,
once.

<!-- @demo point alice.terminal -->

### What everyone else sees

<!-- @demo ask Alice signs with a new key now, and told nobody. What does bob have to do to go on trusting alice's records? -->

```bash
./lab.sh bob python chain.py did:web:alice.lan
```

```text
did:web:alice.lan: 2 pages of key history, checked
page 1
   signed by: nothing; the twin's name is this page's hash
page 2
   signed by: the rotation key did:key:z5fhPec3YKV2ED13Lq5DyfbUAc2j4eXh...
              which hashes to zQmWvbqT9Xv5ArN786e3TAZMnqKZuMDLDSqXjp53C1jiLNW, as page 1 said
   pen: zQ3shVvhfRjjgoziVjpsrr4uHWA5FW41dEFGtiaPb3ZbdxmYg (its public half)
   next rotation key: zQmYahFrf8FFerhr6vJAg8BAQz849sfLfi7Eeoe478NbVRr (a hash; the key is nowhere yet)
the pen did:web:alice.lan serves today: zQ3shVvhfRjjgoziVjpsrr4uHWA5FW41dEFGtiaPb3ZbdxmYg (page 2's)
```

Two pages. Page 2 shows the rotation key for the first time, now that it
is spent. Bob checks two things with it: it hashes to what page 1 named,
and its signature on page 2 is good.

<!-- @demo point bob.terminal -->

Nobody told bob anything. Bob fetched what alice serves to everyone, and
checked it.

<!-- @demo point bob.terminal -->

The note alice published before the rotation is still in alice's repo.
Check it from bob, as in part 1<!-- @demo terminal -->, with the rkey from your own commit
response<!-- @demo /terminal -->:

<!-- @demo ask That note went into a commit the old pen signed. Does it still verify? -->

```bash
./lab.sh bob python verify.py did:web:alice.lan alice.lan com.example.tutorial.note 3mz23h6bv4dmd
```

```text
proof slice: ... bytes (signed commit + MST path + record)
verified, signed by did:web:alice.lan: Note(text='hello, LAN', ...)
```

It verifies. Records are not signed one by one: a commit signs the whole
tree, and the rotation signed alice's newest commit again with the new
pen. The note's bytes did not change, so its CID did not, and every link
anyone holds to it still points at it.

<!-- @demo point bob.terminal -->

<!-- @demo ask Bob saved a proof of the same note before the rotation. Does that one still check? -->
<!-- @demo fails -->

```bash
./lab.sh bob python verify.py --proof note.proof
```

```text
checking against did:web:alice.lan's DID document as it is now
refused: did:web:alice.lan: commit signature does not verify
```

No. The saved proof carries the old commit, signed by the old pen, and
alice's document names the new pen now. Bob can't tell alice's old
signature from one a thief made with the old pen, so neither counts. The
note is fine: every record still in alice's repo checks, and bob fetches
a fresh proof, as above.

<!-- @demo point bob.terminal -->

> 🔑 **Key concept: a rotation changes the key, not the identity.**
> `did:web:alice.lan` is the same DID before and after. So is the twin, and
> so is the CID of every record. What changed is one line of the DID
> document, the pen, and the chain grew by a page that proves the change
> was alice's to make. A reader who checks the chain accepts the new pen
> without being told. A reader who does not check it, and plain atproto
> readers do not, trusts whatever the domain serves, which is why the chain
> is worth checking. Every script in this lab checks it, as a default
> FastATP peer does; `chain.py` is the one that prints it.

<!-- @demo point bob.terminal -->

### The spent words

One more try with the first 24 words, the ones still sitting in alice's
log:

<!-- @demo ask Those words were the right ones a minute ago. Will they work a second time? -->
<!-- @demo fails -->
<!-- @demo run alice: sed -n 's/^\[alice.lan\]   \([a-z ]*\)$/\1/p' /tmp/peer.log | python rotate.py alice.lan -->
```bash
./lab.sh alice python rotate.py alice.lan
```

```text
refused, and nothing changed: these are not the words this identity's chain names
```

Refused. Page 2 names a different rotation key, the one whose words
`rotate.py` just showed. Words that leak after they are spent are worth
nothing.

<!-- @demo point alice.terminal -->

> ⚠️ **Important: nobody can reset a rotation key.** There is no account
> recovery, because there is no account: no company holds a copy, and
> nobody can send a reset link. If the words are lost, the identity keeps
> working for as long as its pen is safe, and can never change pens again.
> If the words are stolen together with the domain, the thief is alice.
> Keep them the way you would keep the deed to a house. A page may name
> more than one rotation key, kept in different places, so that losing one
> is not losing all of them.

<!-- @demo point alice.terminal -->
<!-- @demo end -->

## Things to try before moving on

- Run `./lab.sh alice python rotate.py alice.lan` and type 23 words, or 24
  with two of them swapped. `words.py` refuses each before the chain is
  even looked at, and says which word is wrong where it can.
- Rotate again with the words `rotate.py` showed you, reboot alice, and run
  `chain.py` from bob. The chain has three pages, and page 3 shows the
  second rotation key, spent.
- Read `state/alice.lan/chain.json` on your computer. It is the same JSON
  bob fetched: the chain is public, and there is no secret in it.

## Where this leads

Alice has a new pen, and everything in alice's repo still checks. A proof
saved under the old pen does not, checked against alice's document as it is
now, which is the point: the old pen no longer counts, for alice or for a
thief. Checked `--offline` against the document saved with it, it still
passes, and that only says what it always said: the old pen signed it. So
far everything alice has published is public. In
[part 4](PRIVATE.md) alice keeps a second repo that is not, and bob and
eve find out what "private" means on a network. `./lab.sh clean` removes
everything if you stop here.
