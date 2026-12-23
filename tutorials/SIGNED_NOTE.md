# Start here: a signed note, checked by a stranger

<!-- @demo about A pump says the water is at 72 degrees. Did the pump say it, and has anyone changed it since? Here is how to tell, with a note. -->

This is the shortest look at what FastATP does: a few minutes of
pressing **Next**, or seven commands if you type them. Alice signs a note. Bob, who
has never spoken to alice, checks it, catches a changed byte, and checks it
again with alice switched off. The guides after it take each piece apart.

You need Docker and nothing else. [Getting Started](GETTING_STARTED.md#setup)
has the two checks to run first.

> 🤖 **Coding agents:** you can run this whole guide yourself, headless, and
> read what happened. [AGENTS.md](AGENTS.md) shows how.

<!-- @demo machines alice bob -->
<!-- @demo start -->
<!-- @demo chapter 1 "A signed note" -->
<!-- @demo blurb Alice signs a note. Bob checks it, catches one changed byte, and checks it again with alice switched off. -->

## The note

> 🔑 **Key concept: the words in this guide, one line each.**
>
> - **Peer**: one program with an identity of its own. Alice and bob are
>   two machines, and each runs one.
> - **Record**: one typed thing somebody wrote. Alice is about to write a
>   note.
> - **Signing key**: a private file that never leaves alice's machine. Only
>   its holder can sign as alice.
> - **Public key**: the other half, which alice publishes. It can check
>   alice's signatures and cannot make one.
> - **Proof**: a record, a signature, and the hashes that tie the two
>   together.

<!-- @demo glossary -->
Three more words, for what the commands print:

- **DID**: an identity's name. `did:web:alice.lan` is alice.
- **DID document**: the small file a DID leads to. It holds the public key.
- **CID**: the hash of some bytes. Change the bytes and it no longer fits.
<!-- @demo /glossary -->

<!-- @demo terminal -->Boot the two machines. The first run builds the image, which takes
several minutes; after that they boot in seconds.<!-- @demo /terminal -->

```bash
cd lab
./lab.sh up alice bob
```

<!-- @demo terminal -->Now alice writes the note. The command runs on alice's own machine, and
alice's peer signs what it is given:<!-- @demo /terminal -->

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

<!-- @demo terminal -->The `uri` is the note's address: who wrote it, what type of record it is,
and a key of its own at the end. Your key will differ, so use yours in the
next two commands. Bob asks for the note with its proof, checks it, and
keeps a copy:<!-- @demo /terminal -->

<!-- @demo ask Alice's note is signed. Bob has never spoken to alice, and they share no secret. What does bob need to check it? -->

```bash
./lab.sh bob python verify.py did:web:alice.lan alice.lan com.example.tutorial.note 3mz23h6bv4dmd --save note.proof
```

```text
proof slice: 534 bytes (signed commit + MST path + record)
verified, signed by did:web:alice.lan: Note(text='hello, LAN', created_at='2026-10-29T20:16:19.303514Z')
saved to note.proof: the proof and the DID document it was checked under
```

<!-- @demo terminal -->Bob needed no secret. Everything it checked against is published by
alice for anyone to fetch: the public key, and the history of alice's keys,
which catches a key somebody swapped in ([part 1](PEER.md) explains). Next, the same check with one byte of the note changed after it
reaches bob, as a failing disk or a dishonest go-between might:<!-- @demo /terminal -->

<!-- @demo ask It checks out, and bob needed no secret: alice publishes its public key for anyone to fetch. If one byte of the note had changed on the way, would bob notice? -->

```bash
./lab.sh bob python verify.py did:web:alice.lan alice.lan com.example.tutorial.note 3mz23h6bv4dmd --tamper
```

```text
proof slice: 534 bytes (signed commit + MST path + record)
changed one byte of the record: b'9.303514Z' -> b'9.303514['
refused: malformed proof: CAR block does not hash to its CID (bafyreidf3vy5xl...)
```

<!-- @demo terminal -->Refused, all of it. Now switch alice off, so nothing answers for alice
any more, and have bob check the copy it saved:<!-- @demo /terminal -->

```bash
./lab.sh off alice
```

<!-- @demo ask One changed byte, and bob refused the note. Now alice's machine is off. Can bob still check the copy it saved? -->

```bash
./lab.sh bob python verify.py --proof note.proof --offline
```

```text
proof slice: 534 bytes, saved in note.proof
checking against the DID document saved with it, asking no one
verified, signed by did:web:alice.lan: Note(text='hello, LAN', created_at='2026-10-29T20:16:19.303514Z')
```

> 🔑 **Key concept: there was nothing to log in to.** Bob used no password,
> no token and no account, and at the end not even alice's machine. The
> proof travels with the note, so anyone holding a copy can check who wrote
> it and that it is whole. Most systems prove who is *connected*, and once
> the connection closes that proof is gone. Here the thing itself is
> signed. That is all FastATP is built on: signed mail between peers, for
> pumps, programs and people alike.

![alice signs the note with a key that stays on alice's machine; bob checks the saved copy with alice's public key; no password, no token and no connection to alice](sketches/signed-note.svg)

<!-- @demo point bob.terminal -->

<!-- @demo terminal -->What the saved copy proves is that alice signed the note with the key
alice had then. If alice has changed keys since, only a check against
alice's public key as it is now says so, and [part 3](ROTATION.md) shows
that. Switch alice back on:<!-- @demo /terminal -->

```bash
./lab.sh restart alice
```

## Where next

Pick the door you came for. Each is a show of its own: run
`./lab.sh clean`, then the command beside it.
- How it works: [a sovereign peer](PEER.md), `./lab.sh conductor PEER`
- Agents and tool calls: [Hoot](HOOT.md), `./lab.sh conductor HOOT`
- Jobs and orchestration: [the conductor](CONDUCTOR_AND_ORCHESTRA.md),
  `./lab.sh conductor CONDUCTOR_AND_ORCHESTRA`
- Apps for people: [Geese](GEESE.md), `./lab.sh conductor GEESE`
- Private data: [the private side](PRIVATE.md), `./lab.sh conductor PRIVATE`

<!-- @demo end -->

If none of them calls to you, take the first: [part 1 of Getting
Started](PEER.md) plays this same note slowly, says what each piece is, and
leads on to the rest. `./lab.sh clean` removes everything if you stop here.

## The code

Two files did the work, and [part 1](PEER.md#the-code) quotes both in full.

### `peer.py`: one sovereign peer

`peer.py` is the whole peer: it makes or reloads an identity, serves the
public key, keeps the signed records, and takes new ones only from its own
machine.

[Part 1](PEER.md#peerpy-one-sovereign-peer) has it.

### `verify.py`: anyone, later, offline

`verify.py` fetches one record with its proof and checks it against what its
author publishes now. With `--offline` it checks a saved proof against the
copy of the author's public key saved beside it.

An offline pass says the record was signed under that saved key, not that
the key still counts.

[Part 1](PEER.md#verifypy-anyone-later-offline) has it.
