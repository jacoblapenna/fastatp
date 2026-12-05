# The key nobody has seen: did:web rotation, lattices, and a lock you can swap

By Jacob Lapenna, 4 December 2026.

On 30 November, four papers landed with a new quantum algorithm aimed at
[lattices](https://en.wikipedia.org/wiki/Lattice-based_cryptography), the
math under [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and
[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), the post-quantum
standards the world has spent the last few years moving onto. Before
anyone sells their router, the
[independent read](https://cirg.org/statements/1/) is that the attack is
nowhere near practical against the parameters actually deployed. Nobody
broke anything this week. But it did shave the margin, and it made me
wonder whether post-quantum algorithms are really just
[unknown unknowns](https://en.wikipedia.org/wiki/There_are_unknown_unknowns)
that drop the day quantum computers actually arrive at scale.

That question decided how FastATP 0.4.0 handles three things: the domain
problem of `did:web`, the quantum problem of rotation keys, and the
problem of not knowing which math survives.

## A deed on a sticky note

A [`did:web`](https://w3c-ccg.github.io/did-method-web/) is a DID that
means "fetch this domain's `did.json`". It is lovely. No registry, no
blockchain, a static file on a host you already pay for. It is also, as
atproto's own [DID spec](https://atproto.com/specs/did) puts it, "inherently
tied to the domain name used," with no "mechanism for migration or
recovering from loss of control of the domain name." Whoever holds the
domain holds the identity. Let the registration lapse, or lose the DNS to a
phish, and the new owner publishes a new key that looks exactly like you
rotating on purpose. The deed to the house is a sticky note on the front
door.

FastATP has given `did:web` a memory since before this release. Beside
`did:web:alice.example` it keeps a twin, `did:web:alice.example:<slug>`,
whose slug is the hash of the identity's first DID document. The twin
serves a chain of every document the identity has had, each new one signed
by a cold rotation key the box never keeps. A reader that checks the chain
refuses a key that isn't the chain's head. Steal the domain without the
cold key, and you can't extend the chain. Steal the cold key without the
domain, and you have nowhere to publish. Only both together are alice.

Ordinary atproto readers ignore the twin, so to them the domain still rules
alone. But a FastATP peer reading a FastATP peer gets something `did:web`
never had: rotation, and recovery, under a name you own.

## The asteroid with a press release

Here is the problem 0.4.0 fixes. Until now, the chain listed its rotation
keys as public [ECDSA](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)
keys, on [secp256k1](https://en.bitcoin.it/wiki/Secp256k1), the curve your
uncle's Bitcoin wallet uses. A large enough quantum computer running
[Shor's algorithm](https://en.wikipedia.org/wiki/Shor%27s_algorithm) turns
a published elliptic-curve public key back into its private key. That
computer is, as of this writing, mostly a press release. But the chain is
public and permanent, so every rotation key it ever listed would sit there
waiting for the asteroid. On the day it lands, an attacker needs the
domain and a quantum computer, not the domain and your cold key.

[`did:plc`](https://web.plc.directory/spec/v0.1/did-plc), atproto's other
DID method, is in the same spot. Its rotation keys can only be secp256k1 or
P-256, and they sit in a public audit log.

The fix is old and pleasingly simple. It's called pre-rotation, and I
learned it from [KERI](https://keri.one/). A page doesn't list the next
rotation key's public key. It lists the
[hash](https://en.wikipedia.org/wiki/Cryptographic_hash_function) of that
public key. A hash isn't a public key, and Shor has nothing to work from.
Running a hash backwards is a
[preimage attack](https://en.wikipedia.org/wiki/Preimage_attack), which the
best quantum trick,
[Grover's algorithm](https://en.wikipedia.org/wiki/Grover%27s_algorithm),
only square-roots. SHA-256 under Grover is still 128 bits of "good luck."
The private side of a key nobody has seen can't be derived, by a quantum
computer or anyone else.

A public key is revealed only at the moment its key signs, and the page it
signs commits to the hash of the next one. So every rotation key is now
single-use. One that kept its power after showing its face would hand the
asteroid a target, and defeat the whole point. Use it once, and it's
spent; the chain refuses it forever after.

And the next key is post-quantum from genesis on:
[ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final), the largest
parameter set, because when the margins are being shaved today, I'd rather
start with the biggest one. Its public key is 2,592 bytes and its signature
4,627, which is to say a signature longer than this paragraph. It signs
once in a blue moon, from cold storage. It can afford to be chunky.

So a new FastATP identity's chain contains no ECDSA rotation signature at
all, and publishes no rotation public key until the day one is used, and
used up.

## A lock you can swap

That brings back the lattice news. If post-quantum math can be unknown
unknowns, picking the right algorithm matters less than being able to
change it. Cryptographers call this
[crypto agility](https://en.wikipedia.org/wiki/Cryptographic_agility).

Here's how a chain reads. The genesis page shows a
[multihash](https://multiformats.io/multihash/) of the first rotation
key's *public* key, and does not show the rotation public key at all. When
that public key is finally used, a new page is added, and it shows three
things: the used public key as a
[`did:key`](https://w3c-ccg.github.io/did-key-spec/), a signature made
with its private key, and the hash of the next public key, still hidden.
Checking the page is two questions. Does this `did:key` verify the
signature? And does this `did:key` hash to what the page before promised?
The private key never shows up anywhere, and neither does the seed it
comes from, which sits in your favorite out-of-band password manager.

A public key is meant to be seen, so why hide it behind a hash at all?
Because ML-DSA might turn out not to be post-quantum safe after all, and
if it isn't, a public key in plain sight is exactly what an attacker would
work backwards from. Hashed, nobody sees even that until the day it signs,
and by then it's spent.

The `did:key` starts with a
[multicodec](https://github.com/multiformats/multicodec/blob/master/table.csv)
tag naming the key's algorithm, and the multihash starts with a tag naming
the hash's. So the hash commits to the key's algorithm before anyone can
read it, and names its own in plain sight. Either can change without a new
format, and one page can even list keys from different families, such as
an ML-DSA key and a key on entirely different math, like the hash-based
[SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final), side by side, so you
rotate with whichever still stands. FastATP ships ML-DSA alone today; the
second family arrives with the Rust core, with no format change.

In the code, one place per language names the algorithms, marked
`Replace here`. Retire one, and loading or verifying its keys warns you,
names the successor, and tells you to rotate. We'll likely know which math
will stand before a computer that breaks it easily exists. Hopefully. One
place to change it and a deprecation warning to rotate over is fine. All we
can do is try, given our present knowledge.

## The part I can't fix (or am waiting to fix)

The commits stay ECDSA. Every record in a FastATP repo is signed the way
atproto readers verify, because the bottom line is I want adoption, and
atproto has it, even if much of it is adoption in traditional form, with
OAuth on top of central servers holding your pen. If I were building only
for machines, I'd run atproto on my own post-quantum algorithm, and then no
atproto reader could read a single record of mine. So on this path I rely on
atproto, and wait for it to move commit signing to post-quantum.

That leaves a potential window of bad in the future. If atproto is still
on ECDSA and a sufficient quantum computer exists, an attacker could forge
my commits, impersonating me. They still couldn't take the identity,
because taking it means signing a chain page, and that takes the cold key
nobody has seen. I can rotate the signing key daily, or by the minute, to
make the impersonation expensive, and recover from whatever it did. And
when atproto picks its post-quantum algorithm, FastATP swaps in one place,
and each repo needs one new key published and one new commit, because a
commit signs the tree's root and the root covers every record.

How easy or hard it will be for traditional atproto to change its signing
algorithm, I have no idea. I can't fix the whole world. I can make sure my
corner of it moves the day the world does.

## The price of leading

0.4.0 refuses chains in the old format. If you minted a twin before it,
mint a new identity on 0.4.0 and move to it. Migrating is yours to do;
migrate, don't fork FastATP to keep the old format alive. And yes, the
Rust core picked up a new primitive crate for this. I want to be leading,
not following, and leading takes leading dependencies.

`did:web` gets a memory. The cold key becomes a key nobody has seen. And
the lock on the whole thing can be swapped when the locksmiths finally
agree. That's not a guarantee against an asteroid. It's a house you can
move out of before it lands.
