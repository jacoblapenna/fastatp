# 0009: The builder chooses the algorithm that signs records

- Date: 2026-12-06
- Status: accepted
- Tenets served: no trusted third party (1); symmetric peers (3); no shared
  secrets, ever (7)
- Amends: ADR 0004, "What stays on ECDSA, and why: Commits"

## Problem

A commit is signed with secp256k1 or P-256, because those are the two
algorithms atproto verifies. ADR 0004 moved the rotation key to ML-DSA-87
and left commits on ECDSA: FastATP adopts atproto's wire format to be read
by atproto, and atproto has not picked a post-quantum algorithm.

That is the right default and the wrong ceiling. A builder whose peers
only ever talk to each other (an internal application, a fleet of devices)
gets nothing from being readable by atproto, and may want every record
post-quantum signed today. The core already implements ML-DSA-87. What is
missing is permission to sign records with it, and a rule for what a peer
that receives such a record does.

FastATP offers it now and does not wait for atproto. The cost is the
builder's and it is stated plainly: a repo signed this way is not on
atproto.

## Decisions

### 1. The pen's algorithm is the builder's choice, from the core's menu

A peer has one pen, and its algorithm is set when the pen is minted or
given. The menu is the algorithms the Rust core implements: atproto's two
curves, and ML-DSA-87. A builder chooses from it and never adds to it: no
builder-supplied primitive, and no algorithm the core does not carry.

The default does not change. A builder who chooses nothing mints a
secp256k1 pen, and every byte that peer writes is what it wrote before
this decision.

The post-quantum choice is named once per language, beside the other two
algorithm names in the seam (ADR 0004, decision 4):
`POST_QUANTUM_SIGNING_ALGORITHM`, marked `Replace here to change the
post-quantum record-signing algorithm.`

### 2. On the wire: the same commit, a different signature

Nothing about the commit's shape changes. It is still version 3, with the
same fields, and `sig` is still a byte string over the DAG-CBOR of the
commit without `sig`. With an ML-DSA-87 pen:

- `sig` is the 4627-byte ML-DSA-87 signature, where an ECDSA pen writes 64
  bytes;
- it is made with the FIPS 204 context string `fastatp/commit`. The
  rotation key signs with `fastatp/continuity`, so a signature made in one
  role can never be replayed in the other, even by an operator who uses
  one key for both;
- the DID document names the key where it names any signing key: the
  `#atproto` verification method, type `Multikey`, whose
  `publicKeyMultibase` carries the `mldsa-87-pub` multicodec (0x1212) and
  the 2592-byte key.

The fragment stays `#atproto` because the fragment names the key's job
(it signs this repo) and the multicodec names its algorithm. That is what
Multikey is for, and it is the form atproto would most likely use itself
if it adopted a new algorithm.

`# FASTATP-CONFLICT:` marks the two places this leaves atproto: where a
commit is signed, and where the document's key is written.

### 3. What an atproto reader sees

It refuses the repo, at the document. The reference implementation reads
the `#atproto` Multikey, finds a multicodec it has no plugin for, and
fails with "Unsupported key type" before any signature is looked at. A
reader that got past that would find a `sig` of the wrong length.

So the failure is closed and early: an atproto reader never half-accepts
such a repo, and never mistakes it for a broken ECDSA one.

### 4. Which algorithms a peer accepts is its own setting

A peer that verifies has a set of record-signing algorithms it accepts.
The default is atproto's two curves, whatever the peer's own pen is.

- A key of an algorithm outside the set is never tried. If a DID's
  document offers no signing key of an accepted algorithm, the record is
  refused with an error that names the algorithm and says the peer has
  not chosen to accept it.
- To a follower's `on_refusal` handler (ADR 0006, decision 3) this is a
  kind of its own, `"algorithm-not-accepted"`, and its default is
  `"ignore"`. The error the handler is given is its own type too
  (`AlgorithmNotAccepted`) and names the algorithm. This record first
  left it a `"bad-event"` and the question to the audit of hooks; the
  maintainer settled it before either shipped (2026-12-07): `"bad-event"`
  is for what the library cannot tell apart, and this it can. It is the
  kind when a document offers no signing key of an accepted algorithm,
  as the item above says, and then every commit from that producer is
  refused the same way, so it is worth knowing about by name. A handler
  registered for `"bad-event"` is not asked about it: the new kind is
  not carried over to old handlers. Nothing in a release is lost by
  that, since no peer could sign this way, and no handler could be given
  this error, before the release that adds the kind.
- The set can be widened (atproto's curves and ML-DSA-87) or replaced (a
  peer that accepts ML-DSA-87 only, and so refuses every ECDSA signature,
  atproto's included).

This is a setting and not a handler. A handler decides policy for one
event after the library has checked it (ADR 0006, decision 1); which
algorithms count as a signature at all is part of the check. So it is
fixed when the peer is built, it is the same for every record, and
nothing can widen it for one event.

Two peers that both choose ML-DSA-87 and both accept it follow each other
and verify each other's records. A default peer refuses both.

### 5. What stays ECDSA

- **`did:key` identities.** A DID is at most 2048 characters, and an
  ML-DSA-87 `did:key` is about 3,600. So an ML-DSA-87 pen needs a
  `did:web` identity; minting one with no domain is an error that says
  so. Ephemeral peers, delegated keys and browser pens are `did:key`s and
  stay ECDSA. A peer that accepts ML-DSA-87 only therefore refuses them,
  which is the consistent answer: under a post-quantum root, an ECDSA
  delegate would be the weak door (ADR 0004 argued the mirror image).
- **Pens in hardware.** The Rust `HardwareSigner` is typed to ECDSA and
  stays so within 0.4, so in Rust an ML-DSA-87 pen is a software key.
  Python's `Signer` is a protocol, not a type: a signer whose public key
  is ML-DSA-87 must sign under the commit context, and what it returns
  is verified against its public key like any other signature. A
  post-quantum device seam for Rust is a later decision, when there is a
  device to design it against.
- **PLC.** `did:plc` operations are the PLC directory's format.

### 6. Changing algorithm is a rotation

Moving a `did:web` identity from an ECDSA pen to an ML-DSA-87 pen, or
back, is an ordinary signing-key rotation: a new page of the continuity
chain names the new key, and the next commit is signed with it. One
commit re-vouches for the whole repo (ADR 0004). Followers that do not
accept the new algorithm refuse the repo from that commit on.

## What this amends in ADR 0004

ADR 0004 says commits stay ECDSA and rejects a second, ML-DSA signature
on every commit. Both still hold for the default peer, and the rejected
design stays rejected: this is not a second signature and not a second
format. It is one signature, in the one `sig` field, with an algorithm
the builder chose. The reasoning there about the overlap window (a
quantum attacker can impersonate an ECDSA peer but cannot take its
identity) is unchanged for peers that stay on the default. A builder who
does not want to live in that window now has a way out of it.

## Why not the alternatives

- **Wait for atproto.** Then the library's strongest signature is decided
  by a project with different users and a different schedule. Builders
  who need it now would fork.
- **A second fragment** (say `#fastatp`) **beside an ECDSA `#atproto`.**
  That is two signing keys and two signatures, the design ADR 0004
  rejected, and it leaves an ECDSA key that vouches for the repo.
- **A second fragment and no `#atproto`.** An atproto reader would see a
  document with no signing key, which reads as a mistake. An unknown
  algorithm in the known place reads as what it is.
- **Accept whatever algorithm the document names.** Then the weakest
  algorithm the core carries decides every peer's security, and adding
  one to the menu would change what existing peers accept without their
  builders choosing it.
- **A handler that picks the algorithm per record.** A peer has one pen.
  Followers verify against the document's current key, so a repo that
  mixed algorithms commit by commit would need a key per algorithm in the
  document, which is the second-signature design again.

## Consequences

- A post-quantum repo costs bytes: 4.6 kB of signature on every commit,
  so on every firehose frame and every record proof, and a 3.5 kB key in
  the DID document. Hashes and record bytes are unchanged.
- New public names, all additive, in Python and in the `fastatp` crate:
  the post-quantum algorithm's name, the accepted-algorithms setting on
  whatever verifies (a peer, a mirror, a proof check, a peer app), the
  any-algorithm forms of the pen, and the `AlgorithmNotAccepted` error.
- In `identity.json` the pen's algorithm is recorded in the field that
  recorded its curve, `curve`, under the algorithm's name. A library from
  before this decision refuses such a file by that name instead of
  misreading the key.
- In the `fastatp` crate a pen has one set of accessors, and each
  answers for every pen: `public_key` gives a key of any algorithm,
  `algorithm` names it, and `sign` gives the signature a commit carries.
  This record first kept a second, ECDSA-typed set beside them
  (`public_key`, `curve`, `sign`) that panicked or failed on an
  ML-DSA-87 pen, on the belief that the first set was published and
  could not change within 0.4. It was not: no release of the crate had
  a pen in it. The maintainer had the two folded into one before the
  release that first carries them (2026-12-07), which breaks nobody. A
  caller who needs an ECDSA key asks the key for one and is answered
  with none when it is not, never with a panic.
- In Python, `decode_multikey` and `decode_did_key` read a key of any
  algorithm from 0.4.5, as the same names do in the `fastatp` crate. They
  were released in 0.4.0 refusing every key but an ECDSA one, so this
  changes what a released name does, in a patch release, which the
  changelog's own rule says a patch never does. The maintainer decided it
  (2026-12-07), having heard the case for keeping the names strict and
  deprecated until a 0.5.0: the names were three days old, the library
  had no known users, and the alternative left one name meaning opposite
  things in the two languages for as long as 0.4 lasts. What keeps it
  safe is that the refusal did not go away, it got a name:
  `decode_ecdsa_multikey` and `decode_ecdsa_did_key` refuse what the
  earlier functions refused, every place in the library that decision 5
  keeps on ECDSA reads through them, and a test holds that. The
  `any_`-prefixed names stay as deprecated aliases.
- The algorithm seam test still holds: outside the seam, code asks for
  "the post-quantum signing algorithm" or "the algorithms atproto
  accepts" by those names.
- The tutorials are untouched: they run the default.
