# 0004: Post-quantum rotation, and algorithms that can be swapped

- Date: 2026-12-04
- Status: accepted
- Tenets served: no trusted third party (1); symmetric peers (3); no shared
  secrets, ever (7)

## Problem

A did:web identity in FastATP has two keys and a name:

- the **signing key**, which signs every commit and sits in `did.json` as
  `#atproto`, where atproto readers verify it;
- the **rotation key**, kept cold, whose only job is signing a new page of
  the identity's continuity chain (to replace a lost or stolen signing
  key);
- the **twin**, `did:web:<domain>:<slug>`, whose slug is a hash of the
  chain's first page, so whoever takes the domain still can't rewrite the
  identity's history without the rotation key.

The continuity chain is not part of the repo. It is a separate file,
`/<slug>/chain.json`, served beside `did.json`: an append-only list of
every DID document the identity has had. Each entry is a **page**: the
first is the genesis, and every later one is signed by a rotation key. The
repo records what the signing key wrote; the chain records which signing
key is the identity's.

Both keys are ECDSA (secp256k1 or P-256). The twin's slug is a hash, which a
quantum computer does not weaken. A large enough quantum computer works
out an ECDSA private key from its public key, and the chain publishes its
rotation keys as public `did:key`s in every page. Today, taking an
identity over needs the domain *and* the rotation key. Once such a
computer exists, an attacker needs only the domain and the computer, in
two ways:

- **Takeover.** The attacker derives the current rotation key from its
  published public key, signs a new page naming a signing key of their
  own, and serves the longer chain from the domain.
- **A second history.** The attacker derives any rotation key that has
  ever signed a page, signs a *different* version of that page, and
  serves a chain that branches from there. A peer that pinned the real
  chain notices the mismatch. A peer meeting the identity for the first
  time can't tell which history is real.

Two things are not at stake. Hashes (SHA-256, the slug, CIDs) keep about
128 bits of strength against a quantum computer. And signatures can't be
collected now and forged later the way encrypted traffic can be recorded
now and read later; the risk to a signature starts when the computer
exists.

The replacement algorithms are young. In November 2026, four papers
showed a quantum attack on the structured-lattice problems under ML-DSA
and ML-KEM. It is far slower than known attacks at the sizes in use, but
it lowered long-term confidence in them. So whatever FastATP adopts must
be replaceable without a new format.

## Decisions

### 1. The chain commits to the hash of the next rotation key, never the key

A page no longer lists rotation public keys. It lists **hashes** of the
keys allowed to sign the next page (`nextRotationKeyHashes`). A hash
reveals nothing a quantum computer can use, so a rotation key nobody has
seen can't be derived. It is revealed only when it signs, and the page it
signs commits to the hashes of the keys after it.

Each hash is a base58btc multihash (SHA-256 today) computed over the
key's *public* key with its multicodec tag in front, which is the byte
string a `did:key` encodes. The hash is not the `did:key`: it is computed
from it, and the `did:key` itself appears only when the key signs. The
multihash's own prefix names the hash algorithm, and the multicodec tag
inside the hashed bytes names the key algorithm, so the hash commits to
the key's algorithm before anyone can read it. Either can change later
without a format change. Until one does, an entry that is not a SHA-256
multihash in base58btc is refused, when a page is built and when a chain is
verified: a `did:key` listed where its hash belongs would leave a page no
key could ever match.

The list keeps its meaning from today: an operator may hold more than one
cold key, and any key listed on a page can sign the next one. A page's
list replaces the previous page's list entirely.

Because each hash commits to its key's algorithm, one list can mix
families. An
operator can hold an ML-DSA key and a key on different math side by side,
and rotate with whichever still stands. The verifier asks only whether one
of the listed keys signed the page. A listed key that has never signed
stays hidden, so it can be listed again on the next page; only a key that
has signed is spent (decision 2).

The **genesis** carries the list and no signature, as now. The slug is
derived from it as now (the did:webvh-style placeholder hash), so the twin
commits to the first rotation keys without revealing them.

### 2. A page reveals the key that signs it, and that key is spent

Every page after the genesis carries three things:

- `document`: the identity's new DID document (its signing key, aliases
  and `nextRotationKeyHashes`);
- `rotationKey`: the rotation key that signs this page, as a `did:key`;
- `signature`: that key's signature over the canonical DAG-CBOR of
  `{"document": ..., "prev": <CID of the previous page's document>}`.

`prev` ties each page to the exact page before it.

A verifier walks the chain cold from the genesis. For each page it checks:

- the twin id is unchanged, and the page carries a revealed key and a
  signature;
- the revealed key's hash is in the previous page's list, and the key has
  not signed before;
- the signature verifies, under the context in decision 3;
- the page lists at least one next key, every entry is a rotation-key
  hash, and no key revealed so far appears in it.

So a rotation key is **single-use**. A key that kept its authority after
being revealed would be exposed to exactly the attack this ADR closes. Any
failure refuses the whole chain (fail closed), as today.

Rotation day therefore looks like this: take the cold key out, sign the
page, and put a newly minted cold key (or its hash, computed off the box)
into the same page.

### 3. The rotation key is ML-DSA-87 from the genesis on

New identities mint their rotation keys as ML-DSA-87 (FIPS 204, the
largest parameter set). With the first one hidden behind its hash in the
genesis, a new identity's chain holds no ECDSA rotation signature anywhere.
That leaves no page from which a quantum attacker could start a second
history.

- **Encoding.** Public keys are `did:key`s with multicodec `mldsa-87-pub`
  (`0x1212`). Private keys are kept as their raw 32-byte seeds, never
  encoded for the wire, so FastATP has no use for the table's
  `mldsa-87-priv-seed` code. `mldsa-87-pub` is in the multiformats
  project's multicodec table, the
  registry `did:key` draws on, with the same `draft` status as the
  `secp256k1-pub` and `p256-pub` codes atproto already uses. atproto itself
  allows only those two curves for its keys, but it never reads the chain,
  so no `FASTATP-CONFLICT` mark is needed.
- **Signatures** are pure ML-DSA with the context string
  `fastatp/continuity`, so a rotation signature can never be mistaken for
  any other signature the same key could make.
- **Sizes.** A revealed public key is 2,592 bytes and a signature 4,627.
  A page that rotates is about 10 KB, written a handful of times in an
  identity's life and fetched when a peer first resolves it. What the
  operator keeps cold is still 32 bytes.
- **Libraries.** Python gets ML-DSA from `cryptography`, already a
  dependency. Rust (`fastatp-core`, and `fastatp-wasm` for recovery in the
  browser) adds the RustCrypto `ml-dsa` crate, from the family `k256` and
  `p256` already come from.

  A new Rust primitive is in line with where FastATP is going, and that is
  the main reason it is acceptable. Signing and verification are moving
  into the Rust core, where RustCrypto is the primitive layer. In Python,
  `cryptography` will remain only for its key objects, which the public
  API takes and returns and converts to Rust at the call. The browser
  already signs and verifies chains in Rust, through `fastatp-wasm`, so
  it needs ML-DSA there in any case.

**One family ships now; the format takes more.** Decision 1 lets a
genesis list hidden keys from two families, ML-DSA plus hash-based
SLH-DSA, and an identity holding both would survive a break of either.
This release ships ML-DSA-87 alone, because the Python API's key objects
come from `cryptography`, which has ML-DSA but not SLH-DSA. A second family
arrives as a new algorithm in the one place (decision 4) once signing runs
in the Rust core, with no format change and no re-minted identity. Until
then, the bet is that it will be clear which math stands well before a
computer that breaks it exists.

### 4. Every algorithm is named in one place and can be retired

The signing algorithm atproto requires and the rotation algorithm FastATP
chooses are each named once per language: `SIGNING_ALGORITHM` and
`ROTATION_ALGORITHM` in `fastatp/crypto.py` and in `fastatp-core`'s
`crypto.rs`. They are marked `Replace here when atproto moves to
post-quantum signing.` and `Replace here to change the rotation-key
algorithm.` Nothing else in the package or the Rust crates names a curve,
and a test in each language fails if one does, except:

- the browser's WebCrypto signing key, which is P-256 because that is the
  one curve both atproto allows and WebCrypto offers as a non-extractable
  key (WebCrypto has no secp256k1). It moves with the signing algorithm
  once WebCrypto offers whatever atproto picks next;
- the reader for 2019-style verification methods
  (`EcdsaSecp256k1VerificationKey2019`, `EcdsaSecp256r1VerificationKey2019`)
  in `did/document.py`. These older DID documents name the curve in the
  method's type instead of tagging the key bytes. FastATP reads them for
  compatibility and never writes them, so the list is fixed history, not
  a choice that will change;
- `identity.json` files written before the curve was recorded, which were
  all k256. Loading one stays k256 whatever the signing algorithm becomes.

An algorithm can be marked **deprecated** in the `DEPRECATED` table in the
Rust core. That table is the single source; Python asks it. In Python,
generating, loading, decoding or verifying a key that uses it raises a
`DeprecationWarning` that names its successor and says to rotate; a
browser pen's knock that verifies counts as a verifying. Rust has no
warning channel, so callers ask `Algorithm::deprecated_successor`.
Retiring the rotation algorithm then takes two steps:

1. Ship the new algorithm and deprecate the old one.
2. Each operator, at their next rotation, commits to a key of the new
   algorithm.

No identity is re-minted and no format changes. Retiring the signing
algorithm waits on atproto, but it is the same one-place change.

### 5. Old twins are refused

A chain whose pages carry a non-empty `rotationKeys` is the old format
(0.4.0 pages keep the field, always empty, so `did.json` keeps its shape). A 0.4.0
verifier refuses it, with an error that says the identity has to move to
a new one minted on 0.4.0.

Moving is left to each operator. Operators should migrate to a new
identity, not stay on the old format by forking FastATP. FastATP doesn't
prescribe how: no operator besides the maintainer is known to exist, so
there is nobody to design a procedure for yet. If someone asks, a
migration procedure gets its own decision.

## What 0.4.0 fixes, and what it can't

This ADR ships as one pull request and the 0.4.0 release.

**Fixed, for every identity minted on 0.4.0 or later:**

- **Takeover by deriving the rotation key.** No rotation key is public
  until it signs, and once it signs it is spent (decisions 1 and 2).
- **A second history branching from an ECDSA page.** A new chain contains
  no ECDSA rotation signature at all (decision 3).
- **Being locked to one algorithm.** The format names every algorithm,
  can mix families, and retiring one is a release plus a rotation
  (decisions 1 and 4).

**Not fixable here:**

- **Identities minted before 0.4.0.** Their chains published ECDSA
  rotation keys, and every page those keys signed stays a branch point
  for an attacker with a quantum computer. 0.4.0 refuses these chains
  (decision 5). The remedy is migrating to a new identity, which is left
  to each operator, not a patch to the old one.
- **A second history after the rotation algorithm itself breaks.** If
  ML-DSA falls, every page that a now-revealed ML-DSA key signed can be
  re-signed differently. Deprecating ML-DSA and rotating onto another
  family protects pages written after the switch, but not pages already
  written. A peer that pinned the chain still notices. A first-contact
  peer can't tell, unless something outside the identity vouches for the
  real chain, such as witnesses. Witnesses are rejected (tenet 1), so this
  stays a limit. The attacker still needs the domain, or another way to
  serve the forged chain to that peer.
- **Impersonation while atproto signs with ECDSA.** Commits stay ECDSA
  (next section).
- **Standalone `did:key` peers.** They have no chain to protect (next
  section).
- **The WireGuard private channel.** Its key exchange is elliptic-curve,
  and unlike a signature, traffic recorded today can be read later. A
  post-quantum preshared key (Rosenpass or similar) is the transport's
  fix, outside the identity core.
  *[ADR 0018](0018-post-quantum-private-repos-use-tls.md) chose TLS 1.3
  inside the tunnel instead of a preshared key.*

## What stays on ECDSA, and why

### Commits

*Amended by [ADR 0009](0009-the-builder-chooses-the-record-signing-algorithm.md):
this is the default, and a builder may choose an ML-DSA-87 signing key
in its place. Nothing below changes for a peer that chooses nothing.*

Commits stay signed by the ECDSA signing key. That is the signature
atproto readers verify, and FastATP adopts atproto's wire format to be
read by atproto.

A second, ML-DSA signature on every commit, required by FastATP peers, was
considered and rejected. It only protects one overlap window, if that
window ever opens: atproto is still on ECDSA, and a computer that breaks
ECDSA already exists. Inside that window:

- **A quantum attacker can impersonate a FastATP peer.** They derive the
  signing key from `did.json` and sign commits that verify against the
  real document. They don't need the domain, only a way to deliver the
  records, because a record's signature, not where it came from, is what
  atproto trusts.
- **They can't take the identity over.** Rotating needs the post-quantum
  rotation key, hidden behind its hash, so a FastATP peer stays
  recoverable even if the window is missed.
- **The operator can make impersonation costly.** Rotate the signing key
  daily, or by the minute, so each derived key is worth little.
- **The window closes cheaply.** When atproto picks a post-quantum
  algorithm, each repo publishes the new key and signs one new commit. A
  commit signs the root of the repo's tree, which covers every record, so
  one signature re-vouches for the whole repo.

A second signature now would cost a second format that only FastATP peers
read, for a window that may never open. Decision 4 makes the eventual
switch one place.

### `did:key`s

A `did:key` is its public key, so it can't rotate. Both kinds in FastATP
stay pre-quantum:

- **Standalone `did:key` peers** (`Identity.bootstrap()` with no domain)
  promise no continuity. They are documented as ephemeral, and losing one
  to a quantum attacker is the same as losing it any other way: mint a
  new one. Anything meant to last gets a did:web and a twin.
- **Delegated `did:key`s** (keys a did:web root vouches for through a
  delegation record) add no exposure beyond the window above. A delegation
  is trusted because the root's commit is signed, and that signature is
  ECDSA. Someone who can forge the root's commits can forge delegations
  without touching the delegated key. A post-quantum delegated key under
  an ECDSA root would be a strong door in a weak wall. The root keeps its
  remedy: rotate its signing key, and delete or reissue delegations.
- **Platforms.** Of atproto's two curves, browser WebCrypto and TPMs
  offer only P-256, and neither offers a post-quantum signature as a
  non-extractable key today. Requiring post-quantum delegated keys would
  shut out browsers and hardware keys.
- **Nothing to migrate.** When multicodec, the platforms, and atproto gain
  post-quantum key types, a post-quantum `did:key` is simply a new
  `did:key`.

## Why not the alternatives

- **Post-quantum rotation keys without pre-rotation.** Publishing an
  ML-DSA public key protects only as long as ML-DSA holds. A hidden key
  can't be attacked whatever its math, so pre-rotation also guards
  against the lattice doubts.
- **Pre-rotation with ECDSA keys.** The hidden key is safe, but once it
  signs, its public key is out, and any page an ECDSA key ever signed can
  be re-signed differently later. Post-quantum from the genesis leaves no
  such page.
- **Two families now, through a second Python primitive library.** It
  would buy break-resistance today at the cost of a dependency that the
  move to the Rust core would then retire. The format is ready, so the
  second family waits for the Rust core instead.
- **A reusable rotation key** (a page may re-commit to the key that
  signed it). It rests the whole chain on one algorithm's strength from
  the moment of first use, and defeats the point of hiding it.
- **Witnesses or a registry to detect forked chains** (KERI's answer).
  That puts a third party on the identity path (tenet 1). Post-quantum
  signatures, from the genesis on, leave no fork point to detect.
- **A new DID method.** did:web plus the twin already gives self-certifying
  continuity, and atproto readers only understand did:web and did:plc.

## Consequences and limits

- **Breaking, released as 0.4.0.**
  - The genesis and page formats change, so every existing twin is
    refused.
  - `Identity.rotate()` now takes the rotation key being spent and
    `next_rotation_keys`: the next keys as `did:key`s or their hashes.
  - `Identity.bootstrap()` and `adopt_web()` take `next_rotation_keys`
    (was `rotation_public_keys`). Given them, they return no rotation key:
    the operator holds it. Without them, they mint one and return it once,
    an ML-DSA-87 key kept as its 32-byte seed, instead of an ECDSA key.
- **Each rotation mints the next cold key.** The operator stores a new
  secret every time they rotate.
- **Recovery in the browser** ([ADR 0001](0001-browser-pen-seam.md),
  decision 5) changes the same way.
  - `rotate_pen` signs with the ML-DSA seed.
  - It returns a `RotationBundle` (the longer chain and the next secret)
    instead of the chain alone, and the app shows the new secret, because
    the one just used is spent.
  - The secret is still 64 hex characters (a 32-byte seed); how an app
    presents it stays the app's choice.
- **Size.** Chains are larger (about 10 KB per rotation) and slower to
  verify than ECDSA chains. Both are negligible next to a repo, and
  rotation is rare.
- **No atproto vector covers the chain.** It is FastATP-only, as it
  already was. FastATP's own fixtures pin the format, and a cross-language
  test holds Python and Rust to the same bytes.
- **What atproto sees is unchanged.** The pretty `did.json`, the signing
  key and every commit are byte-for-byte what they were.
- **What stays open** is listed under "What 0.4.0 fixes, and what it
  can't".
