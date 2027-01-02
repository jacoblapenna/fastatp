# Hosted sovereign peers — design note

This note describes how FastATP hosts sovereign peers for users who will not
run their own infrastructure. It covers the Rust workspace + WASM packaging,
presence-based pen delegation, the browser admission gate, and shelf intake
with an anti-registry rule. It builds on FastATP's core machinery: push
intake, the doorman, grant-by-public-key, private channels, and did:web
continuity.

## Problem

An average user will not register a domain, host a DID document, run a peer,
or manage a raw signing key. Every mainstream answer to that (Bluesky's PDS
included) collapses into custody: a server holds the signing key and signs on
the user's behalf, so a password/token over the wire *is* the user. The goal:
full sovereignty — no secret, plaintext or ciphertext, ever crossing the wire —
with a UX of "tap Face ID / scan a QR."

Call the people who will never run a server **hosted users**, as against
self-hosters. FastATP exists because its author hates shared secrets and
the authentication built on them, and still wants privacy; atproto today has
no privacy without shared secrets, and this design is the answer. It has to
work for hosted users and home-lab nerds alike, or it is a toy. Letting
hosted users in is one chain of consequences, and most of this document
follows from it:

1. A hosted user's peer runs in a browser, because a browser is what they
   have.
2. A browser cannot listen on a socket or join a WireGuard tunnel, so it
   cannot serve its own repo. Someone else must host that repo: the app's peer.
3. A host serving repos for pens it does not carry is a new thing. It must
   admit the pen that writes a repo without holding it (owner pull), admit
   a browser with no tunnel identity (the knock), let a lost pen be replaced
   from paper (recovery on the page), and never be able to forge what it
   hosts (every reader verifies).
4. Everything a host can see is the price of step 2. The builder decides how
   much of that price their product needs to charge.

Scale follows the same chain. A single peer hosting a few repos keeps the
doorman's address-to-identity map as an in-memory walk and one WireGuard
interface, and that is right at that size. A host serving millions runs
several instances, each with its own WireGuard interface (a kernel handles
thousands of peers, not millions, and two instances on one interface would
take each other's readers off), and keeps the commit lock for each repo
and a cache of "this address is this DID, granted in this repo" in its own
database, updated as repo owners write and delete capabilities in the repos
it hosts. The cache is for speed, not authority: it points the doorman at a
repo, and the doorman still admits by the capability currently in that
repo. That is what bringing your own database is for, and it is planned,
not shipped: FastATP knows where the walk stops scaling and says so in the
code rather than pretending otherwise. At that scale the mass of users
arrives through the browser knock anyway, which needs no global map.

## The separation that makes it possible

A "login system" fuses three things FastATP keeps apart:

1. **The pen** — the private signing key. The only true secret. FastATP
   has no call that sends it anywhere, backs it up or migrates it to
   another machine, and it recommends the architecture where the pen
   cannot leave even if asked: a hardware key. Not every machine has one.
   A bare Raspberry Pi and other IoT boards, many laptops, and most cloud
   instances have no key storage of their own, and a cloud instance cannot
   take a YubiKey, so FastATP also ships a software pen, and it is the
   quickstart and today's default for a native peer. (A browser pen is
   different: a non-extractable WebCrypto key, which the browser will not
   export; see below.) A native software pen works like any other
   secret on disk (an `.env` file, say): it is a key in the process and a
   file on the machine, so an administrator of that machine can read it
   out, with `crypto.private_key_bytes` or by copying the file, and file
   permissions are theirs to set. Whether that is a feature (a backup) or
   an exposure is the builder's call; it is the operator's own act on
   their machine, never a path FastATP offers.
   The hardware form, recommended wherever the machine has it, is a
   key minted inside a TPM, a secure element or a YubiKey, which signs on
   request and never shows its bytes (see
   [Hardware-held pens](#hardware-held-pens)). A pen that is lost is
   replaced, never restored (see
   [Moving a peer to new metal](#moving-a-peer-to-new-metal)).
2. **The phone book entry** — the DID document. Public. Hosting it grants no
   power: under the twin/chain, a host cannot forge a rotation; it
   can only go stale or dark (availability, not impersonation).
3. **The mailbox** — the repo. Signed, content-addressed. Hosting it is
   commodity work: a host cannot alter or forge records, only withhold them.

Items 2 and 3 are public/self-verifying, so the *builder* hosts them for
everyone. Only item 1 needs a per-user answer, and the answer is: many pens,
not one.

## Multi-pen identity (no key ever crosses the wire)

Rejected alternative, recorded for honesty: a single durable pen wrapped under
passkey-PRF secrets and stored server-side (Bitwarden-style). It works and
gives zero-device recovery, but the wrapped-blob archive is a correlated
failure surface — one wrapping/PRF zero-day compromises every user, and
ciphertext at rest is harvest-now-decrypt-later fodder. That is the "whose
compromise is everyone's compromise" shape one layer down. Dropped.

Chosen model:

- **Each device mints its own pen**, locally, non-extractable (WebCrypto
  `extractable: false`; browser peers default to **p256** since WebCrypto has
  no secp256k1). FastATP has no call that takes the pen off the device,
  and the browser itself refuses to export it.
- **Device pens are bound by delegation records** (`com.fastatp.auth.delegation`),
  NOT DID-document verification methods and NOT the `attestation` record (which
  is a WG channel-location pointer and does not cover pen binding). The durable
  DID's genesis pen delegates device pen #1; any live pen delegates pen N+1.
  Delegation proofs do NOT travel with record proofs: a pen is valid iff its
  delegation chain is **present right now** in the delegator's repo — absence
  IS revocation, fail closed — and counterparty visibility is composed by the
  builder via repo visibility, e.g. nested pens with a public delegation repo.
  - Enrollment never touches the DID doc or the rotation chain → the paper
    root stays offline for the entire device lifecycle.
  - The device constellation is **private by default** — disclosed
    per-counterparty when a pen signs at them, never published in the doc.
- **Enrollment ceremony**: new device shows its public key (`pen_did`) as a
  QR; an existing device scans and writes the delegation record. Public key
  one way, record presence the other. Same interaction users know from
  passkey cross-device sign-in. The record is in the repo → device history
  is auditable provenance. When the existing device has no camera, the app
  relays the `pen_did` behind a short code and both devices show a hash of
  it as about six words for the user to compare; app code, never package.
- **Pens are never imported.** A key imported into WebCrypto as
  non-extractable passes every check the bindings make, so this is a rule,
  not a mechanism: importing a key puts one pen on two devices. A
  self-hoster brings their DID, not their pen; their browser enrolls as a
  device like any other.
- **Paper root** (rotation keys): 32 random bytes the bundle hands the app
  once, as 64 hex characters, never persisted by the package, never
  networked. The bytes are a post-quantum ML-DSA-87 seed. Until it signs,
  the chain publishes only the hash of its public key; the recovery page it
  signs reveals the public key, never the seed (ADR 0004). How the app shows
  it (a 24-word phrase, a printed QR card) and how many rotation keys it
  mints are app presentation; the bundle takes hex back. The only
  zero-device recovery path, and the backstop that rotates away any pen
  compromise while the DID survives. It is single-use: a recovery spends it
  and the bundle hands the app the next one, to show exactly as the first.
- **Revocation is per-pen**: losing a device severs one capability; the other
  devices are untouched.
  - "Log out everywhere else" = current device signs revocations for all
    other pens. Self-service.
  - "Log out everywhere including here" = full revocation; return requires
    the paper-root ceremony. A deliberate dead-man's switch: nothing
    electronic can resurrect the identity without the paper.

## Recovery ladder

Because pens attest pens laterally, the main/genesis pen matters only at
genesis (case 2) or first contact (case 1); afterward it is not needed for
anything — so "lose the main pen, lose all app data" is false under this
design. The ladder, cheapest rung first:

1. **Any surviving device** → attest a new pen sideways. Nothing was lost.
2. **Paper secret** (case 2) → rotate the DID document to a fresh pen
   (page-append); identity, repo, and relationships survive. On the page:
   a fresh browser mints a pen that is nobody yet; the app passes the typed
   secret to `rotation_did_from_secret` and compares the `did:key` it returns
   with the one it showed at signup, before anything is done with it; `rotate_pen` signs a new page naming the new pen
   and returns the longer chain and the next paper secret (the typed one is
   spent; the app shows the next once, as at signup). The app posts the chain
   to the shelf (a longer
   chain for the same slug; never an edit, never a rollback). The new pen
   pulls the repo as its owner — the host's rule reads the chain head, so
   it needs no record and has signed nothing yet — restores it, verifying
   the head against the *old* pen that signed it, prunes the lost devices'
   delegations, and pushes against the new head. The old pen can neither
   pull nor push. The secret touches wasm memory for one signature and is
   wiped. For case 1, the equivalent lives at the identity's home (PLC
   rotation keys, their own did:web chain).
3. **Builder recovery policy (optional): sub-promotion.** Promoting a device
   pen to identity control inverts the hierarchy — a stolen device could take
   over the identity — so if offered it must be friction-gated: quarantine
   delay + notification to all other enrolled pens, classic
   account-recovery shape. Legitimately app-level policy, never substrate.
4. **Nothing survives** → visible rebirth (new DID, zero history). The
   substrate makes this loud, never silent.

## Moving a peer to new metal

A native peer (a `did:web` identity in a state directory) moves to a new
machine in one of two ways, and neither moves the pen through a FastATP
call.

**The pen is a software key, and the old machine still works.** The
operator copies the whole state directory, as they would copy any
directory, and loads it on the new machine. FastATP is not involved: this
is an administrator's file copy.

**The pen is gone**: a TPM or a secure element that bricked, a machine
that died, a `signing.key` nobody copied. The identity's state is
everything recovery needs, with the rotation key the person keeps off the
machine:

1. Bring `chain.json` and the repo (and `identity.json`, if you have it:
   it is made again from the chain) into a state directory
   on the new machine: `blocks.sqlite` and `blobs.sqlite` with their
   `-wal` files, copied while no peer has them open, or, for a peer whose
   `storage=` keeps its repo elsewhere, that storage, copied or
   reconnected. None of these holds the pen. The repo can hold private
   records all the same (a gated repo's records are not encrypted), so
   move it as carefully as the data in it. Recovery checks every block of
   the repo against the pen the chain names before it changes anything.
   **With no copy of the repo left, the rotation key and `chain.json`
   are enough**: ask for an empty repo by name (`empty_repo_ok=True`,
   `.empty_repo_ok(true)`) and the same identity goes on without its old
   records. Unasked, a missing repo is refused, so a forgotten file is not
   taken for a lost one.
2. Recover with the rotation key: Python
   `Identity.recover(state_dir=, rotation_private_key=, next_rotation_keys=)`,
   Rust `Identity::builder().state_dir(..).recover(&rotation_key, &next)`.
   The new machine mints its own pen, or is handed a hardware one
   (`signer=`, `.signer(..)`); a page naming it is added to the chain,
   signed by the rotation key, and the repo head is re-signed under it.
   If the machine stops between the chain page and the re-signing, the
   next `load` finishes the re-signing. The repo's event numbers (`seq`)
   go on from the time in milliseconds, or a million past the copy's
   when that is more, because a
   follower that saw more than the copy holds would otherwise ask to
   resume from an event the repo does not have, and be refused. A copy put
   back by hand, with its pen, needs the same: call `Repo.restart_seq()`
   (`repo::Repo::restart_seq`) once before serving it.
3. Serve the longer chain where the identity's documents are served. A
   follower that held the old chain checks the new page as it checks any
   rotation, and accepts the new pen without being told.

The rotation key is spent by the recovery, as by any rotation, and the
next rotation keys are named before anything is written: mint and keep the
next one first. A `did:key` cannot be recovered, since its name is its
key; a lost `did:key` is a new identity.

## Two onboarding cases (bring a DID, or mint one here)

First contact is anchored by a "main" DID; per-device pens hang off it. Two
ways a user arrives:

**Case 1 — existing atproto identity ("paste DID here").** The user brings a
DID already hosted elsewhere (their own did:web, or a Bluesky `did:plc`).
First contact is a **delegation record in their existing repo**, not a local
signature: custodially hosted users (all of `bsky.social`) have never held
their own signing key, so the flow is DNS-TXT-shaped — the app supplies a
delegation record naming the app sub-DID's public key; the user posts it
through their own host; the app verifies it as an ordinary record proof
against their DID document. Their auth-to-their-own-host never enters the
substrate. Riders:

- Case 1 inherits the custody trust of the identity's home: a custodial host
  could forge the delegation. Sovereignty is total from the device pens down;
  the root is as sovereign as the user's existing arrangement. Apps should
  disclose this.
- `did:plc` roots require the sanctioned read-only `plc_resolver` plug-in
  — resolution only, never lifecycle writes.

**Case 2 — new DID, minted client-side, shelved by the app** (e.g.
`did:web:my-app.com:user-slug` — note did:web takes the domain unreversed;
reversed domains are NSID convention). Mechanics below ("connection zero").
The backup warning must point at the **paper rotation phrase, not the signing
pen**: pens stay non-extractable everywhere, main included; the phrase is the
single backup artifact.

## Connection zero ("host this repo I give you", never "make me an account")

Signup runs client-side (browser WASM peer) before the builder is involved:

1. Mint paper root → show phrase once. This is mandatory in the v1 reference
   flow: a rotation-less genesis can never append a chain page, so deferring
   the ceremony has no sound mechanism, and an app that skips it owns the
   consequence.
2. Mint first device pen (non-extractable).
3. Build and self-sign the genesis DID document; the twin slug is
   derived from the genesis hash — the identity's *name* is computed
   client-side, not assigned.
4. Create the genesis repo commit locally, signed by the pen.

Then two POSTs to the builder: the chain to its shelf (`DIDServer` with
the shelf intake on), which checks it certifies itself and serves the
document; and the genesis repo CAR to its **repo intake** (`RepoIntake`),
which checks it against the shelved chain head and hosts it gated, with
owner pull by the pen the chain names. At no instant does the builder hold
a secret or sign anything. This is shelf rental, not account creation. The
builder's signup gate (payment, email, rate limit) is its own sovereign
admission policy — edge business logic in the shelf's `shelf_accept` and
the intake's rule, never substrate.

## Runtime shape (all shipped)

- **The pen is a handle.** Every binding takes and returns a WebCrypto
  `CryptoKeyPair` (ECDSA P-256, `extractable: false`) and re-checks it on
  the way in: curve, type, the flag read back from the browser, and that
  the halves are a pair. Private-key bytes never enter wasm or JavaScript
  (the public half is exported to name the pen).
  `generate_pen()` mints one; `pen_did(pair)` names it;
  `connection_zero(domain, pair)` signs up with it;
  `BrowserPeer.create(did, pair)` starts a repo for any DID (a device repo
  is the pen's own `did:key`); `BrowserPeer.restore(car, pair, verify?)`
  rebuilds one from a stored or pulled CAR; with `verify` it checks the
  head against the pen named, and without it only content addressing is
  checked, so a CAR from an untrusted host must be restored with `verify`.
  Either way it never writes a lower rev than the restored head, even when
  the device clock is behind.
- **IMPORTANT — saving a pen is "keep me signed in".** The bindings store
  nothing. A pen lives in memory and is gone with the tab unless the app
  puts the handle in IndexedDB (structured clone keeps it non-extractable)
  and hands it back after a reload. That choice is the "keep me signed in"
  box and should be presented as one: ephemeral by default; a shared-machine
  session enrolled like any device with `expires_at` on its delegation as
  the backstop and deletion on sign-out; signup refusing to make the first
  device on a machine that is not the user's own. App policy, not library
  code.
- Browser peer pushes signed records via **push intake**:
  `Repo.prove()` slice POSTed, `Peer.verify()`d, dispatched.
- The **repo intake** (`RepoIntake`, Rust `server::RepoIntake`, opt-in) is
  where a peer that holds nothing but a pen keeps its repo: it pushes the
  whole repo as a CAR (`POST /push-car?did=`) after it writes. The library
  checks every push, and none of the checks is the builder's to turn off:
  signed by the key the shelved chain head names now (or the key a
  `did:key` is), for the right DID, and newer than what is held, so a
  replayed checkpoint never rolls a repo back. What is held binds only
  while the key that signed it still writes the repo, so after a rotation
  the new pen's first push lands even if a lost pen pushed a checkpoint
  with a rev far ahead. Then the builder's rule (`accept`) says yes or
  no: by default, a DID on this host's shelf and nothing else, since a
  host that keeps any repo posted to it is free storage for strangers. A
  repo is hosted on its first accepted push, frozen and gated with owner
  pull by the chain head's pen, unless the builder chose `public`, which
  hosts in the open for a host whose network is the admission (a fleet's
  private network): then the gate's confidentiality is the network's.
  The host is a landlord: it can drop or
  delay, never forge or misfile undetectably.
- Reads are gated per repo by the **doorman**. Native peers: WireGuard
  cryptokey identity. The tunnel key is not a pen and has no DID: it is an
  X25519 key the machine holds beside its pens, it signs nothing, and the
  only thing that ties it to an identity is a capability record in the
  gated repo saying "this key is this DID". The record always carries the
  key: handed over out of band for a `did:key` peer, read from the DID
  document for a `did:web` peer, once, when the grant is written. A peer
  that rotates its key is a stranger until granted again; nothing follows
  a document on its own. The overlay address is derived from the key, so
  the record cannot lie about where the DID will arrive from
  (`docs/decisions/0002`). Browser peers: TLS + one knock —
  `sign_challenge(pair, nonce, repo_did)` signs a single-use host-issued
  nonce together with the DID of the repo being asked for, as the fixed
  message `fastatp-challenge-v1\n<repo DID>\n<nonce>` (a pen can never be
  handed commit bytes as a "challenge", and a signature for one repo cannot
  be spent on another). The gate resolves pen → DID through the live
  delegation chain and feeds the doorman; the honest weakening stands:
  "absence = every request rejected" rather than "absence = unreachable".
  The knock needs no repo loaded: it is about the repo asked for.
- **Owner pull** (`PeerServer.register(repo, owner_pull=...)`, off by
  default): a host serves a gated repo to its owner with no capability
  record — the pen that writes it, or the identity itself when a device
  speaks for it through a live delegation record in that repo. The owner is
  not a subscriber; a pen reading its own repo back from the host is the
  peer reaching its own storage. The pen still proves itself (WireGuard
  identity, or the browser's signed knock, with `iss` omitted for the pen
  or set to the identity for a device), and the proof must be this repo's
  own — a signature, or a binding or delegation in this repo's records —
  since any hosted repo can write a record naming any DID. Everyone else
  goes through the capability rule.
  The host answers "which pen writes this repo" either from the head commit
  (`True`) or from its own knowledge of the identity's chain head (a rule),
  which is what admits a freshly rotated pen before it has pushed.
- Hosted repos whose pen lives on another peer are **frozen on the host**:
  opened with no pen (`Repo(did, None, ...)`), every commit raises, and the
  only way state changes is a push the host verifies against the owner's
  key and re-hosts (`import_car`, then `await handle.emit_sync()` so subscribers
  see the new head). An `owner_pull` registration requires a frozen repo,
  so a host serving a repo to its pen can never hold a pen for it.

  Be clear about what that does and does not protect. Anyone with write
  access to a repo's storage can write to it: a privileged user on the
  host's disk, the operator of a PDS at Bluesky, a cloud database admin.
  That has always been true, and atproto's answer has always been that
  **authenticity is the consumer's to verify**: every commit is signed by
  the identity's pen, so bytes nobody's pen signed fail at every reader
  that checks (`restore` with a verify key, a mirror, the next push's
  `verify_key`), and a reader that skips the check has trusted the host by
  choice. That is atproto, not FastATP. What FastATP adds is that the same
  rule is enforced *in the host's own code*: a peer without the repo's pen
  cannot commit to it, so there is no code path on the host that produces
  a commit the owner did not sign, and the frozen rule is checked at
  registration rather than left to discipline.
- Multi-device sync: a device reads the user's other repos the same way
  any peer does, admitted by capability record, with the firehose as the
  sync protocol. Its *own* repo it pulls as the owner.
- Pairwise privacy = the isolation pattern: a conversation is
  a dedicated repo whose firehose admits exactly the counterpart.

## Hardware-held pens

The Python side has the same seam the browser does: the pen is a handle,
and where it lives is a deployment property, not an architecture fork.
`fastatp.Signer` is the protocol: a `public_key` and `async def sign(message)
-> bytes`. `fastatp.SoftwareSigner` is the one implementation the package
ships, holding a `cryptography` private key in memory, and it is what every
`signing_key=` argument wraps a bare key in. `Peer(did, signing_key=...)`,
`Repo.create(did, ...)` and `Commit.create(...)` take either, so the same
code runs with a key in RAM or in a chip. The Rust core's `Signer` trait is
the same shape, and the browser's WebCrypto signer is one of its
implementations.

What the package does for every signer, so adapters cannot get it wrong:

- **Normalizes the wire form.** A device hands back whatever it has: DER
  (PKCS#11, most HSMs, `cryptography` itself) or raw `r||s` (a TPM), low-S
  or not. `normalize_signature` turns any of them into atproto's compact
  64-byte low-S form in one place. Devices don't normalize, and every
  atproto verifier rejects high-S, so leaving this to adapters would
  guarantee interop bugs.
- **Verifies before committing.** `sign_with` checks the normalized
  signature against the signer's own public key, so a misbehaving device, a
  wrong key handle or a wrong PIN fails at the write, with the repo
  unchanged, not at a mirror hours later.
- **Never blocks the peer.** `sign` is awaited. A TPM takes tens of
  milliseconds per signature, and a peer that is also serving its firehose
  keeps serving meanwhile. Awaiting is only half of that: a device library
  with a blocking API (`tpm2-pytss`, PKCS#11) stalls the loop for as long as
  it runs, so an adapter over one must offload the call, as the sketch below
  does with `asyncio.to_thread`.

Curves are k256 and p256. TPM 2.0 parts, YubiKey PIV and most secure
elements offer only P-256, so a hardware pen is usually a p256 `did:key`.

### A pen in this machine's TPM

On Linux it is one line more than a pen in software:

<!-- example: tpm_pen -->
```python
from fastatp.identity import Identity
from fastatp.tpm import TpmKey

pen = TpmKey.kept_in("pen.tpm")
me = await Identity.bootstrap(state_dir="state", signer=pen)
```

```rust
use fastatp::crypto::Signer;
use fastatp::identity::Identity;
use fastatp::tpm::TpmKey;

let pen = Signer::hardware(TpmKey::kept_in("pen.tpm")?);
let me = Identity::builder()
    .state_dir("state")
    .signer(pen)
    .bootstrap()
    .await?;
```

The first run makes the key in the chip, and every later one finds it again.
Python's wheel has it already, and in Rust it is the `tpm` feature
(`cargo add fastatp --features tpm`). Neither adds a C library.

- **Nobody can copy the key**, not even the machine's administrator.
  `pen.tpm` holds it encrypted by the chip that made it, and no other chip can
  use it. A file that this chip cannot use is an error. It is never replaced by
  a new key, which would be another identity.
- **Whoever can run a program as this user can have it sign.** The chip keeps
  the key and does not ask who is calling.
- **The key is gone with the chip**, with the file, or when somebody clears the
  TPM in the firmware's settings. A `did:key` is gone with it. A `did:web` moves
  to a new pen with its rotation key, so keep that key somewhere else.
- **The user has to be let in.** On Ubuntu and Debian the TPM belongs to the
  group `tss`. The error names the group and the command that adds you to it.
  Restart afterwards: on a desktop, logging out can leave the old groups.

### Any other device

`TpmKey` is a `Signer` in Python and a `HardwareSigner` in Rust, like any
other, and the package ships no second one: a PKCS#11 or HSM library is the
app's dependency. What you write is two things, the device's public key and its signature. A device answers
with a public key as plain bytes, and `PublicKey::from_sec1(Curve::P256,
&bytes)` takes them, compressed or not, with no crypto crate of your own. With
a driver that makes and finds the key, the rest is this. It is drawn here
over a TPM's driver (`tpm2-pytss` in Python):

<!-- example: hardware_signer -->
```python
import asyncio
import hashlib

from fastatp import Peer, Repo


class TpmSigner:  # satisfies fastatp.Signer
    def __init__(self, esys, handle, public_key):
        self._esys, self._handle = esys, handle  # the key never leaves the TPM
        self._public_key = public_key  # cryptography EllipticCurvePublicKey

    @property
    def public_key(self):
        return self._public_key

    async def sign(self, message: bytes) -> bytes:
        # the TPM call blocks for ~20-50 ms; run it off the event loop and
        # hand back exactly what the device returned (raw r||s, any S)
        return await asyncio.to_thread(self._sign_blocking, message)

    def _sign_blocking(self, message: bytes) -> bytes:
        digest = hashlib.sha256(message).digest()
        sig = self._esys.sign(self._handle, digest, ...)  # ESYS_TR + TPMT_SIG_SCHEME
        return sig.signature.ecdsa.signatureR.buffer + sig.signature.ecdsa.signatureS.buffer


peer = Peer(did, signing_key=TpmSigner(esys, handle, public_key))
repo = await Repo.create(did, peer.signer)
```

```rust
use fastatp::crypto::{CryptoError, HardwareSigner, PublicKey, Signer};
use fastatp::repo::Repo;
use fastatp::storage::Storage;
use fastatp::BoxFuture;

struct TpmSigner {
    tpm: Tpm, // the key never leaves the TPM
    handle: KeyHandle,
    public_key: PublicKey,
}

impl HardwareSigner for TpmSigner {
    fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, CryptoError>> {
        Box::pin(async move {
            // the TPM call blocks for ~20-50 ms; run it off the async workers
            // and hand back exactly what the device returned (raw r||s, any S)
            let (tpm, handle, message) = (self.tpm.clone(), self.handle, message.to_vec());
            let signing = tokio::task::spawn_blocking(move || tpm.sign(handle, &message));
            match signing.await {
                Ok(Ok(signature)) => Ok(signature),
                Ok(Err(refused)) => Err(CryptoError::SigningFailed(refused)),
                Err(stopped) => Err(CryptoError::SigningFailed(stopped.to_string())),
            }
        })
    }
}

let signer = Signer::hardware(TpmSigner {
    tpm,
    handle,
    public_key,
});
let mut repo = Repo::create(did.as_str(), signer, Storage::memory()).await?;
```

A YubiKey or an HSM is the same class with a PKCS#11 `C_Sign` in
`_sign_blocking` (it returns DER; the package normalizes). A pen that wants a
touch or a PIN per signature is a human-in-the-loop pen: right for an
operator's identity, wrong for a device that commits unattended, and the
adapter, not the package, decides how to prompt.

What a hardware pen pairs with: a **frozen** copy of its repo on any host
(see the runtime shape above). The device signs; hosts serve what it signed
and can never commit. A device that boots fresh and starts a new repo each
time, keeping the old one served until the backend has acknowledged it, is
exactly this shape.

A long-lived `did:web` on a hardware pen goes through `Identity` like any
other: `await Identity.bootstrap(domain=..., state_dir=..., signer=pen)`
on every boot. The first call mints the chain and the repo and records the
pen as external with its public key; nothing secret is written. Every later
call needs the signer again (the app re-opens its TPM handle, which it had
to do anyway) and refuses a signer whose public key is not the recorded
one. `await Identity.adopt_web(domain, pen, state_dir)` brings a `did:web`
whose key is already in hardware, and `await identity.rotate(new_pen,
rotation_key, next_rotation_keys=[...])` moves an identity onto a hardware
pen or off one (the new
pen is proven with a signature before anything is persisted). A device
repo is simpler still: a
`did:key` is its pen, so `Peer` plus `Repo` is the whole story.

## Bring your own database

The decisions here are recorded in
[`docs/decisions/0003-bring-your-own-database.md`](decisions/0003-bring-your-own-database.md).

A repo is signed blocks plus one pointer to the newest commit, and a hosted
repo also carries a firehose seq. Where those live is **one decision**, made
once per deployment: either everything is in the builder's own database, or
everything is in the built-in sqlite under a `state_dir`. Never split: the
compare-and-swap on a head only protects a repo whose blocks every process
can see.

The decision is a `Storage`: anything with `blocks` (a `BlockStore`),
`heads` (a `HeadStore`) and `blobs` (a `BlobStore`, or `None` for a
media-free peer). Two ship. `SqliteStorage(directory)` is the built-in, and
what `Identity.bootstrap(state_dir=...)` uses without being asked: `blocks`
and `heads` in one file, `blobs` in another. `MemoryStorage()` is for
ephemeral peers and tests. Bringing your own is a class with the same three
attributes over your own adapters, passed as `storage=` to `Repo.create`,
`Repo.open`, `PeerServer.create` or `Identity.bootstrap`, and passed again
on every boot the way a hardware `signer=` is. Nothing in the package
depends on a database driver; the adapter is the app's, like a TPM adapter.

### What the head store is

The `HeadStore` is the per-repo write lock in compare-and-swap form, and
the one thing that lets several identical processes serve the same repos
from one database. A commit reads the head, builds and signs the new commit
(a hardware pen may take 50 ms here, and nothing in the database waits),
writes its blocks, then advances the head in one statement: *move it from
the head I built on to mine, only if it still is that head.* The database's
own atomicity for a single-row update decides who wins; the loser reloads
the new head and retries on it, a write the winner already made byte for
byte is a no-op, and contention beyond a few retries surfaces as
`HeadMoved`. No row is ever held: a crash leaves unreachable blocks for
garbage collection, never a lock to time out. The firehose seq rides on the
same row: a number is durable before its frame goes out, and a restarted
peer continues from the last number it allocated. That is a monotonic
cursor, not replay: a frame whose number was allocated but which never
left the process is a gap, which the protocol allows, and the backfill
itself is per process. Followers' cursors stay valid across the restart;
what they missed in the gap they recover the usual way, by checkpoint.

### The Postgres sketch

Not part of the package. Four tables, one per protocol, with the doorman's
cache beside them:

```sql
-- blocks and blobs are keyed by repo: a repo collects what its own commits
-- orphan, and two repos may hold one block by content, so rows never cross
CREATE TABLE repo_blocks (did TEXT, cid BYTEA, data BYTEA NOT NULL, PRIMARY KEY (did, cid));
CREATE TABLE repo_heads  (did TEXT PRIMARY KEY, cid BYTEA NOT NULL, seq BIGINT NOT NULL);
CREATE TABLE repo_blobs  (did TEXT, cid BYTEA, data BYTEA NOT NULL, mime TEXT NOT NULL,
                          rev TEXT, PRIMARY KEY (did, cid));  -- rev: for listBlobs?since=
-- the doorman's cache: overlay address -> (DID, the repo whose capability granted it)
CREATE TABLE tunnel_addresses (address TEXT PRIMARY KEY, did TEXT NOT NULL, repo_did TEXT NOT NULL);
```

The head store is the only adapter with any logic, and the logic is the
conditional update:

<!-- example: own_storage -->
```python
from fastatp.cid import CID
from fastatp.repo.head import Head


class PostgresHeadStore:  # satisfies fastatp.repo.head.HeadStore
    def __init__(self, pool):
        self._pool = pool

    async def load(self, did):
        row = await self._pool.fetchrow("SELECT cid, seq FROM repo_heads WHERE did = $1", did)
        return Head(CID.decode(bytes(row["cid"])), row["seq"]) if row else None

    async def swap(self, did, expected, new):
        if expected is None:  # a genesis: only if nothing is there yet
            tag = await self._pool.execute(
                "INSERT INTO repo_heads (did, cid, seq) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                did,
                bytes(new.cid),
                new.seq,
            )
        else:  # the swap: only if the head is still the expected one
            tag = await self._pool.execute(
                "UPDATE repo_heads SET cid = $2, seq = $3 WHERE did = $1 AND cid = $4 AND seq = $5",
                did,
                bytes(new.cid),
                new.seq,
                bytes(expected.cid),
                expected.seq,
            )
        return tag.endswith(" 1")  # exactly one row changed

    async def delete(self, did):
        await self._pool.execute("DELETE FROM repo_heads WHERE did = $1", did)


class PostgresStorage:  # satisfies fastatp.Storage; one per repo
    def __init__(self, sync_conn, async_pool, did):
        # blocks and blobs are synchronous protocols: a psycopg connection;
        # heads is async: an asyncpg pool. Two handles to one database.
        self.blocks = PostgresBlockStore(sync_conn, did)  # rows WHERE did = %s
        self.heads = PostgresHeadStore(async_pool)  # keyed by DID already
        self.blobs = PostgresBlobStore(sync_conn, did)  # or None


identity = await Identity.bootstrap(
    domain="alice.example",
    state_dir="state",
    storage=PostgresStorage(sync_conn, async_pool, "did:web:alice.example"),
)
```

```rust
use std::sync::Arc;

use fastatp::cid::Cid;
use fastatp::identity::Identity;
use fastatp::storage::{Head, HeadStore, Storage, StorageError};
use fastatp::BoxFuture;

struct PostgresHeadStore {
    pool: Pool,
}

impl HeadStore for PostgresHeadStore {
    fn load<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Option<Head>, StorageError>> {
        Box::pin(async move {
            let sql = "SELECT cid, seq FROM repo_heads WHERE did = $1";
            let row = self.pool.query_opt(sql, &[&did]).await;
            let Some(row) = row.map_err(StorageError::new)? else {
                return Ok(None);
            };
            let cid = Cid::from_bytes(&row.get::<Vec<u8>>("cid")).map_err(StorageError::new)?;
            let seq = u64::try_from(row.get::<i64>("seq")).map_err(StorageError::new)?;
            Ok(Some(Head { cid, seq }))
        })
    }

    fn swap<'a>(
        &'a self,
        did: &'a str,
        expected: Option<&'a Head>,
        new: &'a Head,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        Box::pin(async move {
            let cid = new.cid.to_bytes();
            let seq = i64::try_from(new.seq).map_err(StorageError::new)?;
            let changed = match expected {
                // a genesis: only if nothing is there yet
                None => {
                    let sql = "INSERT INTO repo_heads (did, cid, seq) VALUES ($1, $2, $3) \
                               ON CONFLICT DO NOTHING";
                    self.pool.execute(sql, &[&did, &cid, &seq]).await
                }
                // the swap: only if the head is still the expected one
                Some(expected) => {
                    let sql = "UPDATE repo_heads SET cid = $2, seq = $3 \
                               WHERE did = $1 AND cid = $4 AND seq = $5";
                    let was = expected.cid.to_bytes();
                    let at = i64::try_from(expected.seq).map_err(StorageError::new)?;
                    self.pool.execute(sql, &[&did, &cid, &seq, &was, &at]).await
                }
            };
            Ok(changed.map_err(StorageError::new)? == 1) // exactly one row changed
        })
    }

    fn delete<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let sql = "DELETE FROM repo_heads WHERE did = $1";
            let deleted = self.pool.execute(sql, &[&did]).await;
            deleted.map(drop).map_err(StorageError::new)
        })
    }
}

// one per repo. Blocks and blobs are synchronous traits: a blocking
// connection; heads is async: a pool. Two handles to one database.
let storage = Storage::new(
    Arc::new(PostgresBlockStore::new(&sync_conn, did)), // rows WHERE did = $1
    Arc::new(PostgresHeadStore {
        pool: async_pool.clone(), // keyed by DID already
    }),
    Some(Arc::new(PostgresBlobStore::new(&sync_conn, did))), // or None
);

let mut identity = Identity::builder()
    .domain("alice.example")
    .state_dir("state")
    .storage(storage.clone())
    .bootstrap()
    .await?;
```

Garbage collection under a shared database: a commit deletes only the
blocks it orphaned, never a sweep, so processes on one repo and repos in one
table leave each other's blocks alone. Do not call `collect_garbage()` (the
sweep) over a shared table; blocks a crash left staged are the database's own
maintenance to find, with every head in `repo_heads` as the roots, and that
maintenance must never race a writer: a commit stages its blocks before its
swap, so a sweep that runs while commits are in flight can delete blocks a
head is about to reference. Either run it with the writers stopped, or give
`repo_blocks` a `created_at` and sweep only rows older than the longest a
commit can take (minutes is plenty). One race
remains narrow but real: between one process's swap and its orphan deletion,
another process can land a commit that reuses an orphaned block by content;
the next pull or push repairs it, and an adapter that defers deletes by a few
seconds removes it.

Two honest limits. `BlockStore` and `BlobStore` are synchronous protocols
(the MST walks them many times per commit) while `HeadStore` is async, so a
Postgres storage holds two handles to one database, a synchronous
connection for blocks and blobs and an async pool for heads, and each
synchronous call blocks the loop for one round-trip; keep the database
close, or front it with a local cache. And live fan-out across
processes (a commit made by process A reaching subscribers connected to
process B) is the app's to build on the head store, with `LISTEN/NOTIFY` or
by polling the head; the package does not do it.

The doorman's cache is the last table. A host serving many repos keeps
"this overlay address is this DID, granted in this repo" current as owners
write and delete capabilities, and hands a lookup to
`identity_resolver=TunnelIdentityResolver(lookup=...)`. A hit is confirmed against the
capability currently in the named repo before it names anyone, and a miss
falls back to the walk over every hosted repo, so the cache is for speed and
never for authority. Without one, the walk is the behaviour.

What the `state_dir` still holds under bring-your-own: the identity's small
files only, the document chain, `identity.json`, and the pen when it is a
software key. No sqlite is created there.

## Two confidentiality tiers — apps must declare which

- **Tier 1, host-visible**: gated firehoses, plaintext records. Confidential
  against the world; readable by the host. Right for telemetry, work orders,
  most "private user data." The builder is demoted from authority to
  landlord: can read and can lock the door; can never write in your hand,
  and exit is a CAR pull with DID continuity.
- **Tier 2, host-blind**: payload-field encryption between user-held keys —
  PHILOSOPHY.md's explicit, discouraged escape hatch, used legitimately
  (record the FASTATP-CONFLICT). Host relays ciphertext it cannot read.
  Honest limits: metadata (who/when/size) still visible to the host; forward
  secrecy requires an app-level ratchet (per-message records carrying ratchet
  ciphertext) — the substrate permits it and deliberately does not ship it.

### A record you were shown stays provable

Gating controls who can read a repo, and Tier 2 also encrypts payload
fields, so only the holders of the key read their plaintext. Neither
makes what was read deniable. A record read from a gated repo is still
part of a signed repo: the identity's pen signed the commit, and the path
through the commit's tree proves the record is in it. The reader can keep
the record with that proof and show it to anyone, who can check it against
the identity's published keys without ever being admitted to the repo. If the
identity has since replaced its key, they need the DID document the proof was
checked under, and its continuity chain to show the document was the
identity's, so keep both with it ([what to keep](KEEPING-PROOFS.md)).
Gating decides who gets the record from you; it does not bind what they
do with it afterwards.

That is a choice, and atproto's own permissioned data, the spaces it
shipped in December 2026, makes the other one. There a commit in a permissioned space is deliberately left
unsigned and each request is authenticated on its own, so a member who
leaks a record cannot prove where it came from. FastATP keeps the
signature, because a record that proves who wrote it is the point of the
library: a work order, a reading, a grant are worth more when they can be
shown. An app whose users need to deny what they wrote should not put it
in a signed record, gated or not, and should say which it is doing.

## Privacy of the identity graph

- Public DID doc: head keys only. Device pens: gated attestations, selective
  disclosure. "This DID has these sub-DIDs" is NOT public.
- **Caveat**: `did:web:builderapp.com:slug` writes the app affiliation into
  the identity's name forever. For app-affiliation privacy, shelve the DID
  doc on a **neutral shelf** (generic identity domain, commodity host,
  mirrors) — did:web continuity makes shelves interchangeable and none
  privileged, so this is not a registry. The app relationship then exists only in gated
  capabilities and exchanged records.
- Honest boundary: the builder always knows its own users; counterparties
  learn what records tell them. The privacy claim is against strangers and
  the public — and there it is total.

## What crosses the wire, ever

WebAuthn-style assertions and record signatures (not replayable secrets),
public DID documents and chains, signed records, CAR slices. No password, no
bearer token, no raw key, no wrapped key. A fully compromised host or wire
observer obtains nothing that lets it *be* anyone.

## Costs, stated plainly

Each of these is a cost of letting hosted users in, with what a builder does
about it. None is hidden, and most are a decision the builder makes about
the product they are building rather than a flaw to be engineered away.

1. **The host can read tier-1 data.** This is not a weakness; it is the
   price of serving someone who will not self-host, and it is the same price
   every app charges today. There is no app that reads none of a
   non-technical user's data, whatever its authentication rests on: even an
   end-to-end encrypted one reads who talks to whom and when, and that is
   tier-1 data here. The
   builder decides the price: a product that needs out-of-band
   notifications, search or moderation reads what those need, exactly as a
   landlord reads the mail it forwards; a builder who believes they can reach
   scale on self-hosters alone hosts nothing and is a highway. Tier 2 exists
   for the parts that must be host-blind regardless.
2. **Zero-device recovery needs the paper secret.** That is atproto's own
   rotation-key model, not something added here. A builder may hold the
   secret for users who want it, as Bluesky does, on the condition that it
   says so: holding it makes the app a custodian that can take the identity.
   A user who loses every device and the paper is a visible rebirth, which
   is a loud, per-user failure rather than a silent, archive-shaped one.
3. **The browser knock is different from WireGuard, not lesser.** A browser
   cannot listen on a socket or join a tunnel. That is a relic of an internet
   built for documents and shared secrets, a norm and not a law of nature,
   and FastATP does not get to repeal it. Within it, the knock is the most
   on-philosophy way in: a single-use nonce signed by a non-extractable pen,
   bound to the repo asked for, so no secret ever crosses the wire. It has
   precedent (passkeys work this way). What it gives up is unreachability:
   a refused caller gets refused requests instead of silence, so the
   builder rate-limits the knock at the edge, as it would any login page.
4. **You trust something to speak over distance.** A kernel, a secure
   enclave, a browser's key store. It is turtles all the way down, and
   pretending otherwise is the dishonest option. The choice here is which
   turtle: the user's own device keystore rather than a server-side key
   archive, because a device's compromise is one user's problem and an
   archive's compromise is everyone's. While the browser is the more
   dangerous place, it is also the smaller blast radius, the app
   builder can choose accordingly and host keys if they still want to.
   Stated as an opinion, because it is one.
5. **Timing on gated reads.** A refused read of a gated repo and a read of
   a DID the host does not serve answer identically and run the same checks
   in the same order, but the refusal also scans that repo's in-memory
   capabilities, which an absent DID has nothing to do. Accepted: for an
   owner pull the caller already holds the pen, so there is nothing left to
   enumerate; for a follow request the attacker can name any DID anyway, so
   the defence is the same rate limit on the knock as in 3, not equalized
   timing.

## Design decisions

- Chain depth and TTL policy: presence-based, any depth, deletion severs the
  subtree, no TTL machinery (optional `expires_at` is belt-and-suspenders);
  revocation "propagation" dissolved — there is nothing to propagate when
  absence is the revocation.
- The browser admission gate: signed-challenge `CallerResolver` feeding the
  doorman; honest weakening documented above. One knock for every read, its
  message labelled and bound to the repo asked for (`docs/decisions/0001`).
- Owner pull revises "every device is an admitted subscriber": the owner of
  a repo — its pen, or the identity through a delegated device — is not a
  subscriber and needs no capability record; opt-in per hosted repo
  (`docs/decisions/0001`).
- Pens as handles, each device writing its own repo, recovery on the page,
  pens never imported, and "saving a pen is keep me signed in":
  `docs/decisions/0001`.
- Overlay addresses are derived from WireGuard keys under one fixed IPv6
  prefix, never assigned or published, so no record can claim an address
  it does not hold the key for and nothing about addresses crosses the
  wire; IPv6-only on the overlay, any transport (`docs/decisions/0002`).
- Neutral-shelf conventions: an anti-registry rule (no default shelf domain,
  ever) plus the opt-in shelf-intake route that makes running a shelf commodity.
- Root-ceremony-deferred lifecycle: cut; the ceremony is mandatory in the v1
  reference flow (a rotation-less genesis can never append a page).
- p256-by-default for browser pens: forced, not chosen — WebCrypto has no
  secp256k1; non-extractable pens require WebCrypto.
- Case-1 delegation record shape: the same `com.fastatp.auth.delegation`,
  deposited by the user into their own repo via their own host; presence-checked
  via `sync.getRecord`; deposit-side OAuth is builder edge composition, never a
  package dependency.
- Sub-promotion recovery: identity control moves only via a rotation-signed
  chain page; a record never confers identity control; the substrate ships no
  recovery policy — the key defines the auth.
