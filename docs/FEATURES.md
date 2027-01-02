# What FastATP is and what's in the box

FastATP has no shared secrets. No password, token, or session crosses the
wire, and no call sends a signing key anywhere: FastATP recommends a hardware
key that cannot leave its device, and a software key is a file on the
machine that made it, which that machine's administrator can read or copy.
A private repo is reachable only by the peers its owner admits, and
admitting one is a signed record that deleting revokes. Work is signed
records too, so it needs no call held open, and every step can be checked
later by anyone who can resolve its signer's identity.

FastATP implements the identity and signing primitives of the AT Protocol
(atproto) for use outside the social web. It is unaffiliated with Bluesky and
avoids social-web assumptions. A pressure sensor, a payroll job, and a
language model are the same kind of peer here: identity and signed records for
agents, workloads, and IoT, not an AI SDK. The signing core is
transport-agnostic: it turns typed records into signed bytes and back, and
never opens a socket itself.

Run as a server, a FastATP peer is a personal data server (PDS) you run as a
library: it serves its own DID document, hosts signed repos, and speaks the
atproto firehose and sync routes, so relays, mirrors, and the `atproto` SDK read
it like any other host. It is a PDS at the sync level, by design. It has no
sessions, no login routes, and no `app.bsky`, because the wire is the contract,
and a login is the thing the wire replaces.

FastATP speaks one wire format: atproto's. Records live in a signed,
present-state repository; a record travels as a *proof slice* (signed commit +
Merkle path + record) that anyone can verify with nothing but a DID resolver,
over a firehose, HTTP, MQTT, or a serial line. Offline, the reader needs the
signer's DID document already in hand, and a strict reader its continuity
chain too. Save that document with the proof: once the signer replaces its key,
the one it serves no longer matches ([what to keep](KEEPING-PROOFS.md)).

## Install

```bash
pip install fastatp    # Python 3.11 or later
cargo add fastatp      # Rust
```

That installs a ready-built wheel, with nothing to compile, on Linux (glibc:
x86_64, aarch64, armv7; musl: x86_64, aarch64), macOS (Apple silicon and
Intel) and Windows (x86_64), for every supported Python. Part of FastATP is
written in Rust, so on any other platform pip builds it from source, which
needs a [Rust toolchain](https://rustup.rs) and a C compiler. On 32-bit ARM (armv7) one
dependency, `cffi`, publishes no wheel of its own, so pip builds it with a
C compiler (and libffi's headers) unless your index has it (Raspberry Pi
OS's piwheels does). If you want a wheel for your platform,
[open an issue](https://github.com/jacoblapenna/fastatp/issues).

> **FastATP is 0.x: a minor release may break, a patch release never does.**
> 0.5 to 0.6 can change or remove public API; 0.6.0 to 0.6.1 only fixes or
> adds. To take fixes without surprises, pin the minor line:
>
> ```bash
> pip install "fastatp~=0.6.0"   # at least 0.6.0, below 0.7
> ```
>
> Breaking changes are listed under **Breaking** in the
> [`CHANGELOG.md`](../CHANGELOG.md).

## What's in the box

### Identity

`did:web` and `did:key`, DID documents, Multikey, low-S compact ECDSA
(secp256k1 / P-256), and ML-DSA-87 for a builder who chooses it.

The pen is a handle: `Signer` lets a key that never leaves a TPM, HSM, or
secure element sign commits, and the package normalizes and verifies every
signature before it is committed. On Linux, a key in the machine's TPM
is one line, `TpmKey.kept_in("pen.tpm")`, and the same in Rust with the `tpm`
feature
([`HOSTED-PEERS.md`](HOSTED-PEERS.md#a-pen-in-this-machines-tpm)).

Self-certifying `did:web` continuity (`Identity.bootstrap`,
`ContinuityResolver`), checked strictly by default: a twin named by a hash,
with a chain signed at every key rotation, lets a reader reject a key
swapped in by someone who holds only the domain, with no registry. A slug
DID names its own chain, so it is checked from first contact; a pretty
domain name is checked through the twin its document names.
[Strict by default](TOPOLOGIES.md#strict-by-default-which-identities-a-peer-talks-to)
says which identities that refuses, and how to opt out.

`bootstrap` mints when the state directory holds no identity; a peer that
must already exist opens itself with `Identity.load` (Rust
`IdentityBuilder::load`), which refuses one instead of minting. In a state
directory, an identity is `identity.json` always, `chain.json` for a `did:web`, `signing.key` for
a pen held in software (not one in hardware), and `rotation.key` only with
`persist_rotation_key=True`, until it is spent.

A peer whose pen is gone (a bricked TPM, a dead machine) recovers on new
metal from its state and its rotation key: `Identity.recover` (Rust
`IdentityBuilder::recover`) mints a new pen by default, or takes the
hardware pen it is given, and adds a page naming it, which followers accept
from the chain ([`HOSTED-PEERS.md`](HOSTED-PEERS.md), "Moving a peer to new
metal").

### Lexicon layer

Define any atproto-conforming schema as a Pydantic model from a type
palette; `to_lexicon_json()` emits a valid `lexicon: 1` document, and the
bridge round-trips every `com.atproto.*` schema.

### Canonical records and repos

atproto-identical DAG-CBOR + CIDs (checked against the interop vectors);
`Repo` keeps a signed Merkle Search Tree of the current state, with CAR
export/import. Blocks a commit no longer needs are removed with it, so a
repo holds its present state and no history.

A repo can prove one record, that a record is not there, or the newest
records of a collection with none left out. Each proof is a small CAR that
anyone can check without asking the repo's host. A peer server hands them out:
asked for a record that a repo does not hold, it answers with the proof of that,
to anyone who may read the repo.

### Hosting and firehose

`PeerServer` is the personal data server: it hosts one or many repos
(routed by DID) behind a `com.atproto.sync.subscribeRepos`-shaped WebSocket
with cursor resume; `DIDServer`, beside it, serves the peer's DID document;
`RepoMirror` verifies every commit against the producer's DID.

Ordinary atproto tools read a repo through `com.atproto.repo`, whose
answers nobody signs. A server gives those for its public repos only when
you ask it to (`unsigned_reads`). Anything that relies on a record reads it
with its proof instead.

A repo whose pen lives elsewhere is hosted frozen: the host serves it and
takes the owner's signed pushes, and can never commit to it itself. Readers
still verify; frozen is enforced in the host's code, not a property of its
disk.

`RepoIntake` is the route those pushes take: it checks each against the
pusher's chain on the host's shelf (or, for a `did:key`, against the key
the DID is), refuses a replay, and hosts a repo on its first accepted
push, so a peer that holds nothing but a pen keeps its repo on a host.
What it hosts is gated, and its owner can always pull it back; a builder
who passes `RepoIntake(public=True)` opens it to every reader instead
([`examples/hosted_peer`](../examples/hosted_peer/README.md)).

### Authorization

Signed capability records decide *why* a peer is allowed; a WireGuard peer
set enforces it physically (absence = cryptographic unreachability). The
reconciler keeps the two in step, in place of a coordination server, and
either side can cut the other off. Records are never encrypted:
confidentiality is reachability + isolation, not ciphertext.

### Private-response channels

Ephemeral `did:key` repos + signed attestations for one-shot private
replies, with a per-repo doorman enforcing isolation.

### Storage is one decision

`Storage` bundles a repo's blocks, head, and blobs. The built-in
`SqliteStorage` is what `Identity.bootstrap(state_dir=)` uses; bring your
own database as a class with the same three stores
([`HOSTED-PEERS.md`](HOSTED-PEERS.md), "Bring your own database").

The head store is a compare-and-swap, so several identical processes
writing the same repos in one database can never fork them, and a
restarted peer resumes its firehose seq. What the store does not do:
refresh one process's in-memory repo from another's commits, or fan a
commit out to subscribers connected elsewhere; an app that runs several
processes builds that on the head store.
