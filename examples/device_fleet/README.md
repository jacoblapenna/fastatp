# device_fleet: a backend privately hosts its devices' DIDs and repos

A fleet of native devices (field units, or service peers in containers)
where each device mints its own identity and keeps its own pen. One backend
serves their DID documents and hosts their repos on a network only the
fleet can reach. The backend is a peer too, with its own pen for its own
repo, but it never holds a device's pen and never signs for one. It serves
what each device signed and refuses anything that does not verify.

This is the start of the mesh shape: every device has a DID that resolves,
a slug under one shared domain. Here the backend serves the devices' repos
as well. [`docs/TOPOLOGIES.md`](../../docs/TOPOLOGIES.md) says when to pick
which shape.

The same example is written in both languages:

- Python: [`fleet.py`](fleet.py). Run `python fleet.py`.
- Rust: [`device_fleet.rs`](../../rust/crates/fastatp/examples/device_fleet.rs).
  Run `cargo run --example device_fleet --features http,axum` from `rust/`.

Both demos run on 127.0.0.1, which stands in for the fleet's network, and
both run as tests: `tests/test_device_fleet.py` and
`cargo test -p fastatp --all-features --example device_fleet`.

## The parts

| Part | Built from | What it does |
| --- | --- | --- |
| Shelf | `DIDServer` / `DidServer` with the shelf intake on | takes each device's self-certifying chain and serves its DID, `did:web:<backend's private name>:<slug>`, with the chain beside it |
| Host | `PeerServer` | hosts each device's repo, frozen (the backend holds no pen for it), from the full CAR the device pushes |
| Push route | example code, `/push-car` | checks a pushed CAR against the device's current chain head on the shelf, and refuses an older checkpoint; a push and a shelved chain wait for each other |
| Device | a chain, a pen and a repo | mints its chain, shelves it, writes its repo with its own pen, pushes it, and rotates by adding a page and shelving the longer chain |
| Follower | `Peer` / `PeerApp` | resolves a device's DID, checks it against the chain, and follows the device's repo at the backend |

The demo shelves two devices and pushes both repos. A follower hears the
pump's readings, then the pump rotates its pen. The follower keeps hearing
it under the new pen, and a push of another device's repo under the pump's
DID is refused with a 400.

## The private network is only a carrier

Nothing here trusts the network's addresses or its control plane. Every
document is checked against its chain, and every repo against the pen its
chain names. That check is the reader's: a follower's `RepoMirror` (what
`follow` keeps) verifies every commit, as does `import_car(..., verify_key=)`.
A reader that skips it has chosen to trust the backend. A real deployment gives the backend a name that resolves only
inside the network, with a real certificate there. `WebResolver` resolves a
`did:web` on a private name over HTTPS like any other.

The device repos here are public to anyone on the fleet's network, which
keeps the example short. If a repo must stay confidential inside the fleet
as well, gate it as [`hosted_peer`](../hosted_peer/README.md) does, with
capability records and the doorman.

## What this writes by hand

Each of these is something the library has no call for yet. Each one is a
limit the library may close.

1. **Shelving a chain.** No client sends a chain to a shelf, so the device
   POSTs it to the shelf's intake path by hand. It has to do this again
   after every rotation.
2. **A device's identity.** `Identity` mints only an identity bound to a
   pretty DID. A device whose slug DID *is* its identity is built from the
   low-level parts instead: a twin-only chain (`ContinuityChain.create` /
   `Chain::create` with no pretty DID), a pen and a repo. Rotation is also
   done by hand.
3. **Where a device's repo is.** A twin-only DID's document is its chain
   head, and chain pages carry no services. The document therefore names
   no repo endpoint, and followers find the repo by convention: at the
   backend. For the same reason, `follow_delegates` cannot find a delegated
   device's repo, and admission cannot read a WireGuard service for it.
4. **Taking in a repo.** The push route is example code, as it is in
   `hosted_peer`'s builder. It checks the CAR against the shelved chain
   head, refuses an older one, and hands the repo to the host.
5. **Checking a twin-only DID.** The continuity resolver checks a chain
   only when a pretty DID names it as its twin. It refuses a twin-only DID
   in strict mode and accepts one unchecked otherwise. The follower
   therefore checks the served document against the chain itself.
