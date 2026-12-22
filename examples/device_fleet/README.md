# device_fleet: a mesh of devices that find each other by DID

A fleet of native devices (field units, or service peers in containers)
where each device mints its own identity, keeps its own pen, and serves
its own repo, on a network only the fleet can reach. One backend serves
every device's DID document under its own name, and nothing else: it
holds no device's pen, keeps no device's repo, and signs for nobody.

This is the mesh shape, with each peer serving its own repo: every device
has a DID that resolves, a slug under one shared domain, and its document
says where its repo is. So any device can find any other from nothing but
its DID. [`docs/TOPOLOGIES.md`](../../docs/TOPOLOGIES.md) says when to
pick which shape; for a host that serves the repos as well, see
[`hosted_peer`](../hosted_peer/README.md).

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
| Shelf | `DIDServer` / `DidServer` with the shelf intake on | takes each device's self-certifying chain and serves its DID, `did:web:<backend's private name>:<slug>`, with the chain beside it. It serves no repo. |
| Device | `Identity` minted `shelved`, with an `#atproto_pds` service; `shelve_to` | names on its chain where it serves its repo, shelves the chain, serves its repo itself, and rotates by turning a page and shelving the longer chain |
| A device following another | `PeerApp.follow(did)` / `PeerApp::follow_resolved`, `ContinuityResolver` | resolves the other device's DID, checked against its chain, and follows its repo where the document says |
| Hub | the backend's own `PeerApp`, `Delegation`, `follow_delegates` | delegates to each device with a record in its own repo, and follows every device it delegates to |

The demo shelves two devices, a pump and a valve, and each serves its own
repo. The valve follows the pump by its DID alone and hears its readings;
then the pump rotates its pen and shelves the longer chain, and the valve
keeps hearing it under the new pen. The hub writes a delegation for each
device and hears both. A repo pushed to the backend is a 404: it takes in
documents, never repos.

## The private network is only a carrier

Nothing here trusts the network's addresses or its control plane. Every
document is checked against its chain, and every repo against the pen its
chain names. That check is the reader's: a follower's `RepoMirror` (what
`follow` keeps) verifies every commit. The address in a document is only
where to connect; it vouches for nothing. A real deployment gives the
backend a name that resolves only inside the network, with a real
certificate there. `WebResolver` resolves a `did:web` on a private name
over HTTPS like any other.

The device repos here are public to anyone on the fleet's network, which
keeps the example short. If a repo must stay confidential inside the fleet
as well, gate it as [`hosted_peer`](../hosted_peer/README.md) does, with
capability records and the doorman.

## Honest limits of the example

1. **A device's state is in memory.** Each device is minted
   `ephemeral_ok`, so its pen and repo go when the demo ends. A real
   device keeps a `state_dir`, and keeps its rotation key off the box:
   the demo holds it beside the pen only to rotate in one process.
2. **In Rust, the served repo is told of a rotation.** Rust has no
   `Identity.create_server`: the device serves a `Repo` opened over the
   identity's storage, and after `Identity::rotate` the example hands
   that repo the new pen with `set_signer`.
