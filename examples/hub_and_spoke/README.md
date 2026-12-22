# hub_and_spoke: devices operate a hub from their own repos

One hub, and the devices that operate it. The hub is a peer on metal that
stays up: a Raspberry Pi, a NAS, a small server. Each device is a peer too,
a native app with its own pen and its own repo. Nothing is hosted for a
device, and a device never sends the hub a call.

- A device asks by writing a request record in its own repo.
- The hub follows the device's repo and hears the request.
- The hub acts only when the device speaks for it, which means a
  delegation record in the hub's own repo names it.
- The hub writes what it did into its own repo, and the device follows the
  hub's repo to see it.

Adding a device is writing its delegation, and revoking it is deleting
that record: absence is revocation.

The same example is written in both languages:

- Python: [`hub.py`](hub.py). Run `python hub.py`.
- Rust: [`hub_and_spoke.rs`](../../rust/crates/fastatp/examples/hub_and_spoke.rs).
  Run `cargo run --example hub_and_spoke --features http,axum` from `rust/`.

Both demos run on 127.0.0.1, which stands in for the network the hub and
its devices share, and both run as tests: `tests/test_hub_and_spoke.py` and
`cargo test -p fastatp --all-features --example hub_and_spoke`.

The demo adds two devices, and each asks and sees its answer. Then it
deletes one device's delegation. That device asks again, the hub still
hears it, and the hub refuses it. Last, the hub stops following it.

## Why every identity is a `did:key`

In hub and spoke, only the hub ever looks at a device's DID. A `did:key`
carries its own public key, so the hub checks every commit a device writes
with nothing to resolve, and nobody has to serve a DID document for the
device.

What a `did:key` cannot say is where its repo is. That is the builder's to
track. Here the hub is handed each device's address when it adds the
device, and a device is handed the hub's. A real deployment keeps that
table wherever it keeps its devices: a tailnet's names, the addresses of a
WireGuard overlay, a container network. The address is only where to
connect. Nothing is trusted because of it: every commit is checked against
the device's key, and every request against the delegations.

When devices must find *each other*, with no hub in between, each one
needs a DID that resolves. That is a different shape, a mesh, and
[`device_fleet`](../device_fleet/README.md) is the start of it.

## Hearing and acting are separate

Following decides only what the hub hears. `speaks_for` decides what it
acts on, at the moment each request arrives. So a device whose delegation
is deleted, or has expired, is refused from that moment, even while the hub
still follows it. The demo shows this before the hub unfollows.

## When a device goes away

A device that closes its app looks like a repo whose connection went down.
The hub's follow keeps trying, and when the device is back the follow
picks up where it left off, records written in between included. The same
holds for a device following the hub.

## The network

The hub must be able to open a connection to each device, and each device
to the hub. On a shared private network (a tailnet, a WireGuard overlay,
one LAN) that is already true. Across the open internet a device usually
cannot take a connection, so the device needs such a network to be
followed. The demo's 127.0.0.1 stands in for it; the example has not been
run across a real one.

Every repo here is readable by anyone who can reach it. If the records
must stay private from others on the network, gate the repos as
[`hosted_peer`](../hosted_peer/README.md) does, with capability records
and the doorman.

## What this writes by hand

1. **Following with the delegations.** `follow_delegates` follows the
   devices an app delegates to, but only those whose DID document names a
   repo host, and a `did:key` has no such document. So the hub follows
   each device itself when it adds it, and unfollows it itself.
2. **Waiting for the answer.** A follow that has just begun hears what is
   written next, so the demo writes a request again until it is answered,
   and fails if it never is. A device the hub has long followed writes
   once.
