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

This is the hub-and-spoke shape, with each peer serving its own repo.
[`docs/TOPOLOGIES.md`](../../docs/TOPOLOGIES.md) says when to pick it and
what the other shapes are.

## Privacy here comes from the network

**In this shape, what other peers can see is decided by two things: who
can reach a spoke, and who that spoke lets in.** Nothing else hides it.

- A device's DID is a `did:key`, and a `did:key` is its public key.
  Anyone who learns the DID can check every commit that device signs.
  The key is not a secret and is not hard to find: it is in the
  delegation record in the hub's repo. In this example the same record
  also names the address the device's repo is served at.
- So a peer that can read the hub's repo knows each device's key and
  where to look for it. A peer that can also reach that address, and is
  let in, can read that device's repo and verify all of it.
- What nobody else can do is write as a device, or have the hub act for
  them. That takes the device's pen, or a delegation in the hub's repo.

Run this shape on a network only its peers can reach: a tailnet, a
WireGuard overlay, one LAN. If others share that network, gate the repos
as [`hosted_peer`](../hosted_peer/README.md) does, with capability
records and the doorman, the hub's repo included. A builder who puts a
device's repo on the open internet has made it public, and readable by
design.

The same example is written in both languages:

- Python: [`hub.py`](hub.py). Run `python hub.py`.
- Rust: [`hub_and_spoke.rs`](../../rust/crates/fastatp/examples/hub_and_spoke.rs).
  Run `cargo run --example hub_and_spoke --features http,axum` from `rust/`.

Both demos run on 127.0.0.1, which stands in for the network the hub and
its devices share, and both run as tests: `tests/test_hub_and_spoke.py` and
`cargo test -p fastatp --all-features --example hub_and_spoke`.

The demo adds two devices, and each asks and sees its answer. Then it
deletes one device's delegation, and the hub stops following that device.
Last, the hub follows a peer it never delegated to. That peer asks, the
hub hears it, and the hub refuses it.

## Why every identity is a `did:key`

In hub and spoke, only the hub ever looks at a device's DID. A `did:key`
carries its own public key, so the hub checks every commit a device writes
with nothing to resolve, and nobody has to serve a DID document for the
device.

What a `did:key` cannot say is where its repo is, so the hub says it. The
delegation record that adds a device also names the address its repo is
served at (`served_at`), and `follow_delegates` follows the device there:
adding a device is one record. A new address is the same record written
again, and the follow moves. The address is whatever the network gives
the device: a tailnet name, an address on a WireGuard overlay, a container
network's. It is only where to connect. Nothing is trusted because of it:
every commit is checked against the device's key, and every request
against the delegations.

A device is handed the hub's DID and address when it is set up, and
follows the hub with one `follow`. So does the hub for a peer it wants to
hear but does not delegate to, such as a service it starts.

When devices must find *each other*, with no hub in between, each one
needs a DID that resolves. That is a different shape, a mesh, and
[`device_fleet`](../device_fleet/README.md) is the start of it.

## Hearing and acting are separate

Following decides only what the hub hears. `speaks_for` decides what it
acts on, at the moment each request arrives. The two end at different
times for a delegation that expires without being deleted: `speaks_for`
refuses the device from the moment of expiry, while the hub goes on
following it until the next change to its delegations. Deleting the record
ends both at once. The demo shows the difference with a peer the hub follows by hand and
never delegated to: its request is heard, and refused.

A delegation says only who speaks for the hub. What a device may ask for
is the hub's handlers: the record types the hub has an `on` for, and what
each handler does once `speaks_for` says yes. A request of any other type
reaches no handler.

## When a device goes away

A device that closes its app looks like a repo whose connection went down.
The hub's follow keeps trying, with a growing wait between tries, and
carries on when the device is back. Three things to know:

- A connection that drops, or a server that says it is going away, is
  retried. A device that closes the connection as a normal closure ends
  the follow, and the hub must follow it again.
- When the hub has missed commits, it fetches the device's repo as it is
  now and hands its handlers the records that repo holds, as best it
  can. This is not a promise that every record is delivered: a record
  that finds the handler queue full is dropped (and reported to
  `on_dropped`), a record already handed over is not handed over again,
  a delete reaches no handler, and a request written and deleted while
  the hub was away is never seen. A hub that needs a device's whole
  state reads its copy of the repo (`mirror`) instead of counting on its
  handlers.
- So a handler may be handed a request it has already answered. The demo
  answers again and the device keeps one copy; a real hub should remember
  what it has answered.

The same holds for a device following the hub.

## The network

The hub must be able to open a connection to each device, and each device
to the hub. On a shared private network (a tailnet, a WireGuard overlay,
one LAN) that is already true. Across the open internet a device usually
cannot take a connection, so the device needs such a network to be
followed. The demo's 127.0.0.1 stands in for it; the example has not been
run across a real one.

## What this writes by hand

1. **Waiting for the answer.** A follow that has just begun hears what is
   written next, so the demo writes a request again until it is answered,
   and fails if it never is. A device the hub has long followed writes
   once.
