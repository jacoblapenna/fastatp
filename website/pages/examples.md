# Examples

Working programs to run, read and take apart. To be walked through the ideas
in order, start with the [tutorials](tutorials.md) instead.

## Start small

Each of these is one Python file that runs on one machine. The first has a
[Rust version](../../rust/crates/fastatp/examples/two_peers.rs) too.

- [Two peers](../../examples/two_peers.py): one signs records, the other
  follows them live, drops off, and catches up on what it missed.
- [Letting a peer in](../../examples/wireguard_authz.py): one signed record
  admits a peer to a private channel, and deleting it puts the peer out.
- [Asking for work](../../examples/workorder.py): an agent asks a tool to do a
  job, and the answer comes back as a signed record.
- [Meeting at a public board](../../examples/board_rendezvous.py): two peers
  find each other in public, then carry on in private.

## Build something

- [A Bluesky account on your own machine](../../examples/bluesky_peer/README.md):
  your account lives on your own hardware, and each connected device signs what
  it posts. In Rust, with a Python version.
- [A hub for your own devices](../../examples/hub_and_spoke/README.md): one
  signed record lets a device in. Delete it and the device is out. In Python
  and Rust.
- [Devices that find each other](../../examples/device_fleet/README.md): a
  fleet where each device keeps its own key and its own records, and needs only
  another's identity to reach it. In Python and Rust.
- [An app for people with just a browser](../../examples/hosted_peer/README.md):
  a host serves their records, and they keep the keys. In Python and Rust.

## Work with the rest of atproto

- [Bring a Bluesky identity to your app](../../examples/bluesky_signup/README.md):
  someone vouches for your app with one record in the repo they already have.
- [A sensor other software can read](../../examples/sensorthings_interop/README.md):
  FastATP signs the readings, and somebody else's package reads them.

## Keep it running

- [Keys, backups and recovery](../../examples/hygiene/README.md): what to
  store, what to back up, and what to do when something is lost.
