# 0012: A private channel rides its host's tunnel

- Date: 2026-12-08
- Status: accepted
- Tenets served: no trusted third party (1); symmetric peers (3); no
  shared secrets (7)

## Problem

A private channel is a throwaway repo with its own `did:key`, hosted
gated beside the peer's other repos, that one counterpart may read. A
signed attestation says where it is.

For each channel, `PeerApp.open_private_channel` also minted a WireGuard
key that no interface holds. The attestation carried that key, and
`follow_attested` put a peer under it on the follower's interface.

A WireGuard interface has one private key of its own and any number of
peers. A handshake completes only with whoever holds the private half of
the key it was addressed to. The channel's private key was made, kept in
the `PrivateChannel` object and installed nowhere, so on a real interface
nobody answers. Checked with two network namespaces: the channel's
address is unreachable through a peer under the channel's key, and
reachable through a peer under the host's interface key.

It was not seen because every test of a private channel ran on the
in-memory interface, which holds a peer list and shakes no hands. The
real-tunnel test covers grants, where each end uses its interface's own
key, and those work. So do the tutorials, which make their channels by
hand: a `did:key` repo registered gated on the peer's one server, reached
through the peer's one WireGuard key, told apart by `?did=`.

The design never asked for a key per channel. `docs/PEERAPP.md` calls the
server an apartment building with one front door, and rules out an
endpoint per channel as the wrong default. ADR 0002 added "private
channels derive their address from the channel's own fresh key" when it
removed the address allocator, and that sentence is the slip.

## Decision

1. **A channel has a signing key and no WireGuard key.** Its `did:key`
   signs its commits. The tunnel it is reached through is its host's.
2. **An attestation's `wg_public_key` is the key of the interface the
   repo is reached through**, and its `endpoint` is that interface's
   `wg://[host:port]?pubkey=..`, the same value and the same shape as the
   `WireGuardFirehose` entry of a DID document. For a requester's
   self-attestation this was always so. For a service's engagement
   attestation it is the change. The record's fields and their names do
   not change.
3. **The channel is told apart by its DID.** The follower reaches the
   host at the overlay address the host's key derives (ADR 0002) and asks
   for the channel with `?did=`, as for any hosted repo. Whether it may
   read is the capability record in the channel, as before.
4. **An interface says what its own public key is.** A channel can only
   be attested by a peer that knows the key its interface holds. The
   `wg` tool is asked (`wg show <ifname> public-key`); the in-memory
   interface is given one or makes one up; a builder with another
   interface says it.
5. **The follower sets the peer's endpoint when the attestation names
   one and the peer is new to the interface.** A peer that was already
   there keeps the address it had, whatever a record says about its key. The follower is the side that sends the first packet, so it is
   the side that needs an address to send to, and the attestation is
   where that address is signed. A host learns a follower's address from
   its first packet, as it always did.
6. **`follow_attested` dials the overlay address when it is given no
   URL.** It used to dial the attestation's endpoint host, which is a
   UDP address for WireGuard and never was an HTTP one.

Rejected: an interface per channel, holding the channel's key. It keeps
the old meaning of the field at the cost of a network interface, a UDP
port and a firewall rule per reply, which is what the apartment building
was chosen to avoid.

## Consequences

- Private channels work on a real WireGuard interface, and a test with
  two network namespaces holds a Rust peer and a Python peer to it.
- Two channels on one host have the same overlay address. Nothing told
  them apart by address: the doorman reads `?did=` and the channel's own
  records.
- A follower's peer entry for a channel is its peer entry for the host.
  If it already had one (it was granted by that host, say), following
  the channel changes nothing on the interface and ending the follow
  takes nothing off: the release rules of `follow_attested` already keep
  a peer that a live capability names or that was there before.
- The Rust crate needs no X25519 key generation, so no new primitive
  dependency.
- Python, in 0.4.x: `PrivateChannel.wg_public_key` and `.tunnel_ip` are
  the host's. `PrivateChannel.wg_private_key` stays as a field, always
  empty, and goes in 0.5.0. An app whose interface cannot say its key,
  and that was not told it, cannot open a channel and says so.
- Compatibility across releases: the record did not change shape. An
  older follower reading a new attestation adds the host's key as a
  peer, which is right. A new follower reading an older attestation adds
  the channel's key, which reaches nothing on a real interface, as
  before.
- ADR 0002's last consequence ("Private channels derive their address
  from the channel's own fresh key") is replaced by this record. The
  rest of ADR 0002 stands, and this record leans on it.
