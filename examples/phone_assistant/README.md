# phone_assistant: a phone operates an assistant on a Pi at home

An assistant runs on a Raspberry Pi at home, and its owner's devices
operate it. The Pi holds the assistant's pen and never hands it out. A
device asks by writing a request record in its own repo, signed with its
own pen. The Pi acts only when the device speaks for it, which means a
delegation record in the Pi's own repo names it. Adding a device is writing
that record, and revoking the device is deleting it: absence is revocation.

The same example is written in both languages:

- Python: [`assistant.py`](assistant.py). Run `python assistant.py`.
- Rust: [`phone_assistant.rs`](../../rust/crates/fastatp/examples/phone_assistant.rs).
  Run `cargo run --example phone_assistant --features http,axum` from `rust/`.

Both demos run on 127.0.0.1, which stands in for the home network, and
both run as tests: `tests/test_phone_assistant.py` and
`cargo test -p fastatp --all-features --example phone_assistant`.

## Two kinds of device

| Device | Its identity | How its request reaches the Pi |
| --- | --- | --- |
| Phone | a `did:key`, with a repo in memory; it serves nothing | it pushes each request's proof to the Pi's push intake (`push_proof` to `PUSH_INTAKE_PATH`) |
| Laptop | a `did:web` on the home network, from `Identity.bootstrap`, serving its DID document and repo | the Pi follows its repo for as long as it is delegated (`follow_delegates`) |

The Pi's handler is the same for both: one `on` for the request type and
one `speaks_for` check. A request from a device that speaks for the Pi gets
a `done` record in the Pi's repo; any other request is refused, and the
demo keeps a list of who was refused.

The demo delegates both devices, and each is answered. The phone asks
once. The laptop writes its request again until the Pi, which has just
begun to follow it, hears one. Then the demo deletes the phone's
delegation. The phone asks again, the request still
reaches the Pi, and the Pi refuses it. Last, it deletes the laptop's
delegation, and the Pi stops following the laptop.

Following and acting are two separate decisions. Following decides only
what the Pi hears. `speaks_for` decides what it acts on, at the moment each
request arrives, so a revoked phone can still push but is refused. Deleting
a delegation ends the laptop's follow at once. A delegation that expires
without being deleted ends the follow only at the next change to the
delegations, but `speaks_for` refuses the laptop from the moment it
expires.

## How a device reads the answer

The answer is a record in the Pi's repo, not a reply on a held connection.
A device that wants it follows the Pi's repo, or fetches the record from
the Pi's host when it next looks. The demo reads the Pi's repo directly to
keep the example short.

## Overlay or plain HTTPS

The demo runs on plain HTTP on 127.0.0.1. In a real home, the Pi's host
has to be reachable from wherever the phone is, and there are two ways to
do that:

- **Plain HTTPS.** The Pi's push intake and repo are served at a public
  name with a real certificate. That keeps the assistant's actions safe: a
  pushed request is acted on only if its proof verifies and its writer
  speaks for the Pi, and everything else is refused. It does not keep the
  records secret. The Pi's repo, with every answer in it, is readable by
  anyone who reaches the name, and so is a laptop's repo with its requests.
  If those records are private, gate the repos as
  [`hosted_peer`](../hosted_peer/README.md) does, with capability records
  and the doorman. The laptop, if it is followed from outside
  the home, needs a public name for its DID document and repo too.
- **The FastATP overlay.** The devices and the Pi reach each other over
  WireGuard and nothing is public. A `did:web` device names its WireGuard
  endpoint in its DID document. A `did:key` phone has no DID document, so
  its WireGuard key reaches the Pi through a pushed self-attestation (the
  private-channel flow) instead. The overlay needs root and kernel
  WireGuard, so the demo does not run it; it has not been run end to end
  for this example yet.

Neither way trusts the network. The Pi trusts a request because its proof
verifies under the device's key and a delegation names the device, never
because of the address it came from.

## What this writes by hand

1. **The laptop's server, in Rust.** Python's `identity.create_server`
   serves an identity's repo and documents in one call. Rust has no such
   helper, so the example opens a `Repo` on the identity's storage and
   builds a `PeerServer` from it, as `two_peers.rs` does.
2. **Waiting for the answer.** A follow that has just begun hears what is
   written next, so the demo writes the laptop's request again until the
   Pi answers, and fails if it never does. A device the Pi has long
   followed writes once and reads the answer later.

## A limit this found

`follow_delegates` resolves every delegated device, a `did:key` phone
included. A `did:key` has no DID document to name a repo host, so the phone
is never followed, which is right, but the Pi logs a warning for it and
tries again at every change to its delegations. A `did:key` device should
be skipped before resolving.
