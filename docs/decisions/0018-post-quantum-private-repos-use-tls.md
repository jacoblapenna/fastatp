# 0018: Post-quantum private repos use TLS 1.3 inside the tunnel

- Date: 2026-12-28
- Status: accepted; built in Rust and Python, and on by default for private
  repos
- Tenets served: no trusted third party (1); symmetric peers (3); no shared
  secrets, ever (7)
- Amends: ADR 0004, "The WireGuard private channel", which expected a
  preshared key

## Problem

A private repo is read through a WireGuard tunnel. WireGuard agrees its keys
with X25519, an elliptic curve, and a large enough quantum computer breaks
those. Nobody is known to have one. But traffic can be recorded today and
opened when somebody does, so for a private repo the risk has already
started. A signature is different: it only has to hold until it is replaced.

ADR 0004 left this open and guessed at the fix: a post-quantum preshared key.

## The rule this was decided by

FastATP does not invent cryptography, and it does not invent handshakes
either. A handshake can be made only of sound parts and still be broken by
how they are put together. We use one that professionals already trust in
enterprise systems, from a library with a record of being maintained.

## Decision

**A private repo is served over TLS 1.3, inside the WireGuard tunnel, with
the key exchange `X25519MLKEM768`.**

- **Both, never one instead of the other.** WireGuard stays as it is and
  still decides who can connect. TLS mixes X25519 with ML-KEM-768, so what a
  repo says stays secret as long as either one holds.
- **On by default for private repos, with a way out for each repo.** This is
  the shape of ADR 0014. A builder who writes only `public=False` in Python,
  or `Hosting::gated()` in Rust, gets it. Turning it off for one repo has to
  be written out: `public=False, pq_tunnel=False`, or
  `Hosting::gated().pq_tunnel(false)`. A public repo is
  not affected: it has nothing to hide.
- **Refused, never downgraded.** Only `X25519MLKEM768` is offered and only it
  is accepted. A peer without it gets an error that says so. A quiet fallback
  would leave a builder believing a repo was protected when it was not.
- **WireGuard still says who is there.** The TLS key is made fresh when a
  peer starts, is sent as a raw public key with no certificate, and is not
  checked against a name. There is no certificate authority, because that
  would be a trusted third party. The doorman goes on asking what it asks
  now: which WireGuard key did this come from, and is there a grant for it?
- **A reader uses it by itself at an address inside the tunnel.** An address
  that a WireGuard key derives is known to be inside, so a source there uses
  it unless told not to, and so does a proof pushed there. At any other
  address, or a name, the reader has to say so: FastATP cannot tell that it
  is inside a tunnel, and does not guess from what DNS or the host answers.
  What FastATP follows with no source of the builder's (a delegated device, or
  an attested channel by URL) has nowhere to say so: a private repo followed
  that way is served at the address its host's key derives, or turns this off.
- **One port, both ways.** A server looks at the first byte of a connection:
  TLS starts with one that no HTTP request does. So a public repo and a
  private one can share a port, and a repo's own setting decides.
- **Only a reader who is let in is told.** It gets `PostQuantumRequired`. A
  stranger gets the answer it always got, so it still cannot learn that the
  repo is there.
- **A browser on the web is not asked for it.** A browser cannot speak TLS to
  a key with no certificate. One that the browser gate names reads over its
  host's HTTPS, outside the tunnel, and that is the host's to set up. From an
  address inside the tunnel there is no exception.
- **The exchange is named in one place** in the code, so it can be replaced,
  as ADR 0004 asks of the signing algorithms.

## The standards

| What | Where | Status |
| --- | --- | --- |
| TLS 1.3 | [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) (July 2026), which replaced RFC 8446 | Standards Track |
| `X25519MLKEM768` in TLS 1.3, code point 0x11EC | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) (August 2026) | Standards Track; "Recommended: Y", the only one of its three exchanges that is |
| ML-KEM | [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) (August 2024) | NIST standard |
| Raw public keys in TLS | [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250) (June 2014) | Standards Track |

RFC 10024 also gives the best reason not to build our own. Of its way of
mixing the two secrets it says: "The security analysis relies crucially on
the TLS 1.3 message transcript, and one cannot assume a similar hybridization
is secure in other protocols."

The code is rustls with AWS's aws-lc-rs. The `fastatp` crate already uses
both for HTTPS.

## What else we looked at

**Change WireGuard's own handshake, as Tailscale does.** Tailscale [shipped
this](https://tailscale.com/blog/pqc-key-exchange) on 2 December 2026, in [its
Go fork of WireGuard](https://github.com/tailscale/wireguard-go/blob/HEAD/device/noise-protocol.go).
It mixes ML-KEM-768 into WireGuard's first two messages, which also hides the
addresses inside the tunnel. We did not choose it because:

- We would have to port the changed handshake and keep it. gotatun, the
  WireGuard library `fastatp::tunnel` uses, does not have it.
- Both ends must be set the same way, and in Tailscale a central service says
  which peers can. FastATP has no such service, and tenet 1 says it never
  will.
- Ordinary WireGuard cannot speak it, so a peer on the system's interface
  would be left out.
- It is weeks old, and we found no published audit of it.

**Agree a preshared key inside a plain tunnel, as Mullvad does.** This is the
idea ADR 0004 had, and it works with ordinary WireGuard. [Mullvad's
app](https://github.com/mullvad/mullvadvpn-app/blob/HEAD/docs/architecture.md)
has had it [on by default on some platforms since
2024](https://github.com/mullvad/mullvadvpn-app/blob/HEAD/CHANGELOG.md). We did not choose it
because:

- It locked a peer out when we tried it. Two peers on the kernel's WireGuard
  shared a key; one restarted and forgot it. The other still demanded it, and
  the exchange that would mend it runs inside the tunnel that no longer opened.
- Mullvad avoids that with a fresh WireGuard key for each tunnel. A FastATP
  peer's address comes from its key (ADR 0002), so its address would change
  each time.
- The message exchange would be ours to design. Mullvad's is made for a
  client and Mullvad's servers, not two equal peers, and its code is GPL-3.0.
- Two peers would hold a shared secret, which tenet 7 rules out.

**Wait for WireGuard to do it.** We know of no date, and traffic is being
sent now.

## What it does not do

- **It does not hide who is talking.** Someone who recorded the traffic and
  later breaks WireGuard learns the two WireGuard keys, the addresses and
  ports inside the tunnel, and when and how much was sent. We accept that.
  Most of it is not secret: a peer that advertises its WireGuard key does so
  in its DID document, the address inside the tunnel is computed from that
  key, and whoever records the packets already sees the outside addresses,
  the times and the sizes. What is new to them is certainty about which peer
  spoke to which, and that matters most for a peer that shared its key only
  in private. The repo asked for and the records are inside TLS and stay
  hidden.
- **It does not stop an attacker who has a quantum computer at the time of
  the connection.** They could pretend to be a peer's WireGuard key, and TLS
  relies on WireGuard for that. This protects today's traffic from
  tomorrow's computer. Post-quantum proof of who is there is a later
  decision.

## Consequences

- **Breaking.** Both ends of a private repo have to upgrade together, or the
  host turns it off for that repo.
- Data is encrypted twice, and each new connection makes one more handshake.
  In a trial between two `fastatp::tunnel` peers on one machine it took about
  27 ms the first time and 2 ms after one of them restarted. The same trial
  reconnected after the restart, and refused a reader that offered only
  X25519.
- Python cannot do this with its own `ssl` module on every version FastATP
  supports: only 3.15 can name the exchange to use, and an older system
  OpenSSL does not have it. So the core does it for both languages
  (ADR 0005): `fastatp_core::pq_tunnel` takes bytes in and gives bytes out,
  and opens no socket. Tests have a Python peer and a Rust peer read each
  other's private repos, and refuse each other when either lacks it.
- The Python wheel now has aws-lc-rs compiled in. Building FastATP from
  source needs a C compiler as well as Rust; installing a wheel does not.
- It works over the kernel's WireGuard. One test has a Rust peer read across
  it at either end, and another has a Python peer and a Rust peer answer each
  other in private, with neither told to use it.
- A program that reads private repos with an HTTP client of its own needs the
  exchange too. Python has a transport for `httpx` and a socket for
  `websockets` (`fastatp.pq_tunnel`). Another TLS 1.3 client has to offer
  `X25519MLKEM768` and take a raw public key where a certificate usually is.
  `curl` does not take one, so it cannot read a private repo in the tunnel
  unless the repo has this turned off.
- If WireGuard gets a standard post-quantum handshake, the TLS layer can go,
  in a new record.
