# 0014: Peers check continuity strictly by default

- Date: 2026-12-22
- Status: accepted
- Tenets served: no trusted third party (1); symmetric peers (3); no
  shared secrets (7)

## Problem

A `did:web` is a name on a domain, and whoever serves the domain serves
its document. Until now, a peer built with no resolver named read
documents with the plain web resolver, which checks no continuity chain.
So a host that serves a peer's document could swap the signing key in
it, and every default FastATP follower took the swap as a key rotation:
the host became the user. Only a builder who chose `ContinuityResolver`
noticed, and its default (not strict) still let a host downgrade a
pretty DID to a plain one by removing its twin from the document.

That makes the host a trusted third party for every identity it
serves, which is the one thing a FastATP identity exists to avoid.

## Decision

A peer checks continuity strictly unless its builder says otherwise.

- **The default resolver is strict.** In Python, a `Peer` or `PeerApp`
  with no resolver named resolves through `default_resolver`, a
  `ContinuityResolver` over `web_resolver`. In Rust, where a resolver is
  always named, `resolver::default_resolver()` builds the same thing,
  and the examples and docs use it.
- **`ContinuityResolver` is strict unless told not to be.** Python
  `ContinuityResolver(strict=False)` and Rust
  `ContinuityResolver::new(..).strict(false)` opt out.
- **What strict refuses.** Every DID with no continuity chain: every
  `did:web` FastATP did not mint, and every `did:plc`, which is nearly every
  Bluesky account (a Bluesky account on a `did:web` is refused too,
  unless it has a chain). A `did:key` is still taken: its key is its name, so
  there is nothing for a host to swap.
- **How a builder opts out.** By naming a resolver: `web_resolver` (no
  check), a non-strict `ContinuityResolver` (checks the FastATP
  identities it can and takes the rest), or a resolver of their own,
  `did:plc` included. The opt-out is visible in the code that makes it.

## Why

Bluesky is to `did:plc` as FastATP is to `did:web`. Every FastATP peer
keeps its own pen, which rules out a `did:plc` held by a hosting PDS;
so FastATP identities are `did:web`, and a `did:web` is only as safe
from its host as the chain behind it. Checking that chain by default is
what lets a domain host serve an identity (the comfort users expect)
without being able to become it.

A hosted `did:plc` account always trusts its current host: the host
holds the signing key, and the user's rotation key can take the
identity back but not stop the host acting while the account stays
there. FastATP strict makes that trust unnecessary. A builder who wants
to lean on it, because their users already do, opts in by naming a
resolver.

## Consequences

- **Breaking, in both languages.** A peer that followed or verified a
  non-FastATP identity with the default resolver now refuses it. The
  refusal says the DID has no continuity chain and that naming a
  resolver opts out.
- **The fork is deliberate and one way.** A strict FastATP peer does
  not take Bluesky identities; Bluesky can still read a FastATP peer's
  public repo.
- **Reading wider atproto from a strict mesh.** One peer the mesh trusts
  runs non-strict, reads wider atproto, and re-signs what it passes on
  into its own repo, which the strict peers follow. A personal peer on a
  home network is its own host and can reasonably be that peer; strict
  app peers hang off it by delegation.
- An example that reads wider atproto names a non-strict resolver and
  says why. None does today: `examples/bluesky_peer` publishes and
  resolves nobody else, and the hub-and-spoke and device fleet examples
  now rely on the strict default. The README says the default out loud,
  and so will `docs/TOPOLOGIES.md` when it lands.
