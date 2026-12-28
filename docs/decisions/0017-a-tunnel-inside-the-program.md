# 0017: A WireGuard tunnel inside the program

- Date: 2026-12-28
- Status: accepted
- Tenets served: symmetric peers (3); transport-agnostic core (5)

## Problem

`authz::WgTool`, the one enforcing interface FastATP shipped, runs the `wg`
tool on an interface of the system's. That takes root or `CAP_NET_ADMIN`,
which an app someone starts with a click, a container on a rented host and a
phone do not have.

It also makes several peers on one machine awkward, and that is a shape
FastATP encourages: a personal and a company identity, or a few agents with a
key each. An interface has one peer list and an app's reconciler owns it, so
each app needs an interface of its own. Two system interfaces both cover the
overlay's one /64, so the second app's packets leave by the first interface
until an administrator adds a route for every peer.

`docs/DIRECT.md` told a builder to write the tunnel themselves. The apps that
needed one each wrote nearly the same several hundred lines.

## Decision

The `fastatp` crate has a feature, `tunnel`, off by default.
`tunnel::Tunnel` is WireGuard (gotatun) with TCP inside it (smoltcp), in the
program, over a UDP socket the application binds. It is a
`WireGuardInterface`, it gives a source its `connector`, and `Tunnel::listen`
gives a listener for `Serving::on`.

- **A feature and not a crate.** Nobody compiles it without asking, and no
  type of gotatun's or smoltcp's is in the API, so a new release of either
  is not a breaking release of `fastatp`.
- **It is not privileged.** `WgTool` and the trait stay, and the default is
  still no interface at all. It speaks plain WireGuard, so the other end can
  be the system's.
- **How peers meet stays the application's.** It does no hole punching, runs
  no relay and names no server.
- **A second source of cryptography, and a reputable one.** FastATP never
  rolls its own and prefers one dependency, but WireGuard's handshake and
  encryption are not in the one it has. gotatun is Mullvad's, a fork of
  Cloudflare's BoringTun. It had an independent audit in February 2026 and
  released eight times between August and December 2026. Its three published
  security advisories, all of October 2026, were fixed by 0.10.1; FastATP
  asks for 0.11 or later. Signing, verifying and everything in
  `fastatp-core` are as they were.

## Consequences

- The workspace's minimum Rust goes from 1.89 to 1.95, which gotatun needs.
  That holds for every feature: one minimum for the crate is simpler to keep
  than two.
- gotatun is MPL-2.0. Its own files stay under that licence; FastATP and what
  is built on it do not change theirs.
- A tunnel runs a thread with a runtime of its own, because
  `WireGuardInterface` is not async and whoever calls it waits. ADR 0015 said
  the crate starts no runtime; this is the one that does, when asked.
- A peer that is taken off has its open connections cut at once.
- Python has no such tunnel yet. A Python peer uses `WgToolInterface`.
