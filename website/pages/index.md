<h1 class="slogan">Secrets were made to be kept.</h1>

FastATP is a Python and Rust library that turns anything into an
[atproto](https://atproto.com) peer. A **peer** holds its own key, signs what
it writes, and chooses who it shares with.

[See it run](#see-it-run) · [Install](#install) ·
[Hand it to your agent](#hand-it-to-your-agent)

## FastATP in 90 seconds

<figure class="film square">
  <video poster="../video/what-is-fastatp.png" width="1080" height="1080" autoplay muted loop playsinline controls aria-label="Things become peers, each with its own key. Alice signs a note and Bob checks it. A private tunnel opens once Alice admits Bob and Bob chooses to listen, and deleting her yes closes it. Every hop adds its signature. Then two people talk directly, two wells keep an aquifer level, and an assistant takes sealed bids, all from the same pieces."><source src="../video/what-is-fastatp.mp4" type="video/mp4" media="(prefers-reduced-motion: no-preference)"></video>
  <img class="still" src="../video/what-is-fastatp.png" width="1080" height="1080" alt="Things become peers, each with its own key. Alice signs a note and Bob checks it. A private tunnel opens once Alice admits Bob and Bob chooses to listen, and deleting her yes closes it. Every hop adds its signature. Then two people talk directly, two wells keep an aquifer level, and an assistant takes sealed bids, all from the same pieces.">
  <figcaption>No sound needed.</figcaption>
</figure>

## Why now

Every peer has to run software. That was always the cost, and it was too
high. But software keeps getting cheaper to build and maintain, so I think
peers that deal with each other as equals might finally have their day.

## What you can build

- **People who talk directly.** An app introduces them, then steps aside.
  [Pick a shape](../../docs/TOPOLOGIES.md)
- **Machines that run themselves.** Each follows the other, with nothing in
  the middle. [The fleet example](../../examples/device_fleet/README.md)
- **Agents that take sealed bids.** One signed request goes out, and signed
  bids come back. [The ride-hailing tutorial](../../tutorials/HOOT.md)

The same pieces also make
[a hub for your own devices](../../examples/hub_and_spoke/README.md),
[an app for people with just a browser](../../examples/hosted_peer/README.md),
[a Bluesky host for stubborn humans](../../examples/bluesky_peer/README.md)
and [a sensor other atproto software can read](../../examples/sensorthings_interop/README.md).

## What it takes

- **Something to run.** A peer is a few lines of Python or Rust.
  [Build one](../../docs/BUILDING.md), or
  [let a host serve it](../../docs/HOSTED-PEERS.md) while you keep the key.
- **A way to connect.** Your app composes how peers discover one another. One
  side of each private pair must be reachable. If neither is, a relay can carry
  the encrypted WireGuard traffic without being able to read it.
  [How private repos connect](../../docs/TOPOLOGIES.md#where-a-private-repos-tunnel-ends)
- **A repo per audience.** To share less, make another private repo.
  Here, private repos and their DIDs are cheap. They just branch off the main
  identity's repo, and the scope of each one composes.
  [Why access works this way](../../docs/decisions/0016-a-grant-is-a-whole-repo.md)
- **Some patience.** It is young, with one maintainer and no outside security
  audit. [Where it stands](status.md)

## See it run

You need git and Docker with the compose plugin. The first chapter takes a few
minutes.

```bash
git clone https://github.com/jacoblapenna/fastatp
cd fastatp/tutorials/lab
./lab.sh conductor
```

Open <http://localhost:8080>, or browse [all the tutorials](tutorials.md).

## Install

```bash
pip install fastatp    # Python
cargo add fastatp      # Rust
```

Then [sign your first record](../../README.md#sign-a-record-verify-it-elsewhere).

## Hand it to your agent

- <https://fastatp.com/llms.txt> lists every page, each with a markdown copy.
  <https://fastatp.com/llms-full.txt> is the core of it in one file.
- [The page for coding agents](../../tutorials/AGENTS.md) shows an agent how
  to run a tutorial by itself.

## Dive in

- [The philosophy](../../PHILOSOPHY.md): what FastATP is, and what it forbids.
- [The docs](../docs/README.md) and [the README](../../README.md).
- The API, [for Python](../api/README.md) and
  [for Rust](https://fastatp.com/api/rust/fastatp/).
- [Agents on atproto](atproto-agents.md): agents that never log in.
- [The essays](essays.md) and [the explainers](../resources/README.md).
- [When MCP or A2A is the better choice](../../README.md#when-mcp-or-a2a-is-the-better-choice).
- [The code on GitHub](https://github.com/jacoblapenna/fastatp).

FastATP is not affiliated with Bluesky, and it is not FastAPI.
