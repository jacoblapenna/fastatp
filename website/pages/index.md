<h1 class="slogan">Secrets were made to be kept.</h1>

FastATP is a Python and Rust library that lets a program, a device or a
person keep their own signed records and share them without ever sharing a
password. It makes atproto peers for apps, agents, sensors, fleets, and
stubborn humans.

[See it run](#see-it-run) · [Install](#install) ·
[Hand it to your agent](#hand-it-to-your-agent)

## FastATP in 90 seconds

<figure class="film square">
  <video poster="../video/many-shapes.png" width="1080" height="1080" autoplay muted loop playsinline controls aria-label="A cartoon goose is told to turn off a switch and can't tell who sent the message. FastATP gives each sender its own signing key, and the same signed peers rearrange into home devices, a mesh, a host for people, an agent taking bids and a river gauge."><source src="../video/many-shapes.mp4" type="video/mp4" media="(prefers-reduced-motion: no-preference)"></video>
  <img class="still" src="../video/many-shapes.png" width="1080" height="1080" alt="A cartoon goose is told to turn off a switch and can't tell who sent the message. FastATP gives each sender its own signing key, and the same signed peers rearrange into home devices, a mesh, a host for people, an agent taking bids and a river gauge.">
  <figcaption>Who said that? A goose finds out. No sound needed.</figcaption>
</figure>

## One library, many shapes

A **peer** holds its own key, writes to its own repo, and checks what it
reads from everyone else. Everything else is how you arrange them:

- **Your own devices.** One signed record lets a device in. Delete it and
  the device is out.
  [The hub example](../../examples/hub_and_spoke/README.md)
- **Machines that follow each other.** Each follows the next from its
  identity alone, with no central server.
  [The fleet example](../../examples/device_fleet/README.md)
- **People with just a browser.** A host keeps the records, and the keys
  stay with the people.
  [The hosting example](../../examples/hosted_peer/README.md)
- **An agent that needs a ride.** It writes one signed request, and every
  bid comes back signed.
  [The ride-hailing tutorial](../../tutorials/HOOT.md)
- **A gauge for everyone.** It speaks atproto, so other atproto software
  can read it.
  [The sensor example](../../examples/sensorthings_interop/README.md)

## In plain words

Most software proves who you are with a secret: you send a password or a
token, and hope everyone who handles it is careful. FastATP never sends one.
A peer signs what it writes with a key it keeps, and anyone it shares with
can check the signature.

It builds on [atproto](https://atproto.com), the open protocol under
Bluesky, and uses it for more than social posts. FastATP is not affiliated
with Bluesky, and it is not FastAPI.

It is also young. [Where it stands](status.md) says what has been checked
and what has not, and the README says when
[MCP or A2A is the better choice](../../README.md#when-mcp-or-a2a-is-the-better-choice).

## See it run

Watch FastATP peers run on your own machine, in Docker, played step by step
in your browser by a demo engine that is itself built on FastATP.

```bash
git clone https://github.com/jacoblapenna/fastatp
cd fastatp/tutorials/lab
./lab.sh conductor
```

[All the tutorials](tutorials.md), in order.

## Install

FastATP is one core, written in Rust, with a Rust crate and a Python
package in front of it.

```bash
pip install fastatp    # Python
cargo add fastatp      # Rust
```

[Sign a record and verify it elsewhere](../../README.md#sign-a-record-verify-it-elsewhere),
then [build an app](../../docs/BUILDING.md).

## Hand it to your agent

Most people will meet this library through a coding agent, so the site is
built for one. Give yours either of these:

- <https://fastatp.com/llms.txt>: every page on this site, each with a
  markdown copy. <https://fastatp.com/llms-full.txt> is the core of it in
  one file.
- [The page for coding agents](../../tutorials/AGENTS.md): how an agent
  runs a tutorial by itself, in about five minutes, and answers from what
  the machines did.

## Under the hood

<figure class="film">
  <video poster="../video/crud-flipped.png" width="1280" height="720" muted loop playsinline controls aria-label="Two ways to share data, side by side. Traditional CRUD: a user sends a secret to a server to log in, gets a token back, and sends that token with every create, read, update and delete. FastATP symmetric peers: each peer keeps create, update and delete inside, signs every change with a key that never leaves it, and lets only signed records cross, both ways, which the other peer checks."><source src="../video/crud-flipped.mp4" type="video/mp4" media="(prefers-reduced-motion: no-preference)"></video>
  <img class="still" src="../video/crud-flipped.png" width="1280" height="720" alt="Two ways to share data, side by side. Traditional CRUD: a user sends a secret to a server to log in, gets a token back, and sends that token with every create, read, update and delete. FastATP symmetric peers: each peer keeps create, update and delete inside, signs every change with a key that never leaves it, and lets only signed records cross, both ways, which the other peer checks.">
  <figcaption>Traditional CRUD sends a secret with every request. FastATP peers keep create, update and delete local, and only signed records cross. <a href="../essays/local-cud-not-remote-crud.md">Read the essay that walks through it.</a></figcaption>
</figure>

---

## The future I want

The future I want looks less like browsing and more like asynchronous,
distributed workloads; cryptographically provable chains of custody; and
humans in the mix where humans still want to be. I believe:

**Secrets should be kept, not shared.** A FastATP peer signs with a key
that never leaves it. You can bolt OAuth onto it, but it was built so that
nothing secret ever has to cross the wire.

**Authenticity will be the coin when content and code are cheap.** People
increasingly reach information through models and agents rather than
through pages they click. As content and code generation get cheaper,
authenticity and proof-of-origin become more valuable. Every FastATP
record is signed, so anyone can check where it came from.

**Data, not calls.** This is my alternative to MCP. As workloads become
more distributed, longer-running, and more asynchronous, signed data will
become the grammar. There are no calls here. There are only commits to your
own repo, and the peers that follow it.

**Privacy should be yours to grant.** A FastATP repo can be private, and
you decide who reaches it. One party has to knock, and the owner has to
admit them. Access is granted by publishing a capability record and revoked
by deleting it. No password crosses the wire.

I believe atproto is a foundation for one possible solution. FastATP is an
experiment in how we get there from atproto. It keeps atproto's bytes on
the wire, drops the login, and puts private repos behind WireGuard. This is
just my attempt at a future I want. Adoption by
the community is what decides whether it is the future.

---

## Dive in

- [Where it stands](status.md): what has been checked and by what, what
  has not, and the known limits.
- [The README](../../README.md): what FastATP does, in full.
- [Agents on atproto](atproto-agents.md): agents that sign their own
  records and never log in, and how that compares with agents on a hosted
  PDS.
- [The Rust crate](../../rust/crates/fastatp/README.md): the same, for a
  peer written in Rust.
- [The philosophy](../../PHILOSOPHY.md): the seven tenets, and what they
  forbid.
- The API reference, [for Python](../api/README.md) and [for
  Rust](https://fastatp.com/api/rust/fastatp/).
- [The GitHub repo](https://github.com/jacoblapenna/fastatp): the code,
  the issues, and the changelog.
- [The essays](essays.md): the first is on why authenticity gains value as
  software gets cheap.
- [The resources](../resources/README.md): an interactive explainer of how
  a repo's tree keeps its records in order.
- [The docs](../docs/README.md): the design notes on PeerApp (the framework
  you build tools, agents and workloads with), hosted peers that never hold
  your key, running the tests, and how FastATP differs from the `atproto`
  Python SDK, the Rust atproto toolkits and the Python WireGuard tools.
