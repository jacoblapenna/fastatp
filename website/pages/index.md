<h1>
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="../../brand/lockup-light.svg">
    <img src="../../brand/lockup-dark.svg" alt="FastATP" width="420">
  </picture>
</h1>

FastATP is a framework for building apps and data pipelines on symmetric
atproto peers. A composable personal data server, run as a Rust or Python
library, that owns its private key and never shares it.

<figure class="film">
  <video poster="../video/crud-flipped.png" width="1280" height="720" autoplay muted loop playsinline controls aria-label="Two ways to share data, side by side. Traditional CRUD: a user sends a secret to a server to log in, gets a token back, and sends that token with every create, read, update and delete. FastATP symmetric peers: each peer keeps create, update and delete inside, signs every change with a key that never leaves it, and lets only signed records cross, both ways, which the other peer checks."><source src="../video/crud-flipped.mp4" type="video/mp4" media="(prefers-reduced-motion: no-preference)"></video>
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

To see it run, [start with the tutorials](#start-with-the-tutorials), or
[hand it to your agent](#hand-it-to-your-agent). To read first, [dive
in](#dive-in).

## Start with the tutorials

Watch FastATP peers run on your own machine, in Docker, played step by step
in your browser by a demo engine that is itself built on FastATP.

```bash
git clone https://github.com/jacoblapenna/fastatp
cd fastatp/tutorials/lab
./lab.sh conductor
```

[All the tutorials](tutorials.md), in order.

## Hand it to your agent

Most people will meet this library through a coding agent, so the site is
built for one. Give yours either of these:

- <https://fastatp.com/llms.txt>: every page on this site, each with a
  markdown copy. <https://fastatp.com/llms-full.txt> is the core of it in
  one file.
- [The page for coding agents](../../tutorials/AGENTS.md): how an agent
  runs a tutorial by itself, in about five minutes, and answers from what
  the machines did.

## Install

FastATP is one core, written in Rust, with a Rust crate and a Python
package in front of it. The two carry the same version and put the same
bytes on the wire.

```bash
cargo add fastatp      # Rust
pip install fastatp    # Python
```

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

## Writing

[Read the essays](essays.md). The first is on why authenticity gains value
as software gets cheap.

## Resources

- [The resources](../resources/README.md): an interactive explainer of how
  a repo's tree keeps its records in order.
- [The docs](../docs/README.md): the design notes on PeerApp (the framework
  you build tools, agents and workloads with), hosted peers that never hold
  your key, running the tests, and how FastATP differs from the `atproto`
  Python SDK, the Rust atproto toolkits and the Python WireGuard tools.
