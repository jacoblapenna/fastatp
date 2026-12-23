<!-- markdownlint-disable MD033 -->
<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/jacoblapenna/fastatp/main/brand/lockup-dark.svg">
    <img src="https://raw.githubusercontent.com/jacoblapenna/fastatp/main/brand/lockup-light.svg" alt="FastATP" width="420">
  </picture>
</h1>

<p align="center">
  <strong>A framework for building apps and data pipelines on symmetric atproto peers: a public and private composable PDS, and an alternative to MCP and A2A where work travels as signed records, not calls.</strong>
</p>

<p align="center">
  <a href="https://github.com/jacoblapenna/fastatp/actions/workflows/test.yml?query=branch%3Amain"><img src="https://img.shields.io/github/actions/workflow/status/jacoblapenna/fastatp/test.yml?branch=main&label=tests&labelColor=20242a" alt="tests on main"></a>
  <a href="https://pypi.org/project/fastatp/"><img src="https://img.shields.io/pypi/v/fastatp?label=pypi&labelColor=20242a&color=a84300" alt="the release on PyPI"></a>
  <a href="https://github.com/jacoblapenna/fastatp/tags"><img src="https://img.shields.io/github/v/tag/jacoblapenna/fastatp?label=latest%20tag&labelColor=20242a&color=a84300" alt="the latest tag, release candidates included"></a>
  <a href="https://github.com/jacoblapenna/fastatp/blob/main/rust/Cargo.toml"><img src="https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fjacoblapenna%2Ffastatp%2Fmain%2Frust%2FCargo.toml&query=%24.workspace.package.version&label=main&prefix=v&labelColor=20242a&color=a84300" alt="the version on main"></a>
  <a href="https://pypi.org/project/fastatp/"><img src="https://img.shields.io/pypi/pyversions/fastatp?label=python&labelColor=20242a&color=a84300" alt="supported Python versions"></a>
</p>

<p align="center">
  <a href="https://fastatp.com">fastatp.com</a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/jacoblapenna/fastatp/main/website/video/crud-flipped.svg" alt="Two ways to share data, side by side. Traditional CRUD: a user sends a secret to a server to log in, gets a token back, and sends that token with every create, read, update and delete. FastATP symmetric peers: each peer keeps create, update and delete inside, signs every change with a key that never leaves it, and lets only signed records cross, both ways, which the other peer checks." width="100%">
</p>

<!-- markdownlint-enable MD033 -->

---

FastATP has no shared secrets. No password, token, or session crosses the
wire, and no call sends a signing key anywhere: FastATP recommends a hardware
key that cannot leave its device, and a software key is a file on the
machine that made it, which that machine's administrator can read or copy.
A private repo
is reachable only by the peers its owner admits, and admitting one is a signed
record that deleting revokes. Work is signed records too, so it needs no call
held open, and every step can be checked later by anyone.

You commit a signed, content-addressed record to your own repo. It is authored
by your key, addressed by DID, and verifiable by anyone, forever. Any peer you
have admitted picks it up, acts on its own clock, and commits a signed reply.
No authority issues a token. No connection is held open. No message can be
forged, and every hop of provenance survives.

The difference from MCP and A2A in one line: **a call returns a value and
vanishes; a FastATP record is durable evidence that exists or doesn't.** There
is nothing to time out, only a signed record that anyone, anywhere, later,
offline, can verify came from exactly who it claims.

FastATP implements the identity and signing primitives of the AT Protocol
(atproto) for use outside the social web. It is unaffiliated with Bluesky and
avoids social-web assumptions. A pressure sensor, a payroll job, and a
language model are the same kind of peer here: identity and signed records for
agents, workloads, and IoT, not an AI SDK. The signing core is
transport-agnostic: it turns typed records into signed bytes and back, and
never opens a socket itself.

Run as a server, a FastATP peer is a personal data server (PDS) you run as a
library: it serves its own DID document, hosts signed repos, and speaks the
atproto firehose and sync routes, so relays, mirrors, and the `atproto` SDK read
it like any other host. It is a PDS at the sync level, by design. It has no
sessions, no login routes, and no `app.bsky`, because the wire is the contract,
and a login is the thing the wire replaces.

> **[`PHILOSOPHY.md`](https://github.com/jacoblapenna/fastatp/blob/main/PHILOSOPHY.md)
> is the canonical statement of what this is and what it forbids.** This README
> is its front door.

## Tutorials

Runnable guides, one per pull request, each building on the one before it.
Every guide runs against the fastatp in the tree: its machines on a private
LAN inside Docker, each a personal data server of its own, read along and
typed, watched as a show in the browser, or played headless, so a guide breaks
in the same change as the code it teaches. You need Docker with the compose
plugin, nothing else.

**Asking a coding agent about FastATP?** Point it at
[`tutorials/AGENTS.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/AGENTS.md).
It can run the short opener itself with `cd tutorials/lab && ./lab.sh test`,
and answer you from what the machines did. The first run builds the image,
which takes several minutes; after that it is under a minute.

| # | Guide | What it shows | Status |
| --- | --- | --- | --- |
| 0 | [`SIGNED_NOTE.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/SIGNED_NOTE.md) | A first look, a few minutes long: alice signs a note, bob checks it, catches one changed byte, and checks it again with alice switched off, then where to go next by what you came for | runs |
| 1 | [`GETTING_STARTED.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/GETTING_STARTED.md) | Three sovereign peers on a private LAN, in five parts: a PDS on each machine, signed records, verified following, a replaced signing key, a private channel behind a real WireGuard tunnel | runs |
| 1.1 | [`PEER.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/PEER.md) | A sovereign peer: alice mints an identity and publishes one signed record, and bob checks it from another machine and catches a changed byte | runs |
| 1.2 | [`FOLLOWER.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/FOLLOWER.md) | A verified follower: bob follows alice's repo commit by commit and answers from bob's own, through a delete and a reboot | runs |
| 1.3 | [`ROTATION.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/ROTATION.md) | A new pen: alice replaces the signing key with a rotation key a person kept as 24 words, and stays the same identity | runs |
| 1.4 | [`PRIVATE.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/PRIVATE.md) | The private side: a second repo nobody on the LAN can tell is there, and a tunnel that answers nobody | runs |
| 1.5 | [`ADMISSION.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/ADMISSION.md) | Admission and eviction: one signed record opens a real WireGuard tunnel for bob, eve gets nothing, and bob is evicted mid-session | runs |
| 2 | [`CONDUCTOR_AND_ORCHESTRA.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/CONDUCTOR_AND_ORCHESTRA.md) | The engine that plays guide 1, taken apart, then put to work: a conductor orchestrates three machines with signed records, from one note to a tune, and nobody holds a connection open for a task | runs |
| 3 | [`HOOT.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/HOOT.md) | Tool calling as signed records: an agent drops one request, two ride companies bid sealed from each other, a bank holds and pays, a car drives, and alice checks every step back to alice's own words | runs |
| 4 | [`GEESE.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/GEESE.md) | A person reaching an app from a browser tab with no secret on the wire: sign up, log in, and let a second device in and out, while the app keeps the account without holding its key | runs |

To watch the first one as a show, with every machine's terminal, the network
diagram, and the wire on one screen:

```bash
cd tutorials/lab
./lab.sh clean               # start from the first minted identity
./lab.sh conductor           # boots alice and bob with the demo engine
```

Open <http://localhost:8080>, pick a chapter and press **Next**. The opener
is one short chapter, and `./lab.sh conductor PEER` plays the first part of
Getting Started, in chapters of a few minutes each: a question every handful
of presses, answered by what the next press shows; a key concept stops the show until
**Got it**. Every step really runs on the machines, and the engine playing it
is FastATP too: the score, the code, and the pictures are records and blobs in
the conductor's own repo. `./lab.sh test` plays the same show with nobody
watching and exits 0 when the whole guide played.
[`tutorials/README.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/README.md)
has the three ways to run a guide and how to write one.

## How it compares

MCP and A2A are, at heart, RPC with a login: reach an endpoint, present a
credential some authority issued you, invoke a method, depend on that authority
and that connection. They are excellent at that. FastATP removes the authority,
makes every message self-verifying evidence, treats long-running and multi-party
work as the default, and applies to any workload.

| Dimension | MCP | A2A | FastATP |
| --- | --- | --- | --- |
| Mental model | Client calls a server's tool | Agent calls a remote agent | Peer commits signed records; peers act on their own clock |
| Interaction | Request and response RPC | Task RPC (streaming, webhooks, or polling) | Async durable signed records |
| Identity | Server URL + OAuth | Agent Card at a URL + declared auth | DID (did:web, did:key) |
| Trust root | OAuth / token issuer | Web auth declared in the card (OAuth 2, OpenID Connect, API keys, mutual TLS) | None: cryptographic keys, per-record signatures |
| Message verifiable after the fact? | No built-in message signatures | No built-in message signatures (an Agent Card may be signed) | Yes: by anyone, offline, across hops |
| Topology | Host–client–server | Client-agent ↔ remote-agent | Symmetric peers |
| Authorization / revocation | Server-side token scopes | App logic + web auth | Signed capabilities + WireGuard admission; absence = unreachable; either side can cut the other off |
| Long-running work | An official extension (tasks, polled) | Supported (streaming, webhooks, polling) | Native: no connection held |
| Discovery | Configured by hand; an optional `server/discover` call | Agent Card at a well-known URL, registries, or direct configuration | User-built, untrusted directory; no privileged registry |
| Domain | LLM tools / context | AI agents | Any workload: agents, services, IoT |
| Transport | stdio, Streamable HTTP | JSON-RPC, gRPC, HTTP+JSON/REST | Transport-agnostic (firehose / HTTP / MQTT / serial) |

Compared in November 2026 against the
[MCP specification, revision 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28),
and the [A2A specification, version 1.0.0](https://a2a-protocol.org/v1.0.0/specification/).

### When MCP or A2A is the better choice

Reach for them instead when:

- You want one model to use local tools right now, in one session. MCP is
  simpler and FastATP is overkill.
- You are building AI-agent interop inside existing web-auth infrastructure
  and want a turnkey, widely-supported protocol today. A2A is more
  batteries-included for that narrow case.

FastATP wins decisively when you need no trusted third party, cryptographic
provenance that composes across hops, durable async or long-running work, a
way for either side to cut the other off, or non-AI workloads. MCP and A2A
do not give you all of these together.

### FastATP and the atproto SDK

The [`atproto` SDK](https://github.com/MarshalX/atproto)
([PyPI](https://pypi.org/project/atproto/), MIT, by MarshalX) is the Python
ecosystem's standard for AT Protocol. It is production-grade, battle-tested
against the live network, and the right choice for building on Bluesky or
talking to existing PDS hosts. FastATP and the SDK are complementary halves
of one wire: the SDK is a superb *client of hosts*, and FastATP is a way to
*be* a host, a personal data server (PDS) as a library. An SDK application
can read a FastATP-hosted repo today (see
[`examples/sensorthings_interop`](https://github.com/jacoblapenna/fastatp/tree/main/examples/sensorthings_interop),
where an independent SDK-based package flattens a FastATP CAR export unmodified),
and a FastATP peer serves SDK users like any other host.

| Dimension | `atproto` SDK | FastATP |
| --- | --- | --- |
| What it is | Client library for AT Protocol services | Library for being an AT Protocol peer: your own personal data server (PDS) |
| Primary use case | Build on Bluesky; talk to PDS hosts; consume the network | Host your own signed repos; agent↔agent and user↔agent workflows |
| Auth model | Sessions / OAuth against a host (as the network's services expect) | No login surface: keys sign, capability records authorize, absence is revocation |
| Lexicon approach | Generated models from the official corpus, batteries included | User-defined: author any conforming lexicon in Pydantic; export valid lexicon JSON |
| Firehose role | Consume (production-hardened client) | Emit and consume, with full verification (signatures + MST inversion) |
| Repo role | Read via host APIs | Sign, host, prove, serve: MST repo, commits, CAR, `prove()` record proofs |
| Hosting | n/a (clients have hosts) | PDS-as-a-library: firehose + sync routes on your own box |
| Choose it when… | You're building an app or bot on the existing network: it's mature, complete, and maintained by the ecosystem's standard-bearer | You need to be your own host: no trusted third party, secure SaaS without a login wall, sovereign agents |

The sharpest way to see the difference: with FastATP, a secure multi-tenant
app needs no login wall. Users sign locally, hosts never hold a secret,
and presence of a signed capability record is authorization, and its absence is
revocation. To be precise about auth: OAuth is never *in* FastATP, but a
developer can build OAuth (or any auth UX) on top of it at the edge.
[`examples/bluesky_signup`](https://github.com/jacoblapenna/fastatp/tree/main/examples/bluesky_signup)
does exactly that, with the OAuth library as the builder's dependency, never
FastATP's.

### FastATP and its nearest neighbors

Other projects also sign data between identities their users own. These are
the closest: what each shares with FastATP, where FastATP differs, and when the
other is the better choice. Checked against each project's own documentation
in November 2026.

| Project | What it shares | Where FastATP differs | Reach for it when |
| --- | --- | --- | --- |
| [Urbit](https://docs.urbit.org) | An identity you own, and a personal server that talks peer to peer | An Urbit ID is registered on Ethereum and issued down a fixed hierarchy; a FastATP identity is a DID with no registry and no chain. Urbit is a whole operating system; FastATP is a library | You want a personal computer and its network, not a library |
| [UCAN](https://github.com/ucan-wg/spec) | Capabilities signed by DIDs, with no central issuer | A UCAN travels with each request, and taking one back is a separate revocation step; a FastATP capability is a record in a repo, in force while it is there and gone when it is deleted | You need to hand authority on in chains, to services that take requests |
| [DIDComm](https://identity.foundation/didcomm-messaging/spec/) | Messages between DIDs, with no login, over any transport | DIDComm signs and encrypts each message; FastATP never encrypts a record, keeps it in a repo others can sync and verify later, and gets privacy from who can reach the repo | You need each message encrypted end to end between the parties |
| [Nostr](https://github.com/nostr-protocol/nips) | Signed data, not calls, with a key behind every identity | A Nostr identity is the key itself, with no standard way to rotate it, and events go out to relays; a FastATP identity is a DID whose keys can rotate, records have schemas, and a repo can be private | You want to publish to an open network of relays today |
| [SPIFFE](https://spiffe.io/docs/latest/spiffe-about/overview/) | Identity for workloads, with no shared secrets | A SPIFFE identity is issued by a trust domain's server once it has attested the workload; a FastATP peer makes its own key, and no authority issues anything | Your workloads live inside one organization that already runs the platform |
| [Secure Scuttlebutt](https://ssbc.github.io/scuttlebutt-protocol-guide/) | A signed log per identity, replicated between peers | A Scuttlebutt feed is append-only, and nothing in it can be deleted or changed; a FastATP repo holds the present state, so deleting a record is how access is revoked | You want a log that works offline and never forgets |

atproto's own private data, **spaces**, shipped to the live network in
December 2026. [`docs/SPACES.md`](https://github.com/jacoblapenna/fastatp/blob/main/docs/SPACES.md)
puts spaces and FastATP's gated repos side by side: who can read, where
records live, what a reader can prove, and how access is taken back.

## Strict by default: a peer talks to FastATP identities

A FastATP peer checks every identity it meets against that identity's
continuity chain, the signed history of its keys, unless its builder says
otherwise ([ADR 0014](https://github.com/jacoblapenna/fastatp/blob/main/docs/decisions/0014-peers-check-continuity-strictly-by-default.md)).
So the host that serves a `did:web` document cannot swap the key in it and
become the user.

**Out of the box, that refuses the rest of atproto**: every `did:web`
FastATP did not mint (a Bluesky account on a `did:web` among them), and
every `did:plc`, which is nearly every Bluesky account.
A `did:key` is taken, because its key is its name. This is deliberate:
Bluesky is to `did:plc` as FastATP is to `did:web`. A peer that should read
the wider network names its resolver, so the choice shows in its code:
`PeerApp(server, resolver=ContinuityResolver(strict=False))` still checks
the FastATP identities it meets and takes the rest, and
`resolver=web_resolver` checks no chain at all. In Rust,
`resolver::default_resolver()` is the strict one, and
`ContinuityResolver::new(..).strict(false)` opts out. A strict mesh that
needs to read wider atproto can let one peer it trusts run non-strict and
re-sign what it passes on into its own repo, which the strict peers follow.

## Install

```bash
pip install fastatp
```

That installs a ready-built wheel, with nothing to compile, on Linux (glibc:
x86_64, aarch64, armv7; musl: x86_64, aarch64), macOS (Apple silicon and
Intel) and Windows (x86_64), for every supported Python. Part of FastATP is
written in Rust, so on any other platform pip builds it from source, which
needs a [Rust toolchain](https://rustup.rs). On 32-bit ARM (armv7) one
dependency, `cffi`, publishes no wheel of its own, so pip builds it with a
C compiler (and libffi's headers) unless your index has it (Raspberry Pi
OS's piwheels does). If you want a wheel for your platform,
[open an issue](https://github.com/jacoblapenna/fastatp/issues).

> **FastATP is 0.x: a minor release may break, a patch release never does.**
> 0.2 to 0.3 can change or remove public API; 0.2.0 to 0.2.1 only fixes or
> adds. To take fixes without surprises, pin the minor line:
>
> ```bash
> pip install "fastatp~=0.3.0"   # at least 0.3.0, below 0.4
> ```
>
> Breaking changes are listed under **Breaking** in the
> [`CHANGELOG.md`](https://github.com/jacoblapenna/fastatp/blob/main/CHANGELOG.md).

FastATP speaks one wire format: atproto's. Records live in a signed,
present-state repository; a record travels as a *proof slice* (signed commit +
Merkle path + record) that anyone can verify with nothing but a DID resolver,
over a firehose, HTTP, MQTT, or a serial line.

## Five-minute prove / verify

A device signs a telemetry record; anyone verifies it later with only a DID
resolver: no live connection to the device, no shared secret.

<!-- example: sign_and_verify -->
```python
import asyncio
from datetime import UTC, datetime

from fastatp import Lexicon, Peer, build_did_document
from fastatp.crypto import generate_keypair


class PressureReading(Lexicon):
    nsid = "com.example.telemetry.pressureReading"
    pressure_psi: int
    timestamp: datetime


async def main() -> None:
    key = generate_keypair("k256")
    did = "did:web:example.com:device-1"
    doc = build_did_document(did=did, signing_key=key.public_key())

    producer = Peer(did=did, signing_key=key)  # or any fastatp.Signer: a TPM, an HSM
    repo = await producer.create_repo()
    await repo.put_record(
        PressureReading.nsid,
        "boot",
        PressureReading(pressure_psi=1450, timestamp=datetime.now(UTC)),
    )
    proof = repo.prove(PressureReading.nsid, "boot")  # bytes; ride any transport

    # A stand-in that knows one document, so this runs offline and checks no
    # chain. In production, leave resolver out: Peer() resolves over HTTPS
    # and checks continuity chains strictly (default_resolver).
    async def resolver(d: str):
        return doc if d == did else None

    record = await Peer(resolver=resolver).verify(proof, expected_signer=did)
    print(record.pressure_psi)  # 1450, proven to come from device-1's key


asyncio.run(main())
```

```rust
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::did::DocumentBuilder;
use fastatp::lexicon::Lexicon;
use fastatp::proof::{self, Expect};
use fastatp::repo::Repo;
use fastatp::resolver::{ResolveError, Resolver};
use fastatp::storage::Storage;
use fastatp::{dagcbor::Value, BoxFuture};

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.telemetry.pressureReading")]
struct PressureReading {
    pressure_psi: i64,
    #[lexicon(format = "datetime")]
    timestamp: String,
}

/// A stand-in that knows one document, so this runs offline and checks no
/// chain. In production the verifier uses `resolver::default_resolver()`,
/// which resolves over HTTPS and checks continuity chains strictly.
struct OneDocument(String, Value);

impl Resolver for OneDocument {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            if did == self.0 {
                Ok(self.1.clone())
            } else {
                Err(ResolveError::NoResolver(did.to_owned()))
            }
        })
    }
}

async fn run() -> Result<i64, Box<dyn std::error::Error>> {
    let key = Signer::generate(SIGNING_ALGORITHM); // or a HardwareSigner: a TPM, an HSM
    let did = "did:web:example.com:device-1";
    let doc = DocumentBuilder::new(did, &key.public_key()).build()?;

    let mut repo = Repo::create(did, key, Storage::memory()).await?;
    let reading = PressureReading {
        pressure_psi: 1450,
        timestamp: "2026-12-09T12:00:00.000Z".to_owned(),
    };
    repo.put_record(PressureReading::NSID, "boot", reading.to_value()?)
        .await?;
    let proof = repo.prove(PressureReading::NSID, "boot")?; // bytes; ride any transport

    let resolver = OneDocument(did.to_owned(), doc);
    let verified = proof::verify(&proof, &resolver, Expect::any().signer(did)).await?;
    let record = PressureReading::from_value(&verified.record)?;
    Ok(record.pressure_psi) // 1450, proven to come from device-1's key
}
```

## Dispatch, reply, admit: the `PeerApp` framework

`PeerApp` is a FastAPI-shaped layer over the primitives: route any lexicon to a
handler, reply with signed records, and admit or evict peers, where either side
can cut the other off. It ships mechanism, never application schemas: you
define your own request/reply lexicons.

Before you build, pick a shape: a hub its spokes report to, or a mesh of
peers that find each other, with each peer serving its own repo or a host
serving it. The shape decides which DIDs must resolve for others, and
so which kind each peer can use, and what other peers can learn.
[`docs/TOPOLOGIES.md`](https://github.com/jacoblapenna/fastatp/blob/main/docs/TOPOLOGIES.md)
has the table and an example for each.

<!-- example: peerapp_handler -->
```python
from fastatp import PeerApp
from fastatp.tid import generate_tid

app = PeerApp(server)  # a PeerServer for this peer's DID
# for the private lines at the end, give it this peer's WireGuard interface too:
#     from fastatp.authz import WgToolInterface
#     app = PeerApp(server, wg_interface=WgToolInterface("wg0"))


@app.on(InspectionRequest)  # your lexicon, in your namespace
async def handle(req, ctx):
    # work happens on your clock: there is no call waiting on the other side
    result = InspectionResult(context_id=req.context_id, finding="within spec")
    await app.emit(InspectionResult.nsid, generate_tid(), result)  # a durable signed reply


# a private, one-shot reply on an ephemeral channel only the requester can read.
# The channel is reached through the app's WireGuard interface, and an app
# built without one refuses:
#     await app.reply_private(ctx, result, ttl=120)
# consumer side, same call site as the public path, with the requester's own
# WireGuard coordinates so the tool can admit it:
#     reply = await agent.call(tool_did, req, reply_type=InspectionResult,
#                              private=True, self_attestation=my_coords)
```

```rust
use fastatp::app::{Envelope, PeerApp};
use fastatp::tid::generate_tid;

// a PeerServer for this peer's DID, and a resolver for the DIDs it follows
let app = PeerApp::new(server, resolver);

// for the private lines at the end, give it this peer's WireGuard interface too:
//     use fastatp::authz::WgTool;
//     let app = PeerApp::builder(server, resolver).wireguard(WgTool::new("wg0")?).build();

let replies = app.clone();
// your lexicon, in your namespace: a struct with #[derive(Lexicon)]
app.on_record(move |req: InspectionRequest, _ctx: Envelope| {
    let replies = replies.clone();
    async move {
        // work happens on your clock: there is no call waiting on the other side
        let result = InspectionResult {
            context_id: req.context_id,
            finding: "within spec".to_owned(),
        };
        // a durable signed reply
        let rkey = generate_tid();
        replies
            .emit(InspectionResult::NSID, &rkey, result.to_value()?)
            .await?;
        Ok(())
    }
});

// a private, one-shot reply on an ephemeral channel only the requester can read.
// The channel is reached through the app's WireGuard interface, and an app
// built without one refuses:
//     replies.reply_private(&ctx, result.to_value()?, Reply::new()).await?;
// consumer side, `call_private` where the public path has `call`, with the
// requester's own WireGuard coordinates so the tool can admit it:
//     let reply = agent
//         .call_private(&tool_did, req, firehose, channel, call, PrivateCall::new(my_coords))
//         .await?;
```

The requester is a sensor, a service, or an agent, the same peer either way.
See [`examples/workorder.py`](https://github.com/jacoblapenna/fastatp/blob/main/examples/workorder.py)
(public request/reply over a WireGuard-admitted firehose) and
[`examples/board_rendezvous.py`](https://github.com/jacoblapenna/fastatp/blob/main/examples/board_rendezvous.py)
(a documentless requester and a private service meet at a public board and
exchange a private reply, end to end).

### Handlers: you decide what the library would otherwise decide for you

A follow runs in the background, so when a followed peer sends something
the library refuses, none of your code is above it to catch an exception.
A handler is a function you register and the library calls at that
moment. It acts on your answer.

<!-- example: refusal_handlers -->
```python
strikes: dict[str, int] = {}


@app.on_refusal("bad-signature")  # one handler, one kind of refusal
async def react(refusal):
    strikes[refusal.did] = strikes.get(refusal.did, 0) + 1
    return "unfollow" if strikes[refusal.did] >= 3 else "ignore"


@app.on_deprecated_key("commit")  # a key type the library has deprecated
async def decide(seen):
    return seen.did in STILL_MIGRATING  # True admits, False refuses
```

```rust
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fastatp::policy::{DeprecatedKey, Next, Refusal, Refused, Seen};

let strikes: Arc<Mutex<HashMap<String, u32>>> = Arc::default();

let counted = strikes.clone();
// one handler, one kind of refusal
app.on_refusal(Refusal::BadSignature, move |refusal: &Refused<'_>| {
    let mut strikes = counted.lock().unwrap();
    let count = strikes.entry(refusal.did.to_owned()).or_insert(0);
    *count += 1;
    if *count >= 3 {
        Next::Unfollow
    } else {
        Next::Ignore
    }
});

// a key type the library has deprecated
app.on_deprecated_key(Seen::Commit, |seen: &DeprecatedKey| {
    STILL_MIGRATING.contains(&seen.did.as_str()) // true admits, false refuses
})?;
```

A handler decides what happens next, never what counts as valid: no
answer accepts an event that was refused. FastATP never unfollows on its
own, and it keeps no record of what it told you; a handler that needs to
relate one refusal to the next carries that state itself. With no handler
registered, nothing changes.

Other handlers are only told: `PeerApp.on_follow_ended`,
`PeerApp.on_dropped` and `PeerServer.on_refused_read`. The first is how
you hear that a follow stopped without anyone unfollowing: the producer
closed its firehose, or the connection failed for good. FastATP lets go
of that follow, and following again is yours to do.

The kinds, the answers and what each does are in the API reference under
[`PeerApp.on_refusal`](https://fastatp.com/api/peerapp/) and
`PeerApp.on_deprecated_key`; the reasoning is in
[ADR 0006](https://github.com/jacoblapenna/fastatp/blob/main/docs/decisions/0006-the-builder-decides.md)
and [ADR 0010](https://github.com/jacoblapenna/fastatp/blob/main/docs/decisions/0010-where-else-the-builder-decides.md).

### The signing algorithm: yours to choose, atproto's by default

A peer signs its records with secp256k1, one of the two algorithms atproto
verifies, and accepts records signed with either. That is the default
because it is what lets any atproto reader check a FastATP record.

If your peers only talk to each other, you can sign everything with
ML-DSA-87, a post-quantum algorithm, today:

<!-- example: post_quantum_identity -->
```python
import asyncio

from fastatp import Identity
from fastatp.crypto import ATPROTO_SIGNING_ALGORITHMS, POST_QUANTUM_SIGNING_ALGORITHM


async def main() -> None:
    alice = await Identity.bootstrap(
        domain="alice.example",
        state_dir="state",
        algorithm=POST_QUANTUM_SIGNING_ALGORITHM,  # the pen
    )
    server = alice.create_server(
        # what this peer reads: atproto's curves, and post-quantum peers too
        accept_algorithms=(*ATPROTO_SIGNING_ALGORITHMS, POST_QUANTUM_SIGNING_ALGORITHM),
    )


asyncio.run(main())
```

```rust
use fastatp::app::PeerApp;
use fastatp::crypto::{AcceptedAlgorithms, POST_QUANTUM_SIGNING_ALGORITHM};
use fastatp::identity::Identity;
use fastatp::resolver::Resolver;

async fn run(resolver: impl Resolver + 'static) -> Result<PeerApp, Box<dyn std::error::Error>> {
    let mut alice = Identity::builder()
        .domain("alice.example")
        .state_dir("state")
        .algorithm(POST_QUANTUM_SIGNING_ALGORITHM) // the pen
        .bootstrap()
        .await?;

    // the identity's server, kept in step with it through a rotation
    let app = PeerApp::builder(alice.create_server().await?, resolver)
        // what this peer reads: atproto's curves, and post-quantum peers too
        .accepting(AcceptedAlgorithms::atproto().and(POST_QUANTUM_SIGNING_ALGORITHM))
        .build();
    Ok(app)
}
```

Two things follow, and both are deliberate. A repo signed this way is not
on atproto: an atproto reader refuses its key type. And a FastATP peer
reads only the algorithms it was told to accept, so a default peer refuses
a peer that signs only this way, with an error that says which algorithm
it would have to accept. What a peer signs with and what it accepts are separate settings.
The choice is from the algorithms the library carries, never one you
supply. A post-quantum peer needs a `did:web` identity, because its
`did:key` would be longer than a DID may be. The reasoning is in
[ADR 0009](https://github.com/jacoblapenna/fastatp/blob/main/docs/decisions/0009-the-builder-chooses-the-record-signing-algorithm.md).

## What's in the box

- **Identity:** `did:web` and `did:key`, DID documents, Multikey, low-S compact
  ECDSA (secp256k1 / P-256), and ML-DSA-87 for a builder who chooses it. The pen is a handle: `Signer` lets a key that
  never leaves a TPM, HSM, or secure element sign commits, and the package
  normalizes and verifies every signature before it is committed (no adapter
  shipped; `docs/HOSTED-PEERS.md` sketches one). Self-certifying `did:web`
  continuity (`Identity.bootstrap`, `ContinuityResolver`), checked strictly
  by default: a twin named by a hash, with a chain signed at every key
  rotation, lets a reader reject a key swapped in by someone who holds only
  the domain, with no registry. A slug DID names its own chain, so it is
  checked from first contact; a pretty domain name is checked through the
  twin its document names. `bootstrap` mints when the state directory holds
  no identity; a peer that must already exist opens itself with
  `Identity.load` (Rust `IdentityBuilder::load`), which refuses one
  instead of minting. An identity is `identity.json` always, `chain.json`
  for a `did:web`, `signing.key` for a pen held in software (not one in
  hardware), and `rotation.key` only with `persist_rotation_key=True`,
  until it is spent. A peer whose pen is gone (a bricked TPM, a dead
  machine) recovers on new metal from its state and its rotation key:
  `Identity.recover` (Rust `IdentityBuilder::recover`) mints a new pen by
  default, or takes the hardware pen it is given, and adds a page naming it, which followers accept from the chain
  (`docs/HOSTED-PEERS.md`, "Moving a peer to new metal").
- **Lexicon layer:** define any atproto-conforming schema as a Pydantic model
  from a type palette; `to_lexicon_json()` emits a valid `lexicon: 1` document,
  and the bridge round-trips every `com.atproto.*` schema.
- **Canonical records and repos:** atproto-identical DAG-CBOR + CIDs (checked
  against the interop vectors); `Repo` keeps a signed Merkle Search Tree of the
  current state, with CAR export/import. Blocks a commit no longer needs are
  removed with it, so a repo holds its present state and no history.
- **Hosting and firehose:** `PeerServer` is the personal data server: it
  hosts one or many repos (routed by DID) behind a
  `com.atproto.sync.subscribeRepos`-shaped WebSocket with cursor resume;
  `DIDServer`, beside it, serves the peer's DID document;
  `RepoMirror` verifies every commit against the producer's DID. A repo whose
  pen lives elsewhere is hosted frozen: the host serves it and takes the
  owner's signed pushes, and can never commit to it itself. Readers still
  verify; frozen is enforced in the host's code, not a property of its disk.
  `RepoIntake` is the route those pushes take: it checks each against the
  pusher's chain on the host's shelf (or, for a `did:key`, against the key
  the DID is), refuses a replay, and hosts a repo on its first accepted
  push, so a peer that holds nothing but a pen keeps its repo on
  a host (`examples/hosted_peer`).
- **Authorization:** signed capability records decide *why* a peer is
  allowed; a WireGuard peer set enforces it physically (absence =
  cryptographic unreachability). The reconciler keeps the two in step, in
  place of a coordination server, and either side can cut the other off.
  Records are never encrypted: confidentiality is reachability + isolation,
  not ciphertext.
- **Private-response channels:** ephemeral `did:key` repos + signed attestations
  for one-shot private replies, with a per-repo doorman enforcing isolation.
- **Storage is one decision:** `Storage` bundles a repo's blocks, head, and
  blobs. The built-in `SqliteStorage` is what `Identity.bootstrap(state_dir=)`
  uses; bring your own database as a class with the same three stores
  (`docs/HOSTED-PEERS.md`, "Bring your own database"). The head store is a
  compare-and-swap, so several identical processes writing the same repos
  in one database can never fork them, and a restarted peer resumes its
  firehose seq. What the store does not do: refresh one process's in-memory
  repo from another's commits, or fan a commit out to subscribers connected
  elsewhere; an app that runs several processes builds that on the head
  store.

## Philosophy

Read [`PHILOSOPHY.md`](https://github.com/jacoblapenna/fastatp/blob/main/PHILOSOPHY.md).
It is canonical and governs the package. In one question: *does this make
FastATP more like signed mail between sovereign peers, or more like RPC with a
login?* The former is the direction; the latter is the thing it is deliberately
not.

## Development

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest         # conformance vectors are vendored in tests/vectors/
uv run ruff check fastatp tests && uv run mypy fastatp
```

Developing needs a [Rust toolchain](https://rustup.rs): the install above
compiles FastATP's Rust core from the tree (`rust-toolchain.toml` picks the
version). The browser peer ships pre-built in every wheel. Running the full
suite (browser/WASM, WireGuard, and
cross-implementation tests) is covered in
[`docs/TESTING.md`](https://github.com/jacoblapenna/fastatp/blob/main/docs/TESTING.md).

The [tutorials](#tutorials) are tests too: `cd tutorials/lab && ./lab.sh test [GUIDE]`
plays a guide headless against the fastatp in the tree (`SIGNED_NOTE`, the short
opener, unless you name another, such as `CONDUCTOR_AND_ORCHESTRA`), and
`uv run pytest` fails when a guide's quoted files drift from the files
themselves. Every pull request plays every guide in CI, so a tutorial cannot
stop working without the change that broke it failing its tests.

See [`CONTRIBUTING.md`](https://github.com/jacoblapenna/fastatp/blob/main/CONTRIBUTING.md)
before opening a pull request, and
[`SECURITY.md`](https://github.com/jacoblapenna/fastatp/blob/main/SECURITY.md)
to report a vulnerability privately.

### Releases

Releases are built in CI from a version tag: the workflow builds the browser
bundle, runs the full suite, builds the sdist and a wheel for every supported
platform, verifies their contents, and publishes to PyPI and crates.io
through trusted publishing. There are no API
tokens and no shared secrets anywhere in the pipeline, the same rule the
library lives by. Release candidates go to TestPyPI first; each publish waits
for maintainer approval. Changes are recorded in
[`CHANGELOG.md`](https://github.com/jacoblapenna/fastatp/blob/main/CHANGELOG.md);
the versioning rule and release routine are in
[`CONTRIBUTING.md`](https://github.com/jacoblapenna/fastatp/blob/main/CONTRIBUTING.md#changelog-and-versions).

## License

MIT. Copyright Jacob Lapenna.
