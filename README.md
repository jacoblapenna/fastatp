<!-- markdownlint-disable MD033 MD041 -->
<p align="center">
  <a href="https://fastatp.com"><img src="https://raw.githubusercontent.com/jacoblapenna/fastatp/main/brand/banner.png" alt="FastATP. Secrets were made to be kept. atproto peers for apps, agents, sensors, fleets, and stubborn humans." width="100%"></a>
</p>

<h1 align="center">FastATP</h1>

<p align="center">
  <a href="https://github.com/jacoblapenna/fastatp/actions/workflows/test.yml?query=branch%3Amain"><img src="https://img.shields.io/github/actions/workflow/status/jacoblapenna/fastatp/test.yml?branch=main&label=tests&labelColor=20242a" alt="tests on main"></a>
  <a href="https://pypi.org/project/fastatp/"><img src="https://img.shields.io/pypi/v/fastatp?label=pypi&labelColor=20242a&color=a84300" alt="the release on PyPI"></a>
  <a href="https://crates.io/crates/fastatp"><img src="https://img.shields.io/crates/v/fastatp?label=crates.io&labelColor=20242a&color=a84300" alt="the release on crates.io"></a>
  <a href="https://github.com/jacoblapenna/fastatp/tags"><img src="https://img.shields.io/github/v/tag/jacoblapenna/fastatp?label=latest%20tag&labelColor=20242a&color=a84300" alt="the latest tag, release candidates included"></a>
  <a href="https://github.com/jacoblapenna/fastatp/blob/main/rust/Cargo.toml"><img src="https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fjacoblapenna%2Ffastatp%2Fmain%2Frust%2FCargo.toml&query=%24.workspace.package.version&label=main&prefix=v&labelColor=20242a&color=a84300" alt="the version on main"></a>
  <a href="https://pypi.org/project/fastatp/"><img src="https://img.shields.io/pypi/pyversions/fastatp?label=python&labelColor=20242a&color=a84300" alt="supported Python versions"></a>
</p>

<p align="center">
  <a href="https://fastatp.com">fastatp.com</a> ·
  <a href="https://fastatp.com/tutorials/">Tutorials</a> ·
  <a href="https://fastatp.com/docs/">Docs</a> ·
  <a href="https://fastatp.com/status/">Where it stands</a>
</p>
<!-- markdownlint-enable MD033 -->

FastATP is a Python and Rust library that turns anything into an
[atproto](https://atproto.com) peer. A **peer** holds its own key, signs what
it writes, and chooses who it shares with.

It is not affiliated with Bluesky, and the name is not FastAPI.

## What is FastATP?

<!-- markdownlint-disable MD033 -->
<p align="center">
  <a href="https://fastatp.com/#fastatp-in-90-seconds"><img src="https://raw.githubusercontent.com/jacoblapenna/fastatp/main/website/video/what-is-fastatp-play.png" alt="Watch FastATP in 90 seconds: a phone, a pump and an assistant each become an atproto peer with its own key, then share privately, pass signed notes along, and form networks of people, machines and agents." width="420"></a>
</p>
<!-- markdownlint-enable MD033 -->

## Why now

Every peer has to run software. That was always the cost, and it was too
high. But software keeps getting cheaper to build and maintain, so I think
peers that deal with each other as equals might finally have their day.

## What you can build

| | What happens | How |
| --- | --- | --- |
| **People who talk directly** | An app introduces them, then steps aside. | [Topologies](https://github.com/jacoblapenna/fastatp/blob/main/docs/TOPOLOGIES.md) |
| **Machines that run themselves** | Each follows the other, with nothing in the middle. | [`device_fleet`](https://github.com/jacoblapenna/fastatp/tree/main/examples/device_fleet) |
| **Agents that take sealed bids** | One signed request goes out, and signed bids come back. | [`HOOT`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/HOOT.md) |
| **A hub for your own devices** | One signed record lets a device in. Delete it and the device is out. | [`hub_and_spoke`](https://github.com/jacoblapenna/fastatp/tree/main/examples/hub_and_spoke) |
| **An app for people with just a browser** | A host serves their records, and they keep the keys. | [`hosted_peer`](https://github.com/jacoblapenna/fastatp/tree/main/examples/hosted_peer) |
| **A Bluesky host for stubborn humans** | Your account lives on your own machine, and each connected device signs what it posts. | [`bluesky_peer`](https://github.com/jacoblapenna/fastatp/tree/main/examples/bluesky_peer) |
| **A sensor anyone can read** | It speaks atproto, so other atproto software can read it. | [`sensorthings_interop`](https://github.com/jacoblapenna/fastatp/tree/main/examples/sensorthings_interop) |

## Install

```bash
pip install fastatp    # Python 3.11 or later
cargo add fastatp      # Rust
```

Wheels are ready-built for Linux, macOS and Windows. A minor release may
break, and the
[changelog](https://github.com/jacoblapenna/fastatp/blob/main/CHANGELOG.md)
lists each break. A patch release never does.

## See it run

You need git and Docker with the compose plugin. The first chapter takes a
few minutes.

```bash
git clone https://github.com/jacoblapenna/fastatp
cd fastatp/tutorials/lab
./lab.sh conductor
```

Open <http://localhost:8080>, or browse
[all the tutorials](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/README.md).
Your coding agent can
[run one itself](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/AGENTS.md).

## How it works

1. **Write.** A peer signs a record and commits it to its own repo.
2. **Follow.** Another peer copies that repo and checks every signature.
3. **Answer.** It signs a reply in its own repo, when it is ready.

A private repo works the same way, with mutual consent. The owner signs a
record that admits a reader, and the reader chooses to follow. The app
composes how they discover one another. Either side can end it: the owner
deletes the record, or the reader stops following.

To share less, make another private repo. Here, private repos and their DIDs
are cheap. They just branch off the main identity's repo, and the scope of
each one composes.
[Why access works this way](https://github.com/jacoblapenna/fastatp/blob/main/docs/decisions/0016-a-grant-is-a-whole-repo.md).

## Sign a record, verify it elsewhere

A device signs a reading. Anyone who can resolve its identity can check it
later, with no connection to the device and no shared secret.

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

Next: [build an app on `PeerApp`](https://github.com/jacoblapenna/fastatp/blob/main/docs/BUILDING.md),
or see [everything in the box](https://github.com/jacoblapenna/fastatp/blob/main/docs/FEATURES.md).

## Before you use it

- **It is young.** One maintainer, no outside security audit.
  [Where it stands](https://fastatp.com/status/).
- **It never encrypts records.** Privacy comes from who can reach a repo, and
  from the network that carries it.
- **"Later" needs the author's DID document.** A proof can be checked for ever,
  offline, if you keep the document it was checked under. Once the author
  replaces their key, today's document no longer matches an old proof.
  [What to keep](https://github.com/jacoblapenna/fastatp/blob/main/docs/KEEPING-PROOFS.md).
- **Private peers have to reach each other.** One side of each pair must be
  reachable, or a relay carries the encrypted WireGuard traffic without being
  able to read it.
  [How private repos connect](https://github.com/jacoblapenna/fastatp/blob/main/docs/TOPOLOGIES.md#where-a-private-repos-tunnel-ends).
- **It is strict by default.** A peer refuses an identity whose key could be
  swapped with no signed history to show it, which includes nearly every
  Bluesky account. A `did:key` is fine: its name is its key. One setting
  [opts out](https://github.com/jacoblapenna/fastatp/blob/main/docs/TOPOLOGIES.md#strict-by-default-which-identities-a-peer-talks-to).

### When MCP or A2A is the better choice

If one model needs local tools in one session, use MCP: it is simpler. If
you are connecting agents inside web login systems you already run, A2A
gives you more out of the box. FastATP fits when work is long-running or
crosses organizations, when someone must be able to check it later, or when
the workload isn't AI at all.
[The full comparison](https://github.com/jacoblapenna/fastatp/blob/main/docs/COMPARISON.md)
covers MCP, A2A, the `atproto` SDK, Nostr, UCAN and others.

## Contributing

[`PHILOSOPHY.md`](https://github.com/jacoblapenna/fastatp/blob/main/PHILOSOPHY.md)
says what FastATP is and what it forbids. Read it first, then
[`CONTRIBUTING.md`](https://github.com/jacoblapenna/fastatp/blob/main/CONTRIBUTING.md).
Report a vulnerability through
[`SECURITY.md`](https://github.com/jacoblapenna/fastatp/blob/main/SECURITY.md).

## License

MIT. Copyright Jacob Lapenna.
