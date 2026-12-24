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

FastATP is a Python and Rust library that lets a program, a device or a
person keep their own signed records and share them without ever sharing a
password. Each one is a **peer**: it holds its own key, writes to its own
repo, and checks what it reads from everyone else.

It speaks [atproto](https://atproto.com), the open protocol under Bluesky,
and uses it for more than social posts: apps, agents, sensors and
workloads. It is not affiliated with Bluesky. The name is FastATP, not
FastAPI.

## One library, many shapes

<!-- markdownlint-disable MD033 -->
<p align="center">
  <a href="https://fastatp.com/#fastatp-in-90-seconds"><img src="https://raw.githubusercontent.com/jacoblapenna/fastatp/main/website/video/many-shapes-play.png" alt="Watch FastATP in 90 seconds: a cartoon goose is told to turn off a switch and can't tell who sent the message, then FastATP gives each sender its own signing key, and the same signed peers rearrange into five shapes." width="420"></a>
</p>
<!-- markdownlint-enable MD033 -->

| Shape | What happens | Try it |
| --- | --- | --- |
| Your own devices | One signed record lets a device in. Delete it and the device is out. | [`hub_and_spoke`](https://github.com/jacoblapenna/fastatp/tree/main/examples/hub_and_spoke) |
| Machines that follow each other | Each follows the next from its identity alone, with no central server. | [`device_fleet`](https://github.com/jacoblapenna/fastatp/tree/main/examples/device_fleet) |
| People with just a browser | A host keeps the records, and the keys stay with the people. | [`hosted_peer`](https://github.com/jacoblapenna/fastatp/tree/main/examples/hosted_peer) |
| An agent that needs a ride | It writes one signed request, and every bid comes back signed. | [`HOOT`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/HOOT.md) |
| A gauge for everyone | It speaks atproto, so other atproto software can read it. | [`sensorthings_interop`](https://github.com/jacoblapenna/fastatp/tree/main/examples/sensorthings_interop) |

[`docs/TOPOLOGIES.md`](https://github.com/jacoblapenna/fastatp/blob/main/docs/TOPOLOGIES.md)
helps you pick one.

## Install

```bash
pip install fastatp    # Python 3.11 or later
cargo add fastatp      # Rust
```

Wheels are ready-built for Linux (x86_64, aarch64, and armv7 on glibc),
macOS and Windows. FastATP is 0.x: a minor release may break, a patch
release never does, and each break is listed in the
[changelog](https://github.com/jacoblapenna/fastatp/blob/main/CHANGELOG.md).

## See it run

You need git and Docker with the compose plugin.

```bash
git clone https://github.com/jacoblapenna/fastatp
cd fastatp/tutorials/lab
./lab.sh conductor
```

Open <http://localhost:8080> and pick the first chapter. Alice signs a note,
and bob, who has never spoken to alice, checks it, catches a changed byte,
and checks it again with alice switched off. It takes a few minutes, and
ends with where to go next.
[All the tutorials](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/README.md),
or point your coding agent at
[`tutorials/AGENTS.md`](https://github.com/jacoblapenna/fastatp/blob/main/tutorials/AGENTS.md)
and it can run one itself.

## How it works

<!-- markdownlint-disable MD033 -->
<p align="center">
  <img src="https://raw.githubusercontent.com/jacoblapenna/fastatp/main/website/video/crud-flipped.svg" alt="Two ways to share data, side by side. Traditional CRUD: a user sends a secret to a server to log in, gets a token back, and sends that token with every create, read, update and delete. FastATP symmetric peers: each peer keeps create, update and delete inside, signs every change with a key that never leaves it, and lets only signed records cross, both ways, which the other peer checks." width="100%">
</p>
<!-- markdownlint-enable MD033 -->

1. **Write.** A peer signs a record and commits it to its own repo.
2. **Follow.** Another peer copies that repo and checks every signature.
3. **Answer.** It does the work when it is ready and signs a reply in its
   own repo. No connection is held open for the job.

Access works the same way. The owner of a private repo publishes a signed
record that lets a peer in, and deleting the record takes the access back.
A peer with a tunnel is held to it by WireGuard. A browser has no tunnel, so
it signs its request to read instead.

The [essay on local CUD](https://fastatp.com/essays/local-cud-not-remote-crud/)
walks through the picture.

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
  [Where it stands](https://fastatp.com/status/) lists what is tested and
  what is not.
- **It never encrypts records.** Privacy comes from who can reach a repo.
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
