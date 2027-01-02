# fastatp

Signed records between sovereign peers on atproto (AT Protocol). This is
the Rust front end of [FastATP](https://fastatp.com); the Python package
[`fastatp`](https://pypi.org/project/fastatp/) is the other, and the two
carry the same version.

```sh
cargo add fastatp
```

Today the crate offers identities (a `did:key`, or a `did:web` with a
continuity chain and post-quantum rotation keys), the signed repository a
DID publishes, and storage for it: SQLite built in, memory for tests, or
your own database behind three small traits. Resolvers turn a DID into
the document that names its keys (`did:key`, `did:plc` and `did:web`;
wrap a resolver in `ContinuityResolver` to have a `did:web`'s continuity
chain checked), a handle resolver turns a name such as `alice.com` into
its DID only when the domain and the DID's document agree, and a DID
server serves a peer's documents and chain. A
peer server hosts repos and serves them over the `com.atproto.sync`
routes and a firehose, with the doorman deciding who reads a gated one.
A mirror keeps a verified copy of another peer's repo from the frames
and checkpoints it is fed, and a record proof is checked against a
resolver by whoever holds it. A frame source brings a mirror its frames:
`WebSocketSource` reads a firehose over a WebSocket, reconnects from the
cursor it had reached, and fetches a checkpoint from the same host. Under
those sit the atproto wire format:
CIDs, TIDs, canonical DAG-CBOR and CAR files, checked against the
atproto interop vectors. `PeerApp` (with the `http` feature) puts these together: it
writes records, follows other peers, and hands the records that verified
to the handler you registered for their type
([`examples/two_peers.rs`](examples/two_peers.rs) runs two of them on
real sockets). `#[derive(Lexicon)]` makes a struct a record type with
its own lexicon document, and a record is checked against it whenever
the type is made into one or read from one. A `PeerApp` takes a
handler for such a type (`on_record`) and publishes the lexicons it
was told to with `advertise` (`publish_schemas`). It lets another
peer in with `admit`, which signs a capability record into its repo
and adds the peer's WireGuard key to the interface you built the app
with (`PeerApp::builder(..).wireguard(..)`, without which neither call
does anything but fail), and cuts it off with `evict`: the record is the authorization, and there is
no token. `call` writes a request record and waits for the peer's record
that answers it: nothing is invoked on the peer and no connection is
held for the answer. An app that calls `enable_push_intake` takes in
record proofs pushed to it (`push_proof` sends one), which is how a peer
that hosts nothing posts a signed record. A browser has no tunnel to
be named by, so a peer server with a `BrowserGate` names it by a knock:
a nonce good once, signed by the browser's pen, with no login and
nothing issued. `BrowserAssets` serves the built browser peer, and
[`examples/hosted_peer.rs`](examples/hosted_peer.rs) is a host the
browser peer signs up, logs in and recovers against. A reply only its
asker may read goes in a private channel: `reply_private` opens a gated
repo of its own behind the app's one WireGuard interface, lets the
asker's key in, and attests to where it is, and `call_private` is the
asker's side of that. Both need the app's interface
(`PeerApp::builder(..).wireguard(..)`), and the server that hosts a
channel needs `tunnel_callers`, or nobody is let in to read it.

```rust
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // mint on the first run, load on every later one
    let mut alice = Identity::builder()
        .domain("alice.example")
        .state_dir("state")
        .bootstrap()
        .await?;

    // the first run mints the key that can rotate this identity and hands
    // it over once: store it offline, it is not kept in the state directory
    if let Some(rotation_key) = alice.take_rotation_private_key() {
        store_offline(rotation_key); // yours to write: a hardware token, paper, a vault
    }

    let note = Value::map(vec![("text", Value::from("hello"))]);
    alice.repo_mut().put_record("com.example.note", "first", note).await?;

    // signed mail: a proof anyone can check with alice's public key alone
    let proof = alice.repo().prove("com.example.note", "first")?;
    Ok(())
}
```

The crate starts no async runtime: await `run()` on yours. The default
features (`http` and `axum`, below) are built on tokio, so a peer that
keeps them runs on tokio. Identities and repos call no runtime, so a
small program that only signs can use `pollster::block_on(run())`, and
with the defaults off any runtime will do.

A `did:web` can lose its signing key and carry on, because a cold rotation
key signs the next page of its continuity chain. Mint that key yourself
and pass its name with `next_rotation_keys(..)`, and no private key is
generated or returned here at all; leave it out, as above, and the one
`bootstrap()` mints is yours to keep from `take_rotation_private_key()`.

A peer signs with secp256k1, which atproto verifies, and accepts what
atproto verifies. Both are yours to change, from the algorithms the crate
carries:
`Identity::builder().algorithm(fastatp::crypto::POST_QUANTUM_SIGNING_ALGORITHM)`
mints an ML-DSA-87 pen, and `fastatp::crypto::AcceptedAlgorithms` says
which algorithms a peer reads. It is given to `RepoMirror::accepting`, to
`PeerApp::builder(..).accepting`, and to `proof::verify` through
`Expect::accepting`. A repo signed with ML-DSA-87 is not on atproto, and
a peer that was not told to accept the algorithm refuses it and says why.
The peer that signs with ML-DSA-87 needs a `did:web` identity; the peer
that reads it can be any (ADR 0009).

A Rust peer and a Python peer keep the same state directory and the same
built-in SQLite tables, so a device can switch from one to the other with
no migration. Storage you bring yourself is your own format to carry.

Resolvers and servers open no socket of their own. A resolver is given
a `Fetch` (one HTTP GET), a handle resolver a `TxtLookup` too (one DNS
question), a server answers a `Request` with a `Response`,
and a firehose is a `Subscription` that hands out frames to send, so
they run on whatever HTTP stack you have.

`cargo add fastatp` gives you the four default features, so a peer stores,
resolves, serves and has typed records with nothing else to choose:

| Feature | Gives |
| --- | --- |
| `derive` | `#[derive(Lexicon)]`, `LexiconObject` and `LexiconUnion`: a struct as a record type. Compiles the macro crate, which is Rust alone |
| `sqlite` | `Storage::sqlite`, the built-in durable storage, with SQLite compiled in |
| `http` | `resolver::HttpFetch`, an HTTP client for the resolvers, on reqwest with rustls; `handle::SystemDns`, a DNS TXT lookup for handles over the system's own resolver, on hickory-resolver; `source::WebSocketSource`, a WebSocket client to follow a firehose, on tokio-tungstenite; `app::PeerApp`, which follows with it |
| `axum` | `DidServer::router()`, `PeerServer::router()` and `BrowserAssets::router()`: a server as an `axum::Router`, the firehose a WebSocket |
| `tunnel` (off by default) | `tunnel::Tunnel`: WireGuard inside the program, for a private peer with no admin rights, on gotatun and smoltcp |
| `tpm` (off by default) | `tpm::TpmKey`: a signing key in the machine's TPM 2.0, which never leaves it. Linux, and it adds no C library |

`http`, `axum` and `tunnel` run on tokio. The application still starts the runtime
and binds the listener. A `Tunnel` also runs a thread with a small runtime of
its own, for WireGuard alone; it needs nothing from yours.

Building the defaults needs a C compiler, because SQLite and the TLS
library are compiled in. A Linux server, a NAS or a Raspberry Pi with a
build toolchain has one. If you run another HTTP stack or another
runtime, turn the defaults off and name what you keep:

```sh
cargo add fastatp --no-default-features --features derive,sqlite
```

If your target has no C compiler (a cross build with no C toolchain,
say), keep none of them:

```sh
cargo add fastatp --no-default-features
```

With `http` off, implement `Fetch` over the client you have, and
`FrameSource` over whatever brings a follower its frames. With `axum`
off, pass each request to a server's `handle`, and send a subscriber the
frames `PeerServer::subscribe` gives. With `sqlite` off,
implement the storage traits. With `derive` off, check records with a
`lexicon::Catalog` of documents. With every feature off, the crate has no C
code and no runtime in it.

Within a minor version this crate's API only grows.

Everything else, including what FastATP is for and how peers work, is at
[fastatp.com](https://fastatp.com).
