# How FastATP sits among the Rust atproto toolkits

Rust has several good atproto toolkits, and most of them are for a different
job than FastATP's. They are built to log in to a host and call it, or to be
that host. FastATP is for a peer that holds its own key, signs, serves and
verifies, with no login and no directory it has to trust. This page says what
each toolkit is for, when it is the better choice, and where FastATP differs.

**Compared on 2026-12-09.** Versions, dates and licences are from the
crates.io API and from each project's own repository on that day. The other
projects were read, not built or run, so every statement about what their
code does comes from reading it. The `reference/` specs and vectors stay the
only oracle for bytes on the wire: where FastATP and another toolkit differ,
that is something to look into, never by itself a defect on either side.

---

## The toolkits

| | Version read | Licence | What it is for |
| --- | --- | --- | --- |
| [atrium](https://github.com/atrium-rs/atrium) | `atrium-api` 0.26.0 (2026-10-27) | MIT | A typed XRPC client for hosts: generated types for the whole lexicon corpus, a session agent, an OAuth client and `bsky-sdk`. |
| [jacquard](https://tangled.org/nonbinary.computer/jacquard) | 0.12.2 (2026-09-05) | MPL-2.0 | A client library: typed XRPC, generated bindings for hundreds of lexicons, OAuth, identity, Jetstream and firehose, Axum extractors, repo primitives. |
| [atproto-crates](https://tangled.org/ngerakines.me/atproto-crates) | `atproto-*` 0.15.0 (2026-11-27) | MIT | An app and server toolkit: its own DAG-CBOR, CID and CAR, repo and MST, identity with PLC operation authoring, OAuth, XRPC, service auth, a lexicon validator, firehose and Jetstream. |
| [rsky](https://github.com/blacksky-algorithms/rsky) | `rsky-repo` 0.1.4 (2026-10-14); used mostly from git | Apache-2.0 | A full atproto implementation: a PDS, a relay, a labeler and a feed generator, run in production. |
| [proto-blue](https://github.com/dollspace-gay/proto-blue) | 0.3.3 | MIT or Apache-2.0 | The TypeScript SDK's shape in Rust: an agent, OAuth, generated types, and the protocol layers under them. |
| [shrike](https://github.com/jcalabro/shrike) | 0.9.1 (2026-12-02) | MIT or Apache-2.0 | One crate of feature-gated modules: its own codec, CAR, MST, repo, a sync verifier, backfill, firehose, Jetstream, an XRPC client and server, OAuth and lexicon validation. |
| [neco-atproto](https://github.com/barineco/neco-atproto) | 0.3.1 (2026-12-06) | MIT | Protocol crates, a PDS and a relay, command-line tools, and generated SDKs in five languages. |
| repo-stream | 0.5.0-alpha.10 (2026-08-18) | MIT or Apache-2.0 | A streaming, memory-capped reader of repo CARs. |

Under most of them sits one shared layer:
[`serde_ipld_dagcbor`](https://github.com/ipld/serde_ipld_dagcbor) with
`ipld-core`, `cid` and `multihash`. atrium, jacquard, rsky and repo-stream
decode DAG-CBOR with it. atproto-crates, shrike and proto-blue carry their
own codec, as FastATP does.

## When another toolkit is the better choice

- **Your program logs in to a PDS and calls it.** Use atrium or jacquard.
  Both have typed bindings for every endpoint and record in the public
  lexicons, session and OAuth agents, and builds for the browser. atrium
  has the largest user base; jacquard adds Axum extractors and zero-copy
  types. FastATP has none of this and will not grow it: it has no sessions
  and ships no application schemas.
- **You are building a service that logs users in, or running a PDS.** Use
  atproto-crates or rsky. atproto-crates has OAuth with DPoP, service auth
  and PLC operation authoring; rsky is the infrastructure Blacksky runs.
- **You want the TypeScript SDK's API in Rust.** proto-blue follows it
  closely.
- **You consume the public network at volume.** shrike is one fast,
  heavily fuzzed dependency built for that, and repo-stream reads very
  large repo CARs under a memory cap.
- **You want a Bluesky bot, feed or client.** Any of the client toolkits.
  FastATP is deliberately not for the social web.

Use FastATP when the peer itself holds the key: a device, a service or an
agent that signs its own records, serves its own repo, follows other peers
and checks everything it reads, in Rust or in Python on the same core.

## Where FastATP differs

**No login.** Every client and server toolkit above authenticates a user
to a host with an app password and session tokens, or with OAuth and
DPoP, and one service to another with a service-auth token. (repo-stream
reads files and authenticates no one.) FastATP has no sessions and issues no tokens. A peer is
its key; what it may read is decided by a capability record in the
granter's repo: the record being there is the authorization, and deleting
it is the revocation. No other project the audit read works that way.

**No application schemas.** atrium, jacquard, rsky, proto-blue, shrike and
neco-atproto ship or generate `app.bsky` types. FastATP ships the Lexicon
type system and a derive for your own records, and nothing from any
application.

**No directory to trust.** Most toolkits resolve `did:plc` by asking a PLC
directory and taking the answer, several with `plc.directory` as the
default. FastATP ships no hostname and checks a PLC identity's audit log
itself, against the vectors of the reference implementation. It does not
author PLC operations (atproto-crates does) and does not resolve handles
at all.

**A follower verifies.** A FastATP mirror checks each commit's signature
against a document resolved now, rebuilds the signed tree root from the
announced changes, and inverts the event back to the state it held. A
failed check refuses the event. Client toolkits mostly leave this to the
relay, which is a fair division of labour on the public network and not
one a peer with no relay can use.

**Strict decoding, always on.** FastATP refuses DAG-CBOR that is not in
canonical form, checks every CAR block against its CID, and has no lenient
mode. The shared codec became strict about key order and minimal encoding
in its 0.7 line; toolkits pinned to 0.6 are more forgiving on read.
atproto-crates and shrike are strict in their own codecs. shrike is the
nearest to FastATP at this layer.

**Signing keys.** Those that sign use secp256k1 and P-256. jacquard and
atproto-crates add Ed25519. FastATP adds a post-quantum option (ML-DSA-87)
and signing by a hardware device that never gives up its key.

**Two languages, one core.** FastATP's Rust crate and Python package are
front ends on the same core, held to a parity table. neco-atproto
generates client SDKs in five languages; the others are Rust only.

## Peers and private data elsewhere on atproto

The audit also looked for anyone using atproto for something other than a
person using an app through a PDS login. Few projects fit.

- **atproto Spaces**, atproto's permissioned data, has been live on the
  network since December 2026. Libraries implemented its drafts before
  then, in rsky, atproto-crates and umbrae.
  A space has an authority and a host; a reader exchanges short-lived
  tokens for access and signs each request. It is access control, not
  confidentiality, and its commits are deliberately deniable: unsigned,
  and authenticated per request. FastATP's gated repo makes the opposite
  trade. A record read from one is signed and stays provable to anyone it
  is shown to.
- **Service auth**, atproto's service-to-service token: signed with the
  account's key, good for about a minute, naming one method. No shared
  secret, and keys do sign, but it authorizes a call. FastATP's equivalent
  is a request record answered by a record.
- **Tangled**'s git servers and CI runners are independent `did:web`
  services coordinated by records, and bind to each other by each naming
  the other in a record. It is the closest production case of
  service-to-service work on records.
- **kryphocron** makes the privacy tier a type, so a function for public
  data cannot be handed a private value.
- **tap**, from Bluesky, is by its README one binary that follows and
  verifies the firehose for a backend, keeping a durable cursor with
  per-event acknowledgement.

## What FastATP took from the audit

Reading other people's tests is the cheapest way to find your own gaps.
The audit turned up places where another toolkit is stricter than FastATP
or carries a test FastATP lacked. Each is tracked and lands as its own
change, noted in the [changelog](../CHANGELOG.md) when it does. The first:

- A follower refuses an older signed state of a repo sent again, so a
  deleted record stays deleted. rsky's relay and shrike's verifier already
  compared revs; FastATP's repo did and its mirror did not.

Ideas noted for later, with no promise: a command-line tool for reading
CARs, CIDs and DID documents; a published test kit of in-memory peers;
durable follower state; and a lexicon compatibility check for CI.

## What was not checked

- Nothing from another project was compiled or run.
- OAuth, XRPC and code generation were read for what they are, not audited.
- The large servers (rsky's PDS, the unpublished PDS and entryway in
  atproto-crates) were not read in full.
- The survey of peer and machine-to-machine projects came from search and
  from reading what it found. "Few fit" describes what turned up.
