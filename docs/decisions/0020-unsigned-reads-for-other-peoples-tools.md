# 0020: Unsigned reads, for other people's tools

- Date: 2026-12-30
- Status: accepted
- Tenets served: data, not calls (2), which allows an XRPC surface as a
  secondary compatibility layer and no more; no shared secrets (7)

## Problem

Ordinary atproto tools read a repo with `com.atproto.repo.describeRepo`,
`getRecord` and `listRecords`. A FastATP peer answered none of them, so to
such a tool a public account on FastATP looked broken, though every record
in it is public and signed.

Those answers are plain JSON. Nobody signed them, and whoever reads one is
taking the host's word. Serving them has a cost beyond the code: people may
come to rely on them, and stop checking.

## Decision

A peer server can answer the three reads, and does not unless told to.

- **Off by default, and named for what it is.** It is
  `PeerServer(unsigned_reads=True)` in Python and
  `PeerServerBuilder::unsigned_reads(true)` in Rust. The operator who turns
  it on has read the word.
- **Nothing in FastATP reads them.** Peers follow, and ask for proofs
  (`com.atproto.sync.getRecord`, and `com.fastatp.sync.getNewestRecords` of
  ADR 0019). The docs of the setting send whoever relies on a record there.
- **Reads only.** No route that writes, no session, no token.
- **Public repos only.** A private repo is answered exactly as one that was
  never here, whoever asks. The doorman is not asked, so a reader it would
  admit is told the same. Private records are read over the signed routes.
- **The answers are atproto's.** Refusals have status 400 with the error
  names Bluesky's server uses, where the `com.atproto.sync` routes here say
  404. `limit` is 1 to 100 and 50 when absent, and the last key comes first.
- **`describeRepo` says only what this server knows.** The DID document and
  handle come from the identity documents it serves (`identity_documents`),
  or from the DID itself for a `did:key`. For any other repo it hosts, the
  answer has a document with nothing but the DID in it, and the handle spec's
  `handle.invalid`. It looks nothing up: a stranger's question must not make
  this server call a host the stranger chose. A handle it does not serve is
  one it does not know.
- **`handleIsCorrect` is true only for a handle that is the domain of the
  repo's own `did:web`.** This server answers for both. It cannot vouch for
  any other.

## Consequences

- One line lets the network's ordinary tools list and get the records of a
  public peer.
- A host that turns it on can tell those tools anything, as every host can
  today. That is the reason it is off, and the reason a peer never asks.
