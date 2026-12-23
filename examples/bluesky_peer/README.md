# bluesky_peer — an ordinary Bluesky account, sovereignly hosted

A FastATP peer as a readable, indexable member of the live atproto network:
crawled by a Relay, indexed by the AppView, rendered by bsky.app as an
ordinary account — with **zero custodial machinery**. No account
creation, no OAuth, no sessions, no shared secrets. The relay's read path
is unauthenticated by design; membership needs no auth substrate, only a
sync surface that actually conforms and one open read about
the host: `com.atproto.server.describeServer`, which a relay asks before it
crawls a host and which answers with the host's DID and an empty
`availableUserDomains` list (no account can be made here). A `PeerServer`
leaves it off unless given the host's DID; this example asks a relay to
crawl it, so `peer.py` turns it on (`describe_server=` the persona's DID).

The demo sentence this example makes true:

> Every byte that reached Bluesky was signed on my own hardware, traversed
> only signed records, and no credential ever existed to leak.

Everything Bluesky-specific lives HERE, never in the package: the
`app.bsky.*` record shapes are user-authored raw dicts ([records.py](records.py)),
and the relay you announce to is always your explicit choice
([request_crawl.py](request_crawl.py) has no default — the anti-registry
rule).

## Topology (reference deployment)

```
      your peer at https://alice.example.com (any always-on box, reachable
      via any https tunnel): peer.py — PeerServer
        identity documents, served by the peer itself
          /.well-known/did.json
          /.well-known/atproto-did
          /<slug>/did.json        <- the continuity twin
          /<slug>/chain.json      <- FastATP peers verify this;
                                     the network sees the DID doc
        repos
          ├─ did:web:alice.example.com          PUBLIC  (the persona; Bluesky sees this)
          └─ did:web:alice.example.com:<slug>   GATED   (internal agents; never announced)
                       ▲
      relay <──requestCrawl── you (one-shot, your chosen relay)
```

- **One subdomain = one atproto-visible identity**. atproto
  supports hostname-level did:web only; your internal agents are slug-DID
  twins — self-certifying, unlimited, and never pointed at a relay.
- The DID document's `serviceEndpoint` may be ANY https host: Cloudflare
  Tunnel serves a custom hostname, Tailscale Funnel a `*.ts.net` one.
  Identity is not tied to the tunnel vendor. WebSockets pass through both.
- The peer serves its own identity documents, so **`PeerServer` is the only
  process you run** and the domain needs no other website. A peer behind
  something private, or one that should answer DID lookups while it is
  down, exports the same files instead (`bootstrap_identity.py --out`) for
  any static host (a CDN, Pages, a bucket) at the domain; the document's
  `serviceEndpoint` (`--pds`) then names wherever the peer is reachable.

## Runbook

### 1. Mint the identity

```
python bootstrap_identity.py --domain alice.example.com --state ./state
```

Store the printed rotation pen COLD (it is shown exactly once; it is your
recovery authority, and single-use: a rotation spends it and prints the next
one). The signing pen is a software key in `./state/`: nothing sends it
anywhere, but like any secret on disk it is readable by whoever administers
the machine, so set the folder's permissions accordingly. A hardware key is
the stronger choice where the machine has one ([docs/HOSTED-PEERS.md](../../docs/HOSTED-PEERS.md)).

The peer (step 3) serves the identity's documents itself. To host them
elsewhere instead, export them. `bootstrap_identity.py` mints only when
`./state/identity.json` is absent: run again on the same state directory,
it opens the identity there and mints nothing, so the export can come later.

```
python bootstrap_identity.py --domain alice.example.com --state ./state \
    --pds https://YOUR-TUNNEL-HOSTNAME --out ./static
```

and host `./static/` as the SITE ROOT of `https://alice.example.com/` (e.g.
Cloudflare Pages): it holds `.well-known/` and the twin's `<slug>/`
directory, the same bytes the peer would serve.

### 2. Wire the handle

The handle IS the domain. Publish ONE of (they must agree with the DID):

- DNS TXT: `_atproto.alice.example.com` → `did=did:web:alice.example.com`
- or the `.well-known/atproto-did` file, which the peer serves (or the
  export in step 1 wrote into `./static/`).

Both directions must agree or the account shows as `invalid handle`.

### 3. Run the peer behind the tunnel

```
python peer.py --domain alice.example.com --state ./state --port 8100 \
    [--pds https://YOUR-TUNNEL-HOSTNAME]
```

`--pds` is where the DID document says the repo is served; it defaults to
`https://alice.example.com`, the peer serving its own domain.

Point your tunnel's https hostname at `127.0.0.1:8100`. Verify locally with
Bluesky's own tooling (Go): `goat repo export <your-hostname>` and
`goat firehose --relay-host wss://YOUR-TUNNEL-HOSTNAME --verify-basic
--verify-mst` — the same validation a relay runs (our CI does this too).

### 4. Announce to a relay — your choice, once

```
python request_crawl.py --relay <the-relay-you-chose> --hostname YOUR-TUNNEL-HOSTNAME
```

An unauthenticated POST of your hostname. That is the entire "signup".
The relay first asks your host `describeServer` (answered because
`peer.py` turned it on) and refuses the crawl if it gets no answer; later
it may ask `com.atproto.sync.getRepoStatus` about the account, which every
FastATP peer answers.

### 5. Post

`post.py` is the simplest proof of concept there is: a one-shot script that
shows a signed post reaching Bluesky, and nothing more. It opens the same
durable state as `peer.py`, which has a single writer, so stop `peer.py`
first and restart it after:

```
python post.py --domain alice.example.com --state ./state \
    --profile "Alice" --text "hello from a sovereign peer" \
    [--image art.png --alt "description"]
```

Relays pick the commit up on their next crawl (`getRepo`); they do not need
to have seen it live.

Don't build on this shape. A real setup commits from inside the running
peer, so each post emits on the firehose the moment it is signed and there
is never a second process on the state directory. Either build your
interface into the peer's own process ([PeerApp](../../docs/PEERAPP.md)),
or run it as a peer of its own that the Bluesky-facing peer follows
([hub and spoke](../hub_and_spoke/README.md), and the other shapes in
[TOPOLOGIES.md](../../docs/TOPOLOGIES.md)). Either way the interface hands
the peer signed records, never an HTTP call that writes.

The pipeline demo is already that shape
(`cd examples && python -m bluesky_peer.pipeline.demo`): a curator (gated
slug DID) publishes signed selection records, and the poster (subscribe
capability) verifies each one, attaches the image as a real blob, signs the
`app.bsky.feed.post` with the persona pen in-process, and the commit emits
on the public firehose for the relay to index.

### 6. Verify federation (the AppView check)

- `https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle=alice.example.com`
  returns your DID;
- `.../xrpc/app.bsky.feed.getAuthorFeed?actor=<your-did>` shows the post;
- open `https://bsky.app/profile/alice.example.com` — an ordinary account.

## Operational envelope (stated honestly)

- Early-access federation rate-limits self-hosted hosts: **~10 crawled
  accounts per host, ~1500 events/hr, ~10k events/day.** A persona fits
  comfortably. **Never point agent swarms at a public relay** — internal
  repos are gated, slug-addressed, and unannounced by construction.
- The public relay ecosystem may require a contact step or allowlist for new
  PDS hostnames; if indexing stalls after `requestCrawl`, that is the first
  thing to check (then `#account` visibility — this peer emits it).
- Rotation: with the peer stopped, run
  `python ../hygiene/rotate.py --state ./state`
  (or call `await identity.rotate(..., next_rotation_keys=[...])` yourself).
  The peer serves the new documents when it restarts. If a static host
  serves them, run
  `python ../hygiene/rotate.py --state ./state --pds https://YOUR-TUNNEL-HOSTNAME --out ./static`
  instead, which exports them again, and republish `./static/`. If the
  signing pen itself is lost, `python ../hygiene/recover.py --state ./state`
  puts a new one on the identity with the rotation pen (with `--pds
  https://YOUR-TUNNEL-HOSTNAME --out ./static` for a static host, then
  republish `./static/`); no backup holds a pen. See
  `../hygiene/README.md` for the full runbook.

## What is deliberately absent

No account creation endpoint, no session, no token, no OAuth, no password —
on either side of any request in this directory. Reads are open (public
repo) or capability-gated (presence IS authorization; absence IS
revocation). Writes are in-process pen signatures. The CI test
(`tests/test_bluesky_peer_pipeline.py`) captures every byte that crosses a
wire during the pipeline and asserts no private-key material appears in any
of them — the audit passes vacuously, which is the point: **no secret ever
existed to leak.**
