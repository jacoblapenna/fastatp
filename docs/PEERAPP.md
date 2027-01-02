# PeerApp — the framework people build tools, agents, and workloads with

PeerApp is a framework layer on top of FastATP's shipped primitives; it does
not change any of them. It sits on top of the core API and conforms to the
atproto vendored material (wire format).

## Scope — read this first, it is the whole point

We are **not building a market.** We are building the Python package that
developers take as a dependency to build the tools, agents, and workloads that
could *eventually constitute* a market. The market is emergent; FastATP ships
the primitives and one ergonomic framework, and demonstrates the pattern in an
example. Nothing market-specific is shipped in the package.

The line, stated as a rule the framework must not cross:

- **FastATP ships the type system and the framework, never application
  schemas.** This is the same rule that forbids shipping `app.bsky.*`
  ("a language example only") and that defines the library's scope as "any
  conforming lexicon, not any Pydantic model" (AGENTS.md).
- Therefore **there is no `com.fastatp.market.*` namespace, no shipped
  `WorkOrder`/`Status`/`Result`.** Those are application semantics — every
  workload's request/response shape differs — and belong in the *developer's*
  namespace (`com.acme.*`), authored with FastATP's existing Lexicon palette.
  If the package ever declares that a request record has an `input` field, it
  has guessed the developer's domain. Don't.
- The one shipped app-ish namespace, `com.fastatp.auth.*` (Capability,
  Revocation, Delegation and Attestation), is the exception because it is
  **infrastructure** — the authz plane itself; its record types, field by
  field, are at [fastatp.com/docs/lexicons](https://fastatp.com/docs/lexicons/).
  The workload pattern is a *use case*, not infrastructure, so it is not
  shipped.

What ships is **`PeerApp`**: a FastAPI-shaped framework that dispatches *any*
user-defined `Lexicon` to a handler, and gives handlers ergonomic access to the
already-shipped machinery (verify, repo write/broadcast, admit/evict). It is
generic over the record type end to end.

## The pattern PeerApp enables (context, not a shipped artifact)

A developer builds an **agent** and a **tool** as peers. The agent signs a
request record (its own lexicon) into its repo; the tool, subscribed to the
agent's firehose, sees it, does the work, and signs a response record (its own
lexicon) into *its* repo; the agent, subscribed to the tool, correlates the
response. No long-poll, no timeout-and-drop; the medium is durable signed
records. This is the async, signed, provenance-carrying substrate that replaces
MCP for long-running multi-party work — but PeerApp only provides the
*mechanism* (dispatch + admission + emit); the developer provides the records
and the meaning.

Why the mechanism is worth shipping as a framework rather than leaving people
to hand-roll it on `Peer.verify()` + `RepoMirror`:

- **No shared trust root.** Admission is mutual and peer-local; blast radius of
  any compromise is one peer.
- **Bilateral, unilateral kill switch.** Either peer severs the other alone,
  live, via `wg set` — absence is cryptographic unreachability. (Already true
  of the reconciler; PeerApp just exposes it as `admit`/`evict`.) A server
  hosting several repos shares one interface among them, so evicting a reader
  from one repo leaves it its WireGuard peer while another repo there still
  admits it; the doorman refuses it the evicted repo all the same. The
  sharing stops at the server: two apps on one machine each need their own
  interface, because each reconciler takes off every peer that no live grant
  in its own server's repos names, unless the key is pinned. [Two peers,
  introduced by an app](DIRECT.md) says how to run several on one machine.
- **Idempotency is free** by content addressing: a record's CID is its
  identity, so replay after reconnect dedupes with zero coordination — but only
  if handlers are written idempotent per CID, which the framework should make
  the obvious path.

## The resolved architecture decision (constrains the framework)

**The DID/repo is the unit and the only enforceable listener boundary.
Collections organize records *within* one identity; they are NOT a
listener-isolation or security boundary.** Forced by the shipped code:

1. `await Repo.create(did, signing_key)` and `await PeerServer.create(peer)` bind **1 DID = 1 repo =
   1 firehose** (`fastatp/server/peer_server.py`, `fastatp/repo/repo.py`).
2. The firehose is **whole-repo broadcast**: `PeerServer._emit()` pushes every
   `#commit` to every subscriber; `_subscribe()` neither authenticates the
   subscriber nor filters by collection. Everyone admitted receives every
   record in the repo.
3. Verification is **whole-commit**: `RepoMirror` re-derives the signed MST root
   from *all* of a commit's ops; filtering ops to hide a collection breaks the
   proof. (This is why atproto's `subscribeRepos` is whole-repo.)
4. WireGuard admission (`WireGuardReconciler.grant`) is **per-DID network
   reachability** — the kill switch's granularity.

Consequences the framework must honor:

- **A repo is the smallest thing reading is granted on.** The firehose sends
  whole commits and a follower verifies whole commits, so two listeners who may
  see different things read different repos, not different collections of one.
  That is a limit of the substrate, not advice on how to lay an app out: how
  many repos a builder keeps, and who reads which, is the builder's. One server
  hosts as many as it is given, each gated by the doorman, on one interface:
  the reconciler reads the capabilities of every repo the server hosts before
  it takes a peer off, so revoking a reader in one repo leaves it reading the
  others. `repo.allow_only(["com.example.shared.*"])` keeps such a repo to the
  record types meant for it: a new record of any other type raises, except the
  capabilities and revocations it is shared with.
  [Sharing different things with different readers](SHARING.md) walks through it.
  `PeerApp` is built around **one DID per app instance**; a builder who
  wants several surfaces runs several `PeerApp`s, or hosts more repos beside
  one.
- **DIDs are cheap; run many peers in one process.** Under `did:web` a DID is a
  slug; `DIDServer` serves `/{slug}/did.json`. One RPi process hosts a fleet of
  `PeerApp`s, each independently grantable/killable. **Identity boundary !=
  process boundary.**
- **Do NOT make collections a subscription/security boundary.** A reader who
  may see part of a repo would need a Merkle tree of just that part to check it
  against, and a signed Merkle tree is a repo
  ([ADR 0016](decisions/0016-a-grant-is-a-whole-repo.md)). `PeerApp` must not
  offer an API that implies per-collection admission.
- **The ergonomic cost is real and acknowledged.** A tool with N visibility
  tiers runs N `PeerApp`s (N DIDs/repos/firehoses/reconcilers), cross-admitted.
  "DIDs are cheap" keeps this *possible*, not *free* — fleet management and
  inter-app routing are genuine overhead. A future `PeerAppGroup` convenience
  (co-managing several surfaces + their cross-admission in one process) is a
  candidate, explicitly **deferred**; v1 ships single-DID `PeerApp` and the
  developer wires multiples by hand. Do not paper over the cost with an API that
  pretends one DID can serve differentiated listeners.

## The `PeerApp` API to build

Generic over the developer's own `Lexicon` subclasses. Handlers do not return
HTTP; they write records into the app's repo (which broadcasts on the
firehose).

<!-- example: quote_app -->
```python
from fastatp import Envelope, Lexicon, PeerApp
from fastatp.lex.types import Tid
from fastatp.tid import generate_tid


# The developer defines their OWN records (their namespace, not ours):
class QuoteRequest(Lexicon):
    nsid = "com.acme.fx.quoteRequest"
    context_id: Tid
    pair: str
    notional: int


class Quote(Lexicon):
    nsid = "com.acme.fx.quote"
    context_id: Tid
    price: str


# The framework we ship:
app = PeerApp(server, reconciler)  # one DID's PeerServer + reconciler


@app.on(QuoteRequest)  # dispatch by $type — any Lexicon subclass
async def price_it(req: QuoteRequest, ctx: Envelope) -> None:
    # ctx: issuer_did, record_cid, received_at — the record is already
    # verified (commit signature, MST membership, rotation-key ban)
    # and parsed. The handler just does work.
    await app.emit(
        "com.acme.fx.quote", generate_tid(), Quote(context_id=req.context_id, price=quote(req))
    )
```

```rust
use fastatp::app::{Envelope, PeerApp};
use fastatp::lexicon::Lexicon;
use fastatp::tid::generate_tid;

// The developer defines their OWN records (their namespace, not ours):
#[derive(Lexicon)]
#[lexicon(nsid = "com.acme.fx.quoteRequest")]
struct QuoteRequest {
    #[lexicon(format = "tid")]
    context_id: String,
    pair: String,
    notional: i64,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.acme.fx.quote")]
struct Quote {
    #[lexicon(format = "tid")]
    context_id: String,
    price: String,
}

// The framework we ship: one DID's PeerServer, a resolver, and the
// WireGuard interface the app's reconciler works
let app = PeerApp::builder(server, resolver)
    .wireguard(interface)
    .build();

let quotes = app.clone();
// dispatch by $type: any struct with #[derive(Lexicon)]
app.on_record(move |req: QuoteRequest, _ctx: Envelope| {
    let quotes = quotes.clone();
    async move {
        // ctx: issuer_did, record_cid, received_at. The record is already
        // verified (commit signature, MST membership, rotation-key ban)
        // and read as a QuoteRequest. The handler just does work.
        let answer = Quote {
            context_id: req.context_id,
            price: quote(&req.pair),
        };
        let rkey = generate_tid();
        quotes.emit(Quote::NSID, &rkey, answer.to_value()?).await?;
        Ok(())
    }
});
```

Required surface — all generic, nothing domain-specific:

- `@app.on(LexiconClass)` — register a handler keyed on that class's `$type`.
  The dispatch table is **per-app**, not the process-global `_REGISTRY` (which
  stays a `$type`->class resolver); two apps in one process must not collide.
- `Envelope` — verified context handed to every handler: `issuer_did`,
  `record_cid`, `context_id` (if present on the record — read generically, not
  assumed), `received_at`, the raw record, and the `rev` of the commit it was
  seen in, which says which of two proofs about one path is newer.
- `await app.emit(collection, rkey, record)` — write a record into this app's repo
  and broadcast it. This is the *only* "response" primitive; the developer
  builds request/reply, status updates, fan-out, or anything else out of it.
  **Do NOT ship opinionated `status()`/`result()` helpers** — those presuppose
  a record shape and cross the scope line.
- `app.admit(did, **grant_opts)` / `app.evict(did)` — thin wrappers over
  `WireGuardReconciler.grant` / `.revoke` (`fastatp/authz/reconciler.py:113`).
  This is the "let a new listener in" helper. Granularity is per-DID/per-repo
  (see the architecture decision): admit lets a DID subscribe to this app's
  whole firehose. Bidirectional admission (agent admits tool, tool admits
  agent) is two `admit` calls on two apps.
- ingestion (**pull**): `PeerApp` runs a `RepoMirror` per admitted producer and
  dispatches each new verified record to its `$type` handler. Build on
  `Peer.verify()` semantics and `RepoMirror` (`fastatp/repo/sync.py`); do not
  reimplement verification.

- `app.call(peer, request_record, *, reply_type, correlation="context_id",
  timeout=None)` — **ships in v1** (core, not optional). The ergonomic
  request→reply path that makes PeerApp adoptable: it emits `request_record` and
  awaits the first record of `reply_type` whose `correlation` field matches the
  request's. It is a convenience over `emit` + a mirror, and it is **not
  RPC-with-a-login** — it holds no connection open, awaits a durable signed
  record, and the meaning of a missing reply comes from the *tool's published
  liveness contract* (its discovery lexicon: "what to expect, what to do if no
  stream arrives"), not from any protocol timeout. Three things the
  implementation must get exactly right:
    - **Subscribe before emit.** Establish the reply subscription (mirror on the
      peer's firehose) *before* emitting the request, or a fast reply races
      ahead of the subscription and is missed — the same subscribe-before-write
      ordering the firehose tests already exercise.
    - **`timeout` is a *local* give-up, not a protocol deadline.** It exists so a
      caller never awaits forever; on expiry it raises locally (the caller
      stopped waiting), it does not cancel or fail anything on the tool. Default
      `None` = wait per the tool's published contract. Framing this as a local
      timeout, never a served deadline, is what keeps it on-philosophy.
    - **Reply visibility.** On the public firehose path the reply broadcasts to
      *every* admitted subscriber of the tool (whole-repo firehose). For a
      private one-shot reply, the tool answers on an ephemeral channel (see "The
      private-response pattern"); `app.call` then follows the attestation. In v1
      the workorder example uses the public path (mutual admission), which is
      correct for that topology.

  **Beside atproto's service auth.** A reader who knows atproto will look
  for its service-to-service token here. That token is a JWT signed with
  the caller's own signing key: it names the caller, the service it is
  for, and one method, and it is good for about a minute. No secret is
  shared, and a key does sign, which is why it is worth comparing. The
  difference is what gets signed. A service-auth token authorizes a call:
  it is presented with a request, the answer comes back on the same
  connection, and when the token expires nothing is left that says what
  was asked or answered. `call` signs the request itself, as a record in
  the caller's repo, and what comes back is a record in the tool's repo.
  Both stay, both can be shown to a third party and checked, and neither
  side held a connection open or issued anything to the other. Who may
  ask at all is a capability record and the doorman, not a token's
  audience field.

## Handler execution & concurrency

The topology (one `RepoMirror` per admitted producer -> dispatch) is fixed;
this section is how invocations run *in time*. Model it on FastAPI: there is one
handler per `$type`, many producers, so many **concurrent invocations of that one
handler** — the multiplicity is calls, not handlers (a `@app.on(X)` handler is to
records what a FastAPI route is to HTTP requests).

Rules:

- **Decouple ingestion from execution.** A handler must NOT run inline in the
  mirror's read loop. If it does, a slow handler stalls that firehose read, the
  producer's bounded per-subscriber queue fills, and the producer evicts you
  (`ConsumerTooSlow`, `fastatp/server/peer_server.py`) — a slow handler becomes a
  *dropped subscription*. The mirror reads + verifies + enqueues fast; handlers
  run on a separate task pool (the same reason FastAPI runs work off the loop).
- **Concurrent across producers.** A slow handler for producer A must never stall
  producer B's records. This is the default and matches FastAPI's per-request
  concurrency.
- **Per-producer ordering is opt-in.** Records from one producer arrive in signed
  commit order; some workloads depend on it (record 2 builds on record 1), most
  do not (independent requests, like HTTP). Default: fully concurrent. Opt-in:
  serial per producer to preserve commit order. Never serialize *across*
  producers.
- **Bounded work queue with an explicit full-policy.** A hung handler must not
  grow memory without bound. When the queue fills, the choice (pause reads and
  risk eviction, or shed load) is a knob, not an accident — and `log()` what is
  dropped rather than silently truncating.
- **Handlers must be idempotent per record CID.** Decoupling + cursor-resume can
  redeliver a record after a reconnect; the CID detects the duplicate, but
  suppressing it is the app's job — see "Idempotency is a dial" below.

Two residual design calls remain open: whether per-producer ordering is a
decorator flag or an app default, and the queue-full policy's default.

### Idempotency is a dial the app sets — the CID detects duplicates, it does not suppress them

A CID is a content hash: the same record always has the same CID, computed by
anyone with no coordination, so a redelivered record (cursor-resume replays
everything after your last cursor; the checkpoint `#sync` can re-send current
state) carries the **same** CID. That makes the CID a perfect duplicate
*detector* — but detecting is not suppressing: to skip reprocessing you must
*remember* seen CIDs, which is state (in-memory = lost on restart; durable = a
dedup log you maintain). The CID gives the key, not the mechanism.

The levels, cheapest first — most workloads never need durable state:

- **Idempotent operation** — the work is safe to repeat (a read, "set to X"). No
  tracking at all.
- **Output keyed by request CID** — write the result at `rkey = request.cid()`;
  the present-state repo overwrites, so at most one result exists per request
  however many times you reprocess — dedup for free, no seen-set. Caveat: this
  dedupes the recorded *output*, not the external side effects of doing the work
  (a card charge still fires twice).
- **Seen-CID set** — in-memory (fast, lost on restart) or durable (survives,
  costs state); only when the operation is genuinely effectful and repeats are
  costly.
- **Full accounts / ledger** — the SaaS end of the dial.

FastATP ships the two primitives that make every level buildable — the **CID**
(a reliable detector) and the **present-state repo** (the output-keyed level for
free) — and **never a mandated dedup store** (that would be stateful, opinionated,
and wrong for half the workloads). Framework default: it re-dispatches on replay
and the handler owns its idempotency. An optional in-memory seen-set may ship as
a convenience, labelled "not durable, not exactly-once" — never as a guarantee.

### A new follow starts from what the repo holds

A follow that begins holding nothing opens the producer's firehose, then
fetches the repo whole (`getRepo`), takes it into `mirror()`, and queues its
records for the handlers, in the order of their paths, before it reads the
stream. So a record written before the follow began is in `mirror()` at
once, even from a repo that then stays quiet, and goes to its handler as a
record from the stream would: through the same queue, which sheds when
full, and the same dedupe by CID. The stream was already open
during the fetch, so nothing written meanwhile is missed; the events the
fetched copy already holds come first, and only tell the follow where the
stream is.

A follow given a cursor (`start_cursor=`, or `start_cursor` on the Rust
`WebSocketSource`) replays the stream from that event instead and fetches
nothing first, and so does one resumed from a saved copy. A frame source of
your own fetches first only if it says it starts at the live tail
(`FrameSource.starts_live`).

### After a restart: the repo again, and nothing older than last time

A follow keeps what it holds in memory. Started again, it holds nothing, so
it fetches each followed repo whole and queues every record in it for the
handlers again (a full queue still sheds, as above). That is bandwidth and
repeated handler calls, and the dial
above is the answer to the second: a handler that must not act twice keys
what it did on the record's CID.

FastATP keeps nothing about a follow between runs, on purpose: it cannot
know the scale. An app may follow one repo or a hundred million, and what to
keep about each, and where, is not the library's to decide. So keep it
yourself, and most apps should: the two short strings below for each follow,
and the CIDs of the records your handlers have acted on. What the handlers
were given is a record of what the app saw, and not a whole copy of the
repo: a delete is not handed to a handler, and a full queue sheds. An app
that needs the whole present state of a repo follows it with a `RepoMirror`
of its own, which holds every record and applies every delete. The fetch after a restart
still comes from the host of a repo your app chose to follow; how far to
trust that choice is the app's call, and what it saves is how it holds the
host to what it has already seen.

One thing a builder cannot do from the records alone, so the library gives a
primitive for it. A signed commit stays validly signed for ever, and a
follower that holds nothing has nothing to compare a state with: the first
one it is shown is adopted, however old. An old copy of a repo can hold a
record its owner has since deleted, and that record can reach a handler as
if it were still there.

- `app.follow_status(did)` is where a follow is: the rev and the tree root
  (`data`) of the commit held, with the last seq and the record count. It is
  `None` until the follow has adopted a state of the repo, so check before
  reading it. Save the rev and the root as two short strings wherever the
  application keeps its state; the root is a CID, and its text is
  `status.data.encode()` in Python and `status.data.to_string()` in Rust.
- `app.follow(did, ..., newer_than=FollowStatus(rev, CID.decode(text)))`
  (Rust: `follow_newer_than`) starts a follow that refuses any state older
  than that from its first event: an older rev, or the same rev over another
  tree. Such a state leaves the follow as it was; the refusal is a stale
  event like any other and reaches the `"bad-event"` refusal handler. The
  very state the status names is not older, and is taken.

A status saved a while ago is still a floor: it bounds how far back a follow
can be taken, to the moment of the save. Save it as often as that bound
matters to the application.

### Resolving a DID somebody else chose

A `did:web` names a host its author chose, and resolving it is a GET to that
host. A peer resolves the DIDs it follows, and its builder chose those, so
there is nothing to guard: a peer on a private network resolves its
neighbours at private addresses, and that is the product working.

No stranger can make a peer fetch anything through the library alone: a
peer resolves a DID because its app followed it, or because its app chose to
check a proof. An app that takes proofs from strangers has made that choice
for every DID a stranger can name. A proof names its own signer, so checking
it makes a request wherever that DID points. The one such door FastATP
ships is push intake (`enable_push_intake`), off unless the app turns it on:
a pushed proof signed by a `did:web` is resolved before the push policy sees
it (a `did:key` needs no fetch). FastATP does not decide the rest for the
app. It is a public request that makes the app do work, and is guarded like
any other:

- **Where the request goes.** There are two cases, and they differ.
  - A DID that names loopback itself (`did:web:localhost%3A8080`, or
    `127.0.0.1`, or `::1`) is fetched over plain HTTP, because that is how a
    peer is developed on one machine. Handed over by a stranger, it is a GET
    to a port on the app's own machine. A `host_policy` that refuses those
    names stops it, and an app that takes DIDs from strangers sets one.
  - Every other name is fetched over HTTPS, and the name's owner chooses
    where it points, a private address beside the app included. The
    certificate is checked against the name, so a service at that address
    which holds no certificate for the name gets a connection and a failed
    handshake, and never a request. What the stranger can learn is whether
    something answered there. `host_policy` judges the name and does not see
    the address it points at; an app that minds even the connection stops it
    at the network, where a rule on outbound traffic covers every request the
    app makes and not only this one.

  What comes back is used only if it is that DID's own document (its `id`
  must be the DID asked for), so a stranger gains no say over anybody else's
  keys. A `ContinuityResolver` makes a second request, for the chain of a
  DID that names a twin, and it is guarded apart from the first: Python's
  `chain_fetch=`, and in Rust the `Fetch` the `ContinuityResolver` is built
  with.
- **How many.** If many peers can each be handed the same DID, they all GET
  the same host at once, and whoever handed it out has borrowed them to
  flood it. One stranger can also hand one app many DIDs. Limit how much a
  stranger can make the app resolve, as it limits anything else a stranger
  can ask of it. The resolver's cache answers repeats of a DID it already
  holds, and nothing else.

## Conveniences & composition patterns

Ergonomic sugar over the primitives above. Each stays optional and must not
smuggle in an application schema or a required third party. See `PHILOSOPHY.md`
"How the market gets built" for the model these serve.

<!-- example: admit_and_advertise -->
```python
# --- admitting the sender: reply-path bootstrapping -----------------------
@tool_app.on(InspectionRequest)
async def handle(req: InspectionRequest, ctx: Envelope) -> None:
    # Admit the sender so it can subscribe to THIS peer's firehose and hear
    # the reply. Without it a first-time sender isn't admitted to your
    # firehose and your response broadcasts where they can't reach it.
    # Admission is a sovereign act, so the handler says it: no flag does it
    # unasked. It may then read your WHOLE firehose (the DID/repo is
    # the boundary); for reply-only exposure, reply from a dedicated response
    # DID/repo instead.
    await tool_app.admit(ctx.issuer_did)
    ...


# --- advertise + publish_schemas: opt-in public discovery -----------------
# (shown apart; in one app a second @on for a lexicon replaces the first,
# so put advertise=True on the handler above)
@tool_app.on(InspectionRequest, advertise=True)  # this lexicon is public-facing
async def handle_public(req: InspectionRequest, ctx: Envelope) -> None: ...


@tool_app.on(InternalReindex)  # advertise defaults False -> NOT published
async def handle_private(req: InternalReindex, ctx: Envelope) -> None: ...


published = await tool_app.publish_schemas()
# Writes a com.atproto.lexicon.schema record, keyed by the lexicon's NSID,
# into this peer's repo for every advertise=True handler — and ONLY those. A tool routinely
# supports lexicons it does NOT want to advertise (internal/admin/privileged),
# so publication is per-lexicon opt-in, never "publish everything I handle".
# Returns the schema docs so you can also post them to a bulletin board.


# --- sovereign admission negotiation (edge business logic) ----------------
# A tool sets its own admission policy: its front desk decides who reaches its private worker.
# The front desk is a PUBLIC (ungated) peer; the worker firehose is admitted-only.
@frontdesk_app.on(AdmissionRequest)
async def consider(ask: AdmissionRequest, ctx: Envelope) -> None:
    if my_policy_accepts(ask, ctx.issuer_did):  # proof-of-need, payment, OAuth,
        await worker_app.admit(ctx.issuer_did)  # human approval — the tool's choice.
    # admit() adds the WireGuard peer; the requester can now reach the private
    # worker firehose. admit()/evict() wrap reconciler.grant/revoke. Whatever
    # policy runs here is this tool's edge business logic, never the substrate —
    # an OAuth check here gates nothing for any other peer (PHILOSOPHY.md).
```

```rust
// --- admitting the sender: reply-path bootstrapping -----------------------
let admits = tool_app.clone();
tool_app.on_record(move |_req: InspectionRequest, ctx: Envelope| {
    let admits = admits.clone();
    async move {
        // Admit the sender so it can subscribe to THIS peer's firehose and hear
        // the reply. Without it a first-time sender isn't admitted to your
        // firehose and your response broadcasts where they can't reach it.
        // Admission is a sovereign act, so the handler says it: no flag does it
        // unasked. It may then read your WHOLE firehose (the DID/repo is
        // the boundary); for reply-only exposure, reply from a dedicated response
        // DID/repo instead.
        admits.admit(&ctx.issuer_did, Grant::default()).await?;
        Ok(())
    }
});

// --- advertise + publish_schemas: opt-in public discovery -----------------
tool_app.advertise::<InspectionRequest>(); // this lexicon is public-facing

// handled, and never advertised -> NOT published
tool_app.on_record(|_req: InternalReindex, _ctx: Envelope| async { Ok(()) });

let published = tool_app.publish_schemas().await?;
// Writes a com.atproto.lexicon.schema record, keyed by the lexicon's NSID,
// into this peer's repo for every advertised type — and ONLY those. A tool
// routinely supports lexicons it does NOT want to advertise
// (internal/admin/privileged), so publication is per-lexicon opt-in, never
// "publish everything I handle". Returns the schema docs so you can also
// post them to a bulletin board.

// --- sovereign admission negotiation (edge business logic) ----------------
// A tool sets its own admission policy: its front desk decides who reaches its private worker.
// The front desk is a PUBLIC (ungated) peer; the worker firehose is admitted-only.
let worker = worker_app.clone();
frontdesk_app.on_record(move |ask: AdmissionRequest, ctx: Envelope| {
    let worker = worker.clone();
    async move {
        // proof-of-need, payment, OAuth, human approval — the tool's choice.
        if my_policy_accepts(&ask, &ctx.issuer_did) {
            worker.admit(&ctx.issuer_did, Grant::default()).await?;
        }
        // admit() adds the WireGuard peer; the requester can now reach the private
        // worker firehose. admit() and evict() sign and delete the capability
        // through the app's reconciler: they need the app built with
        // .wireguard(..), and refuse with AppError::NoWireGuard otherwise.
        // Whatever policy runs here is this tool's edge business logic, never
        // the substrate — an OAuth check here gates nothing for any other peer
        // (PHILOSOPHY.md).
        Ok(())
    }
});
```

`advertise` is a decorator flag on `@app.on`; `publish_schemas`
is an app method built on the shipped `Lexicon.to_lexicon_json()`. The bulletin
board is **example/user code, not library code** — a peer whose one handler
accepts signed listing records and re-hosts them (a pure relay; the listing's own
signature carries authority, not the board's). The framework ships `on` /
`emit` / `admit` / `advertise` / `publish_schemas`; the board, the `Listing`
lexicon, and the admission policy are the developer's.

## Many devices, one repo: the phone asks, the Pi signs

A repo has one signing key, and no FastATP call moves its pen off the
device it was minted on (a hardware pen cannot leave at all). So a person
with a phone and a Pi does not hand the Pi's pen to
the phone: the phone writes a request record in its own repo, the Pi's app
follows the phone, and the Pi writes what was asked into its own repo when
the phone speaks for it. "Speaks for" is a delegation record the Pi keeps
in its own repo (`authz.Delegation`, subject the phone's DID): the Pi
vouches for the phone, and the Pi's own code decides what it will do for it.
Deleting it shuts the phone out at its next request: absence is revocation.
A delegation in a repo the app only follows counts until its copy has the
deleting commit, so a chain through another peer's repo is as fresh as
that follow.

The handler is one `on` and one `if`. What a request means and what to
write is the builder's; the library only answers who speaks for whom, from
the delegation records in the repos the app holds (the ones its server
hosts and the copies it follows), as they stand there now. Each note gets
a fresh key, so two devices asking under the same key do not overwrite
each other, and the note keeps who asked beside what was written.

<!-- example: delegated_request -->
```python
@app.on(Request)
async def on_request(request: Request, mail: Envelope) -> None:
    if await app.speaks_for(mail.issuer_did, app.did):
        note = Note(text=request.text, asked_by=mail.issuer_did)
        await app.emit(Note.nsid, generate_tid(), note)
```

```rust
let pi = app.clone();
app.on_record(move |request: Request, mail: Envelope| {
    let pi = pi.clone();
    async move {
        if pi.speaks_for(&mail.issuer_did, &pi.did()).await {
            let note = Note {
                text: request.text,
                asked_by: mail.issuer_did.clone(),
            };
            pi.emit(Note::NSID, &generate_tid(), note.to_value()?)
                .await?;
        }
        Ok(())
    }
});
```

The Pi has to follow the phone to hear its requests at all, and the same
delegation can say so. After `await app.follow_delegates()` (Rust
`app.follow_delegates().await?`), the app follows every device a live
delegation in its own repo names, at the firehose that device's DID
document points to (its `#atproto_pds` service). Writing a delegation adds
the device, and deleting it removes the device, so the one record the
handler checks is also the one that decides who is heard. A delegation that
expires without being deleted ends its follow at the next change to the
delegations, not at the moment it expires; `speaks_for` refuses it from
that moment.

The Pi and the phone can start in either order. A device that cannot be
reached is tried again for as long as its delegation lives: after a second,
then after waits that double up to about a minute.

A delegation can also say where its device's repo is served: `served_at`,
an origin such as `http://100.64.0.5:8000` (Rust
`Delegation::new(..).served_at(..)`). When it does, the app follows the
device there and reads no document for it. That is how a `did:key` device
is followed, since a `did:key`'s document is made from its key and names
no repo host, and
writing the record again with a new address moves the follow. The address
is only where to connect: it vouches for nothing, and anyone who can read
the app's repo can read it. For a private device repo in a WireGuard tunnel,
name the address its WireGuard key derives (`overlay_address`): there the app
reads over the [post-quantum tunnel](DIRECT.md) by itself, which a private
repo asks for. At a name, or an address outside FastATP's own range, the
device's host has to turn that off for the repo. A device with no repo to follow (a `did:key`
whose delegation names no address, or a document that names no repo host)
is not followed: it pushes its records to the app instead, once the app
turns on push intake.
Following decides only whether the app hears the device. Whether a request
is acted on is still `speaks_for`'s answer.

### A device that serves nothing takes something back

A followed device's deletion reaches the app through its copy of the
device's repo. A device that only pushes has no copy there, so it pushes
the other kind of proof: `prove_absent` shows that its repo holds nothing
at a path. The app takes it at a route of its own and checks it with
`verify_absent`. The device sends the path beside the proof, because the
proof does not name one: it is the question the app asks of it.

An old proof stays sound for good, so anyone who kept the note's could
push it again after the note was taken back. What settles it is the `rev`,
which both the `Envelope` and the checked absence carry: for one device and
one path, the later `rev` is the newer word. Compare them as text.

<!-- example: take_back -->
```python
# the last word on each device's path: its rev, and the text, or None
ledger: dict[tuple[str, str], tuple[str, str | None]] = {}


def heard(did: str, path: str, rev: str, text: str | None) -> None:
    last = ledger.get((did, path))
    if last is None or rev > last[0]:
        ledger[did, path] = (rev, text)


@app.on(Note)
async def on_note(note: Note, mail: Envelope) -> None:
    heard(mail.issuer_did, f"{mail.collection}/{mail.rkey}", mail.rev, note.text)


checker = Peer(resolver=app.resolver)


async def take_back(proof: bytes, path: str) -> None:
    gone = await checker.verify_absent(proof, path)
    heard(gone.issuer_did, gone.path, gone.rev, None)
```

```rust
/// Whose path it is: the device's DID, and the path in its repo.
type Whose = (String, String);
/// The last word on it: the rev, and the text, or none.
type Word = (String, Option<String>);

#[derive(Clone, Default)]
struct Ledger(Arc<Mutex<HashMap<Whose, Word>>>);

impl Ledger {
    fn heard(&self, did: String, path: String, rev: String, text: Option<String>) {
        let mut held = self.0.lock().unwrap();
        let last = held.entry((did, path)).or_default();
        if rev > last.0 {
            *last = (rev, text);
        }
    }

    fn listen(&self, app: &PeerApp) {
        let ledger = self.clone();
        app.on_record(move |note: Note, mail: Envelope| {
            let path = format!("{}/{}", mail.collection, mail.rkey);
            ledger.heard(mail.issuer_did, path, mail.rev, Some(note.text));
            async { Ok(()) }
        });
    }

    async fn take_back(&self, proof: &[u8], path: &str) -> Result<(), VerifyError> {
        // KeyResolver reads a did:key; use your app's resolver for other DIDs
        let gone = proof::verify_absent(proof, path, &KeyResolver, Expect::any()).await?;
        self.heard(gone.did, path.to_owned(), gone.rev, None);
        Ok(())
    }
}
```

This remembers a deletion for as long as the app keeps the ledger, and it
takes the word of any DID about its own repo. How long to keep one, whose
deletions count (`speaks_for` again), and what a deletion means to the app
are the builder's to decide. Push intake's policy and deprecated-key
handler are not asked about a route of your own. The key's type is there to
ask about: `algorithm` on Python's answer, and Rust's
`proof::verify_absent_detailed`.

### What is new from a peer you do not follow

Following a peer keeps a copy of its whole repo. To show only its latest
records, ask its host for those, and check the answer yourself. Every peer
server answers `com.fastatp.sync.getNewestRecords` with one signed proof: the
newest records of a collection, and the parts of the repo's tree that show
there are no others among them. If the host leaves a record out, the check
fails. It never quietly shows you fewer.

<!-- example: whats_new -->
```python
reader = Peer()


async def whats_new(host: str, did: str, seen: str | None) -> VerifiedNewest:
    """The newest 20 notes of `did`, asked of the host that serves it."""
    async with httpx.AsyncClient() as client:
        answer = await client.get(
            f"{host}/xrpc/com.fastatp.sync.getNewestRecords",
            params={"did": did, "collection": Note.nsid, "limit": 20},
        )
    answer.raise_for_status()
    newest = await reader.verify_newest(answer.content, Note.nsid, 20, expected_signer=did)
    if seen is not None and newest.rev < seen:
        raise ValueError("the host answered with an older copy than was seen before")
    return newest
```

```rust
/// The newest 20 notes of `did`, asked of the host that serves it.
async fn whats_new(
    host: &str,
    did: &str,
    seen: Option<&str>,
) -> Result<VerifiedNewest, Box<dyn Error>> {
    let note = Note::NSID;
    let route = "com.fastatp.sync.getNewestRecords";
    let asked = did.replace('%', "%25"); // a did:web with a port has one in its name
    let url = format!("{host}/xrpc/{route}?did={asked}&collection={note}&limit=20");
    let answer = HttpFetch::new()?.get(&url).await?;
    if answer.status != 200 {
        return Err(format!("the host answered {}", answer.status).into());
    }
    // KeyResolver reads a did:key; use your app's resolver for other DIDs
    let expect = Expect::any().signer(did);
    let newest = proof::verify_newest(&answer.body, note, 20, None, &KeyResolver, expect).await?;
    if seen.is_some_and(|seen| newest.rev.as_str() < seen) {
        return Err("the host answered with an older copy than was seen before".into());
    }
    Ok(newest)
}
```

- **Newest means the last record keys.** FastATP's own keys (`generate_tid`)
  sort by time, and so do Bluesky's. Keys you choose by name do not.
- **Ask for older ones with `before`.** Give the last record key you were
  shown, to the host and to the check. `more` says whether there are any.
- **An old answer is still a true one.** The proof is about one version of
  the repo, and a host can hand you last week's. That is what the comparison
  with `seen` is for: keep the `rev` of the last answer.
- **Only FastATP hosts have this route.** atproto has none that does the
  same: its `com.atproto.repo.listRecords` is a list nobody signed.

## The private-response pattern (ephemeral channels, no encryption)

Private replies without encryption and without accounts. The firehose is a
shared broadcast, so a service that answers many producers from one repo leaks
each response to all admitted subscribers. Two honest answers:

- **You want durable, per-user private storage** -> you are building an
  account SaaS (login + long-term hosting on your infra). FastATP is then
  plumbing; this pattern is not for you.
- **You want a private one-shot response** -> the ephemeral-channel playbook
  below. This is the FastATP-native path.

Playbook (all built by the developer; FastATP ships the primitives + optional
conveniences):

1. The service publishes a **public contract** (its own lexicon, on the bulletin
   board / its DID document): "responses arrive on an ephemeral `did:key` repo,
   reachable as described in a signed attestation, lasting TTL T; here is how to
   verify it."
2. A producer sends its request to the service's firehose.
3. The handler spins up an **ephemeral channel** — a fresh `did:key` + repo +
   hosted firehose, behind the WireGuard interface the service already has
   (ADR 0012) — and **admits the issuer to that channel**
   (`channel.admit(ctx.issuer_did)` on the NEW channel — distinct from
   `app.admit`, which admits to the *current* app). It does the work
   and posts the response there.
4. The service posts a **chain-of-custody attestation** to its PUBLIC repo,
   **signed by its stable main DID**, carrying: the request's `context_id`, the
   ephemeral DID, the ephemeral firehose's **reachability**, and the **TTL**. This
   signed binding is the entire anti-spoof mechanism — trust flows
   main DID -> attestation -> ephemeral DID -> response. Nobody can stand up a
   repo and claim to be the service's channel, because the binding is signed by
   the main key.
5. The producer reads the attestation, verifies it against the (discovered,
   reputation-checked) main DID, connects to the ephemeral firehose (already
   admitted), reads its private response, and knows from the published TTL when
   the channel vanishes.

Two hinges that must be exact:

- **`did:key` has no service document.** So the attestation MUST carry the
  ephemeral channel's reachability and TTL — a `did:key` alone tells the producer
  nothing about where to connect. The public signed record is discovery +
  attestation + location + lifetime in one.
- **Ephemeral repos are only cheap with multi-repo hosting** (one server, many
  repos routed by DID). One process per ephemeral repo does not scale.

Candidate conveniences (ship as needed — none are application schemas):
`app.spawn_ephemeral_channel(issuer_did, ttl=…)`, `app.attest(channel,
context_id)`, and consumer-side `await peer.follow_attested(attestation)`.
Enablers to build underneath: multi-repo hosting and whole-repo TTL/expiry.

**Status: shipping.** These mechanics are implemented. The developer surface is
two calls — the developer never touches `did:key`, WireGuard, or attestations:

<!-- example: private_reply -->
```python
# Producer — one call spins the channel, admits the issuer by key, writes the
# reply into it, and publishes the signed attestation. The channel is reached
# through the app's WireGuard interface, PeerApp(server, wg_interface=...);
# an app built without one raises EnforcementError here:
@app.on(InspectionRequest)
async def handle(req, ctx):
    result = InspectionResult(context_id=req.context_id, finding="within spec")
    await app.reply_private(ctx, result, ttl=120)


# Consumer — same call site as the public path:
reply = await agent.call(
    tool_did, request, reply_type=InspectionResult, private=True, self_attestation=my_coords
)
```

```rust
use std::time::Duration;

use fastatp::app::{Call, Envelope, PrivateCall, Reply};

// Producer — one call opens the channel, admits the issuer by key, writes the
// reply into it, and publishes the signed attestation. The channel is reached
// through the app's WireGuard interface, PeerApp::builder(..).wireguard(..);
// an app built without one answers AppError::NoWireGuard here:
let replies = app.clone();
app.on_record(move |req: InspectionRequest, ctx: Envelope| {
    let replies = replies.clone();
    async move {
        let result = InspectionResult {
            context_id: req.context_id,
            finding: "within spec".to_owned(),
        };
        let reply = Reply::new().ttl(Duration::from_secs(120));
        replies
            .reply_private(&ctx, result.to_value()?, reply)
            .await?;
        Ok(())
    }
});

// Consumer — `call_private` where the public path has `call`. It is given
// the peer's public firehose and the channel's, or their addresses with
// `call_private_url`:
let call = Call::reply(InspectionResult::NSID);
let reply = agent
    .call_private(
        &tool_did,
        request.to_value()?,
        tool_firehose,
        channel,
        call,
        PrivateCall::new(my_coords),
    )
    .await?;
```

Seams underneath: `app.open_private_channel(issuer_did, ...)`, `app.attest(
channel, context_id, to=board_url)`, `app.follow_attested(attestation)`; the
shipped `Attestation` record; the doorman enforces the isolation
(a second subscriber to the channel is refused). End-to-end symmetric board
rendezvous: `examples/board_rendezvous.py`. The design rests on several
interlocking pieces:

WireGuard admission needs each end's WG **public** key, and
`WireGuardReconciler.grant` gets it by resolving the grantee's DID *document*.
An ephemeral `did:key` has no document, so a tunnel to/from it can't be set up
by resolution — both ends' keys travel out-of-band instead: the **requester's**
key in the **request** (so the channel can `admit` it), the **host's**
interface key + endpoint in the **attestation** (signed by the service's main
DID — anti-spoof + reachability in one record). A channel has a signing key of
its own and no WireGuard key: an interface has one key, so every channel a
service opens is reached through that one, at the overlay address it derives,
and told apart by its DID (`?did=`). The app reads the key from its interface
(`wg show <if> public-key`). The
requester's `follow_attested` adds that key, points WireGuard at the
attestation's endpoint, and asks for the channel inside the tunnel
(ADR 0012). That requires `grant` to accept a public key
directly. Cheap ephemeral repos then require **multi-repo hosting + whole-repo
TTL**, and the mechanism + one-line API (`reply_private`, `call(private=True)`)
sit on top.

Note a private reply is ALSO achievable with a **dedicated `did:web`
response repo per caller** (resolution-based grant, no new code) — heavier but
available. The ephemeral `did:key` flavor is the lightweight, self-cleaning
alternative. The workorder example uses the public reply path only and does not
depend on any of this.

**First contact (board rendezvous — resolves the fully-private case).** A fully
private service can't receive a first request over pull (no tunnel to any
requester yet), and it should NOT need a public intake endpoint of its own
(that would give it a probeable public surface). The resolution is symmetric
contact via the bulletin board (PHILOSOPHY.md "First contact"): the *requester*
posts a signed **want ad** on the public board carrying its WG public key +
reachability; the private service — whose only move is *outbound* (subscribe to
the board) — sees it, answers with a signed **engagement record** (its interface's
key + endpoint, same attestation shape as the private-response pattern), and
both sides admit each other by key. The request architecture is the response
architecture.
Consequences for the framework:

- **Push intake is a board-pattern enabler, not a per-service requirement.** The
  board (the one deliberately-public peer) accepts posts from strangers: `did:web`
  posters can be mirrored; ephemeral `did:key` posters push a signed **proof
  slice** (`Repo.prove()` bytes -> `Peer.verify()`, which already short-circuits
  did:key resolution with zero lookups). Private services never expose an intake.
- A fully-ephemeral requester therefore needs **no hosted infrastructure**:
  keypair, throwaway in-memory repo, one pushed proof, one outbound WG handshake
  (WG learns its endpoint from the handshake — no stable address needed), one
  subscribe.

## Multi-repo hosting: the apartment building

One `PeerServer` hosting many repos, add/removed live at runtime (a registry
routed by DID), is the shape ephemeral channels force: a channel's `did:key`
does not exist until the request arrives, so no static configuration can
describe it. It is also plain atproto — a PDS hosts thousands of repos in one
service, `subscribeRepos` frames each carry their `did`, `getRepo` takes
`?did=`. FastATP's one-repo server was the degenerate case; the wire format
needs zero changes.

Why not server-per-repo? Not philosophy — **operations**. Per-channel listeners
mean birthing and killing network endpoints (ports, firewall/NAT rules,
endpoint discovery in every attestation) at *request rate*: a Kubernetes-shaped
infra project as the default path for "reply privately", which kills both
"easy for anyone" and the RPi fleet story. In the shared building, spawning a
channel is a dictionary insert.

Two guarantees silently lean on "one server = one repo" today and must be
deliberately re-attached to the **repo**, or they evaporate:

- **Permission — the apartment building.** Today every repo is its own house
  with its own locked front door (the WG tunnel); getting through the door IS
  the permission. Multi-repo hosting moves all repos into one building with a single front
  door — and a guest key opens the *building*, not just your apartment. A peer
  admitted to channel A can reach the server and ask for repo B's stream;
  nothing decided to allow that, it happens because reachability stopped
  discriminating rooms. The fix is a **doorman**: on any firehose/`getRepo`
  request, check the caller against the *target repo's* live capabilities and
  refuse non-holders. The doorman doesn't take your word for who you are — the
  tunnel you arrived through IS your ID (WireGuard cryptokey routing binds each
  admitted peer to a unique source overlay address derived from its key,
  unspoofable in-tunnel; map it to
  the DID). Network enforcement still gates the building; the room check is
  app-layer code grounded in the same WG keys — new security-critical code,
  hence a required gate test (admitted-to-A requesting B is refused), because
  no existing test thinks to ask. How the doorman knows who is asking is the
  builder's choice, and it is asked for by name:
  `PeerServer.create(peer, identity_resolver=TunnelIdentityResolver())` for a
  peer that admits over WireGuard. A server given no resolver names nobody,
  and its gated repos refuse everyone: a server behind a proxy must never
  believe a source address it was not told to.
- **Position — the page numbers.** The firehose numbers events (`seq`) and a
  cursor means "I got up to page 47." One server = one repo = one book, so page
  numbers mean position. Interleave ten repos through one shared counter and
  "page 47" is gibberish: a follower of repo A alone sees holes where other
  repos' events were, and dead ephemeral repos tear their pages out of the
  shared numbering forever. Fix: **every repo keeps its own page numbers** —
  per-repo `seq`, cursors, and backfill windows.

Same lesson both times: multi-repo hosting splits *server* from *repo*, and every guarantee
that secretly leaned on their identity must be re-attached to the repo on
purpose.

Deployment remains composable — two independent axes: **isolation model**
(shared building + doorman vs. server-per-repo) x **enforcement plane** (native
WG reconciler vs. tailnet vs. firewall vs. open). Multi-repo hosting makes the shared
building the cheap zero-dependency default; server-per-repo stays available for
whoever would rather buy orchestration than run a doorman — e.g. one repo per
port with tailnet ACLs gating each, keeping enforcement purely network-level.
Note the trade: a tailnet's control plane is a *reachability* authority (a
trusted third party for who-reaches-what — legitimate inside an org, exactly
the dependency the native WG plane avoids across orgs), and capability<->ACL
drift is manual unless someone writes a tailnet enforcement adapter against the
injectable `WireGuardInterface` protocol — a welcome, on-philosophy
contribution.

## Execution semantics = routing topology (framework stays neutral)

The framework must NOT bake in at-most-once vs. race. Topology carries it, and
that's the developer's choice: grant one tool DID (one tunnel = exactly-once,
by construction) or grant N (fan-out / consensus, take first-or-best reply).
`PeerApp` just makes `admit`/`evict` cheap so tool selection is as ephemeral as
the developer wants.

## What already exists vs. what to build

**Reuse as-is (do not modify):** `Peer.verify()` (`fastatp/peer.py`),
`PeerServer` (`fastatp/server/peer_server.py`), `RepoMirror`
(`fastatp/repo/sync.py`), `WireGuardReconciler.grant/revoke/reconcile`
(`fastatp/authz/reconciler.py`), `Capability`/`Revocation`
(`fastatp/authz/capability.py`), `did:web` + `DIDServer`, the full Lexicon
palette (`fastatp/lex/`).

**Build (this is the entire deliverable):**

1. `PeerApp` — per-producer `RepoMirror` fan-in, per-app `$type` dispatch,
   `Envelope`, `emit`, `call`, `admit`/`evict`. Generic over any `Lexicon`.
   Multiple instances per process. This is a framework module (propose
   `fastatp/app.py` or `fastatp/peerapp/`), exported from `fastatp.__init__`.
2. Tests: dispatch to the right handler by `$type`; unknown `$type` ignored;
   `emit` broadcasts and round-trips; `call` correlates a reply (subscribe-
   before-emit; local `timeout` raises without affecting the peer);
   `admit`/`evict` toggle reachability (reuse the SimTunnel harness from
   `test_integration_authz.py`); idempotent redelivery (same record CID ->
   handler fires once); multi-app-per-process isolation.
3. `examples/workorder.py` — a **demonstration**, defining its own request /
   status / result lexicons in a `com.example.*` namespace (mirroring how
   `examples/two_peers.py` defines `com.example.agent.*`). This is where the
   "workload market" pattern is shown; it is example code, not library code.

## First slice — `examples/workorder.py` acceptance

Developer-defined lexicons in `com.example.*`, real DIDServers over localhost,
real signed records both ways, all over `PeerApp`:

1. An agent-app and a tool-app, each its own DID/repo/`PeerServer`, `admit` each
   other (real `Capability` records; the tunnel simulated, with the reader
   named by a loopback stand-in), each serving a gated firehose the doorman
   guards.
2. Agent `emit`s a request record addressed to the tool.
3. Tool-app's handler fires, `emit`s a "received" status record, does the work,
   `emit`s a result record.
4. Agent-app's handlers receive status then result and correlate by the app's
   correlation field.
5. **Liveness**: assert status precedes result — silence vs. work is
   distinguishable.
6. **Kill switch**: agent `evict`s the tool; a subsequent request never
   arrives, and the `Revocation` is visible on the agent's firehose as audit.
7. **Idempotency**: replay the same request (reconnect with an old cursor);
   the handler fires once.

Suite/lint/types green, coverage held. Some framework design calls remain open
(module layout; per-producer ordering flag vs. default; queue-full policy
default). `app.call` ships in v1.

## Deferred (do not build; do not let the framework assume it)

- **Per-collection firehose filtering / per-subscriber views.** Decided against,
  not only deferred ([ADR 0016](decisions/0016-a-grant-is-a-whole-repo.md)):
  collections are intra-identity organization only; "different listeners per
  record in one repo" is answered by "use another DID/repo."
- **Push intake** (accept a pushed, self-verifying proof slice at a public
  route). Pull is enough for v1 and for every *private* service forever — a
  private service's only move is outbound. Push intake is needed exactly once
  in the topology: at the **bulletin board** (the deliberately-public rendezvous
  peer), so documentless `did:key` strangers can post want ads (see "First
  contact"). Build it with the board pattern (likely alongside Gates 7-9), not
  before, and never as something every PeerApp exposes by default.
- **Any market machinery** — registries/directories ("app store"), reputation
  scoring, discovery. All of it is built *by users on top of* PeerApp, or is a
  future separate package. Ship the framework; let the market emerge.
