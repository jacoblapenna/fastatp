# Building on FastATP: PeerApp, handlers and the signing algorithm

The [README](../README.md) shows a record signed on one machine and
checked on another. This page is the next step: an app that answers other
peers, the decisions the library hands back to you, and the choice of
signing algorithm.

## Dispatch, reply, admit: the `PeerApp` framework

`PeerApp` is a FastAPI-shaped layer over the primitives: route any lexicon to a
handler, reply with signed records, and admit or evict peers, where either side
can cut the other off. It ships mechanism, never application schemas: you
define your own request/reply lexicons.

Before you build, pick a shape: a hub its spokes report to, or a mesh of
peers that find each other, with each peer serving its own repo or a host
serving it. The shape decides which DIDs must resolve for others, and
so which kind each peer can use, and what other peers can learn.
[`docs/TOPOLOGIES.md`](TOPOLOGIES.md)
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
See [`examples/workorder.py`](../examples/workorder.py)
(public request/reply over a WireGuard-admitted firehose) and
[`examples/board_rendezvous.py`](../examples/board_rendezvous.py)
(a documentless requester and a private service meet at a public board and
exchange a private reply, end to end).

## Handlers: you decide what the library would otherwise decide for you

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
answer accepts an event that was refused. The two kinds sit on either
side of that line. `on_refusal` runs after an event has been refused, and
chooses only what follows. `on_deprecated_key` runs on an event whose
signature has already verified, made with a key type the library has
deprecated, and decides whether to admit it. FastATP never unfollows on its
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
[ADR 0006](decisions/0006-the-builder-decides.md)
and [ADR 0010](decisions/0010-where-else-the-builder-decides.md).

## The signing algorithm: yours to choose, atproto's by default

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
[ADR 0009](decisions/0009-the-builder-chooses-the-record-signing-algorithm.md).
