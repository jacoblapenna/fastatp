# 0010: Where else the builder decides: the audit of decisions made out of sight

- Date: 2026-12-06
- Status: accepted
- Tenets served: symmetric peers (3); ship primitives, not applications
  (4)

## Problem

ADR 0006 gave the builder two hooks, for a refused event and for a
deprecated key, and left the rest of the library to an audit: every other
place a peer decides something where its builder is neither asked nor
told.

This is that audit. It walked the Python package and the `fastatp` crate
for every logged line that is followed by carrying on, every swallowed
exception, every `warnings.warn`, every retry, and every default with no
setting. Each site was held to three questions:

1. **Is it policy or validity?** Only policy can have a hook (ADR 0006,
   decision 1). Nothing here lets a builder accept what failed a check.
2. **Can a builder already compose it** from what the library returns,
   raises or takes as a setting? If so there is no hook.
3. **Would it need the library to remember** one event in order to report
   another? If so it is declined: the library reports, the builder
   composes.

Almost every site is in the follow loop of `PeerApp` and in the doorman
of `PeerServer`. Those are the two places the library is the caller, in a
task or a route the builder's code is not above.

## The hooks to add

Seven, accepted by the maintainer with these names: A to E on 2026-12-06,
and F and G the day after, each having first been declined. Each is one thing that
happens, reported when it happens. With no handler
registered, nothing changes. The vocabulary goes in `fastatp-core`'s
`policy` module and both front ends get every hook.

They are of two sorts, and the rules differ:

- **A, B and G ask.** They are new kinds for `on_refusal` and follow ADR
  0006 as its other kinds do: the kind is named at registration (a name
  in Python, where an unknown one raises there; a value of the `Refusal`
  enum in Rust, where there is no unknown one to give), the answers are
  a closed set, and a handler
  that raises or answers something else is logged and treated as the
  kind's default.
- **F asks too.** It is a new place for `on_deprecated_key` and follows
  that hook's rules: the handler answers `True` to admit or `False` to
  refuse, and the default is to admit.
- **C, D and E tell.** Each is a notification: the handler is given what
  happened and its return value is ignored, so there is no answer and no
  default. Each has one registering method and no kind to name. A handler
  that raises is logged and nothing else changes: the follow, the queue
  or the refused read goes on as if no handler were registered.

### A. The producer refused the follower

**What happens today.** A producer can send an error frame in place of an
event: `FutureCursor` (the follower asked to resume from an event the
producer has not sent) or `ConsumerTooSlow` (the producer dropped a
follower that fell behind). The follower logs it and fetches the
producer's whole repo. In Rust a frame over the size limit is handled the
same way. ADR 0006 left this one to the audit by name.

**Why a hook.** The fetch is the right default and an expensive one. A
producer that keeps answering `ConsumerTooSlow` costs a full repo each
time, and a builder may prefer to let go of it. Today the builder cannot
tell this ever happened.

**The hook.** A new kind for `on_refusal`, `"producer-error"`, default
`"recover"`, answers `"recover"` and `"unfollow"`. The `Refusal`'s
`error` carries the producer's error name and message. It is the one kind
where the producer did the refusing, and the docstring says so. No
existing handler receives it, since these frames reach no handler today.

### B. A recovery did not work

**What happens today.** `"recover"` means "fetch the producer's whole
repo and verify it". That can fail three ways: the fetch fails, the frame
source has no way to fetch, or the fetched repo does not verify. Each is
logged, and the follower's copy stays out of date until something else
triggers another recovery. A builder who answered `"recover"` is never
told it failed.

**Why a hook.** This is the point where a follow is quietly stale. A
builder serving answers from the copy would want to stop trusting it,
alert someone, or unfollow.

**The hook.** A new kind for `on_refusal`, `"recovery-failed"`, default
`"ignore"` (today's behaviour), answers `"ignore"`, `"recover"` (try once
more, and be asked again if that fails) and `"unfollow"`. A fetched repo
that fails verification stays refused whatever the answer.

### C. A follow ended

**What happens today.** A follow ends without the builder asking when the
producer closes its firehose cleanly, or when the connection fails in a
way the source does not retry. Rust logs it and forgets the follow.
Python logs the second case, says nothing in the first, and in both
leaves the producer listed as followed.

**Why a hook.** The builder thinks it is following a peer and is not.
Nothing it holds returns or raises when this happens, because the follow
is a background task.

**The hook.** `PeerApp.on_follow_ended`, a notification with no answer:
it is given the producer's DID and the cause (`"closed"` by the producer,
or `"failed"` with the error). A builder who wants the follow back calls
`follow` again from the handler. An unfollow the builder asked for, by
calling `unfollow` or answering `"unfollow"`, is not reported. The same
todo makes Python forget an ended follow, as Rust does.

### D. A verified record was dropped before its handler

**What happens today.** Verified records wait in a bounded queue per
producer for the builder's handler. When the queue is full the record is
dropped with a logged line. The follower's copy of the repo still holds
it; the handler never runs for it.

**Why a hook.** The queue size is a setting, but which records were shed
is knowable only from the log. A builder who cannot afford to lose one
unnoticed (a ledger, a job queue) needs to be told. The envelope the
handler is given holds the record itself, verified, so what the queue
shed is in hand to keep or act on there.

It reports a loss and promises nothing more. It does not make delivery
at-least-once: a record seen before is still skipped when `dedupe` is on,
and a handler that raises for a dropped record is logged like any other.

**The hook.** `PeerApp.on_dropped`, a notification given the envelope
that was shed. The handler runs outside the queue that was full. Whether
to shed or to slow the follow down instead is a different question, a
setting and not a hook, and is not part of this record.

### E. The doorman refused a read

**What happens today.** A read of a gated repo by a caller with no live
capability is answered exactly as if the repo were not hosted, so its
existence does not leak. The doorman knows who the caller was, if it
could be told, and why it was refused, and discards both.

**Why a hook.** An operator cannot see who is being turned away: a peer
revoked yesterday whose software still tries, a peer whose capability
expired, a stranger probing. Middleware in front of the server sees only
the same "not found" the caller sees.

**The hook.** `PeerServer.on_refused_read`, a notification given the repo
asked for, the caller's DID when one was established, and the reason. It
has no answer: the read stays refused, and the answer on the wire is the
same whether or not a handler is registered. The handler is called for
callers that proved nothing, so a builder who counts in it decides how
much to keep.

### F. A deprecated key on a pushed proof

**What happens today.** `on_deprecated_key` is asked at a knock and at a
followed commit. A peer that takes in pushed proofs verifies each one
inside the library too, and there a key of a deprecated type raises only
the Python warning. Nothing the builder has is given the key: the push
policy function gets the issuer, the record type and the proof's size,
and the record's handler gets the record.

**Why a hook.** A builder who refuses a deprecated key from the peers it
follows cannot refuse the same key at its own intake. The audit first
set this aside as covered by the push policy. It is not, and with no
hook the case was simply unsupported.

**The hook.** A new place for `on_deprecated_key`, `"pushed-proof"`,
registered on `PeerApp`. It is named for what was pushed, since a proof
is not the only thing a peer takes in by push: a shelf takes in chains.
The handler is asked once a pushed proof has verified and before the
push policy is asked. Refusing answers the sender as a rejection by
policy does (403), and the record reaches no handler. Every sighting is
logged, as at the other places (ADR 0006, decision 5). The
handler for `"commit"` is not asked about a pushed proof: each place has
its own. The Rust `PeerApp` takes in no pushed proofs yet, so it has
nowhere to ask: the place is in the shared vocabulary, and registering
for it there is refused as a place that app never sees a key.

### G. A producer signs with an algorithm this peer does not accept

**What happens today.** ADR 0009 lets a builder sign records with a
post-quantum algorithm, and a peer that has not chosen to accept it
refuses each of that producer's commits without looking at the
signature. The follower's handler was asked as for a `"bad-event"`, and
could tell the case only by the type of the error.

**Why a hook.** The audit first left this as it was: the error's type
tells it apart and the answers are the same. The maintainer's rule is
the better one: `"bad-event"` is for what the library cannot tell
apart, and this it can. It is also not one bad event. It is the kind
when the producer's document offers no signing key of an accepted
algorithm (one that offers an accepted key beside another is checked
against the accepted one), and then every commit from that producer is
refused the same way until this peer accepts the algorithm or the
producer rotates to one it accepts, so a follow of it hears
nothing for as long as it lasts, and that is worth being told by name.

**The hook.** A new kind for `on_refusal`, `"algorithm-not-accepted"`,
default `"ignore"`, which is what happened before. The answers are the
usual three. `"recover"` fetches the repo, which is signed the same way
and so is refused too, and that is then a `"recovery-failed"`. No
handler written for `"bad-event"` is carried over to it as B's are:
neither the algorithm nor the error existed in a release before the one
that adds the kind.

## Considered and declined

Two had a real decision behind them and a weaker case for a hook. The
maintainer declined them on 2026-12-06.

- **A reconnect.** The WebSocket source retries a dropped or silent
  connection for ever, with a capped backoff, and a builder cannot say
  "give up after ten tries" without writing a frame source. Declined: the
  silence timeout and the cap are settings, the frame source is the seam
  for transport, and `on_follow_ended` tells the builder when a follow
  does end.
- **The producer announced a change to itself.** An `#identity` frame
  makes the follower drop its cached DID document and an `#account` frame
  is ignored. Declined: both are advisory, and the next commit is
  verified against a fresh document regardless.

The rest are places where a builder already has what a hook would give.

| Decision out of sight | Why no hook |
| --- | --- |
| The builder's own record handler raised (or panicked): logged, the follow goes on | The builder wrote the handler and can catch in it |
| A record of a type with no handler or no Lexicon is ignored | Registering the type is the hook. A builder who wants every record reads the mirror |
| A record seen before is not delivered twice | Already a setting (`dedupe`) |
| A slow subscriber to this peer's firehose is evicted | The subscriber is told (`ConsumerTooSlow`); the window is a setting. The owner has no decision to make about it |
| The warning that gated reads cannot be tied to a tunnel | A diagnostic the library keeps state for. E hands the builder each refusal and its reason without that state |
| An invalid pushed proof is answered 400 | Validity. The sender is told |
| The reconciler prunes peers when a revoked subject no longer resolves | Enforcement failing closed. The reconcile report already says what changed |
| The expiry sweep turns expired capabilities into revocations | Returned in the reconcile report |
| Identity warnings: a spent rotation key removed, a rotation key kept on the serving box, an interrupted rotation rolled back at load | Each is raised in a call the builder made, as a visible `UserWarning` (a logged line in Rust). The rollback repairs the peer's own state and there is no second valid choice |
| The `DeprecationWarning` when the builder mints or loads a deprecated key of its own | The builder chose the algorithm (ADR 0009) |
| `PeerApp.call` timing out | Raised to the caller |
| A server's storage failing: logged, answered 500 | An operator's fault to fix, not a decision |
| A gap that follows an ignored refusal, or any other sequence of the above | Needs the library to remember one event to report another. The builder carries that state |

## Consequences

- Each hook becomes its own change, in both languages, with
  its names added to the `policy` module and its docstring carrying the
  kinds, the default, the answers and an example.
- All of it is additive. No signature changes, and a peer with no handler
  registered behaves as it does today, with one exception stated above:
  under C, Python stops listing a follow that has ended.
- A, B and G add kinds to `on_refusal`, and F adds a place to
  `on_deprecated_key`. None reaches a handler written before it, by the
  rule in ADR 0006, decision 2.
