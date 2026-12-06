# 0006: The builder decides: handlers for refusals and deprecated keys

- Date: 2026-12-06
- Status: accepted
- Tenets served: symmetric peers (3); ship primitives, not applications
  (4); no trusted third party (1)

## Problem

A peer makes decisions where its builder cannot reach them.

A follow runs in a background task. When a followed peer sends an event
the library refuses, `PeerApp` logs a line and carries on, or fetches a
checkpoint, as the library thinks best. Nothing the builder wrote is above
that task to catch an exception, so the builder is never asked and often
never told.

A deprecated key type raises a Python `DeprecationWarning`. Python hides
that category from library code unless the operator turns it on, so a
running server usually shows nothing, and a warning cannot be answered:
the library goes on to accept the key whatever the builder wants.

An exception serves a builder whose own code made the call. Here the
library is the caller, and it has to ask.

## Decisions

### 1. A handler decides policy, never validity

A handler is a function the builder registers and the library calls at
the moment of a decision, acting on the answer.

A handler can make a peer **stricter** than the library's default, or
choose **what happens after** a refusal. It can never make the library
accept something that failed verification. Nothing accepts an invalid
key, a signature that does not verify, or a tree that cannot be read: by
the time a handler is asked about a refusal, the refusal has happened.
Each handler's answers are a closed set, and "accept it anyway" is in
none of them.

With no handler registered, every decision is exactly what it was before
this record.

### 2. What a handler is about is named when it is registered

Each registering method takes what the handler is for as its argument:

```python
@app.on_refusal("malformed-tree")
async def react(refused): ...


@gate.on_deprecated_key("knock")
async def decide(seen): ...
```

- The argument is required. There is no catch-all registration: a kind
  added later must not start arriving at a function written before it
  existed.
- A name the library does not know raises `ValueError` at registration,
  listing the ones it does.
- Registering a second handler for the same name on the same object
  replaces the first, as `PeerApp.on` does.

A new kind is a new name. No handler already written sees it, so adding
one is never a breaking change.

In Rust the same registration will be a method that takes an enum value
and a closure. The enums exist from this record on, in `fastatp-core`'s
`policy` module, and are `#[non_exhaustive]`, so a new variant does not
break code that matches on them. The registering methods arrive with the
Rust peer, which is where a Rust builder would call them; there is no
Rust `PeerApp` to put them on yet.

### 3. `PeerApp.on_refusal(kind)`: a followed peer's event was refused

The handler receives a `Refusal` and answers with what happens next.

`Refusal` carries `kind`, `did` (the producer), and `error` (the
exception the library raised).

| Kind | What was refused | Default |
| --- | --- | --- |
| `"commit-gap"` | The event is sound but does not follow the commit held: one before it never arrived, or arrived and was not applied (`CommitGap`) | `"recover"` |
| `"malformed-tree"` | A `#sync` whose tree holds a block that is present and is not a readable tree node | `"ignore"` |
| `"bad-signature"` | The commit's signature does not verify against the producer's current keys, or the commit is for another DID | `"ignore"` |
| `"deprecated-key"` | The commit verified, under a key whose type is deprecated, and the builder's `on_deprecated_key("commit")` handler refused it | `"ignore"` |
| `"unresolved"` | No DID document could be had for the producer, so the event could not be checked at all. The cause may pass (a timeout) or not (a DID that is unknown or deactivated); the error says which | `"ignore"` |
| `"bad-event"` | Any other event the library refused | `"ignore"` |

| Answer | The follower's copy of the repo | Still following |
| --- | --- | --- |
| `"ignore"` | Unchanged: it stays as it was before the event, and the next event is checked against it | Yes |
| `"recover"` | Replaced, if the fetch verifies: the producer's whole current repo is fetched, verified in full, and adopted | Yes |
| `"unfollow"` | Kept as it is | No |

All three leave the refused event refused. `"recover"` means "try a full
refetch": the fetched repo goes through the same checks, and if it fails
them nothing is adopted.

A `"commit-gap"` needs `"recover"`, because an event that is only ignored
leaves every later one failing to follow the held commit in the same way.
For the other kinds a refetch usually brings back the same tree, the same
signature or the same key, so their default is `"ignore"`.

An event carries one commit and names the one before it. So an ignored
event leaves the copy one commit behind, and the producer's next event,
however sound, is a `"commit-gap"`: it follows the commit that was
refused, not the one held. By default that gap is recovered from. A gap
is therefore any break between the commit held and the commit an event
follows, whether the one in between was lost on the way or refused on
arrival.

A reconnect is a different thing and already works: the follower names
the last event it applied (its cursor) and the producer sends what came
after, in order, or a checkpoint of the whole repo if that is further
back than it keeps events for. A dropped connection resumes this way by
itself; across a restart of the process the builder saves the cursor and
passes it back. A replay sends the same commits again, the refused one
included, so it does not close a gap left by a refusal.

**The library tells the builder what happened and keeps no record of
it.** A gap has several causes: an event lost while away, an event that
was refused, and an event that could not be checked (`"unresolved"`,
at times a passing network fault). The follow loop does not remember which
came before, and does not hide a gap from a handler because of what
preceded it. A builder who wants to treat them differently, say to
unfollow on a gap but not on the gap a network fault left, is told about
each as it happens and carries that state in the handler. Tracking it in
the library would serve only a handler that unfollows on every gap
without asking why, at the cost of state every other builder pays for.
The `on_refusal` docstring shows such a handler.

The default for a refused event is to drop it and keep following,
because a refusal does not show the producer is bad. A producer that has
just rotated its signing key fails `"bad-signature"` until the follower's
cached DID document refreshes. A producer running buggy software sends a
`"malformed-tree"` until it is fixed. Something on the path between the
two peers can damage or withhold events the producer sent correctly.
Whether to keep following through any of these is the builder's call,
and a handler that counts refusals and answers `"unfollow"` after a few
is how a builder caps the work a bad producer can cause.

`"commit-gap"` is not a sign of bad data at all. Each commit names the
commit it follows; when that is not the one the follower holds, there is
a gap between the two and the event cannot be verified against the state
held: the follower does not have enough to go on. The usual cause is that
the follower was offline or its connection dropped. Nothing can be
injected this way, since every event is signed, but a producer that
rewrote its history, or something on the path that withholds events,
shows up the same. The kind is named after the exception, `CommitGap`.

**The library never unfollows on its own.** Unfollowing is left to the
builder: on the first refusal of any kind, only for a deprecated key,
after a count, or never.

Any other answer, and a handler that raises, is logged and treated as the
kind's default: a builder's bug must not stop a follow.

`"bad-event"` is the kind for a refusal that has no kind of its own. When
a later release gives one of those its own kind, a `"bad-event"` handler
goes on receiving it until the builder registers a handler for the new
kind. That keeps the promise in decision 2 for the one kind that is a
remainder.

A producer's own error frame (`FutureCursor`, `ConsumerTooSlow`) is the
producer refusing the follower, not the follower refusing an event. It
keeps its present behaviour (recover) and is left to the audit that
follows this record.

Two exception classes are added under `RepoError` so the kinds can be
told apart, and so a caller of `RepoMirror` directly can catch them:
`MalformedTree`, `CommitSignatureInvalid` and `DeprecatedKeyRefused`. Code
that catches `RepoError` is unaffected.

### 4. `on_deprecated_key(where)`: a key of a deprecated type was seen

A deprecated key is still a valid key. The library's maintainers think
its type is on the way out; they may be early, or wrong for a given
operator, who must be able to move at their own speed. So the default is
to admit, and the handler exists so a builder can refuse.

The handler receives a `DeprecatedKey` and answers `True` to admit or
`False` to refuse. `DeprecatedKey` carries `where`, `did` (whose key),
`algorithm`, and `successor` (what the library suggests).

| Where | Registered on | Asked when | Refusing means |
| --- | --- | --- | --- |
| `"knock"` | `BrowserGate` | A browser pen's knock has verified, before anything is read | The knock is refused like any failed knock |
| `"commit"` | `PeerApp` | A followed peer's commit has verified under a key of that type | The event is not applied; it is then a refusal of kind `"deprecated-key"` |

Refusing a commit's key does not unfollow. The producer will sign its
next commit with the same key, so each later event is refused the same
way until it rotates, and a builder may well want to wait for that. One
who does not answers `"unfollow"` from `on_refusal("deprecated-key")`.

The key's type is a field, not part of the name, so a type deprecated in
a later release reaches handlers already written.

The handler is asked only for a key that has proved itself (a knock or a
commit that verified). An unverified claim to hold a deprecated key is
noise.

### 5. The library says so itself

Deprecation is the library's judgement, so the library reports it whether
or not a handler is registered: one `WARNING` line through the
`fastatp.hooks` logger for every sighting of a key of that type, naming
the DID, the algorithm and its successor.

Every sighting, not the first. Remembering which keys had been reported
would be state the library keeps on the builder's behalf, which the rule
in decision 3 rules out, and how often a deprecated key turns up is
itself a measure worth having. An operator who wants one line per key
filters or counts in their own logging.

This is a second channel beside the `DeprecationWarning`, on purpose.
Python hides that category when it is raised from library code, so a
running server shows nothing unless its operator has turned warnings on.
The warning stays, for tests and for operators who filter on it.

Every refusal a handler is asked about is logged as it is today.

### 6. The core owns the vocabulary

The names of the kinds, places and answers, and the default answer for
each kind, are defined once in `fastatp-core`, and Python asks it. A Rust
peer and a Python peer therefore agree on what `"commit-gap"` means
and what happens by default. Registration and the calling of handlers
are each language's own: Rust never calls Python.

## Consequences

- New public names, all additive: `PeerApp.on_refusal`,
  `PeerApp.on_deprecated_key`, `BrowserGate.on_deprecated_key`, the
  `Refusal` and `DeprecatedKey` values, and the exceptions
  `MalformedTree`, `CommitSignatureInvalid` and `DeprecatedKeyRefused`. They fall under the
  grow-only promise from the release that ships them.
- No existing signature changes and the tutorials are untouched.
- A hook is harder to find than an exception, because nothing fails when
  none is registered. The README shows that handlers exist and points at
  the API reference, which is built from the docstrings.
- The other places the library decides out of the builder's sight are
  the subject of a separate audit; each hook it accepts follows the rules
  in decisions 1 and 2.
