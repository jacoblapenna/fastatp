# 0016: A grant is a whole repo

- Date: 2026-12-24
- Status: accepted
- Tenets served: data, not calls (2); ship primitives, not applications (4);
  no shared secrets, ever (7)

## Problem

A capability record had two lists. `collections` said which record types its
subject could read, and nothing ever applied it: a peer granted one
collection could read the whole repo. `actions` said what the subject could
do, and only `subscribe` was ever checked. A record that states a limit
nobody holds its reader to is worse than one that states none.

So either the lists had to be made to work, or they had to go. The case for
making them work is a real need: alice wants to show bob some of what it
writes, and not the rest.

## Decision

A capability means one thing: its subject may read the gated repo the
record is in, all of it. (A public repo is open to anyone and asks for no
capability.) The record being there is the grant, and deleting it is the
revocation. It carries a subject, and optionally an expiry, a note and the
subject's WireGuard key. It has no list.

A narrower grant is a narrower repo. To show bob some records and not
others, alice keeps a repo for them and admits bob to it.

The reason is what a reader checks. A follower does not take a record
because the server sent it. It holds the repo's Merkle tree and checks that
each signed commit leads from the tree it had to the tree it has now. Leave
some records out and that check fails, exactly as it does when a server
hides something. For bob to check a part of alice's repo, alice would have
to build a tree of just that part, sign its root, and keep it up to date for
every grant with a different scope. A Merkle tree with a signed root is what
a repo is. Scoped grants would be many repos kept inside one, with their
own way to be named, stored, followed and proven. FastATP already has all of
that for a repo, so the scope is a repo.

How a reader learns that a repo exists, and what one repo is to another,
is the builder's choice.

A record that still names `collections` or `actions` is not a grant. Read
without them it would grant more than its signer wrote. The `Capability` type
refuses to be built from one, and the doorman and the reconciler pass over
it. `put_record` still stores one given as plain JSON, as it does any
record, and it admits nobody.

## Rejected

- **Filter the stream and keep one tree.** The reader gets the matching
  records, each with a proof. The proofs carry the neighbouring keys and
  hashes, so bob learns the names of records it may not read. The reader
  also cannot tell a record that was filtered out from one that was withheld,
  so it loses the check that nothing is missing.
- **A tree for each grant, inside the repo.** This keeps every check, and is
  the decision above with more machinery.
- **A `write` or `send` action.** Only alice's key can write to alice's repo,
  so it could only mean "alice will act on what bob sends". That is already
  sayable. That bob's key speaks for alice is a delegation. That bob may ask
  alice for something is a rule of the app, in a record type of its own.
- **Read an old record and ignore the lists.** A reader granted only
  `["send"]` could then read the repo.

## Consequences

- An app with several audiences keeps several repos. Each has its own key,
  DID and firehose, and one server hosts as many as it is given.
- Something meant for two audiences is written to two repos, or to a repo
  both may read.
- A repo's DID is visible to whoever is told of it, and a link between two
  repos tells its readers that the other exists.
- `ACTION_SUBSCRIBE`, `ACTION_SEND` and the `actions` argument are removed
  from Python and Rust in 0.6.0.
