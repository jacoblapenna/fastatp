# 0013: A proof that a record is not there

- Date: 2026-12-09
- Status: accepted
- Tenets served: data, not calls (2); symmetric peers (3); no shared
  secrets (7)

## Problem

Tenet 7 says absence is revocation: a capability or a delegation is
taken back by deleting its record. A peer that reads the repo sees that
the record is gone. Nobody else can be shown it.

`Repo.prove()` makes a proof that a record is in a repo: the signed
commit, the tree nodes on the way to the record, and the record. It
travels as bytes and is checked by anyone with a resolver. There was no
such thing for a record that is not there, so "this was revoked" could be
said only by asking the repo's host, live, and trusting the answer to the
question as asked. That is a call, where everything else is signed mail.

## Decision

A repo can prove that it holds no record at a path.

- **The proof.** `Repo.prove_absent(collection, rkey)` returns a CAR
  rooted at the signed commit, holding the tree nodes from the commit's
  root down to the node where the path would sit. No record block. The
  repo refuses to make one for a path that holds a record.
- **The check.** `Peer.verify_absent(proof, path)` in Python and
  `proof::verify_absent(proof, path, resolver, expect)` in Rust verify
  the commit exactly as a presence proof's commit is verified (the
  signer's document is resolved, and the signature must verify under one
  of its signing keys, never a rotation key). Then the path is looked up
  from the signed root. The answer names the signer and the commit's rev.
- **A missing block is an error, never absence.** The lookup must reach
  a node that holds neither the path nor a link the path could be under.
  If it runs into a node the proof did not bring, the proof is refused.
  Otherwise whoever carries a proof could say a record is gone by leaving
  a block out.
- **Why reaching that node is enough.** Every node on the way is checked
  against the link that led to it: its keys are in order, sit at the
  layer their hashes give, and lie between the keys on either side of the
  link. So the path a lookup takes is the only place in the tree the key
  could be read from, and nothing in a part of the tree the proof did not
  bring can change the answer. A tree that hides a key somewhere a lookup
  does not go is not a valid tree, and a reader of the whole repo refuses
  it.
- **It is the state of one commit.** The proof says: at this rev, this
  repo held no record here. It does not say the repo has no newer commit,
  and a record deleted and written again has an old proof of absence that
  is still true of its commit. The reader compares the rev with the one
  it saw the record at, and with how recent it needs the word to be. The
  same is already true of a presence proof.
- **The bytes are atproto's.** `com.atproto.sync.getRecord` answers a
  request for a record that does not exist with this same CAR: the commit
  and the tree nodes that show the path is not there. No new wire format
  is made.

## Consequences

- Revocation can be shown to a third party as signed mail, with no call
  to the repo's host.
- Freshness stays the reader's question. A proof of absence does not
  replace following a repo for a peer that must know the moment something
  is taken back; it serves the one who needs to show, later and to
  someone else, that it was.
- New names, all additions: Python `Repo.prove_absent`,
  `Peer.verify_absent`, `fastatp.peer.VerifiedAbsence`; Rust
  `Repo::prove_absent`, `proof::verify_absent`, `VerifiedAbsence`,
  `ProofError::Present`, `ProofError::AbsenceNotWitnessed`,
  `ProofError::BadPath`,
  `MstError::KeyPresent`.
- Not done here: a server route that hands out proofs of absence, and a
  follower making one from the repo it mirrors. Both can be built from
  this when something needs them. A route for a gated repo would have to
  answer only those the doorman admits, since a proof of absence also
  shows the keys beside the path.

## Amendment, 2026-12-30

Both things left out above are now built. `RepoMirror.prove_absent` makes the
proof from a followed repo, since 0.5.2. From 0.6.0 a peer server answers
`com.atproto.sync.getRecord` with it when a repo the caller may read holds no
record at the path. It answered 404 before, which nobody signed, so a reader
that goes by proofs could not drop a record deleted on a FastATP host. The
doorman is asked first, as said above.
