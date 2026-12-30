# 0019: The newest records, with none left out unseen

- Date: 2026-12-30
- Status: accepted
- Tenets served: no trusted third party (1); data, not calls (2);
  transport-agnostic core (5)

## Problem

"What is new from this peer" had two answers. A reader could fetch the
whole repo, or follow it, and check everything. Or it could ask for a list
that nobody signed, as `com.atproto.repo.listRecords` is, and believe it.

The proofs FastATP had do not help. `prove` shows that one record is in a
repo. Twenty of them show twenty records, and say nothing of the one the
host did not send. Only the signed tree says what lies between two records,
and nothing public walked the part of a tree that came with a proof.

## Decision

A repo can prove the newest records of a collection.

- **The proof.** `Repo.prove_newest(collection, limit)` returns a CAR
  rooted at the signed commit. It holds the records, and every tree node
  under which a record of that collection could be, read from the last key
  back until one more record than was asked for has been seen, or the
  collection ends.
- **The check is the same walk.** `Peer.verify_newest` and
  `proof::verify_newest` verify the commit as for any proof, and then read
  the tree in the same way, with the same code. So what the reader needs is
  what the maker sent. A node that is not there is an error, a record that
  is not there is another, and neither is ever read as "there is no more".
- **`more` is read from the tree.** It says whether the collection holds
  records before these. The host is not asked and cannot say.
- **Newest means last by record key.** That is by time when the keys are
  TIDs, which atproto's record types mostly use, and not otherwise. The
  tree is in key order and holds no other.
- **Pages.** `before`, a record key, asks for the newest that sort before
  it. Each page is a proof about one commit. Two pages may be about two.
- **The reader says how many it asked for.** An answer with fewer than that
  is refused unless the collection has no more. So the route takes a `limit`
  from 1 to 1000, always given, and refuses one outside that. Quietly
  answering with fewer would look like leaving some out.
- **The route is FastATP's own**: `com.fastatp.sync.getNewestRecords`, read
  through the doorman like every other read of a repo. The bytes are
  ordinary atproto: a CAR of a commit, tree nodes and records. atproto's
  `com.atproto.sync.getBlocks` would let a reader walk down the tree on any
  host, at the price of a round trip for each level, and FastATP does not
  serve it.

## Consequences

- A reader checks a few kilobytes where it fetched the repo. In a repo of
  5000 small records, the newest 20 came to 4 kB of 420 kB.
- It is the state of one commit, as every proof is. A host can answer with
  an old one that was true when it was signed. The reader keeps the `rev` it
  saw last and compares.
- A host that has only a copy can answer: `RepoMirror.prove_newest` cuts the
  same bytes the producer would.
- The tree nodes in a proof name keys beside the ones asked for, and not
  what the records there say. Only those the doorman admits get one of a
  private repo.
- A record is handed over as plain data, not as a typed one. One that its
  author got wrong must not cost the reader the other nineteen.
