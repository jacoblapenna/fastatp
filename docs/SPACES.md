# atproto spaces and FastATP's private side

In December 2026 atproto shipped **spaces** to the live network: data
kept outside the public repo and the firehose, and read by whoever the
space's policy lets in, usually its members (a member list's policy can
also open reads to anyone, with `publicRead`). FastATP has had a private side since its
first releases: **gated repos** behind the doorman, read by the peers a
capability record names. This page puts the two side by side.

It is facts only: what each design does, what it guarantees, and what it
leaves to someone else. Why FastATP is built the way it is belongs to
`PHILOSOPHY.md` and the essays. Neither design is a broken version of the
other. They answer different questions: spaces give people on hosted
accounts groups, drafts and private posts that work across the atproto
apps they already use; FastATP's private side gives sovereign peers,
often machines, data that only named peers can reach.

**Sources.** Spaces: the atproto site's spec and guides
(`specs/space`, `guides/spaces`, `guides/spaces-data`, `guides/space-sync`,
at the site as of 2026-12-17) and the reference implementation
(`bluesky-social/atproto`, `packages/space`, `packages/pds`, the
`com.atproto.space.*` lexicons, as of 2026-12-21). The site says its full
spec is not written yet and points at the proposal
(`bluesky-social/proposals`, `0016-permissioned-data`); where the two
could differ, this page follows the code. FastATP: this repository.
Spaces are new and still moving: recheck before quoting a number.

## The shape of each

**A space** is a container under one account, its **authority**. Members
write records into the space, each into its own space repo on its own PDS.
The authority's PDS is the **space host**: it keeps the space's writer set
(which repos are in it, each writer's latest rev and hash), issues the
credentials that let a reader in, and tells sync services when a writer's
repo changed. It does not store the other writers' records. A record lives
in exactly one space. Records are addressed as
`at:space/<authority DID>/<space type>/<space key>/<author DID>/<collection>/<rkey>`.
Who may read is the space's policy: `personalspace` (only the authority
and the apps it authorizes), `memberspace` (a member list, with public-read
and open-write switches) or `managedspace` (an app decides, through a
`checkAccess` call).

**A FastATP gated repo** is an ordinary atproto repo, signed by its
owner's pen, served by its owner's peer (or by a host, frozen, when the
owner pushes it there) with `public=False`. It has one writer: its owner.
Several parties sharing a conversation each write their own repo and
follow each other's. Who may read is a set of **capability records** in the
gated repo itself, each naming a reader's DID and, for a reader that
comes through a tunnel, the WireGuard key it arrives with; the
**doorman** checks each read against the live set. A browser reader's
capability names no WireGuard key: it proves itself with a signed
one-time challenge instead of a tunnel.

## Side by side

| | atproto spaces | FastATP gated repos |
| --- | --- | --- |
| **Encrypted?** | No. Access-controlled. The writer's PDS stores records in the clear, and the HPKE in the design derives keys for MACs only. | No. Access-controlled. The repo is stored in the clear by whoever serves it. A WireGuard tunnel encrypts it in transit, with a post-quantum tunnel inside it unless the owner turns that off ([ADR 0018](decisions/0018-post-quantum-private-repos-use-tls.md)), or TLS for a browser; field encryption between user-held keys is an app's choice, not shipped. |
| **Who can read it besides members** | Each writer's PDS, and the space host for the writer set. | Whoever serves it: the owner's own peer, or the host it was pushed to. |
| **Where records live** | Each writer's own PDS, in a space repo per space. | The owner's peer, or a host the owner pushed it to. |
| **Who decides who reads** | The space authority, through the space's policy, enforced by the space host when it issues credentials and accepts writers. | The repo's owner, by writing or deleting a capability record in that repo. |
| **What a reader holds to get in** | A short-lived credential (a JWT signed by the authority's key, `typ atproto-space-credential+jwt`), bound to a P-256 key the reader holds by an RFC 9421 HTTP message signature on each request. | Its WireGuard private key, whose public half the capability record names (the address inside the tunnel is derived from it); or, in a browser, a pen that signs a one-time challenge. Nothing is issued: access lasts while the capability record is there and, if it gives an `expires_at`, until then. |
| **What a commit is** | `{ver, repo, space, rev, data}`, where `data` is a SHA-256 digest of an LtHash (a set hash) of the records. No Merkle tree, and not signed by the account's key. | An atproto commit: a Merkle Search Tree of the records, signed by the owner's pen. |
| **How a reader knows a record is real** | The writer's PDS answers reads with an HMAC-SHA256, carried as an RFC 9421 message signature, keyed from an HPKE exchange against the PDS's `#atproto_kem` key in the writer's DID document. The PDS holds that key, not the user. | The pen's signature over the commit, and the path through the tree from the commit to the record, checked against the owner's DID document (and its key history), as `RepoMirror` and a following `PeerApp` check every copy. A server can still withhold or alter what it serves; a reader that checks sees an alteration as a refusal, and one that does not check trusts the server. |
| **Can a reader prove to others what it read?** | No, by design: a MAC proves the answer to the reader only, so a leaked response proves nothing to a third party. | Yes: a record read from a gated repo, with its commit and tree path, can be checked by anyone against the owner's published keys, without being admitted. Gating chooses who reads; it does not make what was read deniable. |
| **How changes reach readers** | No relay and no firehose. The writer's PDS notifies the space host, which notifies each registered sync service; the service then fetches from the writer's PDS. A notification carries an opaque token in its body. Archives use the STAR format (`application/vnd.dasl.star`), without blobs. | The repo's own firehose (`subscribeRepos`), served only to admitted readers, and `getRepo` for a checkpoint (a CAR). Never handed to a relay. |
| **Who must be online for a write to be seen** | The writer's PDS (it holds and serves the record), the space host (it takes the notification and fans it out; a missed notification is retried, and a sync service that sees a gap catches up from the writer set), and the reader's sync service. | The peer or host serving the repo, and the reader. No one else. |
| **Revocation** | The authority removes the member: the host drops the writer and tells sync services. A credential already issued stays usable until it expires: 10 minutes by default, an hour at most. Repo hosts can check a revocation list of credential IDs, but in the reference implementation nothing sends to it yet. | The owner deletes the capability record. The doorman refuses the next read, and a live firehose reader is checked again when the records that decide admission change, and cut. With a reconciler, the tunnel peer comes off the interface too. Absence is revocation. |
| **What a removed reader keeps** | What it already fetched. Nothing is re-keyed, because nothing was encrypted. | What it already read, still signed and provable. Nothing is re-keyed, because nothing was encrypted. |
| **Which keys exist, and who holds them** | The account's signing key (signs credentials, for the authority); the PDS's KEM key (P-256, per account, held by the PDS); each reader's P-256 key for request signatures. | The owner's pen (signs every commit; held by the owner's machine or a hardware key, never by a host); its rotation key, kept cold, often on paper (it recovers the identity and names a new pen if every device's pen is lost); each peer's WireGuard key (held by its machine, signs nothing). |
| **Identity** | Any atproto DID (`did:plc`, `did:web`). | A FastATP `did:web` with its key history, or a `did:key` (a gated channel's usual name). |
| **Moderation** | Labels are ordinary records written into the same space; apps apply the ones they accept. | Nothing built in: a gated repo is its owner's, and readers decide what to act on. |
| **App permissions** | `space:` OAuth scopes, by space type and authority (`read`, `read_self`, `manage=create`). | None: a peer acts for itself, and a device acts for an identity through a delegation record. |

## Where they meet

- **Both keep private data off the firehose.** Neither hands it to a relay,
  and both sync it repo by repo, from the party that holds it.
- **Neither encrypts at rest.** In both, the machine that stores the data
  can read it. Encryption between members is an application's to add.
- **FastATP reads the addresses and the types.** FastATP's lexicon layer
  has the `space-ref` string format, so a record can name a space record
  and have the address checked, and the `space` primary type, so a lexicon
  document that defines a space type loads and is checked. FastATP does
  not read or write space data: it speaks no `com.atproto.space.*` call.
- **One record, one gate.** A space record is in exactly one space; a
  FastATP record is in exactly one repo, and its gate is that repo's.

## What this page does not cover

What either design should become, and which to use when. Spaces cover a
wide range (groups, paid newsletters, drafts) for people on hosted
accounts; the FastATP private side is built for peers that host themselves
and for machines. A FastATP peer can read public atproto data today
(`ContinuityResolver(strict=False)` for identities FastATP did not mint);
it has no space client.
