# How FastATP compares

FastATP is often weighed against MCP and A2A, against the `atproto` SDK,
and against other projects that sign data between identities their users
own. This page puts them side by side: what each is for, where FastATP
differs, and when the other is the better choice.

The difference from MCP and A2A in one line: **a call returns a value and
vanishes; a FastATP record is durable evidence that exists or doesn't.**
There is nothing to time out, only a signed record that anyone can check
later came from exactly who it claims, for as long as they can resolve the
signer's identity document and its key has not been stolen. With that
document already in hand (and, for a strict reader, the identity's
continuity chain), the check needs no network at all.

## MCP and A2A

MCP and A2A are, at heart, RPC with a login: reach an endpoint, present a
credential some authority issued you, invoke a method, depend on that authority
and that connection. They are excellent at that. FastATP removes the authority,
makes every message self-verifying evidence, treats long-running and multi-party
work as the default, and applies to any workload.

| Dimension | MCP | A2A | FastATP |
| --- | --- | --- | --- |
| Mental model | Client calls a server's tool | Agent calls a remote agent | Peer commits signed records; peers act on their own clock |
| Interaction | Request and response RPC | Task RPC (streaming, webhooks, or polling) | Async durable signed records |
| Identity | Server URL + OAuth over HTTP; none for a local stdio server | Agent Card at a URL + declared auth | DID (did:web, did:key) |
| Trust root | OAuth / token issuer | Web auth declared in the card (OAuth 2, OpenID Connect, API keys, mutual TLS) | None: cryptographic keys, per-record signatures |
| Message verifiable after the fact? | No built-in message signatures | No built-in message signatures (an Agent Card may be signed) | Yes: by anyone, later, across hops; offline once they hold the signer's document |
| Topology | Host–client–server | Client-agent ↔ remote-agent | Symmetric peers |
| Authorization / revocation | Server-side token scopes | App logic + web auth | Signed capabilities + WireGuard admission; absence = refused, and over WireGuard unreachable; either side can cut the other off |
| Long-running work | An official extension (tasks, polled) | Supported (streaming, webhooks, polling) | Native: no connection held |
| Discovery | Configured by hand; an optional `server/discover` call | Agent Card at a well-known URL, registries, or direct configuration | User-built, untrusted directory; no privileged registry |
| Domain | LLM tools / context | AI agents | Any workload: agents, services, IoT |
| Transport | stdio, Streamable HTTP | JSON-RPC, gRPC, HTTP+JSON/REST | Transport-agnostic (firehose / HTTP / MQTT / serial) |

Compared in November 2026 against the
[MCP specification, revision 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28),
and the [A2A specification, version 1.0.0](https://a2a-protocol.org/v1.0.0/specification/).


### When MCP or A2A is the better choice

Reach for them instead when:

- You want one model to use local tools right now, in one session. MCP is
  simpler and FastATP is overkill.
- You are building AI-agent interop inside existing web-auth infrastructure
  and want a turnkey, widely-supported protocol today. A2A is more
  batteries-included for that narrow case.

FastATP fits when you need no trusted third party, cryptographic
provenance that composes across hops, durable async or long-running work, a
way for either side to cut the other off, or non-AI workloads. MCP and A2A
do not give you all of these together.

## FastATP and the atproto SDK

The [`atproto` SDK](https://github.com/MarshalX/atproto)
([PyPI](https://pypi.org/project/atproto/), MIT, by MarshalX) is the Python
ecosystem's standard for AT Protocol. It is production-grade, battle-tested
against the live network, and the right choice for building on Bluesky or
talking to existing PDS hosts. FastATP and the SDK are complementary halves
of one wire: the SDK is a superb *client of hosts*, and FastATP is a way to
*be* a host, a personal data server (PDS) as a library. An SDK application
can read a FastATP-hosted repo today (see
[`examples/sensorthings_interop`](../examples/sensorthings_interop/README.md),
where an independent SDK-based package flattens a FastATP CAR export unmodified),
and a FastATP peer serves SDK users like any other host.

| Dimension | `atproto` SDK | FastATP |
| --- | --- | --- |
| What it is | Client library for AT Protocol services | Library for being an AT Protocol peer: your own personal data server (PDS) |
| Primary use case | Build on Bluesky; talk to PDS hosts; consume the network | Host your own signed repos; agent↔agent and user↔agent workflows |
| Auth model | Sessions / OAuth against a host (as the network's services expect) | No login surface: keys sign, capability records authorize, absence is revocation |
| Lexicon approach | Generated models from the official corpus, batteries included | User-defined: author any conforming lexicon in Pydantic; export valid lexicon JSON |
| Firehose role | Consume (production-hardened client) | Emit and consume, with full verification (signatures + MST inversion) |
| Repo role | Read via host APIs | Sign, host, prove, serve: MST repo, commits, CAR, `prove()` record proofs |
| Hosting | n/a (clients have hosts) | PDS-as-a-library: firehose + sync routes on your own box |
| Choose it when… | You're building an app or bot on the existing network: it's mature, complete, and maintained by the ecosystem's standard-bearer | You need to be your own host: no trusted third party, secure SaaS without a login wall, sovereign agents |

The sharpest way to see the difference: with FastATP, a secure multi-tenant
app needs no login wall. Users sign locally, hosts never hold a secret,
and presence of a signed capability record is authorization, and its absence is
revocation, for a repo the host gates (a public repo is read by anyone). To be precise about auth: OAuth is never *in* FastATP, but a
developer can build OAuth (or any auth UX) on top of it at the edge.
[`examples/bluesky_signup`](../examples/bluesky_signup/README.md)
does exactly that, with the OAuth library as the builder's dependency, never
FastATP's.

Module by module, with the probes behind each finding:
[FastATP and the `atproto` SDK](COMPARISON-ATPROTO-SDK.md). For Rust,
[FastATP among the Rust atproto toolkits](COMPARISON-RUST.md).

## FastATP and its nearest neighbors

Other projects also sign data between identities their users own. These are
the closest: what each shares with FastATP, where FastATP differs, and when the
other is the better choice. Checked against each project's own documentation
in November 2026.

| Project | What it shares | Where FastATP differs | Reach for it when |
| --- | --- | --- | --- |
| [Urbit](https://docs.urbit.org) | An identity you own, and a personal server that talks peer to peer | An Urbit ID is registered on Ethereum and issued down a fixed hierarchy; a FastATP identity is a DID with no registry and no chain. Urbit is a whole operating system; FastATP is a library | You want a personal computer and its network, not a library |
| [UCAN](https://github.com/ucan-wg/spec) | Capabilities signed by DIDs, with no central issuer | A UCAN travels with each request, and taking one back is a separate revocation step; a FastATP capability is a record in a repo, in force while it is there (and unexpired, if it names an expiry) and gone when it is deleted | You need to hand authority on in chains, to services that take requests |
| [DIDComm](https://identity.foundation/didcomm-messaging/spec/) | Messages between DIDs, with no login, over any transport | DIDComm signs and encrypts each message; FastATP never encrypts a record, keeps it in a repo others can sync and verify later, and gets privacy from who can reach the repo | You need each message encrypted end to end between the parties |
| [Nostr](https://github.com/nostr-protocol/nips) | Signed data, not calls, with a key behind every identity | A Nostr identity is the key itself, with no standard way to rotate it, and events go out to relays; a FastATP identity is a DID whose keys can rotate, records have schemas, and a repo can be private | You want to publish to an open network of relays today |
| [SPIFFE](https://spiffe.io/docs/latest/spiffe-about/overview/) | Identity for workloads, with no shared secrets | A SPIFFE identity is issued by a trust domain's server once it has attested the workload; a FastATP peer makes its own key, and no authority issues anything | Your workloads live inside one organization that already runs the platform |
| [Secure Scuttlebutt](https://ssbc.github.io/scuttlebutt-protocol-guide/) | A signed log per identity, replicated between peers | A Scuttlebutt feed is append-only, and nothing in it can be deleted or changed; a FastATP repo holds the present state, so deleting a record is how access is revoked | You want a log that works offline and never forgets |

