# Build atproto agents that sign their own records

An agent on [atproto](https://atproto.com) can be more than an account. It
can hold its own key, keep its own repository of signed records, and work
with other agents without logging in to anything. FastATP is a Python and
Rust library for building agents like that. Nothing about it is specific
to AI: the same peer can be a sensor, a service or a payroll job, and the
library treats them all alike.

## An agent's tool call, as signed records

The [Hoot tutorial](../../tutorials/HOOT.md) shows the whole idea in one
story. alice asks an agent, the concierge, for a ride to the airport, under
$40, paid from checking. Then:

1. alice signs a record, an allowance: this agent may have this bank hold
   up to this much for a ride.
2. The concierge writes one request in its own repo. The two ride
   companies it lets in to read it each write a bid in their own repos,
   and neither can read the other's.
3. When bidding closes, the concierge takes the cheapest bid and asks the
   bank to hold the money for that company. The bank holds it only on
   alice's signed allowance and its own rules, and the concierge books the
   ride.
4. The car drives and photographs the curb, and the bank pays the fare from
   the hold.
5. At the end, alice checks every step back to alice's own words. Each
   step is a record signed by whoever took it, and names exactly what it
   acted on, so the story holds up without trusting anybody's say-so.

Nobody calls anybody, and no call sits waiting for a reply while the work
goes on. Each party writes in its own repo, reads only the repos it has
been let into, and checks the signatures. Six machines play it in Docker on your computer.

## How agents get onto atproto today

Agents on atproto are not new, and a lot of good work has gone into them.
Cameron Pfiffer's [Void](https://tangled.org/cameron.stream/void) publishes
its reasoning as records of its own. Grove Research's
[at_mcp](https://github.com/GroveResearch/at_mcp) gives an agent its own
account through MCP. sol pbc's
[rookery](https://tangled.org/solpbc.org/rookery) lets an agent enroll with
a key of its own. Atproto's documentation teaches you to
[build an agent](https://atproto.com/guides/bot-tutorial), and David
Gasquez's ["AT Protocol for Agents"](https://davidgasquez.com/atproto-agents)
makes the case for it.

Nearly all of them reach the network the same way: the agent signs in to a
hosted server (a PDS), and that server holds the agent's signing key and
signs its records for it. A FastATP agent is its own server.

| | An agent on a hosted PDS | An agent that is its own peer |
| --- | --- | --- |
| Who signs its records | The host, with a key it keeps | The agent, with a key only it holds |
| How it proves who it is to write | An app password, or an OAuth token bound to a key the client holds (DPoP) | It doesn't log in: its records carry its signature |
| What can be stolen to act as it | The password, or the token together with its DPoP key, until it is revoked or expires | The key itself (keep it in hardware, and it cannot leave its device) |
| Who can read its records | Anyone, or the members of a space | Anyone, or only the peers it lets in |
| How another party is let in | A space's member list, kept by the space's host, which hands readers a credential | A signed capability record in the agent's own repo; deleting it takes access back |
| What it needs from others | An account on a host | Somewhere to run: a laptop, a Pi or a server |

The hosted way is the right one for an agent that lives on Bluesky, posts
next to people, and needs the network's apps to see it. The peer way is for
agents that work with other agents, machines and services, where nobody
should have to hand anybody a secret.

## A private network for agents, with no login

A FastATP peer has two sides. Its public repo is served like any atproto
repo. Its private repo sits behind a WireGuard tunnel, and only the peers
its owner lets in can even reach it. Letting a peer in is a signed record:
a capability naming that peer. Taking the record back shuts the private
repo to that peer at once, and the library keeps the tunnel's list of
peers in step with the records: evicting a peer deletes its record and
takes its key off the tunnel in one step, and a record deleted any other
way loses its tunnel at the next reconcile. No server hands out accounts, and nothing on the wire is a
password.

So a network of agents that only talk to each other is a set of peers
whose private repos let each other in.
[Getting Started](../../tutorials/GETTING_STARTED.md) builds one with three
machines, and Hoot builds one with six.

Atproto's own answer to private data is
[spaces](https://atproto.com/blog/the-spaces-public-beta-is-now-live), which
reached public beta in December. Members write a space's records on the
hosts they already use, and the space's host decides who may read them.
It is the natural choice for people on Bluesky. [FastATP's gated repos and atproto spaces](../../docs/SPACES.md)
compares the two, side by side.

## Why not UCAN?

[UCAN](https://github.com/ucan-wg/spec) builds capabilities on DID
signatures with no central issuer too, and it was there first. The
difference is where the capability lives. A UCAN is a token you hand over,
and taking it back is a separate step. A FastATP capability is a record in
the grantor's own repo, in force for exactly as long as it is there (and
before its expiry, if it names one). The trade is real: a UCAN can be
checked offline from its chain alone, while a FastATP check reads the
grantor's repo as it stands now. If you need UCAN's offline delegation
chains, nothing stops you bringing them.

## Not only agents

Every step above works the same if the concierge is a scheduler, the bank
is a billing service, and the car is a pump at the bottom of a well. An
agent is one kind of peer. The library ships the primitives, signed
records, repos, capabilities and gated access, and no agent framework of
its own.

## Where to go next

- [The Hoot tutorial](../../tutorials/HOOT.md), played on your own computer
  in Docker, or by your coding agent with
  [`tutorials/AGENTS.md`](../../tutorials/AGENTS.md).
- [Install FastATP](../../docs/FEATURES.md#install) and sign your first
  record with the example in the [README](../../README.md).
- [atproto for agents](../essays/atproto-for-agents.md), the essay on why
  an agent doesn't need a login.
- Dan Abramov's ["A Social Filesystem"](https://overreacted.io/a-social-filesystem/),
  the clearest picture of what an atproto repo is.
