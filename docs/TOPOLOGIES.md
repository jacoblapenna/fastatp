# Topologies: when there is a shape to pick, and what each needs

Most FastATP networks have little to choose here. Each peer is its own
`did:web`, at its own name, and serves its own document and repo, with
the document naming where the repo is (`pretty_document(pds_endpoint=)`).
Anyone who resolves its DID learns its key and where its repo is, and
follows it from there. The shape still decides who follows and talks to
whom, hub and spoke or mesh, but it asks nothing more of the identities
or the hosting.

The identities and the hosting matter only when you want a peer to skip
something that plain case asks of it:

- **A DID that resolves.** A peer with no name of its own, such as a
  device a hub runs, can be a `did:key`. Its name is its key, so nothing
  is served for it, but nobody can learn from it where its repo is, so
  someone has to say: in hub and spoke, the hub's delegation does. That
  is the usual hub-and-spoke case, though a mesh can use `did:key` peers
  too when the app tells each where the others are.
- **Hosting of its own.** A peer that can't, or shouldn't, serve its own
  document, its repo, or both, has a host serve them for it. Either shape
  can use a host: the table below has both.

When one of those applies, two questions settle what each peer needs.

1. **Who has to look at whose DID?** This decides which DIDs must
   *resolve*, meaning a stranger can fetch a document for them.
2. **Who serves each peer's repo?** The peer itself, or a host on its
   behalf.

Every shape keeps the same rules. Each peer has its own pen, the key that
signs its records, and the pen never leaves the device it was made on. A
host serves what a peer signed and never signs for it. Every reader checks
signatures itself.

## The two topologies

### Hub and spoke

One hub, and many spokes that talk only to the hub. A spoke never talks
to another spoke.

- Examples: your own devices operating an assistant at home; service
  peers that each report to one central peer.
- **Only the hub looks at a spoke's DID.** So a spoke's DID does not have
  to resolve. A `did:key` is enough: it *is* the spoke's public key, so
  the hub can check everything the spoke signs with nothing to fetch.
- **Nothing is hosted for a spoke.** There is no document to serve.
- **The hub says where each spoke is.** A `did:key` cannot say where its
  repo is served, so the hub writes it down: the delegation record that
  adds a spoke also names its address (`served_at`), and
  `follow_delegates` follows the spoke there. A peer the hub wants to
  hear but does not delegate to (a service it starts) is followed with
  one `follow` call.

### Mesh

Peers that find and talk to *each other*, with nothing in the middle.

- Examples: the users of a dating app, each on a native app, talking to
  one another; a field of devices that coordinate without a central
  controller.
- **Any peer may need to look at any other peer's DID, and find its repo
  from the DID alone.** A `did:key` resolves from itself but cannot say
  where its repo is, so a mesh of `did:key` peers works only when the app
  tells every peer where the others are. A `did:web` says both, so each
  peer here gets one.
- **One domain can serve all of them.** Nobody hands a domain to each of
  a thousand peers. The app's servers serve every peer's document under
  one name: `did:web:<app's domain>:<slug>`. The slug is a hash of the
  peer's genesis document, the first page of its chain, so the host
  cannot swap in a different key: a reader checks the document against
  the peer's chain and would see the change.
- **The document says where the peer's repo is**, so another peer that
  resolves the DID also learns where to follow it. A shelved identity
  names its services on its chain (`services=` when it is made, or
  `name_services` later; Rust `services` and `name_services`), and the
  shelf serves them in its document. A peer follows another from its
  DID alone (`follow(did)`, Rust `follow_resolved`), as the devices in
  `device_fleet` do.
- **On a private network, plain HTTP is the operator's to allow.** A
  document that names its repo over plain HTTP is followed only on the
  local host, unless the operator names the network's hosts
  (`PeerApp(plain_http_hosts=[".plant.lan"])`, Rust
  `PeerAppBuilder::plain_http_hosts`). Then a peer on a home lab, an
  office LAN or a plant floor follows its neighbours by DID alone. The
  list judges the host a document names for its repo, not where the
  document came from, so any document can point a follow at a named
  host, and at no other over plain HTTP. What is read from a named host
  can be read in transit, as anything on a plain-HTTP network can;
  records are still checked against the producer's key.

## Who serves the repo

Either topology can be built either way. It depends on who the peers are.

- **The peer serves its own repo.** The peer is on metal that can stay
  reachable: a server, a container, a device on a private network, a
  native app while it is open. Only its DID document, if it needs one, is
  served for it. Machines do not mind this.
- **A host serves the repo too (a hosted peer).** The user keeps nothing
  but a pen, in a browser or a native app, often a hardware key, and the
  paper rotation root that recovers the identity if every device is lost. The peer
  writes and signs its repo locally and sends the signed copy to a host,
  which serves it and cannot change it unnoticed: the host holds no pen,
  and a reader checks every commit against the peer's own. People often
  want this: nothing to keep running. The host takes the pushes in with
  `RepoIntake`, which checks each against the peer's chain.

  This is what makes an app a true hardware-key app. The key signs the
  records themselves. It is not used once to log in and fetch a token
  that stands in for it on every request after.

## Pick from the table

| | The peer serves its own repo | A host serves the repo |
| --- | --- | --- |
| **Hub and spoke** | `did:key` spokes; nothing hosted; the hub's delegation says where each spoke is. Example: [`hub_and_spoke`](../examples/hub_and_spoke/README.md). | The hub, or a host beside it, takes in each spoke's signed repo and serves it. Example: [`hosted_peer`](../examples/hosted_peer/README.md), with one peer the others talk to. |
| **Mesh** | `did:web` slugs under one domain; the host serves only the documents and their continuity chains, not the repos. Example: [`device_fleet`](../examples/device_fleet/README.md). | `did:web` slugs under one domain; the host serves the documents and the repos. Example: [`hosted_peer`](../examples/hosted_peer/README.md). |

The plain case from the top, a peer at its own name serving its own
document and repo, sits under all of this: it can be a hub, a spoke, or a
peer in a mesh.

## Strict by default: which identities a peer talks to

Out of the box, every peer checks each DID it resolves against that DID's
continuity chain, and refuses a DID that has none
([ADR 0014](decisions/0014-peers-check-continuity-strictly-by-default.md)).
**That refuses the rest of atproto**: every `did:web` FastATP did not
mint (a Bluesky account on a `did:web` among them), and every `did:plc`,
which is nearly every Bluesky account. A `did:key` is still taken, because
its key is its name. This is deliberate: Bluesky is to `did:plc` as
FastATP is to `did:web`.

This is the reason. A `did:web` document is whatever its host serves.
A host that is evil or broken into can put a key of its own in the
document and become the user, and a reader that only fetches the document
sees an ordinary key rotation. A continuity chain is signed by keys the
host never holds, so a strict reader catches the swap. Without one, the
user has to trust the host, and that trust never goes away: a rotation
the user makes to take the identity back can be swapped the same way.

So whether a peer stays strict is part of choosing the shape.

- **Hub and spoke with `did:key` spokes** costs nothing: no spoke has a
  document to swap.
- **A mesh of FastATP peers** stays strict: every peer's slug DID has a
  chain.
- **A mesh that also wants the wider atproto network** (a dating app
  whose users bring Bluesky accounts, an enterprise with existing
  identities) keeps the mesh strict and runs one FastATP peer of its own
  that reads regular atproto, with a resolver that is not strict, and
  re-signs what it brings in. The mesh then trusts one peer it runs, in
  place of trusting every outside host not to take over its users.
- **A peer that must read atproto directly** names a resolver that is not
  strict and takes on that trust. `ContinuityResolver(strict=False)`
  (Rust `.strict(false)`) still checks a slug DID against its chain, and
  a DID whose document names one, but cannot notice a host that drops
  the chain from a document. `web_resolver` checks no chain at all.

A peer that should read the wider network names its resolver, so the
choice shows in its code. In Python that is
`PeerApp(server, resolver=ContinuityResolver(strict=False))`, or
`resolver=web_resolver`. In Rust, `resolver::default_resolver()` is the
strict one, and `ContinuityResolver::new(..).strict(false)` opts out.

## A private network: names that never reach the internet

An enterprise network with its own DNS and certificate authority, or an
air-gapped plant floor, names its hosts under top-level domains the
internet never sees. `.internal` is the clearest, reserved for exactly
this. Such a network runs FastATP as it is, with three choices made in
the operator's code.

- **Its own DNS and certificate authority.** A peer at
  `did:web:peer.plant.internal` is minted like any other. Its document is
  fetched over HTTPS, so the machines that resolve it have to trust the
  network's own certificate authority. Rust's built-in `HttpFetch` checks
  certificates against the machine's store, so the CA goes there. Python
  checks them against its own bundle, so point `SSL_CERT_FILE` at a
  bundle that holds the CA, or give the resolver a `client` that trusts
  it (`httpx.AsyncClient(verify=ssl.create_default_context(cafile=...))`).
  An operator's own `Fetch` (Rust) decides for itself. Trusting the CA
  is not the whole of it: each certificate must still name its host
  (`peer.plant.internal`), and whether a machine can reach those private
  addresses at all is the network's to decide, not a setting here. A
  handle's DNS TXT lookup asks the DNS servers the system is configured
  with: Python's `HandleResolver` does unless given another `dns`, and
  Rust's asks DNS only when given one, `.dns(SystemDns::new()?)`.
- **Handles under the private name, allowed by name.** atproto refuses a
  handle under a reserved top-level domain, and so does FastATP by
  default. An app whose peers resolve each other on the private network
  allows the names it uses there, where its code shows it:
  `HandleResolver(resolver, allow_tlds=["internal"])` and
  `identity.pretty_document(handle="alice.plant.internal",
  allow_tlds=["internal"])` in Python, and
  `HandlePolicy::atproto().allow_tlds(["internal"])?` given to
  `HandleResolver::policy` and `DocumentBuilder::handle_policy` in Rust.
  Only `.internal`, `.alt` and `.local` can be allowed. Most systems
  send `.local` hostnames to mDNS, so the HTTPS fetch of a name under it
  may never ask your DNS server, though the TXT lookup still does.
  `.onion` is another transport, `.arpa` is the DNS's own, `.example`
  and `.invalid` name no network, and `.localhost` is this machine's
  loopback, a name no peer could share with another.
- **Never announced to a public relay.** A handle under a private name
  is invalid to atproto. A relay outside cannot resolve it, and would
  refuse the account or show it as invalid. So a peer whose document
  claims one never asks a public relay to crawl it. That is no loss: the
  relay could not reach it either.

Plain HTTP on such a network is a separate choice, the operator's too:
see "On a private network, plain HTTP is the operator's to allow" above.

## Where a private repo's tunnel ends

When WireGuard is what identifies callers, which is what FastATP ships
with, a private repo's doorman knows a caller by the address inside the
tunnel. So in production the tunnel must end at the peer that serves the
repo. (With an `identity_resolver` of your own, below, the rule is whatever
that resolver needs.)

- **What may sit in front** is anything that only carries the encrypted
  packets: NAT, a UDP load balancer, a relay.
- **What may not** is anything that opens the tunnel and passes requests on
  from an address of its own: nginx or any reverse proxy, an HTTP load
  balancer, or a subnet router or port mapping that rewrites the source.
  Behind one of those every caller arrives from the same address, and the
  doorman refuses them all. FastATP logs a warning when requests come from
  the machine itself, or for many repos from one address; one repo behind
  a proxy on another machine can go unwarned.
- **What the machines need.** One side of each pair must be able to reach the
  other's WireGuard port. The side that can be reached publishes that
  address in the `wg://` endpoint of its DID document; the other can leave
  it out, because WireGuard learns its address from its handshake. Whatever
  runs `wg set`, the reconciler or a tool of yours, needs root or
  `CAP_NET_ADMIN`. The server that answers for the repo does not.
- **The public repo** can sit behind whatever you like.

To put a machine of your own in front, there are two shapes:

- **A relay** passes the encrypted packets on. It holds no key, so it
  cannot read them. It cannot sign anything either, so it adds nothing to
  the chain of custody. The tutorials' lab peer was tested behind one.
- **An edge peer** ends the tunnel, verifies what arrives, and publishes it
  onward with its own signature on top. A service inside can check every
  hop back to the peer that first wrote the record, and refuse anything
  that came another way. Faking that takes the pen of every peer in the
  chain. The cost is that an edge peer can read what passes through it. It
  cannot change who wrote it. So it is a peer you trust, part of your own
  infrastructure.

Which one depends on what you are building and for whom. Between people who
should not have to trust you with what they say, use a relay: it stays
encrypted from end to end. Where you have to inspect what passes, to scan,
filter or log it on your own company's network, say, use an edge peer, and
tell the people who use it. The library ships neither. A relay is any program
that forwards UDP, and an edge peer's hop is a record you define yourself.
[Tutorial part 5](../tutorials/ADMISSION.md) shows a private
repo served through a tunnel that ends at its peer.

## Who may read: records, or a network you already have

WireGuard with capability records is the way of deciding who may read that
FastATP ships with, not the only one it accepts. Whatever decides, records
are still signed, and every reader still checks them.

- **Let the network decide.** Put the peer on your VPN and serve its repos
  as public. Everyone the network admin's rules let through can read them,
  nobody else can reach them, and FastATP never knows the rules exist. On
  Tailscale that is still WireGuard underneath; the difference is that
  access is decided centrally, by the tailnet's admin, and not peer to peer
  by records.
- **Let records decide, on your own network.** The doorman asks one
  question, "which DID is this connection?", through the
  `identity_resolver` given to `create_server(...)`. A tailnet or a
  corporate VPN can answer it with a map from its addresses to DIDs. The
  capability records in the private repo then say which of those DIDs may
  read it.
- **Let a gateway vouch.** An OAuth gateway can answer the same question by
  naming the caller in a header. Then you are trusting that gateway, which
  is exactly the third party this design avoids by default.

## What each shape shows to others

Say this out loud when you design: **the shape decides what other peers
can learn.**

- **Hub and spoke with `did:key` spokes: privacy comes from the network.**
  What others can see is decided by who can reach a spoke, and who that
  spoke lets in. Nothing else hides it. A `did:key` is its public key, so
  anyone who can read a spoke's repo can verify it. The hub's delegation
  records hold each spoke's key and address, so anyone who can read the
  hub's repo learns both. Run this shape on a network only its peers can
  reach (a tailnet, a WireGuard overlay, one LAN), or gate the repos, the
  hub's included.
- **Mesh: the documents are public to whoever can reach the host.** That
  is the point of a DID that resolves. A document names the peer's key
  and where its repo is. What is in the repo is still the peer's to gate.
- **Either way, gating is by records, not secrets.** A repo that must
  stay private is gated with capability records and the doorman
  ([`docs/HOSTED-PEERS.md`](HOSTED-PEERS.md)): the doorman of whoever
  serves the repo reads the records on every request, and lets a reader
  in because a record names it. Seeing a record grants nothing; removing
  it removes the reader.
- **An address is only where to connect.** No peer is trusted because of
  the address it came from or was found at.

What nobody can do in any shape is write as another peer, or have a peer
act for them. That takes the peer's pen, or a delegation record the peer
wrote.

## Who may ask for what

A delegation record says one thing: this identity vouches for that one. It
does not list what the delegate may do.

What a peer does for a delegate is decided by the handlers of the peer that
hears it. A peer acts on a request only where it has an `on` for that record
type, and only after that handler asks `speaks_for` and gets a yes. A
request of any other type reaches no handler. The record is the thing the
handler checks. The handler is the rule.

Reading is the one thing FastATP answers itself. A host with the
[browser gate](HOSTED-PEERS.md) on lets a delegate's pen read a private repo
there as the identity that vouched for it.
