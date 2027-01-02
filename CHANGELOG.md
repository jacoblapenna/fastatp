# Changelog

All notable changes to FastATP are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/) the way Cargo and npm apply
it before 1.0:

- **A minor release may break** (0.1 to 0.2 can change or remove public API).
  Breaking changes are listed under a **Breaking** heading.
- **A patch release never breaks** (0.2.0 to 0.2.1 only fixes or adds).
- **1.0.0 means stable**, and normal Semantic Versioning applies from there.

To upgrade safely within one minor line, pin with `~=`, for example
`fastatp~=0.3.0` (at least 0.3.0, below 0.4).

## [Unreleased]

## [0.6.0] - 2027-01-01

### Breaking

- **A private repo is served over the post-quantum tunnel unless its host
  says otherwise** (ADR 0018, below). Upgrade both ends of a private repo
  together: a 0.5 reader who is let in is refused with `PostQuantumRequired`, and a 0.6
  reader gets an error from a 0.5 host. To turn it off for one repo, host it
  with `public=False, pq_tunnel=False`, or `Hosting::gated().pq_tunnel(false)`
  in Rust. What else may need a change:
  - A reader uses it by itself at an address a WireGuard key derives. At any
    other `ws://` address, or a name, say so: `WebSocketFrameSource(url,
    pq_tunnel=True)`, or `.pq_tunnel(true)` in Rust.
  - A uvicorn you run yourself needs `http=pq_tunnel_http()`, from
    `fastatp.server.pq_tunnel`. In Rust, serve the router with
    `server::Serving`, not `axum::serve`.
  - `push_proof` uses it too at such an address, so the app there has to be on
    0.6.
  - Code that reads a private repo with `httpx` or `websockets` of its own
    needs `fastatp.pq_tunnel`.
- A peer server asked for a record it does not hold
  (`com.atproto.sync.getRecord`) answers 200 with the signed proof that it
  holds none there, where it answered 404 `RecordNotFound`. atproto's own
  server does the same. A caller who may not read the repo is refused as
  before. A 404 was only the host's word, so a reader that
  goes by proofs could not drop a record deleted on a FastATP host. Check
  the answer with `Peer.verify_absent` (Rust `proof::verify_absent`). **Code
  that took the 200 to mean the record exists has to check the proof**:
  `Peer.verify` refuses this one. A collection or record key no repo could
  hold is a 400.
- Python: a source with a `connector` raises httpx's own errors from
  `checkpoint` (`httpx.ConnectError`, `httpx.ReadError`), as one without does,
  where a connection that failed raised an `OSError`.
- FastATP's own record types and routes are named `com.fastatp.*`, where
  they were `dev.fastatp.*`. An NSID belongs to whoever controls its
  domain, and the project holds `fastatp.com`, not `fastatp.dev`. The
  records are `auth.capability`, `auth.delegation`, `auth.attestation` and
  `auth.revocation`; the routes are `auth.getChallenge`, `shelf.putChain`
  and `repo.pushProof`. **A record written under an old name is no longer
  read:** a peer admitted by an old capability is not admitted, and
  `speaks_for` answers no for an old delegation, with no error to say why.
  After upgrading, admit each peer again and write each delegation and
  attestation again. The old records can be deleted by their old
  collection name. Upgrade both ends together: a 0.5 peer and a 0.6 peer
  do not see each other's records or answer each other's routes. Code that
  uses the exported constants and record types needs no edit; code that
  writes the names out does.
- The fields of FastATP's own records are spelled as atproto's lexicon style
  asks: `expiresAt`, `wgPublicKey`, `servedAt`, `capabilityRkey`,
  `capabilityCid`, `revokedAt`, `contextId` and `ephemeralDid`, where they
  had underscores. Only the records change: in Python and Rust the
  attributes and arguments are as they were (`expires_at`). Code that reads
  or writes these records as plain JSON, such as a browser's, has to follow.
  **A record with an old spelling is refused, not read without the field**,
  so a grant that ends is never taken for one that does not.
- Rust: a capability or a revocation with an optional field that is not
  text is refused, as in Python. A capability whose expiry was a number was
  read as one that never expires.
- A capability no longer has `actions`, and neither does a grant
  (`WireGuardReconciler.grant(actions=...)`, Rust `authz::Grant` and
  `authz::Capability`). `ACTION_SUBSCRIBE` and `ACTION_SEND` are gone from
  both languages. The record is the access: its subject may read the repo it
  is in (ADR 0016). Nothing in FastATP checked `send`. An app that did, or
  that wrote words of its own there, writes a record type of its own
  instead. A record that names `actions` admits nobody, as below, so the
  subject of one that said only `send` still cannot read a private repo.
- A capability no longer has `collections`, and neither does a grant
  (`WireGuardReconciler.grant(collections=...)`, Rust `authz::Grant` and
  `authz::Capability`). **The limit was never applied:** a peer granted some
  collections could read the whole repo. If you made such a grant, that is
  what its holder could read. A grant is for the whole repo; to show
  different things to different peers, host a repo for each audience. A
  record that names `collections` admits nobody, and Python's `Capability`
  refuses to be built with it. `put_record` still stores one given as plain
  JSON, as it does any record.
- Peers check continuity chains strictly by default (ADR 0014). A Python
  `Peer` or `PeerApp` with no resolver named resolves through the new
  `default_resolver`, a strict `ContinuityResolver`, where it used the
  plain `web_resolver`; a `PeerApp` with none named now resolves as its
  peer does. `ContinuityResolver` is strict unless given `strict=False`
  (Rust `.strict(false)`), and Rust gains `resolver::default_resolver()`.
  Strict refuses every DID with no continuity chain: every `did:web`
  FastATP did not mint and every `did:plc`. A `did:key` is still taken,
  and now passes a strict resolver too. To read the wider atproto network,
  name `ContinuityResolver(strict=False)` or `web_resolver`. The refusal
  says so.
- Rust: `authz::Delegation` is `#[non_exhaustive]`, so code outside the
  crate no longer builds one as a struct literal (`Delegation { .. }`,
  `..Delegation::new(..)` included). Adding `served_at` would have broken
  every such literal, and the record may gain optional fields again.
  Build one with `Delegation::new(issuer, subject)` and the builder
  methods `expires_at`, `note` and `served_at`; the fields stay public to
  read and to set. Python is unchanged: its new field has a default.
- Python: `Envelope` and `fastatp.peer.VerifiedRecord` have a new required
  field, `rev`. Only code that builds one itself, such as a test that calls
  a handler, has to give it. A handler that is handed one is unaffected.
- Rust: `app::push_proof` answers `AppError::PushRefused` when the host
  answers that it did not take the proof, where it answered
  `AppError::PushFailed`. `PushFailed` now means only that the push got no
  answer.

### Added

- A signing key in the machine's TPM is one line, on Linux (ADR 0021):
  `signer=TpmKey.kept_in("pen.tpm")`, from `fastatp.tpm`, and in Rust
  `Signer::hardware(TpmKey::kept_in("pen.tpm")?)`, with the `tpm` feature.
  The chip makes the key and never gives it out, and the file is of no use to
  another machine. A pen in software is still the default, and no C library is
  needed.
- The newest records of a repo, signed, with none left out unseen (ADR 0019).
  `Repo.prove_newest(collection, limit)` makes the proof,
  `Peer.verify_newest` (Rust `proof::verify_newest`) checks it, and every
  peer server answers with it at `com.fastatp.sync.getNewestRecords`, to
  whoever may read the repo. A record left out of the answer is an error, and
  `more` says from the signed tree whether there are older ones; `before`
  reads those. "What is new from this peer" no longer takes the whole repo,
  or a list that has to be believed. A follower can make the same proof from
  its copy (`RepoMirror.prove_newest`).
- Ordinary atproto tools can read a public repo here, when you turn it on:
  `PeerServer(unsigned_reads=True)`, or `.unsigned_reads(true)` in Rust,
  answers `com.atproto.repo.describeRepo`, `getRecord` and `listRecords`
  (ADR 0020). Off by default, because nothing in those answers is signed: a
  program that relies on a record still reads it with its proof. They only
  read, and a private repo is answered as one that was never here.
- `Repo.collections()`, in both languages: which collections a repo holds a
  record of.
- The post-quantum tunnel, in both languages: a private repo is read over TLS
  1.3 with X25519MLKEM768 inside WireGuard, so that traffic recorded today
  stays closed to a quantum computer built later (ADR 0018). A Python peer and
  a Rust peer read each other over it, and it works in `fastatp::tunnel` and
  over the system's WireGuard. One port takes readers with it and without it.
  A reader who is let in and comes without it is refused with
  `PostQuantumRequired`, and `on_refused_read` hears `post-quantum-required`
  (`Unadmitted::PostQuantumRequired`). `pq_tunnel` turns it off for a repo, on
  everything that hosts one: `register`, `PeerServer`, `RepoIntake`,
  `open_private_channel` and `reply_private` in Python, and `Hosting`,
  `PeerServerBuilder`, `RepoIntake`, `app::Channel` and `app::Reply` in Rust.
  The `axum` feature now brings rustls, and building the Python package from
  source now needs a C compiler too.
- A picture or file in a private repo can be fetched the way its records are.
  `WebSocketFrameSource.blob` (Rust `WebSocketSource::blob`) asks the host
  that serves the firehose, over the source's own connector, and over the
  post-quantum tunnel when the source reads over it. It answers bytes that hash to the CID asked for, or
  none when the host has no such blob, and takes in no more than you allow.
  In Rust nothing public could read a blob over that tunnel.
- Python: `fastatp.pq_tunnel`, for a program that reads over the post-quantum
  tunnel with a client of its own: `pq_tunnel_transport()` for `httpx` and
  `pq_tunnel_connect()` for `websockets`.
- Rust: `server::OverPqTunnel`, which a layer of your own puts in a request's
  extensions when something of yours, not `Serving`, speaks the post-quantum
  tunnel in front of the router.
- A proof can be pushed through a tunnel that lives inside the app, as a repo
  is read through one: `push_proof` takes `connector` and `pq_tunnel` in
  Python, and `app::Push` does in Rust. `push_proof` alone reaches the
  operating system's network only.
- Rust: `fastatp::tunnel`, a WireGuard tunnel inside the program, with the new
  `tunnel` feature (off by default). A private peer needs no admin rights, no
  network interface and no route, and several peers on one machine each have
  their own. `Tunnel` is the app's WireGuard interface, a source's connector
  and a listener for `Serving::on`; `TunnelKey::kept_in(path)` makes its key
  once and keeps it for its owner alone. The other end can be the system's
  WireGuard (ADR 0017).
- The minimum supported Rust version is 1.95, up from 1.89, for the crates
  and for building the Python package from source. The published wheels are
  unchanged.
- Rust: `Serving::on` takes any `axum::serve::Listener` whose addresses are
  socket addresses, where it took only tokio's `TcpListener`. An app that
  keeps its tunnel inside itself serves on it directly, and the doorman sees
  the address the listener gave for each caller.
- Python: the copy of a followed repo an app reads, `app.mirror(did)`, has
  `prove` and `prove_absent`, as Rust's does: an app that collects records
  can keep each one's proof with it.
- docs/KEEPING-PROOFS.md, "Keeping a proof": a saved proof checks for ever if
  the DID document it was checked under is saved with it, and is refused under
  the author's new document once the key is replaced. What to save for each
  kind of DID, and what such a check does not say. With an example in both
  languages that is run as a test.
- docs/DIRECT.md, "Two peers, introduced by an app, then talking
  directly": an app introduces two peers and steps aside, how two machines reach each other
  from anywhere, and what a phone app needs in place of the `wg` tool. With
  an example in both languages that is run as a test.
- docs/SHARING.md, "Sharing different things with different readers": a repo
  for each audience, from making it to the reader finding it, with an example
  in both languages that is run as a test.
- Follow a repo at an address you know, and wait for it if it is not there
  yet: `app.follow(did, served_at="http://100.64.0.5:8000",
  keep_trying=True)`, and in Rust
  `app.follow(did, WebSocketSource::at(origin, did)?.keep_trying())`. Two
  machines can start in any order. Until now a first try that failed ended
  the follow, except for a device the app delegates to, so the reader of a
  private repo had to write its own loop. `follow_health` says how it
  stands, and `unfollow` ends the tries. Python's `follow` now refuses more
  than one of `served_at`, `firehose_url` and `source`; it used to ignore
  the URL beside a source.
- `Repo.allow_only([...])` (Rust `Repo::allow_only`): say which record types
  may go in a repo, and a write or an import of any other raises
  `RecordTypeNotAllowed` (Rust `RepoError::NotAllowed`) with nothing
  committed. For a repo kept for one reader, which should not take a record
  meant for another. `com.example.*` is everything below, and a `*` in the
  middle is one part. Capabilities and revocations are always let in, a
  delegation has to be listed, and deleting is always allowed.
  Without a list a repo takes anything, as before.
- Rust: a refused push says why. `AppError::PushRefused` has the host's
  `status` and its `reason` (up to 4 KiB of the answer's body), so a
  device can show a person what the host said, and tell a 503, which may
  be pushed again, from a 403. Python's `push_proof` already raised an
  error with both.
- A handler can tell which of two proofs about one path is newer:
  `Envelope.rev`, in Python and Rust, is the rev of the commit the record
  was seen in, and Python's `VerifiedRecord` has `rev` as Rust's does. With
  it, an app can let a device that only pushes proofs take a record back;
  "A device that serves nothing takes something back" in docs/PEERAPP.md
  shows how. Rust's `proof::verify_absent_detailed` also answers the
  algorithm of the key an absence was signed under, as Python's
  `verify_absent` already did.
- A short tutorial to open with, `tutorials/SIGNED_NOTE.md`: alice signs a
  note, and bob checks it, refuses it with one byte changed, and checks its
  saved copy with alice switched off, in a few minutes. It ends with a
  command for each thing a reader may have come for. `./lab.sh conductor`
  and `./lab.sh test` with no guide named now play it; `./lab.sh conductor
  PEER` plays part 1 of Getting Started.
- Rust `Identity::try_create_server_with` takes a server setup that can
  fail, so an option that checks its input, such as `describe_server`,
  is turned on with `?` and its error reaches the caller as
  `IdentityError::Server`, not a panic.
- An app on a private network can allow handles under `.internal`, `.alt`
  or `.local`, which atproto refuses:
  `HandleResolver(resolver, allow_tlds=[...])` and
  `Identity.pretty_document(handle=..., allow_tlds=[...])` in Python, and a
  `handle::HandlePolicy` given to `HandleResolver::policy` and
  `DocumentBuilder::handle_policy` in Rust. The default is still atproto's,
  and no other reserved name can be allowed. A document claiming such a
  handle must never be announced to a public relay. See "A private network"
  in docs/TOPOLOGIES.md.
- An operator can allow plain HTTP on a private network it runs, for a
  follow by DID alone: `PeerApp(plain_http_hosts=[...])` (Rust
  `PeerAppBuilder::plain_http_hosts`). A followed peer's DID document may
  then name its repo over plain HTTP on those hosts, a name
  (`alice.lan`), an address (`10.0.0.5`), or a name with a leading dot
  for every host under it (`.plant.lan`). None unless given: a
  document's plain HTTP is still taken on the local host only. The
  refusal now names the setting.
- The lexicon layer reads atproto's `space` primary type (a space type:
  its `key` clause, an optional `title`, and the record `collections` its
  clients write), in Python's `LexiconDoc` and the Rust core's document
  check, with the reference's rules: the main definition only, a key
  clause as a record's, a title of 1 to 64 bytes of UTF-8 (as the
  reference's `lex-document` counts it; its older zod schema counts
  UTF-16 units), and every collection an NSID. Like a permission set it describes no data, so
  `from_lexicon_json` has no model for one. A lexicon document that
  defines a space type was refused before.
- Rust reads a DID document through a typed view, `did::Document`
  (`Document::try_from(&value)`): its id, contexts, `alsoKnownAs`,
  verification methods, rotation keys and services as fields, and
  `signing_key`, `handle`, `pds_endpoint`, `service(id)` and
  `verification_method(id)` to look things up. The resolved `Value` is
  still what is served and signed; the view only reads it. It answers
  Python's `DIDDocument`.
- A Rust server serves itself in one call (ADR 0015): `serve(addr)` on
  `PeerServer`, `DidServer` and `PeerApp`, or `start(addr)` to serve in
  the background, which answers with a `server::Serving` (its address,
  a peer server's or app's firehose URL, `wait` and `stop`).
  `Serving::start` and `Serving::on` serve any router, an application's
  own included, and each request carries the caller's address for a
  doorman that names callers by it. `authz::Reconciler::run(interval)` is the reconcile
  loop. The crate re-exports `axum`, so an application no longer adds
  axum and tokio's server features to its own `Cargo.toml` to serve a
  peer. Python's `run(host=, port=)` and `serve` have their Rust names.
- A host takes in a peer's pushed repo, checked against the peer's chain:
  `RepoIntake` (Python, installed on a `PeerServer`; Rust
  `server::RepoIntake`, given to `PeerServerBuilder::repo_intake`). A peer
  that holds nothing but a pen POSTs its whole repo as a CAR to
  `/push-car?did=`. Every push must be signed by the key the host's
  shelved chain head names now (or the key a `did:key` is), be for that
  DID, and be newer than what is held, so a replay never rolls a repo
  back; what is held binds only while the key that signed it still
  writes the repo, so a lost or stolen pen cannot shut the owner out
  after a rotation with a checkpoint whose rev runs far ahead. The
  builder's rule (`accept`, given a `Push`) then says yes or no, and by
  default takes only DIDs on the host's shelf. A repo is hosted on its
  first accepted push, frozen and gated with owner pull by the pen its
  chain head names (or public, with `public`). Each hosted repo has a
  storage of its own: `state_dir` keeps each in a SQLite directory under
  it, `storage` is a factory called once per DID, and `restore` hosts a
  repo again after a restart. A shelf or storage that fails answers 503,
  and a first push whose hosting failed is hosted when it comes again. `examples/hosted_peer` uses it in both
  languages and no longer writes its own push route; its sign-up is the
  genesis repo's first push.
- Rust `Identity::create_server` and `create_server_with` serve the
  identity's repo, as Python's `Identity.create_server` does, and the
  identity keeps the server in step: after `rotate` it signs with the new
  pen and announces the re-signed head, and a CAR taken in by
  `import_repo_car` is served at once. Until now a Rust program opened a
  second `Repo` over the identity's storage, which a rotation did not
  reach: the server went on signing with the old pen, and followers
  refused what it wrote after.
- A peer is followed from its DID alone: Python `PeerApp.follow(did)`
  with neither `source` nor `firehose_url`, Rust
  `PeerApp::follow_resolved`. The DID document, read with the app's
  resolver (a strict one checks it against its chain first), names the
  repo host as an `#atproto_pds` service, and the follow reads the
  firehose there. A document that names none (a `did:key`'s) is refused:
  Python raises `ValueError`, Rust answers `AppError::NoRepoHost`, and
  `AppError::NoDocument` when the document cannot be had.
- `docs/TOPOLOGIES.md` says which shape to build and what each needs:
  hub and spoke or mesh, with each peer serving its own repo or a host
  serving it, which DIDs must resolve in each, what each shows to other
  peers, and an example for each. The README and the three examples point
  at it.
- The Lexicon `at-uri` format reads atproto's space form too:
  `at:space/<space DID>/<space type>/<space key>`, and the same followed by
  `/<author DID>/<collection>/<record key>` for a record in a space
  (atproto #6031), as both references do, so a record whose `at-uri`
  field names a space validates. Such a record comes from an atproto
  identity, which a peer whose continuity resolver is not strict can
  follow (ADR 0014). Reading it is syntax only: FastATP does not join
  spaces. A space URI that stops between the two forms is refused, as the
  TypeScript reference and the spaces spec have it (the Go reference takes
  it); vectors from indigo until `atproto-interop-tests` has its own.
- A delegation can say where its device's repo is served: `served_at`
  on the delegation record (Python `Delegation(served_at=...)`, Rust
  `Delegation::new(..).served_at(..)`), an origin such as
  `http://100.64.0.5:8000`. `follow_delegates` follows the device there
  and reads no document for it, so a `did:key` device, whose document is
  made from its key and names no repo host, is followed by one record; the
  record
  written again with a new address moves the follow, and deleting it ends
  the follow. The record is the app's own, so plain `http` is taken at
  that address on any host. The field is optional and older readers
  ignore it. The address is only where to connect: it vouches for
  nothing, and anyone who can read the app's repo can read it. Rust's
  `authz::Delegation` gains the public field `served_at`; build one with
  `Delegation::new` and its builder methods (see Breaking).
- Rust reads a delegation record's optional fields as Python does: one
  that is there and is not text (`expires_at`, `scope`, `note` or
  `served_at` as a null or a number) makes the record no delegation, so it
  speaks for nobody. Rust used to take a null as the field being absent,
  and a wrong-typed `scope` or `note` as absent too, so the two languages
  could disagree on whether a pen was vouched for.
- A shelved identity names its services on its chain, so its document
  says where its repo is served: `Identity.bootstrap(..., shelved=True,
  services=[...])` and `Identity.name_services(...)` in Python,
  `IdentityBuilder::services` and `Identity::name_services` in Rust. The
  chain's first page cannot carry them (the slug in the DID is its hash),
  so they sit on a later page, signed by a rotation key: a mint with
  services writes two pages and hands back the second rotation key.
  Rotation and recovery carry the services to their own pages. A
  follower, `follow_delegates` and admission find such a peer's repo
  from its DID alone. Chains written before this verify as they did.
- The Lexicon string format `space-ref`, which atproto added on
  2026-11-30 for references to its permissioned spaces
  (`at:space/<did>/<nsid>/<key>`): `fastatp.lex.types.SpaceRef` and
  `validate_space_ref` in Python, `syntax::space_ref` in the Rust core,
  and `format: "space-ref"` in a lexicon document. Without it the
  protocol's own newer lexicons (`com.atproto.space.*`) could not be
  read. This is the string's syntax only; FastATP does not implement
  spaces.
- An identity can be minted under its slug alone: `Identity.bootstrap(
  domain=..., shelved=True)` in Python and `IdentityBuilder::shelved(true)`
  in Rust. Its DID is `did:web:<domain>:<slug>`, the name a shelf at that
  domain serves it by, with no `did:web:<domain>` beside it: the identity
  of a peer on someone else's domain, such as a device in a fleet or a
  user of an app. It keeps the state directory, `rotate` and `recover` of
  any other identity. Until now such an identity was put together by hand
  from a chain, a pen and a repo, and rotated by hand. Asking it for the
  `did:web:<domain>` document is refused (`IdentityError`; Rust
  `IdentityError::Shelved`): its one document is its chain's head.
- A peer sends its continuity chain to the shelf that serves it with one
  call: Python `ContinuityChain.shelve_to(origin)` and
  `Identity.shelve_to(origin)`, Rust `did::shelve_chain(origin, &chain)`
  and `Identity::shelve_to(origin)` (with the `http` feature). A rotation
  is shelved the same way, as the longer chain; `rotate` sends nothing,
  and now says so. The shelf's own refusal comes back typed, with its
  name and status (Python `ShelfRefused`, Rust
  `did::ShelveError::Refused`), and a chain that reached no shelf is told
  apart from one a shelf refused (`ShelfUnreachable`,
  `ShelveError::Failed`). The device-fleet example uses it.
- An app follows the devices it delegates to, for as long as it does:
  Rust `PeerApp::follow_delegates` and Python
  `PeerApp.follow_delegates()`. Adding a device is writing a delegation
  record in the app's own repo, and removing it is deleting that record;
  the app follows each delegated device at the firehose its DID
  document's `#atproto_pds` service names (with `?did=` for a host of
  several repos), and unfollows it when the delegation is deleted; a
  delegation that expires without being deleted ends its follow at the
  next change to the delegations. A device that cannot be reached is tried
  again, after waits that double up to about a minute, for as long as its
  delegation lives, so the app and its devices can start in any order.
  Following decides only what the app
  hears: `speaks_for` still decides what is acted on. A device with no
  repo to follow, such as a `did:key` whose delegation names no address,
  is not followed; it can push
  its records instead, to an app that turned on push intake
  (`enable_push_intake` in both languages). The firehose is plain
  `ws://` only for a local host, as a `did:web` is resolved.
- An identity whose pen is gone recovers on new metal with its rotation
  key: Python `Identity.recover(state_dir=, rotation_private_key=,
  next_rotation_keys=)` and Rust `IdentityBuilder::recover`. Given the
  identity's state (`identity.json`, `chain.json` and the repo, none of
  which holds the pen), the new machine mints its own pen or is handed a
  hardware one, adds a chain page naming it signed by the rotation key,
  and re-signs the repo head; followers accept it from the chain, as any
  rotation. The old pen is never needed. A repo the old pen did not sign
  is refused before anything is written, and so is a state directory with
  no repo in it. A rotation or recovery that stopped between writing its
  chain page and re-signing the repo head is finished by the next `load`.
  `docs/HOSTED-PEERS.md` says how to move a peer to new metal, and now
  says what "the pen never leaves" means: FastATP offers no path that
  moves it off the device (no call sends it, backs it up or migrates it).
- A peer serves its own identity documents, and can export them for a
  static host: Rust `PeerServerBuilder::identity_documents` and Python
  `PeerServer(identity_documents=)` answer `/.well-known/did.json`, the
  twin's `/<slug>/did.json` and `/<slug>/chain.json`, and
  `/.well-known/atproto-did` when the DID claims a handle, beside the
  repo, so a public peer is its own website. They are published from an
  `Identity` into Rust `server::Documents` (`publish`, or `publish_with`
  a document naming a handle and where the repo is served) or Python
  `IdentityDocuments.publish`, again after a rotation, and the server
  answers the new ones without a restart. `export` writes the same files,
  byte for byte, into a directory for a static host, keeping DID lookups
  off a peer behind something private, and removes a handle file the
  document no longer claims. A peer's served identity documents, the Rust
  `DidServer` and both exports write documents as the core does (compact
  JSON, keys in order), so a resolver sees no difference between a peer
  and its static host. (The Python `DIDServer` given lookups of its own
  answers as before.) Python `Identity.pretty_document` takes
  `pds_endpoint=`. The `bluesky_peer` example serves them from the peer
  by default, and its scripts export them instead of writing paths.
- The hub-and-spoke example (`examples/hub_and_spoke/`, and
  `examples/hub_and_spoke.rs` in the `fastatp` crate) is a hub that its
  devices operate from their own repos. Every peer is a `did:key` with its
  own pen and repo: one delegation record adds a device and says where
  its repo is served, the device writes a request in its repo, the hub
  follows it and acts when `speaks_for` finds its delegation, and the
  device follows the hub's repo for the answer. Deleting the delegation
  revokes the device and ends the follow.
- The device-fleet example (`examples/device_fleet/`, and
  `examples/device_fleet.rs` in the `fastatp` crate) is a mesh of native
  devices that find each other by DID: each is a shelved `Identity` that
  serves its own repo and names it on its chain, one backend's shelf
  serves every device's `did:web` and no repo, a device follows another
  from its DID alone and keeps hearing it across a rotation, and the
  backend's hub follows every device it delegates to. The backend never
  holds a device's pen.
- A handler can ask whether a record's writer speaks for an identity:
  Rust `PeerApp::speaks_for` and Python `PeerApp.speaks_for(writer, did)`
  walk the delegation records in the repos the app holds, the ones its
  server hosts and the copies it follows, as they stand there now. So
  "the phone asks, the Pi signs" is one `on` and one `if`: the Pi's
  handler writes what a delegated device asks into the Pi's own repo,
  and deleting the delegation shuts the device out at its first request
  after the deletion reaches the app (at once when the Pi's own repo
  holds the delegation; once its copy has the deleting commit when a
  followed repo does). `docs/PEERAPP.md` shows it in both languages. A
  followed copy lists a collection's records as a repo does: Rust
  `RepoMirror::list_records`, and Python `RepoMirror.list_records` and
  `MirrorView.list_records`.
- An identity can be opened without any chance of minting one: Rust
  `IdentityBuilder::load` and Python `Identity.load(state_dir=)` open the
  identity in the state directory and refuse one that holds no identity
  (Rust `IdentityError::NoIdentity`, Python `IdentityError`), leaving it
  as it was. `bootstrap` mints when the directory holds no identity, so a
  serve command pointed at the wrong path stood up a new identity, and
  unless its next rotation keys were given, handed back its rotation key
  where nobody was looking.
- A handle resolves to a DID, checked both ways: Rust
  `handle::HandleResolver` and Python `HandleResolver` resolve a domain to
  the DID it names (a `did=` DNS TXT record at `_atproto.<handle>`, or
  `https://<handle>/.well-known/atproto-did`) only when that DID's document
  claims `at://<handle>` back, and `handle_of` gives the handle a DID goes
  by. DNS is asked of the servers the system is configured with, never
  one the package names: Python asks it by default (dnspython, now a
  dependency), and Rust when given `.dns(handle::SystemDns::new()?)` (the
  `http` feature, on hickory-resolver). Either lookup can be replaced, and
  the resolver's `host_policy` keeps its HTTPS GET from the hosts it
  refuses by name. An
  identity claims a handle with Rust `DocumentBuilder::handle` or Python
  `Identity.pretty_document(handle=)`.
- A peer server answers the two routes a relay asks a host for. Every
  repo answers `com.atproto.sync.getRepoStatus`: whether it is active
  here, as its last `#account` frame said, the reason when not, and its
  rev while active, read through the doorman like the repo's other
  routes. `com.atproto.server.describeServer` answers with the host's own
  DID and no account domains, and only when the operator gives that DID:
  Rust `PeerServerBuilder::describe_server`, Python
  `PeerServer(describe_server=)`. A relay running the reference code
  refuses `requestCrawl` for a host that does not answer it, so the
  `bluesky_peer` example now turns it on. `listRepos` now says each
  repo's status the same way, where it always said active.

- A driver can wait for a followed copy to change instead of reading it
  on a timer: Rust `PeerApp::follow_changed` and Python
  `PeerApp.follow_changed` answer with the rev held once it is no
  longer the one given, at once if it already differs. Every state the
  follow adopts wakes it, a deleted record included, which no handler
  hears of; compare `mirror()`'s entries to see what changed. A follow
  that ends, however it ends, wakes the wait with None.

- A follow can start from a copy of the producer's repo saved earlier:
  Rust `PeerApp::follow_saved_copy` and Python
  `PeerApp.follow(saved_copy=, newer_than=)`, with the CAR a mirror
  exports (now also from Python `MirrorView.export_car`) and the status
  saved beside it. The copy is checked again and must be the state that
  status names. The follow holds it from the start, even when the
  producer cannot be reached (the source keeps trying, and its health
  says so), resumes the firehose from the saved seq without fetching
  the repo, and hands the handlers only what was written after it.
  A Python `WebSocketFrameSource` whose `open()` failed now retries when
  iterated, instead of failing an assertion.

- A derived Rust record or object can keep the fields it does not name:
  `#[lexicon(rest)]` on one `BTreeMap<String, Value>` field gathers
  them when a record is read and writes them back. Without it, a Rust
  peer that read and rewrote a record from a newer writer lost the
  newer fields, where Python's `Lexicon` keeps them. It is in no
  document and takes no limits, and a named field wins over a kept one.
  Python's docs now say which nested models keep such fields (generated
  ones, and your own with `extra="allow"`).

- A driver can wait for a firehose source's health to change instead of
  reading it on a timer: Rust `HealthWatch::changed_from` and
  `PeerApp::follow_health_changed`, Python
  `FrameSource.health_changed_from` and `PeerApp.follow_health_changed`.
  Each waits until the health is no longer the one given and answers
  with what it is then, at once if it already differs. The `PeerApp`
  calls, and Python's on a source that keeps no health, answer None at
  once when there is nothing to wait on: a producer not followed, or a
  source that keeps no health. A follow that
  ends, however it ends, reads closed, so a wait on it is woken. The Rust
  wait runs on any async runtime and adds no dependency.
- A Rust example, `bluesky_peer`, hosts a Bluesky account on a machine of
  your own: a public peer, a private hub that names your devices, and a
  device that posts. Its guide is `examples/bluesky_peer/README.md`.
- An identity whose repo is lost, with every copy of it, is recovered with
  its current rotation key and the latest `chain.json`, which is public: Python
  `Identity.recover(empty_repo_ok=True)`, Rust
  `IdentityBuilder::empty_repo_ok`. It goes on with an empty repo. Without
  it a missing repo is refused, as before. `recover` no longer needs
  `identity.json`: it is made again from the chain. `examples/hygiene/recover.py`
  takes `--empty-repo`.
- Rust: a fetched `resolver::Response` says where a redirect points, in
  `location`. Bluesky's hosts answer a request for a picture with a
  redirect, and an app could not learn where the picture was. Nothing
  follows a redirect that did not before. In Python the HTTP client is
  yours, and already says.

### Fixed

- Rust: an error from the network says why. A fetch, a checkpoint, a push or a
  chain that reached nobody said only "error sending request"; now the reason
  follows, a refused connection, a bad certificate or a TLS alert, as it does
  in Python.
- A peer that takes pushed proofs no longer tells the pusher why the signer's
  DID document could not be fetched. The pusher chooses that address, so the answer could
  describe the host's own network to a stranger. It says only that it
  could not be fetched, and the reason is logged at `debug`
  (`fastatp.peerapp`; `fastatp::app` in Rust).
- `examples/hosted_peer/client.mjs` runs on Windows, where Node imports a
  module by URL and not by path. It takes the bundle's folder as an optional
  last argument.
- Python: a deeply nested record no longer ends the process. A lexicon whose
  definition refers to itself, a reply that holds replies, takes several
  kilobytes of stack for each level, and a record as deep as the wire allows
  (256) took more than some threads have: any thread on Windows, and any with
  two megabytes or less elsewhere. Any peer could send one. Such a record is
  now read and written on a thread with room for it.
- Python on Windows, before 3.15: files are read and written as UTF-8 and not
  in the system's own encoding. A lexicon with an accent in it, read by
  `LexiconCatalog.add_directory`, came out garbled or was refused.
- Recovering an identity whose repo is lost (`empty_repo_ok`) no longer fails
  now and then with "does not verify under the pen its chain names". It
  happened when the new repo was begun and checked within one tick of the
  clock, which on Windows can be 16 ms. The identity's own files were left as
  they were, with only the new empty repo beside them, and trying again worked.
- Rust on Windows: minting or loading an identity with a post-quantum key in a
  debug build no longer overflows the main thread's stack.
- A key that was just saved outlives a power cut. The folder that holds a
  file's name was never synced, so after a cut the key could be gone, and the
  next start made another without a word: a new `TunnelKey` in Rust, a new
  identity in either language. In Python the files themselves were not synced
  either. An identity's files are now each written whole and moved into place,
  so a cut in the middle of a rotation leaves the old pen or the new one,
  never half of one. Windows, and a filesystem that cannot sync a folder,
  still decide for themselves when a name is kept.
- The docs say, wherever an interface is chosen, that a WireGuard interface
  belongs to one app. Two apps sharing one take each other's readers off at
  every reconcile. A reconcile now logs each peer it takes off (at `info`,
  from `fastatp.authz`; `fastatp::authz` in Rust), so it can be seen.
- A peer recovered from a backup is followed again. A backup older than
  what a follower had seen left the repo's event numbers behind it, so the
  follower was answered `FutureCursor`, and Bluesky's relay drops a host
  that answers so. `Identity.recover` now moves the numbers to the
  time in milliseconds, or a million past the copy's when that is more, and the
  follower reads the repo again. `Repo.restart_seq`, new in both languages, does it for a
  copy put back by hand, and `examples/hygiene/restore.py` calls it.
- A reader let into a private repo after it began to follow gets what the
  repo already holds the next time its source connects. It held nothing
  until the owner next wrote. Both languages.
- A reader that is refused, or dropped for reading too slowly, comes back.
  The Python server closed such a stream with WebSocket code 1000, which
  says the producer is done, so the follow ended for good, in either
  language. Both servers now close with 1008 (policy) and the error's name,
  as atproto's does, and a follower asks again after longer and longer waits
  until it is let in or unfollows. Rust: a carrier of your own reads
  `Subscription::refusal` to do the same.
- Rust: `unfollow` and `close` no longer wait for the first fetch of a
  repo to finish, which could take a minute when the producer was slow.
- `PeerApp.aclose()` returns when it is called while an app that follows
  its delegates is letting a device go. The watch over the delegations
  could take the close for something else and go on watching, and the
  close then waited for ever. A cancelled `aclose()` or `unfollow()` now
  also ends as cancelled.
- The Rust firehose client names its TLS crypto provider (aws-lc-rs, the
  one it already built with) where it called `rustls::ClientConfig::builder`,
  which rustls 0.23.49 deprecates. An app that resolves that rustls no longer
  sees the warning, and nothing changes on the wire.
- On Python 3.11, letting a follow go (`unfollow`, `aclose`) could hang
  for ever: `WebSocketFrameSource` waited with `asyncio.wait_for`, which on
  3.11 loses a cancel that lands just as a frame arrives, so the follow
  read on. It waits with `asyncio.timeout` now.
- A new follow reads what the repo already holds. `PeerApp.follow` (Rust
  `PeerApp::follow`) with no cursor and no saved copy subscribed and then
  waited: a record written before the follow began reached no handler and
  no `mirror()` until the producer wrote again, so a follow of a repo that
  stayed quiet held nothing. Now the follow fetches the repo once the
  subscription is open, takes it into `mirror()`, and queues its records
  for the handlers as the stream's are (the same shedding and dedupe),
  before it reads the stream. A follow from a cursor or a saved copy is unchanged. A
  frame source says whether it starts at the live tail with the new
  `FrameSource.starts_live` (Rust `FrameSource::starts_live`), which
  `WebSocketFrameSource` (Rust `WebSocketSource`) answers true for when it
  was given no cursor; a source of your own starts from where it says, as
  before.
- `ContinuityResolver` and what `chain()` returns had no `aclose()`, so
  the HTTP client of the resolver they wrap could not be closed through
  them. Both pass `aclose()` on now, as they pass on `invalidate()`.
- The `hygiene` example backed up and restored the signing pen, and said
  to keep a copy of it in a password manager. A pen is never restored:
  `backup.py` copies none, `restore.py` brings back only the state, and
  the new `recover.py` puts a new pen on the restored identity with the
  rotation pen (`Identity.recover`). `rotate.py` is routine rotation.
- The examples use only public calls: `board_rendezvous` takes the
  board's proofs through push intake and reaps with `reap_expired(now=)`;
  `workorder` serves each peer's gated firehose for real, where it
  replaced a private method to fake one; the `bluesky_peer` curator and
  the `sensorthings_interop` station are made by
  `Identity.bootstrap(shelved=True)`. `bluesky_signup` names the
  non-strict resolver its verifying backend needs, where a bare `Peer()`
  refuses every user it is for.
- A server made by Python's `Identity.create_server` announces a
  rotation: the re-signed head goes out as a `#sync`, where it used to
  wait for the next record written.
- Python reads a malformed capability or delegation record as granting
  nobody, as the Rust core does, instead of raising: one bad record no
  longer refuses every gated read of its repo.
- Data may nest 256 levels deep, the atproto reference's limit on what a
  record holds (`MAX_CBOR_NESTED_LEVELS`), where FastATP stopped at 128 and
  refused records a reference PDS writes. Both directions, both languages.
  Only arrays and objects count, as the reference counts them, so a
  scalar, bytes or a link at the bottom is no level.
- A blob's `size` may not be negative and its `mimeType` may not be empty,
  as the data-model spec says and the Go reference checks. Refused by the
  data model and by Lexicon validation, in both languages. The legacy blob
  form, which records no size, is still read, and Python now writes it
  back as it was read: it wrote a typed blob with a size of -1.
- A CID string over 256 characters and a multikey over 4,096 are refused
  before they are decoded. The TypeScript reference stops a multikey at
  128 characters, which an ML-DSA-87 key exceeds, so FastATP keeps Go's
  limit.
- Python compares a self-certifying DID's document with its chain's head
  as it was served, as Rust does. It compared the parsed document, which
  drops a field the model does not know, so a host could pad the document
  and Python took it where Rust refused it. A `DIDDocument` read with
  `from_json_dict` now keeps the JSON it was read from, and a continuity
  chain's pages are checked and served on as they were served, so a field
  added to a page after it was signed is refused in both languages, and a
  `DIDServer` serves a document it was handed unchanged.
- The continuity resolver checks a self-certifying DID against its own
  chain, in both languages. A `did:web:<host>:<slug>` whose slug has the
  shape of a continuity slug, and whose document advertises no twin, is
  its own twin: the resolver fetches the chain beside the document,
  verifies it, and takes the document only if it is that chain's head,
  whole. Before, strict mode refused such a DID outright and the default
  took its document unchecked, so the host serving it could swap its key
  or add a service to it. Such a DID with no chain beside it is now
  refused in every mode. A new refusal, `ResolveError::NotChainHead` in
  Rust and a `DIDDocumentInvalid` in Python, says a served document is
  not its chain's head. The device-fleet example drops its own check and
  uses the resolver.
- A Python delegation walk that reached a `RepoMirror` failed with
  `AttributeError`: the mirror had no `list_records`, though the walk's
  docs said one could stand in for a repo. It has one now.
- A Python `WebSocketFrameSource` that failed to reach its producer
  more than about a thousand times in a row (some eighteen hours at the
  default 64 s ceiling) crashed with `OverflowError` working out its
  next wait, which ended the follow. The doubling now stops at 2**16, as
  the Rust source's always has.

- A firehose source no longer says it lost a producer that was only
  quiet. When nothing came for `recv_timeout`, Rust `WebSocketSource` and
  Python `WebSocketFrameSource` reported `Lost` (`attempts: 1`, "no frame
  in 300s") and logged a warning before they had tried anything, so a
  reachable repo with nothing to say read as down every five minutes. The
  source still reconnects to check, but its health stays connected
  through the check, the message is logged at debug, and it reads lost
  only if the reconnect fails, with the reason it failed for.

## [0.5.2] - 2026-12-20

### Added

- A server's primary repo can be gated: Python
  `PeerServer(..., public=False)` (and `PeerServer.create`), Rust
  `PeerServerBuilder::gated()`. It was always public, served to any
  caller that reaches the server. That is right for a server hosting one
  repo behind a tunnel, where reaching the server is the admission; with
  several, a caller admitted only to another repo, or to none, read
  the primary too. A
  gated primary is read only by callers its own records admit, like any
  repo `register` hosts. The default is unchanged.

- A firehose source can be handed its connections: Rust
  `WebSocketSource::connector`, Python `WebSocketFrameSource(connector=)`.
  The connector opens a connection to a host and port (Rust: any
  `AsyncRead + AsyncWrite + Send + Unpin + 'static` stream; Python: a
  connected socket), and the
  source uses it for the stream, each reconnect and the checkpoint. A
  program whose WireGuard lives inside it, as on a phone, reads through
  its own tunnel with no kernel interface and no loopback port. The
  default is still the operating system's network, and `wss`/`https`
  still check the certificate. Python's source also takes
  `max_checkpoint` (64 MB unless set), as Rust's does.

- `PeerApp` hands over the verified copy of a repo it follows: Rust
  `PeerApp::mirror` (a read guard that derefs to `RepoMirror`), Python
  `PeerApp.mirror` (a read-only `MirrorView`). Its `entries` and
  `get_record` are the latest state the follow verified, so a builder
  sees what handlers are never told, such as a record its owner deleted,
  by comparing `entries` before and after. A new follow may begin from an
  older valid copy; `newer_than` refuses one older than a state already
  held. None when the producer is not followed.

- A mirror gives back what it verified: `RepoMirror::export_car` (Rust)
  and `RepoMirror.export_car` (Python) answer the producer's signed
  commit, its tree and every record held, as the CAR a `getRepo` route
  serves. Save it where you choose; after a restart a new mirror's
  `load_checkpoint` or a frozen repo's `import_car` takes it up and
  checks the signature again. With the mirror's `status` saved beside it
  (for `newer_than` and the resume cursor), the producer is asked only
  for what was missed.

- A follower cuts proofs from what it verified: `RepoMirror::prove` and
  `prove_absent` (Rust), `RepoMirror.prove` and `prove_absent` (Python)
  answer the same CAR the producer's `Repo::prove` and `prove_absent`
  would, byte for byte,
  checkable with the producer's key alone. A follower can keep the mail
  it was shown without a second repo or a second verification. The tree
  is built once per commit held, when first asked.
- Rust: `fastatp::mirror` re-exports the firehose's pieces,
  `decode_frame`, `Event` (with `Kind` and `Blocks`), `FrameError` and
  `SyncError`, for a builder who looks at a frame before handing it on.
  Python has had `decode_frame` in `fastatp.repo.sync`.

- A follow can tell a quiet producer from one it cannot reach: Rust
  `PeerApp::follow_health` (from `FrameSource::health`, a `HealthWatch`
  a source keeps), Python `PeerApp.follow_health` (from
  `FrameSource.health`). It answers connected since when, or lost since
  when, how many tries have failed and why the last one did.
  `WebSocketSource` and `WebSocketFrameSource` keep one; a source of the
  builder's may. The source still keeps trying for ever: what to do about
  a producer lost for long is the builder's.
- Opening a firehose connection has a time limit the builder can set:
  `WebSocketSource::connect_timeout` (Rust, which had none) and
  `WebSocketFrameSource(connect_timeout=)` (Python, which now also covers
  a connector), ten seconds unless set.

- Rust derive: the items of a `Vec` take limits of their own,
  `#[lexicon(items(format = "did"))]`, written under the array's `items`
  in the document and checked by `to_value` and `from_value`. A
  `max_length` beside it still counts the list. A limit that does not
  apply to the item type, or `items(...)` on a field that is not a `Vec`,
  does not compile. Python's `list[Did]` already wrote and checked this;
  a cross-SDK vector now holds the two to the same constraints for a
  list of DIDs (the vector's `about` field still differs, a union in
  Rust and a ref in Python, as before).
- Rust: `fastatp::syntax`, the Lexicon string format checks (did,
  handle, nsid, at-uri, datetime and the rest) and the grapheme count,
  for a builder to run wherever else they need one.

### Fixed

- Python `MaxLength` and `MinLength` work on a `list` and on `Bytes`, as
  Lexicon's `maxLength` and `minLength` do: they count a list's items and
  the bytes of `Bytes`. They were left out of the exported document, and
  validating the field crashed with `'list' object has no attribute
  'encode'`. `annotated_types.MaxLen` and `MinLen` still work on a list.

- Python's `WebSocketFrameSource` lets a lost connection go before it
  reconnects. When a producer went silent past `recv_timeout`, the
  source left that connection open; if the reconnect then failed, it
  went back to waiting on the dead socket, so each wait took another
  full `recv_timeout`. Rust's source already dropped it.

- The Rust HTTP clients (`WebSocketSource`'s checkpoint, `HttpFetch` and
  `push_proof`) start on a machine with no certificate store, such as a
  slim container image without `ca-certificates`. They failed there with
  `builder error` even for plain `http` inside a tunnel, where no
  certificate is checked. Now plain `http` works, and an `https` address
  is refused with an error that says the store is missing and how to add
  one. The Python SDK was never affected: httpx checks against certifi's
  bundle, installed with it.

- Revoking a reader in one gated repo no longer cuts it off from the other
  repos the same server hosts. The repos a server hosts share its
  WireGuard interface, and a reconciler knew only its own repo: `revoke`
  took the key off the interface when that repo no longer named it, and
  `reconcile` removed every peer only another repo explained. A
  reconciler (Python `WireGuardReconciler`, Rust `Reconciler`) now reads
  the live capabilities of every repo its server hosts before it takes a
  peer off, and a reconcile puts on every peer any of them names, so one
  reconcile settles the interface for all of them with nothing pinned.
  Records are still written only to the reconciler's own repo, and a
  record there that names no key still holds every removal back; one
  that names no key in another repo does not.
- Deleting or expiring a reader's capability now ends a firehose stream
  the reader already had open. The server asked the doorman once, when the stream
  opened, so a reader revoked afterwards kept receiving every commit
  wherever nothing else cut it off: when its key stayed on a shared
  interface because another hosted repo still admitted it, and for
  callers that never came through a tunnel (a builder's resolver, the
  browser gate). Now a gated repo's stream checks again before a frame,
  whenever a capability or a delegation has changed in a repo the server
  hosts, and on every frame while the capability or a delegation it rests
  on can expire. A reader no longer admitted gets `RepoNotFound`, the
  frame a refused subscriber gets, and the stream ends; the commit that
  revoked it is not sent. The check also asks again who the caller is: a
  tunnel address is looked up again and a browser pen's delegation chain
  walked again, so severing a pen ends the stream it opened. A name the
  builder's own resolver gave is not asked for again, since it may have
  rested on a proof good once, but its capability is still checked. Both
  SDKs.

## [0.5.1] - 2026-12-10

### Added

- A repo can prove that it holds no record at a path, to anyone, as it
  already proves that it holds one. `Repo.prove_absent(collection, rkey)`
  (Rust `Repo::prove_absent`) makes the proof: the signed commit and the
  tree nodes from its root down to where the record would be. Python
  `Peer.verify_absent(proof, path)` and Rust `proof::verify_absent` check
  it with nothing but a resolver, and answer with who signed and at which
  rev (`VerifiedAbsence`). A capability or a delegation is taken back by
  deleting its record, and until now only someone reading the repo could
  see that it was gone; this lets a third party be shown. The proof is of
  one commit: it does not say the repo has no newer one, so the reader
  compares its rev with how recent the word needs to be. A tree node the
  proof does not carry is an error, never absence, so leaving a block out
  is not a way to say a record is gone. The bytes are what atproto's
  `com.atproto.sync.getRecord` returns for a record that does not exist.
  Design: `docs/decisions/0013-a-proof-that-a-record-is-not-there.md`.
- A new follow can be told "nothing older than this", which completes the
  follower fix below. That fix compares with the commit a follower holds,
  and a follower holds it in memory: started again it held nothing, and
  took the first state it was shown, however old. `follow_status(did)` on
  a `PeerApp` (and `status` on a `RepoMirror`) is where a follow is, as a
  `FollowStatus`: the rev and tree root of the commit held, with the last
  seq and the record count. Save the rev and the root, and start the next
  follow with them: Python `follow(did, ..., newer_than=FollowStatus(rev,
  data))` and `RepoMirror(newer_than=)`, Rust `follow_newer_than` and
  `RepoMirror::newer_than`. A checkpoint, a `#sync` or a `#commit` older
  than that is refused as stale from the first event on, and leaves the
  follower as it was. The very state the status names is not older, and
  is taken. Nothing else is kept between runs: a restarted follower
  still fetches each repo again and hands its records to the handlers
  again, and a handler that must not act twice keys what it did on the
  record's CID (`docs/PEERAPP.md`).

### Fixed

- A follower no longer goes back to an older state of a repo it follows.
  A signed commit stays validly signed for ever, so the host or relay a
  follower reads a repo from could send it an old `#sync` event, or an
  old copy of the repo, again, and the follower (`RepoMirror`, and so
  `PeerApp`) adopted it: the signature was checked and the rev was not.
  Nobody else can do this: a follower takes events only from the source
  its app chose. Records the producer had since deleted came back, and
  the follower's handlers were given them again. This is about what a
  follower believes a repo holds, and not about access: who gets in is
  decided by the doorman of the repo a capability sits in, and a follower
  shown a capability record decides nothing with it. A
  `#sync` or a checkpoint at a rev older than the commit held,
  or at the same rev over another tree, is now refused and nothing
  changes; so is one older than a state an earlier `#sync` named and the
  follower has yet to fetch. A `#commit` at the rev held or before it is
  refused as stale too, where it used to be taken for a gap and answered
  by fetching the repo: a replay can no longer ask for a fetch. Python
  raises the new `StaleEvent` for an event and `StaleCheckpoint` for a
  checkpoint; Rust refuses with `SyncError::Stale`. To a refusal handler a
  stale event is an ordinary bad event, dropped by default; a stale
  checkpoint is a recovery that failed, as any checkpoint that does not
  verify is. While a state a `#sync` named is still to be fetched, a
  `#commit` from before it is stale as well. The very state a follower
  holds, sent again as a `#sync` or a checkpoint, still changes none of
  its records. A follower that means to go back
  to an older state starts a new mirror.
- A repo CAR that lacks a record's block is refused, where it was read as
  the whole repo. Everything that reads a whole repo walked the signed
  tree and never asked whether the records it names came along: a CAR cut
  off after its tree nodes was taken as the repo, with paths whose records
  could not be read. A follower that loaded such a checkpoint held those
  paths, and `PeerApp` passed over the records it could not read without a
  word. A host can always keep records back by serving nothing; what was
  wrong is that a short `getRepo` passed for the whole repo, so the
  follower had no reason to think anything was missing. Now `Repo.read_car`, `import_car` and a
  follower's checkpoint load refuse it (Python `RepoError`; Rust
  `RepoError::MissingBlock` and `MstError::MissingBlock`), and a `#sync`
  that brings the tree without the records is a state to fetch, as one
  that brings no tree is. A `#commit` was already held to the records its
  ops name. Found by the property tests.
- A base resolver passed to Python's `ContinuityResolver` is the one used,
  whatever its truth value. An object that counts as false (one with a
  length of zero, say) was passed over for the default resolver.
- The links a repo is built from are read only as the repository spec
  writes them. A commit's `data` and `prev`, and a tree node's links to
  the nodes under it, are CIDv1 with the DAG-CBOR codec and a SHA-256
  hash; the spec says a repo holding any other kind there is invalid.
  FastATP read any well-formed CID in those places, so a commit or a node
  naming its tree by, say, a raw-codec or SHA-512 link was taken as far
  as the next block and failed there as a missing block, or not at all
  when the reader never followed the link. Now it is refused where it is
  read, naming the field or the node: `RepoError` in Python, and in Rust
  the new `CommitError::BadLink` and `MstError::BadNodeLink`. A tree's
  link to a record is left as it was, since the spec keeps reading those
  lenient, and so is the `ref` of a blob. FastATP has only ever written
  the one kind, so nothing it wrote is affected.
- Three small readings now match the atproto reference. A blob `accept`
  pattern such as `image/*` matched a `mimeType` with no subtype (`image`);
  it now matches only what starts `image/`. A lexicon document whose `ref`
  holds two `#` (`com.example.thing#a#b`) was accepted and is now refused
  when the document is checked, in a `ref` and in a union's `refs`, by
  the Rust core and by Python's `LexiconDoc`. And a
  CAR block addressed by a hash other than SHA-256 was refused as a block
  that "does not hash to its CID", which is not what was wrong with it; it
  is refused as an unsupported hash (Rust `CarError::UnsupportedHash`).
- A commit block is read only as exactly what was signed. A commit's
  signature is over every field but `sig`, and FastATP checked it over a
  fixed set of fields it rebuilt, so two changes to a signed block went
  unseen. A field a commit does not define, added to the block after it
  was signed, was dropped and the signature still verified. A block with
  its `prev` key taken out was read as `prev: null` and verified the same
  way (the repository spec says the key must exist, null or a link). In
  both cases one signed commit could be served as blocks with different
  CIDs, and the CID FastATP gave the commit was not the CID of the block
  it had read. Both blocks are now refused for what they are: a missing
  field, and a field the commit does not define. Every commit FastATP or
  the reference writes has `prev` and nothing extra, and reads as before.
  Python's `Commit.from_map` is unchanged: it takes a commit's fields out
  of a map, which is not a block and may hold other keys or leave `prev`
  out.
- A commit keeps the sync spec's limits, on the way out and on the way
  in: at most 200 record operations, a record block of at most 1,000,000
  bytes, and blocks of at most 2,000,000 bytes as the CAR they are sent
  as. None was checked, so a repo could sign a commit no relay would
  carry, and a follower took an event of any size up to the frame cap.
  Writes that would make a commit over a limit are now refused before
  anything is committed, and nothing staged for the commit is left in the
  store: Python raises the new `CommitTooLarge` (a `RepoError`), Rust
  returns `RepoError::Limit` holding a `LimitError`, and the limits are
  the constants `repo::MAX_COMMIT_OPS`, `MAX_RECORD_BLOCK` and
  `MAX_COMMIT_BLOCKS`. Nothing is split for you, because a commit is all
  or nothing and two commits are not: send the writes as several commits,
  and put data too large for a record in a blob. A batch is judged by
  what it leaves, as the commit that announces it is: one operation for
  each path whose record differs after the batch (a path created and
  deleted in the same batch is none), and only the record a path ends
  with. If one `apply_writes` of yours left more than 200 paths
  different, or left a record over 1,000,000 bytes, that call now fails. A follower refuses a
  `#commit` over a limit as a bad event (`SyncError::Limit`), and refuses
  blocks that are too large before reading a byte of them. A `#sync` and
  a checkpoint are not held to a commit's limits: they may carry a whole
  repo.
- A follower checks three more things about the shape of a `#commit`,
  each of which the sync spec states and none of which was checked: the
  CAR in `blocks` names the commit as its first root
  (`SyncError::RootNotCommit`); a path has one op
  (`SyncError::DuplicatePath`; most such events already failed another
  check, and one that repeated an op which changed nothing did not); a
  create names no previous record and a delete no new one
  (`SyncError::CreateWithPrev`, `SyncError::DeleteWithCid`). Python raises
  `RepoError` for each. The check of an event's ops by inversion alone
  (`verify_commit_inversion`) refuses the same ops. FastATP never sent an
  event shaped any of these ways.
- A Multikey, and so a `did:key`, is read only when it holds the
  compressed point (33 bytes), as atproto's cryptography spec and its
  reference implementation require. One holding the uncompressed point
  was read as the same key, which gave one key two `did:key` spellings: a
  peer comparing the strings would take them for two keys. FastATP never
  wrote that form. The 2019 key types, which do carry uncompressed
  points, are read as before.
- A tree somebody else signed is now checked, as it is read, to be the
  tree its keys define. A repo's tree has one shape for a given set of
  keys: each key sits on the layer its hash gives it, and each subtree one
  layer under its parent. Reading checked only that keys came in order, so
  a signer could put a key on the wrong layer, leave an empty node in the
  tree, or write a key's shared prefix longer than the key before it (it
  was cut short to fit), and a repo file, a checkpoint and a record proof
  over such a tree were all accepted. FastATP's own two ways of reading
  (a full read, and a lookup of one path) agreed with each other on every
  such tree, so this is listed as a fix. But the tree was not one another
  implementation would build from the same records, several refuse it
  outright, and a reader that finds a key by its layer would not find
  that key. Every read now refuses such a tree: a full read, a lookup of
  one path, and a proof, which holds only part of a tree, by the same
  rules on each node it touches. Python raises `RepoError`, and a proof
  is refused as any proof that does not prove is; Rust refuses with a new
  `MstError` variant per rule, and `Proof::record` answers
  `ProofError::MalformedTree` for a named path over such a tree, where it
  said `NotWitnessed`. A key read out of a tree must also be a repo path
  (`collection/rkey` in the allowed characters), by the rule the atproto
  reference implementation reads with. Following a `#commit` was not
  affected: it already rebuilt the tree from its keys and compared roots.
  Nothing FastATP wrote is refused.
- A record is no longer written at a record key the spec forbids: `.`,
  `..`, or one over 512 characters (`Repo.put_record`, `apply_writes`, in
  Python and Rust). These passed the check on the path as a whole. A repo
  that already holds such a record still loads, serves and proves it, and
  can delete it; it can not update it. The Rust core's own `Repo` now
  holds a collection to the full NSID rule too, as the Python `Repo` and
  the `fastatp` crate's already did.
- A hand-written Python `Lexicon` class with a union of plain nested
  models (`first: Leaf | Crate`, where neither is a `Lexicon` subclass)
  reads its own records again. Such a member was written with no `$type`,
  and since 0.5.0 a union's value must name one, so the class refused
  what it wrote, and what it wrote was not a valid atproto union. A nested
  model held in a union is now written with the name of its definition
  (`com.example.shelf#crate`), the name it is read by. A union of
  `Lexicon` subclasses always wrote its `$type` and is unchanged.
- A hand-written Python `Lexicon` class with a field typed `datetime`
  reads its own records again. 0.5.0 made reading off the wire strict, and
  strictly a string is not a `datetime`, so `from_json_dict`,
  `parse_record` and `Peer.verify` refused the datetime string such a
  field writes and its lexicon asks for. The README's first example failed
  this way. The string is now read by the lexicon's own rule for a
  datetime, at any depth, and anything looser is refused. A field typed
  with the palette's `Datetime` was not affected, and is the type to use
  where every digit must be kept: a `datetime` drops digits past the
  microsecond and cannot hold the year 0000, which is refused.
- A language tag is read as the atproto reference reads it. Two kinds of
  tag were judged differently. A tag whose extended-language subtag has an
  upper-case letter, such as `zs-IrU`, was refused, and the reference
  takes three letters in either case there, so a record another
  implementation wrote and accepted could fail validation here. And a tag
  whose language is five to eight lower-case letters, such as `vitest` or
  `arevela`, was accepted, where the reference's strict reading takes two
  or three lower-case letters and nothing longer. Both now get the
  reference's answer, in the Python `Language` type and
  `validate_language` and in the Rust core, and so in any record checked
  against a lexicon with a `language` field. No interop vector covered
  either kind; both are pinned now.
- A number in a CID or a CAR is read in one spelling only. These numbers
  are varints, and a varint with a spare zero group on the end (`0x81
  0x00` for 1, where the short form is `0x01`) was read as the same
  number. So one CID could arrive as several byte strings, each printing
  as a different CID string, and a link written that way inside a record
  decoded and encoded back to the same bytes, in a codec that is meant to
  accept one form of everything. Every varint reader now refuses a
  spelling longer than the number needs: a CID's version, codec, hash code
  and digest length, wherever the CID comes from (its bytes, any of its
  string forms, a link in a record, a root or a section of a CAR), and a
  CAR's header and section lengths. Python raises what it raises for any
  other malformed input there (`ValueError` for a CID and for
  `read_varint`, `DataModelError` for a link, `RepoError` for a CAR), with
  the words "non-minimal varint"; Rust has the new
  `VarintError::NonMinimal`. FastATP has always written the short form, so
  nothing it wrote is affected.

## [0.5.0] - 2026-12-09

### Breaking

- `PeerApp.on(admit_issuer=)` is removed from Python. The flag admitted
  whoever sent a request before the handler ran, and swallowed any error
  doing it. A handler that wants the sender admitted says so:
  `await app.admit(ctx.issuer_did)`. Rust never had the flag.
- A Python model built from a lexicon document (`LexiconCatalog`,
  `from_lexicon_json`) checks a definition that refers to itself all the
  way down. Where a node holds nodes, directly, in an array, through a
  union or by way of another definition, the inner values were taken
  unchecked and left as plain dicts. They are now checked like the outer
  one and are model objects (`tree.root.kids[0].n`, not
  `tree.root.kids[0]["n"]`). The Rust core already checked to the depth of
  the value. This closes the last known difference in ADR 0011.
- A union in a hand-written Python `Lexicon` class is read off the wire
  (`from_json_dict`, `parse_record`) by its `$type`. A value with no
  `$type` is refused, where it was taken if some member fitted its
  fields; so is a `$type` the union does not list, and a value that names
  one member is never read as another. A nested model in a union goes by
  the name of its definition (`com.example.drawing#circle`). A
  catalog-built model and the Rust core already read unions this way.
  Building a record in code from member objects is unchanged.
- The document a hand-written class exports marks its unions
  `"closed": true`. A field typed `A | B` could never hold anything else,
  so the document now says what the class does, as the Rust derive's does.
  Republish schemas you have advertised.
- Python's second names for one thing are removed, so each has the one
  name Rust has. `PrivateChannel.ephemeral_did` is gone: read
  `PrivateChannel.did`. `RepoHandle.expire()` is gone: call
  `RepoHandle.unregister()`, which it always delegated to.
  `Attestation.ephemeral_did`, a field of the signed record, is unchanged.
- A Python `PeerApp` given no WireGuard interface opens and follows no
  private channel. `open_private_channel`, `reply_private`,
  `follow_attested`, `call(private=True)` and `wg_public_key` raise
  `EnforcementError` before anything is made. Until now such an app made
  up an in-memory interface and attested to its key, which nobody could
  reach. Pass `wg_interface=` (or a reconciler, whose interface is used).
  A test or a single-process example passes `MemoryWireGuardInterface()`
  itself. Rust already refused (`AppError::NoWireGuard`).
- `PrivateChannel.wg_private_key` is removed from Python. It has been
  empty since 0.4.6: a channel has no WireGuard key of its own and is
  reached through its host's interface (ADR 0012). Code that built a
  `PrivateChannel` by hand drops the argument; `wg_public_key`, the
  host's, stays. Rust never had the field.
- Python's `WireGuardInterface` protocol gains `public_key()` and
  `set_endpoint(public_key, endpoint)`, as the Rust trait has them (ADR
  0012). An interface class of your own has to have both: `public_key`
  returns the interface's own key (`wg show <ifname> public-key`), and
  `set_endpoint` says where a peer already on the interface is sent to,
  refusing a key that is not a peer. `MemoryWireGuardInterface` and
  `WgToolInterface` already do. `PeerApp` checks the interface it is
  handed, its reconciler's included, and raises `EnforcementError` naming
  what is missing, when the app is built.
- `PeerApp(wg_public_key=)` is removed. The interface always says its own
  key, so an app is never told one that the interface might not hold.
- A Python `PeerServer` names no callers until the builder chooses a
  doorman. Until now, with `identity_resolver` unset, it named a caller by
  the source address of the connection (`TunnelIdentityResolver`). That is
  right for a server reached only through its WireGuard interface and
  wrong for one behind a proxy, which must not believe a source address
  unasked. Now a server given no `identity_resolver` refuses every read of
  a gated repo, and logs why once. A peer that admits over WireGuard asks
  for the tunnel doorman by name:
  `PeerServer.create(peer, identity_resolver=TunnelIdentityResolver())`,
  or the same argument to `Identity.create_server`. Public repos are
  unaffected. Rust already worked this way
  (`PeerServerBuilder::tunnel_callers`).
- A Python `Lexicon` class reads a record off the wire as its lexicon
  does. `from_json_dict` and `parse_record`, and so everything a peer
  verifies or is handed, now refuse what the atproto reference validator
  and the Rust core refuse: a string or a boolean where an integer goes
  (`"14"`, `true`), an integer where a boolean goes, a `cid-link` written
  as a bare string, and an explicit `null` for a field the lexicon does
  not list as nullable, which a field typed `X | None` is not (leave the
  field out). Until now a class written by hand read in Pydantic's lax
  mode and took all of these, so a Python peer accepted records the
  document it exports says are invalid. Building a record in code is
  unchanged and still converts. Models `LexiconCatalog` builds from a
  document already refused the first group.

### Added

- A hand-written Python `Lexicon` class reads the long spelling of its own
  `$type`, `nsid#main`, as `nsid`.
- `TunnelIdentityResolver` is exported from `fastatp`, now that a builder
  names it. Its `server` argument is optional: handed to a server as
  `identity_resolver=`, it is told which server it reads, and one resolver
  serves one server.
- A new part of the first tutorial, `tutorials/ROTATION.md`: alice replaces
  a signing key that may have been copied, using the rotation key a person
  kept off the machine, and stays the same identity. The lab now prints
  that key as 24 words (`tutorials/lab/words.py`), `rotate.py` spends it
  and prints the next one, and `chain.py` shows a peer's key history as a
  reader checks it.

### Changed

- The first tutorial is five short guides in place of one long one:
  `PEER.md`, `FOLLOWER.md`, `ROTATION.md`, `PRIVATE.md` and `ADMISSION.md`,
  each played by its own name (`./lab.sh conductor FOLLOWER`).
  `tutorials/GETTING_STARTED.md` is now their front page. A later part
  first puts the machines in the state it starts from, so any part
  can be played on its own, and CI plays the five side by side.
  `./lab.sh conductor` and `./lab.sh test` with no guide named play part 1.

## [0.4.6] - 2026-12-08

### Added

- [`docs/PARITY.md`](docs/PARITY.md) maps every public Python name, each
  public member of a class and each option to the Rust name that does the
  same job, or says why there is none. A test fails when a Python name is
  missing from it or, where there is a Rust toolchain, a Rust name in it
  does not exist in the crate. As of this release no row says Rust
  lacks something Python has. The table also marks where Python will
  change in 0.5.0 because Rust is the better of the two.
- `did::DocumentBuilder` (Rust) builds a DID document as Python's
  `build_did_document` does: the DID, the key that signs for it, and the
  fragment, other names, rotation keys, repo endpoint and service entries
  its owner gives. `authz::WireGuardPeer::service` is the entry that
  publishes a WireGuard key, as `build_wireguard_service` is, and
  `Identity::document_builder` starts from a `did:web` identity's own
  DID, key and twin, so a peer can add to the document it serves (a
  `did:key` identity has no document to add to). The same options
  give the same document in both languages, and a test holds a Python
  peer granting a Rust one by the document it serves.
- `authz::walk_delegation_chain` (Rust) answers "is this pen vouched for
  by that DID, right now" with the chain of delegation records that says
  so, as Python's function of the same name does. It reads the repos an
  `authz::DelegationSource` gives it: a `Repo`, a `RepoMirror`, several
  of either, a `PeerServer` for the repos it hosts, or any type a
  builder implements `DelegationSource` for. The browser gate walked the
  chain already, and now does it with this; a builder's own
  `CallerResolver` can call it to decide whom a pen speaks for. The
  same repos give the same chain in both languages, held by a test.
  Where two
  chains reach a pen, Rust now takes the one vouched for first in the
  repo, as Python does; it used to take the one whose DID sorted first.
  Whether a pen is vouched for never depended on it.
- `PeerServer::hosted` (Rust) gives the handle of a repo the server
  hosts, by DID, as Python's `hosted_repo` gives the repo.
  `authz::Delegation::is_expired` (Rust) says whether a delegation has
  ended, as the other records do.
- The Rust tunnel doorman takes a builder's index, as the Python one
  does with `lookup=`. `PeerServerBuilder::tunnel_callers_with` is
  `tunnel_callers` with a `server::AddressLookup`: a host of many repos
  keeps "this overlay address is this DID, granted in this repo" in its
  own database and answers from it, so the doorman does not read every
  hosted repo to name a caller. The index decides nothing: an answer is
  used only once the named repo still holds a live capability for that
  DID whose key derives that address, the repo being read is asked
  before the index is, and a miss or a stale row falls back to reading
  the repos.
- The Rust server side of the browser login. The browser peer signs up,
  logs in, syncs across devices and recovers against a host written in
  Rust as it does against the Python one, and a test runs the same
  client against both.
  - `server::BrowserGate` is the gate: a nonce good once
    (`CHALLENGE_PATH`), signed by the browser's pen for the repo it asks
    for. `PeerServerBuilder::browser_gate` gives a peer server one, and
    its doorman then names a caller by the knock when no tunnel address
    does: the pen itself, or the identity a live chain of delegation
    records in a hosted repo lets it speak for. Nothing is issued: no
    token, no session, no cookie. `PeerServer::browser_caller` is that
    lookup, for a `caller_resolver` of your own to fall back on.
  - `authz::Delegation` is the delegation record (one pen speaks for an
    identity), and `authz::live_delegations` lists the ones in a repo
    that have not expired.
  - `Repo::from_car` makes a frozen repo from the first checkpoint its
    owner pushed, verified against the owner's key: how a host keeps a
    repo whose pen it never holds.
  - `server::BrowserAssets` serves a built browser peer bundle from a
    directory you name, and refuses one built from another release than
    the crate. The crate carries no bundle of its own.
  - `examples/hosted_peer.rs` is such a host, start to end: a shelf, a
    gated peer server, and the two routes a builder adds to take a
    signup and a pushed checkpoint.
  - `Response::with_body` sets a response's body.
- Private channels on the Rust `PeerApp`, as Python has them
  (ADR 0012). A Rust peer and a Python peer answer each other privately
  over a real WireGuard tunnel, and a test runs that both ways.
  - `PeerApp::open_private_channel` opens a channel for one counterpart:
    a gated `did:key` repo of its own on the app's server, behind the
    WireGuard interface the app already has, with the counterpart's key
    let in. `app::Channel` says how (`issuer_key`, `endpoint`, `ttl`) and
    `app::PrivateChannel` is the open channel (`put_record`,
    `attestation`, `close`).
  - `PeerApp::reply_private` answers a request in a channel only its
    sender reads, and attests to where the channel is (`app::Reply`).
    `PeerApp::call_private` and `call_private_url` are the other side:
    say how the caller is reached, wait for the peer's attestation, and
    take the reply from the channel it points at and nowhere else
    (`app::PrivateCall`).
  - `PeerAppBuilder::channel_endpoint` is where the app's channels say
    WireGuard is sent to.
  - `authz::WireGuardInterface` has `public_key`, the interface's own
    key, and `set_endpoint`, where a peer is sent to. `WgTool` asks and
    tells `wg`; `MemoryWireGuard::with_public_key` and `endpoints` are
    for tests.
- `PeerApp(wg_public_key=...)` and `PeerApp.wg_public_key()` (Python):
  the key the app's interface is reached by, for a setup where the
  interface cannot be asked. `WgToolInterface` and
  `MemoryWireGuardInterface` have `public_key()` and `set_endpoint()`.
- The Rust `PeerApp` calls a peer and takes pushed proofs.
  - `PeerApp::call` writes a request record in the app's repo and waits
    for the record of the peer's that answers it: the first of the reply
    type (`Call::reply`) whose `context_id` is the request's. Nothing is
    invoked on the peer and no connection is held for the reply: the
    peer is followed, as for any of its records, and stays followed.
    `Call::timeout` is
    the caller giving up, and cancels nothing.
  - `PeerApp::enable_push_intake` takes in record proofs pushed to the
    app (`PUSH_INTAKE_PATH`), and `enable_push_intake_with` asks a
    policy before a record is handed on: after the proof verified, and
    after the deprecated-key handler if the signer's key is one. `PeerApp::handle` and
    `PeerApp::router` answer a push and leave everything else to the
    app's server; `push_proof` sends one. `on_deprecated_key` takes
    `Seen::PushedProof` as well as `Seen::Commit`, each with its own
    handler.
  - `proof::verify_detailed` is `proof::verify` that also names the
    algorithm of the key the commit verified under.
- Lexicons in the `fastatp` crate (ADR 0011). Nothing changes for a
  Python user: a Pydantic `Lexicon` class is what it was.
  - `#[derive(Lexicon)]` makes a struct a record type. It has its
    `lexicon: 1` document, built from its fields (`lexicon_json()`), and
    turns into and out of a record (`to_value()`, `from_value()`), checked
    against that document both ways: a record its own lexicon refuses is
    neither made nor read. `#[derive(LexiconObject)]` is an object inside
    a record and `#[derive(LexiconUnion)]` a union of record types.
    `#[lexicon(...)]` on a field names its string format and its limits.
    A field with no Lexicon equivalent, such as a float, does not compile.
  - `fastatp::lexicon::Catalog` holds lexicon documents and says whether
    a record is valid for one, from the JSON alone, following refs and
    unions across documents. It is how a record of someone else's
    lexicon is checked.
  - The derives are the new `derive` feature, on by default, and live in
    a third published crate, `fastatp-macros`, which `fastatp`
    re-exports: depend on `fastatp` alone.
  - The same lexicon written in Pydantic and with the derive exports the
    same document, and a test holds that.
- The Rust `PeerApp` handles typed records and publishes its lexicons,
  as the Python one does.
  - `on_record` (and `on_record_ordered`) registers a handler for a
    record type by the type itself: the handler gets the struct beside
    the envelope, and a record that verified but that the type's lexicon
    refuses never reaches it. `on`, by a `$type` string, is unchanged.
  - `advertise::<L>()` chooses a lexicon to publish and
    `publish_schemas()` writes each chosen document into the app's repo.

- Capabilities in the `fastatp` crate: who may reach a peer, as signed
  records, and the WireGuard peer list that enforces them. Nothing
  changes for a Python user.
  - `fastatp::authz` has the `Capability`, `Revocation` and `Attestation`
    records, as Python writes them, and a `Reconciler` over a repo and a
    WireGuard interface: `grant` signs a capability and then adds the
    peer, `revoke` deletes the record, leaves a revocation and removes
    the peer, and `reconcile` ends what expired and makes the interface
    match the live records. Three things stay on the interface whatever
    is revoked or reconciled: a key that is pinned, a key another live
    grant still names, and, while a live record names no key at all,
    every peer, since one of them may be that record's. The interface is
    a trait: `WgTool` drives the `wg` tool and `MemoryWireGuard` is for
    tests.
  - `PeerApp` has `admit`, `evict`, `attest` and `follow_attested`, for
    an app built with `PeerApp::builder(..).wireguard(interface)`.
    `pinned_peers` names keys it never removes.
  - `PeerServerBuilder::tunnel_callers()` is a doorman for gated repos
    that names a caller by the overlay address its request came from:
    the subject of a live capability whose key derives that address.
    It is chosen, not the default: a server built without it, and
    without a `caller_resolver`, still refuses every read of a gated
    repo. Choose it only where an overlay address can reach the server
    through its WireGuard interface alone, which holds when that
    interface owns the overlay prefix, and never behind a proxy that
    passes on a source address somebody else wrote. `PeerServer::tunnel_caller` is the same answer for a resolver
    of your own to fall back on.

### Changed

- What two peers must agree on about WireGuard (what a key is, the
  overlay address it derives, and the `wg://` URI) is decided in the
  core, for both languages. `fastatp.authz.wireguard` answers as it did,
  and `OVERLAY_PREFIX` still decides the prefix.

### Fixed

- A firehose subscriber is joined before its WebSocket handshake is
  answered, in both servers. It was joined just after, which left a
  moment in which a follower had connected and a record written then
  passed it by: with no cursor it never arrived, and a `call` made right
  after a follow could wait for a reply that had already been sent. The
  moment was as long as the doorman took to name the caller, so a gated
  repo behind a slow resolver showed it most. A follower that has
  connected now hears the next commit.
- A Python server's live tail starts where the subscriber joined. A
  commit that landed while the handshake was being answered was in the
  subscriber's queue and was then skipped as already sent. It is sent
  now.
- An identity is not minted for a domain that makes no `did:web` (Rust
  and the browser peer). `Identity::builder().domain("not a domain")`
  succeeded and failed later, when its document was built or served;
  it is refused at once, as Python refused it already.
- A private channel is reached through its host's WireGuard interface
  (ADR 0012). `PeerApp.open_private_channel` (Python, and so
  `reply_private`) made a new WireGuard key for every channel and put
  its public half in the attestation. No interface held that key, so on
  a real tunnel the requester added a peer nobody answers as and never
  reached the channel. It worked only on the in-memory test interface,
  and for a builder who wrote the attestation by hand, as the tutorials
  do. The attestation now carries the key of the interface the app runs
  on, read from the interface or given as `PeerApp(wg_public_key=...)`,
  and opening a channel with neither is refused. `PrivateChannel.wg_private_key`
  is now empty; the field stays until a breaking release removes it.
- `PeerApp.follow_attested` reaches the channel it follows. With no
  `firehose_url` it asked the attestation's endpoint, which is where
  WireGuard's UDP goes, for HTTP. It asks the overlay address the
  attested key derives, on port 80, and tells the interface to send that
  peer's WireGuard to the endpoint, when the attestation names one and
  the peer is new to the interface.
- An open private channel's counterpart stays on the interface through
  a reconcile (Python). The capability that explains its key is in the
  channel's repo, not the app's own, so an app with a reconciler removed
  the key on its next pass and the requester lost its tunnel. The key is
  kept while a channel needs it. `PrivateChannel.close` takes it off
  again, unless a capability in the app's repo, another open channel, an
  attested follow or a pin still needs it; a channel left to end at its
  TTL stops holding the key then, and the next reconcile removes it.
- `PeerApp.call` (Python) is answered only by the peer that was called.
  A record of the reply's type with the request's `context_id` from any
  other peer the app followed was returned as the reply. For a private
  call the reply is the one in the channel the service attested to.
  The reply is also matched as it arrives, so a full handler queue or
  another peer's record with the same content no longer costs a call its
  answer, and a second call waiting for the same reply is refused with
  `ValueError` where it used to take the first one's place.
- A proof pushed to a `PeerApp` (Python) whose handler queue was full was
  answered 202 and dropped. It is answered 503, so the pusher knows to
  push it again.
- Revoking a grant no longer cuts off another grantee that shares its
  WireGuard key (two DIDs on one machine). `WireGuardReconciler.revoke`
  removed the key from the interface whoever else it still admitted;
  it now stays while a live capability names it, as a superseded key
  already did.
- Revoking a capability that names no key (one written before 0.3) no
  longer asks the grantee's DID document which key to remove. A key the
  document names today is not one the grantor signed for; what no live
  record explains is pruned instead.
- `PeerApp.follow_attested` keeps the channel's peer through a
  reconcile. No capability in the app's own repo explains that peer, so
  the app's reconciler removed it on its next pass and the follow lost
  its tunnel. The peer is kept for as long as the follow lasts and comes
  off when it ends, unless a live capability names the same key, the
  key is pinned, or another attested follow is on the same peer. A
  follow that does not open leaves the interface as it was, and one with
  no host to follow changes nothing.
- `PeerApp.publish_schemas` (Python) writes a lexicon as atproto
  publishes one: a `com.atproto.lexicon.schema` record whose key is the
  lexicon's NSID and which carries its `$type`. It wrote each under a
  new TID with no `$type`, so nothing that resolves a lexicon by its
  NSID could find it, and publishing twice left two records. Publishing
  again now replaces the record. Records published under a TID by an
  earlier version stay in the repo until deleted.
- A lexicon document with a field the lexicon language does not name is
  accepted, as the atproto reference accepts it: the field is not
  checked, and Python keeps it when the document is written again.
  `LexiconCatalog.add` refused such a document, which meant it refused a
  lexicon read from the record it was published as, since that carries a
  `$type`. A field the language does name is held to it as before.

## [0.4.5] - 2026-12-07

### Added

- The `fastatp` crate can stand up a peer's identity and repo in Rust
  alone (ADR 0007). Nothing changes for a Python user.
  - `fastatp::identity`: `Identity::builder()` mints an identity as a
    `did:key` or a `did:web` with its continuity chain. With a
    `state_dir` it is minted on the first run and loaded on every later
    one; without one a `did:key` lasts as long as the process, and a
    `did:web` is refused unless `ephemeral_ok(true)` says a test wants
    that, as in Python. `rotate`, `adopt_web` and `import_repo_car` as
    well.
  - `fastatp::repo`: `Repo`, the signed repository over a storage, with
    the head moved by compare-and-swap, frozen repos, checkpoints, record
    proofs and blobs.
  - `fastatp::storage`: `Storage::sqlite` (the `sqlite` feature, on by
    default), `Storage::memory`, and the `BlockStore`, `HeadStore` and
    `BlobStore` traits for a builder's own database.
  - `fastatp::crypto`: `Signer`, a signing key in memory or behind a
    `HardwareSigner`, and the key types and encodings.
  - `fastatp::json`: records between JSON and the data model.
  - `fastatp::resolver`: `KeyResolver`, `WebResolver`, `PlcResolver`,
    `ContinuityResolver` and `chain`, over the `Resolver` trait. A
    resolver is given a `Fetch` (one HTTP GET) and opens no socket; the
    `http` feature brings `HttpFetch`, built on reqwest. `PlcResolver`
    takes the directory to ask: the crate ships no hostname.
  - `fastatp::server`: `DidServer` serves DID documents and continuity
    chains and can run a shelf intake. It answers a `Request` with a
    `Response`; the `axum` feature turns it into an `axum::Router`
    (ADR 0008).
  - `fastatp::server::PeerServer` hosts repos and serves them over the
    `com.atproto.sync` routes and a firehose, as Python's `PeerServer`
    does: many repos routed by DID, each with its own seq and backfill
    window, cursor resume, the checkpoint fallback, the doorman
    (capability records, owner pull for a frozen repo) and repos hosted
    for a time. `handle` answers a request and `subscribe` hands out a
    `Subscription` of frames; the `axum` feature carries the firehose
    over a WebSocket (`PeerServer::router`). A gated repo needs a
    `CallerResolver` to name its callers; without one it refuses
    everyone.
  - `fastatp::mirror::RepoMirror` is a verified copy of one peer's repo,
    as Python's `RepoMirror` is. It is fed firehose frames and a
    checkpoint and holds what they prove: the records, the last signed
    commit, the seq to resume from, and the commit a `#sync` named when
    the mirror does not hold that state (fetch the repo and load it as a
    checkpoint). It opens no socket. A
    refused event leaves it unchanged, and `MirrorError::refusal()`
    names the kind (`fastatp::policy::Refusal`).
  - `fastatp::source`: `FrameSource`, where a mirror's frames come
    from, and with the `http` feature `WebSocketSource`, which reads a
    firehose over a WebSocket as Python's `WebSocketFrameSource` does:
    it reconnects with a capped, doubling wait from the cursor it was
    last told, treats a connected producer that sends no event as gone,
    holds frames to the sync spec's 5 MB unless told otherwise, and
    fetches a checkpoint from `getRepo` on the same host, with the seq
    that answer names so a follower resumes after it
    (`RepoMirror::resume_from`). A frame over the limit is an error the
    follower recovers from with a checkpoint, not a silent reconnect. One difference: only a normal closure
    ends the stream. A producer that says it is going away is
    reconnected to, where Python's source stops. The `http` feature
    gains `tokio-tungstenite` for it, the version axum's WebSocket is
    already built on.
  - `fastatp::proof::verify` checks a record proof against a `Resolver`:
    the signer's document is resolved, the commit must verify under one
    of its signing keys (never a rotation key), and `Expect` says which
    signer and which record the caller requires.
  - `fastatp::app::PeerApp` is a peer as an application, as Python's
    `PeerApp` is for the public side: `emit` writes a record, `follow`
    and `follow_url` follow another peer, and `on` and `on_ordered` hand
    every verified record of a `$type` to a handler as an `Envelope`.
    `on_refusal` and `on_deprecated_key` are the builder's say (ADR
    0006), by the same names as in Python. It is here with the `http`
    feature and runs on tokio. Records a checkpoint brings reach the
    handlers whichever way the checkpoint was asked for. Not here yet:
    `call`, private channels, attestations and the push intake.
    `examples/two_peers.rs` is two peers on real sockets, start to end.
  - `fastatp::policy`: the shared policy vocabulary (`Refusal`, `Next`,
    `Seen`), `RefusalHandler` with the `Refused` it is told of, and
    `DeprecatedKeyHandler`, which a mirror asks after a commit verified
    under a key whose type is deprecated. It can only refuse.
  - `fastatp::server` exports `SEQ_HEADER` and `REV_HEADER`, the names
    of the headers a `getRepo` answer says its place in the stream with.
  - `http` and `axum` are on by default, like `sqlite`, so
    `cargo add fastatp` gives a peer that stores, resolves and serves.
    Building the defaults needs a C compiler (SQLite and the TLS
    library are compiled in), and `http` and `axum` run on tokio. Set
    `default-features = false` to drop all three and name the ones you
    want.
- A builder can choose the algorithm that signs a peer's records
  (ADR 0009). The default is unchanged: secp256k1, which atproto
  verifies, and a peer that chooses nothing writes the bytes it always
  wrote. The other choice today is ML-DSA-87
  (`POST_QUANTUM_SIGNING_ALGORITHM`), from Python and from Rust:
  - **A repo signed this way is not on atproto.** Its commits carry a
    4627-byte ML-DSA-87 signature in `sig`, made under the context
    `fastatp/commit`, and its DID document names an ML-DSA-87 key as
    `#atproto`. An atproto reader refuses the document's key type.
  - Minting: `Identity.bootstrap(domain=..., algorithm=...)` in Python,
    `Identity::builder().algorithm(...)` in Rust. A post-quantum pen
    needs a `did:web` identity, because its `did:key` is longer than a
    DID may be; without a domain the mint is refused. A given key
    decides its own algorithm (`Peer(signing_key=...)`,
    `Repo.create`, `Signer::software`), and moving an identity to another
    algorithm is an ordinary `rotate`.
  - Accepting: a peer verifies only the algorithms it accepts, and that
    is what atproto verifies unless its builder says otherwise, whatever
    the peer's own pen is. Python: `accept_algorithms=` on `Peer`,
    `RepoMirror`, `PeerApp`, `Identity.peer` and
    `Identity.create_server`, with `crypto.accepted_algorithms` and
    `crypto.ATPROTO_SIGNING_ALGORITHMS`. Rust:
    `crypto::AcceptedAlgorithms`, given to `RepoMirror::accepting`,
    `Expect::accepting` and `PeerApp::builder().accepting`. A record
    signed with any other algorithm is refused without its signature
    being looked at, with an error that names the algorithm:
    `AlgorithmNotAccepted` in Python (a `VerificationError` and a
    `RepoError`), and `AlgorithmNotAccepted` on `VerifyError` and
    `MirrorError` in Rust. To `on_refusal` it is a kind of its own,
    `"algorithm-not-accepted"` (`Refusal::AlgorithmNotAccepted`),
    ignored by default. It is the kind when the producer's document
    offers no signing key of an accepted algorithm: every commit from
    such a producer is refused the same way, so a builder can ask to be
    told and, say, unfollow. A document that offers an accepted key
    beside another is checked against the accepted one.
  - The set can also be narrowed: a peer that accepts ML-DSA-87 only
    refuses every ECDSA signature, `did:key` peers included.
  - Python: `crypto.verify_commit_signature`, and `SoftwareSigner`,
    `as_signer`, `Commit.verify`, `Repo.create` and
    `build_did_document` take a key of either kind.
  - Rust: a `Signer` (the type that holds a peer's pen) is asked the
    same way whatever its algorithm.
    `Signer::generate` and `Signer::software` take any algorithm;
    `Signer::public_key` gives an `AnyPublicKey`, `Signer::algorithm` its
    algorithm, `Signer::software_key` the key of a software pen, and
    `Signer::sign` the signature a commit carries. None of them panics or
    refuses a pen for its algorithm. `AnyPublicKey::ecdsa` gives the
    ECDSA key when it is one, for the functions typed to atproto's two
    curves, and an `AnyPublicKey` compares and prints.
    `Import::verify_key` takes a key of any algorithm. There is one
    function per job, and it takes a key of any algorithm:
    `Commit::verify`, `resolver::signing_key`, `crypto::encode_multikey`,
    `encode_did_key`, `decode_multikey` and `decode_did_key`. Where a
    key must be ECDSA (a `did:key` identity, a delegated key), it is
    read with `crypto::decode_ecdsa_multikey` or `decode_ecdsa_did_key`,
    which refuse any other. Two more names are new:
    `IdentityError::DomainRequired`, for a post-quantum pen asked for
    with no domain, and `crypto::COMMIT_CONTEXT`.
  - What stays ECDSA: `did:key` identities (ephemeral peers, delegated
    keys, browser pens) and Rust's `HardwareSigner`.
- A Rust peer and a Python peer keep the same state directory and the
  same built-in SQLite tables, so a device switches language with no
  migration. The test suite hands one directory back and forth between
  the two. A builder's own storage is the builder's format to carry.

- Six more places a builder is asked or told (ADR 0010), in Python and
  in the `fastatp` crate. With no handler registered a peer does what it
  did before, with the one change listed under Changed.
  - `on_refusal("producer-error")` (`Refusal::ProducerError`): the
    followed peer sent its own error in place of an event
    (`FutureCursor`, `ConsumerTooSlow`), or in Rust a frame too large to
    read. Its repo is fetched by default, as before; a handler can answer
    `"unfollow"`. In Rust, `MirrorError::producer_error` gives the error's
    name.
  - `on_refusal("recovery-failed")` (`Refusal::RecoveryFailed`): a
    recovery did not work, so the copy held may be out of date. Ignored
    by default, as before; a handler can try once more or unfollow. In
    Python, a fetch that failed while a `#sync` was handled used to reach
    the handler for the kind its exception had, such as `"bad-event"`.
    That handler is still asked, until one is registered for
    `"recovery-failed"`.
  - `on_deprecated_key("pushed-proof")` on `PeerApp`: asked when a proof
    pushed to the intake verified under a key of a deprecated type, before the
    push policy is asked. Admitted by default, as before; a handler can
    refuse, and the sender is answered as when the policy rejects (403).
    Every sighting is logged. `Peer.verify_detailed` now also says which
    type of key the proof verified under (`VerifiedRecord.algorithm`).
    The Rust `PeerApp` takes in no pushed proofs, so it has nowhere to
    ask; `Seen::PushedProof` is in the shared vocabulary.
  - `PeerApp.on_follow_ended`: told when a follow ends without being
    asked to, because the producer closed its firehose or the source
    failed for good.
  - `PeerApp.on_dropped`: told of a verified record that was dropped
    because the handler queue was full, and given the record.
  - `PeerServer.on_refused_read`: told when the doorman refuses a read of
    a gated repo, with the caller's DID when it is known, and why. The
    answer on the wire is the same with or without a handler.

### Changed

- What a DID resolver and a shelf decide moved into the Rust core, and
  the Python resolvers and `DIDServer` ask it (ADR 0008): where a
  `did:web` is fetched, what a status means, how long an answer is
  cached, whether a continuity twin backs a document, and what a shelf
  takes in. Results, exceptions and messages are unchanged, apart from
  the three entries under Fixed.
- What a peer server answers moved into the Rust core, and Python's
  `PeerServer` asks it (ADR 0008): the sync routes, the parameters each
  needs, how a list is paged, the firehose frame bodies and the words of
  every refusal. Routes, bodies, status codes and messages are unchanged.
  One edge is stricter: a `limit` or `cursor` written the way only Python
  reads a number (`1_000`) is refused as not an integer.
- Which keys of a DID document may have signed a record moved into the
  Rust core, and Python's `signing_key_candidates` asks it: the
  `#atproto` method first, the others in order, a key listed under
  `rotationKeys` never. The answer is unchanged.
- The Rust crates' minimum supported Rust version is 1.89, up from 1.88:
  the SQLite binding behind `Storage::sqlite` needs it. The Python API
  and the published wheels are unchanged; building the Python package
  from source now needs Rust 1.89.

- `PeerApp` (Python) no longer lists a producer as followed after its
  follow has ended by itself. `follow()` on that producer was a silent
  no-op until `unfollow()` was called; it now starts a new follow, as the
  Rust `PeerApp` does.
- In Python's `fastatp.crypto`, each job done with a public key has one
  function, with the name and the meaning it has in the Rust crate.
  `encode_multikey` and `encode_did_key` take a key of any algorithm,
  where they took an ECDSA key only. `decode_multikey` and
  `decode_did_key` read a key of any algorithm, and
  `decode_ecdsa_multikey` and `decode_ecdsa_did_key` (new) refuse every
  key but an ECDSA one on atproto's two curves.
- **`decode_multikey` and `decode_did_key` no longer refuse a
  post-quantum key.** Unlike the writers above, which only stopped
  refusing, this can change what code that already works does, and it
  is made in a patch release on purpose (ADR 0009): the names are three days old, and leaving them
  would have meant one name with opposite meanings in Python and Rust.
  Given an ML-DSA-87 Multikey or `did:key` they raised `CryptoError`
  and now return the key. Code that relied on that refusal to be sure
  it held an ECDSA key must call `decode_ecdsa_multikey` or
  `decode_ecdsa_did_key`, which refuse exactly what the earlier
  functions refused. For an ECDSA key nothing changes. Inside the
  library, the one place that must refuse (the check that a caller's
  `did:key` is the pen that owns a repo) reads through the ECDSA reader.

### Deprecated

- Four names in Python's `fastatp.crypto`: `encode_any_multikey`,
  `encode_any_did_key`, `decode_any_multikey` and `decode_any_did_key`.
  Each still works as it was released and now warns with a
  `DeprecationWarning`: use the same name without `any_`. None is removed
  in 0.4.

### Fixed

- In Python, the records a `PeerApp` learns by recovering reach their
  handlers. When a follower fell behind (a gap between commits, a
  producer's error, or a `"recover"` answer from a handler) it fetched
  the producer's whole repo and adopted it, and no handler was called
  for the records that came that way: only a recovery that followed a
  `#sync` delivered them. Now every recovery does, as the Rust `PeerApp`
  does: each record the copy did not hold is queued for its handler,
  once, in the order of its path. A handler registered with
  `ordered=True` is called in that order; others run concurrently, as
  they do for any record. A handler that missed records in a gap
  is now handed them. They go through the same bounded queue as any
  record, so one that finds it full is dropped and reported to
  `on_dropped`: this is not a promise of at-least-once delivery.
  One case to know: a follower that holds nothing and follows a
  producer that already has records sees its first commit as a gap, so
  the handlers now receive every record that repo holds, not only the
  ones written from then on. That too is what the Rust `PeerApp` does.
- In Python, a follow outlives a producer that goes away and comes
  back. `WebSocketFrameSource` ended the stream, and so the follow, on
  any close the `websockets` library calls clean: a normal closure
  (code 1000), going away (1001, which a server shutting down or
  restarting sends) and a close with no code. Now only a normal closure
  ends it, and the other two are reconnected to with the usual backoff,
  as the Rust source does. `on_follow_ended` is told `"closed"` only
  for a normal closure.
- A follower that holds nothing and joins a producer that already has
  records now sees the first commit as a commit gap (`CommitGap`, the
  `"commit-gap"` refusal), which a `PeerApp` closes by fetching the
  repo. It used to be refused as a bad event, and so was every commit
  after it, so a `follow` at the live tail of a repo with records heard
  nothing. Following from the producer's first write is unchanged.
- A `did:web` whose host or path, once percent-decoded, holds a
  character that changes where its URL leads (`@`, `/`, `?`, `#`, a
  backslash, a space, a port that is not a number) is refused with
  `DIDNotFound` before anything is fetched. `did:web:a.example%3A%40b.example`
  used to become a URL for `b.example`.
- `Cache-Control` directives are read in any case: `No-Store` is honoured
  and `Max-Age=60` is a max-age.
- A continuity twin is checked against the served signing key as a key,
  not as text, so one key written as a Multikey and as a 2019-style key
  is one key.
- A batch that writes one path more than once (`apply_writes` with a
  delete and a create of the same record, or two updates) announced one
  op per write, which a follower could not verify: a commit is checked
  by inverting its ops against the tree, where a path changes once. The
  commit now announces each path's net change (a replacement is one
  update; a create the same batch deletes again is nothing), and the
  records the batch replaced on the way are no longer left in the store.
  The repo's contents were always right; only the announcement was not.
- Rotating a `did:web` onto a signing key of the other curve left the
  old curve recorded in the `state_dir`, and the next load refused it as
  inconsistent. The record now follows the pen, and a load recovers a
  `state_dir` an earlier release left that way, or that a crash left
  between writing the key and recording its curve.
- A `did:key` identity whose `signing.key` is not the key its DID names
  (a damaged or replaced file) is refused on load with `IdentityError`,
  not loaded to sign commits its name cannot verify.

## [0.4.4] - 2026-12-06

### Added

- Handlers: a builder can take over two decisions the library used to
  make alone (ADR 0006). Each is registered for one thing by name, and
  with none registered every decision is what it was.
  - `@app.on_refusal(kind)` on `PeerApp` decides what happens when a
    followed peer's event is refused. The kinds are `"commit-gap"`,
    `"malformed-tree"`, `"bad-signature"`, `"deprecated-key"`,
    `"unresolved"` and `"bad-event"`; the answers are `"recover"`, `"unfollow"` and
    `"ignore"`. No answer accepts the event, and the library never
    unfollows on its own.
  - `@app.on_deprecated_key("commit")` on `PeerApp` and
    `@gate.on_deprecated_key("knock")` on `BrowserGate` decide whether a
    key of a deprecated type is admitted: `True` or `False`. It is
    admitted by default, since it is still a valid key. Nothing is
    deprecated today.
  - A key of a deprecated type is logged through the `fastatp.hooks`
    logger each time it is seen, handler or not. The library remembers
    none of them, so counting them is up to the operator. Python hides a
    library's `DeprecationWarning` by default, so a running server
    showed nothing.
  - `fastatp.hooks` holds the `Refusal` and `DeprecatedKey` values a
    handler receives.
- Three exceptions under `RepoError`, so a refusal can be told apart:
  `MalformedTree` (a `#sync` whose tree cannot be read),
  `CommitSignatureInvalid` (a followed peer's commit does not verify, or
  is for another DID) and `DeprecatedKeyRefused` (raised only when a
  handler refuses). The first two were a plain `RepoError` before; code
  that catches `RepoError` is unaffected.

### Changed
- The Lexicon string formats (`did`, `handle`, `at-identifier`, `nsid`,
  `tid`, `record-key`, `uri`, `at-uri`, `cid`, `datetime`, `language`) and
  the grapheme count behind `MaxGraphemes` and `MinGraphemes` are checked
  by the Rust core. The palette types, the `validate_*` functions, their
  `ValueError` messages and the Lexicon JSON a model exports are the same.
  The `regex` package is no longer a dependency, so nothing but `cffi` is
  left to compile on 32-bit ARM.
- Whether a capability, a delegation or an attestation has expired, which
  record speaks for a subject when there are several, and the walk down a
  delegation chain are decided by the Rust core. `fastatp.authz` reads the
  repos and parses the records as before, and its functions, models and
  answers are the same.
- Firehose frames are read and written, and `RepoMirror` checks a `#commit`
  (by induction and by operation inversion), a `#sync` and a checkpoint, in
  the Rust core. The mirror's state, the websocket and DID resolution stay
  in Python, and `fastatp.repo.sync` keeps its functions and the bytes it
  writes, and raises what it raised for anything a producer can send. For
  an event built by hand with a field of the wrong type, the message is
  worded differently, and `verify_commit_inversion` called on its own may
  raise `RepoError` or `TypeError` where Python's own error surfaced.
- The decisions inside `PeerApp` and `PeerServer` are made by the Rust
  core: which record a proof witnesses (`Peer.verify`), the challenge a
  browser pen signs and whether its answer is good (`BrowserGate`), who
  owns a hosted repo, who the doorman admits, and where a subscriber's
  stream starts for its cursor. Sockets, the clock, storage, handlers and
  the decorator API stay in Python and behave as before.

- The list of deprecated key types lives in the Rust core alone.
  `fastatp.crypto` kept its own copy beside the core's; it now asks the
  core, so a Rust peer and a Python one give the same answer. The list is
  empty, as before.

### Fixed
- A string format no longer accepts a value with a newline after it.
  `validate_did("did:web:example.com\n")` passed, and so did the same
  for the other formats (`cid` and `language` among them), all but `tid`
  and `at-uri`, because the pattern's `$` also matches before a final
  newline. No format allows one.
- A `datetime` takes ASCII digits only. Digits from other scripts (`２`,
  `٣`) passed the syntax check, which RFC 3339 does not allow.
- Graphemes are counted by Unicode 17's rules (UAX #29). The count was one
  short for a virama followed by a consonant with no consonant before it,
  which the rules split in two, so `MaxGraphemes` let such a string run one
  over.
- A knock by a pen whose key type is deprecated warns, like every other
  use of such a key. `BrowserGate` stopped passing the knock's signature
  through `fastatp.crypto` when its check moved into the Rust core, so the
  `DeprecationWarning` would not have fired there once an algorithm is
  retired. A knock is the first a host sees of a pen's key, and for a
  browser that only reads it is the only time. The knock is still
  resolved; nothing is deprecated today, so nothing warns today.
- A did:plc legacy `create` operation is a genesis and nothing else.
  `verify_audit_log` accepted one later in a log when a rotation key of
  the operation before it had signed it; the directory never does, since
  its schema gives `create` a null `prev`. It is now `DIDDocumentInvalid`
  (`entry N is a legacy create operation after the genesis`).
- A did:plc operation must fit the directory's schema for its type: every
  listed field there, in its shape, and no other field. The directory's
  schemas are strict, so it never admits an operation that does not, but
  `verify_audit_log` read the fields it knew and ignored the rest. A log
  from some other source could carry a validly signed operation with an
  extra field, a service with more than a `type` and an `endpoint`, a
  tombstone with more than a `prev`, or a rotation key that is not a
  string, and verify here while a reference
  verifier refused it. It is now `DIDDocumentInvalid`
  (`entry N operation has an unknown field 'x'`). A head operation with a
  malformed service was already refused; its message is now
  `has a malformed 'services' field`.
- A `#sync` event whose tree holds a malformed node is refused.
  `RepoMirror.apply_sync` set `resync_target` for any tree it could not
  read, so a follower fetched the whole repo only to refuse the same bytes
  there. A node that is present and wrong hashes to the CID the signed
  commit leads to: its signer vouched for it, and a fetch cannot change
  it. It now raises `RepoError` and sets nothing. A tree with a block left
  out, as in the commit-only `#sync` the spec describes, still sets
  `resync_target` when it names a state the mirror does not hold.
- A firehose frame is an event only when its `op` is the integer 1. A
  header with `op` set to CBOR `true` was read as one, because Python's
  `True == 1`; it is now refused like any other unknown op.
- `BrowserGate` refuses a knock whose `pen` is not a decodable `did:key`.
  It raised `CryptoError` out of the caller resolver, where every failed
  knock is meant to be the same silent refusal.
- An `expires_at` that is not an atproto datetime has expired. `is_expired`
  read any ISO 8601 form Python's `datetime.fromisoformat` takes (a date
  alone, no separators), and raised `TypeError` for one without a zone.
  Validation refuses all of these, so only a model built around validation
  could hold one; it now fails closed like any other unreadable expiry.

## [0.4.3] - 2026-12-05

### Changed
- Signing, verification, signature normalization, and Multikey and
  `did:key` encoding and decoding in `fastatp.crypto` run in the Rust core
  (RustCrypto). Keys are still `cryptography` key objects, the functions
  and `CryptoError` are the same, and a hardware `Signer` works as before.
  Signing is now deterministic: the same key and message (and, for
  ML-DSA-87, the same context) always give the same signature (RFC 6979
  for ECDSA, the deterministic variant of FIPS 204 for ML-DSA-87), where
  `cryptography` drew fresh randomness each time. A signature made either
  way verifies with either implementation, through the same function as
  before (`verify_signature` for ECDSA, `verify_any` for any algorithm).
  Some error messages are worded differently, including those from the
  Multikey decoders.
- The Merkle Search Tree (`fastatp.repo.mst`) and the checks that make a
  block a commit (`fastatp.repo.commit`) run in the Rust core. `MST`,
  `Commit`, their methods, `RepoError` and its messages are the same, and
  `Repo` works as before. Blocks stay in your Python `BlockStore`: the
  tree reads them through `get` and writes them through `put`, as it
  always has, and the core never touches storage. Building a tree is about
  three times faster; reading one takes about as long as before.
- Continuity chains (`fastatp.did.continuity`) and did:plc audit logs
  (`verify_audit_log` in `fastatp.did.plc`) are checked by the Rust core:
  the rotation key hash, the slug, the bytes a page signs, what makes a
  chain hold together, and the replay of a directory's log. `DIDDocument`
  is the same Pydantic model, `ContinuityChain` and the resolvers are the
  same classes with the same errors, and resolvers still do the fetching;
  the core is handed what they fetched. A rotation key still signs in
  Python and is never handed to the core whole: the core checks the page
  and says which bytes to sign.

### Fixed
- A crafted tree can no longer make a read run without end. The reads
  that walk a whole tree (`load`, `load_partial`, `flatten_frontier` and
  `invert_changes`) refuse one whose keys are not in ascending order,
  which includes one that links the same node from two places, with
  `RepoError` (`MST keys are out of order in node ...`); reading every
  path of such a tree could take 2^depth steps. Those reads and the ones
  that follow a single path (`get`, `prove_path`, `covering_proof`) refuse
  a tree nested deeper than any key can sit with `RepoError` (`MST is
  deeper than any key can sit`), where a long chain of empty nodes used to
  end in `RecursionError`. `node_cids` visits each node once and needs
  neither check. A valid tree is read exactly as before.
- A continuity genesis must be exactly the document its slug certifies.
  The slug is a hash of the document built from the domain, the signing
  key, the alias and the next rotation key hashes, and `verify()` rebuilt
  that document from those four alone: whoever served a
  chain that had not rotated yet could add a `service` entry (or change
  the `@context`, or the key's id) and it still verified. Such a genesis
  is now `DIDDocumentInvalid`. No twin id changes, and a genesis FastATP
  minted is unaffected: it never held anything else.
- A tree entry without its `t` field is a `RepoError` (`malformed MST
  entry`) wherever the node is read. It was a `KeyError` on some reads and
  went unnoticed on others; the repository spec makes `t` nullable, not
  optional.
- `verify_audit_log` refuses, with `DIDDocumentInvalid`, input it used to
  crash on: an operation with no `rotationKeys` (`KeyError`) or one that
  is not a list (`TypeError`), a rotation key that is not a string
  (`AttributeError`), a `sig` one character past a multiple of
  four (`binascii.Error`), a `verificationMethods` that is not an object
  (`TypeError`), and an entry holding something the data model has no
  place for, such as a float (`DataModelError`). The function's
  contract is one error type, and a caller now gets it.
- A `createdAt` in a did:plc audit log must be an RFC 3339 date-time with
  a zone, which is what the directory writes (`2024-01-01T00:00:00.000Z`).
  Other things Python's `datetime.fromisoformat` reads (a date alone, week
  dates, `20240101T000000Z`, a time with no zone) are refused as `bad
  createdAt timestamp`. A time with no zone could not be compared with one
  that has a zone at all. Times with digits past the microsecond are now
  compared to the nanosecond, where they were cut off at the microsecond;
  the directory writes milliseconds, so its logs are unaffected.
- A did:plc operation of no known type is refused wherever it sits in the
  log. One that a later recovery nullified used to pass unread.
- A continuity genesis whose alias is `did:web:` with no domain is refused,
  as a twin id with no domain already was.
- A did:plc with a newline after it is not a did:plc (`DIDNotFound`); the
  old pattern let one through.
- A continuity genesis whose alias is not a `did:web` is refused as a bad
  twin id, where it went on to fail the slug check with a domain cut out
  of the wrong string.
- `Commit.from_map` refuses a `version` that is not the integer 3. The
  float `3.0` used to pass, which no commit block can carry (the data
  model has no floats) but a hand-built map could.

## [0.4.2] - 2026-12-05

### Changed
- FastATP's Rust core now runs inside the Python package, starting with
  `fastatp.cid` (ADR 0005). `pip install fastatp` installs a ready-built
  wheel on Linux (glibc: x86_64, aarch64, armv7; musl: x86_64, aarch64),
  macOS (Apple silicon and Intel) and Windows (x86_64), for every
  supported Python, and nothing about the API changes. **On any other
  platform the install now builds from source and needs a Rust toolchain**,
  where it needed nothing before; open an issue for a wheel. Installing
  from a clone (`pip install -e .`) needs a Rust toolchain too.
- `CID` is the same class with the same methods and errors. Two messages
  differ: a CID string with a character outside its alphabet now says
  `invalid multibase payload: ...`, and a CID object can now be copied and
  pickled.
- The source archive on PyPI holds the package and the Rust it is built
  from. It no longer carries the tests and docs, which are in the
  repository.
- `fastatp.dagcbor`, `fastatp.repo.car` and the varint reader are served
  by the Rust core, with the same functions and exceptions. Encoding and
  decoding are 7 to 17 times faster than the pure Python they replace
  (`docs/COMPARISON-ATPROTO-SDK.md` §6). Some error messages are worded
  differently; the exception classes are the same.

### Fixed
- DAG-CBOR integers stop at 64 bits signed, as the atproto data model
  says. `encode` used to accept anything CBOR can carry (up to 2^64 - 1
  and down to -2^64) and `decode` used to return it, which the browser
  peer and other atproto implementations refuse. Both directions now raise
  `DataModelError` outside -2^63..2^63 - 1.
- `dagcbor.encode` and `dagcbor.decode` refuse a value that sits more
  than 128 arrays and maps down, with `DataModelError`: the limit
  `fastatp.datamodel` already had. Before, deep input from another peer
  ended in a `RecursionError`.
- A `$bytes` string given to `dagcbor.encode` may carry its base64
  padding, part of it or none, and never more than it needs, on every
  Python version. Python 3.11 and 3.12 used to let extra `=` through.
- `decode_car` refuses a header whose `version` is `true` rather than `1`,
  and a header length that runs past the end of the data. Both were
  accepted.
- The Rust core's CAR reader accepts a block of any codec that hashes to
  its CID, as the Python one always did, and no longer reads a declared
  length that does not fit the input (which could wrap on a 32-bit
  platform).

## [0.4.1] - 2026-12-04

### Added
- FastATP for Rust. The `fastatp` crate is the Rust front end, published
  to crates.io under the same version as the Python package
  (`cargo add fastatp`). It starts with the atproto wire format: CIDs,
  TIDs, canonical DAG-CBOR and CAR files. The rest of a peer arrives
  release by release (ADR 0005). `fastatp-core`, the protocol logic it is
  built on and the same code the browser peer runs, is published beside
  it. Applications should depend on `fastatp`: its API only grows within a
  minor version, while `fastatp-core`'s can change in any release.

### Fixed
- A release candidate's browser bundle reports the candidate's version.
  An rc build stamped its version into the Python package only, so the
  bundle's `VERSION` file said `0.4.0rc1` while the bundle's own
  `bundle_version()` said `0.4.0`. The rc is now stamped into the Rust
  crates too, and the bundle build fails if the two differ.

## [0.4.0] - 2026-12-04

### Breaking
- A did:web identity's continuity chain uses pre-rotation with single-use,
  post-quantum rotation keys (ADR 0004). A page no longer lists rotation
  public keys (`rotationKeys`). It lists `nextRotationKeyHashes`: the
  SHA-256 multihash of each public key allowed to sign the next page. A
  page after the genesis carries the `did:key` of the key that signed it
  (`rotationKey`), and that key's hash must be on the page before. A key
  that has signed is spent: it can never sign or be listed again. Chain
  signatures are made under the context `fastatp/continuity`. Commits and
  the served `did.json` are unchanged, and atproto readers see nothing
  different.
- Chains in the old format are refused: by `ContinuityChain.verify()`, the
  continuity resolver, the shelf intake, the Rust core and the browser
  bundle. The error says what to do: mint a new identity on 0.4.0 and move
  to it. There is no migration path.
- Rotation keys are ML-DSA-87 (FIPS 204), named by
  `crypto.ROTATION_ALGORITHM`. `Identity.rotation_private_key` is an
  ML-DSA-87 key, and its 32 bytes (`crypto.private_key_bytes`) are a seed.
- `Identity.bootstrap()` and `Identity.adopt_web()`: `rotation_public_keys=`
  is now `next_rotation_keys=`, and takes each key as a `did:key` or as its
  hash (`rotation_key_hash`), so only the hash reaches the box. Anything
  else is refused.
- `Identity.rotate(new_signing_key, rotation_private_key, *,
  next_rotation_keys)`: the next keys are required, the key passed in is
  spent, and a persisted `rotation.key` is deleted with a warning.
- `ContinuityChain.create()` and `build_genesis()` take a list of
  rotation-key hashes instead of `did:key`s; an entry of any other shape is
  refused, there, on `append()` and by `verify()`. `append()` takes the
  rotation key of any algorithm (`crypto.AnyPrivateKey`). `ChainPage` gains
  `rotation_key`. `build_did_document()` takes `next_rotation_key_hashes=`.
- Removed: `fastatp.did.document.rotation_public_keys()` and
  `verify_document_rotation()`, which checked the old format.
- Browser bundle: the paper secret is an ML-DSA-87 seed, so any 64 hex
  characters are a valid secret. `rotate_pen()` returns a `RotationBundle`
  (`chain_json`, `rotation_did`, `rotation_secret`) instead of the chain
  JSON, because the typed secret is spent and the next one must be shown.

### Added
- One place per language names the algorithms, marked `Replace here`:
  `crypto.SIGNING_ALGORITHM` (`"k256"`) and `crypto.ROTATION_ALGORITHM`
  (`"mldsa-87"`) in Python, and `SIGNING_ALGORITHM`, `ROTATION_ALGORITHM`
  and `DEPRECATED` in `fastatp-core`. Marking an algorithm deprecated makes
  loading, generating or verifying its keys raise a `DeprecationWarning`
  that names its successor and says to rotate (in Rust, callers ask
  `Algorithm::deprecated_successor`). Nothing is deprecated yet.
- ML-DSA-87 keys beside the ECDSA ones, for rotation keys:
  `crypto.AnyPrivateKey`/`AnyPublicKey`, `algorithm_of`, `generate_key`,
  `load_key`, `private_key_bytes`, `encode_any_did_key`/`decode_any_did_key`,
  `encode_any_multikey`/`decode_any_multikey`, `sign_any` and `verify_any`,
  with signatures under a context. Their `did:key` uses the registered
  `mldsa-87-pub` multicodec (`0x1212`). The ECDSA-only functions refuse an
  ML-DSA key. The Rust core mirrors them with the RustCrypto `ml-dsa`
  crate, and Python and Rust verify each other's keys and signatures.
- `fastatp.did.continuity`: `rotation_key_hash()`,
  `check_rotation_key_hash()`, `page_payload()`, `ROTATION_CONTEXT` and
  `ContinuityChain.spent_rotation_key_hashes()`.

### Docs
- ADR 0004: post-quantum rotation and swappable algorithms, including why
  commits and `did:key` pens stay ECDSA until atproto moves. ADR 0001's
  browser recovery is amended by it.
- `examples/hygiene/rotate.py` checks the typed rotation pen against the
  chain, then prints the next pen before rotating. The hygiene, Bluesky
  peer and hosted-peer guides describe single-use rotation pens.
- Essay: "The key nobody has seen: did:web rotation, lattices, and a lock
  you can swap".

## [0.3.2] - 2026-12-03

### Added
- Python 3.15 is supported: the test suite runs on it in CI, and the
  package lists it in its classifiers.

## [0.3.1] - 2026-11-29

### Changed
- Developing with an older uv than CI's is refused (`[tool.uv]
  required-version` in `pyproject.toml`), so a local `uv lock` can no
  longer rewrite `uv.lock` in another uv's format. `CONTRIBUTING.md` says
  to use the uv CI pins.

### Docs
- fastatp.com: `website/build.py` builds the site from the markdown
  already in the repo (the README, the philosophy, `docs/`, the decision
  records and every tutorial), read where it lives. Each of those pages
  has a markdown copy beside it, listed in `llms.txt`, and a link that
  leads nowhere fails the build. Merges to `main` publish it to GitHub Pages.
  It carries an API reference: a page for each name in `fastatp.__all__`,
  with its signature and docstring read from the source. The notes in
  `docs/` are its Resources, beside the first interactive explainer: how
  a repo's tree keeps its records in order while its shape changes.
  Every page can be searched from `/search/`, from an index built with
  the site. "Where FastATP stands" says what has been checked and by
  what, what has not, and the known limits; `llms.txt` leads with it, and
  `llms-full.txt` carries the core pages in one file.
- The second tutorial, `tutorials/CONDUCTOR_AND_ORCHESTRA.md`: the demo
  engine that plays the first guide, taken apart, then put to work. Bob
  checks one cue and its result from the two repos alone; the machines
  become members of an orchestra, each running `peer.py` unchanged plus a
  follow of the conductor's repo, and play a note, a scale, chords and the
  opening of Beethoven's "Ode to Joy". A task is a signed record in the
  asker's repo and its result a signed record in the worker's: a member
  that was offline when its part was written plays it when it comes back,
  and the show itself is read back from the conductor's repo. It teaches a
  record type built on another (`class Tone(Note)`) and numbers kept whole
  with their scale, since atproto records have no floats. CI plays it on
  every pull request beside the first guide.
- The demo engine gains what the guide needs, all under `tutorials/`, none
  of it in the package. A score can have the conductor commit a record for
  named machines and wait for their answers (`<!-- @demo commit alice bob
  -->` above a JSON record), with no names for a setting every machine
  reads, and a list of records is conducted one at a time, the next signed
  only once the last was answered and heard out. A guide names the program
  its machines run (`<!-- @demo peer orchestra.py -->`), and
  `tutorials/lab/lab.sh conductor <GUIDE>` and `lab.sh test <GUIDE>` read
  it. The conductor's page plays each member's note, from the member's own
  signed record, as it lands. In a guide with commits it also shows the
  conductor's own repo, every record as it is signed, and once records are
  what is happening, each machine's repo fills its panel, its records
  appearing as they land, while the terminals fold until the next command.
- The third tutorial, `tutorials/HOOT.md`: tool calling as signed records,
  set beside MCP and A2A. alice asks an agent for a ride once; the agent
  writes one request in its own repo, and two ride companies bid on it,
  each in its own repo, sealed from each other. A bank holds the money on
  alice's own signed allowance, Hoot checks the hold in the bank's repo
  before sending a car, the car drives by its own clock and signs a photo
  of the curb, and the bank pays. Then alice walks the whole chain back,
  checking every step's signature and hash (`custody.py`). Every agent
  composes its own privacy: which private repo each record goes in, and
  who may read it, let in and let go as the work goes. The lab gains six
  machines running five agent programs (`rider.py`, `concierge.py`,
  `bank.py`, `company.py` for both ride companies, `cab.py`), all under
  `tutorials/lab/`, none in the package, each `peer.py` unchanged plus one
  loop. CI plays it on every pull request.
- The demo engine gains what the third guide needs. A guide names its cast
  (`<!-- @demo machines ... -->`) and only those machines boot; a machine
  can run a program of its own (`<!-- @demo peer bank bank.py -->`); the lab
  gains concierge, bank, hoot, jitney and cab-17. Each machine can show its
  own private repos on the conductor's page: who is let into each, records
  landing as cards, each card naming the records it acts on, and checks
  marking each one verified or sealed. `<!-- @demo close code -->` puts a
  command's file away. A late tab replays only each machine's newest view,
  and a just-landed record no longer blinks out when the next view arrives.
- The fourth tutorial, `tutorials/GEESE.md`: a person reaching an app from
  a browser tab with no secret on the wire. You sign up to Geese, a small
  dating app, from your own browser: the pen is a non-extractable WebCrypto
  key made in the tab, and Geese keeps your repo and your DID's chain
  without ever holding it. You log in again by signing a one-time
  challenge, let a second device in with a delegation record in your repo,
  and take it out by deleting the record. The paper key, "keep me signed
  in", and the incentives a builder can compose from signed records are key
  concepts. The lab gains `geese.py`, Geese's host (`peer.py` unchanged
  plus a shelf, `/signup` and `/push-car`, adapted from
  `examples/hosted_peer/`), and the app under `tutorials/lab/geese/`; the
  lab image builds the browser peer from the tree. CI plays it on every
  pull request.
- The demo engine gains a machine's own web app on the conductor's page
  (`<!-- @demo app geese /app/ -->`), shown as this browser and as a second
  device, each with what it sent the app, field by field. The conductor
  relays the app's pages over the stage network, since Docker Desktop
  publishes only its ports to the browser. A paragraph with `<!-- @demo you
  app POST /signup -->` under it is the viewer's turn: the show waits until
  the app sends that request. Headless, `tutorials/tools/hands.py` takes
  the turns in Chrome, doing what the guide's `<!-- @demo do ... -->` lines
  say, and `lab.sh test` runs it beside the play.
- The README opens with what FastATP is and that it has no shared
  secrets. Its comparison with MCP and A2A is checked against their
  current specifications (MCP revision 2026-07-28, A2A 1.0.0), dated, and
  linked to those versions, and a new table sets FastATP beside its
  nearest neighbors: Urbit, UCAN, DIDComm, Nostr, SPIFFE, and Secure
  Scuttlebutt. It no longer says the `did:web` twin protects a reader on
  first contact: the twin protects a reader that already knows it.

## [0.3.0] - 2026-11-20

### Breaking
- Garbage collection is per commit and per repo: a commit or import
  deletes only the blocks it orphaned, never a sweep of the store, so a
  block store shared between repos or between processes loses nothing
  another head reaches. `collect_garbage()` is the sweep, for a store the
  repo has to itself; blocks a crash left staged are no longer collected by
  the next commit, only by the sweep.
- Firehose bookkeeping is awaited: `PeerServer.register`, `unregister` and
  `reap_expired`, `RepoHandle.emit_account`/`emit_identity`/`emit_sync`,
  `expire` and `unregister`, and `PrivateChannel.close`. Each frame's seq
  now comes from the repo's head store before the frame goes out, and a
  dropped repo announces its deactivation before its subscribers are cut.
  `PeerServer.create(peer, repo)` takes an existing repo as its second
  argument (`repo_store=` is keyword-only); `PeerServer(peer, repo)` still
  builds one, announced on its first emit or subscriber. An `Identity`
  keeps its head in `blocks.sqlite` instead of a `repo_head` file (an old
  file is folded in on first load).
- `Repo.import_car` is awaited (it advances the head through the head
  store), and `put_record`, `delete_record` and `apply_writes` may return
  `None`: a concurrent writer on a shared head store already made exactly
  that change, byte for byte, so there was nothing to commit.
- `PeerServer.register(repo, owner_pull=...)` requires a frozen repo. A
  repo served back to its own pen is one whose pen lives elsewhere, so a host
  holding a pen for it is refused at registration with a `ValueError`.
  Pushes land through `repo.import_car` as before.
- The repo write path is async, and a pen is a handle. `Repo.put_record`,
  `delete_record`, `apply_writes` and `recommit`, `PeerServer`/`RepoHandle`
  /`PrivateChannel` writes, `PeerApp.emit` and `publish_schemas`,
  `Peer.create_repo`, `Commit.create`, `Identity.bootstrap`/`adopt_web`/
  `rotate` are all awaited. A fresh repo is `await Repo.create(did,
  signing_key)`; `Repo(did, signing_key, head_cid=...)` reopens a stored
  head and signs nothing, and a `Repo(...)` with no head has no commit until
  its first write. `PeerServer(peer, repo)` takes the repo; `await
  PeerServer.create(peer)` makes a fresh one, and `await server.serve()`
  serves on a running loop where `run()` cannot. Every `signing_key=`
  argument that takes a private key (`Repo`, `Repo.create`, `Peer`,
  `Commit.create`, `Identity.adopt_web`) also accepts a `Signer`, so the
  same code runs with a key in memory or in a TPM; the repo and peer hold
  it as `.signer`. `build_did_document(signing_key=)` takes the public key
  as before: pass `signer.public_key`.
- The browser bundle's `BrowserPeer.sign_challenge(nonce)` is removed. The
  knock at a host is now one free function, `sign_challenge(key_pair, nonce,
  repo_did)`, which needs no repo loaded and names the repo the pen is
  asking for. The browser gate verifies the new labelled message
  (`fastatp-challenge-v1\n<repo DID>\n<nonce>`), so a 0.2 client's bare-nonce
  signature is refused by a 0.3 host.
- A gated repo a caller may not read is now answered exactly like a DID the
  server does not host: `RepoNotFound` (404) with the same body, on every
  single-repo sync route and the firehose, and the caller is resolved
  before the host is looked up so the two cases run the same checks (a
  knock for an unhosted DID still burns its nonce). Previously a refused
  gated read answered `NotAuthorized` (403), which told strangers which
  DIDs the server hosts. `listRepos` already hid them.

- **WireGuard overlay addresses are derived from keys, never assigned or
  published.** Every peer's address is `OVERLAY_PREFIX` (one fixed IPv6
  /64) plus 64 bits of SHA-256 over its WireGuard public key, so both ends
  of a tunnel agree with no address crossing the wire (the public key
  crosses it exactly as before). `Capability.wg_tunnel_ip`
  is removed; `build_wireguard_uri`, `build_wireguard_service`,
  `build_attestation`, `WireGuardReconciler.grant` and
  `PeerApp.open_private_channel` no longer take an address, and a `wg://`
  URI that still carries `ip=` is refused. The overlay is IPv6 only (the
  transport can be anything); `check_overlay_support` fails loudly with the
  sysctl to fix when a kernel has IPv6 disabled on the interface.

### Added
- Bring your own database, part three: `fastatp.Storage` is the one
  decision, anything with `blocks`, `heads` and `blobs`. `SqliteStorage`
  (the built-in: a directory, blocks and heads in one file) and
  `MemoryStorage` ship. `Repo.create`/`Repo.open`, `Peer.create_repo`,
  `PeerServer.create` and `Identity.bootstrap`/`adopt_web` take `storage=`;
  an `Identity` given one keeps its repo, head and seq there and creates no
  sqlite in its `state_dir`, which then holds only the identity's small
  files: `identity.json`, the chain for a `did:web`, `signing.key` when the
  pen is a software key, and `rotation.key` only with
  `persist_rotation_key=True`. `Identity.storage` is the bundle; `Identity.store`
  is its block store, as before. `docs/HOSTED-PEERS.md` "Bring your own
  database" sketches the Postgres adapters and the doorman's cache table.
- `TunnelIdentityResolver(lookup=...)`: a builder's cache in front of the
  doorman's walk. The lookup maps an overlay address to `(DID, granting
  repo)` from the builder's own store, sync or async; a hit is used only
  after the doorman confirms the named repo still holds a live capability
  for that DID whose key derives that address, and a miss or a failed
  confirmation falls back to the walk over every hosted repo, which stays
  the behaviour with no lookup. The cache is for speed, never authority: a
  stale or wrong entry costs a lookup and cannot admit.
- Bring your own database, part two: the firehose seq lives in the head
  store. A commit's seq is the one its swap assigned (`CommitEvent.seq`);
  every other frame takes the next through the same swap
  (`Repo.advance_seq`), so with a durable store a restarted peer resumes
  where its last delivered frame left off and followers' cursors keep
  working instead of hitting `FutureCursor`. The genesis commit is seq 0,
  the start of the stream, so a cursor of 0 misses nothing. An `Identity`
  on a `state_dir` gets this with no new argument: its head and seq are in
  the same sqlite file as its blocks.
- Bring your own database, part one: `fastatp.repo.head.HeadStore`, the
  per-repo write lock as a compare-and-swap. `Repo.create(...,
  head_store=)` puts a repo's head and firehose seq in the app's store,
  `await Repo.open(did, signing_key, store, head_store)` loads it, and
  every commit and import writes its blocks first, then advances the head
  only if it is still the one it was built on. A commit that loses the swap
  reloads the new head and retries the write on it (bounded); contention
  beyond that is `HeadMoved`, carrying the current head. An import that
  loses it reloads and raises `HeadMoved` at once, since whether an older
  checkpoint still applies is the caller's call. `MemoryHeadStore` (the default,
  today's behaviour) and `SqliteHeadStore` ship; `CommitEvent.seq` is the
  seq the swap assigned.
- The signer seam: `fastatp.Signer` (a `public_key` and `async sign`) is
  what an app implements to sign with a key the process cannot hold (a TPM,
  an HSM, a secure element, a YubiKey); `fastatp.SoftwareSigner` is the
  in-memory implementation every bare `PrivateKey` is wrapped in.
  `crypto.normalize_signature` turns a device's DER or raw `r||s`, low-S or
  not, into compact low-S in one place; `crypto.sign_with` signs,
  normalizes and verifies against the signer's own key before anything is
  committed, so a misbehaving device fails at the write with the repo
  unchanged. `Identity.bootstrap(..., signer=)`, `adopt_web(domain, signer,
  ...)` and `rotate(signer, ...)` put a durable identity's pen in hardware:
  its state directory records only the public key, the signer is required
  again on every load and checked against it, and `Identity.signer` is what
  the identity signs with (`signing_key` is the software key when there is
  one, else `None`). The package ships no adapter; `docs/HOSTED-PEERS.md`
  "Hardware-held pens" sketches one.
- `RepoHandle.emit_sync()` announces a hosted repo's current head as a
  `#sync` event, for a host whose repo took a push through `import_car`
  (which commits nothing and so emits nothing by itself). The hosted-peer
  example calls it after every landed push.
- Frozen repos: `Repo(did, None, store=..., head_cid=...)` reopens a repo
  with no pen on this host. It serves `getRepo` and the firehose exactly as
  before, publicly or to live capability holders, refuses every commit with
  a clear error, and still takes pushes through `import_car`, which for a
  frozen repo requires `verify_key` (a host with no pen has no other way to
  know the bytes are the owner's). `Repo.frozen`
  says which it is, and a `PeerServer` no longer needs its peer to carry a
  pen, only a DID.
- Browser bundle: `generate_pen()`, `pen_did(key_pair)`,
  `BrowserPeer.create(did, key_pair)`, `BrowserPeer.restore(car, key_pair,
  verify?)` and `sign_challenge(key_pair, nonce, repo_did)`. Pens cross the
  boundary as non-extractable WebCrypto handles only; every entry point
  refuses an extractable one.
- Browser bundle: `connection_zero(domain, key_pair?)` takes the pen to sign
  up with (the one `generate_pen()` minted and the app stored), so the first
  device's pen can be kept; omitted, it mints one as before.
  `rotation_did_from_secret(hex)` derives the rotation `did:key` from the
  paper secret for a typed-back check, entirely on the page.
- Browser bundle: `rotate_pen(chain_json, secret_hex, key_pair)`, recovery
  on the page: the paper secret signs a new chain page naming a new pen,
  returned as the longer chain for the app to POST to the shelf. A wrong
  secret, an extractable pen or a chain that does not verify is refused
  before the chain page is signed, and every buffer the bindings hold the
  secret in is wiped on every exit path (the hex is decoded into a fixed
  buffer, so a malformed input leaves nothing behind either).
- `Repo.import_car(..., newer_than=rev)` refuses a checkpoint whose head rev
  is not strictly newer, raising `StaleCheckpoint` before any state changes,
  so a router re-hosting pushed CARs can refuse a replay in the one parse
  that verifies it. The hosted-peer example uses it.
- `fastatp.server.browser_gate.challenge_message(repo_did, nonce)`, the
  bytes a pen signs; the Rust core builds the identical bytes.
- `PeerServer.register(repo, owner_pull=...)`: a host serves a gated repo
  to the pen that writes it, with no capability record. Off by default.
  `True` admits the `did:key` whose key verifies the head commit; an
  `OwnerRule` callable names the current pen when the host knows it (its
  chain head), so a freshly rotated pen pulls before it has pushed.
  Owner pull decides who reads; a frozen (penless) hosted repo is required
  for it (see Breaking).
- `ResolvedCaller(did, proof)`: a `CallerResolver` may now say how it knows
  who is asking (`"signature"`, or `"repo:<did>"` for a tunnel binding or
  delegation chain rooted in that repo). A bare DID still works for the
  capability rule. Owner pull requires a proof that is a signature or this
  repo's own records, so a capability written in *another* hosted repo can
  never make its author the owner here. The tunnel resolver and the browser
  gate return scoped callers. `listRepos` resolves the caller once for the
  whole listing, so a browser knock (single-use) lists every gated repo the
  identity holds.
- The hosted-peer example (`examples/hosted_peer/`) runs the whole
  lifecycle: a kept pen signs up, reads its own repo back as its owner,
  enrolls devices that sync as the identity, severs one, then loses every
  device and recovers with the paper secret onto a new pen, which pulls,
  prunes and pushes while the old pen is refused. No `self` capability
  anywhere.

### Fixed
- A `did:web` grantee admitted through `WireGuardReconciler.grant` was
  programmed into the kernel but its capability record carried no key, so
  the doorman could not name it and refused every gated read (on 0.2.0 the
  record carried no `wg_tunnel_ip` either). `grant` now writes the key it
  resolved into the record for every grantee, the same record the
  getting-started tutorial writes by hand, and `reconcile` enforces the
  record without consulting any document again. A grantee that rotates its
  WireGuard key is a stranger until the grantor grants again, for `did:web`
  and `did:key` alike (before, a `did:web` grantee's new key was followed
  into the kernel on the next reconcile, which is a seat handed to whoever
  controls the domain). A record written by 0.2 for a `did:web` grantee
  carries no key: `reconcile` reports it as `failed` ("grant again") and
  admits nobody for it until the grantor does. A re-grant that supersedes
  a record carrying a different key removes that key from the interface in
  the same call, rather than leaving it admitted until the next reconcile,
  unless the key is pinned or another live grant still names it.
- A repo restored from a CAR, or reopened from a durable head, on a machine
  whose clock is behind that head no longer writes a lower rev: the clock
  observes the restored rev (Rust core `RevClock::observe`; Python
  `TidClock.observe`, called by `Repo.import_car` and the head load).

### Docs
- `docs/decisions/0001-browser-pen-seam.md`, the first public decision
  record: pens as handles, each device writes its own repo, one knock,
  owner pull (revising HOSTED-PEERS.md's "every device is an admitted
  subscriber"), recovery on the page, pens never imported, and "saving a
  pen is keep me signed in". HOSTED-PEERS.md's runtime shape and recovery
  ladder updated to match.
- `docs/decisions/0002-key-derived-overlay-addresses.md`: why an address is
  a function of a key, the rejected alternatives (a central allocator, host
  assignment, self-chosen addresses), and the limits (IPv6 overlay, key
  rotation moves the address, the doorman's walk at scale).
- The tutorials live in this repository now, under `tutorials/`, and run
  against the fastatp in the tree. The first guide,
  `tutorials/GETTING_STARTED.md`, is ported to the 0.3.0 API: three
  sovereign peers on a private LAN inside Docker, signed records, verified
  following, and a private channel behind a real WireGuard tunnel. A guide
  can be read and typed along with, watched in the browser as a show the
  demo engine plays on the three machines
  (`tutorials/lab/lab.sh conductor`), or played headless
  (`tutorials/lab/lab.sh test`). `tutorials/AGENTS.md` tells a coding
  agent how to run a guide itself and answer from what the machines did.
  Nothing under `tutorials/` ships in the wheel or the source archive.
- CI plays every tutorial end to end on every pull request, and a guide
  that does not play blocks the merge. The play fails when a command ends
  the wrong way (one meant to work fails, or one meant to be refused goes
  through) or does not print what the guide's listing shows, and the
  conductor's page is then checked in a headless Chrome. A pull request
  that adds a tutorial adds it to that job. `docs/TESTING.md` "In CI:
  every tutorial is played".
- The README opens with the logo, one sentence saying what FastATP is, and
  badges for the tests, the release on PyPI, the latest tag, the version
  on `main` and the supported Pythons; it gains a Tutorials section and a
  pointer for coding agents. `brand/` holds the logo files and the palette
  they are drawn from; it does not ship in the package either.
- `CONTRIBUTING.md` and `AGENTS.md` say what gates a merge: the
  deterministic test suite, tutorials included. Automated review is
  advisory, and every review thread is owed a reply and a resolve before a
  maintainer reads the pull request.

## [0.2.0] - 2026-11-05

### Breaking
- Python 3.11 or newer is required. Python 3.10 reached end of life in
  October 2026 and no longer receives security fixes, and current releases
  of some dependencies have dropped it.

### Security
- `cryptography` now requires 50.0 or newer (was 42). Older releases bundle
  an OpenSSL affected by the 9 June 2026 OpenSSL advisory
  (GHSA-537c-gmf6-5ccf) and carry four further cryptography advisories.
  FastATP only uses ECDSA signing and verification, which none of these
  touch, but the floor keeps installs off known-vulnerable versions.

### Conformance
- did:plc audit-log vectors re-vendored from `did-method-plc` at `29f1a70`
  (2026-10-27). Upstream only reformatted the JSON; every vector is
  unchanged. The atproto interop vectors are already at upstream HEAD
  (`056e574`).

### Release and supply chain
- Everything the CI and release pipelines download is pinned: actions by
  commit SHA, the Rust toolchain by `rust-toolchain.toml`, Python
  dependencies by `uv.lock`, and the wasm build tools (wasm-pack,
  wasm-bindgen, wasm-opt) and Bluesky's `goat` by version and SHA-256. The
  release build runs no third-party action, and its build backend comes
  from the lockfile.
- Dependency updates wait seven days after an upstream release before they
  are proposed (security updates excepted).
- Release candidates (`vX.Y.ZrcN`) are built from the same commit as the
  release they precede, and a development version can never be published.
- The versioning rule is stated in the README, the CHANGELOG and
  CONTRIBUTING: while FastATP is 0.x, a minor release may break and a patch
  release never does. Pin with `fastatp~=0.2.0`.

### Testing
- Every test now runs in CI, and a final `all tests ran` check fails a pull
  request if any test never passed in any job. This brought in Bluesky's
  `goat` firehose validator and the `atproto-sensorthings` reader as
  external checks, the root-mode WireGuard enforcement test, smoke runs of
  every example, and the full `com.atproto` lexicon corpus (96 schemas,
  vendored), which every lexicon round-trips and generates models for.
- The WireGuard tests pass private keys to `wg` over stdin instead of
  temporary files. Ubuntu 26.04's AppArmor profile for `wg` blocks reading
  key files outside `/etc/wireguard`; the library itself never passed `wg` a
  file and is unaffected.

### Rust core and browser bundle
- Moved to the RustCrypto 0.14 line: `k256` and `p256` 0.14, `ecdsa` 0.17,
  `sha2` 0.11. Signing and verification behave the same: low-S compact
  signatures, high-S rejected on both curves, and every cross-implementation
  vector passes unchanged.
- The Rust crates now declare a minimum supported Rust version of 1.88
  (required by `sha2` 0.11.1). This only matters if you build the Rust
  crates or the wasm bundle yourself; installing the Python package never
  needs Rust.

## [0.1.0] - 2026-10-28

First release.

### Identity
- `did:web` and `did:key` identities with DID document construction, Multikey
  encoding, and resolvers (`WebResolver`, `PLCResolver` for resolve-only
  `did:plc`, `ContinuityResolver`, and `chain`).
- ECDSA over secp256k1 and P-256 with low-S normalized compact signatures;
  high-S and DER signatures are rejected on verification.
- Self-certifying `did:web` continuity: a hash-anchored twin and a
  rotation-signed chain let an identity survive a lapsed or hijacked domain
  without a registry. Bring-your-own `did:web` documents are supported.
- `DIDServer` for hosting DID documents.

### Lexicon layer
- Define any atproto-conforming lexicon as a Pydantic model using a type
  palette (byte-length and grapheme constraints, `cid-link`, `bytes`, `blob`,
  `$type`-discriminated unions).
- `Lexicon.to_lexicon_json()` emits a valid `lexicon: 1` document; the schema
  bridge round-trips the full `com.atproto.*` corpus.

### Records and repositories
- Strict canonical DAG-CBOR codec and CIDv1, byte-identical to the interop
  vectors, which are vendored under `tests/vectors/`.
- `Repo`: a signed Merkle Search Tree of present state with per-commit
  garbage collection, CAR export and import, and `prove()` record proofs
  that verify with nothing but a DID resolver.
- Optional durable block storage on the standard library `sqlite3` module.
- Optional blob store.

### Peers and transport
- `Peer.verify()` for proof slices, with expected-signer binding, rotation-key
  rejection, and an authorization hook.
- `PeerServer`: a `com.atproto.sync.subscribeRepos`-shaped firehose over
  WebSocket with cursor resume, multi-repo routing by DID, and HTTP sync
  routes. `RepoMirror` verifies every commit against the producer's DID.
- `PeerApp`: route lexicons to handlers, emit signed replies, and reply on
  private one-shot channels (`PrivateChannel`, `Attestation`).

### Authorization
- Signed capability records decide who is allowed; a WireGuard peer set
  enforces it, and a reconciler keeps the two in lockstep with a bilateral
  kill switch.
- Browser admission gate and presence-based pen delegation for browser peers.

### Browser peer
- A WebAssembly build of the wire-format core (Rust) ships pre-built inside
  the package. Installing never needs a Rust toolchain.

[Unreleased]: https://github.com/jacoblapenna/fastatp/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/jacoblapenna/fastatp/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/jacoblapenna/fastatp/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/jacoblapenna/fastatp/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/jacoblapenna/fastatp/compare/v0.4.6...v0.5.0
[0.4.6]: https://github.com/jacoblapenna/fastatp/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/jacoblapenna/fastatp/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/jacoblapenna/fastatp/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/jacoblapenna/fastatp/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/jacoblapenna/fastatp/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/jacoblapenna/fastatp/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/jacoblapenna/fastatp/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/jacoblapenna/fastatp/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/jacoblapenna/fastatp/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/jacoblapenna/fastatp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jacoblapenna/fastatp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jacoblapenna/fastatp/releases/tag/v0.1.0
