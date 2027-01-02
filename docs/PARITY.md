# Python and Rust, name for name

FastATP is one library with two front ends. This table holds them
together: every public Python name, and the Rust name that does the same
job. It is the map for someone moving between the two, and
`tests/test_parity.py` fails when it goes stale: when a public Python name
is not in it, when a row names a Python name that is gone, and when a Rust
name in it does not exist in the `fastatp` crate. The Rust names are
checked where there is a Rust toolchain, which CI has.

What is a row: every name in `__all__` of `fastatp`, `fastatp.authz`,
`fastatp.hooks` and `fastatp.tpm`; each public method, property and field of a class among
them; and each parameter that has a default, since an option is a
feature. A member a class inherits is its base's row, once: `Capability`
is a `Lexicon`, and `to_json` is a row under `Lexicon`. Rust paths are written from the crate root, so `app::PeerApp` is
`fastatp::app::PeerApp`.

Names follow each language's conventions, so a row is not a rename
waiting to happen. A row is one of three kinds:

- **The Rust name.** Often a keyword argument in Python is a builder
  method in Rust, or a function where Python has a method.
- **none**, with the reason: an idiom one language has and the other does
  not need.
- **not yet**: Rust has no counterpart and should. No row says so as of
  0.4.6; one that appears is a gap to close.

Rust has names Python does not (`on_record`, `Hosting`, the `policy`
enums, the browser gate). They are not rows here: the table reads from
Python to Rust.


## Records and identity

| Python | Rust | Note |
| --- | --- | --- |
| `Attestation` | `authz::Attestation` |  |
| `Attestation.context_id` | `authz::Attestation::context_id` |  |
| `Attestation.endpoint` | `authz::Attestation::endpoint` |  |
| `Attestation.ephemeral_did` | `authz::Attestation::ephemeral_did` |  |
| `Attestation.expires_at` | `authz::Attestation::expires_at` |  |
| `Attestation.is_expired` | `authz::Attestation::is_expired` |  |
| `Attestation.is_expired(now=)` | `authz::Attestation::is_expired` | Rust always takes the time, in microseconds since the Unix epoch. |
| `Attestation.nsid` | `authz::ATTESTATION_COLLECTION` | The collection is a constant in Rust; a record type has no class attribute. |
| `Attestation.peer_info` | `authz::Attestation::peer` |  |
| `Attestation.wg_public_key` | `authz::Attestation::wg_public_key` |  |
| `DIDDocument` | `did::Document` | A typed view of what a resolver returns, a `dagcbor::Value`: the value is still what is served and signed. A document is built with `did::DocumentBuilder`. |
| `DIDDocument(alsoKnownAs=)` | `did::DocumentBuilder::also_known_as` | A document is built with `did::DocumentBuilder`. |
| `DIDDocument(verificationMethod=)` | `did::DocumentBuilder::new` | The builder takes the signing key and writes its verification method. |
| `DIDDocument(rotationKeys=)` | `did::DocumentBuilder::rotation_keys` |  |
| `DIDDocument(nextRotationKeyHashes=)` | `did::DocumentBuilder::next_rotation_key_hashes` |  |
| `DIDDocument.also_known_as` | `did::Document::also_known_as` | `did::Document::handle` reads the `at://` name in it. |
| `DIDDocument.context` | `did::Document::context` | Python fills a missing `@context` with the DID and Multikey contexts; Rust reads it as empty, as the document holds it. |
| `DIDDocument.from_json_dict` | `json::to_value`, `did::Document::from_value` | JSON becomes a `dagcbor::Value`, which `Document` reads. |
| `DIDDocument.get_verification_method` | `did::Document::signing_key` | The first method's key; `did::Document::verification_method` finds one by its id. |
| `DIDDocument.get_verification_method(kid=)` | `did::Document::verification_method` | Found by its id in full, by `#fragment` or by the bare fragment, as in Python; `None` when none matches, where Python raises. |
| `DIDDocument.id` | `did::Document::id` |  |
| `DIDDocument.next_rotation_key_hashes` | `did::Document::next_rotation_key_hashes` |  |
| `DIDDocument.rotation_keys` | `did::Document::rotation_keys` |  |
| `DIDDocument.service` | `did::Document::service` | A service whose endpoint is not a string is skipped; one whose id or type is not a string makes the document unreadable. `did::Document::pds_endpoint` reads where the repo is served. |
| `DIDDocument.to_json_dict` | `json::from_value` | The document is the `dagcbor::Value` a `Document` was read from. |
| `DIDDocument.verification_method` | `did::Document::verification_method` |  |
| `build_did_document` | `did::DocumentBuilder` | `DocumentBuilder::new(did, &key)`, the options as methods, then `build()`. A `did:web` identity's `Identity::document_builder` starts one from its own DID, key and twin. |
| `build_did_document(fragment=)` | `did::DocumentBuilder::fragment` |  |
| `build_did_document(also_known_as=)` | `did::DocumentBuilder::also_known_as` |  |
| `build_did_document(rotation_keys=)` | `did::DocumentBuilder::rotation_keys` |  |
| `build_did_document(next_rotation_key_hashes=)` | `did::DocumentBuilder::next_rotation_key_hashes` |  |
| `build_did_document(pds_endpoint=)` | `did::DocumentBuilder::pds_endpoint` |  |
| `build_did_document(extra_services=)` | `did::DocumentBuilder::service` | One call for each entry. |
| `Identity` | `identity::Identity` |  |
| `Identity.adopt_web` | `identity::IdentityBuilder::adopt_web` |  |
| `Identity.adopt_web(next_rotation_keys=)` | `identity::IdentityBuilder::next_rotation_keys` |  |
| `Identity.adopt_web(persist_rotation_key=)` | `identity::IdentityBuilder::persist_rotation_key` |  |
| `Identity.adopt_web(storage=)` | `identity::IdentityBuilder::storage` |  |
| `Identity.bootstrap` | `identity::IdentityBuilder::bootstrap`, `identity::Identity::builder` |  |
| `Identity.bootstrap(domain=)` | `identity::IdentityBuilder::domain` |  |
| `Identity.bootstrap(state_dir=)` | `identity::IdentityBuilder::state_dir` |  |
| `Identity.bootstrap(ephemeral_ok=)` | `identity::IdentityBuilder::ephemeral_ok` |  |
| `Identity.bootstrap(next_rotation_keys=)` | `identity::IdentityBuilder::next_rotation_keys` |  |
| `Identity.bootstrap(persist_rotation_key=)` | `identity::IdentityBuilder::persist_rotation_key` |  |
| `Identity.bootstrap(curve=)` | `identity::IdentityBuilder::curve` |  |
| `Identity.bootstrap(signer=)` | `identity::IdentityBuilder::signer` |  |
| `Identity.bootstrap(storage=)` | `identity::IdentityBuilder::storage` |  |
| `Identity.bootstrap(algorithm=)` | `identity::IdentityBuilder::algorithm` |  |
| `Identity.bootstrap(shelved=)` | `identity::IdentityBuilder::shelved` | Decides a mint only: a state directory that already holds an identity loads whatever is asked. A mint needs a domain: without one Python raises `IdentityError` and Rust returns `IdentityError::Missing`. Asking a shelved identity for its `did:web:<domain>` document is refused: Python raises `IdentityError`, Rust returns `IdentityError::Shelved`. |
| `Identity.shelve_to` | `identity::Identity::shelve_to` | With the `http` feature in Rust, which also has it as the free function `did::shelve_chain` for a chain held without its identity (Python's is `fastatp.did.continuity.ContinuityChain.shelve_to`). A `did:key` identity has no chain: Python raises `IdentityError`, Rust returns `did::ShelveError::NoChain`. A refusal is Python's `ShelfRefused` and Rust's `ShelveError::Refused`; a chain that reached no shelf's intake (nothing there, or an answer that is neither the intake's 201 nor a refusal naming itself) is `ShelfUnreachable` and `ShelveError::Failed`. |
| `Identity.shelve_to(timeout=)` | `identity::Identity::shelve_to` | Rust waits ten seconds. |
| `Identity.bootstrap(services=)` | `identity::IdentityBuilder::services` | Decides a mint only, as `shelved` does. A mint with no domain, or with `next_rotation_keys` (the rotation key is not here to sign the page), is refused: Python raises `IdentityError`, Rust returns `IdentityError::Missing`. A `did:web:<domain>` mint that is not shelved is refused: `IdentityError`, Rust `IdentityError::NotShelved`. |
| `Identity.name_services` | `identity::Identity::name_services` | A `did:key` is refused: Python raises `IdentityError`, Rust returns `IdentityError::NotDidWeb`. A `did:web:<domain>` identity that is not shelved is refused: `IdentityError`, Rust `IdentityError::NotShelved`. |
| `Identity.load` | `identity::IdentityBuilder::load`, `identity::Identity::builder` | An empty directory is refused: Python raises `IdentityError`, Rust returns `IdentityError::NoIdentity`. |
| `Identity.load(signer=)` | `identity::IdentityBuilder::signer` |  |
| `Identity.load(storage=)` | `identity::IdentityBuilder::storage` |  |
| `Identity.chain` | `identity::Identity::chain` |  |
| `Identity.create_server` | `identity::Identity::create_server` | The identity keeps the server it makes, so a rotation reaches it in both. Python's options go to `PeerServer`, which raises for one it refuses; in Rust a setup that can fail, such as `describe_server`, goes to `try_create_server_with`, and its error reaches the caller as `IdentityError::Server`. |
| `Identity.create_server(resolver=)` | `app::PeerApp::new` | Python's server carries the peer that verifies; Rust's resolver is the app's, given when a `PeerApp` is built on the server. |
| `Identity.create_server(accept_algorithms=)` | `app::PeerAppBuilder::accepting` | As for `resolver`: the app built on the server says what it accepts. |
| `Identity.curve` | `crypto::Signer::algorithm` | Asked of the identity's signer. |
| `Identity.did` | `identity::Identity::did` |  |
| `Identity.domain` | `identity::Identity::domain` |  |
| `Identity.import_repo_car` | `identity::Identity::import_repo_car` |  |
| `Identity.import_repo_car(verify=)` | `identity::Identity::import_repo_car` | Always given in Rust. |
| `Identity.peer` | none | Rust has no `Peer` object. A peer is its `Identity`, its `Repo` and a resolver, and checking a proof is the function `proof::verify`. |
| `Identity.peer(resolver=)` | none | Rust has no `Peer` object. A peer is its `Identity`, its `Repo` and a resolver, and checking a proof is the function `proof::verify`. |
| `Identity.peer(authorize=)` | none | Rust has no `Peer` object. A peer is its `Identity`, its `Repo` and a resolver, and checking a proof is the function `proof::verify`. |
| `Identity.peer(accept_algorithms=)` | none | Rust has no `Peer` object. A peer is its `Identity`, its `Repo` and a resolver, and checking a proof is the function `proof::verify`. |
| `Identity.pretty_document` | `identity::Identity::pretty_document` |  |
| `Identity.pretty_document(allow_tlds=)` | `did::DocumentBuilder::handle_policy` | On `Identity::document_builder`, given a `handle::HandlePolicy`. |
| `Identity.pretty_document(handle=)` | `did::DocumentBuilder::handle` | On `Identity::document_builder`. |
| `Identity.pretty_document(pds_endpoint=)` | `did::DocumentBuilder::pds_endpoint` |  |
| `Identity.repo` | `identity::Identity::repo`, `identity::Identity::repo_mut` |  |
| `Identity.recover` | `identity::IdentityBuilder::recover`, `identity::Identity::builder` | A directory with no identity, a `did:key`, or no next rotation key is refused: Python raises `IdentityError`, Rust returns `IdentityError::NoIdentity`, `NotDidWeb` or `NoRotationKeys`. A wrong or spent rotation key is refused by the chain: Python raises `DIDDocumentInvalid`, Rust returns `IdentityError::Continuity`. A state directory with no repo, or a repo the old pen did not sign, is refused: Python raises `IdentityError`, Rust returns `IdentityError::NoRepo` or `RepoUnverified`. |
| `Identity.recover(signer=)` | `identity::IdentityBuilder::signer` |  |
| `Identity.recover(algorithm=)` | `identity::IdentityBuilder::algorithm` |  |
| `Identity.recover(storage=)` | `identity::IdentityBuilder::storage` |  |
| `Identity.recover(empty_repo_ok=)` | `identity::IdentityBuilder::empty_repo_ok` |  |
| `Identity.rotate` | `identity::Identity::rotate` |  |
| `IdentityDocuments` | `server::Documents` | Python names it for what it holds; Rust's is also the in-memory `DidSource` and `ShelfStore` of a `DidServer`. |
| `IdentityDocuments.publish` | `server::Documents::publish` |  |
| `IdentityDocuments.publish(document=)` | `server::Documents::publish_with` |  |
| `IdentityDocuments.answer` | `server::DidSource::document`, `server::DidSource::chain`, `server::DidSource::handle` | Python answers the bytes served at a path; Rust answers each document as a value, and its `DidServer` writes the same bytes. |
| `IdentityDocuments.export` | `server::Documents::export` |  |
| `IdentityDocuments.serve` | `server::DidServer::handle` |  |
| `Identity.rotation_private_key` | `identity::Identity::take_rotation_private_key` | Taken once in Rust, so the key is not left in memory. |
| `Identity.signer` | `identity::Identity::signer` |  |
| `Identity.signing_key` | `identity::Identity::signer` | Rust has the signer alone; a software signer gives its key with `Signer::software_key`. |
| `Identity.state_dir` | `identity::Identity::state_dir` |  |
| `Identity.storage` | `identity::Identity::storage` |  |
| `Identity.store` | `identity::Identity::storage` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Identity.twin_document` | `identity::Identity::twin_document` |  |
| `Peer` | none | Rust has no `Peer` object. A peer is its `Identity`, its `Repo` and a resolver, and checking a proof is the function `proof::verify`. |
| `Peer(did=)` | none | Rust has no `Peer` object. A peer is its `Identity`, its `Repo` and a resolver, and checking a proof is the function `proof::verify`. |
| `Peer(signing_key=)` | none | Rust has no `Peer` object. A peer is its `Identity`, its `Repo` and a resolver, and checking a proof is the function `proof::verify`. |
| `Peer(resolver=)` | `resolver::Resolver` | Passed to `proof::verify`. |
| `Peer(authorize=)` | none | Who may send what is the handler's to decide, with the verified record in hand (ADR 0006); `app::PushPolicy` is asked for a pushed proof. |
| `Peer(accept_algorithms=)` | `proof::Expect::accepting` |  |
| `Peer.create_repo` | `repo::Repo::create` |  |
| `Peer.create_repo(store=)` | `repo::Repo::create` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Peer.create_repo(storage=)` | `repo::Repo::create` |  |
| `Peer.verify` | `proof::verify` |  |
| `Peer.verify(expected_signer=)` | `proof::Expect::signer` |  |
| `Peer.verify(path=)` | `proof::Expect::path` |  |
| `Peer.verify(context=)` | none | It is handed to `authorize`, which Rust does not have: see `Peer(authorize=)`. |
| `Peer.verify_absent` | `proof::verify_absent` | The path is an argument in both. Rust answers with the tree root as well (`VerifiedAbsence.data`), and with the algorithm of the key from `proof::verify_absent_detailed`; Python's answer always has the algorithm. |
| `Peer.verify_absent(expected_signer=)` | `proof::Expect::signer` |  |
| `Peer.verify_newest` | `proof::verify_newest` | Rust answers with the tree root as well (`VerifiedNewest.data`), and with the algorithm of the key from `proof::verify_newest_detailed`; Python's answer always has the algorithm. |
| `Peer.verify_newest(before=)` | `proof::verify_newest` | An argument in both. |
| `Peer.verify_newest(expected_signer=)` | `proof::Expect::signer` |  |
| `Peer.verify_newest(context=)` | none | See `Peer.verify(context=)`. |
| `Peer.verify_detailed` | `proof::verify_detailed` |  |
| `Peer.verify_detailed(expected_signer=)` | `proof::Expect::signer` |  |
| `Peer.verify_detailed(path=)` | `proof::Expect::path` |  |
| `Peer.verify_detailed(context=)` | none | See `Peer.verify(context=)`. |
| `Signer` | `crypto::HardwareSigner` | The protocol a key in hardware implements. |
| `Signer.public_key` | `crypto::HardwareSigner::public_key` |  |
| `Signer.sign` | `crypto::HardwareSigner::sign` |  |
| `SoftwareSigner` | `crypto::Signer::software`, `crypto::Signer::generate` | The same object as `Signer` in Rust: `Signer::software` and `Signer::hardware` make one. |
| `SoftwareSigner.public_key` | `crypto::Signer::public_key` |  |
| `SoftwareSigner.sign` | `crypto::Signer::sign` |  |

## Resolving

| Python | Rust | Note |
| --- | --- | --- |
| `DIDResolver` | `resolver::Resolver` |  |
| `ContinuityResolver` | `resolver::ContinuityResolver` | A self-certifying DID's document must be its chain's head, compared as served in both. |
| `ContinuityResolver(base=)` | `resolver::ContinuityResolver::new` | Always given in Rust. |
| `ContinuityResolver(strict=)` | `resolver::ContinuityResolver::strict` |  |
| `ContinuityResolver(chain_fetch=)` | `resolver::Fetch` | The HTTP client is whatever implements `resolver::Fetch`; `HttpFetch` is the built-in one. |
| `ContinuityResolver(timeout=)` | `resolver::HttpFetch::with_timeout` |  |
| `ContinuityResolver.aclose` | none | Passed on to the base resolver. Nothing to close in Rust: it is released when dropped. |
| `ContinuityResolver.invalidate` | `resolver::Resolver::invalidate` | Passed on to the base resolver. |
| `PLCResolver` | `resolver::PlcResolver` |  |
| `PLCResolver(directory=)` | `resolver::PlcResolver::new` | Always given in Rust: the crate names no directory. |
| `PLCResolver(verify=)` | `resolver::PlcResolver::verify` |  |
| `PLCResolver(timeout=)` | `resolver::HttpFetch::with_timeout` |  |
| `PLCResolver(cache_size=)` | `resolver::PlcResolver::cache_size` |  |
| `PLCResolver(cache_ttl=)` | `resolver::PlcResolver::cache_ttl` |  |
| `PLCResolver(client=)` | `resolver::Fetch` | The HTTP client is whatever implements `resolver::Fetch`; `HttpFetch` is the built-in one. |
| `PLCResolver.aclose` | none | Nothing to close: it is released when dropped. |
| `PLCResolver.invalidate` | `resolver::PlcResolver::invalidate` |  |
| `WebResolver` | `resolver::WebResolver` |  |
| `WebResolver(timeout=)` | `resolver::HttpFetch::with_timeout` |  |
| `WebResolver(cache_size=)` | `resolver::WebResolver::cache_size` |  |
| `WebResolver(client=)` | `resolver::Fetch` | The HTTP client is whatever implements `resolver::Fetch`; `HttpFetch` is the built-in one. |
| `WebResolver(host_policy=)` | `resolver::WebResolver::host_policy` |  |
| `WebResolver(max_cache_age=)` | `resolver::WebResolver::max_cache_age` |  |
| `WebResolver.aclose` | none | Nothing to close: it is released when dropped. |
| `WebResolver.invalidate` | `resolver::WebResolver::invalidate` |  |
| `default_resolver` | `resolver::default_resolver` | Python's is a module-level instance a peer with no resolver named uses; Rust always names a resolver, and this builds the same one. |
| `web_resolver` | `resolver::WebResolver::new` | A shared module-level instance in Python; Rust builds one over a `resolver::Fetch`, typically `WebResolver::new(HttpFetch::new()?)`. It checks no continuity chain. |
| `chain` | `resolver::chain` |  |
| `HandleResolver` | `handle::HandleResolver` |  |
| `HandleResolver(dns=)` | `handle::HandleResolver::dns` | Python asks the system's DNS (`fastatp.did.handle.system_txt`) unless given another lookup or `None`; Rust asks DNS only when given a `handle::TxtLookup`, and `handle::SystemDns` (the `http` feature) is the system's. |
| `HandleResolver(client=)` | `resolver::Fetch` | The HTTP client is whatever implements `resolver::Fetch`; `HttpFetch` is the built-in one. |
| `HandleResolver(timeout=)` | `resolver::HttpFetch::with_timeout` | Bounds the HTTPS request in both; a DNS lookup keeps to the system's resolver configuration. |
| `HandleResolver(allow_tlds=)` | `handle::HandleResolver::policy` | Rust takes a `handle::HandlePolicy` (`HandlePolicy::atproto().allow_tlds(["internal"])?`); Python takes the names. Either refuses a name that is not `internal`, `alt` or `local`: Python raises `ValueError`, Rust returns `NotAPrivateTld`. |
| `HandleResolver(host_policy=)` | `handle::HandleResolver::host_policy` |  |
| `HandleResolver.aclose` | none | Nothing to close: it is released when dropped. |
| `HandleResolver.lookup` | `handle::HandleResolver::lookup` |  |
| `HandleResolver.resolve` | `handle::HandleResolver::resolve` |  |
| `HandleResolver.handle_of` | `handle::HandleResolver::handle_of` |  |

## Repos and storage

| Python | Rust | Note |
| --- | --- | --- |
| `Repo` | `repo::Repo` |  |
| `Repo(store=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo(clock=)` | none | Rust mints a revision from the system clock and gives a test no way to replace it. |
| `Repo(head_cid=)` | `repo::Repo::open` | The head is read from the storage. |
| `Repo(head_store=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo(on_commit=)` | none | A write returns its `CommitEvent`, and a `PeerServer` announces it: nothing is called back. |
| `Repo(blobs=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo(storage=)` | `repo::Repo::open` |  |
| `Repo.add_blob` | `repo::Repo::add_blob` |  |
| `Repo.advance_seq` | `repo::Repo::advance_seq` |  |
| `Repo.allow_only` | `repo::Repo::allow_only` | What it refuses is `RecordTypeNotAllowed` in Python and `repo::RepoError::NotAllowed` in Rust. |
| `Repo.apply_writes` | `repo::Repo::apply_writes` |  |
| `Repo.blob_info` | `repo::Repo::blob_info` |  |
| `Repo.blob_refs` | `repo::Repo::blob_refs` |  |
| `Repo.collect_garbage` | `repo::Repo::collect_garbage` |  |
| `Repo.commit` | `repo::Repo::commit` |  |
| `Repo.commit_car` | `repo::Repo::commit_car` |  |
| `Repo.commit_cid` | `repo::Repo::commit_cid` |  |
| `Repo.collections` | `repo::Repo::collections` |  |
| `Repo.create` | `repo::Repo::create` |  |
| `Repo.create(store=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo.create(clock=)` | none | See `Repo(clock=)`. |
| `Repo.create(head_store=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo.create(on_commit=)` | none | See `Repo(on_commit=)`. |
| `Repo.create(blobs=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo.create(storage=)` | `repo::Repo::create` |  |
| `Repo.delete_record` | `repo::Repo::delete_record` |  |
| `Repo.export_car` | `repo::Repo::export_car` |  |
| `Repo.frozen` | `repo::Repo::frozen` |  |
| `Repo.gc_blobs` | `repo::Repo::gc_blobs` |  |
| `Repo.get_blob` | `repo::Repo::get_blob` |  |
| `Repo.get_record` | `repo::Repo::get_record` |  |
| `Repo.import_car` | `repo::Repo::import_car` |  |
| `Repo.import_car(verify_key=)` | `repo::Import::verify_key` |  |
| `Repo.import_car(gc=)` | `repo::Import::keep_orphans` | The same choice, asked the other way round. |
| `Repo.import_car(newer_than=)` | `repo::Import::newer_than` |  |
| `Repo.list_blobs` | `repo::Repo::list_blobs` |  |
| `Repo.list_records` | `repo::Repo::list_records` |  |
| `Repo.open` | `repo::Repo::open` |  |
| `Repo.open(store=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo.open(head_store=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo.open(clock=)` | none | See `Repo(clock=)`. |
| `Repo.open(on_commit=)` | none | See `Repo(on_commit=)`. |
| `Repo.open(blobs=)` | `storage::Storage::new` | Rust has one `Storage` (blocks, heads, blobs); the three stores are not passed apart. |
| `Repo.open(storage=)` | `repo::Repo::open` |  |
| `Repo.prove` | `repo::Repo::prove` |  |
| `Repo.prove_absent` | `repo::Repo::prove_absent` |  |
| `Repo.prove_newest` | `repo::Repo::prove_newest` |  |
| `Repo.prove_newest(before=)` | `repo::Repo::prove_newest` | Always given in Rust. |
| `Repo.put_record` | `repo::Repo::put_record` |  |
| `Repo.read_car` | `repo::Repo::from_car` | Rust gives the repo the CAR holds, frozen, not its parts. |
| `Repo.read_car(verify_key=)` | `repo::Repo::from_car` | Always given in Rust: a CAR is not read unverified. |
| `Repo.recommit` | `repo::Repo::recommit` |  |
| `Repo.record_count` | `repo::Repo::record_count` |  |
| `Repo.record_count(collection=)` | `repo::Repo::record_count` |  |
| `Repo.rev` | `repo::Repo::rev` |  |
| `Repo.root` | `repo::Repo::root` |  |
| `Repo.restart_seq` | `repo::Repo::restart_seq` |  |
| `Repo.seq` | `repo::Repo::seq` |  |
| `WriteOp` | `repo::WriteOp` |  |
| `WriteOp.action` | `repo::WriteOp::action` |  |
| `WriteOp.collection` | `repo::WriteOp::collection` |  |
| `WriteOp.path` | `repo::WriteOp::path` |  |
| `WriteOp.record` | `repo::WriteOp::record` |  |
| `WriteOp.rkey` | `repo::WriteOp::rkey` |  |
| `FollowStatus` | `mirror::FollowStatus` | Built from a saved rev and tree root with `mirror::FollowStatus::new`. |
| `FollowStatus.rev` | `mirror::FollowStatus::rev` |  |
| `FollowStatus.data` | `mirror::FollowStatus::data` |  |
| `FollowStatus.seq` | `mirror::FollowStatus::seq` |  |
| `FollowStatus.records` | `mirror::FollowStatus::records` |  |
| `RepoMirror` | `mirror::RepoMirror` |  |
| `RepoMirror(resolver=)` | `mirror::RepoMirror::new` | Always given in Rust. |
| `RepoMirror(accept_algorithms=)` | `mirror::RepoMirror::accepting` |  |
| `RepoMirror(newer_than=)` | `mirror::RepoMirror::newer_than` |  |
| `RepoMirror.apply_commit` | `mirror::RepoMirror::apply_commit` |  |
| `RepoMirror.apply_sync` | `mirror::RepoMirror::apply_sync` |  |
| `RepoMirror.export_car` | `mirror::RepoMirror::export_car` |  |
| `RepoMirror.get_record` | `mirror::RepoMirror::get_record` |  |
| `RepoMirror.handle_frame` | `mirror::RepoMirror::handle_frame` |  |
| `RepoMirror.list_records` | `mirror::RepoMirror::list_records` |  |
| `RepoMirror.load_checkpoint` | `mirror::RepoMirror::load_checkpoint` |  |
| `RepoMirror.prove` | `mirror::RepoMirror::prove` |  |
| `RepoMirror.prove_absent` | `mirror::RepoMirror::prove_absent` |  |
| `RepoMirror.prove_newest` | `mirror::RepoMirror::prove_newest` |  |
| `RepoMirror.prove_newest(before=)` | `mirror::RepoMirror::prove_newest` | Always given in Rust. |
| `RepoMirror.rev` | `mirror::RepoMirror::rev` |  |
| `RepoMirror.status` | `mirror::RepoMirror::status` |  |
| `RepoMirror.signing_keys` | `resolver::signing_key` | The key a resolved document signs with; the mirror resolves it at each verification. |
| `Storage` | `storage::Storage` |  |
| `Storage.blobs` | `storage::Storage::blobs` |  |
| `Storage.blocks` | `storage::Storage::blocks` |  |
| `Storage.heads` | `storage::Storage::heads` |  |
| `MemoryStorage` | `storage::Storage::memory` |  |
| `MemoryStorage(blobs=)` | `storage::Storage::memory_with_blobs` |  |
| `SqliteStorage` | `storage::Storage::sqlite` |  |
| `SqliteStorage.blobs` | `storage::Storage::blobs` |  |
| `SqliteStorage.close` | none | Nothing to close: it is released when dropped. |

## Lexicons

| Python | Rust | Note |
| --- | --- | --- |
| `Lexicon` | `lexicon::Lexicon` | A trait, made for a struct by `#[derive(Lexicon)]`. A Python record keeps the fields its class does not name; a Rust struct keeps them in a `#[lexicon(rest)]` field, and drops them without one. |
| `Lexicon.cid` | `cid::Cid::from_dag_cbor` | Of the encoded record: `dagcbor::encode(&record.to_value())`. |
| `Lexicon.from_json_dict` | `lexicon::Lexicon::from_value`, `json::to_value` | Both read a record as its lexicon does: no string for an integer, no null for a field that is not nullable. Building one in Python code still converts. |
| `Lexicon.nsid` | `lexicon::Lexicon::NSID` |  |
| `Lexicon.record_key` | `lexicon::Lexicon::lexicon_doc` | Written `#[lexicon(key = "...")]` on the struct, and read back in its document. |
| `Lexicon.to_dag_cbor` | `lexicon::Lexicon::to_value`, `dagcbor::encode` |  |
| `Lexicon.to_json` | `lexicon::Lexicon::to_value`, `json::from_value` |  |
| `Lexicon.to_json_dict` | `lexicon::Lexicon::to_value`, `json::from_value` |  |
| `Lexicon.to_lexicon_json` | `lexicon::Lexicon::lexicon_json` |  |
| `parse_record` | `lexicon::Lexicon::from_value`, `lexicon::Catalog::validate_record` | Rust keeps no global registry of record types: a record is read as the type the caller names, or checked against a catalog. |

## The peer server

| Python | Rust | Note |
| --- | --- | --- |
| `PeerServer` | `server::PeerServer` |  |
| `PeerServer(backfill_window=)` | `server::PeerServerBuilder::backfill_window` |  |
| `PeerServer(warn_on_proxy=)` | `server::PeerServer::on_refused_read` | Rust hands every refused read to the builder and logs no warning of its own. |
| `PeerServer(proxy_warn_threshold=)` | `server::PeerServer::on_refused_read` | See `warn_on_proxy=`. |
| `PeerServer(public=)` | `server::PeerServerBuilder::gated` | Rust's primary is public unless `gated()` is called; Python's unless `public=False`. |
| `PeerServer(describe_server=)` | `server::PeerServerBuilder::describe_server` | A DID that is not one is refused when given: Python raises `ValueError`, Rust returns `PeerServerError::NotADid`. |
| `PeerServer(identity_documents=)` | `server::PeerServerBuilder::identity_documents` |  |
| `PeerServer(unsigned_reads=)` | `server::PeerServerBuilder::unsigned_reads` |  |
| `PeerServer(pq_tunnel=)` | `server::PeerServerBuilder::pq_tunnel` |  |
| `PeerServer.apply_writes` | `server::RepoHandle::apply_writes` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.create` | `server::PeerServer::new`, `server::PeerServer::builder` |  |
| `PeerServer.create(repo=)` | `server::PeerServer::new` | Always given in Rust. |
| `PeerServer.create(repo_store=)` | none | Rust builds the server from a repo: `Repo::open` or `Repo::create` over a `Storage`, then `PeerServer::builder`. |
| `PeerServer.create(storage=)` | none | Rust builds the server from a repo: `Repo::open` or `Repo::create` over a `Storage`, then `PeerServer::builder`. |
| `PeerServer.create(backfill_window=)` | `server::PeerServerBuilder::backfill_window` |  |
| `PeerServer.delete_record` | `server::RepoHandle::delete_record` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.emit_account` | `server::RepoHandle::emit_account` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.emit_account(active=)` | `server::RepoHandle::emit_account` | Always given in Rust. |
| `PeerServer.emit_account(status=)` | `server::RepoHandle::emit_account` | Always given in Rust. |
| `PeerServer.emit_identity` | `server::RepoHandle::emit_identity` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.emit_identity(handle=)` | `server::RepoHandle::emit_identity` | Always given in Rust. |
| `PeerServer.emit_sync` | `server::RepoHandle::emit_sync` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.hosted_repo` | `server::PeerServer::hosted` | Rust gives the repo's handle; `RepoHandle::repo` reads it. |
| `PeerServer.hosts` | `server::PeerServer::hosts` |  |
| `PeerServer.identity_resolver` | `server::PeerServerBuilder::caller_resolver`, `server::PeerServerBuilder::tunnel_callers` | Each language's own name for the same thing: the object is a `CallerResolver` in both. Left unset, both name nobody and refuse every gated read; the tunnel doorman is asked for by name, `TunnelIdentityResolver()` in Python. Python takes it when the server is made and can change it on one that is running; Rust chooses it when the server is built. |
| `PeerServer.on_refused_read` | `server::PeerServer::on_refused_read` |  |
| `PeerServer.put_record` | `server::RepoHandle::put_record` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.reap_expired` | `server::PeerServer::reap_expired` |  |
| `PeerServer.reap_expired(now=)` | none | Rust reaps at the time it is asked; a test registers a repo whose time has passed. |
| `PeerServer.register` | `server::PeerServer::register` |  |
| `PeerServer.register(public=)` | `server::Hosting::public`, `server::Hosting::gated` |  |
| `PeerServer.register(owner_pull=)` | `server::Hosting::owner_pull` |  |
| `PeerServer.register(backfill_window=)` | `server::Hosting::backfill_window` |  |
| `PeerServer.register(ttl=)` | `server::Hosting::ttl` |  |
| `PeerServer.register(expires_at=)` | `server::Hosting::expires_at` |  |
| `PeerServer.register(pq_tunnel=)` | `server::Hosting::pq_tunnel` | A uvicorn you run yourself needs `fastatp.server.pq_tunnel.pq_tunnel_http`; Rust's `server::Serving` (with the `axum` feature) has it built in. |
| `PeerServer.repo` | `server::RepoHandle::repo` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.run` | `server::PeerServer::serve` | With the `axum` feature in Rust. Serves until it stops, on the application's runtime: the crate starts none. `router()` is the axum router for an application that serves it on its own stack. |
| `PeerServer.run(host=)` | `server::PeerServer::serve` | Host and port are one address, `"127.0.0.1:8001"`. |
| `PeerServer.run(port=)` | `server::PeerServer::serve` | See `run(host=)`. |
| `PeerServer.seq` | `server::RepoHandle::seq` | On the handle of the server's own repo, `PeerServer::primary()`. |
| `PeerServer.serve` | `server::PeerServer::serve`, `server::PeerServer::start` | With the `axum` feature in Rust. `start` serves in the background and says where (`server::Serving`). |
| `PeerServer.serve(host=)` | `server::PeerServer::serve` | Host and port are one address, `"127.0.0.1:8001"`. |
| `PeerServer.serve(port=)` | `server::PeerServer::serve` | See `serve(host=)`. |
| `PeerServer.unregister` | `server::PeerServer::unregister` |  |
| `RepoHandle` | `server::RepoHandle` |  |
| `RepoHandle.apply_writes` | `server::RepoHandle::apply_writes` |  |
| `RepoHandle.delete_record` | `server::RepoHandle::delete_record` |  |
| `RepoHandle.did` | `server::RepoHandle::did` |  |
| `RepoHandle.emit_account` | `server::RepoHandle::emit_account` |  |
| `RepoHandle.emit_account(active=)` | `server::RepoHandle::emit_account` | Always given in Rust. |
| `RepoHandle.emit_account(status=)` | `server::RepoHandle::emit_account` | Always given in Rust. |
| `RepoHandle.emit_identity` | `server::RepoHandle::emit_identity` |  |
| `RepoHandle.emit_identity(handle=)` | `server::RepoHandle::emit_identity` | Always given in Rust. |
| `RepoHandle.emit_sync` | `server::RepoHandle::emit_sync` |  |
| `RepoHandle.expires_at` | `server::RepoHandle::expires_at` |  |
| `RepoHandle.owner_pull` | `server::Hosting::owner_pull` | Chosen when the repo is registered; the Rust handle does not say it back. |
| `RepoHandle.pq_tunnel` | `server::RepoHandle::pq_tunnel` |  |
| `RepoHandle.public` | `server::RepoHandle::public` |  |
| `RepoHandle.put_record` | `server::RepoHandle::put_record` |  |
| `RepoHandle.repo` | `server::RepoHandle::repo`, `server::RepoHandle::repo_mut` |  |
| `RepoHandle.seq` | `server::RepoHandle::seq` |  |
| `RepoHandle.unregister` | `server::RepoHandle::unregister` |  |
| `TunnelIdentityResolver` | `server::PeerServerBuilder::tunnel_callers`, `server::PeerServer::tunnel_caller` | Python hands the object to the server; Rust asks the builder for it. |
| `TunnelIdentityResolver(server=)` | none | Rust's is chosen on the server's own builder, so it is never told which server. Python's is told by the server it is handed to; naming it here is for a resolver set on a server later. |
| `TunnelIdentityResolver(source_address=)` | `server::PeerServer::tunnel_caller` | Rust reads the address from the request it is given, so a resolver of the builder's own hands it a request with the address it means. |
| `TunnelIdentityResolver(lookup=)` | `server::PeerServerBuilder::tunnel_callers_with` |  |
| `DIDServer` | `server::DidServer` |  |
| `DIDServer(chain_resolver=)` | `server::DidSource::chain` | The source the server is built on answers for documents and chains both. |
| `DIDServer(shelf_store=)` | `server::DidServer::shelf` |  |
| `DIDServer(shelf_accept=)` | `server::ShelfStore::accept` |  |
| `DIDServer.run` | `server::DidServer::serve` | With the `axum` feature in Rust. Serves until it stops, on the application's runtime: the crate starts none. `router()` is the axum router for an application that serves it on its own stack. |
| `DIDServer.run(host=)` | `server::DidServer::serve` | Host and port are one address, `"127.0.0.1:8000"`. |
| `DIDServer.run(port=)` | `server::DidServer::serve` | See `run(host=)`. |
| `RepoIntake` | `server::RepoIntake` | The shelf it reads chains from is a `ChainResolver` in Python and a `DidSource` in Rust, as each `DIDServer` is built on. |
| `RepoIntake(accept=)` | `server::RepoIntake::accept` | A Python rule may be sync or async; a Rust closure `Fn(&Push) -> bool` is a rule, and a type of the caller's own that implements `server::AcceptPush` answers asynchronously. |
| `RepoIntake(storage=)` | `server::RepoIntake::storage` | A factory called once per DID: a Python callable `storage(did) -> Storage`, a Rust closure `Fn(&str) -> Result<Storage, StorageError>`. |
| `RepoIntake(state_dir=)` | `server::RepoIntake::state_dir` | Rust has it with the `sqlite` feature. |
| `RepoIntake(path=)` | `server::RepoIntake::path` |  |
| `RepoIntake(max_bytes=)` | `server::RepoIntake::max_bytes` | Python refuses `max_bytes` below 1 with a `ValueError`; a Rust builder method cannot fail, so Rust takes it as 1. |
| `RepoIntake(public=)` | `server::RepoIntake::public` |  |
| `RepoIntake(pq_tunnel=)` | `server::RepoIntake::pq_tunnel` |  |
| `RepoIntake.install` | `server::PeerServerBuilder::repo_intake` | Python hands the intake a server; Rust hands the builder the intake. |
| `RepoIntake.restore` | `server::RepoIntake::restore` | Rust names the server, which the Python intake already knows from `install`. |
| `Push` | `server::Push` |  |
| `Push.did` | `server::Push::did` |  |
| `Push.hosted` | `server::Push::hosted` |  |
| `Push.rev` | `server::Push::rev` |  |
| `Push.shelved` | `server::Push::shelved` |  |
| `Push.size` | `server::Push::size` |  |

## The peer app

| Python | Rust | Note |
| --- | --- | --- |
| `PeerApp` | `app::PeerApp` |  |
| `PeerApp(reconciler=)` | `app::PeerAppBuilder::wireguard`, `app::PeerApp::reconciler` | The Rust app is given the interface and makes its reconciler. |
| `PeerApp(resolver=)` | `app::PeerApp::new` | Always given in Rust. |
| `PeerApp(max_concurrency=)` | `app::PeerAppBuilder::max_concurrency` |  |
| `PeerApp(queue_size=)` | `app::PeerAppBuilder::queue_size` |  |
| `PeerApp(dedupe=)` | `app::PeerAppBuilder::dedupe` |  |
| `PeerApp(dedupe_limit=)` | `app::PeerAppBuilder::dedupe_limit` |  |
| `PeerApp(wg_interface=)` | `app::PeerAppBuilder::wireguard` | With no interface given, every private-channel call is refused before anything is made (opening one, replying on one, following one, a private call, asking for the interface's key): Python raises `EnforcementError`, Rust returns `AppError::NoWireGuard`. A reconciler's interface counts as given. |
| `PeerApp(channel_endpoint=)` | `app::PeerAppBuilder::channel_endpoint` |  |
| `PeerApp(accept_algorithms=)` | `app::PeerAppBuilder::accepting` |  |
| `PeerApp(plain_http_hosts=)` | `app::PeerAppBuilder::plain_http_hosts` |  |
| `PeerApp.aclose` | `app::PeerApp::close` |  |
| `PeerApp.admit` | `app::PeerApp::admit` |  |
| `PeerApp.attest` | `app::PeerApp::attest` |  |
| `PeerApp.attest(to=)` | `app::push_proof` | Rust signs the attestation with `attest` and pushes its proof as a second step; `Reply::to` does both for a private reply. |
| `PeerApp.call` | `app::PeerApp::call` |  |
| `PeerApp.call(correlation=)` | `app::Call::correlation` |  |
| `PeerApp.call(timeout=)` | `app::Call::timeout` |  |
| `PeerApp.call(firehose_url=)` | `app::PeerApp::call_url` |  |
| `PeerApp.call(source=)` | `app::PeerApp::call` |  |
| `PeerApp.call(collection=)` | `app::Call::collection` |  |
| `PeerApp.call(rkey=)` | `app::Call::rkey` |  |
| `PeerApp.call(private=)` | `app::PeerApp::call_private` |  |
| `PeerApp.call(self_attestation=)` | `app::PrivateCall::new` |  |
| `PeerApp.call(push_url=)` | `app::PrivateCall::push_to` |  |
| `PeerApp.call(channel_firehose_url=)` | `app::PeerApp::call_private_url` |  |
| `PeerApp.call(channel_source=)` | `app::PeerApp::call_private` |  |
| `PeerApp.emit` | `app::PeerApp::emit` |  |
| `PeerApp.enable_push_intake` | `app::PeerApp::enable_push_intake` |  |
| `PeerApp.enable_push_intake(policy=)` | `app::PeerApp::enable_push_intake_with` |  |
| `PeerApp.enable_push_intake(path=)` | `app::PeerApp::take_pushed` | A builder with a route of its own hands the body to `take_pushed`. |
| `PeerApp.evict` | `app::PeerApp::evict` |  |
| `PeerApp.evict(reason=)` | `authz::Reconciler::revoke` | `evict` gives no reason; the app's reconciler (`PeerApp::reconciler`) revokes with one. |
| `PeerApp.follow` | `app::PeerApp::follow` | Given neither `source` nor `firehose_url`, Python follows the producer from its DID alone, at its document's `#atproto_pds`; Rust names that `app::PeerApp::follow_resolved`, and answers `AppError::NoDocument` or `AppError::NoRepoHost` where Python raises the resolver's `DIDError` or `ValueError`. |
| `PeerApp.follow(source=)` | `app::PeerApp::follow` |  |
| `PeerApp.follow(firehose_url=)` | `app::PeerApp::follow_url` |  |
| `PeerApp.follow(served_at=)` | `source::WebSocketSource::at` |  |
| `PeerApp.follow(keep_trying=)` | `source::WebSocketSource::keep_trying` |  |
| `PeerApp.follow(start_cursor=)` | `source::WebSocketSource::start_cursor` | With no cursor and no saved copy, on a source that starts at the live tail, both fetch the repo before reading the stream: Python `FrameSource.starts_live`, Rust `source::FrameSource::starts_live`. |
| `PeerApp.follow(newer_than=)` | `app::PeerApp::follow_newer_than` |  |
| `PeerApp.follow(saved_copy=)` | `app::PeerApp::follow_saved_copy` | Python takes the status saved with the copy as `newer_than` and raises `RepoError` for a copy refused or not at it, and the resolver's `DIDError` when it cannot be checked yet; Rust takes it as `at` and answers `AppError::CopyRefused`, `AppError::CopyNotAt` or `AppError::CopyUnchecked`. |
| `PeerApp.follow_delegates` | `app::PeerApp::follow_delegates` | Python raises `RuntimeError` on a closed app; Rust returns `AppError::Closed`. |
| `PeerApp.follow_status` | `app::PeerApp::follow_status` |  |
| `PeerApp.follow_health` | `app::PeerApp::follow_health` | Python answers a `SourceHealth` (`state` as text); Rust a `source::Health` enum. |
| `PeerApp.follow_health_changed` | `app::PeerApp::follow_health_changed` | Both wait until the health is no longer the one given, answer None at once for a producer not followed or a source that keeps no health, and wake with closed when the follow ends. Python takes and answers a `SourceHealth`, Rust a `source::Health`. The source's own wait is Python `FrameSource.health_changed_from`, Rust `source::HealthWatch::changed_from`. |
| `PeerApp.follow_changed` | `app::PeerApp::follow_changed` | Both wait until the copy held is at another rev than the one given, answer with the rev held then, and answer None for a producer not followed and when the follow ends. |
| `PeerApp.speaks_for` | `app::PeerApp::speaks_for` |  |
| `PeerApp.mirror` | `app::PeerApp::mirror` | Python answers a read-only `MirrorView` at once; Rust awaits a `MirrorRead` that holds the next frame back while it is kept. |
| `PeerApp.follow_attested` | `app::PeerApp::follow_attested` |  |
| `PeerApp.follow_attested(firehose_url=)` | `app::PeerApp::follow_attested_url` |  |
| `PeerApp.follow_attested(source=)` | `app::PeerApp::follow_attested` |  |
| `PeerApp.follow_attested(start_cursor=)` | `source::WebSocketSource::start_cursor` | On a source of the builder's, given to `follow_attested`; `follow_attested_url` starts from the first event held. |
| `PeerApp.on` | `app::PeerApp::on`, `app::PeerApp::on_record` |  |
| `PeerApp.on(ordered=)` | `app::PeerApp::on_ordered`, `app::PeerApp::on_record_ordered` |  |
| `PeerApp.on(advertise=)` | `app::PeerApp::advertise` |  |
| `PeerApp.on_deprecated_key` | `app::PeerApp::on_deprecated_key` |  |
| `PeerApp.on_dropped` | `app::PeerApp::on_dropped` |  |
| `PeerApp.on_follow_ended` | `app::PeerApp::on_follow_ended` |  |
| `PeerApp.on_refusal` | `app::PeerApp::on_refusal` |  |
| `PeerApp.open_private_channel` | `app::PeerApp::open_private_channel` |  |
| `PeerApp.open_private_channel(issuer_wg_public_key=)` | `app::Channel::issuer_key` |  |
| `PeerApp.open_private_channel(endpoint_host=)` | `app::Channel::endpoint` |  |
| `PeerApp.open_private_channel(ttl=)` | `app::Channel::ttl` |  |
| `PeerApp.open_private_channel(pq_tunnel=)` | `app::Channel::pq_tunnel` |  |
| `PeerApp.publish_schemas` | `app::PeerApp::publish_schemas` |  |
| `PeerApp.reply_private` | `app::PeerApp::reply_private` |  |
| `PeerApp.reply_private(ttl=)` | `app::Reply::ttl` |  |
| `PeerApp.reply_private(to=)` | `app::Reply::to` |  |
| `PeerApp.reply_private(self_attestation_timeout=)` | `app::Reply::self_attestation_timeout` |  |
| `PeerApp.reply_private(pq_tunnel=)` | `app::Reply::pq_tunnel` |  |
| `PeerApp.unfollow` | `app::PeerApp::unfollow` |  |
| `PeerApp.wg_public_key` | `authz::WireGuardInterface::public_key` | The interface says its own key in both, so the app is never told it. |
| `Envelope` | `app::Envelope` |  |
| `Envelope.collection` | `app::Envelope::collection` |  |
| `Envelope.context_id` | `app::Envelope::context_id` |  |
| `Envelope.issuer_did` | `app::Envelope::issuer_did` |  |
| `Envelope.received_at` | `app::Envelope::received_at` |  |
| `Envelope.record` | `app::Envelope::record` |  |
| `Envelope.record_cid` | `app::Envelope::record_cid` |  |
| `Envelope.rev` | `app::Envelope::rev` |  |
| `Envelope.rkey` | `app::Envelope::rkey` |  |
| `PrivateChannel` | `app::PrivateChannel` |  |
| `PrivateChannel.close` | `app::PrivateChannel::close` |  |
| `PrivateChannel.did` | `app::PrivateChannel::did` |  |
| `PrivateChannel.endpoint_host` | `app::PrivateChannel::attestation` | Read from the attestation the channel makes. |
| `PrivateChannel.expires_at` | `app::PrivateChannel::expires_at` |  |
| `PrivateChannel.handle` | `app::PrivateChannel::handle` |  |
| `PrivateChannel.issuer_did` | `app::PrivateChannel::issuer_did` |  |
| `PrivateChannel.put_record` | `app::PrivateChannel::put_record` |  |
| `PrivateChannel.tunnel_ip` | `authz::overlay_address` | Of `PrivateChannel::wg_public_key`. |
| `PrivateChannel.wg_public_key` | `app::PrivateChannel::wg_public_key` |  |

## Errors

| Python | Rust | Note |
| --- | --- | --- |
| `FastATPError` | none | Rust has an error type for each module and no common parent; each is a `std::error::Error`. |
| `CryptoError` | `crypto::CryptoError` |  |
| `DIDDocumentInvalid` | `resolver::ResolveError::BadDocument` |  |
| `DIDNotFound` | `resolver::ResolveError::is_not_found` |  |
| `HandleError` | `handle::HandleError` |  |
| `HandleNotClaimed` | `handle::HandleError::is_not_claimed` |  |
| `HandleNotFound` | `handle::HandleError::is_not_found` |  |
| `HandleUnreachable` | `handle::HandleError::is_unreachable` |  |
| `DIDResolutionTimeout` | `resolver::ResolveError::Timeout` |  |
| `HeadMoved` | `repo::RepoError::HeadMoved` |  |
| `LexiconError` | `lexicon::LexiconError` |  |
| `LexiconExportError` | none | A struct with a field the Lexicon language cannot say does not compile, so there is nothing to raise. |
| `LexiconValidationError` | `lexicon::LexiconError` |  |
| `NotAuthorized` | none | Raised by `Peer(authorize=)`, which Rust does not have. |
| `RepoError` | `repo::RepoError` |  |
| `SignatureInvalid` | `proof::ProofError::SignatureInvalid` |  |
| `SignerMismatch` | `proof::VerifyError::SignerMismatch` |  |
| `UnknownLexicon` | none | Raised by the global registry `parse_record` reads, which Rust does not have. |
| `VerificationError` | `proof::VerifyError` |  |

## `fastatp.authz`

| Python | Rust | Note |
| --- | --- | --- |
| `authz.AUTH_NAMESPACE` | none | Rust names each collection under it: `CAPABILITY_COLLECTION`, `REVOCATION_COLLECTION`, `DELEGATION_COLLECTION`, `ATTESTATION_COLLECTION`. |
| `authz.Capability` | `authz::Capability` |  |
| `authz.Capability.expires_at` | `authz::Capability::expires_at` |  |
| `authz.Capability.is_expired` | `authz::Capability::is_expired` |  |
| `authz.Capability.is_expired(now=)` | `authz::Capability::is_expired` | Rust always takes the time, in microseconds since the Unix epoch. |
| `authz.Capability.note` | `authz::Capability::note` |  |
| `authz.Capability.nsid` | `server::CAPABILITY_COLLECTION` | The collection is a constant in Rust; a record type has no class attribute. |
| `authz.Capability.subject` | `authz::Capability::subject` |  |
| `authz.Capability.wg_public_key` | `authz::Capability::wg_public_key` |  |
| `authz.ChainLink` | `authz::ChainLink` |  |
| `authz.ChainLink.delegation` | `authz::ChainLink::delegation` |  |
| `authz.ChainLink.issuer` | `authz::ChainLink::issuer` |  |
| `authz.ChainLink.rkey` | `authz::ChainLink::rkey` |  |
| `authz.Delegation` | `authz::Delegation` |  |
| `authz.Delegation.expires_at` | `authz::Delegation::expires_at` | Rust's builder method of the same name sets it; Python takes it as a field. |
| `authz.Delegation.is_expired` | `authz::Delegation::is_expired` |  |
| `authz.Delegation.is_expired(now=)` | `authz::Delegation::is_expired` | Rust always takes the time, in microseconds since the Unix epoch. |
| `authz.Delegation.issuer` | `authz::Delegation::issuer` |  |
| `authz.Delegation.note` | `authz::Delegation::note` | Rust's builder method of the same name sets it; Python takes it as a field. |
| `authz.Delegation.nsid` | `authz::DELEGATION_COLLECTION` | The collection is a constant in Rust; a record type has no class attribute. |
| `authz.Delegation.scope` | `authz::Delegation::scope` |  |
| `authz.Delegation.served_at` | `authz::Delegation::served_at` | Rust's builder method of the same name sets it; Python takes it as a field. |
| `authz.Delegation.subject` | `authz::Delegation::subject` |  |
| `authz.MemoryWireGuardInterface` | `authz::MemoryWireGuard` |  |
| `authz.MemoryWireGuardInterface.add_peer` | `authz::MemoryWireGuard::add_peer` |  |
| `authz.MemoryWireGuardInterface.endpoints` | `authz::MemoryWireGuard::endpoints` |  |
| `authz.MemoryWireGuardInterface.peers` | `authz::MemoryWireGuard::peers` |  |
| `authz.MemoryWireGuardInterface.public_key` | `authz::MemoryWireGuard::public_key`, `authz::MemoryWireGuard::with_public_key` |  |
| `authz.MemoryWireGuardInterface.remove_peer` | `authz::MemoryWireGuard::remove_peer` |  |
| `authz.MemoryWireGuardInterface.set_endpoint` | `authz::MemoryWireGuard::set_endpoint` |  |
| `authz.OVERLAY_PREFIX` | `authz::OVERLAY_PREFIX` |  |
| `authz.ReconcileReport` | `authz::ReconcileReport` |  |
| `authz.ReconcileReport.added` | `authz::ReconcileReport::added` |  |
| `authz.ReconcileReport.changed` | `authz::ReconcileReport::changed` |  |
| `authz.ReconcileReport.expired` | `authz::ReconcileReport::expired` |  |
| `authz.ReconcileReport.failed` | `authz::ReconcileReport::failed` |  |
| `authz.ReconcileReport.kept` | `authz::ReconcileReport::kept` |  |
| `authz.ReconcileReport.removed` | `authz::ReconcileReport::removed` |  |
| `authz.RepoSource` | `authz::DelegationSource` | Python takes a function from a DID to its repo. Rust takes a trait that answers with the repo's live delegations, so a source need not hold a whole repo. |
| `authz.Revocation` | `authz::Revocation` |  |
| `authz.Revocation.capability_cid` | `authz::Revocation::capability_cid` |  |
| `authz.Revocation.capability_rkey` | `authz::Revocation::capability_rkey` |  |
| `authz.Revocation.nsid` | `authz::REVOCATION_COLLECTION` | The collection is a constant in Rust; a record type has no class attribute. |
| `authz.Revocation.reason` | `authz::Revocation::reason` |  |
| `authz.Revocation.revoked_at` | `authz::Revocation::revoked_at` |  |
| `authz.Revocation.subject` | `authz::Revocation::subject` |  |
| `authz.WIREGUARD_SERVICE_TYPE` | `authz::WIREGUARD_SERVICE_TYPE` |  |
| `authz.WgToolInterface` | `authz::WgTool` |  |
| `authz.WgToolInterface(run_command=)` | `authz::WgTool::with_runner` |  |
| `authz.WgToolInterface(check_overlay=)` | `authz::WgTool::with_runner` | `with_runner` does not check the kernel; `new` does. |
| `authz.WgToolInterface.add_peer` | `authz::WgTool::add_peer` |  |
| `authz.WgToolInterface.peers` | `authz::WgTool::peers` |  |
| `authz.WgToolInterface.public_key` | `authz::WgTool::public_key` |  |
| `authz.WgToolInterface.remove_peer` | `authz::WgTool::remove_peer` |  |
| `authz.WgToolInterface.set_endpoint` | `authz::WgTool::set_endpoint` |  |
| `authz.WireGuardInterface` | `authz::WireGuardInterface` | A Python protocol is not checked when a program runs, so `PeerApp` checks the interface it is handed and raises `EnforcementError` naming what it lacks. |
| `authz.WireGuardInterface.add_peer` | `authz::WireGuardInterface::add_peer` |  |
| `authz.WireGuardInterface.peers` | `authz::WireGuardInterface::peers` |  |
| `authz.WireGuardInterface.public_key` | `authz::WireGuardInterface::public_key` |  |
| `authz.WireGuardInterface.remove_peer` | `authz::WireGuardInterface::remove_peer` |  |
| `authz.WireGuardInterface.set_endpoint` | `authz::WireGuardInterface::set_endpoint` |  |
| `authz.WireGuardPeerInfo` | `authz::WireGuardPeer` |  |
| `authz.WireGuardPeerInfo.allowed_ips` | `authz::WireGuardPeer::allowed_ips` |  |
| `authz.WireGuardPeerInfo.endpoint` | `authz::WireGuardPeer::endpoint` |  |
| `authz.WireGuardPeerInfo.public_key` | `authz::WireGuardPeer::public_key` |  |
| `authz.WireGuardPeerInfo.tunnel_ip` | `authz::WireGuardPeer::tunnel_ip` |  |
| `authz.WireGuardReconciler` | `authz::Reconciler` |  |
| `authz.WireGuardReconciler(pinned_pubkeys=)` | `authz::Reconciler::pinned` |  |
| `authz.WireGuardReconciler.grant` | `authz::Reconciler::grant` |  |
| `authz.WireGuardReconciler.grant(expires_at=)` | `authz::Grant::expires_at` |  |
| `authz.WireGuardReconciler.grant(note=)` | `authz::Grant::note` |  |
| `authz.WireGuardReconciler.grant(wg_public_key=)` | `authz::Grant::by_key`, `authz::Grant::wg_public_key` |  |
| `authz.WireGuardReconciler.reconcile` | `authz::Reconciler::reconcile` |  |
| `authz.WireGuardReconciler.reconcile(now=)` | `authz::Reconciler::reconcile_at` |  |
| `authz.WireGuardReconciler.revoke` | `authz::Reconciler::revoke` |  |
| `authz.WireGuardReconciler.revoke(reason=)` | `authz::Reconciler::revoke` | Always given in Rust. |
| `authz.WireGuardReconciler.run` | `authz::Reconciler::run` | With the `http` or `axum` feature in Rust. A reconcile that fails is logged and tried again at the next interval; Python's loop ends on the error. |
| `authz.WireGuardReconciler.run(interval=)` | `authz::Reconciler::run` | The interval is a `Duration`, with no default and at least `authz::MIN_RECONCILE_INTERVAL` (one second). |
| `authz.build_wireguard_service` | `authz::WireGuardPeer::service` |  |
| `authz.build_wireguard_service(endpoint=)` | `authz::WireGuardPeer::at` |  |
| `authz.check_overlay_support` | `authz::check_overlay_support` |  |
| `authz.check_overlay_support(proc_root=)` | `authz::check_overlay_support` | Always given in Rust. |
| `authz.live_capabilities` | `authz::live_capabilities` |  |
| `authz.live_capabilities(now=)` | `authz::live_capabilities` | Rust always takes the time, in microseconds since the Unix epoch. |
| `authz.live_delegations` | `authz::live_delegations` |  |
| `authz.live_delegations(now=)` | `authz::live_delegations` | Rust always takes the time, in microseconds since the Unix epoch. |
| `authz.live_delegations(issuer=)` | `authz::live_delegations` |  |
| `authz.overlay_address` | `authz::overlay_address` |  |
| `authz.parse_wireguard_service` | `authz::WireGuardPeer::from_document` |  |
| `authz.walk_delegation_chain` | `authz::walk_delegation_chain` | The repos to read are an `authz::DelegationSource`: a `Repo`, a `RepoMirror`, several of either, a `PeerServer` for the repos it hosts, or a type of the builder's own. |
| `authz.walk_delegation_chain(now=)` | `authz::walk_delegation_chain` | Rust always takes the time, in microseconds since the Unix epoch. |

## `fastatp.hooks`

| Python | Rust | Note |
| --- | --- | --- |
| `hooks.ANSWERS` | `policy::Next::ALL` |  |
| `hooks.DeprecatedKey` | `policy::DeprecatedKey` |  |
| `hooks.DeprecatedKey.algorithm` | `policy::DeprecatedKey::algorithm` |  |
| `hooks.DeprecatedKey.did` | `policy::DeprecatedKey::did` |  |
| `hooks.DeprecatedKey.successor` | `policy::DeprecatedKey::successor` |  |
| `hooks.DeprecatedKey.where` | `policy::DeprecatedKey::seen` | `where` is a keyword in Rust. |
| `hooks.DeprecatedKeyHandler` | `policy::DeprecatedKeyHandler` |  |
| `hooks.DroppedHandler` | `policy::DroppedHandler` |  |
| `hooks.FOLLOW_ENDINGS` | `policy::Ended::ALL` |  |
| `hooks.FollowEnded` | `policy::FollowEnded` |  |
| `hooks.FollowEnded.cause` | `policy::FollowEnded::cause` |  |
| `hooks.FollowEnded.did` | `policy::FollowEnded::did` |  |
| `hooks.FollowEnded.error` | `policy::FollowEnded::error` |  |
| `hooks.FollowEndedHandler` | `policy::FollowEndedHandler` |  |
| `hooks.KEY_PLACES` | `policy::Seen::ALL` |  |
| `hooks.READ_REFUSALS` | `policy::Unadmitted::ALL` |  |
| `hooks.REFUSALS` | `policy::Refusal::ALL` |  |
| `hooks.Refusal` | `policy::Refused` | `policy::Refusal` is the kind of refusal, which Python writes as a string. |
| `hooks.Refusal.did` | `policy::Refused::did` |  |
| `hooks.Refusal.error` | `policy::Refused::error` |  |
| `hooks.Refusal.kind` | `policy::Refused::kind` |  |
| `hooks.RefusalHandler` | `policy::RefusalHandler` |  |
| `hooks.RefusedRead` | `policy::RefusedRead` |  |
| `hooks.RefusedRead.caller` | `policy::RefusedRead::caller` |  |
| `hooks.RefusedRead.reason` | `policy::RefusedRead::why` |  |
| `hooks.RefusedRead.repo` | `policy::RefusedRead::repo` |  |
| `hooks.RefusedReadHandler` | `policy::RefusedReadHandler` |  |

## `fastatp.tpm`

| Python | Rust | Note |
| --- | --- | --- |
| `tpm.TpmKey` | `tpm::TpmKey` | With the `tpm` feature in Rust; in every Python wheel. |
| `tpm.TpmKey.kept_in` | `tpm::TpmKey::kept_in` |  |
| `tpm.TpmKey.on` | `tpm::TpmKey::on` |  |
| `tpm.TpmKey.public_key` | `crypto::HardwareSigner::public_key` |  |
| `tpm.TpmKey.sign` | `crypto::HardwareSigner::sign` |  |
