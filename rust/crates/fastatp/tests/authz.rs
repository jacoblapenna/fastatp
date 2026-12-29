//! Capabilities and their enforcement: a grant is a signed record and a
//! peer on the interface, a revocation is the record gone and the peer
//! gone, and the doorman reads who is asking from the records alone. No
//! socket and no real interface: the peer list is held in memory.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fastatp::authz::{
    check_overlay_support, live_capabilities, overlay_address, walk_delegation_chain, Attestation,
    AuthzError, Capability, Delegation, Grant, MemoryWireGuard, Reconciler, Revocation, WgTool,
    WireGuardInterface, WireGuardPeer, CAPABILITY_COLLECTION, DELEGATION_COLLECTION,
    REVOCATION_COLLECTION,
};
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::mirror::RepoMirror;
use fastatp::repo::Repo;
use fastatp::resolver::{KeyResolver, ResolveError, Resolver};
use fastatp::server::{
    AddressLookup, Hosting, PeerServer, RepoHandle, Request, FIREHOSE_PATH, GET_REPO_PATH,
};
use fastatp::storage::Storage;
use fastatp::BoxFuture;
use fastatp_core::sync::{decode_frame, FrameError};

// 32 bytes each, in the base64 WireGuard writes a key in
const KEY_A: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
const KEY_B: &str = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";
const KEY_C: &str = "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=";

const BOB_WEB: &str = "did:web:bob.example";

fn run<T>(future: impl Future<Output = T>) -> T {
    pollster::block_on(future)
}

async fn repo() -> Repo {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    Repo::create(pen.did_key(), pen, Storage::memory_with_blobs())
        .await
        .unwrap()
}

fn did_key() -> String {
    Signer::generate(SIGNING_ALGORITHM).did_key()
}

/// Knows bob's document, with whichever WireGuard key bob has now.
#[derive(Clone)]
struct Documents(Arc<Mutex<Option<String>>>);

impl Documents {
    fn with(key: &str) -> Self {
        Documents(Arc::new(Mutex::new(Some(key.to_owned()))))
    }

    fn set(&self, key: Option<&str>) {
        *self.0.lock().unwrap() = key.map(str::to_owned);
    }
}

impl Resolver for Documents {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            if did != BOB_WEB {
                return KeyResolver.resolve(did).await;
            }
            let key = self.0.lock().unwrap().clone();
            let service = key.map(|key| {
                let peer = WireGuardPeer::new(key).unwrap();
                Value::map(vec![
                    ("id", Value::from("#wireguard")),
                    ("type", Value::from("WireGuardFirehose")),
                    ("serviceEndpoint", Value::from(peer.uri().unwrap())),
                ])
            });
            Ok(Value::map(vec![
                ("id", Value::from(BOB_WEB)),
                ("service", Value::Array(service.into_iter().collect())),
            ]))
        })
    }
}

struct Peer {
    handle: RepoHandle,
    interface: Arc<MemoryWireGuard>,
    documents: Documents,
    reconciler: Reconciler,
}

async fn peer() -> Peer {
    let handle = PeerServer::new(repo().await).primary();
    let interface = Arc::new(MemoryWireGuard::new());
    let documents = Documents::with(KEY_B);
    let reconciler = Reconciler::new(handle.clone(), interface.clone(), documents.clone());
    Peer {
        handle,
        interface,
        documents,
        reconciler,
    }
}

impl Peer {
    fn on_interface(&self) -> BTreeMap<String, String> {
        self.interface.peers().unwrap()
    }

    async fn capabilities(&self) -> Vec<Capability> {
        let repo = self.handle.repo().await;
        repo.list_records(CAPABILITY_COLLECTION)
            .into_iter()
            .map(|(rkey, _)| {
                let record = repo.get_record(CAPABILITY_COLLECTION, &rkey).unwrap();
                Capability::from_value(&record.unwrap()).unwrap()
            })
            .collect()
    }

    async fn revocations(&self) -> Vec<Revocation> {
        let repo = self.handle.repo().await;
        repo.list_records(REVOCATION_COLLECTION)
            .into_iter()
            .map(|(rkey, _)| {
                let record = repo.get_record(REVOCATION_COLLECTION, &rkey).unwrap();
                Revocation::from_value(&record.unwrap()).unwrap()
            })
            .collect()
    }
}

fn allowed(key: &str) -> String {
    format!("{}/128", overlay_address(key).unwrap())
}

#[test]
fn a_grant_is_a_signed_record_and_then_a_peer_on_the_interface() {
    run(async {
        let me = peer().await;
        let alice = did_key();

        // a did:key has no document: its key is given
        let (rkey, capability) = me
            .reconciler
            .grant(&alice, Grant::by_key(KEY_A))
            .await
            .unwrap();
        assert_eq!(capability.subject, alice);
        assert_eq!(capability.wg_public_key.as_deref(), Some(KEY_A));
        let held = me.handle.repo().await;
        let record = held.get_record(CAPABILITY_COLLECTION, &rkey).unwrap();
        assert_eq!(record, Some(capability.to_value()));
        drop(held);
        assert_eq!(
            me.on_interface(),
            BTreeMap::from([(KEY_A.to_owned(), allowed(KEY_A))])
        );

        // a did:web is admitted by what its document says, and the record
        // names the key that was read
        let (_, bob) = me
            .reconciler
            .grant(BOB_WEB, Grant::default())
            .await
            .unwrap();
        assert_eq!(bob.wg_public_key.as_deref(), Some(KEY_B));
        assert_eq!(me.on_interface().get(KEY_B), Some(&allowed(KEY_B)));
    });
}

#[test]
fn a_grant_that_cannot_be_made_writes_nothing() {
    run(async {
        let me = peer().await;
        let refused =
            |result: Result<_, AuthzError>| result.map(|_: (String, Capability)| ()).unwrap_err();

        // nobody but bob's document can say which key is bob's
        let by_key = refused(me.reconciler.grant(BOB_WEB, Grant::by_key(KEY_A)).await);
        assert!(by_key.to_string().contains("only for documentless did:key"));
        // a document with no WireGuard service names no key
        me.documents.set(None);
        let no_service = refused(me.reconciler.grant(BOB_WEB, Grant::default()).await);
        assert!(no_service
            .to_string()
            .contains("no WireGuardFirehose service"));
        // a did:key with no key given has no document to read one from
        let keyless = refused(me.reconciler.grant(&did_key(), Grant::default()).await);
        assert!(keyless.to_string().contains("no WireGuardFirehose service"));
        // not a key, and not a DID
        assert!(me
            .reconciler
            .grant(&did_key(), Grant::by_key("short"))
            .await
            .is_err());
        assert!(me
            .reconciler
            .grant("bob", Grant::by_key(KEY_A))
            .await
            .is_err());

        assert!(me.capabilities().await.is_empty());
        assert!(me.on_interface().is_empty());
    });
}

#[test]
fn granting_again_supersedes_and_the_old_key_goes_with_its_record() {
    run(async {
        let me = peer().await;
        let (old_rkey, _) = me
            .reconciler
            .grant(BOB_WEB, Grant::default())
            .await
            .unwrap();

        // bob rotated his key: he is a stranger until granted again
        me.documents.set(Some(KEY_C));
        me.reconciler.reconcile().await.unwrap();
        assert_eq!(me.on_interface().keys().collect::<Vec<_>>(), [KEY_B]);

        me.reconciler
            .grant(BOB_WEB, Grant::default())
            .await
            .unwrap();
        let held = me.capabilities().await;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].wg_public_key.as_deref(), Some(KEY_C));
        assert_eq!(me.on_interface().keys().collect::<Vec<_>>(), [KEY_C]);
        let revocations = me.revocations().await;
        assert_eq!(revocations.len(), 1);
        assert_eq!(revocations[0].reason.as_deref(), Some("superseded"));
        assert_eq!(revocations[0].capability_rkey, old_rkey);
        assert_eq!(revocations[0].subject, BOB_WEB);
    });
}

#[test]
fn a_superseded_key_another_grant_still_names_stays() {
    run(async {
        let me = peer().await;
        let (alice, carol) = (did_key(), did_key());
        // two DIDs on one machine share a WireGuard key
        me.reconciler
            .grant(&alice, Grant::by_key(KEY_A))
            .await
            .unwrap();
        me.reconciler
            .grant(&carol, Grant::by_key(KEY_A))
            .await
            .unwrap();
        me.reconciler
            .grant(&alice, Grant::by_key(KEY_C))
            .await
            .unwrap();
        let there = me.on_interface();
        assert_eq!(there.keys().collect::<Vec<_>>(), [KEY_A, KEY_C]);

        // the same when a grant is revoked: dave shares carol's key, and
        // cutting dave off must not cut carol off
        let dave = did_key();
        me.reconciler
            .grant(&dave, Grant::by_key(KEY_A))
            .await
            .unwrap();
        me.reconciler.revoke(&dave, "revoked").await.unwrap();
        assert!(me.on_interface().contains_key(KEY_A));

        // and a pinned key is never taken off, whatever the records say
        let pinned = me.reconciler.clone().pinned([KEY_A]);
        pinned.revoke(&carol, "revoked").await.unwrap();
        assert!(me.on_interface().contains_key(KEY_A));
        assert_eq!(
            pinned.reconcile().await.unwrap().removed,
            Vec::<String>::new()
        );
        assert!(me.on_interface().contains_key(KEY_A));
        // unpinned, with nobody left to name it, it goes
        me.reconciler.reconcile().await.unwrap();
        assert!(!me.on_interface().contains_key(KEY_A));
    });
}

#[test]
fn a_revocation_is_the_record_gone_and_then_the_peer_gone() {
    run(async {
        let me = peer().await;
        let alice = did_key();
        assert_eq!(me.reconciler.revoke(&alice, "revoked").await.unwrap(), None);

        let (rkey, _) = me
            .reconciler
            .grant(&alice, Grant::by_key(KEY_A))
            .await
            .unwrap();
        let revocation = me.reconciler.revoke(&alice, "left the team").await.unwrap();
        let revocation = revocation.expect("alice held a grant");
        assert_eq!(revocation.capability_rkey, rkey);
        assert_eq!(revocation.reason.as_deref(), Some("left the team"));
        assert!(revocation.revoked_at.ends_with('Z'));

        // absence is the revocation; the record that says why outlasts it
        assert!(me.capabilities().await.is_empty());
        assert_eq!(me.revocations().await, [revocation]);
        assert!(me.on_interface().is_empty());
        let held = me.handle.repo().await;
        assert!(live_capabilities(&held, 0).is_empty());
    });
}

#[test]
fn reconcile_ends_what_expired_and_makes_the_interface_match_the_records() {
    run(async {
        let me = peer().await;
        let (alice, carol) = (did_key(), did_key());
        let lasting = Grant::by_key(KEY_A);
        let brief = Grant::by_key(KEY_C).expires_at("2030-01-01T00:00:00.000Z");
        me.reconciler.grant(&alice, lasting).await.unwrap();
        me.reconciler.grant(&carol, brief).await.unwrap();

        // the interface drifted: alice's peer is gone and a stray is there
        me.interface.remove_peer(KEY_A).unwrap();
        me.interface.add_peer(KEY_B, "10.0.0.9/32").unwrap();

        let in_2029 = 1_861_920_000_000_000;
        let report = me.reconciler.reconcile_at(in_2029).await.unwrap();
        assert_eq!(report.added, [alice.as_str()]);
        assert_eq!(report.kept, [carol.as_str()]);
        assert_eq!(report.removed, [KEY_B]);
        assert!(report.expired.is_empty() && report.failed.is_empty());
        assert!(report.changed());
        assert!(!me.reconciler.reconcile_at(in_2029).await.unwrap().changed());

        // carol's grant runs out
        let in_2031 = 1_925_000_000_000_000;
        let report = me.reconciler.reconcile_at(in_2031).await.unwrap();
        assert_eq!(report.expired, [carol.as_str()]);
        assert_eq!(report.removed, [KEY_C]);
        assert_eq!(me.on_interface().keys().collect::<Vec<_>>(), [KEY_A]);
        let revocations = me.revocations().await;
        assert_eq!(revocations.len(), 1);
        assert_eq!(revocations[0].reason.as_deref(), Some("expired"));
        assert_eq!(revocations[0].subject, carol);
    });
}

#[test]
fn a_record_that_names_no_key_is_reported_and_nothing_is_cut() {
    run(async {
        let me = peer().await;
        // as a release before 0.3 wrote one for a did:web grantee
        let keyless = Capability {
            subject: BOB_WEB.to_owned(),
            expires_at: None,
            note: None,
            wg_public_key: None,
        };
        me.handle
            .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", keyless.to_value())
            .await
            .unwrap();
        me.interface.add_peer(KEY_B, &allowed(KEY_B)).unwrap();

        // the stray may be bob's peer: nothing is removed while that is open
        let report = me.reconciler.reconcile().await.unwrap();
        assert!(report.failed[BOB_WEB].contains("grant again"));
        assert!(report.removed.is_empty());
        assert!(me.on_interface().contains_key(KEY_B));

        // granting again writes a record that does name the key, and what
        // no record explains any more is pruned with the keyless one
        me.interface.add_peer(KEY_C, &allowed(KEY_C)).unwrap();
        me.reconciler
            .grant(BOB_WEB, Grant::default())
            .await
            .unwrap();
        assert_eq!(me.on_interface().keys().collect::<Vec<_>>(), [KEY_B]);
        let report = me.reconciler.reconcile().await.unwrap();
        assert!(report.failed.is_empty());
        assert_eq!(report.kept, [BOB_WEB]);
    });
}

#[test]
fn revoking_a_keyless_record_asks_no_document_which_key_to_cut() {
    run(async {
        let me = peer().await;
        let keyless = Capability {
            subject: BOB_WEB.to_owned(),
            expires_at: None,
            note: None,
            wg_public_key: None,
        };
        me.handle
            .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", keyless.to_value())
            .await
            .unwrap();
        // bob's document now names the key carol was granted by: it is
        // not a key the grantor ever signed for bob
        let carol = did_key();
        me.documents.set(Some(KEY_C));
        me.reconciler
            .grant(&carol, Grant::by_key(KEY_C))
            .await
            .unwrap();
        me.interface.add_peer(KEY_B, &allowed(KEY_B)).unwrap();

        me.reconciler.revoke(BOB_WEB, "revoked").await.unwrap();
        // carol keeps her tunnel; the peer no record explains is gone
        assert_eq!(me.on_interface().keys().collect::<Vec<_>>(), [KEY_C]);
    });
}

#[test]
fn a_keyed_revoke_removes_no_peer_while_a_keyless_record_is_live() {
    run(async {
        let me = peer().await;
        let keyless = Capability {
            subject: BOB_WEB.to_owned(),
            expires_at: None,
            note: None,
            wg_public_key: None,
        };
        me.handle
            .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", keyless.to_value())
            .await
            .unwrap();
        let carol = did_key();
        me.reconciler
            .grant(&carol, Grant::by_key(KEY_C))
            .await
            .unwrap();

        me.reconciler.revoke(&carol, "revoked").await.unwrap();
        // the keyless record cannot say which peer is its own, so the one
        // carol was granted by may be it: it stays, as a reconcile leaves it
        assert_eq!(me.on_interface().keys().collect::<Vec<_>>(), [KEY_C]);
        let report = me.reconciler.reconcile().await.unwrap();
        assert!(report.removed.is_empty());
    });
}

#[test]
fn one_key_granted_in_two_repos_names_whoever_the_repo_asked_for_says() {
    run(async {
        let server = PeerServer::builder(repo().await).tunnel_callers().build();
        let (alice, carol) = (did_key(), did_key());
        let mut hosted = Vec::new();
        // two DIDs on one machine, each granted in a repo of its own
        for subject in [&alice, &carol] {
            let private = repo().await;
            let did = private.did().to_owned();
            let gated = server.register(private, Hosting::gated()).await.unwrap();
            Reconciler::new(gated, MemoryWireGuard::new(), KeyResolver)
                .grant(subject, Grant::by_key(KEY_A))
                .await
                .unwrap();
            hosted.push((did, subject.clone()));
        }
        let address = IpAddr::V6(overlay_address(KEY_A).unwrap());
        for (did, subject) in hosted {
            let read = Request::get(GET_REPO_PATH)
                .with_query("did", &did)
                .with_remote(address)
                .with_pq_tunnel(true);
            assert_eq!(server.tunnel_caller(&read).await.unwrap().did(), subject);
            assert_eq!(server.handle(read).await.status, 200);
        }
    });
}

#[test]
fn gated_repos_on_one_interface_keep_a_reader_the_others_still_admit() {
    run(async {
        let server = PeerServer::builder(repo().await).tunnel_callers().build();
        let interface = Arc::new(MemoryWireGuard::new());
        let (alice, carol) = (did_key(), did_key());
        let mut gated = Vec::new();
        for _ in 0..2 {
            let private = repo().await;
            let did = private.did().to_owned();
            let handle = server.register(private, Hosting::gated()).await.unwrap();
            let reconciler = Reconciler::new(handle, interface.clone(), KeyResolver);
            reconciler
                .grant(&alice, Grant::by_key(KEY_A))
                .await
                .unwrap();
            gated.push((did, reconciler));
        }
        // carol only in the second
        gated[1]
            .1
            .grant(&carol, Grant::by_key(KEY_B))
            .await
            .unwrap();
        let address = IpAddr::V6(overlay_address(KEY_A).unwrap());
        let read = |did: &str| {
            Request::get(GET_REPO_PATH)
                .with_query("did", did)
                .with_remote(address)
                .with_pq_tunnel(true)
        };

        // revoked in the first, with nothing pinned: the key stays, and
        // alice reads the second and not the first
        gated[0].1.revoke(&alice, "revoked").await.unwrap();
        assert!(interface.peers().unwrap().contains_key(KEY_A));
        assert_eq!(server.handle(read(&gated[0].0)).await.status, 404);
        assert_eq!(server.handle(read(&gated[1].0)).await.status, 200);

        // a reconcile of the first keeps every peer the second admits
        let report = gated[0].1.reconcile().await.unwrap();
        assert!(report.removed.is_empty(), "{report:?}");
        let keys: Vec<String> = interface.peers().unwrap().into_keys().collect();
        assert_eq!(keys.len(), 2);

        // a peer that went missing is put back by one reconcile, whichever
        // repo it runs from
        interface.remove_peer(KEY_B).unwrap();
        let report = gated[0].1.reconcile().await.unwrap();
        assert_eq!(report.added, [carol]);
        assert!(interface.peers().unwrap().contains_key(KEY_B));

        // and a stray nobody names still goes
        interface.add_peer(KEY_C, "fd5a::c/128").unwrap();
        let report = gated[1].1.reconcile().await.unwrap();
        assert_eq!(report.removed, [KEY_C.to_owned()]);

        // revoked in the second too: now nothing names the key
        gated[1].1.revoke(&alice, "revoked").await.unwrap();
        assert!(!interface.peers().unwrap().contains_key(KEY_A));
        assert!(interface.peers().unwrap().contains_key(KEY_B));
    });
}

#[test]
fn another_repo_keeps_a_superseded_key_and_its_keyless_record_holds_nothing() {
    run(async {
        let server = PeerServer::builder(repo().await).tunnel_callers().build();
        let interface = Arc::new(MemoryWireGuard::new());
        let alice = did_key();
        let mut gated = Vec::new();
        for _ in 0..2 {
            let handle = server
                .register(repo().await, Hosting::gated())
                .await
                .unwrap();
            let reconciler = Reconciler::new(handle.clone(), interface.clone(), KeyResolver);
            reconciler
                .grant(&alice, Grant::by_key(KEY_A))
                .await
                .unwrap();
            gated.push((handle, reconciler));
        }
        let keys = || -> Vec<String> { interface.peers().unwrap().into_keys().collect() };

        // granted again in the first by a new key: the second still names
        // the old one, so it stays
        gated[0]
            .1
            .grant(&alice, Grant::by_key(KEY_B))
            .await
            .unwrap();
        let mut both = vec![KEY_A.to_owned(), KEY_B.to_owned()];
        both.sort();
        assert_eq!(keys(), both);

        // a record in the second that names no key holds back nothing the
        // first removes
        let keyless = Capability {
            subject: BOB_WEB.to_owned(),
            expires_at: None,
            note: None,
            wg_public_key: None,
        };
        gated[1]
            .0
            .put_record(CAPABILITY_COLLECTION, "3kaaaaaaaaa22", keyless.to_value())
            .await
            .unwrap();
        interface.add_peer(KEY_C, &allowed(KEY_C)).unwrap();
        let report = gated[0].1.reconcile().await.unwrap();
        assert_eq!(report.removed, [KEY_C.to_owned()]);

        gated[0].1.revoke(&alice, "revoked").await.unwrap();
        assert_eq!(keys(), [KEY_A.to_owned()]);
    });
}

#[test]
fn a_tunnel_stream_ends_when_its_capability_goes_though_the_tunnel_stays() {
    run(async {
        let server = PeerServer::builder(repo().await).tunnel_callers().build();
        let interface = Arc::new(MemoryWireGuard::new());
        let alice = did_key();
        let mut gated = Vec::new();
        // one reader admitted to two repos on one interface
        for _ in 0..2 {
            let private = repo().await;
            let did = private.did().to_owned();
            let handle = server.register(private, Hosting::gated()).await.unwrap();
            let reconciler = Reconciler::new(handle.clone(), interface.clone(), KeyResolver);
            reconciler
                .grant(&alice, Grant::by_key(KEY_A))
                .await
                .unwrap();
            gated.push((did, handle, reconciler));
        }
        let (did, handle, reconciler) = &gated[0];
        let address = IpAddr::V6(overlay_address(KEY_A).unwrap());
        let subscribe = Request::get(FIREHOSE_PATH)
            .with_query("did", did)
            .with_remote(address)
            .with_pq_tunnel(true);
        let mut feed = server.subscribe(&subscribe).await;
        handle
            .put_record(
                "com.example.note",
                "a",
                Value::map(vec![("text", Value::from("hi"))]),
            )
            .await
            .unwrap();
        let (header, _) = decode_frame(&feed.next().await.unwrap()).unwrap();
        assert_eq!(header.get("t").unwrap().as_str(), Some("#commit"));

        // revoked in one repo. The other still admits alice, so its key must
        // stay on the interface: pinned here, as an app had to pin it, and
        // alice still reads the other repo through the same tunnel
        reconciler
            .clone()
            .pinned([KEY_A])
            .revoke(&alice, "revoked")
            .await
            .unwrap();
        assert!(interface.peers().unwrap().contains_key(KEY_A));
        let other = Request::get(GET_REPO_PATH)
            .with_query("did", &gated[1].0)
            .with_remote(address)
            .with_pq_tunnel(true);
        assert_eq!(server.handle(other).await.status, 200);
        handle
            .put_record(
                "com.example.note",
                "b",
                Value::map(vec![("text", Value::from("after"))]),
            )
            .await
            .unwrap();
        match decode_frame(&feed.next().await.unwrap()) {
            Err(FrameError::ErrorFrame { error, .. }) => {
                assert_eq!(error.unwrap().as_str(), Some("RepoNotFound"));
            }
            other => panic!("not an error frame: {other:?}"),
        }
        assert_eq!(feed.next().await, None);
    });
}

#[test]
fn the_wg_tool_is_driven_by_command_lines() {
    let ran: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = ran.clone();
    let tool = WgTool::with_runner("wg0", move |argv| {
        log.lock().unwrap().push(argv.join(" "));
        match argv[1].as_str() {
            "show" => Ok(format!(
                "{KEY_A}\tfd5a::1/128 fd5a::2/128\n{KEY_B}\t(none)\n\n"
            )),
            _ if argv.contains(&KEY_C.to_owned()) => Err("Operation not permitted".to_owned()),
            _ => Ok(String::new()),
        }
    });

    let peers = tool.peers().unwrap();
    assert_eq!(peers[KEY_A], "fd5a::1/128,fd5a::2/128");
    assert_eq!(peers[KEY_B], "");
    tool.add_peer(KEY_A, "fd5a::2/128 fd5a::1/128").unwrap();
    tool.remove_peer(KEY_A).unwrap();
    assert_eq!(
        ran.lock().unwrap()[1..],
        [
            format!("wg set wg0 peer {KEY_A} allowed-ips fd5a::1/128,fd5a::2/128"),
            format!("wg set wg0 peer {KEY_A} remove"),
        ]
    );

    // a failure says which command failed and what the tool said
    let refused = tool.remove_peer(KEY_C).unwrap_err().to_string();
    assert!(refused.starts_with("wg set wg0 peer") && refused.ends_with("Operation not permitted"));
    // what is not a key never reaches the tool
    assert!(tool.add_peer("not a key", "fd5a::1/128").is_err());
    assert_eq!(ran.lock().unwrap().len(), 4);
}

#[test]
fn the_wg_tool_says_its_own_key_and_where_a_peer_is_sent() {
    let ran: Arc<Mutex<Vec<String>>> = Arc::default();
    let keyed = Arc::new(Mutex::new(true));
    let (log, has_key) = (ran.clone(), keyed.clone());
    let tool = WgTool::with_runner("wg0", move |argv| {
        log.lock().unwrap().push(argv.join(" "));
        match (argv[1].as_str(), argv[3].as_str()) {
            ("show", "public-key") if *has_key.lock().unwrap() => Ok(format!("{KEY_C}\n")),
            ("show", "public-key") => Ok("(none)\n".to_owned()),
            ("show", _) => Ok(format!("{KEY_A}\tfd5a::1/128\n")),
            _ => Ok(String::new()),
        }
    });

    assert_eq!(tool.public_key().unwrap(), KEY_C);
    // an interface with no key of its own has none to be reached by
    *keyed.lock().unwrap() = false;
    let keyless = tool.public_key().unwrap_err().to_string();
    assert!(keyless.contains("has no private key"), "{keyless}");

    tool.set_endpoint(KEY_A, "host.example:51820").unwrap();
    assert_eq!(
        ran.lock().unwrap().last().unwrap(),
        &format!("wg set wg0 peer {KEY_A} endpoint host.example:51820")
    );
    // `wg set` would make a peer of a key that is not one: an endpoint
    // never admits, and what is not an endpoint never reaches the tool
    let ran_before = ran.lock().unwrap().len();
    let absent = tool.set_endpoint(KEY_B, "host.example:51820").unwrap_err();
    assert!(absent.to_string().contains("add it first"));
    assert!(tool.set_endpoint(KEY_A, "host.example; rm").is_err());
    let set: Vec<String> = ran.lock().unwrap()[ran_before..].to_vec();
    assert_eq!(set, ["wg show wg0 allowed-ips"]);

    let memory = MemoryWireGuard::new();
    assert!(memory.set_endpoint(KEY_A, "host.example:51820").is_err());
    memory.add_peer(KEY_A, "fd5a::1/128").unwrap();
    memory.set_endpoint(KEY_A, "host.example:51820").unwrap();
    assert_eq!(memory.endpoints()[KEY_A], "host.example:51820");
}

#[test]
fn a_kernel_with_ipv6_off_is_named_with_the_fix() {
    let proc_root = std::env::temp_dir().join(format!("fastatp-proc-{}", std::process::id()));
    let knob = proc_root.join("sys/net/ipv6/conf/all");
    std::fs::create_dir_all(&knob).unwrap();
    // where the setting cannot be seen, nothing is claimed
    assert!(check_overlay_support("wg0", &proc_root).is_ok());
    std::fs::write(knob.join("disable_ipv6"), "0\n").unwrap();
    assert!(check_overlay_support("wg0", &proc_root).is_ok());
    std::fs::write(knob.join("disable_ipv6"), "1\n").unwrap();
    let refused = check_overlay_support("wg0", &proc_root)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("sysctl -w net.ipv6.conf.all.disable_ipv6=0"));
    std::fs::remove_dir_all(&proc_root).unwrap();
}

#[test]
fn an_attestation_points_at_a_peer_and_must_agree_with_itself() {
    let channel = did_key();
    let attestation = Attestation::new(
        "request-1",
        channel.as_str(),
        KEY_A,
        "2030-01-01T00:00:00.000Z",
        Some("alice.example:8000"),
    )
    .unwrap();
    assert_eq!(
        Attestation::from_value(&attestation.to_value()),
        Some(attestation.clone())
    );
    let peer = attestation.peer().unwrap();
    assert_eq!(peer.public_key, KEY_A);
    assert_eq!(peer.endpoint.as_deref(), Some("alice.example:8000"));
    assert_eq!(peer.allowed_ips().unwrap(), allowed(KEY_A));

    assert!(!attestation.is_expired(1_861_920_000_000_000));
    assert!(attestation.is_expired(1_925_000_000_000_000));
    // an expiry that cannot be read has passed
    let unreadable = Attestation {
        expires_at: "soon".into(),
        ..attestation.clone()
    };
    assert!(unreadable.is_expired(0));

    // the key at the top and the key in the endpoint are one key
    let forged = Attestation {
        wg_public_key: KEY_B.into(),
        ..attestation.clone()
    };
    assert!(forged.peer().unwrap_err().to_string().contains("disagrees"));
    // a record of another type is not an attestation
    let mut other = attestation.to_value();
    if let Value::Map(fields) = &mut other {
        fields[0].1 = Value::from("com.example.note");
    }
    assert_eq!(Attestation::from_value(&other), None);
    assert!(Attestation::new("c", channel, "short", "2030-01-01T00:00:00Z", None).is_err());
}

/// A host's own index of address to grant, as it would keep in its
/// database: here a table the test writes, right or wrong.
#[derive(Clone, Default)]
struct Index {
    rows: Arc<Mutex<HashMap<Ipv6Addr, (String, String)>>>,
    asked: Arc<AtomicUsize>,
}

impl Index {
    fn says(&self, key: &str, did: &str, repo: &str) {
        let address = overlay_address(key).unwrap();
        let mut rows = self.rows.lock().unwrap();
        rows.insert(address, (did.to_owned(), repo.to_owned()));
    }
}

impl AddressLookup for Index {
    fn lookup(&self, address: Ipv6Addr) -> BoxFuture<'_, Option<(String, String)>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let row = self.rows.lock().unwrap().get(&address).cloned();
        Box::pin(async move { row })
    }
}

#[test]
fn an_index_says_where_the_doorman_looks_and_never_who_is_asking() {
    run(async {
        let index = Index::default();
        let server = PeerServer::builder(repo().await)
            .tunnel_callers_with(index.clone())
            .build();
        let (alice, carol) = (did_key(), did_key());
        // one key granted in two repos, under a different DID in each,
        // and a third repo that grants it to nobody
        let mut gated = Vec::new();
        for subject in [Some(&alice), Some(&carol), None] {
            let private = repo().await;
            let did = private.did().to_owned();
            let handle = server.register(private, Hosting::gated()).await.unwrap();
            let reconciler = Reconciler::new(handle, MemoryWireGuard::new(), KeyResolver);
            if let Some(subject) = subject {
                reconciler
                    .grant(subject, Grant::by_key(KEY_A))
                    .await
                    .unwrap();
            }
            gated.push((did, reconciler));
        }
        let (repo_a, repo_c, empty) = (&gated[0].0, &gated[1].0, &gated[2].0);
        let asking = |repo: &str, key: &str| {
            let address = IpAddr::V6(overlay_address(key).unwrap());
            Request::get(GET_REPO_PATH)
                .with_query("did", repo)
                .with_remote(address)
                .with_pq_tunnel(true)
        };
        let server = &server;
        let named = |request: Request| async move {
            let caller = server.tunnel_caller(&request).await;
            caller.map(|caller| caller.did().to_owned())
        };

        // a hit: the repo the index names is the one that says who it is
        for (subject, repo) in [(&alice, repo_a), (&carol, repo_c)] {
            index.says(KEY_A, subject, repo);
            for _ in 0..8 {
                assert_eq!(named(asking(empty, KEY_A)).await.as_ref(), Some(subject));
            }
        }
        // the repo being read speaks before the index does
        index.says(KEY_A, &alice, repo_a);
        let before = index.asked.load(Ordering::SeqCst);
        assert_eq!(named(asking(repo_c, KEY_A)).await, Some(carol.clone()));
        assert_eq!(index.asked.load(Ordering::SeqCst), before);

        // a row the repo does not back names nobody by itself: another
        // DID, a repo that grants nothing, a repo not hosted here. The
        // repos are read instead, and say what they always said
        let granted = [Some(alice.clone()), Some(carol.clone())];
        for (did, repo) in [
            ("did:web:mallory.example", repo_a.as_str()),
            (alice.as_str(), empty.as_str()),
            (alice.as_str(), "did:web:nowhere.example"),
        ] {
            index.says(KEY_A, did, repo);
            assert!(granted.contains(&named(asking(empty, KEY_A)).await));
        }
        // a miss is the same, and an address nobody was granted is nobody
        assert_eq!(named(asking(empty, KEY_B)).await, None);
        index.says(KEY_B, &alice, repo_a);
        assert_eq!(named(asking(empty, KEY_B)).await, None);

        // absence is revocation, whatever the index still says
        index.says(KEY_A, &alice, repo_a);
        gated[0].1.revoke(&alice, "revoked").await.unwrap();
        assert_eq!(named(asking(empty, KEY_A)).await, Some(carol.clone()));
        gated[1].1.revoke(&carol, "revoked").await.unwrap();
        assert_eq!(named(asking(empty, KEY_A)).await, None);
        let read = server.handle(asking(repo_a, KEY_A)).await;
        assert_eq!(read.status, 404);

        // choosing the doorman with no index afterwards drops the index
        let plain = PeerServer::builder(repo().await)
            .tunnel_callers_with(index.clone())
            .tunnel_callers()
            .build();
        let before = index.asked.load(Ordering::SeqCst);
        assert_eq!(plain.tunnel_caller(&asking(empty, KEY_A)).await, None);
        assert_eq!(index.asked.load(Ordering::SeqCst), before);
    });
}

#[test]
fn the_doorman_names_a_caller_by_the_tunnel_address_a_capability_derives() {
    run(async {
        let server = PeerServer::builder(repo().await).tunnel_callers().build();
        let private = repo().await;
        let private_did = private.did().to_owned();
        let gated = server.register(private, Hosting::gated()).await.unwrap();
        let reconciler = Reconciler::new(gated, MemoryWireGuard::new(), KeyResolver);

        let alice = did_key();
        let from = |key: &str| {
            let address = IpAddr::V6(overlay_address(key).unwrap());
            Request::get(GET_REPO_PATH)
                .with_query("did", &private_did)
                .with_remote(address)
                .with_pq_tunnel(true)
        };
        let status = |request: Request| async { server.handle(request).await.status };

        // a stranger's address names nobody
        assert_eq!(status(from(KEY_A)).await, 404);
        assert_eq!(server.tunnel_caller(&from(KEY_A)).await, None);

        reconciler
            .grant(&alice, Grant::by_key(KEY_A))
            .await
            .unwrap();
        assert_eq!(status(from(KEY_A)).await, 200);
        let caller = server.tunnel_caller(&from(KEY_A)).await.unwrap();
        assert_eq!(caller.did(), alice);
        // another key's address, no address, and an IPv4 one are strangers
        assert_eq!(status(from(KEY_B)).await, 404);
        let unplaced = Request::get(GET_REPO_PATH).with_query("did", &private_did);
        assert_eq!(status(unplaced.clone()).await, 404);
        let v4 = unplaced
            .clone()
            .with_remote("10.0.0.1".parse().unwrap())
            .with_pq_tunnel(true);
        assert_eq!(status(v4).await, 404);

        // absence is revocation: the next read is refused
        reconciler.revoke(&alice, "revoked").await.unwrap();
        assert_eq!(status(from(KEY_A)).await, 404);

        // a server that was not told to trust tunnel addresses names nobody
        let closed = PeerServer::new(repo().await);
        let private = repo().await;
        let private_did = private.did().to_owned();
        let gated = closed.register(private, Hosting::gated()).await.unwrap();
        let reconciler = Reconciler::new(gated, MemoryWireGuard::new(), KeyResolver);
        reconciler
            .grant(&alice, Grant::by_key(KEY_A))
            .await
            .unwrap();
        let address = IpAddr::V6(overlay_address(KEY_A).unwrap());
        let read = Request::get(GET_REPO_PATH)
            .with_query("did", &private_did)
            .with_remote(address)
            .with_pq_tunnel(true);
        assert_eq!(closed.handle(read).await.status, 404);
    });
}

// --- the delegation walk ------------------------------------------------------

async fn vouch(repo: &mut Repo, subject: &str, expires_at: Option<&str>) -> String {
    let rkey = fastatp::tid::generate_tid();
    let mut delegation = Delegation::new(repo.did(), subject);
    delegation.expires_at = expires_at.map(str::to_owned);
    repo.put_record(DELEGATION_COLLECTION, &rkey, delegation.to_value())
        .await
        .unwrap();
    rkey
}

const NOW: i64 = 1_800_000_000_000_000;

#[test]
fn a_walk_gives_the_links_from_the_root_down_to_the_pen() {
    run(async {
        let (mut root, mut one) = (repo().await, repo().await);
        let (root_did, one_did) = (root.did().to_owned(), one.did().to_owned());
        let (pen, lapsed) = (did_key(), did_key());
        let first = vouch(&mut root, &one_did, None).await;
        let second = vouch(&mut one, &pen, None).await;
        vouch(&mut root, &lapsed, Some("2020-01-01T00:00:00Z")).await;
        // a loop: the pen's delegator is vouched for by what it vouches for
        vouch(&mut one, &root_did, None).await;
        let repos = vec![root, one];

        let chain = walk_delegation_chain(&pen, &root_did, &repos, NOW).await;
        let chain = chain.unwrap();
        let said: Vec<_> = chain
            .iter()
            .map(|link| (&link.issuer, &link.rkey, &link.delegation.subject))
            .collect();
        assert_eq!(
            said,
            [(&root_did, &first, &one_did), (&one_did, &second, &pen)]
        );
        assert_eq!(chain[1].delegation, Delegation::new(&one_did, &pen));

        // the root's own key is not a delegation question
        let own = walk_delegation_chain(&root_did, &root_did, &repos, NOW).await;
        assert_eq!(own, Some(Vec::new()));
        // expired, never vouched for, and a root nobody can read: all one answer
        for nobody in [lapsed, did_key()] {
            let chain = walk_delegation_chain(&nobody, &root_did, &repos, NOW).await;
            assert_eq!(chain, None);
        }
        // one repo answers for itself alone, so the second link cannot be read
        let alone = walk_delegation_chain(&pen, &root_did, &repos[0], NOW).await;
        assert_eq!(alone, None);
        let unread = walk_delegation_chain(&pen, &root_did, &repos[1..], NOW).await;
        assert_eq!(unread, None);
    });
}

#[test]
fn a_walk_reads_a_server_s_hosted_repos_and_a_mirror_of_one() {
    run(async {
        let mut root = repo().await;
        let root_did = root.did().to_owned();
        let pen = did_key();
        let rkey = vouch(&mut root, &pen, None).await;
        let car = root.export_car().unwrap();
        let server = PeerServer::new(root);

        let hosted = walk_delegation_chain(&pen, &root_did, &server, NOW).await;
        assert_eq!(hosted.unwrap()[0].rkey, rkey);
        // a repo this server does not host vouches for nobody
        assert_eq!(
            walk_delegation_chain(&pen, &did_key(), &server, NOW).await,
            None
        );

        // a counterparty holds a verified mirror, and reads the same link
        let mut mirror = RepoMirror::new(&root_did, KeyResolver);
        mirror.load_checkpoint(&car).await.unwrap();
        let mirrored = walk_delegation_chain(&pen, &root_did, &mirror, NOW).await;
        assert_eq!(mirrored.unwrap()[0].rkey, rkey);
    });
}

#[test]
fn where_two_chains_reach_a_pen_the_walk_takes_the_one_vouched_for_first() {
    run(async {
        // the repo's order, not the order the DIDs sort in: every
        // implementation of the walk finds the same chain
        let mut root = repo().await;
        let root_did = root.did().to_owned();
        let pen = did_key();
        let mut ways = vec![repo().await, repo().await];
        ways.sort_by(|a, b| b.did().cmp(a.did()));
        let later_sorting = ways[0].did().to_owned();
        for way in &mut ways {
            let did = way.did().to_owned();
            vouch(&mut root, &did, None).await;
            vouch(way, &pen, None).await;
        }
        ways.push(root);
        let chain = walk_delegation_chain(&pen, &root_did, &ways, NOW).await;
        assert_eq!(chain.unwrap()[1].issuer, later_sorting);
    });
}

// Python refuses the same ones
// (`test_a_record_with_a_field_spelled_the_old_way_is_refused`)
#[test]
fn a_field_spelled_the_old_way_is_refused() {
    let with = |record: Value, field: &str, value: Value| {
        let Value::Map(mut fields) = record else {
            unreachable!("a record is a map");
        };
        fields.push((field.into(), value));
        Value::Map(fields)
    };
    let ends = || Value::from("2030-01-01T00:00:00Z");
    let grant = || Value::map(vec![("subject", Value::from(BOB_WEB))]);
    let read = Capability::from_value(&with(grant(), "expiresAt", ends())).unwrap();
    assert!(read.expires_at.is_some());
    assert_eq!(read.to_value().get("expiresAt"), Some(&ends()));
    for old in ["expires_at", "wg_public_key", "collections", "actions"] {
        assert_eq!(Capability::from_value(&with(grant(), old, ends())), None);
    }
    // nor is an expiry that is not text "no expiry"
    let odd = with(grant(), "expiresAt", Value::Integer(5));
    assert_eq!(Capability::from_value(&odd), None);

    let vouch = || Delegation::new("did:web:hub.example", BOB_WEB).to_value();
    let read = Delegation::from_value(&with(vouch(), "expiresAt", ends())).unwrap();
    assert!(read.expires_at.is_some());
    for old in ["expires_at", "served_at"] {
        assert_eq!(Delegation::from_value(&with(vouch(), old, ends())), None);
    }

    let ended = Revocation {
        subject: BOB_WEB.into(),
        capability_rkey: "3mz23jmkvekiw".into(),
        capability_cid: "bafyexample".into(),
        revoked_at: "2030-01-01T00:00:00Z".into(),
        reason: None,
    };
    assert_eq!(
        Revocation::from_value(&ended.to_value()),
        Some(ended.clone())
    );
    for old in ["capability_rkey", "capability_cid", "revoked_at"] {
        let record = with(ended.to_value(), old, ends());
        assert_eq!(Revocation::from_value(&record), None);
    }

    let channel = Attestation::new("one", did_key(), KEY_A, "2030-01-01T00:00:00Z", None).unwrap();
    assert!(Attestation::from_value(&channel.to_value()).is_some());
    for old in ["context_id", "ephemeral_did", "wg_public_key", "expires_at"] {
        let record = with(channel.to_value(), old, ends());
        assert_eq!(Attestation::from_value(&record), None);
    }
}

// Python reads the record the same way
// (`test_a_delegation_with_a_null_or_wrong_typed_field_is_not_one`)
#[test]
fn a_delegation_with_a_null_or_wrong_typed_field_is_not_one() {
    let record = |extra: Option<(&str, Value)>| {
        let mut fields = vec![
            ("$type", Value::from(DELEGATION_COLLECTION)),
            ("subject", Value::from("did:key:zExample")),
            ("issuer", Value::from("did:web:hub.example")),
        ];
        fields.extend(extra);
        Value::map(fields)
    };
    let plain = Delegation::from_value(&record(None)).unwrap();
    assert_eq!(plain.served_at, None);
    let at = Value::from("http://100.64.0.5:8000");
    let kept = Delegation::from_value(&record(Some(("servedAt", at)))).unwrap();
    assert_eq!(kept.served_at.as_deref(), Some("http://100.64.0.5:8000"));
    // and it goes back out as it came in
    assert_eq!(Delegation::from_value(&kept.to_value()), Some(kept));
    for field in ["servedAt", "note", "scope", "expiresAt"] {
        for wrong in [Value::Null, Value::Integer(5)] {
            let read = Delegation::from_value(&record(Some((field, wrong))));
            assert_eq!(read, None, "{field}");
        }
    }
}

#[cfg(any(feature = "http", feature = "axum"))]
#[tokio::test]
async fn run_reconciles_now_and_again_every_interval() {
    let me = peer().await;
    let alice = did_key();
    me.reconciler
        .grant(&alice, Grant::by_key(KEY_A))
        .await
        .unwrap();
    let looping = {
        let reconciler = me.reconciler.clone();
        tokio::spawn(async move { reconciler.run(std::time::Duration::ZERO).await })
    };
    // drift the loop must heal, twice, so at least once after a wait; a
    // zero interval is taken as the shortest one, not a spin
    for _ in 0..2 {
        me.interface.remove_peer(KEY_A).unwrap();
        me.interface.add_peer(KEY_B, "10.0.0.9/32").unwrap();
        let mut healed = false;
        for _ in 0..300 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            if me.on_interface().keys().collect::<Vec<_>>() == [KEY_A] {
                healed = true;
                break;
            }
        }
        assert!(healed, "the loop did not heal the interface");
    }
    looping.abort();
}

/// Connections that never were TCP, each with the address its tunnel says
/// it came from.
#[cfg(feature = "axum")]
struct InsideTheApp(tokio::sync::mpsc::Receiver<(tokio::io::DuplexStream, std::net::SocketAddr)>);

#[cfg(feature = "axum")]
impl axum::serve::Listener for InsideTheApp {
    type Io = tokio::io::DuplexStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.0.recv().await {
            Some(came) => came,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok((overlay_address(KEY_C).unwrap(), 8000).into())
    }
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn the_doorman_names_a_caller_on_a_listener_of_the_apps_own() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let server = PeerServer::builder(repo().await).tunnel_callers().build();
    let private = repo().await;
    let path = format!("{GET_REPO_PATH}?did={}", private.did());
    // asked in plain HTTP below, written out by hand
    let hosting = Hosting::gated().pq_tunnel(false);
    let gated = server.register(private, hosting).await.unwrap();
    Reconciler::new(gated, MemoryWireGuard::new(), KeyResolver)
        .grant(&did_key(), Grant::by_key(KEY_A))
        .await
        .unwrap();

    let (door, came) = tokio::sync::mpsc::channel(1);
    let serving = fastatp::server::Serving::on(InsideTheApp(came), server.router()).unwrap();
    assert_eq!(serving.local_addr().port(), 8000);

    let mut statuses = Vec::new();
    for key in [KEY_A, KEY_B] {
        let (mut near, far) = tokio::io::duplex(64 * 1024);
        let from = (overlay_address(key).unwrap(), 40000).into();
        door.send((far, from)).await.unwrap();
        let ask = format!("GET {path} HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n");
        near.write_all(ask.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        near.read_to_end(&mut answer).await.unwrap();
        statuses.push(String::from_utf8_lossy(&answer[9..12]).into_owned());
    }
    serving.stop().await;
    // the reader that was let in, and one that was not
    assert_eq!(statuses[0], "200");
    assert!(statuses[1].starts_with('4'), "{statuses:?}");
}
