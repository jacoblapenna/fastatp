//! docs/DIRECT.md: an app introduces alice and bob, steps aside, and their
//! two peers go on talking with nothing between them.

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Extension;
use fastatp::app::{Envelope, PeerApp};
use fastatp::authz::{overlay_address, Grant, MemoryWireGuard, Reconciler, WireGuardInterface};
use fastatp::identity::Identity;
use fastatp::lexicon::{Bytes, Lexicon};
use fastatp::proof::{self, Expect};
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{Hosting, OverPqTunnel, PeerServer, RepoHandle, Serving};
use fastatp::source::WebSocketSource;
use fastatp::tid::generate_tid;

type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The keys of the three WireGuard interfaces.
const ALICE_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
const BOB_KEY: &str = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";
const EVE_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

// docs: begin
// --- the records: yours, in your namespace ----------------------------------
/// The app to two people: would you like to meet?
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.meet.offer")]
struct Offer {
    #[lexicon(items(format = "did"))]
    between: Vec<String>,
}

/// One peer's answer: here is the room I made for the other, and my tunnel.
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.meet.yes")]
struct Yes {
    #[lexicon(format = "did")]
    to: String,
    #[lexicon(format = "did")]
    room: String,
    wg_key: String,
    endpoint: Option<String>, // host:port, from a side that can be reached
}

/// The app to one of them: the other's yes, still in its own signature.
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.meet.introduction")]
struct Introduction {
    #[lexicon(format = "did")]
    to: String,
    #[lexicon(format = "did")]
    who: String,
    yes: Bytes,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.chat.message")]
struct Message {
    text: String,
}

// --- the app: discovery only. It passes on what each of them signed ---------
/// (who, to whom) -> the signed yes
type Said = HashMap<(String, String), Vec<u8>>;

fn introduces(app: &PeerApp) {
    let said: Arc<Mutex<Said>> = Arc::default();
    let introducer = app.clone();
    app.on(Yes::NSID, move |mail: Envelope| {
        let (app, said) = (introducer.clone(), said.clone());
        async move {
            let (one, other) = (mail.issuer_did, Yes::from_value(&mail.record)?.to);
            let Some(copy) = app.mirror(&one).await else {
                return Ok(());
            };
            let proof = copy.prove(&mail.collection, &mail.rkey)?;
            drop(copy);
            let words = {
                let mut said = said.lock().unwrap();
                said.insert((one.clone(), other.clone()), proof.clone());
                match said.get(&(other.clone(), one.clone())) {
                    Some(theirs) => [(&one, &other, theirs.clone()), (&other, &one, proof)],
                    None => return Ok(()), // one yes is not a meeting
                }
            };
            for (to, who, yes) in words {
                let (to, who, yes) = (to.clone(), who.clone(), Bytes(yes));
                let word = Introduction { to, who, yes }.to_value()?;
                app.emit(Introduction::NSID, &generate_tid(), word).await?;
            }
            Ok(())
        }
    });
}

// --- each person's peer: the two that talk ----------------------------------
#[derive(Clone)]
struct OnePeer {
    me: PeerApp,
    introducer: String, // the app's DID: the only one whose offers count
    interface: Arc<MemoryWireGuard>, // on a real machine: WgTool::new("wg0")?
    state: PathBuf,
    // shows the person an offer, and answers true or false
    ask: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    address_of: Arc<dyn Fn(&str) -> String + Send + Sync>,
    endpoint: Option<String>,
    rooms: Arc<Mutex<HashMap<String, RepoHandle>>>, // by whom each is for
}

impl OnePeer {
    fn meets_people(&self) {
        let peer = self.clone();
        self.me.on(Offer::NSID, move |mail: Envelope| {
            let peer = peer.clone();
            async move { peer.offered(mail).await }
        });
        let peer = self.clone();
        self.me
            .on_ordered(Introduction::NSID, move |mail: Envelope| {
                let peer = peer.clone();
                async move { peer.introduced(mail).await }
            });
    }

    async fn offered(&self, mail: Envelope) -> Fallible<()> {
        let between = Offer::from_value(&mail.record)?.between;
        let me = self.me.did();
        if mail.issuer_did != self.introducer || !between.contains(&me) {
            return Ok(());
        }
        let Some(other) = between.into_iter().find(|did| *did != me) else {
            return Ok(());
        };
        if !(self.ask)(&other) {
            return Ok(());
        }
        // a private repo for this one reader; nobody is let in yet
        let its_own = Identity::builder()
            .state_dir(self.state.join(other.replace(':', "+")))
            .bootstrap()
            .await?;
        let pen = Some(its_own.signer().clone());
        let mut repo = Repo::open(its_own.did(), pen, its_own.storage().clone()).await?;
        repo.allow_only(["com.example.chat.*"])?;
        let room = self.me.server().register(repo, Hosting::gated()).await?;
        let yes = Yes {
            to: other.clone(),
            room: room.did().to_owned(),
            wg_key: self.interface.public_key()?,
            endpoint: self.endpoint.clone(),
        };
        self.rooms.lock().unwrap().insert(other, room);
        self.me.emit(Yes::NSID, &mail.rkey, yes.to_value()?).await?;
        Ok(())
    }

    async fn introduced(&self, mail: Envelope) -> Fallible<()> {
        let word = Introduction::from_value(&mail.record)?;
        if mail.issuer_did != self.introducer || word.to != self.me.did() {
            return Ok(());
        }
        let Some(room) = self.rooms.lock().unwrap().get(&word.who).cloned() else {
            return Ok(()); // somebody I never said yes to
        };
        // the yes must be signed by the one it is said to come from
        let expect = Expect::any().signer(&word.who);
        let signed = proof::verify(&word.yes.0, &KeyResolver, expect).await?;
        if signed.collection != Yes::NSID {
            return Ok(()); // signed, but not as a yes
        }
        let yes = Yes::from_value(&signed.record)?;
        if yes.to != self.me.did() {
            return Ok(()); // a yes to somebody else
        }
        Reconciler::new(room, self.interface.clone(), KeyResolver)
            .grant(&word.who, Grant::by_key(&yes.wg_key))
            .await?;
        if let Some(endpoint) = &yes.endpoint {
            self.interface.set_endpoint(&yes.wg_key, endpoint)?;
        }
        // from here on it is the two of them
        let source = WebSocketSource::at(&(self.address_of)(&yes.wg_key), &yes.room)?;
        self.me.follow(&yes.room, source.keep_trying()).await?;
        Ok(())
    }
}
// docs: end

/// The server as the owner of `caller`'s WireGuard key reaches it: every
/// request comes from the overlay address the key derives. It stands in for
/// the tunnel this test does not have, where the kernel checks the address by
/// the key.
async fn inside_the_tunnel(server: &PeerServer, caller: &str) -> Fallible<Serving> {
    let from = SocketAddr::new(IpAddr::V6(overlay_address(caller)?), 0);
    let router = server.clone().router();
    let router = router.layer(Extension(ConnectInfo(from)));
    // and over the post-quantum tunnel, as a reader at a tunnel address does
    let router = router.layer(Extension(OverPqTunnel(true)));
    Ok(Serving::start(router, "127.0.0.1:0").await?)
}

async fn an_app() -> PeerApp {
    let server = PeerServer::builder(common::repo().await)
        .tunnel_callers()
        .build();
    PeerApp::new(server, KeyResolver)
}

/// Wait for `app`'s copy of `did`'s repo to hold `path`.
async fn holds(app: &PeerApp, did: &str, path: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(copy) = app.mirror(did).await {
                if copy.entries().contains_key(path) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the record arrived");
}

type Heard = Arc<Mutex<Vec<(String, String)>>>;

#[tokio::test]
async fn two_people_meet_through_an_app_and_go_on_without_it() -> Fallible<()> {
    let folder = tempfile::tempdir()?;
    let (app, alice, bob, eve) = (
        an_app().await,
        an_app().await,
        an_app().await,
        an_app().await,
    );
    introduces(&app);
    let at_the_app = Serving::start(app.server().clone().router(), "127.0.0.1:0").await?;
    // alice's server as bob's tunnel reaches it, and bob's as alice's does
    let to_alice = inside_the_tunnel(alice.server(), BOB_KEY).await?;
    let to_bob = inside_the_tunnel(bob.server(), ALICE_KEY).await?;
    let inside = HashMap::from([
        (ALICE_KEY.to_owned(), to_alice.url()),
        (BOB_KEY.to_owned(), to_bob.url()),
    ]);

    let eves_did = eve.did();
    let asked: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let mut people = Vec::new();
    for (me, key, endpoint) in [
        (&alice, ALICE_KEY, Some("203.0.113.7:51820".to_owned())),
        (&bob, BOB_KEY, None),
    ] {
        let (eve, inside) = (eves_did.clone(), inside.clone());
        let (asker, questions) = (me.did(), asked.clone());
        let peer = OnePeer {
            me: me.clone(),
            introducer: app.did(),
            interface: Arc::new(MemoryWireGuard::with_public_key(key)?),
            state: folder.path().join(me.did().replace(':', "+")),
            ask: Arc::new(move |other| {
                questions
                    .lock()
                    .unwrap()
                    .push((asker.clone(), other.to_owned()));
                other != eve
            }),
            address_of: Arc::new(move |key| inside[key].clone()),
            endpoint,
            rooms: Arc::default(),
        };
        peer.meets_people();
        let heard = Heard::default();
        let ears = heard.clone();
        me.on(Message::NSID, move |mail: Envelope| {
            let ears = ears.clone();
            async move {
                let text = Message::from_value(&mail.record)?.text;
                ears.lock().unwrap().push((mail.issuer_did, text));
                Ok(())
            }
        });
        let source = WebSocketSource::at(&at_the_app.url(), &app.did())?;
        me.follow(&app.did(), source).await?;
        // the public repo each of them answers in
        app.follow(&me.did(), common::Local::of(me.server()))
            .await?;
        people.push((peer, heard));
    }
    let [(as_alice, alice_heard), (as_bob, bob_heard)] = <[_; 2]>::try_from(people).ok().unwrap();

    // eve is offered to alice, which says no; bob is offered, and both say yes
    let between = vec![alice.did(), eves_did.clone()];
    let offer = Offer { between }.to_value()?;
    app.emit(Offer::NSID, "alice-eve", offer).await?;
    let between = vec![alice.did(), bob.did()];
    let offer = Offer { between }.to_value()?;
    app.emit(Offer::NSID, "alice-bob", offer).await?;
    common::until("the meeting", || {
        [&as_alice, &as_bob]
            .iter()
            .all(|who| !who.interface.peers().unwrap().is_empty())
    })
    .await;
    assert!(!as_alice.rooms.lock().unwrap().contains_key(&eves_did));

    // an introducer that puts eve's key in alice's place is caught
    let forged = Yes {
        to: bob.did(),
        room: eves_did.clone(),
        wg_key: EVE_KEY.to_owned(),
        endpoint: None,
    };
    app.follow(&eves_did, common::Local::of(eve.server()))
        .await?;
    eve.emit(Yes::NSID, "forged", forged.to_value()?).await?;
    holds(&app, &eves_did, &format!("{}/forged", Yes::NSID)).await;
    let proof = app
        .mirror(&eves_did)
        .await
        .unwrap()
        .prove(Yes::NSID, "forged")?;
    let word = Introduction {
        to: bob.did(),
        who: alice.did(),
        yes: Bytes(proof),
    };
    app.emit(Introduction::NSID, "forged", word.to_value()?)
        .await?;
    // introductions are handled in order, so once bob is asked about an offer
    // made after the forged one, the forged one is dealt with
    let between = vec![bob.did(), eves_did.clone()];
    let offer = Offer { between }.to_value()?;
    app.emit(Offer::NSID, "bob-eve", offer).await?;
    let about_eve = (bob.did(), eves_did.clone());
    common::until("the question about eve", || {
        asked.lock().unwrap().contains(&about_eve)
    })
    .await;
    let admitted: Vec<_> = as_bob.interface.peers()?.into_keys().collect();
    assert_eq!(admitted, [ALICE_KEY]);

    // the app is gone. The two peers talk
    alice.unfollow(&app.did()).await;
    bob.unfollow(&app.did()).await;
    app.close().await;
    at_the_app.stop().await;
    let from_alice = as_alice.rooms.lock().unwrap()[&bob.did()].clone();
    let from_bob = as_bob.rooms.lock().unwrap()[&alice.did()].clone();
    for (room, heard, text) in [
        (&from_alice, &bob_heard, "hello bob"),
        (&from_bob, &alice_heard, "hello alice"),
    ] {
        let text = text.to_owned();
        let message = Message { text: text.clone() }.to_value()?;
        room.put_record(Message::NSID, &generate_tid(), message)
            .await?;
        let expected = [(room.did().to_owned(), text)];
        common::until("the message", || *heard.lock().unwrap() == expected).await;
    }
    // only the side that said where it is has an endpoint set for it
    let set = as_bob.interface.endpoints();
    assert_eq!(set.get(ALICE_KEY).unwrap(), "203.0.113.7:51820");
    assert!(as_alice.interface.endpoints().is_empty());

    for who in [&alice, &bob, &eve] {
        who.close().await;
    }
    Ok(())
}
