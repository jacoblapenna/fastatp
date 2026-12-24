//! A Bluesky account on a machine of your own. The guide that goes with it
//! is `examples/bluesky_peer/README.md`.
//!
//!   bluesky_peer init  --state DIR [--domain DOMAIN]
//!   bluesky_peer hub   --state DIR --device NAME=DID...
//!   bluesky_peer serve --state DIR --hub DID [--name TEXT] [--bio TEXT]
//!   bluesky_peer post  --state DIR TEXT
//!
//! Three peers, each with its own key and its own repo:
//!
//! - the **public peer** (`serve`) is the account, a `did:web`. Its repo is
//!   the one Bluesky reads;
//! - the **hub** (`hub`) runs beside it on the same machine and is private.
//!   Its repo names your devices, so that the public one does not. It is a
//!   hub because more of them can join: a laptop, a phone, whatever else you
//!   delegate to;
//! - a **device** (`post`), your laptop, is a private peer too, on a machine
//!   of its own. It writes a post in its own repo.
//!
//! A post goes device, hub, public peer. What travels is a proof: the
//! record, with the device's signature. The hub checks it and passes the same
//! bytes on. The public peer checks it again, and that its own repo vouches
//! for the hub and the hub's repo for the device. Then it writes the same
//! record into the public repo, signed with the account's key, which is
//! never sent anywhere.
//!
//! This is enough to get a post up and no more. It does not delete, reply,
//! mark links, or hear what others say.

use std::collections::HashMap;
use std::error::Error;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use fastatp::app::{push_proof, AppError, PeerApp, PUSH_INTAKE_PATH};
use fastatp::authz::{Delegation, DELEGATION_COLLECTION};
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::lexicon::Lexicon;
use fastatp::proof::{self, Expect, VerifiedRecord};
use fastatp::resolver::default_resolver;
use fastatp::server::{Documents, Serving};
use fastatp::tid::generate_tid;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::routing::post;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

type Fallible<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// The one port a tunnel points at.
const PUBLIC: &str = "127.0.0.1:8100";
/// Where devices push. Only your own machines may reach it.
const HUB: &str = "127.0.0.1:8101";
/// Where the hub pushes. Nothing outside this machine may reach it.
const INTAKE: &str = "127.0.0.1:8102";

// ---- what is written -------------------------------------------------------

/// A Bluesky post, as much of one as this writes. The record's shape is
/// Bluesky's, so it is kept here: the library ships no application's.
#[derive(Lexicon)]
#[lexicon(nsid = "app.bsky.feed.post")]
struct Post {
    #[lexicon(max_length = 3000, max_graphemes = 300)]
    text: String,
    #[lexicon(rename = "createdAt", format = "datetime")]
    created_at: String,
}

/// The account's profile, under the key `self`.
#[derive(Lexicon)]
#[lexicon(nsid = "app.bsky.actor.profile", key = "literal:self")]
struct Profile {
    #[lexicon(rename = "displayName", max_length = 640, max_graphemes = 64)]
    name: String,
    #[lexicon(rename = "description", max_length = 2560, max_graphemes = 256)]
    bio: String,
}

/// Who may message the account.
const MESSAGES: &str = "chat.bsky.actor.declaration";

/// Refuse anything but a post with a text and a time, and nothing else in it.
fn check(asked: &VerifiedRecord) -> Result<(), String> {
    if asked.collection != Post::NSID {
        return Err(format!("{} is not for a device to write", asked.collection));
    }
    fastatp::syntax::tid(&asked.rkey).map_err(|error| error.to_string())?;
    let post = Post::from_value(&asked.record).map_err(|error| error.to_string())?;
    // made again from what was read, it is the same only if nothing was left out
    let again = post.to_value().map_err(|error| error.to_string())?;
    if again != asked.record || post.text.trim().is_empty() {
        return Err("a post here is a text and a time, and nothing else".into());
    }
    Ok(())
}

// ---- the public peer -------------------------------------------------------

struct Public {
    app: PeerApp,
    did: String,
    tunnel: Serving,
    intake: Serving,
}

/// Open the account's identity, never making one, and serve its repo on
/// `tunnel` and the hub's way in on `intake`. `hub` is the hub's DID and the
/// origin its repo is served at.
async fn serve(
    state: &str,
    hub: (&str, &str),
    profile: Option<(&str, &str)>,
    tunnel: TcpListener,
    intake: TcpListener,
) -> Fallible<Public> {
    let mut me = Identity::builder().state_dir(state).load().await?;
    let domain = me
        .domain()
        .ok_or("serve needs an identity with a --domain")?;
    let domain = domain.to_owned();
    // all this repo is for: a record of another type is refused before it is signed
    me.repo_mut()
        .allow_only([Post::NSID, Profile::NSID, MESSAGES, DELEGATION_COLLECTION])?;

    // the files that say who this is: the handle, the key, and where the repo is
    let document = me
        .document_builder()?
        .handle(&domain)
        .pds_endpoint(format!("https://{domain}"))
        .build()?;
    let documents = Arc::new(Documents::new());
    documents.publish_with(&me, document)?;
    let did = me.did().to_owned();
    // a relay asks describeServer before it reads a host
    let server = me
        .try_create_server_with(|server| server.identity_documents(documents).describe_server(&did))
        .await?;
    let app = PeerApp::new(server.clone(), default_resolver()?);

    // the public repo vouches for the hub alone, at an address on this machine
    let (hub_did, hub_at) = hub;
    let vouch = Delegation::new(&did, hub_did).served_at(hub_at).to_value();
    delegate(&app, vec![("hub".to_owned(), vouch)]).await?;
    // read the hub's repo, and keep reading it, to learn who the devices are;
    // a hub that starts after this is tried until it is there
    app.follow_delegates().await?;
    if let Some((name, bio)) = profile {
        show_profile(&app, name, bio).await?;
    }

    let asks = Arc::new(Asks {
        app: app.clone(),
        hub: hub_did.to_owned(),
        one_at_a_time: Mutex::new(()),
    });
    let way_in = server.clone().router().route(
        PUSH_INTAKE_PATH,
        post(move |body: Bytes| async move { asks.write(&body).await }),
    );
    let intake = Serving::on(intake, way_in)?;
    // the server's own routes and nothing else, so nothing is pushed through the tunnel
    server.announce().await?;
    let tunnel = Serving::on(tunnel, server.router())?;
    Ok(Public {
        app,
        did,
        tunnel,
        intake,
    })
}

struct Asks {
    app: PeerApp,
    hub: String,
    one_at_a_time: Mutex<()>,
}

impl Asks {
    /// Write a device's post into the public repo, under the key it has in
    /// the device's. When this answers that it is written, it is public.
    async fn write(&self, pushed: &[u8]) -> Answer {
        let asked = match verified(pushed).await {
            Ok(asked) => asked,
            Err(answer) => return answer,
        };
        // the hub speaks for the account too, and may ask for nothing itself
        let me = self.app.did();
        if [&me, &self.hub].contains(&&asked.did) || !self.app.speaks_for(&asked.did, &me).await {
            return refused(&asked.did, "not a device of this account");
        }
        if let Err(why) = check(&asked) {
            return refused(&asked.did, &why);
        }
        let _one = self.one_at_a_time.lock().await;
        let held = {
            let own = self.app.server().primary();
            let repo = own.repo().await;
            repo.get_record(&asked.collection, &asked.rkey)
        };
        // a proof is sound for ever, so one pushed again changes nothing. A
        // peer that could delete a post would have to remember that it did
        match held {
            Err(error) => return failed(&error),
            Ok(Some(held)) if held == asked.record => return (StatusCode::OK, "written".into()),
            Ok(Some(_)) => return refused(&asked.did, "that key is taken"),
            Ok(None) => {}
        }
        match self
            .app
            .emit(&asked.collection, &asked.rkey, asked.record)
            .await
        {
            Ok(_) => {
                println!("wrote at://{me}/{}/{}", asked.collection, asked.rkey);
                (StatusCode::OK, "written".into())
            }
            Err(error) => failed(&error),
        }
    }
}

/// Write the profile, if it does not say this already. It goes with a record
/// that says nobody may message the account: Bluesky's messages are read by
/// logging in, and there is nothing here to log in to.
async fn show_profile(app: &PeerApp, name: &str, bio: &str) -> Fallible<()> {
    // one Bluesky would not take is refused here, before anything is written
    let profile = Profile {
        name: name.to_owned(),
        bio: bio.to_owned(),
    }
    .to_value()?;
    let own = app.server().primary();
    let held = own.repo().await.get_record(Profile::NSID, "self")?;
    if held.as_ref() == Some(&profile) {
        return Ok(());
    }
    let quiet = Value::map(vec![
        ("$type", Value::from(MESSAGES)),
        ("allowIncoming", Value::from("none")),
    ]);
    app.emit(MESSAGES, "self", quiet).await?;
    app.emit(Profile::NSID, "self", profile).await?;
    println!("the profile is published");
    Ok(())
}

// ---- the hub ---------------------------------------------------------------

/// Open the hub's identity, make its repo name `devices` and nobody else, and
/// serve that repo and the devices' way in on `listener`. `public` is the
/// origin of the public peer's intake.
async fn hub(
    state: &str,
    devices: &[(String, String)],
    public: &str,
    listener: TcpListener,
) -> Fallible<(PeerApp, Serving)> {
    let mut me = Identity::builder().state_dir(state).load().await?;
    private(&me, state)?;
    // the list of devices, and never their posts
    me.repo_mut().allow_only([DELEGATION_COLLECTION])?;
    let did = me.did().to_owned();
    let server = me.create_server().await?;
    let app = PeerApp::new(server.clone(), default_resolver()?);
    let named = devices
        .iter()
        .map(|(name, device)| (name.clone(), Delegation::new(&did, device).to_value()));
    delegate(&app, named.collect()).await?;

    let (hub, to) = (app.clone(), format!("{public}{PUSH_INTAKE_PATH}"));
    let router = server.router().route(
        PUSH_INTAKE_PATH,
        post(move |body: Bytes| {
            let (hub, to) = (hub.clone(), to.clone());
            async move { pass_on(&hub, &to, &body).await }
        }),
    );
    Ok((app, Serving::on(listener, router)?))
}

/// Pass a device's proof on as it came, or refuse it. The public peer's
/// answer is the device's answer.
async fn pass_on(hub: &PeerApp, to: &str, pushed: &[u8]) -> Answer {
    let asked = match verified(pushed).await {
        Ok(asked) => asked,
        Err(answer) => return answer,
    };
    let me = hub.did();
    if asked.did == me || !hub.speaks_for(&asked.did, &me).await {
        return refused(&asked.did, "not a device of this hub");
    }
    match push_proof(to, pushed).await {
        Ok(()) => (StatusCode::OK, "written".into()),
        Err(AppError::PushRefused { status, reason }) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, reason)
        }
        Err(error) => (StatusCode::BAD_GATEWAY, format!("the public peer: {error}")),
    }
}

// ---- a device --------------------------------------------------------------

/// Write a post in this device's own repo, and push the proof of it to the
/// hub at the origin `hub`. Answers the post's key, the same in the public repo.
async fn post_from(state: &str, hub: &str, text: &str) -> Fallible<String> {
    let mut me = Identity::builder().state_dir(state).load().await?;
    private(&me, state)?;
    let post = Post {
        text: text.to_owned(),
        created_at: now(),
    };
    let rkey = generate_tid();
    let repo = me.repo_mut();
    repo.allow_only([Post::NSID])?;
    repo.put_record(Post::NSID, &rkey, post.to_value()?).await?;
    let proof = repo.prove(Post::NSID, &rkey)?;
    let Err(error) = push_proof(&format!("{hub}{PUSH_INTAKE_PATH}"), &proof).await else {
        return Ok(rkey);
    };
    // it went nowhere, so this device keeps no copy of it
    repo.delete_record(Post::NSID, &rkey).await?;
    Err(match error {
        AppError::PushRefused { status, reason } if status < 500 => format!("refused: {reason}"),
        error => format!("no clear answer, so look before you post it again: {error}"),
    }
    .into())
}

// ---- what they share -------------------------------------------------------

/// What a push is answered: what became of it.
type Answer = (StatusCode, String);

/// The record a proof holds, once its signature is checked. Every key asked
/// about here is a `did:key`, which is read from its own name.
async fn verified(pushed: &[u8]) -> Result<VerifiedRecord, Answer> {
    let resolver = default_resolver().map_err(|error| failed(&error))?;
    proof::verify(pushed, &resolver, Expect::any())
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("not a sound proof: {error}"),
            )
        })
}

fn refused(did: &str, why: &str) -> Answer {
    println!("refused {did}: {why}");
    (StatusCode::FORBIDDEN, why.to_owned())
}

fn failed(error: &dyn Error) -> Answer {
    println!("failed: {error}");
    (StatusCode::INTERNAL_SERVER_ERROR, "it failed here".into())
}

/// Make `app`'s repo hold exactly these delegations, by name. The records
/// are the permission: one that is gone is a device that is out.
async fn delegate(app: &PeerApp, wanted: Vec<(String, Value)>) -> Fallible<()> {
    let own = app.server().primary();
    let mut held = HashMap::new();
    {
        let repo = own.repo().await;
        for (name, _) in repo.list_records(DELEGATION_COLLECTION) {
            let record = repo.get_record(DELEGATION_COLLECTION, &name)?;
            held.insert(name, record);
        }
    }
    for (name, record) in wanted {
        if held.remove(&name).flatten().as_ref() != Some(&record) {
            println!("{name} is let in");
            app.emit(DELEGATION_COLLECTION, &name, record).await?;
        }
    }
    for name in held.keys() {
        println!("{name} is out");
        own.delete_record(DELEGATION_COLLECTION, name).await?;
    }
    Ok(())
}

/// The hub and a device are a `did:key`: the account is neither.
fn private(me: &Identity, state: &str) -> Fallible<()> {
    match me.did().starts_with("did:key:") {
        true => Ok(()),
        false => Err(format!("{state} holds {}, the account", me.did()).into()),
    }
}

/// Now, as atproto writes a time: `2026-12-24T18:04:05Z`.
fn now() -> String {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    let secs = since.unwrap_or_default().as_secs();
    // the date from a count of days (Howard Hinnant's algorithm)
    let (z, rest) = (secs / 86_400 + 719_468, secs % 86_400);
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (rest / 3600, rest % 3600 / 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---- the command line ------------------------------------------------------

/// Make an identity, or show the one that is there. With a domain it is the
/// account, a `did:web`, and its rotation key is shown, once.
async fn init(state: &str, domain: Option<&str>) -> Fallible<String> {
    let mut builder = Identity::builder().state_dir(state);
    if let Some(domain) = domain {
        if fastatp::handle::normalize(domain)? != domain {
            return Err("write the domain in small letters, as your handle will be".into());
        }
        builder = builder.domain(domain);
    }
    let mut me = builder.bootstrap().await?;
    if let Some(key) = me.take_rotation_private_key() {
        let hex: String = key
            .secret_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!("ROTATION KEY, shown once. Store it, and not on this machine:\n\n  {hex}\n");
    }
    if me.domain() != domain {
        return Err(format!("{state} holds {} already", me.did()).into());
    }
    println!("{}", me.did());
    Ok(me.did().to_owned())
}

const USAGE: &str = "\
bluesky_peer init  --state DIR [--domain DOMAIN]
bluesky_peer hub   --state DIR --device NAME=DID...
bluesky_peer serve --state DIR --hub DID [--name TEXT] [--bio TEXT]
bluesky_peer post  --state DIR TEXT";

/// One process to a state directory: two would be two writers on one repo.
/// It is let go when the process ends, however it ends.
fn hold(state: &str) -> Fallible<std::fs::File> {
    let lock = std::fs::File::create(std::path::Path::new(state).join("lock"))
        .map_err(|error| format!("{state}: {error}. Has `init` been run?"))?;
    lock.try_lock()
        .map_err(|_| format!("{state} is in use by another bluesky_peer"))?;
    Ok(lock)
}

async fn run() -> Fallible<()> {
    let mut given = std::env::args().skip(1);
    let command = given.next().ok_or(USAGE)?;
    let allowed: &[&str] = match command.as_str() {
        "init" => &["--state", "--domain"],
        "hub" => &["--state", "--device"],
        "serve" => &["--state", "--hub", "--name", "--bio"],
        "post" => &["--state"],
        _ => return Err(USAGE.into()),
    };
    let (mut options, mut words) = (HashMap::<String, Vec<String>>::new(), Vec::new());
    while let Some(one) = given.next() {
        if allowed.contains(&one.as_str()) {
            let value = given.next().ok_or(USAGE)?;
            options.entry(one).or_default().push(value);
        } else if command == "post" && !one.starts_with("--") {
            words.push(one);
        } else {
            return Err(format!("not known here: {one}\n\n{USAGE}").into());
        }
    }
    let option = |name: &str| Some(options.get(name)?.first()?.as_str());
    let state = option("--state").ok_or(USAGE)?;

    if command == "init" {
        init(state, option("--domain")).await?;
        return Ok(());
    }
    let _held = hold(state)?;
    match command.as_str() {
        "post" => {
            let rkey = post_from(state, &format!("http://{HUB}"), &words.join(" ")).await?;
            println!("posted {rkey}");
        }
        "hub" => {
            let mut devices = Vec::new();
            for device in options.get("--device").into_iter().flatten() {
                let (name, did) = device.split_once('=').ok_or("--device is NAME=DID")?;
                fastatp::syntax::record_key(name)?;
                fastatp::syntax::did(did)?;
                devices.push((name.to_owned(), did.to_owned()));
            }
            let listener = TcpListener::bind(HUB).await?;
            let (app, _serving) =
                hub(state, &devices, &format!("http://{INTAKE}"), listener).await?;
            println!("hub {} on {HUB}", app.did());
            tokio::signal::ctrl_c().await?;
        }
        _ => {
            let hub = option("--hub").ok_or(USAGE)?;
            fastatp::syntax::did(hub)?;
            let profile = option("--name").map(|name| (name, option("--bio").unwrap_or("")));
            let (tunnel, intake) = (
                TcpListener::bind(PUBLIC).await?,
                TcpListener::bind(INTAKE).await?,
            );
            let peer = serve(
                state,
                (hub, &format!("http://{HUB}")),
                profile,
                tunnel,
                intake,
            )
            .await?;
            println!("serving {} on {}", peer.did, peer.tunnel.url());
            println!("the hub pushes to {}", peer.intake.url());
            tokio::signal::ctrl_c().await?;
            peer.app.close().await;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use fastatp::resolver::WebResolver;
    use fastatp::resolver::{ContinuityResolver, Fetch, FetchError, HttpFetch, Response};
    use fastatp::BoxFuture;
    use tempfile::TempDir;

    const DOMAIN: &str = "alice.example.com";

    /// The network as Bluesky sees it: the domain is the tunnel's port.
    struct Outside(HttpFetch, String);

    impl Fetch for Outside {
        fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>> {
            Box::pin(async move {
                let path = url
                    .strip_prefix("https://alice.example.com")
                    .expect("only this host");
                self.0.get(&format!("{}{path}", self.1)).await
            })
        }
    }

    struct Up {
        dir: TempDir,
        public: Public,
        hub: (PeerApp, Serving),
        laptop: String,
    }

    impl Up {
        async fn new() -> Up {
            let dir = tempfile::tempdir().unwrap();
            let state = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
            init(&state("public"), Some(DOMAIN)).await.unwrap();
            let hub_did = init(&state("hub"), None).await.unwrap();
            let laptop = init(&state("laptop"), None).await.unwrap();
            let any = || TcpListener::bind("127.0.0.1:0");
            let (at_hub, tunnel, intake) = (
                any().await.unwrap(),
                any().await.unwrap(),
                any().await.unwrap(),
            );
            let hub_at = format!("http://{}", at_hub.local_addr().unwrap());
            // the public peer first: it goes on trying until the hub is there
            let to = format!("http://{}", intake.local_addr().unwrap());
            let public = serve(
                &state("public"),
                (&hub_did, &hub_at),
                Some(("Alice", "hi")),
                tunnel,
                intake,
            )
            .await
            .unwrap();
            let devices = [("laptop".to_owned(), laptop.clone())];
            let hub = hub(&state("hub"), &devices, &to, at_hub).await.unwrap();
            let up = Up {
                dir,
                public,
                hub,
                laptop,
            };
            up.until(true).await;
            up
        }

        fn state(&self, name: &str) -> String {
            self.dir.path().join(name).to_string_lossy().into_owned()
        }

        /// Wait until the account has, or has not, the laptop as a device.
        async fn until(&self, a_device: bool) {
            for _ in 0..400 {
                let public = &self.public;
                if public.app.speaks_for(&self.laptop, &public.did).await == a_device {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("the public peer never heard it from the hub");
        }

        /// Sign `record` in the repo of `who`, and give the proof.
        async fn signed(&self, who: &str, collection: &str, rkey: &str, record: Value) -> Vec<u8> {
            let state = self.state(who);
            let mut me = Identity::builder()
                .state_dir(state)
                .bootstrap()
                .await
                .unwrap();
            me.repo_mut()
                .put_record(collection, rkey, record)
                .await
                .unwrap();
            me.repo().prove(collection, rkey).unwrap()
        }

        async fn posts(&self) -> usize {
            let own = self.public.app.server().primary();
            let repo = own.repo().await;
            repo.list_records(Post::NSID).len()
        }
    }

    fn a_post(text: &str) -> Value {
        let created_at = now();
        let text = text.to_owned();
        Post { text, created_at }.to_value().unwrap()
    }

    async fn push(origin: &str, proof: &[u8]) -> Result<(), AppError> {
        push_proof(&format!("{origin}{PUSH_INTAKE_PATH}"), proof).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_post_from_the_laptop_is_the_accounts_own_to_anyone_outside() {
        let up = Up::new().await;
        let rkey = post_from(&up.state("laptop"), &up.hub.1.url(), "hello, world")
            .await
            .unwrap();

        // read as a stranger reads it: the key from the domain, the post from the repo
        let http = HttpFetch::new().unwrap();
        let fetch = Arc::new(Outside(http, up.public.tunnel.url()));
        let read = |collection: &'static str, rkey: String| {
            let fetch = fetch.clone();
            async move {
                let url = format!(
                    "https://{DOMAIN}/xrpc/com.atproto.sync.getRecord\
                     ?did=did:web:{DOMAIN}&collection={collection}&rkey={rkey}"
                );
                let answer = fetch.get(&url).await.unwrap();
                let base = Arc::new(WebResolver::new(fetch.clone()));
                let resolver = ContinuityResolver::new(base, fetch);
                proof::verify(&answer.body, &resolver, Expect::any())
                    .await
                    .unwrap()
            }
        };
        let seen = read(Post::NSID, rkey).await;
        assert_eq!(seen.did, format!("did:web:{DOMAIN}"));
        assert_eq!(
            seen.record.get("text").unwrap().as_str(),
            Some("hello, world")
        );
        let profile = read(Profile::NSID, "self".into()).await;
        assert_eq!(
            profile.record.get("displayName").unwrap().as_str(),
            Some("Alice")
        );

        // all it says of the devices is a hub, at an address nobody else can use
        let own = up.public.app.server().primary();
        let public = own.repo().await;
        let named = public.list_records(DELEGATION_COLLECTION);
        assert_eq!(
            named
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["hub"]
        );
        let vouch = public
            .get_record(DELEGATION_COLLECTION, "hub")
            .unwrap()
            .unwrap();
        assert_eq!(
            vouch.get("subject").unwrap().as_str(),
            Some(up.hub.0.did().as_str())
        );
        assert_eq!(
            vouch.get("servedAt").unwrap().as_str(),
            Some(up.hub.1.url().as_str())
        );
        let whole = public.export_car().unwrap();
        let laptop = up.laptop.as_bytes();
        assert!(!whole.windows(laptop.len()).any(|bytes| bytes == laptop));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_but_a_devices_plain_post_is_written() {
        let up = Up::new().await;
        let (hub, intake) = (up.hub.1.url(), up.public.intake.url());
        let key = generate_tid();
        let good = up.signed("laptop", Post::NSID, &key, a_post("once")).await;
        // the tunnel's port has no way in
        assert!(push(&up.public.tunnel.url(), &good).await.is_err());
        assert_eq!(up.posts().await, 0);
        // the same post again is the same post, and another under its key is refused
        push(&hub, &good).await.unwrap();
        push(&hub, &good).await.unwrap();
        let other = up.signed("laptop", Post::NSID, &key, a_post("twice")).await;
        assert!(push(&hub, &other).await.is_err());

        let mut labelled = a_post("look");
        if let Value::Map(fields) = &mut labelled {
            fields.push(("labels".into(), Value::from("hidden")));
        }
        let long = Value::map(vec![
            ("$type", Value::from(Post::NSID)),
            ("text", Value::from("x".repeat(301).as_str())),
            ("createdAt", Value::from(now().as_str())),
        ]);
        let profile = Value::map(vec![("$type", Value::from(Profile::NSID))]);
        for (who, collection, rkey, record) in [
            ("laptop", Post::NSID, generate_tid(), labelled),
            ("laptop", Post::NSID, generate_tid(), long),
            ("laptop", Post::NSID, generate_tid(), a_post(" ")),
            ("laptop", Post::NSID, "not-a-tid".into(), a_post("hi")),
            ("laptop", Profile::NSID, "self".into(), profile),
            ("stranger", Post::NSID, generate_tid(), a_post("let me in")),
        ] {
            let proof = up.signed(who, collection, &rkey, record).await;
            for origin in [&hub, &intake] {
                let answer = push(origin, &proof).await;
                let no = matches!(answer, Err(AppError::PushRefused { status: 403, .. }));
                assert!(no, "{who} {collection}/{rkey}: {answer:?}");
            }
        }
        assert!(push(&hub, b"not a proof").await.is_err());
        // and a key the public repo vouches for itself, as it does the hub's, may
        // not post either: the public peer is asked with the laptop as its hub
        let asks = Asks {
            app: up.public.app.clone(),
            hub: up.laptop.clone(),
            one_at_a_time: Mutex::new(()),
        };
        let key = generate_tid();
        let post = up
            .signed("laptop", Post::NSID, &key, a_post("I am the hub"))
            .await;
        assert_eq!(asks.write(&post).await.0, StatusCode::FORBIDDEN);
        assert_eq!(up.posts().await, 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_device_taken_off_the_hub_is_out_and_nothing_public_says_so() {
        let up = Up::new().await;
        let rev = |app: PeerApp| async move {
            let own = app.server().primary();
            let repo = own.repo().await;
            repo.rev().to_owned()
        };
        let before = rev(up.public.app.clone()).await;
        delegate(&up.hub.0, Vec::new()).await.unwrap();
        up.until(false).await;
        for origin in [up.hub.1.url(), up.public.intake.url()] {
            let error = post_from(&up.state("laptop"), &origin, "still here?").await;
            assert!(error.unwrap_err().to_string().starts_with("refused"));
        }
        assert_eq!(rev(up.public.app.clone()).await, before);
        // it was refused, so the laptop kept no copy
        let laptop = Identity::builder()
            .state_dir(up.state("laptop"))
            .load()
            .await
            .unwrap();
        assert!(laptop.repo().list_records(Post::NSID).is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_profile_too_long_for_bluesky_changes_nothing() {
        let up = Up::new().await;
        for (name, bio) in [
            ("x".repeat(65), String::new()),
            ("A".into(), "x".repeat(257)),
        ] {
            assert!(show_profile(&up.public.app, &name, &bio).await.is_err());
        }
        let own = up.public.app.server().primary();
        let held = own.repo().await.get_record(Profile::NSID, "self");
        let name = held.unwrap().unwrap();
        assert_eq!(name.get("displayName").unwrap().as_str(), Some("Alice"));
    }

    #[test]
    fn a_time_is_one_atproto_takes() {
        fastatp::syntax::datetime(&now()).unwrap();
    }
}
