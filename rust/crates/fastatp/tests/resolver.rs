//! Resolvers: what is fetched from where, what is cached for how long, and
//! which documents are refused. The network is a table of answers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastatp::crypto::{
    encode_did_key, AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::json;
use fastatp::resolver::{
    chain, signing_key, ContinuityResolver, Fetch, FetchError, KeyResolver, PlcResolver,
    ResolveError, Resolver, Response, WebResolver,
};
use fastatp::BoxFuture;

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(future)
}

/// A network that answers from a table and remembers what was asked.
#[derive(Default)]
struct Net {
    pages: Mutex<HashMap<String, Result<Response, &'static str>>>,
    asked: Mutex<Vec<String>>,
}

impl Net {
    fn serve(&self, url: &str, status: u16, cache_control: Option<&str>, body: &Value) {
        let body = serde_json::to_vec(&json::from_value(body)).unwrap();
        self.serve_raw(url, status, cache_control, body);
    }
    fn serve_raw(&self, url: &str, status: u16, cache_control: Option<&str>, body: Vec<u8>) {
        let mut response = Response::new(status, body);
        response.cache_control = cache_control.map(str::to_owned);
        self.pages
            .lock()
            .unwrap()
            .insert(url.to_owned(), Ok(response));
    }
    fn fail(&self, url: &str, how: &'static str) {
        self.pages.lock().unwrap().insert(url.to_owned(), Err(how));
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Fetch for Net {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>> {
        Box::pin(async move {
            self.asked.lock().unwrap().push(url.to_owned());
            match self.pages.lock().unwrap().get(url) {
                Some(Ok(response)) => Ok(response.clone()),
                Some(Err("timeout")) => Err(FetchError::Timeout("no answer".into())),
                Some(Err(how)) => Err(FetchError::Failed((*how).into())),
                None => Ok(Response::new(404, Vec::new())),
            }
        })
    }
}

fn document(did: &str, pen: &Signer) -> Value {
    Value::map(vec![
        ("id", Value::from(did)),
        (
            "verificationMethod",
            Value::Array(vec![Value::map(vec![
                ("id", Value::from(format!("{did}#atproto").as_str())),
                ("type", Value::from("Multikey")),
                ("controller", Value::from(did)),
                ("publicKeyMultibase", Value::from(pen.multikey().as_str())),
            ])]),
        ),
    ])
}

const DID: &str = "did:web:alice.example";
const URL: &str = "https://alice.example/.well-known/did.json";

#[test]
fn a_did_key_resolves_from_its_own_name() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let document = KeyResolver.resolve(&pen.did_key()).await.unwrap();
        assert_eq!(signing_key(&document).unwrap(), pen.public_key());
        let miss = KeyResolver.resolve(DID).await.unwrap_err();
        assert!(miss.is_not_found());
    });
}

#[test]
fn a_did_web_is_fetched_checked_and_cached_as_long_as_allowed() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let net = Arc::new(Net::default());
        net.serve(URL, 200, Some("max-age=60"), &document(DID, &pen));
        let resolver = WebResolver::new(net.clone());

        let first = resolver.resolve(DID).await.unwrap();
        assert_eq!(signing_key(&first).unwrap(), pen.public_key());
        assert_eq!(resolver.resolve(DID).await.unwrap(), first);
        assert_eq!(net.asked(), [URL]); // the second came from the cache

        // an identity event says the cache is stale
        resolver.invalidate(DID);
        resolver.resolve(DID).await.unwrap();
        assert_eq!(net.asked().len(), 2);

        // no max-age, a cap of zero, or no-store: nothing is kept
        // a cap past what a clock can hold caches, and does not panic
        let forever = WebResolver::new(net.clone()).max_cache_age(Duration::MAX);
        forever.resolve(DID).await.unwrap();
        forever.resolve(DID).await.unwrap();
        assert_eq!(net.asked().len(), 3);
        let uncached = WebResolver::new(net.clone()).max_cache_age(Duration::ZERO);
        uncached.resolve(DID).await.unwrap();
        uncached.resolve(DID).await.unwrap();
        assert_eq!(net.asked().len(), 5);
        net.serve(URL, 200, Some("max-age=60, no-store"), &document(DID, &pen));
        let resolver = WebResolver::new(net.clone());
        resolver.resolve(DID).await.unwrap();
        resolver.resolve(DID).await.unwrap();
        assert_eq!(net.asked().len(), 7);
    });
}

#[test]
fn a_did_web_that_is_missing_wrong_or_slow_says_which() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let net = Arc::new(Net::default());
        let resolver = WebResolver::new(net.clone());

        // nothing served: a miss
        assert!(resolver.resolve(DID).await.unwrap_err().is_not_found());
        net.serve(URL, 500, None, &Value::Null);
        assert!(resolver.resolve(DID).await.unwrap_err().is_not_found());
        net.fail(URL, "connection refused");
        let down = resolver.resolve(DID).await.unwrap_err();
        assert!(matches!(down, ResolveError::Unreachable { .. }) && down.is_not_found());

        // a timeout is not a verdict on the DID
        net.fail(URL, "timeout");
        let slow = resolver.resolve(DID).await.unwrap_err();
        assert!(matches!(slow, ResolveError::Timeout { .. }) && !slow.is_not_found());

        // a document for another DID, and a body that is not a document
        net.serve(URL, 200, None, &document("did:web:mallory.example", &pen));
        let other = resolver.resolve(DID).await.unwrap_err();
        assert!(!other.is_not_found(), "{other}");
        net.serve_raw(URL, 200, None, b"<html>".to_vec());
        let html = resolver.resolve(DID).await.unwrap_err();
        assert!(matches!(html, ResolveError::NotJson { .. }));

        // not a did:web at all
        assert!(resolver
            .resolve("did:plc:x")
            .await
            .unwrap_err()
            .is_not_found());
    });
}

#[test]
fn a_host_policy_decides_before_anything_is_fetched() {
    run(async {
        let net = Arc::new(Net::default());
        let resolver = WebResolver::new(net.clone()).host_policy(|host| host == "alice.example");
        let refused = resolver
            .resolve("did:web:10.0.0.7%3A8000")
            .await
            .unwrap_err();
        assert!(refused
            .to_string()
            .contains("refused by resolver host_policy"));
        assert!(net.asked().is_empty());
        // a host written to look allowed and reach another is never fetched
        let smuggled = resolver
            .resolve("did:web:alice.example%3A%40evil.example")
            .await;
        assert!(smuggled.unwrap_err().is_not_found());
        assert!(net.asked().is_empty());
        resolver
            .resolve("did:web:Alice.Example%3A8443")
            .await
            .unwrap_err();
        assert_eq!(
            net.asked(),
            ["https://Alice.Example:8443/.well-known/did.json"]
        );
    });
}

/// A did:web identity with its continuity chain, and the three things its
/// domain serves for it.
async fn published(net: &Net) -> (Identity, AnyPrivateKey) {
    let mut identity = Identity::builder()
        .domain("alice.example")
        .ephemeral_ok(true)
        .bootstrap()
        .await
        .unwrap();
    let rotation = identity.take_rotation_private_key().unwrap();
    publish(net, &identity);
    (identity, rotation)
}

fn publish(net: &Net, identity: &Identity) {
    let twin = identity.twin_document().unwrap();
    let slug = twin
        .get("id")
        .and_then(Value::as_str)
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap();
    net.serve(URL, 200, None, &identity.pretty_document().unwrap());
    net.serve(
        &format!("https://alice.example/{slug}/did.json"),
        200,
        None,
        twin,
    );
    net.serve(
        &format!("https://alice.example/{slug}/chain.json"),
        200,
        None,
        &identity.chain().unwrap().to_value(),
    );
}

fn continuity(net: &Arc<Net>) -> ContinuityResolver {
    ContinuityResolver::new(WebResolver::new(net.clone()).cache_size(0), net.clone())
}

#[test]
fn a_twin_backs_the_served_key_through_a_rotation() {
    run(async {
        let net = Arc::new(Net::default());
        let (mut identity, rotation) = published(&net).await;
        let resolver = continuity(&net);

        let document = resolver.resolve(DID).await.unwrap();
        assert_eq!(
            signing_key(&document).unwrap(),
            identity.signer().public_key()
        );

        // the owner rotates: a longer chain, and the new key resolves
        let next = encode_did_key(&AnyPrivateKey::generate(ROTATION_ALGORITHM).public_key());
        let new_pen = Signer::generate(SIGNING_ALGORITHM);
        identity
            .rotate(new_pen.clone(), &rotation, &[next])
            .await
            .unwrap();
        publish(&net, &identity);
        let document = resolver.resolve(DID).await.unwrap();
        assert_eq!(signing_key(&document).unwrap(), new_pen.public_key());
    });
}

#[test]
fn a_swapped_key_a_missing_chain_and_a_foreign_chain_fail_closed() {
    run(async {
        let net = Arc::new(Net::default());
        let (identity, _rotation) = published(&net).await;
        let resolver = continuity(&net);
        let twin = identity
            .twin_document()
            .unwrap()
            .get("id")
            .and_then(Value::as_str)
            .unwrap();
        let chain_url = format!(
            "https://alice.example/{}/chain.json",
            twin.rsplit(':').next().unwrap()
        );

        // whoever took the domain serves their own key and keeps the alias
        let thief = Signer::generate(SIGNING_ALGORITHM);
        let method = document(DID, &thief)
            .get("verificationMethod")
            .cloned()
            .unwrap();
        let swapped = Value::map(vec![
            ("id", Value::from(DID)),
            ("alsoKnownAs", Value::Array(vec![Value::from(twin)])),
            ("verificationMethod", method),
        ]);
        net.serve(URL, 200, None, &swapped);
        let refused = resolver.resolve(DID).await.unwrap_err();
        assert!(refused
            .to_string()
            .contains("does not match the continuity chain head"));
        assert!(!refused.is_not_found());

        // the honest document, and no chain to be had
        net.serve(URL, 200, None, &identity.pretty_document().unwrap());
        net.serve(&chain_url, 404, None, &Value::Null);
        let unreachable = resolver.resolve(DID).await.unwrap_err();
        assert!(unreachable.to_string().contains("chain log is unreachable"));
        net.serve(&chain_url, 500, None, &Value::Null);
        assert!(!resolver.resolve(DID).await.unwrap_err().is_not_found());

        // another identity's chain under this twin's address
        let other = Identity::builder()
            .domain("alice.example")
            .ephemeral_ok(true)
            .bootstrap()
            .await
            .unwrap();
        net.serve(&chain_url, 200, None, &other.chain().unwrap().to_value());
        assert!(!resolver.resolve(DID).await.unwrap_err().is_not_found());
    });
}

// a DID that is its own twin: `did:web:<host>:<slug>`, whose document is
// its chain's head
#[test]
fn a_self_certifying_did_is_checked_against_its_own_chain() {
    use fastatp::did::{rotation_key_hash, Chain, DocumentBuilder};

    run(async {
        let net = Arc::new(Net::default());
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let rotation = AnyPrivateKey::generate(ROTATION_ALGORITHM);
        let next = [rotation_key_hash(&rotation.public_key())];
        let mut chain = Chain::create("fleet.example", &pen.multikey(), &next, false).unwrap();
        let did = chain.twin_did().unwrap();
        let slug = did.rsplit(':').next().unwrap().to_owned();
        let at = |file: &str| format!("https://fleet.example/{slug}/{file}");
        let serve = |chain: &Chain| {
            net.serve(&at("did.json"), 200, None, chain.head());
            net.serve(&at("chain.json"), 200, None, &chain.to_value());
        };
        serve(&chain);

        // checked in both modes: strict no longer refuses it, and the
        // default no longer takes it unchecked
        for strict in [false, true] {
            let resolver = continuity(&net).strict(strict);
            let resolved = resolver.resolve(&did).await.unwrap();
            assert_eq!(signing_key(&resolved).unwrap(), pen.public_key());
        }

        // through a rotation: the longer chain's head is the document
        let new_pen = Signer::generate(SIGNING_ALGORITHM);
        let following = AnyPrivateKey::generate(ROTATION_ALGORITHM);
        let page = DocumentBuilder::with_multikey(did.as_str(), new_pen.multikey())
            .next_rotation_key_hashes([rotation_key_hash(&following.public_key())])
            .build()
            .unwrap();
        chain.append(page, &rotation).unwrap();
        serve(&chain);
        for strict in [false, true] {
            let resolver = continuity(&net).strict(strict);
            let resolved = resolver.resolve(&did).await.unwrap();
            assert_eq!(signing_key(&resolved).unwrap(), new_pen.public_key());
        }

        for strict in [false, true] {
            let resolver = continuity(&net).strict(strict);
            // a host that adds an alias under the DID does not move the
            // check to a chain of its own: the document is still not the head
            let mut aliased = chain.head().clone();
            if let Value::Map(fields) = &mut aliased {
                fields.retain(|(name, _)| name != "alsoKnownAs");
                let alias = Value::from(format!("{did}:{slug}"));
                fields.push(("alsoKnownAs".into(), Value::Array(vec![alias])));
            }
            net.serve(&at("did.json"), 200, None, &aliased);
            let refused = resolver.resolve(&did).await.unwrap_err();
            assert!(refused.to_string().contains("is not the head"), "{refused}");

            // a host that swaps the key cannot extend the chain
            let thief = Signer::generate(SIGNING_ALGORITHM);
            net.serve(&at("did.json"), 200, None, &document(&did, &thief));
            let refused = resolver.resolve(&did).await.unwrap_err();
            assert!(refused
                .to_string()
                .contains("does not match the continuity chain head"));

            // a host that adds to the document: the key is right, the
            // document is not the head
            let mut padded = chain.head().clone();
            if let Value::Map(fields) = &mut padded {
                fields.retain(|(name, _)| name != "service");
                let service = Value::map(vec![
                    ("id", Value::from("#atproto_pds")),
                    ("type", Value::from("AtprotoPersonalDataServer")),
                    ("serviceEndpoint", Value::from("https://thief.example")),
                ]);
                fields.push(("service".into(), Value::Array(vec![service])));
            }
            net.serve(&at("did.json"), 200, None, &padded);
            let refused = resolver.resolve(&did).await.unwrap_err();
            assert!(refused.to_string().contains("is not the head"), "{refused}");

            // or a field no document model knows: compared as served, so
            // refused here as in Python
            let mut noted = chain.head().clone();
            if let Value::Map(fields) = &mut noted {
                fields.push(("note".into(), Value::from("added by the host")));
            }
            net.serve(&at("did.json"), 200, None, &noted);
            let refused = resolver.resolve(&did).await.unwrap_err();
            assert!(refused.to_string().contains("is not the head"), "{refused}");

            // a host that withholds the chain
            serve(&chain);
            net.serve(&at("chain.json"), 404, None, &Value::Null);
            let refused = resolver.resolve(&did).await.unwrap_err();
            assert!(refused.to_string().contains("chain log is unreachable"));
            assert!(!refused.is_not_found());

            // another device's chain beside this document
            let other = Chain::create("fleet.example", &thief.multikey(), &next, false).unwrap();
            net.serve(&at("chain.json"), 200, None, &other.to_value());
            assert!(!resolver.resolve(&did).await.unwrap_err().is_not_found());
            serve(&chain);
        }
    });
}

// what `Identity` mints with `shelved(true)` is such a DID: its document
// and chain, served as its shelf would, pass the strict resolver
#[test]
fn a_shelved_identity_resolves_against_its_own_chain() {
    use fastatp::identity::Identity;

    run(async {
        let identity = Identity::builder()
            .domain("fleet.example")
            .ephemeral_ok(true)
            .shelved(true)
            .services([fastatp::did::Service::new(
                "#atproto_pds",
                "AtprotoPersonalDataServer",
                "https://pump.example",
            )])
            .bootstrap()
            .await
            .unwrap();
        let did = identity.did().to_owned();
        let slug = did.rsplit(':').next().unwrap();
        let net = Arc::new(Net::default());
        let at = |file: &str| format!("https://fleet.example/{slug}/{file}");
        let chain = identity.chain().unwrap();
        net.serve(
            &at("did.json"),
            200,
            None,
            identity.twin_document().unwrap(),
        );
        net.serve(&at("chain.json"), 200, None, &chain.to_value());
        let resolved = continuity(&net).strict(true).resolve(&did).await.unwrap();
        assert_eq!(
            signing_key(&resolved).unwrap(),
            identity.signer().public_key()
        );
        // the page that names the services is the head, and what is resolved
        assert_eq!(chain.pages.len(), 2);
        assert_eq!(&resolved, chain.head());
    });
}

#[test]
fn a_plain_did_web_is_refused_unless_strict_is_turned_off() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let net = Arc::new(Net::default());
        net.serve(URL, 200, None, &document(DID, &pen));
        // strict is the default: a did:web with no chain is refused
        let refused = continuity(&net).resolve(DID).await.unwrap_err();
        assert!(refused.to_string().contains("has no continuity chain"));
        continuity(&net).strict(false).resolve(DID).await.unwrap();
    });
}

#[test]
fn a_did_key_passes_the_strict_default() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let net = Arc::new(Net::default());
        let did = pen.did_key();
        // the base serves nothing: a did:key's document is made from its
        // name, never asked of the base
        let resolved = ContinuityResolver::new(WebResolver::new(net.clone()), net.clone())
            .resolve(&did)
            .await
            .unwrap();
        assert_eq!(
            resolved.get("id").and_then(|id| id.as_str()),
            Some(did.as_str())
        );
    });
}

#[test]
fn a_chain_of_resolvers_passes_on_a_miss_and_stops_at_a_refusal() {
    run(async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        let net = Arc::new(Net::default());
        net.serve(URL, 200, None, &document(DID, &pen));
        let both = chain(vec![
            Arc::new(KeyResolver),
            Arc::new(WebResolver::new(net.clone())),
        ]);

        both.resolve(&pen.did_key()).await.unwrap();
        both.resolve(DID).await.unwrap();
        let nobody = both
            .resolve("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
            .await
            .unwrap_err();
        assert!(matches!(nobody, ResolveError::NoResolver(_)));

        // a document that fails a check is not papered over by a later resolver
        net.serve(URL, 200, None, &document("did:web:mallory.example", &pen));
        let fallback = chain(vec![
            Arc::new(WebResolver::new(net.clone())),
            Arc::new(WebResolver::new(net.clone())),
        ]);
        assert!(!fallback.resolve(DID).await.unwrap_err().is_not_found());
        assert_eq!(net.asked().iter().filter(|url| *url == URL).count(), 2);
    });
}

#[test]
fn a_did_plc_asks_the_directory_it_was_given() {
    run(async {
        let net = Arc::new(Net::default());
        let did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
        let resolver = PlcResolver::new("https://plc.example/", net.clone());

        // nothing served: a miss; a 410 is a deactivated DID
        assert!(resolver.resolve(did).await.unwrap_err().is_not_found());
        assert_eq!(
            net.asked(),
            [format!("https://plc.example/{did}/log/audit")]
        );
        net.serve(
            &format!("https://plc.example/{did}/log/audit"),
            410,
            None,
            &Value::Null,
        );
        let gone = resolver.resolve(did).await.unwrap_err();
        assert!(gone.to_string().contains("tombstoned"), "{gone}");

        // a log that is not a log, and one that does not verify
        let audit = format!("https://plc.example/{did}/log/audit");
        net.serve(
            &audit,
            200,
            None,
            &Value::map(vec![("not", Value::from("a log"))]),
        );
        assert!(matches!(
            resolver.resolve(did).await.unwrap_err(),
            ResolveError::NotJson { .. }
        ));
        net.serve(
            &audit,
            200,
            None,
            &Value::Array(vec![Value::map(vec![("did", Value::from(did))])]),
        );
        let forged = resolver.resolve(did).await.unwrap_err();
        assert!(matches!(forged, ResolveError::Plc { .. }) && !forged.is_not_found());

        // trusting the directory's own rendering, when asked to
        let pen = Signer::generate(SIGNING_ALGORITHM);
        net.serve(
            &format!("https://plc.example/{did}"),
            200,
            None,
            &document(did, &pen),
        );
        let trusting = PlcResolver::new("https://plc.example", net.clone()).verify(false);
        let rendered = trusting
            .resolve(&did.to_uppercase().replace("DID:PLC", "did:plc"))
            .await;
        assert_eq!(signing_key(&rendered.unwrap()).unwrap(), pen.public_key());

        // not a did:plc
        assert!(resolver.resolve(DID).await.unwrap_err().is_not_found());
    });
}

/// A redirect is reported and not followed: the application learns where it
/// points, and a `did:web` behind one is refused though a good document is
/// both in the redirect's body and at the address it names.
#[cfg(feature = "http")]
#[tokio::test]
async fn a_redirect_is_reported_and_not_followed() {
    use fastatp::resolver::HttpFetch;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let did = format!("did:web:127.0.0.1%3A{port}");
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let page = serde_json::to_string(&json::from_value(&document(&did, &pen))).unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let serving = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            let path = request.split(' ').nth(1).unwrap().to_owned();
            let head = if path == "/elsewhere" {
                "200 OK".to_owned()
            } else {
                format!("307 Temporary Redirect\r\nLocation: http://127.0.0.1:{port}/elsewhere")
            };
            seen.lock().unwrap().push(path);
            let length = page.len();
            let answer = format!(
                "HTTP/1.1 {head}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{page}"
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });

    let fetch = HttpFetch::new().unwrap();
    let elsewhere = format!("http://127.0.0.1:{port}/elsewhere");
    let answer = fetch
        .get(&format!("http://127.0.0.1:{port}/blob"))
        .await
        .unwrap();
    assert_eq!(answer.status, 307);
    assert_eq!(answer.location.as_deref(), Some(elsewhere.as_str()));
    let answer = fetch.get(&elsewhere).await.unwrap();
    assert_eq!((answer.status, answer.location), (200, None));

    asked.lock().unwrap().clear();
    let refused = WebResolver::new(fetch).resolve(&did).await.unwrap_err();
    assert!(matches!(refused, ResolveError::Refused(_)), "{refused}");
    assert_eq!(*asked.lock().unwrap(), ["/.well-known/did.json"]);
    serving.abort();
}

/// A fetch that gets no answer says why: a port nobody listens on reads
/// apart from a host that refuses the TLS handshake.
#[cfg(feature = "http")]
#[tokio::test]
async fn a_failed_fetch_says_what_went_wrong() {
    use fastatp::resolver::HttpFetch;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn why(fetch: &HttpFetch, url: &str) -> String {
        match fetch.get(url).await {
            Err(FetchError::Failed(why)) => why,
            other => panic!("the fetch did not fail: {other:?}"),
        }
    }

    let fetch = HttpFetch::new().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refusing = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            // the whole hello is read first: bytes left unread when the
            // connection closes would reset it, and lose the alert
            let mut head = [0; 5];
            stream.read_exact(&mut head).await.unwrap();
            let mut hello = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
            stream.read_exact(&mut hello).await.unwrap();
            // a TLS alert: fatal (2), access_denied (49)
            let alert = [21, 3, 3, 0, 2, 2, 49];
            stream.write_all(&alert).await.unwrap();
        }
    });
    let denied = why(&fetch, &format!("https://127.0.0.1:{port}/")).await;
    assert!(denied.contains("AccessDenied"), "{denied}");
    refusing.abort();

    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let refused = why(&fetch, &format!("http://127.0.0.1:{port}/")).await;
    assert!(refused.to_lowercase().contains("refused"), "{refused}");
    // each cause is said once
    assert_eq!(
        refused.to_lowercase().matches("refused").count(),
        1,
        "{refused}"
    );
}
