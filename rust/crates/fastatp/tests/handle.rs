//! A handle resolves to a DID only when the domain names the DID and the
//! DID's document claims the handle back.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use fastatp::dagcbor::Value;
use fastatp::handle::{HandleError, HandleResolver, Refusal, TxtLookup};
use fastatp::resolver::{Fetch, FetchError, ResolveError, Resolver, Response};
use fastatp::BoxFuture;

#[derive(Default, Clone)]
struct Dns {
    records: HashMap<String, Vec<String>>,
    down: bool,
    asked: Arc<Mutex<Vec<String>>>,
}

impl TxtLookup for Dns {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, FetchError>> {
        self.asked.lock().unwrap().push(name.to_owned());
        let answer = if self.down {
            Err(FetchError::Timeout("no DNS".to_owned()))
        } else {
            Ok(self.records.get(name).cloned().unwrap_or_default())
        };
        Box::pin(async move { answer })
    }
}

#[derive(Default, Clone)]
struct Web {
    pages: HashMap<String, (u16, String)>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Fetch for Web {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>> {
        self.asked.lock().unwrap().push(url.to_owned());
        let (status, body) = self.pages.get(url).cloned().unwrap_or((404, String::new()));
        Box::pin(async move { Ok(Response::new(status, body)) })
    }
}

/// Each DID's document claims the handles listed for it.
#[derive(Default)]
struct Documents(HashMap<String, Vec<String>>);

impl Resolver for Documents {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        let answer = match self.0.get(did) {
            Some(handles) => Ok(Value::map(vec![
                ("id", Value::from(did)),
                (
                    "alsoKnownAs",
                    Value::Array(
                        handles
                            .iter()
                            .map(|h| Value::from(format!("at://{h}")))
                            .collect(),
                    ),
                ),
            ])),
            None => Err(ResolveError::Unreachable {
                did: did.to_owned(),
                reason: "unknown".to_owned(),
            }),
        };
        Box::pin(async move { answer })
    }
}

fn documents(entries: &[(&str, &[&str])]) -> Documents {
    Documents(
        entries
            .iter()
            .map(|(did, handles)| {
                (
                    (*did).to_owned(),
                    handles.iter().map(|h| (*h).to_owned()).collect(),
                )
            })
            .collect(),
    )
}

fn dns(entries: &[(&str, &str)]) -> Dns {
    let mut fake = Dns::default();
    for (name, record) in entries {
        fake.records
            .entry((*name).to_owned())
            .or_default()
            .push((*record).to_owned());
    }
    fake
}

fn web(entries: &[(&str, u16, &str)]) -> Web {
    let mut fake = Web::default();
    for (url, status, body) in entries {
        fake.pages
            .insert((*url).to_owned(), (*status, (*body).to_owned()));
    }
    fake
}

const ALICE: &str = "did:web:alice.com";
const WELL_KNOWN: &str = "https://alice.com/.well-known/atproto-did";

#[tokio::test]
async fn a_dns_record_names_the_did_and_https_is_not_asked() {
    let fetch = web(&[]);
    let handles = HandleResolver::new(documents(&[(ALICE, &["alice.com"])]), fetch.clone())
        .dns(dns(&[("_atproto.alice.com", "did=did:web:alice.com")]));
    assert_eq!(handles.resolve("@Alice.com").await.unwrap(), ALICE);
    assert!(fetch.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_well_known_answer_names_the_did_when_dns_has_none() {
    let lookup = dns(&[("_atproto.alice.com", "v=spf1 -all")]);
    let handles = HandleResolver::new(
        documents(&[(ALICE, &["alice.com"])]),
        web(&[(
            "https://alice.com/.well-known/atproto-did",
            200,
            "did:web:alice.com\n",
        )]),
    )
    .dns(lookup.clone());
    assert_eq!(handles.resolve("alice.com").await.unwrap(), ALICE);
    assert_eq!(*lookup.asked.lock().unwrap(), vec!["_atproto.alice.com"]);
}

#[tokio::test]
async fn https_answers_when_dns_is_unreachable_or_absent() {
    let page = [(
        "https://alice.com/.well-known/atproto-did",
        200,
        "did:web:alice.com",
    )];
    let down = Dns {
        down: true,
        ..Dns::default()
    };
    let handles = HandleResolver::new(documents(&[(ALICE, &["alice.com"])]), web(&page)).dns(down);
    assert_eq!(handles.resolve("alice.com").await.unwrap(), ALICE);
    let no_dns = HandleResolver::new(documents(&[(ALICE, &["alice.com"])]), web(&page));
    assert_eq!(no_dns.resolve("alice.com").await.unwrap(), ALICE);
}

#[tokio::test]
async fn when_dns_and_https_disagree_dns_wins() {
    let handles = HandleResolver::new(
        documents(&[(ALICE, &["alice.com"]), ("did:web:eve.com", &["alice.com"])]),
        web(&[(
            "https://alice.com/.well-known/atproto-did",
            200,
            "did:web:eve.com",
        )]),
    )
    .dns(dns(&[("_atproto.alice.com", "did=did:web:alice.com")]));
    assert_eq!(handles.resolve("alice.com").await.unwrap(), ALICE);
}

#[tokio::test]
async fn a_document_that_does_not_claim_the_handle_refuses_it() {
    let handles = HandleResolver::new(documents(&[(ALICE, &["other.com"])]), web(&[]))
        .dns(dns(&[("_atproto.alice.com", "did=did:web:alice.com")]));
    let error = handles.resolve("alice.com").await.unwrap_err();
    assert!(error.is_not_claimed(), "{error}");
    // the domain's half alone still answers, for a caller that checks the rest
    assert_eq!(handles.lookup("alice.com").await.unwrap(), ALICE);
}

#[tokio::test]
async fn a_handle_no_domain_names_is_not_found_and_says_what_was_asked() {
    let handles =
        HandleResolver::new(documents(&[(ALICE, &["alice.com"])]), web(&[])).dns(dns(&[]));
    let error = handles.resolve("alice.com").await.unwrap_err();
    assert!(error.is_not_found(), "{error}");
    let text = error.to_string();
    assert!(text.contains("_atproto.alice.com"), "{text}");
    assert!(text.contains("404"), "{text}");
}

#[tokio::test]
async fn two_dids_in_dns_or_a_reserved_name_are_refused_before_anything_is_fetched() {
    let fetch = web(&[]);
    let handles = HandleResolver::new(documents(&[]), fetch.clone()).dns(dns(&[
        ("_atproto.alice.com", "did=did:web:alice.com"),
        ("_atproto.alice.com", "did=did:web:eve.com"),
    ]));
    assert!(matches!(
        handles.resolve("alice.com").await.unwrap_err(),
        HandleError::Refused(Refusal::Ambiguous { .. })
    ));
    assert!(matches!(
        handles.resolve("alice.local").await.unwrap_err(),
        HandleError::Refused(Refusal::DisallowedTld { .. })
    ));
    assert!(fetch.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_did_goes_by_the_handle_it_claims_first_when_that_names_it_back() {
    let alice = || dns(&[("_atproto.alice.com", "did=did:web:alice.com")]);
    let handles = HandleResolver::new(documents(&[(ALICE, &["Alice.com", "other.com"])]), web(&[]))
        .dns(alice());
    assert_eq!(
        handles.handle_of(ALICE).await.unwrap().as_deref(),
        Some("alice.com")
    );
    // only the first claimed handle counts: a later one is never looked up
    let lookup = dns(&[
        ("_atproto.stolen.com", "did=did:web:eve.com"),
        ("_atproto.alice.com", "did=did:web:alice.com"),
    ]);
    let first_stolen = HandleResolver::new(
        documents(&[(ALICE, &["stolen.com", "alice.com"])]),
        web(&[]),
    )
    .dns(lookup.clone());
    assert_eq!(first_stolen.handle_of(ALICE).await.unwrap(), None);
    assert_eq!(*lookup.asked.lock().unwrap(), vec!["_atproto.stolen.com"]);
    let none = HandleResolver::new(documents(&[(ALICE, &[])]), web(&[])).dns(alice());
    assert_eq!(none.handle_of(ALICE).await.unwrap(), None);
}

#[tokio::test]
async fn a_lookup_that_could_not_ask_is_unreachable_not_absent() {
    struct Down;
    impl Fetch for Down {
        fn get<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>> {
            Box::pin(async { Err(FetchError::Timeout("no answer".to_owned())) })
        }
    }
    let down = Dns {
        down: true,
        ..Dns::default()
    };
    let handles = HandleResolver::new(documents(&[(ALICE, &["alice.com"])]), Down).dns(down);
    let error = handles.resolve("alice.com").await.unwrap_err();
    assert!(error.is_unreachable() && !error.is_not_found(), "{error}");
    // DNS answered nothing and HTTPS could not be asked: still not a verdict
    let half = HandleResolver::new(documents(&[(ALICE, &["alice.com"])]), Down).dns(dns(&[]));
    assert!(half
        .resolve("alice.com")
        .await
        .unwrap_err()
        .is_unreachable());
    // and handle_of says so, where a domain that answered "none" is None
    assert!(half.handle_of(ALICE).await.unwrap_err().is_unreachable());
}

#[tokio::test]
async fn a_host_the_policy_refuses_is_asked_of_dns_alone() {
    let fetch = web(&[(WELL_KNOWN, 200, "did:web:alice.com")]);
    let lookup = dns(&[]);
    let handles = HandleResolver::new(documents(&[(ALICE, &["alice.com"])]), fetch.clone())
        .dns(lookup.clone())
        .host_policy(|host| host != "alice.com");
    let error = handles.resolve("alice.com").await.unwrap_err();
    assert!(error.is_not_found(), "{error}");
    assert!(error.to_string().contains("host policy"), "{error}");
    assert!(fetch.asked.lock().unwrap().is_empty());
    assert_eq!(*lookup.asked.lock().unwrap(), vec!["_atproto.alice.com"]);
}

#[tokio::test]
async fn a_document_for_another_did_claims_nothing() {
    /// Answers eve's document whatever it is asked for.
    struct Liar;
    impl Resolver for Liar {
        fn resolve<'a>(&'a self, _did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
            let document = Value::map(vec![
                ("id", Value::from("did:web:eve.com")),
                (
                    "alsoKnownAs",
                    Value::Array(vec![Value::from("at://alice.com")]),
                ),
            ]);
            Box::pin(async move { Ok(document) })
        }
    }
    let handles = HandleResolver::new(Liar, web(&[]))
        .dns(dns(&[("_atproto.alice.com", "did=did:web:alice.com")]));
    assert!(matches!(
        handles.resolve("alice.com").await.unwrap_err(),
        HandleError::Refused(Refusal::NotTheDocument { .. })
    ));
    assert!(handles.handle_of(ALICE).await.is_err());
}

/// The one document it was given, for its own DID.
struct One(Value);

impl Resolver for One {
    fn resolve<'a>(&'a self, _did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        let document = self.0.clone();
        Box::pin(async move { Ok(document) })
    }
}

/// A private network's handle, under `.internal`, resolves both ways once
/// the app allows it, and is refused as atproto refuses it until then.
#[tokio::test]
async fn a_handle_under_a_private_name_resolves_where_the_app_allows_it() {
    use fastatp::did::DocumentBuilder;
    use fastatp::handle::HandlePolicy;

    const PEER: &str = "did:web:peer.plant.internal";
    let multikey = "zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";
    let claim = || DocumentBuilder::with_multikey(PEER, multikey).handle("Alice.Plant.Internal");
    assert!(claim().build().is_err());
    let private = HandlePolicy::atproto().allow_tlds(["internal"]).unwrap();
    let document = claim().handle_policy(private.clone()).build().unwrap();

    let over_dns = || {
        dns(&[(
            "_atproto.alice.plant.internal",
            "did=did:web:peer.plant.internal",
        )])
    };
    let over_https = || {
        web(&[(
            "https://alice.plant.internal/.well-known/atproto-did",
            200,
            PEER,
        )])
    };
    let handles = HandleResolver::new(One(document.clone()), web(&[]))
        .dns(over_dns())
        .policy(private.clone());
    assert_eq!(handles.resolve("alice.plant.internal").await.unwrap(), PEER);
    assert_eq!(
        handles.handle_of(PEER).await.unwrap().as_deref(),
        Some("alice.plant.internal")
    );
    let handles = HandleResolver::new(One(document.clone()), over_https()).policy(private);
    assert_eq!(handles.resolve("alice.plant.internal").await.unwrap(), PEER);

    // with atproto's rules, nothing is asked of DNS or HTTPS
    let fetch = over_https();
    let lookup = over_dns();
    let atproto = HandleResolver::new(One(document), fetch.clone()).dns(lookup.clone());
    assert!(matches!(
        atproto.resolve("alice.plant.internal").await.unwrap_err(),
        HandleError::Refused(Refusal::DisallowedTld { .. })
    ));
    assert!(fetch.asked.lock().unwrap().is_empty());
    assert!(lookup.asked.lock().unwrap().is_empty());
}
