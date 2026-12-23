//! What a handle resolver decides: which name to look up, which answers
//! count, and whether a DID document claims the handle back.
//!
//! A handle is a domain name that points at a DID, two ways: a DNS TXT
//! record at `_atproto.<handle>` holding `did=<did>`, or an HTTPS answer at
//! `https://<handle>/.well-known/atproto-did` whose body is the DID. Either
//! direction alone proves nothing. The name says which DID; the DID's own
//! document must list `at://<handle>` in `alsoKnownAs` before the handle is
//! that DID's. Anyone can point their domain at someone's DID, so only the
//! claim back from the document makes it so.
//!
//! This module never looks anything up: the lookups are the caller's, and
//! it reads what came back.

use crate::dagcbor::Value;
use crate::syntax;

/// The top-level domains a handle may never end in: they are reserved,
/// local or not reachable from the public internet. `.test` is allowed,
/// for development.
pub const DISALLOWED_TLDS: &[&str] = &[
    "alt",
    "arpa",
    "example",
    "internal",
    "invalid",
    "local",
    "localhost",
    "onion",
];

/// The reserved top-level domains an app may allow for handles on a
/// private network it runs, with [`HandlePolicy::allow_tlds`]: `.internal`
/// (reserved for private use), `.alt` (for names outside the DNS) and
/// `.local` (which most systems also send to mDNS). The rest of
/// [`DISALLOWED_TLDS`] stay refused: `.onion` is another transport,
/// `.arpa` is the DNS's own, `.example` and `.invalid` name no network,
/// and `.localhost` is each machine's own loopback.
pub const PRIVATE_TLDS: &[&str] = &["alt", "internal", "local"];

/// Which handles count: atproto's rules, unless the app allows some of the
/// [`PRIVATE_TLDS`] too.
///
/// A handle under one of them is not a valid atproto handle, and a
/// document claiming one must never be announced to a public relay: the
/// network outside cannot resolve it, and will refuse the account or show
/// it as invalid. Allow one only for peers that resolve each other on a
/// private network, by name, where the choice can be seen in the app's
/// code:
///
/// ```
/// use fastatp_core::handle::HandlePolicy;
///
/// let policy = HandlePolicy::atproto().allow_tlds(["internal"])?;
/// assert_eq!(policy.normalize("Alice.Plant.Internal")?, "alice.plant.internal");
/// assert!(HandlePolicy::atproto().normalize("alice.plant.internal").is_err());
/// # Ok::<(), fastatp_core::handle::HandleError>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandlePolicy {
    allowed: Vec<String>,
}

impl HandlePolicy {
    /// atproto's rules: no handle under any of [`DISALLOWED_TLDS`].
    pub fn atproto() -> Self {
        HandlePolicy::default()
    }

    /// These rules, with handles under `tlds` allowed too: each one of
    /// [`PRIVATE_TLDS`], written with or without its leading dot. Any
    /// other is refused, since it is either already allowed or not a name
    /// a private network uses.
    pub fn allow_tlds<I, S>(mut self, tlds: I) -> Result<Self, HandleError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for tld in tlds {
            let given = tld.as_ref();
            let trimmed = given.trim();
            let tld = trimmed
                .strip_prefix('.')
                .unwrap_or(trimmed)
                .to_ascii_lowercase();
            if !PRIVATE_TLDS.contains(&tld.as_str()) {
                return Err(HandleError::NotAPrivateTld {
                    tld: given.to_owned(),
                });
            }
            if !self.allowed.contains(&tld) {
                self.allowed.push(tld);
            }
        }
        self.allowed.sort();
        Ok(self)
    }

    /// The reserved top-level domains these rules allow, sorted.
    pub fn allowed_tlds(&self) -> &[String] {
        &self.allowed
    }

    /// The handle in the form it is compared in, under these rules: see
    /// [`normalize`].
    pub fn normalize(&self, handle: &str) -> Result<String, HandleError> {
        let trimmed = handle.trim();
        let bare = trimmed.strip_prefix('@').unwrap_or(trimmed);
        let lowered = bare.to_ascii_lowercase();
        syntax::handle(&lowered).map_err(|error| HandleError::Syntax {
            handle: handle.to_owned(),
            reason: error.0,
        })?;
        let tld = lowered.rsplit('.').next().unwrap_or_default();
        if DISALLOWED_TLDS.contains(&tld) && !self.allowed.iter().any(|allowed| allowed == tld) {
            return Err(HandleError::DisallowedTld {
                tld: tld.to_owned(),
                handle: lowered,
            });
        }
        Ok(lowered)
    }
}

fn private_hint(tld: &str) -> &'static str {
    if PRIVATE_TLDS.contains(&tld) {
        " (an app on a private network may allow it: see allow_tlds)"
    } else {
        ""
    }
}

/// Why a handle did not resolve to a DID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HandleError {
    /// Not the syntax of a handle.
    #[error("{handle:?} is not a handle: {reason}")]
    Syntax {
        /// The handle as given.
        handle: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A top-level domain no handle may use.
    #[error(
        "{handle:?} ends in .{tld}, which no handle may use{}",
        private_hint(tld)
    )]
    DisallowedTld {
        /// The handle, normalized.
        handle: String,
        /// The top-level domain.
        tld: String,
    },
    /// A top-level domain a handle policy cannot allow: not one of
    /// [`PRIVATE_TLDS`].
    #[error(
        "{tld:?} cannot be allowed for handles: only .alt, .internal and .local, the reserved \
         names meant for private networks, may be"
    )]
    NotAPrivateTld {
        /// The top-level domain as given.
        tld: String,
    },
    /// The DNS records name more than one DID.
    #[error("the TXT records at {name} name more than one DID")]
    Ambiguous {
        /// The name looked up.
        name: String,
    },
    /// An answer that names something other than a DID.
    #[error("{at} answered {answer:?}, which is not a DID")]
    NotADid {
        /// Where the answer came from: a DNS name or a URL.
        at: String,
        /// What it answered.
        answer: String,
    },
    /// DNS or HTTPS could not be asked (no answer, a refused connection,
    /// an answer too long to read), and nothing else named a DID: not a
    /// verdict on the handle, which may resolve a moment later.
    #[error("{handle} could not be resolved: {reason}")]
    Unreachable {
        /// The handle, normalized.
        handle: String,
        /// What each lookup answered.
        reason: String,
    },
    /// Every lookup answered, and none named a DID for the handle.
    #[error("no DID is named for {handle}: {reason}")]
    NotFound {
        /// The handle, normalized.
        handle: String,
        /// What each lookup answered.
        reason: String,
    },
    /// The document resolved for a DID is another DID's.
    #[error(
        "the document resolved for {did} has id {}, not {did}",
        found.as_deref().unwrap_or("none")
    )]
    NotTheDocument {
        /// The DID resolved.
        did: String,
        /// The `id` the document has.
        found: Option<String>,
    },
    /// The handle names a DID whose document does not claim it back.
    #[error("{handle} names {did}, but its document does not claim at://{handle}")]
    NotClaimed {
        /// The handle, normalized.
        handle: String,
        /// The DID the handle named.
        did: String,
    },
}

/// The handle in the form it is compared in: surrounding space and one
/// leading `@` dropped, lower-cased, of handle syntax and not on a
/// disallowed top-level domain. [`HandlePolicy::normalize`] is the same
/// under a policy that allows some.
pub fn normalize(handle: &str) -> Result<String, HandleError> {
    HandlePolicy::atproto().normalize(handle)
}

/// The DNS name whose TXT records point a handle at a DID.
pub fn dns_name(handle: &str) -> String {
    format!("_atproto.{handle}")
}

/// The path, on the handle's own host, whose body is the DID it names.
pub const WELL_KNOWN_PATH: &str = "/.well-known/atproto-did";

/// The URL whose body points a handle at a DID.
pub fn well_known_url(handle: &str) -> String {
    format!("https://{handle}{WELL_KNOWN_PATH}")
}

/// The DID the TXT records at `name` point at, if they point at one.
///
/// Only records starting `did=` count, and others are ignored. Several
/// records naming the same DID are one answer; naming two is
/// [`HandleError::Ambiguous`].
pub fn did_from_txt(name: &str, records: &[String]) -> Result<Option<String>, HandleError> {
    let mut found: Option<String> = None;
    for record in records {
        let Some(did) = record.strip_prefix("did=") else {
            continue;
        };
        let did = did.trim();
        if syntax::did(did).is_err() {
            return Err(HandleError::NotADid {
                at: name.to_owned(),
                answer: did.to_owned(),
            });
        }
        match &found {
            Some(seen) if seen != did => {
                return Err(HandleError::Ambiguous {
                    name: name.to_owned(),
                })
            }
            _ => found = Some(did.to_owned()),
        }
    }
    Ok(found)
}

/// The DID an HTTPS answer at `url` points at: `None` unless the status is
/// 2xx; the body, with surrounding whitespace dropped, must be a DID.
pub fn did_from_well_known(
    url: &str,
    status: u16,
    body: &[u8],
) -> Result<Option<String>, HandleError> {
    if !(200..300).contains(&status) {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(body);
    let did = text.trim();
    if syntax::did(did).is_err() {
        return Err(HandleError::NotADid {
            at: url.to_owned(),
            answer: did.chars().take(256).collect(),
        });
    }
    Ok(Some(did.to_owned()))
}

/// The handle a list of `alsoKnownAs` names claims: the first that is
/// `at://` and a syntactically valid handle with nothing after it,
/// lower-cased. The DID spec treats that one as the claimed handle even if
/// it does not resolve, and ignores any other.
pub fn claimed_handle_among<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<String> {
    names.into_iter().find_map(|name| {
        let handle = name.strip_prefix("at://")?;
        syntax::handle(handle).ok()?;
        Some(handle.to_ascii_lowercase())
    })
}

fn field<'a>(document: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Map(fields) = document else {
        return None;
    };
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

/// The handle a DID document claims: see [`claimed_handle_among`].
pub fn claimed_handle(document: &Value) -> Option<String> {
    let Some(Value::Array(names)) = field(document, "alsoKnownAs") else {
        return None;
    };
    claimed_handle_among(names.iter().filter_map(|name| match name {
        Value::String(text) => Some(text.as_str()),
        _ => None,
    }))
}

/// Whether a DID document claims `handle` (normalized) as its handle.
pub fn document_claims(document: &Value, handle: &str) -> bool {
    claimed_handle(document).as_deref() == Some(handle)
}

/// Check that `document` is the document of `did` and claims `handle` as
/// its handle: the last step of resolving a handle.
pub fn check_claim(document: &Value, handle: &str, did: &str) -> Result<(), HandleError> {
    let id = match field(document, "id") {
        Some(Value::String(id)) => Some(id.as_str()),
        _ => None,
    };
    check_claim_among(id, claimed_handle(document).as_deref(), handle, did)
}

/// [`check_claim`] from a document's `id` and the handle it claims.
pub fn check_claim_among(
    id: Option<&str>,
    claimed: Option<&str>,
    handle: &str,
    did: &str,
) -> Result<(), HandleError> {
    if id != Some(did) {
        return Err(HandleError::NotTheDocument {
            did: did.to_owned(),
            found: id.map(str::to_owned),
        });
    }
    if claimed != Some(handle) {
        return Err(HandleError::NotClaimed {
            handle: handle.to_owned(),
            did: did.to_owned(),
        });
    }
    Ok(())
}

/// Why no lookup named a DID: [`HandleError::Unreachable`] when one of
/// them could not be asked, so the domain's answer is not known, and
/// [`HandleError::NotFound`] when every one answered and named none.
pub fn lookup_failed(handle: &str, reason: String, unreachable: bool) -> HandleError {
    let handle = handle.to_owned();
    if unreachable {
        HandleError::Unreachable { handle, reason }
    } else {
        HandleError::NotFound { handle, reason }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(aka: &[&str]) -> Value {
        Value::map(vec![(
            "alsoKnownAs",
            Value::Array(aka.iter().map(|s| Value::String((*s).to_owned())).collect()),
        )])
    }

    #[test]
    fn a_handle_is_compared_lower_cased_and_without_its_at() {
        assert_eq!(
            normalize(" @Alice.Example.COM ").unwrap(),
            "alice.example.com"
        );
        assert_eq!(normalize("bob.test").unwrap(), "bob.test");
    }

    #[test]
    fn a_reserved_top_level_domain_is_never_a_handle() {
        for tld in DISALLOWED_TLDS {
            let error = normalize(&format!("alice.{tld}")).unwrap_err();
            assert!(matches!(error, HandleError::DisallowedTld { .. }), "{tld}");
        }
        assert!(matches!(
            normalize("not a handle").unwrap_err(),
            HandleError::Syntax { .. }
        ));
    }

    #[test]
    fn a_policy_allows_only_the_private_names_it_is_given() {
        let policy = HandlePolicy::atproto()
            .allow_tlds([".Internal", "local", "internal"])
            .unwrap();
        assert_eq!(policy.allowed_tlds(), ["internal", "local"]);
        assert_eq!(
            policy.normalize("@Alice.Plant.INTERNAL").unwrap(),
            "alice.plant.internal"
        );
        assert_eq!(policy.normalize("printer.local").unwrap(), "printer.local");
        assert_eq!(policy.normalize("alice.com").unwrap(), "alice.com");
        // what it was not given stays refused, and says so
        let refused = policy.normalize("alice.alt").unwrap_err();
        assert!(matches!(refused, HandleError::DisallowedTld { .. }));
        assert!(refused.to_string().contains("may allow it"), "{refused}");
        // the default is atproto's, with nothing allowed
        assert!(normalize("alice.plant.internal").is_err());
        assert_eq!(HandlePolicy::atproto(), HandlePolicy::default());
        // only the private names can be allowed
        for tld in [
            "onion",
            "arpa",
            "localhost",
            "invalid",
            "example",
            "com",
            "",
            "..internal",
        ] {
            assert!(
                matches!(
                    HandlePolicy::atproto().allow_tlds([tld]).unwrap_err(),
                    HandleError::NotAPrivateTld { .. }
                ),
                "{tld}"
            );
        }
        let onion = normalize("alice.onion").unwrap_err().to_string();
        assert!(!onion.contains("may allow it"), "{onion}");
    }

    #[test]
    fn only_did_records_count_and_two_dids_are_ambiguous() {
        let name = dns_name("alice.com");
        assert_eq!(name, "_atproto.alice.com");
        let records = vec![
            "v=spf1 -all".to_owned(),
            "did=did:web:alice.com".to_owned(),
            "did=did:web:alice.com".to_owned(),
        ];
        assert_eq!(
            did_from_txt(&name, &records).unwrap().as_deref(),
            Some("did:web:alice.com")
        );
        assert_eq!(did_from_txt(&name, &["other".to_owned()]).unwrap(), None);
        let two = vec![
            "did=did:web:a.com".to_owned(),
            "did=did:web:b.com".to_owned(),
        ];
        assert!(matches!(
            did_from_txt(&name, &two).unwrap_err(),
            HandleError::Ambiguous { .. }
        ));
        assert!(matches!(
            did_from_txt(&name, &["did=nope".to_owned()]).unwrap_err(),
            HandleError::NotADid { .. }
        ));
    }

    #[test]
    fn a_well_known_answer_counts_only_when_it_succeeds_and_is_a_did() {
        let url = well_known_url("alice.com");
        assert_eq!(url, "https://alice.com/.well-known/atproto-did");
        assert_eq!(
            did_from_well_known(&url, 200, b"did:web:alice.com\n")
                .unwrap()
                .as_deref(),
            Some("did:web:alice.com")
        );
        assert_eq!(
            did_from_well_known(&url, 404, b"did:web:alice.com").unwrap(),
            None
        );
        assert!(matches!(
            did_from_well_known(&url, 200, b"<html>").unwrap_err(),
            HandleError::NotADid { .. }
        ));
    }

    #[test]
    fn a_document_claims_its_first_valid_at_handle_and_no_other() {
        let document = doc(&[
            "https://alice.com",
            "at://@bob.com",
            "at:// bob.com",
            "at://Alice.com",
            "at://carol.com",
        ]);
        assert_eq!(claimed_handle(&document).as_deref(), Some("alice.com"));
        assert!(document_claims(&document, "alice.com"));
        // a later handle is not claimed, nor one malformed in the document
        assert!(!document_claims(&document, "carol.com"));
        assert!(!document_claims(&document, "bob.com"));
        assert_eq!(claimed_handle(&doc(&[])), None);
        assert_eq!(claimed_handle(&Value::Null), None);
    }

    #[test]
    fn a_claim_counts_only_in_the_document_of_the_did_named() {
        let mut document = doc(&["at://alice.com"]);
        assert!(matches!(
            check_claim(&document, "alice.com", "did:web:alice.com").unwrap_err(),
            HandleError::NotTheDocument { found: None, .. }
        ));
        if let Value::Map(fields) = &mut document {
            fields.push(("id".to_owned(), Value::from("did:web:eve.com")));
        }
        assert!(matches!(
            check_claim(&document, "alice.com", "did:web:alice.com").unwrap_err(),
            HandleError::NotTheDocument { .. }
        ));
        assert!(check_claim(&document, "alice.com", "did:web:eve.com").is_ok());
        assert!(matches!(
            check_claim(&document, "bob.com", "did:web:eve.com").unwrap_err(),
            HandleError::NotClaimed { .. }
        ));
    }

    #[test]
    fn a_lookup_that_could_not_ask_is_unreachable_not_absent() {
        assert!(matches!(
            lookup_failed("a.com", "x".into(), true),
            HandleError::Unreachable { .. }
        ));
        assert!(matches!(
            lookup_failed("a.com", "x".into(), false),
            HandleError::NotFound { .. }
        ));
    }

    #[test]
    fn a_document_built_with_a_handle_claims_it_first() {
        use crate::continuity::DocumentBuilder;
        let built = DocumentBuilder::with_multikey("did:web:alice.com", "zKey")
            .also_known_as(["did:web:alice.com:twin"])
            .handle("Alice.COM")
            .build()
            .unwrap();
        let names = match built.get("alsoKnownAs") {
            Some(Value::Array(names)) => names.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            names,
            vec![
                Value::from("at://alice.com"),
                Value::from("did:web:alice.com:twin")
            ]
        );
        assert_eq!(claimed_handle(&built).as_deref(), Some("alice.com"));
        assert!(DocumentBuilder::with_multikey("did:web:alice.com", "zKey")
            .handle("alice.local")
            .build()
            .is_err());
    }
}
