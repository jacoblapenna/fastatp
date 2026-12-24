//! What a DID resolver decides, with the fetching left to the caller.
//!
//! Resolving a `did:web` or a `did:plc` means an HTTP request, and this
//! crate opens no socket. So the work is split: a resolver in either
//! language asks here where to fetch, fetches with its own client, and
//! hands back what came: here it is decided what the status means, how long
//! the answer may be cached, and whether a document that advertises a
//! continuity twin is backed by that twin's chain. A Python resolver and a
//! Rust one therefore refuse the same documents for the same reasons.

use thiserror::Error;

use crate::continuity::{
    doc_signing_multikey, Chain, ContinuityError, DID_CONTEXT, MULTIKEY_CONTEXT,
};
use crate::crypto::{
    decode_ecdsa_multikey, decode_legacy_2019_key, decode_multikey, encode_did_key,
    AcceptedAlgorithms, Algorithm, AnyPublicKey, PublicKey,
};
use crate::dagcbor::Value;

/// Hosts a `did:web` reaches over plain HTTP, so local development works.
const LOCAL_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Why a DID did not resolve.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResolveError {
    /// The DID is not a `did:web`.
    #[error("not a did:web: {0:?}")]
    NotDidWeb(String),
    /// A `did:web` with nothing where its host goes.
    #[error("did:web has empty host: {0:?}")]
    EmptyHost(String),
    /// A `did:web` whose host or path, once decoded, is not a host name
    /// with an optional port and plain path segments: it holds a character
    /// that would change which server the URL reaches.
    #[error("did:web does not name a host and path: {0:?}")]
    BadHost(String),
    /// The DID is not a `did:key`.
    #[error("not a did:key: {0:?}")]
    NotDidKey(String),
    /// A `did:key` whose key does not decode.
    #[error("invalid did:key: {0}")]
    BadDidKey(String),
    /// The operator's host policy refused the host the DID names.
    #[error("{did}: host {host:?} refused by resolver host_policy")]
    HostRefused { did: String, host: String },
    /// The server answered that there is no such document.
    #[error("{did}: 404 from {url}")]
    Missing { did: String, url: String },
    /// The server answered that the DID is deactivated.
    #[error("{did}: tombstoned (410 from {url})")]
    Tombstoned { did: String, url: String },
    /// The server answered with a status that is not a document.
    #[error("{did}: HTTP {status} from {url}")]
    Status {
        did: String,
        url: String,
        status: u16,
    },
    /// The document served is for another DID.
    #[error("{did}: document id mismatch ({found:?})")]
    IdMismatch { did: String, found: String },
    /// A continuity twin is required and the document advertises none.
    #[error(
        "{0}: has no continuity chain, and strict continuity (the default) requires one; \
         name a resolver that is not strict to take identities with no chain"
    )]
    NoTwin(String),
    /// The document advertises a twin whose chain could not be had.
    #[error("{did}: advertises twin {twin:?} but its chain log is unreachable (fail closed)")]
    ChainUnreachable { did: String, twin: String },
    /// The chain's server answered with a status that is not a chain.
    #[error("chain fetch {url} returned {status}")]
    ChainStatus { url: String, status: u16 },
    /// The twin's genesis does not name this DID.
    #[error("{did}: the twin's genesis binds to {bound:?}, not back to this DID")]
    NotBoundBack { did: String, bound: String },
    /// The chain is another twin's.
    #[error("{did}: served twin {twin:?} != chain twin {chain_twin:?}")]
    OtherTwin {
        did: String,
        twin: String,
        chain_twin: String,
    },
    /// The document's signing key is not the one at the chain's head.
    #[error(
        "{0}: served signing key does not match the continuity chain head \
         (swapped keys without a valid chain extension — fail closed)"
    )]
    KeyNotAtHead(String),
    /// The document served for a self-certifying DID is not its chain's
    /// head: something was added to it or taken from it.
    #[error("{0}: the document served is not the head of its continuity chain (fail closed)")]
    NotChainHead(String),
    /// The document names no key that may sign a record.
    #[error(
        "{0}: document has no usable signing key (no decodable verification methods, or all \
         are rotation keys)"
    )]
    NoSigningKey(String),
    /// The document's signing keys are all of an algorithm this peer has
    /// not chosen to accept, so no signature of theirs is looked at.
    #[error(
        "{did}: signs its records with {}, which this peer has not chosen to accept",
        .algorithm.name()
    )]
    AlgorithmNotAccepted {
        /// The DID whose document it is.
        did: String,
        /// The algorithm of the first signing key that was passed over.
        algorithm: Algorithm,
    },
    /// A document whose `rotationKeys` is not a list of strings, so which
    /// of its keys must never sign a record cannot be told.
    #[error("{0}: document's rotationKeys is not a list of strings")]
    BadRotationKeys(String),
    /// The chain itself does not verify.
    #[error(transparent)]
    Chain(#[from] ContinuityError),
}

impl ResolveError {
    /// True when the DID has no document (a miss), as opposed to having one
    /// that cannot be trusted. A chain of resolvers moves on after a miss.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            ResolveError::NotDidWeb(_)
                | ResolveError::EmptyHost(_)
                | ResolveError::BadHost(_)
                | ResolveError::NotDidKey(_)
                | ResolveError::BadDidKey(_)
                | ResolveError::HostRefused { .. }
                | ResolveError::Missing { .. }
                | ResolveError::Tombstoned { .. }
                | ResolveError::Status { .. }
        )
    }
}

/// Percent-decode one segment of a `did:web`, reading the bytes as UTF-8.
fn unquote(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
        match (bytes[i], bytes.get(i + 1), bytes.get(i + 2)) {
            (b'%', Some(&hi), Some(&lo)) if hex(hi).is_some() && hex(lo).is_some() => {
                out.push(hex(hi).unwrap_or(0) * 16 + hex(lo).unwrap_or(0));
                i += 3;
            }
            (byte, _, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The host and path segments a `did:web` names, percent-decoded.
fn web_segments(did: &str) -> Result<Vec<String>, ResolveError> {
    let id = did
        .strip_prefix("did:web:")
        .ok_or_else(|| ResolveError::NotDidWeb(did.to_owned()))?;
    let segments: Vec<String> = id.split(':').map(unquote).collect();
    if segments[0].is_empty() {
        return Err(ResolveError::EmptyHost(did.to_owned()));
    }
    // What is decoded goes into a URL, and the host policy is asked about
    // the host read here. A character that ends the authority or starts
    // userinfo (`a.example:@evil.example`) would send the request somewhere
    // the policy never saw, so the host is a name and an optional numeric
    // port and nothing else, and a path segment stays one segment.
    let plain = |text: &str, extra: &[char]| {
        !text.chars().any(|c| {
            c.is_control() || c.is_whitespace() || "/?#\\@".contains(c) || extra.contains(&c)
        })
    };
    let host = &segments[0];
    let name = bare_host(host);
    let port = &host[name.len()..];
    let name_ok = match name.strip_prefix('[') {
        // in brackets, an IPv6 address and nothing else
        Some(inner) => inner
            .strip_suffix(']')
            .is_some_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok()),
        None => plain(name, &['[', ']']),
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    let path_ok = segments[1..].iter().all(|segment| {
        !segment.is_empty() && segment != "." && segment != ".." && plain(segment, &[])
    });
    if !(name_ok && !name.is_empty() && port_ok && path_ok) {
        return Err(ResolveError::BadHost(did.to_owned()));
    }
    Ok(segments)
}

/// A host without its port: `[::1]:8080` is `[::1]`, `a.example:8080` is
/// `a.example`.
fn bare_host(host: &str) -> &str {
    if host.starts_with('[') {
        match host.find(']') {
            Some(end) => &host[..=end],
            None => host,
        }
    } else {
        host.split(':').next().unwrap_or(host)
    }
}

/// Where a `did:web`'s document is served, per the W3C-CCG did:web spec.
///
/// `did:web:host` is `https://host/.well-known/did.json` and
/// `did:web:host:a:b` is `https://host/a/b/did.json`. Percent-encoding in
/// the identifier is decoded (`%3A` for a port). A local host is reached
/// over plain HTTP.
// FASTATP-CONFLICT: atproto supports hostname-level did:web only (its did
// spec says path-based did:web is unsupported). FastATP resolves a
// deliberate superset: path-form DIDs (`did:web:host:<slug>`) are the
// continuity twins, self-certifying and internal, never announced to a
// relay. Anything atproto sees gets its own hostname.
pub fn did_web_url(did: &str) -> Result<String, ResolveError> {
    let segments = web_segments(did)?;
    let host = &segments[0];
    let scheme = if LOCAL_HOSTS.contains(&bare_host(host)) {
        "http"
    } else {
        "https"
    };
    if segments.len() == 1 {
        return Ok(format!("{scheme}://{host}/.well-known/did.json"));
    }
    Ok(format!(
        "{scheme}://{host}/{}/did.json",
        segments[1..].join("/")
    ))
}

/// The host a `did:web` would be fetched from, as an operator's host policy
/// is asked about it: lower case, with no port and no brackets.
pub fn did_web_host(did: &str) -> Result<String, ResolveError> {
    let segments = web_segments(did)?;
    let host = bare_host(&segments[0]);
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    Ok(host.to_lowercase())
}

/// Where a continuity twin's chain log is served: beside its document.
pub fn chain_url(twin: &str) -> Result<String, ResolveError> {
    let url = did_web_url(twin)?;
    let base = url.strip_suffix("/did.json").unwrap_or(&url);
    Ok(format!("{base}/chain.json"))
}

/// What the status of a document fetch means. `Ok` is a 200, whose body is
/// the document. A 410 is a deactivated DID where the server is one that
/// says so (`gone_is_tombstone`, a PLC directory).
pub fn document_status(
    did: &str,
    url: &str,
    status: u16,
    gone_is_tombstone: bool,
) -> Result<(), ResolveError> {
    let (did, url) = (did.to_owned(), url.to_owned());
    match status {
        200 => Ok(()),
        404 => Err(ResolveError::Missing { did, url }),
        410 if gone_is_tombstone => Err(ResolveError::Tombstoned { did, url }),
        status => Err(ResolveError::Status { did, url, status }),
    }
}

/// What the status of a chain fetch means: `Ok(true)` is a chain to read,
/// `Ok(false)` is no chain there (a 404).
pub fn chain_status(url: &str, status: u16) -> Result<bool, ResolveError> {
    match status {
        200 => Ok(true),
        404 => Ok(false),
        status => Err(ResolveError::ChainStatus {
            url: url.to_owned(),
            status,
        }),
    }
}

/// A fetched document must be the one asked for.
pub fn check_document_id(did: &str, document: &Value) -> Result<(), ResolveError> {
    let found = document.get("id").and_then(Value::as_str).unwrap_or("");
    if found != did {
        return Err(ResolveError::IdMismatch {
            did: did.to_owned(),
            found: found.to_owned(),
        });
    }
    Ok(())
}

/// How many seconds a response may be cached, from its `Cache-Control`
/// header and the resolver's own cap. Zero means do not cache.
///
/// The author of a document controls its `max-age`, so the cap is what
/// bounds how long a rotated-away key can go on being trusted.
pub fn cache_seconds(cache_control: &str, cap: f64) -> f64 {
    // directive names are case-insensitive
    let cache_control = &cache_control.to_ascii_lowercase();
    if cache_control.contains("no-store") || cache_control.contains("no-cache") {
        return 0.0;
    }
    let Some(max_age) = max_age(cache_control) else {
        return 0.0;
    };
    (max_age as f64).min(cap).max(0.0)
}

/// The first `max-age=<digits>` that is a directive of its own: not the
/// tail of `s-maxage` or of any longer name.
fn max_age(cache_control: &str) -> Option<u64> {
    const NAME: &str = "max-age=";
    let bytes = cache_control.as_bytes();
    let mut from = 0;
    while let Some(at) = cache_control[from..].find(NAME) {
        let start = from + at;
        let digits_from = start + NAME.len();
        let own_directive = start == 0 || {
            let before = bytes[start - 1];
            !(before.is_ascii_alphabetic() || before == b'-')
        };
        let digits: &str = {
            let rest = &cache_control[digits_from..];
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            &rest[..end]
        };
        if own_directive && !digits.is_empty() {
            // more digits than fit is longer than any cap
            return Some(digits.parse().unwrap_or(u64::MAX));
        }
        from = digits_from;
    }
    None
}

/// The document a `did:key` is: derived from the key itself, with the one
/// verification method the name carries.
pub fn did_key_document(did: &str) -> Result<Value, ResolveError> {
    let multikey = did
        .strip_prefix("did:key:")
        .ok_or_else(|| ResolveError::NotDidKey(did.to_owned()))?;
    decode_ecdsa_multikey(multikey).map_err(|error| ResolveError::BadDidKey(error.to_string()))?;
    let method = Value::map(vec![
        ("id", Value::from(format!("{did}#{multikey}").as_str())),
        ("type", Value::from("Multikey")),
        ("controller", Value::from(did)),
        ("publicKeyMultibase", Value::from(multikey)),
    ]);
    Ok(Value::map(vec![
        ("@context", document_context()),
        ("id", Value::from(did)),
        ("verificationMethod", Value::Array(vec![method])),
    ]))
}

/// The `@context` of a document whose keys are Multikeys.
pub(crate) fn document_context() -> Value {
    Value::Array(vec![
        Value::from(DID_CONTEXT),
        Value::from(MULTIKEY_CONTEXT),
    ])
}

/// The continuity twin a document advertises: an `alsoKnownAs` entry that
/// is a path segment under this DID (`did:web:host` to
/// `did:web:host:<slug>`). The twin's own document points back at the
/// pretty DID, which is not under the twin, so this never loops.
pub fn advertised_twin(did: &str, document: &Value) -> Option<String> {
    let under = format!("{did}:");
    document
        .get("alsoKnownAs")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .find(|alias| alias.starts_with(&under))
        .map(str::to_owned)
}

/// Whether `did` is written as a self-certifying one: a `did:web` under a
/// host whose last path segment has the shape of a continuity slug (32
/// characters of lowercase base32). Such a DID is its own twin: its chain
/// is served beside its document, and its slug commits to that chain's
/// first page.
pub fn self_certifying(did: &str) -> bool {
    let Some(rest) = did.strip_prefix("did:web:") else {
        return false;
    };
    let Some((host, slug)) = rest.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && slug.len() == 32
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// What a continuity resolver does with a document it resolved: `Ok(None)`
/// accepts it as a plain `did:web`, `Ok(Some(twin))` says fetch that twin's
/// chain and call [`check_twin`]. A document served for a
/// [`self_certifying`] DID is its own twin, whatever it advertises: the
/// answer is the DID itself. A `did:key` is never checked, strict or not:
/// its key is its name, so there is nothing a host could swap. With
/// `strict`, any other document with no twin is refused.
pub fn twin_to_check(
    did: &str,
    document: &Value,
    strict: bool,
) -> Result<Option<String>, ResolveError> {
    if did.starts_with("did:key:") {
        return Ok(None);
    }
    // a self-certifying DID is asked first: an alias its host adds under
    // it must not send the check to some other chain
    if self_certifying(did) {
        return Ok(Some(did.to_owned()));
    }
    match advertised_twin(did, document) {
        Some(twin) => Ok(Some(twin)),
        None if strict => Err(ResolveError::NoTwin(did.to_owned())),
        None => Ok(None),
    }
}

/// Decide whether `document`, served for `did` and advertising `twin`, is
/// backed by the twin's chain. `chain` is the chain log that was fetched,
/// or `None` when there was none to fetch. Fails closed on each of:
///
/// - no chain;
/// - a chain that does not verify (its slug does not commit to its genesis,
///   or a page is not signed by a rotation key the page before listed);
/// - a genesis that does not bind back to this DID;
/// - a chain that is another twin's;
/// - a served signing key that is not the one at the chain's head (a domain
///   thief can swap the key, and cannot extend the chain).
///
/// When `twin` is `did` itself (a [`self_certifying`] DID, whose document
/// is its chain's head), the chain must be this DID's, and the document
/// served must be the chain's head, whole: whatever a host adds to it or
/// takes from it is under no signature.
pub fn check_twin(
    did: &str,
    document: &Value,
    twin: &str,
    chain: Option<&Chain>,
) -> Result<(), ResolveError> {
    let Some(chain) = chain else {
        return Err(ResolveError::ChainUnreachable {
            did: did.to_owned(),
            twin: twin.to_owned(),
        });
    };
    chain.verify()?;
    if twin == did {
        let chain_twin = chain.twin_did()?;
        if chain_twin != did {
            return Err(ResolveError::OtherTwin {
                did: did.to_owned(),
                twin: twin.to_owned(),
                chain_twin,
            });
        }
        if doc_signing_multikey(document)? != doc_signing_multikey(chain.head())? {
            return Err(ResolveError::KeyNotAtHead(did.to_owned()));
        }
        let same = crate::continuity::canonical_document_bytes(document).ok()
            == crate::continuity::canonical_document_bytes(chain.head()).ok();
        if !same {
            return Err(ResolveError::NotChainHead(did.to_owned()));
        }
        return Ok(());
    }
    let bound = chain
        .genesis()
        .get("alsoKnownAs")
        .and_then(Value::as_array)
        .and_then(|aliases| aliases.first())
        .and_then(Value::as_str)
        .unwrap_or("");
    if bound != did {
        return Err(ResolveError::NotBoundBack {
            did: did.to_owned(),
            bound: bound.to_owned(),
        });
    }
    let chain_twin = chain.twin_did()?;
    if chain_twin != twin {
        return Err(ResolveError::OtherTwin {
            did: did.to_owned(),
            twin: twin.to_owned(),
            chain_twin,
        });
    }
    // the keys are compared decoded, so one key written two ways is one key
    if doc_signing_multikey(document)? != doc_signing_multikey(chain.head())? {
        return Err(ResolveError::KeyNotAtHead(did.to_owned()));
    }
    Ok(())
}

/// The keys of a document that may have signed a record, in the order to
/// try them, among the algorithms the caller accepts.
///
/// A commit carries no hint of which key signed it. The method whose id
/// ends `#atproto` (the atproto signing-key convention) comes first, and
/// the other verification methods follow in the document's order, so a
/// document with several still verifies. A method that cannot be decoded
/// is passed over: it must not hide the usable ones. A key the document
/// lists under `rotationKeys` is never a candidate, however it is written:
/// rotation keys manage the identity itself and never sign records.
///
/// A key of an algorithm outside `accepted` is never a candidate either
/// (ADR 0009, decision 4). When that leaves nothing, the error names the
/// algorithm the document signs with, so the refusal says why.
pub fn record_signing_keys(
    document: &Value,
    accepted: &AcceptedAlgorithms,
) -> Result<Vec<AnyPublicKey>, ResolveError> {
    let text =
        |value: &Value, name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
    // a list this cannot read is not an empty list: passing over it
    // would let a rotation key through as a signing key
    let unreadable = || ResolveError::BadRotationKeys(text(document, "id").unwrap_or_default());
    let rotation: Vec<&str> = match document.get("rotationKeys") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(keys)) => keys
            .iter()
            .map(|key| key.as_str().ok_or_else(unreadable))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(unreadable()),
    };
    let methods = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .unwrap_or_default();
    let is_atproto = |method: &&Value| {
        text(method, "id").is_some_and(|id| {
            id.split_once('#')
                .map_or(id.as_str(), |(_, fragment)| fragment)
                == "atproto"
        })
    };
    let ordered = methods
        .iter()
        .filter(is_atproto)
        .chain(methods.iter().filter(|method| !is_atproto(method)));
    let mut keys = Vec::new();
    let mut not_accepted: Option<Algorithm> = None;
    for method in ordered {
        let Some(multibase) = text(method, "publicKeyMultibase") else {
            continue;
        };
        let kind = text(method, "type").unwrap_or_else(|| "Multikey".to_owned());
        let decoded = match decode_legacy_2019_key(&kind, &multibase) {
            Some(key) => key.map(AnyPublicKey::Ecdsa),
            None => decode_multikey(&multibase),
        };
        let Ok(key) = decoded else {
            continue;
        };
        // compared as the key's canonical did:key, never as written
        if rotation.contains(&encode_did_key(&key).as_str()) {
            continue;
        }
        if !accepted.accepts(key.algorithm()) {
            not_accepted.get_or_insert(key.algorithm());
            continue;
        }
        keys.push(key);
    }
    if keys.is_empty() {
        let did = text(document, "id").unwrap_or_default();
        return Err(match not_accepted {
            Some(algorithm) => ResolveError::AlgorithmNotAccepted { did, algorithm },
            None => ResolveError::NoSigningKey(did),
        });
    }
    Ok(keys)
}

/// [`record_signing_keys`] for a peer that accepts what atproto verifies:
/// the ECDSA keys of a document that may have signed a record.
pub fn signing_key_candidates(document: &Value) -> Result<Vec<PublicKey>, ResolveError> {
    let keys = record_signing_keys(document, &AcceptedAlgorithms::atproto())?;
    Ok(keys
        .into_iter()
        .filter_map(|key| match key {
            AnyPublicKey::Ecdsa(key) => Some(key),
            _ => None,
        })
        .collect())
}

/// Where the firehose of `did`'s repo is: the `#atproto_pds` service its
/// document names, as a WebSocket URL for
/// `com.atproto.sync.subscribeRepos` (`https` becomes `wss`, `http` becomes
/// `ws`), with `?did=` naming the repo, as a host of several repos is asked.
/// `None` when the document names no repo host, or names one that is not
/// an origin alone (a path, a query, a fragment, userinfo, a backslash or
/// whitespace), or names plain HTTP on a host that is neither local nor
/// one of `plain_http_hosts`. A `did:key` has no document services, so it
/// is never found here: such a peer pushes its records instead.
///
/// `plain_http_hosts` is the operator's word that plain HTTP is fine on
/// those hosts, as on a private network it runs: a name (`alice.lan`), an
/// address (`10.0.0.5`, `fd00::5`), or a name with a leading dot for every
/// host under it (`.plant.lan` takes `pump.plant.lan`, not `plant.lan`).
/// Names match whatever the case and port. Empty, a fetched document can
/// never move a follow onto plain HTTP away from the local host.
pub fn firehose_url(document: &Value, did: &str, plain_http_hosts: &[String]) -> Option<String> {
    let Some(Value::Array(services)) = document.get("service") else {
        return None;
    };
    let endpoint = services.iter().find_map(|service| {
        let id = service.get("id")?.as_str()?;
        let named = id == crate::continuity::PDS_SERVICE_ID
            || id.strip_prefix(did) == Some(crate::continuity::PDS_SERVICE_ID);
        if !named {
            return None;
        }
        service.get("serviceEndpoint")?.as_str()
    })?;
    firehose_where(endpoint, did, |host| {
        plain_http_named(host, plain_http_hosts)
    })
}

/// Whether `host` (as an origin writes it, port and brackets and all) is
/// one the operator named for plain HTTP.
fn plain_http_named(host: &str, names: &[String]) -> bool {
    let host = bare_host(host)
        .trim_start_matches('[')
        .trim_end_matches(']');
    let host = host.to_ascii_lowercase();
    names.iter().any(|name| {
        let name = name.trim().trim_start_matches('[').trim_end_matches(']');
        let name = name.to_ascii_lowercase();
        match name.strip_prefix('.') {
            // a dot alone names nothing
            Some(under) if !under.is_empty() => host.ends_with(&name),
            Some(_) => false,
            None => !name.is_empty() && host == name,
        }
    })
}

/// The firehose of `did`'s repo at `endpoint`, the origin its repo is
/// served at (`https://host` or `http://host:port`), as [`firehose_url`]
/// makes it from a document's service. `None` when `endpoint` is not an
/// origin alone. Plain HTTP is taken on a local host only, unless
/// `plain_http_anywhere`: that is for an address the caller's own
/// operator wrote down (a private network's), never for one a fetched
/// document names.
pub fn firehose_at(endpoint: &str, did: &str, plain_http_anywhere: bool) -> Option<String> {
    firehose_where(endpoint, did, |_| plain_http_anywhere)
}

/// [`firehose_at`], taking plain HTTP on a local host and on any host
/// `plain_http` says yes to.
fn firehose_where(endpoint: &str, did: &str, plain_http: impl Fn(&str) -> bool) -> Option<String> {
    // a scheme is case-insensitive
    let (written, rest) = endpoint.split_once("://")?;
    let origin = rest.trim_end_matches('/');
    // an origin, and only one: no path, query or fragment, and nothing
    // (userinfo, a backslash, a space) that could make the host differ
    // from what was written
    let crooked = |c: char| matches!(c, '/' | '?' | '#' | '@' | '\\') || c.is_whitespace();
    if origin.is_empty() || origin.chars().any(|c| crooked(c) || c.is_control()) {
        return None;
    }
    // a host, then at most a port of digits: `alice.lan:not-a-port`, or an
    // IPv6 address outside brackets, is not an origin
    let host = bare_host(origin);
    if host.is_empty() || (host.starts_with('[') && !host.ends_with(']')) {
        return None;
    }
    let port = &origin[host.len()..];
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        // digits alone: a parse to a number would take a `+` too
        if !digits.bytes().all(|b| b.is_ascii_digit()) || digits.parse::<u16>().ok()? == 0 {
            return None;
        }
    }
    let scheme = match written.to_ascii_lowercase().as_str() {
        "https" => "wss",
        // plain HTTP only to a local host, as a did:web is resolved
        "http" if LOCAL_HOSTS.contains(&bare_host(origin)) || plain_http(origin) => "ws",
        _ => return None,
    };
    let mut query = String::with_capacity(did.len());
    for byte in did.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':') {
            query.push(byte as char);
        } else {
            query.push_str(&format!("%{byte:02X}"));
        }
    }
    Some(format!(
        "{scheme}://{origin}{}?did={query}",
        crate::serve::FIREHOSE_PATH
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_firehose_at_an_origin_takes_plain_http_only_where_told() {
        let did = "did:key:zExample";
        let path = "/xrpc/com.atproto.sync.subscribeRepos?did=did:key:zExample";
        let at = |origin, anywhere| firehose_at(origin, did, anywhere);
        assert_eq!(
            at("https://a.example", false),
            Some(format!("wss://a.example{path}"))
        );
        assert_eq!(
            at("HTTP://localhost:8000/", false),
            Some(format!("ws://localhost:8000{path}"))
        );
        // a private network's address, written down by the operator
        assert_eq!(at("http://100.64.0.5:8000", false), None);
        assert_eq!(
            at("http://100.64.0.5:8000", true),
            Some(format!("ws://100.64.0.5:8000{path}"))
        );
        // an origin alone, whoever wrote it
        for crooked in [
            "http://a.example/path",
            "http://u@a.example",
            "ftp://a.example",
            "a.example",
            "http://",
            "http://a.example:99999",
            "http://a.example:0",
            "http://a.example:",
        ] {
            assert_eq!(at(crooked, true), None, "{crooked}");
        }
    }

    #[test]
    fn a_self_certifying_did_is_known_by_its_slug() {
        let slug = "abcdefghijklmnopqrstuvwxyz234567";
        assert!(self_certifying(&format!("did:web:a.example:{slug}")));
        assert!(self_certifying(&format!("did:web:a.example:u:{slug}")));
        // a host alone, a short or mixed-case segment, and other methods
        assert!(!self_certifying(&format!("did:web:{slug}")));
        assert!(!self_certifying("did:web:a.example:alice"));
        assert!(!self_certifying(&format!(
            "did:web:a.example:{}",
            slug.to_uppercase()
        )));
        assert!(!self_certifying(&format!(
            "did:web:a.example:{}1",
            &slug[1..]
        )));
        assert!(!self_certifying(&format!("did:plc:{slug}")));
    }

    #[test]
    fn a_self_certifying_did_is_its_own_twin_whatever_it_advertises() {
        let slug = "abcdefghijklmnopqrstuvwxyz234567";
        let did = format!("did:web:a.example:{slug}");
        let alias = format!("{did}:{slug}");
        let document = Value::map(vec![(
            "alsoKnownAs",
            Value::Array(vec![Value::from(alias.as_str())]),
        )]);
        assert_eq!(advertised_twin(&did, &document), Some(alias));
        for strict in [false, true] {
            assert_eq!(
                twin_to_check(&did, &document, strict).unwrap(),
                Some(did.clone())
            );
        }
    }

    #[test]
    fn a_did_key_needs_no_chain_even_when_strict() {
        let did = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme";
        let empty = Value::map(Vec::<(&str, Value)>::new());
        for strict in [false, true] {
            assert_eq!(twin_to_check(did, &empty, strict).unwrap(), None);
        }
        let plain = "did:web:a.example";
        assert!(matches!(
            twin_to_check(plain, &empty, true),
            Err(ResolveError::NoTwin(_))
        ));
    }

    #[test]
    fn a_did_web_maps_to_its_document_url() {
        let url = |did| did_web_url(did).unwrap();
        assert_eq!(
            url("did:web:a.example"),
            "https://a.example/.well-known/did.json"
        );
        assert_eq!(
            url("did:web:a.example:u:alice"),
            "https://a.example/u/alice/did.json"
        );
        assert_eq!(
            url("did:web:localhost%3A8000"),
            "http://localhost:8000/.well-known/did.json"
        );
        assert_eq!(
            url("did:web:127.0.0.1%3A8000:x"),
            "http://127.0.0.1:8000/x/did.json"
        );
        assert_eq!(
            url("did:web:[%3A%3A1]%3A8080"),
            "http://[::1]:8080/.well-known/did.json"
        );
        assert_eq!(
            url("did:web:localhost.evil.example"),
            "https://localhost.evil.example/.well-known/did.json"
        );
        assert!(matches!(
            did_web_url("did:key:z"),
            Err(ResolveError::NotDidWeb(_))
        ));
        assert!(matches!(
            did_web_url("did:web:"),
            Err(ResolveError::EmptyHost(_))
        ));
        assert!(matches!(
            did_web_url("did:web::a"),
            Err(ResolveError::EmptyHost(_))
        ));
        // nothing decoded may change which server the URL reaches
        for smuggled in [
            "did:web:a.example%3A%40evil.example",
            "did:web:a.example%40evil.example",
            "did:web:a.example%2Fpath",
            "did:web:a.example%3Fq",
            "did:web:a.example%23f",
            "did:web:a.example%5Cevil.example",
            "did:web:a.example%3Aport",
            "did:web:a.example%3A",
            "did:web:a.example%3A80%3A81",
            "did:web:a%20b.example",
            "did:web:[%3A%3A1",
            "did:web:[]",
            "did:web:[a.example]",
            "did:web:[127.0.0.1]",
            "did:web:[%3A%3A1]evil.example",
            "did:web:a.example:x%2Fy",
            "did:web:a.example:..",
            "did:web:a.example:x%3Fq",
            "did:web:a.example::x",
        ] {
            let refused = did_web_url(smuggled).unwrap_err();
            assert!(matches!(refused, ResolveError::BadHost(_)), "{smuggled}");
            assert!(did_web_host(smuggled).is_err() && chain_url(smuggled).is_err());
        }
    }

    #[test]
    fn the_host_a_policy_is_asked_about_has_no_port_or_brackets() {
        assert_eq!(
            did_web_host("did:web:A.Example%3A8443:x").unwrap(),
            "a.example"
        );
        assert_eq!(did_web_host("did:web:[%3A%3A1]%3A8080").unwrap(), "::1");
    }

    #[test]
    fn a_chain_is_served_beside_its_twins_document() {
        assert_eq!(
            chain_url("did:web:a.example:slug").unwrap(),
            "https://a.example/slug/chain.json"
        );
    }

    #[test]
    fn a_status_is_a_document_a_miss_or_a_tombstone() {
        let status = |code, plc| document_status("did:web:a.example", "u", code, plc);
        assert!(status(200, false).is_ok());
        assert!(matches!(
            status(404, false),
            Err(ResolveError::Missing { .. })
        ));
        assert!(matches!(
            status(410, true),
            Err(ResolveError::Tombstoned { .. })
        ));
        assert!(matches!(
            status(410, false),
            Err(ResolveError::Status { status: 410, .. })
        ));
        assert!(status(500, false).unwrap_err().is_not_found());
        assert!(chain_status("u", 200).unwrap());
        assert!(!chain_status("u", 404).unwrap());
        assert!(!chain_status("u", 500).unwrap_err().is_not_found());
    }

    #[test]
    fn the_cache_age_is_the_authors_capped_by_the_resolvers() {
        assert_eq!(cache_seconds("max-age=60", 3600.0), 60.0);
        assert_eq!(cache_seconds("public, max-age=99999", 3600.0), 3600.0);
        assert_eq!(cache_seconds("", 3600.0), 0.0);
        assert_eq!(cache_seconds("max-age=0", 3600.0), 0.0);
        assert_eq!(cache_seconds("max-age=60, no-store", 3600.0), 0.0);
        assert_eq!(cache_seconds("no-cache, max-age=60", 3600.0), 0.0);
        // a shared cache's age is not ours
        assert_eq!(cache_seconds("s-maxage=600", 3600.0), 0.0);
        assert_eq!(cache_seconds("s-maxage=600, max-age=30", 3600.0), 30.0);
        assert_eq!(cache_seconds("x-max-age=600", 3600.0), 0.0);
        assert_eq!(cache_seconds("max-age=99999999999999999999999", 10.0), 10.0);
        assert_eq!(cache_seconds("max-age=60", 0.0), 0.0);
        // names are case-insensitive
        assert_eq!(cache_seconds("Max-Age=60, No-Store", 3600.0), 0.0);
        assert_eq!(cache_seconds("Max-Age=60", 3600.0), 60.0);
    }

    #[test]
    fn a_did_key_is_its_own_document() {
        let key = crate::crypto::PrivateKey::generate(crate::crypto::SIGNING_ALGORITHM);
        let did = crate::crypto::encode_did_key(&key.public_key());
        let document = did_key_document(&did).unwrap();
        check_document_id(&did, &document).unwrap();
        assert_eq!(
            doc_signing_multikey(&document).unwrap(),
            did["did:key:".len()..]
        );
        assert!(matches!(
            did_key_document("did:web:a.example"),
            Err(ResolveError::NotDidKey(_))
        ));
        assert!(matches!(
            did_key_document("did:key:znope"),
            Err(ResolveError::BadDidKey(_))
        ));
        assert!(matches!(
            check_document_id("did:web:b.example", &document),
            Err(ResolveError::IdMismatch { .. })
        ));
    }

    #[test]
    fn a_documents_repo_host_names_its_firehose() {
        let with = |id: &str, endpoint: &str| {
            Value::map(vec![(
                "service",
                Value::Array(vec![Value::map(vec![
                    ("id", Value::from(id)),
                    ("type", Value::from("AtprotoPersonalDataServer")),
                    ("serviceEndpoint", Value::from(endpoint)),
                ])]),
            )])
        };
        let did = "did:web:a.example";
        assert_eq!(
            firehose_url(&with("#atproto_pds", "https://pds.example/"), did, &[]).as_deref(),
            Some("wss://pds.example/xrpc/com.atproto.sync.subscribeRepos?did=did:web:a.example")
        );
        assert_eq!(
            firehose_url(
                &with(
                    "did:web:localhost%3A8080#atproto_pds",
                    "http://127.0.0.1:8080"
                ),
                "did:web:localhost%3A8080",
                &[]
            )
            .as_deref(),
            Some(
                "ws://127.0.0.1:8080/xrpc/com.atproto.sync.subscribeRepos\
                 ?did=did:web:localhost%253A8080"
            )
        );
        assert_eq!(
            firehose_url(&with("#other", "https://pds.example"), did, &[]),
            None
        );
        assert_eq!(
            firehose_url(&with("#atproto_pds", "ftp://pds.example"), did, &[]),
            None
        );
        assert_eq!(
            firehose_url(&with("#atproto_pds", "https://pds.example/sub"), did, &[]),
            None
        );
        // a scheme is case-insensitive
        assert_eq!(
            firehose_url(&with("#atproto_pds", "HTTPS://pds.example"), did, &[]).as_deref(),
            Some("wss://pds.example/xrpc/com.atproto.sync.subscribeRepos?did=did:web:a.example")
        );
        // plain HTTP only to a local host, and an origin alone
        for refused in [
            "http://pds.example",
            "https://user@pds.example",
            "https://pds.example\\evil.example",
            "https://pds example",
        ] {
            assert_eq!(
                firehose_url(&with("#atproto_pds", refused), did, &[]),
                None,
                "{refused}"
            );
        }
        let bare = Value::map(vec![("id", Value::from("did:key:z"))]);
        assert_eq!(firehose_url(&bare, "did:key:z", &[]), None);
    }

    #[test]
    fn plain_http_is_taken_on_the_hosts_the_operator_names() {
        let with = |endpoint: &str| {
            Value::map(vec![(
                "service",
                Value::Array(vec![Value::map(vec![
                    ("id", Value::from("#atproto_pds")),
                    ("type", Value::from("AtprotoPersonalDataServer")),
                    ("serviceEndpoint", Value::from(endpoint)),
                ])]),
            )])
        };
        let did = "did:web:alice.lan";
        let named: Vec<String> = ["Alice.LAN", ".plant.lan", "10.0.0.5", "[fd00::5]"]
            .map(String::from)
            .to_vec();
        for taken in [
            "http://alice.lan",
            "http://ALICE.lan:8080",
            "http://pump.plant.lan",
            "http://a.b.plant.lan:80",
            "http://10.0.0.5:2583",
            "http://[fd00::5]:2583",
        ] {
            let url = firehose_url(&with(taken), did, &named);
            assert!(
                url.as_deref().is_some_and(|url| url.starts_with("ws://")),
                "{taken}: {url:?}"
            );
        }
        for refused in [
            "http://bob.lan",
            "http://plant.lan",
            "http://evilalice.lan",
            "http://notplant.lan",
            "http://10.0.0.50",
            "http://alice.lan.evil.example",
            // not an origin, named host or not
            "http://alice.lan:not-a-port",
            "http://alice.lan:",
            "http://alice.lan:123456",
            "http://[fd00::5",
            "http://fd00::5:2583",
        ] {
            assert_eq!(firehose_url(&with(refused), did, &named), None, "{refused}");
        }
        // with no names, a document's plain HTTP is refused, as before;
        // a dot or an empty name names nothing
        assert_eq!(firehose_url(&with("http://alice.lan"), did, &[]), None);
        let nothing: Vec<String> = [".", "", " "].map(String::from).to_vec();
        assert_eq!(firehose_url(&with("http://alice.lan"), did, &nothing), None);
        // https is untouched
        assert_eq!(
            firehose_url(&with("https://alice.lan"), did, &named).as_deref(),
            Some("wss://alice.lan/xrpc/com.atproto.sync.subscribeRepos?did=did:web:alice.lan")
        );
    }
}
