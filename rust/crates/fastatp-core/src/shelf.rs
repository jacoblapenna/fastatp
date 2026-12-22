//! What a DID server decides: the routes it answers and what a shelf
//! takes in.
//!
//! A DID server reads documents through whatever its operator supplies and
//! serves them; that part is plumbing and lives with the socket. The one
//! place it decides is the opt-in **shelf intake**, which accepts exactly
//! one kind of thing from a stranger: a self-certifying genesis and
//! continuity chain. The chain carries its own proof, so the shelf needs no
//! trust in whoever posts it, and every check fails closed. The checks are
//! here so a Python shelf and a Rust one take in the same chains.

use thiserror::Error;

use crate::continuity::{Chain, ContinuityError};
use crate::dagcbor::Value;
use crate::handle;

/// Where the root DID's document is served.
pub const ROOT_DOCUMENT_PATH: &str = "/.well-known/did.json";
/// Where a shelf takes a chain in.
pub const SHELF_INTAKE_PATH: &str = "/xrpc/dev.fastatp.shelf.putChain";
/// How long a served document or chain may be cached.
pub const CACHE_CONTROL: &str = "max-age=60";
/// The largest chain body a shelf reads. A chain is a few kilobytes.
pub const MAX_CHAIN_BYTES: usize = 1 << 20;

/// What a GET asks a DID server for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DidRoute {
    /// The document of the DID with this slug; the root DID's slug is `""`.
    Document(String),
    /// The continuity chain log of the twin with this slug.
    Chain(String),
    /// `/.well-known/atproto-did`: the DID the domain's handle names.
    Handle,
}

/// Read a GET path as a DID server route: `/.well-known/did.json`,
/// `/{slug}/did.json` or `/{slug}/chain.json`, the slug one path segment.
pub fn did_route(path: &str) -> Option<DidRoute> {
    if path == ROOT_DOCUMENT_PATH {
        return Some(DidRoute::Document(String::new()));
    }
    if path == handle::WELL_KNOWN_PATH {
        return Some(DidRoute::Handle);
    }
    let (slug, file) = path.strip_prefix('/')?.split_once('/')?;
    if slug.is_empty() {
        return None;
    }
    match file {
        "did.json" => Some(DidRoute::Document(slug.to_owned())),
        "chain.json" => Some(DidRoute::Chain(slug.to_owned())),
        _ => None,
    }
}

/// The path a route is served at, as [`did_route`] reads it: the one path
/// a server answers and an export writes the same file under.
pub fn route_path(route: &DidRoute) -> String {
    match route {
        DidRoute::Document(slug) if slug.is_empty() => ROOT_DOCUMENT_PATH.to_owned(),
        DidRoute::Document(slug) => format!("/{slug}/did.json"),
        DidRoute::Chain(slug) => format!("/{slug}/chain.json"),
        DidRoute::Handle => handle::WELL_KNOWN_PATH.to_owned(),
    }
}

/// The bytes a document or a chain log is served as: compact JSON, keys in
/// order, written the same by every server and export, so a resolver sees
/// no difference between a peer serving its documents and a static host
/// holding the files it exported.
pub fn document_json(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_json(value, &mut out);
    out.into_bytes()
}

/// What `/.well-known/atproto-did` answers for a domain whose DID has
/// `document`: the DID, when the document claims a handle, and nothing
/// when it claims none.
pub fn handle_answer(document: &Value) -> Option<String> {
    handle::claimed_handle(document)?;
    document.get("id")?.as_str().map(str::to_owned)
}

fn write_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Integer(i) => out.push_str(&i.to_string()),
        Value::String(text) => write_string(text, out),
        Value::Bytes(bytes) => {
            out.push_str("{\"$bytes\":");
            write_string(&data_encoding::BASE64_NOPAD.encode(bytes), out);
            out.push('}');
        }
        Value::Link(cid) => {
            out.push_str("{\"$link\":");
            write_string(&cid.to_string(), out);
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Value::Map(entries) => {
            let mut sorted: Vec<&(String, Value)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (at, (key, item)) in sorted.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_json(item, out);
            }
            out.push('}');
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Why a shelf did not take a chain.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ShelfRefusal {
    /// The body is past [`MAX_CHAIN_BYTES`].
    #[error("chain body exceeds the size cap")]
    TooLarge,
    /// The body is not a chain document; the text says what was wrong.
    #[error("unparseable chain document: {0}")]
    Malformed(String),
    /// The chain does not certify itself; the text says where.
    #[error("{0}")]
    Invalid(String),
    /// The chain is minted for another domain than this shelf's.
    #[error("chain is minted for {twin:?}, not this shelf ({domain:?})")]
    WrongDomain { twin: String, domain: String },
    /// A longer chain is already served for the slug: a rotation arrives
    /// as a longer chain, never a shorter one.
    #[error("a longer chain is already served for this slug")]
    Rollback,
    /// The shelf's own admission policy said no.
    #[error("the shelf declined this chain")]
    NotAccepted,
}

impl ShelfRefusal {
    /// The HTTP status the refusal is answered with.
    pub fn status(&self) -> u16 {
        match self {
            ShelfRefusal::TooLarge => 413,
            ShelfRefusal::Malformed(_) => 400,
            ShelfRefusal::Invalid(_) | ShelfRefusal::WrongDomain { .. } => 422,
            ShelfRefusal::Rollback => 409,
            ShelfRefusal::NotAccepted => 403,
        }
    }

    /// The `error` name in the answer's body.
    pub fn name(&self) -> &'static str {
        match self {
            ShelfRefusal::TooLarge => "ChainTooLarge",
            ShelfRefusal::Malformed(_) => "MalformedChain",
            ShelfRefusal::Invalid(_) => "InvalidChain",
            ShelfRefusal::WrongDomain { .. } => "WrongDomain",
            ShelfRefusal::Rollback => "ChainRollback",
            ShelfRefusal::NotAccepted => "NotAccepted",
        }
    }
}

/// A body past the cap is refused before it is parsed.
pub fn check_size(bytes: usize) -> Result<(), ShelfRefusal> {
    if bytes > MAX_CHAIN_BYTES {
        return Err(ShelfRefusal::TooLarge);
    }
    Ok(())
}

/// Verify an offered chain for the shelf at `domain`, and answer with the
/// slug it is shelved under.
///
/// The outer error is the chain failing to certify itself, in the core's
/// own terms, for a caller that words it for its own users; the inner one
/// is a sound chain that belongs on another shelf.
pub fn admit(domain: &str, chain: &Chain) -> Result<Result<String, ShelfRefusal>, ContinuityError> {
    chain.verify()?;
    let twin = chain.twin_did()?;
    let slug = chain.slug()?;
    if twin != format!("did:web:{domain}:{slug}") {
        return Ok(Err(ShelfRefusal::WrongDomain {
            twin,
            domain: domain.to_owned(),
        }));
    }
    Ok(Ok(slug))
}

/// A chain shorter than the one already served for its slug is a rollback.
/// `served_pages` is the length of the chain served now, when there is one.
pub fn check_rollback(
    served_pages: Option<usize>,
    offered_pages: usize,
) -> Result<(), ShelfRefusal> {
    match served_pages {
        Some(served) if served > offered_pages => Err(ShelfRefusal::Rollback),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_a_document_a_chain_or_nothing() {
        assert_eq!(
            did_route("/.well-known/did.json"),
            Some(DidRoute::Document(String::new()))
        );
        assert_eq!(
            did_route("/abc/did.json"),
            Some(DidRoute::Document("abc".into()))
        );
        assert_eq!(
            did_route("/abc/chain.json"),
            Some(DidRoute::Chain("abc".into()))
        );
        for other in [
            "/",
            "/did.json",
            "//did.json",
            "/a/b/did.json",
            "/a/other.json",
            "a/did.json",
        ] {
            assert_eq!(did_route(other), None, "{other}");
        }
    }

    #[test]
    fn a_refusal_has_its_status_and_name() {
        assert!(check_size(MAX_CHAIN_BYTES).is_ok());
        let too_large = check_size(MAX_CHAIN_BYTES + 1).unwrap_err();
        assert_eq!(
            (too_large.status(), too_large.name()),
            (413, "ChainTooLarge")
        );
        assert!(check_rollback(None, 1).is_ok());
        assert!(check_rollback(Some(2), 2).is_ok());
        let rollback = check_rollback(Some(3), 2).unwrap_err();
        assert_eq!((rollback.status(), rollback.name()), (409, "ChainRollback"));
        assert_eq!(ShelfRefusal::NotAccepted.status(), 403);
        assert_eq!(ShelfRefusal::Malformed("x".into()).status(), 400);
        assert_eq!(ShelfRefusal::Invalid("x".into()).status(), 422);
    }
    #[test]
    fn a_route_is_served_and_exported_at_the_path_it_is_read_from() {
        for path in [
            "/.well-known/did.json",
            "/abc/did.json",
            "/abc/chain.json",
            "/.well-known/atproto-did",
        ] {
            assert_eq!(route_path(&did_route(path).unwrap()), path);
        }
    }

    #[test]
    fn a_document_is_written_as_compact_json_with_its_keys_in_order() {
        let document = Value::map(vec![
            ("id", Value::from("did:web:a.example")),
            (
                "alsoKnownAs",
                Value::Array(vec![Value::from("at://a.example")]),
            ),
            (
                "note",
                Value::from("a \"quote\", a \\ slash,\n\u{1}, é and 🦀"),
            ),
            ("n", Value::Integer(-7)),
            ("ok", Value::Bool(true)),
            ("none", Value::Null),
        ]);
        let written = String::from_utf8(document_json(&document)).unwrap();
        // what serde_json writes for the same value, keys sorted
        let mut expected = serde_json::Map::new();
        expected.insert("id".into(), "did:web:a.example".into());
        expected.insert("alsoKnownAs".into(), serde_json::json!(["at://a.example"]));
        expected.insert(
            "note".into(),
            "a \"quote\", a \\ slash,\n\u{1}, é and 🦀".into(),
        );
        expected.insert("n".into(), (-7).into());
        expected.insert("ok".into(), true.into());
        expected.insert("none".into(), serde_json::Value::Null);
        assert_eq!(written, serde_json::Value::Object(expected).to_string());
    }

    #[test]
    fn the_handle_file_names_the_did_only_when_its_document_claims_a_handle() {
        let claiming = Value::map(vec![
            ("id", Value::from("did:web:a.example")),
            (
                "alsoKnownAs",
                Value::Array(vec![Value::from("at://a.example")]),
            ),
        ]);
        assert_eq!(
            handle_answer(&claiming).as_deref(),
            Some("did:web:a.example")
        );
        let bare = Value::map(vec![
            ("id", Value::from("did:web:a.example")),
            (
                "alsoKnownAs",
                Value::Array(vec![Value::from("did:web:b.example")]),
            ),
        ]);
        assert_eq!(handle_answer(&bare), None);
    }
}
