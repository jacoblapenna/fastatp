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
}

/// Read a GET path as a DID server route: `/.well-known/did.json`,
/// `/{slug}/did.json` or `/{slug}/chain.json`, the slug one path segment.
pub fn did_route(path: &str) -> Option<DidRoute> {
    if path == ROOT_DOCUMENT_PATH {
        return Some(DidRoute::Document(String::new()));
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
}
