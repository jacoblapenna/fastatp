//! The public reads of `com.atproto.repo`, for other people's tools: what a
//! repo holds, as plain JSON that nobody signed.
//!
//! No FastATP peer asks these. Whoever relies on a record reads it with its
//! proof, from the `com.atproto.sync` routes ([`crate::serve`]), and checks
//! it. A server answers these only when its operator turns them on, only for
//! a public repo, and only reads: there is no route here that writes, and
//! nothing that takes a session or a token (ADR 0020).
//!
//! What is here is what two servers must agree on: which paths these are,
//! what each asks for, how a list is paged, and the bodies of the answers.

use crate::cid::Cid;
use crate::dagcbor::Value;
use crate::handle;
use crate::mst::validate_mst_key;
use crate::resolve::did_key_document;
use crate::serve::{integer, require, text, with_cursor, Refusal};
use crate::syntax;

/// What a repo is and which collections it holds.
pub const DESCRIBE_REPO_PATH: &str = "/xrpc/com.atproto.repo.describeRepo";
/// One record.
pub const GET_RECORD_PATH: &str = "/xrpc/com.atproto.repo.getRecord";
/// The records of one collection, a page at a time.
pub const LIST_RECORDS_PATH: &str = "/xrpc/com.atproto.repo.listRecords";

/// The status every refusal here has. The `com.atproto.sync` routes answer
/// 404 for a repo or a record that is not there; Bluesky's server answers
/// 400 on these, with the same error names, and the tools they are for were
/// written against it.
pub const REFUSED: u16 = 400;

/// How many records a list has when the caller names no limit.
pub const DEFAULT_LIMIT: usize = 50;
/// The most a caller may ask for.
pub const MAX_LIMIT: usize = 100;

/// What stands for a handle where there is none (the handle spec).
const NO_HANDLE: &str = "handle.invalid";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsignedRoute {
    DescribeRepo,
    GetRecord,
    ListRecords,
}

/// Read a path as one of these routes.
pub fn unsigned_route(path: &str) -> Option<UnsignedRoute> {
    Some(match path {
        DESCRIBE_REPO_PATH => UnsignedRoute::DescribeRepo,
        GET_RECORD_PATH => UnsignedRoute::GetRecord,
        LIST_RECORDS_PATH => UnsignedRoute::ListRecords,
        _ => return None,
    })
}

/// The DID a caller names as `repo`: the DID itself, or a handle that
/// `document` claims. `document` is the one this server serves for its own
/// domain, if it serves one. No other handle is looked up: that would be a
/// request to a host of the caller's choosing.
pub fn repo_did(repo: Option<&str>, document: Option<&Value>) -> Result<String, Refusal> {
    require(&[("repo", repo.is_some())])?;
    let repo = repo.unwrap_or_default();
    if repo.starts_with("did:") {
        return Ok(repo.to_owned());
    }
    let claims = |document: &&Value| {
        handle::normalize(repo).is_ok_and(|asked| handle::document_claims(document, &asked))
    };
    document
        .filter(claims)
        .and_then(|document| document.get("id")?.as_str().map(str::to_owned))
        .ok_or_else(|| Refusal::RepoNotFound(Some(repo.to_owned())))
}

/// Read the parameters of [`GET_RECORD_PATH`]: the collection, the record
/// key, and the version asked for, if one was.
pub fn record_asked<'a>(
    repo: Option<&str>,
    collection: Option<&'a str>,
    rkey: Option<&'a str>,
    cid: Option<&str>,
) -> Result<(&'a str, &'a str, Option<Cid>), Refusal> {
    require(&[
        ("repo", repo.is_some()),
        ("collection", collection.is_some()),
        ("rkey", rkey.is_some()),
    ])?;
    let (collection, rkey) = (collection.unwrap_or_default(), rkey.unwrap_or_default());
    let path = format!("{collection}/{rkey}");
    if validate_mst_key(&path).is_err() {
        return Err(Refusal::BadPath(path));
    }
    let version = cid
        .map(|cid| Cid::parse(cid).map_err(|_| Refusal::BadCid))
        .transpose()?;
    Ok((collection, rkey, version))
}

/// What a caller of [`LIST_RECORDS_PATH`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed<'a> {
    pub collection: &'a str,
    pub limit: usize,
    pub cursor: Option<&'a str>,
    /// The first key first. Without it the last is first.
    pub reverse: bool,
}

/// Read the parameters of [`LIST_RECORDS_PATH`].
pub fn list_asked<'a>(
    repo: Option<&str>,
    collection: Option<&'a str>,
    limit: Option<&str>,
    cursor: Option<&'a str>,
    reverse: Option<&str>,
) -> Result<Listed<'a>, Refusal> {
    require(&[
        ("repo", repo.is_some()),
        ("collection", collection.is_some()),
    ])?;
    let collection = collection.unwrap_or_default();
    if syntax::nsid(collection).is_err() {
        return Err(Refusal::BadPath(collection.to_owned()));
    }
    let limit = match limit {
        None => DEFAULT_LIMIT,
        Some(limit) => usize::try_from(integer(limit).ok_or(Refusal::BadLimit)?)
            .ok()
            .filter(|limit| (1..=MAX_LIMIT).contains(limit))
            .ok_or(Refusal::LimitOutOfRange(MAX_LIMIT))?,
    };
    Ok(Listed {
        collection,
        limit,
        cursor: cursor.filter(|cursor| !cursor.is_empty()),
        reverse: reverse == Some("true"),
    })
}

/// One page of a collection, out of its records in key order, and the cursor
/// that asks for the next when more follow.
pub fn page<T>(
    records: impl DoubleEndedIterator<Item = (String, T)>,
    asked: &Listed<'_>,
) -> (Vec<(String, T)>, Option<String>) {
    let follows = |(rkey, _): &(String, T)| match asked.cursor {
        None => true,
        Some(cursor) if asked.reverse => rkey.as_str() > cursor,
        Some(cursor) => rkey.as_str() < cursor,
    };
    let wanted = asked.limit + 1;
    let mut page: Vec<(String, T)> = if asked.reverse {
        records.filter(follows).take(wanted).collect()
    } else {
        records.rev().filter(follows).take(wanted).collect()
    };
    let more = page.len() > asked.limit;
    page.truncate(asked.limit);
    let next = page.last().filter(|_| more).map(|(rkey, _)| rkey.clone());
    (page, next)
}

/// One record as these routes answer it.
pub fn record_body(did: &str, collection: &str, rkey: &str, cid: &str, record: Value) -> Value {
    Value::map(vec![
        ("uri", text(format!("at://{did}/{collection}/{rkey}"))),
        ("cid", text(cid)),
        ("value", record),
    ])
}

/// The body of a `listRecords` answer, from bodies of [`record_body`].
pub fn list_records_body(records: Vec<Value>, cursor: Option<String>) -> Value {
    with_cursor(vec![("records", Value::Array(records))], cursor)
}

/// The body of a `describeRepo` answer. `document` is the repo's DID
/// document when this server holds it; a `did:key`'s is made from its key,
/// where that is a key atproto resolves (ECDSA).
/// Otherwise the answer has a document that says nothing but whose it is,
/// and no handle.
///
/// `handleIsCorrect` is true only of a handle that is the domain of the
/// repo's own `did:web`: the server of that document is the one that answers
/// for the handle too. Any other this server cannot vouch for.
pub fn describe_repo_body(did: &str, document: Option<Value>, collections: Vec<String>) -> Value {
    let document = document
        .or_else(|| did_key_document(did).ok())
        .unwrap_or_else(|| Value::map(vec![("id", text(did))]));
    let handle = handle::claimed_handle(&document);
    let correct = handle
        .as_deref()
        .is_some_and(|handle| did == format!("did:web:{handle}"));
    Value::map(vec![
        ("handle", text(handle.unwrap_or_else(|| NO_HANDLE.into()))),
        ("did", text(did)),
        ("didDoc", document),
        (
            "collections",
            Value::Array(collections.into_iter().map(text).collect()),
        ),
        ("handleIsCorrect", Value::Bool(correct)),
    ])
}
