//! What a peer server decides: the sync routes it answers, what each asks
//! for, and how a refusal reads.
//!
//! A peer server hosts repos and serves them over the `com.atproto.sync`
//! routes and a firehose. Reading a repo and writing to a socket are
//! plumbing and live with the server. What is here is what two servers
//! must agree on: which paths are routes, which parameters each needs,
//! how a list is paged, the bodies of the answers, and the name, status
//! and words of every refusal. Who may read a repo is the doorman's rule
//! ([`crate::doorman`]); the frames of the firehose are in [`crate::sync`].
//!
//! Nothing here reads a repo, a socket or a clock.

use thiserror::Error;

use crate::dagcbor::Value;
use crate::mst::{validate_mst_key, validate_newest, MstError};

/// The firehose: a WebSocket of event frames.
pub const FIREHOSE_PATH: &str = "/xrpc/com.atproto.sync.subscribeRepos";
/// A repo's whole current state as a CAR: the checkpoint.
pub const GET_REPO_PATH: &str = "/xrpc/com.atproto.sync.getRepo";
/// The repos this server hosts, as far as the caller may see them.
pub const LIST_REPOS_PATH: &str = "/xrpc/com.atproto.sync.listRepos";
/// A repo's head commit and rev.
pub const GET_LATEST_COMMIT_PATH: &str = "/xrpc/com.atproto.sync.getLatestCommit";
/// A repo's hosting status: whether it is active here, and its rev.
pub const GET_REPO_STATUS_PATH: &str = "/xrpc/com.atproto.sync.getRepoStatus";
/// One record with the proof that it is in the repo, or the proof that the
/// repo holds none there.
pub const GET_RECORD_PATH: &str = "/xrpc/com.atproto.sync.getRecord";
/// One blob, as it was stored.
pub const GET_BLOB_PATH: &str = "/xrpc/com.atproto.sync.getBlob";
/// The newest records of one collection, with the proof that they are in
/// the repo and that none was left out. atproto has no such route, so this
/// is FastATP's own.
pub const GET_NEWEST_RECORDS_PATH: &str = "/xrpc/com.fastatp.sync.getNewestRecords";
/// The CIDs of a repo's blobs.
pub const LIST_BLOBS_PATH: &str = "/xrpc/com.atproto.sync.listBlobs";
/// Who the host is. Not a sync route: a relay asks it of a host before it
/// crawls one, and a host answers it only when its operator turns it on.
pub const DESCRIBE_SERVER_PATH: &str = "/xrpc/com.atproto.server.describeServer";

/// The media type of a CAR body.
pub const CAR_MEDIA_TYPE: &str = "application/vnd.ipld.car";
/// The media type of a blob stored without one.
pub const BLOB_MEDIA_TYPE: &str = "application/octet-stream";
/// The header a checkpoint carries the repo's firehose seq in.
pub const SEQ_HEADER: &str = "x-fastatp-seq";
/// The header a checkpoint carries the repo's rev in.
pub const REV_HEADER: &str = "x-fastatp-rev";

/// How many entries a list answers with when the caller names no limit.
pub const DEFAULT_LIMIT: usize = 500;
/// The most entries a list answers with, whatever the caller asks.
pub const MAX_LIMIT: usize = 1000;

/// What a path asks a peer server for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncRoute {
    Subscribe,
    GetRepo,
    ListRepos,
    GetLatestCommit,
    GetRepoStatus,
    GetRecord,
    GetNewestRecords,
    GetBlob,
    ListBlobs,
}

/// Read a path as a peer server route.
pub fn sync_route(path: &str) -> Option<SyncRoute> {
    Some(match path {
        FIREHOSE_PATH => SyncRoute::Subscribe,
        GET_REPO_PATH => SyncRoute::GetRepo,
        LIST_REPOS_PATH => SyncRoute::ListRepos,
        GET_LATEST_COMMIT_PATH => SyncRoute::GetLatestCommit,
        GET_REPO_STATUS_PATH => SyncRoute::GetRepoStatus,
        GET_RECORD_PATH => SyncRoute::GetRecord,
        GET_NEWEST_RECORDS_PATH => SyncRoute::GetNewestRecords,
        GET_BLOB_PATH => SyncRoute::GetBlob,
        LIST_BLOBS_PATH => SyncRoute::ListBlobs,
        _ => return None,
    })
}

/// Why a peer server did not answer a request, or ended a stream.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Refusal {
    /// The repo is not hosted here, or it is gated and this caller is not
    /// admitted. One answer for both: a gated repo's existence is never
    /// told to a stranger.
    #[error("no repo {} is served to this caller", shown(.0.as_deref()))]
    RepoNotFound(Option<String>),
    /// A parameter the route needs was not given; the text names them.
    #[error("{0}")]
    Missing(String),
    /// `limit` is not a whole number.
    #[error("limit must be an integer")]
    BadLimit,
    /// `limit` is outside what the route answers, and the caller checks the
    /// answer against it, so it is not quietly brought inside.
    #[error("limit must be from 1 to {0}")]
    LimitOutOfRange(usize),
    /// The collection, or the record key beside it, is not one a repo could
    /// hold.
    #[error("{} is not a record path a repo could hold", quoted(.0))]
    BadPath(String),
    /// The firehose `cursor` is not a whole number.
    #[error("cursor must be an integer")]
    BadCursor,
    /// `cid` does not parse as a CID.
    #[error("cid is not a valid CID")]
    BadCid,
    /// The repo holds no record at that path.
    #[error("no record at {collection}/{rkey}")]
    RecordNotFound { collection: String, rkey: String },
    /// The repo holds no blob with that CID.
    #[error("no blob {0}")]
    BlobNotFound(String),
    /// The firehose cursor is past the last event of the stream.
    #[error("cursor {cursor} is ahead of the stream ({seq})")]
    FutureCursor { cursor: i64, seq: i64 },
    /// A subscriber read too slowly and was dropped.
    #[error("subscriber fell behind; reconnect with cursor")]
    ConsumerTooSlow,
    /// The caller is let in, and the repo is read over the post-quantum
    /// tunnel only (ADR 0018). Never the answer to a stranger.
    #[error(
        "the repo {} is served over the post-quantum tunnel only: read it with pq_tunnel, \
         on FastATP 0.6 or later",
        quoted(.0)
    )]
    PostQuantumRequired(String),
}

fn shown(did: Option<&str>) -> String {
    match did {
        Some(did) => quoted(did),
        None => "None".to_owned(),
    }
}

/// Text in quotes, as the Python server has always shown a DID (Python's
/// `repr`), so a refusal reads the same from either language: single
/// quotes unless the text holds one and no double quote, with a backslash
/// before the quote and before a backslash, and anything that is not
/// printable ASCII or a letter written as an escape.
fn quoted(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

impl Refusal {
    /// The HTTP status the refusal is answered with. On the firehose a
    /// refusal is an error frame and has no status.
    pub fn status(&self) -> u16 {
        match self {
            Refusal::RepoNotFound(_)
            | Refusal::RecordNotFound { .. }
            | Refusal::BlobNotFound(_) => 404,
            Refusal::PostQuantumRequired(_) => 403,
            _ => 400,
        }
    }

    /// The `error` name in the answer's body, or in the error frame.
    pub fn name(&self) -> &'static str {
        match self {
            Refusal::RepoNotFound(_) => "RepoNotFound",
            Refusal::RecordNotFound { .. } => "RecordNotFound",
            Refusal::BlobNotFound(_) => "BlobNotFound",
            Refusal::FutureCursor { .. } => "FutureCursor",
            Refusal::ConsumerTooSlow => "ConsumerTooSlow",
            Refusal::PostQuantumRequired(_) => "PostQuantumRequired",
            Refusal::Missing(_)
            | Refusal::BadLimit
            | Refusal::LimitOutOfRange(_)
            | Refusal::BadPath(_)
            | Refusal::BadCursor
            | Refusal::BadCid => "InvalidRequest",
        }
    }
}

/// The name and message of the info frame a subscriber gets when its
/// cursor is older than what the host kept, before the checkpoint.
pub const OUTDATED_CURSOR: (&str, &str) = (
    "OutdatedCursor",
    "cursor is older than the backfill window; sending checkpoint",
);

/// Refuse unless every named parameter was given. `given` pairs each name
/// with whether it was.
pub fn require(given: &[(&str, bool)]) -> Result<(), Refusal> {
    if given.iter().all(|(_, present)| *present) {
        return Ok(());
    }
    let names: Vec<&str> = given.iter().map(|(name, _)| *name).collect();
    Err(Refusal::Missing(match names.as_slice() {
        [one] => format!("{one} is required"),
        [one, two] => format!("{one} and {two} are required"),
        [first @ .., last] => format!("{}, and {last} are required", first.join(", ")),
        [] => return Ok(()),
    }))
}

/// A whole number written in decimal, held at the ends of an i64. Space
/// around it and one leading sign are allowed, and nothing else.
pub(crate) fn integer(text: &str) -> Option<i64> {
    let text = text.trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let held = if negative { i64::MIN } else { i64::MAX };
    Some(
        format!("{}{digits}", if negative { "-" } else { "" })
            .parse()
            .unwrap_or(held),
    )
}

/// How many entries a list answers with: the caller's `limit`, kept
/// between 1 and [`MAX_LIMIT`], or [`DEFAULT_LIMIT`] when none was given.
pub fn limit(param: Option<&str>) -> Result<usize, Refusal> {
    let Some(param) = param else {
        return Ok(DEFAULT_LIMIT);
    };
    let asked = integer(param).ok_or(Refusal::BadLimit)?;
    Ok(asked.clamp(1, MAX_LIMIT as i64) as usize)
}

/// What a caller of [`GET_RECORD_PATH`] asks for: the collection and the
/// record key.
///
/// A path with no record is no refusal. It is answered with the proof that
/// the repo holds none there, as atproto's own server does: a 404 would be
/// the host's word, and nobody signed it.
pub fn record_asked<'a>(
    did: Option<&str>,
    collection: Option<&'a str>,
    rkey: Option<&'a str>,
) -> Result<(&'a str, &'a str), Refusal> {
    require(&[
        ("did", did.is_some()),
        ("collection", collection.is_some()),
        ("rkey", rkey.is_some()),
    ])?;
    record_path(collection.unwrap_or_default(), rkey.unwrap_or_default())
}

/// The two halves of a record's path, or the refusal of one no repo could
/// hold.
pub(crate) fn record_path<'a>(
    collection: &'a str,
    rkey: &'a str,
) -> Result<(&'a str, &'a str), Refusal> {
    let path = format!("{collection}/{rkey}");
    if validate_mst_key(&path).is_err() {
        return Err(Refusal::BadPath(path));
    }
    Ok((collection, rkey))
}

/// What a caller of [`GET_NEWEST_RECORDS_PATH`] asks for: the collection,
/// how many records, and the record key to stay before, if it gave one.
///
/// `limit` has to be given and in range. Whoever checks the answer checks
/// that it holds that many, or all there are, so a server that answered
/// with fewer would be taken for one that left some out.
pub fn newest_asked<'a>(
    did: Option<&str>,
    collection: Option<&'a str>,
    limit: Option<&str>,
    before: Option<&'a str>,
) -> Result<(&'a str, usize, Option<&'a str>), Refusal> {
    require(&[
        ("did", did.is_some()),
        ("collection", collection.is_some()),
        ("limit", limit.is_some()),
    ])?;
    let asked = integer(limit.unwrap_or_default()).ok_or(Refusal::BadLimit)?;
    let limit = usize::try_from(asked)
        .ok()
        .filter(|limit| (1..=MAX_LIMIT).contains(limit))
        .ok_or(Refusal::LimitOutOfRange(MAX_LIMIT))?;
    let collection = collection.unwrap_or_default();
    if let Err(MstError::InvalidKey(path)) = validate_newest(collection, before) {
        return Err(Refusal::BadPath(path));
    }
    Ok((collection, limit, before))
}

/// The firehose cursor a subscriber asked to resume after, if it gave one.
pub fn cursor(param: Option<&str>) -> Result<Option<i64>, Refusal> {
    param
        .map(|param| integer(param).ok_or(Refusal::BadCursor))
        .transpose()
}

/// One page of a list. `sorted` is every entry the caller may see, in
/// order; the page is the first `limit` entries after `cursor`, and the
/// cursor answered with is the page's last entry when more follow.
pub fn page_after(
    sorted: Vec<String>,
    cursor: Option<&str>,
    limit: usize,
) -> (Vec<String>, Option<String>) {
    let mut after: Vec<String> = sorted
        .into_iter()
        .filter(|entry| cursor.is_none_or(|cursor| entry.as_str() > cursor))
        .collect();
    let more = after.len() > limit;
    after.truncate(limit);
    let next = if more { after.last().cloned() } else { None };
    (after, next)
}

/// The blobs `listBlobs` answers with for `since`: each blob is its CID
/// and the rev the repo was at when it was added.
///
/// A blob's stamp is the head rev before the commit that references it, so
/// a caller whose `since` equals the stamp has not yet seen that commit
/// and is given the blob. A blob with no stamp is only listed when no
/// `since` is asked.
pub fn blobs_since(blobs: Vec<(String, Option<String>)>, since: Option<&str>) -> Vec<String> {
    blobs
        .into_iter()
        .filter(|(_, rev)| match since {
            None => true,
            Some(since) => rev.as_deref().is_some_and(|rev| rev >= since),
        })
        .map(|(cid, _)| cid)
        .collect()
}

/// One hosted repo as `listRepos` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub did: String,
    /// The head commit's CID, as text.
    pub head: String,
    pub rev: String,
    /// The hosting status the repo's `#account` frame last announced.
    pub status: Hosted,
}

/// A repo's hosting status, as its `#account` frame last announced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hosted {
    pub active: bool,
    /// Why it is not active, when it is not and a reason was given.
    pub reason: Option<String>,
}

impl Hosted {
    /// Active: what every repo is until its host says otherwise.
    pub fn active() -> Hosted {
        Hosted {
            active: true,
            reason: None,
        }
    }

    /// Put `active` and, when not active, its reason into an answer body.
    /// A reason given for an active repo is not shown: `status` only says
    /// why a repo is not active.
    fn fields(&self, body: &mut Vec<(&'static str, Value)>) {
        body.push(("active", Value::Bool(self.active)));
        if let (false, Some(reason)) = (self.active, &self.reason) {
            body.push(("status", text(reason.clone())));
        }
    }
}

pub(crate) fn text(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

pub(crate) fn with_cursor(mut body: Vec<(&'static str, Value)>, cursor: Option<String>) -> Value {
    if let Some(cursor) = cursor {
        body.push(("cursor", text(cursor)));
    }
    Value::map(body)
}

/// The body of a `listRepos` answer.
pub fn list_repos_body(repos: Vec<Listing>, cursor: Option<String>) -> Value {
    let repos = repos
        .into_iter()
        .map(|repo| {
            let mut fields = vec![
                ("did", text(repo.did)),
                ("head", text(repo.head)),
                ("rev", text(repo.rev)),
            ];
            repo.status.fields(&mut fields);
            Value::map(fields)
        })
        .collect();
    with_cursor(vec![("repos", Value::Array(repos))], cursor)
}

/// The body of a `getLatestCommit` answer.
pub fn latest_commit_body(cid: &str, rev: &str) -> Value {
    Value::map(vec![("cid", text(cid)), ("rev", text(rev))])
}

/// The body of a `getRepoStatus` answer. The rev is given only while the
/// repo is active, as the lexicon says.
pub fn repo_status_body(did: &str, status: &Hosted, rev: &str) -> Value {
    let mut body = vec![("did", text(did))];
    status.fields(&mut body);
    if status.active {
        body.push(("rev", text(rev)));
    }
    Value::map(body)
}

/// The body of a `describeServer` answer: the host's own DID, and no
/// domains to make an account under, because a FastATP host makes none.
pub fn describe_server_body(host_did: &str) -> Value {
    Value::map(vec![
        ("did", text(host_did)),
        ("availableUserDomains", Value::Array(Vec::new())),
    ])
}

/// The body of a `listBlobs` answer.
pub fn list_blobs_body(cids: Vec<String>, cursor: Option<String>) -> Value {
    let cids = cids.into_iter().map(text).collect();
    with_cursor(vec![("cids", Value::Array(cids))], cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn a_path_is_a_route_or_nothing() {
        assert_eq!(sync_route(FIREHOSE_PATH), Some(SyncRoute::Subscribe));
        assert_eq!(sync_route(GET_REPO_PATH), Some(SyncRoute::GetRepo));
        assert_eq!(sync_route(LIST_BLOBS_PATH), Some(SyncRoute::ListBlobs));
        assert_eq!(
            sync_route(GET_REPO_STATUS_PATH),
            Some(SyncRoute::GetRepoStatus)
        );
        // asked of a host, not of its repos: not a sync route
        assert_eq!(sync_route(DESCRIBE_SERVER_PATH), None);
        assert_eq!(sync_route("/xrpc/com.atproto.sync.getRepo/"), None);
        assert_eq!(sync_route("/xrpc/com.atproto.repo.createRecord"), None);
    }

    #[test]
    fn a_refusal_has_a_status_a_name_and_words() {
        let gone = Refusal::RepoNotFound(Some("did:web:a.example".into()));
        assert_eq!((gone.status(), gone.name()), (404, "RepoNotFound"));
        assert_eq!(
            gone.to_string(),
            "no repo 'did:web:a.example' is served to this caller"
        );
        // quoted as Python quotes: the other quote when the text holds
        // one, and nothing that could break out of the line
        let shown = |did: &str| Refusal::RepoNotFound(Some(did.into())).to_string();
        assert_eq!(shown("it's"), "no repo \"it's\" is served to this caller");
        assert_eq!(
            shown("a'b\"c\\\n\u{1}"),
            "no repo 'a\\'b\"c\\\\\\n\\x01' is served to this caller"
        );
        assert_eq!(
            Refusal::RepoNotFound(None).to_string(),
            "no repo None is served to this caller"
        );
        let record = Refusal::RecordNotFound {
            collection: "com.example.post".into(),
            rkey: "one".into(),
        };
        assert_eq!((record.status(), record.name()), (404, "RecordNotFound"));
        assert_eq!(record.to_string(), "no record at com.example.post/one");
        assert_eq!(
            (Refusal::BadCid.status(), Refusal::BadCid.name()),
            (400, "InvalidRequest")
        );
        let future = Refusal::FutureCursor { cursor: 9, seq: 4 };
        assert_eq!(future.name(), "FutureCursor");
        assert_eq!(future.to_string(), "cursor 9 is ahead of the stream (4)");
    }

    #[test]
    fn a_missing_parameter_is_named_with_the_others_the_route_needs() {
        assert_eq!(require(&[("did", true), ("cid", true)]), Ok(()));
        let words = |given: &[(&str, bool)]| require(given).unwrap_err().to_string();
        assert_eq!(words(&[("did", false)]), "did is required");
        assert_eq!(
            words(&[("did", true), ("cid", false)]),
            "did and cid are required"
        );
        assert_eq!(
            words(&[("did", false), ("collection", true), ("rkey", true)]),
            "did, collection, and rkey are required"
        );
    }

    #[test]
    fn a_limit_is_kept_between_one_and_the_most() {
        assert_eq!(limit(None), Ok(DEFAULT_LIMIT));
        assert_eq!(limit(Some("7")), Ok(7));
        assert_eq!(limit(Some(" +7 ")), Ok(7));
        assert_eq!(limit(Some("0")), Ok(1));
        assert_eq!(limit(Some("-5")), Ok(1));
        assert_eq!(limit(Some("5000")), Ok(MAX_LIMIT));
        assert_eq!(limit(Some("99999999999999999999999999")), Ok(MAX_LIMIT));
        for bad in ["", "ten", "1.5", "1e3", "--1", "0x10", "1 0"] {
            assert_eq!(limit(Some(bad)), Err(Refusal::BadLimit), "{bad:?}");
        }
    }

    #[test]
    fn a_cursor_is_a_whole_number_or_refused() {
        assert_eq!(cursor(None), Ok(None));
        assert_eq!(cursor(Some("12")), Ok(Some(12)));
        assert_eq!(cursor(Some("-1")), Ok(Some(-1)));
        assert_eq!(
            cursor(Some("99999999999999999999999999")),
            Ok(Some(i64::MAX))
        );
        assert_eq!(
            cursor(Some("-99999999999999999999999999")),
            Ok(Some(i64::MIN))
        );
        assert_eq!(cursor(Some("soon")), Err(Refusal::BadCursor));
    }

    #[test]
    fn a_page_starts_after_the_cursor_and_says_when_more_follow() {
        let all = || strings(&["a", "b", "c", "d"]);
        assert_eq!(
            page_after(all(), None, 2),
            (strings(&["a", "b"]), Some("b".into()))
        );
        assert_eq!(
            page_after(all(), Some("b"), 2),
            (strings(&["c", "d"]), None)
        );
        assert_eq!(
            page_after(all(), Some("b"), 1),
            (strings(&["c"]), Some("c".into()))
        );
        assert_eq!(page_after(all(), Some("d"), 2), (vec![], None));
        assert_eq!(page_after(vec![], None, 2), (vec![], None));
    }

    #[test]
    fn blobs_since_a_rev_include_the_ones_stamped_with_it() {
        let blobs = || {
            vec![
                ("bafa".to_owned(), Some("3k".to_owned())),
                ("bafb".to_owned(), Some("3m".to_owned())),
                ("bafc".to_owned(), None),
            ]
        };
        assert_eq!(
            blobs_since(blobs(), None),
            strings(&["bafa", "bafb", "bafc"])
        );
        assert_eq!(blobs_since(blobs(), Some("3m")), strings(&["bafb"]));
        assert_eq!(blobs_since(blobs(), Some("3a")), strings(&["bafa", "bafb"]));
    }

    #[test]
    fn list_bodies_carry_a_cursor_only_when_more_follow() {
        let listing = Listing {
            did: "did:web:a.example".into(),
            head: "bafyhead".into(),
            rev: "3k".into(),
            status: Hosted::active(),
        };
        let body = list_repos_body(vec![listing], None);
        let repo = &body.get("repos").unwrap().as_array().unwrap()[0];
        assert_eq!(repo.get("did").unwrap().as_str(), Some("did:web:a.example"));
        assert_eq!(repo.get("head").unwrap().as_str(), Some("bafyhead"));
        assert_eq!(repo.get("active"), Some(&Value::Bool(true)));
        assert!(repo.get("status").is_none());
        assert!(body.get("cursor").is_none());

        let gone = Listing {
            did: "did:web:b.example".into(),
            head: "bafyhead".into(),
            rev: "3k".into(),
            status: Hosted {
                active: false,
                reason: Some("deactivated".into()),
            },
        };
        let body = list_repos_body(vec![gone], None);
        let repo = &body.get("repos").unwrap().as_array().unwrap()[0];
        assert_eq!(repo.get("active"), Some(&Value::Bool(false)));
        assert_eq!(repo.get("status").unwrap().as_str(), Some("deactivated"));

        let body = list_blobs_body(strings(&["bafa"]), Some("bafa".into()));
        assert_eq!(body.get("cursor").unwrap().as_str(), Some("bafa"));
        let body = latest_commit_body("bafyhead", "3k");
        assert_eq!(body.get("rev").unwrap().as_str(), Some("3k"));
    }

    #[test]
    fn a_repo_status_gives_its_rev_while_active_and_its_reason_when_not() {
        let body = repo_status_body("did:web:a.example", &Hosted::active(), "3k");
        assert_eq!(body.get("did").unwrap().as_str(), Some("did:web:a.example"));
        assert_eq!(body.get("active"), Some(&Value::Bool(true)));
        assert_eq!(body.get("rev").unwrap().as_str(), Some("3k"));
        assert!(body.get("status").is_none());

        let gone = Hosted {
            active: false,
            reason: Some("deactivated".into()),
        };
        let body = repo_status_body("did:web:a.example", &gone, "3k");
        assert_eq!(body.get("active"), Some(&Value::Bool(false)));
        assert_eq!(body.get("status").unwrap().as_str(), Some("deactivated"));
        assert!(body.get("rev").is_none());

        // a host may stop hosting without saying why
        let quiet = Hosted {
            active: false,
            reason: None,
        };
        let body = repo_status_body("did:web:a.example", &quiet, "3k");
        assert!(body.get("status").is_none());
        // and a reason is only ever why a repo is not active
        let odd = Hosted {
            active: true,
            reason: Some("throttled".into()),
        };
        assert!(repo_status_body("did:web:a.example", &odd, "3k")
            .get("status")
            .is_none());
    }

    #[test]
    fn a_host_describes_itself_by_its_did_and_offers_no_account_domains() {
        let body = describe_server_body("did:web:host.example");
        assert_eq!(
            body.get("did").unwrap().as_str(),
            Some("did:web:host.example")
        );
        assert_eq!(
            body.get("availableUserDomains"),
            Some(&Value::Array(vec![]))
        );
    }
}
