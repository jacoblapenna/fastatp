//! Servers: what a peer answers over HTTP.
//!
//! A server here is not a socket. It is a value with a
//! [`handle`](DidServer::handle) method: give it a [`Request`], get a
//! [`Response`]. That is the whole of it for the crate, which opens no
//! socket and starts no runtime, and it is what makes a server testable
//! with no network. To put one on a port, hand its requests to it from the
//! HTTP stack you run. The `axum` feature (on by default) does that for you:
//! `DidServer::router()` is an `axum::Router` to serve or to nest in your
//! own application.
//!
//! - [`DidServer`]: serves DID documents and continuity chains, and can
//!   run a neutral identity shelf.
//! - [`PeerServer`]: hosts repos and serves them over the sync routes and
//!   a firehose. Its firehose is a [`Subscription`]: a stream of frames to
//!   send, which the `axum` feature carries over a WebSocket.
//! - [`BrowserGate`]: how a peer server learns which browser is asking,
//!   by a signed, single-use challenge and never a login.
//! - [`RepoIntake`]: takes in a repo a peer pushes, checked against its
//!   chain, so a peer that holds nothing but a pen keeps its repo on a host.
//! - [`BrowserAssets`]: serves a built browser peer bundle from a
//!   directory you name, and only one built from this crate's release.

mod assets;
mod did;
mod gate;
mod intake;
#[cfg(feature = "axum")]
mod listen;
mod peer;

#[cfg(feature = "axum")]
pub use crate::sealed::OverPqTunnel;
pub use assets::{AssetsError, BrowserAssets};
pub use did::{DidServer, DidSource, Documents, ShelfStore};
pub use fastatp_core::serve::{
    Refusal, DESCRIBE_SERVER_PATH, FIREHOSE_PATH, GET_BLOB_PATH, GET_LATEST_COMMIT_PATH,
    GET_NEWEST_RECORDS_PATH, GET_RECORD_PATH, GET_REPO_PATH, GET_REPO_STATUS_PATH, LIST_BLOBS_PATH,
    LIST_REPOS_PATH, REV_HEADER, SEQ_HEADER,
};
pub use fastatp_core::shelf::{ShelfRefusal, SHELF_INTAKE_PATH};
pub use fastatp_core::unsigned::{
    DESCRIBE_REPO_PATH as UNSIGNED_DESCRIBE_REPO_PATH, GET_RECORD_PATH as UNSIGNED_GET_RECORD_PATH,
    LIST_RECORDS_PATH as UNSIGNED_LIST_RECORDS_PATH,
};
pub use gate::{
    challenge_message, BrowserGate, ChallengeError, GateError, CHALLENGE_LABEL, CHALLENGE_PATH,
    MAX_NONCE_LEN,
};
pub use intake::{
    shelved_only, AcceptPush, Push, RepoIntake, DEFAULT_MAX_PUSH_BYTES, REPO_INTAKE_PATH,
};
#[cfg(feature = "axum")]
pub use listen::Serving;
#[cfg(feature = "http")]
pub(crate) use peer::iso;
pub(crate) use peer::{now_iso, now_micros};
pub use peer::{
    AddressLookup, CallerResolver, Hosting, PeerServer, PeerServerBuilder, PeerServerError,
    RepoHandle, RepoRead, RepoWrite, ResolvedCaller, Subscription, CAPABILITY_COLLECTION,
};

/// The HTTP methods a FastATP server answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Method {
    /// GET.
    Get,
    /// POST.
    Post,
    /// Any other method: answered with 405.
    Other,
}

/// An HTTP request, reduced to what a FastATP server reads.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Request {
    /// The method.
    pub method: Method,
    /// The path, percent-decoded, without the query string.
    pub path: String,
    /// The query parameters, decoded, in the order given.
    pub query: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// The address the request came from, when the carrier knows it. A
    /// doorman that names callers by their tunnel address reads this.
    pub remote: Option<std::net::IpAddr>,
    /// Whether the request came over the post-quantum tunnel, which a repo
    /// hosted with [`Hosting::pq_tunnel`] asks of its readers.
    pub pq_tunnel: bool,
}

impl Request {
    /// A request with no query and no body.
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Request {
            method,
            path: path.into(),
            query: Vec::new(),
            body: Vec::new(),
            remote: None,
            pq_tunnel: false,
        }
    }

    /// A GET of `path` with no query.
    pub fn get(path: impl Into<String>) -> Self {
        Request::new(Method::Get, path)
    }

    /// A POST of `body` to `path`.
    pub fn post(path: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Request::new(Method::Post, path).with_body(body)
    }

    /// Set the body.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Add a query parameter.
    pub fn with_query(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((name.into(), value.into()));
        self
    }

    /// Set the address the request came from.
    pub fn with_remote(mut self, remote: std::net::IpAddr) -> Self {
        self.remote = Some(remote);
        self
    }

    /// Say that the request came over the post-quantum tunnel. For a
    /// carrier of your own, that knows it to be so.
    pub fn with_pq_tunnel(mut self, sealed: bool) -> Self {
        self.pq_tunnel = sealed;
        self
    }

    /// The first value of a query parameter.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// An HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// The headers.
    pub headers: Vec<(&'static str, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// A status with no headers and no body.
    pub fn new(status: u16) -> Self {
        Response {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// A JSON body with a status.
    pub fn json(status: u16, body: &serde_json::Value) -> Self {
        Response {
            status,
            headers: vec![("content-type", "application/json".to_owned())],
            // a `serde_json::Value` always serializes
            body: serde_json::to_vec(body).unwrap_or_default(),
        }
    }

    /// The `{"error": .., "message": ..}` body every refusal carries.
    pub fn error(status: u16, error: &str, message: &str) -> Self {
        Response::json(
            status,
            &serde_json::json!({"error": error, "message": message}),
        )
    }

    /// Set the body.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Add a header.
    pub fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// The first value of a header, its name in any case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[cfg(feature = "axum")]
pub(crate) mod carry {
    //! Carrying a request from axum to a server and its answer back.

    use super::{Method, Request, Response};

    /// The largest request body a server reads through axum: one byte
    /// past the largest it takes in, so a body over that is refused by the
    /// server in its own words and nothing longer is held.
    pub const MAX_BODY: usize = fastatp_core::shelf::MAX_CHAIN_BYTES + 1;

    pub async fn request(
        incoming: axum::extract::Request,
    ) -> Result<Request, axum::response::Response> {
        request_up_to(incoming, MAX_BODY).await
    }

    /// [`request`], reading a body of at most `limit` bytes.
    pub async fn request_up_to(
        incoming: axum::extract::Request,
        limit: usize,
    ) -> Result<Request, axum::response::Response> {
        let method = match *incoming.method() {
            axum::http::Method::GET => Method::Get,
            axum::http::Method::POST => Method::Post,
            _ => Method::Other,
        };
        let head = head(method, incoming.uri(), incoming.extensions());
        let body = axum::body::to_bytes(incoming.into_body(), limit)
            .await
            .map_err(|_| {
                response(Response::error(
                    413,
                    "PayloadTooLarge",
                    "the body is too large",
                ))
            })?;
        Ok(head.with_body(body.to_vec()))
    }

    /// A request without its body: the path, the query, and the address
    /// it came from when the application serves with connect info.
    pub fn head(
        method: Method,
        uri: &axum::http::Uri,
        extensions: &axum::http::Extensions,
    ) -> Request {
        let mut request = Request::new(method, percent_decode(uri.path()));
        request.query = uri.query().map(parse_query).unwrap_or_default();
        request.remote = extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            // an IPv4 caller on a dual-stack listener arrives as an
            // IPv4-mapped IPv6 address: it is named as the IPv4 it is
            .map(|connected| connected.0.ip().to_canonical());
        request.pq_tunnel = extensions
            .get::<crate::sealed::OverPqTunnel>()
            .is_some_and(|sealed| sealed.0);
        request
    }

    pub fn response(answer: Response) -> axum::response::Response {
        let mut builder = axum::http::Response::builder().status(answer.status);
        for (name, value) in &answer.headers {
            builder = builder.header(*name, value);
        }
        builder
            .body(axum::body::Body::from(answer.body))
            .unwrap_or_else(|_| {
                let mut failed = axum::response::Response::new(axum::body::Body::empty());
                *failed.status_mut() = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                failed
            })
    }

    fn percent_decode(text: &str) -> String {
        let bytes = text.as_bytes();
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

    fn parse_query(query: &str) -> Vec<(String, String)> {
        query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let decode = |text: &str| percent_decode(&text.replace('+', " "));
                (decode(name), decode(value))
            })
            .collect()
    }
}

#[cfg(all(test, feature = "axum"))]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::{carry, Method};

    #[test]
    fn a_request_carries_the_address_it_came_from_when_the_carrier_knows_it() {
        let uri: axum::http::Uri = "/xrpc/x?did=did%3Aweb%3Aa.example&n=1+2".parse().unwrap();
        let unknown = carry::head(Method::Get, &uri, &axum::http::Extensions::new());
        assert_eq!(unknown.remote, None);
        assert_eq!(unknown.path, "/xrpc/x");
        assert_eq!(unknown.param("did"), Some("did:web:a.example"));
        assert_eq!(unknown.param("n"), Some("1 2"));

        let came_from = |address: &str| {
            let mut extensions = axum::http::Extensions::new();
            let address: SocketAddr = address.parse().unwrap();
            extensions.insert(axum::extract::ConnectInfo(address));
            carry::head(Method::Get, &uri, &extensions).remote
        };
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        assert_eq!(came_from("10.0.0.7:4000"), Some(v4));
        // the same caller through a dual-stack listener
        assert_eq!(came_from("[::ffff:10.0.0.7]:4000"), Some(v4));
        assert_eq!(
            came_from("[fd5a:7a7f:9c3e::1]:4000"),
            Some("fd5a:7a7f:9c3e::1".parse().unwrap())
        );
    }
}
