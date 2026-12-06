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

mod did;

pub use did::{DidServer, DidSource, Documents, ShelfStore};
pub use fastatp_core::shelf::{ShelfRefusal, SHELF_INTAKE_PATH};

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
}

impl Request {
    /// A request with no query and no body.
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Request {
            method,
            path: path.into(),
            query: Vec::new(),
            body: Vec::new(),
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
        let method = match *incoming.method() {
            axum::http::Method::GET => Method::Get,
            axum::http::Method::POST => Method::Post,
            _ => Method::Other,
        };
        let path = percent_decode(incoming.uri().path());
        let query = incoming.uri().query().map(parse_query).unwrap_or_default();
        let body = axum::body::to_bytes(incoming.into_body(), MAX_BODY)
            .await
            .map_err(|_| {
                response(Response::error(
                    413,
                    "PayloadTooLarge",
                    "the body is too large",
                ))
            })?;
        let mut request = Request::new(method, path).with_body(body.to_vec());
        request.query = query;
        Ok(request)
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
