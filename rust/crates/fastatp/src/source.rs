//! Where a follower's frames come from.
//!
//! A [`RepoMirror`](crate::mirror::RepoMirror) is fed frames and opens no
//! socket. A [`FrameSource`] is what brings them: one producer's firehose,
//! read a frame at a time, with a way to say how far verification got and
//! a way to fetch the producer's whole repo when a frame cannot be
//! followed from what is held.
//!
//! `WebSocketSource` (the `http` feature, on by default) reads a
//! firehose over a WebSocket and fetches a checkpoint over HTTP from the
//! same host. Anything else that carries frames (a queue, a file, a
//! serial line, a test) implements the trait.
//!
//! The crate ships no hostname: the firehose to read is the builder's to
//! name.

use thiserror::Error;

use crate::signer::BoxFuture;

/// Why a source could not do what was asked.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SourceError {
    /// The subscription could not be opened.
    #[error("firehose {url}: {reason}")]
    Connect {
        /// The firehose asked.
        url: String,
        /// What went wrong.
        reason: String,
    },
    /// A checkpoint was asked for and not had.
    #[error("checkpoint from {url}: {reason}")]
    Checkpoint {
        /// The address asked.
        url: String,
        /// What went wrong.
        reason: String,
    },
    /// The producer sent a frame larger than this source takes in. The
    /// frame was not read, so the follower has a gap: fetch a checkpoint
    /// and [`advance`](FrameSource::advance) past it, or the same frame
    /// comes again.
    #[error("a frame over {limit} bytes was refused")]
    FrameTooLarge {
        /// The most bytes a frame may have.
        limit: usize,
    },
    /// The source failed in a way that reading on will not mend.
    #[error("{0}")]
    Failed(String),
}

/// A producer's whole repo, as fetched.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Checkpoint {
    /// The repo as a CAR: what a `getRepo` route answers with.
    pub car: Vec<u8>,
    /// The seq of the last event the repo already holds, when whoever
    /// served it said. It is not signed: it says where to resume, and a
    /// wrong one costs a gap and another checkpoint, never a record.
    pub seq: Option<i64>,
}

impl Checkpoint {
    /// A checkpoint whose place in the stream is not known.
    pub fn new(car: impl Into<Vec<u8>>) -> Self {
        Checkpoint {
            car: car.into(),
            seq: None,
        }
    }

    /// Say which event the repo is current to.
    pub fn at(mut self, seq: i64) -> Self {
        self.seq = Some(seq);
        self
    }
}

/// One producer's firehose, a frame at a time.
///
/// The order of use: [`open`](Self::open) once, then
/// [`next`](Self::next) until it answers with none, telling the source
/// with [`advance`](Self::advance) after each frame that verified. A
/// source that reconnects resumes from the last cursor it was told, so a
/// frame that was refused is never skipped by accident and one that was
/// applied is not asked for twice.
pub trait FrameSource: Send {
    /// Open the subscription. When this answers, the producer is sending:
    /// a record written after it is not missed.
    fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>>;

    /// The next frame, as it came off the wire. None when the producer
    /// ended the stream or the source was closed. A source that can
    /// reconnect does so here and answers when it has a frame again.
    fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>>;

    /// The seq of the last event that verified: where to resume from.
    fn advance(&mut self, cursor: i64) {
        let _ = cursor;
    }

    /// The producer's whole repo, for a follower that fell behind. None
    /// when this source has no way to fetch one. The follower verifies
    /// it (`RepoMirror::load_checkpoint`) and only then resumes from its
    /// seq.
    fn checkpoint<'a>(
        &'a mut self,
        did: &'a str,
    ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
        let _ = did;
        Box::pin(async { Ok(None) })
    }

    /// End the subscription. [`next`](Self::next) answers with none from
    /// here on.
    fn close(&mut self) -> BoxFuture<'_, ()>;
}

#[cfg(feature = "http")]
pub use websocket::WebSocketSource;

#[cfg(feature = "http")]
mod websocket {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use futures_util::StreamExt;
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::{connect_async_with_config, MaybeTlsStream, WebSocketStream};

    use fastatp_core::serve::SEQ_HEADER;
    use tokio::time::Instant;
    use tokio_tungstenite::tungstenite::error::{CapacityError, Error as SocketError};

    use super::{Checkpoint, FrameSource, SourceError};
    use crate::signer::BoxFuture;

    /// The sync spec's ceiling on one frame.
    const MAX_FRAME: usize = 5 * 1024 * 1024;
    /// The most a checkpoint may weigh unless the builder says otherwise.
    const MAX_CHECKPOINT: usize = 64 * 1024 * 1024;

    type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

    /// A firehose read over a WebSocket.
    ///
    /// `url` is the producer's `subscribeRepos` endpoint, `ws://` or
    /// `wss://`. What it does when the network misbehaves:
    ///
    /// - A connection that drops is opened again after a wait that
    ///   doubles each time, up to [`max_backoff`](Self::max_backoff),
    ///   with a little jitter. A frame that arrives resets the wait.
    /// - It reconnects from the cursor last given to
    ///   [`advance`](FrameSource::advance), never from the one it was
    ///   built with.
    /// - A producer that stays connected and sends no event for
    ///   [`recv_timeout`](Self::recv_timeout) is treated as gone. A
    ///   WebSocket ping cannot see that, and does not count as one: the
    ///   connection is healthy and the producer has just stopped.
    /// - A frame over [`max_frame`](Self::max_frame) is not read:
    ///   [`next`](FrameSource::next) answers with
    ///   [`SourceError::FrameTooLarge`]. Reconnecting from the same
    ///   cursor would bring the same frame, so the follower fetches a
    ///   checkpoint and advances past it.
    ///
    /// A producer that closes the stream as finished (a normal closure)
    /// ends it: [`next`](FrameSource::next) answers with none. One that
    /// says it is going away or restarting is reconnected to.
    ///
    /// It runs on tokio, as the `http` feature does.
    pub struct WebSocketSource {
        url: String,
        cursor: Option<i64>,
        max_frame: usize,
        max_checkpoint: usize,
        recv_timeout: Option<Duration>,
        max_backoff: Duration,
        client: Option<crate::http_client::Client>,
        socket: Option<Socket>,
        closed: bool,
        attempt: u32,
        /// When the last event arrived, or the connection opened.
        heard: Instant,
    }

    impl std::fmt::Debug for WebSocketSource {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WebSocketSource")
                .field("url", &self.url)
                .field("cursor", &self.cursor)
                .field("connected", &self.socket.is_some())
                .finish_non_exhaustive()
        }
    }

    impl WebSocketSource {
        /// A source for the firehose at `url`, starting at its live tail.
        pub fn new(url: impl Into<String>) -> Self {
            // a cursor written into the address would be sent on every
            // reconnect beside the current one: it is the start cursor
            let (url, cursor) = without_cursor(&url.into());
            WebSocketSource {
                url,
                cursor,
                max_frame: MAX_FRAME,
                max_checkpoint: MAX_CHECKPOINT,
                recv_timeout: Some(Duration::from_secs(300)),
                max_backoff: Duration::from_secs(64),
                client: None,
                socket: None,
                closed: false,
                attempt: 0,
                heard: Instant::now(),
            }
        }

        /// Start after the event with this seq, as a follower that kept
        /// its cursor does.
        pub fn start_cursor(mut self, cursor: i64) -> Self {
            self.cursor = Some(cursor);
            self
        }

        /// The largest frame taken in. The default is the sync spec's
        /// 5 MB.
        pub fn max_frame(mut self, bytes: usize) -> Self {
            self.max_frame = bytes;
            self
        }

        /// The largest checkpoint taken in, 64 MB unless set.
        pub fn max_checkpoint(mut self, bytes: usize) -> Self {
            self.max_checkpoint = bytes;
            self
        }

        /// How long a connected producer may send nothing before the
        /// connection is opened again; five minutes unless set, and
        /// `None` to wait for ever.
        pub fn recv_timeout(mut self, timeout: Option<Duration>) -> Self {
            self.recv_timeout = timeout;
            self
        }

        /// The longest wait between two attempts to reconnect.
        pub fn max_backoff(mut self, wait: Duration) -> Self {
            self.max_backoff = wait;
            self
        }

        /// The cursor a reconnect would resume from.
        pub fn cursor(&self) -> Option<i64> {
            self.cursor
        }

        fn full_url(&self) -> String {
            match self.cursor {
                None => self.url.clone(),
                Some(cursor) => {
                    let join = if self.url.contains('?') { '&' } else { '?' };
                    format!("{}{join}cursor={cursor}", self.url)
                }
            }
        }

        async fn connect(&mut self) -> Result<(), SourceError> {
            let config = WebSocketConfig::default()
                .max_message_size(Some(self.max_frame))
                .max_frame_size(Some(self.max_frame));
            let (socket, _answer) = connect_async_with_config(self.full_url(), Some(config), false)
                .await
                .map_err(|error| SourceError::Connect {
                    url: self.url.clone(),
                    reason: error.to_string(),
                })?;
            self.socket = Some(socket);
            self.heard = Instant::now();
            Ok(())
        }

        /// How long to wait before the next attempt: doubling, never
        /// more than the cap, and never quite the same twice so that followers of one
        /// producer do not all come back at once.
        fn backoff(&mut self) -> Duration {
            let doubled = Duration::from_secs(1u64 << self.attempt.min(16));
            self.attempt = self.attempt.saturating_add(1);
            // jitter needs to differ, not to be unguessable
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |now| now.subsec_nanos());
            (doubled + Duration::from_millis(u64::from(nanos % 500))).min(self.max_backoff)
        }

        /// One read off the open socket: a frame, the end of the stream,
        /// or a reason to reconnect.
        async fn read(&mut self) -> Read {
            let Some(socket) = self.socket.as_mut() else {
                return Read::Lost("not connected".to_owned());
            };
            let message = match self.recv_timeout {
                None => socket.next().await,
                // measured from the last event, so pings in between do
                // not keep a silent producer
                Some(limit) => {
                    match tokio::time::timeout_at(self.heard + limit, socket.next()).await {
                        Ok(message) => message,
                        Err(_) => {
                            return Read::Lost(format!("no frame in {}s", limit.as_secs()));
                        }
                    }
                }
            };
            match message {
                Some(Ok(Message::Binary(frame))) => Read::Frame(frame.to_vec()),
                Some(Ok(Message::Close(close))) => {
                    // only a normal closure ends the stream. A producer
                    // that is going away or restarting comes back, and a
                    // follower should be there when it does
                    let clean = close
                        .as_ref()
                        .is_some_and(|close| close.code == CloseCode::Normal);
                    if clean {
                        Read::Ended
                    } else {
                        Read::Lost(format!("closed: {close:?}"))
                    }
                }
                // text, pings and pongs carry no event
                Some(Ok(_)) => Read::Other,
                Some(Err(SocketError::Capacity(CapacityError::MessageTooLong { .. }))) => {
                    Read::TooLarge
                }
                Some(Err(error)) => Read::Lost(error.to_string()),
                None => Read::Lost("the connection ended".to_owned()),
            }
        }
    }

    enum Read {
        Frame(Vec<u8>),
        Other,
        Ended,
        TooLarge,
        Lost(String),
    }

    /// The address without any `cursor` parameter, and the cursor it
    /// carried.
    fn without_cursor(url: &str) -> (String, Option<i64>) {
        let Some((path, query)) = url.split_once('?') else {
            return (url.to_owned(), None);
        };
        let mut cursor = None;
        let kept: Vec<&str> = query
            .split('&')
            .filter(|pair| match pair.strip_prefix("cursor=") {
                // one that is no number stays in the address, for the
                // producer to refuse: dropping it would start at the
                // live tail and miss what the caller asked to resume
                Some(value) => match value.parse() {
                    Ok(number) => {
                        cursor = Some(number);
                        false
                    }
                    Err(_) => true,
                },
                None => !pair.is_empty(),
            })
            .collect();
        if kept.is_empty() {
            (path.to_owned(), cursor)
        } else {
            (format!("{path}?{}", kept.join("&")), cursor)
        }
    }

    /// The `getRepo` address on the host that serves the firehose at
    /// `url`; none when the address is not a `subscribeRepos` one.
    fn checkpoint_url(url: &str, did: &str) -> Option<String> {
        let http = match url.strip_prefix("ws://") {
            Some(rest) => format!("http://{rest}"),
            None => format!("https://{}", url.strip_prefix("wss://")?),
        };
        let path = http.split('?').next().unwrap_or_default();
        if !path.contains("subscribeRepos") {
            return None;
        }
        let mut query = String::new();
        for byte in did.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' => {
                    query.push(char::from(byte));
                }
                other => query.push_str(&format!("%{other:02X}")),
            }
        }
        Some(format!(
            "{}?did={query}",
            path.replace("subscribeRepos", "getRepo")
        ))
    }

    impl FrameSource for WebSocketSource {
        fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
            Box::pin(async move {
                self.closed = false;
                self.attempt = 0;
                self.connect().await
            })
        }

        fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
            Box::pin(async move {
                loop {
                    if self.closed {
                        return Ok(None);
                    }
                    if self.socket.is_none() {
                        let wait = self.backoff();
                        tokio::time::sleep(wait).await;
                        if let Err(error) = self.connect().await {
                            log::warn!("{error}; backing off");
                        }
                        continue;
                    }
                    match self.read().await {
                        Read::Frame(frame) => {
                            // a delivered frame proves the link is live
                            self.attempt = 0;
                            self.heard = Instant::now();
                            return Ok(Some(frame));
                        }
                        Read::TooLarge => {
                            // the connection is spent; the next call
                            // reconnects from wherever the cursor is then
                            self.socket = None;
                            return Err(SourceError::FrameTooLarge {
                                limit: self.max_frame,
                            });
                        }
                        Read::Other => {}
                        Read::Ended => {
                            self.socket = None;
                            self.closed = true;
                            return Ok(None);
                        }
                        Read::Lost(reason) => {
                            log::warn!("firehose {}: {reason}; reconnecting", self.url);
                            self.socket = None;
                        }
                    }
                }
            })
        }

        fn advance(&mut self, cursor: i64) {
            self.cursor = Some(cursor);
        }

        fn checkpoint<'a>(
            &'a mut self,
            did: &'a str,
        ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
            Box::pin(async move {
                let Some(url) = checkpoint_url(&self.url, did) else {
                    return Ok(None);
                };
                let failed = |reason: String| SourceError::Checkpoint {
                    url: url.clone(),
                    reason,
                };
                let client = match &self.client {
                    Some(client) => client.clone(),
                    None => {
                        // no redirects: the checkpoint comes from the
                        // host the builder named, or not at all
                        let built = crate::http_client::Client::build(|builder| {
                            builder
                                .redirect(reqwest::redirect::Policy::none())
                                .timeout(Duration::from_secs(60))
                        })
                        .map_err(failed)?;
                        self.client = Some(built.clone());
                        built
                    }
                };
                let mut answer = client
                    .to(&url)
                    .map_err(failed)?
                    .get(&url)
                    .send()
                    .await
                    .map_err(|error| failed(error.to_string()))?;
                if answer.status().as_u16() != 200 {
                    return Err(failed(format!("status {}", answer.status().as_u16())));
                }
                let seq = answer
                    .headers()
                    .get(SEQ_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse().ok());
                let mut car = Vec::new();
                while let Some(chunk) = answer
                    .chunk()
                    .await
                    .map_err(|error| failed(error.to_string()))?
                {
                    if car.len() + chunk.len() > self.max_checkpoint {
                        return Err(failed(format!(
                            "the repo is longer than {} bytes",
                            self.max_checkpoint
                        )));
                    }
                    car.extend_from_slice(&chunk);
                }
                Ok(Some(Checkpoint { car, seq }))
            })
        }

        fn close(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.closed = true;
                if let Some(mut socket) = self.socket.take() {
                    // the producer may be gone already: nothing to do then
                    let _ = socket.close(None).await;
                }
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_checkpoint_is_asked_of_the_host_that_serves_the_firehose() {
            let firehose = "ws://127.0.0.1:8080/xrpc/com.atproto.sync.subscribeRepos";
            assert_eq!(
                checkpoint_url(firehose, "did:web:a.example%3A8443").as_deref(),
                Some(
                    "http://127.0.0.1:8080/xrpc/com.atproto.sync.getRepo\
                     ?did=did:web:a.example%253A8443"
                )
            );
            let secure = "wss://a.example/xrpc/com.atproto.sync.subscribeRepos?cursor=4";
            assert_eq!(
                checkpoint_url(secure, "did:key:zQ3s").as_deref(),
                Some("https://a.example/xrpc/com.atproto.sync.getRepo?did=did:key:zQ3s")
            );
            assert_eq!(checkpoint_url("ws://a.example/feed", "did:key:zQ3s"), None);
            assert_eq!(checkpoint_url("https://a.example/", "did:key:zQ3s"), None);
        }

        #[test]
        fn a_reconnect_resumes_from_the_cursor_it_was_told() {
            let mut source = WebSocketSource::new("ws://a.example/subscribeRepos");
            assert_eq!(source.full_url(), "ws://a.example/subscribeRepos");
            source.advance(7);
            assert_eq!(source.full_url(), "ws://a.example/subscribeRepos?cursor=7");
            let source = WebSocketSource::new("ws://a.example/subscribeRepos?x=1").start_cursor(3);
            assert_eq!(
                source.full_url(),
                "ws://a.example/subscribeRepos?x=1&cursor=3"
            );
            // a cursor in the address is where to start, and is not sent
            // again once the source has been told a later one
            let mut source = WebSocketSource::new("ws://a.example/subscribeRepos?cursor=2&x=1");
            assert_eq!(source.cursor(), Some(2));
            assert_eq!(
                source.full_url(),
                "ws://a.example/subscribeRepos?x=1&cursor=2"
            );
            source.advance(9);
            assert_eq!(
                source.full_url(),
                "ws://a.example/subscribeRepos?x=1&cursor=9"
            );
            let source = WebSocketSource::new("ws://a.example/subscribeRepos?cursor=soon");
            assert_eq!(source.cursor(), None);
            assert_eq!(
                source.full_url(),
                "ws://a.example/subscribeRepos?cursor=soon"
            );
            let source = WebSocketSource::new("ws://a.example/subscribeRepos?cursor=5");
            assert_eq!(source.full_url(), "ws://a.example/subscribeRepos?cursor=5");
        }

        #[test]
        fn the_wait_doubles_and_never_passes_its_cap() {
            let mut source = WebSocketSource::new("ws://a.example/subscribeRepos")
                .max_backoff(Duration::from_secs(4));
            let waits: Vec<Duration> = (0..5).map(|_| source.backoff()).collect();
            let seconds: Vec<u64> = waits.iter().map(Duration::as_secs).collect();
            assert_eq!(seconds, [1, 2, 4, 4, 4]);
            assert!(waits.iter().all(|wait| *wait <= Duration::from_secs(4)));
        }
    }
}
