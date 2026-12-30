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

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::SystemTime;

use thiserror::Error;

use crate::signer::BoxFuture;

/// What a source knows about its connection to the producer. A source
/// that keeps going for ever, as [`WebSocketSource`] does, still knows
/// whether it is getting anywhere: this is how it says so.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Health {
    /// Not opened yet.
    Idle,
    /// Connected since `since`.
    Connected {
        /// When the connection opened.
        since: SystemTime,
    },
    /// Not connected, and trying: since `since`, `attempts` times, the
    /// last one failing for `reason`. A producer that is unreachable, or
    /// that refuses this reader at every try, shows here. A producer that
    /// is only quiet does not: a source checking on a silent link stays
    /// [`Connected`](Health::Connected) unless the check fails.
    Lost {
        /// When the connection was lost, or the first try failed.
        since: SystemTime,
        /// How many tries have failed since then.
        attempts: u32,
        /// Why the last one failed.
        reason: String,
    },
    /// Closed by whoever drives it, or ended by the producer.
    Closed,
}

/// A source's [`Health`], readable while the source is busy waiting for
/// a frame: what [`FrameSource::health`] hands out. Clones read the same
/// state.
///
/// [`get`](Self::get) reads it now. [`changed_from`](Self::changed_from)
/// waits until it is something else, so a driver can wait on the next
/// frame and on a change of health together, with no timer of its own:
///
/// ```
/// # use fastatp::source::{Health, HealthWatch};
/// # async fn watch(health: HealthWatch) {
/// let mut seen = health.get();
/// loop {
///     seen = health.changed_from(&seen).await;
///     println!("the link is now {seen:?}");
///     if seen == Health::Closed {
///         break;
///     }
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct HealthWatch(Arc<Mutex<Shared>>);

#[derive(Debug)]
struct Shared {
    health: Health,
    // the tasks waiting for a change, by the key their wait holds
    waiting: HashMap<u64, Waker>,
    next_key: u64,
}

impl Default for HealthWatch {
    fn default() -> Self {
        HealthWatch(Arc::new(Mutex::new(Shared {
            health: Health::Idle,
            waiting: HashMap::new(),
            next_key: 0,
        })))
    }
}

impl HealthWatch {
    /// A watch that reads [`Health::Idle`] until it is told otherwise.
    pub fn new() -> Self {
        Self::default()
    }

    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The source's health now.
    pub fn get(&self) -> Health {
        self.shared().health.clone()
    }

    /// Wait until the health is no longer `seen`, and answer with what it
    /// is then. Answers at once if it already differs, so a change
    /// between reading `seen` and waiting is never missed. Works on any
    /// async runtime.
    ///
    /// A source that is closed reads [`Health::Closed`] and changes no
    /// more, so a wait from `Closed` waits for ever. A follow a `PeerApp`
    /// ends reads `Closed`, however it ended.
    pub fn changed_from(&self, seen: &Health) -> impl Future<Output = Health> + Send + 'static {
        Changed {
            watch: self.clone(),
            seen: seen.clone(),
            key: None,
        }
    }

    /// Record the source's health: for a source of the builder's own.
    /// Wakes every wait in [`changed_from`](Self::changed_from).
    pub fn set(&self, health: Health) {
        self.update(|current| *current = health);
    }

    /// Record a connection that opened.
    pub fn connected(&self) {
        self.set(Health::Connected {
            since: SystemTime::now(),
        });
    }

    /// Record a try that failed, or a connection that was lost, for
    /// `reason`: the first one starts the count, the rest add to it.
    pub fn failed(&self, reason: impl Into<String>) {
        let reason = reason.into();
        self.update(|health| {
            let (since, attempts) = match &*health {
                Health::Lost {
                    since, attempts, ..
                } => (*since, attempts.saturating_add(1)),
                _ => (SystemTime::now(), 1),
            };
            *health = Health::Lost {
                since,
                attempts,
                reason,
            };
        });
    }

    fn update(&self, change: impl FnOnce(&mut Health)) {
        let woken: Vec<Waker> = {
            let mut shared = self.shared();
            change(&mut shared.health);
            shared.waiting.drain().map(|(_, waker)| waker).collect()
        };
        // woken outside the lock: a woken task may read the health at once
        for waker in woken {
            waker.wake();
        }
    }
}

/// A wait in [`HealthWatch::changed_from`].
struct Changed {
    watch: HealthWatch,
    seen: Health,
    key: Option<u64>,
}

impl Future for Changed {
    type Output = Health;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Health> {
        let this = &mut *self;
        let mut shared = this.watch.shared();
        if shared.health != this.seen {
            if let Some(key) = this.key.take() {
                shared.waiting.remove(&key);
            }
            return Poll::Ready(shared.health.clone());
        }
        let key = *this.key.get_or_insert_with(|| {
            let key = shared.next_key;
            shared.next_key = shared.next_key.wrapping_add(1);
            key
        });
        // one entry per wait however often it is polled, kept current
        shared.waiting.insert(key, cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Changed {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.watch.shared().waiting.remove(&key);
        }
    }
}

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
    /// A blob was asked for and not had.
    #[error("blob from {url}: {reason}")]
    Blob {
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

    /// Whether the stream starts at the producer's live tail, with no
    /// cursor to replay from. A follow that holds nothing then fetches
    /// the repo first, through [`checkpoint`](Self::checkpoint), so
    /// records written before it began are not missed. False unless the
    /// source says so; [`WebSocketSource`] does when it was given no
    /// [`start_cursor`](WebSocketSource::start_cursor).
    fn starts_live(&self) -> bool {
        false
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

    /// Where the source can say what it knows of its connection: a watch
    /// its driver reads while [`next`](Self::next) waits. None, unless the
    /// source keeps one. A `PeerApp` hands it on
    /// (`PeerApp::follow_health`).
    fn health(&self) -> Option<HealthWatch> {
        None
    }
}

#[cfg(feature = "http")]
pub(crate) use websocket::backoff;
#[cfg(feature = "http")]
pub(crate) use websocket::{dial_with, post_dialed, Dial};
#[cfg(feature = "http")]
pub use websocket::{Connection, WebSocketSource};

#[cfg(feature = "http")]
mod websocket {
    use std::future::Future;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use futures_util::StreamExt;
    use http_body_util::BodyExt;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::handshake::client::Request;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::{client_async_tls_with_config, MaybeTlsStream, WebSocketStream};

    use fastatp_core::cid::Cid;
    use fastatp_core::serve::{Refusal, SEQ_HEADER};
    use tokio::time::Instant;
    use tokio_tungstenite::tungstenite::error::{CapacityError, Error as SocketError};

    use super::{Checkpoint, FrameSource, HealthWatch, SourceError};
    use crate::signer::BoxFuture;

    /// The sync spec's ceiling on one frame.
    const MAX_FRAME: usize = 5 * 1024 * 1024;
    /// The most a checkpoint may weigh unless the builder says otherwise.
    const MAX_CHECKPOINT: usize = 64 * 1024 * 1024;
    /// How long a host may take over each step of a fetch: connecting,
    /// answering, and each piece of the body.
    const STEP: Duration = Duration::from_secs(60);
    /// The most read of an answer that refuses.
    const MAX_REFUSAL: usize = 4096;

    /// A connection a source reads through: any byte stream that is
    /// `AsyncRead + AsyncWrite + Send + Unpin + 'static`, such as a TCP
    /// stream through a WireGuard
    /// device that lives inside the program. What
    /// [`WebSocketSource::connector`] hands over.
    pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

    impl<T> Connection for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

    /// Opens a connection to a host and port.
    pub(crate) type Dial = Arc<
        dyn Fn(String, u16) -> BoxFuture<'static, std::io::Result<Box<dyn Connection>>>
            + Send
            + Sync,
    >;

    type Socket = WebSocketStream<MaybeTlsStream<Box<dyn Connection>>>;

    /// A connection through the operating system's network.
    async fn kernel(host: String, port: u16) -> std::io::Result<Box<dyn Connection>> {
        let stream = TcpStream::connect((host.as_str(), port)).await?;
        Ok(Box::new(stream))
    }

    /// A builder's own way to open a connection, held as the source holds it.
    pub(crate) fn dial_with<F, Fut, S>(dial: F) -> Dial
    where
        F: Fn(String, u16) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<S>> + Send + 'static,
        S: Connection,
    {
        Arc::new(move |host, port| {
            let opening = dial(host, port);
            Box::pin(async move { Ok(Box::new(opening.await?) as Box<dyn Connection>) })
        })
    }

    fn kernel_dial() -> Dial {
        Arc::new(|host, port| Box::pin(kernel(host, port)))
    }

    /// The host (an IPv6 address without its brackets) and port an
    /// address reaches, the port from its scheme when it names none.
    fn host_port(uri: &hyper::Uri) -> Option<(String, u16)> {
        let host = uri.host()?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let scheme = match uri.scheme_str()? {
            "ws" | "http" => 80,
            "wss" | "https" => 443,
            _ => return None,
        };
        // a port that is no port is not the scheme's own
        let (_, written) = uri.authority()?.as_str().rsplit_once(uri.host()?)?;
        let port = match written.strip_prefix(':') {
            None | Some("") => scheme,
            Some(port) => port.parse().ok()?,
        };
        Some((host.to_owned(), port))
    }

    /// Whether an address is one inside the tunnel, spoken to with no TLS
    /// of its own: its host is written as an address a WireGuard key
    /// derives. A name is not looked up, so what is asked of it never
    /// depends on what DNS answers.
    fn at_overlay_address(uri: &hyper::Uri) -> bool {
        matches!(uri.scheme_str(), Some("ws" | "http"))
            && host_port(uri)
                .and_then(|(host, _)| host.parse().ok())
                .is_some_and(crate::authz::in_overlay)
    }

    /// A firehose read over a WebSocket.
    ///
    /// `url` is the producer's `subscribeRepos` endpoint, `ws://` or
    /// `wss://`. What it does when the network misbehaves:
    ///
    /// - A connection that drops is opened again after a wait that
    ///   doubles each time, up to [`max_backoff`](Self::max_backoff),
    ///   with a little jitter. A frame that arrives resets the wait,
    ///   unless it is an error frame, the producer's refusal.
    /// - It reconnects from the cursor last given to
    ///   [`advance`](FrameSource::advance), never from the one it was
    ///   built with.
    /// - A producer that stays connected and sends no event for
    ///   [`recv_timeout`](Self::recv_timeout) is reconnected to, to check
    ///   it is still there. A WebSocket ping cannot see that, and does not
    ///   count as one: the connection is healthy and the producer may have
    ///   stopped. Silence is not a failure, so the
    ///   [`health`](FrameSource::health) stays connected through the check
    ///   and reads [`Health::Lost`](super::Health::Lost) only if the
    ///   reconnect fails.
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
    /// It reaches the producer through the operating system's network
    /// unless it is given a [`connector`](Self::connector): then every
    /// connection, the stream's and the checkpoint's, is one the builder
    /// opens. It runs on tokio, as the `http` feature does.
    pub struct WebSocketSource {
        url: String,
        cursor: Option<i64>,
        max_frame: usize,
        max_checkpoint: usize,
        recv_timeout: Option<Duration>,
        max_backoff: Duration,
        client: Option<crate::http_client::Client>,
        dial: Option<Dial>,
        /// What the builder said, if anything; [`sealed`](Self::sealed)
        /// is what is done.
        pq_tunnel: Option<bool>,
        connect_timeout: Duration,
        keep_trying: bool,
        /// Connected at least once.
        reached: bool,
        health: HealthWatch,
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

    /// How long to wait before try `attempt` (from 0): doubling from a
    /// second, never more than `longest`, and never quite the same twice so
    /// that followers of one producer do not all come back at once.
    pub(crate) fn backoff(attempt: u32, longest: Duration) -> Duration {
        let doubled = Duration::from_secs(1u64 << attempt.min(16));
        // jitter needs to differ, not to be unguessable
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |now| now.subsec_nanos());
        (doubled + Duration::from_millis(u64::from(nanos % 500))).min(longest)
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
                dial: None,
                pq_tunnel: None,
                connect_timeout: Duration::from_secs(10),
                keep_trying: false,
                reached: false,
                health: HealthWatch::new(),
                socket: None,
                closed: false,
                attempt: 0,
                heard: Instant::now(),
            }
        }

        /// A source for the firehose of `did`'s repo at `origin`, where it is
        /// served, such as `http://100.64.0.5:8000`: an address you know, as
        /// a private repo's reader does, for a producer no document says
        /// where to find. It is your own word, so plain `http` is taken
        /// there on any host. Anything but an origin is an error.
        ///
        /// ```no_run
        /// # use fastatp::app::PeerApp;
        /// use fastatp::source::WebSocketSource;
        ///
        /// # async fn read(app: PeerApp, alice: &str) -> Result<(), Box<dyn std::error::Error>> {
        /// let served_at = "http://100.64.0.5:8000";
        /// app.follow(alice, WebSocketSource::at(served_at, alice)?.keep_trying())
        ///     .await?;
        /// # Ok(())
        /// # }
        /// ```
        pub fn at(origin: &str, did: &str) -> Result<Self, SourceError> {
            fastatp_core::resolve::firehose_at(origin, did, true)
                .map(WebSocketSource::new)
                .ok_or_else(|| SourceError::Connect {
                    url: origin.to_owned(),
                    reason: "not an origin (https://host or http://host:port)".to_owned(),
                })
        }

        /// Wait for a producer that is not there yet, so two machines can
        /// start in any order: a first connection that fails is logged and
        /// tried again as a lost one is, after a second and then after waits
        /// that double up to [`max_backoff`](Self::max_backoff), where
        /// [`open`](FrameSource::open) would fail. An address that is
        /// malformed is an error either way. The follow is on the
        /// books meanwhile, its health reads
        /// [`Health::Lost`](super::Health::Lost) with the reason, and it
        /// fetches the repo once it is connected, so nothing written before
        /// then is missed. Unfollowing ends the tries.
        pub fn keep_trying(mut self) -> Self {
            self.keep_trying = true;
            self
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
        /// connection is opened again, to check it is still there; five
        /// minutes unless set, and `None` to wait for ever. A producer
        /// that answers the reconnect was only quiet, and its health
        /// never reads lost.
        pub fn recv_timeout(mut self, timeout: Option<Duration>) -> Self {
            self.recv_timeout = timeout;
            self
        }

        /// How long opening a connection may take, from the first byte to
        /// the end of the WebSocket handshake; ten seconds unless set. A
        /// try that takes longer fails, and the source tries again as it
        /// does after any failure.
        pub fn connect_timeout(mut self, limit: Duration) -> Self {
            self.connect_timeout = limit;
            self
        }

        /// The longest wait between two attempts to reconnect.
        pub fn max_backoff(mut self, wait: Duration) -> Self {
            self.max_backoff = wait;
            self
        }

        /// Open every connection with `dial`, given the host (an IPv6
        /// address without brackets) and the port, instead of through the
        /// operating system: the stream's, each reconnect's and the
        /// checkpoint's. A program whose tunnel lives inside it, as on a
        /// phone, hands its connections over here. For a `wss` address
        /// the source still speaks TLS over what `dial` opens, and
        /// checks the certificate against the machine's store.
        ///
        /// ```no_run
        /// # use fastatp::source::WebSocketSource;
        /// let source = WebSocketSource::new("ws://[fd5a::1]:2583/xrpc/com.atproto.sync.subscribeRepos")
        ///     .connector(|host: String, port: u16| async move {
        ///         // a stream through the program's own tunnel goes here
        ///         tokio::net::TcpStream::connect((host.as_str(), port)).await
        ///     });
        /// ```
        pub fn connector<F, Fut, S>(mut self, dial: F) -> Self
        where
            F: Fn(String, u16) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = std::io::Result<S>> + Send + 'static,
            S: Connection,
        {
            self.dial = Some(dial_with(dial));
            self
        }

        /// Read over the post-quantum tunnel, or not: TLS 1.3 with ML-KEM,
        /// inside WireGuard, which a private repo asks for unless its host
        /// turned it off
        /// ([`Hosting::pq_tunnel`](crate::server::Hosting::pq_tunnel)). A
        /// host that does not speak it is an error, and is never read some
        /// weaker way.
        ///
        /// Unset, it is used at a `ws://` address that is itself one a
        /// WireGuard key derives (under
        /// [`OVERLAY_PREFIX`](crate::authz::OVERLAY_PREFIX)), and nowhere
        /// else. So set `true` for a tunnel whose addresses are your own
        /// choice, or one reached by name, and `false` for a host in the
        /// tunnel that does not speak it.
        ///
        /// For an address inside the tunnel only. It keeps what is said
        /// from a quantum computer built later, and does not say who is at
        /// the other end: WireGuard does. The address is a `ws://` one,
        /// which [`at`](Self::at) makes of an `http://` one: at a `wss://`
        /// address, opening a source told to use it is an error.
        pub fn pq_tunnel(mut self, on: bool) -> Self {
            self.pq_tunnel = Some(on);
            self
        }

        /// Whether this source reads over the post-quantum tunnel.
        fn sealed(&self) -> bool {
            self.pq_tunnel.unwrap_or_else(|| {
                self.url
                    .parse()
                    .is_ok_and(|uri: hyper::Uri| at_overlay_address(&uri))
            })
        }

        /// Fetch a blob of `did`'s repo from the host that serves this
        /// firehose, over the same [`connector`](Self::connector) and the
        /// same [post-quantum tunnel](Self::pq_tunnel): the picture or file
        /// a private repo's record names. None when the host holds no such
        /// blob.
        ///
        /// What comes back is what `cid` names: bytes that do not hash to it
        /// are an error, and so are more than `max_bytes`, which are not
        /// read to the end. A refusal is an error that carries the host's
        /// own words. When to fetch, and what to keep, is yours to decide.
        ///
        /// The source need not be open, and nothing here touches its
        /// subscription. A follow keeps the source it is given, so make a
        /// second one the same way for its blobs. It waits a minute for each
        /// piece; for a limit on the whole, wrap it in
        /// `tokio::time::timeout`.
        ///
        /// ```no_run
        /// # use fastatp::cid::Cid;
        /// use fastatp::source::WebSocketSource;
        ///
        /// # async fn read(alice: &str, picture: &Cid) -> Result<(), Box<dyn std::error::Error>> {
        /// let blobs = WebSocketSource::at("http://[fd5a::1]:8000", alice)?;
        /// if let Some(bytes) = blobs.blob(alice, picture, 5_000_000).await? {
        ///     std::fs::write("picture", bytes)?;
        /// }
        /// # Ok(())
        /// # }
        /// ```
        pub fn blob(
            &self,
            did: &str,
            cid: &Cid,
            max_bytes: usize,
        ) -> impl Future<Output = Result<Option<Vec<u8>>, SourceError>> + Send + 'static {
            // taken out here, so that the future holds none of the source,
            // whose socket is not Sync
            let url = sync_url(&self.url, "getBlob", did).map(|url| format!("{url}&cid={cid}"));
            let asked = self.url.clone();
            let dial = self.dial.clone().unwrap_or_else(kernel_dial);
            let sealed = self.sealed();
            let cid = cid.clone();
            async move {
                let Some(url) = url else {
                    return Err(SourceError::Blob {
                        url: asked,
                        reason: "the address is not a subscribeRepos one".to_owned(),
                    });
                };
                let failed = |reason: String| SourceError::Blob {
                    url: url.clone(),
                    reason,
                };
                let answer = fetch_dialed(&dial, sealed, &url, max_bytes)
                    .await
                    .map_err(failed)?;
                if answer.status != 200 {
                    let refusal = Refused::read(&answer.body);
                    if refusal.error == Refusal::BlobNotFound(String::new()).name() {
                        return Ok(None);
                    }
                    return Err(failed(format!("status {}{refusal}", answer.status)));
                }
                if Cid::from_raw(&answer.body) != cid {
                    return Err(failed("what came is not what the CID names".to_owned()));
                }
                Ok(Some(answer.body))
            }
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
            let limit = self.connect_timeout;
            let opened = match tokio::time::timeout(limit, self.open_socket()).await {
                Ok(opened) => opened,
                Err(_) => Err(SourceError::Connect {
                    url: self.url.clone(),
                    reason: format!("not open in {}s", limit.as_secs_f32()),
                }),
            };
            match &opened {
                Ok(()) => self.health.connected(),
                Err(SourceError::Connect { reason, .. }) => self.health.failed(reason.clone()),
                Err(other) => self.health.failed(other.to_string()),
            }
            opened
        }

        /// The request to open with, and the host and port to open it at. An
        /// address this refuses is malformed, and no wait mends it.
        fn asked(&self) -> Result<(Request, String, u16), SourceError> {
            let failed = |reason: &str| SourceError::Connect {
                url: self.url.clone(),
                reason: reason.to_owned(),
            };
            let request = self
                .full_url()
                .into_client_request()
                .map_err(|error| failed(&error.to_string()))?;
            if !matches!(request.uri().scheme_str(), Some("ws" | "wss")) {
                return Err(failed("the address is not a ws:// or wss:// one"));
            }
            if self.sealed() && request.uri().scheme_str() == Some("wss") {
                return Err(failed(
                    "the post-quantum tunnel is TLS already, inside WireGuard: read it at a \
                     ws:// address",
                ));
            }
            let (host, port) = host_port(request.uri())
                .ok_or_else(|| failed("the address names no host or port"))?;
            Ok((request, host, port))
        }

        async fn open_socket(&mut self) -> Result<(), SourceError> {
            let config = WebSocketConfig::default()
                .max_message_size(Some(self.max_frame))
                .max_frame_size(Some(self.max_frame));
            let failed = |reason: String| SourceError::Connect {
                url: self.url.clone(),
                reason,
            };
            let (request, host, port) = self.asked()?;
            // the dial is taken out first: a borrow of the source, which
            // holds a socket that is not Sync, cannot cross an await
            let opening = match self.dial.clone() {
                Some(dial) => dial(host, port),
                None => Box::pin(kernel(host, port)),
            };
            let mut connection = opening.await.map_err(|error| failed(error.to_string()))?;
            if self.sealed() {
                let sealed = crate::sealed::seal(connection).await;
                connection = Box::new(sealed.map_err(|error| failed(error.to_string()))?);
            }
            let (socket, _answer) =
                client_async_tls_with_config(request, connection, Some(config), None)
                    .await
                    .map_err(|error| failed(error.to_string()))?;
            self.socket = Some(socket);
            self.reached = true;
            self.heard = Instant::now();
            Ok(())
        }

        /// How long to wait before the next attempt.
        fn backoff(&mut self) -> Duration {
            let wait = backoff(self.attempt, self.max_backoff);
            self.attempt = self.attempt.saturating_add(1);
            wait
        }

        /// One more try at a connection, after its wait.
        async fn try_again(&mut self) {
            let wait = self.backoff();
            tokio::time::sleep(wait).await;
            if let Err(error) = self.connect().await {
                log::warn!("{error}; backing off");
            }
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
                        Err(_) => return Read::Quiet(limit),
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
        /// Nothing came for `recv_timeout`: a reason to check, not a
        /// failure. A producer with nothing to say looks the same.
        Quiet(Duration),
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

    /// The address of `route` for `did`'s repo on the host that serves the
    /// firehose at `url`; none when the address is not a `subscribeRepos`
    /// one.
    fn sync_url(url: &str, route: &str, did: &str) -> Option<String> {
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
            path.replace("subscribeRepos", route)
        ))
    }

    impl FrameSource for WebSocketSource {
        fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
            Box::pin(async move {
                self.closed = false;
                self.attempt = 0;
                self.asked()?;
                match self.connect().await {
                    Err(error) if self.keep_trying => {
                        log::warn!("{error}; trying again until it is there");
                        Ok(())
                    }
                    other => other,
                }
            })
        }

        fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
            Box::pin(async move {
                loop {
                    if self.closed {
                        return Ok(None);
                    }
                    if self.socket.is_none() {
                        self.try_again().await;
                        continue;
                    }
                    match self.read().await {
                        Read::Frame(frame) => {
                            // a delivered frame proves the link is live. One
                            // that refuses this reader does not: it asks
                            // again after longer and longer waits
                            if !fastatp_core::sync::is_error_frame(&frame) {
                                self.attempt = 0;
                            }
                            self.heard = Instant::now();
                            return Ok(Some(frame));
                        }
                        Read::TooLarge => {
                            // the connection is spent; the next call
                            // reconnects from wherever the cursor is then
                            self.health
                                .failed(format!("a frame over the {}-byte limit", self.max_frame));
                            self.socket = None;
                            return Err(SourceError::FrameTooLarge {
                                limit: self.max_frame,
                            });
                        }
                        Read::Other => {}
                        Read::Ended => {
                            self.socket = None;
                            self.closed = true;
                            self.health.set(super::Health::Closed);
                            return Ok(None);
                        }
                        Read::Quiet(limit) => {
                            // the health is left as it is: the reconnect
                            // says whether the producer is still there,
                            // and only a failed one is a loss. A link that
                            // held for a whole `recv_timeout` was not
                            // failing, so the check waits as after a frame
                            log::debug!(
                                "firehose {}: no frame in {limit:?}; reconnecting to check",
                                self.url
                            );
                            self.attempt = 0;
                            self.socket = None;
                        }
                        Read::Lost(reason) => {
                            log::warn!("firehose {}: {reason}; reconnecting", self.url);
                            self.health.failed(reason);
                            self.socket = None;
                        }
                    }
                }
            })
        }

        fn starts_live(&self) -> bool {
            // a cursor written into the url resumes as one given does
            let written = self.url.split_once('?').is_some_and(|(_, query)| {
                query
                    .split('&')
                    .any(|pair| pair.split('=').next() == Some("cursor"))
            });
            self.cursor.is_none() && !written
        }

        fn advance(&mut self, cursor: i64) {
            self.cursor = Some(cursor);
        }

        fn checkpoint<'a>(
            &'a mut self,
            did: &'a str,
        ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
            Box::pin(async move {
                // connected first, so that nothing written after the fetch
                // is missed
                while self.keep_trying && !self.reached && !self.closed {
                    self.try_again().await;
                }
                let Some(url) = sync_url(&self.url, "getRepo", did) else {
                    return Ok(None);
                };
                let failed = |reason: String| SourceError::Checkpoint {
                    url: url.clone(),
                    reason,
                };
                let sealed = self.sealed();
                let sealing = sealed.then(kernel_dial);
                if let Some(dial) = self.dial.as_ref().or(sealing.as_ref()) {
                    let fetching = fetch_dialed(dial, sealed, &url, self.max_checkpoint);
                    let answer = tokio::time::timeout(Duration::from_secs(60), fetching)
                        .await
                        .map_err(|_| failed("no answer in 60s".to_owned()))?
                        .map_err(failed)?;
                    if answer.status != 200 {
                        return Err(failed(format!("status {}", answer.status)));
                    }
                    return Ok(Some(Checkpoint {
                        car: answer.body,
                        seq: answer.seq,
                    }));
                }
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
                        return Err(failed(too_long(self.max_checkpoint)));
                    }
                    car.extend_from_slice(&chunk);
                }
                Ok(Some(Checkpoint { car, seq }))
            })
        }

        fn health(&self) -> Option<HealthWatch> {
            Some(self.health.clone())
        }

        fn close(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.closed = true;
                self.health.set(super::Health::Closed);
                if let Some(mut socket) = self.socket.take() {
                    // the producer may be gone already: nothing to do then
                    let _ = socket.close(None).await;
                }
            })
        }
    }

    fn too_long(max: usize) -> String {
        format!("the answer is longer than {max} bytes")
    }

    /// What a host answered.
    struct Answered {
        status: u16,
        /// The seq header, when there is one.
        seq: Option<i64>,
        /// All of it when the status is 200, and otherwise its beginning.
        body: Vec<u8>,
    }

    /// The `error` and `message` of an XRPC refusal, each empty when the
    /// host did not say.
    struct Refused {
        error: String,
        message: String,
    }

    impl Refused {
        fn read(body: &[u8]) -> Refused {
            let body: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
            let said = |word: &str| body[word].as_str().unwrap_or_default().to_owned();
            Refused {
                error: said("error"),
                message: said("message"),
            }
        }
    }

    impl std::fmt::Display for Refused {
        /// To follow the status. The host's own words, so nothing in them
        /// can break out of a line of a log.
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            for (before, said) in [(" ", &self.error), (": ", &self.message)] {
                if !said.is_empty() {
                    f.write_str(before)?;
                    f.write_str(&said.replace(breaks_a_line, " "))?;
                }
            }
            Ok(())
        }
    }

    /// A control character, or one of the two that Unicode ends a line or
    /// a paragraph with and does not count among them.
    fn breaks_a_line(c: char) -> bool {
        c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
    }

    /// `step`, or an error when it is not done in [`STEP`].
    async fn in_time<T>(step: impl Future<Output = Result<T, String>>) -> Result<T, String> {
        tokio::time::timeout(STEP, step)
            .await
            .unwrap_or_else(|_| Err(format!("nothing came in {}s", STEP.as_secs())))
    }

    /// A connection to where `uri` points, opened with `dial`, and ready to
    /// speak HTTP over: inside the post-quantum tunnel, or TLS for `https`.
    async fn open(
        dial: &Dial,
        pq_tunnel: bool,
        uri: &hyper::Uri,
    ) -> Result<Box<dyn Connection>, String> {
        let secure = uri.scheme_str() == Some("https");
        if pq_tunnel && secure {
            return Err(
                "the post-quantum tunnel is TLS already: use an http:// or ws:// address"
                    .to_owned(),
            );
        }
        let (host, port) = host_port(uri).ok_or("the address names no host or port")?;
        let connection = dial(host.clone(), port)
            .await
            .map_err(|error| error.to_string())?;
        if pq_tunnel {
            let sealed = crate::sealed::seal(connection).await;
            return Ok(Box::new(sealed.map_err(|error| error.to_string())?));
        }
        if secure {
            return Ok(Box::new(tls(connection, &host).await?));
        }
        Ok(connection)
    }

    /// GET `url` over a connection `dial` opens, speaking TLS over it for
    /// `https`.
    async fn fetch_dialed(
        dial: &Dial,
        pq_tunnel: bool,
        url: &str,
        max: usize,
    ) -> Result<Answered, String> {
        let uri: hyper::Uri = url
            .parse()
            .map_err(|error: hyper::http::uri::InvalidUri| error.to_string())?;
        let asking = async {
            let connection = open(dial, pq_tunnel, &uri).await?;
            let target = uri.path_and_query().map_or("/", |path| path.as_str());
            let request = hyper::Request::get(target)
                .body(http_body_util::Empty::<hyper::body::Bytes>::new())
                .map_err(|error| error.to_string())?;
            ask(connection, &uri, request).await
        };
        let (answer, _driving) = in_time(asking).await?;
        let status = answer.status().as_u16();
        let seq = answer
            .headers()
            .get(SEQ_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok());
        let mut body = Vec::new();
        let mut coming = answer.into_body();
        while let Some(frame) = in_time(async {
            let frame = coming.frame().await.transpose();
            frame.map_err(|error| error.to_string())
        })
        .await?
        {
            if let Ok(chunk) = frame.into_data() {
                if status != 200 {
                    let room = MAX_REFUSAL - body.len();
                    body.extend_from_slice(&chunk[..chunk.len().min(room)]);
                    if body.len() == MAX_REFUSAL {
                        break;
                    }
                    continue;
                }
                if body.len() + chunk.len() > max {
                    return Err(too_long(max));
                }
                body.extend_from_slice(&chunk);
            }
        }
        Ok(Answered { status, seq, body })
    }

    /// Send one request over `connection` and take the head of its answer.
    /// The connection is driven by the task beside it, which ends with
    /// whoever holds it however that ends: an error, a size cap, or a
    /// timeout dropping it mid-body.
    async fn ask<B>(
        connection: Box<dyn Connection>,
        uri: &hyper::Uri,
        mut request: hyper::Request<B>,
    ) -> Result<
        (
            hyper::Response<hyper::body::Incoming>,
            AbortOnDrop<hyper::Result<()>>,
        ),
        String,
    >
    where
        B: hyper::body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let authority = uri.authority().map_or("", |authority| authority.as_str());
        let host =
            hyper::header::HeaderValue::from_str(authority).map_err(|error| error.to_string())?;
        request.headers_mut().insert(hyper::header::HOST, host);
        let (mut sender, driver) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(connection))
                .await
                .map_err(|error| error.to_string())?;
        let driving = AbortOnDrop(tokio::spawn(driver));
        let answer = sender
            .send_request(request)
            .await
            .map_err(|error| error.to_string())?;
        Ok((answer, driving))
    }

    /// POST `body` to `url` over a connection `dial` opens, and over the
    /// post-quantum tunnel when `pq_tunnel` says so or, unset, when `url` is
    /// an address inside the tunnel: the status, and up to `most` bytes of
    /// the answer. `None`, with nothing sent, when it needs neither and is an
    /// ordinary HTTP client's to send.
    pub(crate) async fn post_dialed(
        url: &str,
        dial: Option<&Dial>,
        pq_tunnel: Option<bool>,
        content_type: &'static str,
        body: &[u8],
        most: usize,
    ) -> Option<Result<(u16, Vec<u8>), String>> {
        let parsed = url.parse::<hyper::Uri>();
        let sealed = pq_tunnel.unwrap_or_else(|| parsed.as_ref().is_ok_and(at_overlay_address));
        if dial.is_none() && !sealed {
            return None;
        }
        let dial = dial.cloned().unwrap_or_else(kernel_dial);
        let posting = async {
            let uri = parsed.map_err(|e| e.to_string())?;
            if !matches!(uri.scheme_str(), Some("http" | "https")) {
                return Err("a proof is pushed to an http:// or https:// address".to_owned());
            }
            let connection = open(&dial, sealed, &uri).await?;
            let target = uri.path_and_query().map_or("/", |path| path.as_str());
            let request = hyper::Request::post(target)
                .header(hyper::header::CONTENT_TYPE, content_type)
                .body(http_body_util::Full::new(
                    hyper::body::Bytes::copy_from_slice(body),
                ))
                .map_err(|e| e.to_string())?;
            let (answer, _driving) = ask(connection, &uri, request).await?;
            let status = answer.status().as_u16();
            // what was read before the body ended, broke off or ran long
            let mut said = Vec::new();
            if answer.status().is_success() {
                return Ok((status, said)); // taken: nothing it adds is waited for
            }
            let mut body = answer.into_body();
            while let Some(Ok(frame)) = body.frame().await {
                if let Ok(chunk) = frame.into_data() {
                    said.extend_from_slice(&chunk);
                    if said.len() >= most {
                        said.truncate(most);
                        break;
                    }
                }
            }
            Ok((status, said))
        };
        Some(posting.await)
    }

    /// A task that is stopped when this is dropped.
    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// TLS over `connection` to `host`, its certificate checked against
    /// the machine's store.
    async fn tls(connection: Box<dyn Connection>, host: &str) -> Result<impl Connection, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if roots.is_empty() {
            return Err(crate::http_client::NO_STORE.to_owned());
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|error| error.to_string())?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, connection)
            .await
            .map_err(|error| error.to_string())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn an_address_in_the_tunnel_is_read_over_the_post_quantum_tunnel_unasked() {
            let inside = "ws://[fd5a:7a7f:9c3e:0:ae21:6c2e:f524:7a37]:8000/xrpc/x?did=y";
            assert!(WebSocketSource::new(inside).sealed());
            assert!(!WebSocketSource::new(inside).pq_tunnel(false).sealed());
            for outside in [
                "wss://[fd5a:7a7f:9c3e:0:ae21:6c2e:f524:7a37]/xrpc/x",
                "ws://[fd5a:7a7f:9c3f::1]/xrpc/x",
                "ws://100.64.0.5:8000/xrpc/x",
                "ws://alice.example/xrpc/x",
                "not an address",
            ] {
                assert!(!WebSocketSource::new(outside).sealed(), "{outside}");
                assert!(WebSocketSource::new(outside).pq_tunnel(true).sealed());
            }
        }

        #[test]
        fn a_checkpoint_is_asked_of_the_host_that_serves_the_firehose() {
            let firehose = "ws://127.0.0.1:8080/xrpc/com.atproto.sync.subscribeRepos";
            assert_eq!(
                sync_url(firehose, "getRepo", "did:web:a.example%3A8443").as_deref(),
                Some(
                    "http://127.0.0.1:8080/xrpc/com.atproto.sync.getRepo\
                     ?did=did:web:a.example%253A8443"
                )
            );
            let secure = "wss://a.example/xrpc/com.atproto.sync.subscribeRepos?cursor=4";
            assert_eq!(
                sync_url(secure, "getRepo", "did:key:zQ3s").as_deref(),
                Some("https://a.example/xrpc/com.atproto.sync.getRepo?did=did:key:zQ3s")
            );
            assert_eq!(
                sync_url("ws://a.example/feed", "getRepo", "did:key:zQ3s"),
                None
            );
            assert_eq!(
                sync_url("https://a.example/", "getRepo", "did:key:zQ3s"),
                None
            );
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
