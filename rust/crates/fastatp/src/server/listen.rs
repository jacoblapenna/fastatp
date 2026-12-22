//! Serving a router on a port: the listener and the task a builder would
//! otherwise write around every server.
//!
//! The signing core never opens a socket (tenet 5); this is the edge,
//! and it opens one only when asked. A builder with their own HTTP stack
//! takes the router instead and leaves this alone.

use std::io;
use std::net::SocketAddr;

use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::task::JoinHandle;

use super::FIREHOSE_PATH;

/// A server being served on a port, in the background.
///
/// Dropping it leaves the server running until the runtime ends, as
/// dropping a `tokio` task's handle does; [`stop`](Self::stop) ends it,
/// and so does cancelling [`wait`](Self::wait).
#[derive(Debug)]
pub struct Serving {
    local_addr: SocketAddr,
    task: JoinHandle<io::Result<()>>,
}

impl Serving {
    /// Serve `router` at `addr` in the background, once its port is open.
    ///
    /// Each request carries the address it came from, so a doorman that
    /// names callers by address works without more setup. Port 0 takes any
    /// free port; [`local_addr`](Self::local_addr) says which.
    pub async fn start(router: axum::Router, addr: impl ToSocketAddrs) -> io::Result<Self> {
        Self::on(TcpListener::bind(addr).await?, router)
    }

    /// As [`start`](Self::start), on a port already open: for a server
    /// whose own DID document must name its port before it exists.
    pub fn on(listener: TcpListener, router: axum::Router) -> io::Result<Self> {
        let local_addr = listener.local_addr()?;
        let service = router.into_make_service_with_connect_info::<SocketAddr>();
        let task = tokio::spawn(async move { axum::serve(listener, service).await });
        Ok(Serving { local_addr, task })
    }

    /// Where it is served.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Its origin, `http://` and the address it is served at.
    pub fn url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Where a peer server's firehose is, served here: what a follower is
    /// given. Only a [`PeerServer`](super::PeerServer) or a
    /// [`PeerApp`](crate::app::PeerApp) serves one; a
    /// [`DidServer`](super::DidServer) has none.
    pub fn firehose_url(&self) -> String {
        format!("ws://{}{FIREHOSE_PATH}", self.local_addr)
    }

    /// Wait until the server stops, which it does only on an error.
    /// Cancel the wait (drop its future, or abort the task awaiting it)
    /// and the server stops with it: nothing is left listening that no
    /// one holds a handle to.
    pub async fn wait(self) -> io::Result<()> {
        let mut guard = AbortOnDrop(self.task);
        match (&mut guard.0).await {
            Ok(result) => result,
            Err(error) => Err(io::Error::other(error)),
        }
    }

    /// Stop serving, and wait until the port is closed.
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// Stops a serving task when the wait on it is dropped unfinished.
struct AbortOnDrop(JoinHandle<io::Result<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        // a finished task is unaffected
        self.0.abort();
    }
}
