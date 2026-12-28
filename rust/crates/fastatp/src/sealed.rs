//! TLS 1.3 with a post-quantum key exchange, inside the tunnel (ADR 0018).
//!
//! What a private repo says is read over this. What the two ends agree on
//! is the core's (`fastatp_core::pq_tunnel`); this carries it over tokio.
//!
//! It proves nothing about who is at the other end. WireGuard has done that
//! already: a packet comes from an address only if it was sealed with the
//! key the address is derived from. So each end takes whatever key the other
//! shows, and this is for use inside a tunnel and nowhere else.

#[cfg(feature = "http")]
pub(crate) use reader::seal;

#[cfg(feature = "http")]
mod reader {
    use std::io;
    use std::sync::Arc;

    use fastatp_core::pq_tunnel::{nobody, not_spoken, reader_config};
    use rustls::Error;
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio_rustls::client::TlsStream;

    /// Speak TLS over `connection`, which goes through the tunnel.
    pub(crate) async fn seal<S>(connection: S) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let config = reader_config().map_err(io::Error::other)?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(nobody(), connection)
            .await
            .map_err(explained)
    }

    /// Say what to do about an end that answered with something else.
    fn explained(error: io::Error) -> io::Error {
        let tls = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
        if tls.is_none() && error.kind() != io::ErrorKind::UnexpectedEof {
            return error;
        }
        match not_spoken(tls) {
            Some(told) => io::Error::new(error.kind(), told),
            None => error,
        }
    }
}

#[cfg(feature = "axum")]
pub use host::OverPqTunnel;
#[cfg(feature = "axum")]
pub(crate) use host::{Came, SealingListener};

#[cfg(feature = "axum")]
mod host {
    use std::future::Future;
    use std::io::{self, IoSlice};
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::task::{ready, Context, Poll};

    use axum::extract::connect_info::Connected;
    use axum::serve::{IncomingStream, Listener};
    use fastatp_core::pq_tunnel::{host_config, HANDSHAKE};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio_rustls::server::TlsStream;
    use tokio_rustls::{Accept, TlsAcceptor};

    /// Whether a request came over the post-quantum tunnel, in its
    /// extensions. [`Serving`](crate::server::Serving) says it of every
    /// request it takes. It is here for a router you serve some other way,
    /// or behind something of yours that speaks the tunnel: a layer there
    /// adds it, and only of what it knows to be so.
    #[derive(Debug, Clone, Copy)]
    pub struct OverPqTunnel(pub bool);

    /// Where a connection came from, and whether it is sealed. That is
    /// known once its first bytes are read, so before any request on it.
    #[derive(Debug, Clone)]
    pub(crate) struct Came {
        pub(crate) from: SocketAddr,
        sealed: Arc<AtomicBool>,
    }

    impl Came {
        pub(crate) fn sealed(&self) -> OverPqTunnel {
            OverPqTunnel(self.sealed.load(Ordering::Acquire))
        }
    }

    impl<L> Connected<IncomingStream<'_, SealingListener<L>>> for Came
    where
        L: Listener<Addr = SocketAddr>,
    {
        fn connect_info(stream: IncomingStream<'_, SealingListener<L>>) -> Self {
            Came {
                from: *stream.remote_addr(),
                sealed: stream.io().sealed.clone(),
            }
        }
    }

    /// A listener whose connections may speak TLS or not, as whoever
    /// connects chooses: one port serves a public repo to anybody and a
    /// private one to the readers it asks this of.
    pub(crate) struct SealingListener<L> {
        inner: L,
        acceptor: TlsAcceptor,
    }

    impl<L> SealingListener<L> {
        /// With a key made here and kept nowhere.
        pub(crate) fn new(inner: L) -> io::Result<Self> {
            let config = host_config().map_err(io::Error::other)?;
            Ok(SealingListener {
                inner,
                acceptor: TlsAcceptor::from(Arc::new(config)),
            })
        }
    }

    impl<L> Listener for SealingListener<L>
    where
        L: Listener<Addr = SocketAddr>,
    {
        type Io = Sealing<L::Io>;
        type Addr = SocketAddr;

        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            let (io, from) = self.inner.accept().await;
            let sealing = Sealing {
                state: State::Fresh(io),
                acceptor: self.acceptor.clone(),
                sealed: Arc::new(AtomicBool::new(false)),
            };
            (sealing, from)
        }

        fn local_addr(&self) -> io::Result<Self::Addr> {
            self.inner.local_addr()
        }
    }

    /// A connection that becomes TLS if its first byte says so. The
    /// handshake runs as the connection is read, so one that is slow holds
    /// up nobody else.
    pub(crate) struct Sealing<S> {
        state: State<S>,
        acceptor: TlsAcceptor,
        sealed: Arc<AtomicBool>,
    }

    enum State<S> {
        Fresh(S),
        Shaking(Box<Accept<First<S>>>),
        Plain(First<S>),
        Tls(Box<TlsStream<First<S>>>),
        Spent,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> Sealing<S> {
        /// Until it is known what is spoken here.
        fn poll_known(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            loop {
                match &mut self.state {
                    State::Fresh(io) => {
                        let mut byte = [0];
                        let mut into = ReadBuf::new(&mut byte);
                        ready!(Pin::new(io).poll_read(cx, &mut into))?;
                        let first = into.filled().first().copied();
                        let State::Fresh(io) = std::mem::replace(&mut self.state, State::Spent)
                        else {
                            continue;
                        };
                        let io = First { first, io };
                        self.state = if first == Some(HANDSHAKE) {
                            State::Shaking(Box::new(self.acceptor.accept(io)))
                        } else {
                            State::Plain(io)
                        };
                    }
                    State::Shaking(accept) => match ready!(Pin::new(accept).poll(cx)) {
                        Ok(stream) => {
                            self.sealed.store(true, Ordering::Release);
                            self.state = State::Tls(Box::new(stream));
                        }
                        Err(error) => {
                            self.state = State::Spent;
                            log::debug!(
                                target: "fastatp::server",
                                "a reader did not agree on the post-quantum tunnel: {error}"
                            );
                            return Poll::Ready(Err(error));
                        }
                    },
                    State::Plain(_) | State::Tls(_) => return Poll::Ready(Ok(())),
                    State::Spent => return Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
                }
            }
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Sealing<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            into: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            ready!(self.poll_known(cx))?;
            match &mut self.state {
                State::Plain(io) => Pin::new(io).poll_read(cx, into),
                State::Tls(io) => Pin::new(io).poll_read(cx, into),
                _ => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            }
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Sealing<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            ready!(self.poll_known(cx))?;
            match &mut self.state {
                State::Plain(io) => Pin::new(io).poll_write(cx, bytes),
                State::Tls(io) => Pin::new(io).poll_write(cx, bytes),
                _ => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            }
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            ready!(self.poll_known(cx))?;
            match &mut self.state {
                State::Plain(io) => Pin::new(io).poll_write_vectored(cx, bytes),
                State::Tls(io) => Pin::new(io).poll_write_vectored(cx, bytes),
                _ => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            }
        }

        // asked before a byte is read, when it is not yet known: an end
        // that cannot take several at once takes the first of them
        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut self.state {
                State::Plain(io) => Pin::new(io).poll_flush(cx),
                State::Tls(io) => Pin::new(io).poll_flush(cx),
                // nothing has been written
                _ => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match &mut self.state {
                State::Fresh(io) => Pin::new(io).poll_shutdown(cx),
                State::Plain(io) => Pin::new(io).poll_shutdown(cx),
                State::Tls(io) => Pin::new(io).poll_shutdown(cx),
                State::Shaking(_) | State::Spent => Poll::Ready(Ok(())),
            }
        }
    }

    /// A stream whose first byte has been looked at, and is read again.
    pub(crate) struct First<S> {
        first: Option<u8>,
        io: S,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for First<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            into: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if into.remaining() > 0 {
                if let Some(first) = self.first.take() {
                    into.put_slice(&[first]);
                    return Poll::Ready(Ok(()));
                }
            }
            Pin::new(&mut self.io).poll_read(cx, into)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for First<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, bytes)
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write_vectored(cx, bytes)
        }

        fn is_write_vectored(&self) -> bool {
            self.io.is_write_vectored()
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }
}
