//! TLS 1.3 with a post-quantum key exchange, inside the tunnel (ADR 0018).
//!
//! What a private repo says is read over this, so that traffic recorded
//! today stays closed to a quantum computer built later. The handshake is
//! the standard one, from rustls; none of it is ours.
//!
//! It proves nothing about who is at the other end. WireGuard has done that
//! already: a packet comes from an address only if it was sealed with the
//! key the address is derived from. So each end takes whatever key the other
//! shows, and this is for use inside a tunnel and nowhere else.

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};

/// Replace here to change the post-quantum key exchange. The only one
/// offered and the only one taken: a peer without it is refused and never
/// met half way.
const EXCHANGE: &dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![EXCHANGE],
        ..aws_lc_rs::default_provider()
    })
}

#[cfg(feature = "http")]
pub(crate) use reader::seal;

#[cfg(feature = "http")]
mod reader {
    use std::io;
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::Resumption;
    use rustls::crypto::{verify_tls13_signature_with_raw_key, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
    use tokio::io::{AsyncRead, AsyncWrite};
    use tokio_rustls::client::TlsStream;

    /// Takes the key it is shown. The handshake is still checked to have
    /// been signed with it.
    #[derive(Debug)]
    struct TheTunnelKnows(Arc<CryptoProvider>);

    impl ServerCertVerifier for TheTunnelKnows {
        fn verify_server_cert(
            &self,
            _key: &CertificateDer<'_>,
            _more: &[CertificateDer<'_>],
            _name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _key: &CertificateDer<'_>,
            _signed: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("only TLS 1.3 is spoken here".to_owned()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            key: &CertificateDer<'_>,
            signed: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(key.as_ref()),
                signed,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }

        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    fn config() -> Result<ClientConfig, Error> {
        let provider = super::provider();
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TheTunnelKnows(provider)))
            .with_no_client_auth();
        // every connection agrees keys of its own
        config.resumption = Resumption::disabled();
        Ok(config)
    }

    /// Speak TLS over `connection`, which goes through the tunnel.
    pub(crate) async fn seal<S>(connection: S) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let config = config().map_err(io::Error::other)?;
        // an address is never sent, as a name would be, and no key is
        // checked against it
        let nobody = ServerName::from(std::net::IpAddr::from(Ipv6Addr::LOCALHOST));
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(nobody, connection)
            .await
            .map_err(explained)
    }

    /// Say what to do about an end that answered with something else.
    fn explained(error: io::Error) -> io::Error {
        let tls = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
        let other_kind = match tls {
            Some(tls) => matches!(
                tls,
                Error::InvalidMessage(_) | Error::AlertReceived(_) | Error::PeerIncompatible(_)
            ),
            None => error.kind() == io::ErrorKind::UnexpectedEof,
        };
        if !other_kind {
            return error;
        }
        io::Error::new(
            error.kind(),
            format!(
                "the other end does not speak the post-quantum tunnel ({error}): it needs \
                 FastATP 0.6 or later, or `pq_tunnel(false)` at both ends"
            ),
        )
    }
}

#[cfg(feature = "axum")]
pub(crate) use host::{Came, Sealed, SealingListener};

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
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::server::AlwaysResolvesServerRawPublicKeys;
    use rustls::sign::CertifiedKey;
    use rustls::ServerConfig;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio_rustls::server::TlsStream;
    use tokio_rustls::{Accept, TlsAcceptor};

    /// The first byte of a TLS connection, and of no HTTP request.
    const HANDSHAKE: u8 = 0x16;

    /// Whether a request came over the post-quantum exchange.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Sealed(pub(crate) bool);

    /// Where a connection came from, and whether it is sealed. That is
    /// known once its first bytes are read, so before any request on it.
    #[derive(Debug, Clone)]
    pub(crate) struct Came {
        pub(crate) from: SocketAddr,
        sealed: Arc<AtomicBool>,
    }

    impl Came {
        pub(crate) fn sealed(&self) -> Sealed {
            Sealed(self.sealed.load(Ordering::Acquire))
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
            let config = config().map_err(io::Error::other)?;
            Ok(SealingListener {
                inner,
                acceptor: TlsAcceptor::from(Arc::new(config)),
            })
        }
    }

    fn config() -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
        use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        let provider = super::provider();
        let made = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )?;
        let key = PrivatePkcs8KeyDer::from(made.as_ref().to_vec());
        let key = provider.key_provider.load_private_key(key.into())?;
        let public = key.public_key().ok_or("a key with no public half")?;
        let public = CertificateDer::from(public.as_ref().to_vec());
        let held = Arc::new(CertifiedKey::new(vec![public], key));
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(held)));
        // every connection agrees keys of its own
        config.send_tls13_tickets = 0;
        Ok(config)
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
