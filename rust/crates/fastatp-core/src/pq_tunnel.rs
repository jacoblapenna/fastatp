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
//!
//! Nothing here opens a socket. [`reader_config`] and [`host_config`] are
//! for a carrier that drives rustls itself, and a [`Session`] is for one
//! that only has bytes to hand over.

use std::io::{self, Read, Write};
use std::net::Ipv6Addr;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::{
    aws_lc_rs as provided, verify_tls13_signature_with_raw_key, CryptoProvider, SupportedKxGroup,
};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, Error, ServerConfig,
    ServerConnection, SignatureScheme,
};

/// Replace here to change the post-quantum key exchange. The only one
/// offered and the only one taken: a peer without it is refused and never
/// met half way.
const EXCHANGE: &dyn SupportedKxGroup = provided::kx_group::X25519MLKEM768;

/// The first byte of a TLS connection, and of no HTTP request.
pub const HANDSHAKE: u8 = 0x16;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![EXCHANGE],
        ..provided::default_provider()
    })
}

/// Takes the key it is shown. The handshake is still checked to have been
/// signed with it.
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

/// What a host's sessions are made with, from [`host_config`].
pub type HostConfig = ServerConfig;

/// The reader's end.
pub fn reader_config() -> Result<ClientConfig, Error> {
    let provider = provider();
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TheTunnelKnows(provider)))
        .with_no_client_auth();
    // every connection agrees keys of its own
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// The host's end, with a key made here and kept nowhere.
pub fn host_config() -> Result<ServerConfig, Error> {
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    let failed = |reason: &str| Error::General(reason.to_owned());
    let provider = provider();
    let made = EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .map_err(|_| failed("could not make a key"))?;
    let key = PrivatePkcs8KeyDer::from(made.as_ref().to_vec());
    let key = provider.key_provider.load_private_key(key.into())?;
    let public = key
        .public_key()
        .ok_or_else(|| failed("a key with no public half"))?;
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

/// The name a reader gives for its host. An address is never sent, as a
/// name would be, and no key is checked against it.
pub fn nobody() -> ServerName<'static> {
    ServerName::from(std::net::IpAddr::from(Ipv6Addr::LOCALHOST))
}

/// What to tell a reader whose handshake failed in a way that means the
/// other end speaks something else. `None` is a connection that ended
/// before the handshake did.
pub fn not_spoken(error: Option<&Error>) -> Option<String> {
    let said = match error {
        None => "it closed the connection".to_owned(),
        Some(
            error @ (Error::InvalidMessage(_)
            | Error::AlertReceived(_)
            | Error::PeerIncompatible(_)),
        ) => error.to_string(),
        Some(_) => return None,
    };
    Some(format!(
        "the other end does not speak the post-quantum tunnel ({said}): it needs \
         FastATP 0.6 or later, or the post-quantum tunnel turned off at both ends"
    ))
}

/// One connection, for a carrier that moves the bytes itself: what arrives
/// goes into [`receive`](Self::receive), and whatever
/// [`outgoing`](Self::outgoing) hands back is sent.
pub struct Session(Connection);

impl Session {
    /// The end that connected. It speaks first.
    pub fn reader() -> Result<Self, Error> {
        let config = Arc::new(reader_config()?);
        Ok(Self::over(ClientConnection::new(config, nobody())?.into()))
    }

    /// The end that was connected to, with its [`host_config`].
    pub fn host(config: Arc<ServerConfig>) -> Result<Self, Error> {
        Ok(Self::over(ServerConnection::new(config)?.into()))
    }

    fn over(mut connection: Connection) -> Self {
        // the carrier takes everything at each turn, so nothing piles up
        // here that it has not been handed
        connection.set_buffer_limit(None);
        Session(connection)
    }

    /// Take in bytes off the wire, and give back what they say. After an
    /// error there may still be a last message in [`outgoing`](Self::outgoing)
    /// that tells the other end why.
    pub fn receive(&mut self, mut bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let mut said = Vec::new();
        while !bytes.is_empty() {
            let taken = self
                .0
                .read_tls(&mut bytes)
                .map_err(|error| Error::General(error.to_string()))?;
            let state = self.0.process_new_packets()?;
            let ready = state.plaintext_bytes_to_read();
            if ready > 0 {
                let from = said.len();
                said.resize(from + ready, 0);
                self.0
                    .reader()
                    .read_exact(&mut said[from..])
                    .map_err(|error| Error::General(error.to_string()))?;
            }
            // the other end has said it is done, and what follows is noise
            if taken == 0 || state.peer_has_closed() {
                break;
            }
        }
        Ok(said)
    }

    /// Say `bytes`. Before the handshake is over they wait for it.
    pub fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.writer().write_all(bytes)
    }

    /// Say that nothing more will be said.
    pub fn finish(&mut self) {
        self.0.send_close_notify();
    }

    /// What is to go on the wire now.
    pub fn outgoing(&mut self) -> io::Result<Vec<u8>> {
        let mut wire = Vec::new();
        while self.0.wants_write() {
            self.0.write_tls(&mut wire)?;
        }
        Ok(wire)
    }

    /// Whether the handshake is over.
    pub fn agreed(&self) -> bool {
        !self.0.is_handshaking()
    }

    /// Whether the other end has said that it is done.
    pub fn ended(&mut self) -> bool {
        self.0
            .process_new_packets()
            .is_ok_and(|state| state.peer_has_closed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Carry bytes both ways until neither end has more to send.
    fn carry(a: &mut Session, b: &mut Session) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let (mut to_a, mut to_b) = (Vec::new(), Vec::new());
        loop {
            let from_a = a.outgoing().unwrap();
            to_b.extend(b.receive(&from_a)?);
            let from_b = b.outgoing().unwrap();
            to_a.extend(a.receive(&from_b)?);
            if from_a.is_empty() && from_b.is_empty() {
                return Ok((to_a, to_b));
            }
        }
    }

    fn pair() -> (Session, Session) {
        let host = Session::host(Arc::new(host_config().unwrap())).unwrap();
        (Session::reader().unwrap(), host)
    }

    #[test]
    fn the_two_ends_agree_and_talk() {
        let (mut reader, mut host) = pair();
        // more than one TLS record, and more than rustls holds unread
        let long = vec![7; 300_000];
        reader.send(b"asked early").unwrap();
        let (_, heard) = carry(&mut reader, &mut host).unwrap();
        assert_eq!(heard, b"asked early");
        assert!(reader.agreed() && host.agreed());
        let agreed = reader.0.negotiated_key_exchange_group().unwrap();
        assert_eq!(agreed.name(), rustls::NamedGroup::X25519MLKEM768);
        host.send(&long).unwrap();
        let (heard, _) = carry(&mut reader, &mut host).unwrap();
        assert_eq!(heard, long);
        assert!(!host.ended());
        reader.finish();
        carry(&mut reader, &mut host).unwrap();
        assert!(host.ended());
    }

    #[test]
    fn a_first_byte_is_what_tells_tls_from_http() {
        let (mut reader, _) = pair();
        assert_eq!(reader.outgoing().unwrap()[0], HANDSHAKE);
    }

    #[test]
    fn a_reader_with_only_the_old_exchange_is_refused() {
        let (_, mut host) = pair();
        let provider = Arc::new(CryptoProvider {
            kx_groups: vec![provided::kx_group::X25519],
            ..provided::default_provider()
        });
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TheTunnelKnows(provider)))
            .with_no_client_auth();
        let old = ClientConnection::new(Arc::new(config), nobody()).unwrap();
        let mut old = Session::over(old.into());
        assert!(matches!(
            carry(&mut old, &mut host),
            Err(Error::PeerIncompatible(_))
        ));
        assert!(!host.agreed());
        // and it is told
        let last = host.outgoing().unwrap();
        assert!(matches!(old.receive(&last), Err(Error::AlertReceived(_))));
    }

    #[test]
    fn a_reader_is_told_when_the_other_end_speaks_something_else() {
        let (mut reader, _) = pair();
        let error = reader
            .receive(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .unwrap_err();
        assert!(not_spoken(Some(&error))
            .unwrap()
            .contains("does not speak the post-quantum tunnel"));
        assert!(not_spoken(None).is_some());
        assert!(not_spoken(Some(&Error::General(String::new()))).is_none());
    }
}
