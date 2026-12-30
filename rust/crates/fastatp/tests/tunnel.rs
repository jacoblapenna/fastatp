//! WireGuard inside the program (`fastatp::tunnel`): two peers, each with a
//! tunnel of its own, on this machine and with no rights at all.
#![cfg(all(feature = "tunnel", feature = "http", feature = "axum"))]

use std::net::UdpSocket;
use std::time::Duration;

use fastatp::app::PeerApp;
use fastatp::authz::{Grant, WireGuardInterface};
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{PeerServer, Serving};
use fastatp::source::WebSocketSource;
use fastatp::tunnel::{Tunnel, TunnelKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

const NOTE: &str = "com.example.note";
const SOON: Duration = Duration::from_secs(20);

fn tunnel() -> Tunnel {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    Tunnel::open(&TunnelKey::generate().unwrap(), udp).unwrap()
}

/// `from` knows `to`, and where it is.
fn knows(from: &Tunnel, to: &Tunnel) {
    let key = to.public_key().unwrap();
    from.add_peer(&key, &format!("{}/128", to.address()))
        .unwrap();
    from.set_endpoint(&key, &to.udp().to_string()).unwrap();
}

struct Peer {
    did: String,
    app: PeerApp,
    tunnel: Tunnel,
    heard: mpsc::UnboundedReceiver<String>,
    serving: Serving,
}

async fn peer(state: &std::path::Path) -> Peer {
    peer_with(state, tunnel(), false).await
}

/// `sealed`: its own repo is read over the post-quantum tunnel.
async fn peer_with(state: &std::path::Path, tunnel: Tunnel, sealed: bool) -> Peer {
    let me = Identity::builder().state_dir(state);
    let me = me.bootstrap().await.unwrap();
    let storage = me.storage().clone();
    let repo = Repo::open(me.did(), Some(me.signer().clone()), storage);
    let server = PeerServer::builder(repo.await.unwrap())
        .gated()
        .pq_tunnel(sealed)
        .tunnel_callers()
        .build();
    let app = PeerApp::builder(server, KeyResolver)
        .wireguard(tunnel.clone())
        .build();
    let (say, heard) = mpsc::unbounded_channel();
    app.on(NOTE, move |note| {
        let say = say.clone();
        async move {
            let text = note.record.get("text").and_then(Value::as_str);
            say.send(text.unwrap().to_owned()).unwrap();
            Ok(())
        }
    });
    let serving = Serving::on(tunnel.listen(8000).unwrap(), app.router()).unwrap();
    Peer {
        did: me.did().to_owned(),
        app,
        tunnel,
        heard,
        serving,
    }
}

impl Peer {
    async fn admit(&self, reader: &Peer) {
        let key = reader.tunnel.public_key().unwrap();
        let grant = Grant::by_key(key);
        self.app.admit(&reader.did, grant).await.unwrap();
    }

    async fn write(&self, rkey: &str, text: &str) {
        let note = Value::map(vec![
            ("$type", Value::from(NOTE)),
            ("text", Value::from(text)),
        ]);
        let repo = self.app.server().primary();
        repo.put_record(NOTE, rkey, note).await.unwrap();
    }

    fn source(&self, whom: &Peer) -> WebSocketSource {
        let at = format!("http://[{}]:8000", whom.tunnel.address());
        let source = WebSocketSource::at(&at, &whom.did).unwrap();
        source.connector(self.tunnel.connector())
    }

    async fn follow(&self, whom: &Peer) {
        let source = self.source(whom).keep_trying();
        self.app.follow(&whom.did, source).await.unwrap();
    }

    async fn hears(&mut self, text: &str) {
        let heard = timeout(SOON, self.heard.recv()).await;
        assert!(heard.expect("nothing was heard").as_deref() == Some(text));
    }

    /// What the server of `whom` answers this one, by its first line.
    async fn asks(&self, whom: &Peer) -> String {
        let to = (whom.tunnel.address(), 8000).into();
        let stream = self.tunnel.connect(to).await.unwrap();
        self.asks_on(stream, whom).await
    }

    async fn asks_on(
        &self,
        mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        whom: &Peer,
    ) -> String {
        let asked = format!(
            "GET /xrpc/com.atproto.sync.getRepo?did={} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            whom.did
        );
        stream.write_all(asked.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        let answer = String::from_utf8_lossy(&answer);
        answer.lines().next().unwrap_or_default().to_owned()
    }
}

#[tokio::test]
async fn a_private_repo_is_read_through_it_until_its_reader_is_shut_out() {
    let dir = tempfile::tempdir().unwrap();
    let x = peer(&dir.path().join("x")).await;
    let mut y = peer(&dir.path().join("y")).await;
    x.write("first", "hello").await;

    x.admit(&y).await;
    knows(&y.tunnel, &x.tunnel);
    y.follow(&x).await;
    y.hears("hello").await;

    // more than any window or buffer holds
    let long = "0123456789".repeat(60_000);
    x.write("long", &long).await;
    y.hears(&long).await;
    assert!(y.asks(&x).await.contains("200"));

    x.app.evict(&y.did).await.unwrap();
    x.write("after", "not for y").await;
    let nothing = timeout(Duration::from_secs(2), y.heard.recv()).await;
    assert!(nothing.is_err(), "it was still heard");

    // let in again, it reads again
    x.admit(&y).await;
    assert!(y.asks(&x).await.contains("200"));
}

fn seals(peer: &Peer, whom: &Peer) -> WebSocketSource {
    // nothing says so: it is what is done at an address in the tunnel
    let source = peer.source(whom);
    // a host that went away without a word is asked after soon
    let source = source.recv_timeout(Some(Duration::from_secs(1)));
    source.max_backoff(Duration::from_millis(200)).keep_trying()
}

/// TLS as another program would speak it, offering `groups` and taking any
/// key: what is agreed, or why nothing is.
async fn agrees(
    peer: &Peer,
    whom: &Peer,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Result<tokio_rustls::client::TlsStream<fastatp::tunnel::Stream>, String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct Any(rustls::crypto::CryptoProvider);
    impl ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    let provider = rustls::crypto::CryptoProvider {
        kx_groups: groups,
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let config = rustls::ClientConfig::builder_with_provider(provider.clone().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(Any(provider)))
        .with_no_client_auth();
    let at = whom.tunnel.address();
    let stream = peer.tunnel.connect((at, 8000).into()).await.unwrap();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(std::net::IpAddr::from(at).into(), stream)
        .await
        .map_err(|error| error.to_string())
}

#[tokio::test]
async fn a_private_repo_is_read_over_the_post_quantum_tunnel_after_either_end_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let (kx, ky) = (
        TunnelKey::generate().unwrap(),
        TunnelKey::generate().unwrap(),
    );
    let open = |key: &TunnelKey| {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        Tunnel::open(key, udp).unwrap()
    };
    let (dx, dy) = (dir.path().join("x"), dir.path().join("y"));
    let mut x = peer_with(&dx, open(&kx), true).await;
    let mut y = peer_with(&dy, open(&ky), false).await;
    x.write("first", "hello").await;
    x.admit(&y).await;
    knows(&y.tunnel, &x.tunnel);
    y.app.follow(&x.did, seals(&y, &x)).await.unwrap();
    y.hears("hello").await;
    // more than any window, buffer or TLS record holds, on a live stream
    let long = "0123456789".repeat(60_000);
    x.write("long", &long).await;
    y.hears(&long).await;

    // the reader starts again, remembering nothing
    y.app.close().await;
    drop(y);
    y = peer_with(&dy, open(&ky), false).await;
    knows(&y.tunnel, &x.tunnel);
    y.app.follow(&x.did, seals(&y, &x)).await.unwrap();
    let mut both = Vec::new();
    for _ in 0..2 {
        let heard = timeout(SOON, y.heard.recv()).await;
        both.push(heard.expect("nothing was heard").unwrap());
    }
    both.sort();
    assert!(both == [long, "hello".to_owned()]);

    // and the host, with the reader still following
    x.serving.stop().await;
    x.app.close().await;
    drop((x.app, x.tunnel));
    x = peer_with(&dx, open(&kx), true).await;
    x.app.reconciler().unwrap().reconcile().await.unwrap();
    knows(&y.tunnel, &x.tunnel);
    x.write("after", "still here").await;
    y.hears("still here").await;
}

#[tokio::test]
async fn one_who_is_let_in_and_came_without_it_is_told_what_is_missing() {
    use fastatp::policy::Unadmitted;

    let dir = tempfile::tempdir().unwrap();
    let x = peer_with(&dir.path().join("x"), tunnel(), true).await;
    let y = peer(&dir.path().join("y")).await;
    let (tell, mut told) = mpsc::unbounded_channel();
    let server = x.app.server();
    server.on_refused_read(move |read: &fastatp::policy::RefusedRead| {
        tell.send((read.caller.clone(), read.why)).unwrap();
    });
    knows(&x.tunnel, &y.tunnel);
    knows(&y.tunnel, &x.tunnel);

    // a stranger is told nothing of it, whichever way it comes
    use rustls::crypto::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
    assert!(y.asks(&x).await.contains("404"));
    let sealed = agrees(&y, &x, vec![X25519MLKEM768]).await.unwrap();
    assert!(y.asks_on(sealed, &x).await.contains("404"));
    assert_eq!(told.recv().await.unwrap(), (None, Unadmitted::NoIdentity));
    assert_eq!(told.recv().await.unwrap(), (None, Unadmitted::NoIdentity));

    x.admit(&y).await;
    knows(&x.tunnel, &y.tunnel);
    assert!(y.asks(&x).await.contains("403"));
    let who = Some(y.did.clone());
    assert_eq!(
        told.recv().await.unwrap(),
        (who, Unadmitted::PostQuantumRequired)
    );
    // the firehose says it too
    let mut source = y.source(&x).start_cursor(0).pq_tunnel(false);
    use fastatp::source::FrameSource;
    source.open().await.unwrap();
    let frame = source.next().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&frame).contains("PostQuantumRequired"));

    // offered a choice, it takes the one it wants
    let sealed = agrees(&y, &x, vec![X25519, X25519MLKEM768]).await.unwrap();
    let agreed = sealed.get_ref().1.negotiated_key_exchange_group();
    assert_eq!(agreed.unwrap().name(), rustls::NamedGroup::X25519MLKEM768);
    assert!(y.asks_on(sealed, &x).await.contains("200"));
    // and offered only the old one, it takes nothing
    let refused = agrees(&y, &x, vec![X25519]).await.err().unwrap();
    assert!(refused.contains("HandshakeFailure"), "{refused}");

    // a public repo on the same port is anybody's, either way
    let storage = fastatp::storage::Storage::memory();
    let pen = fastatp::crypto::Signer::generate(fastatp::crypto::SIGNING_ALGORITHM);
    let open = Repo::create(pen.did_key(), pen, storage).await.unwrap();
    let hosting = fastatp::server::Hosting::public().pq_tunnel(true);
    let open = server.register(open, hosting).await.unwrap();
    let z = Peer {
        did: open.did().to_owned(),
        ..x
    };
    assert!(y.asks(&z).await.contains("200"));
    let sealed = agrees(&y, &z, vec![X25519MLKEM768]).await.unwrap();
    assert!(y.asks_on(sealed, &z).await.contains("200"));
}

/// A host that knows nothing of it is not read some other way.
#[tokio::test]
async fn a_host_that_does_not_speak_it_is_an_error_that_says_so() {
    use fastatp::source::FrameSource;

    let dir = tempfile::tempdir().unwrap();
    let y = peer(&dir.path().join("y")).await;
    let old = tunnel();
    knows(&old, &y.tunnel);
    knows(&y.tunnel, &old);
    let mut door = old.listen(8000).unwrap();
    tokio::spawn(async move {
        while let Some((mut stream, _)) = door.accept().await {
            let mut asked = [0; 512];
            let read = stream.read(&mut asked).await.unwrap();
            assert!(!asked[..read].windows(4).any(|w| w == b"xrpc"));
            let no = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n";
            stream.write_all(no).await.unwrap();
        }
    });
    let at = format!("http://[{}]:8000", old.address());
    let mut source = WebSocketSource::at(&at, "did:web:old.example")
        .unwrap()
        .connector(y.tunnel.connector());
    let error = source.open().await.unwrap_err().to_string();
    assert!(
        error.contains("does not speak the post-quantum tunnel"),
        "{error}"
    );
    let error = source.checkpoint("did:web:old.example").await;
    let error = error.unwrap_err().to_string();
    assert!(
        error.contains("does not speak the post-quantum tunnel"),
        "{error}"
    );

    // TLS of the web's kind inside it is refused before anything is sent
    let at = "wss://host.example/xrpc/com.atproto.sync.subscribeRepos";
    let mut source = WebSocketSource::new(at).pq_tunnel(true);
    let error = source.open().await.unwrap_err().to_string();
    assert!(error.contains("ws:// address"), "{error}");
    let error = source.checkpoint("did:web:old.example").await;
    let error = error.unwrap_err().to_string();
    assert!(error.contains("ws:// address"), "{error}");
}

/// Being on the interface is not being let into the repo.
#[tokio::test]
async fn one_who_was_not_admitted_reads_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let x = peer(&dir.path().join("x")).await;
    let y = peer(&dir.path().join("y")).await;
    knows(&x.tunnel, &y.tunnel);
    knows(&y.tunnel, &x.tunnel);
    assert!(y.asks(&x).await.contains("404"));
}

#[tokio::test]
async fn a_stranger_gets_no_answer() {
    let (x, y) = (tunnel(), tunnel());
    let _door = x.listen(8000).unwrap();
    knows(&y, &x);
    let tried = y.connect((x.address(), 8000).into());
    assert!(timeout(Duration::from_secs(3), tried).await.is_err());
}

/// Anyone who reaches the socket may send it anything.
#[tokio::test]
async fn what_is_not_wireguard_does_not_end_it() {
    let (x, y) = (tunnel(), tunnel());
    let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
    // macOS sends no datagram over 9216 bytes
    let largest = if cfg!(target_os = "macos") {
        9_000
    } else {
        60_000
    };
    for size in [0, 1, 4, 31, 32, 91, 92, 147, 148, 149, 1500, 4096, largest] {
        for kind in 0..=5 {
            let mut packet = vec![0; size];
            if let Some(first) = packet.first_mut() {
                *first = kind;
            }
            stranger.send_to(&packet, x.udp()).unwrap();
        }
    }
    let _door = x.listen(8000).unwrap();
    knows(&x, &y);
    knows(&y, &x);
    let tried = y.connect((x.address(), 8000).into());
    timeout(SOON, tried).await.expect("it has ended").unwrap();
}

/// A peer may speak only from the address its own key gives it.
#[tokio::test]
async fn one_peer_cannot_be_taken_for_another() {
    let (x, y, z) = (tunnel(), tunnel(), tunnel());
    let mut door = x.listen(8000).unwrap();
    // z's key is let in, as y
    x.add_peer(&z.public_key().unwrap(), &format!("{}/128", y.address()))
        .unwrap();
    knows(&z, &x);
    let tried = z.connect((x.address(), 8000).into());
    assert!(timeout(Duration::from_secs(3), tried).await.is_err());
    assert!(timeout(Duration::from_millis(10), door.accept())
        .await
        .is_err());
}

/// A connection belongs to who had the address when it was opened.
#[tokio::test]
async fn an_address_that_changes_hands_keeps_no_connection() {
    let (x, y, z) = (tunnel(), tunnel(), tunnel());
    knows(&x, &y);
    knows(&y, &x);
    let mut door = x.listen(8000).unwrap();
    let (y_key, y_ips) = (y.public_key().unwrap(), format!("{}/128", y.address()));
    let z_key = z.public_key().unwrap();
    let mut cut = async |change: &dyn Fn()| {
        let _open = y.connect((x.address(), 8000).into()).await.unwrap();
        let (mut stream, _) = door.accept().await.unwrap();
        // what says nothing new cuts nothing
        x.add_peer(&y_key, &y_ips).unwrap();
        let still = timeout(Duration::from_millis(200), stream.read_u8()).await;
        assert!(still.is_err(), "it was cut for nothing");
        change();
        let read = timeout(Duration::from_secs(1), stream.read_u8()).await;
        assert!(read.expect("it is still open").is_err());
        x.remove_peer(&z_key).unwrap();
        x.add_peer(&y_key, &y_ips).unwrap();
    };
    cut(&|| x.add_peer(&y_key, "fd5a::1/128").unwrap()).await;
    cut(&|| x.add_peer(&z_key, &y_ips).unwrap()).await;
    // and who is taken off keeps none
    cut(&|| x.remove_peer(&y_key).unwrap()).await;
}

#[tokio::test]
async fn many_at_once_and_each_way() {
    let (x, y) = (tunnel(), tunnel());
    knows(&x, &y);
    knows(&y, &x);
    let mut door = x.listen(8000).unwrap();
    tokio::spawn(async move {
        while let Some((mut stream, _)) = door.accept().await {
            tokio::spawn(async move {
                let mut all = Vec::new();
                stream.read_to_end(&mut all).await.unwrap();
                all.reverse();
                stream.write_all(&all).await.unwrap();
            });
        }
    });
    // more than are waited for at one moment
    let asked = (0..40u8).map(|n| {
        let y = y.clone();
        let to = (x.address(), 8000).into();
        tokio::spawn(async move {
            let mut stream = y.connect(to).await.unwrap();
            let sent: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8 ^ n).collect();
            stream.write_all(&sent).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut back = Vec::new();
            stream.read_to_end(&mut back).await.unwrap();
            back.reverse();
            assert!(back == sent, "{n} came back changed");
        })
    });
    for one in asked.collect::<Vec<_>>() {
        timeout(SOON, one).await.expect("too slow").unwrap();
    }
}

#[tokio::test]
async fn a_port_is_taken_once_and_free_again() {
    let x = tunnel();
    let door = x.listen(8000).unwrap();
    assert!(x.listen(8000).is_err());
    drop(door);
    x.listen(8000).unwrap();
}

#[tokio::test]
async fn it_ends_with_the_last_that_holds_it() {
    let (x, y) = (tunnel(), tunnel());
    knows(&x, &y);
    knows(&y, &x);
    let mut door = x.listen(8000).unwrap();
    let mut stream = y.connect((x.address(), 8000).into()).await.unwrap();
    let (mut other, from) = door.accept().await.unwrap();
    assert_eq!(from.ip(), y.address());
    drop(y);
    // whoever still holds a connection is told, and does not wait for ever
    let read = timeout(Duration::from_secs(2), stream.read_u8()).await;
    assert!(read.expect("still waiting").is_err());
    let read = timeout(Duration::from_secs(2), other.read_u8()).await;
    assert!(read.expect("the other end was not told").is_err());
}

#[tokio::test]
async fn what_makes_no_sense_is_refused() {
    let x = tunnel();
    let key = TunnelKey::generate().unwrap().public_key();
    assert!(x.add_peer("not a key", "fd5a::1/128").is_err());
    assert!(x.add_peer(&key, "nowhere").is_err());
    assert!(x.set_endpoint(&key, "127.0.0.1:1").is_err());
    assert!(x.peers().unwrap().is_empty());
    x.add_peer(&key, "fd5a::1/128").unwrap();
    assert!(x.set_endpoint(&key, "127.0.0.1:0").is_err());
    let connect = x.connector();
    assert!(connect("example.com".to_owned(), 80).await.is_err());
    assert!(connect("127.0.0.1".to_owned(), 80).await.is_err());
}

#[test]
fn a_key_is_made_once_and_kept_for_its_owner_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wireguard.key");
    let made = TunnelKey::kept_in(&path).unwrap();
    let again = TunnelKey::kept_in(&path).unwrap();
    assert_eq!(made.as_bytes(), again.as_bytes());
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(!format!("{made:?}").contains(written.trim()));
    // nothing else is left beside it
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // started many times at once, there is still one key
    let path = dir.path().join("another.key");
    let starts: Vec<_> = (0..16)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || TunnelKey::kept_in(path).unwrap().public_key())
        })
        .collect();
    let kept = starts.into_iter().map(|one| one.join().unwrap());
    let kept: std::collections::BTreeSet<_> = kept.collect();
    assert_eq!(kept.len(), 1);
    // what is not a key is refused, and not written over
    std::fs::write(&path, "not a key").unwrap();
    assert!(TunnelKey::kept_in(&path).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a key");
}

/// The other end is the system's WireGuard. It needs an interface, so it is
/// run by name, in a network of its own:
/// `unshare -Urn cargo test -p fastatp --all-features --test tunnel -- --ignored`
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs to make a network interface"]
async fn it_talks_to_the_systems_wireguard_both_ways() {
    use fastatp::authz::{overlay_address, WgTool};
    use std::io::Write;
    use std::process::{Command, Stdio};

    let run = |line: &str, input: &str| {
        let mut words = line.split(' ');
        let mut child = Command::new(words.next().unwrap())
            .args(words)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        assert!(child.wait().unwrap().success(), "{line}");
    };
    let dir = tempfile::tempdir().unwrap();
    // the file it is kept in is one that `wg` reads
    let path = dir.path().join("wireguard.key");
    let key = TunnelKey::kept_in(&path).unwrap();
    let written = std::fs::read_to_string(&path).unwrap();
    let address = overlay_address(&key.public_key()).unwrap();
    run("ip link set lo up", "");
    run("ip link add wgtest type wireguard", "");
    run(
        "wg set wgtest listen-port 51899 private-key /dev/stdin",
        &written,
    );
    run(&format!("ip addr add {address}/64 dev wgtest nodad"), "");
    run("ip link set wgtest up", "");
    let system = WgTool::new("wgtest").unwrap();
    assert_eq!(system.public_key().unwrap(), key.public_key());

    let y = tunnel();
    let y_key = y.public_key().unwrap();
    system
        .add_peer(&y_key, &format!("{}/128", y.address()))
        .unwrap();
    system.set_endpoint(&y_key, &y.udp().to_string()).unwrap();
    y.add_peer(&key.public_key(), &format!("{address}/128"))
        .unwrap();
    y.set_endpoint(&key.public_key(), "127.0.0.1:51899")
        .unwrap();

    let sent: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    // from inside the program to the system
    let theirs = tokio::net::TcpListener::bind((address, 8000))
        .await
        .unwrap();
    let mut out = y.connect((address, 8000).into()).await.unwrap();
    let (mut came, from) = theirs.accept().await.unwrap();
    assert_eq!(from.ip(), y.address());
    let (all, wrote) = tokio::join!(
        async {
            let mut all = Vec::new();
            came.read_to_end(&mut all).await.unwrap();
            all
        },
        async {
            out.write_all(&sent).await.unwrap();
            out.shutdown().await
        }
    );
    wrote.unwrap();
    assert!(all == sent);
    // and from the system to inside the program
    let mut ours = y.listen(8000).unwrap();
    let mut out = tokio::net::TcpStream::connect((y.address(), 8000))
        .await
        .unwrap();
    let (mut came, from) = ours.accept().await.unwrap();
    assert_eq!(from.ip(), address);
    let mut all = Vec::new();
    let (read, wrote) = tokio::join!(came.read_to_end(&mut all), async {
        out.write_all(&sent).await.unwrap();
        out.shutdown().await
    });
    read.unwrap();
    wrote.unwrap();
    assert!(all == sent);

    // and a private repo over the post-quantum tunnel, with the system's
    // WireGuard at the host's end, and then at the reader's
    for system_hosts in [true, false] {
        use fastatp::source::FrameSource;

        let system_key = key.public_key();
        let reader = if system_hosts { &y_key } else { &system_key };
        let pen = fastatp::crypto::Signer::generate(fastatp::crypto::SIGNING_ALGORITHM);
        let repo = Repo::create(pen.did_key(), pen, fastatp::storage::Storage::memory());
        let server = PeerServer::builder(repo.await.unwrap())
            .gated()
            .tunnel_callers()
            .build();
        let grant = fastatp::authz::Capability {
            subject: "did:web:reader.example".to_owned(),
            expires_at: None,
            note: None,
            wg_public_key: Some(reader.clone()),
        };
        let (repo, held) = (server.primary(), grant.to_value());
        repo.put_record(
            fastatp::server::CAPABILITY_COLLECTION,
            "3kaaaaaaaaa22",
            held,
        )
        .await
        .unwrap();
        let did = repo.did().to_owned();
        let serving = if system_hosts {
            server.start((address, 8001)).await.unwrap()
        } else {
            Serving::on(y.listen(8001).unwrap(), server.router()).unwrap()
        };
        for sealed in [true, false] {
            let source = WebSocketSource::at(&serving.url(), &did).unwrap();
            let mut source = source.start_cursor(0).pq_tunnel(sealed);
            if system_hosts {
                source = source.connector(y.connector());
            }
            source.open().await.unwrap();
            let frame = timeout(SOON, source.next()).await.unwrap().unwrap();
            let frame = String::from_utf8_lossy(&frame.unwrap()).into_owned();
            assert_eq!(frame.contains("PostQuantumRequired"), !sealed, "{frame}");
            assert_eq!(source.checkpoint(&did).await.is_ok(), sealed);
        }
        serving.stop().await;
    }
}

#[tokio::test]
async fn a_private_repos_picture_is_read_as_its_records_are() {
    use fastatp::cid::Cid;
    use fastatp::source::FrameSource;

    let dir = tempfile::tempdir().unwrap();
    let x = peer_with(&dir.path().join("x"), tunnel(), true).await;
    let y = peer(&dir.path().join("y")).await;
    knows(&x.tunnel, &y.tunnel);
    knows(&y.tunnel, &x.tunnel);
    let bytes = b"a picture".repeat(50_000);
    let server = x.app.server().primary();
    let picture = server.repo().await.add_blob(&bytes, "image/png").unwrap();
    let mut source = y.source(&x).start_cursor(0);
    let why = |answer: Result<_, fastatp::source::SourceError>| answer.unwrap_err().to_string();

    // a stranger is told of no repo at all
    let refused = why(source.blob(&x.did, &picture.cid, bytes.len()).await);
    assert!(refused.contains("status 404 RepoNotFound"), "{refused}");

    x.admit(&y).await;
    knows(&x.tunnel, &y.tunnel);
    let got = source.blob(&x.did, &picture.cid, bytes.len()).await;
    assert!(got.unwrap() == Some(bytes.clone()));
    // the subscription is left alone, and is no hindrance
    source.open().await.unwrap();
    let got = source.blob(&x.did, &picture.cid, bytes.len()).await;
    assert!(got.unwrap() == Some(bytes.clone()));

    let none = Cid::from_raw(b"none");
    assert_eq!(source.blob(&x.did, &none, 100).await.unwrap(), None);
    let long = why(source.blob(&x.did, &picture.cid, bytes.len() - 1).await);
    assert!(long.contains("longer than 449999 bytes"), "{long}");
    let plain = y.source(&x).pq_tunnel(false);
    let refused = why(plain.blob(&x.did, &picture.cid, bytes.len()).await);
    assert!(
        refused.contains("status 403 PostQuantumRequired: the repo"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_proof_is_pushed_through_it() {
    use fastatp::app::{AppError, Push, PUSH_INTAKE_PATH};

    let dir = tempfile::tempdir().unwrap();
    let x = peer(&dir.path().join("x")).await;
    let y = peer(&dir.path().join("y")).await;
    knows(&x.tunnel, &y.tunnel);
    knows(&y.tunnel, &x.tunnel);
    y.write("one", "pushed").await;
    let proof = {
        let own = y.app.server().primary();
        let repo = own.repo().await;
        repo.prove(NOTE, "one").unwrap()
    };
    // the intake, and a route of the app's own
    let (told, mut taken) = mpsc::unbounded_channel();
    let route = axum::routing::post(move |body: axum::body::Bytes| async move {
        if body.starts_with(b"not") {
            return (axum::http::StatusCode::BAD_REQUEST, "no proof");
        }
        told.send(body.to_vec()).unwrap();
        (axum::http::StatusCode::OK, "")
    });
    let router = axum::Router::new()
        .route(PUSH_INTAKE_PATH, route.clone())
        .route("/of-its-own", route);
    let serving = Serving::on(x.tunnel.listen(8001).unwrap(), router).unwrap();
    let origin = format!("http://[{}]:8001", x.tunnel.address());

    for path in [PUSH_INTAKE_PATH, "/of-its-own"] {
        let push = Push::to(format!("{origin}{path}")).connector(y.tunnel.connector());
        for push in [push.clone(), push.pq_tunnel(false)] {
            push.send(&proof).await.unwrap();
            assert_eq!(taken.recv().await.unwrap(), proof);
        }
    }
    let push = Push::to(format!("{origin}/of-its-own")).connector(y.tunnel.connector());
    match push.send(b"not a proof").await {
        Err(AppError::PushRefused { status, reason }) => {
            assert_eq!((status, reason.as_str()), (400, "no proof"));
        }
        other => panic!("{other:?}"),
    }
    let secure = Push::to("https://[fd5a::1]:8001/").connector(y.tunnel.connector());
    let refused = secure.pq_tunnel(true).send(&proof).await.unwrap_err();
    assert!(refused.to_string().contains("TLS already"), "{refused}");
    // an address that is not one to POST to is refused, never sent in the open
    for scheme in ["ws", "wss"] {
        let to = Push::to(format!("{scheme}://[fd5a::1]:8001/")).connector(y.tunnel.connector());
        let refused = to.send(&proof).await.unwrap_err().to_string();
        assert!(
            refused.contains("an http:// or https:// address"),
            "{refused}"
        );
    }
    serving.stop().await;
}
