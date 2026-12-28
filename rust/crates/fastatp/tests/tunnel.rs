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
}

async fn peer(state: &std::path::Path) -> Peer {
    let me = Identity::builder().state_dir(state);
    let me = me.bootstrap().await.unwrap();
    let storage = me.storage().clone();
    let repo = Repo::open(me.did(), Some(me.signer().clone()), storage);
    let server = PeerServer::builder(repo.await.unwrap())
        .gated()
        .tunnel_callers()
        .build();
    let tunnel = tunnel();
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
    Serving::on(tunnel.listen(8000).unwrap(), app.router()).unwrap();
    Peer {
        did: me.did().to_owned(),
        app,
        tunnel,
        heard,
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

    async fn follow(&self, whom: &Peer) {
        let at = format!("http://[{}]:8000", whom.tunnel.address());
        let source = WebSocketSource::at(&at, &whom.did).unwrap();
        let source = source.connector(self.tunnel.connector()).keep_trying();
        self.app.follow(&whom.did, source).await.unwrap();
    }

    async fn hears(&mut self, text: &str) {
        let heard = timeout(SOON, self.heard.recv()).await;
        assert!(heard.expect("nothing was heard").as_deref() == Some(text));
    }

    /// What the server of `whom` answers this one, by its first line.
    async fn asks(&self, whom: &Peer) -> String {
        let to = (whom.tunnel.address(), 8000).into();
        let mut stream = self.tunnel.connect(to).await.unwrap();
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
    for size in [0, 1, 4, 31, 32, 91, 92, 147, 148, 149, 1500, 4096, 60_000] {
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
}
