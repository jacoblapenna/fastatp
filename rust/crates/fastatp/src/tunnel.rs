//! A WireGuard tunnel inside this program, so a private peer needs no admin
//! rights: no network interface, no route, no service beside it. Each
//! [`Tunnel`] has its own key and its own list of who may come in, so any
//! number of peers run on one machine without knowing of each other.
//!
//! It speaks WireGuard over a UDP socket it is given, with TCP inside, and
//! is made for the three places a peer meets its tunnel:
//!
//! - who may come in: it is a [`WireGuardInterface`], for
//!   [`PeerAppBuilder::wireguard`](crate::app::PeerAppBuilder::wireguard)
//! - connections out: [`Tunnel::connector`], for
//!   [`WebSocketSource::connector`](crate::source::WebSocketSource::connector)
//! - connections in: [`Tunnel::listen`], for
//!   [`Serving::on`](crate::server::Serving::on), with a server built with
//!   [`tunnel_callers`](crate::server::PeerServerBuilder::tunnel_callers)
//!
//! The other end can be any WireGuard, the system's own included. How the
//! two find each other, and what carries the packets, stays the
//! application's: bind the socket to every address, or to the local host
//! with a relay of your own behind it.
//!
//! **One tunnel for each [`PeerApp`](crate::app::PeerApp).** An app's
//! reconciler takes off every key that its own records do not name, so two
//! apps on one tunnel would shut out each other's readers.
//!
//! ```no_run
//! # #[cfg(all(feature = "http", feature = "axum"))]
//! # async fn run(server: fastatp::server::PeerServer, whom: &str, at: &str)
//! # -> Result<(), Box<dyn std::error::Error>> {
//! use fastatp::app::PeerApp;
//! use fastatp::resolver::KeyResolver;
//! use fastatp::server::Serving;
//! use fastatp::source::WebSocketSource;
//! use fastatp::tunnel::{Tunnel, TunnelKey};
//!
//! let key = TunnelKey::kept_in("state/wireguard.key")?;
//! let tunnel = Tunnel::open(&key, std::net::UdpSocket::bind("0.0.0.0:51820")?)?;
//!
//! let app = PeerApp::builder(server, KeyResolver)
//!     .wireguard(tunnel.clone())
//!     .build();
//! // served inside the tunnel, and nowhere else
//! let serving = Serving::on(tunnel.listen(8000)?, app.router())?;
//! // and a repo that is served inside another peer's
//! let source = WebSocketSource::at(at, whom)?.connector(tunnel.connector());
//! app.follow(whom, source.keep_trying()).await?;
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::pin::Pin;
use std::sync::mpsc as answers;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use data_encoding::BASE64;
use fastatp_core::wireguard;
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};

use crate::authz::{overlay_address, AuthzError, WireGuardInterface};
use crate::durable::{self, Readable};

/// The largest packet inside the tunnel: what any path carries, WireGuard's own
/// bytes included.
const MTU: u16 = 1280;

/// How many packets wait on their way between WireGuard and TCP.
const PACKETS: usize = 256;

/// What a connection holds that is not read, or not sent, each way.
const BUFFER: usize = 128 * 1024;

/// How many connections one peer may have open to this end.
const PER_PEER: usize = 64;

/// The other end is asked whether it is there, and given up on.
const ASK_AFTER: Duration = Duration::from_secs(20);
const GONE_AFTER: Duration = Duration::from_secs(60);

/// How long a tunnel that ends takes to say so.
const GOODBYE: Duration = Duration::from_millis(50);

/// How often a peer that was given an address is sent something, so that the
/// way to it stays open.
const KNOCK: Duration = Duration::from_secs(25);

/// A tunnel's private key, which is a WireGuard private key. It is never
/// printed. It is not a pen: it signs no record, and losing it costs a new
/// key that readers and peers have to be told.
#[derive(Clone)]
pub struct TunnelKey([u8; 32]);

impl TunnelKey {
    /// A new key, kept nowhere.
    pub fn generate() -> io::Result<TunnelKey> {
        let mut key = [0; 32];
        random(&mut key)?;
        Ok(TunnelKey(key))
    }

    /// The key kept in the file at `path`, made there first if there is no
    /// such file. The file is what `wg genkey` writes. Its folder is there
    /// already, and only its owner can read the file (on Unix; elsewhere it
    /// is as open as its folder).
    pub fn kept_in(path: impl AsRef<Path>) -> io::Result<TunnelKey> {
        let path = path.as_ref();
        match std::fs::read_to_string(path) {
            Ok(written) => match key_bytes(written.trim()) {
                Some(key) => {
                    warn_if_open(path);
                    Ok(TunnelKey(key))
                }
                None => {
                    let why = format!("{} does not hold a WireGuard key", path.display());
                    Err(io::Error::new(io::ErrorKind::InvalidData, why))
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let key = TunnelKey::generate()?;
                match key.keep(path) {
                    // another start of this program was first: its key is the one
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        TunnelKey::kept_in(path)
                    }
                    kept => kept.map(|()| key),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Written whole beside its place and then linked there, so that a write
    /// cut short leaves no half a key where the next start would read it,
    /// and a key that is there already is never written over. Its folder is
    /// synced last, also when another start's key is the one there: a key
    /// whose public half has been given out has to outlive a power cut.
    fn keep(&self, path: &Path) -> io::Result<()> {
        let mut mark = [0; 8];
        random(&mut mark)?;
        let mut beside = path.as_os_str().to_owned();
        beside.push(format!(".{:016x}", u64::from_ne_bytes(mark)));
        let beside = Path::new(&beside);
        let written = format!("{}\n", BASE64.encode(&self.0));
        let kept = durable::write_new(beside, written.as_bytes(), Readable::Owner).and_then(|()| {
            match std::fs::hard_link(beside, path) {
                // where files cannot be linked (some phones, FAT)
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                    std::fs::rename(beside, path)
                }
                linked => linked,
            }
        });
        let _ = std::fs::remove_file(beside);
        match kept {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
            kept => durable::sync_folder_of(path).and(kept),
        }
    }

    /// A key that was made elsewhere.
    pub fn from_bytes(key: [u8; 32]) -> TunnelKey {
        TunnelKey(key)
    }

    /// The key itself, to be kept where nobody else can read it.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The public key, written as `wg` writes it: what others admit this
    /// peer by.
    pub fn public_key(&self) -> String {
        BASE64.encode(PublicKey::from(&StaticSecret::from(self.0)).as_bytes())
    }
}

impl std::fmt::Debug for TunnelKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TunnelKey(for {})", self.public_key())
    }
}

/// Said and not refused, as `wg` does: a container's mounted secret is often
/// readable by all who are in it, which is nobody else.
fn warn_if_open(path: &Path) {
    #[cfg(unix)]
    if let Ok(about) = std::fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        if about.permissions().mode() & 0o077 != 0 {
            log::warn!("{} can be read by others than its owner", path.display());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// The 32 bytes of a key, from how `wg` writes one.
fn key_bytes(written: &str) -> Option<[u8; 32]> {
    BASE64.decode(written.as_bytes()).ok()?.try_into().ok()
}

fn random(into: &mut [u8]) -> io::Result<()> {
    getrandom::fill(into).map_err(|error| io::Error::other(error.to_string()))
}

/// One end of WireGuard, in this program. A clone is the same end. It stops
/// when the last clone, and the last [`Listener`], is dropped.
#[derive(Clone)]
pub struct Tunnel {
    end: Arc<End>,
}

struct End {
    net: Arc<Net>,
    ask: mpsc::UnboundedSender<Ask>,
    /// Each key, and what its packets may come from, as it was given.
    peers: Mutex<BTreeMap<String, String>>,
    public_key: String,
    address: Ipv6Addr,
    udp: SocketAddr,
}

/// What the tunnel's own thread is asked to do. It answers when it is done.
enum Change {
    Allow(PublicKey, Vec<IpNetwork>),
    Remove(PublicKey),
    Reach(PublicKey, SocketAddr, u16),
}

struct Ask {
    change: Change,
    done: answers::Sender<Result<(), String>>,
}

impl Tunnel {
    /// Speak WireGuard with this key over `udp`, which is bound already.
    /// Nobody is let in until [`add_peer`](WireGuardInterface::add_peer). A
    /// socket bound to an IPv4 address reaches peers at IPv4 endpoints, and
    /// one bound to an IPv6 address peers at IPv6 ones.
    pub fn open(key: &TunnelKey, udp: UdpSocket) -> io::Result<Tunnel> {
        let public_key = key.public_key();
        let address = overlay_address(&public_key).map_err(io::Error::other)?;
        udp.set_nonblocking(true)?;
        let at = udp.local_addr()?;
        let (leaving, to_wireguard) = mpsc::channel(PACKETS);
        let (from_wireguard, arriving) = mpsc::channel(PACKETS);
        let net = Arc::new(Net::new(address, leaving)?);
        let (ask, asked) = mpsc::unbounded_channel();
        let (started, start) = answers::channel();

        // A thread of its own: `WireGuardInterface` is not async, so whoever
        // calls it waits, and what is waited for has to go on meanwhile.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (secret, inside) = (StaticSecret::from(key.0), net.clone());
        std::thread::Builder::new()
            .name("tunnel".to_owned())
            .spawn(move || {
                runtime.block_on(async move {
                    let ip = (ToTcp(from_wireguard), FromTcp(to_wireguard, inside.clone()));
                    let device = match wireguard(secret, udp, ip).await {
                        Ok(device) => device,
                        Err(error) => return drop(started.send(Err(error))),
                    };
                    let _ = started.send(Ok(()));
                    tokio::select! {
                        () = drive(&inside, arriving) => {}
                        () = changes(&device, &inside, asked) => {}
                    }
                    inside.close();
                    // whoever is connected is told, if it can be done quickly
                    inside.turn();
                    tokio::time::sleep(GOODBYE).await;
                    device.stop().await;
                });
            })?;
        start
            .recv()
            .map_err(|_| io::Error::other("the tunnel did not start"))??;
        Ok(Tunnel {
            end: Arc::new(End {
                net,
                ask,
                peers: Mutex::default(),
                public_key,
                address,
                udp: at,
            }),
        })
    }

    /// This end's address in the tunnel, which its key decides.
    pub fn address(&self) -> Ipv6Addr {
        self.end.address
    }

    /// Where its WireGuard is spoken: what a carrier is given.
    pub fn udp(&self) -> SocketAddr {
        self.end.udp
    }

    /// As [`set_endpoint`](WireGuardInterface::set_endpoint), saying how often
    /// to send something. A peer that does not know this key is silent, so this
    /// is also how often it is tried until it does.
    pub fn reach(&self, key: &str, endpoint: &str, knock: Duration) -> Result<(), AuthzError> {
        if !locked(&self.end.peers).contains_key(key) {
            return refuse(format!("no peer {key:?} to reach: add it first"));
        }
        wireguard::check_endpoint(endpoint)?;
        let same_kind = |at: &SocketAddr| at.is_ipv4() == self.end.udp.is_ipv4();
        let found = endpoint.to_socket_addrs().map(|mut at| at.find(same_kind));
        let Ok(Some(at)) = found else {
            return refuse(format!("{endpoint:?} is nowhere this tunnel can send to"));
        };
        let knock = knock.as_secs().clamp(1, u16::MAX.into()) as u16;
        self.change(Change::Reach(public(key)?, at, knock))
    }

    /// Open a connection to `to`, which is a peer's address in the tunnel.
    pub async fn connect(&self, to: SocketAddr) -> io::Result<Stream> {
        let stream = self.end.net.connect(self.end.address, to)?;
        std::future::poll_fn(|cx| stream.opened(cx)).await?;
        Ok(stream)
    }

    /// [`connect`](Self::connect), as `WebSocketSource::connector` takes it.
    pub fn connector(
        &self,
    ) -> impl Fn(String, u16) -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>>
           + Send
           + Sync
           + 'static {
        let tunnel = self.clone();
        move |host, port| {
            let tunnel = tunnel.clone();
            Box::pin(async move {
                // never a name: what is outside the tunnel is not reached here
                let Ok(address) = host.parse::<Ipv6Addr>() else {
                    let why = format!("{host:?} is not an address in the tunnel");
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
                };
                tunnel.connect((address, port).into()).await
            })
        }
    }

    /// Take connections to `port` of this end's address in the tunnel.
    pub fn listen(&self, port: u16) -> io::Result<Listener> {
        let (door, came) = mpsc::channel(PER_PEER);
        self.end.net.open(port, door)?;
        Ok(Listener {
            came,
            at: (self.end.address, port).into(),
            tunnel: self.clone(),
        })
    }

    fn change(&self, change: Change) -> Result<(), AuthzError> {
        let (done, wait) = answers::channel();
        let gone = |()| AuthzError::Enforcement("the tunnel has stopped".to_owned());
        let asked = self.end.ask.send(Ask { change, done });
        asked.map_err(|_| gone(()))?;
        let answer = wait.recv().map_err(|_| gone(()))?;
        answer.map_err(AuthzError::Enforcement)
    }
}

impl WireGuardInterface for Tunnel {
    fn peers(&self) -> Result<BTreeMap<String, String>, AuthzError> {
        Ok(locked(&self.end.peers).clone())
    }

    fn add_peer(&self, public_key: &str, allowed_ips: &str) -> Result<(), AuthzError> {
        let key = public(public_key)?;
        let mut allowed = Vec::new();
        for part in allowed_ips.split([',', ' ', '\t']) {
            match part.parse() {
                Ok(network) => allowed.push(network),
                Err(_) if part.is_empty() => {}
                Err(_) => return refuse(format!("{part:?} is not a range of addresses")),
            }
        }
        // held until it is done, so that two changes keep their order
        let mut peers = locked(&self.end.peers);
        self.change(Change::Allow(key, allowed))?;
        peers.insert(public_key.to_owned(), allowed_ips.to_owned());
        Ok(())
    }

    /// What it has open is cut at once, as well as what it may open.
    fn remove_peer(&self, public_key: &str) -> Result<(), AuthzError> {
        let key = public(public_key)?;
        let mut peers = locked(&self.end.peers);
        self.change(Change::Remove(key))?;
        peers.remove(public_key);
        Ok(())
    }

    fn public_key(&self) -> Result<String, AuthzError> {
        Ok(self.end.public_key.clone())
    }

    fn set_endpoint(&self, public_key: &str, endpoint: &str) -> Result<(), AuthzError> {
        self.reach(public_key, endpoint, KNOCK)
    }
}

fn refuse<T>(why: String) -> Result<T, AuthzError> {
    Err(AuthzError::Enforcement(why))
}

fn public(key: &str) -> Result<PublicKey, AuthzError> {
    match key_bytes(key) {
        Some(bytes) => Ok(PublicKey::from(bytes)),
        None => refuse(format!("{key:?} is not a WireGuard key")),
    }
}

fn locked<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

// ---- WireGuard ----------------------------------------------------------------

type WireGuard = Device<(Udp, ToTcp, FromTcp)>;

async fn wireguard(
    secret: StaticSecret,
    udp: UdpSocket,
    (to_tcp, from_tcp): (ToTcp, FromTcp),
) -> io::Result<WireGuard> {
    let udp = Udp(Arc::new(tokio::net::UdpSocket::from_std(udp)?));
    let device = DeviceBuilder::new()
        .with_udp(udp)
        .with_ip_pair(to_tcp, from_tcp)
        .with_private_key(secret)
        .build()
        .await
        .map_err(io::Error::other)?;
    // one that starts with no peers does not listen until it is changed so
    device.clear_peers().await.map_err(io::Error::other)?;
    Ok(device)
}

async fn changes(device: &WireGuard, net: &Net, mut asked: mpsc::UnboundedReceiver<Ask>) {
    while let Some(Ask { change, done }) = asked.recv().await {
        let changed = match change {
            Change::Allow(key, allowed) => {
                let peer = Peer::new(key).with_allowed_ips(allowed.clone());
                let new = allowed.clone();
                let before = device
                    .write(async |device| {
                        let before = device.peers().await;
                        // one that is there keeps its session and its address
                        if !device.add_peer(peer) {
                            device
                                .modify_peer(&key, |peer| {
                                    peer.clear_allowed_ips();
                                    peer.add_allowed_ips(allowed);
                                })
                                .await;
                        }
                        before
                    })
                    .await;
                // an address that is another peer's from now on, or nobody's,
                // keeps no connection of the one that had it
                before.map(|before| {
                    let holds = |ranges: &[IpNetwork], at| ranges.iter().any(|r| r.contains(at));
                    net.cut(|at| {
                        let had = before.iter().find(|had| holds(&had.peer.allowed_ips, at));
                        had.is_some_and(|had| (had.peer.public_key == key) != holds(&new, at))
                    });
                })
            }
            Change::Remove(key) => {
                let gone = device
                    .write(async |device| {
                        let mut gone = Vec::new();
                        for peer in device.peers().await {
                            if peer.peer.public_key == key {
                                gone = peer.peer.allowed_ips;
                            }
                        }
                        device.remove_peer(&key).await;
                        gone
                    })
                    .await;
                gone.map(|gone| net.cut(|peer| gone.iter().any(|range| range.contains(peer))))
            }
            Change::Reach(key, at, knock) => {
                device
                    .write(async |device| {
                        device
                            .modify_peer(&key, |peer| {
                                peer.set_endpoint(Some(at));
                                peer.set_keepalive(Some(knock));
                            })
                            .await;
                    })
                    .await
            }
        };
        let _ = done.send(changed.map_err(|error| error.to_string()));
    }
}

/// The socket the tunnel was given.
#[derive(Clone)]
struct Udp(Arc<tokio::net::UdpSocket>);

impl UdpTransportFactory for Udp {
    type Send = Udp;
    type Recv = Udp;

    async fn bind(&mut self, _: &UdpTransportFactoryParams) -> io::Result<(Udp, Udp)> {
        Ok((self.clone(), self.clone()))
    }
}

impl UdpSend for Udp {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, to: SocketAddr) -> io::Result<()> {
        // one that cannot be sent is one that is lost, and is sent again; an
        // error here would end the tunnel
        if let Err(error) = self.0.send_to(&packet, to).await {
            log::debug!("a packet to {to} was not sent: {error}");
        }
        Ok(())
    }

    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.0.local_addr().map(Some)
    }
}

impl UdpRecv for Udp {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let mut packet = pool.get();
        loop {
            match self.0.recv_from(&mut packet).await {
                Ok((size, from)) => {
                    packet.truncate(size);
                    return Ok((packet, from));
                }
                // about something sent earlier; the socket is as good as before
                Err(error) => {
                    log::debug!("receiving: {error}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

/// What came out of the tunnel, on its way to TCP.
struct ToTcp(mpsc::Sender<Packet>);

impl IpSend for ToTcp {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let sent = self.0.send(packet.into_bytes()).await;
        sent.map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

/// What TCP sends, on its way into the tunnel.
struct FromTcp(mpsc::Receiver<BytesMut>, Arc<Net>);

impl IpRecv for FromTcp {
    async fn recv<'a>(
        &'a mut self,
        _: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let Some(bytes) = self.0.recv().await else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        // there is room for another
        self.1.woken.notify_one();
        Ok(Packet::from_bytes(bytes).try_into_ip().ok().into_iter())
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(MTU)
    }
}

// ---- TCP ----------------------------------------------------------------------

/// The TCP inside the tunnel. Its thread keeps it going ([`drive`]); streams and
/// listeners, on any thread, reach into it and wake that.
struct Net {
    inside: Mutex<Inside>,
    woken: Notify,
    /// Connections nobody holds any more. A list of its own, since a stream may
    /// be dropped by whoever has `inside`.
    left: Mutex<Vec<SocketHandle>>,
}

struct Inside {
    link: Link,
    interface: Interface,
    sockets: SocketSet<'static>,
    doors: HashMap<u16, Door>,
    /// Every connection that is open, or on its way in or out, by who is at the
    /// other end.
    open: HashMap<SocketHandle, IpAddr>,
    closing: Vec<SocketHandle>,
    closed: bool,
}

struct Door {
    waiting: Vec<SocketHandle>,
    came: mpsc::Sender<(Stream, SocketAddr)>,
}

fn socket() -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; BUFFER]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    socket.set_nagle_enabled(false);
    socket.set_congestion_control(tcp::CongestionControl::Cubic);
    socket.set_keep_alive(Some(ASK_AFTER.into()));
    socket.set_timeout(Some(GONE_AFTER.into()));
    socket
}

/// Keep TCP going until WireGuard is gone. It never waits for a packet to be
/// taken: WireGuard may itself be waiting to hand one over.
async fn drive(net: &Arc<Net>, mut arriving: mpsc::Receiver<Packet>) {
    loop {
        let wait = net.turn();
        tokio::select! {
            packet = arriving.recv() => {
                let Some(packet) = packet else { return };
                let mut inside = locked(&net.inside);
                inside.link.arrived.push_back(packet);
                while inside.link.arrived.len() < PACKETS {
                    let Ok(packet) = arriving.try_recv() else { break };
                    inside.link.arrived.push_back(packet);
                }
            }
            () = net.woken.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

impl Net {
    fn new(address: Ipv6Addr, leaving: mpsc::Sender<BytesMut>) -> io::Result<Net> {
        let mut link = Link {
            arrived: VecDeque::new(),
            leaving,
        };
        let mut seed = [0; 8];
        random(&mut seed)?;
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = u64::from_ne_bytes(seed);
        let mut interface = Interface::new(config, &mut link, Instant::now());
        interface.update_ip_addrs(|mine| {
            // the whole overlay is on the other side of this one link
            let _ = mine.push(IpCidr::new(address.into(), 64));
        });
        Ok(Net {
            inside: Mutex::new(Inside {
                link,
                interface,
                sockets: SocketSet::new(Vec::new()),
                doors: HashMap::new(),
                open: HashMap::new(),
                closing: Vec::new(),
                closed: false,
            }),
            woken: Notify::new(),
            left: Mutex::default(),
        })
    }

    /// Do what there is to do, and say how long nothing more is due.
    fn turn(self: &Arc<Net>) -> Duration {
        const LONGEST: Duration = Duration::from_secs(10);
        let left = std::mem::take(&mut *locked(&self.left));
        let mut held = locked(&self.inside);
        let inside = &mut *held;
        for handle in left {
            inside.sockets.get_mut::<tcp::Socket>(handle).close();
            inside.closing.push(handle);
        }
        let now = Instant::now();
        while !inside.link.arrived.is_empty() {
            inside
                .interface
                .poll_ingress_single(now, &mut inside.link, &mut inside.sockets);
            // a port that was just taken is opened again before the next packet
            inside.tend(self);
        }
        inside
            .interface
            .poll(now, &mut inside.link, &mut inside.sockets);
        inside.tend(self);
        if inside.link.leaving.capacity() == 0 {
            // woken when there is room
            return LONGEST;
        }
        let wait = inside.interface.poll_delay(now, &inside.sockets);
        wait.map_or(LONGEST, |wait| Duration::from(wait).min(LONGEST))
    }
}

impl Net {
    fn connect(self: &Arc<Net>, from: Ipv6Addr, to: SocketAddr) -> io::Result<Stream> {
        let SocketAddr::V6(to) = to else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let mut held = locked(&self.inside);
        let inside = &mut *held;
        if inside.closed {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let taken = |port| {
            let sockets = inside.open.keys();
            let ports = sockets.filter_map(|&handle| {
                let socket = inside.sockets.get::<tcp::Socket>(handle);
                socket.local_endpoint().map(|at| at.port)
            });
            ports.into_iter().any(|used| used == port)
        };
        let mut free = None;
        for _ in 0..100 {
            let mut picked = [0; 2];
            random(&mut picked)?;
            let port = u16::from_ne_bytes(picked) | 0xc000;
            if !taken(port) {
                free = Some(port);
                break;
            }
        }
        let Some(port) = free else {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        };
        let mut socket = socket();
        socket
            .connect(inside.interface.context(), to, (from, port))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let handle = inside.sockets.add(socket);
        inside.open.insert(handle, IpAddr::V6(*to.ip()));
        drop(held);
        self.woken.notify_one();
        Ok(Stream {
            net: self.clone(),
            handle,
        })
    }

    fn open(&self, port: u16, came: mpsc::Sender<(Stream, SocketAddr)>) -> io::Result<()> {
        let mut inside = locked(&self.inside);
        if inside.closed {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let taken = |door: &Door| !door.came.is_closed();
        if port == 0 || inside.doors.get(&port).is_some_and(taken) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        // one that was left, and not cleared away yet
        if let Some(door) = inside.doors.remove(&port) {
            for handle in door.waiting {
                inside.sockets.remove(handle);
                inside.open.remove(&handle);
            }
        }
        let waiting = Vec::new();
        inside.doors.insert(port, Door { waiting, came });
        drop(inside);
        self.woken.notify_one();
        Ok(())
    }

    /// End every connection with the peers `whose` addresses are named.
    fn cut(&self, whose: impl Fn(IpAddr) -> bool) {
        let mut held = locked(&self.inside);
        let inside = &mut *held;
        for (&handle, &peer) in &inside.open {
            if whose(peer) {
                inside.sockets.get_mut::<tcp::Socket>(handle).abort();
            }
        }
        drop(held);
        self.woken.notify_one();
    }

    /// The tunnel is over: nothing waits for it any longer.
    fn close(&self) {
        let mut inside = locked(&self.inside);
        inside.closed = true;
        // what waited at them is dropped with the rest
        inside.doors.clear();
        drop(inside);
        self.cut(|_| true);
    }
}

impl Inside {
    /// Hand over who has come in, keep every port open to the next, and let go
    /// of what has ended.
    fn tend(&mut self, net: &Arc<Net>) {
        self.doors.retain(|_, door| {
            let keep = !door.came.is_closed();
            if !keep {
                for handle in door.waiting.drain(..) {
                    self.sockets.remove(handle);
                    self.open.remove(&handle);
                }
            }
            keep
        });
        for (&port, door) in &mut self.doors {
            let mut waiting = Vec::new();
            let mut listens = false;
            for handle in std::mem::take(&mut door.waiting) {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                let from = match (socket.state(), socket.remote_endpoint()) {
                    (tcp::State::Listen, _) => {
                        listens = true;
                        waiting.push(handle);
                        continue;
                    }
                    (tcp::State::Closed, _) | (_, None) => {
                        self.sockets.remove(handle);
                        self.open.remove(&handle);
                        continue;
                    }
                    (_, Some(from)) => SocketAddr::new(from.addr.into(), from.port),
                };
                if !self.open.contains_key(&handle) {
                    let theirs = self.open.values().filter(|&&peer| peer == from.ip());
                    if theirs.count() >= PER_PEER {
                        log::warn!("{from}: it has {PER_PEER} connections open already");
                        self.sockets.remove(handle);
                        continue;
                    }
                    self.open.insert(handle, from.ip());
                }
                if socket.state() == tcp::State::SynReceived {
                    waiting.push(handle);
                    continue;
                }
                let stream = Stream {
                    net: net.clone(),
                    handle,
                };
                // one that nobody takes is dropped here, which closes it
                let _ = door.came.try_send((stream, from));
            }
            // this is done after each packet, so one that listens is enough
            if !listens {
                let mut socket = socket();
                // it is new, and the port is not 0: it can listen
                let _ = socket.listen(port);
                waiting.push(self.sockets.add(socket));
            }
            door.waiting = waiting;
        }
        let ended = |handle: &SocketHandle| {
            let socket = self.sockets.get::<tcp::Socket>(*handle);
            socket.state() == tcp::State::Closed
        };
        let (gone, closing) = self.closing.drain(..).partition::<Vec<_>, _>(ended);
        self.closing = closing;
        for handle in gone {
            self.sockets.remove(handle);
            self.open.remove(&handle);
        }
    }
}

/// A connection inside the tunnel.
pub struct Stream {
    net: Arc<Net>,
    handle: SocketHandle,
}

impl Stream {
    /// Ask the socket something, and wake the tunnel if it may have to act.
    fn with<T>(&self, ask: impl FnOnce(&mut tcp::Socket) -> Poll<T>) -> Poll<T> {
        let mut inside = locked(&self.net.inside);
        let answer = ask(inside.sockets.get_mut(self.handle));
        drop(inside);
        if answer.is_ready() {
            self.net.woken.notify_one();
        }
        answer
    }

    fn opened(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|socket| match socket.state() {
            tcp::State::SynSent | tcp::State::SynReceived => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            tcp::State::Closed => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
            _ => Poll::Ready(Ok(())),
        })
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.with(|socket| {
            if into.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            match socket.recv_slice(into.initialize_unfilled()) {
                Ok(0) => {
                    socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
                Ok(read) => {
                    into.advance(read);
                    Poll::Ready(Ok(()))
                }
                // it said that this was all
                Err(tcp::RecvError::Finished) => Poll::Ready(Ok(())),
                Err(_) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            }
        })
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with(|socket| match socket.send_slice(bytes) {
            Ok(0) if !bytes.is_empty() => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            Ok(sent) => Poll::Ready(Ok(sent)),
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Say that this was all. What was written before is still sent.
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|socket| {
            socket.close();
            Poll::Ready(Ok(()))
        })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        locked(&self.net.left).push(self.handle);
        self.net.woken.notify_one();
    }
}

/// Who comes to a port of this end. Dropped, the port is closed.
pub struct Listener {
    came: mpsc::Receiver<(Stream, SocketAddr)>,
    at: SocketAddr,
    tunnel: Tunnel,
}

impl Listener {
    /// The next connection, and the address in the tunnel it came from.
    /// WireGuard has checked that the address is that of the peer's key.
    /// `None` once the tunnel has stopped.
    pub async fn accept(&mut self) -> Option<(Stream, SocketAddr)> {
        self.came.recv().await
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.at
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.came.close();
        self.tunnel.end.net.woken.notify_one();
    }
}

/// Take from `arrived`, and put into `leaving`: smoltcp's side of the link.
struct Link {
    arrived: VecDeque<Packet>,
    leaving: mpsc::Sender<BytesMut>,
}

struct Arrived(Packet);
struct Leaving(mpsc::Sender<BytesMut>);

impl phy::Device for Link {
    type RxToken<'a> = Arrived;
    type TxToken<'a> = Leaving;

    fn receive(&mut self, _: Instant) -> Option<(Arrived, Leaving)> {
        let packet = self.arrived.pop_front()?;
        Some((Arrived(packet), Leaving(self.leaving.clone())))
    }

    fn transmit(&mut self, _: Instant) -> Option<Leaving> {
        // TCP keeps what there is no room for
        (self.leaving.capacity() > 0).then(|| Leaving(self.leaving.clone()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut can = DeviceCapabilities::default();
        can.medium = Medium::Ip;
        can.max_transmission_unit = MTU.into();
        can
    }
}

impl phy::RxToken for Arrived {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl phy::TxToken for Leaving {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, size: usize, write: F) -> R {
        let mut packet = BytesMut::zeroed(size);
        let written = write(&mut packet);
        // an answer there is no room for is a packet lost, which TCP mends
        let _ = self.0.try_send(packet);
        written
    }
}

#[cfg(feature = "axum")]
impl axum::serve::Listener for Listener {
    type Io = Stream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Stream, SocketAddr) {
        match Listener::accept(self).await {
            Some(came) => came,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.at)
    }
}
