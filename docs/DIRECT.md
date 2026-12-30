# Two peers, introduced by an app, then talking directly

Alice and bob have never met. An app they both use says "you two might get
on", and both say yes. From then on alice's peer and bob's peer talk to each
other, and the app is out of the way. It could disappear and they would not
notice.

The app is for discovery: it knows who might like to meet whom. The talking
is between the peers. A peer is whatever holds the key and serves the repo. It
may be a program on a server, or it may live inside the very app on a
person's phone, but it is the peer that signs, lets the other in and keeps
the tunnel, and it does not need the app's service for any of that.

FastATP has the parts for the peers: the repos, the signatures, the grants
and the tunnel's peer list. The introducing is yours, because who should meet
whom is what your app is about. FastATP ships no introducer and names no
server for one.

## How it goes

1. The app offers alice and bob to each other.
2. Each peer asks its person. On a yes it makes a private repo for the other,
   a room only the other will read, and writes a signed **yes** that names
   the room and the peer's own WireGuard key. Nobody is let in yet.
3. When both have said yes, the app passes each one's yes to the other.
4. Each peer checks the other's signature, lets the other into its room, and
   follows the other's room through the tunnel.
5. Both stop following the app. Alice's peer writes in alice's room, and
   bob's reads it there, and the other way round.

Nobody writes into anybody else's repo. A conversation is two repos, each
signed by its owner. [Sharing different things with different
readers](SHARING.md) explains the room.

## Start with two machines on one network

If both machines are on the same Wi-Fi or office network, each can already
reach the other. This is the case to build first, because the only thing that
changes later is how the packets get across.

On Linux, each machine first needs a WireGuard interface. Its address is made
from its key, so there is none to choose:

```bash
wg genkey | sudo install -D -m 600 /dev/stdin /etc/wireguard/wg0.key
address=$(python -c 'import sys
from fastatp.authz import overlay_address
print(overlay_address(sys.argv[1]))' "$(sudo cat /etc/wireguard/wg0.key | wg pubkey)")

sudo ip link add wg0 type wireguard
sudo wg set wg0 private-key /etc/wireguard/wg0.key listen-port 51820
sudo ip addr add "$address/64" dev wg0
sudo ip link set wg0 up
```

Keep the key in `/etc/wireguard`: on recent Ubuntu the `wg` tool may not
touch a file anywhere else, and `wg genkey > some.key` leaves an empty file
without saying so.

Several peers can run on one machine, each with its own identity: a personal
one and a work one, say. An app that hosts several repos needs one interface
for all of them, but separate apps each need their own, with its own key and
port. An app takes everyone off its interface that none of its own repos lets
in, unless their key is pinned, so two apps on one interface would keep
shutting out each other's readers.

A second interface made as above also needs a route for each peer it talks to,
where `$theirs` is that peer's address, made from its key in the same way:

```bash
sudo ip -6 route add "$theirs/128" dev wg1
```

Both interfaces cover the same range of addresses, so without the route Linux
sends everything out of the first, and the second app reaches nobody. An
address has one such route, so this does not serve somebody both apps talk to;
that takes routing by source address (`ip rule`). A tunnel kept inside each
app, described under [Phones](#phones), has neither problem: it adds nothing
to the system's interfaces or routes.

After that the code does the rest. The interface lists no peers yet; saying
yes is what adds them. The first half is the app, which is a peer too, and the
second half is the peer each person runs:

<!-- example: introduced_then_direct -->
```python
# --- the records: yours, in your namespace ------------------------------------
class Offer(Lexicon):
    """The app to two people: would you like to meet?"""

    nsid = "com.example.meet.offer"
    between: list[Did]


class Yes(Lexicon):
    """One peer's answer: here is the room I made for the other, and my tunnel."""

    nsid = "com.example.meet.yes"
    to: Did
    room: Did
    wg_key: str
    endpoint: str | None = None  # host:port, from a side that can be reached


class Introduction(Lexicon):
    """The app to one of them: the other's yes, still in its own signature."""

    nsid = "com.example.meet.introduction"
    to: Did
    who: Did
    yes: Bytes


class Message(Lexicon):
    nsid = "com.example.chat.message"
    text: str


# --- the app: discovery only. It passes on what each of them signed -----------
def introduces(app: PeerApp) -> None:
    said: dict[tuple[str, str], bytes] = {}  # (who, to whom) -> the signed yes

    @app.on(Yes)
    async def heard(yes: Yes, mail: Envelope) -> None:
        one, other = mail.issuer_did, yes.to
        copy = app.mirror(one)
        if copy is None:
            return  # no longer followed
        said[one, other] = copy.prove(mail.collection, mail.rkey)
        if (other, one) not in said:
            return  # one yes is not a meeting
        for to, who in ((one, other), (other, one)):
            word = Introduction(to=to, who=who, yes=said[who, to])
            await app.emit(Introduction.nsid, generate_tid(), word)


# --- each person's peer: the two that talk ------------------------------------
def meets_people(
    me: PeerApp,
    introducer: str,  # the app's DID: the only one whose offers count
    interface: MemoryWireGuardInterface,  # on a real machine: WgToolInterface("wg0")
    state: Path,
    ask: Callable,  # shows the person an offer, and answers True or False
    address_of: Callable[[str], str],
    endpoint: str | None,
) -> dict[str, RepoHandle]:
    rooms: dict[str, RepoHandle] = {}  # by whom each is for

    @me.on(Offer)
    async def offered(offer: Offer, mail: Envelope) -> None:
        if mail.issuer_did != introducer or me.did not in offer.between:
            return
        other = next((did for did in offer.between if did != me.did), None)
        if other is None or not await ask(other):
            return
        # a private repo for this one reader; nobody is let in yet
        room = await Identity.bootstrap(state_dir=state / other.replace(":", "+"))
        room.repo.allow_only(["com.example.chat.*"])
        rooms[other] = await me.server.register(room.repo, public=False)
        key = interface.public_key()
        yes = Yes(to=other, room=room.did, wg_key=key, endpoint=endpoint)
        await me.emit(Yes.nsid, mail.rkey, yes)

    @me.on(Introduction, ordered=True)
    async def introduced(word: Introduction, mail: Envelope) -> None:
        if mail.issuer_did != introducer or word.to != me.did or word.who not in rooms:
            return  # not for me, or somebody I never said yes to
        # the yes must be signed by the one it is said to come from
        signed = await me.server.peer.verify_detailed(word.yes.data, expected_signer=word.who)
        yes = signed.record
        if not signed.path.startswith(f"{Yes.nsid}/") or not isinstance(yes, Yes):
            return  # signed, but not as a yes
        if yes.to != me.did:
            return  # a yes to somebody else
        reconciler = WireGuardReconciler(rooms[word.who], interface, default_resolver)
        await reconciler.grant(word.who, wg_public_key=yes.wg_key)
        if yes.endpoint is not None:
            interface.set_endpoint(yes.wg_key, yes.endpoint)
        # from here on it is the two of them
        await me.follow(yes.room, served_at=address_of(yes.wg_key), keep_trying=True)

    return rooms
```

```rust
// --- the records: yours, in your namespace ----------------------------------
/// The app to two people: would you like to meet?
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.meet.offer")]
struct Offer {
    #[lexicon(items(format = "did"))]
    between: Vec<String>,
}

/// One peer's answer: here is the room I made for the other, and my tunnel.
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.meet.yes")]
struct Yes {
    #[lexicon(format = "did")]
    to: String,
    #[lexicon(format = "did")]
    room: String,
    wg_key: String,
    endpoint: Option<String>, // host:port, from a side that can be reached
}

/// The app to one of them: the other's yes, still in its own signature.
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.meet.introduction")]
struct Introduction {
    #[lexicon(format = "did")]
    to: String,
    #[lexicon(format = "did")]
    who: String,
    yes: Bytes,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.chat.message")]
struct Message {
    text: String,
}

// --- the app: discovery only. It passes on what each of them signed ---------
/// (who, to whom) -> the signed yes
type Said = HashMap<(String, String), Vec<u8>>;

fn introduces(app: &PeerApp) {
    let said: Arc<Mutex<Said>> = Arc::default();
    let introducer = app.clone();
    app.on(Yes::NSID, move |mail: Envelope| {
        let (app, said) = (introducer.clone(), said.clone());
        async move {
            let (one, other) = (mail.issuer_did, Yes::from_value(&mail.record)?.to);
            let Some(copy) = app.mirror(&one).await else {
                return Ok(());
            };
            let proof = copy.prove(&mail.collection, &mail.rkey)?;
            drop(copy);
            let words = {
                let mut said = said.lock().unwrap();
                said.insert((one.clone(), other.clone()), proof.clone());
                match said.get(&(other.clone(), one.clone())) {
                    Some(theirs) => [(&one, &other, theirs.clone()), (&other, &one, proof)],
                    None => return Ok(()), // one yes is not a meeting
                }
            };
            for (to, who, yes) in words {
                let (to, who, yes) = (to.clone(), who.clone(), Bytes(yes));
                let word = Introduction { to, who, yes }.to_value()?;
                app.emit(Introduction::NSID, &generate_tid(), word).await?;
            }
            Ok(())
        }
    });
}

// --- each person's peer: the two that talk ----------------------------------
#[derive(Clone)]
struct OnePeer {
    me: PeerApp,
    introducer: String, // the app's DID: the only one whose offers count
    interface: Arc<MemoryWireGuard>, // on a real machine: WgTool::new("wg0")?
    state: PathBuf,
    // shows the person an offer, and answers true or false
    ask: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    address_of: Arc<dyn Fn(&str) -> String + Send + Sync>,
    endpoint: Option<String>,
    rooms: Arc<Mutex<HashMap<String, RepoHandle>>>, // by whom each is for
}

impl OnePeer {
    fn meets_people(&self) {
        let peer = self.clone();
        self.me.on(Offer::NSID, move |mail: Envelope| {
            let peer = peer.clone();
            async move { peer.offered(mail).await }
        });
        let peer = self.clone();
        self.me
            .on_ordered(Introduction::NSID, move |mail: Envelope| {
                let peer = peer.clone();
                async move { peer.introduced(mail).await }
            });
    }

    async fn offered(&self, mail: Envelope) -> Fallible<()> {
        let between = Offer::from_value(&mail.record)?.between;
        let me = self.me.did();
        if mail.issuer_did != self.introducer || !between.contains(&me) {
            return Ok(());
        }
        let Some(other) = between.into_iter().find(|did| *did != me) else {
            return Ok(());
        };
        if !(self.ask)(&other) {
            return Ok(());
        }
        // a private repo for this one reader; nobody is let in yet
        let its_own = Identity::builder()
            .state_dir(self.state.join(other.replace(':', "+")))
            .bootstrap()
            .await?;
        let pen = Some(its_own.signer().clone());
        let mut repo = Repo::open(its_own.did(), pen, its_own.storage().clone()).await?;
        repo.allow_only(["com.example.chat.*"])?;
        let room = self.me.server().register(repo, Hosting::gated()).await?;
        let yes = Yes {
            to: other.clone(),
            room: room.did().to_owned(),
            wg_key: self.interface.public_key()?,
            endpoint: self.endpoint.clone(),
        };
        self.rooms.lock().unwrap().insert(other, room);
        self.me.emit(Yes::NSID, &mail.rkey, yes.to_value()?).await?;
        Ok(())
    }

    async fn introduced(&self, mail: Envelope) -> Fallible<()> {
        let word = Introduction::from_value(&mail.record)?;
        if mail.issuer_did != self.introducer || word.to != self.me.did() {
            return Ok(());
        }
        let Some(room) = self.rooms.lock().unwrap().get(&word.who).cloned() else {
            return Ok(()); // somebody I never said yes to
        };
        // the yes must be signed by the one it is said to come from
        let expect = Expect::any().signer(&word.who);
        let signed = proof::verify(&word.yes.0, &KeyResolver, expect).await?;
        if signed.collection != Yes::NSID {
            return Ok(()); // signed, but not as a yes
        }
        let yes = Yes::from_value(&signed.record)?;
        if yes.to != self.me.did() {
            return Ok(()); // a yes to somebody else
        }
        Reconciler::new(room, self.interface.clone(), KeyResolver)
            .grant(&word.who, Grant::by_key(&yes.wg_key))
            .await?;
        if let Some(endpoint) = &yes.endpoint {
            self.interface.set_endpoint(&yes.wg_key, endpoint)?;
        }
        // from here on it is the two of them
        let source = WebSocketSource::at(&(self.address_of)(&yes.wg_key), &yes.room)?;
        self.me.follow(&yes.room, source.keep_trying()).await?;
        Ok(())
    }
}
```

The example is run as a test, with real sockets and a person who says no. The
tunnel is the one thing standing in. On a real machine `address_of` is short:
the other's address inside the tunnel is made from its key, so it is
`f"http://[{overlay_address(wg_key)}]:8000"`, with whatever port the other's
server listens on. The server must listen on that address too.

What to notice:

- **It can happen in any order.** `keep_trying` waits for the other side. If
  bob's peer opens the tunnel a minute after alice's, alice's is still trying.
- **A yes lets nobody in.** Letting in happens when the other's yes arrives.
  If bob says no, alice has an empty room and no reader.
- **The app cannot change a yes.** It passes on the signed record
  itself, as a proof, and `verify` checks it was signed by the one it is said
  to come from. An app that slipped its own WireGuard key into alice's
  yes would be caught. The test tries it.
- **It can lie about who is who.** Bob has never met alice, so when the
  app says "alice is this DID", only the app's word is behind
  it, and it could name a DID of its own. If that matters, let the two people
  compare DIDs some other way, such as a QR code when they meet.

In the example everyone's yes is in a public repo, to keep it short. A real
one should not show the world who met whom: give the app and each peer a
private repo between them for this, the same way as the rooms.

Keep a note of each person met: their DID, their room, and their WireGuard
key and address. After a restart, open the room again, call the reconciler's
`reconcile()`, set the endpoint, and follow.

## Reaching each other from anywhere

WireGuard sends encrypted packets to an address and port. One of the two has
to be reachable at one; the other sends first, and the reachable side learns
where it is from that packet. That is why `endpoint` can be left out by one
side, and not by both.

At home, both are usually behind a router that lets nothing in. FastATP does
nothing about that. It does no hole punching and runs no relay. These are the
usual ways out, and each is your choice:

| | What you need | What it can see |
| --- | --- | --- |
| One reachable side | A server, or a port forwarded on one router | Nothing in the middle to see anything |
| A tailnet, or another mesh VPN | Both people on the same one | Its operator sees which machines connect. The packets are encrypted between the two |
| A relay you run | A public machine that passes UDP packets on | Both addresses, when and how much. It holds no key, so it cannot read or change a packet |
| An edge peer you run | A public machine with a peer of its own, which both sides connect to | Everything it passes on. It cannot change a record and still show its writer's signature, which the reader has to check |

**When neither side can be reached, put a machine of yours in the middle.**
What you choose is whether it can read what passes, and that depends on what
you are building and for whom:

- **It stays encrypted: a relay.** It hands on WireGuard's packets as they
  are. Choose it for an app between people, who should not have to trust you
  with what they say. It asks nothing of either person.
- **It can be inspected: an edge peer.** It ends the tunnel, reads and checks
  each record, and passes it on from a repo of its own, with the writer's
  signed proof inside so that the reader can check both. Choose it for a
  company's own machines, say, where traffic has to be scanned, filtered or
  logged. Tell the people who use it that it reads what they send.

A proxy that opens the tunnel and forwards requests from its own address is
neither, and does not work: the address inside the tunnel is how the reader
is known, so a private repo is served where the tunnel ends.
[Topologies](TOPOLOGIES.md#where-a-private-repos-tunnel-ends) has more on
both.

With a relay, `endpoint` is the relay's address, and your peers have to agree
with it on which port leads to whom.

## Phones

`WgToolInterface` (Rust `WgTool`) runs the `wg` command and needs root or
`CAP_NET_ADMIN`. A peer inside a phone app has neither. There are two ways to have a tunnel
without them.

**Use the system's VPN.** Your app becomes a VPN app, and the tunnel is a
network interface like any other.

- On Android that is `VpnService`. The person sees a dialog and has to agree.
  Only one VPN can be active for each user or work profile, so starting yours
  stops the one they had. WireGuard publishes its tunnel as a library,
  `com.wireguard.android:tunnel`, which works without root.
- On iOS it is a packet tunnel provider: an app extension with the Network
  Extensions entitlement. WireGuard's is WireGuardKit, in `wireguard-apple`.

**Keep the tunnel inside your app.** WireGuard runs in your own process, with
a small network stack beside it, and only your app's traffic goes through.
There is no system interface, so the rest of the phone's traffic is left
alone, and nothing asks for admin rights. It suits a desktop app, a container
and several peers on one machine just as well.

In Rust, FastATP has one: `fastatp::tunnel`, with the crate's `tunnel`
feature (`cargo add fastatp --features tunnel`; the example also uses `http`
and `axum`, which are on by default). It has a key of its own, kept in a file, and is used in three places:

```rust,ignore
let key = TunnelKey::kept_in(state.join("wireguard.key"))?;
let tunnel = Tunnel::open(&key, UdpSocket::bind("0.0.0.0:51820")?)?;

// 1. the peer list: grants, and taking them back, work as on a server
let app = PeerApp::builder(server, KeyResolver).wireguard(tunnel.clone()).build();
// 2. connections in: served in the tunnel and nowhere else
let serving = Serving::on(tunnel.listen(8000)?, app.router())?;
// 3. connections out, to a repo served in another peer's tunnel
let source = WebSocketSource::at(&their_address, &room)?.connector(tunnel.connector());
app.follow(&room, source.keep_trying()).await?;
```

Build the server with `.tunnel_callers()`, or the doorman looks at no address
and lets nobody into a private repo. The other end can be any WireGuard, the
system's own included.

**Keep it from tomorrow's computers.** WireGuard's key exchange is one that a
large quantum computer could break, and traffic can be recorded today and
opened then. So a private repo is read over a second lock inside the tunnel,
the post-quantum tunnel: standard TLS 1.3 with a post-quantum key exchange
([ADR 0018](decisions/0018-post-quantum-private-repos-use-tls.md)). You turn
nothing on. A reader uses it by itself at an address FastATP derives from a
WireGuard key, which is how two peers above reach each other. A proof pushed
to such an address goes over it too.

At any other address the reader says so: a tunnel whose addresses you chose,
or one reached by name.

<!-- example: post_quantum_tunnel -->
```python
# alice, the host: a private room, so it is read over the post-quantum
# tunnel only
handle = await alice.register(room, public=False)

# bob, the reader, at an address of a tunnel they set up themselves
firehose = f"{address}{FIREHOSE_PATH}?did={room.did}"
source = WebSocketFrameSource(firehose, pq_tunnel=True, keep_trying=True)
await bob.follow(room.did, source=source)
```

```rust
// alice, the host: a private room, so it is read over the post-quantum
// tunnel only
let handle = alice.register(room, Hosting::gated()).await.unwrap();

// bob, the reader, at an address of a tunnel they set up themselves
let source = WebSocketSource::at(&address, &room_did)
    .unwrap()
    .pq_tunnel(true)
    .keep_trying();
bob.follow(&room_did, source).await.unwrap();
```

It changes nothing else about a private repo: the room still needs a grant for
bob, and the server still needs its doorman, as above. With a
`fastatp::tunnel` of your own, the source takes
`.connector(tunnel.connector())` too.

A picture or file that a record names is fetched the same way:
`source.blob(did, cid, max_bytes=...)` in Python and
`source.blob(did, &cid, max_bytes)` in Rust. It opens a connection of its own,
the way the source opens its others and over the same second lock, and gives
you only bytes that hash to the CID the signed record names. In Rust a follow
keeps the source it is given, so make a second one the same way for its
pictures.

A proof is pushed the same way, and told the same two things:
`await push_proof(url, proof, connector=..., pq_tunnel=True)` in Python, and
`Push::to(url).connector(tunnel.connector()).pq_tunnel(true).send(&proof).await`
in Rust. As with a source, leave `pq_tunnel` out at an address a WireGuard key
derives, where it is used already.

One port takes such readers and all the others: `server.run()` and
`server.serve()` in Python and `Serving` in Rust do it by themselves. If you
run uvicorn yourself, give its `Config` `http=pq_tunnel_http()`, from
`fastatp.server.pq_tunnel`, or it refuses every reader of a private repo. If
you read with `httpx` or `websockets` yourself, `fastatp.pq_tunnel` has
`pq_tunnel_transport()` for the one and `pq_tunnel_connect()` for the other.

Both ends need it, and neither falls back. A reader who is let in and comes
through the tunnel without it is refused and told so (a browser reads over its
host's own HTTPS, outside the tunnel, and is not asked for it), and a reader who uses it with a host that
does not speak it gets an error. A Python peer and a Rust peer read each
other this way, in `fastatp::tunnel` and over the system's WireGuard.

To turn it off for one repo, host it with `public=False, pq_tunnel=False` in
Python or `Hosting::gated().pq_tunnel(false)` in Rust. A public repo never
asks for it. A reader at a derived address still uses it unless its source
says `pq_tunnel=False`, or `.pq_tunnel(false)` in Rust. For a repo with it
turned off, a FastATP host takes a reader either way.

With another WireGuard library, or in Python, you supply the three yourself:

1. **The peer list.** Write your own `WireGuardInterface`. It has five
   methods: `public_key`, `peers`, `add_peer`, `set_endpoint` and
   `remove_peer`. WireGuard's own [configuration
   protocol](https://www.wireguard.com/xplatform/) covers what the last three
   have to do.
2. **Connections out.** Give the source a `connector`, a function that opens
   a connection to a host and port through your tunnel:
   `WebSocketFrameSource(url, connector=..., keep_trying=True)`, or
   `WebSocketSource::at(..)?.connector(..).keep_trying()` in Rust.
3. **Connections in.** Serve the requests that arrive through your tunnel
   with the caller's address inside it as the client address. The doorman
   knows readers by that address, so take it from the tunnel, which has
   checked it against the caller's key, and never from anything the caller
   wrote. In Rust, write an `axum::serve::Listener` for your tunnel and give
   it to `Serving::on(listener, app.router())`.

`fastatp::tunnel` is tested on Linux, against itself and against the system's
WireGuard. It has not been tried on a phone.

A phone also sleeps. When the app is closed, the peer inside it serves
nothing, and the
other side waits until it is back, as `keep_trying` does. If messages should
arrive while the phone is off, have a host serve a signed copy of the repo:
[Hosted peers](HOSTED-PEERS.md) describes that, and what the host can then
see.

## A peer inside a native app

A native app is a good home for a peer, because it can hold a key, keep a
small server running and own a tunnel, and a web page cannot do all three. FastATP does
not care what draws the window. Rust toolkits that aim at desktop and mobile
from one codebase are getting better quickly;
[Rune](https://github.com/anomalyco/rune) is one, still a pre-release. The
`fastatp` crate sits under any of them.
