# bluesky_peer: a Bluesky account on your own machine

An ordinary account on bsky.app that lives in a repo on a machine you own. You
never sign up, because there is nothing to sign up to: no password, no session,
no token. Bluesky reads your repo the way it reads anyone's.

I host my own account on a sturdier version of this small example:
[@jacoblapenna.here](https://bsky.app/profile/jacoblapenna.here).

This is enough to get a post up and no more, in
[one Rust file](../../rust/crates/fastatp/examples/bluesky_peer.rs).

![your laptop, a private peer on a machine of its own, signs a post with its own key and sends it over a private link to the hub on your always-on box; the hub, another private peer with a key of its own, checks that the laptop is one of your devices and passes the post on to the public peer on the same box, which signs it with the account's key and publishes it; a relay reads it through an https tunnel and bsky.app shows it](how-a-post-travels.svg)

Three peers, each with its own key and its own small repo:

- **The public peer**, on the box, is your account. Its repo is the one Bluesky
  reads.
- **The hub**, on the box too, is a private peer. Its repo names your devices,
  signed with the hub's own key. The public peer
  takes no post from that key.
- **A device**, such as your laptop, is a private peer as well, on a machine of its
  own. It is where you write. Its key is made there, and nothing
  here ever sends it anywhere.

It is called a hub because more devices can join it. You can post from your laptop,
your smartphone, and whatever else you delegate to, all to the one account.

The laptop signs a post and sends the hub the proof. The hub passes it on if the
laptop is one of your devices. The public peer checks it again and writes the same
post with the account's key. What crosses the wire is a signed record, never a
command.

The public repo names only the hub, at an address like `http://127.0.0.1:8101`,
which leads a stranger nowhere. If the laptop is stolen, you take it off the hub's
command, and it can no longer post. Nothing public changes.

## What you need

- A domain, such as `alice.example.com`. It becomes your name. If yours has a
  website on it already, use a name under it that has none.
- **BOX**: a machine that stays on. A Raspberry Pi is enough.
- **LAPTOP**: where you write. It must be able to reach the box.
- A tunnel, or another way to serve `https` from the box.

On both machines, install [Rust](https://rustup.rs) and what it takes to compile
(on Debian, Ubuntu or a Raspberry Pi: `sudo apt install build-essential cmake git`).
Then install the example:

```bash
cargo install --git https://github.com/jacoblapenna/fastatp fastatp --example bluesky_peer
```

## Set it up, in this order

The order matters in one place. **A relay hears what a new host writes from the
moment it connects, and not what the host wrote before.** So the relay comes
before the profile and the first post.

### 1. Make the three identities

```bash
bluesky_peer init --state ~/bluesky/public --domain alice.example.com   # BOX
bluesky_peer init --state ~/bluesky/hub                                 # BOX
bluesky_peer init --state ~/bluesky/laptop                              # LAPTOP
```

The first prints a rotation key, once. Save it in a password manager, not on the
box. It is the only way to replace the account's signing key if that is lost or
stolen.

Each command ends with a name: `did:web:alice.example.com` for the account, and a
`did:key:...` for the hub and the laptop. Those are not secrets. The keys behind
them stay in the folders, so keep the folders to yourself (`chmod 700 ~/bluesky`).

### 2. Start the hub and the public peer (BOX)

In two terminals, with your own two `did:key`s:

```bash
bluesky_peer hub --state ~/bluesky/hub --device laptop=did:key:THE-LAPTOP
```

```bash
bluesky_peer serve --state ~/bluesky/public --hub did:key:THE-HUB
```

| Port, on `127.0.0.1` | What it is | Who may reach it |
| --- | --- | --- |
| 8100 | your public repo, and the small files that say who you are | everyone, through the tunnel |
| 8101 | the hub | your own devices |
| 8102 | where the hub hands posts to the public peer | nothing outside the box |

### 3. Let the world reach it

Point `https://alice.example.com` at `http://127.0.0.1:8100` on the box, **and
never at 8101 or 8102.** Write the address like that and not as `localhost`, which
can mean `::1`, where nothing is listening.

A tunnel does this without opening a port on your router: the box dials out, and
your home address is not shown. With Cloudflare, once it runs your domain's DNS:

1. In the dashboard, create a tunnel of the `cloudflared` kind.
2. Run the commands it shows on the box. The token in them is a secret.
3. Give the tunnel one route, a published application: your domain, no path, and
   the service `http://127.0.0.1:8100`. It makes the DNS record itself.

What reads your repo is programs, not browsers, so turn off whatever turns
programs away:

- Bot Fight Mode and Browser Integrity Check: off.
- WebSockets: on. The relay listens over one.
- No Access application in front of it, and no cache rule.

### 4. Check it from outside (LAPTOP)

```bash
curl https://alice.example.com/.well-known/atproto-did
curl https://alice.example.com/xrpc/com.atproto.server.describeServer
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://alice.example.com/xrpc/com.fastatp.repo.pushProof
```

The first shows your DID and the second is some JSON that names it. The third is
404 or 405: the tunnel takes no posts.

Other people's atproto tools may say that they find nothing here. Most of them
read through routes whose answers nobody signs, and FastATP leaves those off. To
let such tools list and get your public records, add `.unsigned_reads(true)` where
`bluesky_peer.rs` builds the server, after `.identity_documents(documents)`, and
install it again. In `peer.py` it is `unsigned_reads=True`, one more argument to
`build_server`. Bluesky and its relays do not need it.

If the name is not found, something may be remembering that there was none. A home
router can keep that "no" for up to half an hour.

### 5. Tell a relay (LAPTOP)

FastATP names no relay for you: you choose one. `bsky.network` is Bluesky's own.
This is the whole sign-up, one request that names your host:

```bash
curl -X POST https://bsky.network/xrpc/com.atproto.sync.requestCrawl \
    -H 'content-type: application/json' -d '{"hostname":"alice.example.com"}'
```

Wait a minute, and see that the relay lists it:

```bash
curl "https://bsky.network/xrpc/com.atproto.sync.getHostStatus?hostname=alice.example.com"
```

**Go on when it answers with your hostname and `"status":"active"`.** On
2026-12-24 a new host was listed within a minute, with nobody to ask first.

### 6. Put up your profile (BOX)

Stop the public peer (Ctrl-C) and start it again with your name:

```bash
bluesky_peer serve --state ~/bluesky/public --hub did:key:THE-HUB \
    --name "Alice" --bio "I host this myself."
```

**Your account is up**: open `https://bsky.app/profile/alice.example.com`. To change
the profile, start it again with other words.

It also says that nobody can message this account. Bluesky's messages are read by
logging in, and there is nothing here to log in to.

### 7. Post (LAPTOP)

The laptop reaches the hub over something private. With `ssh`, where `BOX` is what
you type to log in to it:

```bash
ssh -N -L 8101:127.0.0.1:8101 BOX            # leave it running
```

And in another terminal:

```bash
bluesky_peer post --state ~/bluesky/laptop "Hello from my own machine"
```

When it says `posted`, the post is in your public repo.

To add another device, run `init` on it, and start the hub again with one more
`--device` beside the first, such as `--device desktop=did:key:THE-DESKTOP`. Name every
device each time: one you leave out can no longer post. Neither shows in the public repo. This example
is a command line and has no phone app: a phone needs an app that does what `post`
does, with a key of its own.

### 8. Make it start with the box (BOX)

Stop both programs. Write two files in `~/.config/systemd/user/`, with the
arguments you used above. This is `bluesky-public.service`:

```ini
[Service]
ExecStart=%h/.cargo/bin/bluesky_peer serve --state %h/bluesky/public --hub did:key:THE-HUB --name "Alice" --bio "I host this myself."
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

And this is `bluesky-hub.service`:

```ini
[Service]
ExecStart=%h/.cargo/bin/bluesky_peer hub --state %h/bluesky/hub --device laptop=did:key:THE-LAPTOP
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

```bash
loginctl enable-linger                       # run them when nobody is logged in
systemctl --user daemon-reload
systemctl --user enable --now bluesky-hub bluesky-public
journalctl --user -u bluesky-public -n 20    # what it says
```

To add or remove a device from now on, change the `--device`s in
`bluesky-hub.service`, then run `systemctl --user daemon-reload` and
`systemctl --user restart bluesky-hub`.

### 9. Back it up (BOX)

Back up `~/bluesky/public`, unless you do not mind losing your old posts. With your
rotation key and any backup made since you last changed the signing key, you can get the
account back on a new box.
If you keep nothing else, keep `chain.json` from that folder beside the key: it is not
secret, and the two are enough to get the account back without its posts. Changing the signing key uses up the rotation key and gives you the next
one, so store that and make a new backup then. [hygiene](../hygiene/README.md) has the scripts, which are Python and
read the same folder: a backup without the key in it, recovering, and changing the
key. A plain copy of the folder has the signing key in it.

**Never put an old copy back by hand.** The relay is ahead of the old copy, and it
drops a host whose posts go backwards. The restore and recover scripts take care of
that. And never run two copies: two writers on one identity split its history.

The hub needs no backup. If it is lost, make another and give the public peer its
name.

## What it does not do

- **It has no pictures, links, replies or deleting.** They are more records of the
  same kind, sent the same way. Deleting needs one thing more: a signed post is
  sound for ever, so the public peer must remember what it took back, or the same
  proof would put it up again.
- **It does not hear anything.** To follow what interests you, and what people do
  with your posts, add one more private peer on the box, beside the hub. Ask an
  index, such as [Constellation](https://constellation.microcosm.blue), who replied
  to, quoted, mentioned or followed you. The index only says where to look: read each
  record from its author's own host, check it, and keep it in that peer's repo, which
  your devices follow. Strangers wrote what is in there, so delegate nothing to that
  peer's key.
- **It is one account.** Bluesky reads a `did:web` only at the top of a domain. A
  relay limits each new host and may block one that grows fast, so never point a
  swarm of agents at a public relay.

If the relay ever says `offline`, do step 5 again. A relay gives up on a host it
cannot reach for a while, and then goes on from where it stopped.

## In Python

The Python files here are an older and simpler take, without a hub or a device:
[peer.py](peer.py) serves the account, and [post.py](post.py) writes to it while it
is stopped. `cd .. && python -m bluesky_peer.pipeline.demo` runs a program that
chooses what is posted, picture and all, offline. It captures every byte that
crosses a socket and checks that no key is among them.
