# bluesky_peer: a Bluesky account on your own machine

An ordinary account on bsky.app, with a profile, posts and replies, that lives
in a repo on a machine you own. You never sign up, because there is nothing to
sign up to: no password, no session, no token. Bluesky reads your repo the way
it reads anyone's.

I host my account based on this design:
[@jacoblapenna.here](https://bsky.app/profile/jacoblapenna.here).

You post from your laptop. The laptop is a peer too, with a key and a small
repo of its own, and it never holds the account's key.

![your laptop signs a post with its own key and sends it over a private link to your always-on box; the box checks that the laptop is one of its devices, signs the same post with the account's key and publishes it; a relay reads it through an https tunnel and bsky.app shows it](how-a-post-travels.svg)

The box checks who signed each post and whether your public repo names that
device. Then it writes the same post with the account's key. What crosses the
wire is a signed record, never a command. If the laptop is stolen, you take one
line off the peer's command and the laptop can no longer post.

The `app.bsky` record shapes are in [records.py](records.py), in this example
and not in FastATP. FastATP names no relay for you either: you choose one.

## What you need

- A domain, such as `alice.example.com`. It becomes your name.
- **BOX**: a machine that stays on. A Raspberry Pi is enough.
- **LAPTOP**: where you write. It must be able to reach the box.
- A tunnel or another way to serve `https` from the box.

On both machines, get this folder, install FastATP from the same copy, and
work here:

```bash
git clone https://github.com/jacoblapenna/fastatp
cd fastatp/examples/bluesky_peer
pip install ../..
```

That compiles it, so it needs [Rust](https://rustup.rs). From version 0.6.0 on,
`pip install fastatp` does instead; 0.5.2 lacks parts this example uses.

## Set it up, in this order

The order matters in one place. **A relay hears what a new host writes from the
moment it connects, and not what the host wrote before.** So the relay comes
first and the profile after it.

### 1. Make the identity (BOX)

```bash
python bootstrap_identity.py --domain alice.example.com --state ./state
```

It prints a rotation key, once. Save it in a password manager, not on the box.
It is the only way to replace a signing key that is lost or stolen, and each
one works once: using it gives you the next.

The signing key stays in `./state`. Whoever administers the box can read that
folder, so keep it to yourself (`chmod 700 state`). A hardware key is stronger
where the machine has one: see [HOSTED-PEERS.md](../../docs/HOSTED-PEERS.md).

### 2. Start the peer (BOX)

```bash
python peer.py --domain alice.example.com --state ./state --profile profile.json
```

There is no `profile.json` yet: that is step 6. The peer serves your repo, and the few small files that say who you are, on
`127.0.0.1:8100`. Leave it running. For good, make it a service that starts
when the box does.

### 3. Let the world reach it

Point your tunnel's `https://alice.example.com` at `http://127.0.0.1:8100`.
Write the address like that and not as `localhost`, which can mean `::1`, where
nothing is listening.

What reads your repo is programs, not browsers, so turn off whatever turns
programs away. On Cloudflare:

- Bot Fight Mode and Browser Integrity Check: off.
- WebSockets: on. The relay listens over one.
- No Access application in front of it, and no cache rule.

Your handle is your domain. The peer answers for it at
`/.well-known/atproto-did`. A DNS record does the same job: a TXT at
`_atproto.alice.example.com` that says `did=did:web:alice.example.com`. If you
have both, they must agree.

To keep those files up while the box is off, put them on a static host instead:
see [below](#the-identity-files-on-a-static-host).

### 4. Check it from outside (LAPTOP)

```bash
curl -i https://alice.example.com/.well-known/atproto-did
curl -s https://alice.example.com/xrpc/com.atproto.server.describeServer
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://alice.example.com/post
```

The first shows your DID and the second is some JSON that names it. The third
is 404 or 405: the tunnel takes no posts.

If the name is not found, something may be remembering that there was none.
Whoever asks for a name before it exists has that "no" kept, by a home router
too, for up to half an hour.

### 5. Tell a relay (LAPTOP)

```bash
python request_crawl.py --relay bsky.network --hostname alice.example.com
```

`bsky.network` is Bluesky's own relay. This is the whole sign-up: one request
that names your host. Wait a minute, and see that the relay lists it:

```bash
curl -s "https://bsky.network/xrpc/com.atproto.sync.getHostStatus?hostname=alice.example.com"
```

**Go on when it answers with your hostname and `"status":"active"`.** On
2026-12-24 a new host was listed within a minute, with nobody to ask first.

### 6. Put up your profile (BOX)

Write `profile.json`. The bio and the picture are optional:

```json
{"name": "Alice", "bio": "I host this myself.", "avatar": "me.jpg"}
```

A picture you publish is public as it is, and a phone's photo can say where it
was taken. Strip that first (`exiftool -all= me.jpg`). The peer refuses a
picture that shows the usual signs of it, but do not lean on that.

The peer is running, so tell it to publish, in a second terminal:

```bash
pkill -HUP -f "peer.py --domain alice.example.com"
```

Do that again whenever you change the file. **Your account is up**:
open `https://bsky.app/profile/alice.example.com`.

The peer also says that nobody can message this account, which takes the
Message button away. Bluesky's messages are read by logging in, and there is
nothing here to log in to.

### 7. Make the laptop a device (LAPTOP, then BOX)

```bash
python device.py --state ./laptop init       # LAPTOP
```

It prints the laptop's DID, which is not a secret. Stop
the peer on the box, and start it again with one more argument:

```bash
python peer.py --domain alice.example.com --state ./state --profile profile.json \
    --device laptop=did:key:zQ3...           # BOX
```

That writes a delegation into your public repo: "this key may speak for me". It
is the whole permission. Leave the device out next time and the record is
deleted, and the device is refused from then on.

The peer now listens on `127.0.0.1:8101` too, for what your devices sign. **Never
point the tunnel at that port.** Nothing unsigned gets past it, but strangers
have no business there. Reach it over something private. With `ssh`:

```bash
ssh -N -L 8101:127.0.0.1:8101 BOX            # LAPTOP, leave it running
```

### 8. Post (LAPTOP)

```bash
python device.py --state ./laptop post "Hello from my own machine" --lang en
python device.py --state ./laptop reply https://bsky.app/profile/WHO/post/KEY "Nice" --lang en
python device.py --state ./laptop delete KEY
```

`post` prints the key that `delete` takes. A web address in a post becomes a
link. `--lang` says what language it is in, so that Bluesky does not offer to
translate it for people who can read it.

A reply first reads the post it answers from its author's own host, and checks
it against the author's key.

### 9. Back it up (BOX)

Stop the peer, copy, start it again:
[`hygiene/backup.py`](../hygiene/README.md) does the copy.

**Never put an old copy back while the newer one still exists.** The relay is
ahead of the old copy, and it drops a host whose posts go backwards. And never
run two copies: two writers on one identity split its history. Restoring is for
when the box is gone.

## What the peer does with a post

[intake.py](intake.py) is where it is decided, and it says no unless every
answer is yes:

1. Is the proof sound, and whose key signed it?
2. Does the public repo delegate to that key, right now?
3. Is it a plain post: text, its links, and what it answers? A link that goes
   somewhere other than it says is refused.
4. Is it new? A proof is sound for ever, so a deleted post could be pushed
   again. The peer keeps a note of every post it has written for a device.

Taking a post back works the same way. The device deletes its own copy and
pushes a proof that its repo no longer holds the post. The peer deletes only
what it wrote for that device.

`tests/test_bluesky_device.py` tries each of these, offline.

## Before you rely on it

- **Your devices are public here.** The delegations are in the public repo, so
  anyone can see that a laptop posts for you, and when it was added. To hide
  them, put a private peer between: the public repo names only that hub, and
  the hub's private repo names the devices.
  [`hub_and_spoke`](../hub_and_spoke/README.md) is that shape.
- **It does not hear anything.** Replies and mentions are what strangers write.
  Read those with another peer that has its own key and cannot post, so that
  nothing in a stranger's post is ever handled beside the account's key.
- **One name, one account.** Bluesky reads a `did:web` only at the top of a
  domain. Keep it to the few accounts that are people: a relay limits each new
  host and may block one that grows fast. Never point a swarm of agents at a
  public relay.
- **If the relay says offline**, do step 5 again. A relay gives up on a host it
  cannot reach for a while, and then goes on from where it stopped.

## The identity files on a static host

The peer serves its own identity files, which is simplest. A static host keeps
your name working while the box is off. Give the peer a name of its own, such
as `pds.alice.example.com`, and point the tunnel at that instead:

```bash
python bootstrap_identity.py --domain alice.example.com --state ./state \
    --pds https://pds.alice.example.com --out ./static
python peer.py --domain alice.example.com --state ./state --pds https://pds.alice.example.com
```

Run on the same `./state`, the first command makes no new identity. Publish
`./static` as the root of `https://alice.example.com`. One of the files has no
extension, so tell the host what it is. On Cloudflare Pages, put this beside the
others in a file called `_headers`:

```
/*
  Access-Control-Allow-Origin: *
/.well-known/atproto-did
  Content-Type: text/plain
```

Then use `pds.alice.example.com` in steps 4 and 5 wherever the box is asked, and
publish the files again after any change of key.

## Changing the key

Stop the peer and run `python ../hygiene/rotate.py --state ./state`, or
`recover.py` if the signing key is lost. Both ask for the rotation key and give
you the next. With a static host, add `--pds` and `--out` as above, and publish
the files **before** you start the peer: until they are up, nobody can check
what the new key signs. [hygiene/README.md](../hygiene/README.md) has the rest.

## Another shape: a program that chooses what is posted

`cd .. && python -m bluesky_peer.pipeline.demo` runs a second one offline. An
internal agent with a private repo picks pictures, and the account posts what it
picked, picture and all. The demo captures every byte that crosses a socket and
checks that no key is among them.
