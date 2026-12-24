# Getting started: three machines on a LAN, on one computer

This is a hands-on walk through of what a FastATP peer *is*. You will run
three sovereign peers (alice, bob, eve) as three separate machines on a
private LAN, define your own record type, watch signed commits cross the
wire, verify them from another machine, replace a signing key without
losing the identity, and gate a private channel behind a real WireGuard
tunnel that admits bob and refuses eve. Everything here is
throwaway; `./lab.sh clean` removes it all.

This guide is for anyone who wants to run a FastATP peer. It assumes you
can use a terminal and have Docker installed, and nothing else. You will
not write Docker files or learn Docker; the three machines are a fixture.

Every command below runs against the fastatp in this repository, the exact
commit you have checked out: the lab image installs it from the tree, and
`lab/lab.sh test` plays each part against it. Read the explanations
between the commands; they are the point.

> 🤖 **Coding agents:** you can run every part yourself, headless, and
> read what happened. [AGENTS.md](AGENTS.md) shows how.

## The five parts

Getting Started is five short guides. Each one is a sitting, and each
plays on fresh machines on its own, so you can stop after any of them.
They build on each other, so start at the first.

| Part | Guide | What happens |
| --- | --- | --- |
| 1 | [A sovereign peer](PEER.md) | Alice mints an identity and publishes one signed record. Bob reads it, checks it, and catches a changed byte. |
| 2 | [A verified follower](FOLLOWER.md) | Bob follows alice and checks every commit as it arrives, through a delete and a reboot. |
| 3 | [A new pen](ROTATION.md) | Alice replaces the key that signs, with a rotation key kept as 24 words off the machine, and is still alice to everyone who checks. |
| 4 | [The private side](PRIVATE.md) | Alice keeps a second, private repo. Over the LAN nobody can tell it is there, and bob knocks at a tunnel that does not answer. |
| 5 | [Admission and eviction](ADMISSION.md) | Alice admits bob with one record and the tunnel opens. Eve gets nothing. Alice evicts bob, and the wire shows what an outsider saw. |

The three machines are containers, but nothing in this guide depends on
that. Each one has its own hostname, its own address on the LAN, its own
disk, its own kernel network stack, and its own WireGuard interface. To
each other they are three Linux boxes on a network. Learning Docker is
not part of this tutorial; a six-line wrapper, `lab.sh`, is the only thing
you type.

## Setup

You need Docker with the compose plugin. On Linux that is Docker Engine;
on macOS and Windows it is Docker Desktop, and on Windows run the commands
from a WSL shell. Nothing else is installed on your computer: no Python,
no venv, no WireGuard tools. Everything runs inside the three machines.

```bash
docker compose version      # any v2
```

Then check that your Docker can create a WireGuard interface at all:

```bash
docker run --rm --cap-add NET_ADMIN alpine:3.20 \
  sh -c 'apk add -q wireguard-tools iproute2 && ip link add wg0 type wireguard && echo WIREGUARD_OK'
```

> ⚠️ **Important: WireGuard is a kernel feature, not a program.** The peer
> process only *configures* it. On Linux, containers share your kernel, so the probe is
> asking whether your kernel has the WireGuard module; every mainline
> kernel since 5.6 does. On macOS and Windows, Docker Desktop runs
> containers inside a small Linux VM, and the probe is asking about *that*
> kernel; current Docker Desktop releases include it. If the probe does not
> print `WIREGUARD_OK`, the machines will not boot, because each one brings
> up its tunnel interface before starting its peer. Fix Docker first.

Everything lives in one directory, `lab/`, next to this file:

```text
fastatp/                     the fastatp repository; the lab installs the package from here
└── tutorials/
    ├── GETTING_STARTED.md   this page; PEER.md and the other four parts sit beside it
    ├── conductor/           the demo engine: the conductor and its page
    ├── tools/md_manifest.py turns a guide into the score the conductor plays
    └── lab/
        ├── lab.sh           the only command you run: up, down, logs, off, restart, clean, <machine> <cmd>
        ├── compose.yml      three machines on one LAN            (docker; you do not need to read it)
        ├── Dockerfile       python + wireguard-tools + fastatp   (docker; you do not need to read it)
        ├── entrypoint.sh    boots a machine: wg0 up, then peer.py (a few lines of shell)
        ├── lexicons.py      your record types                       (part 1)
        ├── dids.py          how this LAN resolves did:web
        ├── words.py         a key as 24 words, with words.txt, the list
        ├── peer.py          one sovereign peer
        ├── verify.py        anyone, later, offline
        ├── blocks.py        what is actually in a repo
        ├── tail.py          the raw wire
        ├── follow.py        a verified reader                       (part 2)
        ├── chain.py         a peer's key history, checked           (part 3)
        ├── rotate.py        a new pen for this machine's identity
        ├── pair.py          point a machine's tunnel at another peer (part 4)
        ├── player.py        backstage: this machine's part in the demo engine
        ├── backstage.py     backstage: the demo engine's own records
        └── state/           created on first boot: alice.lan/, bob.lan/, eve.lan/
```

`state/<machine>/` is that machine's disk. It holds one private signing key,
one WireGuard key and one repo, and no machine can see another's. The Python
files are baked into every machine's image, so each box has the
scripts and `./lab.sh up` rebuilds them after you edit one.

The wrapper, in full:

```bash
./lab.sh up                  # build the image and boot alice, bob and eve
./lab.sh logs alice          # what alice's process prints (Ctrl-C to stop watching)
./lab.sh alice <command...>  # run a command on alice's machine (curl, python follow.py, wg show, ...)
./lab.sh off alice           # switch alice's machine off; restart brings it back
./lab.sh restart alice       # reboot alice's machine
./lab.sh conductor PEER      # boot the machines with the demo engine playing part 1, on http://localhost:8080
./lab.sh tap <tcpdump args>  # watch the LAN from outside with tcpdump, an observer on the wire (optional)
./lab.sh down                # stop the machines; state survives
./lab.sh clean               # stop the machines and delete all state
```

The Python files are the app's own code: what someone building on
FastATP writes, with the library underneath. Each part quotes the files
it adds in full, and they are short. They are Python because it is the
easier language to learn from; the library is Rust underneath, and a Rust
crate too, if Python is not your thing ([`rust/crates/fastatp`](../rust/crates/fastatp/)).

### The runner, for the curious

You do not need to read `compose.yml` or the `Dockerfile`. What they do:
build one image (its base is named in `lab/Dockerfile`) with `wireguard-tools`,
`iproute2`, `curl`, `tcpdump`, the dependencies the repo's `uv.lock` pins,
hashes checked, and the fastatp from this tree; create a private network
`192.168.77.0/24`; start three machines on it with fixed addresses and the
hostnames `alice.lan`, `bob.lan`, `eve.lan`; give each the one Linux
capability (`NET_ADMIN`) needed to configure its own network interfaces;
and mount `state/<machine>` as its disk. `entrypoint.sh` runs at boot on
each machine: generate a WireGuard key if there is none, create `wg0` with
that key and the address the key derives, then start `peer.py`. A machine
counts as up (`./lab.sh up` waits for it) once its own `peer.py` answers. No ports
are published to your computer and nothing listens on it, except when you
run the demo engine, whose conductor serves one page on `127.0.0.1:8080`. It
talks to the machines on a second, separate network, so the LAN carries only
the guide's traffic, and its image adds a Node build of the page. A last service,
`tap`, is not a machine: it runs `tcpdump` attached to the LAN's switch.

## Watch it on one screen

Everything in the five parts is seen by one party at a time: alice, bob
or eve, each in their own terminal. The demo engine shows all of it at
once, and plays the guide for you.

Start from a clean lab, so the demo can play a part from the first
minted identity:

```bash
./lab.sh clean
./lab.sh conductor PEER
```

```text
the conductor is up: open http://localhost:8080
```

Open <http://localhost:8080> and choose the first chapter, marked
**start here**. The page has three
parts: one frame per machine, the diagram, and the wire.

| On the screen | What it is |
| --- | --- |
| One frame per machine | That machine's own view: its terminal, its public repo (verified, as any reader would), and its `wg0` peers |
| The diagram | The whole picture, which no single machine has: who follows whom, over which wire, and which tunnels are open |
| The wire | Every packet the machines put on the LAN, as an outsider sees it |

That plays part 1; `./lab.sh conductor FOLLOWER` plays part 2, and so on
with `ROTATION`, `PRIVATE` and `ADMISSION`. The conductor plays a part in
two or three chapters of a few minutes each, in
order or picked from the menu at the top, on fresh machines, one step for
each press of **Next**: the guide's own words as a caption, or one command
on one machine, whose terminal lights up while it runs. At every key
concept it stops and points at what the concept is about; **Got it**
carries on, and is the next press of **Next**. **Back** shows an earlier
caption or concept again; the machines stay where they are, because every
step really ran.

The score is the guide's own file. Open `PEER.md` as plain text and you
will find lines such as `<!-- @demo stop bob -->` between the paragraphs.
They are HTML comments, so they do not render here. They cover what the prose
says in words ("Ctrl-C it", "give it five seconds"). The commands
themselves come from the code blocks, unchanged: `./lab.sh bob ...` is bob's
line. The first cue, `<!-- @demo machines alice bob eve -->` under "What you
are building", names the cast. A later part opens with a few commands
under a `<!-- @demo setup -->` cue: they put fresh machines in the state
that part starts from, and the conductor runs them without stopping.

### The raw tap, if you want it

The wire view is a summary. For raw packets, `./lab.sh tap` runs `tcpdump`
attached to the LAN's switch from outside, an observer on the wire and not
a machine on it: `./lab.sh tap -A port 80` prints the public side as text,
and `./lab.sh tap -c 50 -w /state/wire.pcap udp port 51820` saves a capture
to `lab/state/wire.pcap` for Wireshark, whose WireGuard dissector labels
every packet and still cannot open one. On macOS and Windows the tap needs a Docker Desktop recent enough to
support host networking.

## Cleanup

```bash
./lab.sh clean
```

That stops the three machines, removes the LAN, and deletes `state/`. The
image stays cached so the next `./lab.sh up` is fast; `docker image rm
fastatp-lab-alice` removes it. Nothing outside `lab/` was touched.
