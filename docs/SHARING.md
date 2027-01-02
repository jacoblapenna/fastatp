# Sharing different things with different readers

Alice's house keeps records. Bob next door waters the garden, so it should
see the garden's records. The doctor should see the health records. Neither
should see the other's.

The answer in FastATP is a repo for each reader. A grant is for a whole repo:
it says "this DID may read this", and there is no smaller grant. So you
choose what a reader sees by choosing what goes in the repo you let it into.
Each reader has a yes of its own, a record in the repo it reads. Delete one
yes and that reader is out, and the others stand.

Repos are cheap. Each is a key, a DID and a small database, and one server
hosts as many as you give it.

## The whole thing

Alice makes two private repos, says what belongs in each, and lets one reader
into each. Then it tells bob where the garden repo is, with a link in its own
public repo. Bob sees the link and follows it.

<!-- example: one_repo_per_reader -->
```python
# --- alice: a repo for each reader ----------------------------------------
async def a_repo_for(name: str, takes: list[str]) -> RepoHandle:
    # made the first time, and opened again after that: the same DID,
    # key, records and grants
    its_own = await Identity.bootstrap(state_dir=state / name)
    its_own.repo.allow_only(takes)
    return await server.register(its_own.repo, public=False)


garden = await a_repo_for("bob", ["com.example.garden.*"])
health = await a_repo_for("doctor", ["com.example.health.*"])

# once for each: the grant is a record in the repo, and stays there
for repo, reader, key in ((garden, bob, bob_key), (health, doctor, doctor_key)):
    reconciler = WireGuardReconciler(repo, interface, default_resolver)
    await reconciler.grant(reader.did, wg_public_key=key)

# each record goes to the repo of whoever it is for
await garden.put_record(Watering.nsid, "monday", Watering(bed="tomatoes"))
await health.put_record(Pulse.nsid, "monday", Pulse(beats=61))


async def tell_bob(served_at: str) -> None:
    # a link in alice's public repo: alice vouches for this key, and its repo is here
    link = Delegation(issuer=server.repo.did, subject=garden.did, served_at=served_at)
    await server.put_record(Delegation.nsid, "garden", link)


# --- bob: follow the link -------------------------------------------------
@bob.on(Delegation)
async def found(link: Delegation, mail: Envelope) -> None:
    if mail.rkey == "garden":
        await bob.follow(link.subject, served_at=link.served_at, keep_trying=True)
```

```rust
// --- alice: a repo for each reader ------------------------------------------
async fn a_repo_for(
    server: &PeerServer,
    state: &Path,
    name: &str,
    takes: &[&str],
) -> Fallible<RepoHandle> {
    // made the first time, and opened again after that: the same DID, key,
    // records and grants
    let its_own = Identity::builder()
        .state_dir(state.join(name))
        .bootstrap()
        .await?;
    let pen = Some(its_own.signer().clone());
    let mut repo = Repo::open(its_own.did(), pen, its_own.storage().clone()).await?;
    repo.allow_only(takes.iter().copied())?;
    Ok(server.register(repo, Hosting::gated()).await?)
}

async fn share(
    server: &PeerServer,
    state: &Path,
    interface: &Arc<MemoryWireGuard>,
    bob: &str,
    doctor: &str,
) -> Fallible<(RepoHandle, RepoHandle)> {
    let garden = a_repo_for(server, state, "bob", &["com.example.garden.*"]).await?;
    let health = a_repo_for(server, state, "doctor", &["com.example.health.*"]).await?;

    // once for each: the grant is a record in the repo, and stays there
    for (repo, reader, key) in [(&garden, bob, BOB_KEY), (&health, doctor, DOCTOR_KEY)] {
        Reconciler::new(repo.clone(), interface.clone(), KeyResolver)
            .grant(reader, Grant::by_key(key))
            .await?;
    }

    // each record goes to the repo of whoever it is for
    let bed = "tomatoes".to_owned();
    let watering = Watering { bed }.to_value()?;
    garden
        .put_record(Watering::NSID, "monday", watering)
        .await?;
    let pulse = Pulse { beats: 61 }.to_value()?;
    health.put_record(Pulse::NSID, "monday", pulse).await?;
    Ok((garden, health))
}

/// A link in alice's public repo: alice vouches for this key, and its repo is
/// here.
async fn tell_bob(server: &PeerServer, garden: &str, served_at: &str) -> Fallible<()> {
    let alice = server.primary();
    let link = Delegation::new(alice.did(), garden).served_at(served_at);
    alice
        .put_record(DELEGATION_COLLECTION, "garden", link.to_value())
        .await?;
    Ok(())
}

// --- bob: follow the link ---------------------------------------------------
fn follow_the_link(bob: &PeerApp) {
    let app = bob.clone();
    bob.on(DELEGATION_COLLECTION, move |mail: Envelope| {
        let bob = app.clone();
        async move {
            let link = Delegation::from_value(&mail.record);
            if let Some((link, at)) = link.and_then(|link| Some((link.subject, link.served_at?))) {
                if mail.rkey == "garden" {
                    let source = WebSocketSource::at(&at, &link)?.keep_trying();
                    bob.follow(&link, source).await?;
                }
            }
            Ok(())
        }
    });
}
```

The example is run as a test, with two readers, real sockets and a restart
in the middle. The only thing standing in is the WireGuard tunnel.

What each part does:

- **`bootstrap` with a folder** makes the repo the first time and opens the
  same one after that. Its DID, key, records and grants all come back, so bob
  is still let in after a restart and nothing has to be sent out again. After
  a restart of the machine, call the reconciler's `reconcile()` once: it reads
  the grants and puts the readers' keys back on the WireGuard interface.
- **`allow_only`** says which record types belong in the repo.
  `com.example.garden.*` is everything below `com.example.garden`. A health
  record written there by mistake raises, and nothing is committed. Give the
  list each time you open the repo. It catches a mistake in your own app. It
  does not stop another program that holds the repo's key.
- **`grant`** writes the grant into the repo and adds the reader's key to the
  tunnel. Do it once. To take it back, call `revoke`: the reader is cut off,
  and the other repos and their readers are untouched. What it already read,
  it keeps.
- **`served_at` and `keep_trying`** follow a repo at an address you were
  told, and wait for it when it is not there yet. The two machines can start
  in any order. At the address alice's WireGuard key derives, a private repo
  is read over the [post-quantum tunnel](DIRECT.md) and nothing has to say so.
  At any other address, bob's source says it, or alice turns it off for that
  repo.

## How a reader finds its repo

FastATP does not decide this for you. A reader needs the repo's DID and its
address, and there are two common ways to give it those. They mean different
things:

| | A delegation in alice's repo | Handed over directly |
| --- | --- | --- |
| What it says | "I vouch for this repo's key" | Nothing about who vouches for whom |
| Who can see that the repo exists | Everyone who can read alice's repo | Whoever you told |
| `speaks_for(repo, alice)` | True | False |
| In the story | The garden repo | The health repo |

**A delegation is more than a link.** It says that alice vouches for the
repo's key. It gives the key no list of powers: an app acts on that key's
requests only where its own code asks `speaks_for` and takes the yes. But any
app may ask, and a host that lets browsers in lets the key read what alice
may read there. Use one when you mean to vouch for the key. When you only
want to say "there is a repo here", use a record type of your own, or send
the DID and the address by whatever way you already reach the reader: a QR
code, a message, a record in a repo you already share.

A link in a public repo also tells everyone that the repo exists. They still
cannot read it, but "alice shares a repo with a doctor" can be a secret on
its own. That is why the health repo has no link here.

If the two of you cannot reach each other yet, because one is a stranger or
both are behind a home router, [Two peers, introduced by an app, then
talking directly](DIRECT.md) is the page for that.

## `did:key` or `did:web`

The repos above are `did:key`s, which is the simple choice for a private
repo. Nothing is published for one, and its name says nothing about alice. A
`did:key` cannot say where it is served, so the reader has to be told, and
it cannot change its key: losing the key means making a new repo.

Give the repo a `did:web` when it must outlive its key, or when readers
should find it from its DID alone. Its name shows the domain it is under.
[Topologies](TOPOLOGIES.md) has more on the choice.

## One repo per audience, not always per reader

If two readers may always see the same things, let both into one repo. Make
another repo when what they may see differs, or when they should not know
about each other: the grants are records in the repo, so everyone let into a
repo can see who else is.

A record that two audiences need is written to both repos.

## Asking, and speaking for someone

A grant lets someone read a private repo, and that is all. A public repo needs
none: anyone can read it. Two other things people reach for a grant to
say have their own place:

| You want to say | Write |
| --- | --- |
| Bob may read this private repo | A grant, in that repo |
| I vouch for this device | A delegation, and a check in the handler that hears it |
| Bob may ask me to open the gate | A record type of your own, and a check in your handler |

Bob cannot write into alice's repo, whatever a grant says, because only the
repo's own key can. Bob writes the request in its own repo, signed with its
own key. Alice follows bob, and its handler decides whether to act. "Who may
ask for what" is a rule of your app, so it is your record type: put it in the
repo you share with bob, and bob can also read what it may ask for.

## A quiet listener

Some peers only collect: one that follows many public repos and keeps what
matters, for a few readers. It needs no permission to write anywhere. It
reads like anyone else, writes what it found to a repo of its own, with its
own key, and grants each reader that repo.

Have it keep the original record's proof beside each thing it saves: the copy
it follows gives one (`app.mirror(did).prove(collection, rkey)`, in Rust
`app.mirror(did).await?.prove(..)`). Then its readers can check who wrote the
original. Without the proof they have only the listener's word for
it.

## Why there is no smaller grant

A reader checks that nothing was left out, by checking each commit against
the repo's Merkle tree. To check a part of a repo it would need a signed tree
of just that part, and a signed tree is what a repo is.
[ADR 0016](decisions/0016-a-grant-is-a-whole-repo.md) has the whole argument.
