# Hosted sovereign peers — the end-to-end example

This is `docs/HOSTED-PEERS.md` running: an "average user" app where **no
secret ever crosses the wire, and there is no login wall** — composed
entirely from shipped primitives. Everything here is *example edge code*;
the substrate ships mechanisms, never policy (PHILOSOPHY.md).

This is the hosted shape: the user keeps a pen (and, on paper, the
rotation root that recovers the identity if every device is lost), and a
host serves the repo the user signed.
[`docs/TOPOLOGIES.md`](../../docs/TOPOLOGIES.md) says when to pick which
shape.

## Pieces

- **`builder.py`** — what the app builder runs:
  - a neutral **shelf** (`DIDServer` + shelf intake) hosting
    twin-only DID documents and continuity chains,
  - a **`PeerServer`** with the **browser gate** installed, so a browser's
    pen is named by a signed knock and never a login,
  - a **`RepoIntake`** on that server, the library's route for pushed
    repos (`POST /push-car?did=`, a whole pen-signed repo as a CAR). The
    library checks every push: signed by the key the shelved chain head
    names *now* (or the key a `did:key` is), for the right DID, and newer
    than what is held, so a replay never rolls a repo back. It hosts a
    repo on its first accepted push, **gated with owner pull** (the pen that writes
    it, read from the chain head on every knock, and the identity itself,
    through a delegation record, read it back with no capability record;
    everyone else needs one), and announces every landed push on the
    firehose. The host can drop or delay, never forge: it holds no pen,
    so it cannot sign a commit, and a reader that checks each commit
    against the key the identity's chain names (a FastATP follower does,
    and so does `Repo.read_car(car, key)`) catches anything else it
    serves. A reader that skips the check has chosen to trust the host.
  - the builder's **rule**, the one piece of logic it writes: this host
    keeps repos for its own shelf's identities and for the devices those
    identities delegate to, and refuses anything else, so it is nobody's
    free storage.
- **`client.mjs`** — the browser side, driven under Node 22 using the exact
  wasm bundle the wheel ships (`fastatp/browser/static/`, built by
  `scripts/build-wasm.sh`; Node has the same WebCrypto and fetch a browser
  has).

Run it yourself:

```bash
python examples/hosted_peer/builder.py           # shelf :8100, peers :8101
node examples/hosted_peer/client.mjs http://127.0.0.1:8101 http://127.0.0.1:8100 /tmp/hosted-demo
cat /tmp/hosted-demo/report.json
```

(Or run the whole thing as a test: `uv run pytest tests/test_hosted_peer_e2e.py`.)

## What the client does, in HOSTED-PEERS.md terms

1. **Connection zero, fully client-side**: the app mints a non-extractable
   WebCrypto P-256 pen with `generate_pen()` and keeps the handle (storing
   it in IndexedDB is "keep me signed in"), then `connection_zero(domain,
   pen)` mints a paper rotation root (shown once, retained by nothing), a
   twin-only genesis whose slug — the identity's *name* — is computed
   locally, and the genesis repo CAR.
2. **One POST to the shelf, one to the host's repo intake** (the genesis
   repo's first push is the sign-up). Shelf rental, not account
   creation: at no instant does the builder hold a secret or sign anything.
3. **Writes happen client-side**, signed by the pen: a content record and a
   **delegation** for each enrolled device (`dev.fastatp.auth.delegation`).
   The pen-signed CAR is pushed; the intake verifies it and moves the
   hosted repo forward. Then
   device 1 **reads its own repo back as its owner**: one knock
   (`sign_challenge(pen, nonce, repo_did)`), no capability record, no
   delegation. The owner is not a subscriber. **Device 2 writes its own
   repo** (`BrowserPeer.create(pen2_did, pen2)`: each device writes its own;
   the identity's repo only names it), pushes it — the intake verifies the
   CAR against the DID itself, since a device repo's DID *is* its pen, the
   builder's rule takes it because the identity's repo delegates to it,
   and it is hosted with owner pull on — and reads it back as its owner.
   Device 1's pen, the identity's main pen, is refused it.
4. **Device 2 syncs** with the same knock plus `iss`: its pen resolves to
   the identity **through the live delegation chain**, and the identity
   reads its own repo — presence IS authorization.
5. **A stranger pen is refused** despite a perfectly valid knock:
   holding a signature is not an identity.
6. **Severance**: device 1 *deletes* the delegation record and pushes.
   Device 2's next connect — fresh, valid knock — is refused.
   **Absence is revocation**: no revocation lists, no token
   expiry, nothing to propagate. If the record isn't there, the pen isn't
   anyone. Replaying the earlier, correctly signed checkpoint is refused
   (its rev is not newer than the hosted head), so a replay can't undo it.
7. **Recovery**: every device is lost. A fresh browser mints a pen that is
   nobody yet. The user types the paper secret; `rotation_did_from_secret`
   checks it on the page against the rotation key shown at signup (the
   chain holds only its hash). `rotate_pen` signs a new chain page naming
   the new pen and hands back the **next** paper secret, because the typed
   one is now spent; the **longer chain** goes to the shelf (an edit or a
   rollback is refused). The new pen then
   **pulls the repo as its owner before it has signed anything**, because
   owner pull reads the chain head; restores it (verifying the head
   against the *old* pen, which signed it); prunes the lost devices'
   delegations; writes; pushes — verified against the *new* head. The old
   pen can neither pull nor push: nobody's owner, and its commits no longer
   verify. Nor could it have shut the owner out before the rotation by
   pushing a checkpoint with a rev far ahead: what is held binds a push
   only while the key that signed it still writes the repo.

## Two kinds of hosted peer

The client here is a browser: its pen is a non-extractable WebCrypto key,
and its repo lives in the page. A **native app** that holds nothing but a
pen (a hardware key, or a key in the phone's keychain) is the same peer
with another pen, and uses the same route: it writes its repo with
`Repo` and its pen, and pushes the whole of it after each change.

```python
storage = SqliteStorage(app_dir / "repo")  # the app keeps its repo between runs
repo = await Repo.create(twin_did, pen, storage=storage)  # Repo.open it next time
await repo.put_record("com.example.hosted.note", "n1", {"text": "from the app"})
httpx.post(f"{host}/push-car", params={"did": twin_did}, content=repo.export_car())
```

The host cannot tell the two apart and has no reason to: each push is
checked against the chain, never against what kind of device sent it.

## The enrollment ceremony, honestly simulated

Every "device" here is a WebCrypto pen minted in the same Node process with
`generate_pen()`; only device 2 goes on to create its own repo, because the
knock needs none — it is about the repo being asked for. On real hardware the ceremony is
two devices exchanging exactly the two strings this example exchanges: the
new device shows its `pen_did` (a QR code); an existing device writes the
delegation record naming it. Public key one way, record presence the other
— nothing else moves. Recovery is likewise simulated by minting a new pen
and feeding it the paper secret from phase 1, which the client keeps in
memory (and writes to `report.json` so the test can grep every wire body
for it). A real app shows the secret once and keeps no copy; on real
hardware it comes back from the drawer.

## Honest limits of the example

- The builder keeps its shelf in a dict and its hosted repos in memory. A
  production host persists both: give `RepoIntake` a `state_dir`, where
  it keeps each repo in a SQLite directory of its own (one storage serves
  one repo), and after a restart `restore` each repo it hosted; a replay
  is refused across the restart either way.
- The rule takes every shelved identity. Who may sign up at all (a rate
  limit, a size cap, payment) is the builder's own edge policy, written
  into the shelf's `shelf_accept` and the intake's rule, never substrate.
