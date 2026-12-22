# hygiene — key custody, backup, rotation, and recovery

The operational companion to [`bluesky_peer`](../bluesky_peer/README.md): what
lives on disk, which bytes are secret, what to put in a password manager, what
to back up (and how, without corrupting a live SQLite file), and the two very
different roads back when something is lost.

Nothing here is Bluesky-specific — this is the custody story for any FastATP
`did:web` identity.

## The two pens

| Pen | File | Lives | Lost ⇒ |
| --- | --- | --- | --- |
| **Signing pen** | `state/signing.key` | on the box, `0600` | rotate to a new one (routine) |
| **Rotation pen** | *nowhere on the box* | password manager / cold | **recovery path 1 is gone forever** |

The signing pen is everyday authority: it signs every record and commit. The
rotation pen is *recovery* authority: it is the only key that can append a
page to the continuity chain, i.e. the only key that can say "same identity,
new signing key". It is printed exactly once at mint
(`bootstrap_identity.py`) and never persisted unless you loudly opt in with
`persist_rotation_key=True` — don't. A box compromise must not also be a
rotation-authority compromise.

The rotation pen is a post-quantum ML-DSA-87 seed, and it is **single-use**
(ADR 0004). Until it signs, the chain publishes only the *hash* of its
public key, so nobody, with a quantum computer or without, can work back to
it from what is served. Rotating spends it: the page it signs reveals its
public key (never the seed), and that page commits to
the hash of the *next* pen, which `rotate.py` mints and prints once. After
every rotation the password-manager entry holds a new pen; the old one is
dead, and the chain refuses it.

## What is in `state/`

| File | Secret? | What it is | Changes |
| --- | --- | --- | --- |
| `signing.key` | **yes** | the signing pen (raw scalar, `0600`) | only on rotation |
| `rotation.key` | **yes** | only exists if you opted in — it shouldn't | deleted by a rotation (spent) |
| `identity.json` | no | DID + curve metadata; **the "I exist" marker** | never |
| `chain.json` | no | the rotation-signed DID-document chain | only on rotation |
| `repo_head` | no | current commit CID | **every commit** |
| `blocks.sqlite` | no | records + MST + commits (SQLite, WAL) | every commit |
| `blobs.sqlite` | no | blob bytes (SQLite, WAL) | every blob |

Two files people forget, and why they matter:

- **`identity.json`** is the first thing `Identity.bootstrap()` checks. If it
  is missing, bootstrap does not fail — it silently **mints a brand-new
  identity** (new keys, new genesis, new twin) under your same domain. An
  incomplete restore therefore looks like a hostile key swap to everyone
  verifying continuity. `restore.py` refuses to proceed without it.
- **`repo_head`** points at a commit that must exist in `blocks.sqlite` and
  verify under `signing.key`. The three are one consistent unit; never back
  them up at different instants.

## Custody plan

**Password manager (cold, tiny, ~never changes):**

- the **rotation pen** — its own entry, printed once at mint, and replaced
  by the next pen `rotate.py` prints at every rotation;
- `signing.key` (optional but recommended — survives losing the box between
  backups; re-copy it after any rotation);
- `identity.json` and `chain.json` fit in a note field and cost nothing.

**Ordinary backups (rsync/NAS/whatever — the hot set):**

- `blocks.sqlite` + `blobs.sqlite` + `repo_head`, snapshotted **together**
  (`backup.py` below).

If a backup archive contains `signing.key`, encrypt the archive (`age`,
`gpg`); a plaintext copy on a NAS or in a private repo *is* the leaked-pen
scenario.

**The two assets beyond the state directory's own files:** the **domain registration** (for `did:web` the
domain *is* the identity — no backup recovers a lapsed domain) and the
**identity documents** (`did.json`, `atproto-did`, `chain.json`: the peer
serves them from its state, and an export for a static host is serving, not
archival; the state directory is their source). `chain.json` is
public and only changes on rotation, so a periodic `curl` of your own
published copy is a fine independent mirror — daily is plenty.

## Backing up live SQLite (the WAL caveat)

Both stores open with `PRAGMA journal_mode=WAL`: recent writes live in
`-wal`/`-shm` sidecar files until checkpointed. A plain `cp`/`rsync` of the
`.sqlite` file from under a running peer copies a **stale or torn** database.

`backup.py` uses SQLite's online backup API, which folds the WAL in and emits
one consistent file per database. That fixes per-file torn copies — but
cross-file consistency (`repo_head` ↔ `blocks.sqlite`, and the store
garbage-collects blocks unreachable from the current root on every commit)
still requires that **nothing is writing during the snapshot**. Same
single-writer discipline as `post.py`: stop the peer, snapshot, restart.

## The two recovery paths

**Path 1 — rotation (the designed path).** You still hold the rotation pen.
`rotate.py` checks it against the hash the chain lists, prints the next pen,
appends a page signed by the one you typed, swaps the signing key, and
re-signs the repo head. Same DID, same twin, same record CIDs —
every strong ref anyone holds to your posts still matches. Continuity
verifiers see a legitimate, pre-authorized event, not an anomaly. This works
even if the whole box burned down: `chain.json` was public (CDN, backups) and
`rotate()` needs only the chain plus the cold pen; content comes back from
the hot-set backup.

**Path 2 — re-genesis (the honest fallback).** Rotation pen gone. Re-run
`bootstrap_identity.py` against an empty state dir: new keys, new genesis,
new twin — nothing cryptographically links old to new. Plain `did:web`
resolution (relays, the AppView) is stateless and accepts the new key
silently; FastATP continuity peers see exactly what it is — an unauthorized
key swap under a durable name — and fail closed on the old twin. Your
*content* is still recoverable: records are content-addressed and signatures
live only in the top commit, so restoring the backed-up records and
re-signing under the new pen brings every byte back with identical record
CIDs. What does not come back is continuity: the identity is visibly new.

The difference between the two paths is one cold key. Guard it accordingly.

## Never serve `state/`, never commit `state/`

- **git:** the repo `.gitignore` ignores `examples/**/state/` and
  `examples/**/static/`. If you build your own deployment, ignore your state
  dir before first mint — `signing.key` in git history is a leak you can't
  fully retract.
- **web:** the peer exposes the repo only through the `com.atproto.sync.*`
  XRPC routes; the raw files must never sit behind a static-file route. Web
  frameworks serve only allowlisted directories — SvelteKit serves `static/`,
  Next.js and CRA serve `public/`, nginx/Caddy serve their configured root —
  so the rule that covers all of them: keep `state/` **outside the web
  root**, ideally outside the served project entirely (e.g.
  `/var/lib/fastatp/state`, mode `0700`). Do not nest it under `static/`,
  `public/`, `dist/`, or a server document root. Note the irony hazard: this
  example's `--out ./static` directory is *meant* to be published; `state/`
  sits one typo away. Keep them far apart.

## The scripts

All three are standalone; run them from this directory with the peer
**stopped** (single writer).

```bash
# consistent snapshot of state/ -> a fresh directory
python backup.py --state ../bluesky_peer/state --dest /backups/alice-2026-07-19
python backup.py --state ../bluesky_peer/state --dest ... --exclude-secrets

# restore a snapshot into a (new) state dir; refuses incomplete backups
python restore.py --backup /backups/alice-2026-07-19 --state ../bluesky_peer/state

# path 1: new signing pen, same identity; prompts for the cold rotation pen
# (domain and curve come from the state dir itself — nothing to retype wrong)
python rotate.py --state ../bluesky_peer/state
# or, when a static host serves the documents: --out needs --pds, the same
# URL of the peer that the published document names
python rotate.py --state ../bluesky_peer/state \
    --pds https://YOUR-TUNNEL-HOSTNAME --out ../bluesky_peer/static
```

After `rotate.py`: replace the rotation pen in your password manager with
the next one it printed (the pen you typed is spent), restart the peer (it
serves the new documents; the old `did.json` and `chain.json` are stale the
moment rotation succeeds), republish `--out` if a static host serves them,
and update the password-manager copy of `signing.key` if you keep one.
