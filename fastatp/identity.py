"""Identity bootstrap: create-once / load-forever, and the durability contract.

An additive layer over the low-level ``Peer(did=, signing_key=)`` — it does not
change it. ``Identity.bootstrap(...)`` is the "how do I stand up a durable peer"
entry point that enforces the durability contract:

- **No ``domain=`` → an ephemeral ``did:key`` peer.** The name IS the key, so no
  durability is required or meaningful. A ``state_dir`` is *optional* here (it
  makes the same ``did:key`` survive restarts, useful but never required).
- **``domain=`` → durable state is REQUIRED.** A domain is a promise of
  continuity — a name others re-resolve and pin against — so ephemeral keys
  under it are the self-inflicted "new occupant looks like rotation" event.
  Without a ``state_dir`` (and without ``ephemeral_ok=True`` for tests) bootstrap
  **fails loudly**; it never silently mints a genesis under a durable name.

Where the repo lives is one decision. ``storage=`` takes the builder's own
database (anything with ``blocks``, ``heads`` and ``blobs``, see
:mod:`fastatp.repo.storage`); without it a ``state_dir`` means the built-in
sqlite there, and neither means memory. The identity's small files (the
document chain, the pen when it is a software key, ``identity.json``) always
live in the ``state_dir``; the repo, its head and its firehose seq live in the
storage.

The signing pen may live in hardware. ``bootstrap(..., signer=)`` and
``adopt_web(domain, signer, ...)`` take any :class:`fastatp.Signer` (a TPM, an
HSM, a secure element) in place of a key: nothing is minted, no key bytes are
written, and the ``state_dir`` records only the pen's public key. Loading such
an identity needs the signer again (the app re-opens its handle each boot),
and a signer whose public key is not the recorded one is refused. ``rotate``
takes a key or a signer the same way.

The rotation key is **external by default** and **post-quantum**
(``ROTATION_ALGORITHM``, ADR 0004). Only its hash goes into the genesis
``nextRotationKeyHashes``; the private half is returned to the operator once
(``Identity.rotation_private_key``) and never written to the ``state_dir``
unless ``persist_rotation_key=True`` (a loud, explicit opt-in). Or pass
``next_rotation_keys=[...]`` (did:keys, or their hashes) minted fully off-box so
the secret never touches the serving machine at all. A rotation key signs one
page and is spent: ``rotate`` takes the next key's did:key or hash.
"""

from __future__ import annotations

import json
import os
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastatp.cid import CID
from fastatp.crypto import (
    ATPROTO_SIGNING_ALGORITHMS,
    ROTATION_ALGORITHM,
    SIGNING_ALGORITHM,
    AnyPrivateKey,
    Signer,
    _algorithm_name,
    algorithm_of,
    as_signer,
    decode_did_key,
    encode_did_key,
    encode_multikey,
    generate_key,
    generate_keypair,
    load_key,
    private_key_bytes,
    sign_with,
)
from fastatp.did.continuity import (
    ContinuityChain,
    build_did_document,
    build_pretty,
    check_rotation_key_hash,
    rotation_key_hash,
)
from fastatp.did.document import DIDDocument, Service
from fastatp.exceptions import CryptoError, DIDDocumentInvalid, FastATPError, IdentityError
from fastatp.repo.head import Head, HeadStore
from fastatp.repo.repo import Repo
from fastatp.repo.storage import BLOCKS_FILE, MemoryStorage, SqliteStorage, Storage
from fastatp.repo.store import BlockStore
from fastatp.tid import TidClock

if TYPE_CHECKING:
    from fastatp.peer import Peer
    from fastatp.server.peer_server import PeerServer

_META = "identity.json"
_SIGNING_KEY = "signing.key"
# identity.json files written before the curve was recorded were all k256.
# This is history, not a default: it never follows SIGNING_ALGORITHM.
_UNRECORDED_CURVE = "k256"
_ROTATION_KEY = "rotation.key"
_CHAIN = "chain.json"
_HEAD = "repo_head"  # pre-0.3 head file, folded into the head store on first load


def _mint_pen(algorithm: str | None) -> AnyPrivateKey:
    """A new pen of the algorithm asked for, or of the default, which is
    atproto's and is read where it is named."""
    return generate_key(algorithm) if algorithm is not None else generate_keypair()


def _rotation_hashes(keys: list[str]) -> list[str]:
    """Next-rotation-key entries as the hashes a chain page lists. Each entry
    is a rotation key's ``did:key`` (hashed here) or that hash itself, made
    off the box so the key never reaches it. Anything else is refused, and so
    is a ``did:key`` of an algorithm that can't sign a chain page: an ECDSA
    key has no signature context, so a chain committed only to one could
    never rotate. A bare hash can't be checked; mint its key with
    ``generate_key(ROTATION_ALGORITHM)``."""
    hashes = []
    for entry in keys:
        if not entry.startswith("did:key:"):
            try:
                check_rotation_key_hash(entry)
            except DIDDocumentInvalid as e:
                raise IdentityError(f"next rotation key: {e}; give a did:key or its hash") from None
            hashes.append(entry)
            continue
        try:
            key = decode_did_key(entry)
        except CryptoError as e:
            raise IdentityError(f"bad rotation key {entry[:40]}...: {e}") from None
        if algorithm_of(key) != ROTATION_ALGORITHM:
            raise IdentityError(
                f"next rotation key {entry[:40]}... is {algorithm_of(key)}; a rotation key "
                f"must be {ROTATION_ALGORITHM} (mint it with generate_key(ROTATION_ALGORITHM))"
            )
        hashes.append(rotation_key_hash(key))
    return hashes


def _software_key(pen: AnyPrivateKey | Signer) -> AnyPrivateKey | None:
    """The private key when the pen is one; None when it is a signer whose
    bytes this process never sees."""
    return pen if isinstance(pen, AnyPrivateKey) else None


def _write_pen(sdir: Path, pen: AnyPrivateKey | Signer, meta: dict[str, Any]) -> None:
    """Persist the pen the only way it can be: a software key as bytes, a
    hardware pen as its public key alone (the app brings the signer back on
    the next load). ``meta`` is updated in place and written."""
    key = _software_key(pen)
    meta["pen"] = "software" if key is not None else "external"
    public = as_signer(pen).public_key
    meta["public_key"] = encode_multikey(public)
    # the pen decides the algorithm: a rotation may move to a key of another
    # one, and the bytes in signing.key are read back by this name. The
    # field is named for the day every pen was on a curve
    meta["curve"] = algorithm_of(public)
    if key is not None:
        _write_secret(sdir / _SIGNING_KEY, private_key_bytes(key))
    (sdir / _META).write_text(json.dumps(meta))  # the marker is durable before...
    if key is None:
        (sdir / _SIGNING_KEY).unlink(missing_ok=True)  # ...the old software pen goes


def _meta_from_chain(chain: ContinuityChain) -> dict[str, Any]:
    """What ``identity.json`` said of the identity a verified chain is for.
    The chain's DID is its domain and a slug. The first page also names the
    domain's own DID, unless the identity goes by the chain's DID alone."""
    domain = chain.twin_did.removeprefix("did:web:").rpartition(":")[0]
    return {"kind": "did:web", "did": chain.pretty_did or chain.twin_did, "domain": domain}


def _write_secret(path: Path, raw: bytes) -> None:
    # create the file 0600 ATOMICALLY (os.open mode, not write-then-chmod): the
    # write-then-chmod pattern leaves a private key world-readable under the
    # default umask for the window between creation and chmod.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)  # tighten again in case the file pre-existed looser


async def _finish_resign(did: str, chain: ContinuityChain, repo: Repo) -> None:
    """A rotation or a recovery that wrote its chain page and stopped before
    re-signing the repo head leaves the head signed by the pen the page
    before names: re-sign it under the pen the chain names now. A head
    neither pen signed is left as it is, for its readers to refuse."""
    if len(chain.pages) < 2:
        return
    now = chain.head.get_verification_method().public_key()
    if repo.commit.verify(now):
        return
    before = chain.pages[-2].document.get_verification_method().public_key()
    if repo.commit.verify(before):
        await repo.recommit()
        warnings.warn(
            f"{did}: the repo head was still signed by the pen before the chain's last page "
            "(a rotation or recovery interrupted before re-signing it); re-signed it now",
            stacklevel=3,
        )


def _storage_for(sdir: Path | None, storage: Storage | None) -> Storage:
    """The one storage decision: the builder's own database, else the built-in
    sqlite in the state dir, else memory (an ephemeral peer)."""
    if storage is not None:
        return storage
    return SqliteStorage(sdir) if sdir is not None else MemoryStorage()


async def _fold_legacy_head(sdir: Path, did: str, heads: HeadStore) -> None:
    """A ``repo_head`` file from before 0.3 is read once and folded into the
    head store (its seq starts at 0: followers of that stream resync once,
    never again)."""
    legacy = sdir / _HEAD
    if legacy.exists() and await heads.load(did) is None:
        await heads.swap(did, None, Head(CID.decode(legacy.read_text().strip()), 0))


_NOT_SHELVED = (
    "{did} names its services in its own document (pretty_document); only a shelved "
    "identity, whose document is its chain's head, names them on its chain"
)


@dataclass
class Identity:
    """A bootstrapped identity: its DID, signing key, durable repo, and (for a
    ``did:web`` identity) its self-certifying continuity chain."""

    did: str
    #: what this identity signs with: a SoftwareSigner over ``signing_key``,
    #: or the app's own Signer for a pen in hardware
    signer: Signer
    storage: Storage
    repo: Repo
    #: the software private key, when the pen is one; None for a hardware pen
    signing_key: AnyPrivateKey | None = None
    domain: str | None = None
    chain: ContinuityChain | None = None
    state_dir: Path | None = None
    curve: str = field(default_factory=lambda: SIGNING_ALGORITHM)
    #: the freshly generated rotation PRIVATE key, returned exactly once at mint
    #: (store it cold — the recovery key); None when supplied externally, loaded,
    #: or spent by a rotation
    rotation_private_key: AnyPrivateKey | None = field(default=None, repr=False)
    #: the servers create_server made, told when the repo changes under them
    _served: list[PeerServer] = field(default_factory=list, init=False, repr=False, compare=False)

    @property
    def store(self) -> BlockStore:
        """The repo's block store (``storage.blocks``)."""
        return self.storage.blocks

    # --- peers / servers ------------------------------------------------------

    def peer(
        self,
        *,
        resolver: Any = None,
        authorize: Any = None,
        accept_algorithms: Iterable[str] | None = None,
    ) -> Peer:
        from fastatp.peer import Peer

        return Peer(
            self.did,
            self.signer,
            resolver=resolver,
            authorize=authorize,
            accept_algorithms=accept_algorithms,
        )

    def create_server(
        self,
        *,
        resolver: Any = None,
        accept_algorithms: Iterable[str] | None = None,
        **kwargs: Any,
    ) -> PeerServer:
        """A PeerServer hosting this identity's durable repo. The identity
        keeps it, so a change made through the identity reaches it: after
        :meth:`rotate` it signs with the new pen and announces the
        re-signed head, and a CAR taken in by :meth:`import_repo_car` is
        announced too. ``accept_algorithms`` is its peer's (:class:`fastatp.peer.Peer`), and
        so a :class:`PeerApp`'s built on it. Anything else is the server's:
        ``identity_resolver=TunnelIdentityResolver()`` for one whose gated
        repos are read over WireGuard (with none, they refuse everyone)."""
        from fastatp.server.peer_server import PeerServer

        peer = self.peer(resolver=resolver, accept_algorithms=accept_algorithms)
        server = PeerServer(peer, repo=self.repo, **kwargs)
        self._served.append(server)
        return server

    async def _announce(self) -> None:
        """Tell the servers this identity made of a head that changed
        under them (a rotation's re-signed head, an imported CAR): a
        ``#sync`` frame, so their followers learn it without waiting for
        the next record."""
        for server in self._served:
            await server.emit_sync()

    # --- served documents (for DIDServer / the continuity resolver) -----------

    def pretty_document(
        self,
        *,
        handle: str | None = None,
        pds_endpoint: str | None = None,
        allow_tlds: Iterable[str] = (),
    ) -> DIDDocument:
        """The ``did:web:<domain>`` document: the signing key, and
        ``alsoKnownAs`` naming the twin. ``handle`` claims a handle too, as
        ``at://<handle>``: half of one, since the domain must also point at
        this DID (a DNS TXT record or ``/.well-known/atproto-did``).
        ``pds_endpoint`` names where the repo is served. ``allow_tlds`` allows
        a handle under ``internal``, ``alt`` or ``local``, for a private
        network: atproto refuses such a handle, so never announce this
        document to a public relay."""
        if self.domain is None or self.chain is None:
            raise IdentityError("a did:key identity has no did:web pretty document")
        if self.did != f"did:web:{self.domain}":
            raise IdentityError(
                f"{self.did} is the identity's only DID: there is no did:web:<domain> "
                "document beside it. Its document is the head of its chain "
                "(twin_document), served by its shelf"
            )
        return build_pretty(
            self.domain,
            self.signer.public_key,
            self.chain.twin_did,
            handle=handle,
            pds_endpoint=pds_endpoint,
            allow_tlds=allow_tlds,
        )

    def twin_document(self) -> DIDDocument:
        if self.chain is None:
            raise IdentityError("a did:key identity has no continuity twin")
        return self.chain.head

    async def shelve_to(self, shelf: str, *, timeout: float = 10.0) -> None:
        """Send this identity's chain to the shelf at ``shelf``, the origin of
        the host that serves its documents (``ContinuityChain.shelve_to``).
        Call it again after :meth:`rotate`: a rotation reaches the shelf as
        the longer chain, and ``rotate`` does not send it."""
        if self.chain is None:
            raise IdentityError("a did:key identity has no continuity chain to shelve")
        await self.chain.shelve_to(shelf, timeout=timeout)

    # --- rotation -------------------------------------------------------------

    async def rotate(
        self,
        new_signing_key: AnyPrivateKey | Signer,
        rotation_private_key: AnyPrivateKey,
        *,
        next_rotation_keys: list[str],
    ) -> None:
        """Turn the page: sign a new document (naming the new signing key) with
        the cold rotation key, append it to the chain, switch the serving key,
        and re-sign the repo head under the new key.

        The rotation key is spent by this (ADR 0004): it can never sign again.
        ``next_rotation_keys`` names the keys that may sign the next page, as
        ``did:key`` strings or as their :func:`rotation_key_hash`. Mint and
        store the next cold key *before* rotating
        (``generate_key(ROTATION_ALGORITHM)``), so a crash can never leave an
        identity no key can rotate. Every check runs before anything changes.
        ``new_signing_key`` may be a :class:`Signer`: an identity can rotate
        onto a hardware pen, or off one.

        Rotating sends nothing. Where a shelf serves this identity's chain,
        send it the longer one afterwards (:meth:`shelve_to`): until then
        the shelf serves the old key."""
        if self.chain is None or self.domain is None:
            raise IdentityError(
                "only a did:web identity rotates; a did:key's name IS its key "
                "(a lost did:key is a new did:key, i.e. a new identity)"
            )
        new_signer = as_signer(new_signing_key)
        # prove the new pen before anything changes: a hardware pen that is
        # unavailable, or signs with a key other than the one it reports,
        # fails here, with the chain, the state_dir and the head untouched
        await sign_with(new_signer, b"fastatp: rotation probe")
        if not next_rotation_keys:
            raise IdentityError("rotate() needs at least one next rotation key")
        new_doc = build_did_document(
            did=self.chain.twin_did,
            signing_key=new_signer.public_key,
            also_known_as=list(self.chain.head.also_known_as),
            next_rotation_key_hashes=_rotation_hashes(next_rotation_keys),
            extra_services=list(self.chain.head.service),  # a rotation keeps them
        )
        self.chain.append(new_doc, rotation_private_key)  # raises on a wrong or spent key
        # persist the identity state (extended chain, then the new pen) BEFORE
        # re-signing the repo head, so a crash mid-rotation always reloads a
        # consistent identity. The chain goes first and the pen's marker last:
        # a crash between them leaves a chain whose head names a pen the box
        # does not hold, which ``_load`` recognises and either completes (the
        # pen is handed in) or rolls back (the page is dropped). The repo head
        # loads by content address either way.
        if self.state_dir is not None:
            (self.state_dir / _CHAIN).write_text(json.dumps(self.chain.to_json()))
            meta = json.loads((self.state_dir / _META).read_text())
            _write_pen(self.state_dir, new_signing_key, meta)
            if (self.state_dir / _ROTATION_KEY).exists():
                # the persisted rotation key just signed: it is spent, and the
                # next one never came through here to replace it
                (self.state_dir / _ROTATION_KEY).unlink()
                warnings.warn(
                    "the persisted rotation key was spent by this rotation and removed "
                    "from the state_dir; the next one is wherever you minted it",
                    stacklevel=2,
                )
        self.rotation_private_key = None
        self.signing_key = _software_key(new_signing_key)
        self.signer = new_signer
        self.curve = algorithm_of(new_signer.public_key)
        self.repo.signer = new_signer
        await self.repo.recommit()  # re-sign the head under the new key (persists new head)
        await self._announce()

    def name_services(
        self,
        services: list[Service],
        rotation_private_key: AnyPrivateKey,
        *,
        next_rotation_keys: list[str],
    ) -> None:
        """Name the services of a shelved identity: add a page to its chain
        that keeps the pen and carries ``services`` in place of any the head
        named. An empty list names none.

        The page is signed by ``rotation_private_key``, which is spent by it,
        and ``next_rotation_keys`` names the keys that may sign the page
        after, as in :meth:`rotate`. The services are part of the document
        from then on: a rotation or a recovery carries them to its own page.
        Serve the longer chain (send it to the shelf) for followers to see
        them. Every check runs before anything changes."""
        if self.chain is None or self.domain is None:
            raise IdentityError("only a did:web identity has a chain to name services on")
        if self.did != self.chain.twin_did:
            raise IdentityError(_NOT_SHELVED.format(did=self.did))
        if not next_rotation_keys:
            raise IdentityError("name_services() needs at least one next rotation key")
        page = build_did_document(
            did=self.chain.twin_did,
            signing_key=self.signer.public_key,
            also_known_as=list(self.chain.head.also_known_as),
            next_rotation_key_hashes=_rotation_hashes(next_rotation_keys),
            extra_services=list(services),
        )
        self.chain.append(page, rotation_private_key)  # raises on a wrong or spent key
        if self.state_dir is not None:
            (self.state_dir / _CHAIN).write_text(json.dumps(self.chain.to_json()))
            persisted = self.state_dir / _ROTATION_KEY
            if persisted.exists() and persisted.read_bytes() == private_key_bytes(
                rotation_private_key
            ):
                # the persisted rotation key is the one that just signed
                persisted.unlink()
        self.rotation_private_key = None

    # --- repo migration ---------------------------------------------------------

    async def import_repo_car(self, data: bytes, *, verify: bool = True) -> None:
        """Bring an existing repo's full CAR into this identity (checkpoint load).

        With ``verify=True`` (default) the CAR's head commit must verify
        against THIS identity's signing key — the adopt-your-did:web story:
        same key, so the existing commit chain is already valid and nothing
        needs re-signing. Persists the new head so a reload resumes from it.
        """
        # the import writes its blocks, then swaps the head in the head store
        # (durable before anything is collected), then garbage-collects
        await self.repo.import_car(data, verify_key=self.signer.public_key if verify else None)
        await self._announce()

    # --- bootstrap ------------------------------------------------------------

    @classmethod
    async def adopt_web(
        cls,
        domain: str,
        signing_key: AnyPrivateKey | Signer,
        state_dir: str | Path,
        *,
        next_rotation_keys: list[str] | None = None,
        persist_rotation_key: bool = False,
        storage: Storage | None = None,
    ) -> Identity:
        """Adopt an EXISTING did:web into FastATP: same DID, same signing key.

        The one difference from a fresh mint: the signing key is imported,
        not generated (a :class:`Signer` for a pen already in hardware; it is
        then needed again on every load). Everything else is identical — a fresh continuity
        chain genesis binds the domain to the *current* key, a fresh rotation
        key is returned once (or ``next_rotation_keys`` supplied off-box),
        and an empty-genesis repo is created (see ``import_repo_car`` to
        bring an existing repo across).

        Because the key is unchanged, vanilla did:web resolvers observe
        nothing: old records keep verifying, the served document merely gains
        the twin alias. Be honest about the boundary: the chain certifies
        custody FROM ADOPTION FORWARD — it cannot retroactively attest
        pre-adoption history, and whoever holds this key at adoption time is
        who the chain binds. Adopt with a key you still exclusively control.

        The curve is inferred from the supplied key. Refuses to clobber a
        ``state_dir`` that already holds an identity — adoption is a one-time
        migration; use ``bootstrap()`` to load thereafter.
        """
        sdir = Path(state_dir)
        if (sdir / _META).exists():
            raise IdentityError(
                f"state_dir {sdir} already holds an identity — refusing to clobber. "
                "Adoption is a one-time migration; use Identity.bootstrap() to load it."
            )
        sdir.mkdir(parents=True, exist_ok=True)
        return await cls._mint_did_web(
            domain,
            sdir,
            next_rotation_keys,
            persist_rotation_key,
            algorithm_of(as_signer(signing_key).public_key),
            signing_key=signing_key,
            storage=storage,
        )

    @classmethod
    async def bootstrap(
        cls,
        *,
        domain: str | None = None,
        state_dir: str | Path | None = None,
        ephemeral_ok: bool = False,
        next_rotation_keys: list[str] | None = None,
        persist_rotation_key: bool = False,
        curve: str | None = None,
        signer: Signer | None = None,
        storage: Storage | None = None,
        algorithm: str | None = None,
        shelved: bool = False,
        services: list[Service] | None = None,
    ) -> Identity:
        """Stand up a durable peer: mint on the first call, load on every
        later one. ``signer`` puts the pen in hardware: it is used in place of
        a minted key, nothing secret is written, and it must be passed again
        on every load (its public key is checked against the recorded one).
        ``storage`` puts the repo in the builder's own database and must be
        passed again on every load too; without it the repo lives in the
        ``state_dir``'s sqlite.

        ``algorithm`` chooses the algorithm of a minted pen among those the
        library implements (ADR 0009): a curve, which ``curve`` also sets, or
        :data:`fastatp.crypto.POST_QUANTUM_SIGNING_ALGORITHM`. The default
        is what atproto verifies. A post-quantum pen signs a repo atproto
        does not read, and that only peers which chose to accept its
        algorithm will; it needs a ``domain``, because its ``did:key`` is
        longer than a DID may be. A pen that is given decides its own.

        ``shelved`` mints the identity under its slug alone: its DID is
        ``did:web:<domain>:<slug>``, the name a shelf at ``domain`` serves it
        by, and there is no ``did:web:<domain>`` beside it. This is the
        identity of a peer whose domain is someone else's: a device in a
        fleet, a user of an app. The slug is a hash of the chain's first
        page, so the DID is self-certifying and ``ContinuityResolver``
        checks its document against its chain. The state directory,
        ``rotate`` and ``recover`` are the same. Like ``domain``, it decides
        what is minted and is ignored on a load.

        ``services`` names a shelved identity's services as it is minted:
        where its repo is served (a ``Service`` with id ``#atproto_pds``), a
        WireGuard key, anything a peer must find from the DID alone. The
        first page of the chain cannot carry them: the slug in the DID is
        that page's hash, fixed before the identity knows where it will be
        served. So the mint writes two pages: the first is the DID, and the
        second, signed at once by the first rotation key, names the
        services. That key is spent by it, and ``rotation_private_key`` on
        the result is the second, which signs the page after. This needs the
        rotation key to be minted here: with ``next_rotation_keys``, mint
        without services and call :meth:`name_services` with your own
        key."""
        sdir = Path(state_dir) if state_dir is not None else None
        if algorithm is not None:
            if curve is not None and _algorithm_name(curve) != _algorithm_name(algorithm):
                raise IdentityError(
                    f"curve={curve!r} and algorithm={algorithm!r} disagree; pass one of them"
                )
            curve = algorithm

        if domain is None:
            if not (sdir is not None and (sdir / _META).exists()):
                # only a mint is refused: a load ignores them, as it does the domain
                if shelved:
                    raise IdentityError("a shelved identity needs a domain")
                if services is not None:
                    raise IdentityError(
                        "services are named on the chain of a shelved identity: a did:key "
                        "has no document to name them in. Pass a domain and shelved=True"
                    )
            return await cls._bootstrap_did_key(sdir, curve, signer, storage)

        if sdir is None:
            if not ephemeral_ok:
                raise IdentityError(
                    f"domain={domain!r} promises continuity, which requires a durable "
                    "state_dir (keys + genesis + chain). Refusing to mint an ephemeral "
                    "genesis under a durable name — that is the 'new occupant looks like "
                    "rotation' event this gate prevents. Pass a state_dir, or "
                    "ephemeral_ok=True for tests only."
                )
            return await cls._mint_did_web(
                domain,
                None,
                next_rotation_keys,
                persist_rotation_key,
                curve,
                signing_key=signer,
                storage=storage,
                shelved=shelved,
                services=services,
            )

        if (sdir / _META).exists():
            return await cls._load(sdir, signer, storage)
        sdir.mkdir(parents=True, exist_ok=True)
        return await cls._mint_did_web(
            domain,
            sdir,
            next_rotation_keys,
            persist_rotation_key,
            curve,
            signing_key=signer,
            storage=storage,
            shelved=shelved,
            services=services,
        )

    @classmethod
    async def load(
        cls,
        *,
        state_dir: str | Path,
        signer: Signer | None = None,
        storage: Storage | None = None,
    ) -> Identity:
        """Open the identity already in ``state_dir``, and never mint one.

        :meth:`bootstrap` mints when the directory holds no identity (no
        ``identity.json``), so a command pointed at the wrong one (a typo,
        an unmounted volume, a container without its volume) would stand up
        a new identity. A peer that must already exist opens itself with
        this instead: a directory that holds no identity, or does not
        exist, raises :class:`IdentityError` and is left as it was, and one
        that cannot be read raises the ``OSError`` that says why.
        ``signer`` and ``storage`` are used as :meth:`bootstrap` uses them
        when it loads."""
        sdir = Path(state_dir)
        try:
            (sdir / _META).stat()
            held = True
        except (FileNotFoundError, NotADirectoryError):
            held = False
        if not held:
            raise IdentityError(
                f"state_dir {sdir} holds no identity; refusing to mint one. Check the path "
                "(a typo, an unmounted volume), or bootstrap() to mint a new identity on "
                "purpose."
            )
        return await cls._load(sdir, signer, storage)

    @classmethod
    async def recover(
        cls,
        *,
        state_dir: str | Path,
        rotation_private_key: AnyPrivateKey,
        next_rotation_keys: list[str],
        signer: Signer | None = None,
        algorithm: str | None = None,
        storage: Storage | None = None,
        empty_repo_ok: bool = False,
    ) -> Identity:
        """Recover the identity in ``state_dir`` onto a new pen, with its
        rotation key, when the old pen is gone: a TPM that bricked, a
        machine that died, a ``signing.key`` that was not copied.

        ``state_dir`` holds the identity's state (none of it the pen), brought
        to the new machine: ``chain.json`` and the repo (its SQLite file, or
        ``storage`` holding it). ``identity.json`` is read when it is there,
        and made again from the chain when it is not. The chain is public: a
        copy comes from wherever the identity's documents were served, if it is
        from after the last rotation. The old pen is never needed and never
        read. The new pen is ``signer`` (a hardware pen), or one minted here
        (of ``algorithm``, else the default); a page naming it is added to the
        chain, signed by ``rotation_private_key`` (the key kept off the
        machine), and the repo head is re-signed under it. Followers accept the
        recovery as they accept any rotation, from the chain. The rotation key
        is spent, and ``next_rotation_keys`` names the keys that may sign the
        page after this one, as in :meth:`rotate`.

        The rotation key is enough when every copy of the repo is lost:
        with ``empty_repo_ok``, a repo that was not brought begins again,
        empty, under the same DID. Its records are gone. Without it a
        missing repo is refused, so a file left behind is not taken for a
        lost one. A repo that was brought is recovered either way. Blobs
        that were brought are kept, as they may be the only copy left:
        :meth:`Repo.gc_blobs` deletes those no record names.

        The repo's firehose seq is moved well past the copy's
        (:meth:`Repo.restart_seq`), so a follower that saw more than the
        copy holds is not refused.

        Every check runs before anything is written. A ``did:key`` cannot be
        recovered (its name is its key); a wrong or spent rotation key, a
        directory with no chain or no repo, and a repo whose blocks the old
        pen did not sign are refused, with the state directory as it was.
        The new pen is written before the chain page, so a recovery
        interrupted between the two leaves the old chain, and recovering
        again finishes it; one interrupted after the chain page and before
        the head was re-signed is finished by the next :meth:`load`."""
        sdir = Path(state_dir)
        chain: ContinuityChain | None = None
        try:
            meta = json.loads((sdir / _META).read_text())
        except (FileNotFoundError, NotADirectoryError):
            try:
                chain = ContinuityChain.from_json(json.loads((sdir / _CHAIN).read_text()))
            except (FileNotFoundError, NotADirectoryError):
                raise IdentityError(
                    f"state_dir {sdir} holds no identity to recover: bring its chain.json and repo"
                ) from None
            chain.verify()
            meta = _meta_from_chain(chain)
        if meta.get("kind") != "did:web":
            raise IdentityError(
                "only a did:web identity is recovered; a did:key's name IS its key "
                "(a lost did:key is a new did:key, i.e. a new identity)"
            )
        did = meta["did"]
        if not next_rotation_keys:
            raise IdentityError("recover() needs at least one next rotation key")
        if chain is None:
            try:
                chain = ContinuityChain.from_json(json.loads((sdir / _CHAIN).read_text()))
            except FileNotFoundError:
                raise IdentityError(
                    f"state_dir {sdir} holds no chain.json to recover: bring it with the repo"
                ) from None
            chain.verify()  # fail closed on a corrupt or tampered chain
        # the pen whose signature the brought repo must carry: the chain's
        # head before this recovery adds a page
        old_pen = chain.head.get_verification_method().public_key()
        if storage is None and not empty_repo_ok and not (sdir / BLOCKS_FILE).exists():
            # checked before the store is opened, which would create it
            raise IdentityError(
                f"state_dir {sdir} holds no repo to recover: bring blocks.sqlite (and "
                "blobs.sqlite, with their -wal files), or pass the storage that holds it. If "
                "no copy of it is left, empty_repo_ok=True begins an empty one"
            )
        pen: AnyPrivateKey | Signer = signer if signer is not None else _mint_pen(algorithm)
        new_signer = as_signer(pen)
        # a hardware pen that is unavailable fails here, with nothing written
        await sign_with(new_signer, b"fastatp: rotation probe")
        new_doc = build_did_document(
            did=chain.twin_did,
            signing_key=new_signer.public_key,
            also_known_as=list(chain.head.also_known_as),
            next_rotation_key_hashes=_rotation_hashes(next_rotation_keys),
            extra_services=list(chain.head.service),  # a recovery keeps them
        )
        chain.append(new_doc, rotation_private_key)  # raises on a wrong or spent key
        kept = _storage_for(sdir, storage)
        await _fold_legacy_head(sdir, did, kept.heads)
        # the repo is opened before anything is written: one that was not
        # brought is refused with the state directory as it was
        if empty_repo_ok and await kept.heads.load(did) is None:
            repo = await Repo.create(did, new_signer, storage=kept)
        else:
            repo = await Repo.open(did, new_signer, storage=kept)
        # an empty repo is what a recovery interrupted after beginning one
        # left, signed by a pen that was never kept: nothing in it to endorse
        # but its rev, which every later one must pass, so not a future one
        begun = empty_repo_ok and repo.record_count() == 0 and repo.rev <= TidClock().now()
        if not begun:
            # the whole repo, every block, must be what the old pen signed:
            # re-signing a head endorses everything under it
            try:
                await Repo(did, None).import_car(repo.export_car(), verify_key=old_pen)
            except FastATPError as exc:
                raise IdentityError(
                    f"the repo brought to recover {did} does not verify under the pen its chain "
                    f"names: {exc}; nothing was written"
                ) from exc

        # before the chain page, which cannot be added twice: a recovery
        # interrupted here is run again
        await repo.restart_seq()
        # the new pen first, then the page that names it: a crash between
        # them leaves the old chain, which this can recover again; a crash
        # after the page and before the head is re-signed is finished by
        # the next load
        _write_pen(sdir, pen, meta)
        (sdir / _CHAIN).write_text(json.dumps(chain.to_json()))
        persisted = sdir / _ROTATION_KEY
        spent = private_key_bytes(rotation_private_key)
        if persisted.exists() and persisted.read_bytes() == spent:
            # the persisted rotation key is the one that just signed
            persisted.unlink()
            warnings.warn(
                "the persisted rotation key was spent by this recovery and removed "
                "from the state_dir; the next one is wherever you minted it",
                stacklevel=2,
            )
        await repo.recommit()  # re-sign the head under the new pen
        return cls(
            did=did,
            signer=new_signer,
            storage=kept,
            repo=repo,
            signing_key=_software_key(pen),
            domain=meta.get("domain"),
            chain=chain,
            state_dir=sdir,
            curve=algorithm_of(new_signer.public_key),
        )

    # --- bootstrap internals --------------------------------------------------

    @classmethod
    async def _bootstrap_did_key(
        cls, sdir: Path | None, curve: str | None, signer: Signer | None, storage: Storage | None
    ) -> Identity:
        if sdir is not None and (sdir / _META).exists():
            return await cls._load(sdir, signer, storage)
        pen: AnyPrivateKey | Signer = signer if signer is not None else _mint_pen(curve)
        signing = as_signer(pen)
        curve = algorithm_of(signing.public_key)
        if curve not in ATPROTO_SIGNING_ALGORITHMS:
            raise IdentityError(
                f"a {curve} pen needs a did:web identity: a did:key of its public key is "
                "longer than a DID may be. Pass domain=."
            )
        did = encode_did_key(signing.public_key)
        kept = _storage_for(sdir, storage)
        if sdir is None:
            # no state_dir means no marker file: the storage itself says
            # whether this pen's repo exists already (a hardware pen on a
            # durable storage boots this way every time)
            if await kept.heads.load(did) is not None:
                repo = await Repo.open(did, signing, storage=kept)
            else:
                repo = await Repo.create(did, signing, storage=kept)
            return cls(
                did=did,
                signer=signing,
                storage=kept,
                repo=repo,
                signing_key=_software_key(pen),
                curve=curve,
            )
        sdir.mkdir(parents=True, exist_ok=True)
        repo = await Repo.create(did, signing, storage=kept)
        _write_pen(sdir, pen, {"kind": "did:key", "did": did, "domain": None, "curve": curve})
        return cls(
            did=did,
            signer=signing,
            storage=kept,
            repo=repo,
            signing_key=_software_key(pen),
            state_dir=sdir,
            curve=curve,
        )

    @classmethod
    async def _mint_did_web(
        cls,
        domain: str,
        sdir: Path | None,
        next_rotation_keys: list[str] | None,
        persist_rotation_key: bool,
        curve: str | None,
        *,
        signing_key: AnyPrivateKey | Signer | None = None,  # imported or hardware; else minted
        storage: Storage | None = None,
        shelved: bool = False,
        services: list[Service] | None = None,
    ) -> Identity:
        pen: AnyPrivateKey | Signer = signing_key if signing_key is not None else _mint_pen(curve)
        signing = as_signer(pen)
        curve = algorithm_of(signing.public_key)  # the pen decides, whatever curve= said
        rotation_private: AnyPrivateKey | None = None
        if next_rotation_keys is not None:
            if not next_rotation_keys:
                raise IdentityError("next_rotation_keys needs at least one key")
            hashes = _rotation_hashes(next_rotation_keys)  # minted off-box; secret never here
        else:
            rotation_private = generate_key(ROTATION_ALGORITHM)
            hashes = [rotation_key_hash(rotation_private.public_key())]

        chain = ContinuityChain.create(domain, signing.public_key, hashes, bind_pretty=not shelved)
        if services is not None:
            if not shelved:
                raise IdentityError(_NOT_SHELVED.format(did=f"did:web:{domain}"))
            if rotation_private is None:
                raise IdentityError(
                    "naming services at the mint needs the rotation key minted here: mint "
                    "without services, then call name_services() with your own key"
                )
            # the first rotation key signs the page that names them, and the
            # one handed back is the key after it
            second = generate_key(ROTATION_ALGORITHM)
            page = build_did_document(
                did=chain.twin_did,
                signing_key=signing.public_key,
                next_rotation_key_hashes=[rotation_key_hash(second.public_key())],
                extra_services=list(services),
            )
            chain.append(page, rotation_private)
            rotation_private = second
        did = chain.twin_did if shelved else f"did:web:{domain}"

        kept = _storage_for(sdir, storage)
        if sdir is None:  # ephemeral_ok test mode: mint in memory, persist nothing
            repo = await Repo.create(did, signing, storage=kept)
            return cls(
                did=did,
                signer=signing,
                storage=kept,
                repo=repo,
                signing_key=_software_key(pen),
                domain=domain,
                chain=chain,
                curve=curve,
                rotation_private_key=rotation_private,
            )

        repo = await Repo.create(did, signing, storage=kept)
        (sdir / _CHAIN).write_text(json.dumps(chain.to_json()))
        if persist_rotation_key and rotation_private is not None:
            warnings.warn(
                "persist_rotation_key=True writes the rotation PRIVATE key (the recovery "
                "pen) onto the serving box. The durability model recommends holding "
                "it colder than the box; a box compromise is now also a rotation-authority "
                "compromise. Prefer the returned rotation_private_key or next_rotation_keys=.",
                stacklevel=2,
            )
            _write_secret(sdir / _ROTATION_KEY, private_key_bytes(rotation_private))
        # identity.json last: it is what bootstrap() treats as "an identity
        # lives here", so nothing is loadable until everything is written
        _write_pen(sdir, pen, {"kind": "did:web", "did": did, "domain": domain, "curve": curve})
        return cls(
            did=did,
            signer=signing,
            storage=kept,
            repo=repo,
            signing_key=_software_key(pen),
            domain=domain,
            chain=chain,
            state_dir=sdir,
            curve=curve,
            rotation_private_key=rotation_private,
        )

    @classmethod
    async def _load(
        cls, sdir: Path, signer: Signer | None = None, storage: Storage | None = None
    ) -> Identity:
        meta = json.loads((sdir / _META).read_text())
        curve = meta.get("curve", _UNRECORDED_CURVE)
        did = meta["did"]
        recorded = meta.get("public_key")
        chain = None
        if meta.get("kind") == "did:web":
            chain = ContinuityChain.from_json(json.loads((sdir / _CHAIN).read_text()))
            chain.verify()  # fail closed on a corrupt/tampered persisted chain
        head_key = (
            encode_multikey(chain.head.get_verification_method().public_key())
            if chain is not None
            else None
        )

        signing: Signer
        signing_key: AnyPrivateKey | None
        if meta.get("pen") == "external":
            if signer is None:
                raise IdentityError(
                    f"{did}'s pen is in hardware (recorded public key {recorded}); its "
                    "state_dir holds no key. Pass signer= with the pen's Signer to load it."
                )
            if encode_multikey(signer.public_key) != recorded:
                raise IdentityError(
                    f"the signer passed for {did} is not its pen: it holds "
                    f"{encode_multikey(signer.public_key)}, the identity recorded {recorded}"
                )
            # a rotation onto hardware writes the marker before unlinking the
            # old software key; a crash between the two leaves that key here
            (sdir / _SIGNING_KEY).unlink(missing_ok=True)
            signing, signing_key = signer, None
        elif (
            signer is not None
            and head_key is not None
            and head_key == encode_multikey(signer.public_key)
        ):
            # a rotation onto this hardware pen was interrupted after the chain
            # named it and before the pen was recorded: the pen is in hand, so
            # finish the rotation now
            _write_pen(sdir, signer, meta)
            signing, signing_key = signer, None
        else:
            if signer is not None:
                raise IdentityError(
                    f"{did}'s pen is a software key in its state_dir; signer= does not "
                    "apply. To move the pen into hardware, rotate() onto the signer."
                )
            raw = (sdir / _SIGNING_KEY).read_bytes()
            signing_key = load_key(raw, curve)
            signing = as_signer(signing_key)
            if chain is not None and head_key != encode_multikey(signing.public_key):
                # a rotation onto a key of another curve writes the key, then
                # its curve; a crash between the two leaves bytes the recorded
                # curve misreads. The chain's head says which curve they are on
                head_curve = algorithm_of(chain.head.get_verification_method().public_key())
                if head_curve != curve:
                    named = load_key(raw, head_curve)
                    if encode_multikey(as_signer(named).public_key) == head_key:
                        signing_key, signing, curve = named, as_signer(named), head_curve
                        _write_pen(sdir, signing_key, meta)  # finish the record
                        # that rotation spent the rotation key, and stopped
                        # before removing a persisted one
                        (sdir / _ROTATION_KEY).unlink(missing_ok=True)

        if chain is not None and head_key != encode_multikey(signing.public_key):
            # the chain was extended but the pen it names was never persisted:
            # a rotation interrupted between its two writes. The page was never
            # served (the pen that would sign under it was lost with the
            # crash), so drop it and carry on with the pen the box holds.
            pen_key = encode_multikey(signing.public_key)
            previous = (
                encode_multikey(chain.pages[-2].document.get_verification_method().public_key())
                if len(chain.pages) > 1
                else None
            )
            if previous != pen_key:
                raise IdentityError(
                    f"{did}'s state_dir is inconsistent: the chain head names {head_key}, "
                    f"the pen is {pen_key}, and no earlier page names it either"
                )
            chain = ContinuityChain(chain.pages[:-1])
            (sdir / _CHAIN).write_text(json.dumps(chain.to_json()))
            warnings.warn(
                f"{did}: a rotation onto {head_key} was interrupted before that pen was "
                f"persisted; its chain page was dropped and the identity continues on "
                f"{pen_key}. Rotate again.",
                stacklevel=2,
            )

        if chain is None and algorithm_of(signing.public_key) not in ATPROTO_SIGNING_ALGORITHMS:
            # no mint writes such a state: a did:key of this pen is longer
            # than a DID may be
            raise IdentityError(
                f"{did}'s state_dir holds a {algorithm_of(signing.public_key)} pen, which "
                "needs a did:web identity"
            )
        if chain is None and encode_did_key(signing.public_key) != did:
            # a did:key's name is its key: a key file that is not that key
            # (damaged, or replaced) would sign what the name cannot verify
            raise IdentityError(
                f"{did}'s state_dir is inconsistent: the pen it holds is "
                f"{encode_multikey(signing.public_key)}, which is not the key the DID names"
            )

        kept = _storage_for(sdir, storage)
        await _fold_legacy_head(sdir, did, kept.heads)
        repo = await Repo.open(did, signing, storage=kept)
        if chain is not None:
            await _finish_resign(did, chain, repo)
        return cls(
            did=did,
            signer=signing,
            storage=kept,
            repo=repo,
            signing_key=signing_key,
            domain=meta.get("domain"),
            chain=chain,
            state_dir=sdir,
            curve=curve,
        )
