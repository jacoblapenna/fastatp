"""Firehose framing and consumer-side verification.

Frames follow the atproto event-stream wire format: each WebSocket binary
message is two concatenated DAG-CBOR items — a header ``{"op": 1, "t":
"#commit" | "#sync" | "#account" | "#identity" | "#info"}`` (or ``{"op":
-1}`` for errors) and a body shaped like ``com.atproto.sync.subscribeRepos``.

``RepoMirror`` is the consumer half: it ingests ``#sync`` events and
``#commit`` events, verifies the commit signature against the producer's
resolved DID document, and verifies every commit two ways: by **operation
inversion** (the sync-v1.1 relay algorithm — the diff's partial MST, ops
applied in reverse, must re-derive ``prevData``) and — because the MST is
deterministic — *inductively*: applying the announced ops to its own key map
must re-derive exactly the commit's ``data`` root.
"""

from __future__ import annotations

import functools
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from fastatp import _core, crypto, dagcbor, datamodel, hooks
from fastatp.cid import CID
from fastatp.crypto import AnyPublicKey, accepted_algorithms
from fastatp.did.document import DIDDocument
from fastatp.did.resolver import DIDResolver, did_key_resolver
from fastatp.exceptions import (
    CommitSignatureInvalid,
    DataModelError,
    DeprecatedKeyRefused,
    DIDNotFound,
    RepoError,
)
from fastatp.repo.car import encode_car as _encode_car
from fastatp.repo.commit import Commit
from fastatp.repo.mst import MST
from fastatp.repo.repo import CommitEvent
from fastatp.repo.store import MemoryBlockStore

# --- frames -------------------------------------------------------------------


def encode_frame(t: str, body: dict[str, Any]) -> bytes:
    return _core.frame_encode(t, body)


def encode_error_frame(error: str, message: str | None = None) -> bytes:
    return _core.frame_encode_error(error, message)


def decode_frame(data: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    """The header and body of an event frame. An error frame (``op`` -1)
    raises :class:`FirehoseErrorFrame`; any other op but 1 is refused, since
    the event-stream spec reserves them and a future op with a
    ``#commit``-shaped ``t`` must not be applied as if it were op 1."""
    return _core.frame_decode(data)


def commit_frame_body(did: str, seq: int, event: CommitEvent) -> dict[str, Any]:
    """A com.atproto.sync.subscribeRepos#commit body for a repo commit.

    ``rebase`` and ``blobs`` are deprecated in the lexicon but still listed
    as required fields there (the reference PDS emits both) — so they stay.
    """
    return _core.frame_commit_body(
        did,
        seq,
        event.commit_cid,
        event.rev,
        event.since,
        event.blocks_car(),
        event.ops,
        event.time,
        event.prev_data,
    )


def sync_frame_body(did: str, seq: int, rev: str, car: bytes, time: str) -> dict[str, Any]:
    """A com.atproto.sync.subscribeRepos#sync body.

    Per the sync spec, ``car`` must contain the commit block ONLY (root =
    commit CID): a #sync asserts current state; consumers re-fetch contents
    via ``getRepo``.
    """
    return _core.frame_sync_body(did, seq, rev, car, time)


def account_frame_body(
    did: str, seq: int, time: str, *, active: bool, status: str | None = None
) -> dict[str, Any]:
    """A com.atproto.sync.subscribeRepos#account body (hosting status).

    Relays ignore #commit/#sync events for accounts they do not know to be
    ``active``, so a host announces activation before commits flow.
    """
    return _core.frame_account_body(did, seq, time, active, status)


def identity_frame_body(
    did: str, seq: int, time: str, *, handle: str | None = None
) -> dict[str, Any]:
    """A com.atproto.sync.subscribeRepos#identity body (identity-cache prod)."""
    return _core.frame_identity_body(did, seq, time, handle)


def verify_commit_inversion(body: dict[str, Any]) -> CID | None:
    """Verify a #commit body by operation inversion — the exact algorithm a
    sync-v1.1 relay runs: parse ``blocks`` as a partial MST rooted at the
    commit's ``data``, apply ``ops`` in reverse, and require the recomputed
    root to equal ``prevData``.

    Returns the recomputed previous root (``None`` for a genesis commit,
    which carries no ``prevData`` and has nothing to invert to). Raises
    :class:`RepoError` when the diff cannot support inversion or the ops are
    inaccurate — a relay's exact reasons to reject the event.
    """
    # a body without these was never a #commit: KeyError, as it always was
    body["blocks"], body["commit"]
    return _core.sync_verify_commit_inversion(body)


# --- consumer -----------------------------------------------------------------


def _store_of(event: _core.SyncEvent) -> MemoryBlockStore:
    store = MemoryBlockStore()
    for cid, block in event.blocks().items():
        store.put(cid, block)
    return store


def _repo_errors(fn: Any) -> Any:
    """Boundary guard: everything a frame handler raises for malformed or
    unverifiable input surfaces as RepoError (DIDNotFound stays itself as the
    documented resolution-miss signal)."""

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return await fn(*args, **kwargs)
        except (DataModelError, ValueError, KeyError, TypeError) as e:
            raise RepoError(f"{fn.__name__}: malformed event data: {e}") from None

    return wrapper


@dataclass(frozen=True)
class FollowStatus:
    """Where a follower is with one producer's repo: the commit it holds.

    It is what a follower can keep between runs. A mirror holds its state
    in memory, so one started again holds nothing, and a signed commit
    stays validly signed for ever: without something kept, the first state
    a new mirror is shown is adopted however old it is. Save ``rev`` and
    ``data`` (two short strings; ``data.encode()`` is the CID as text)
    wherever the application keeps its state, and give them to the next
    mirror as ``newer_than=FollowStatus(rev, CID.decode(text))``: it then
    refuses anything older, from its first event.
    """

    #: The rev of the commit held.
    rev: str
    #: The root of the tree that commit signs (its ``data``). Always a
    #: CID when read. Text given here is read into one, but a type checker
    #: is told the truth about what the field holds, so typed code passes
    #: ``CID.decode(text)``.
    data: CID
    #: The sequence number of the last event taken in, when there was one.
    #: It is not the event that brought the commit above: after a ``#sync``
    #: whose repo has not been fetched yet it is already that event's,
    #: while ``rev`` and ``data`` still name the commit held. A floor is
    #: ``rev`` and ``data`` only.
    seq: int | None = None
    #: How many records are held.
    records: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", CID.decode(self.data))


class RepoMirror:
    """Verified follower of one producer's repo.

    Keeps the current key->CID map, the record blocks, the last commit, and
    the last seen firehose ``seq`` (its resume cursor).
    """

    def __init__(
        self,
        did: str,
        resolver: DIDResolver | None = None,
        *,
        accept_algorithms: Iterable[str] | None = None,
        newer_than: FollowStatus | None = None,
    ) -> None:
        self.did = did
        self.resolver = resolver
        #: Nothing older than this is adopted, from the first event on: a
        #: checkpoint, a ``#sync`` or a ``#commit`` at an older rev, or at
        #: the same rev over another tree, is refused as stale exactly as
        #: one older than the commit held is, and the very state it names
        #: is taken. A new mirror holds nothing to compare with, so give
        #: it the :attr:`status` a mirror of the same producer had when
        #: the application last saved it. Only ``rev`` and ``data`` are read.
        self.newer_than = newer_than
        #: The record-signing algorithms this mirror accepts: what atproto
        #: verifies unless set (:func:`fastatp.crypto.accepted_algorithms`).
        #: A commit signed with any other is refused with
        #: :class:`AlgorithmNotAccepted` (ADR 0009).
        self.accept_algorithms: tuple[str, ...] = accepted_algorithms(accept_algorithms)
        self.store = MemoryBlockStore()
        self.entries: dict[str, CID] = {}
        self.commit: Commit | None = None
        self.seq: int | None = None
        #: set when a #sync announced a state this mirror does not hold; the
        #: owner of the transport should fetch getRepo and call
        #: :meth:`load_checkpoint` (spec: #sync carries the commit only)
        self.resync_target: Commit | None = None
        # asked about a deprecated key that signed a commit; PeerApp sets it
        self._on_deprecated_key: hooks.DeprecatedKeyHandler | None = None
        # the tree under the commit held, built from the records when a
        # proof or an export first asks, and kept while that commit and the
        # very dict of entries it was built from are held
        self._tree: tuple[CID, dict[str, CID], MemoryBlockStore] | None = None

    @property
    def rev(self) -> str | None:
        return self.commit.rev if self.commit else None

    @property
    def status(self) -> FollowStatus | None:
        """Where this mirror is: the commit it holds, for an application to
        save and give a later mirror as ``newer_than``. None before the
        first commit is adopted."""
        if self.commit is None:
            return None
        return FollowStatus(self.commit.rev, self.commit.data, self.seq, len(self.entries))

    async def signing_keys(self) -> list[AnyPublicKey]:
        """Candidate signing keys, re-resolved per verification.

        No local caching: the resolver already caches (WebResolver honors
        ``Cache-Control``), so key rotation propagates instead of being
        pinned to whatever key the mirror saw first. Rotation-listed keys
        are excluded; the ``#atproto``-fragment method is preferred.

        Resolution failures propagate as themselves so callers can retry:
        ``DIDNotFound`` (miss) and ``DIDResolutionTimeout`` (transient) —
        deliberately NOT wrapped as RepoError, which signals a bad event.
        """
        from fastatp.did.document import signing_key_candidates
        from fastatp.exceptions import CryptoError, DIDDocumentInvalid

        try:
            if self.did.startswith("did:key:"):
                doc: DIDDocument | None = await did_key_resolver(self.did)
            elif self.resolver is not None:
                doc = await self.resolver(self.did)
            else:
                raise DIDNotFound(f"no resolver configured to resolve {self.did}")
            if doc is None:
                raise DIDNotFound(f"no document for {self.did}")
            return signing_key_candidates(doc, self.accept_algorithms)
        except (DIDDocumentInvalid, CryptoError) as e:
            # mirror contract: RepoError for verification problems,
            # DIDNotFound only for a resolution miss
            raise RepoError(f"{self.did}: unusable DID document: {e}") from None

    async def _verify_commit(self, commit: Commit) -> None:
        if commit.did != self.did:
            raise CommitSignatureInvalid(f"commit is for {commit.did}, expected {self.did}")
        for key in await self.signing_keys():
            if commit.verify(key):
                await self._key_proved(key)
                return
        raise CommitSignatureInvalid(f"{self.did}: commit signature does not verify")

    async def _key_proved(self, key: AnyPublicKey) -> None:
        """A commit verified under ``key``. If its type is deprecated, say so
        and let the owner of this mirror refuse it (ADR 0006)."""
        algorithm = crypto.algorithm_of(key)
        successor = crypto._successor(algorithm)
        if successor is None:
            return
        seen = hooks.DeprecatedKey("commit", self.did, algorithm, successor)
        hooks.report_deprecated_key(seen)
        if not await hooks.ask_deprecated_key(self._on_deprecated_key, seen):
            raise DeprecatedKeyRefused(
                f"{self.did}: commit is signed with a {algorithm} key, which this "
                "peer's on_deprecated_key handler refuses"
            )

    async def handle_frame(self, data: bytes) -> list[dict[str, Any]]:
        """Dispatch one wire frame; returns new record JSONs for #commit."""
        header, body = decode_frame(data)
        t = header.get("t")
        if t == "#sync":
            await self.apply_sync(body)
            return []
        if t == "#commit":
            return await self.apply_commit(body)
        return []  # #info and future event types are non-fatal

    @_repo_errors
    async def apply_sync(self, body: dict[str, Any]) -> None:
        """Handle a #sync: verify the asserted commit; adopt or flag resync.

        Per the sync spec the ``blocks`` CAR carries the commit block only.
        If the asserted state matches what this mirror already holds, it is a
        confirmation. Otherwise :attr:`resync_target` is set and the caller
        must fetch the full repo (``getRepo``) and pass it to
        :meth:`load_checkpoint`. A CAR that happens to carry the full state
        (FastATP's pre-Gate-14 checkpoint shape) is loaded directly.

        A CAR whose tree has a block that is there and malformed raises
        :class:`RepoError` and changes nothing: the commit's signer vouched
        for those bytes, so fetching the repo would return them again.

        A ``#sync`` at an older rev than this mirror holds, or at the same
        rev over another tree, raises :class:`StaleEvent` and changes
        nothing: an old one sent again is still validly signed, and would
        bring back deleted records. So does one older than a state an
        earlier ``#sync`` named and this mirror has yet to fetch. The very
        state held, sent again, is taken and changes nothing.
        """
        event = _core.sync_open_sync(body)
        commit = Commit.from_dag_cbor(event.commit_block)
        await self._verify_commit(commit)
        event.advances("#sync", *self._floor())
        outcome, entries = event.apply_sync(
            self.commit.rev if self.commit else None,
            self.commit.data if self.commit else None,
        )
        if isinstance(body.get("seq"), int):
            self.seq = body["seq"]
        if outcome == "confirmed":
            self.commit = commit  # state confirmed (possibly re-signed)
            self.resync_target = None
            return
        if outcome == "resync":
            # commit-only (or otherwise partial) #sync: a block of the tree
            # was not sent, so the state must be re-fetched
            self.resync_target = commit
            return
        assert entries is not None  # "loaded" comes with the entries
        self.entries = entries
        self.store = _store_of(event)
        self.commit = commit
        self.resync_target = None

    def _pending_floor(self) -> tuple[str, CID] | None:
        """The later of the two states a mirror can be held to without
        holding them: the one a ``#sync`` named and this mirror has yet to
        fetch, and the one its builder said nothing may be older than."""
        target, given = self.resync_target, self.newer_than
        found = [(state.rev, state.data) for state in (target, given) if state is not None]
        return max(found, key=lambda state: state[0]) if found else None

    def _floor(self) -> tuple[str | None, CID | None]:
        """The rev and tree root nothing adopted may be older than: the
        state held, the one a ``#sync`` named and this mirror has yet to
        fetch, or the one its builder gave, whichever is latest. A state
        between two of them is newer than what is held and still an old
        one: adopting it would end the fetch short of where the producer
        said it is, or go back past where the builder last saw it."""
        held, pending = self.commit, self._pending_floor()
        if pending is not None and (held is None or pending[0] > held.rev):
            return pending
        return (held.rev, held.data) if held else (None, None)

    async def load_checkpoint(self, car: bytes) -> None:
        """Adopt a full current-state CAR (a ``getRepo`` body) as local state.

        A CAR at a rev older than the commit held, or than the state a
        ``#sync`` named for fetching, or at the same rev over another tree,
        raises :class:`StaleCheckpoint` and changes nothing.
        To follow a producer from an older state, start a new mirror.
        """
        event = _core.sync_open_checkpoint(car)
        commit = Commit.from_dag_cbor(event.commit_block)
        await self._verify_commit(commit)
        event.advances("checkpoint", *self._floor())
        self.entries = event.load()
        self.store = _store_of(event)
        self.commit = commit
        self.resync_target = None

    @_repo_errors
    async def apply_commit(self, body: dict[str, Any]) -> list[dict[str, Any]]:
        """Verify and apply one commit event; returns created/updated records."""
        event = _core.sync_open_commit(body)
        commit = Commit.from_dag_cbor(event.commit_block)
        await self._verify_commit(commit)
        # while a state a #sync named is still to be fetched, a commit from
        # before it is an old one too, though it builds on what is held: it
        # could bring a record the named state no longer has
        # and so is one from before the state the builder said nothing may
        # be older than
        pending = self._pending_floor()
        if pending is not None:
            event.advances("#commit", *pending)
        # the core checks the event against what this mirror holds, by
        # induction (the announced ops rebuild the signed root) and by
        # inversion (the event's own blocks lead back to prevData), and
        # answers with what to change
        changes, found, new_blocks = event.apply_commit(
            self.entries,
            self.commit.rev if self.commit else None,
            self.commit.data if self.commit else None,
        )
        new_records = [
            {"path": path, "action": action, "cid": cid, "record": datamodel.to_json(record)}
            for path, action, cid, record in found
        ]
        new_entries = dict(self.entries)
        for path, cid in changes:
            if cid is None:
                del new_entries[path]
            else:
                new_entries[path] = cid

        # state (including the block store) mutates only after the event
        # fully verified — a failed commit must not leave blocks behind
        for cid, block in new_blocks.items():
            self.store.put(cid, block)
        self.entries = new_entries
        self.commit = commit
        # a commit that reaches the state being fetched, or passes it,
        # leaves nothing to fetch
        if self.resync_target is not None and self.resync_target.rev <= commit.rev:
            self.resync_target = None
        # prune superseded/deleted record blocks so the mirror's store
        # tracks current records, mirroring the producer's own GC. This
        # deliberately also drops checkpoint commit/MST blocks: the mirror's
        # store serves get_record() only — entries + self.commit carry the
        # verified state, and proofs are the producer's job (Repo.prove)
        live = set(new_entries.values())
        for cid in list(self.store.cids()):  # snapshot: we mutate while iterating
            if cid not in live:
                self.store.delete(cid)
        if isinstance(body.get("seq"), int):
            self.seq = body["seq"]
        return new_records

    def export_car(self) -> bytes | None:
        """What this mirror holds, as a CAR: the producer's signed commit,
        the tree under it and every record, the shape a ``getRepo`` route
        answers with. None before a commit is held.

        It is how a follower keeps what it verified without asking the
        producer again: save it where you choose, and after a restart hand
        it to :meth:`load_checkpoint` of a new mirror, or to a frozen repo's
        ``import_car``. Either checks the signature again. The tree is built
        anew from the records held, which gives the very tree the commit
        signed.

        The CAR holds the repo, not the follow. Save :attr:`status` (rev,
        data and seq) beside it: give it to the new mirror's ``newer_than=``,
        so nothing older than what was kept is adopted, and set its ``seq``,
        so the stream picks up where it was.

        A mirror whose records do not build the tree its commit signed, or
        that lacks a record's block, raises :class:`RepoError` rather than
        writing a CAR no one would take.
        """
        if self.commit is None:
            return None
        tree = self._tree_store()
        blocks: dict[CID, bytes] = {self.commit.cid(): self.commit.to_dag_cbor()}
        for cid in tree.cids():
            node = tree.get(cid)
            if node is not None:
                blocks[cid] = node
        for cid in set(self.entries.values()):
            block = self.store.get(cid)
            if block is None:
                raise RepoError(f"the block of a record {self.did} holds is missing: {cid}")
            blocks[cid] = block
        return _encode_car([self.commit.cid()], blocks)

    def prove(self, collection: str, rkey: str) -> bytes:
        """A standalone proof of the record at ``collection/rkey`` as this
        mirror holds it: the same CAR ``Repo.prove`` cuts, the producer's
        signed commit, the tree path down to the record and the record.
        Anyone holding it can check it with the producer's public key and
        nothing else (``Peer.verify()``).

        It is how a follower keeps the mail it was shown: what it verified
        once, cut into a piece that outlives the record's deletion at the
        source. RepoError when no record is at the path.
        """
        key = f"{collection}/{rkey}"
        record_cid = self.entries.get(key)
        record = self.store.get(record_cid) if record_cid is not None else None
        if self.commit is None or record_cid is None or record is None:
            raise RepoError(f"no record at {key}")
        tree = self._tree_store()
        return self._proof(tree, MST(tree).prove_path(self.commit.data, key), {record_cid: record})

    def prove_absent(self, collection: str, rkey: str) -> bytes:
        """A standalone proof that the producer's repo, at the commit this
        mirror holds, has no record at ``collection/rkey``: the same CAR
        ``Repo.prove_absent`` cuts (``Peer.verify_absent()``). RepoError
        when a record is at the path, or when no commit is held yet.
        """
        key = f"{collection}/{rkey}"
        if key in self.entries:
            raise RepoError(f"record already exists at {key}")
        if self.commit is None:
            raise RepoError(f"nothing of {self.did} is held yet")
        tree = self._tree_store()
        return self._proof(tree, MST(tree).prove_absent(self.commit.data, key), {})

    def prove_newest(self, collection: str, limit: int, *, before: str | None = None) -> bytes:
        """A standalone proof of the newest ``limit`` records of
        ``collection`` as this mirror holds them: the same CAR
        ``Repo.prove_newest`` cuts (``Peer.verify_newest()``). RepoError when
        no commit is held yet.
        """
        if self.commit is None:
            raise RepoError(f"nothing of {self.did} is held yet")
        tree = self._tree_store()
        newest, _more, nodes = MST(tree).newest(self.commit.data, collection, limit, before)
        records: dict[CID, bytes] = {}
        for _rkey, cid in newest:
            block = self.store.get(cid)
            if block is None:
                raise RepoError(f"the block of a record {self.did} holds is missing: {cid}")
            records[cid] = block
        return self._proof(tree, nodes, records)

    def _proof(self, tree: MemoryBlockStore, path: list[CID], records: dict[CID, bytes]) -> bytes:
        assert self.commit is not None
        blocks: dict[CID, bytes] = {self.commit.cid(): self.commit.to_dag_cbor()}
        for cid in path:
            node = tree.get(cid)
            if node is None:
                raise RepoError(f"block {cid} missing from the tree")
            blocks[cid] = node
        blocks.update(records)
        return _encode_car([self.commit.cid()], blocks)

    def _tree_store(self) -> MemoryBlockStore:
        """The tree under the commit held, built from the records held the
        first time it is asked for at this commit."""
        assert self.commit is not None
        # every change the mirror takes puts a new dict in place, so the one
        # the tree came from tells a tree that still fits from a stale one,
        # whoever replaced it
        if (
            self._tree is not None
            and self._tree[0] == self.commit.data
            and self._tree[1] is self.entries
        ):
            return self._tree[2]
        root, nodes = _core.mst_build(self.entries)
        if root != self.commit.data:
            # only a bug could bring it about: every change held was checked
            # against the commit that came with it
            raise RepoError(f"the records held for {self.did} are not the tree its commit signed")
        tree = MemoryBlockStore()
        for cid, node in nodes:
            tree.put(cid, node)
        self._tree = (root, self.entries, tree)
        return tree

    def list_records(self, collection: str) -> list[tuple[str, CID]]:
        """The keys and CIDs of the records held in ``collection``, in key
        order, as ``Repo.list_records`` gives a repo's own. With it a mirror
        is a repo to a delegation walk or ``live_capabilities``."""
        prefix = collection + "/"
        return sorted(
            (key[len(prefix) :], cid) for key, cid in self.entries.items() if key.startswith(prefix)
        )

    def get_record(self, collection: str, rkey: str) -> dict[str, Any] | None:
        cid = self.entries.get(f"{collection}/{rkey}")
        if cid is None:
            return None
        block = self.store.get(cid)
        if block is None:
            return None
        return datamodel.to_json(dagcbor.decode(block))
