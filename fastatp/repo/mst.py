"""Merkle Search Tree (MST), the repository's key/value structure.

The MST is fully deterministic in its key set: a key's layer is the number of
leading zero bits in sha256(key) counted in 2-bit chunks (fanout 4), entries
live at exactly their layer, subtree pointers always descend exactly one
layer (structural nodes with no entries fill multi-layer gaps), and node maps
are canonical DAG-CBOR. FastATP exploits that determinism: mutations rebuild
the tree from the (sorted) key set instead of splicing — correct by
construction, verified against the interop root CIDs.

Node data: ``{"e": [entry...], "l": CID|null}``; entry:
``{"k": suffix-bytes, "p": shared-prefix-len, "t": right-subtree CID|null,
"v": value CID}``.

The tree itself is FastATP's Rust core. The blocks stay in the Python
:class:`~fastatp.repo.store.BlockStore`: this module fetches the ones a
question needs and hands them to the core, and stores the nodes a build
makes.
"""

from __future__ import annotations

from typing import Any

from fastatp import _core
from fastatp.cid import CID
from fastatp.repo.store import BlockStore


def validate_mst_key(key: str) -> str:
    """Return ``key`` if it is ``collection/rkey`` in the allowed characters
    and length; raise ``ValueError`` otherwise.

    This is the rule a tree is read by, the one the reference implementation
    reads with. A path a record is written at is held to the stricter
    :func:`validate_record_path`.
    """
    _core.mst_validate_key(key)
    return key


def validate_record_path(key: str) -> str:
    """Return ``key`` if a record may be written at it; raise ``ValueError``
    otherwise.

    The repository spec's rule for a path: a collection NSID, a ``/``, and a
    record key of at most 512 characters that is not ``.`` or ``..``.
    """
    _core.mst_validate_record_path(key)
    return key


def key_height(key: str) -> int:
    """Layer for a key: leading zero bits of sha256(key), in 2-bit chunks."""
    return _core.mst_key_height(key)


def common_prefix_len(left: str, right: str) -> int:
    """How many leading characters two keys share."""
    return _core.mst_common_prefix_len(left, right)


class MST:
    """Canonical MST builder/reader over a block store."""

    def __init__(self, store: BlockStore) -> None:
        self.store = store

    def _ask(self, question: str, root: CID, *args: Any, whole: bool = False) -> Any:
        """Put a question about the tree at ``root`` to the core.

        The core answers from the blocks it is handed and names the ones it
        still needs, so the store is read here and nowhere else. A question
        that reads the ``whole`` tree has it fetched a layer at a time first;
        one that follows a path is handed blocks as it reaches them.
        """
        blocks = _core.MstBlocks()
        wanted = [root]
        while True:
            while wanted:
                found = [blocks.add(cid, self.store.get(cid)) for cid in wanted]
                wanted = [link for links in found for link in links] if whole else []
            wanted, answer = getattr(blocks, question)(root, *args)
            if not wanted:
                return answer

    def _store(self, built: tuple[CID, list[tuple[CID, bytes]]]) -> CID:
        root, nodes = built
        for cid, data in nodes:
            self.store.put(cid, data)
        return root

    # --- building ----------------------------------------------------------

    def build(self, entries: dict[str, CID]) -> CID:
        """Store the canonical tree for a key->CID map; return the root CID."""
        return self._store(_core.mst_build(entries))

    # --- reading -----------------------------------------------------------

    def load(self, root: CID) -> dict[str, CID]:
        """Read the full key->CID map reachable from a root."""
        entries: dict[str, CID] = self._ask("load", root, whole=True)
        return entries

    def get(self, root: CID, key: str) -> CID | None:
        """Point lookup without materializing the whole map."""
        found: CID | None = self._ask("get", root, key)
        return found

    def node_cids(self, root: CID) -> set[CID]:
        """All MST node CIDs reachable from a root (not record values)."""
        cids: set[CID] = self._ask("node_cids", root, whole=True)
        return cids

    def prove_path(self, root: CID, key: str) -> list[CID]:
        """Node CIDs along the lookup path for a present key (a record proof).

        Together with the signed commit and the record block, these nodes let
        a verifier re-derive the record's membership in the signed root.
        """
        path: list[CID] = self._ask("prove_path", root, key)
        return path

    def prove_absent(self, root: CID, key: str) -> list[CID]:
        """Node CIDs along the lookup path for an absent key (a proof of
        absence): down to the node where the key would sit, which holds
        neither it nor a link it could be under. RepoError when the tree
        holds the key.
        """
        path: list[CID] = self._ask("prove_absent", root, key)
        return path

    def newest(
        self, root: CID, collection: str, limit: int, before: str | None = None
    ) -> tuple[list[tuple[str, CID]], bool, list[CID]]:
        """The last ``limit`` records of ``collection`` in key order, the
        last first, or with ``before`` the last that sort before that record
        key: ``(records, more, nodes)``. ``records`` are ``(rkey, CID)``,
        ``more`` is whether the collection holds one before those, and
        ``nodes`` are the tree nodes read to say so, which prove it.
        """
        found: tuple[list[tuple[str, CID]], bool, list[CID]] = self._ask(
            "newest", root, collection, limit, before
        )
        return found

    # --- covering proofs (repository spec: "Repository Diffs") --------------

    def covering_proof(self, root: CID, key: str) -> set[CID]:
        """Node CIDs needed to invert an operation on ``key`` (repository spec:
        the diff must include "any additional MST nodes needed to support
        operation inversion", i.e. nodes referencing paths directly adjacent
        to those mutated). Computed on the tree the ops produced — the union
        of the key's own lookup path and the paths to its left and right
        neighbor leaves; a faithful port of the reference implementation's
        ``MST.getCoveringProof``."""
        cids: set[CID] = self._ask("covering_proof", root, key)
        return cids

    def load_partial(self, root: CID) -> dict[str, CID]:
        """Like load(), but skips subtrees whose blocks are absent.

        Used to read the entries witnessed by a proof slice: only keys whose
        path nodes are all present appear in the result.
        """
        entries: dict[str, CID] = self._ask("load_partial", root, whole=True)
        return entries

    # --- operation inversion (sync spec: "Reliable Repository Synchronization")

    def flatten_frontier(self, root: CID) -> list[tuple[Any, ...]]:
        """The partial tree's reading frontier, in key order: every leaf whose
        node block is present as ``("leaf", key, value_cid)``, every pointer
        into an absent block as ``("sub", cid, layer)`` (``layer`` may be
        ``None`` when undeterminable). The root block must be present."""
        elements: list[tuple[Any, ...]] = self._ask("flatten_frontier", root, whole=True)
        return elements

    def build_frontier(self, elements: list[tuple[Any, ...]]) -> CID:
        """Recompute the canonical root over a frontier without entering opaque
        subtrees. The inverse of :meth:`flatten_frontier` — and, after a
        frontier has been edited, the root the edited tree MUST hash to.
        Raises when an opaque subtree makes the shape ambiguous (i.e. the
        frontier's blocks were insufficient for the edit)."""
        return self._store(_core.mst_build_frontier(elements))

    def invert_changes(self, root: CID, changes: list[tuple[Any, ...]]) -> CID:
        """Recompute the PREVIOUS root by applying ``changes`` in reverse to the
        partial tree at ``root`` (the sync spec's "operation inversion").

        ``changes`` are forward ops: ``(action, key, cid, prev_cid)`` where
        ``cid`` is the new record CID (``None`` for deletes) and ``prev_cid``
        the pre-op CID (``None`` for creates). Order-independent — each key
        may appear at most once per commit. Raises :class:`RepoError` when the
        blocks at hand cannot support the inversion, which is exactly a
        relay's reason to reject the diff."""
        previous: CID = self._ask("invert_changes", root, list(changes), whole=True)
        return previous
