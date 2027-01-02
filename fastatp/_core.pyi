"""FastATP's Rust core, as the Python package sees it.

A private module: import from the public modules (``fastatp.cid`` and the
rest), which serve these names under the ones they have always had.
"""

from collections.abc import Iterable, Mapping, Sequence
from os import PathLike
from typing import Any, NoReturn, final

__version__: str

@final
class CID:
    """An immutable CIDv1."""

    def __new__(cls, raw: bytes | bytearray | memoryview) -> CID: ...
    @staticmethod
    def create(codec: int, data: bytes) -> CID:
        """The CIDv1 of ``data`` under ``codec``, hashed with SHA-256."""

    @staticmethod
    def for_dag_cbor(encoded: bytes) -> CID:
        """The CID of a canonical DAG-CBOR node (hashes ``encoded``)."""

    @staticmethod
    def for_raw(data: bytes) -> CID:
        """The CID of a raw blob (hashes ``data``)."""

    @staticmethod
    def decode(value: str | bytes | bytearray | memoryview | CID) -> CID:
        """A CID from its string form, its bytes, or a CID (returned as it is)."""

    @property
    def version(self) -> int: ...
    @property
    def codec(self) -> int: ...
    @property
    def multihash(self) -> bytes: ...
    def encode(self) -> str:
        """Base32 multibase string form (``b`` prefix)."""

    def __bytes__(self) -> bytes: ...
    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

def base32_encode(data: bytes) -> str:
    """RFC 4648 base32, lowercase, no padding."""

def dagcbor_encode(obj: Any) -> bytes:
    """Encode a data-model tree to canonical DAG-CBOR bytes."""

def dagcbor_decode(data: bytes | bytearray | memoryview) -> Any:
    """Strictly decode canonical DAG-CBOR bytes into a data-model tree."""

def dagcbor_decode_first(data: bytes | bytearray | memoryview) -> tuple[Any, int]:
    """Decode one DAG-CBOR item; returns it and how many bytes it took."""

def car_encode(roots: Sequence[CID], blocks: Mapping[CID, bytes | bytearray | memoryview]) -> bytes:
    """Encode a CARv1: header roots, then the blocks in the order given."""

def car_decode(data: bytes | bytearray | memoryview) -> tuple[list[CID], dict[CID, bytes]]:
    """Decode a CARv1 into (roots, blocks). Block CIDs are verified."""

def read_varint(data: bytes | bytearray | memoryview, offset: int) -> tuple[int, int]:
    """Read an unsigned LEB128 varint; returns (value, new offset)."""

def crypto_sign(
    algorithm: str, secret: bytes, message: bytes | bytearray | memoryview, context: bytes
) -> bytes:
    """Sign with the private key these 32 bytes are (an ECDSA scalar or an
    ML-DSA seed). ECDSA gives a compact low-S signature."""

def crypto_verify(
    algorithm: str,
    public: bytes,
    message: bytes | bytearray | memoryview,
    signature: bytes | bytearray | memoryview,
    context: bytes,
) -> bool:
    """Whether the signature is this public key's over the message, under
    the context. An ECDSA signature must be compact (64-byte R||S) and
    low-S, and has no context: a non-empty one makes it False."""

def crypto_normalize_signature(curve: str, signature: bytes | bytearray | memoryview) -> bytes:
    """A DER or raw r||s signature as compact low-S 64-byte R||S."""

def crypto_deprecated_successor(algorithm: str) -> str | None:
    """The algorithm that replaces ``algorithm``, if it is on its way out;
    None for one that is not, and for a name that is no algorithm."""

def crypto_commit_context(algorithm: str) -> bytes:
    """The context a commit signature of ``algorithm`` is made and verified
    under: none for ECDSA."""

def crypto_accepted_algorithms(names: list[str] | None = None) -> list[str]:
    """The record-signing algorithms a peer accepts, by canonical name: the
    ones given, or what atproto verifies when none are."""

def crypto_post_quantum_signing_algorithm() -> str:
    """The post-quantum algorithm a builder may choose for a signing key."""

def crypto_encode_multikey(algorithm: str, public: bytes) -> str:
    """The Multikey of a public key given as its algorithm and bytes."""

def crypto_decode_multikey(multikey: str, ecdsa_only: bool) -> tuple[str, bytes]:
    """A Multikey as its algorithm name and public key bytes."""

@final
class TpmKey:
    """A signing key in a TPM: the one at ``device``, or the machine's own."""

    def __init__(self, device: str | PathLike[str] | None, path: str | PathLike[str]) -> None: ...
    def did_key(self) -> str: ...
    def sign(self, message: bytes) -> bytes:
        """The signature as the TPM gives it. Waits for the chip."""

class MstBlocks:
    """The blocks of one tree question, handed over as Python finds them.

    Every question answers ``(needed, result)``. While ``needed`` is not
    empty the result means nothing: hand those blocks over with ``add`` and
    ask again.
    """

    def __init__(self) -> None: ...
    def add(self, cid: CID, data: bytes | bytearray | memoryview | None) -> list[CID]:
        """Hand over a block, or None for one the store does not have.
        Answers with the nodes it points down to that are not yet known."""

    def load(self, root: CID) -> tuple[list[CID], dict[str, CID] | None]: ...
    def load_partial(self, root: CID) -> tuple[list[CID], dict[str, CID] | None]: ...
    def get(self, root: CID, key: str) -> tuple[list[CID], CID | None]: ...
    def node_cids(self, root: CID) -> tuple[list[CID], set[CID] | None]: ...
    def prove_path(self, root: CID, key: str) -> tuple[list[CID], list[CID] | None]: ...
    def prove_absent(self, root: CID, key: str) -> tuple[list[CID], list[CID] | None]: ...
    def newest(
        self, root: CID, collection: str, limit: int, before: str | None
    ) -> tuple[list[CID], tuple[list[tuple[str, CID]], bool, list[CID]] | None]:
        """The newest records of a collection: ([(rkey, cid)], more, nodes)."""

    def covering_proof(self, root: CID, key: str) -> tuple[list[CID], set[CID] | None]: ...
    def flatten_frontier(self, root: CID) -> tuple[list[CID], list[tuple[Any, ...]] | None]:
        """The reading frontier: ("leaf", key, cid) and ("sub", cid, layer)."""

    def invert_changes(
        self, root: CID, changes: Iterable[tuple[Any, ...]]
    ) -> tuple[list[CID], CID | None]:
        """The root before ``changes``, each (action, key, cid, prev)."""

def mst_build(entries: Mapping[str, CID]) -> tuple[CID, list[tuple[CID, bytes]]]:
    """Build the canonical tree for a key to CID mapping. Answers with the
    root and the nodes to store, (cid, bytes) in the order they were made."""

def mst_build_frontier(
    elements: Iterable[tuple[Any, ...]],
) -> tuple[CID, list[tuple[CID, bytes]]]:
    """Build the root over a frontier without entering its unopened
    subtrees. Answers like ``mst_build``."""

def mst_validate_key(key: str) -> None:
    """Raise ValueError unless ``key`` is collection/rkey in the allowed
    characters and length."""

def mst_validate_record_path(key: str) -> None:
    """Raise ValueError unless ``key`` is a path a record may be written
    at: a collection NSID, a slash, and a record key."""

def mst_key_height(key: str) -> int:
    """A key's layer: the leading zero bits of its SHA-256, two at a time."""

def mst_common_prefix_len(left: str, right: str) -> int:
    """How many leading characters two keys share."""

def commit_from_map(obj: object) -> tuple[str, CID, str, bytes, CID | None]:
    """The fields of a decoded commit map: (did, data, rev, sig, prev)."""

def commit_from_dag_cbor(
    data: bytes | bytearray | memoryview,
) -> tuple[str, CID, str, bytes, CID | None]:
    """The fields of a commit block: (did, data, rev, sig, prev)."""

def continuity_rotation_key_hash(algorithm: str, public: bytes) -> str:
    """The hash a page lists for a rotation key, given as its algorithm and
    public bytes."""

def continuity_check_rotation_key_hash(value: str) -> None:
    """Raise DIDDocumentInvalid unless ``value`` has the shape of a rotation
    key hash."""

def continuity_derive_slug(placeholder_document: Mapping[str, Any]) -> str:
    """The slug a genesis document certifies, from the document with the
    placeholder where the slug will go."""

def continuity_page_payload(document: Mapping[str, Any], previous: Mapping[str, Any]) -> bytes:
    """The bytes a page's rotation key signs: the page's document, tied to
    the page before it by that document's CID."""

def continuity_verify(
    pages: Iterable[tuple[Mapping[str, Any], str | None, bytes | bytearray | memoryview | None]],
) -> None:
    """Raise unless the chain holds together from its genesis to its head.
    Each page is (document, rotation_key, signature)."""

def continuity_prepare_append(
    pages: Iterable[tuple[Mapping[str, Any], str | None, bytes | bytearray | memoryview | None]],
    new_document: Mapping[str, Any],
    algorithm: str,
    public: bytes,
) -> bytes:
    """Check that ``new_document`` may be the chain's next page, signed by
    the rotation key given as its algorithm and public bytes. Answers with
    the bytes that key must sign."""

def plc_require_did(did: str) -> str:
    """A did:plc in lower case; DIDNotFound when it is not one."""

def plc_derive_did(genesis_op: Mapping[str, Any]) -> str:
    """The DID a genesis operation certifies for itself."""

def handle_normalize(value: str, allow_tlds: list[str] = ...) -> str: ...
def handle_allow_tlds(allow_tlds: list[str]) -> list[str]: ...
def handle_dns_name(value: str) -> str: ...
def handle_well_known_url(value: str) -> str: ...
def handle_did_from_txt(name: str, records: list[str]) -> str | None: ...
def handle_did_from_well_known(url: str, status: int, body: bytes) -> str | None: ...
def handle_claimed_handle(also_known_as: list[str]) -> str | None: ...
def handle_lookup_failed(value: str, reason: str, unreachable: bool) -> NoReturn: ...
def handle_check_claim(
    document_id: str, also_known_as: list[str], value: str, did: str
) -> None: ...
def resolve_did_web_url(did: str) -> str: ...
def resolve_chain_url(twin: str) -> str: ...
def resolve_document_status(did: str, url: str, status: int, gone_is_tombstone: bool) -> None: ...
def resolve_chain_status(url: str, status: int) -> bool: ...
def resolve_cache_seconds(cache_control: str, cap: float) -> float: ...
def resolve_did_key_document(did: str) -> dict[str, Any]: ...
def resolve_firehose_url(
    document: dict[str, Any], did: str, plain_http_hosts: list[str] = ...
) -> str | None: ...
def resolve_firehose_at(endpoint: str, did: str) -> str | None: ...
def resolve_twin_to_check(did: str, document: dict[str, Any], strict: bool) -> str | None: ...
def resolve_check_twin(
    did: str,
    document: dict[str, Any],
    twin: str,
    pages: Iterable[Any] | None,
) -> None: ...
def resolve_signing_key_candidates(document: dict[str, Any], accepted: list[str]) -> list[str]: ...
def shelf_size_refusal(bytes: int) -> tuple[int, str, str] | None: ...
def shelf_refusal(kind: str, detail: str | None = None) -> tuple[int, str, str]: ...
def shelf_document_json(value: Any) -> bytes: ...
def shelf_route_path(kind: str, slug: str) -> str: ...
def shelf_handle_answer(document: dict[str, Any]) -> str | None: ...
def shelf_admit(domain: str, pages: Iterable[Any]) -> tuple[int, str, str] | None: ...
def shelf_rollback_refusal(
    served_pages: int | None, offered_pages: int
) -> tuple[int, str, str] | None: ...
def plc_document_from_op(did: str, op: dict[str, Any]) -> dict[str, Any]: ...
def plc_verify_audit_log(did: str, log: Iterable[Any]) -> dict[str, Any] | None:
    """Verify a PLC audit log as the directory served it. Answers with the
    operation at its head in plc_operation form, or None for a tombstoned
    DID."""

def syntax_did(value: str) -> None:
    """ValueError unless ``value`` is a DID in the Lexicon string format."""

def syntax_handle(value: str) -> None:
    """ValueError unless ``value`` is a handle in the Lexicon string format."""

def syntax_at_identifier(value: str) -> None:
    """ValueError unless ``value`` is a DID or a handle in the Lexicon string format."""

def syntax_nsid(value: str) -> None:
    """ValueError unless ``value`` is an NSID in the Lexicon string format."""

def syntax_tid(value: str) -> None:
    """ValueError unless ``value`` is a TID in the Lexicon string format."""

def syntax_space_ref(value: str) -> None:
    """ValueError unless ``value`` is a space ref in the Lexicon string format."""

def syntax_record_key(value: str) -> None:
    """ValueError unless ``value`` is a record key in the Lexicon string format."""

def syntax_uri(value: str) -> None:
    """ValueError unless ``value`` is a URI in the Lexicon string format."""

def syntax_datetime(value: str) -> None:
    """ValueError unless ``value`` is an atproto datetime in the Lexicon string format."""

def syntax_language(value: str) -> None:
    """ValueError unless ``value`` is a BCP 47 language tag in the Lexicon string format."""

def syntax_cid(value: str) -> None:
    """ValueError unless ``value`` is a CID string in the Lexicon string format."""

def syntax_at_uri(value: str, strict: bool = True) -> None:
    """ValueError unless ``value`` is an AT-URI; ``strict`` also refuses a
    trailing slash, a query part and a record key that is not one."""

def syntax_grapheme_len(value: str) -> int:
    """How many extended grapheme clusters ``value`` holds, which is what
    ``maxGraphemes`` and ``minGraphemes`` count."""

WIREGUARD_OVERLAY_PREFIX: bytes
"""The eight bytes of the /64 every FastATP peer's overlay address is in."""

def wireguard_check_key(key: str) -> None:
    """Raise ``EnforcementError`` unless ``key`` is a WireGuard key: 32
    bytes in padded base64."""

def wireguard_overlay_address(prefix: bytes, key: str) -> str:
    """The overlay address ``key`` derives under the /64 whose eight bytes
    are ``prefix``."""

def wireguard_build_uri(key: str, host: str | None) -> str:
    """The ``wg://[host]?pubkey=..`` URI for ``key``."""

def wireguard_parse_uri(uri: str, context: str) -> tuple[str, str | None]:
    """The key and the host (or None) of a ``wg://`` URI. ``context`` says
    what the URI is, for the error."""

def wireguard_check_endpoint(endpoint: str) -> str:
    """``endpoint`` when it is a ``host:port`` fit to hand to WireGuard;
    ``EnforcementError`` for anything else."""

def authz_is_expired(expires_at: str | None, now_micros: int) -> bool:
    """Whether a grant with this ``expiresAt`` has expired at ``now_micros``
    (microseconds since the Unix epoch). None never expires; a value that is
    not an atproto datetime always has."""

def authz_rkey_minted(rkey: str) -> int:
    """When a record key was minted, in microseconds, if it is a TID; 0 for
    any other key."""

def authz_newest_live(
    grants: Sequence[tuple[str, str, str | None, str | None]],
    now_micros: int,
    issuer: str | None = None,
) -> list[int]:
    """The grant that speaks for each subject. ``grants`` are ``(rkey,
    subject, issuer, expires_at)`` in the repo's order; the answer is
    positions in it, one per subject, in the order the subjects first appear
    among the live grants. With ``issuer`` given, a grant naming another
    issuer is dropped first."""

class DelegationWalk:
    """The presence walk: is ``pen`` vouched for by ``root``, right now?

    While ``wanted()`` names a DID, read that DID's repo and ``supply`` its
    live delegations, or None when it cannot be read. When ``wanted()`` is
    None the walk has ended and ``chain()`` is the answer.
    """

    def __init__(self, pen: str, root: str) -> None: ...
    def wanted(self) -> str | None:
        """The DID whose live delegations the walk needs next, or None when
        it has ended."""

    def supply(self, live: Sequence[tuple[str, str]] | None) -> None:
        """Answer ``wanted()``: ``(rkey, subject)`` for each live delegation
        in that repo, in the repo's order, or None for a repo that could not
        be read."""

    def chain(self) -> list[tuple[str, str, str]] | None:
        """The chain from the root down to the pen as ``(issuer, rkey,
        subject)`` links, empty when the pen is the root; None when there is
        no live chain, or the walk has not ended."""

def frame_encode(t: str, body: Mapping[str, Any]) -> bytes:
    """One firehose event frame: the header for type ``t``, then ``body``."""

def frame_encode_error(error: str, message: str | None = None) -> bytes:
    """A firehose error frame; an empty or absent ``message`` is left out."""

def frame_commit_body(
    did: str,
    seq: int,
    commit: Any,
    rev: str,
    since: str | None,
    blocks: bytes,
    ops: Sequence[Mapping[str, Any]],
    time: str,
    prev_data: Any | None,
) -> dict[str, Any]:
    """A ``#commit`` frame body."""

def frame_sync_body(did: str, seq: int, rev: str, car: bytes, time: str) -> dict[str, Any]:
    """A ``#sync`` frame body."""

def frame_account_body(
    did: str, seq: int, time: str, active: bool, status: str | None
) -> dict[str, Any]:
    """An ``#account`` frame body."""

def frame_identity_body(did: str, seq: int, time: str, handle: str | None) -> dict[str, Any]:
    """An ``#identity`` frame body."""

def frame_is_error(frame: bytes) -> bool:
    """Whether a frame is the producer's error frame, by its header alone."""

REFUSED_CLOSE_CODE: int
"""The WebSocket close code after an error frame (1008, policy)."""

def frame_outdated_cursor() -> bytes:
    """The ``#info`` frame sent before a checkpoint to a cursor older than
    what the host kept."""

def serve_constants() -> dict[str, str]:
    """The paths, media types and headers of the sync routes, by name."""

def serve_require(given: Sequence[tuple[str, bool]]) -> tuple[int, str, str] | None:
    """The refusal for a route whose named parameters were not all given."""

def serve_limit(param: str | None) -> int | tuple[int, str, str]:
    """How many entries a list answers with, or the refusal for a ``limit``
    that is not a whole number."""

def serve_record_asked(
    did: str | None, collection: str | None, rkey: str | None
) -> tuple[str, str] | tuple[int, str, str]:
    """What a caller asks ``getRecord`` for, as ``(collection, rkey)``, or
    the refusal."""

def serve_newest_asked(
    did: str | None, collection: str | None, limit: str | None, before: str | None
) -> tuple[str, int, str | None] | tuple[int, str, str]:
    """What a caller asks ``getNewestRecords`` for, as ``(collection, limit,
    before)``, or the refusal."""

def serve_cursor(param: str | None) -> int | tuple[int, str, str] | None:
    """The cursor a subscriber asked to resume after, or the refusal for one
    that is not a whole number."""

def serve_refusal(
    kind: str, first: str | None = None, second: str | None = None
) -> tuple[int, str, str]:
    """A refusal the server's own code found, as status, error name and
    message."""

def serve_future_cursor(cursor: int, seq: int) -> tuple[int, str, str]:
    """The refusal for a cursor ahead of the stream."""

def serve_page_after(
    entries: Sequence[str], cursor: str | None, limit: int
) -> tuple[list[str], str | None]:
    """One page of a sorted list, and the cursor when more follow."""

def serve_blobs_since(blobs: Sequence[tuple[str, str | None]], since: str | None) -> list[str]:
    """The CIDs ``listBlobs`` answers with for ``since``."""

def serve_list_repos_body(
    repos: Sequence[tuple[str, str, str, bool, str | None]], cursor: str | None
) -> dict[str, Any]:
    """The body of a ``listRepos`` answer, from each repo's DID, head, rev,
    whether it is active, and why not."""

def serve_repo_status_body(did: str, active: bool, reason: str | None, rev: str) -> dict[str, Any]:
    """The body of a ``getRepoStatus`` answer."""

def serve_describe_server_body(host_did: str) -> dict[str, Any]:
    """The body of a ``describeServer`` answer."""

def serve_latest_commit_body(cid: str, rev: str) -> dict[str, Any]:
    """The body of a ``getLatestCommit`` answer."""

def serve_list_blobs_body(cids: Sequence[str], cursor: str | None) -> dict[str, Any]:
    """The body of a ``listBlobs`` answer."""

def unsigned_constants() -> dict[str, str]:
    """The paths of the unsigned reads, by name."""

def unsigned_repo_did(
    repo: str | None, document: dict[str, Any] | None
) -> str | tuple[int, str, str]:
    """The DID a caller names as ``repo``, itself or by the handle
    ``document`` claims, or the refusal."""

def unsigned_record_asked(
    repo: str | None, collection: str | None, rkey: str | None, cid: str | None
) -> tuple[str, str, CID | None] | tuple[int, str, str]:
    """What a caller asks ``getRecord`` for, as ``(collection, rkey, cid)``,
    or the refusal."""

def unsigned_list_asked(
    repo: str | None,
    collection: str | None,
    limit: str | None,
    cursor: str | None,
    reverse: str | None,
) -> tuple[str, int, str | None, bool] | tuple[int, str, str]:
    """What a caller asks ``listRecords`` for, as ``(collection, limit,
    cursor, reverse)``, or the refusal."""

def unsigned_page(
    rkeys: Sequence[str], limit: int, cursor: str | None, reverse: bool
) -> tuple[list[str], str | None]:
    """One page of a collection's keys, given in key order, and the cursor
    when more follow."""

def unsigned_record_body(
    did: str, collection: str, rkey: str, cid: str, record: dict[str, Any]
) -> dict[str, Any]:
    """One record as ``getRecord`` answers it."""

def unsigned_list_records_body(
    records: Sequence[dict[str, Any]], cursor: str | None
) -> dict[str, Any]:
    """The body of a ``listRecords`` answer."""

def unsigned_describe_repo_body(
    did: str, document: dict[str, Any] | None, collections: Sequence[str]
) -> dict[str, Any]:
    """The body of a ``describeRepo`` answer."""

def frame_decode(data: bytes | bytearray | memoryview) -> tuple[dict[str, Any], dict[str, Any]]:
    """The header and body of an event frame. FirehoseErrorFrame for an
    error frame, RepoError for anything else that is not an op 1 event."""

def sync_verify_commit_inversion(body: Mapping[str, Any]) -> CID | None:
    """Verify a ``#commit`` body by operation inversion. Answers with the
    root before the commit, or None for a genesis commit."""

@final
class SyncEvent:
    """An event body opened far enough to name the commit it carries. The
    commit is not yet trusted: check its signature before asking for more."""

    @property
    def commit_block(self) -> bytes:
        """The commit block as it arrived."""

    def blocks(self) -> dict[CID, bytes]:
        """Every block the event carried."""

    def load(self) -> dict[str, CID]:
        """The whole key to CID map under the commit, when the event carries
        the whole tree."""

    def advances(self, what: str, local_rev: str | None, local_data: CID | None) -> None:
        """Refuse a state the follower is already at or past: ``local_rev``
        and ``local_data`` are the rev and tree root of the commit it holds
        (None when it holds nothing yet)."""

    def apply_sync(
        self, local_rev: str | None, local_data: CID | None
    ) -> tuple[str, dict[str, CID] | None]:
        """What a verified ``#sync`` means for a follower whose last commit
        has the rev ``local_rev`` and tree root ``local_data``:
        ``("confirmed", None)``, ``("resync", None)`` or
        ``("loaded", entries)``."""

    def apply_commit(
        self, entries: dict[str, CID], local_rev: str | None, local_data: CID | None
    ) -> tuple[
        list[tuple[str, CID | None]],
        list[tuple[str, str, CID, Any]],
        dict[CID, bytes],
    ]:
        """Check a verified ``#commit`` against the state a follower holds.
        Answers ``(changes, records, blocks)``: ``(path, cid or None)`` for
        each op in order, ``(path, action, cid, record)`` for each record
        created or updated, and their blocks."""

@final
class Allowed:
    """Which record types an app lets into a repo. New, it lets in all."""

    def __new__(cls) -> Allowed: ...
    def narrowed(self, patterns: Sequence[str]) -> Allowed:
        """These lists and one more. ``ValueError`` names an entry that is
        not an NSID or a pattern of one."""

    def takes(self, collection: str) -> bool:
        """May a record of this type be written?"""

    def refuses(self, paths: Sequence[str]) -> str | None:
        """The first type among a repo's sorted paths that is not taken."""

def sync_check_ops(count: int) -> None: ...
def sync_check_record(at: str, size: int) -> None: ...
def sync_check_blocks(size: int) -> None: ...
def sync_open_commit(body: Mapping[str, Any]) -> SyncEvent:
    """Open a ``#commit`` body."""

def sync_open_sync(body: Mapping[str, Any]) -> SyncEvent:
    """Open a ``#sync`` body."""

def sync_open_checkpoint(car: bytes | bytearray | memoryview) -> SyncEvent:
    """Open a full current-state CAR (a ``getRepo`` body)."""

def challenge_message(repo_did: str, nonce: str) -> bytes:
    """The bytes a pen signs to knock for ``repo_did``. ValueError for a DID
    or a nonce that is not one."""

def knock_verify(
    repo_did: str, nonce: str, pen: str, signature: bytes | bytearray | memoryview
) -> str | None:
    """Check that ``signature`` is the pen ``pen`` (a did:key) answering the
    challenge ``nonce`` for ``repo_did``. A knock that verifies answers with
    the algorithm of the pen's key; anything else, malformed or not, is
    None."""

def knock_speaker(pen: str, issuer: str | None) -> str | None:
    """Who a pen that answered a challenge speaks for: None for itself, or
    the issuer it named, whose delegation chain must then be walked."""

def doorman_owner_claim(did: str, proof: str | None, repo_did: str) -> str | None:
    """What a caller could be to a repo, going by its proof alone: ``"pen"``,
    ``"identity"`` or None."""

def doorman_admit(public: bool, known: bool, owner: bool, granted: bool) -> str:
    """The doorman's answer for one read: ``"public"``, ``"owner"`` or
    ``"granted"`` (admitted), ``"no-identity"`` or ``"not-admitted"``."""

def doorman_catch_up(cursor: int | None, seq: int, oldest_kept: int | None) -> str:
    """Where a subscriber's stream starts: ``"live"``, ``"future"``,
    ``"checkpoint"`` or ``"replay"``."""

@final
class RecordProof:
    """A record proof opened far enough to name the commit it is rooted at.
    The commit is not yet trusted: check its signature first."""

    def commit(self) -> tuple[str, CID, str, bytes, CID | None]:
        """The fields of the commit: (did, data, rev, sig, prev)."""

    def record(self, path: str | None = None) -> tuple[str, CID, Any]:
        """The record the proof witnesses, as ``(path, cid, record)``.
        SignatureInvalid when there is no such record."""

    def absent(self, path: str) -> None:
        """That the proof's commit holds no record at ``path``.
        SignatureInvalid when the proof shows a record there, or does not
        bring every tree node down to where it would be."""

    def newest(
        self, collection: str, limit: int, before: str | None
    ) -> tuple[list[tuple[str, CID, Any]], bool]:
        """The newest records of a collection, ``([(rkey, cid, record)],
        more)``, the last key first. SignatureInvalid when the proof leaves
        out one, or a tree node where one could be."""

def proof_open(data: bytes | bytearray | memoryview) -> RecordProof:
    """Open a record proof CAR. SignatureInvalid when it is not one."""

def policy_refusals() -> list[tuple[str, str]]:
    """Each kind of refusal a builder can register a handler for, with the
    answer a peer gives by default, in documented order (ADR 0006)."""

def policy_answers() -> list[str]:
    """The answers a refusal handler can give."""

def policy_key_places() -> list[str]:
    """The places a key of a deprecated type can be seen."""

def policy_refusal_answers(kind: str) -> list[str] | None:
    """The answers a handler for one kind of refusal can give, or None for
    a name that is not a kind (ADR 0010)."""

def policy_follow_endings() -> list[str]:
    """The ways a follow ends without the builder asking it to."""

def policy_read_refusals() -> list[str]:
    """The reasons the doorman refuses a read of a gated repo."""

@final
class PqTunnelHost:
    """What a host answers with on the post-quantum tunnel (ADR 0018): a key
    made here and kept nowhere."""

    def __new__(cls) -> PqTunnelHost: ...

@final
class PqTunnelSession:
    """One connection's TLS, as bytes in and bytes out. A
    ``ConnectionError`` ends it; what is still in ``outgoing`` then tells
    the other end why."""

    def __new__(cls, host: PqTunnelHost | None = None) -> PqTunnelSession:
        """The host's end with ``host``, the reader's without."""

    def receive(self, bytes: bytes) -> bytes:
        """Take in bytes off the wire; what they say."""

    def send(self, bytes: bytes) -> None:
        """Say ``bytes``."""

    def finish(self) -> None:
        """Say that nothing more will be said."""

    def outgoing(self) -> bytes:
        """What is to go on the wire now."""

    @property
    def agreed(self) -> bool:
        """Whether the handshake is over."""

    @property
    def ended(self) -> bool:
        """Whether the other end has said that it is done."""

def pq_tunnel_not_spoken() -> str | None:
    """What to say of a host that hung up during the handshake."""
