"""FastATP: AT Protocol identity and signed records, transport-agnostic."""

from importlib import metadata as _metadata

from fastatp import exceptions
from fastatp.authz.attestation import Attestation
from fastatp.crypto import Signer, SoftwareSigner
from fastatp.did.document import DIDDocument, build_did_document
from fastatp.did.handle import HandleResolver
from fastatp.did.plc import PLCResolver
from fastatp.did.resolver import (
    ContinuityResolver,
    DIDResolver,
    WebResolver,
    chain,
    default_resolver,
    web_resolver,
)
from fastatp.exceptions import (
    CryptoError,
    DIDDocumentInvalid,
    DIDNotFound,
    DIDResolutionTimeout,
    FastATPError,
    HandleError,
    HandleNotClaimed,
    HandleNotFound,
    HandleUnreachable,
    HeadMoved,
    LexiconError,
    LexiconExportError,
    LexiconValidationError,
    NotAuthorized,
    RepoError,
    SignatureInvalid,
    SignerMismatch,
    UnknownLexicon,
    VerificationError,
)
from fastatp.identity import Identity
from fastatp.lexicon import Lexicon, parse_record
from fastatp.peer import Peer
from fastatp.peerapp import Envelope, PeerApp, PrivateChannel
from fastatp.repo.repo import Repo, WriteOp
from fastatp.repo.storage import MemoryStorage, SqliteStorage, Storage
from fastatp.repo.sync import FollowStatus, RepoMirror
from fastatp.server.did_server import DIDServer, IdentityDocuments
from fastatp.server.peer_server import PeerServer, RepoHandle, TunnelIdentityResolver
from fastatp.server.repo_intake import Push, RepoIntake

try:
    __version__ = _metadata.version("fastatp")  # written once, in rust/Cargo.toml
except _metadata.PackageNotFoundError:  # pragma: no cover - source tree without an install
    __version__ = "0.0.0"

__all__ = [
    "Attestation",
    "ContinuityResolver",
    "CryptoError",
    "DIDDocument",
    "DIDDocumentInvalid",
    "DIDNotFound",
    "DIDResolutionTimeout",
    "DIDResolver",
    "DIDServer",
    "Envelope",
    "FastATPError",
    "FollowStatus",
    "HandleError",
    "HandleNotClaimed",
    "HandleNotFound",
    "HandleResolver",
    "HandleUnreachable",
    "HeadMoved",
    "Identity",
    "IdentityDocuments",
    "Lexicon",
    "LexiconError",
    "LexiconExportError",
    "LexiconValidationError",
    "MemoryStorage",
    "NotAuthorized",
    "PLCResolver",
    "Peer",
    "PeerApp",
    "PeerServer",
    "PrivateChannel",
    "Push",
    "Repo",
    "RepoError",
    "RepoHandle",
    "RepoIntake",
    "RepoMirror",
    "SignatureInvalid",
    "Signer",
    "SignerMismatch",
    "SoftwareSigner",
    "SqliteStorage",
    "Storage",
    "TunnelIdentityResolver",
    "UnknownLexicon",
    "VerificationError",
    "WebResolver",
    "WriteOp",
    "build_did_document",
    "chain",
    "default_resolver",
    "exceptions",
    "parse_record",
    "web_resolver",
]
