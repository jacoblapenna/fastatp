"""Handlers: where a builder takes over a decision the library makes.

A peer decides things in places its builder cannot reach: a follow runs in
a background task, so nothing the builder wrote is above it to catch an
exception. A handler is a function the builder registers and the library
calls at the moment of the decision, acting on its answer (ADR 0006).

Some handlers are asked and answer. Each is registered for one thing by
name::

    @app.on_refusal("commit-gap")
    async def react(refusal):
        return "unfollow"

    @gate.on_deprecated_key("knock")
    async def decide(seen):
        return False  # refuse

Others are only told (ADR 0010): what they return is ignored, and one that
raises is logged with nothing else changed::

    @app.on_follow_ended
    async def ended(follow): ...

    @app.on_dropped
    async def dropped(envelope): ...

    @server.on_refused_read
    async def turned_away(read): ...

A handler decides policy, never validity. It can make a peer stricter than
the default, or choose what happens after a refusal. It can never make the
library accept something that failed verification: by the time it is asked
about a refusal, the refusal has happened.

The names of the kinds, the answers and the places, and each kind's
default, are the Rust core's, so a Rust peer means the same by them.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from fastatp import _core
from fastatp.exceptions import (
    AlgorithmNotAccepted,
    CommitGap,
    CommitSignatureInvalid,
    DeprecatedKeyRefused,
    DIDError,
    FirehoseErrorFrame,
    MalformedTree,
)

if TYPE_CHECKING:
    from fastatp.peerapp import Envelope

__all__ = [
    "ANSWERS",
    "FOLLOW_ENDINGS",
    "KEY_PLACES",
    "READ_REFUSALS",
    "REFUSALS",
    "DeprecatedKey",
    "DeprecatedKeyHandler",
    "DroppedHandler",
    "FollowEnded",
    "FollowEndedHandler",
    "Refusal",
    "RefusalHandler",
    "RefusedRead",
    "RefusedReadHandler",
]

log = logging.getLogger("fastatp.hooks")

#: Each kind of refusal, with what a peer does about it when no handler is
#: registered: ``"commit-gap"``, ``"malformed-tree"``, ``"bad-signature"``,
#: ``"algorithm-not-accepted"``, ``"deprecated-key"``, ``"unresolved"``,
#: ``"bad-event"``,
#: ``"producer-error"`` and ``"recovery-failed"``.
REFUSALS: dict[str, str] = dict(_core.policy_refusals())

#: What a refusal handler can answer. All three leave the event refused.
#:
#: - ``"ignore"``: drop the event and keep following; the copy of the
#:   producer's repo stays as it was before the event.
#: - ``"recover"``: fetch the producer's whole current repo, verify it in
#:   full, adopt it, and keep following. Nothing is adopted if it does not
#:   verify.
#: - ``"unfollow"``: stop following the producer.
ANSWERS: tuple[str, ...] = tuple(_core.policy_answers())

#: Where a key of a deprecated type can be seen: ``"knock"``, ``"commit"``
#: and ``"pushed-proof"``.
KEY_PLACES: tuple[str, ...] = tuple(_core.policy_key_places())

#: How a follow ends without the builder asking: ``"closed"`` (the producer
#: closed its firehose) and ``"failed"`` (the source failed in a way it does
#: not retry).
FOLLOW_ENDINGS: tuple[str, ...] = tuple(_core.policy_follow_endings())

#: Why the doorman refuses a read of a gated repo: ``"no-identity"`` (the
#: connection could not be tied to anyone), ``"not-admitted"`` (the caller
#: is known and the repo grants it nothing for reading) and
#: ``"post-quantum-required"`` (the caller is let in and did not come over
#: the post-quantum tunnel; only a Rust host asks for it so far).
READ_REFUSALS: tuple[str, ...] = tuple(_core.policy_read_refusals())


def answers_for(kind: str) -> tuple[str, ...]:
    """The answers a handler for ``kind`` can give. Most kinds take all of
    :data:`ANSWERS`; a ``"producer-error"`` cannot be ignored."""
    return tuple(_core.policy_refusal_answers(kind) or ())


@dataclass(frozen=True)
class Refusal:
    """A followed peer's event the library refused."""

    kind: str
    """The kind of refusal, one of those :meth:`PeerApp.on_refusal` lists
    (``"commit-gap"``, ``"recovery-failed"`` and the rest)."""
    did: str
    """The producer being followed."""
    error: Exception
    """The exception the library raised for it."""


@dataclass(frozen=True)
class DeprecatedKey:
    """A key of a deprecated type, seen after it proved itself."""

    where: str
    """Where it was seen: ``"knock"``, ``"commit"`` or ``"pushed-proof"``."""
    did: str
    """Whose key: the pen that knocked, the producer that signed, or the
    issuer of the pushed proof."""
    algorithm: str
    """The key's type, as :func:`fastatp.crypto.algorithm_of` names it."""
    successor: str
    """The type the library suggests rotating onto."""


@dataclass(frozen=True)
class FollowEnded:
    """A follow that ended without the builder asking it to."""

    did: str
    """The producer that was being followed."""
    cause: str
    """How it ended: ``"closed"`` (the producer closed its firehose) or
    ``"failed"`` (the source failed in a way it does not retry)."""
    error: Exception | None = None
    """What the source failed with, when ``cause`` is ``"failed"``."""


@dataclass(frozen=True)
class RefusedRead:
    """A read of a gated repo that the doorman refused."""

    repo: str
    """The repo that was asked for."""
    caller: str | None
    """Who asked, when the connection could be tied to someone."""
    reason: str
    """Why: ``"no-identity"`` (the connection could not be tied to anyone),
    ``"not-admitted"`` (the repo grants the caller nothing for reading) or
    ``"post-quantum-required"`` (the caller is let in and did not come over
    the post-quantum tunnel; only a Rust host asks for it so far)."""


#: Answers with one of :data:`ANSWERS`. May be a plain function or a
#: coroutine function.
RefusalHandler = Callable[[Refusal], "Awaitable[str] | str"]

#: Answers ``True`` to admit the key, ``False`` to refuse it.
DeprecatedKeyHandler = Callable[[DeprecatedKey], "Awaitable[bool] | bool"]

#: Told that a follow ended. What it returns is ignored.
FollowEndedHandler = Callable[[FollowEnded], "Awaitable[object] | object"]

#: Told of a verified record (its :class:`~fastatp.peerapp.Envelope`) that
#: was shed before its handler ran. What it returns is ignored.
DroppedHandler = Callable[["Envelope"], "Awaitable[object] | object"]

#: Told that the doorman refused a read. What it returns is ignored.
RefusedReadHandler = Callable[[RefusedRead], "Awaitable[object] | object"]


def check_name(name: object, valid: Iterable[str], what: str) -> str:
    """The name a handler is being registered for, or ValueError listing the
    ones there are. A typo must fail when the app starts, not register a
    handler that is never called."""
    names = list(valid)
    if not isinstance(name, str) or name not in names:
        listed = ", ".join(repr(known) for known in names)
        raise ValueError(f"{name!r} is not {what}; choose one of {listed}")
    return name


def refusal_kind(error: BaseException) -> str:
    """Which kind of refusal an exception from a followed peer's event is."""
    if isinstance(error, CommitGap):
        return "commit-gap"
    if isinstance(error, MalformedTree):
        return "malformed-tree"
    if isinstance(error, CommitSignatureInvalid):
        return "bad-signature"
    if isinstance(error, AlgorithmNotAccepted):
        return "algorithm-not-accepted"
    if isinstance(error, DeprecatedKeyRefused):
        return "deprecated-key"
    if isinstance(error, FirehoseErrorFrame):
        return "producer-error"
    if isinstance(error, DIDError):
        return "unresolved"
    return "bad-event"


async def ask_refusal(handler: RefusalHandler | None, refusal: Refusal) -> str:
    """What to do about ``refusal``: the handler's answer, or the kind's
    default when there is no handler, it raises, or it answers something
    that is not an answer. A builder's bug must not stop a follow."""
    default = REFUSALS[refusal.kind]
    if handler is None:
        return default
    try:
        answer = handler(refusal)
        if inspect.isawaitable(answer):
            answer = await answer
    except Exception:
        log.exception(
            "the %r refusal handler raised for %s; doing the default (%s)",
            refusal.kind,
            refusal.did,
            default,
        )
        return default
    allowed = answers_for(refusal.kind)
    if not isinstance(answer, str) or answer not in allowed:
        log.error(
            "the %r refusal handler answered %r for %s, which is not one of %s; "
            "doing the default (%s)",
            refusal.kind,
            answer,
            refusal.did,
            ", ".join(allowed),
            default,
        )
        return default
    return answer


async def tell(handler: Callable[[Any], Any] | None, what: str, told: object) -> None:
    """Tell a handler that only listens. What it returns is ignored, and
    one that raises is logged: nothing the library does depends on it."""
    if handler is None:
        return
    try:
        answer = handler(told)
        if inspect.isawaitable(answer):
            await answer
    except Exception:
        log.exception("the %s handler raised; nothing else changes", what)


async def ask_deprecated_key(handler: DeprecatedKeyHandler | None, seen: DeprecatedKey) -> bool:
    """Whether to admit a key of a deprecated type: the handler's answer, or
    yes when there is no handler, it raises, or it answers something other
    than True or False. A deprecated key is still a valid key, so admitting
    is the default and refusing is the builder's to choose."""
    if handler is None:
        return True
    try:
        answer = handler(seen)
        if inspect.isawaitable(answer):
            answer = await answer
    except Exception:
        log.exception(
            "the %r deprecated-key handler raised for %s; admitting, the default",
            seen.where,
            seen.did,
        )
        return True
    if not isinstance(answer, bool):
        log.error(
            "the %r deprecated-key handler answered %r for %s, which is neither "
            "True nor False; admitting, the default",
            seen.where,
            answer,
            seen.did,
        )
        return True
    return answer


def report_deprecated_key(seen: DeprecatedKey) -> None:
    """Say that a key of a deprecated type was seen: one line for every
    sighting.

    The deprecation is the library's judgement, so the library says it
    whether or not a handler is registered, and through the logger because
    Python hides a library's ``DeprecationWarning`` by default.

    Nothing is remembered between sightings. How often a deprecated key
    turns up is itself worth knowing, and an operator who wants one line
    per key filters or counts these in their own logging."""
    log.warning(
        "%s uses a %s key, seen at a %s: %s keys are deprecated, and its holder "
        "should rotate onto a %s key. It is still admitted unless an "
        "on_deprecated_key handler refuses it.",
        seen.did,
        seen.algorithm,
        seen.where.replace("-", " "),
        seen.algorithm,
        seen.successor,
    )
