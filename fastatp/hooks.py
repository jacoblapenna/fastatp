"""Handlers: where a builder takes over a decision the library makes.

A peer decides things in places its builder cannot reach: a follow runs in
a background task, so nothing the builder wrote is above it to catch an
exception. A handler is a function the builder registers and the library
calls at the moment of the decision, acting on its answer (ADR 0006).

Two kinds exist. Each is registered for one thing by name::

    @app.on_refusal("commit-gap")
    async def react(refusal):
        return "unfollow"

    @gate.on_deprecated_key("knock")
    async def decide(seen):
        return False  # refuse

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
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass

from fastatp import _core
from fastatp.exceptions import (
    CommitGap,
    CommitSignatureInvalid,
    DeprecatedKeyRefused,
    DIDError,
    MalformedTree,
)

__all__ = [
    "ANSWERS",
    "KEY_PLACES",
    "REFUSALS",
    "DeprecatedKey",
    "DeprecatedKeyHandler",
    "Refusal",
    "RefusalHandler",
]

log = logging.getLogger("fastatp.hooks")

#: Each kind of refusal, with what a peer does about it when no handler is
#: registered: ``"commit-gap"``, ``"malformed-tree"``, ``"bad-signature"``,
#: ``"deprecated-key"``, ``"unresolved"`` and ``"bad-event"``.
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

#: Where a key of a deprecated type can be seen: ``"knock"`` and ``"commit"``.
KEY_PLACES: tuple[str, ...] = tuple(_core.policy_key_places())


@dataclass(frozen=True)
class Refusal:
    """A followed peer's event the library refused."""

    #: One of :data:`REFUSALS`.
    kind: str
    #: The producer being followed.
    did: str
    #: The exception the library raised for it.
    error: Exception


@dataclass(frozen=True)
class DeprecatedKey:
    """A key of a deprecated type, seen after it proved itself."""

    #: One of :data:`KEY_PLACES`.
    where: str
    #: Whose key: the pen that knocked, or the producer that signed.
    did: str
    #: The key's type, as :func:`fastatp.crypto.algorithm_of` names it.
    algorithm: str
    #: The type the library suggests rotating onto.
    successor: str


#: Answers with one of :data:`ANSWERS`. May be a plain function or a
#: coroutine function.
RefusalHandler = Callable[[Refusal], "Awaitable[str] | str"]

#: Answers ``True`` to admit the key, ``False`` to refuse it.
DeprecatedKeyHandler = Callable[[DeprecatedKey], "Awaitable[bool] | bool"]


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
    if isinstance(error, DeprecatedKeyRefused):
        return "deprecated-key"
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
    if not isinstance(answer, str) or answer not in ANSWERS:
        log.error(
            "the %r refusal handler answered %r for %s, which is not one of %s; "
            "doing the default (%s)",
            refusal.kind,
            answer,
            refusal.did,
            ", ".join(ANSWERS),
            default,
        )
        return default
    return answer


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


# the keys already reported in this process, oldest first; capped so a flood
# of pens cannot grow it without bound
_REPORTED_CAP = 4096
_reported: OrderedDict[tuple[str, str], None] = OrderedDict()


def report_deprecated_key(seen: DeprecatedKey) -> None:
    """Say that a key of a deprecated type was seen, once for each DID and
    key type while it is among the last few thousand reported (the memory
    of what was said is bounded, so a flood of pens cannot grow it).

    The deprecation is the library's judgement, so the library says it
    whether or not a handler is registered, and through the logger because
    Python hides a library's ``DeprecationWarning`` by default."""
    key = (seen.did, seen.algorithm)
    if key in _reported:
        return
    _reported[key] = None
    while len(_reported) > _REPORTED_CAP:
        _reported.popitem(last=False)
    log.warning(
        "%s uses a %s key, seen at a %s: %s keys are deprecated, and its holder "
        "should rotate onto a %s key. It is still admitted unless an "
        "on_deprecated_key handler refuses it.",
        seen.did,
        seen.algorithm,
        seen.where,
        seen.algorithm,
        seen.successor,
    )
