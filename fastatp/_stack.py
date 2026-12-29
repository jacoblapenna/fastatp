"""Room for a record that is nested unusually deep.

A record may be ``MAX_DEPTH`` lists and objects deep. Reading or writing one
as a model takes several kilobytes of the thread's stack for each level, so
the deepest need more than the one or two megabytes some threads have, a
Windows program's first one among them, and running out ends the process. A
stranger can send such a record, so it is handled on a thread that has room.
"""

from __future__ import annotations

import contextvars
import threading
from collections.abc import Callable
from typing import Any, TypeVar

from pydantic import BaseModel

from fastatp.datamodel import MAX_DEPTH

T = TypeVar("T")

#: Levels any thread has room for. Nearly every record is shallower.
_SHALLOW = 32

#: Several times what ``MAX_DEPTH`` levels were measured to take.
_ROOM = 16 * 1024 * 1024

_starting = threading.Lock()


def levels(held: Any) -> int:
    """How deep ``held``, JSON or a model, is nested, counted as the data
    model counts it: only lists and objects are levels. It stops looking
    past ``MAX_DEPTH``, so it ends on anything, one that holds itself too."""
    deepest = 0
    waiting = [(held, 0)]
    while waiting:
        value, depth = waiting.pop()
        inside: list[Any]
        if isinstance(value, list):
            inside = value
        elif isinstance(value, dict):
            if len(value) == 1 and isinstance(value.get("$link", value.get("$bytes")), str):
                continue  # one value, however JSON has to spell it
            inside = list(value.values())
        elif isinstance(value, BaseModel):
            inside = [*value.__dict__.values(), *(value.__pydantic_extra__ or {}).values()]
        else:
            continue
        deepest = max(deepest, depth)
        if deepest > MAX_DEPTH:
            break
        waiting.extend((each, depth + 1) for each in inside)
    return deepest


def with_room(depth: int, work: Callable[[], T]) -> T:
    """What ``work`` returns or raises. For something ``depth`` levels deep
    that may be more than this thread has room for, it runs on one that
    does, while this one waits."""
    if depth <= _SHALLOW:
        return work()
    context = contextvars.copy_context()
    answer: list[T] = []
    raised: list[BaseException] = []

    def run() -> None:
        try:
            answer.append(context.run(work))
        except BaseException as e:
            raised.append(e)

    thread = threading.Thread(target=run, name="fastatp-deep-record")
    # the size is the process's, for every thread started while it is set
    with _starting:
        before = threading.stack_size(_ROOM)
        try:
            thread.start()
        finally:
            threading.stack_size(before)
    thread.join()
    if raised:
        raise raised[0]
    return answer[0]
