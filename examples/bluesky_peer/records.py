"""The ``app.bsky`` records this example writes. They are yours, not FastATP's.

FastATP ships the Lexicon *type system* and never an application's schemas
(PHILOSOPHY.md), so these shapes live in the example. They follow Bluesky's
published lexicons.

Most are plain dicts. A post is also a small ``Lexicon`` class, because a post
is read here too: a device's, before it is published, and a stranger's, before
it is answered.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated, Any

from pydantic import BaseModel, Field

from fastatp import Lexicon
from fastatp.lex.types import AtUri, Cid, Datetime, Language, MaxGraphemes, MaxLength

PROFILE = "app.bsky.actor.profile"
MESSAGES = "chat.bsky.actor.declaration"


class PostRef(BaseModel):
    """One exact version of a post: its address, and the hash of what it says."""

    uri: AtUri
    cid: Cid

    def plain(self) -> dict[str, str]:
        return {"uri": self.uri, "cid": self.cid}


class Thread(BaseModel):
    """Where a reply stands: the post that began it all, and the one it answers."""

    root: PostRef
    parent: PostRef

    def plain(self) -> dict[str, Any]:
        return {"root": self.root.plain(), "parent": self.parent.plain()}


class Post(Lexicon):
    """The parts of a post this example uses. What else a post holds is kept."""

    nsid = "app.bsky.feed.post"

    text: Annotated[str, MaxLength(3000), MaxGraphemes(300)]
    created_at: Datetime = Field(alias="createdAt")
    langs: Annotated[list[Language], Field(max_length=3)] | None = None
    reply: Thread | None = None


def now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def profile(
    display_name: str,
    description: str | None = None,
    avatar_blob: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The account's profile. Its record key is always ``self``."""
    record: dict[str, Any] = {"$type": PROFILE, "displayName": display_name}
    if description is not None:
        record["description"] = description
    if avatar_blob is not None:
        record["avatar"] = avatar_blob  # the $type: blob object from add_blob()
    return record


def no_messages() -> dict[str, Any]:
    """Nobody may message this account. Its record key is ``self``.

    Bluesky's messages are read by logging in, and there is no login here, so
    a message would never be seen. This takes the Message button away."""
    return {"$type": MESSAGES, "allowIncoming": "none"}


def post(
    text: str,
    *,
    created_at: str | None = None,
    langs: list[str] | None = None,
    reply: dict[str, Any] | None = None,
    image_blob: dict[str, Any] | None = None,
    image_alt: str = "",
) -> dict[str, Any]:
    """A post. Its record key is a TID. ``langs`` says what language it is in,
    ``reply`` what it answers (:func:`answer_to`), and ``image_blob`` puts one
    picture under it."""
    record: dict[str, Any] = {
        "$type": Post.nsid,
        "text": text,
        "createdAt": created_at or now_iso(),
    }
    if langs is not None:
        record["langs"] = langs
    if reply is not None:
        record["reply"] = reply
    if facets := links(text):
        record["facets"] = facets
    if image_blob is not None:
        record["embed"] = {
            "$type": "app.bsky.embed.images",
            "images": [{"image": image_blob, "alt": image_alt}],
        }
    return record


def answer_to(uri: str, cid: str, answered: Post) -> dict[str, Any]:
    """The ``reply`` of a post that answers ``answered``. The conversation it
    joins is the one that post says it is in, or the one it began."""
    parent = {"uri": uri, "cid": cid}
    root = answered.reply.root.plain() if answered.reply else parent
    return {"root": root, "parent": parent}


def links(text: str) -> list[dict[str, Any]]:
    """Mark the web addresses in ``text``. Bluesky shows an address as a link
    only where the post says one is. The offsets count UTF-8 bytes, not
    characters."""
    facets = []
    for found in re.finditer(r"\bhttps?://\w\S*", text):
        uri = _without_the_sentence(found[0])
        start = len(text[: found.start()].encode())
        facets.append(
            {
                "index": {"byteStart": start, "byteEnd": start + len(uri.encode())},
                "features": [{"$type": "app.bsky.richtext.facet#link", "uri": uri}],
            }
        )
    return facets


def _without_the_sentence(uri: str) -> str:
    """``uri`` less the punctuation after it. A closing bracket stays when the
    address opened it, as some of Wikipedia's do."""
    opened_by = {")": "(", "]": "[", "}": "{"}
    while (end := uri[-1]) in ".,;:!?'\">\u2026\u2019\u201d" or (
        end in opened_by and uri.count(end) > uri.count(opened_by[end])
    ):
        uri = uri[:-1]
    return uri


def follow(subject_did: str, *, created_at: str | None = None) -> dict[str, Any]:
    """A follow. Its record key is a TID."""
    return {
        "$type": "app.bsky.graph.follow",
        "subject": subject_did,
        "createdAt": created_at or now_iso(),
    }
