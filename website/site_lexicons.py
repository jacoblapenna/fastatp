"""The page of FastATP's own record types, at /docs/lexicons/.

The fields and the JSON are what `to_lexicon_json()` exports, so they are the
code's. What a field means is written here, and the build stops when a type
or a field has no words, or the words name one that is gone.
"""

from __future__ import annotations

import importlib
import inspect
import json
import pkgutil
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import fastatp.authz
from fastatp.lexicon import Lexicon

SRC = "website/lexicons.md"  # where the page pretends to live; no such file exists
TITLE = "FastATP's own record types"
DESCRIPTION = (
    "The four record types FastATP ships, for who may reach a peer and which keys speak "
    "for it: each one's fields and its full lexicon, generated from the code."
)

INTRO = """\
FastATP ships record types for one thing: who may reach a peer, and which
keys speak for it. They are the library's own plumbing, not schemas for
applications: a record type for your app is one you
[write yourself](../docs/FEATURES.md#lexicon-layer), under a domain you hold.

Each is an ordinary signed record in a peer's repo. The fields and the JSON
below are generated from the code when this site is built. The lexicons are
not yet published where atproto looks them up, so this page is where to read
them.
"""

# For each type, in the order the page tells them: what it is for, then what
# each field means.
WORDS: dict[str, tuple[str, dict[str, str]]] = {
    "com.fastatp.auth.capability": (
        "A grant: the peer whose repo it is in lets `subject` do what `actions` lists. "
        "It counts while the record is there and has not expired. Deleting it takes the "
        "grant back. It is for a gated repo: a public one lets anyone read, and asks for "
        "no grant.",
        {
            "subject": "The DID that is let in.",
            "actions": (
                "What it may do. FastATP checks for `subscribe`; an app may write and check "
                "others, such as `send`."
            ),
            "collections": (
                "The collections the grant was meant for. FastATP records this and does not "
                "enforce it: whoever is admitted can read the whole repo."
            ),
            "expires_at": "When it stops counting. Without it, when it is deleted.",
            "note": "Free text for people.",
            "wg_public_key": (
                "For a grant over a tunnel, the WireGuard key `subject` connects with; without "
                "it, nobody is admitted that way. A grant for a browser leaves it out."
            ),
        },
    ),
    "com.fastatp.auth.revocation": (
        "The note left behind when a capability ends, so that why it ended can still be "
        "read. It enforces nothing: the capability's absence does that.",
        {
            "subject": "The DID whose capability ended.",
            "capability_rkey": "The record key the capability had.",
            "capability_cid": "The CID of the capability, which says exactly which one it was.",
            "revoked_at": "When it ended.",
            "reason": "Free text. FastATP writes `revoked`, `expired` or `superseded`.",
        },
    ),
    "com.fastatp.auth.delegation": (
        "One identity vouching for another key, such as a phone's: `issuer` says that "
        "`subject` speaks for it. It counts while the record is in the issuer's repo. "
        "Deleting it takes the key's authority away, and that of every key it vouched for.",
        {
            "subject": "The DID vouched for, most often a device's `did:key`.",
            "issuer": "The DID vouching. It must be the one whose repo holds the record.",
            "expires_at": "When it stops counting. Without it, when it is deleted.",
            "scope": "Reserved. Nothing reads it yet.",
            "note": "Free text for people.",
            "served_at": (
                "Where the subject's repo is served, as an origin such as "
                "`https://host`. It says where to connect and vouches for nothing."
            ),
        },
    ),
    "com.fastatp.auth.attestation": (
        "Where a private channel can be reached, signed by the peer that offers it. A "
        "peer publishes one so that another can open a WireGuard tunnel to a repo and "
        "know who it belongs to.",
        {
            "context_id": "What the channel is for, such as the request it answers.",
            "ephemeral_did": "The DID the channel uses, made for this purpose.",
            "wg_public_key": "The channel's WireGuard key. It must match the one in `endpoint`.",
            "endpoint": "The address, as a `wg://` URI that carries the key.",
            "expires_at": "When the channel ends.",
        },
    ),
}


def shipped() -> dict[str, type[Lexicon]]:
    """Every record type FastATP defines, by NSID. A class read from a schema
    at run time also says it is from `fastatp`, but no module holds it."""
    for module in pkgutil.iter_modules(fastatp.authz.__path__, "fastatp.authz."):
        importlib.import_module(module.name)

    def below(cls: type[Lexicon]) -> Iterator[type[Lexicon]]:
        for sub in cls.__subclasses__():
            yield sub
            yield from below(sub)

    return {
        cls.nsid: cls
        for cls in below(Lexicon)
        if cls.__module__.startswith("fastatp.")
        and "nsid" in vars(cls)
        and getattr(sys.modules[cls.__module__], cls.__name__, None) is cls
    }


def kind(schema: dict[str, Any]) -> str:
    """A field's type in a few words: `string (did)`, `array of string (nsid)`."""
    if schema["type"] == "array":
        return f"array of {kind(schema['items'])}"
    return schema["type"] + (f" ({schema['format']})" if "format" in schema else "")


def section(cls: type[Lexicon], root: Path) -> list[str]:
    doc = cls.to_lexicon_json()
    record = doc["defs"]["main"]["record"]
    about, meanings = WORDS[cls.nsid]
    blank = [name for name, words in {"what it is for": about, **meanings}.items() if not words]
    if blank:
        raise ValueError(f"website/site_lexicons.py: {cls.nsid} has no words for {blank}")
    if set(meanings) != set(record["properties"]):
        odd = sorted(set(meanings) ^ set(record["properties"]))
        raise ValueError(f"website/site_lexicons.py: {cls.nsid} differs on {odd}")
    file = Path(inspect.getfile(cls)).resolve().relative_to(root).as_posix()
    line = inspect.getsourcelines(cls)[1]
    lines = [f"## `{cls.nsid}`", "", about, ""]
    for name, schema in record["properties"].items():
        needed = "required" if name in record.get("required", []) else "optional"
        lines.append(f"- `{name}`, {kind(schema)}, {needed}: {meanings[name]}")
    lines += ["", f"`{cls.__name__}` in [`{file}`](../{file}#L{line}). Its lexicon:", ""]
    lines += ["```json", json.dumps(doc, indent=2, ensure_ascii=False), "```", ""]
    return lines


def markdown(root: Path) -> str:
    types = shipped()
    if set(types) != set(WORDS):
        odd = sorted(set(types) ^ set(WORDS))
        raise ValueError(f"website/site_lexicons.py: the types it describes differ on {odd}")
    lines = [f"# {TITLE}", "", INTRO]
    for nsid in WORDS:
        lines += section(types[nsid], root)
    return "\n".join(lines)
