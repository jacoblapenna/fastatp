"""Lexicon base class, the process-global NSID registry, and record parsing.

A ``Lexicon`` subclass is a Pydantic model plus an NSID. The NSID becomes the
``$type`` field on the wire; ``parse_record()`` (used by ``Peer.verify``)
dispatches on ``$type`` back to the right class.
"""

from __future__ import annotations

import json
import types
from typing import Annotated, Any, ClassVar, TypeVar, Union, get_args, get_origin

from pydantic import BaseModel, ConfigDict, ValidationError, model_serializer, model_validator

from fastatp.exceptions import LexiconValidationError, UnknownLexicon
from fastatp.lex.types import WIRE, validate_nsid

_REGISTRY: dict[str, type[Lexicon]] = {}

L = TypeVar("L", bound="Lexicon")


def registered_lexicons() -> dict[str, type[Lexicon]]:
    """Snapshot of the process-global NSID -> class registry."""
    return dict(_REGISTRY)


def lookup_lexicon(nsid: str) -> type[Lexicon] | None:
    return _REGISTRY.get(nsid)


class Lexicon(BaseModel):
    """Base class for user-defined, atproto-conforming record types.

    Subclasses declare their NSID as a bare class attribute::

        class PressureReading(Lexicon):
            nsid = "com.example.telemetry.pressureReading"
            pressure_psi: int

    Subclasses register themselves globally by NSID at definition time; the
    last definition for an NSID wins (re-definition is allowed to support
    notebooks and hot reload).
    """

    model_config = ConfigDict(populate_by_name=True, extra="allow")

    nsid: ClassVar[str] = ""
    record_key: ClassVar[str] = "tid"  # lexicon record "key" clause

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)

    @classmethod
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        super().__pydantic_init_subclass__(**kwargs)
        if cls.__dict__.get("nsid"):
            try:
                validate_nsid(cls.nsid)
            except ValueError as e:
                raise LexiconValidationError(f"{cls.__name__}: invalid nsid: {e}") from None
            _REGISTRY[cls.nsid] = cls

    @model_validator(mode="before")
    @classmethod
    def _check_type_field(cls, data: Any) -> Any:
        if isinstance(data, dict) and "$type" in data:
            found = data["$type"]
            if found != cls.nsid:
                raise ValueError(f"$type mismatch: expected {cls.nsid!r}, got {found!r}")
            data = {k: v for k, v in data.items() if k != "$type"}
        return data

    @model_serializer(mode="wrap")
    def _serialize_with_type(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        return {"$type": type(self).nsid, **data}

    # --- wire helpers ---------------------------------------------------

    def to_json_dict(self) -> dict[str, Any]:
        """JSON-mode dict including ``$type``; omitted optionals are dropped."""
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)

    def to_json(self) -> str:
        return json.dumps(self.to_json_dict(), separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_json_dict(cls: type[L], data: dict[str, Any]) -> L:
        """Read a record as it came off the wire, as the lexicon reads it.

        Stricter than building one in code (``Reading(pressure_psi="14")``
        still converts): an integer is an integer and not a string or a
        boolean, a boolean is a boolean, a link is ``{"$link": ...}`` and
        not a bare string, and an explicit ``null`` is refused for a field
        the lexicon does not list as nullable, which a field typed
        ``X | None`` is not. That is what the atproto reference
        validator and the Rust core do, so a Python peer takes no record the
        document it exports refuses.
        """
        try:
            _refuse_nulls(cls, data, "")
            return cls.model_validate(data, strict=True, context={WIRE: True})
        except LexiconValidationError:
            raise
        except Exception as e:
            raise LexiconValidationError(f"{cls.nsid}: {e}") from e

    def to_dag_cbor(self) -> bytes:
        """Canonical DAG-CBOR bytes of this record (atproto data-model forms)."""
        from fastatp import dagcbor, datamodel

        return dagcbor.encode(datamodel.from_json(self.to_json_dict()))

    def cid(self) -> Any:
        """The record's CID (CIDv1, dag-cbor, sha-256) — identical to atproto."""
        from fastatp.cid import CID

        return CID.for_dag_cbor(self.to_dag_cbor())

    # --- schema bridge (implemented in fastatp.lex.schema) ----------------

    @classmethod
    def to_lexicon_json(cls) -> dict[str, Any]:
        """Emit a valid ``lexicon: 1`` schema document for this class."""
        from fastatp.lex.schema import class_to_lexicon_json

        return class_to_lexicon_json(cls)


def _refuse_nulls(model: type[BaseModel], data: Any, where: str) -> None:
    """Refuse an explicit null in a field ``model`` declares, at any depth.

    Pydantic takes ``null`` for a field typed ``X | None``. A class written
    by hand exports such a field as optional and never as nullable, so on the
    wire it may be left out and may not be null. A model built from a lexicon
    document says by its own annotations which fields are nullable, and is
    left to them. A field typed ``Any`` is the lexicon's ``unknown``, where
    null is a value like any other, so nothing inside one is looked at.
    """
    if not isinstance(data, dict) or _built_from_a_document(model):
        return
    for name, field in model.model_fields.items():
        key = field.alias if field.alias in data else name
        if key not in data:
            continue
        value = data[key]
        if value is None:
            raise LexiconValidationError(
                f"{getattr(model, 'nsid', '') or model.__name__}: {where}{key} is null, and the "
                "lexicon does not list it as nullable: leave the field out"
            )
        _refuse_nulls_in(field.annotation, value, f"{where}{key}.")


def _refuse_nulls_in(annotation: Any, value: Any, where: str) -> None:
    annotation = _bare(annotation)
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        members = [_bare(a) for a in get_args(annotation) if a is not type(None)]
        if len(members) == 1:
            _refuse_nulls_in(members[0], value, where)
        elif isinstance(value, dict):
            _refuse_nulls_in_a_union(members, value, where)
    elif origin is list and isinstance(value, list):
        (item,) = get_args(annotation) or (Any,)
        for n, each in enumerate(value):
            _refuse_nulls_in(item, each, f"{where}{n}.")
    elif isinstance(annotation, type) and issubclass(annotation, BaseModel):
        _refuse_nulls(annotation, value, where)


def _bare(annotation: Any) -> Any:
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    return annotation


def _refuse_nulls_in_a_union(members: list[Any], value: dict[str, Any], where: str) -> None:
    models = [m for m in members if isinstance(m, type) and issubclass(m, BaseModel)]
    if len(models) != len(members):
        return  # not a union of objects: Pydantic's own checks are all there is
    named = value.get("$type")
    if isinstance(named, str):
        named = named.removesuffix("#main")
    for member in models:
        if named is not None and getattr(member, "nsid", None) == named:
            _refuse_nulls(member, value, where)  # the member the value says it is
            return
    # The value names no member here. It is good only if some member takes
    # it whole, read as the wire is read, nulls included.
    for member in models:
        try:
            _refuse_nulls(member, value, where)
            member.model_validate(value, strict=True, context={WIRE: True})
        except (ValidationError, LexiconValidationError):
            # one member refusing is not the answer; all of them is
            continue
        return
    raise LexiconValidationError(
        f"{where.removesuffix('.')}: no member of the union takes this value "
        "as its lexicon reads it"
    )


def _built_from_a_document(model: type[BaseModel]) -> bool:
    """Whether a ``LexiconCatalog`` made this model from a lexicon document."""
    return hasattr(model, "__lexicon_catalog__") or hasattr(model, "__lexicon_ref__")


def parse_record(data: dict[str, Any]) -> Lexicon:
    """Dispatch a ``$type``-carrying dict to its registered Lexicon class."""
    if not isinstance(data, dict):
        raise LexiconValidationError("record must be a JSON object")
    nsid = data.get("$type")
    if not isinstance(nsid, str):
        raise LexiconValidationError("record is missing its $type field")
    cls = _REGISTRY.get(nsid)
    if cls is None:
        raise UnknownLexicon(f"no Lexicon registered for {nsid!r}")
    return cls.from_json_dict(data)
