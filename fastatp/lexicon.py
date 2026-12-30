"""Lexicon base class, the process-global NSID registry, and record parsing.

A ``Lexicon`` subclass is a Pydantic model plus an NSID. The NSID becomes the
``$type`` field on the wire; ``parse_record()`` (used by ``Peer.verify``)
dispatches on ``$type`` back to the right class.
"""

from __future__ import annotations

import json
import types
from datetime import datetime
from typing import Annotated, Any, ClassVar, TypeVar, Union, get_args, get_origin

from pydantic import BaseModel, ConfigDict, ValidationError, model_serializer, model_validator

from fastatp._stack import levels, with_room
from fastatp.datamodel import MAX_DEPTH
from fastatp.exceptions import LexiconValidationError, UnknownLexicon
from fastatp.lex.types import WIRE, validate_datetime, validate_nsid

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

    A record keeps the fields its class does not name, so a record from a
    newer writer is written back whole. A nested object does too when its
    model was generated from a lexicon document; a nested model of your
    own keeps them only with ``model_config = ConfigDict(extra="allow")``,
    and drops them otherwise (pydantic's default). The Rust derive keeps
    them in a ``#[lexicon(rest)]`` field.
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
            # ``nsid#main`` is the long spelling of ``nsid``
            if found != cls.nsid and found != f"{cls.nsid}#main":
                raise ValueError(f"$type mismatch: expected {cls.nsid!r}, got {found!r}")
            data = {k: v for k, v in data.items() if k != "$type"}
        return data

    @model_serializer(mode="wrap")
    def _serialize_with_type(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        if isinstance(data, dict) and not _built_from_a_document(type(self)):
            data = _name_union_members(self, data, type(self).nsid)
        return {"$type": type(self).nsid, **data}

    # --- wire helpers ---------------------------------------------------

    def to_json_dict(self) -> dict[str, Any]:
        """JSON-mode dict including ``$type``; omitted optionals are dropped."""
        return with_room(
            levels(self),
            lambda: self.model_dump(mode="json", by_alias=True, exclude_none=True),
        )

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
        ``X | None`` is not. A field typed ``datetime`` is the one place
        a string is what the lexicon wants: it takes an atproto datetime
        string and nothing looser. That is what the atproto reference
        validator and the Rust core do, so a Python peer takes no record the
        document it exports refuses.
        """
        depth = levels(data)
        if depth > MAX_DEPTH:
            raise LexiconValidationError(f"{cls.nsid}: data is nested too deeply")

        def read() -> L:
            dated = _wire_datetimes(cls, data, "")
            _refuse_nulls(cls, dated, "")
            return cls.model_validate(dated, strict=True, context={WIRE: True})

        try:
            return with_room(depth, read)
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


def _name_union_members(held: BaseModel, data: dict[str, Any], root: str) -> dict[str, Any]:
    """``data``, the record ``held`` was written as, with every nested
    model that sits in a union given the ``$type`` a union's value needs.

    A ``Lexicon`` class writes its own ``$type``. A plain nested model has
    none to write: it is a definition inside the record's document, named
    only there. Held in a union it must still say which member it is, or
    the record is one no reader takes, this class included. It goes by the
    name the export gives its definition in ``root``, the record's NSID.
    """
    named = dict(data)
    for name, field in type(held).model_fields.items():
        key = field.alias if field.alias in data else name
        if key in data:
            named[key] = _name_in(field.annotation, getattr(held, name, None), data[key], root)
    return named


def _name_in(annotation: Any, held: Any, data: Any, root: str) -> Any:
    annotation = _bare(annotation)
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        members = [_bare(a) for a in get_args(annotation) if a is not type(None)]
        if len(members) == 1:
            return _name_in(members[0], held, data, root)
        # the member the union declares, which a subclass of it stands in
        # for: the name written is the one the reader looks for
        member = next(
            (m for m in members if isinstance(m, type) and isinstance(held, m)),
            None,
        )
        if member is None or not _plain_model(held) or not isinstance(data, dict):
            return data  # a record names itself; anything else is not ours to name
        fields = _name_union_members(held, data, root)
        fields.pop("$type", None)  # whatever it held, the definition's name is the one
        return {"$type": _type_name(member, root), **fields}
    if origin is list and isinstance(held, list) and isinstance(data, list):
        (item,) = get_args(annotation) or (Any,)
        return [_name_in(item, h, d, root) for h, d in zip(held, data, strict=False)]
    if (
        isinstance(annotation, type)
        and issubclass(annotation, BaseModel)
        and _plain_model(held)
        and isinstance(data, dict)
    ):
        return _name_union_members(held, data, root)
    return data  # unknown data, a model in it included, is written as it is


def _plain_model(held: Any) -> bool:
    """A nested model written by hand: not a record, which names itself and
    sees to its own fields, and not one a catalog built, which does too."""
    return (
        isinstance(held, BaseModel)
        and not isinstance(held, Lexicon)
        and not _built_from_a_document(type(held))
    )


def _wire_datetimes(model: type[BaseModel], data: Any, root: str) -> Any:
    """``data`` with the string in every field ``model`` types ``datetime``
    read as the datetime it spells, at any depth.

    A field typed ``datetime`` exports as a string with the format
    ``datetime``, and is written as one. Reading is strict, and strictly a
    string is not a ``datetime``, so the wire's own spelling would be
    refused. It is read here by the lexicon's rule for that format, which
    is narrower than Pydantic's. Nothing else is touched, and what is not a
    valid datetime string is refused. A model built from a lexicon document
    holds its datetimes as checked strings and is left alone.

    A ``datetime`` holds less than the format allows, which is the cost of
    choosing the type: digits past the microsecond are dropped, and a year
    0000 datetime, which Python cannot hold, is refused. A class that must
    keep every digit types the field ``Datetime``, the checked string.
    """
    if not isinstance(data, dict) or _built_from_a_document(model):
        return data
    root = getattr(model, "nsid", "") or root
    read = dict(data)
    for name, field in model.model_fields.items():
        key = field.alias if field.alias in data else name
        if key in data:
            read[key] = _wire_datetimes_in(field.annotation, data[key], root, str(key))
    return read


def _wire_datetimes_in(annotation: Any, value: Any, root: str, where: str) -> Any:
    annotation = _bare(annotation)
    origin = get_origin(annotation)
    if annotation is datetime:
        if not isinstance(value, str):
            return value  # the strict read says what is wrong with it
        try:
            return datetime.fromisoformat(validate_datetime(value))
        except ValueError as e:
            raise LexiconValidationError(f"{where}: not an atproto datetime: {e}") from None
    if origin in (Union, types.UnionType):
        members = [_bare(a) for a in get_args(annotation) if a is not type(None)]
        if len(members) == 1:
            return _wire_datetimes_in(members[0], value, root, where)
        named = value.get("$type") if isinstance(value, dict) else None
        for member in members:
            if (
                isinstance(named, str)
                and isinstance(member, type)
                and issubclass(member, BaseModel)
                and named.removesuffix("#main") == _type_name(member, root)
            ):
                return _wire_datetimes(member, value, root)
        return value  # names no member: the union's own check refuses it
    if origin is list and isinstance(value, list):
        (item,) = get_args(annotation) or (Any,)
        return [
            _wire_datetimes_in(item, each, root, f"{where}.{n}") for n, each in enumerate(value)
        ]
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return _wire_datetimes(annotation, value, root)
    return value


def _refuse_nulls(model: type[BaseModel], data: Any, where: str, root: str = "") -> None:
    """Refuse an explicit null in a field ``model`` declares, at any depth.

    Pydantic takes ``null`` for a field typed ``X | None``. A class written
    by hand exports such a field as optional and never as nullable, so on the
    wire it may be left out and may not be null. A model built from a lexicon
    document says by its own annotations which fields are nullable, and is
    left to them. A field typed ``Any`` is the lexicon's ``unknown``, where
    null is a value like any other, so nothing inside one is looked at.

    The same walk holds a union to its ``$type`` (see
    ``_check_a_union``). ``root`` is the NSID of the document the walk is
    in, which a nested definition's ``$type`` is spelled against.
    """
    if not isinstance(data, dict) or _built_from_a_document(model):
        return
    root = getattr(model, "nsid", "") or root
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
        _refuse_nulls_in(field.annotation, value, f"{where}{key}.", root)


def _refuse_nulls_in(annotation: Any, value: Any, where: str, root: str) -> None:
    annotation = _bare(annotation)
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType):
        members = [_bare(a) for a in get_args(annotation) if a is not type(None)]
        if len(members) == 1:
            _refuse_nulls_in(members[0], value, where, root)
        else:
            _check_a_union(members, value, where, root)
    elif origin is list and isinstance(value, list):
        (item,) = get_args(annotation) or (Any,)
        for n, each in enumerate(value):
            _refuse_nulls_in(item, each, f"{where}{n}.", root)
    elif isinstance(annotation, type) and issubclass(annotation, BaseModel):
        _refuse_nulls(annotation, value, where, root)


def _bare(annotation: Any) -> Any:
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    return annotation


def _check_a_union(members: list[Any], value: Any, where: str, root: str) -> None:
    """Hold a union's value to the lexicon's rule: an object that names its
    ``$type``, read as the member it names and as no other.

    Left to itself Pydantic tries each member in turn and keeps one that
    fits, so a value with no ``$type`` passed if some member took its
    fields, and a value that named one member and failed it could be read
    as another. A class written by hand can hold only the members it lists,
    so a ``$type`` that names none of them is refused: the document the
    class exports says the union is closed.
    """
    models = [m for m in members if isinstance(m, type) and issubclass(m, BaseModel)]
    if len(models) != len(members):
        return  # not a union of objects: Pydantic's own checks are all there is
    at = where.removesuffix(".")
    if isinstance(value, BaseModel):
        return  # built in code and passed through, not read off the wire
    if not isinstance(value, dict):
        raise LexiconValidationError(f"{at}: a union's value is an object")
    named = value.get("$type")
    if not isinstance(named, str):
        raise LexiconValidationError(
            f"{at}: a union's value names its $type, and this one has none"
        )
    for member in models:
        name = _type_name(member, root)
        # only a main definition has the long spelling ``nsid#main``
        if named != name and ("#" in name or named != f"{name}#main"):
            continue
        _refuse_nulls(member, value, where, root)
        try:
            member.model_validate(value, strict=True, context={WIRE: True})
        except ValidationError as e:
            raise LexiconValidationError(f"{at}: not a valid {named}: {e}") from e
        return
    raise LexiconValidationError(f"{at}: the union has no member named {named!r}")


def _type_name(model: type[BaseModel], root: str) -> str:
    """The ``$type`` a union member goes by: a record's NSID, or for a
    nested model the name the export gives its definition in ``root``. A
    model a catalog built from a document already knows its own."""
    ref = getattr(model, "__lexicon_ref__", "")
    if ref:
        return str(ref)
    nsid = getattr(model, "nsid", "")
    if nsid:
        return str(nsid)
    return f"{root}#{model.__name__[:1].lower()}{model.__name__[1:]}"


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
    # ``nsid#main`` is the long spelling of ``nsid``
    cls = _REGISTRY.get(nsid.removesuffix("#main"))
    if cls is None:
        raise UnknownLexicon(f"no Lexicon registered for {nsid!r}")
    return cls.from_json_dict(data)
