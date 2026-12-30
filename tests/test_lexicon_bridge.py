"""Codegen (lexicon JSON -> Pydantic) and export (Pydantic -> lexicon JSON)."""

from datetime import UTC, datetime
from typing import Annotated, Any

import pytest
from pydantic import BaseModel as _BM
from pydantic import ValidationError

from fastatp.datamodel import MAX_DEPTH
from fastatp.exceptions import LexiconExportError, LexiconValidationError
from fastatp.lex.schema import LexiconCatalog, LexiconDoc, from_lexicon_json
from fastatp.lex.types import (
    Bytes,
    CidLink,
    Datetime,
    Did,
    MaxGraphemes,
    MaxLength,
    MinLength,
    Tid,
)
from fastatp.lexicon import Lexicon, lookup_lexicon, parse_record
from tests.conftest import ATPROTO_LEXICONS


@pytest.fixture(scope="module")
def catalog() -> LexiconCatalog:
    assert ATPROTO_LEXICONS.is_dir(), f"lexicon corpus missing at {ATPROTO_LEXICONS}"
    cat = LexiconCatalog()
    count = cat.add_directory(ATPROTO_LEXICONS)
    assert count > 50
    return cat


def test_codegen_all_atproto_models(catalog):
    """Every com.atproto def with a runtime shape becomes a model."""
    built = 0
    for nsid, doc in catalog.docs().items():
        for defname, defn in doc.defs.items():
            if defn.type in ("record", "object", "string", "token"):
                model = catalog.model_for(f"{nsid}#{defname}", nsid)
                assert model is not None
                built += 1
    assert built > 40


def test_codegen_record_registers(catalog):
    model = catalog.model_for("com.atproto.lexicon.schema")
    assert issubclass(model, Lexicon)
    assert model.nsid == "com.atproto.lexicon.schema"
    inst = model(lexicon=1)
    assert lookup_lexicon("com.atproto.lexicon.schema") is model
    dumped = inst.to_json_dict()
    assert dumped["$type"] == "com.atproto.lexicon.schema"
    assert dumped["lexicon"] == 1


def test_codegen_object_model_validates(catalog):
    strong_ref = catalog.model_for("com.atproto.repo.strongRef")
    ref = strong_ref.model_validate(
        {
            "uri": "at://did:plc:asdf123/com.atproto.feed.post/self",
            "cid": "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a",
        }
    )
    assert ref.uri.startswith("at://")
    with pytest.raises(ValidationError):
        strong_ref.model_validate({"uri": "not-an-at-uri", "cid": "bafyre..."})


class Reading(Lexicon):
    """A pressure reading from an edge sensor."""

    nsid = "com.example.telemetry.pressureReading"
    pressure_psi: int
    timestamp: Datetime
    note: Annotated[str, MaxGraphemes(200), MaxLength(800)] | None = None


class Task(Lexicon):
    nsid = "com.example.agent.task"
    assigned_to: Did
    context_id: Tid
    payload_ref: CidLink | None = None
    raw: Bytes | None = None


def test_registry_dispatch():
    rec = parse_record(
        {
            "$type": "com.example.telemetry.pressureReading",
            "pressure_psi": 1450,
            "timestamp": "2026-07-02T12:00:00Z",
        }
    )
    assert isinstance(rec, Reading)
    assert rec.pressure_psi == 1450


def test_type_mismatch_rejected():
    with pytest.raises(LexiconValidationError):
        Reading.from_json_dict(
            {"$type": "com.other.thing", "pressure_psi": 1, "timestamp": "2026-07-02T12:00:00Z"}
        )


def test_export_valid_doc():
    doc = Reading.to_lexicon_json()
    assert doc["lexicon"] == 1
    assert doc["id"] == Reading.nsid
    main = doc["defs"]["main"]
    assert main["type"] == "record"
    props = main["record"]["properties"]
    assert props["pressure_psi"] == {"type": "integer"}
    assert props["timestamp"] == {"type": "string", "format": "datetime"}
    assert props["note"] == {"type": "string", "maxLength": 800, "maxGraphemes": 200}
    assert sorted(main["record"]["required"]) == ["pressure_psi", "timestamp"]
    # export validates as a proper lexicon: 1 doc
    LexiconDoc.from_json_dict(doc)


def test_export_import_round_trip():
    doc = Task.to_lexicon_json()
    regenerated = from_lexicon_json(doc)
    assert regenerated.to_lexicon_json() == doc


def test_export_rejects_floats():
    class BadFloat(Lexicon):
        nsid = "com.example.test.badFloat"
        value: float

    with pytest.raises(LexiconExportError, match="float"):
        BadFloat.to_lexicon_json()


def test_export_rejects_typed_dict_values():
    class BadMap(Lexicon):
        nsid = "com.example.test.badMap"
        counts: dict[str, int]

    with pytest.raises(LexiconExportError):
        BadMap.to_lexicon_json()


def test_grapheme_and_byte_constraints():
    # 4 family emoji = 4 graphemes but many bytes
    Reading(pressure_psi=1, timestamp="2026-07-02T12:00:00Z", note="👨‍👩‍👧‍👧" * 4)
    with pytest.raises(ValidationError):
        Reading(pressure_psi=1, timestamp="2026-07-02T12:00:00Z", note="x" * 201)
    with pytest.raises(ValidationError):  # 801 bytes but only 267 graphemes
        Reading(pressure_psi=1, timestamp="2026-07-02T12:00:00Z", note="é" * 401)


def test_length_limits_count_the_items_of_a_list_and_the_bytes_of_bytes():
    # Lexicon's maxLength and minLength count items on an array and bytes
    # on bytes; the palette's markers say so in the document and refuse
    # the same values the document does
    class Tagged(Lexicon):
        nsid = "com.example.test.tagged"
        tags: Annotated[list[str], MinLength(1), MaxLength(2)]
        digest: Annotated[Bytes, MinLength(1), MaxLength(3)] | None = None

    props = Tagged.to_lexicon_json()["defs"]["main"]["record"]["properties"]
    assert props["tags"] == {
        "type": "array",
        "items": {"type": "string"},
        "minLength": 1,
        "maxLength": 2,
    }
    assert props["digest"] == {"type": "bytes", "minLength": 1, "maxLength": 3}

    # items are counted, not their bytes: two long strings fit
    Tagged(tags=["é" * 50, "é" * 50], digest=Bytes(b"abc"))
    regenerated = from_lexicon_json(Tagged.to_lexicon_json())
    # the regenerated model writes the same document back
    assert regenerated.to_lexicon_json() == Tagged.to_lexicon_json()
    for model in (Tagged, regenerated):
        with pytest.raises(ValidationError, match="2 items"):
            model.model_validate({"tags": ["a", "b", "c"]})
        with pytest.raises(ValidationError):
            model.model_validate({"tags": []})
        with pytest.raises(ValidationError):
            model.model_validate({"tags": ["a"], "digest": Bytes(b"abcd")})
        with pytest.raises(ValidationError):
            model.model_validate({"tags": ["a"], "digest": Bytes(b"")})


def test_datetime_coercion():

    rec = Reading(pressure_psi=1, timestamp=datetime(2026, 7, 2, 12, 0, tzinfo=UTC))
    assert rec.timestamp == "2026-07-02T12:00:00Z"
    with pytest.raises(ValidationError):
        Reading(pressure_psi=1, timestamp=datetime(2026, 7, 2, 12, 0))  # naive


class Inner(Lexicon):
    nsid = "com.example.test.inner"
    tag: str


class Other(Lexicon):
    nsid = "com.example.test.other"
    tag: str


class NestedPart(_BM):
    label: str
    weight: int


class Outer(Lexicon):
    """Outer record exercising union, nested model, literals, arrays."""

    nsid = "com.example.test.outer"
    child: Inner | Other
    part: NestedPart
    mode: "list[str]"
    level: Annotated[int, None] = 0
    kind: "str" = "plain"


def test_export_union_and_nested():

    doc = Outer.to_lexicon_json()
    props = doc["defs"]["main"]["record"]["properties"]
    assert props["child"] == {
        "type": "union",
        "refs": ["com.example.test.inner", "com.example.test.other"],
        "closed": True,
    }
    assert props["part"] == {"type": "ref", "ref": "#nestedPart"}
    assert doc["defs"]["nestedPart"]["type"] == "object"
    assert props["mode"] == {"type": "array", "items": {"type": "string"}}
    assert props["level"] == {"type": "integer", "default": 0}
    assert props["kind"] == {"type": "string", "default": "plain"}
    # regenerating from the export is itself a valid, loadable lexicon
    LexiconDoc.from_json_dict(doc)


def test_export_literals_and_unknown():
    from typing import Any, Literal

    class Enums(Lexicon):
        nsid = "com.example.test.enums"
        color: Literal["red", "green"]
        size: Literal[1, 2, 3]
        blob_of_stuff: Any

    props = Enums.to_lexicon_json()["defs"]["main"]["record"]["properties"]
    assert props["color"] == {"type": "string", "enum": ["red", "green"]}
    assert props["size"] == {"type": "integer", "enum": [1, 2, 3]}
    assert props["blob_of_stuff"] == {"type": "unknown"}


def test_export_error_cases():
    from typing import Literal

    class BadUnion(Lexicon):
        nsid = "com.example.test.badUnion"
        v: "int | str"

    with pytest.raises(LexiconExportError):
        BadUnion.to_lexicon_json()

    class BadLiteral(Lexicon):
        nsid = "com.example.test.badLiteral"
        v: Literal["a", 1]

    with pytest.raises(LexiconExportError):
        BadLiteral.to_lexicon_json()

    class BadSet(Lexicon):
        nsid = "com.example.test.badSet"
        v: set[str]

    with pytest.raises(LexiconExportError):
        BadSet.to_lexicon_json()

    class NoNsid(Lexicon):
        v: int

    with pytest.raises(LexiconExportError):
        NoNsid.to_lexicon_json()


def test_codegen_union_and_token(catalog):
    from fastatp.lex.schema import LexiconCatalog

    cat = LexiconCatalog()
    cat.add(
        {
            "lexicon": 1,
            "id": "com.example.test.tokens",
            "defs": {
                "main": {
                    "type": "record",
                    "key": "tid",
                    "record": {
                        "type": "object",
                        "properties": {
                            "state": {"type": "ref", "ref": "#stateActive"},
                            "extra": {
                                "type": "union",
                                "refs": ["#detail"],
                            },
                        },
                    },
                },
                "stateActive": {"type": "token", "description": "the active state"},
                "detail": {
                    "type": "object",
                    "properties": {"note": {"type": "string"}},
                },
            },
        }
    )
    model = cat.model_for("com.example.test.tokens")
    inst = model.model_validate(
        {
            "state": "com.example.test.tokens#stateActive",
            "extra": {"$type": "com.example.test.tokens#detail", "note": "hi"},
        }
    )
    assert inst.state == "com.example.test.tokens#stateActive"
    assert inst.extra.note == "hi"
    with pytest.raises(ValidationError):
        model.model_validate({"state": "com.example.test.tokens#other"})
    # open union tolerates unknown $type as raw data
    loose = model.model_validate(
        {"state": "com.example.test.tokens#stateActive", "extra": {"$type": "com.x.y", "z": 1}}
    )
    assert loose.extra == {"$type": "com.x.y", "z": 1}
    # union values must be objects with $type
    with pytest.raises(ValidationError):
        model.model_validate({"extra": "nope"})
    with pytest.raises(ValidationError):
        model.model_validate({"extra": {"note": "missing type"}})


def test_model_for_unsupported_def(catalog):
    with pytest.raises(LexiconValidationError):
        catalog.model_for("com.atproto.server.createSession")  # procedure def
    with pytest.raises(LexiconValidationError):
        catalog.model_for("com.atproto.not.real")
    with pytest.raises(LexiconValidationError):
        catalog.doc("com.atproto.not.real")


def test_from_lexicon_json_requires_main():
    with pytest.raises(LexiconValidationError):
        from_lexicon_json(
            {"lexicon": 1, "id": "com.example.test.nomain", "defs": {"x": {"type": "string"}}}
        )


def test_a_field_the_language_does_not_name_is_passed_over():
    """The atproto reference's lexicon schemas are not strict: a document
    with more in it than the language names is still that lexicon. One read
    from the record it is published as has a ``$type`` at least."""
    from pydantic import ValidationError

    from fastatp.lex.schema import LexiconDoc

    doc = {
        "$type": "com.atproto.lexicon.schema",
        "lexicon": 1,
        "id": "com.example.thing",
        "defs": {
            "main": {
                "type": "record",
                "key": "tid",
                "x-note": True,
                "record": {
                    "type": "object",
                    "properties": {"name": {"type": "string", "x-ui": "wide"}},
                },
            }
        },
    }
    parsed = LexiconDoc.model_validate(doc)
    assert parsed.id == "com.example.thing"
    # and it is kept, not dropped: the document read is the document written
    assert parsed.model_dump(by_alias=True, exclude_none=True) == doc
    # what the language does name is still held to it
    doc["defs"]["main"]["record"]["properties"]["name"]["maxLength"] = "300"
    with pytest.raises(ValidationError, match="maxLength"):
        LexiconDoc.model_validate(doc)


def test_a_union_of_nested_models_is_named_by_the_definition():
    """A nested model has no NSID of its own: in a union it goes by the
    name the export gives its definition, and must say so off the wire."""

    class Square(_BM):
        side: int

    class Circle(_BM):
        radius: int

    class Drawing(Lexicon):
        nsid = "com.example.test.drawing"
        shape: Square | Circle

    doc = Drawing.to_lexicon_json()
    assert doc["defs"]["main"]["record"]["properties"]["shape"] == {
        "type": "union",
        "refs": ["#square", "#circle"],
        "closed": True,
    }
    read = Drawing.from_json_dict({"shape": {"$type": f"{Drawing.nsid}#circle", "radius": 2}})
    assert isinstance(read.shape, Circle)
    for shape in (
        {"radius": 2},
        {"$type": f"{Drawing.nsid}#triangle", "radius": 2},
        {"$type": f"{Drawing.nsid}#square", "radius": 2},
    ):
        with pytest.raises(LexiconValidationError):
            Drawing.from_json_dict({"shape": shape})
    # only a main definition has the long spelling
    with pytest.raises(LexiconValidationError):
        Drawing.from_json_dict({"shape": {"$type": f"{Drawing.nsid}#circle#main", "radius": 2}})
    # built in code, a member is the object itself and needs no name
    assert Drawing(shape=Circle(radius=2)).shape.radius == 2


def test_parse_record_reads_the_long_spelling_of_a_type():
    record = parse_record({"$type": f"{Inner.nsid}#main", "tag": "x"})
    assert isinstance(record, Inner)


def test_a_hand_written_union_takes_a_member_a_catalog_built():
    """A model built from another document goes by that document's name,
    not by one made up from the class around it."""
    catalog = LexiconCatalog()
    catalog.add(
        {
            "lexicon": 1,
            "id": "com.example.test.shapes",
            "defs": {
                "oval": {
                    "type": "object",
                    "required": ["width"],
                    "properties": {"width": {"type": "integer"}},
                }
            },
        }
    )
    oval = catalog.model_for("com.example.test.shapes#oval")

    class Sketch(Lexicon):
        nsid = "com.example.test.sketch"
        shape: oval | Inner  # type: ignore[valid-type]

    read = Sketch.from_json_dict({"shape": {"$type": "com.example.test.shapes#oval", "width": 3}})
    assert read.shape.width == 3
    with pytest.raises(LexiconValidationError):
        Sketch.from_json_dict({"shape": {"$type": "com.example.test.shapes#oval", "width": "3"}})
    with pytest.raises(LexiconValidationError):
        Sketch.from_json_dict({"shape": {"$type": "com.example.test.sketch#oval", "width": 3}})


TREE = {
    "lexicon": 1,
    "id": "com.example.test.tree",
    "defs": {
        "main": {
            "type": "record",
            "key": "tid",
            "record": {
                "type": "object",
                "required": ["root"],
                "properties": {"root": {"type": "ref", "ref": "#node"}},
            },
        },
        "node": {
            "type": "object",
            "required": ["n"],
            "properties": {
                "n": {"type": "integer"},
                "kids": {"type": "array", "items": {"type": "ref", "ref": "#node"}},
                "next": {"type": "union", "refs": ["#node", "#leaf"], "closed": True},
            },
        },
        "leaf": {
            "type": "object",
            "required": ["v"],
            "properties": {"v": {"type": "string"}, "back": {"type": "ref", "ref": "#node"}},
        },
    },
}


def test_a_definition_that_refers_to_itself_is_checked_all_the_way_down():
    """A node holds nodes: directly, in an array, through a union, and by
    way of another definition that points back. Each is checked however
    deep it sits, where the inner ones used to be taken as they came."""
    tree = LexiconCatalog()
    tree.add(TREE)
    model = tree.model_for("com.example.test.tree")
    node, leaf = "com.example.test.tree#node", "com.example.test.tree#leaf"

    read = model.from_json_dict(
        {
            "root": {
                "n": 1,
                "kids": [{"n": 2, "kids": [{"n": 3}]}],
                "next": {"$type": leaf, "v": "x", "back": {"n": 4}},
            }
        }
    )
    assert read.root.kids[0].kids[0].n == 3  # a model, not a dict
    assert read.root.next.back.n == 4

    for name, root in [
        (
            "a string for an integer, three nodes down",
            {"n": 1, "kids": [{"n": 2, "kids": [{"n": "3"}]}]},
        ),
        ("a node with no n, three nodes down", {"n": 1, "kids": [{"n": 2, "kids": [{}]}]}),
        (
            "a bad node behind another definition",
            {"n": 1, "next": {"$type": leaf, "v": "x", "back": {"n": "4"}}},
        ),
        (
            "a bad node inside a union inside a union",
            {"n": 1, "next": {"$type": node, "n": 2, "next": {"$type": node}}},
        ),
        (
            "a union member with no $type, two down",
            {"n": 1, "next": {"$type": node, "n": 2, "next": {"n": 3}}},
        ),
    ]:
        with pytest.raises(LexiconValidationError):
            model.from_json_dict({"root": root})
            pytest.fail(f"took {name}")

    # built in code, it is the same check without the wire's strictness
    with pytest.raises(ValidationError):
        model(root={"n": 1, "kids": [{"n": 2, "kids": [{"n": "three"}]}]})

    # however deep the value goes, the answer is a refusal or a record,
    # never a crash
    deep: dict = {"n": 0}
    for _ in range(5000):
        deep = {"n": 0, "kids": [deep]}
    with pytest.raises(LexiconValidationError):
        model.from_json_dict({"root": deep})


@pytest.mark.parametrize("cycle", [1, 16])
def test_the_deepest_record_needs_no_more_stack_than_a_small_thread_has(cycle):
    """A record as deep as the wire allows is one any peer may send. Read
    with the whole stack it needs taken from the thread it arrived on, it
    ended the process: a Windows thread has one or two megabytes."""
    import threading

    defs: dict = {
        f"node{n}": {
            "type": "object",
            "properties": {"kid": {"type": "ref", "ref": f"#node{(n + 1) % cycle}"}},
        }
        for n in range(cycle)
    }
    defs["main"] = {
        "type": "record",
        "key": "any",
        "record": {
            "type": "object",
            "properties": {"root": {"type": "ref", "ref": "#node0"}},
        },
    }
    catalog = LexiconCatalog()
    catalog.add({"lexicon": 1, "id": "com.example.deepest", "defs": defs})
    model = catalog.model_for("com.example.deepest")

    def nested(objects: int) -> dict:
        value: dict = {}
        for _ in range(objects - 1):
            value = {"kid": value}
        return {"$type": "com.example.deepest", "root": value}

    found: list = []

    def on_a_small_thread() -> None:
        record = model.from_json_dict(nested(252))
        try:
            value, objects = record.to_json_dict()["root"], 0
        except ValueError:
            # pydantic writes to a depth of its own, less on Windows
            found.append(252)
        else:
            while value is not None:
                value, objects = value.get("kid"), objects + 1
            found.append(objects)
        try:
            model.from_json_dict(nested(MAX_DEPTH + 1))
        except LexiconValidationError as e:
            found.append(str(e))

    before = threading.stack_size(1024 * 1024)
    try:
        thread = threading.Thread(target=on_a_small_thread)
        thread.start()
    finally:
        threading.stack_size(before)
    thread.join()
    assert found == [252, "com.example.deepest: data is nested too deeply"]
    model.from_json_dict(nested(MAX_DEPTH))  # the deepest there is, is taken


def test_depth_does_not_hide_in_what_only_looks_like_a_link():
    class Holds(Lexicon):
        nsid = "com.example.holdsAnything"
        held: Any

    for name in ("$link", "$bytes"):
        deep: Any = "x"
        for _ in range(MAX_DEPTH + 1):
            deep = [deep]
        with pytest.raises(LexiconValidationError, match="nested too deeply"):
            Holds.from_json_dict({"held": {name: deep}})


def test_a_datetime_field_reads_the_string_it_wrote():
    """A field typed ``datetime`` exports as a datetime string and writes
    one, so it reads one too: at the top, optional, in a list, in a nested
    model and in a union member. The string is held to the lexicon's
    format, which is narrower than Pydantic's."""

    class Stamp(_BM):
        at: datetime

    class Logged(Lexicon):
        nsid = "com.example.test.logged"
        at: datetime
        seen: datetime | None = None
        each: list[datetime] = []  # noqa: RUF012 - a pydantic field default
        stamp: Stamp | None = None
        either: Inner | Other | None = None

    class Dated(Lexicon):
        nsid = "com.example.test.dated"
        on: datetime

    class Holder(Lexicon):
        nsid = "com.example.test.holder"
        what: Dated | Inner

    now = datetime.now(UTC)
    wrote = Logged(at=now, seen=now, each=[now, now], stamp=Stamp(at=now)).to_json_dict()
    assert wrote["at"] == wrote["stamp"]["at"] == wrote["each"][1]  # strings on the wire
    read = Logged.from_json_dict(wrote)
    assert read.at == read.seen == read.each[1] == now
    assert read.stamp is not None and read.stamp.at == now
    assert parse_record(wrote).at == now  # type: ignore[attr-defined]

    held = Holder(what=Dated(on=now)).to_json_dict()
    assert Holder.from_json_dict(held).what.on == now  # type: ignore[union-attr]

    assert Logged.to_lexicon_json()["defs"]["main"]["record"]["properties"]["at"] == {
        "type": "string",
        "format": "datetime",
    }
    for name, at in [
        ("no timezone", "2026-12-09T20:00:00"),
        ("a date alone", "2026-12-09"),
        ("a space for the T", "2026-12-09 20:00:00Z"),
        ("a number", 1765310400),
        ("not a date at all", "soon"),
    ]:
        with pytest.raises(LexiconValidationError):
            Logged.from_json_dict({**wrote, "at": at})
            pytest.fail(f"took {name}")
    with pytest.raises(LexiconValidationError):
        Logged.from_json_dict({**wrote, "each": [wrote["at"], "soon"]})
    with pytest.raises(LexiconValidationError):
        Logged.from_json_dict({**wrote, "stamp": {"at": "soon"}})
    with pytest.raises(LexiconValidationError):
        Holder.from_json_dict({"what": {"$type": Dated.nsid, "on": "soon"}})
    # a datetime holds microseconds and years from 1: finer digits are
    # dropped, and what Python cannot hold is refused, never guessed at
    fine = Logged.from_json_dict({**wrote, "at": "2026-12-09T20:00:00.123456789Z"})
    assert fine.at.microsecond == 123456
    with pytest.raises(LexiconValidationError):
        Logged.from_json_dict({**wrote, "at": "0000-01-01T00:00:00Z"})
    # building one in code is unchanged: a datetime, or what Pydantic reads as one
    assert Logged(at="2026-12-09T20:00:00Z").at.year == 2026  # type: ignore[arg-type]


class Leaf(_BM):
    y: str


class Crate(_BM):
    x: int
    inside: "Leaf | Crate | None" = None


Crate.model_rebuild()


def test_a_nested_model_in_a_union_writes_the_type_its_reader_needs():
    """A plain nested model has no NSID to write. Held in a union it goes
    by the name of its definition, on writing as on reading, so the class
    reads what it wrote: at the top, in a list, inside another nested
    model, and beside a record that names itself."""

    class Shelf(Lexicon):
        nsid = "com.example.test.shelf"
        first: Leaf | Crate
        rest: list[Leaf | Crate] = []  # noqa: RUF012 - a pydantic field default
        mixed: Inner | Leaf | None = None
        alone: Crate | None = None

    shelf = Shelf(
        first=Crate(x=1, inside=Leaf(y="deep")),
        rest=[Leaf(y="a"), Crate(x=2)],
        mixed=Inner(tag="t"),
        alone=Crate(x=3, inside=Crate(x=4)),
    )
    wrote = shelf.to_json_dict()
    crate, leaf = f"{Shelf.nsid}#crate", f"{Shelf.nsid}#leaf"
    assert wrote["first"]["$type"] == crate
    assert wrote["first"]["inside"]["$type"] == leaf
    assert [each["$type"] for each in wrote["rest"]] == [leaf, crate]
    assert wrote["mixed"]["$type"] == Inner.nsid  # a record's own name, untouched
    # not in a union, so not named: a ref says which definition it is
    assert "$type" not in wrote["alone"]
    assert wrote["alone"]["inside"]["$type"] == crate

    read = Shelf.from_json_dict(wrote)
    assert read.to_json_dict() == wrote
    assert isinstance(read.first, Crate) and isinstance(read.first.inside, Leaf)
    # and through the bytes a commit holds
    from fastatp import dagcbor, datamodel

    assert Shelf.from_json_dict(datamodel.to_json(dagcbor.decode(shelf.to_dag_cbor()))) == read


def test_naming_a_union_member_keeps_to_what_the_class_declares():
    """The name written is the declared member's, whatever stood in for it;
    it replaces any ``$type`` the model carried; and unknown data is not
    looked into."""

    class BigCrate(Crate):
        pass

    class Loose(_BM):
        model_config = {"extra": "allow"}
        y: str

    class Rack(Lexicon):
        nsid = "com.example.test.rack"
        slot: Leaf | Crate
        loose: Loose | Crate | None = None
        anything: Any = None

    rack = Rack(
        slot=BigCrate(x=1),
        loose=Loose(y="q", **{"$type": "com.example.wrong"}),
        anything={"held": Crate(x=2, inside=Leaf(y="z"))},
    )
    wrote = rack.to_json_dict()
    assert wrote["slot"]["$type"] == f"{Rack.nsid}#crate"  # not #bigCrate
    assert wrote["loose"]["$type"] == f"{Rack.nsid}#loose"
    assert wrote["anything"] == {"held": {"x": 2, "inside": {"y": "z"}}}  # untouched
    read = Rack.from_json_dict(wrote)
    assert isinstance(read.slot, Crate) and read.to_json_dict() == wrote


def test_every_kind_of_field_reads_what_it_wrote():
    """One field of each kind a class written by hand can export. Whatever
    it writes, it reads, and writes the same again: the check that would
    have caught a strict reader refusing its own writer."""
    link = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"
    now = datetime.now(UTC)
    kinds: dict[str, tuple[object, object]] = {
        "an integer": (int, 3),
        "a boolean": (bool, True),
        "a string": (str, "x"),
        "a native datetime": (datetime, now),
        "a datetime string": (Datetime, "2026-12-09T20:00:00Z"),
        "a did": (Did, "did:web:alice.example"),
        "a cid-link": (CidLink, link),
        "an optional left out": (int | None, None),
        "a list": (list[int], [1, 2]),
        "a list of datetimes": (list[datetime], [now]),
        "a nested model": (Leaf, Leaf(y="q")),
        "a list of nested models": (list[Leaf], [Leaf(y="q")]),
        "a union of records": (Inner | Other, Other(tag="t")),
        "a list of a union of records": (list[Inner | Other], [Inner(tag="a"), Other(tag="b")]),
        "a union of nested models": (Leaf | Crate, Crate(x=1, inside=Leaf(y="q"))),
        "a record": (Inner, Inner(tag="t")),
        "unknown data": (dict[str, Any], {"k": None, "n": [1, None]}),
    }
    for kind, (annotation, value) in kinds.items():
        fields: dict[str, object] = {"__annotations__": {"v": annotation}}
        if value is None:
            fields["v"] = None
        model = type("Kind", (Lexicon,), {**fields, "nsid": "com.example.test.kind"})
        model.to_lexicon_json()  # it is a conforming lexicon
        wrote = (model() if value is None else model(v=value)).to_json_dict()
        try:
            read = model.from_json_dict(wrote)
        except LexiconValidationError as e:
            pytest.fail(f"{kind}: wrote {wrote} and refused to read it: {e}")
        assert read.to_json_dict() == wrote, kind


def test_a_record_from_a_newer_writer_is_written_back_whole():
    # a record keeps the fields its class does not name; a nested model
    # keeps them when generated from a document, or when it allows extras
    from pydantic import ConfigDict

    from fastatp.lex.schema import from_lexicon_json

    class Place(_BM):
        model_config = ConfigDict(extra="allow")
        city: str

    class PlainPlace(_BM):
        city: str

    class KeptNote(Lexicon):
        nsid = "com.example.test.keptNote"
        text: str
        place: Place | None = None

    class PlainNote(Lexicon):
        nsid = "com.example.test.plainNote"
        text: str
        place: PlainPlace | None = None

    newer = {
        "$type": "com.example.test.keptNote",
        "text": "hi",
        "mood": "glad",
        "place": {"city": "Oslo", "zip": "0150"},
    }
    kept = KeptNote.from_json_dict(newer)
    assert kept.to_json_dict() == newer
    # and in the bytes that are signed and stored
    from fastatp import dagcbor, datamodel

    assert datamodel.to_json(dagcbor.decode(kept.to_dag_cbor())) == newer
    # generated from the document: the nested object keeps them too
    # (it also names the object's own type, which is how it writes one)
    generated = from_lexicon_json(KeptNote.to_lexicon_json())
    again = generated.from_json_dict(newer).to_json_dict()
    assert again["mood"] == "glad" and again["place"]["zip"] == "0150"
    # a nested model of the builder's own that allows nothing extra drops
    # what it does not name (pydantic's default); the record still keeps
    plain = PlainNote.from_json_dict({**newer, "$type": "com.example.test.plainNote"})
    assert plain.to_json_dict()["mood"] == "glad"
    assert plain.to_json_dict()["place"] == {"city": "Oslo"}
