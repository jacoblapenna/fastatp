"""One lexicon, written in Pydantic and with the Rust derive (ADR 0011).

The two must export the same ``lexicon: 1`` document and give the same answer
on the same records. Skips cleanly when no Rust toolchain is present.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Annotated, Any

import annotated_types
import pytest
from pydantic import BaseModel, Field

from fastatp import Lexicon, Peer, PeerApp, PeerServer, Repo, crypto
from fastatp.lex.schema import LexiconCatalog
from fastatp.lex.types import (
    Blob,
    Bytes,
    CidLink,
    Datetime,
    Did,
    KnownValues,
    MaxGraphemes,
    MaxLength,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
if not (Path(CARGO).exists() and RUST_DIR.exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)

CID = "bafyreiclp443lavogvhj3d2ob2cxbfuscni2k5jk7bebjzg7khl3esabwq"


# The same types as rust/crates/fastatp-cross/src/lexicon.rs.
class Place(BaseModel):
    name: Annotated[str, MaxGraphemes(64)]
    tags: Annotated[list[str], MaxLength(3)] | None = None


class Sensor(Lexicon):
    """A sensor that takes readings."""

    nsid = "com.example.telemetry.sensor"
    owner: Did


class Reading(Lexicon):
    """A pressure reading
    from one sensor."""

    nsid = "com.example.telemetry.reading"
    record_key = "any"
    pressure_psi: Annotated[int, annotated_types.Ge(0), annotated_types.Le(10000)]
    note: Annotated[str, MaxLength(1000), MaxGraphemes(300)] | None = None
    taken_at: Datetime = Field(alias="takenAt", description="When it was taken.")
    sensor: Did
    unit: Annotated[str, KnownValues(["psi", "kpa"])] | None = None
    ok: bool
    place: Place | None = None
    raw: Bytes | None = None
    photo: Blob | None = None
    previous: CidLink | None = None
    extra: Any | None = None
    source: Sensor | None = None
    samples: list[int] | None = None
    about: Sensor | None = None  # see test_the_union_is_written_differently
    watchers: Annotated[list[Did], MaxLength(8)] | None = None


@pytest.fixture(scope="session")
def cross_bin() -> Path:
    env = dict(os.environ, PATH=f"{Path(CARGO).parent}{os.pathsep}{os.environ.get('PATH', '')}")
    subprocess.run(
        [CARGO, "build", "-q", "-p", "fastatp-cross"],
        cwd=RUST_DIR,
        env=env,
        check=True,
        timeout=600,
    )
    return RUST_DIR / "target" / "debug" / "fastatp-cross"


def _rust(cross_bin: Path, *args: str) -> Any:
    result = subprocess.run(
        [str(cross_bin), "lexicon", *args], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _canonical(doc: Any) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_the_sensor_document_is_the_same(cross_bin):
    assert _canonical(_rust(cross_bin, "doc", "sensor")) == _canonical(Sensor.to_lexicon_json())


def test_the_reading_document_is_the_same_but_for_the_union(cross_bin):
    rust = _rust(cross_bin, "doc", "reading")
    python = Reading.to_lexicon_json()
    # Pydantic has no way to write a union of one: `about` is a plain ref
    # there. Everything else is the same document, byte for byte.
    assert rust["defs"]["main"]["record"]["properties"].pop("about") == {
        "type": "union",
        "refs": ["com.example.telemetry.sensor"],
    }
    assert python["defs"]["main"]["record"]["properties"].pop("about") == {
        "type": "ref",
        "ref": "com.example.telemetry.sensor",
    }
    assert _canonical(rust) == _canonical(python)


GOOD = {
    "$type": "com.example.telemetry.reading",
    "pressure_psi": 14,
    "takenAt": "2026-12-07T12:00:00.000Z",
    "sensor": "did:web:sensor.example.com",
    "ok": True,
}

# In a change below, None leaves a field out of the record. NULL puts a JSON
# null there.
NULL: Any = object()

# name, what to change in GOOD, whether the record is valid
RECORDS: list[tuple[str, dict[str, Any], bool]] = [
    ("the least a reading needs", {}, True),
    (
        "every field",
        {
            "note": "calm",
            "unit": "bar",  # known values are advice, not an enum
            "place": {"name": "well 4", "tags": ["north", "deep"]},
            "raw": {"$bytes": "aGVsbG8"},
            "photo": {"$type": "blob", "ref": {"$link": CID}, "mimeType": "image/png", "size": 9},
            "previous": {"$link": CID},
            "extra": {"anything": [1, 2, {"deep": True}]},
            "source": {"$type": "com.example.telemetry.sensor", "owner": "did:web:a.example.com"},
            "samples": [1, 2, 3],
            "about": {"$type": "com.example.telemetry.sensor", "owner": "did:web:a.example.com"},
            "watchers": [
                "did:web:a.example.com",
                "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme",
            ],
        },
        True,
    ),
    ("a required field left out", {"ok": None}, False),
    ("an integer under its minimum", {"pressure_psi": -1}, False),
    ("an integer over its maximum", {"pressure_psi": 10001}, False),
    ("a boolean where an integer goes", {"pressure_psi": True}, False),
    ("a string where an integer goes", {"pressure_psi": "14"}, False),
    ("an integer where a boolean goes", {"ok": 1}, False),
    ("a did that is not one", {"sensor": "sensor.example.com"}, False),
    ("a datetime that is not one", {"takenAt": "yesterday"}, False),
    ("a datetime with no timezone", {"takenAt": "2026-12-07T12:00:00"}, False),
    ("a note of 300 graphemes", {"note": "é" * 300}, True),
    ("a note of 301 graphemes", {"note": "é" * 301}, False),
    ("a note of 1001 bytes in 251 graphemes", {"note": "👍" * 250 + "x"}, False),
    ("a place with no name", {"place": {"tags": []}}, False),
    ("a place with four tags", {"place": {"name": "w", "tags": ["a", "b", "c", "d"]}}, False),
    ("a place that is not an object", {"place": "well 4"}, False),
    ("bytes that are a string", {"raw": "aGVsbG8"}, False),
    ("a link that is not a CID", {"previous": {"$link": "green"}}, False),
    ("a link written as a bare string", {"previous": CID}, False),
    (
        "a blob with no size",
        {"photo": {"$type": "blob", "ref": {"$link": CID}, "mimeType": "image/png"}},
        False,
    ),
    ("samples holding a string", {"samples": [1, "2"]}, False),
    ("a watcher that is not a did", {"watchers": ["did:web:a.example.com", "alice"]}, False),
    ("nine watchers", {"watchers": ["did:web:a.example.com"] * 9}, False),
    (
        "a source of the wrong type",
        {"source": {"$type": "com.example.other", "owner": "did:web:a.example.com"}},
        False,
    ),
    ("a source whose owner is not a did", {"source": {"owner": "nobody"}}, False),
    ("a field the lexicon does not name", {"colour": "blue"}, True),
    # optional is not nullable: the field may be left out, and may not be null
    ("a null for an optional field", {"note": NULL}, False),
    ("a null inside an object", {"place": {"name": "well 4", "tags": NULL}}, False),
    ("a null in a field of any type", {"extra": {"anything": NULL}}, True),
]


def _record(change: dict[str, Any]) -> dict[str, Any]:
    record = {**GOOD, **change}
    return _with_nulls({k: v for k, v in record.items() if v is not None})


def _with_nulls(value: Any) -> Any:
    if value is NULL:
        return None
    if isinstance(value, dict):
        return {k: _with_nulls(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_with_nulls(v) for v in value]
    return value


def test_python_and_rust_give_the_same_answer_on_every_record(cross_bin, tmp_path):
    records = [_record(change) for _, change, _ in RECORDS]
    path = tmp_path / "records.json"
    path.write_text(json.dumps(records), encoding="utf-8")
    rust = _rust(cross_bin, "check", str(path))
    for (name, _, valid), record, answer in zip(RECORDS, records, rust, strict=True):
        try:
            Reading.from_json_dict(record)
            python = True
        except Exception:
            python = False
        assert (answer is not None) == valid, f"Rust on {name!r}"
        assert python == valid, f"Python on {name!r}"


def test_a_rust_record_reads_back_the_same_in_python(cross_bin, tmp_path):
    (change,) = [change for name, change, _ in RECORDS if name == "every field"]
    record = _record(change)
    path = tmp_path / "records.json"
    path.write_text(json.dumps([record]), encoding="utf-8")
    (back,) = _rust(cross_bin, "check", str(path))
    assert back == record
    reading = Reading.from_json_dict(back)
    assert reading.cid() == Reading.from_json_dict(record).cid()


def test_pydantic_generated_from_the_rust_document_agrees_too(cross_bin, tmp_path):
    """The document Rust derives is one Python can build models from: a
    catalog of the two Rust documents gives the same answers again."""
    catalog = LexiconCatalog()
    catalog.add(_rust(cross_bin, "doc", "sensor"))
    catalog.add(_rust(cross_bin, "doc", "reading"))
    from fastatp import lexicon

    # the catalog registers its models over ours: put the registry back whole
    before = dict(lexicon._REGISTRY)
    try:
        model = catalog.model_for("com.example.telemetry.reading")
        for name, change, valid in RECORDS:
            try:
                model.from_json_dict(_record(change))
                took = True
            except Exception:
                took = False
            assert took == valid, name
    finally:
        lexicon._REGISTRY.clear()
        lexicon._REGISTRY.update(before)


SCHEMA = "com.atproto.lexicon.schema"


async def test_python_reads_the_lexicons_a_rust_peer_published(cross_bin, tmp_path):
    """A Rust app publishes its lexicons into its repo; Python verifies the
    repo and checks records with what it found there."""
    car = tmp_path / "rust.car"
    did = _rust(cross_bin, "publish", str(car))["did"]
    repo = await Repo.create(did, crypto.generate_keypair("k256"))
    await repo.import_car(car.read_bytes(), verify_key=crypto.decode_ecdsa_did_key(did))

    # a schema record's key is its lexicon's NSID
    assert sorted(rkey for rkey, _ in repo.list_records(SCHEMA)) == [Reading.nsid, Sensor.nsid]
    from fastatp import lexicon

    before = dict(lexicon._REGISTRY)
    try:
        catalog = LexiconCatalog()
        for nsid in (Sensor.nsid, Reading.nsid):
            record = repo.get_record(SCHEMA, nsid)
            assert record is not None and record["$type"] == SCHEMA
            assert record["id"] == nsid
            catalog.add(record)
        model = catalog.model_for(Reading.nsid)
        for name, change, valid in RECORDS:
            try:
                model.from_json_dict(_record(change))
                took = True
            except Exception:
                took = False
            assert took == valid, name
    finally:
        lexicon._REGISTRY.clear()
        lexicon._REGISTRY.update(before)


async def test_rust_reads_the_lexicons_a_python_peer_published(cross_bin, tmp_path):
    key = crypto.generate_keypair("k256")
    did = crypto.encode_did_key(key.public_key())
    app = PeerApp(await PeerServer.create(Peer(did=did, signing_key=key)))

    @app.on(Reading, advertise=True)
    async def reading(record, envelope): ...

    @app.on(Sensor, advertise=True)
    async def sensor(record, envelope): ...

    await app.publish_schemas()
    car = tmp_path / "python.car"
    car.write_bytes(app.server.repo.export_car())
    records = tmp_path / "records.json"
    records.write_text(json.dumps([_record(change) for _, change, _ in RECORDS]), encoding="utf-8")

    answers = _rust(cross_bin, "read", str(car), did, str(records))
    for (name, _, valid), answer in zip(RECORDS, answers, strict=True):
        assert answer == valid, name


def test_a_union_member_off_the_wire_is_read_by_the_wire_rules():
    """A union's member is read as the record around it is: in a class
    written by hand and in a model a catalog builds from a document."""
    from fastatp import lexicon
    from fastatp.exceptions import LexiconValidationError

    before = dict(lexicon._REGISTRY)
    try:

        class Cat(Lexicon):
            nsid = "com.example.pets.cat"
            lives: int
            chip: CidLink | None = None

        class Dog(Lexicon):
            nsid = "com.example.pets.dog"
            tricks: int

        class Home(Lexicon):
            nsid = "com.example.pets.home"
            pet: Annotated[Cat, Field(description="a cat")] | Dog

        cat = {"$type": Cat.nsid, "lives": 9}
        for model in (Home, _from_documents(Home, Cat, Dog)):
            read = model.from_json_dict
            read({"pet": cat})
            for name, slip in [
                ("a string for an integer", {"lives": "9"}),
                ("a null for an optional field", {"chip": None}),
                ("a link written as a bare string", {"chip": CID}),
            ]:
                with pytest.raises(LexiconValidationError):
                    read({"pet": {**cat, **slip}})
                    pytest.fail(f"{model.__name__} took {name}")
            # the long spelling of the member's name is the same member
            read({"pet": {**cat, "$type": f"{Cat.nsid}#main"}})
            # a union's value says which member it is, and names one the
            # union has: the document a class exports says it is closed
            for name, pet in [
                ("a member with no $type", {"lives": 9}),
                ("a $type the union does not list", {"$type": "com.example.pets.fish", "lives": 9}),
                ("a value that is no object", "cat"),
                # named a cat, shaped like a dog: never read as the dog
                ("one member's name on another's fields", {"$type": Cat.nsid, "tricks": 3}),
            ]:
                with pytest.raises(LexiconValidationError):
                    read({"pet": pet})
                    pytest.fail(f"{model.__name__} took {name}")
    finally:
        lexicon._REGISTRY.clear()
        lexicon._REGISTRY.update(before)


def _from_documents(main: type[Lexicon], *others: type[Lexicon]) -> Any:
    catalog = LexiconCatalog()
    for cls in (main, *others):
        catalog.add(cls.to_lexicon_json())
    return catalog.model_for(main.nsid)
