# 0011: Lexicons in the Rust front end

- Date: 2026-12-07
- Status: accepted
- Tenets served: ship primitives, not applications (4); symmetric peers
  (3)

## Problem

In Python a builder writes a Pydantic class and has a lexicon: the class
checks records, and `to_lexicon_json()` exports a `lexicon: 1` document
anyone can resolve. The `fastatp` crate has nothing like it. A Rust peer
handles records as untyped values and checks them by hand.

ADR 0005 put "lexicon format and limit checks" in the core and left "the
Pydantic authoring surface" in Python, with the line between them "found
by doing the work". This record says where it was found.

## Decisions

### 1. Python stays on Pydantic

Whether a record is valid for a Python builder's class is Pydantic's
answer, and stays so. The maintainer, 2026-12-07: "I really like pydantic
lexicons, and I think python developers will too." Replacing Pydantic's
validation with the core's would take away the thing that makes the
Python surface what it is. What Python asks the core for is unchanged:
the string formats and the grapheme count.

### 2. The Rust peer's checker is in the core, and reads lexicon documents

`fastatp_core::lexicon` says whether a document is a well-formed lexicon
and whether a value is valid for a definition in a catalog of them,
following refs and unions across documents. It works on data-model
values and opens nothing (tenet 5).

One checker that reads documents was chosen over checks generated per
struct: it is tested directly against the vendored interop vectors
(`tests/vectors/lexicon`), and it validates records of a lexicon the
builder did not write, from its JSON alone, which Python does with
`LexiconCatalog`.

### 3. A struct becomes a lexicon with a derive

`#[derive(Lexicon)]` on a struct gives it its lexicon document, built
from its fields, and turns it into and out of a record. Validity is not
the derive's to decide: it hands the document and the value to the
checker of decision 2. A type with no Lexicon equivalent (a float, a
map) is refused when the program is compiled.

Only this direction is built. Generating Rust structs from lexicon JSON
is not: a record of someone else's lexicon is checked by the catalog and
read as a value.

### 4. The derive is its own crate, `fastatp-macros`

Rust requires a derive macro to live in a crate of its own kind. It is
published with the other two under the one version, and `fastatp`
re-exports it, so a builder depends on `fastatp` alone. crates.io allows
trusted publishing only for a crate that exists, so its first version is
published by hand, once, as CONTRIBUTING describes.

## What keeps the two languages together

There are now two things that say whether a record is valid for a
lexicon: Pydantic in Python and the core's checker in Rust. That is the
exception decision 1 makes to "one implementation", and it is held three
ways:

- both pass the same interop vectors, valid and invalid;
- the string formats and grapheme count under both are the core's;
- a test defines one lexicon in Pydantic and in Rust and requires the
  same exported document, and the same answer on the same records.

Where the two are found to differ on an edge no vector covers, the
atproto reference implementation's behaviour decides (AGENTS.md), and
the edge gets a test.

## Known differences

These were found by the test above. Each was a place where Python was
looser than the reference.

Three were closed in 0.5.0, on the maintainer's decision of 2026-12-08
("we meet atproto"): the reference validator takes only a real integer
for an integer and a real boolean for a boolean, a null only for a field
listed as nullable, and a link only as `{"$link": ...}`. A Python
`Lexicon` class now reads a record off the wire (`from_json_dict`,
`parse_record`) the same way, and the cross-language test holds all
three with no exceptions:

- A Pydantic class written by hand read a field in Pydantic's lax mode:
  `"14"` was taken for an integer, `true` for the integer 1, and 1 for a
  boolean.
- A Python field typed `X | None` took an explicit `null`, though the
  document it exports does not list the field as nullable.
- A `cid-link` field also took a bare CID string.

Building a record in code is unchanged and still converts
(`Reading(pressure_psi="14")`, a bare CID string for a link): what a
program writes for itself is not the wire.

A fourth, found in review of that change, was closed in 0.5.0 too, on the
maintainer's decision of 2026-12-08: a union
in a class written by hand took a value with no `$type` when some member
fitted its fields. Off the wire it is now read as the lexicon says, by the
`$type` it names and as no other member. A class can hold only the members
it lists, so the document it exports marks the union `closed`, as the Rust
derive does for a union with no variant for the unknown.

The last was closed in 0.5.0 as well, on the maintainer's decision of
2026-12-08: a model a catalog built for a definition that refers to
itself, directly or through other definitions, took the inner value
unchecked. It is now checked to the depth of the value, as the core checks
it. None is open.

## Consequences

- New public names in the `fastatp` crate, all additive, under
  `fastatp::lexicon`.
- A third published crate. The release workflow and the version test
  cover it.
