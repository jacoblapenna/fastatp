//! Lexicon documents, and whether a record is what its lexicon says.
//!
//! A lexicon document (`lexicon: 1`) and a record are both data-model
//! [`Value`]s here: the caller turns JSON into one, so this module reads no
//! JSON and opens no socket. [`check_doc`] says whether a document is a
//! well-formed lexicon. A [`Catalog`] holds documents by NSID and says
//! whether a value is valid for a definition in them, following refs and
//! unions across documents.
//!
//! The rules are the Lexicon specification's, held by the vendored interop
//! vectors (`tests/vectors/lexicon`). String formats and grapheme counts
//! are [`crate::syntax`]'s, the same checks the Python package asks for.
//!
//! Python decides validity with Pydantic models and stays on them (ADR
//! 0005's stated exception): this is the Rust peer's validator, and the
//! two are held together by those vectors and by cross-language tests.

use std::collections::BTreeMap;

use crate::cid::Cid;
use crate::dagcbor::Value;
use crate::syntax;

/// Why a document is not a lexicon, or a value not what a lexicon says.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {message}")]
pub struct LexiconError {
    /// Where in the document or the value, as a dotted path.
    pub path: String,
    /// What is wrong there.
    pub message: String,
}

type Check = Result<(), LexiconError>;

fn fail<T>(path: &str, message: impl Into<String>) -> Result<T, LexiconError> {
    Err(LexiconError {
        path: path.to_owned(),
        message: message.into(),
    })
}

/// The string formats a lexicon may name.
pub const STRING_FORMATS: [&str; 12] = [
    "at-identifier",
    "at-uri",
    "cid",
    "datetime",
    "did",
    "handle",
    "nsid",
    "tid",
    "record-key",
    "uri",
    "language",
    "space-ref",
];

/// The definition types that may only be a document's `main`.
const PRIMARY: [&str; 6] = [
    "record",
    "query",
    "procedure",
    "subscription",
    "permission-set",
    "space",
];

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Integer(_) => "an integer",
        Value::String(_) => "a string",
        Value::Bytes(_) => "bytes",
        Value::Array(_) => "an array",
        Value::Map(_) => "an object",
        Value::Link(_) => "a link",
    }
}

fn entries<'a>(value: &'a Value, path: &str) -> Result<&'a [(String, Value)], LexiconError> {
    match value {
        Value::Map(entries) => Ok(entries),
        other => fail(path, format!("expected an object, found {}", kind(other))),
    }
}

// --- the shape of a lexicon document ---------------------------------------------

/// What a field of a schema object must hold.
#[derive(Clone, Copy)]
enum Is {
    Str,
    Int,
    Bool,
    Strs,
    Ints,
    /// A map of language tag to text.
    StrMap,
    /// A field schema (`LexFieldType`).
    Field,
    /// A map of name to field schema.
    Fields,
    /// An `object` schema.
    Object,
    /// A `params` schema.
    Params,
    /// A map of name to parameter schema.
    ParamFields,
    /// An XRPC body: `encoding` and an optional `schema`.
    Body,
    /// A subscription message: an optional `schema`.
    Message,
    /// An object, ref or union schema.
    BodySchema,
    /// A list of XRPC errors.
    Errors,
    /// A list of permissions.
    Permissions,
}

type Spec = &'static [(&'static str, Is, bool)];

const DESCRIPTION: (&str, Is, bool) = ("description", Is::Str, false);

fn spec_of(kind: &str) -> Option<Spec> {
    Some(match kind {
        "boolean" => &[
            DESCRIPTION,
            ("default", Is::Bool, false),
            ("const", Is::Bool, false),
        ],
        "integer" => &[
            DESCRIPTION,
            ("default", Is::Int, false),
            ("minimum", Is::Int, false),
            ("maximum", Is::Int, false),
            ("enum", Is::Ints, false),
            ("const", Is::Int, false),
        ],
        "string" => &[
            DESCRIPTION,
            ("format", Is::Str, false),
            ("default", Is::Str, false),
            ("minLength", Is::Int, false),
            ("maxLength", Is::Int, false),
            ("minGraphemes", Is::Int, false),
            ("maxGraphemes", Is::Int, false),
            ("knownValues", Is::Strs, false),
            ("enum", Is::Strs, false),
            ("const", Is::Str, false),
        ],
        "bytes" => &[
            DESCRIPTION,
            ("minLength", Is::Int, false),
            ("maxLength", Is::Int, false),
        ],
        "cid-link" | "unknown" | "token" => &[DESCRIPTION],
        "blob" => &[
            DESCRIPTION,
            ("accept", Is::Strs, false),
            ("maxSize", Is::Int, false),
        ],
        "ref" => &[DESCRIPTION, ("ref", Is::Str, true)],
        "union" => &[
            DESCRIPTION,
            ("refs", Is::Strs, true),
            ("closed", Is::Bool, false),
        ],
        "array" => &[
            DESCRIPTION,
            ("items", Is::Field, true),
            ("minLength", Is::Int, false),
            ("maxLength", Is::Int, false),
        ],
        "object" => &[
            DESCRIPTION,
            ("properties", Is::Fields, false),
            ("required", Is::Strs, false),
            ("nullable", Is::Strs, false),
        ],
        "params" => &[
            DESCRIPTION,
            ("required", Is::Strs, false),
            ("properties", Is::ParamFields, false),
        ],
        "record" => &[
            DESCRIPTION,
            ("key", Is::Str, true),
            ("record", Is::Object, true),
        ],
        "query" => &[
            DESCRIPTION,
            ("parameters", Is::Params, false),
            ("output", Is::Body, false),
            ("errors", Is::Errors, false),
        ],
        "procedure" => &[
            DESCRIPTION,
            ("parameters", Is::Params, false),
            ("input", Is::Body, false),
            ("output", Is::Body, false),
            ("errors", Is::Errors, false),
        ],
        "subscription" => &[
            DESCRIPTION,
            ("parameters", Is::Params, false),
            ("message", Is::Message, false),
            ("errors", Is::Errors, false),
        ],
        "permission-set" => &[
            DESCRIPTION,
            ("title", Is::Str, false),
            ("title:lang", Is::StrMap, false),
            ("detail", Is::Str, false),
            ("detail:lang", Is::StrMap, false),
            ("permissions", Is::Permissions, true),
        ],
        // a space type: the key its spaces are named by, and the record
        // collections its clients are meant to write in it
        "space" => &[
            DESCRIPTION,
            ("key", Is::Str, true),
            ("title", Is::Str, false),
            ("title:lang", Is::StrMap, false),
            ("collections", Is::Strs, true),
        ],
        _ => return None,
    })
}

// A token is a definition, named by a ref: it is not a field's type, and
// the atproto reference refuses a document that makes it one.
const FIELD_TYPES: &[&str] = &[
    "boolean", "integer", "string", "bytes", "cid-link", "unknown", "blob", "array", "object",
    "ref", "union",
];
const PARAM_TYPES: &[&str] = &["boolean", "integer", "string", "unknown", "array"];
const BODY_TYPES: &[&str] = &["object", "ref", "union"];
const DEF_TYPES: &[&str] = &[
    "record",
    "query",
    "procedure",
    "subscription",
    "permission-set",
    "space",
    "object",
    "array",
    "boolean",
    "integer",
    "string",
    "bytes",
    "cid-link",
    "blob",
    "token",
];

fn list_of<'a>(value: &'a Value, path: &str) -> Result<&'a [Value], LexiconError> {
    match value {
        Value::Array(items) => Ok(items),
        other => fail(path, format!("expected a list, found {}", kind(other))),
    }
}

/// One field of a schema object against what it must hold. A lexicon is a
/// wire artifact: `"maxLength": "300"` is a malformed document.
fn check_is(value: &Value, is: Is, path: &str) -> Check {
    let wrong = |want: &str| fail(path, format!("expected {want}, found {}", kind(value)));
    match is {
        Is::Str => match value {
            Value::String(_) => Ok(()),
            _ => wrong("a string"),
        },
        Is::Int => match value {
            Value::Integer(_) => Ok(()),
            _ => wrong("an integer"),
        },
        Is::Bool => match value {
            Value::Bool(_) => Ok(()),
            _ => wrong("a boolean"),
        },
        Is::Strs => list_of(value, path)?
            .iter()
            .try_for_each(|item| check_is(item, Is::Str, path)),
        Is::Ints => list_of(value, path)?
            .iter()
            .try_for_each(|item| check_is(item, Is::Int, path)),
        Is::StrMap => entries(value, path)?
            .iter()
            .try_for_each(|(key, text)| check_is(text, Is::Str, &format!("{path}.{key}"))),
        Is::Field => check_schema(value, FIELD_TYPES, path),
        Is::Fields => entries(value, path)?.iter().try_for_each(|(name, field)| {
            check_schema(field, FIELD_TYPES, &format!("{path}.{name}"))
        }),
        Is::ParamFields => entries(value, path)?.iter().try_for_each(|(name, field)| {
            check_schema(field, PARAM_TYPES, &format!("{path}.{name}"))
        }),
        Is::Object => check_schema(value, &["object"], path),
        Is::Params => check_schema(value, &["params"], path),
        Is::BodySchema => check_schema(value, BODY_TYPES, path),
        Is::Body => check_keys(
            value,
            &[
                DESCRIPTION,
                ("encoding", Is::Str, true),
                ("schema", Is::BodySchema, false),
            ],
            path,
        ),
        Is::Message => check_keys(
            value,
            &[DESCRIPTION, ("schema", Is::BodySchema, false)],
            path,
        ),
        Is::Errors => list_of(value, path)?
            .iter()
            .try_for_each(|error| check_keys(error, &[("name", Is::Str, true), DESCRIPTION], path)),
        Is::Permissions => list_of(value, path)?.iter().try_for_each(|permission| {
            if permission.get("type").and_then(Value::as_str) != Some("permission") {
                return fail(path, "a permission's type must be \"permission\"");
            }
            // a permission carries whatever its resource needs
            check_keys(permission, &[("resource", Is::Str, true)], path)
        }),
    }
}

/// The keys of one schema object: every known one well-typed, every
/// required one present. `type` is the caller's to read. A key the
/// lexicon language does not name is passed over, as the reference
/// passes it over: its schemas are not strict, and a published lexicon
/// carries at least a `$type` beside what the language names.
fn check_keys(value: &Value, spec: Spec, path: &str) -> Check {
    let fields = entries(value, path)?;
    for (key, field) in fields {
        if key == "type" {
            continue;
        }
        match spec.iter().find(|(name, _, _)| name == key) {
            // an optional field written as null is a field left out
            Some((_, _, false)) if matches!(field, Value::Null) => {}
            Some((_, is, _)) => check_is(field, *is, &format!("{path}.{key}"))?,
            None => {}
        }
    }
    for (name, _, required) in spec {
        if *required && value.get(name).is_none() {
            return fail(path, format!("missing {name:?}"));
        }
    }
    Ok(())
}

/// A schema object whose `type` is one of `allowed`.
fn check_schema(value: &Value, allowed: &[&str], path: &str) -> Check {
    entries(value, path)?;
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return fail(path, "missing \"type\"");
    };
    if !allowed.contains(&kind) {
        return fail(path, format!("a {kind:?} is not allowed here"));
    }
    let spec = spec_of(kind).expect("every allowed type has a spec");
    check_keys(value, spec, path)?;
    match kind {
        "string" => {
            if let Some(format) = value.get("format").and_then(Value::as_str) {
                if !STRING_FORMATS.contains(&format) {
                    return fail(path, format!("unknown string format {format:?}"));
                }
            }
        }
        "record" => {
            let key = value.get("key").and_then(Value::as_str).unwrap_or_default();
            if !(matches!(key, "tid" | "nsid" | "any") || key.starts_with("literal:")) {
                return fail(path, format!("invalid record key clause {key:?}"));
            }
        }
        // the reference's rules: a key clause as a record's, a title of 1 to
        // 64 bytes of UTF-8, and every collection an NSID.
        // FASTATP-CONFLICT: the reference's two schemas count the title
        // differently: lex-document's (`l.string({ maxLength: 64 })`)
        // counts UTF-8 bytes, as Lexicon's maxLength does everywhere, and
        // the older zod one in packages/lexicon (`z.string().max(64)`)
        // counts UTF-16 units. This follows lex-document, the newer and
        // the one in step with Lexicon.
        "space" => {
            let key = value.get("key").and_then(Value::as_str).unwrap_or_default();
            if !(matches!(key, "tid" | "nsid" | "any") || key.starts_with("literal:")) {
                return fail(path, format!("invalid space key clause {key:?}"));
            }
            if let Some(title) = value.get("title").and_then(Value::as_str) {
                if !(1..=64).contains(&title.len()) {
                    return fail(path, "a space's title is 1 to 64 bytes of UTF-8");
                }
            }
            for collection in value
                .get("collections")
                .and_then(Value::as_array)
                .unwrap_or_default()
            {
                let collection = collection.as_str().unwrap_or_default();
                if let Err(e) = syntax::nsid(collection) {
                    return fail(
                        path,
                        format!("collection {collection:?} is not an NSID: {e}"),
                    );
                }
            }
        }
        // a ref names one definition: `nsid`, `nsid#name` or `#name`. The
        // reference refuses a second `#` when the document is loaded
        "ref" => {
            let reference = value.get("ref").and_then(Value::as_str).unwrap_or_default();
            check_ref(reference, path)?;
        }
        "union" => {
            for reference in value
                .get("refs")
                .and_then(Value::as_array)
                .unwrap_or_default()
            {
                check_ref(reference.as_str().unwrap_or_default(), path)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_ref(reference: &str, path: &str) -> Check {
    if reference.matches('#').count() > 1 {
        return fail(path, format!("ref {reference:?} has more than one '#'"));
    }
    Ok(())
}

/// Whether `doc` is a well-formed `lexicon: 1` document. Returns its NSID.
pub fn check_doc(doc: &Value) -> Result<&str, LexiconError> {
    // a field the language does not name is passed over: see `check_keys`
    entries(doc, "lexicon")?;
    if doc.get("lexicon") != Some(&Value::Integer(1)) {
        return fail("lexicon", "\"lexicon\" must be the integer 1");
    }
    let Some(id) = doc.get("id").and_then(Value::as_str) else {
        return fail("id", "\"id\" must be a string");
    };
    if let Err(e) = syntax::nsid(id) {
        return fail("id", format!("not an NSID: {e}"));
    }
    for (key, is) in [("revision", Is::Int), ("description", Is::Str)] {
        match doc.get(key) {
            None | Some(Value::Null) => {}
            Some(value) => check_is(value, is, key)?,
        }
    }
    let Some(defs) = doc.get("defs") else {
        return fail("defs", "missing \"defs\"");
    };
    for (name, def) in entries(defs, "defs")? {
        let path = format!("defs.{name}");
        check_schema(def, DEF_TYPES, &path)?;
        let kind = def.get("type").and_then(Value::as_str).unwrap_or_default();
        if PRIMARY.contains(&kind) && name != "main" {
            return fail(
                &path,
                format!("primary type {kind:?} must be the \"main\" definition"),
            );
        }
    }
    Ok(id)
}

// --- a value against a schema ---------------------------------------------------------

/// `nsid` and definition name of a ref, read from inside `base`: `#name`,
/// `nsid#name`, or `nsid` for its `main`.
fn split_ref<'a>(reference: &'a str, base: &'a str) -> (&'a str, &'a str) {
    match reference.split_once('#') {
        Some(("", name)) => (base, name),
        Some((nsid, name)) => (nsid, name),
        None => (reference, "main"),
    }
}

/// How a definition is named on the wire: `nsid` for a `main`,
/// `nsid#name` for any other.
pub fn canonical_ref(nsid: &str, name: &str) -> String {
    if name == "main" {
        nsid.to_owned()
    } else {
        format!("{nsid}#{name}")
    }
}

/// Lexicon documents by NSID, and what is valid for their definitions.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    docs: BTreeMap<String, Value>,
}

impl Catalog {
    /// An empty catalog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a document, replacing an earlier one of the same NSID. A
    /// document that is not a well-formed lexicon is refused. Returns its
    /// NSID.
    pub fn add(&mut self, doc: Value) -> Result<String, LexiconError> {
        let nsid = check_doc(&doc)?.to_owned();
        self.docs.insert(nsid.clone(), doc);
        Ok(nsid)
    }

    /// The document of an NSID.
    pub fn doc(&self, nsid: &str) -> Option<&Value> {
        self.docs.get(nsid)
    }

    /// The NSIDs held, in order.
    pub fn nsids(&self) -> impl Iterator<Item = &str> {
        self.docs.keys().map(String::as_str)
    }

    fn def(&self, nsid: &str, name: &str, path: &str) -> Result<&Value, LexiconError> {
        let Some(doc) = self.docs.get(nsid) else {
            return fail(path, format!("no lexicon {nsid:?} in the catalog"));
        };
        match doc.get("defs").and_then(|defs| defs.get(name)) {
            Some(def) => Ok(def),
            None => fail(path, format!("lexicon {nsid:?} has no definition {name:?}")),
        }
    }

    /// Whether `record` is valid for the record lexicon its `$type` names.
    pub fn validate_record(&self, record: &Value) -> Check {
        entries(record, "record")?;
        let Some(nsid) = record.get("$type").and_then(Value::as_str) else {
            return fail("record", "missing its $type");
        };
        let def = self.def(nsid, "main", "record")?;
        if def.get("type").and_then(Value::as_str) != Some("record") {
            return fail("record", format!("{nsid:?} is not a record lexicon"));
        }
        let object = def.get("record").expect("a checked record has its object");
        self.check_object(object, record, nsid, nsid)
    }

    /// Whether `value` is valid for the definition `reference` names
    /// (`nsid`, or `nsid#name`).
    pub fn validate(&self, reference: &str, value: &Value) -> Check {
        let (nsid, name) = split_ref(reference, "");
        self.check_ref(nsid, name, value, &canonical_ref(nsid, name))
    }

    /// A value against the definition a ref or a union member names.
    fn check_ref(&self, nsid: &str, name: &str, value: &Value, path: &str) -> Check {
        let def = self.def(nsid, name, path)?;
        let canonical = canonical_ref(nsid, name);
        match def.get("type").and_then(Value::as_str).unwrap_or_default() {
            "record" => {
                let object = def.get("record").expect("a checked record has its object");
                self.check_typed_object(object, value, nsid, &canonical, name, path)
            }
            "object" => self.check_typed_object(def, value, nsid, &canonical, name, path),
            // a token's value on the wire is its own name
            "token" => match value.as_str() {
                Some(found) if found == canonical => Ok(()),
                _ => fail(path, format!("expected the token {canonical:?}")),
            },
            "query" | "procedure" | "subscription" | "permission-set" | "space" => {
                fail(path, format!("{canonical:?} does not describe data"))
            }
            _ => self.check_field(def, value, nsid, path),
        }
    }

    /// An object reached by name: a `$type` it carries must be that name.
    fn check_typed_object(
        &self,
        object: &Value,
        value: &Value,
        nsid: &str,
        canonical: &str,
        name: &str,
        path: &str,
    ) -> Check {
        self.check_object(object, value, nsid, path)?;
        match value.get("$type") {
            None => Ok(()),
            Some(Value::String(found))
                if found == canonical || (name == "main" && *found == format!("{nsid}#main")) =>
            {
                Ok(())
            }
            Some(_) => fail(path, format!("$type must be {canonical:?}")),
        }
    }

    fn check_object(&self, schema: &Value, value: &Value, nsid: &str, path: &str) -> Check {
        let fields = entries(value, path)?;
        let names = |key: &str| -> Vec<&str> {
            schema
                .get(key)
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default()
        };
        let nullable = names("nullable");
        for name in names("required") {
            if value.get(name).is_none() {
                return fail(path, format!("missing required field {name:?}"));
            }
        }
        let Some(Value::Map(properties)) = schema.get("properties") else {
            return Ok(());
        };
        for (name, property) in properties {
            // the first of a repeated key is the one a reader sees
            let Some((_, found)) = fields.iter().find(|(key, _)| key == name) else {
                continue;
            };
            let at = format!("{path}.{name}");
            if matches!(found, Value::Null) {
                if nullable.contains(&name.as_str()) {
                    continue;
                }
                return fail(&at, "null where the field is not nullable");
            }
            self.check_field(property, found, nsid, &at)?;
        }
        Ok(())
    }

    /// A value against a field schema, inside the document `nsid`.
    fn check_field(&self, schema: &Value, value: &Value, nsid: &str, path: &str) -> Check {
        let int = |key: &str| schema.get(key).and_then(Value::as_integer);
        let wrong = |want: &str| fail(path, format!("expected {want}, found {}", kind(value)));
        let within = |what: &str, len: usize, unit: &str| -> Check {
            let len = i64::try_from(len).unwrap_or(i64::MAX);
            if let Some(min) = int(&format!("min{what}")) {
                if len < min {
                    return fail(path, format!("shorter than {min} {unit}"));
                }
            }
            if let Some(max) = int(&format!("max{what}")) {
                if len > max {
                    return fail(path, format!("longer than {max} {unit}"));
                }
            }
            Ok(())
        };
        match schema
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
        {
            "boolean" => {
                let Value::Bool(found) = value else {
                    return wrong("a boolean");
                };
                match schema.get("const") {
                    Some(Value::Bool(only)) if only != found => {
                        fail(path, format!("must be {only}"))
                    }
                    _ => Ok(()),
                }
            }
            "integer" => {
                let Value::Integer(found) = value else {
                    return wrong("an integer");
                };
                if let Some(only) = int("const") {
                    return if *found == only {
                        Ok(())
                    } else {
                        fail(path, format!("must be {only}"))
                    };
                }
                if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
                    return if allowed.contains(value) {
                        Ok(())
                    } else {
                        fail(path, format!("{found} is not one of the values allowed"))
                    };
                }
                if int("minimum").is_some_and(|min| *found < min) {
                    return fail(
                        path,
                        format!("less than the minimum {}", int("minimum").unwrap()),
                    );
                }
                if int("maximum").is_some_and(|max| *found > max) {
                    return fail(
                        path,
                        format!("more than the maximum {}", int("maximum").unwrap()),
                    );
                }
                Ok(())
            }
            "string" => {
                let Value::String(found) = value else {
                    return wrong("a string");
                };
                if let Some(only) = schema.get("const").and_then(Value::as_str) {
                    return if found == only {
                        Ok(())
                    } else {
                        fail(path, format!("must be {only:?}"))
                    };
                }
                if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
                    return if allowed.contains(value) {
                        Ok(())
                    } else {
                        fail(path, format!("{found:?} is not one of the values allowed"))
                    };
                }
                if let Some(format) = schema.get("format").and_then(Value::as_str) {
                    if let Err(e) = check_format(format, found) {
                        return fail(path, format!("not a {format}: {e}"));
                    }
                }
                // lengths are UTF-8 bytes; graphemes are counted only when asked for
                within("Length", found.len(), "bytes")?;
                if int("minGraphemes").is_some() || int("maxGraphemes").is_some() {
                    within("Graphemes", syntax::grapheme_len(found), "graphemes")?;
                }
                Ok(())
            }
            "bytes" => match value {
                Value::Bytes(found) => within("Length", found.len(), "bytes"),
                _ => wrong("bytes"),
            },
            "cid-link" => match value {
                Value::Link(_) => Ok(()),
                _ => wrong("a link"),
            },
            "blob" => check_blob(schema, value, path),
            // any object but a blob: a scalar has a type of its own to be
            "unknown" => match value {
                Value::Map(_) if value.get("$type").and_then(Value::as_str) == Some("blob") => {
                    fail(path, "a blob where unknown data is expected")
                }
                Value::Map(_) => Ok(()),
                _ => wrong("an object"),
            },
            "array" => {
                let Value::Array(items) = value else {
                    return wrong("an array");
                };
                within("Length", items.len(), "items")?;
                let of = schema.get("items").expect("a checked array has its items");
                items.iter().enumerate().try_for_each(|(i, item)| {
                    self.check_field(of, item, nsid, &format!("{path}[{i}]"))
                })
            }
            "object" => self.check_object(schema, value, nsid, path),
            "ref" => {
                let reference = schema
                    .get("ref")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let (to, name) = split_ref(reference, nsid);
                self.check_ref(to, name, value, path)
            }
            "union" => {
                entries(value, path)?;
                let Some(found) = value.get("$type").and_then(Value::as_str) else {
                    return fail(path, "a union value needs a $type");
                };
                let found = found.strip_suffix("#main").unwrap_or(found);
                let refs = schema
                    .get("refs")
                    .and_then(Value::as_array)
                    .unwrap_or_default();
                for reference in refs.iter().filter_map(Value::as_str) {
                    let (to, name) = split_ref(reference, nsid);
                    if canonical_ref(to, name) == found {
                        return self.check_ref(to, name, value, path);
                    }
                }
                if schema.get("closed") == Some(&Value::Bool(true)) {
                    return fail(path, format!("the closed union does not take {found:?}"));
                }
                Ok(())
            }
            other => fail(path, format!("no data is valid for a {other:?}")),
        }
    }
}

fn check_format(format: &str, value: &str) -> Result<(), syntax::SyntaxError> {
    match format {
        "did" => syntax::did(value),
        "handle" => syntax::handle(value),
        "at-identifier" => syntax::at_identifier(value),
        "nsid" => syntax::nsid(value),
        "at-uri" => syntax::at_uri(value, true),
        "cid" => syntax::cid(value),
        "tid" => syntax::tid(value),
        "record-key" => syntax::record_key(value),
        "uri" => syntax::uri(value),
        "language" => syntax::language(value),
        "space-ref" => syntax::space_ref(value),
        "datetime" => syntax::datetime(value),
        _ => Err(syntax::SyntaxError("unknown string format")),
    }
}

fn mime_matches(pattern: &str, mime: &str) -> bool {
    match pattern.strip_suffix("/*") {
        Some("*") => true,
        // `image/*` is anything that starts `image/`, as the reference
        // reads it: a bare `image`, with no subtype, is not one
        Some(family) => mime
            .strip_prefix(family)
            .is_some_and(|rest| rest.starts_with('/')),
        None => pattern == mime,
    }
}

/// A blob: `{$type: "blob", ref, mimeType, size}`, or the form from before
/// blobs were typed, `{cid, mimeType}`, whose size nobody recorded.
fn check_blob(schema: &Value, value: &Value, path: &str) -> Check {
    let fields = entries(value, path)?;
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    let (mime, size) = if value.get("$type").is_none() && value.get("cid").is_some() {
        let (Some(cid), Some(mime)) = (text("cid"), text("mimeType")) else {
            return fail(path, "an untyped blob needs a cid and a mimeType");
        };
        if fields.len() != 2 || Cid::parse(cid).is_err() {
            return fail(path, "not a blob");
        }
        (mime, None)
    } else {
        if text("$type") != Some("blob") {
            return fail(path, "a blob's $type must be \"blob\"");
        }
        // The data-model spec says a blob's `ref` is a raw-codec CID. It
        // is not checked: the interop vectors hold a valid record whose
        // blobs are linked by a DAG-CBOR CID (record-data-valid.json), and
        // where the prose and a vector disagree the vector is followed.
        let (Some(Value::Link(_)), Some(mime), Some(size)) = (
            value.get("ref"),
            text("mimeType"),
            value.get("size").and_then(Value::as_integer),
        ) else {
            return fail(path, "a blob needs a ref, a mimeType and a size");
        };
        if fields.len() != 4 {
            return fail(path, "a blob holds nothing but its ref, mimeType and size");
        }
        if size < 0 {
            return fail(path, "a blob's size may not be negative");
        }
        if mime.is_empty() {
            return fail(path, "a blob's mimeType may not be empty");
        }
        (mime, Some(size))
    };
    if let (Some(size), Some(max)) = (size, schema.get("maxSize").and_then(Value::as_integer)) {
        if size > max {
            return fail(
                path,
                format!("blob of {size} bytes is over the maximum {max}"),
            );
        }
    }
    if let Some(accept) = schema.get("accept").and_then(Value::as_array) {
        if !accept
            .iter()
            .filter_map(Value::as_str)
            .any(|pattern| mime_matches(pattern, mime))
        {
            return fail(path, format!("blob type {mime:?} is not accepted"));
        }
    }
    Ok(())
}
