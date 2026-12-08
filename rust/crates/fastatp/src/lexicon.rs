//! Lexicons: a struct that is a record type, and the documents that say
//! what a record may hold.
//!
//! Derive [`Lexicon`] on a struct and it has a `lexicon: 1` document built
//! from its fields, and turns into and out of a record. A record is checked
//! against that document both ways: [`Lexicon::to_value`] refuses to make a
//! record its own lexicon would not take, and [`Lexicon::from_value`]
//! refuses to read one.
//!
//! ```
//! # #[cfg(feature = "derive")] {
//! use fastatp::lexicon::Lexicon;
//!
//! /// A pressure reading from one sensor.
//! #[derive(Lexicon, Debug, PartialEq)]
//! #[lexicon(nsid = "com.example.telemetry.pressureReading")]
//! struct PressureReading {
//!     pressure_psi: i64,
//!     #[lexicon(max_graphemes = 300)]
//!     note: Option<String>,
//! }
//!
//! let reading = PressureReading { pressure_psi: 14, note: None };
//! let record = reading.to_value().unwrap();
//! assert_eq!(PressureReading::from_value(&record).unwrap(), reading);
//!
//! // the document anyone can check a record against
//! let doc = PressureReading::lexicon_json();
//! assert_eq!(doc["defs"]["main"]["record"]["required"], serde_json::json!(["pressure_psi"]));
//!
//! // a note that is too long is not a record of this type
//! let long = PressureReading { pressure_psi: 14, note: Some("x".repeat(301)) };
//! assert!(long.to_value().is_err());
//! # }
//! ```
//!
//! A field's type says what the lexicon calls it: `String` a string, `i64`
//! an integer, `bool` a boolean, `Vec<T>` an array, [`Bytes`] bytes,
//! [`Cid`] a cid-link, [`Blob`] a blob, [`Value`] unknown data, a struct
//! deriving [`LexiconObject`] an object, another [`Lexicon`] a ref to it,
//! and an enum deriving [`LexiconUnion`] a union. `Option<T>` is a field
//! that may be left out. A type with no Lexicon equivalent (a float, a
//! map) does not compile.
//!
//! What a field must also satisfy goes in `#[lexicon(...)]` on it:
//! `format = "did"` (any Lexicon string format), `min_length` and
//! `max_length` (UTF-8 bytes for a string, items for an array, bytes for
//! [`Bytes`]), `min_graphemes` and `max_graphemes`, `known_values(...)`,
//! `minimum` and `maximum`, `max_size` and `accept(...)` for a blob, and
//! `rename = "..."` for its name on the wire. A doc comment is the
//! field's, or the type's, description.
//!
//! A record of a lexicon nobody derived is checked with a [`Catalog`] of
//! lexicon documents, from their JSON alone.
//!
//! The atproto data model has no floats, so a struct with one is not a
//! lexicon:
//!
//! ```compile_fail
//! use fastatp::lexicon::Lexicon;
//!
//! #[derive(Lexicon)]
//! #[lexicon(nsid = "com.example.reading")]
//! struct Reading {
//!     pressure: f64,
//! }
//! ```
//!
//! A union is open unless it says otherwise: it can meet a type it does
//! not name, so it needs somewhere to keep one.
//!
//! ```compile_fail
//! use fastatp::lexicon::{Lexicon, LexiconUnion};
//!
//! #[derive(Lexicon)]
//! #[lexicon(nsid = "com.example.note")]
//! struct Note {
//!     text: String,
//! }
//!
//! #[derive(LexiconUnion)]
//! enum Item {
//!     Note(Note),
//! }
//! ```

use std::collections::BTreeMap;

use fastatp_core::cid::Cid;
use fastatp_core::dagcbor::Value;

pub use fastatp_core::lexicon::{Catalog, LexiconError};
#[cfg(feature = "derive")]
pub use fastatp_macros::{Lexicon, LexiconObject, LexiconUnion};

/// A record type: a struct with a lexicon. Derive it.
pub trait Lexicon: LexiconField {
    /// The NSID that names this record type, and its collection.
    const NSID: &'static str;

    /// This type's `lexicon: 1` document, as a data-model value.
    fn lexicon_doc() -> Value {
        let mut builder = DocBuilder::default();
        builder.docs.insert(Self::NSID, None);
        Self::build_doc(&mut builder)
    }

    /// Build the document, noting in `builder` the lexicons it refers to.
    /// The derive writes this.
    #[doc(hidden)]
    fn build_doc(builder: &mut DocBuilder) -> Value;

    /// This type's `lexicon: 1` document as JSON, ready to publish.
    fn lexicon_json() -> serde_json::Value {
        crate::json::from_value(&Self::lexicon_doc())
    }

    /// This type's document and those of every lexicon it refers to.
    fn catalog() -> &'static Catalog;

    /// The record, with its `$type`. Refused when its own lexicon would
    /// not take it: a string too long, a format not met.
    fn to_value(&self) -> Result<Value, LexiconError> {
        let record = self.to_field();
        Self::catalog().validate_record(&record)?;
        Ok(record)
    }

    /// Read a record of this type. Refused when it is not valid for this
    /// type's lexicon.
    fn from_value(record: &Value) -> Result<Self, LexiconError> {
        match record.get("$type").and_then(Value::as_str) {
            Some(found) if found == Self::NSID => {}
            found => {
                return Err(LexiconError {
                    path: Self::NSID.to_owned(),
                    message: format!("$type is {found:?}, not {:?}", Self::NSID),
                })
            }
        }
        Self::catalog().validate_record(record)?;
        Self::from_field(record)
    }
}

/// A type a lexicon field can have. Implemented for the types the module
/// documentation lists, and by the three derives.
#[diagnostic::on_unimplemented(
    message = "`{Self}` has no Lexicon equivalent",
    note = "a field is a String, i64, bool, Vec<T>, Bytes, Cid, Blob, Value, or a type deriving Lexicon, LexiconObject or LexiconUnion; the atproto data model has no floats and no typed maps"
)]
pub trait LexiconField: Sized {
    /// The schema of a field of this type, in the document being built.
    fn schema(doc: &mut DocBuilder) -> Value;

    /// The field's value in a record.
    fn to_field(&self) -> Value;

    /// Read the field's value from a record.
    fn from_field(value: &Value) -> Result<Self, LexiconError>;
}

/// Raw bytes: a `bytes` field. A `Vec<u8>` would be an array of integers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Bytes(pub Vec<u8>);

/// A blob: a reference to a file kept beside the repo, as its CID, its
/// type and its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// The CID of the blob's bytes.
    pub cid: Cid,
    /// Its MIME type.
    pub mime_type: String,
    /// Its size in bytes.
    pub size: i64,
}

/// A lexicon document as it is built from a type: its local definitions
/// and the documents of the lexicons it refers to.
#[derive(Debug, Default)]
pub struct DocBuilder {
    defs: Vec<(String, Option<Value>)>,
    docs: BTreeMap<&'static str, Option<Value>>,
}

impl DocBuilder {
    /// Define `name` locally, once, and give the ref to it. `build` is not
    /// run for a name already defined or being defined, so a type that
    /// holds itself ends.
    pub fn define(&mut self, name: &str, build: impl FnOnce(&mut DocBuilder) -> Value) -> Value {
        if !self.defs.iter().any(|(defined, _)| defined == name) {
            self.defs.push((name.to_owned(), None));
            let def = build(self);
            let slot = self.defs.iter_mut().find(|(defined, _)| defined == name);
            slot.expect("reserved above").1 = Some(def);
        }
        map([("type", "ref".into()), ("ref", format!("#{name}").into())])
    }

    /// Refer to the record lexicon `L`, and bring its document along,
    /// once: two lexicons that refer to each other end.
    pub fn refer<L: Lexicon>(&mut self) -> Value {
        if !self.docs.contains_key(L::NSID) {
            self.docs.insert(L::NSID, None);
            let outer = std::mem::take(&mut self.defs);
            let doc = L::build_doc(self);
            self.defs = outer;
            self.docs.insert(L::NSID, Some(doc));
        }
        map([("type", "ref".into()), ("ref", L::NSID.into())])
    }
}

fn map<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn wrong<T>(want: &str) -> Result<T, LexiconError> {
    Err(LexiconError {
        path: "field".to_owned(),
        message: format!("expected {want}"),
    })
}

impl LexiconField for String {
    fn schema(_: &mut DocBuilder) -> Value {
        map([("type", "string".into())])
    }
    fn to_field(&self) -> Value {
        Value::String(self.clone())
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        value
            .as_str()
            .map(str::to_owned)
            .map_or_else(|| wrong("a string"), Ok)
    }
}

impl LexiconField for i64 {
    fn schema(_: &mut DocBuilder) -> Value {
        map([("type", "integer".into())])
    }
    fn to_field(&self) -> Value {
        Value::Integer(*self)
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        value.as_integer().map_or_else(|| wrong("an integer"), Ok)
    }
}

impl LexiconField for bool {
    fn schema(_: &mut DocBuilder) -> Value {
        map([("type", "boolean".into())])
    }
    fn to_field(&self) -> Value {
        Value::Bool(*self)
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        match value {
            Value::Bool(found) => Ok(*found),
            _ => wrong("a boolean"),
        }
    }
}

impl<T: LexiconField> LexiconField for Vec<T> {
    fn schema(doc: &mut DocBuilder) -> Value {
        map([("type", "array".into()), ("items", T::schema(doc))])
    }
    fn to_field(&self) -> Value {
        Value::Array(self.iter().map(T::to_field).collect())
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        match value.as_array() {
            Some(items) => items.iter().map(T::from_field).collect(),
            None => wrong("an array"),
        }
    }
}

impl LexiconField for Bytes {
    fn schema(_: &mut DocBuilder) -> Value {
        map([("type", "bytes".into())])
    }
    fn to_field(&self) -> Value {
        Value::Bytes(self.0.clone())
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        value
            .as_bytes()
            .map(|raw| Bytes(raw.to_vec()))
            .map_or_else(|| wrong("bytes"), Ok)
    }
}

impl LexiconField for Cid {
    fn schema(_: &mut DocBuilder) -> Value {
        map([("type", "cid-link".into())])
    }
    fn to_field(&self) -> Value {
        Value::Link(self.clone())
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        value.as_link().cloned().map_or_else(|| wrong("a link"), Ok)
    }
}

/// Unknown data: any object the lexicon does not describe.
impl LexiconField for Value {
    fn schema(_: &mut DocBuilder) -> Value {
        map([("type", "unknown".into())])
    }
    fn to_field(&self) -> Value {
        self.clone()
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        Ok(value.clone())
    }
}

impl LexiconField for Blob {
    fn schema(_: &mut DocBuilder) -> Value {
        map([("type", "blob".into())])
    }
    fn to_field(&self) -> Value {
        map([
            ("$type", "blob".into()),
            ("ref", Value::Link(self.cid.clone())),
            ("mimeType", self.mime_type.clone().into()),
            ("size", Value::Integer(self.size)),
        ])
    }
    fn from_field(value: &Value) -> Result<Self, LexiconError> {
        let mime = value.get("mimeType").and_then(Value::as_str);
        // the form from before blobs were typed: a CID string and no size
        let old = value.get("cid").and_then(Value::as_str).map(Cid::parse);
        match (value.get("ref").and_then(Value::as_link), old, mime) {
            (Some(cid), _, Some(mime)) => Ok(Blob {
                cid: cid.clone(),
                mime_type: mime.to_owned(),
                size: value.get("size").and_then(Value::as_integer).unwrap_or(-1),
            }),
            (None, Some(Ok(cid)), Some(mime)) => Ok(Blob {
                cid,
                mime_type: mime.to_owned(),
                size: -1,
            }),
            _ => wrong("a blob"),
        }
    }
}

/// What the derives are written against. Not for use by hand, and not
/// part of the crate's stable interface.
#[doc(hidden)]
pub mod __private {
    use super::*;
    pub use std::sync::OnceLock;

    /// A constraint a field's `#[lexicon(...)]` names.
    pub enum Limit {
        Int(&'static str, i64),
        Str(&'static str, &'static str),
        Strs(&'static str, &'static [&'static str]),
    }

    /// One field of a struct, as the derive saw it.
    pub struct FieldSpec {
        pub name: &'static str,
        pub required: bool,
        pub description: &'static str,
        pub limits: &'static [Limit],
        pub schema: fn(&mut DocBuilder) -> Value,
    }

    fn set(schema: &mut Value, key: &str, value: Value) {
        if let Value::Map(entries) = schema {
            entries.retain(|(k, _)| k != key);
            entries.push((key.to_owned(), value));
        }
    }

    /// The `object` schema of a struct's fields.
    pub fn object(fields: &[FieldSpec], doc: &mut DocBuilder) -> Value {
        let mut properties = Vec::new();
        let mut required = Vec::new();
        for field in fields {
            let mut schema = (field.schema)(doc);
            for limit in field.limits {
                match limit {
                    Limit::Int(key, n) => set(&mut schema, key, Value::Integer(*n)),
                    Limit::Str(key, s) => set(&mut schema, key, (*s).into()),
                    Limit::Strs(key, list) => set(
                        &mut schema,
                        key,
                        Value::Array(list.iter().map(|s| (*s).into()).collect()),
                    ),
                }
            }
            if !field.description.is_empty() {
                set(&mut schema, "description", field.description.into());
            }
            if field.required {
                required.push(Value::from(field.name));
            }
            properties.push((field.name.to_owned(), schema));
        }
        let mut object = vec![
            ("type".to_owned(), Value::from("object")),
            ("properties".to_owned(), Value::Map(properties)),
        ];
        if !required.is_empty() {
            object.push(("required".to_owned(), Value::Array(required)));
        }
        Value::Map(object)
    }

    /// The whole document of a record type.
    pub fn record_doc(
        nsid: &str,
        key: &str,
        description: &str,
        fields: &[FieldSpec],
        doc: &mut DocBuilder,
    ) -> Value {
        let mut main = vec![
            ("type".to_owned(), Value::from("record")),
            ("key".to_owned(), Value::from(key)),
            ("record".to_owned(), object(fields, doc)),
        ];
        if !description.is_empty() {
            main.push(("description".to_owned(), description.into()));
        }
        let mut defs = vec![("main".to_owned(), Value::Map(main))];
        for (name, def) in std::mem::take(&mut doc.defs) {
            defs.push((name, def.expect("every reserved definition is built")));
        }
        map([
            ("lexicon", Value::Integer(1)),
            ("id", nsid.into()),
            ("defs", Value::Map(defs)),
        ])
    }

    /// The catalog of a record type: its document and those it refers to.
    /// A type whose document is not a lexicon is a mistake in the type, so
    /// it panics, the first time the type is used.
    pub fn catalog<L: Lexicon>() -> Catalog {
        let mut builder = DocBuilder::default();
        builder.docs.insert(L::NSID, None);
        let document = L::build_doc(&mut builder);
        let mut catalog = Catalog::new();
        let referenced = builder.docs.into_values().flatten();
        for doc in referenced.chain([document]) {
            if let Err(e) = catalog.add(doc) {
                panic!(
                    "the lexicon derived for {} is not a valid lexicon document: {e}",
                    L::NSID
                );
            }
        }
        catalog
    }

    /// A required field of a record or an object.
    pub fn take<T: LexiconField>(value: &Value, name: &str) -> Result<T, LexiconError> {
        match value.get(name) {
            Some(found) => T::from_field(found).map_err(|e| at(name, e)),
            None => Err(at(name, missing())),
        }
    }

    /// A field that may be left out.
    pub fn take_optional<T: LexiconField>(
        value: &Value,
        name: &str,
    ) -> Result<Option<T>, LexiconError> {
        match value.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(found) => T::from_field(found).map(Some).map_err(|e| at(name, e)),
        }
    }

    fn missing() -> LexiconError {
        LexiconError {
            path: "field".to_owned(),
            message: "missing".to_owned(),
        }
    }

    fn at(name: &str, error: LexiconError) -> LexiconError {
        LexiconError {
            path: name.to_owned(),
            message: error.message,
        }
    }

    /// An object value from its fields, leaving out the ones not set.
    pub fn object_value(type_name: Option<&str>, fields: Vec<(&str, Option<Value>)>) -> Value {
        let mut entries = Vec::new();
        if let Some(type_name) = type_name {
            entries.push(("$type".to_owned(), Value::from(type_name)));
        }
        for (name, value) in fields {
            if let Some(value) = value {
                entries.push((name.to_owned(), value));
            }
        }
        Value::Map(entries)
    }

    /// The schema of a union of record lexicons.
    pub fn union(refs: Vec<Value>, closed: bool) -> Value {
        let refs = refs
            .iter()
            .filter_map(|schema| schema.get("ref").cloned())
            .collect();
        let mut union = vec![
            ("type".to_owned(), Value::from("union")),
            ("refs".to_owned(), Value::Array(refs)),
        ];
        if closed {
            union.push(("closed".to_owned(), Value::Bool(true)));
        }
        Value::Map(union)
    }

    /// The `$type` of a union value, without a `#main` it may carry.
    pub fn union_type(value: &Value) -> Result<&str, LexiconError> {
        match value.get("$type").and_then(Value::as_str) {
            Some(found) => Ok(found.strip_suffix("#main").unwrap_or(found)),
            None => wrong("a union value with a $type"),
        }
    }

    pub fn not_in_union<T>(found: &str) -> Result<T, LexiconError> {
        Err(LexiconError {
            path: "field".to_owned(),
            message: format!("the closed union does not take {found:?}"),
        })
    }
}
