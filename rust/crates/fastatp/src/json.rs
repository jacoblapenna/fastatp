//! JSON and the atproto data model.
//!
//! A record is a data-model [`Value`]. JSON carries the same thing with two
//! dollar-forms for what JSON has no type for: `{"$link": "<cid>"}` is a
//! [`Value::Link`] and `{"$bytes": "<base64>"}` is a [`Value::Bytes`]. A
//! float has no data-model form and is refused, as it is everywhere in
//! atproto.
//!
//! ```
//! use fastatp::json;
//!
//! let record = json::to_value(&serde_json::json!({"text": "hello", "n": 1})).unwrap();
//! assert_eq!(json::from_value(&record), serde_json::json!({"n": 1, "text": "hello"}));
//! assert!(json::to_value(&serde_json::json!({"n": 1.5})).is_err());
//! ```

use fastatp_core::cid::Cid;
use fastatp_core::dagcbor::{Value, MAX_DEPTH};
use std::sync::LazyLock;
use thiserror::Error;

/// JSON that has no data-model form.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JsonError {
    /// A number that is not an integer in the 64-bit range.
    #[error("the number {0} has no data-model form: only integers are allowed")]
    NotAnInteger(String),
    /// A `$link` that is not a CID.
    #[error("bad $link: {0}")]
    BadLink(String),
    /// A `$bytes` that is not base64.
    #[error("bad $bytes: {0}")]
    BadBytes(String),
    /// A `$type` that is not a non-empty string, or a malformed blob.
    #[error("bad $type: {0}")]
    BadType(String),
    /// Nested deeper than the data model allows.
    #[error("nested deeper than the data model's {MAX_DEPTH} levels")]
    TooDeep,
}

/// Read JSON into the data model. Nesting deeper than the data model's
/// limit is refused, as it is when a record is encoded.
pub fn to_value(json: &serde_json::Value) -> Result<Value, JsonError> {
    read(json, 0)
}

fn read(json: &serde_json::Value, depth: usize) -> Result<Value, JsonError> {
    // only an array or an object is a level, as the reference counts: a
    // scalar, or a `$bytes` or `$link` object, at the bottom adds none
    let too_deep = || {
        if depth > MAX_DEPTH {
            Err(JsonError::TooDeep)
        } else {
            Ok(())
        }
    };
    let to_value = |json: &serde_json::Value| read(json, depth + 1);
    Ok(match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => Value::Integer(
            n.as_i64()
                .ok_or_else(|| JsonError::NotAnInteger(n.to_string()))?,
        ),
        serde_json::Value::String(s) => Value::from(s.as_str()),
        serde_json::Value::Array(items) => {
            too_deep()?;
            Value::Array(items.iter().map(to_value).collect::<Result<_, _>>()?)
        }
        serde_json::Value::Object(entries) => {
            // a dollar-form is the whole object and a string, or it is refused
            if let Some(b64) = entries.get("$bytes") {
                return match (entries.len(), b64) {
                    (1, serde_json::Value::String(b64)) => bytes(b64).map(Value::Bytes),
                    _ => Err(JsonError::BadBytes(
                        "a $bytes object has exactly one key, a base64 string".into(),
                    )),
                };
            }
            if let Some(link) = entries.get("$link") {
                return match (entries.len(), link) {
                    (1, serde_json::Value::String(link)) => Cid::parse(link)
                        .map(Value::Link)
                        .map_err(|e| JsonError::BadLink(e.to_string())),
                    _ => Err(JsonError::BadLink(
                        "a $link object has exactly one key, a CID string".into(),
                    )),
                };
            }
            if let Some(kind) = entries.get("$type") {
                match kind.as_str() {
                    None | Some("") => {
                        return Err(JsonError::BadType(
                            "$type must be a non-empty string".into(),
                        ))
                    }
                    Some("blob") => blob(entries)?,
                    Some(_) => {}
                }
            }
            too_deep()?;
            let mut fields = Vec::with_capacity(entries.len());
            for (key, item) in entries {
                fields.push((key.clone(), to_value(item)?));
            }
            Value::map(fields)
        }
    })
}

/// Standard base64 that does not insist on canonical trailing bits, as
/// the Python side's reader does not.
static BASE64_LENIENT: LazyLock<data_encoding::Encoding> = LazyLock::new(|| {
    let mut spec = data_encoding::Specification::new();
    spec.symbols
        .push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    spec.check_trailing_bits = false;
    spec.encoding().expect("static base64 spec is valid")
});

/// The bytes of a `$bytes` string: base64 with its padding, part of it, or
/// none (atproto writes none), and never more than the length calls for.
/// The same rule as the Python package reads it by.
fn bytes(b64: &str) -> Result<Vec<u8>, JsonError> {
    let bare = b64.trim_end_matches('=');
    let needed = match bare.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => return Err(JsonError::BadBytes("not a base64 length".into())),
    };
    if b64.len() - bare.len() > needed {
        return Err(JsonError::BadBytes("too much base64 padding".into()));
    }
    BASE64_LENIENT
        .decode(bare.as_bytes())
        .map_err(|e| JsonError::BadBytes(e.to_string()))
}

/// A `$type: "blob"` object carries its `ref`, a string `mimeType` and an
/// integer `size`.
fn blob(entries: &serde_json::Map<String, serde_json::Value>) -> Result<(), JsonError> {
    for key in ["ref", "mimeType", "size"] {
        if !entries.contains_key(key) {
            return Err(JsonError::BadType(format!("a blob is missing {key:?}")));
        }
    }
    if !entries["mimeType"]
        .as_str()
        .is_some_and(|mime| !mime.is_empty())
    {
        return Err(JsonError::BadType(
            "a blob's mimeType must be a non-empty string".into(),
        ));
    }
    if !(entries["size"].is_i64() || entries["size"].is_u64()) {
        return Err(JsonError::BadType(
            "a blob's size must be an integer".into(),
        ));
    }
    if entries["size"].as_i64().is_some_and(|size| size < 0) {
        return Err(JsonError::BadType(
            "a blob's size may not be negative".into(),
        ));
    }
    Ok(())
}

/// Write a data-model value as JSON.
pub fn from_value(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Integer(i) => serde_json::Value::from(*i),
        Value::String(s) => serde_json::Value::from(s.as_str()),
        Value::Bytes(bytes) => serde_json::json!({
            "$bytes": data_encoding::BASE64_NOPAD.encode(bytes)
        }),
        Value::Link(cid) => serde_json::json!({ "$link": cid.to_string() }),
        Value::Array(items) => serde_json::Value::Array(items.iter().map(from_value).collect()),
        Value::Map(entries) => {
            let mut object = serde_json::Map::new();
            for (key, item) in entries {
                object.insert(key.clone(), from_value(item));
            }
            serde_json::Value::Object(object)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_past_the_data_models_limit_is_refused() {
        // `levels` arrays around `leaf`: the outermost is at depth 0
        let nested = |levels: usize, leaf: serde_json::Value| {
            (0..levels).fold(leaf, |inner, _| serde_json::json!([inner]))
        };
        let link = serde_json::json!({"$link": Cid::from_raw(b"x").to_string()});
        let bytes = serde_json::json!({"$bytes": "AQ"});
        // a leaf at the bottom adds no level, as the reference counts
        for leaf in [serde_json::json!(1), link, bytes] {
            assert!(to_value(&nested(MAX_DEPTH + 1, leaf.clone())).is_ok());
            assert!(matches!(
                to_value(&nested(MAX_DEPTH + 2, leaf)),
                Err(JsonError::TooDeep)
            ));
        }
    }

    #[test]
    fn links_and_bytes_cross_in_their_dollar_forms() {
        let cid = Cid::from_raw(b"x");
        let json = serde_json::json!({
            "link": {"$link": cid.to_string()},
            "padded": {"$bytes": "aGk="},
            "bare": {"$bytes": "aGk"},
        });
        let value = to_value(&json).unwrap();
        assert_eq!(value.get("link").and_then(Value::as_link), Some(&cid));
        assert_eq!(
            value.get("padded").and_then(Value::as_bytes),
            Some(&b"hi"[..])
        );
        assert_eq!(value.get("bare"), value.get("padded"));
        // trailing bits that are not zero are read, as Python reads them
        let loose = to_value(&serde_json::json!({"$bytes": "aGl="})).unwrap();
        assert_eq!(loose.as_bytes(), Some(&b"hi"[..]));
        assert_eq!(
            from_value(&value)["padded"],
            serde_json::json!({"$bytes": "aGk"})
        );
        assert!(matches!(
            to_value(&serde_json::json!({"$link": "not a cid"})),
            Err(JsonError::BadLink(_))
        ));
    }

    #[test]
    fn a_malformed_dollar_form_is_refused_not_read_as_a_map() {
        let cid = Cid::from_raw(b"x").to_string();
        for bad in [
            serde_json::json!({"$link": cid, "extra": 1}),
            serde_json::json!({"$link": 1}),
            serde_json::json!({"$bytes": "aGk", "extra": 1}),
            serde_json::json!({"$bytes": ["aGk"]}),
            serde_json::json!({"$bytes": "aGk=="}),
            serde_json::json!({"$bytes": "aGk====="}),
            serde_json::json!({"$type": ""}),
            serde_json::json!({"$type": 1}),
            serde_json::json!({"$type": "blob", "mimeType": "text/plain", "size": 2}),
            serde_json::json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": 1, "size": 2}),
            serde_json::json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "a/b", "size": "2"}),
            // the data-model spec: a size is never negative, a mimeType
            // never empty
            serde_json::json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "a/b", "size": -1}),
            serde_json::json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "", "size": 2}),
        ] {
            assert!(to_value(&bad).is_err(), "{bad} was read");
        }
        let blob = serde_json::json!(
            {"$type": "blob", "ref": {"$link": cid}, "mimeType": "a/b", "size": 2}
        );
        assert!(to_value(&blob).is_ok());
        assert!(to_value(&serde_json::json!({"$type": "com.example.note"})).is_ok());
    }
}
