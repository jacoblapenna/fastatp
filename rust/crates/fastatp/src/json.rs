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
use fastatp_core::dagcbor::Value;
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
}

/// Read JSON into the data model.
pub fn to_value(json: &serde_json::Value) -> Result<Value, JsonError> {
    Ok(match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => Value::Integer(
            n.as_i64()
                .ok_or_else(|| JsonError::NotAnInteger(n.to_string()))?,
        ),
        serde_json::Value::String(s) => Value::from(s.as_str()),
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().map(to_value).collect::<Result<_, _>>()?)
        }
        serde_json::Value::Object(entries) => {
            if entries.len() == 1 {
                if let Some(serde_json::Value::String(link)) = entries.get("$link") {
                    let cid = Cid::parse(link).map_err(|e| JsonError::BadLink(e.to_string()))?;
                    return Ok(Value::Link(cid));
                }
                if let Some(serde_json::Value::String(b64)) = entries.get("$bytes") {
                    // atproto strips the padding; accept it either way
                    let bytes = data_encoding::BASE64_NOPAD
                        .decode(b64.trim_end_matches('=').as_bytes())
                        .map_err(|e| JsonError::BadBytes(e.to_string()))?;
                    return Ok(Value::Bytes(bytes));
                }
            }
            let mut fields = Vec::with_capacity(entries.len());
            for (key, item) in entries {
                fields.push((key.clone(), to_value(item)?));
            }
            Value::map(fields)
        }
    })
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
