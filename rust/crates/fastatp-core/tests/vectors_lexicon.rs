//! Lexicon conformance: the vendored `tests/vectors/lexicon` documents and
//! record data, against the core's checker.

mod common;

use fastatp_core::cid::Cid;
use fastatp_core::dagcbor::Value;
use fastatp_core::lexicon::{check_doc, Catalog};

/// JSON into the data model, with atproto's `$link` and `$bytes` forms. A
/// form that is not well made stays the object it is written as, which is
/// what a field of that type then refuses.
fn value(json: &serde_json::Value) -> Value {
    match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => Value::Integer(n.as_i64().expect("an integer")),
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(items) => Value::Array(items.iter().map(value).collect()),
        serde_json::Value::Object(fields) => {
            if fields.len() == 1 {
                if let Some(serde_json::Value::String(link)) = fields.get("$link") {
                    if let Ok(cid) = Cid::parse(link) {
                        return Value::Link(cid);
                    }
                }
                if let Some(serde_json::Value::String(bytes)) = fields.get("$bytes") {
                    // the vectors write bytes loosely ("123"): read them as
                    // the reference does, without minding the spare bits
                    let mut spec = data_encoding::BASE64_NOPAD.specification();
                    spec.check_trailing_bits = false;
                    let loose = spec.encoding().unwrap();
                    // padding is optional, but when written it is the
                    // padding the length calls for and no more
                    let bare = bytes.trim_end_matches('=');
                    let padding = bytes.len() - bare.len();
                    let padded_right = padding == 0 || (padding <= 2 && bytes.len() % 4 == 0);
                    if let (true, Ok(raw)) = (padded_right, loose.decode(bare.as_bytes())) {
                        return Value::Bytes(raw);
                    }
                }
            }
            Value::Map(fields.iter().map(|(k, v)| (k.clone(), value(v))).collect())
        }
    }
}

fn cases(name: &str) -> Vec<serde_json::Value> {
    let path = common::vectors_dir().join("lexicon").join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn catalog() -> Catalog {
    let mut catalog = Catalog::new();
    let dir = common::vectors_dir().join("lexicon").join("catalog");
    for entry in std::fs::read_dir(dir).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        catalog.add(value(&doc)).unwrap();
    }
    catalog
}

#[test]
fn valid_lexicons_are_accepted() {
    for case in cases("lexicon-valid.json") {
        check_doc(&value(&case["lexicon"])).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
}

#[test]
fn invalid_lexicons_are_refused() {
    for case in cases("lexicon-invalid.json") {
        assert!(
            check_doc(&value(&case["lexicon"])).is_err(),
            "accepted: {}",
            case["name"]
        );
    }
}

#[test]
fn the_catalog_documents_are_lexicons() {
    assert_eq!(catalog().nsids().count(), 5);
}

#[test]
fn valid_record_data_is_accepted() {
    let catalog = catalog();
    for case in cases("record-data-valid.json") {
        catalog
            .validate_record(&value(&case["data"]))
            .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
}

#[test]
fn invalid_record_data_is_refused() {
    let catalog = catalog();
    let accepted: Vec<_> = cases("record-data-invalid.json")
        .into_iter()
        .filter(|case| catalog.validate_record(&value(&case["data"])).is_ok())
        .map(|case| case["name"].to_string())
        .collect();
    assert!(accepted.is_empty(), "accepted: {accepted:?}");
}

#[test]
fn a_token_is_named_by_a_ref_never_written_as_a_field() {
    // the reference's lexicon schema lists no token among the types of an
    // object's property or an array's items
    let doc = |field: serde_json::Value| {
        value(&serde_json::json!({
            "lexicon": 1,
            "id": "com.example.thing",
            "defs": {
                "main": {"type": "object", "properties": {"kind": field}},
                "blue": {"type": "token"}
            }
        }))
    };
    assert!(check_doc(&doc(serde_json::json!({"type": "token"}))).is_err());
    let array = serde_json::json!({"type": "array", "items": {"type": "token"}});
    assert!(check_doc(&doc(array)).is_err());
    assert!(check_doc(&doc(serde_json::json!({"type": "ref", "ref": "#blue"}))).is_ok());
}

#[test]
fn a_wildcard_mime_type_matches_by_its_prefix() {
    // the reference's blob schema matches `image/*` by the prefix `image/`
    let mut catalog = Catalog::new();
    catalog
        .add(value(&serde_json::json!({
            "lexicon": 1,
            "id": "com.example.picture",
            "defs": {"main": {"type": "record", "key": "any", "record": {
                "type": "object",
                "properties": {"image": {"type": "blob", "accept": ["image/*", "text/plain"]}}
            }}}
        })))
        .unwrap();
    let picture = |mime: &str| {
        value(&serde_json::json!({
            "$type": "com.example.picture",
            "image": {
                "$type": "blob",
                "ref": {"$link": "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"},
                "mimeType": mime,
                "size": 4
            }
        }))
    };
    for accepted in ["image/png", "image/", "text/plain"] {
        assert!(
            catalog.validate_record(&picture(accepted)).is_ok(),
            "{accepted}"
        );
    }
    for refused in ["image", "imagex/png", "text/html", "text"] {
        assert!(
            catalog.validate_record(&picture(refused)).is_err(),
            "{refused}"
        );
    }
}

#[test]
fn a_blob_size_is_never_negative_and_its_mime_type_never_empty() {
    // the data-model spec (2026-10-07) and the Go reference: size is a
    // non-negative integer; the validation guide: mimeType is not empty
    let mut catalog = Catalog::new();
    catalog
        .add(value(&serde_json::json!({
            "lexicon": 1,
            "id": "com.example.file",
            "defs": {"main": {"type": "record", "key": "any", "record": {
                "type": "object",
                "properties": {"file": {"type": "blob"}}
            }}}
        })))
        .unwrap();
    let file = |mime: &str, size: i64| {
        value(&serde_json::json!({
            "$type": "com.example.file",
            "file": {
                "$type": "blob",
                "ref": {"$link": "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"},
                "mimeType": mime,
                "size": size
            }
        }))
    };
    assert!(catalog.validate_record(&file("text/plain", 0)).is_ok());
    assert!(catalog.validate_record(&file("text/plain", -1)).is_err());
    assert!(catalog.validate_record(&file("", 4)).is_err());
}

#[test]
fn a_ref_names_one_definition() {
    // the reference: "fails validation when ref uri has multiple hash
    // segments" (lex-document, lexicon-schema-builder.test.ts)
    let doc = |field: serde_json::Value| {
        value(&serde_json::json!({
            "lexicon": 1,
            "id": "com.example.invalid",
            "defs": {
                "main": {"type": "object", "properties": {"test": field}},
                "test": {"type": "object", "properties": {}}
            }
        }))
    };
    let twice = "com.example.invalid#test#test";
    assert!(check_doc(&doc(serde_json::json!({"type": "ref", "ref": twice}))).is_err());
    let union = serde_json::json!({"type": "union", "refs": ["#test", twice]});
    assert!(check_doc(&doc(union)).is_err());
    let array = serde_json::json!({"type": "array", "items": {"type": "ref", "ref": "#a#b"}});
    assert!(check_doc(&doc(array)).is_err());
    for once in ["#test", "com.example.invalid#test", "com.example.invalid"] {
        assert!(check_doc(&doc(serde_json::json!({"type": "ref", "ref": once}))).is_ok());
    }
}

#[test]
fn a_field_the_language_does_not_name_is_passed_over() {
    // the reference's schemas are not strict; a lexicon read from the
    // record it is published as has a `$type` at least
    let doc = |name: serde_json::Value| {
        value(&serde_json::json!({
            "$type": "com.atproto.lexicon.schema",
            "lexicon": 1,
            "id": "com.example.thing",
            "defs": {
                "main": {
                    "type": "record",
                    "key": "tid",
                    "x-note": true,
                    "record": {"type": "object", "properties": {"name": name}}
                }
            }
        }))
    };
    let named = doc(serde_json::json!({"type": "string", "x-ui": "wide"}));
    assert_eq!(check_doc(&named).unwrap(), "com.example.thing");
    // what the language does name is still held to it
    let wrong = serde_json::json!({"type": "string", "x-ui": "wide", "maxLength": "300"});
    assert!(check_doc(&doc(wrong)).is_err());
}

#[test]
fn an_error_says_where() {
    let catalog = catalog();
    let record = serde_json::json!({
        "$type": "example.lexicon.record", "integer": 1, "object": {"a": "not-a-number"}
    });
    let error = catalog.validate_record(&value(&record)).unwrap_err();
    assert_eq!(error.path, "example.lexicon.record.object.a");
    assert!(error
        .to_string()
        .contains("expected an integer, found a string"));
}

#[test]
fn a_ref_to_a_lexicon_not_in_the_catalog_is_an_error_not_a_pass() {
    let mut catalog = Catalog::new();
    let doc = serde_json::json!({"lexicon": 1, "id": "example.lexicon.note", "defs": {"main": {
        "type": "record", "key": "tid", "record": {"type": "object", "properties": {
            "about": {"type": "ref", "ref": "example.lexicon.elsewhere#thing"},
            "open": {"type": "union", "refs": ["example.lexicon.elsewhere#thing"]}
        }}
    }}});
    catalog.add(value(&doc)).unwrap();
    let with = |field: &str, v: serde_json::Value| {
        let mut record = serde_json::json!({"$type": "example.lexicon.note"});
        record[field] = v;
        catalog.validate_record(&value(&record))
    };
    assert!(with("about", serde_json::json!({"a": 1})).is_err());
    // an open union takes a type it does not know, and checks one it names
    assert!(with(
        "open",
        serde_json::json!({"$type": "example.lexicon.other", "a": 1})
    )
    .is_ok());
    assert!(with(
        "open",
        serde_json::json!({"$type": "example.lexicon.elsewhere#thing"})
    )
    .is_err());
}

/// A space type (`type: "space"`), atproto's lexicon for a kind of space:
/// the cases in `tests/lexicon_cases/space.json`, which says where they
/// come from.
#[test]
fn space_types_are_checked_as_the_reference_checks_them() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/lexicon_cases/space.json");
    let cases: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in cases["valid"].as_array().unwrap() {
        check_doc(&value(&case["lexicon"])).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
    }
    for case in cases["invalid"].as_array().unwrap() {
        assert!(
            check_doc(&value(&case["lexicon"])).is_err(),
            "accepted: {}",
            case["name"]
        );
    }
}
