//! did:plc audit-log conformance: the vendored `tests/vectors/plc/audit_log`
//! corpus (from did-method-plc and go-didplc, see PROVENANCE.md). Every
//! valid log must verify and every invalid log must be refused.

use fastatp_core::dagcbor::Value;
use fastatp_core::plc::{self, PlcError};

mod common;

fn value(json: &serde_json::Value) -> Value {
    match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(flag) => Value::Bool(*flag),
        serde_json::Value::Number(number) => Value::Integer(number.as_i64().unwrap()),
        serde_json::Value::String(text) => Value::String(text.clone()),
        serde_json::Value::Array(items) => Value::Array(items.iter().map(value).collect()),
        serde_json::Value::Object(entries) => Value::Map(
            entries
                .iter()
                .map(|(key, item)| (key.clone(), value(item)))
                .collect(),
        ),
    }
}

fn logs(kind: &str) -> Vec<(String, Vec<Value>)> {
    let dir = common::vectors_dir().join("plc/audit_log").join(kind);
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty());
    paths
        .into_iter()
        .map(|path| {
            let raw: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let Value::Array(entries) = value(&raw) else {
                panic!("{} is not a list", path.display());
            };
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            (name, entries)
        })
        .collect()
}

fn did_of(log: &[Value]) -> String {
    log[0].get("did").unwrap().as_str().unwrap().to_owned()
}

fn set(map: &mut Value, key: &str, new: Value) {
    let Value::Map(entries) = map else {
        panic!("not a map");
    };
    match entries.iter_mut().find(|(name, _)| name == key) {
        Some((_, slot)) => *slot = new,
        None => entries.push((key.to_owned(), new)),
    }
}

#[test]
fn valid_vectors_verify() {
    for (name, log) in logs("valid") {
        let head = plc::verify_audit_log(&did_of(&log), &log)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        if name == "log_tombstone" {
            assert!(head.is_none(), "{name}");
        } else {
            let head = head.unwrap_or_else(|| panic!("{name}: no head"));
            assert_eq!(
                head.get("type").and_then(Value::as_str),
                Some("plc_operation"),
                "{name}"
            );
            assert!(head.get("rotationKeys").is_some(), "{name}");
        }
    }
}

#[test]
fn invalid_vectors_are_refused() {
    // each vector is refused for the thing it was made wrong in, not for a
    // log this code failed to read
    let reasons = [
        ("log_invalid_nullification_reused_key", "does not verify"),
        (
            "log_invalid_nullification_too_slow",
            "outside the 72h window",
        ),
        (
            "log_invalid_sig_b64_newline",
            "not canonical unpadded base64url",
        ),
        (
            "log_invalid_sig_b64_padding_bits",
            "non-zero base64url padding bits",
        ),
        (
            "log_invalid_sig_b64_padding_chars",
            "not canonical unpadded base64url",
        ),
        ("log_invalid_sig_der", "does not verify"),
        ("log_invalid_sig_k256_high_s", "does not verify"),
        ("log_invalid_sig_p256_high_s", "does not verify"),
        ("log_invalid_update_nullified", "is not an active operation"),
        ("log_invalid_update_tombstoned", "extends a tombstone"),
    ];
    let vectors = logs("invalid");
    assert_eq!(
        vectors.len(),
        reasons.len(),
        "a vector has no reason listed"
    );
    for (name, log) in vectors {
        let error = plc::verify_audit_log(&did_of(&log), &log)
            .expect_err(&format!("{name} verified"))
            .to_string();
        let (_, reason) = reasons
            .iter()
            .find(|(vector, _)| *vector == name)
            .unwrap_or_else(|| panic!("{name} has no reason listed"));
        assert!(error.contains(reason), "{name}: {error}");
    }
}

fn real_log() -> Vec<Value> {
    logs("valid")
        .into_iter()
        .find(|(name, _)| name == "log_bnewbold_robocracy")
        .unwrap()
        .1
}

#[test]
fn a_log_cannot_be_replayed_for_another_did() {
    let other = "did:plc:z72i7hdynmk6r22z27h6tvur";
    let mut log = real_log();
    for entry in &mut log {
        set(entry, "did", Value::from(other));
    }
    assert!(matches!(
        plc::verify_audit_log(other, &log),
        Err(PlcError::GenesisHash(_))
    ));
}

#[test]
fn tampered_entries_are_refused() {
    let log = real_log();
    let did = did_of(&log);

    assert!(matches!(
        plc::verify_audit_log(&did, &[]),
        Err(PlcError::EmptyLog)
    ));

    let mut wrong_cid = log.clone();
    set(&mut wrong_cid[1], "cid", Value::from("bafyreinope"));
    assert!(matches!(
        plc::verify_audit_log(&did, &wrong_cid),
        Err(PlcError::CidMismatch { entry: 1, .. })
    ));

    let mut flagged = log.clone();
    set(&mut flagged[1], "nullified", Value::Bool(true));
    assert!(matches!(
        plc::verify_audit_log(&did, &flagged),
        Err(PlcError::NullifiedFlag(1))
    ));

    let mut undated = log.clone();
    set(&mut undated[0], "createdAt", Value::from("yesterday"));
    assert!(matches!(
        plc::verify_audit_log(&did, &undated),
        Err(PlcError::BadCreatedAt(_))
    ));

    let mut headless = log.clone();
    set(&mut headless[0], "operation", Value::from("op"));
    assert!(matches!(
        plc::verify_audit_log(&did, &headless),
        Err(PlcError::OperationNotObject(0))
    ));

    // the order of the log is part of what is verified
    let mut reordered = log.clone();
    reordered.swap(0, 1);
    assert!(plc::verify_audit_log(&did, &reordered).is_err());
}

#[test]
fn the_genesis_certifies_its_own_did() {
    let log = real_log();
    let genesis = log[0].get("operation").unwrap();
    assert_eq!(plc::derive_did(genesis).unwrap(), did_of(&log));
}
