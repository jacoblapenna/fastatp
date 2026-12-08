//! did:plc audit-log verification: what `fastatp.did.plc` serves to Python.
//!
//! FastATP never hosts or mints a did:plc identity: the method needs a
//! central directory, which is the trusted third party the philosophy
//! refuses on core paths. This module lets a peer *verify* one. It is handed
//! the audit log a resolver fetched and replays the directory's own
//! acceptance rules over every entry, nullified forks included. Nothing
//! here fetches anything.
//!
//! A compromised directory cannot forge history (that needs a SHA-256
//! preimage); it can only withhold the newest operations, which no check on
//! this side can see.
//!
//! Spec: `reference/did-method-plc/spec/v0.1/did-plc.md`. The rules mirror
//! the TypeScript reference (`packages/lib/src/data.ts`) and run against the
//! conformance vectors in `tests/vectors/plc/`.

use data_encoding::BASE64URL_NOPAD;
use thiserror::Error;

use crate::cid::{base32_lower, Cid};
use crate::crypto::{decode_ecdsa_did_key, sha256, verify_signature};
use crate::dagcbor::{self, DagCborError, Value};

/// How long a higher-authority key has to rewrite history: 72 hours.
pub const RECOVERY_WINDOW_SECONDS: i64 = 72 * 60 * 60;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PlcError {
    #[error("not a valid did:plc: '{0}'")]
    NotDidPlc(String),
    #[error("empty audit log")]
    EmptyLog,
    #[error("malformed audit log entry {0}")]
    MalformedEntry(usize),
    #[error("entry {0} operation is not an object")]
    OperationNotObject(usize),
    /// The entry names another DID, or none (`None`).
    #[error("entry {entry} is for {found:?}")]
    WrongDid { entry: usize, found: Option<Value> },
    #[error("entry {entry} served cid {claimed:?} != computed '{computed}'")]
    CidMismatch {
        entry: usize,
        claimed: Value,
        computed: String,
    },
    #[error("genesis operation is a tombstone")]
    GenesisTombstone,
    #[error("genesis operation has non-null prev")]
    GenesisHasPrev,
    #[error("genesis operation hashes to '{0}' (forged identity)")]
    GenesisHash(String),
    #[error("entry {0} has no prev pointer")]
    NoPrev(usize),
    #[error(
        "entry {entry} prev '{prev}' is not an active operation \
         (misordered, nullified, or unknown)"
    )]
    PrevNotActive { entry: usize, prev: String },
    #[error("entry {0} extends a tombstone")]
    ExtendsTombstone(usize),
    #[error("entry {0} is a legacy create operation after the genesis")]
    CreateAfterGenesis(usize),
    /// The operation is not one the directory's schema admits: a field
    /// outside its type's list, a listed field missing, or one of the wrong
    /// shape.
    #[error("entry {entry} operation {reason}")]
    OperationShape { entry: usize, reason: String },
    #[error("recovery entry {0} timestamp is not monotonic")]
    RecoveryNotMonotonic(usize),
    #[error("recovery entry {0} is outside the 72h window")]
    RecoveryOutsideWindow(usize),
    #[error("entry {0} nullified flag disagrees with chain replay")]
    NullifiedFlag(usize),
    #[error("operation has no sig field")]
    NoSig,
    #[error("sig is not canonical unpadded base64url")]
    SigNotBase64Url,
    #[error("sig has non-zero base64url padding bits")]
    SigPaddingBits,
    #[error("operation signature does not verify against any allowed rotation key")]
    SignatureInvalid,
    /// The operation's `type`, or `None` when it has none.
    #[error("unknown operation type {0:?}")]
    UnknownOperationType(Option<Value>),
    #[error("malformed legacy create operation")]
    MalformedLegacyCreate,
    #[error("operation has no rotationKeys list")]
    NoRotationKeys,
    #[error("bad createdAt timestamp {0:?}")]
    BadCreatedAt(Value),
    #[error("malformed document data in chain head")]
    MalformedHead,
    #[error("verification method {0:?} is not a did:key")]
    MethodNotDidKey(String),
    #[error("{0}")]
    Encode(#[from] DagCborError),
}

impl PlcError {
    /// Whether the error is about the log of one DID, as opposed to one
    /// operation read on its own. `fastatp.did.plc` has always led the
    /// first kind with the DID.
    pub fn is_about_the_log(&self) -> bool {
        !matches!(
            self,
            PlcError::NotDidPlc(_)
                | PlcError::NoSig
                | PlcError::SigNotBase64Url
                | PlcError::SigPaddingBits
                | PlcError::SignatureInvalid
                | PlcError::UnknownOperationType(_)
                | PlcError::MalformedLegacyCreate
                | PlcError::NoRotationKeys
                | PlcError::BadCreatedAt(_)
                | PlcError::Encode(_)
        )
    }
}

/// Render a verified chain head as an atproto-shaped DID document.
///
/// This is the PLC spec's "Presentation as DID Document": `rotationKeys`
/// are internal to PLC and never appear, and a verification method keeps
/// its map key as its fragment. A head whose data is not shaped as an
/// operation's is refused.
pub fn document_from_op(did: &str, op: &Value) -> Result<Value, PlcError> {
    let entries = |field: &str| -> Result<Vec<(String, Value)>, PlcError> {
        match op.get(field) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Map(entries)) => Ok(entries
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()),
            Some(_) => Err(PlcError::MalformedHead),
        }
    };
    let text = |value: Option<&Value>| -> Result<Value, PlcError> {
        value
            .and_then(Value::as_str)
            .map(Value::from)
            .ok_or(PlcError::MalformedHead)
    };

    let mut methods = Vec::new();
    for (fragment, did_key) in entries("verificationMethods")? {
        let multikey = did_key
            .as_str()
            .filter(|did_key| did_key.starts_with("did:key:z"))
            .map(|did_key| &did_key["did:key:".len()..])
            .ok_or_else(|| PlcError::MethodNotDidKey(fragment.clone()))?;
        methods.push(Value::map(vec![
            ("id", Value::from(format!("{did}#{fragment}").as_str())),
            ("type", Value::from("Multikey")),
            ("controller", Value::from(did)),
            ("publicKeyMultibase", Value::from(multikey)),
        ]));
    }
    let mut services = Vec::new();
    for (id, service) in entries("services")? {
        services.push(Value::map(vec![
            ("id", Value::from(format!("#{id}").as_str())),
            ("type", text(service.get("type"))?),
            ("serviceEndpoint", text(service.get("endpoint"))?),
        ]));
    }
    let also_known_as = match op.get("alsoKnownAs") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(aliases)) => aliases
            .iter()
            .map(|alias| text(Some(alias)))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(PlcError::MalformedHead),
    };
    Ok(Value::map(vec![
        ("@context", crate::resolve::document_context()),
        ("id", Value::from(did)),
        ("alsoKnownAs", Value::Array(also_known_as)),
        ("verificationMethod", Value::Array(methods)),
        ("service", Value::Array(services)),
    ]))
}

/// `did:plc:` and 24 base32 characters, lower-cased.
pub fn require_did_plc(did: &str) -> Result<String, PlcError> {
    let did = did.to_lowercase();
    let ok = did.strip_prefix("did:plc:").is_some_and(|rest| {
        rest.len() == 24 && rest.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    });
    if ok {
        Ok(did)
    } else {
        Err(PlcError::NotDidPlc(did))
    }
}

/// Strict unpadded base64url (RFC 4648 section 5, zero padding bits).
///
/// A non-canonical encoding must be refused: otherwise the `sig` string, and
/// with it the operation's CID, could be changed without invalidating the
/// signature. Padding characters, bytes outside the alphabet (whitespace
/// included) and non-zero trailing bits are all refused.
pub fn decode_sig(sig: &str) -> Result<Vec<u8>, PlcError> {
    let in_alphabet = !sig.is_empty()
        && sig
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    // one character past a multiple of four carries no whole byte
    if !in_alphabet || sig.len() % 4 == 1 {
        return Err(PlcError::SigNotBase64Url);
    }
    BASE64URL_NOPAD
        .decode(sig.as_bytes())
        .map_err(|_| PlcError::SigPaddingBits)
}

fn ensure_at_prefix(value: &str) -> String {
    if value.starts_with("at://") {
        return value.to_owned();
    }
    let rest = value.strip_prefix("http://").unwrap_or(value);
    let rest = rest.strip_prefix("https://").unwrap_or(rest);
    format!("at://{rest}")
}

fn ensure_http_prefix(value: &str) -> String {
    if value.starts_with("http://") || value.starts_with("https://") {
        value.to_owned()
    } else {
        format!("https://{value}")
    }
}

fn op_type(op: &Value) -> Option<&str> {
    op.get("type").and_then(Value::as_str)
}

/// A legacy `create` genesis in `plc_operation` form; a `plc_operation` as
/// it is.
///
/// Hashing and signing always use the operation as it was served. Only the
/// fields that are interpreted (rotation keys, document data) go through
/// this.
pub fn normalize_op(op: &Value) -> Result<Value, PlcError> {
    match op_type(op) {
        Some("plc_operation") => return Ok(op.clone()),
        Some("create") => {}
        _ => return Err(PlcError::UnknownOperationType(op.get("type").cloned())),
    }
    let field = |name: &str| op.get(name).ok_or(PlcError::MalformedLegacyCreate);
    let text = |name: &str| field(name)?.as_str().ok_or(PlcError::MalformedLegacyCreate);
    let signing_key = field("signingKey")?.clone();
    let recovery_key = field("recoveryKey")?.clone();
    Ok(Value::map(vec![
        ("type", Value::from("plc_operation")),
        (
            "verificationMethods",
            Value::map(vec![("atproto", signing_key.clone())]),
        ),
        (
            "rotationKeys",
            Value::Array(vec![recovery_key, signing_key]),
        ),
        (
            "alsoKnownAs",
            Value::Array(vec![Value::from(ensure_at_prefix(text("handle")?))]),
        ),
        (
            "services",
            Value::map(vec![(
                "atproto_pds",
                Value::map(vec![
                    ("type", Value::from("AtprotoPersonalDataServer")),
                    (
                        "endpoint",
                        Value::from(ensure_http_prefix(text("service")?)),
                    ),
                ]),
            )]),
        ),
        ("prev", field("prev")?.clone()),
        ("sig", field("sig")?.clone()),
    ]))
}

fn is_text(value: &Value) -> bool {
    matches!(value, Value::String(_))
}

fn is_text_list(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().all(is_text))
}

fn is_text_map(value: &Value) -> bool {
    matches!(value, Value::Map(entries) if entries.iter().all(|(_, item)| is_text(item)))
}

/// A service as the directory admits one: a `type` and an `endpoint`, both
/// text, and nothing else.
fn is_service(value: &Value) -> bool {
    matches!(value, Value::Map(entries) if entries.len() == 2
        && ["type", "endpoint"]
            .iter()
            .all(|name| value.get(name).is_some_and(is_text)))
}

fn is_service_map(value: &Value) -> bool {
    matches!(value, Value::Map(entries) if entries.iter().all(|(_, item)| is_service(item)))
}

fn is_null(value: &Value) -> bool {
    matches!(value, Value::Null)
}

fn is_text_or_null(value: &Value) -> bool {
    is_text(value) || is_null(value)
}

/// Hold an operation to the directory's schema for its type.
///
/// The reference directory's schemas are strict: every listed field is
/// there, in its shape, and no other field is. It never admits an operation
/// that fails this, so a log that carries one did not come through it, and
/// a field this verifier does not know could mean something it would
/// otherwise read past. The answer on failure says what is wrong.
fn check_shape(op: &Value) -> Result<(), String> {
    type Field = (&'static str, fn(&Value) -> bool);
    const CREATE: &[Field] = &[
        ("signingKey", is_text),
        ("recoveryKey", is_text),
        ("handle", is_text),
        ("service", is_text),
        ("prev", is_null),
        ("sig", is_text),
    ];
    const OPERATION: &[Field] = &[
        ("rotationKeys", is_text_list),
        ("verificationMethods", is_text_map),
        ("alsoKnownAs", is_text_list),
        ("services", is_service_map),
        ("prev", is_text_or_null),
        ("sig", is_text),
    ];
    const TOMBSTONE: &[Field] = &[("prev", is_text), ("sig", is_text)];

    let Value::Map(entries) = op else {
        return Err("is not an object".to_owned());
    };
    let fields = match op_type(op) {
        Some("create") => CREATE,
        Some("plc_operation") => OPERATION,
        Some("plc_tombstone") => TOMBSTONE,
        // an operation of no known type was refused as that already
        _ => return Ok(()),
    };
    for (name, fits) in fields {
        match op.get(name) {
            None => return Err(format!("has no '{name}' field")),
            Some(value) if !fits(value) => {
                return Err(format!("has a malformed '{name}' field"));
            }
            Some(_) => {}
        }
    }
    // every listed field is there, so anything past them (and `type`) is
    // one the schema does not list, or a field given twice
    if let Some((name, _)) = entries
        .iter()
        .find(|(name, _)| name != "type" && !fields.iter().any(|(field, _)| field == name))
    {
        return Err(format!("has an unknown field '{name}'"));
    }
    if entries.len() != fields.len() + 1 {
        return Err("gives a field twice".to_owned());
    }
    Ok(())
}

/// The rotation keys an operation lists, highest authority first.
fn rotation_keys(op: &Value) -> Result<Vec<Value>, PlcError> {
    let normalized = normalize_op(op)?;
    normalized
        .get("rotationKeys")
        .and_then(Value::as_array)
        .map(<[Value]>::to_vec)
        .ok_or(PlcError::NoRotationKeys)
}

/// Canonical DAG-CBOR of an operation without its `sig` field.
fn unsigned_bytes(op: &Value) -> Result<Vec<u8>, PlcError> {
    let Value::Map(entries) = op else {
        return Err(PlcError::NoSig);
    };
    let unsigned: Vec<(String, Value)> = entries
        .iter()
        .filter(|(key, _)| key != "sig")
        .cloned()
        .collect();
    Ok(dagcbor::encode(&Value::Map(unsigned))?)
}

/// The DID a genesis operation certifies for itself:
/// `did:plc:` + base32(sha256(dag-cbor(op)))[:24].
pub fn derive_did(genesis_op: &Value) -> Result<String, DagCborError> {
    let digest = sha256(&dagcbor::encode(genesis_op)?);
    Ok(format!("did:plc:{}", &base32_lower(&digest)[..24]))
}

/// Verify `op.sig` against a list of rotation keys; answer with the position
/// of the signer.
///
/// The FIRST listed key that verifies wins: position is authority, and a
/// key listed twice resolves to its highest authority, as the reference
/// implementation's `indexOf` does. A key that does not decode cannot have
/// made the signature and is passed over.
fn verify_op_sig(allowed: &[Value], op: &Value) -> Result<usize, PlcError> {
    let sig = op
        .get("sig")
        .and_then(Value::as_str)
        .ok_or(PlcError::NoSig)?;
    let signature = decode_sig(sig)?;
    let payload = unsigned_bytes(op)?;
    for (position, did_key) in allowed.iter().enumerate() {
        let Some(Ok(key)) = did_key.as_str().map(decode_ecdsa_did_key) else {
            continue;
        };
        if verify_signature(&key, &payload, &signature) {
            return Ok(position);
        }
    }
    Err(PlcError::SignatureInvalid)
}

/// An instant as seconds and nanoseconds since the Unix epoch.
type Instant = (i64, u32);

/// Days from 1970-01-01 to a date in the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        _ => 28,
    }
}

/// An RFC 3339 date-time (`2024-01-01T00:00:00.000Z`, or with a numeric
/// offset). The directory writes `YYYY-MM-DDTHH:mm:ss.sssZ`, which is one.
///
/// Narrower than the RFC in two places, where atproto's own datetime syntax
/// is too: the `Z` is upper case, and there is no year 0000.
fn parse_timestamp(text: &str) -> Option<Instant> {
    let bytes = text.as_bytes();
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let digits = bytes.get(range)?;
        if digits.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(digits).ok()?.parse().ok()
        } else {
            None
        }
    };
    let is = |index: usize, wanted: &[u8]| bytes.get(index).is_some_and(|b| wanted.contains(b));
    if !(is(4, b"-") && is(7, b"-") && is(10, b"Tt ") && is(13, b":") && is(16, b":")) {
        return None;
    }
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if year == 0 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let mut at = 19;
    let mut nanos = 0u32;
    if is(at, b".") {
        at += 1;
        let start = at;
        while is(at, b"0123456789") {
            if at - start < 9 {
                nanos += u32::from(bytes[at] - b'0') * 10u32.pow(8 - (at - start) as u32);
            }
            at += 1;
        }
        if at == start {
            return None;
        }
    }
    let offset = if is(at, b"Z") && at + 1 == bytes.len() {
        0
    } else if is(at, b"+-") && is(at + 3, b":") && at + 6 == bytes.len() {
        let (hours, minutes) = (number(at + 1..at + 3)?, number(at + 4..at + 6)?);
        if hours > 23 || minutes > 59 {
            return None;
        }
        let seconds = hours * 3600 + minutes * 60;
        if bytes[at] == b'-' {
            -seconds
        } else {
            seconds
        }
    } else {
        return None;
    };
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some((seconds - offset, nanos))
}

/// Whether `later` is more than the recovery window after `earlier`.
fn outside_window(later: Instant, earlier: Instant) -> bool {
    let limit = (earlier.0 + RECOVERY_WINDOW_SECONDS, earlier.1);
    later > limit
}

/// How a value reads where the log is asked a yes-or-no question, by the
/// rule the directory's JSON has always been read with: nothing, zero and
/// empty are no.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Integer(number)) => *number != 0,
        Some(Value::String(text)) => !text.is_empty(),
        // only a JSON object reads as bytes or a link (`{"$bytes": ...}`),
        // and an object with a key in it is a yes
        Some(Value::Bytes(_)) => true,
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Map(entries)) => !entries.is_empty(),
        Some(Value::Link(_)) => true,
    }
}

struct Entry<'a> {
    op: &'a Value,
    cid: String,
    created_at: Instant,
    nullified: bool,
}

/// Verify a full PLC audit log; answer with the operation at its head.
///
/// Replays the directory's own acceptance rules over every entry, nullified
/// forks included, and fails closed on any inconsistency:
///
/// - the genesis operation must hash to `did` (self-certification);
/// - every entry's served `cid` must match the recomputed CID;
/// - every operation must be signed by a rotation key of the operation its
///   `prev` points to (or its own keys, for the genesis): low-S compact
///   ECDSA over the DAG-CBOR without `sig`, strict base64url;
/// - a nullifying (recovery) fork must be signed by a strictly
///   higher-authority key than the nullified branch's signer, within the
///   72h recovery window (exactly 72h is allowed), with a later timestamp
///   than everything active;
/// - every operation, nullified ones included, must fit the directory's
///   strict schema for its type: its fields, their shapes, and no others;
/// - the served `nullified` flags must match the replay's outcome;
/// - a tombstone can only ever sit at the head of the active chain.
///
/// The answer is the head operation in `plc_operation` form, for the caller
/// to render as a DID document, or `None` for a tombstoned (deactivated)
/// DID.
pub fn verify_audit_log(did: &str, log: &[Value]) -> Result<Option<Value>, PlcError> {
    let did = require_did_plc(did)?;
    if log.is_empty() {
        return Err(PlcError::EmptyLog);
    }

    let mut entries: Vec<Entry> = Vec::with_capacity(log.len());
    for (i, raw) in log.iter().enumerate() {
        let (Some(op), Some(claimed_cid), Some(created_at)) =
            (raw.get("operation"), raw.get("cid"), raw.get("createdAt"))
        else {
            return Err(PlcError::MalformedEntry(i));
        };
        let created_at = created_at
            .as_str()
            .and_then(parse_timestamp)
            .ok_or_else(|| PlcError::BadCreatedAt(created_at.clone()))?;
        if !matches!(op, Value::Map(_)) {
            return Err(PlcError::OperationNotObject(i));
        }
        if raw.get("did").and_then(Value::as_str) != Some(did.as_str()) {
            return Err(PlcError::WrongDid {
                entry: i,
                found: raw.get("did").cloned(),
            });
        }
        let cid = Cid::from_dag_cbor(&dagcbor::encode(op)?).to_string();
        if claimed_cid.as_str() != Some(cid.as_str()) {
            return Err(PlcError::CidMismatch {
                entry: i,
                claimed: claimed_cid.clone(),
                computed: cid,
            });
        }

        if i == 0 {
            // genesis: signed by its OWN rotation keys, prev null, hashes to the DID
            if op_type(op) == Some("plc_tombstone") {
                return Err(PlcError::GenesisTombstone);
            }
            if !matches!(op.get("prev"), None | Some(Value::Null)) {
                return Err(PlcError::GenesisHasPrev);
            }
            verify_op_sig(&rotation_keys(op)?, op)?;
            let expected = derive_did(op)?;
            if expected != did {
                return Err(PlcError::GenesisHash(expected));
            }
        } else {
            let prev = op
                .get("prev")
                .and_then(Value::as_str)
                .ok_or(PlcError::NoPrev(i))?;
            let active: Vec<usize> = (0..entries.len())
                .filter(|&j| !entries[j].nullified)
                .collect();
            let Some(position) = active.iter().position(|&j| entries[j].cid == prev) else {
                return Err(PlcError::PrevNotActive {
                    entry: i,
                    prev: prev.to_owned(),
                });
            };
            let last = &entries[active[position]];
            let to_nullify = &active[position + 1..];
            if op_type(last.op) == Some("plc_tombstone") {
                return Err(PlcError::ExtendsTombstone(i));
            }
            let last_keys = rotation_keys(last.op)?;
            if let Some(&first_nullified) = to_nullify.first() {
                // recovery fork: must be signed by a STRICTLY higher-authority
                // key than the one that signed the branch being nullified
                let disputed = verify_op_sig(&last_keys, entries[first_nullified].op)?;
                verify_op_sig(&last_keys[..disputed], op)?;
                let newest_active =
                    entries[*active.last().expect("the genesis is active")].created_at;
                if created_at <= newest_active {
                    return Err(PlcError::RecoveryNotMonotonic(i));
                }
                if outside_window(created_at, entries[first_nullified].created_at) {
                    return Err(PlcError::RecoveryOutsideWindow(i));
                }
                for &j in to_nullify {
                    entries[j].nullified = true;
                }
            } else {
                verify_op_sig(&last_keys, op)?;
            }
            // An operation of no known type is no operation, even one a
            // later recovery would go on to nullify. A legacy `create` is a
            // genesis and nothing else: the directory's schema gives it a
            // null `prev`, so it never accepts one that extends a log.
            match op_type(op) {
                Some("plc_operation" | "plc_tombstone") => {}
                Some("create") => return Err(PlcError::CreateAfterGenesis(i)),
                _ => return Err(PlcError::UnknownOperationType(op.get("type").cloned())),
            }
        }
        // the last check on an entry, so an entry that was already refused
        // is still refused for the same thing
        check_shape(op).map_err(|reason| PlcError::OperationShape { entry: i, reason })?;
        entries.push(Entry {
            op,
            cid,
            created_at,
            nullified: false,
        });
    }

    // the directory's nullified annotations must agree with the replay
    for (i, (raw, entry)) in log.iter().zip(&entries).enumerate() {
        if truthy(raw.get("nullified")) != entry.nullified {
            return Err(PlcError::NullifiedFlag(i));
        }
    }

    let head = entries
        .iter()
        .rev()
        .find(|entry| !entry.nullified)
        .expect("the genesis is never nullified");
    if op_type(head.op) == Some("plc_tombstone") {
        return Ok(None); // deactivated
    }
    normalize_op(head.op).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn operation() -> Vec<(&'static str, Value)> {
        vec![
            ("type", Value::from("plc_operation")),
            ("rotationKeys", Value::Array(vec![Value::from("did:key:a")])),
            (
                "verificationMethods",
                Value::map(vec![("atproto", Value::from("did:key:b"))]),
            ),
            (
                "alsoKnownAs",
                Value::Array(vec![Value::from("at://a.test")]),
            ),
            (
                "services",
                Value::map(vec![(
                    "atproto_pds",
                    Value::map(vec![
                        ("type", Value::from("AtprotoPersonalDataServer")),
                        ("endpoint", Value::from("https://pds.test")),
                    ]),
                )]),
            ),
            ("prev", Value::Null),
            ("sig", Value::from("sig")),
        ]
    }

    fn with(mut fields: Vec<(&'static str, Value)>, name: &'static str, new: Value) -> Value {
        match fields.iter_mut().find(|(field, _)| *field == name) {
            Some((_, slot)) => *slot = new,
            None => fields.push((name, new)),
        }
        Value::map(fields)
    }

    fn without(mut fields: Vec<(&'static str, Value)>, name: &str) -> Value {
        fields.retain(|(field, _)| *field != name);
        Value::map(fields)
    }

    #[test]
    fn an_operation_of_each_type_fits_its_schema() {
        assert_eq!(check_shape(&Value::map(operation())), Ok(()));
        assert_eq!(
            check_shape(&with(operation(), "prev", Value::from("bafyprev"))),
            Ok(())
        );
        let tombstone = Value::map(vec![
            ("type", Value::from("plc_tombstone")),
            ("prev", Value::from("bafyprev")),
            ("sig", Value::from("sig")),
        ]);
        assert_eq!(check_shape(&tombstone), Ok(()));
        let create = Value::map(vec![
            ("type", Value::from("create")),
            ("signingKey", Value::from("did:key:a")),
            ("recoveryKey", Value::from("did:key:b")),
            ("handle", Value::from("a.test")),
            ("service", Value::from("https://pds.test")),
            ("prev", Value::Null),
            ("sig", Value::from("sig")),
        ]);
        assert_eq!(check_shape(&create), Ok(()));
    }

    #[test]
    fn a_field_the_schema_does_not_list_is_refused() {
        let reason = check_shape(&with(operation(), "extra", Value::Integer(1))).unwrap_err();
        assert_eq!(reason, "has an unknown field 'extra'");

        // a tombstone carries nothing but what it ends
        let tombstone = Value::map(vec![
            ("type", Value::from("plc_tombstone")),
            ("prev", Value::from("bafyprev")),
            ("sig", Value::from("sig")),
            ("rotationKeys", Value::Array(vec![])),
        ]);
        assert_eq!(
            check_shape(&tombstone).unwrap_err(),
            "has an unknown field 'rotationKeys'"
        );

        // and a service is a type and an endpoint, nothing more
        let service = Value::map(vec![
            ("type", Value::from("AtprotoPersonalDataServer")),
            ("endpoint", Value::from("https://pds.test")),
            ("priority", Value::Integer(1)),
        ]);
        let services = Value::map(vec![("atproto_pds", service)]);
        assert_eq!(
            check_shape(&with(operation(), "services", services)).unwrap_err(),
            "has a malformed 'services' field"
        );
    }

    #[test]
    fn a_missing_or_misshapen_field_is_refused() {
        for name in [
            "rotationKeys",
            "verificationMethods",
            "alsoKnownAs",
            "services",
            "prev",
            "sig",
        ] {
            assert_eq!(
                check_shape(&without(operation(), name)).unwrap_err(),
                format!("has no '{name}' field")
            );
            assert_eq!(
                check_shape(&with(operation(), name, Value::Integer(1))).unwrap_err(),
                format!("has a malformed '{name}' field")
            );
        }
        // a list of keys holds keys, and a tombstone always ends something
        let keys = Value::Array(vec![Value::from("did:key:a"), Value::Null]);
        assert!(check_shape(&with(operation(), "rotationKeys", keys)).is_err());
        let tombstone = Value::map(vec![
            ("type", Value::from("plc_tombstone")),
            ("prev", Value::Null),
            ("sig", Value::from("sig")),
        ]);
        assert_eq!(
            check_shape(&tombstone).unwrap_err(),
            "has a malformed 'prev' field"
        );
    }

    #[test]
    fn a_field_given_twice_is_refused() {
        let mut fields = operation();
        fields.push(("prev", Value::Null));
        assert_eq!(
            check_shape(&Value::map(fields)).unwrap_err(),
            "gives a field twice"
        );
    }

    #[test]
    fn timestamps_parse_as_instants() {
        assert_eq!(parse_timestamp("1970-01-01T00:00:00Z"), Some((0, 0)));
        assert_eq!(
            parse_timestamp("2024-01-01T00:00:00.000Z"),
            Some((1_704_067_200, 0))
        );
        assert_eq!(
            parse_timestamp("2024-02-29T23:59:59.5Z"),
            Some((1_709_251_199, 500_000_000))
        );
        // an offset is the same instant written from another place
        assert_eq!(
            parse_timestamp("2024-01-01T01:30:00+01:30"),
            parse_timestamp("2024-01-01T00:00:00Z")
        );
        assert_eq!(
            parse_timestamp("2023-12-31T19:00:00-05:00"),
            parse_timestamp("2024-01-01T00:00:00Z")
        );
        // digits past nanoseconds are read and dropped
        assert_eq!(
            parse_timestamp("2024-01-01T00:00:00.1234567891234Z"),
            Some((1_704_067_200, 123_456_789))
        );
    }

    #[test]
    fn timestamps_that_are_not_rfc_3339_are_refused() {
        for bad in [
            "",
            "2024-01-01",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00Z",
            "2024-13-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:60:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00Z ",
            "2024-01-01T00:00:00+0100",
            "2024-01-01T00:00:00+24:00",
            "20240101T000000Z",
            "2024-01-01T00:00:00\u{e9}",
            "2024-01-01T00:00:00z",
            "0000-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_timestamp(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_recovery_window_closes_just_after_72_hours() {
        let start = (1_000, 5);
        assert!(!outside_window((1_000 + RECOVERY_WINDOW_SECONDS, 5), start));
        assert!(outside_window((1_000 + RECOVERY_WINDOW_SECONDS, 6), start));
        assert!(outside_window((1_001 + RECOVERY_WINDOW_SECONDS, 0), start));
        assert!(!outside_window((999 + RECOVERY_WINDOW_SECONDS, 999), start));
    }

    #[test]
    fn sig_must_be_canonical_unpadded_base64url() {
        assert_eq!(decode_sig("AAEC").unwrap(), vec![0, 1, 2]);
        assert_eq!(decode_sig("AA").unwrap(), vec![0]);
        for bad in ["", "AA==", "AA A", "AA\n", "A", "AAAAA", "AA+/"] {
            assert!(
                matches!(decode_sig(bad), Err(PlcError::SigNotBase64Url)),
                "{bad:?}"
            );
        }
        // the last character carries bits no byte uses
        assert!(matches!(decode_sig("AB"), Err(PlcError::SigPaddingBits)));
    }

    #[test]
    fn a_did_plc_is_24_base32_characters() {
        assert_eq!(
            require_did_plc("did:plc:NHXCYU4EWWHL5PQIL4DOTQJO").unwrap(),
            "did:plc:nhxcyu4ewwhl5pqil4dotqjo"
        );
        for bad in [
            "did:plc:short",
            "did:web:example.com",
            "did:plc:nhxcyu4ewwhl5pqil4dotqj1",
        ] {
            assert!(require_did_plc(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_head_renders_as_a_document_or_is_refused() {
        let did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
        let key = "did:key:zQ3shXjHeiBuRCKmM36cuYnm7YEMzhGnCmCyW92sRJ9pribSF";
        let service = |fields: Vec<(&str, Value)>| Value::map(vec![("pds", Value::map(fields))]);
        let op = |fields: Vec<(&str, Value)>| Value::map(fields);

        let document = document_from_op(
            did,
            &op(vec![
                (
                    "verificationMethods",
                    Value::map(vec![("atproto", Value::from(key))]),
                ),
                (
                    "alsoKnownAs",
                    Value::Array(vec![Value::from("at://alice.example")]),
                ),
                (
                    "services",
                    service(vec![
                        ("type", Value::from("AtprotoPersonalDataServer")),
                        ("endpoint", Value::from("https://pds.example")),
                    ]),
                ),
            ]),
        )
        .unwrap();
        assert_eq!(document.get("id").and_then(Value::as_str), Some(did));
        assert!(document.get("@context").is_some());
        let method = &document
            .get("verificationMethod")
            .and_then(Value::as_array)
            .unwrap()[0];
        assert_eq!(
            method.get("id").and_then(Value::as_str),
            Some(format!("{did}#atproto").as_str())
        );
        assert_eq!(
            method.get("publicKeyMultibase").and_then(Value::as_str),
            Some(&key["did:key:".len()..])
        );
        let served = &document.get("service").and_then(Value::as_array).unwrap()[0];
        assert_eq!(served.get("id").and_then(Value::as_str), Some("#pds"));
        assert_eq!(
            served.get("serviceEndpoint").and_then(Value::as_str),
            Some("https://pds.example")
        );
        // nothing declared is an empty document, not an error
        assert!(document_from_op(did, &op(vec![])).is_ok());

        let refused = |fields: Vec<(&str, Value)>| document_from_op(did, &op(fields)).unwrap_err();
        assert!(matches!(
            refused(vec![("verificationMethods", Value::map(vec![("atproto", Value::from("zQ3sh"))]))]),
            PlcError::MethodNotDidKey(fragment) if fragment == "atproto"
        ));
        assert!(matches!(
            refused(vec![(
                "verificationMethods",
                Value::map(vec![("atproto", Value::Integer(1))])
            )]),
            PlcError::MethodNotDidKey(_)
        ));
        for malformed in [
            vec![("verificationMethods", Value::Array(vec![]))],
            vec![("services", Value::Array(vec![]))],
            vec![("services", Value::map(vec![("pds", Value::from("x"))]))],
            vec![("services", service(vec![("type", Value::from("T"))]))],
            vec![(
                "services",
                service(vec![
                    ("type", Value::Integer(1)),
                    ("endpoint", Value::from("e")),
                ]),
            )],
            vec![("alsoKnownAs", Value::from("at://alice.example"))],
            vec![("alsoKnownAs", Value::Array(vec![Value::Integer(1)]))],
        ] {
            assert!(matches!(refused(malformed), PlcError::MalformedHead));
        }
    }
}
