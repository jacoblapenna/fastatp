//! The lexicon commands: the same record types `tests/test_cross_lexicon.py`
//! writes in Pydantic, written with the derives. One field differs on
//! purpose: `about` is a union here and a ref to the one record type in
//! Python, so the test compares the two documents apart from it.
//!
//! - `lexicon doc <reading|sensor>` prints the type's lexicon document.
//! - `lexicon check <records.json>` reads a JSON list of records and prints
//!   a JSON list with, for each, the record as the type gives it back, or
//!   `null` when it is refused.
//! - `lexicon publish <out.car>` has a peer app publish both lexicons
//!   into its repo, writes the repo as a CAR and prints the app's DID.
//! - `lexicon read <repo.car> <did> <records.json>` verifies a repo's CAR,
//!   takes the two lexicons published in it, and prints for each record
//!   whether it is valid for the lexicon its `$type` names.

use fastatp::app::PeerApp;
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::lexicon::{Blob, Bytes, Catalog, Lexicon, LexiconObject, LexiconUnion};
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::PeerServer;
use fastatp::storage::Storage;
use fastatp::{cid::Cid, json};

/// Where a reading was taken.
#[derive(LexiconObject)]
struct Place {
    #[lexicon(max_graphemes = 64)]
    name: String,
    #[lexicon(max_length = 3)]
    tags: Option<Vec<String>>,
}

/// A sensor that takes readings.
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.telemetry.sensor")]
struct Sensor {
    #[lexicon(format = "did")]
    owner: String,
}

/// What a reading is about: a sensor, or a record of a type not known here.
#[derive(LexiconUnion)]
enum About {
    Sensor(Sensor),
    #[lexicon(other)]
    Other(Value),
}

/// A pressure reading
/// from one sensor.
#[derive(Lexicon)]
#[lexicon(nsid = "com.example.telemetry.reading", key = "any")]
struct Reading {
    #[lexicon(minimum = 0, maximum = 10000)]
    pressure_psi: i64,
    #[lexicon(max_length = 1000, max_graphemes = 300)]
    note: Option<String>,
    /// When it was taken.
    #[lexicon(rename = "takenAt", format = "datetime")]
    taken_at: String,
    #[lexicon(format = "did")]
    sensor: String,
    #[lexicon(known_values("psi", "kpa"))]
    unit: Option<String>,
    ok: bool,
    place: Option<Place>,
    raw: Option<Bytes>,
    photo: Option<Blob>,
    previous: Option<Cid>,
    extra: Option<Value>,
    source: Option<Sensor>,
    samples: Option<Vec<i64>>,
    about: Option<About>,
    #[lexicon(max_length = 8, items(format = "did"))]
    watchers: Option<Vec<String>>,
}

const SCHEMA: &str = "com.atproto.lexicon.schema";

pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [doc, which] if doc == "doc" => {
            let doc = match which.as_str() {
                "reading" => Reading::lexicon_json(),
                "sensor" => Sensor::lexicon_json(),
                other => return Err(format!("no lexicon {other:?}")),
            };
            println!("{doc}");
            Ok(())
        }
        [check, path] if check == "check" => {
            let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            let records: Vec<serde_json::Value> =
                serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let mut answers = Vec::new();
            for record in &records {
                let read = json::to_value(record)
                    .map_err(|e| e.to_string())
                    .and_then(|value| Reading::from_value(&value).map_err(|e| e.to_string()))
                    .and_then(|reading| reading.to_value().map_err(|e| e.to_string()));
                answers.push(match read {
                    Ok(value) => json::from_value(&value),
                    Err(why) => {
                        eprintln!("refused: {why}");
                        serde_json::Value::Null
                    }
                });
            }
            println!("{}", serde_json::Value::Array(answers));
            Ok(())
        }
        [publish, out] if publish == "publish" => crate::net::runtime()?.block_on(async {
            let signer = Signer::generate(SIGNING_ALGORITHM);
            let repo = Repo::create(signer.did_key(), signer, Storage::memory_with_blobs())
                .await
                .map_err(|e| e.to_string())?;
            let app = PeerApp::new(PeerServer::new(repo), KeyResolver);
            app.advertise::<Reading>();
            app.advertise::<Sensor>();
            app.publish_schemas().await.map_err(|e| e.to_string())?;
            let held = app.server().primary();
            let car = held.repo().await.export_car().map_err(|e| e.to_string())?;
            std::fs::write(out, car).map_err(|e| e.to_string())?;
            println!("{}", serde_json::json!({"did": app.did()}));
            Ok(())
        }),
        [read, car, did, records] if read == "read" => {
            let data = std::fs::read(car).map_err(|e| e.to_string())?;
            let key = crate::parse_key(did)?;
            let repo = fastatp_core::repo::Repo::from_car(
                &data,
                Signer::generate(SIGNING_ALGORITHM),
                Box::new(fastatp_core::tid::TidClock::random()),
                Some(&key.into()),
            )
            .map_err(|e| format!("refused: {e}"))?;
            // a schema record's key is its lexicon's NSID: ask for the two
            // by name, whatever else the collection holds
            let mut catalog = Catalog::new();
            for nsid in [Sensor::NSID, Reading::NSID] {
                let found = repo.get_record(SCHEMA, nsid).map_err(|e| e.to_string())?;
                let document = found.ok_or(format!("no lexicon is published as {nsid}"))?;
                let id = catalog.add(document).map_err(|e| e.to_string())?;
                if id != nsid {
                    return Err(format!("{id} is published under the key {nsid}"));
                }
            }
            let text = std::fs::read_to_string(records).map_err(|e| e.to_string())?;
            let records: Vec<serde_json::Value> =
                serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let answers: Vec<bool> = records
                .iter()
                .map(|record| {
                    json::to_value(record)
                        .map(|value| catalog.validate_record(&value).is_ok())
                        .unwrap_or(false)
                })
                .collect();
            println!("{}", serde_json::json!(answers));
            Ok(())
        }
        _ => Err(
            "lexicon doc <reading|sensor> | check <records.json> | publish <out.car> | \
                  read <repo.car> <did> <records.json>"
                .into(),
        ),
    }
}
