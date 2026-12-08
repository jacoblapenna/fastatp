//! The lexicon commands: the same record types `tests/test_cross_lexicon.py`
//! writes in Pydantic, written with the derives. One field differs on
//! purpose: `about` is a union here and a ref to the one record type in
//! Python, so the test compares the two documents apart from it.
//!
//! - `lexicon doc <reading|sensor>` prints the type's lexicon document.
//! - `lexicon check <records.json>` reads a JSON list of records and prints
//!   a JSON list with, for each, the record as the type gives it back, or
//!   `null` when it is refused.

use fastatp::dagcbor::Value;
use fastatp::lexicon::{Blob, Bytes, Lexicon, LexiconObject, LexiconUnion};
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
}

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
        _ => Err("lexicon doc <reading|sensor> | lexicon check <records.json>".into()),
    }
}
