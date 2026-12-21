//! `fastatp::lexicon`: the derives, and a catalog of documents.
#![cfg(feature = "derive")]

use fastatp::dagcbor::Value;
use fastatp::json;
use fastatp::lexicon::{Bytes, Catalog, Lexicon, LexiconObject, LexiconUnion};
use serde_json::json;

fn value(json: serde_json::Value) -> Value {
    json::to_value(&json).unwrap()
}

/// A note.
#[derive(Lexicon, Debug, PartialEq, Clone)]
#[lexicon(nsid = "com.example.note")]
struct Note {
    /// What it says.
    #[lexicon(max_graphemes = 5)]
    text: String,
    #[lexicon(rename = "replyTo")]
    reply_to: Option<Box2>,
    raw: Option<Bytes>,
}

#[derive(LexiconObject, Debug, PartialEq, Clone)]
#[lexicon(name = "pointer")]
struct Box2 {
    #[lexicon(format = "at-uri")]
    uri: String,
}

#[derive(Lexicon, Debug, PartialEq, Clone)]
#[lexicon(nsid = "com.example.like", key = "any")]
struct Like {
    subject: Note,
    #[lexicon(minimum = 1, maximum = 5)]
    stars: i64,
}

#[derive(LexiconUnion, Debug, PartialEq, Clone)]
enum Item {
    Note(Note),
    Like(Like),
    #[lexicon(other)]
    Other(Value),
}

#[derive(LexiconUnion, Debug, PartialEq, Clone)]
#[lexicon(closed)]
enum OnlyNotes {
    Note(Note),
}

#[derive(Lexicon, Debug, PartialEq, Clone)]
#[lexicon(nsid = "com.example.feed")]
struct Feed {
    items: Vec<Item>,
    pinned: Option<OnlyNotes>,
}

fn note(text: &str) -> Note {
    Note {
        text: text.to_owned(),
        reply_to: None,
        raw: None,
    }
}

#[test]
fn a_struct_has_its_lexicon_document() {
    assert_eq!(
        Note::lexicon_json(),
        json!({
            "lexicon": 1,
            "id": "com.example.note",
            "defs": {
                "main": {
                    "type": "record",
                    "key": "tid",
                    "description": "A note.",
                    "record": {
                        "type": "object",
                        "required": ["text"],
                        "properties": {
                            "text": {"type": "string", "maxGraphemes": 5,
                                     "description": "What it says."},
                            "replyTo": {"type": "ref", "ref": "#pointer"},
                            "raw": {"type": "bytes"},
                        },
                    },
                },
                "pointer": {
                    "type": "object",
                    "required": ["uri"],
                    "properties": {"uri": {"type": "string", "format": "at-uri"}},
                },
            },
        })
    );
    assert_eq!(Like::lexicon_json()["defs"]["main"]["key"], "any");
}

#[test]
fn a_record_goes_out_and_comes_back() {
    let full = Note {
        text: "hello".into(),
        reply_to: Some(Box2 {
            uri: "at://did:web:example.com/com.example.note/a".into(),
        }),
        raw: Some(Bytes(vec![1, 2, 3])),
    };
    let record = full.to_value().unwrap();
    assert_eq!(record.get("$type"), Some(&Value::from("com.example.note")));
    assert_eq!(Note::from_value(&record).unwrap(), full);
    // a field left out is not written
    let bare = note("hi").to_value().unwrap();
    assert_eq!(
        json::from_value(&bare),
        json!({"$type": "com.example.note", "text": "hi"})
    );
}

#[test]
fn a_record_its_own_lexicon_refuses_is_not_made_or_read() {
    let error = note("too long").to_value().unwrap_err();
    assert_eq!(error.path, "com.example.note.text");
    assert!(
        error.to_string().contains("longer than 5 graphemes"),
        "{error}"
    );

    let read = |record| Note::from_value(&value(record));
    assert!(read(json!({"$type": "com.example.note", "text": "hello"})).is_ok());
    assert!(read(json!({"$type": "com.example.note", "text": "hello!"})).is_err());
    assert!(read(json!({"$type": "com.example.note"})).is_err());
    assert!(read(json!({"$type": "com.example.note", "text": 5})).is_err());
    assert!(
        read(json!({"$type": "com.example.note", "text": "hi", "replyTo": {"uri": "x"}})).is_err()
    );
    // another type's record is not this type's, whatever it holds
    assert!(read(json!({"$type": "com.example.like", "text": "hello"})).is_err());
    assert!(read(json!({"text": "hello"})).is_err());
}

#[test]
fn a_record_type_as_a_field_is_a_ref_and_is_checked() {
    let like = Like {
        subject: note("hi"),
        stars: 5,
    };
    let schema = &Like::lexicon_json()["defs"]["main"]["record"]["properties"]["subject"];
    assert_eq!(*schema, json!({"type": "ref", "ref": "com.example.note"}));
    assert_eq!(Like::from_value(&like.to_value().unwrap()).unwrap(), like);
    // the note inside is held to the note's lexicon, and the stars to theirs
    let long = Like {
        subject: note("too long"),
        ..like.clone()
    };
    assert!(long.to_value().is_err());
    assert!(Like { stars: 6, ..like }.to_value().is_err());
}

#[test]
fn a_union_reads_what_it_names_and_keeps_what_it_does_not() {
    let feed = Feed {
        items: vec![
            Item::Note(note("hi")),
            Item::Like(Like {
                subject: note("yo"),
                stars: 1,
            }),
            Item::Other(value(json!({"$type": "com.example.unknown", "n": 1}))),
        ],
        pinned: Some(OnlyNotes::Note(note("pin"))),
    };
    let properties = &Feed::lexicon_json()["defs"]["main"]["record"]["properties"];
    assert_eq!(
        properties["items"]["items"],
        json!({"type": "union", "refs": ["com.example.note", "com.example.like"]})
    );
    assert_eq!(
        properties["pinned"],
        json!({"type": "union", "refs": ["com.example.note"], "closed": true})
    );
    let record = feed.to_value().unwrap();
    assert_eq!(Feed::from_value(&record).unwrap(), feed);

    let read = |pinned| {
        Feed::from_value(&value(
            json!({"$type": "com.example.feed", "items": [], "pinned": pinned}),
        ))
    };
    assert!(read(json!({"$type": "com.example.note", "text": "pin"})).is_ok());
    assert!(read(json!({"$type": "com.example.like"})).is_err());
    assert!(read(json!({"text": "no type"})).is_err());
    // a named member is held to its own lexicon
    let bad = value(json!({"$type": "com.example.feed",
        "items": [{"$type": "com.example.note", "text": "too long"}]}));
    assert!(Feed::from_value(&bad).is_err());
}

#[test]
fn a_catalog_checks_a_record_from_a_document_alone() {
    let mut catalog = Catalog::new();
    catalog.add(Note::lexicon_doc()).unwrap();
    let third_party = json!({"lexicon": 1, "id": "org.example.thing", "defs": {"main": {
        "type": "record", "key": "tid", "record": {"type": "object", "required": ["about"],
            "properties": {"about": {"type": "ref", "ref": "com.example.note"}}}}}});
    assert_eq!(
        catalog.add(value(third_party)).unwrap(),
        "org.example.thing"
    );
    let record = |text: &str| {
        value(json!({"$type": "org.example.thing",
        "about": {"$type": "com.example.note", "text": text}}))
    };
    assert!(catalog.validate_record(&record("hi")).is_ok());
    assert!(catalog.validate_record(&record("too long")).is_err());
    // a document that is not a lexicon is not added
    assert!(catalog
        .add(value(
            json!({"lexicon": 2, "id": "org.example.thing", "defs": {}})
        ))
        .is_err());
}

mod one {
    use fastatp::lexicon::LexiconObject;

    #[derive(LexiconObject)]
    pub struct Place {
        pub name: String,
    }
}

mod two {
    use fastatp::lexicon::LexiconObject;

    #[derive(LexiconObject)]
    pub struct Place {
        pub floor: i64,
    }
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.test.trip")]
struct Trip {
    from: one::Place,
    to: two::Place,
}

#[test]
#[should_panic(expected = "both named \"place\"")]
fn two_object_types_under_one_name_are_a_mistake_in_the_types() {
    // the second would be checked as the first
    Trip::lexicon_doc();
}

#[derive(LexiconObject)]
struct Stop {
    name: String,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.test.route")]
struct Route {
    first: Stop,
    last: Stop,
    #[lexicon(max_length = 8)]
    between: Vec<Stop>,
}

#[test]
fn one_object_type_in_several_fields_is_defined_once() {
    let doc = Route::lexicon_json();
    let defs = doc["defs"].as_object().unwrap();
    assert_eq!(defs.keys().collect::<Vec<_>>(), ["main", "stop"]);
    assert_eq!(
        defs["main"]["record"]["properties"]["between"]["maxLength"],
        8
    );
}

/// Who may read.
#[derive(Lexicon, Debug, PartialEq, Clone)]
#[lexicon(nsid = "com.example.readers")]
struct Readers {
    #[lexicon(max_length = 2, items(format = "did", max_length = 64))]
    dids: Vec<String>,
    #[lexicon(items(known_values("read", "write")))]
    actions: Option<Vec<String>>,
}

#[test]
fn the_items_of_a_list_have_limits_of_their_own() {
    let properties = &Readers::lexicon_json()["defs"]["main"]["record"]["properties"];
    assert_eq!(
        properties["dids"],
        json!({"type": "array", "maxLength": 2,
               "items": {"type": "string", "format": "did", "maxLength": 64}})
    );
    assert_eq!(
        properties["actions"]["items"],
        json!({"type": "string", "knownValues": ["read", "write"]})
    );

    let readers = |dids: &[&str]| Readers {
        dids: dids.iter().map(|did| (*did).to_owned()).collect(),
        actions: None,
    };
    let fine = readers(&["did:web:a.example", "did:key:zQ3s"]);
    let record = fine.to_value().unwrap();
    assert_eq!(Readers::from_value(&record).unwrap(), fine);

    // an item that is no DID is refused going out and coming in
    let error = readers(&["did:web:a.example", "alice"])
        .to_value()
        .unwrap_err();
    assert!(
        error.path.starts_with("com.example.readers.dids"),
        "{}",
        error.path
    );
    let bad = value(json!({"$type": "com.example.readers", "dids": ["alice"]}));
    assert!(Readers::from_value(&bad).is_err());
    // and the list's own length is still the list's
    assert!(readers(&["did:web:a", "did:web:b", "did:web:c"])
        .to_value()
        .is_err());
    // an item's own length is the item's
    let long = format!("did:web:{}.example", "a".repeat(60));
    assert!(readers(&[&long]).to_value().is_err());
    let bad = value(json!({"$type": "com.example.readers", "dids": [long]}));
    assert!(Readers::from_value(&bad).is_err());

    // known values name the usual ones without closing the set, so an
    // action the list does not know still goes through, both ways
    for action in ["read", "delete"] {
        let acting = Readers {
            dids: vec!["did:web:a.example".to_owned()],
            actions: Some(vec![action.to_owned()]),
        };
        let record = acting.to_value().unwrap();
        assert_eq!(Readers::from_value(&record).unwrap(), acting);
    }

    // the same checks, for a builder to run anywhere
    assert!(fastatp::syntax::did("did:web:a.example").is_ok());
    assert!(fastatp::syntax::did("alice").is_err());
}

/// Where a note was written.
#[derive(LexiconObject, Debug, PartialEq)]
struct Place {
    city: String,
    #[lexicon(rest)]
    rest: std::collections::BTreeMap<String, Value>,
}

/// A note from an older writer's point of view.
#[derive(Lexicon, Debug, PartialEq)]
#[lexicon(nsid = "com.example.keptNote")]
struct KeptNote {
    text: String,
    place: Option<Place>,
    #[lexicon(rest)]
    rest: std::collections::BTreeMap<String, Value>,
}

/// The same note, read by a struct that keeps nothing it does not name.
#[derive(Lexicon, Debug)]
#[lexicon(nsid = "com.example.keptNote")]
struct BareNote {
    text: String,
}

#[test]
fn a_record_from_a_newer_writer_is_written_back_whole() {
    let newer = Value::map(vec![
        ("$type", Value::from("com.example.keptNote")),
        ("text", Value::from("hi")),
        ("mood", Value::from("glad")),
        ("tags", Value::Array(vec![Value::from("a")])),
        (
            "place",
            Value::map(vec![
                ("city", Value::from("Oslo")),
                ("zip", Value::from("0150")),
            ]),
        ),
    ]);
    let note = KeptNote::from_value(&newer).unwrap();
    // what the struct does not name is kept, and $type is not a kept field
    assert_eq!(note.rest.keys().collect::<Vec<_>>(), ["mood", "tags"]);
    assert_eq!(
        note.place.as_ref().unwrap().rest["zip"],
        Value::from("0150")
    );
    // and written back: the same record, field for field
    let written = note.to_value().unwrap();
    assert_eq!(written, newer);
    // a kept field is in no document
    let doc = KeptNote::lexicon_json();
    assert!(doc["defs"]["main"]["record"]["properties"]
        .get("rest")
        .is_none());

    // a named field wins over a kept one of the same name
    let mut odd = KeptNote::from_value(&newer).unwrap();
    odd.rest.insert("text".to_owned(), Value::from("shadow"));
    odd.rest
        .insert("$type".to_owned(), Value::from("com.example.other"));
    let written = odd.to_value().unwrap();
    assert_eq!(written.get("text"), Some(&Value::from("hi")));
    assert_eq!(
        written.get("$type"),
        Some(&Value::from("com.example.keptNote"))
    );

    // even an optional field left out: the kept one does not stand in
    let mut unplaced = KeptNote::from_value(&newer).unwrap();
    unplaced.place = None;
    unplaced
        .rest
        .insert("place".to_owned(), Value::from("a string, not a place"));
    let written = unplaced.to_value().unwrap();
    assert_eq!(written.get("place"), None);
    assert_eq!(KeptNote::from_value(&written).unwrap().place, None);

    // without a rest field the unknown fields are dropped, as before
    let bare = BareNote::from_value(&newer).unwrap();
    assert_eq!(bare.to_value().unwrap().get("mood"), None);
}
