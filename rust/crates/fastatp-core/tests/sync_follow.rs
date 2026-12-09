//! A follower built on `fastatp_core::sync`, fed by a real repo: every
//! commit the repo makes is checked both ways, and each way of lying about
//! one is refused. The Python suite (`tests/test_firehose*.py`,
//! `tests/test_sync_units.py`) holds the same behaviour through the binding.

use std::collections::BTreeMap;

use fastatp_core::car::encode_car;
use fastatp_core::cid::Cid;
use fastatp_core::crypto::{Curve, PrivateKey, SoftwareSigner};
use fastatp_core::dagcbor::Value;
use fastatp_core::policy::Refusal;
use fastatp_core::repo::{CommitEvent, Repo, WriteOp};
use fastatp_core::sync::{verify_commit_inversion, Applied, Event, SyncError, Synced};

const DID: &str = "did:web:alice.example";

fn record(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::String("com.example.note".into())),
        ("text", Value::String(text.into())),
    ])
}

fn link(cid: &Option<Cid>) -> Value {
    cid.clone().map_or(Value::Null, Value::Link)
}

/// The `#commit` body a firehose sends for `event`.
fn body(seq: i64, event: &CommitEvent) -> Value {
    let ops = event
        .ops
        .iter()
        .map(|op| {
            let mut fields = vec![
                ("action", Value::String(op.action.into())),
                ("path", Value::String(op.path.clone())),
                ("cid", link(&op.cid)),
            ];
            if op.prev.is_some() {
                fields.push(("prev", link(&op.prev)));
            }
            Value::map(fields)
        })
        .collect();
    Value::map(vec![
        ("seq", Value::Integer(seq)),
        ("repo", Value::String(DID.into())),
        ("commit", Value::Link(event.commit_cid.clone())),
        ("rev", Value::String(event.rev.clone())),
        (
            "since",
            event.since.clone().map_or(Value::Null, Value::String),
        ),
        ("blocks", Value::Bytes(event.blocks_car())),
        ("ops", Value::Array(ops)),
        ("prevData", link(&event.prev_data)),
    ])
}

/// The same body with one field replaced.
fn with(body: &Value, key: &str, value: Value) -> Value {
    let Value::Map(fields) = body else {
        unreachable!()
    };
    let mut fields: Vec<(String, Value)> = fields
        .iter()
        .filter(|(name, _)| name != key)
        .cloned()
        .collect();
    fields.push((key.to_owned(), value));
    Value::Map(fields)
}

/// A follower's state, moved only by what `apply_commit` answers.
#[derive(Default)]
struct Follower {
    entries: BTreeMap<String, Cid>,
    local: Option<(String, Cid)>,
}

impl Follower {
    fn check(&self, body: &Value) -> Result<(Event, Applied), SyncError> {
        let event = Event::open_commit(body)?;
        let local = self.local.as_ref().map(|(rev, data)| (rev.as_str(), data));
        let applied = event.apply_commit(body, &self.entries, local)?;
        Ok((event, applied))
    }

    fn follow(&mut self, body: &Value) -> Applied {
        let (event, applied) = self.check(body).expect("an honest commit");
        for (path, cid) in &applied.changes {
            match cid {
                Some(cid) => self.entries.insert(path.clone(), cid.clone()),
                None => self.entries.remove(path),
            };
        }
        self.local = Some((event.commit.rev.clone(), event.commit.data.clone()));
        applied
    }
}

struct Story {
    repo: Repo<SoftwareSigner>,
    signer_key: fastatp_core::crypto::PublicKey,
    follower: Follower,
    /// the last body followed, and the next one not yet followed
    next: Value,
}

/// A repo three commits in, a follower that has taken the first two, and
/// the third commit's body: a create, an update and a delete in one.
fn story() -> Story {
    pollster::block_on(async {
        let key = PrivateKey::generate(Curve::K256);
        let signer_key = key.public_key();
        let mut repo = Repo::new(DID, SoftwareSigner::new(key)).await.unwrap();
        let mut follower = Follower::default();
        let first = repo
            .apply_writes(vec![
                WriteOp::create("com.example.note", "a", record("one")),
                WriteOp::create("com.example.note", "b", record("two")),
            ])
            .await
            .unwrap();
        // start it from the repo's own genesis state, as a follower that
        // loaded a checkpoint of the empty repo would be, so the first
        // event is checked against a commit held (its `since` and
        // `prevData`) as every later one is
        follower.local = Some((
            first.since.clone().unwrap(),
            first.prev_data.clone().unwrap(),
        ));
        follower.follow(&body(1, &first));
        let second = repo
            .apply_writes(vec![WriteOp::create(
                "com.example.note",
                "c",
                record("three"),
            )])
            .await
            .unwrap();
        follower.follow(&body(2, &second));
        let third = repo
            .apply_writes(vec![
                WriteOp::create("com.example.note", "d", record("four")),
                WriteOp::update("com.example.note", "a", record("one, again")),
                WriteOp::delete("com.example.note", "b"),
            ])
            .await
            .unwrap();
        let next = body(3, &third);
        Story {
            repo,
            signer_key,
            follower,
            next,
        }
    })
}

#[test]
fn an_honest_commit_is_followed() {
    let mut story = story();
    let event = Event::open_commit(&story.next).unwrap();
    assert_eq!(event.commit.did, DID);
    assert!(event.commit.verify(&story.signer_key));
    let applied = story.follower.follow(&story.next);
    assert_eq!(applied.changes.len(), 3);
    assert_eq!(applied.records.len(), 2);
    assert_eq!(applied.records[0].action, "create");
    assert_eq!(applied.records[1].record, record("one, again"));
    assert_eq!(applied.blocks.len(), 2);
    let held: Vec<(String, Cid)> = story.follower.entries.clone().into_iter().collect();
    let mut served = story.repo.list_records("com.example.note");
    served.sort_by(|a, b| a.0.cmp(&b.0));
    let served: Vec<(String, Cid)> = served
        .into_iter()
        .map(|(rkey, cid)| (format!("com.example.note/{rkey}"), cid))
        .collect();
    assert_eq!(held, served);
    assert!(verify_commit_inversion(&story.next).unwrap().is_some());
}

#[test]
fn a_follower_that_holds_nothing_starts_from_nothing_or_sees_a_gap() {
    pollster::block_on(async {
        let key = PrivateKey::generate(Curve::K256);
        let mut repo = Repo::new(DID, SoftwareSigner::new(key)).await.unwrap();
        let first = repo
            .put_record("com.example.note", "a", record("one"))
            .await
            .unwrap();
        let second = repo
            .put_record("com.example.note", "b", record("two"))
            .await
            .unwrap();

        // a repo's first write starts from the empty tree: it can be
        // checked with nothing held
        let mut from_the_start = Follower::default();
        from_the_start.follow(&body(1, &first));
        from_the_start.follow(&body(2, &second));

        // joining later, the commit builds on a record never seen. It is
        // a gap, to close by fetching the repo, and not a bad event
        let late = Follower::default();
        let refused = late.check(&body(2, &second)).unwrap_err();
        assert!(matches!(refused, SyncError::NothingHeld));
        assert_eq!(Refusal::of(&refused), Refusal::CommitGap);
    });
}

#[test]
fn a_commit_that_does_not_follow_is_a_gap() {
    let story = story();
    let skipped = with(&story.next, "since", Value::String("3jzfcijpj2z2a".into()));
    assert!(matches!(
        story.follower.check(&skipped),
        Err(SyncError::Gap { .. })
    ));
    let no_since = with(&story.next, "since", Value::Null);
    assert!(matches!(
        story.follower.check(&no_since),
        Err(SyncError::Gap { since: None, .. })
    ));
    let other_tree = with(&story.next, "prevData", Value::Null);
    assert!(matches!(
        story.follower.check(&other_tree),
        Err(SyncError::PrevDataMismatch { event: None, .. })
    ));
    let wrong_rev = with(&story.next, "rev", Value::String("3jzfcijpj2z2a".into()));
    assert!(matches!(
        story.follower.check(&wrong_rev),
        Err(SyncError::RevMismatch)
    ));
}

fn ops_of(body: &Value) -> Vec<Value> {
    body.get("ops").and_then(Value::as_array).unwrap().to_vec()
}

#[test]
fn ops_that_are_not_what_happened_are_refused() {
    let story = story();
    let ops = ops_of(&story.next);
    // an op left out: the announced keys no longer build the signed tree
    let fewer = with(&story.next, "ops", Value::Array(ops[..2].to_vec()));
    assert!(matches!(
        story.follower.check(&fewer),
        Err(SyncError::RootMismatch { .. })
    ));
    // a delete for a record the follower never had
    let mut ghost = ops.clone();
    ghost.push(Value::map(vec![
        ("action", Value::String("delete".into())),
        ("path", Value::String("com.example.note/zzz".into())),
    ]));
    assert!(matches!(
        story.follower.check(&with(&story.next, "ops", Value::Array(ghost))),
        Err(SyncError::UnknownDelete(path)) if path == "com.example.note/zzz"
    ));
    for (field, value, want) in [
        ("action", Value::String("rename".into()), "action"),
        ("path", Value::String("no-slash".into()), "path"),
        ("cid", Value::Null, "block"),
    ] {
        let mut bent = ops.clone();
        bent[0] = with(&bent[0], field, value);
        let outcome = story
            .follower
            .check(&with(&story.next, "ops", Value::Array(bent)));
        match want {
            "action" => assert!(matches!(outcome, Err(SyncError::UnknownAction(_)))),
            "path" => assert!(matches!(outcome, Err(SyncError::InvalidPath(_)))),
            _ => assert!(matches!(outcome, Err(SyncError::RecordBlockMissing(_)))),
        }
    }
    assert!(matches!(
        story
            .follower
            .check(&with(&story.next, "ops", Value::Integer(1))),
        Err(SyncError::Malformed(_))
    ));
}

#[test]
fn a_diff_that_cannot_be_inverted_is_refused() {
    let story = story();
    // keep the commit and the record blocks, drop the tree nodes: the
    // follower's own map still rebuilds the root, but a relay could not
    // get back to prevData from this event alone
    let event = Event::open_commit(&story.next).unwrap();
    let commit_cid = story.next.get("commit").and_then(Value::as_link).unwrap();
    let records: Vec<Cid> = ops_of(&story.next)
        .iter()
        .filter_map(|op| op.get("cid").and_then(Value::as_link).cloned())
        .collect();
    let kept: Vec<(Cid, Vec<u8>)> = event
        .blocks()
        .iter()
        .filter(|(cid, _)| *cid == commit_cid || records.contains(cid))
        .map(|(cid, block)| (cid.clone(), block.clone()))
        .collect();
    let thin = with(
        &story.next,
        "blocks",
        Value::Bytes(encode_car(std::slice::from_ref(commit_cid), &kept)),
    );
    assert!(matches!(
        story.follower.check(&thin),
        Err(SyncError::Mst(_))
    ));
    assert!(verify_commit_inversion(&thin).is_err());
    // and a prev that is not what the update replaced
    let mut ops = ops_of(&story.next);
    let update = ops
        .iter()
        .position(|op| op.get("action").and_then(Value::as_str) == Some("update"))
        .unwrap();
    ops[update] = with(&ops[update], "prev", Value::Link(records[0].clone()));
    let lied = with(&story.next, "ops", Value::Array(ops));
    assert!(verify_commit_inversion(&lied).is_err());
}

#[test]
fn a_sync_with_a_malformed_tree_is_refused() {
    // the commit names, as its tree, a block that is there and is no tree
    // node. A fetch would bring the same bytes back, so this is not a
    // resync: it is an error
    let story = story();
    let full = story.repo.export_car().unwrap();
    let honest = Event::open_checkpoint(&full).unwrap();
    let junk = fastatp_core::dagcbor::encode(&record("not a node")).unwrap();
    let junk_cid = Cid::from_dag_cbor(&junk);
    let commit = with(
        &fastatp_core::dagcbor::decode(&honest.commit_block).unwrap(),
        "data",
        Value::Link(junk_cid.clone()),
    );
    let commit_block = fastatp_core::dagcbor::encode(&commit).unwrap();
    let commit_cid = Cid::from_dag_cbor(&commit_block);
    let car = encode_car(
        std::slice::from_ref(&commit_cid),
        &[(commit_cid.clone(), commit_block.clone()), (junk_cid, junk)],
    );
    let body = Value::map(vec![
        ("blocks", Value::Bytes(car)),
        ("rev", Value::String(honest.commit.rev.clone())),
    ]);
    let event = Event::open_sync(&body).unwrap();
    assert!(matches!(
        event.apply_sync(&body, None),
        Err(SyncError::MalformedTree(_))
    ));
    let refused = event.apply_sync(&body, None).unwrap_err();
    assert_eq!(Refusal::of(&refused), Refusal::MalformedTree);

    // the same commit with the block left out is the ordinary case
    let alone = encode_car(
        std::slice::from_ref(&commit_cid),
        &[(commit_cid.clone(), commit_block)],
    );
    let body = with(&body, "blocks", Value::Bytes(alone));
    let event = Event::open_sync(&body).unwrap();
    assert_eq!(event.apply_sync(&body, None).unwrap(), Synced::Resync);
}

#[test]
fn a_sync_confirms_loads_or_asks_for_the_repo() {
    let story = story();
    let full = story.repo.export_car().unwrap();
    let checkpoint = Event::open_checkpoint(&full).unwrap();
    assert!(checkpoint.commit.verify(&story.signer_key));
    let entries = checkpoint.load().unwrap();
    assert_eq!(entries.len(), 3);

    let rev = Value::String(checkpoint.commit.rev.clone());
    let whole = Value::map(vec![("blocks", Value::Bytes(full)), ("rev", rev.clone())]);
    let event = Event::open_sync(&whole).unwrap();
    assert_eq!(
        event.apply_sync(&whole, None).unwrap(),
        Synced::Loaded(entries)
    );
    let (at, data) = (event.commit.rev.as_str(), &event.commit.data);
    assert_eq!(
        event.apply_sync(&whole, Some((at, data))).unwrap(),
        Synced::Confirmed
    );
    // a follower behind it takes it; one past it, or at the same rev over
    // another tree, refuses it
    let other = event.commit.cid();
    assert_eq!(
        event
            .apply_sync(&whole, Some(("2222222222222", &other)))
            .unwrap(),
        Synced::Loaded(event.load().unwrap())
    );
    for held in [
        ("zzzzzzzzzzzzz", data),
        ("zzzzzzzzzzzzz", &other),
        (at, &other),
    ] {
        assert!(matches!(
            event.apply_sync(&whole, Some(held)),
            Err(SyncError::Stale { what: "#sync", .. })
        ));
        assert!(matches!(
            event.advances("checkpoint", Some(held)),
            Err(SyncError::Stale {
                what: "checkpoint",
                ..
            })
        ));
    }
    assert!(event.advances("checkpoint", Some((at, data))).is_ok());
    assert!(event.advances("checkpoint", None).is_ok());
    assert!(matches!(
        event.apply_sync(&with(&whole, "rev", Value::Null), None),
        Err(SyncError::SyncRevMismatch)
    ));

    // the spec's #sync: the commit block alone
    let commit_cid = story.repo.commit_cid().clone();
    let alone = encode_car(
        std::slice::from_ref(&commit_cid),
        &[(commit_cid.clone(), event.commit_block.clone())],
    );
    let thin = Value::map(vec![("blocks", Value::Bytes(alone)), ("rev", rev)]);
    let event = Event::open_sync(&thin).unwrap();
    assert_eq!(event.apply_sync(&thin, None).unwrap(), Synced::Resync);
    assert!(matches!(
        Event::open_sync(&Value::map(vec![(
            "blocks",
            Value::Bytes(encode_car(&[], &[]))
        )])),
        Err(SyncError::SyncCommitBlockMissing)
    ));
}
