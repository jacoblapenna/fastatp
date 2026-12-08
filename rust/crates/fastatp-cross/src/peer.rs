//! The `peer` subcommand: a Rust peer over a state directory, written
//! against the `fastatp` crate alone, so the Python suite can stand a Rust
//! peer and a Python peer on the same directory and have each read what the
//! other wrote.
//!
//!   peer <state_dir> <domain|-> show
//!   peer <state_dir> <domain|-> put <collection> <rkey> <record_json>
//!   peer <state_dir> <domain|-> delete <collection> <rkey>
//!   peer <state_dir> <domain|-> blob <mime_type> <bytes_hex>
//!   peer <state_dir> <domain|-> gc-blobs
//!   peer <state_dir> <domain|-> rotate <rotation_key_hex> <next_rotation_key>
//!
//! `-` for the domain is a `did:key` identity. Every form mints the identity
//! if the directory holds none, loads it otherwise, and prints what it then
//! holds as JSON.

use fastatp::crypto::{AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM};
use fastatp::identity::Identity;
use fastatp::json;

/// The collections a summary lists (the ones the Python tests write to).
const COLLECTIONS: [&str; 2] = ["com.example.note", "com.example.post"];

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    data_encoding::HEXLOWER
        .decode(text.as_bytes())
        .map_err(|e| format!("bad hex: {e}"))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let [state_dir, domain, action, rest @ ..] = args else {
        return Err("peer <state_dir> <domain|-> <action> ...".into());
    };
    pollster::block_on(async {
        let mut builder = Identity::builder().state_dir(state_dir);
        if domain != "-" {
            builder = builder.domain(domain);
        }
        // the algorithm of a pen minted here, when the test chooses one
        if let Ok(name) = std::env::var("FASTATP_CROSS_ALGORITHM") {
            let algorithm = fastatp::crypto::Algorithm::parse(&name).map_err(|e| e.to_string())?;
            builder = builder.algorithm(algorithm);
        }
        let mut identity = builder.bootstrap().await.map_err(|e| e.to_string())?;
        let minted_rotation_key = identity
            .take_rotation_private_key()
            .map(|key| data_encoding::HEXLOWER.encode(key.secret_bytes().as_slice()));
        let mut extra = serde_json::Map::new();
        // a freshly minted identity's rotation key is handed over once: a
        // command that then fails must still pass it on
        let with_key = |error: String| match &minted_rotation_key {
            Some(key) => format!("{error} (minted_rotation_key: {key})"),
            None => error,
        };

        let acted: Result<(), String> = async {
            match (action.as_str(), rest) {
                ("show", []) => {}
                ("put", [collection, rkey, record]) => {
                    let parsed: serde_json::Value = serde_json::from_str(record)
                        .map_err(|e| format!("bad record JSON: {e}"))?;
                    let record = json::to_value(&parsed).map_err(|e| e.to_string())?;
                    identity
                        .repo_mut()
                        .put_record(collection, rkey, record)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                ("delete", [collection, rkey]) => {
                    identity
                        .repo_mut()
                        .delete_record(collection, rkey)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                ("blob", [mime_type, bytes_hex]) => {
                    let blob = identity
                        .repo()
                        .add_blob(&unhex(bytes_hex)?, mime_type)
                        .map_err(|e| e.to_string())?;
                    extra.insert("blob".into(), json::from_value(&blob.to_value()));
                }
                ("gc-blobs", []) => {
                    let dropped = identity.repo().gc_blobs().map_err(|e| e.to_string())?;
                    extra.insert("dropped".into(), dropped.into());
                }
                ("rotate", [rotation_key_hex, next_rotation_key]) => {
                    let cold = AnyPrivateKey::from_secret_bytes(
                        &unhex(rotation_key_hex)?,
                        ROTATION_ALGORITHM,
                    )
                    .map_err(|e| e.to_string())?;
                    identity
                        .rotate(
                            Signer::generate(SIGNING_ALGORITHM),
                            &cold,
                            std::slice::from_ref(next_rotation_key),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                }
                _ => return Err(format!("unknown peer action {action:?} {rest:?}")),
            }
            Ok(())
        }
        .await;
        acted.map_err(with_key)?;

        let repo = identity.repo();
        let mut records = serde_json::Map::new();
        for collection in COLLECTIONS {
            for (rkey, _) in repo.list_records(collection) {
                let record = repo
                    .get_record(collection, &rkey)
                    .map_err(|e| e.to_string())?
                    .ok_or("a listed record is missing")?;
                records.insert(format!("{collection}/{rkey}"), json::from_value(&record));
            }
        }
        let blobs: Vec<serde_json::Value> = repo
            .list_blobs()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|info| {
                serde_json::json!({
                    "cid": info.cid.to_string(),
                    "size": info.size,
                    "mime_type": info.mime_type,
                    "rev": info.rev,
                })
            })
            .collect();
        let chain = identity.chain();
        let mut summary = serde_json::json!({
            "did": identity.did(),
            "pen": identity.signer().multikey(),
            "rev": repo.rev(),
            "seq": repo.seq(),
            "commit": repo.commit_cid().to_string(),
            "head_verifies": repo.commit().verify(&identity.signer().public_key()),
            "algorithm": identity.signer().algorithm().name(),
            "signature_bytes": repo.commit().sig.len(),
            "records": records,
            "blobs": blobs,
            "pages": chain.map(|chain| chain.pages.len()),
            "twin": chain.map(|chain| chain.twin_did().map_err(|e| e.to_string())).transpose()?,
            "pretty": identity.pretty_document().ok().as_ref().map(json::from_value),
            "minted_rotation_key": minted_rotation_key,
        });
        if let serde_json::Value::Object(fields) = &mut summary {
            fields.extend(extra);
        }
        println!("{summary}");
        Ok(())
    })
}
