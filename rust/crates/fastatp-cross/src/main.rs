//! Cross-implementation bridge: a tiny CLI pytest drives so the
//! Rust and Python implementations verify each other's bytes.
//!
//! Identities are `did:key` wherever a command takes a key: both sides
//! short-circuit resolution for it. `verify-resolved` is the one command
//! that is handed a DID document.
//!
//! Subcommands:
//!   make-proof <out_dir> <curve> <collection> <rkey> <record_json>
//!       Mint a keypair, build a repo (with filler records so the MST is
//!       non-trivial), write proof.car, newest.car (the newest 2 of the
//!       filler), repo.car, and manifest.json.
//!   verify-proof <proof_path> <did_or_multikey> [collection/rkey]
//!       Verify a proof slice; print the verified record as JSON. Exit 1 on
//!       any refusal.
//!   verify-newest <proof_path> <did:key> <collection> <limit> [before]
//!       Verify a proof of the newest records of a collection, on the
//!       `fastatp` crate; print them as JSON. Exit 1 on any refusal.
//!   verify-resolved <proof_path> <document.json> <expected_signer|-> [collection/rkey|-] [accepted,algorithms]
//!       Verify a proof as an application does, on the `fastatp` crate:
//!       against a resolver that knows the one DID document given. The
//!       last argument names the record-signing algorithms to accept;
//!       without it, what atproto verifies.
//!   import-car <car_path> <did_or_multikey>
//!       Load a full repo CAR (commit signature verified); print a summary.
//!   any-did-key <algorithm> <secret_hex>
//!       Print the did:key of a private key of any algorithm (an ML-DSA seed
//!       or an ECDSA scalar).
//!   sign-any <algorithm> <secret_hex> <context> <message_hex>
//!       Sign with a key of any algorithm; print the signature as hex.
//!   verify-any <did_key> <context> <message_hex> <signature_hex>
//!       Exit 1 unless the signature verifies under that key and context.
//!   serve-did, resolve, serve-peer
//!       A Rust peer's DID server, resolvers and peer server on real
//!       sockets (see `net.rs`).
//!   follow
//!       A Rust mirror following a firehose over a WebSocket (see
//!       `net.rs`).
//!   channel
//!       A Rust peer app on a real WireGuard interface, answering and
//!       asking privately (see `channel.rs`).
//!   app
//!       A Rust `PeerApp` that serves, follows a peer and answers its
//!       records (see `net.rs`).
//!   peer <state_dir> <domain|-> <action> ...
//!       A Rust peer over a state directory, on the `fastatp` crate alone
//!       (see `peer.rs`).

use std::collections::BTreeMap;
use std::process::ExitCode;

use fastatp_core::continuity::{self, Chain};
use fastatp_core::crypto::{
    decode_did_key, decode_ecdsa_did_key, decode_ecdsa_multikey, encode_did_key, encode_multikey,
    sign_any, verify_any, Algorithm, AnyPrivateKey, Curve, PrivateKey, PublicKey, SoftwareSigner,
};
use fastatp_core::dagcbor::Value;
use fastatp_core::repo::{verify_proof, Repo};

mod authz;
mod channel;
mod lexicon;
mod net;
mod peer;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("make-proof") => make_proof(&args[1..]),
        Some("verify-proof") => verify(&args[1..]),
        Some("verify-newest") => verify_newest(&args[1..]),
        Some("verify-resolved") => verify_resolved(&args[1..]),
        Some("import-car") => import_car(&args[1..]),
        Some("make-genesis") => make_genesis(&args[1..]),
        Some("verify-chain") => verify_chain(&args[1..]),
        Some("any-did-key") => any_did_key(&args[1..]),
        Some("sign-any") => sign_any_command(&args[1..]),
        Some("verify-any") => verify_any_command(&args[1..]),
        Some("authz") => authz::run(&args[1..]),
        Some("lexicon") => lexicon::run(&args[1..]),
        Some("peer") => peer::run(&args[1..]),
        Some("serve-did") => net::serve_did(&args[1..]),
        Some("document") => net::document(&args[1..]),
        Some("resolve") => net::resolve(&args[1..]),
        Some("serve-peer") => net::serve_peer(&args[1..]),
        Some("follow") => net::follow(&args[1..]),
        Some("old-exchange") => net::old_exchange(&args[1..]),
        Some("app") => net::app(&args[1..]),
        Some("channel") => channel::run(&args[1..]),
        _ => Err(
            "usage: fastatp-cross <make-proof|verify-proof|import-car|make-genesis|\
                  verify-newest|verify-resolved|verify-chain|any-did-key|sign-any|verify-any|authz|lexicon|peer|\
                  serve-did|document|resolve|serve-peer|follow|old-exchange|\
                  app|channel> ..."
                .into(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("fastatp-cross: {message}");
            ExitCode::FAILURE
        }
    }
}

fn parse_key(spec: &str) -> Result<PublicKey, String> {
    let decoded = if spec.starts_with("did:key:") {
        decode_ecdsa_did_key(spec)
    } else {
        decode_ecdsa_multikey(spec)
    };
    decoded.map_err(|e| format!("bad key {spec:?}: {e}"))
}

fn make_proof(args: &[String]) -> Result<(), String> {
    let [out_dir, curve, collection, rkey, record_json] = args else {
        return Err("make-proof <out_dir> <curve> <collection> <rkey> <record_json>".into());
    };
    let curve = Curve::parse(curve).map_err(|e| e.to_string())?;
    let key = PrivateKey::generate(curve);
    let public = key.public_key();
    let did = encode_did_key(&public);

    let record = json_to_value(
        &serde_json::from_str::<serde_json::Value>(record_json)
            .map_err(|e| format!("record is not JSON: {e}"))?,
    )?;

    let mut repo =
        pollster::block_on(Repo::new(&did, SoftwareSigner::new(key))).map_err(|e| e.to_string())?;
    // filler so the proof is a strict slice of a non-trivial tree
    for i in 0..4 {
        let filler = Value::map(vec![
            ("$type", Value::from("com.example.filler")),
            ("n", Value::from(i as i64)),
        ]);
        pollster::block_on(repo.put_record("com.example.filler", &format!("fill-{i}"), filler))
            .map_err(|e| e.to_string())?;
    }
    pollster::block_on(repo.put_record(collection, rkey, record)).map_err(|e| e.to_string())?;

    let out = std::path::Path::new(out_dir);
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    std::fs::write(
        out.join("proof.car"),
        repo.prove(collection, rkey).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        out.join("newest.car"),
        repo.prove_newest("com.example.filler", 2, None)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        out.join("repo.car"),
        repo.export_car().map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let manifest = serde_json::json!({
        "did": did,
        "multikey": encode_multikey(&public),
        "collection": collection,
        "rkey": rkey,
        "rev": repo.rev(),
    });
    std::fs::write(out.join("manifest.json"), manifest.to_string()).map_err(|e| e.to_string())?;
    println!("{manifest}");
    Ok(())
}

fn verify(args: &[String]) -> Result<(), String> {
    let (proof_path, key_spec, path) = match args {
        [proof, key] => (proof, key, None),
        [proof, key, path] => (proof, key, Some(path.as_str())),
        _ => return Err("verify-proof <proof_path> <did_or_multikey> [collection/rkey]".into()),
    };
    let proof = std::fs::read(proof_path).map_err(|e| e.to_string())?;
    let key = parse_key(key_spec)?;
    let verified = verify_proof(&proof, &key.into(), path).map_err(|e| format!("refused: {e}"))?;
    let report = serde_json::json!({
        "did": verified.did,
        "rev": verified.rev,
        "collection": verified.collection,
        "rkey": verified.rkey,
        "record_cid": verified.record_cid.to_string(),
        "record": value_to_json(&verified.record)?,
    });
    println!("{report}");
    Ok(())
}

fn verify_newest(args: &[String]) -> Result<(), String> {
    let (proof_path, did, collection, limit, before) = match args {
        [proof, did, collection, limit] => (proof, did, collection, limit, None),
        [proof, did, collection, limit, before] => {
            (proof, did, collection, limit, Some(before.as_str()))
        }
        _ => {
            return Err("verify-newest <proof_path> <did:key> <collection> <limit> [before]".into())
        }
    };
    let proof = std::fs::read(proof_path).map_err(|e| e.to_string())?;
    let limit = limit.parse().map_err(|e| format!("bad limit: {e}"))?;
    let read = pollster::block_on(fastatp::proof::verify_newest(
        &proof,
        collection,
        limit,
        before,
        &fastatp::resolver::KeyResolver,
        fastatp::proof::Expect::any().signer(did),
    ))
    .map_err(|e| format!("refused: {e}"))?;
    let mut records = Vec::new();
    for one in &read.records {
        records.push(serde_json::json!({
            "rkey": one.rkey,
            "cid": one.record_cid.to_string(),
            "record": value_to_json(&one.record)?,
        }));
    }
    let report = serde_json::json!({
        "did": read.did, "rev": read.rev, "more": read.more, "records": records,
    });
    println!("{report}");
    Ok(())
}

/// A resolver that knows one document and answers with it whatever is
/// asked: whether it is the signer's is for the verifier to check.
struct OneDocument(Value);

impl fastatp::resolver::Resolver for OneDocument {
    fn resolve<'a>(
        &'a self,
        _did: &'a str,
    ) -> fastatp::BoxFuture<'a, Result<Value, fastatp::resolver::ResolveError>> {
        Box::pin(async move { Ok(self.0.clone()) })
    }
}

fn verify_resolved(args: &[String]) -> Result<(), String> {
    let (proof_path, document_path, signer, path, accept) = match args {
        [proof, document, signer] => (proof, document, signer, None, None),
        [proof, document, signer, path] => (proof, document, signer, Some(path.as_str()), None),
        [proof, document, signer, path, accept] => {
            (proof, document, signer, Some(path.as_str()), Some(accept))
        }
        _ => {
            return Err(
                "verify-resolved <proof_path> <document.json> <expected_signer|-> \
                 [collection/rkey|-] [accepted,algorithms]"
                    .into(),
            )
        }
    };
    let path = path.filter(|path| *path != "-");
    // the algorithms this verifier accepts; atproto's when none are named
    let accepted = accept
        .map(|names| {
            let names: Vec<&str> = names.split(',').collect();
            fastatp::crypto::AcceptedAlgorithms::parse(&names).map_err(|e| e.to_string())
        })
        .transpose()?;
    let proof = std::fs::read(proof_path).map_err(|e| e.to_string())?;
    let raw = std::fs::read_to_string(document_path).map_err(|e| e.to_string())?;
    let document: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("not JSON: {e}"))?;
    let resolver = OneDocument(json_to_value(&document)?);
    let mut expect = fastatp::proof::Expect::any();
    if signer != "-" {
        expect = expect.signer(signer);
    }
    if let Some(path) = path {
        expect = expect.path(path);
    }
    if let Some(accepted) = &accepted {
        expect = expect.accepting(accepted);
    }
    let verified = pollster::block_on(fastatp::proof::verify(&proof, &resolver, expect))
        .map_err(|e| format!("refused: {e}"))?;
    let report = serde_json::json!({
        "did": verified.did,
        "rev": verified.rev,
        "collection": verified.collection,
        "rkey": verified.rkey,
        "record_cid": verified.record_cid.to_string(),
        "record": value_to_json(&verified.record)?,
    });
    println!("{report}");
    Ok(())
}

fn import_car(args: &[String]) -> Result<(), String> {
    let [car_path, key_spec] = args else {
        return Err("import-car <car_path> <did_or_multikey>".into());
    };
    let data = std::fs::read(car_path).map_err(|e| e.to_string())?;
    let key = parse_key(key_spec)?;
    let throwaway = SoftwareSigner::new(PrivateKey::generate(Curve::K256));
    let repo = Repo::from_car(
        &data,
        throwaway,
        Box::new(fastatp_core::tid::TidClock::random()),
        Some(&key.into()),
    )
    .map_err(|e| format!("refused: {e}"))?;
    let report = serde_json::json!({
        "did": repo.did(),
        "rev": repo.rev(),
        "records": repo.record_count(None),
        "commit_cid": repo.commit_cid().to_string(),
    });
    println!("{report}");
    Ok(())
}

fn make_genesis(args: &[String]) -> Result<(), String> {
    let [out_dir, domain] = args else {
        return Err("make-genesis <out_dir> <domain>".into());
    };
    // two single-use rotation keys (ADR 0004): the genesis commits to the
    // first, page two reveals it and commits to the second. The pen is p256
    // because that is what a browser mints.
    let rotation = fresh_rotation_key()?;
    let next_rotation = fresh_rotation_key()?;
    let rotation_did = encode_did_key(&rotation.public_key());
    let signing = PrivateKey::generate(Curve::P256);
    let signing_multikey = encode_multikey(&signing.public_key());

    let chain = Chain::create(
        domain,
        &signing_multikey,
        &[continuity::rotation_key_hash(&rotation.public_key())],
        false,
    )
    .map_err(|e| e.to_string())?;
    chain
        .verify()
        .map_err(|e| format!("fresh genesis failed self-check: {e}"))?;
    let twin = chain.twin_did().map_err(|e| e.to_string())?;
    let slug = chain.slug().map_err(|e| e.to_string())?;

    // a rotated twin: append page two under a fresh signing key
    let mut rotated = chain.clone();
    let new_signing = PrivateKey::generate(Curve::P256);
    let page_two = continuity::build_document(
        &twin,
        &encode_multikey(&new_signing.public_key()),
        &[],
        &[continuity::rotation_key_hash(&next_rotation.public_key())],
    );
    rotated
        .append(page_two, &rotation)
        .map_err(|e| e.to_string())?;
    rotated
        .verify()
        .map_err(|e| format!("rotated chain failed self-check: {e}"))?;

    let out = std::path::Path::new(out_dir);
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    std::fs::write(
        out.join("chain.json"),
        value_to_json(&chain.to_value())?.to_string(),
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(
        out.join("chain2.json"),
        value_to_json(&rotated.to_value())?.to_string(),
    )
    .map_err(|e| e.to_string())?;
    let manifest = serde_json::json!({
        "twin_did": twin,
        "slug": slug,
        "rotation_did": rotation_did,
        "signing_multikey": signing_multikey,
        "domain": domain,
    });
    std::fs::write(out.join("manifest.json"), manifest.to_string()).map_err(|e| e.to_string())?;
    println!("{manifest}");
    Ok(())
}

/// A fresh rotation key of the core's `ROTATION_ALGORITHM`. The harness has
/// no RNG of its own, so the 32-byte seed is the hash of a freshly generated
/// ECDSA key's public point: random, and good enough for a test bridge.
fn fresh_rotation_key() -> Result<AnyPrivateKey, String> {
    let point = PrivateKey::generate(Curve::K256)
        .public_key()
        .compressed_point();
    let seed = fastatp_core::crypto::sha256(&point);
    AnyPrivateKey::from_secret_bytes(&seed, fastatp_core::crypto::ROTATION_ALGORITHM)
        .map_err(|e| e.to_string())
}

fn verify_chain(args: &[String]) -> Result<(), String> {
    let [chain_path] = args else {
        return Err("verify-chain <chain.json>".into());
    };
    let raw = std::fs::read_to_string(chain_path).map_err(|e| e.to_string())?;
    let json: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("not JSON: {e}"))?;
    let chain = Chain::from_value(&json_to_value(&json)?).map_err(|e| format!("refused: {e}"))?;
    chain.verify().map_err(|e| format!("refused: {e}"))?;
    let report = serde_json::json!({
        "twin": chain.twin_did().map_err(|e| e.to_string())?,
        "slug": chain.slug().map_err(|e| e.to_string())?,
        "pages": chain.pages.len(),
    });
    println!("{report}");
    Ok(())
}

// --- JSON <-> data model (records in the bridge use the dollar-forms the
// --- Python side emits; floats are refused exactly as the data model does)

fn hex(text: &str) -> Result<Vec<u8>, String> {
    data_encoding::HEXLOWER_PERMISSIVE
        .decode(text.as_bytes())
        .map_err(|e| format!("bad hex {text:?}: {e}"))
}

fn any_private_key(algorithm: &str, secret_hex: &str) -> Result<AnyPrivateKey, String> {
    let algorithm = Algorithm::parse(algorithm).map_err(|e| e.to_string())?;
    // never `hex()`: its error echoes the input, and this input is a secret
    let secret = data_encoding::HEXLOWER_PERMISSIVE
        .decode(secret_hex.as_bytes())
        .map_err(|_| "the secret is not hex".to_owned())?;
    AnyPrivateKey::from_secret_bytes(&secret, algorithm).map_err(|e| e.to_string())
}

fn any_did_key(args: &[String]) -> Result<(), String> {
    let [algorithm, secret_hex] = args else {
        return Err("any-did-key <algorithm> <secret_hex>".into());
    };
    let key = any_private_key(algorithm, secret_hex)?;
    println!("{}", encode_did_key(&key.public_key()));
    Ok(())
}

fn sign_any_command(args: &[String]) -> Result<(), String> {
    let [algorithm, secret_hex, context, message_hex] = args else {
        return Err("sign-any <algorithm> <secret_hex> <context> <message_hex>".into());
    };
    let key = any_private_key(algorithm, secret_hex)?;
    let signature =
        sign_any(&key, &hex(message_hex)?, context.as_bytes()).map_err(|e| e.to_string())?;
    println!("{}", data_encoding::HEXLOWER.encode(&signature));
    Ok(())
}

fn verify_any_command(args: &[String]) -> Result<(), String> {
    let [did_key, context, message_hex, signature_hex] = args else {
        return Err("verify-any <did_key> <context> <message_hex> <signature_hex>".into());
    };
    let key = decode_did_key(did_key).map_err(|e| e.to_string())?;
    if verify_any(
        &key,
        &hex(message_hex)?,
        &hex(signature_hex)?,
        context.as_bytes(),
    ) {
        Ok(())
    } else {
        Err("signature does not verify".into())
    }
}

fn json_to_value(json: &serde_json::Value) -> Result<Value, String> {
    Ok(match json {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => Value::Integer(
            n.as_i64()
                .ok_or_else(|| format!("non-integer number {n} has no data-model form"))?,
        ),
        serde_json::Value::String(s) => Value::from(s.as_str()),
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().map(json_to_value).collect::<Result<_, _>>()?)
        }
        serde_json::Value::Object(entries) => {
            let mut map = BTreeMap::new();
            for (key, item) in entries {
                map.insert(key.clone(), json_to_value(item)?);
            }
            Value::Map(map.into_iter().collect())
        }
    })
}

fn value_to_json(value: &Value) -> Result<serde_json::Value, String> {
    Ok(match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Integer(i) => serde_json::Value::from(*i),
        Value::String(s) => serde_json::Value::from(s.as_str()),
        Value::Bytes(_) => {
            return Err("the cross bridge does not carry bytes fields; use simple records".into())
        }
        Value::Link(cid) => serde_json::json!({ "$link": cid.to_string() }),
        Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(value_to_json).collect::<Result<_, _>>()?)
        }
        Value::Map(entries) => {
            let mut object = serde_json::Map::new();
            for (key, item) in entries {
                object.insert(key.clone(), value_to_json(item)?);
            }
            serde_json::Value::Object(object)
        }
    })
}
