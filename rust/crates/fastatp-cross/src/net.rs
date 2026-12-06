//! A Rust peer on real sockets, on the `fastatp` crate alone: its DID
//! server behind axum, and its resolvers over reqwest.
//!
//!   serve-did <state_dir> <domain> <port>
//!       Mint or load the did:web identity in `state_dir`, serve its
//!       documents and chain on 127.0.0.1:<port> with the shelf intake on,
//!       print one JSON line (`did`, `key`, `slug`) when listening, and
//!       serve until killed.
//!   resolve <did> [strict]
//!       Resolve a did:key or did:web, its continuity twin checked; print
//!       the document as JSON. Exit 1 with the refusal otherwise.
//!   serve-peer <state_dir> <port> <backfill_window>
//!       Mint or load the did:key identity in `state_dir`, serve its repo's
//!       sync routes and firehose on 127.0.0.1:<port>, print one JSON line
//!       (`did`, `seq`, `rev`) when listening, then do what each line of
//!       stdin says and answer it with one JSON line (`seq`, `rev`). A
//!       line it cannot do ends the process with the reason on stderr:
//!         put <rkey> <text>    write a note
//!         delete <rkey>        delete one
//!         blob <text>          store a blob (also answers `cid`)

use std::sync::Arc;

use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::json;
use fastatp::repo::Repo;
use fastatp::resolver::{ContinuityResolver, HttpFetch, KeyResolver, Resolver, WebResolver};
use fastatp::server::{DidServer, Documents, PeerServer, RepoHandle};
use tokio::io::{AsyncBufReadExt, BufReader};

const NOTE: &str = "com.example.crossSyncNote";

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

pub fn serve_did(args: &[String]) -> Result<(), String> {
    let [state, domain, port] = args else {
        return Err("serve-did <state_dir> <domain> <port>".into());
    };
    let port: u16 = port.parse().map_err(|_| "port must be a number")?;
    runtime()?.block_on(async {
        let identity = Identity::builder()
            .domain(domain.as_str())
            .state_dir(state)
            .bootstrap()
            .await
            .map_err(|e| e.to_string())?;
        let documents = Arc::new(Documents::new());
        documents.publish(&identity).map_err(|e| e.to_string())?;
        let server = DidServer::new(domain.as_str(), documents.clone()).shelf(documents);

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| e.to_string())?;
        let slug = identity
            .chain()
            .and_then(|chain| chain.slug().ok())
            .unwrap_or_default();
        println!(
            "{}",
            serde_json::json!({
                "did": identity.did(),
                "key": identity.pen().multikey(),
                "slug": slug,
            })
        );
        axum::serve(listener, server.router())
            .await
            .map_err(|e| e.to_string())
    })
}

pub fn resolve(args: &[String]) -> Result<(), String> {
    let (did, strict) = match args {
        [did] => (did, false),
        [did, strict] if strict == "strict" => (did, true),
        _ => return Err("resolve <did> [strict]".into()),
    };
    runtime()?.block_on(async {
        let fetch = HttpFetch::new().map_err(|e| e.to_string())?;
        let web = ContinuityResolver::new(WebResolver::new(fetch.clone()), fetch).strict(strict);
        // by method, so each resolver's own refusal is what gets reported
        let document = if did.starts_with("did:key:") {
            KeyResolver.resolve(did).await
        } else {
            web.resolve(did).await
        }
        .map_err(|e| e.to_string())?;
        println!("{}", json::from_value(&document));
        Ok(())
    })
}

pub fn serve_peer(args: &[String]) -> Result<(), String> {
    let [state, port, window] = args else {
        return Err("serve-peer <state_dir> <port> <backfill_window>".into());
    };
    let port: u16 = port.parse().map_err(|_| "port must be a number")?;
    let window: usize = window.parse().map_err(|_| "window must be a number")?;
    runtime()?.block_on(async {
        let identity = Identity::builder()
            .state_dir(state)
            .bootstrap()
            .await
            .map_err(|e| e.to_string())?;
        let repo = Repo::open(
            identity.did(),
            Some(identity.pen().clone()),
            identity.storage().clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let server = PeerServer::builder(repo).backfill_window(window).build();
        server.announce().await.map_err(|e| e.to_string())?;
        let primary = server.primary();

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| e.to_string())?;
        let mut said = stood(&primary).await;
        said["did"] = identity.did().into();
        println!("{said}");
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, server.router()).await {
                eprintln!("the server stopped: {error}");
            }
        });

        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
            let mut said = match line.split(' ').collect::<Vec<_>>().as_slice() {
                ["put", rkey, text @ ..] => {
                    let note = Value::map(vec![
                        ("$type", Value::from(NOTE)),
                        ("text", Value::from(text.join(" ").as_str())),
                    ]);
                    primary
                        .put_record(NOTE, rkey, note)
                        .await
                        .map_err(|e| e.to_string())?;
                    serde_json::json!({})
                }
                ["delete", rkey] => {
                    primary
                        .delete_record(NOTE, rkey)
                        .await
                        .map_err(|e| e.to_string())?;
                    serde_json::json!({})
                }
                ["blob", text @ ..] => {
                    let blob = primary
                        .repo()
                        .await
                        .add_blob(text.join(" ").as_bytes(), "text/plain")
                        .map_err(|e| e.to_string())?;
                    serde_json::json!({"cid": blob.cid.to_string()})
                }
                _ => return Err(format!("unknown command: {line}")),
            };
            let stands = stood(&primary).await;
            said["seq"] = stands["seq"].clone();
            said["rev"] = stands["rev"].clone();
            println!("{said}");
        }
        Ok(())
    })
}

/// Where the repo stands: its last seq and its rev.
async fn stood(handle: &RepoHandle) -> serde_json::Value {
    let repo = handle.repo().await;
    serde_json::json!({"seq": repo.seq(), "rev": repo.rev()})
}
