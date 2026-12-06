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

use std::sync::Arc;

use fastatp::identity::Identity;
use fastatp::json;
use fastatp::resolver::{ContinuityResolver, HttpFetch, KeyResolver, Resolver, WebResolver};
use fastatp::server::{DidServer, Documents};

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
