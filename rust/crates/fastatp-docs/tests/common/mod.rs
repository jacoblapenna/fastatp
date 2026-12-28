//! What the examples' tests share: a peer in memory, and its firehose read
//! in the same process, with no socket. None of it is shown on a page.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::repo::Repo;
use fastatp::resolver::{ResolveError, Resolver};
use fastatp::server::{
    PeerServer, Request, Subscription, FIREHOSE_PATH, GET_REPO_PATH, SEQ_HEADER,
};
use fastatp::source::{Checkpoint, FrameSource, SourceError};
use fastatp::storage::Storage;
use fastatp::BoxFuture;

/// A fresh `did:key`'s repo in memory. A `did:key` names its own key, so
/// `KeyResolver` resolves it and nothing is fetched.
pub async fn repo() -> Repo {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    Repo::create(pen.did_key(), pen, Storage::memory())
        .await
        .unwrap()
}

/// A peer server over a fresh `did:key`'s repo.
pub async fn server() -> PeerServer {
    PeerServer::new(repo().await)
}

/// The DID documents a test's peers resolve, by DID. In production a
/// `did:web` is resolved over HTTPS (`WebResolver`).
#[derive(Clone, Default)]
pub struct Documents(Arc<Mutex<HashMap<String, Value>>>);

impl Documents {
    /// Publish a document where this resolver finds it, under its `id`.
    pub fn publish(&self, document: Value) {
        let did = document.get("id").and_then(Value::as_str).unwrap();
        self.0.lock().unwrap().insert(did.to_owned(), document);
    }
}

impl Resolver for Documents {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            let held = self.0.lock().unwrap().get(did).cloned();
            held.ok_or_else(|| ResolveError::NoResolver(did.to_owned()))
        })
    }
}

/// A peer server's firehose, read in the same process.
pub struct Local {
    server: PeerServer,
    from: Option<IpAddr>,
    feed: Option<Subscription>,
    cursor: Option<i64>,
}

impl Local {
    /// The firehose of the server's own repo.
    pub fn of(server: &PeerServer) -> Self {
        Local {
            server: server.clone(),
            from: None,
            feed: None,
            cursor: None,
        }
    }

    fn request(&self, path: &str) -> Request {
        match self.from {
            Some(from) => Request::get(path).with_remote(from).with_pq_tunnel(true),
            None => Request::get(path),
        }
    }
}

impl FrameSource for Local {
    fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
        Box::pin(async move {
            let mut request = self.request(FIREHOSE_PATH);
            if let Some(cursor) = self.cursor {
                request = request.with_query("cursor", cursor.to_string());
            }
            self.feed = Some(self.server.subscribe(&request).await);
            Ok(())
        })
    }

    fn next(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, SourceError>> {
        Box::pin(async move {
            match self.feed.as_mut() {
                Some(feed) => Ok(feed.next().await),
                None => Ok(None),
            }
        })
    }

    fn advance(&mut self, cursor: i64) {
        self.cursor = Some(cursor);
    }

    fn checkpoint<'a>(
        &'a mut self,
        did: &'a str,
    ) -> BoxFuture<'a, Result<Option<Checkpoint>, SourceError>> {
        Box::pin(async move {
            let request = self.request(GET_REPO_PATH).with_query("did", did);
            let answer = self.server.handle(request).await;
            // as `WebSocketSource` does: a refusal is no checkpoint, and its
            // body is never handed on as a repo
            if answer.status != 200 {
                return Err(SourceError::Checkpoint {
                    url: GET_REPO_PATH.to_owned(),
                    reason: format!("status {}", answer.status),
                });
            }
            let seq = answer.header(SEQ_HEADER).and_then(|seq| seq.parse().ok());
            let mut fetched = Checkpoint::new(answer.body);
            if let Some(seq) = seq {
                fetched = fetched.at(seq);
            }
            Ok(Some(fetched))
        })
    }

    fn close(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.feed = None })
    }
}

/// Wait until `holds`, for a few seconds at most.
pub async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    for _ in 0..500 {
        if holds() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what} did not come about");
}
