//! A source over connections the builder hands it: the stream and the
//! checkpoint both, with no socket opened, as a program whose tunnel
//! lives inside it reads.

#![cfg(all(feature = "http", feature = "axum"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::mirror::RepoMirror;
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{Hosting, PeerServer, FIREHOSE_PATH};
use fastatp::source::{FrameSource, WebSocketSource};
use fastatp::storage::Storage;
use fastatp_core::sync::decode_frame;
use tokio::io::DuplexStream;
use tokio::sync::mpsc;

const NOTE: &str = "com.example.note";

fn note(text: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(NOTE)),
        ("text", Value::from(text)),
    ])
}

/// A listener whose connections are in-memory pipes.
struct Pipes(mpsc::UnboundedReceiver<DuplexStream>);

impl axum::serve::Listener for Pipes {
    type Io = DuplexStream;
    type Addr = ();

    async fn accept(&mut self) -> (DuplexStream, ()) {
        match self.0.recv().await {
            Some(pipe) => (pipe, ()),
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_source_reads_a_repo_over_connections_it_is_handed() {
    let fresh = || async {
        let pen = Signer::generate(SIGNING_ALGORITHM);
        Repo::create(pen.did_key(), pen, Storage::memory())
            .await
            .unwrap()
    };
    let server = PeerServer::builder(fresh().await).build();
    let repo = fresh().await;
    let did = repo.did().to_owned();
    let handle = server.register(repo, Hosting::public()).await.unwrap();
    handle
        .put_record(NOTE, "first", note("before the follower"))
        .await
        .unwrap();

    let (pipes, accepted) = mpsc::unbounded_channel();
    let router = server.clone().router();
    let serving = tokio::spawn(async move { axum::serve(Pipes(accepted), router).await });

    // the host in the address is never looked up: every connection is a pipe
    let dialed = Arc::new(AtomicUsize::new(0));
    let asked = dialed.clone();
    let url = format!("ws://[fd5a::1]:2583{FIREHOSE_PATH}?did={did}");
    let mut feed = WebSocketSource::new(url).connector(move |host: String, port: u16| {
        assert_eq!((host.as_str(), port), ("fd5a::1", 2583));
        asked.fetch_add(1, Ordering::SeqCst);
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let handed = pipes.send(theirs);
        async move {
            handed.map_err(|_| std::io::Error::other("the server is gone"))?;
            Ok(ours)
        }
    });

    // the checkpoint comes over a pipe, and it is the repo
    let checkpoint = feed.checkpoint(&did).await.unwrap().unwrap();
    let mut mirror = RepoMirror::new(did.clone(), KeyResolver);
    mirror.load_checkpoint(&checkpoint.car).await.unwrap();
    assert!(mirror.get_record(NOTE, "first").unwrap().is_some());

    // and so does the stream
    feed.open().await.unwrap();
    let written = handle
        .put_record(NOTE, "second", note("after"))
        .await
        .unwrap()
        .unwrap();
    let heard = loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), feed.next())
            .await
            .expect("the commit never came over the pipe")
            .unwrap()
            .unwrap();
        let (header, body) = decode_frame(&frame).unwrap();
        if header.get("t").and_then(Value::as_str) == Some("#commit") {
            break body.get("seq").and_then(Value::as_integer);
        }
    };
    assert_eq!(heard, i64::try_from(written.seq).ok());
    assert_eq!(dialed.load(Ordering::SeqCst), 2);
    feed.close().await;
    serving.abort();
}
