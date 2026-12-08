//! Two peers, each a server on a real socket, following each other.
//!
//! Alice writes a task into her repo. Bob follows her firehose over a
//! WebSocket, verifies each commit against her DID, and answers every task
//! with a signed result in his own repo, which Alice follows in turn.
//! Nothing is called on either peer: a request is a record and so is the
//! reply.
//!
//! Then Bob goes away while Alice keeps writing. When he follows again he
//! holds nothing, so the first commit he hears is a gap; he fetches her
//! repo, verifies it, and answers what he missed.
//!
//! Run: cargo run -p fastatp --example two_peers

use std::error::Error;

use fastatp::app::PeerApp;
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::{PeerServer, FIREHOSE_PATH};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const TASK: &str = "com.example.agent.task";
const RESULT: &str = "com.example.agent.taskResult";

/// A peer with a fresh `did:key`, serving its repo on a local port.
/// Answers with the app and the address of its firehose.
async fn peer() -> Result<(PeerApp, String), Box<dyn Error>> {
    // an identity that lasts as long as the process; give `state_dir` (and
    // a domain, for a did:web) to keep one
    let identity = Identity::builder().bootstrap().await?;
    let repo = Repo::open(
        identity.did(),
        Some(identity.signer().clone()),
        identity.storage().clone(),
    )
    .await?;
    // a did:key names its own key, so resolving one fetches nothing
    let app = PeerApp::new(PeerServer::new(repo), KeyResolver);

    // the listener and the runtime are the application's
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let firehose = format!("ws://{}{FIREHOSE_PATH}", listener.local_addr()?);
    let router = app.server().clone().router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    Ok((app, firehose))
}

fn task(instructions: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(TASK)),
        ("instructions", Value::from(instructions)),
    ])
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (alice, alice_firehose) = peer().await?;
    let (bob, bob_firehose) = peer().await?;
    println!("alice is {}", alice.did());
    println!("bob   is {}", bob.did());

    // bob answers every task he can verify with a result of his own
    let answers = bob.clone();
    bob.on(TASK, move |mail| {
        let answers = answers.clone();
        async move {
            let instructions = mail.record.get("instructions").and_then(Value::as_str);
            let result = Value::map(vec![
                ("$type", Value::from(RESULT)),
                ("context_id", Value::from(mail.rkey.as_str())),
                (
                    "summary",
                    Value::from(format!("done: {}", instructions.unwrap_or("?"))),
                ),
            ]);
            answers.emit(RESULT, &mail.rkey, result).await?;
            Ok(())
        }
    });

    // alice hears the results
    let (heard, mut results) = mpsc::unbounded_channel();
    alice.on(RESULT, move |mail| {
        let heard = heard.clone();
        async move {
            heard.send(mail)?;
            Ok(())
        }
    });

    // each follows the other; when `follow_url` answers, the subscription
    // is open, so nothing written afterwards is missed
    bob.follow_url(&alice.did(), alice_firehose.as_str())
        .await?;
    alice.follow_url(&bob.did(), bob_firehose.as_str()).await?;

    alice
        .emit(TASK, "task-1", task("inspect wellhead pressure trend"))
        .await?;
    let mail = results.recv().await.ok_or("alice stopped listening")?;
    println!(
        "alice verified {} from bob: {:?}",
        mail.rkey,
        mail.record.get("summary").and_then(Value::as_str)
    );

    // bob is gone while alice keeps writing
    bob.unfollow(&alice.did()).await;
    for n in 2..=4 {
        let instructions = format!("follow-up #{n}");
        alice
            .emit(TASK, &format!("task-{n}"), task(&instructions))
            .await?;
    }
    println!("bob was away for three tasks");

    // back again, holding nothing: the next commit is a gap, alice's repo
    // is fetched and verified, and the tasks he missed reach his handler
    bob.follow_url(&alice.did(), alice_firehose.as_str())
        .await?;
    alice.emit(TASK, "task-5", task("close out")).await?;
    let mut answered = Vec::new();
    while answered.len() < 4 {
        let mail = results.recv().await.ok_or("alice stopped listening")?;
        answered.push(mail.rkey);
    }
    answered.sort();
    println!("bob caught up and answered {answered:?}");

    alice.close().await;
    bob.close().await;
    println!("done: signed, served, followed, verified, missed, recovered.");
    Ok(())
}
