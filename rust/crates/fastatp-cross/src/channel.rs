//! A Rust peer on a real WireGuard interface, answering and asking
//! privately (ADR 0012).
//!
//!   channel <state_dir> <interface> <port> <endpoint>
//!       A Rust `PeerApp` on the WireGuard interface `interface`, driven
//!       through the `wg` tool: mint or load the did:key identity in
//!       `state_dir`, serve its repo on every address at <port> with
//!       callers named by the tunnel address they come from, and print one
//!       JSON line (`did`, `wg`: the interface's own key). Its channels
//!       say WireGuard is sent to `endpoint` (`host:port`). An ask it
//!       hears is answered in a private channel (`replied`). Each line of
//!       stdin is one of:
//!         follow <did> <firehose_url>
//!             follow a peer's public firehose (`following`)
//!         call <did> <firehose_url> <channel_url> <context>
//!             ask the peer privately: say how this app is reached, wait
//!             for the peer's attestation of a channel, follow the channel
//!             at `channel_url` and say what answered (`answered`, `by`)
//!
//! `tests/_wg_channel_peer.py` is the same peer in Python, and
//! `tests/_wg_channel_scenario.py` puts one of each on a real tunnel.

use std::net::SocketAddr;
use std::time::Duration;

use fastatp::app::{Call, PeerApp, PrivateCall, Reply};
use fastatp::authz::{Attestation, WgTool, WireGuardInterface};
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::repo::Repo;
use fastatp::resolver::KeyResolver;
use fastatp::server::PeerServer;
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::net::runtime;

const ASK: &str = "com.example.crossChannelAsk";
const ANSWER: &str = "com.example.crossChannelAnswer";

fn typed(record_type: &str, context: &str) -> Value {
    Value::map(vec![
        ("$type", Value::from(record_type)),
        ("context_id", Value::from(context)),
    ])
}

pub fn run(args: &[String]) -> Result<(), String> {
    let [state, interface, port, endpoint] = args else {
        return Err("channel <state_dir> <interface> <port> <endpoint>".into());
    };
    let port: u16 = port.parse().map_err(|_| "port must be a number")?;
    runtime()?.block_on(async {
        let identity = Identity::builder()
            .state_dir(state)
            .bootstrap()
            .await
            .map_err(|e| e.to_string())?;
        let repo = Repo::open(
            identity.did(),
            Some(identity.signer().clone()),
            identity.storage().clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let tunnel = WgTool::new(interface.as_str()).map_err(|e| e.to_string())?;
        let own_key = tunnel.public_key().map_err(|e| e.to_string())?;
        let server = PeerServer::builder(repo).tunnel_callers().build();
        let app = PeerApp::builder(server, KeyResolver)
            .wireguard(tunnel)
            .channel_endpoint(endpoint.as_str())
            .build();

        // an ask is answered in a channel only its sender reads
        let replies = app.clone();
        app.on(ASK, move |mail| {
            let replies = replies.clone();
            async move {
                let context = mail.context_id().unwrap_or_default().to_owned();
                let wait = Reply::new().self_attestation_timeout(Duration::from_secs(20));
                let channel = replies
                    .reply_private(&mail, typed(ANSWER, &context), wait)
                    .await?;
                println!(
                    "{}",
                    serde_json::json!({"replied": context, "channel": channel.did()})
                );
                Ok(())
            }
        });

        // every address: the public repo is read over the underlay, and a
        // channel through the tunnel
        let listener = tokio::net::TcpListener::bind(("::", port))
            .await
            .map_err(|e| e.to_string())?;
        // the doorman names a caller by where it comes from
        let router = app
            .router()
            .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, router).await {
                eprintln!("the server stopped: {error}");
            }
        });
        println!(
            "{}",
            serde_json::json!({"did": identity.did(), "wg": own_key})
        );

        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
            match line.split(' ').collect::<Vec<_>>().as_slice() {
                ["follow", did, url] => {
                    app.follow_url(did, *url).await.map_err(|e| e.to_string())?;
                    println!("{}", serde_json::json!({"following": did}));
                }
                ["call", did, url, channel_url, context] => {
                    // how this app is reached: its interface's own key
                    let of_itself = Attestation::new(
                        *context,
                        identity.did(),
                        own_key.as_str(),
                        "2099-01-01T00:00:00.000Z",
                        None,
                    )
                    .map_err(|e| e.to_string())?;
                    let call = Call::reply(ANSWER).timeout(Duration::from_secs(60));
                    let reply = app
                        .call_private_url(
                            did,
                            typed(ASK, context),
                            *url,
                            Some(channel_url),
                            call,
                            PrivateCall::new(of_itself),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        serde_json::json!({
                            "answered": reply.context_id(), "by": reply.issuer_did,
                        })
                    );
                }
                _ => return Err(format!("unknown command: {line}")),
            }
        }
        app.close().await;
        Ok(())
    })
}
