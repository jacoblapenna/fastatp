//! docs/PEERAPP.md, "The private-response pattern": a reply only its asker
//! reads.

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use common::Local;
use fastatp::authz::{
    overlay_address, Attestation, MemoryWireGuard, WireGuardInterface, ATTESTATION_COLLECTION,
};
use fastatp::lexicon::Lexicon;
use fastatp::resolver::KeyResolver;
use fastatp::server::{PeerServer, Request, Subscription, FIREHOSE_PATH, GET_REPO_PATH};
use fastatp::source::{FrameSource, SourceError};
use fastatp::tid::generate_tid;
use fastatp::BoxFuture;

/// The key of the service's interface, and of the asker's.
const HOST: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
const ASKER: &str = "IB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=";

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.inspection.request")]
struct InspectionRequest {
    context_id: String,
    asset: String,
}

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.inspection.result")]
struct InspectionResult {
    context_id: String,
    finding: String,
}

/// An app on an interface whose own key is `key`, whose server names a
/// caller by the tunnel address it comes from.
async fn on_interface(key: &str) -> (fastatp::app::PeerApp, Arc<MemoryWireGuard>) {
    let server = PeerServer::builder(common::repo().await)
        .tunnel_callers()
        .build();
    let interface = Arc::new(MemoryWireGuard::with_public_key(key).unwrap());
    let app = fastatp::app::PeerApp::builder(server, KeyResolver)
        .wireguard(interface.clone())
        .channel_endpoint("host.example:51820")
        .build();
    (app, interface)
}

fn address(key: &str) -> IpAddr {
    IpAddr::V6(overlay_address(key).unwrap())
}

/// Stands in for the WireGuard tunnel this test does not have: the
/// firehose of the one channel a server hosts, read from the overlay
/// address a key derives. That address is what the kernel would have
/// checked by the caller's key, and it is read over the post-quantum
/// tunnel, as any address in the tunnel is.
struct Through {
    server: PeerServer,
    from: IpAddr,
    feed: Option<Subscription>,
}

impl Through {
    fn to(server: &PeerServer, key: &str) -> Self {
        Through {
            server: server.clone(),
            from: address(key),
            feed: None,
        }
    }
}

/// The one channel a server hosts beside its own repo.
fn channel_of(server: &PeerServer) -> Option<String> {
    let own = server.primary().did().to_owned();
    server.hosts().into_iter().find(|did| *did != own)
}

impl FrameSource for Through {
    fn open(&mut self) -> BoxFuture<'_, Result<(), SourceError>> {
        Box::pin(async move {
            let request = Request::get(FIREHOSE_PATH)
                .with_query("did", channel_of(&self.server).unwrap_or_default())
                .with_query("cursor", "0")
                .with_remote(self.from)
                .with_pq_tunnel(true);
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

    fn close(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.feed = None })
    }
}

/// A read of the repo `did` on `server`, from the tunnel address `key` derives.
async fn read(server: &PeerServer, did: &str, key: &str) -> u16 {
    let request = Request::get(GET_REPO_PATH)
        .with_query("did", did)
        .with_remote(address(key))
        .with_pq_tunnel(true);
    server.handle(request).await.status
}

#[tokio::test]
async fn a_private_call_is_answered_where_only_the_asker_reads(
) -> Result<(), Box<dyn std::error::Error>> {
    let (app, tool_interface) = on_interface(HOST).await;
    let (agent, agent_interface) = on_interface(ASKER).await;
    let tool_did = app.did();
    // the service follows the asker: the request and the asker's
    // coordinates come to it as records
    app.follow(&agent.did(), Local::of(agent.server())).await?;

    // the asker says how it is reached: its own interface's key
    let request = InspectionRequest {
        context_id: generate_tid(),
        asset: "wellhead-7".to_owned(),
    };
    let my_coords = Attestation::new(
        request.context_id.as_str(),
        agent.did(),
        ASKER,
        "2999-01-01T00:00:00.000Z",
        None,
    )?;
    // the service's public firehose, and its channel through the tunnel
    let tool_firehose = Local::of(app.server());
    let channel = Through::to(app.server(), ASKER);

    // docs: begin
    use std::time::Duration;

    use fastatp::app::{Call, Envelope, PrivateCall, Reply};

    // Producer — one call opens the channel, admits the issuer by key, writes the
    // reply into it, and publishes the signed attestation. The channel is reached
    // through the app's WireGuard interface, PeerApp::builder(..).wireguard(..);
    // an app built without one answers AppError::NoWireGuard here:
    let replies = app.clone();
    app.on_record(move |req: InspectionRequest, ctx: Envelope| {
        let replies = replies.clone();
        async move {
            let result = InspectionResult {
                context_id: req.context_id,
                finding: "within spec".to_owned(),
            };
            let reply = Reply::new().ttl(Duration::from_secs(120));
            replies
                .reply_private(&ctx, result.to_value()?, reply)
                .await?;
            Ok(())
        }
    });

    // Consumer — `call_private` where the public path has `call`. It is given
    // the peer's public firehose and the channel's, or their addresses with
    // `call_private_url`:
    let call = Call::reply(InspectionResult::NSID);
    let reply = agent
        .call_private(
            &tool_did,
            request.to_value()?,
            tool_firehose,
            channel,
            call,
            PrivateCall::new(my_coords),
        )
        .await?;
    // docs: end

    let result = InspectionResult::from_value(&reply.record)?;
    assert_eq!(result.context_id, request.context_id);
    assert_eq!(result.finding, "within spec");
    // the reply is in a channel of its own, not in the service's public repo
    let channel_did = channel_of(app.server()).expect("a channel");
    assert_eq!(reply.issuer_did, channel_did);
    let own = app.server().primary();
    assert_eq!(
        own.repo().await.record_count(Some(InspectionResult::NSID)),
        0
    );
    // what the public repo says is where the channel is, and nothing more
    assert_eq!(
        own.repo().await.record_count(Some(ATTESTATION_COLLECTION)),
        1
    );
    // each end has the other's interface key as its one peer
    let peers = |interface: &Arc<MemoryWireGuard>| -> Vec<String> {
        interface.peers().unwrap().into_keys().collect()
    };
    assert_eq!(peers(&tool_interface), [ASKER]);
    assert_eq!(peers(&agent_interface), [HOST]);
    // the asker's tunnel address reads the channel, and no other does
    assert_eq!(read(app.server(), &channel_did, ASKER).await, 200);
    assert_eq!(read(app.server(), &channel_did, HOST).await, 404);

    agent.close().await;
    app.close().await;
    Ok(())
}
