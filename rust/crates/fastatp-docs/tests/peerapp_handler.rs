//! README, "Dispatch, reply, admit": a handler answers a request with a
//! signed record.

mod common;

use std::time::Duration;

use common::Local;
use fastatp::app::Call;
use fastatp::lexicon::Lexicon;
use fastatp::resolver::KeyResolver;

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

#[tokio::test]
async fn a_request_is_answered_with_a_signed_record() -> Result<(), Box<dyn std::error::Error>> {
    let server = common::server().await;
    let resolver = KeyResolver;

    // docs: begin
    use fastatp::app::{Envelope, PeerApp};
    use fastatp::tid::generate_tid;

    // a PeerServer for this peer's DID, and a resolver for the DIDs it follows
    let app = PeerApp::new(server, resolver);

    // for the private lines at the end, give it this peer's WireGuard interface too:
    //     use fastatp::authz::WgTool;
    //     let app = PeerApp::builder(server, resolver).wireguard(WgTool::new("wg0")?).build();

    let replies = app.clone();
    // your lexicon, in your namespace: a struct with #[derive(Lexicon)]
    app.on_record(move |req: InspectionRequest, _ctx: Envelope| {
        let replies = replies.clone();
        async move {
            // work happens on your clock: there is no call waiting on the other side
            let result = InspectionResult {
                context_id: req.context_id,
                finding: "within spec".to_owned(),
            };
            // a durable signed reply
            let rkey = generate_tid();
            replies
                .emit(InspectionResult::NSID, &rkey, result.to_value()?)
                .await?;
            Ok(())
        }
    });

    // a private, one-shot reply on an ephemeral channel only the requester can read.
    // The channel is reached through the app's WireGuard interface, and an app
    // built without one refuses:
    //     replies.reply_private(&ctx, result.to_value()?, Reply::new()).await?;
    // consumer side, `call_private` where the public path has `call`, with the
    // requester's own WireGuard coordinates so the tool can admit it:
    //     let reply = agent
    //         .call_private(&tool_did, req, firehose, channel, call, PrivateCall::new(my_coords))
    //         .await?;
    // docs: end

    // a requester asks: its request is a record the tool reads off the
    // requester's firehose, and the answer is a record the requester reads
    // off the tool's
    let agent = PeerApp::new(common::server().await, KeyResolver);
    app.follow(&agent.did(), Local::of(agent.server())).await?;
    let request = InspectionRequest {
        context_id: generate_tid(),
        asset: "wellhead-7".to_owned(),
    };
    let call = Call::reply(InspectionResult::NSID).timeout(Duration::from_secs(10));
    let reply = agent
        .call(
            &app.did(),
            request.to_value()?,
            Local::of(app.server()),
            call,
        )
        .await?;

    assert_eq!(reply.issuer_did, app.did());
    let result = InspectionResult::from_value(&reply.record)?;
    assert_eq!(result.context_id, request.context_id);
    assert_eq!(result.finding, "within spec");
    // the reply is a record in the tool's own repo, signed by its key
    let held = app.server().primary();
    assert_eq!(
        held.repo().await.record_count(Some(InspectionResult::NSID)),
        1
    );

    agent.close().await;
    app.close().await;
    Ok(())
}
