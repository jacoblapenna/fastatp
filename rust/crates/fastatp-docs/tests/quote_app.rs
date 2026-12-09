//! docs/PEERAPP.md, "The PeerApp API to build": a handler answers a quote
//! request.

mod common;

use std::time::Duration;

use common::Local;
use fastatp::app::Call;
use fastatp::authz::MemoryWireGuard;
use fastatp::resolver::KeyResolver;

/// The developer's own pricing.
fn quote(pair: &str) -> String {
    if pair == "EURUSD" { "1.0842" } else { "0" }.to_owned()
}

#[tokio::test]
async fn a_quote_request_is_answered_with_a_quote() -> Result<(), Box<dyn std::error::Error>> {
    let server = common::server().await;
    let (resolver, interface) = (KeyResolver, MemoryWireGuard::new());

    // docs: begin
    use fastatp::app::{Envelope, PeerApp};
    use fastatp::lexicon::Lexicon;
    use fastatp::tid::generate_tid;

    // The developer defines their OWN records (their namespace, not ours):
    #[derive(Lexicon)]
    #[lexicon(nsid = "com.acme.fx.quoteRequest")]
    struct QuoteRequest {
        #[lexicon(format = "tid")]
        context_id: String,
        pair: String,
        notional: i64,
    }

    #[derive(Lexicon)]
    #[lexicon(nsid = "com.acme.fx.quote")]
    struct Quote {
        #[lexicon(format = "tid")]
        context_id: String,
        price: String,
    }

    // The framework we ship: one DID's PeerServer, a resolver, and the
    // WireGuard interface the app's reconciler works
    let app = PeerApp::builder(server, resolver)
        .wireguard(interface)
        .build();

    let quotes = app.clone();
    // dispatch by $type: any struct with #[derive(Lexicon)]
    app.on_record(move |req: QuoteRequest, _ctx: Envelope| {
        let quotes = quotes.clone();
        async move {
            // ctx: issuer_did, record_cid, received_at. The record is already
            // verified (commit signature, MST membership, rotation-key ban)
            // and read as a QuoteRequest. The handler just does work.
            let answer = Quote {
                context_id: req.context_id,
                price: quote(&req.pair),
            };
            let rkey = generate_tid();
            quotes.emit(Quote::NSID, &rkey, answer.to_value()?).await?;
            Ok(())
        }
    });
    // docs: end

    // a requester asks, and the quote comes back as a record in the app's repo
    let requester = PeerApp::new(common::server().await, KeyResolver);
    app.follow(&requester.did(), Local::of(requester.server()))
        .await?;
    let asked = QuoteRequest {
        context_id: generate_tid(),
        pair: "EURUSD".to_owned(),
        notional: 1_000_000,
    };
    assert_eq!(asked.notional, 1_000_000);
    let call = Call::reply(Quote::NSID).timeout(Duration::from_secs(10));
    let reply = requester
        .call(&app.did(), asked.to_value()?, Local::of(app.server()), call)
        .await?;

    let answer = Quote::from_value(&reply.record)?;
    assert_eq!(answer.context_id, asked.context_id);
    assert_eq!(answer.price, "1.0842");
    let held = app.server().primary();
    assert_eq!(held.repo().await.record_count(Some(Quote::NSID)), 1);

    requester.close().await;
    app.close().await;
    Ok(())
}
