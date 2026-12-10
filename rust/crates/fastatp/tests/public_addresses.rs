//! A client told to reach only public addresses does not fetch from a host
//! that is, or whose name points at, an address inside the network. The
//! server here listens on loopback, which is exactly such an address.

#![cfg(feature = "http")]

use fastatp::resolver::{Fetch, FetchError, HttpFetch, Resolver, WebResolver};

/// Serve one page on loopback and answer the port it is on.
async fn loopback_server() -> u16 {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = axum::Router::new().fallback(|| async { "inside" });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

#[tokio::test]
async fn by_default_a_name_that_points_at_loopback_is_fetched() {
    let port = loopback_server().await;
    let fetch = HttpFetch::new().unwrap();
    for host in ["localhost", "127.0.0.1"] {
        let answer = fetch.get(&format!("http://{host}:{port}/")).await.unwrap();
        assert_eq!(answer.body, b"inside", "{host}");
    }
}

#[tokio::test]
async fn public_only_refuses_a_name_that_points_at_loopback() {
    let port = loopback_server().await;
    let fetch = HttpFetch::new().unwrap().public_addresses_only().unwrap();
    let refused = fetch
        .get(&format!("http://localhost:{port}/"))
        .await
        .unwrap_err();
    match refused {
        FetchError::NotPublic { host, address } => {
            assert_eq!(host, "localhost");
            assert!(address.is_loopback());
        }
        other => panic!("expected NotPublic, got {other:?}"),
    }
}

#[tokio::test]
async fn public_only_refuses_a_host_written_as_an_inside_address() {
    let port = loopback_server().await;
    let fetch = HttpFetch::new().unwrap().public_addresses_only().unwrap();
    for host in [
        "127.0.0.1",
        "[::1]",
        "10.0.0.7",
        "192.168.1.1",
        "169.254.169.254",
        "[::ffff:127.0.0.1]",
        "[fd00::1]",
    ] {
        let refused = fetch
            .get(&format!("http://{host}:{port}/"))
            .await
            .unwrap_err();
        assert!(
            matches!(refused, FetchError::NotPublic { .. }),
            "{host}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn a_did_web_at_an_inside_address_does_not_resolve_through_it() {
    let port = loopback_server().await;
    let fetch = HttpFetch::new().unwrap().public_addresses_only().unwrap();
    let resolver = WebResolver::new(fetch);
    let refused = resolver
        .resolve(&format!("did:web:localhost%3A{port}"))
        .await
        .unwrap_err();
    assert!(refused.is_not_found(), "{refused:?}");
    assert!(
        refused.to_string().contains("not a public address"),
        "{refused}"
    );
}
