//! A Rust peer on real sockets, on the `fastatp` crate alone: its DID
//! server behind axum, and its resolvers over reqwest.
//!
//!   serve-did <state_dir> <domain> <port> [wg_public_key wg_endpoint]
//!       Mint or load the did:web identity in `state_dir`, serve its
//!       documents and chain on 127.0.0.1:<port> with the shelf intake on,
//!       print one JSON line (`did`, `key`, `slug`) when listening, and
//!       serve until killed. With a WireGuard key, its document
//!       publishes the key.
//!   document
//!       Build the DID document the JSON on stdin asks for (`did`, `key`
//!       and any of `fragment`, `also_known_as`, `rotation_keys`,
//!       `next_rotation_key_hashes`, `pds_endpoint`, `wireguard` as
//!       `[key, endpoint|null]`, `services` as `[id, type, endpoint]`
//!       triples) and print it as JSON. An option it does not know, or
//!       one of the wrong shape, is refused.
//!   resolve <did> [strict]
//!       Resolve a did:key or did:web, its continuity twin checked; print
//!       the document as JSON. Exit 1 with the refusal otherwise.
//!   serve-peer <state_dir> <port> <backfill_window> [reader_did]
//!       Mint or load the did:key identity in `state_dir`, serve its repo's
//!       sync routes and firehose on 127.0.0.1:<port>, print one JSON line
//!       (`did`, `seq`, `rev`) when listening, then do what each line of
//!       stdin says and answer it with one JSON line (`seq`, `rev`). A
//!       line it cannot do ends the process with the reason on stderr.
//!       With a reader's DID, everybody who connects is taken for that
//!       reader, and the repo is private, let that reader in, and is read
//!       over the post-quantum tunnel only (ADR 0018):
//!         put <rkey> <text>    write a note
//!         delete <rkey>        delete one
//!         blob <text>          store a blob (also answers `cid`)

//!   follow <firehose_url> <did> <document.json|-> <until_rkey> [cursor|-] [max_frame|-] [pq-tunnel]
//!       Follow a firehose with a Rust mirror, over a WebSocket, until a
//!       note with that rkey is held. One JSON line when subscribed
//!       (`listening`), one per frame taken in (`seq`, `records`) or
//!       refused (`refused`), one per checkpoint adopted (`recovered`),
//!       and a last one with what the mirror holds (`done`, `rev`, `seq`,
//!       `entries`). The DID's document is read from the file, or from
//!       the DID itself when it is a did:key (`-`). `pq-tunnel` reads
//!       over the post-quantum tunnel.

//!   old-exchange <port> <x25519|both>
//!       Offer a host the key exchange of before the post-quantum tunnel,
//!       alone or beside the new one, and print what was `agreed` or how
//!       it `refused`.

//!   app <state_dir> <port> <peer_did> <peer_firehose_url>
//!       A Rust `PeerApp`: mint or load the did:key identity in
//!       `state_dir`, serve its repo on 127.0.0.1:<port>, print one JSON
//!       line (`did`), follow the peer and print another (`following`).
//!       It thanks the peer for every note (`noted`) and says when the
//!       peer thanks it (`thanked`). It answers an ask with thanks that
//!       carry the ask's context, and takes pushed proofs. Each line of
//!       stdin is one of:
//!         put <rkey> <text>         write a note
//!         call <context>            ask the peer, wait for the record
//!                                   that answers, and say so (`answered`)
//!         push <url> <rkey> <text>  as a new did:key that hosts nothing,
//!                                   sign a note and push its proof to
//!                                   the app at the URL (`pushed`)

use std::sync::Arc;
use std::time::Duration;

use fastatp::app::{push_proof, Call, PeerApp};
use fastatp::authz::{WireGuardPeer, CAPABILITY_COLLECTION};
use fastatp::crypto::{decode_multikey, Signer, SIGNING_ALGORITHM};
use fastatp::dagcbor::Value;
use fastatp::did::{DocumentBuilder, Service};
use fastatp::identity::Identity;
use fastatp::json;
use fastatp::mirror::{MirrorError, RepoMirror};
use fastatp::policy::Next;
use fastatp::repo::Repo;
use fastatp::resolver::{ContinuityResolver, HttpFetch, KeyResolver, Resolver, WebResolver};
use fastatp::server::{
    CallerResolver, DidServer, Documents, PeerServer, RepoHandle, Request, ResolvedCaller, Serving,
};
use fastatp::source::{FrameSource, SourceError, WebSocketSource};
use fastatp::storage::Storage;
use fastatp::BoxFuture;
use fastatp_core::sync::FrameError;
use tokio::io::{AsyncBufReadExt, BufReader};

const NOTE: &str = "com.example.crossSyncNote";

fn list_of_lists(services: Option<&serde_json::Value>) -> Result<Vec<Vec<String>>, String> {
    let shape = "services must be a list of [id, type, endpoint]";
    let Some(services) = services else {
        return Ok(Vec::new());
    };
    let services = services.as_array().ok_or(shape)?;
    let read = services.iter().map(|service| {
        let parts = service.as_array()?.iter();
        parts.map(|part| part.as_str().map(str::to_owned)).collect()
    });
    let read: Option<Vec<Vec<String>>> = read.collect();
    read.ok_or(shape.into())
}

/// Build the document stdin asks for, on the `fastatp` crate alone.
pub fn document(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("document (the options are JSON on stdin)".into());
    }
    let asked: serde_json::Map<String, serde_json::Value> =
        serde_json::from_reader(std::io::stdin()).map_err(|e| e.to_string())?;
    const KNOWN: [&str; 9] = [
        "did",
        "key",
        "fragment",
        "also_known_as",
        "rotation_keys",
        "next_rotation_key_hashes",
        "pds_endpoint",
        "wireguard",
        "services",
    ];
    if let Some(unknown) = asked.keys().find(|name| !KNOWN.contains(&name.as_str())) {
        return Err(format!("{unknown} is not an option"));
    }
    // an option is absent, or it is of the shape asked for
    let text = |name: &str| match asked.get(name) {
        None => Ok(None),
        Some(serde_json::Value::String(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(format!("{name} must be a string")),
    };
    let strings = |name: &str, items: &[serde_json::Value]| {
        let texts = items.iter().map(|item| item.as_str().map(str::to_owned));
        let texts: Option<Vec<String>> = texts.collect();
        texts.ok_or(format!("{name} must be a list of strings"))
    };
    let list = |name: &str| match asked.get(name) {
        None => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => strings(name, items),
        Some(_) => Err(format!("{name} must be a list of strings")),
    };
    let key = decode_multikey(text("key")?.ok_or("key is required")?).map_err(|e| e.to_string())?;
    let mut builder = DocumentBuilder::new(text("did")?.ok_or("did is required")?, &key)
        .also_known_as(list("also_known_as")?)
        .rotation_keys(list("rotation_keys")?)
        .next_rotation_key_hashes(list("next_rotation_key_hashes")?);
    if let Some(fragment) = text("fragment")? {
        builder = builder.fragment(fragment);
    }
    if let Some(endpoint) = text("pds_endpoint")? {
        builder = builder.pds_endpoint(endpoint);
    }
    if let Some(wireguard) = asked.get("wireguard") {
        let shape = "wireguard must be [key, endpoint or null]";
        let peer = match wireguard.as_array().map(Vec::as_slice) {
            Some([serde_json::Value::String(key), endpoint]) => {
                let peer = WireGuardPeer::new(key.as_str()).map_err(|e| e.to_string())?;
                match endpoint {
                    serde_json::Value::Null => peer,
                    serde_json::Value::String(endpoint) => peer.at(endpoint.as_str()),
                    _ => return Err(shape.into()),
                }
            }
            _ => return Err(shape.into()),
        };
        builder = builder.service(peer.service().map_err(|e| e.to_string())?);
    }
    for service in list_of_lists(asked.get("services"))? {
        let [id, kind, endpoint] = service.as_slice() else {
            return Err("a service must be [id, type, endpoint]".into());
        };
        builder = builder.service(Service::new(id.as_str(), kind.as_str(), endpoint.as_str()));
    }
    let document = builder.build().map_err(|e| e.to_string())?;
    println!("{}", json::from_value(&document));
    Ok(())
}

pub(crate) fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

pub fn serve_did(args: &[String]) -> Result<(), String> {
    let (state, domain, port, wireguard) = match args {
        [state, domain, port] => (state, domain, port, None),
        [state, domain, port, key, endpoint] => (state, domain, port, Some((key, endpoint))),
        _ => {
            return Err("serve-did <state_dir> <domain> <port> [wg_public_key wg_endpoint]".into())
        }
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
        if let Some((key, endpoint)) = wireguard {
            let peer = WireGuardPeer::new(key.as_str())
                .map_err(|e| e.to_string())?
                .at(endpoint.as_str());
            let document = identity
                .document_builder()
                .map_err(|e| e.to_string())?
                .service(peer.service().map_err(|e| e.to_string())?)
                .build()
                .map_err(|e| e.to_string())?;
            documents.put_document("", document);
        }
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
                "key": identity.signer().multikey(),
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

/// A resolver that knows one document, read once: the test that drives
/// this rotates no key.
struct OneDocument(Option<Value>);

impl Resolver for OneDocument {
    fn resolve<'a>(
        &'a self,
        did: &'a str,
    ) -> fastatp::BoxFuture<'a, Result<Value, fastatp::resolver::ResolveError>> {
        Box::pin(async move {
            self.0
                .clone()
                .ok_or_else(|| fastatp::resolver::ResolveError::NoResolver(did.to_owned()))
        })
    }
}

/// Fetch the producer's repo and adopt it, saying so.
async fn recover(
    source: &mut WebSocketSource,
    mirror: &mut RepoMirror,
    did: &str,
) -> Result<(), String> {
    let fetched = source.checkpoint(did).await.map_err(|e| e.to_string())?;
    let fetched = fetched.ok_or("this firehose has no checkpoint to fetch")?;
    mirror
        .load_checkpoint(&fetched.car)
        .await
        .map_err(|e| e.to_string())?;
    // verified, so resume after it: a reconnect must not replay what the
    // checkpoint already holds
    if let Some(seq) = fetched.seq {
        mirror.resume_from(seq);
        source.advance(seq);
    }
    println!(
        "{}",
        serde_json::json!({"recovered": mirror.rev(), "seq": fetched.seq})
    );
    Ok(())
}

pub fn follow(args: &[String]) -> Result<(), String> {
    let usage = "follow <firehose_url> <did> <document.json|-> <until_rkey> [cursor|-] [max_frame|-] [pq-tunnel]";
    let [url, did, document, until, rest @ ..] = args else {
        return Err(usage.into());
    };
    let number = |text: &String| text.parse::<i64>().map_err(|_| usage.to_owned());
    let (cursor, max_frame, pq_tunnel) = match rest {
        [] => (None, None, false),
        [cursor] => (Some(cursor), None, false),
        [cursor, max_frame] => (Some(cursor), Some(max_frame), false),
        [cursor, max_frame, pq] if pq == "pq-tunnel" => (Some(cursor), Some(max_frame), true),
        _ => return Err(usage.into()),
    };
    let max_frame = match max_frame {
        Some(bytes) if bytes != "-" => Some(bytes.parse::<usize>().map_err(|_| usage.to_owned())?),
        _ => None,
    };
    let cursor = match cursor {
        Some(cursor) if cursor != "-" => Some(number(cursor)?),
        _ => None,
    };
    let document = match document.as_str() {
        "-" if !did.starts_with("did:key:") => {
            return Err("only a did:key needs no document".into());
        }
        "-" => None,
        path => {
            let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            let parsed = serde_json::from_str(&raw).map_err(|e| format!("not JSON: {e}"))?;
            Some(json::to_value(&parsed).map_err(|e| e.to_string())?)
        }
    };
    let wanted = format!("{NOTE}/{until}");
    runtime()?.block_on(async {
        let mut mirror = RepoMirror::new(did.as_str(), OneDocument(document));
        let mut source = WebSocketSource::new(url.as_str())
            .recv_timeout(Some(std::time::Duration::from_secs(20)))
            .max_backoff(std::time::Duration::from_secs(1))
            .pq_tunnel(pq_tunnel);
        if let Some(cursor) = cursor {
            source = source.start_cursor(cursor);
        }
        if let Some(bytes) = max_frame {
            source = source.max_frame(bytes);
        }
        source.open().await.map_err(|e| e.to_string())?;
        println!("{}", serde_json::json!({"listening": true}));

        while !mirror.entries().contains_key(&wanted) {
            let frame = match source.next().await {
                Ok(Some(frame)) => frame,
                Ok(None) => return Err("the producer ended the stream".to_owned()),
                Err(SourceError::FrameTooLarge { .. }) => {
                    println!("{}", serde_json::json!({"refused": "too-large"}));
                    recover(&mut source, &mut mirror, did).await?;
                    continue;
                }
                Err(error) => return Err(error.to_string()),
            };
            match mirror.handle_frame(&frame).await {
                Ok(records) => {
                    let paths: Vec<&str> = records.iter().map(|new| new.path.as_str()).collect();
                    println!(
                        "{}",
                        serde_json::json!({"seq": mirror.seq(), "records": paths})
                    );
                    if mirror.resync_target().is_some() {
                        recover(&mut source, &mut mirror, did).await?;
                    }
                }
                Err(refused) => {
                    let kind = refused.refusal();
                    println!(
                        "{}",
                        serde_json::json!({"refused": kind.name(), "why": refused.to_string()})
                    );
                    // the producer's own error frame, like a gap, means
                    // the stream cannot be followed from what is held
                    let told = matches!(refused, MirrorError::Frame(FrameError::ErrorFrame { .. }));
                    if told || kind.default_next() == Next::Recover {
                        recover(&mut source, &mut mirror, did).await?;
                    }
                }
            }
            if let Some(seq) = mirror.seq() {
                source.advance(seq);
            }
        }
        source.close().await;
        let entries: Vec<&String> = mirror.entries().keys().collect();
        println!(
            "{}",
            serde_json::json!({
                "done": true, "rev": mirror.rev(), "seq": mirror.seq(), "entries": entries,
            })
        );
        Ok(())
    })
}

const THANKS: &str = "com.example.crossSyncThanks";
const ASK: &str = "com.example.crossSyncAsk";

pub fn app(args: &[String]) -> Result<(), String> {
    let [state, port, peer_did, peer_firehose] = args else {
        return Err("app <state_dir> <port> <peer_did> <peer_firehose_url>".into());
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
        let app = PeerApp::new(PeerServer::new(repo), KeyResolver);

        // every note the peer signs is answered with a record of our own
        let replies = app.clone();
        app.on(NOTE, move |mail| {
            let replies = replies.clone();
            async move {
                let thanks = Value::map(vec![
                    ("$type", Value::from(THANKS)),
                    ("to", Value::from(mail.issuer_did.as_str())),
                    ("context_id", Value::from(mail.rkey.as_str())),
                ]);
                replies.emit(THANKS, &mail.rkey, thanks).await?;
                println!(
                    "{}",
                    serde_json::json!({"noted": mail.rkey, "from": mail.issuer_did})
                );
                Ok(())
            }
        });
        // an ask is answered with thanks that carry its context
        let replies = app.clone();
        app.on(ASK, move |mail| {
            let replies = replies.clone();
            async move {
                let context = mail.context_id().unwrap_or_default().to_owned();
                let thanks = Value::map(vec![
                    ("$type", Value::from(THANKS)),
                    ("to", Value::from(mail.issuer_did.as_str())),
                    ("context_id", Value::from(context.as_str())),
                ]);
                replies.emit(THANKS, &mail.rkey, thanks).await?;
                Ok(())
            }
        });
        // a proof pushed here goes to the same handlers
        app.enable_push_intake();
        app.on(THANKS, |mail| async move {
            println!(
                "{}",
                serde_json::json!({
                    "thanked": mail.context_id(), "by": mail.issuer_did,
                    "cid": mail.record_cid.to_string(),
                })
            );
            Ok(())
        });

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| e.to_string())?;
        let router = app.router();
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, router).await {
                eprintln!("the server stopped: {error}");
            }
        });
        println!("{}", serde_json::json!({"did": identity.did()}));

        app.follow_url(peer_did, peer_firehose.as_str())
            .await
            .map_err(|e| e.to_string())?;
        println!("{}", serde_json::json!({"following": peer_did}));

        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
            match line.split(' ').collect::<Vec<_>>().as_slice() {
                ["put", rkey, text @ ..] => {
                    let note = Value::map(vec![
                        ("$type", Value::from(NOTE)),
                        ("text", Value::from(text.join(" ").as_str())),
                    ]);
                    app.emit(NOTE, rkey, note)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                // ask the peer and wait for the record that answers
                ["call", context] => {
                    let ask = Value::map(vec![
                        ("$type", Value::from(ASK)),
                        ("context_id", Value::from(*context)),
                    ]);
                    let call = Call::reply(THANKS).timeout(Duration::from_secs(30));
                    let reply = app
                        .call_url(peer_did, ask, peer_firehose.as_str(), call)
                        .await
                        .map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        serde_json::json!({
                            "answered": reply.context_id(), "by": reply.issuer_did,
                        })
                    );
                }
                // a peer that hosts nothing signs one note and pushes its
                // proof to the app at the URL
                ["push", url, rkey, text @ ..] => {
                    let pen = Signer::generate(SIGNING_ALGORITHM);
                    let mut poster = Repo::create(pen.did_key(), pen, Storage::memory())
                        .await
                        .map_err(|e| e.to_string())?;
                    let note = Value::map(vec![
                        ("$type", Value::from(NOTE)),
                        ("text", Value::from(text.join(" ").as_str())),
                    ]);
                    poster
                        .put_record(NOTE, rkey, note)
                        .await
                        .map_err(|e| e.to_string())?;
                    let proof = poster.prove(NOTE, rkey).map_err(|e| e.to_string())?;
                    push_proof(url, &proof).await.map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        serde_json::json!({"pushed": rkey, "as": poster.did()})
                    );
                }
                _ => return Err(format!("unknown command: {line}")),
            }
        }
        app.close().await;
        Ok(())
    })
}

/// Names everybody who connects as one reader, as a tunnel would name its
/// one other end.
struct TakenFor(String);

impl CallerResolver for TakenFor {
    fn resolve<'a>(&'a self, _: &'a Request) -> BoxFuture<'a, Option<ResolvedCaller>> {
        Box::pin(async { Some(ResolvedCaller::unscoped(self.0.as_str())) })
    }
}

/// Offer the host at `port` the exchange of before, X25519 alone, and say
/// how it answers.
pub fn old_exchange(args: &[String]) -> Result<(), String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    #[derive(Debug)]
    struct AnyKey;
    impl ServerCertVerifier for AnyKey {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    let [port, group] = args else {
        return Err("old-exchange <port> <x25519|both>".into());
    };
    let port: u16 = port.parse().map_err(|_| "port must be a number")?;
    let (old, new) = (
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::X25519MLKEM768,
    );
    let kx_groups = match group.as_str() {
        "x25519" => vec![old],
        "both" => vec![old, new],
        _ => return Err("old-exchange <port> <x25519|both>".into()),
    };
    let provider = rustls::crypto::CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    };
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyKey))
        .with_no_client_auth();
    let nobody = ServerName::from(std::net::IpAddr::from([127, 0, 0, 1]));
    let mut tls =
        rustls::ClientConnection::new(Arc::new(config), nobody).map_err(|e| e.to_string())?;
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let said = match tls.complete_io(&mut tcp) {
        Ok(_) => {
            let agreed = tls.negotiated_key_exchange_group();
            serde_json::json!({"agreed": agreed.map(|group| format!("{:?}", group.name()))})
        }
        Err(error) => serde_json::json!({"refused": error.to_string()}),
    };
    println!("{said}");
    Ok(())
}

pub fn serve_peer(args: &[String]) -> Result<(), String> {
    let (state, port, window, reader) = match args {
        [state, port, window] => (state, port, window, None),
        [state, port, window, reader] => (state, port, window, Some(reader)),
        _ => return Err("serve-peer <state_dir> <port> <backfill_window> [reader_did]".into()),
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
            Some(identity.signer().clone()),
            identity.storage().clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let mut server = PeerServer::builder(repo).backfill_window(window);
        if let Some(reader) = reader {
            server = server
                .gated()
                .pq_tunnel(true)
                .caller_resolver(TakenFor(reader.clone()));
        }
        let server = server.build();
        server.announce().await.map_err(|e| e.to_string())?;
        let primary = server.primary();
        if let Some(reader) = reader {
            let capability = Value::map(vec![
                ("$type", Value::from(CAPABILITY_COLLECTION)),
                ("subject", Value::from(reader.as_str())),
            ]);
            primary
                .put_record(CAPABILITY_COLLECTION, "reader", capability)
                .await
                .map_err(|e| e.to_string())?;
        }

        let serving = Serving::start(server.router(), ("127.0.0.1", port))
            .await
            .map_err(|e| e.to_string())?;
        let mut said = stood(&primary).await;
        said["did"] = identity.did().into();
        println!("{said}");
        tokio::spawn(async move {
            if let Err(error) = serving.wait().await {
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
