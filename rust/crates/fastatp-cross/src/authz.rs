//! The capability commands: a grant signed in one language opens the
//! other's door, and its revocation closes it.
//!
//! - `authz grant <out_dir> <subject_did> <wg_public_key>` has a Rust peer
//!   grant the subject, writes its repo as `granted.car`, revokes the
//!   grant, writes the repo again as `revoked.car`, and prints the peer's
//!   DID and the overlay address the key derives.
//! - `authz door <repo.car> <did> <remote_address>` verifies a repo's CAR,
//!   hosts it gated behind the tunnel doorman, and prints the status a
//!   read from `remote_address` is answered with and who the doorman took
//!   the caller for.
//! - `authz walk <pen> <root> [<did>=<repo.car> ...]` verifies each repo's
//!   CAR against its did:key, walks the delegations in them from `root`
//!   down to `pen`, and prints the chain as JSON (`issuer`, `rkey`,
//!   `subject` for each link), or `null` when there is none.

use fastatp::authz::{overlay_address, walk_delegation_chain, Grant, MemoryWireGuard, Reconciler};
use fastatp::crypto::{decode_ecdsa_did_key, Signer, SIGNING_ALGORITHM};
use fastatp::repo::{Import, Repo};
use fastatp::resolver::KeyResolver;
use fastatp::server::{Hosting, PeerServer, Request, GET_REPO_PATH};
use fastatp::storage::Storage;

async fn fresh() -> Result<Repo, String> {
    let signer = Signer::generate(SIGNING_ALGORITHM);
    Repo::create(signer.did_key(), signer, Storage::memory_with_blobs())
        .await
        .map_err(|e| e.to_string())
}

/// A verified copy of the repo of `did`, as a host holds it.
async fn verified(did: &str, car: &str) -> Result<Repo, String> {
    let data = std::fs::read(car).map_err(|e| e.to_string())?;
    let key = decode_ecdsa_did_key(did).map_err(|e| e.to_string())?;
    let held = Signer::generate(SIGNING_ALGORITHM);
    let mut hosted = Repo::create(did, held, Storage::memory_with_blobs())
        .await
        .map_err(|e| e.to_string())?;
    let import = Import {
        verify_key: Some(&key.into()),
        ..Import::default()
    };
    hosted
        .import_car(&data, import)
        .await
        .map_err(|e| format!("refused: {e}"))?;
    Ok(hosted)
}

fn now_micros() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |since| since.as_micros() as i64)
}

pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [walk, pen, root, repos @ ..] if walk == "walk" => pollster::block_on(async {
            let mut held = Vec::new();
            for named in repos {
                let (did, car) = named.split_once('=').ok_or("a repo is <did>=<repo.car>")?;
                held.push(verified(did, car).await?);
            }
            let chain = walk_delegation_chain(pen, root, &held, now_micros()).await;
            let links = chain.map(|chain| {
                let link = |link: &fastatp::authz::ChainLink| {
                    serde_json::json!({
                        "issuer": link.issuer,
                        "rkey": link.rkey,
                        "subject": link.delegation.subject,
                    })
                };
                chain.iter().map(link).collect::<Vec<_>>()
            });
            println!("{}", serde_json::json!(links));
            Ok(())
        }),
        [grant, out, subject, key] if grant == "grant" => pollster::block_on(async {
            std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
            let server = PeerServer::new(fresh().await?);
            let handle = server.primary();
            let reconciler = Reconciler::new(handle.clone(), MemoryWireGuard::new(), KeyResolver);
            let export = |name: &'static str| {
                let handle = handle.clone();
                let path = std::path::Path::new(out).join(name);
                async move {
                    let car = handle
                        .repo()
                        .await
                        .export_car()
                        .map_err(|e| e.to_string())?;
                    std::fs::write(path, car).map_err(|e| e.to_string())
                }
            };
            reconciler
                .grant(subject, Grant::by_key(key.as_str()))
                .await
                .map_err(|e| e.to_string())?;
            export("granted.car").await?;
            reconciler
                .revoke(subject, "revoked")
                .await
                .map_err(|e| e.to_string())?;
            export("revoked.car").await?;
            let address = overlay_address(key).map_err(|e| e.to_string())?;
            let did = handle.repo().await.did().to_owned();
            println!(
                "{}",
                serde_json::json!({"did": did, "address": address.to_string()})
            );
            Ok(())
        }),
        [door, car, did, remote] if door == "door" => pollster::block_on(async {
            // a host holds the owner's repo, verified, and never signs it
            let hosted = verified(did, car).await?;

            let server = PeerServer::builder(fresh().await?).tunnel_callers().build();
            server
                .register(hosted, Hosting::gated())
                .await
                .map_err(|e| e.to_string())?;
            let remote = remote.parse().map_err(|_| "not an address")?;
            let read = Request::get(GET_REPO_PATH)
                .with_query("did", did)
                .with_remote(remote)
                .with_pq_tunnel(true);
            let caller = server.tunnel_caller(&read).await;
            let status = server.handle(read).await.status;
            let caller = caller.map(|caller| caller.did().to_owned());
            println!(
                "{}",
                serde_json::json!({"status": status, "caller": caller})
            );
            Ok(())
        }),
        _ => Err("authz grant <out_dir> <subject_did> <wg_public_key> | \
                  authz door <repo.car> <did> <remote_address> | \
                  authz walk <pen> <root> [<did>=<repo.car> ...]"
            .into()),
    }
}
