//! docs/PEERAPP.md, "What is new from a peer you do not follow": ask a host
//! for the newest notes of a peer, and check that none was left out.

use std::error::Error;

use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::lexicon::Lexicon;
use fastatp::proof::{self, Expect, VerifiedNewest};
use fastatp::repo::Repo;
use fastatp::resolver::{Fetch, HttpFetch, KeyResolver};
use fastatp::server::{PeerServer, Serving};
use fastatp::storage::Storage;
use fastatp::tid::generate_tid;

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.assistant.note")]
struct Note {
    text: String,
}

// docs: begin
/// The newest 20 notes of `did`, asked of the host that serves it.
async fn whats_new(
    host: &str,
    did: &str,
    seen: Option<&str>,
) -> Result<VerifiedNewest, Box<dyn Error>> {
    let note = Note::NSID;
    let route = "com.fastatp.sync.getNewestRecords";
    let asked = did.replace('%', "%25"); // a did:web with a port has one in its name
    let url = format!("{host}/xrpc/{route}?did={asked}&collection={note}&limit=20");
    let answer = HttpFetch::new()?.get(&url).await?;
    if answer.status != 200 {
        return Err(format!("the host answered {}", answer.status).into());
    }
    // KeyResolver reads a did:key; use your app's resolver for other DIDs
    let expect = Expect::any().signer(did);
    let newest = proof::verify_newest(&answer.body, note, 20, None, &KeyResolver, expect).await?;
    if seen.is_some_and(|seen| newest.rev.as_str() < seen) {
        return Err("the host answered with an older copy than was seen before".into());
    }
    Ok(newest)
}
// docs: end

#[tokio::test]
async fn the_newest_notes_are_read_from_a_host() -> Result<(), Box<dyn Error>> {
    let pen = Signer::generate(SIGNING_ALGORITHM);
    let did = pen.did_key();
    let mut repo = Repo::create(&did, pen, Storage::memory()).await?;
    for n in 0..30 {
        let text = format!("note {n}");
        let note = Note { text }.to_value()?;
        repo.put_record(Note::NSID, &generate_tid(), note).await?;
    }
    let rev = repo.rev().to_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let host = format!("http://{}", listener.local_addr()?);
    let serving = Serving::on(listener, PeerServer::new(repo).router())?;

    let newest = whats_new(&host, &did, None).await?;
    assert_eq!((newest.records.len(), newest.more), (20, true));
    let last = newest.records[0].record.get("text");
    assert_eq!(last.and_then(|text| text.as_str()), Some("note 29"));
    assert_eq!(newest.rev, rev);
    // a rev from after anything this host has
    assert!(whats_new(&host, &did, Some(&generate_tid())).await.is_err());

    serving.stop().await;
    Ok(())
}
