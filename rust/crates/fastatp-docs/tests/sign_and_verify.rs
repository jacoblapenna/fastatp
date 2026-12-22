//! README, "Quickstart": sign a record, hand over a proof, verify it.

// docs: begin
use fastatp::crypto::{Signer, SIGNING_ALGORITHM};
use fastatp::did::DocumentBuilder;
use fastatp::lexicon::Lexicon;
use fastatp::proof::{self, Expect};
use fastatp::repo::Repo;
use fastatp::resolver::{ResolveError, Resolver};
use fastatp::storage::Storage;
use fastatp::{dagcbor::Value, BoxFuture};

#[derive(Lexicon)]
#[lexicon(nsid = "com.example.telemetry.pressureReading")]
struct PressureReading {
    pressure_psi: i64,
    #[lexicon(format = "datetime")]
    timestamp: String,
}

/// A stand-in that knows one document, so this runs offline and checks no
/// chain. In production the verifier uses `resolver::default_resolver()`,
/// which resolves over HTTPS and checks continuity chains strictly.
struct OneDocument(String, Value);

impl Resolver for OneDocument {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            if did == self.0 {
                Ok(self.1.clone())
            } else {
                Err(ResolveError::NoResolver(did.to_owned()))
            }
        })
    }
}

async fn run() -> Result<i64, Box<dyn std::error::Error>> {
    let key = Signer::generate(SIGNING_ALGORITHM); // or a HardwareSigner: a TPM, an HSM
    let did = "did:web:example.com:device-1";
    let doc = DocumentBuilder::new(did, &key.public_key()).build()?;

    let mut repo = Repo::create(did, key, Storage::memory()).await?;
    let reading = PressureReading {
        pressure_psi: 1450,
        timestamp: "2026-12-09T12:00:00.000Z".to_owned(),
    };
    repo.put_record(PressureReading::NSID, "boot", reading.to_value()?)
        .await?;
    let proof = repo.prove(PressureReading::NSID, "boot")?; // bytes; ride any transport

    let resolver = OneDocument(did.to_owned(), doc);
    let verified = proof::verify(&proof, &resolver, Expect::any().signer(did)).await?;
    let record = PressureReading::from_value(&verified.record)?;
    Ok(record.pressure_psi) // 1450, proven to come from device-1's key
}
// docs: end

#[tokio::test]
async fn the_record_is_proven_to_come_from_the_device() {
    assert_eq!(run().await.unwrap(), 1450);
}
