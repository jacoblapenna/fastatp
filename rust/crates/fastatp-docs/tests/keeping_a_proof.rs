//! docs/KEEPING-PROOFS.md: a proof kept with the DID document it was checked
//! under still checks after its author's key is replaced, and without that
//! document it does not.

use fastatp::crypto::{
    encode_did_key, AnyPrivateKey, Signer, ROTATION_ALGORITHM, SIGNING_ALGORITHM,
};
use fastatp::dagcbor::Value;
use fastatp::identity::Identity;
use fastatp::proof::{self, Expect, VerifiedRecord, VerifyError};
use fastatp::resolver::{ResolveError, Resolver};
use fastatp::BoxFuture;

const NOTE: &str = "com.example.note";

// docs: begin
struct Kept {
    signer: String,
    proof: Vec<u8>,
    document: Value, // plain data: store it wherever the proof goes
}

/// A resolver that knows the saved document and asks no one.
impl Resolver for Kept {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            if did == self.signer {
                Ok(self.document.clone())
            } else {
                Err(ResolveError::NoResolver(did.to_owned()))
            }
        })
    }
}

impl Kept {
    /// Check the proof under the saved document, asking no one.
    async fn check(&self) -> Result<VerifiedRecord, VerifyError> {
        proof::verify(&self.proof, self, Expect::any().signer(&self.signer)).await
    }
}

/// When a record arrives: resolve its author, check it, and keep both.
async fn keep(
    proof: Vec<u8>,
    signer: &str,
    resolver: &dyn Resolver,
) -> Result<Kept, Box<dyn std::error::Error>> {
    let document = resolver.resolve(signer).await?;
    let signer = signer.to_owned();
    let kept = Kept {
        signer,
        proof,
        document,
    };
    kept.check().await?; // an error unless the record is good now
    Ok(kept)
}
// docs: end

/// What alice's domain serves at this moment.
struct Now(String, Value);

impl Now {
    fn of(alice: &Identity) -> Now {
        Now(alice.did().to_owned(), alice.pretty_document().unwrap())
    }
}

impl Resolver for Now {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        assert_eq!(did, self.0);
        Box::pin(async move { Ok(self.1.clone()) })
    }
}

#[tokio::test]
async fn a_kept_proof_outlives_the_key_that_signed_it() -> Result<(), Box<dyn std::error::Error>> {
    let state = tempfile::tempdir()?;
    let mut alice = Identity::builder()
        .domain("alice.example")
        .state_dir(state.path())
        .bootstrap()
        .await?;
    let note = Value::map(vec![("text", Value::from("hello"))]);
    alice.repo_mut().put_record(NOTE, "first", note).await?;
    let kept = keep(
        alice.repo().prove(NOTE, "first")?,
        alice.did(),
        &Now::of(&alice),
    )
    .await?;

    let cold = alice.take_rotation_private_key().unwrap();
    let next = encode_did_key(&AnyPrivateKey::generate(ROTATION_ALGORITHM).public_key());
    let pen = Signer::generate(SIGNING_ALGORITHM);
    alice.rotate(pen, &cold, &[next]).await?;

    // the saved proof is refused under the document served now
    let now = Now::of(&alice);
    let expect = Expect::any().signer(alice.did());
    assert!(proof::verify(&kept.proof, &now, expect).await.is_err());
    assert!(keep(kept.proof.clone(), alice.did(), &now).await.is_err());

    // and good under the one kept with it
    assert_eq!(kept.check().await?.rkey, "first");

    // the record is still in the repo, so a new proof of it checks now
    let fresh = alice.repo().prove(NOTE, "first")?;
    assert_eq!(proof::verify(&fresh, &now, expect).await?.rkey, "first");
    Ok(())
}
