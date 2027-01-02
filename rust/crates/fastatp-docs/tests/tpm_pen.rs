//! docs/HOSTED-PEERS.md, "A pen in this machine's TPM".

use fastatp::tpm::TpmError;

async fn shown() -> Result<String, Box<dyn std::error::Error>> {
    // docs: begin
    use fastatp::crypto::Signer;
    use fastatp::identity::Identity;
    use fastatp::tpm::TpmKey;

    let pen = Signer::hardware(TpmKey::kept_in("pen.tpm")?);
    let me = Identity::builder()
        .state_dir("state")
        .signer(pen)
        .bootstrap()
        .await?;
    // docs: end
    Ok(me.did().to_string())
}

#[tokio::test]
async fn the_pen_is_in_the_tpm_where_there_is_one() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_current_dir(home.path()).unwrap();
    match shown().await {
        Ok(did) => assert!(did.starts_with("did:key:zDn"), "{did}"), // P-256
        // most machines that run this have no TPM: the crate's own tests
        // (`tests/tpm.rs`) bring one
        Err(error) => match error.downcast_ref::<TpmError>() {
            Some(TpmError::NoTpm { .. } | TpmError::NotAllowed { .. }) => println!("{error}"),
            _ => panic!("{error}"),
        },
    }
}
