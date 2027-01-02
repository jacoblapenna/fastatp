//! Sending a continuity chain to the shelf that serves it.

use std::time::Duration;

use fastatp_core::continuity::Chain;
use fastatp_core::shelf::SHELF_INTAKE_PATH;
use thiserror::Error;

/// Why a chain was not shelved.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ShelveError {
    /// The shelf read the chain and refused it. `name` is the refusal's
    /// name as the shelf gave it (`InvalidChain`, `WrongDomain`,
    /// `ChainRollback`, ...), and `status` its HTTP status.
    #[error("the shelf refused the chain ({status} {name}): {message}")]
    Refused {
        status: u16,
        name: String,
        message: String,
    },
    /// The chain did not reach a shelf: the address could not be reached,
    /// or what answered there is not a shelf's intake.
    #[error("the chain did not reach the shelf: {0}")]
    Failed(String),
    /// The identity has no chain to shelve (a `did:key` has none).
    #[error("this identity has no continuity chain to shelve")]
    NoChain,
}

/// The most of a shelf's answer that is read: a refusal is a few words.
const ANSWER_MAX: usize = 64 * 1024;

/// Send `chain` to the shelf at `shelf`, the origin of a
/// [`DidServer`](crate::server::DidServer) with its shelf intake on
/// (`https://fleet.example`): a POST to its
/// [`SHELF_INTAKE_PATH`](crate::server::SHELF_INTAKE_PATH).
///
/// The shelf verifies the chain itself and trusts nothing about the
/// sender, so this sends no credential. A rotation is shelved the same
/// way: send the longer chain. A shelf that already serves this chain, or
/// a longer one, says so: the same chain again is taken, a shorter one is
/// refused. No redirect is followed.
pub async fn shelve_chain(shelf: &str, chain: &Chain) -> Result<(), ShelveError> {
    let failed =
        |error: reqwest::Error| ShelveError::Failed(crate::http_client::why(&error.without_url()));
    let url = format!("{}{SHELF_INTAKE_PATH}", shelf.trim_end_matches('/'));
    let client = crate::http_client::Client::build(|builder| {
        builder
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
    })
    .map_err(ShelveError::Failed)?;
    let body = crate::json::from_value(&chain.to_value()).to_string();
    let answer = client
        .to(&url)
        .map_err(ShelveError::Failed)?
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(failed)?;
    let status = answer.status();
    if status == reqwest::StatusCode::CREATED {
        return Ok(());
    }
    // a shelf's refusal names itself, in a few words; anything else at
    // that address, another success included, is not a shelf's intake
    let mut answer = answer;
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(failed)? {
        if body.len() + chunk.len() > ANSWER_MAX {
            return Err(ShelveError::Failed(format!(
                "the host answered {} at length",
                status.as_u16()
            )));
        }
        body.extend_from_slice(&chunk);
    }
    let said: Option<serde_json::Value> = serde_json::from_slice(&body).ok();
    let field = |name: &str| {
        said.as_ref()
            .and_then(|body| body.get(name))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    match field("error").filter(|name| !name.is_empty() && !status.is_success()) {
        Some(name) => Err(ShelveError::Refused {
            status: status.as_u16(),
            name,
            message: field("message").unwrap_or_default(),
        }),
        None => Err(ShelveError::Failed(format!(
            "the host answered {}",
            status.as_u16()
        ))),
    }
}
