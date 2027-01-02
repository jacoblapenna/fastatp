//! The one way this crate builds an HTTP client.
//!
//! `reqwest` checks `https` certificates against the machine's certificate
//! store, and refuses to build a client at all when that store is missing
//! or empty (a slim container image without `ca-certificates`). Peers that
//! read each other over plain `http`, inside a tunnel, never check a
//! certificate, so a missing store is no reason for them to fail. A client
//! built here falls back to one with no certificates to trust: it reaches
//! `http` addresses as before, and refuses an `https` one with an error
//! that names what is missing and how to add it.

use std::error::Error;

use reqwest::ClientBuilder;

/// What an `https` address is refused with when the machine has no
/// certificate store.
pub(crate) const NO_STORE: &str = "this machine has no certificate store, so an https \
     certificate cannot be checked: install one (the ca-certificates package \
     on Debian or Ubuntu, or point SSL_CERT_FILE at a PEM bundle), or reach \
     the peer over plain http inside a tunnel";

/// What `error` says with what caused it after it. `reqwest` and `hyper`
/// say only what they were doing ("error sending request") and keep the
/// reason, a refused connection or a bad certificate, in `source()`. A
/// cause the text already holds is not said twice.
pub(crate) fn why(error: &dyn Error) -> String {
    let mut said = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let reason = error.to_string();
        if !said.contains(&reason) {
            said.push_str(": ");
            said.push_str(&reason);
        }
        cause = error.source();
    }
    said
}

/// A `reqwest` client that knows whether it can check certificates.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    inner: reqwest::Client,
    /// Whether the machine's certificate store was loaded.
    store: bool,
}

impl Client {
    /// Build a client from what `configure` sets on a fresh builder. When
    /// the machine's certificate store cannot be loaded, the client trusts
    /// no certificates and reaches only `http` addresses.
    pub(crate) fn build(
        configure: impl Fn(ClientBuilder) -> ClientBuilder,
    ) -> Result<Self, String> {
        match configure(reqwest::Client::builder()).build() {
            Ok(inner) => Ok(Client { inner, store: true }),
            Err(with_store) => {
                let inner = configure(reqwest::Client::builder())
                    .tls_certs_only(Vec::new())
                    .build()
                    // the store was not the reason: report the first error
                    .map_err(|_| why(&with_store))?;
                let why = why(&with_store);
                log::debug!("no certificate store ({why}); only http addresses work");
                Ok(Client {
                    inner,
                    store: false,
                })
            }
        }
    }

    /// The client to reach `url` with, or why it cannot be reached: an
    /// `https` address on a machine with no certificate store.
    pub(crate) fn to(&self, url: &str) -> Result<&reqwest::Client, String> {
        // read as reqwest will read it, which forgives leading spaces and
        // stray tabs; an address it cannot read fails when it is sent
        let https = reqwest::Url::parse(url).is_ok_and(|url| url.scheme() == "https");
        if https && !self.store {
            return Err(NO_STORE.to_owned());
        }
        Ok(&self.inner)
    }
}
