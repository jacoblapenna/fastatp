//! Handles: from a human name such as `alice.com` to the DID it stands for,
//! checked both ways.
//!
//! A handle is a domain name. Its owner points it at a DID with a DNS TXT
//! record at `_atproto.<handle>` (`did=<did>`) or an HTTPS answer at
//! `https://<handle>/.well-known/atproto-did`, and the DID's own document
//! names it back as `at://<handle>` in `alsoKnownAs`. Either half alone
//! proves nothing: anyone can point a domain at a DID, and any document can
//! claim any name. [`HandleResolver::resolve`] answers a DID only when both
//! agree, and says which half failed otherwise.
//!
//! Nothing here names a server. The DNS TXT lookup is a [`TxtLookup`]; the
//! `http` feature brings [`SystemDns`], which asks whichever servers the
//! system is configured with. The HTTPS answer comes through the same
//! [`Fetch`] a DID resolver uses.
//!
//! To name a handle in your own document, see
//! [`DocumentBuilder::handle`](crate::did::DocumentBuilder::handle).
//!
//! ```
//! use fastatp::handle::{HandleResolver, TxtLookup};
//! use fastatp::resolver::{Fetch, FetchError, Resolver, ResolveError, Response};
//! use fastatp::dagcbor::Value;
//! use fastatp::BoxFuture;
//!
//! struct Dns;
//! impl TxtLookup for Dns {
//!     fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, FetchError>> {
//!         let records = match name {
//!             "_atproto.alice.com" => vec!["did=did:web:alice.com".to_owned()],
//!             _ => vec![],
//!         };
//!         Box::pin(async move { Ok(records) })
//!     }
//! }
//!
//! struct NoWeb;
//! impl Fetch for NoWeb {
//!     fn get<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<Response, FetchError>> {
//!         Box::pin(async { Ok(Response::new(404, Vec::new())) })
//!     }
//! }
//!
//! struct Documents;
//! impl Resolver for Documents {
//!     fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
//!         let document = Value::map(vec![
//!             ("id", Value::from(did)),
//!             ("alsoKnownAs", Value::Array(vec![Value::from("at://alice.com")])),
//!         ]);
//!         Box::pin(async move { Ok(document) })
//!     }
//! }
//!
//! # pollster::block_on(async {
//! let handles = HandleResolver::new(Documents, NoWeb).dns(Dns);
//! assert_eq!(handles.resolve("@Alice.com").await.unwrap(), "did:web:alice.com");
//! assert!(handles.resolve("bob.com").await.is_err());
//! # });
//! ```

use std::sync::Arc;

use fastatp_core::handle as core;
use thiserror::Error;

use crate::resolver::{Fetch, FetchError, ResolveError, Resolver};
use crate::signer::BoxFuture;

/// What was decided about a handle or the answers for it, as
/// [`HandleError::Refused`] carries it.
pub use fastatp_core::handle::HandleError as Refusal;
pub use fastatp_core::handle::{normalize, DISALLOWED_TLDS};

/// Why a handle did not resolve to a DID.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HandleError {
    /// What was decided about the handle or the answers: not a handle, no
    /// DID named for it, two DIDs named, a document that does not claim it.
    #[error(transparent)]
    Refused(#[from] core::HandleError),
    /// The DID the handle names did not resolve.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
}

impl HandleError {
    /// Whether the domain named a DID whose document does not claim the
    /// handle back: the half of the check the DID's owner did not make.
    pub fn is_not_claimed(&self) -> bool {
        matches!(
            self,
            HandleError::Refused(core::HandleError::NotClaimed { .. })
        )
    }

    /// Whether the domain named no DID at all: the half of the check the
    /// domain's owner did not make.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            HandleError::Refused(core::HandleError::NotFound { .. })
        )
    }
}

/// The DNS TXT records at a name: the one thing a handle resolver asks of
/// DNS. A name with no records answers an empty list, not an error.
pub trait TxtLookup: Send + Sync {
    /// The TXT records at `name`, each one's strings joined.
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, FetchError>>;
}

impl<T: TxtLookup + ?Sized> TxtLookup for Arc<T> {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, FetchError>> {
        (**self).txt(name)
    }
}

/// From a handle to its DID, and from a DID to the handle it claims, both
/// checked both ways.
///
/// It asks DNS first, when it has a [`TxtLookup`], and HTTPS when DNS
/// names no DID; when the two would disagree, DNS wins, as the atproto
/// handle spec says. Then it resolves the DID and checks that its document
/// claims the handle.
#[derive(Clone)]
pub struct HandleResolver {
    resolver: Arc<dyn Resolver>,
    fetch: Arc<dyn Fetch>,
    dns: Option<Arc<dyn TxtLookup>>,
}

impl std::fmt::Debug for HandleResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandleResolver")
            .field("dns", &self.dns.is_some())
            .finish_non_exhaustive()
    }
}

impl HandleResolver {
    /// A resolver that reads `https://<handle>/.well-known/atproto-did`
    /// through `fetch` and resolves the DID it names with `resolver`. Add
    /// DNS with [`dns`](Self::dns).
    pub fn new(resolver: impl Resolver + 'static, fetch: impl Fetch + 'static) -> Self {
        HandleResolver {
            resolver: Arc::new(resolver),
            fetch: Arc::new(fetch),
            dns: None,
        }
    }

    /// Ask DNS too, first, with `lookup`.
    pub fn dns(mut self, lookup: impl TxtLookup + 'static) -> Self {
        self.dns = Some(Arc::new(lookup));
        self
    }

    /// The DID the domain names for `handle`, before the DID's document is
    /// asked: half the check. Use [`resolve`](Self::resolve) unless you
    /// mean to do the other half yourself.
    pub async fn lookup(&self, handle: &str) -> Result<String, HandleError> {
        let handle = core::normalize(handle)?;
        let mut tried = Vec::new();
        if let Some(dns) = &self.dns {
            let name = core::dns_name(&handle);
            match dns.txt(&name).await {
                Ok(records) => match core::did_from_txt(&name, &records)? {
                    Some(did) => return Ok(did),
                    None => tried.push(format!("{name} has no did= record")),
                },
                Err(error) => tried.push(format!("{name}: {error}")),
            }
        }
        let url = core::well_known_url(&handle);
        match self.fetch.get(&url).await {
            Ok(response) => {
                match core::did_from_well_known(&url, response.status, &response.body)? {
                    Some(did) => return Ok(did),
                    None => tried.push(format!("{url} answered {}", response.status)),
                }
            }
            Err(error) => tried.push(format!("{url}: {error}")),
        }
        Err(core::HandleError::NotFound {
            handle,
            reason: tried.join("; "),
        }
        .into())
    }

    /// The DID `handle` stands for: the one the domain names, and only if
    /// that DID's document claims the handle back.
    pub async fn resolve(&self, handle: &str) -> Result<String, HandleError> {
        let handle = core::normalize(handle)?;
        let did = self.lookup(&handle).await?;
        let document = self.resolver.resolve(&did).await?;
        core::check_claim(&document, &handle, &did)?;
        Ok(did)
    }

    /// The handle `did` goes by: the first `at://` name its document
    /// claims whose domain names `did` back. `None` when it claims none, or
    /// none that checks out.
    pub async fn handle_of(&self, did: &str) -> Result<Option<String>, HandleError> {
        let document = self.resolver.resolve(did).await?;
        for handle in core::claimed_handles(&document) {
            if let Ok(named) = self.lookup(&handle).await {
                if named == did {
                    return Ok(Some(handle));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(feature = "http")]
mod system {
    use super::*;
    use hickory_resolver::TokioResolver;

    /// A [`TxtLookup`] that asks the DNS servers the system is configured
    /// with (`/etc/resolv.conf` on Unix, the registry on Windows), never a
    /// server this crate names. Lookups run on tokio.
    #[derive(Clone)]
    pub struct SystemDns {
        resolver: TokioResolver,
    }

    impl std::fmt::Debug for SystemDns {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SystemDns").finish_non_exhaustive()
        }
    }

    impl SystemDns {
        /// A lookup over the system's resolver configuration; fails when
        /// there is none to read.
        pub fn new() -> Result<Self, FetchError> {
            let resolver = TokioResolver::builder_tokio()
                .map_err(|error| FetchError::Failed(format!("system DNS configuration: {error}")))?
                .build()
                .map_err(|error| {
                    FetchError::Failed(format!("system DNS configuration: {error}"))
                })?;
            Ok(SystemDns { resolver })
        }
    }

    impl TxtLookup for SystemDns {
        fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, FetchError>> {
            Box::pin(async move {
                // a trailing dot: the name as given, never a search domain
                let fqdn = format!("{}.", name.trim_end_matches('.'));
                let lookup = match self.resolver.txt_lookup(fqdn.as_str()).await {
                    Ok(lookup) => lookup,
                    Err(error) if error.is_no_records_found() || error.is_nx_domain() => {
                        return Ok(Vec::new())
                    }
                    Err(hickory_resolver::net::NetError::Timeout) => {
                        return Err(FetchError::Timeout(format!("DNS lookup of {name}")))
                    }
                    Err(error) => return Err(FetchError::Failed(error.to_string())),
                };
                Ok(lookup
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        hickory_resolver::proto::rr::RData::TXT(txt) => Some(
                            txt.txt_data
                                .iter()
                                .map(|part| String::from_utf8_lossy(part))
                                .collect::<String>(),
                        ),
                        _ => None,
                    })
                    .collect())
            })
        }
    }
}

#[cfg(feature = "http")]
pub use system::SystemDns;
