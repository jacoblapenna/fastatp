//! The decisions a builder can take over, and what each is called.
//!
//! A peer decides things in loops its builder cannot reach: what to do
//! when a followed peer's event is refused, whether to admit a key whose
//! type is on the way out. The names here are the ones a Python peer uses
//! for the same things.
//!
//! A handler decides policy, never validity: it is asked after a signature
//! verified, and the only thing it can do is refuse.

pub use fastatp_core::policy::{Next, Refusal, Seen};

use crate::crypto::Algorithm;
use crate::pen::BoxFuture;

/// A key of a deprecated type, seen after it proved itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeprecatedKey {
    /// Where it was seen.
    pub seen: Seen,
    /// Whose key: the pen that knocked, or the producer that signed.
    pub did: String,
    /// The key's type.
    pub algorithm: Algorithm,
    /// The type the library suggests rotating onto.
    pub successor: Algorithm,
}

/// Asked about a key of a deprecated type: admit it, or refuse it.
///
/// A function from the key to a `bool` is a handler; implement the trait
/// when the answer has to be awaited.
pub trait DeprecatedKeyHandler: Send + Sync {
    /// True to admit the key, false to refuse it.
    fn admit<'a>(&'a self, key: &'a DeprecatedKey) -> BoxFuture<'a, bool>;
}

impl<F> DeprecatedKeyHandler for F
where
    F: Fn(&DeprecatedKey) -> bool + Send + Sync,
{
    fn admit<'a>(&'a self, key: &'a DeprecatedKey) -> BoxFuture<'a, bool> {
        let answer = self(key);
        Box::pin(async move { answer })
    }
}
