//! The decisions a builder can take over, and what each is called.
//!
//! A peer decides things in loops its builder cannot reach: what to do
//! when a followed peer's event is refused, whether to admit a key whose
//! type is on the way out. The names here are the ones a Python peer uses
//! for the same things.
//!
//! A handler decides policy, never validity. A deprecated-key handler is
//! asked after a signature verified, and can only refuse. A refusal
//! handler is asked after an event was refused, and chooses what follows:
//! every answer leaves the event refused. Nothing here accepts what
//! failed a check.

pub use fastatp_core::policy::{Next, Refusal, Seen};

use crate::crypto::Algorithm;
use crate::mirror::MirrorError;
use crate::pen::BoxFuture;

/// A followed peer's event that was refused, as a handler is told of it.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Refused<'a> {
    /// The kind of refusal: the name the handler was registered for.
    pub kind: Refusal,
    /// The producer being followed.
    pub did: &'a str,
    /// Why the event was refused.
    pub error: &'a MirrorError,
}

/// Asked what to do after a followed peer's event was refused.
///
/// Every answer leaves the event refused: [`Next::Ignore`] drops it,
/// [`Next::Recover`] fetches the producer's whole repo and verifies that
/// instead, [`Next::Unfollow`] stops following. A function from the
/// refusal to a [`Next`] is a handler; implement the trait when the
/// answer has to be awaited.
pub trait RefusalHandler: Send + Sync {
    /// What happens next.
    fn decide<'a>(&'a self, refused: &'a Refused<'a>) -> BoxFuture<'a, Next>;
}

impl<F> RefusalHandler for F
where
    F: for<'r> Fn(&'r Refused<'r>) -> Next + Send + Sync,
{
    fn decide<'a>(&'a self, refused: &'a Refused<'a>) -> BoxFuture<'a, Next> {
        let answer = self(refused);
        Box::pin(async move { answer })
    }
}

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
