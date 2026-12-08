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

//!
//! Some handlers are asked and answer ([`RefusalHandler`],
//! [`DeprecatedKeyHandler`]). Others are only told
//! ([`FollowEndedHandler`], `DroppedHandler`, [`RefusedReadHandler`]):
//! they answer nothing, and one that panics is logged with nothing else
//! changed.

pub use fastatp_core::policy::{Ended, Next, Refusal, Seen, Unadmitted};

use crate::crypto::Algorithm;
use crate::mirror::MirrorError;
use crate::signer::BoxFuture;
use crate::source::SourceError;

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
/// instead, [`Next::Unfollow`] stops following. A kind takes the answers
/// [`Refusal::answers`] lists, and any other is treated as its default.
/// A function from the refusal to a [`Next`] is a handler; implement the
/// trait when the answer has to be awaited.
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

/// A follow that ended without the builder asking it to.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct FollowEnded<'a> {
    /// The producer that was being followed.
    pub did: &'a str,
    /// How it ended.
    pub cause: Ended,
    /// What the source failed with, when the cause is [`Ended::Failed`].
    pub error: Option<&'a SourceError>,
}

/// Told that a follow ended without the builder asking it to.
///
/// A function from the ending is a handler; implement the trait when
/// there is something to await, such as following the producer again.
pub trait FollowEndedHandler: Send + Sync {
    /// The follow is over, and the app has let go of it.
    fn ended<'a>(&'a self, ended: &'a FollowEnded<'a>) -> BoxFuture<'a, ()>;
}

impl<F> FollowEndedHandler for F
where
    F: for<'r> Fn(&'r FollowEnded<'r>) + Send + Sync,
{
    fn ended<'a>(&'a self, ended: &'a FollowEnded<'a>) -> BoxFuture<'a, ()> {
        self(ended);
        Box::pin(async {})
    }
}

/// Told of a verified record that was dropped before its handler ran,
/// because the handler queue was full.
///
/// A function from the envelope is a handler; implement the trait when
/// there is something to await.
#[cfg(feature = "http")]
pub trait DroppedHandler: Send + Sync {
    /// The record was shed. The envelope holds it, verified.
    fn dropped<'a>(&'a self, envelope: &'a crate::app::Envelope) -> BoxFuture<'a, ()>;
}

#[cfg(feature = "http")]
impl<F> DroppedHandler for F
where
    F: Fn(&crate::app::Envelope) + Send + Sync,
{
    fn dropped<'a>(&'a self, envelope: &'a crate::app::Envelope) -> BoxFuture<'a, ()> {
        self(envelope);
        Box::pin(async {})
    }
}

/// A read of a gated repo that the doorman refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefusedRead {
    /// The repo that was asked for.
    pub repo: String,
    /// Who asked, when the request could be tied to someone.
    pub caller: Option<String>,
    /// Why it was refused.
    pub why: Unadmitted,
}

/// Told that the doorman refused a read of a gated repo.
///
/// It is called before the refusal is sent, so it does not wait for
/// anything: a handler that has work to do hands the read to a channel
/// or a task and returns.
pub trait RefusedReadHandler: Send + Sync {
    /// The read was refused, and stays refused.
    fn refused(&self, read: &RefusedRead);
}

impl<F> RefusedReadHandler for F
where
    F: Fn(&RefusedRead) + Send + Sync,
{
    fn refused(&self, read: &RefusedRead) {
        self(read);
    }
}
