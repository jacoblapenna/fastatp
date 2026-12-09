# fastatp-macros

The derive macros of the [`fastatp`](https://crates.io/crates/fastatp)
crate: `#[derive(Lexicon)]`, `#[derive(LexiconObject)]` and
`#[derive(LexiconUnion)]`.

Depend on `fastatp`, not on this crate. `fastatp` re-exports the macros
next to the traits they implement (`fastatp::lexicon`), and the code they
write names `fastatp`. The two are released together under one version.
