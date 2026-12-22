# Conformance vectors — provenance

These are the AT Protocol interop conformance vectors, vendored into the
repository so a fresh clone runs the wire-conformance suite instead of
skipping it. They are the public repo's verifiability.

- **Source:** <https://github.com/bluesky-social/atproto-interop-tests>
- **Commit:** `056e5741bb330757205d6b16db5266fffcae937b` (2026-07-01)
- **License:** CC-0 (public domain dedication) — see `LICENSE-CC0`. The
  upstream README explicitly invites copying these files into downstream
  test suites.

Subset vendored (only the vector files the suite reads): `syntax/`, `mst/`,
`crypto/`, `data-model/`, `firehose/`, `lexicon/`.

Checked against upstream on 2026-12-22: `056e5741` is still its newest
commit, so these are current.

### `syntax/spaceref_syntax_*.txt` and `syntax/spaceuri_syntax_*.txt`: from indigo, for now

The Lexicon string format `space-ref`, and the space form of `at-uri`
(`at:space/...`; atproto #6031, 2026-11-30), have no vectors in
`atproto-interop-tests` yet. These four files are copied verbatim from
<https://github.com/bluesky-social/indigo>
(`atproto/syntax/testdata/`), commit
`dfe75de24545a67970a36858d9bc452dead9eb0c` (2026-12-21), dual MIT /
Apache-2.0 (Bluesky Social PBC, @whyrusleeping, and Contributors); the
licence texts are beside them in `syntax/indigo-license/`. Replace the
files with the interop repo's own when it has them.

Two lines of `spaceuri_syntax_valid.txt` are refused here on purpose: a
space URI that stops after the author DID, or after the collection. The
Go reference takes them; the TypeScript reference and the spaces spec
name only a space and a whole record in it, and FastATP follows those.
Both suites list the two as known conflicts and check that they are
refused.

## `plc/` — did:plc audit-log conformance vectors

- **Source:** <https://github.com/did-method-plc/did-method-plc>
  (`interop_tests/audit_log/`; upstream notes their canonical home is
  <https://github.com/did-method-plc/go-didplc> `testdata/`)
- **Commit:** `29f1a70ee9f6f80a25946cac103b2f745e371334` (2026-10-27)
- **License:** dual MIT / Apache-2.0 (Bluesky Social PBC). The vectors are
  captured public PLC directory log data plus synthesized invalid variants.

To refresh: re-copy from a clone of the upstream repo at a newer commit and
update the commit hash above. Do NOT hand-edit vector expectations — if a
rename ever touches a byte-length/CID-sensitive vector, regenerate it
honestly from the source, never fudge it.

## `lexicons/com/atproto/` — the AT Protocol's own lexicon corpus

- **Source:** <https://github.com/bluesky-social/atproto>
  (`lexicons/com/atproto/`, copied verbatim with its folder layout)
- **Commit:** `3cacbcf2f13de246d727586d9dd5f89976b14e0c` (2026-12-21). The
  newest upstream change to `lexicons/com/atproto/` at that point was
  `209184efa` ("Atproto spaces", 2026-11-30), which added
  `com.atproto.space.*`, `memberspace.*`, `managedspace.*`,
  `personalspace.*` and `server.reserveKemKey`.
- **License:** dual MIT / Apache-2.0 (Bluesky Social PBC); see
  `lexicons/LICENSE.txt`, `LICENSE-MIT.txt` and `LICENSE-APACHE.txt`.

Read by `tests/test_lexicon_doc.py` (every schema round-trips through
`LexiconDoc` unchanged) and `tests/test_lexicon_bridge.py` (Pydantic codegen
over the whole corpus). These tests are required: a missing corpus fails
them instead of skipping. Only the protocol's `com.atproto.*` schemas are
vendored; Bluesky's application lexicons (`app.bsky.*`) are deliberately
not, and the package never ships any of these (test data only).

To refresh: copy `lexicons/com/atproto/` from a clean clone at a newer
commit over this directory (delete first, so removed schemas go too),
update the commit above, and run the suite. A new lexicon construct that
fails to round-trip is a real Lexicon-layer gap; fix the library, never the
vector.

## `dasl/` — the DASL CBOR fixtures

`cid.json`, `concat.json`, `floats.json`, `indefinite.json`,
`integer_range.json`, `map_keys.json`, `numeric_reduction.json`,
`short_form.json`, `simple.json`, `tags.json`, `utf8.json`. Each vector has
a `type` (`roundtrip`, `invalid_in`, `invalid_out`), hex `data`, a `name`,
and `tags` naming the CBOR profiles it applies to.

- **Source:** <https://github.com/hyphacoop/dasl-testing>, `fixtures/cbor/`
- **Commit:** `755242366875b25a537a461dcb2d9c4660a62e44`, as recorded by
  the copy these were taken from: <https://github.com/hiloopai/covalence>
  (`crates/lib/dasl/tests/fixtures/`, commit
  `e1ecd139d1bb5fe9c4e38ead44da43bad002c717`), whose README says they are
  unmodified and were retrieved 2026-09-23. Not compared with upstream
  directly.
- **License:** MIT, Copyright (c) 2025 Hypha Worker Co-operative Inc.; see
  `dasl/LICENSE-MIT`.

Read by `rust/crates/fastatp-core/tests/vectors_dasl.rs` (`dasl_fixtures`).
DASL is wider than the atproto data model, which has no floats and no
integer past 64 bits, and atproto reads a link in a record more leniently
than DASL does. The test sorts every vector into a named bucket for one of
those rules and asserts the size of each, so nothing is skipped silently.

To refresh: copy `fixtures/cbor/*.json` from a newer dasl-testing commit
over these files, update the commit above, and run the test. New or moved
vectors fail it until they are sorted, and a new file must be added to
`FIXTURE_FILES`.

## `covalence/` — generated accept/refuse cases for CBOR heads

`dasl-vectors.jsonl`: one JSON object per line (440 lines), generated by
covalence's Lean model. 377 are byte cases (`drisl`, hex): non-minimal
heads on integers, byte strings, text, arrays, maps and keys, the two-byte
tag head, floats, nesting depth and tag-42 CIDs. Each carries `error` (must
be refused) or `encoded` (must decode and encode back to these bytes). The
other 63 lines are covalence's JSON text form and are not used.

- **Source:** <https://github.com/hiloopai/covalence>,
  `crates/lib/dasl/tests/vectors/dasl-vectors.jsonl`, copied unmodified
- **Commit:** `e1ecd139d1bb5fe9c4e38ead44da43bad002c717` (2026-12-02)
- **License:** CC0-1.0 OR MIT OR Apache-2.0 (covalence's workspace
  licence); see `covalence/LICENSE-CC0`, `covalence/LICENSE-MIT` and
  `covalence/LICENSE-APACHE`.

Read by `rust/crates/fastatp-core/tests/vectors_dasl.rs`
(`covalence_head_matrix`). The matrix was generated with a depth limit of
126; the lines FastATP accepts under its own limit of 128, and the tag-42
links it accepts by the atproto rule, are named in the test.

To refresh: copy the file from a newer covalence commit, update the commit
above, and run the test.

## `shrike/` — vectors generated from the TypeScript reference

- **Source:** <https://github.com/jcalabro/shrike> (`testdata/`)
- **Commit:** `f51dffde722d0e4936fd1ced0fd13c3c97d9378c` (2026-12-02)
- **License:** dual MIT / Apache-2.0, at the user's choice. All three of
  shrike's licence files are copied beside the vectors as they are
  upstream: `shrike/LICENSE-DUAL` (the statement of the dual licence,
  "Copyright (c) 2026 Jim Calabro and Contributors"), `shrike/LICENSE-MIT`
  (whose own notice reads "Copyright (c) 2025 Jim Calabro") and
  `shrike/LICENSE-APACHE`.

Copied byte for byte, keeping shrike's file names and folders:

- `repo_proofs/commit_vectors.json`: written by shrike's
  `scripts/repo-commit-vectors.mjs` from the reference's `@atproto/repo`.
  Covering proofs (`MST.getCoveringProof`) on trees of random keys; batches
  of writes applied by `Repo.formatCommit` to repos given as full CARs, with
  the resulting tree root, new, relevant and removed blocks, and ops; and
  `getRecords` proofs for several paths with the verdicts of `verifyProofs`
  and `verifyRecords`.
- `repo_proofs/ts_vectors.json`: written by shrike's
  `scripts/repo-proof-vectors.mjs`. Single-record proofs served as a PDS
  serves `com.atproto.sync.getRecord`, P-256 and secp256k1, each with the
  verdict of the reference's `verifyProofs`: a record CID, null for a proven
  absence, or `"error"` for the wrong key or the wrong DID.
- `repo_proofs/firehose_commits/*.json`: four `#commit` events recorded from
  the network in February 2025, which shrike took from indigo's test data.
  They carry no expected verdict; the roots the tests hold them to are the
  ones shrike's own test asserts (`indigo_firehose_commits_invert` in its
  `tests/repo_commit_interop.rs`).
- `cbor_rfc8949_vectors.json`: the RFC 8949 CBOR test corpus, each vector
  flagged `invalid`, `valid`, `canonical` and `float`.

Read by `rust/crates/fastatp-core/tests/vectors_reference.rs`.

To refresh: re-copy the same files from a clone of shrike at a newer commit
and update the commit above. To regenerate from the reference instead, run
shrike's two scripts with `ATPROTO_DIR` pointing at a built checkout of
bluesky-social/atproto. The tests pin how many cases each file holds, so a
refreshed file that adds or moves cases fails until the counts are looked
at and updated. Never edit an expectation by hand.

## MST known roots (no vendored file)

`rust/crates/fastatp-core/tests/vectors_mst_roots.rs` ports the "MST Interop
Allowable Keys", "MST Interop Known Maps" and "MST Interop Edge Cases" tests
of the TypeScript reference, `packages/repo/tests/mst.test.ts` in
<https://github.com/bluesky-social/atproto> at commit
`ba75afad9fab6d1f5c207b1b5d12a7ecfc5b379d` (2026-11-04), dual MIT /
Apache-2.0 (Bluesky Social PBC). The eleven root CIDs, the keys and their
accept or refuse verdicts are copied into the test file from that source;
there is no data file. To refresh, compare the test file against a newer
`mst.test.ts` and port any case it has gained.
