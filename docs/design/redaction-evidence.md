# Design note: evidence by allowlist, not by redaction (provisional)

Status: proposal, not accepted. Issue: redaction strategy.

## Problem

Secret redaction is pattern based and open ended. In the month to
Dec 19, 2026 about 70 commits touched it (Bearer and Basic schemes, secrets
beside another script, typed secret values, quoted values across line breaks,
cut markers). Each fix finds the next spelling, adds a test that pins it, and
adds prose to `docs/privacy-model.md`. `crates/telltale-schema/src/event/redaction.rs`
is about 5,000 lines. Experimental pre-detection tokenization (PRs #496 to
#498) adds a second, overlapping secret-handling path.

The approach is careful and correct, but its returns are falling, and every
new reading path (exports, session records, rationales) multiplies the cases.

## Goals

- Output contains secret-bearing free text only where a named field needs it.
- A planted secret never appears in any output, proven by property tests
  rather than by enumerated spellings.
- One secret-handling strategy, not two.

## Proposed direction

1. Allowlist-first evidence. Default evidence is structured fields, hashes and
   short fixed-shape excerpts for named fields only. Free text beyond that is
   opt-in (for example a local `inspect` command) and conservatively masked.
2. Property tests with `proptest`: generate commands and transcripts with
   planted secrets in many encodings and positions, and assert that no output
   path (Event 3, action records, hooks records, session records, rationales,
   exports run repeatedly) contains them; assert redaction is idempotent.
3. Move the edge-case paragraphs of `docs/privacy-model.md` into a
   table-driven test file, and keep the doc to the contract.
4. Decide on tokenization: either it becomes the single pre-detection path
   and redaction shrinks to a final safety net, or it is removed. Do not grow
   both.

## Versioning

Changing default evidence is an output contract change and belongs in 0.9.0
with a migration note. Property tests and the doc-to-tests move are
compatible and can land first.

## Open questions

- Which consumers read excerpt text today, and which fields do they need?
- What is the smallest excerpt that keeps analyst value?
