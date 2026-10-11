# BOUNDS — provenance (sec-006)

**Date:** 2026-10-10 (brutal-audit R-2). Chain link = BLAKE3(prev_hash ||
event_bytes); every event Ed25519-signed by the chain key (added 2026-10-10,
R-8 — previously the "signed-event ledger" description was aspirational and
has been corrected until the signing landed).

## What this crate catches

- In-process edit, deletion, or reorder of events (hash-chain replay).
- Forged events without the signing key (Ed25519 signature per event).
- Signature-splicing: signature binds the event hash, not just the payload.
- Verifying-key substitution in exported JSON (key travels with the chain).
- Silent wrong-key recording: a JSON-loaded chain is verify-only; `record()`
  fails closed with `ReadOnly` instead of signing with a wrong key.

## What it does NOT catch (documented residuals)

- **A writer holding the signing key rewriting history.** Same-domain honesty
  (R-3): the key lives with the writer. The chain detects third-party
  tampering, not writer malice.
- **Whole-chain deletion.** There is no persistent ledger and no out-of-band
  head in production use (see oob-heads note in AUDIT-APPLICATION.md); deleting
  the exported JSON is not detectable by this crate.
- **Timestamp lies:** `ts_unix` is self-reported by the recorder.
- **Semantic truth:** the chain attests that *someone recorded* an artifact
  hash, not that the artifact is correct. Garbage in, garbage chained.
- **verify() has no production callers inside this workspace** (library-only).
  Verification happens when someone calls it — the crate cannot force that.

## UNKNOWN (R-11)

- None beyond the documented residuals. The signing added this pass is
  instance-tested (forgery, substitution, read-only); class-level sign-off
  awaits a dedicated re-attack wave.
