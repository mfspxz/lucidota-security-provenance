# AUDIT-APPLICATION — provenance (sec-006)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## Code changes in this pass
- **Ed25519 event signing (R-8):** every `Event` now carries an Ed25519
  signature over its hash, made by the chain's keypair (`ed25519-dalek 2`,
  industry-standard primitive — no homebrew crypto). `Chain::new()` generates
  a fresh keypair from `/dev/urandom` (seed zeroized). `verify()` checks hash
  links AND signatures. `to_json()` embeds the verifying key; `from_json()`
  yields a verify-only chain (`record()` fails closed with `ReadOnly`
  instead of signing with a wrong key). `Chain`'s `Debug` impl prints metadata
  only, never the signing key.
- `Cargo.toml` description corrected: it previously claimed a "signed-event
  ledger" while events were UNSIGNED (R-8 violation). The claim is now true.
- New tests: `events_are_signed_by_chain_key`, `json_roundtrip_preserves_chain_and_key`,
  `loaded_chain_is_read_only`, `forged_signature_detected`,
  `tampered_hash_breaks_signature_binding` (all `// PROPERTY:` labeled).
- `examples/publish_head.rs`: R-3 head publisher (see below).
- `provenance/src/organelle.rs`: adapted to `record()` returning `Result`.

## R-1 (instance-only fix claims; one book)
**Applied.** The signing fix is claimed **instance-only**: the tested
instances are forged-signature, tampered-hash, key-substitution, and
read-only-bypass. Class closure (writer-with-key rewriting history is
structurally out of scope — documented residual) requires a dedicated
re-attack wave. No PROVEN/FIXED class claim filed.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches (link tampering, forgery without
key, key substitution, silent wrong-key recording) vs residuals (writer with
key, whole-chain deletion, timestamp lies, semantic truth, zero production
callers of `verify()` in this workspace).

## R-3 (out-of-band head)
**Applied as far as honestly possible.** Published a point-in-time head to
`~/workspace/dogfood/audit/oob-heads/provenance.json`
(seq 0, head_hash `8446bcf3…`, verifying_key `3797f00b…`, artifact
RIGOR-AUDIT.md blake3 `abc6523b…`) — a store this repo never writes to.
Documented limitation: the chain is process-scoped, so this is a
point-in-time attestation of implementation behavior, NOT tamper-evidence of
a persistent ledger. The crate no longer calls anything tamper-evident
without the qualifier.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Backlog empty.

## R-5 (signature games best-effort)
N/A — no signature/denylist/strip logic. (Ed25519 *signing* here is
authentication, not a denylist game.)

## R-6 (detector + consumer + gate)
N/A — `verify()` is a verification function returning `Result`, not a
tripwire. Its consumer is whoever calls it (redteam A10, sec-organelles
`verify_provenance`); the gate is the `Err` return. Documented residual:
zero production callers inside this workspace (library-only).

## R-7 (property vs change-detection tests)
**Applied to new tests.** All 5 new tests carry `// PROPERTY:` labels naming
the invariant without implementation terms. Pre-existing 8 tests: property
tests over the public API (tamper/reorder/forge rejection); individual
annotation is a LOW backlog item. No property expectation rewritten.

## R-8 (honest signing / unsigned provenance)
**Applied — the flagship fix of this pass.** Before: "signed-event ledger"
in Cargo.toml with zero signing. After: real Ed25519 signatures (R-8's
"sign" option). The honest-unsigned alternative was rejected because the
description had already promised signing.

## R-9 (frozen schemas)
**Partially applied.** `ProvenanceError` is a closed enum (gained
`BadSignature`, `ReadOnly`). `Event.kind` remains a free string ("created |
transformed | ...") — freezing it to an enum is a LOW backlog item; the
field is descriptive, not a verdict.

## R-10 (record in the same motion)
**Applied.** `record()` timestamps and signs in the same call; no deferred
bookkeeping. The REDTEAM-REPORT.md A10 row was updated in the same motion
as the signing change.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: none beyond documented residuals. Stated explicitly.

## R-12 (no unsourced footnotes)
**Applied.** The old "signed-event" claim was the unsourced footnote class —
removed by making it true. No remaining oral claims.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p provenance`: 15 passed, 0 failed (12 lib + 3 organelle incl.
new signing tests).

## Wont-fix list (R-4)
None. No standing findings.

## Re-attack wave, lane 2 (2026-10-10)
Mutated re-attack (redteam/tests/reattack_wave2.rs): A10 forgery HELD — artifact_id rewrite (event 0), signature-byte flip, event reorder all rejected; control verifies.

## BRUTAL-AUDIT ROLLOUT ROUND 3 — LANE 6 (2026-10-10)

**Scope:** CallOk migration for the 6 security crates round 2 deliberately left
for their owners (in-flight WIP).

**This repo:**
- Commit(s): ecca327
- Tests: 15/15
- Change: CallOk API: X[".."] => X.output[".."], X.as_array() => X.output.as_array() (5 sites, test-only).
- Method: mechanical, test-only, zero behavior change. Selective staging;
  the other lane's WIP (Cargo.toml, lib.rs chain code, organelles, examples/)
  left unstaged and untouched.
