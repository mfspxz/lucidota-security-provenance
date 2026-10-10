# provenance — organelle mapping decisions

Migration reviewed 2026-10-10 under the corrected doctrine (decompose ACTUAL
capabilities; map-or-design per unit, justified here).

## Capability units found (from src/lib.rs)

| Unit | Source | Organelle op | Decision |
|---|---|---|---|
| Append-only provenance recording | `Chain::record` (lib.rs:101-127) — appends an event with BLAKE3(`seq\|ts\|actor\|kind\|artifact_id\|artifact_hash\|inputs\|prev_hash`); no removal API exists by construction | `record` | **Bespoke** (`pv`). Justification: the computation is domain-specific event recording — artifact lineage links (`inputs`), artifact content hashes (not content), wall-clock timestamps, and a chain format that `verify` replays exactly. No reference organelle records provenance events. |
| Lineage queries | `Chain::lineage` (lib.rs:137-155) — recursive walk over `inputs`, cycle-guarded, sorted by seq | `lineage` | **Bespoke** (`pv`). Justification: graph traversal over the chain's `artifact_id → inputs` edges with the `latest` index. No reference organelle walks lineage graphs. Same organelle as `record` (shares the `Chain` core); ReadOnly. |
| Chain verification | `Chain::verify` (lib.rs:158-170) — replays every link; edit, deletion, or reorder detected | `verify` | **Bespoke** (`pv`). Justification: the mirror of `record`'s hash contract, including the timestamped body (replay requires the exact `compute_hash` field order). Splitting it out would duplicate the hash contract. ReadOnly. |
| JSON export/import | `Chain::to_json` / `Chain::from_json` (lib.rs:172-189; import re-verifies on load) | — (excluded) | **Deliberate exclusion.** Serialization is derivable from the event stream (`lineage`-style export covers checkpointing for kill/suspend); exposing it as an op would grant no independent capability contract — it is transport, not computation. Recorded here so the exclusion is visible, not an oversight. |

## Why one organelle, not three

`record`, `lineage`, and `verify` share one indivisible core: the `Chain`
struct (events + `latest` index behind a Mutex). Splitting them would
duplicate the BLAKE3 event-hash contract or force an artificial shared-state
organelle. One organelle (`pv`), three ops: one Write (`record`, requires
`pv.write`), two ReadOnly. The decomposition follows the code's actual seam
(append vs. query vs. audit the same chain), not an arbitrary file split.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-ledger-append`: appends a canonical-JSON line to a JSONL *file* and
  requires `ledger.write`. Our chain is in-memory, carries artifact-content
  hashes plus lineage edges plus timestamps, and its value is the *replay
  verifier* — not file persistence. Adopting it would flatten provenance into
  blind appends and lose lineage + verification. Rejected: different
  computation, and a worse contract for this domain.
- `ref-hash-seal`: seals arbitrary JSON with SHA-256. Our hash body is
  domain-specific (event fields in fixed order, BLAKE3 — matching the crate's
  existing, tested contract). Adopting would cover only the hash primitive
  while discarding lineage and verification. Rejected: wrong layer.
- `ref-kv-store`: KV get/put. Provenance is an append-only ordered chain with
  graph edges; KV has no chain and no lineage walk. Rejected: wrong data model.
- `ref-time-oracle`: provides clock time. Our timestamps are incidental
  metadata on events, not the unit's computation. Rejected: not the unit.
- `ref-text-transform`, `ref-json-validate`, `ref-http-fetch`, `ref-notify`,
  `ref-scrape-extract`, `ref-model-call`, `ref-file-cas`, `ref-geo-point`: no
  overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Execution facts

- `record`: Write, requires `pv.write`; `lineage`/`verify`: ReadOnly.
- Proven valence: deterministic given inputs (record's only nondeterminism is
  the event timestamp, which is recorded metadata, not a decision input); the
  chain is cryptographically verifiable (forgery/reorder tests in `src/lib.rs`
  prove tamper detection).
- fs: none. network: none. secrets: none (artifact hashes are call inputs).
- Stateful (chain in a Mutex): suspend checkpoints via event export (`lineage`
  covers the payload); kill drops (declared ephemeral across restarts); host
  emits the final receipt.
- Envelope: 1 cpu / 128 MB / 10 s wall-time. No IO.
