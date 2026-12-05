# Validation

## Proof Gates
1. `cargo fmt --check` — formatting gate.
2. `cargo clippy --all-targets --all-features -- -D warnings` — zero warnings with `unsafe_code = "forbid"` and `clippy::all = "deny"`.
3. `cargo test` — unit and integration suites (`42` tests across `src/` and `tests/projection_replay.rs`) covering:
   - `pincher.host.v1` JSONL parsing, cursor replay, deduplication, and stale/unavailable markers,
   - Authoritative Decapod enrichment, conflict detection, validation supersession, and strict `ReadyForReview` gating,
   - Prohibited optimistic state transitions on approval/decision actions,
   - `TestBackend` rendering at narrow widths (`40x12`, `60x20`) and monochrome mode across active, awaiting approval, blocked, failed, interrupted, stale, unavailable, conflicting, and ready states,
   - Restart recovery determinism and ephemeral preference separation.
4. `decapod validate` — repository governance, living specs, and proof profile (`amnion.pr-readiness.v1`).

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CI workflows (1): `.github/workflows/decapod-validate.yml`
- Integration test targets (1): `tests/projection_replay.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `6f4805a2a6164dc2b25ed804d27c21766fd91c33a62412a5abda17807f2baf86`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
