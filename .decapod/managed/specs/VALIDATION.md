# Validation

## Proof Surfaces
1. `cargo fmt --check` — formatting consistency gate.
2. `cargo clippy --all-targets --all-features -- -D warnings` — static analysis gate with `unsafe_code = "forbid"` and `clippy::all = "deny"`.
3. `cargo test` — 42 unit & integration tests across `src/` and `tests/projection_replay.rs` verifying `pincher.host.v1` parsing, cursor replay, deduplication, Decapod enrichment, conflict/stale handling, validation supersession, non-optimistic action routing, monochrome & `40x12` `TestBackend` rendering, and restart determinism.
4. `decapod validate` — repository governance, living specs, and `amnion.pr-readiness.v1` profile check.

## Promotion Gates
- All configured `[[proof.commands]]` (`cargo-clippy`, `cargo-fmt`, `cargo-test`) and `decapod validate` pass on the exact candidate commit before PR creation or merge.

## Regression Guardrails
- Negative tests enforce that local Pincher `ready` or `approval.granted` events cannot clear attention or assert `ReadyForReview` without authoritative `SourceType::Decapod` evidence.
- Narrow-terminal (`40x12`) and terminal-escape injection tests prevent layout panics and escape leakage.

## Evidence Artifacts
- Governed plan, falsifiable claims, checkpoints, and proof references live in `.decapod/governance.json` and `.decapod/managed/.manifest.json`.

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
