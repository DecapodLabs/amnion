# Validation

## Proof Surfaces
1. `cargo fmt --check` — formatting consistency gate.
2. `cargo clippy --all-targets --all-features -- -D warnings` — static analysis gate with `unsafe_code = "forbid"` and `clippy::all = "deny"`.
3. `cargo test` — 53 deterministic unit & integration tests across `src/`, `tests/projection_replay.rs`, and `tests/contextual_interaction.rs` verifying `pincher.host.v1` parsing, `selection.context.v1` lifecycle/stale invalidation/secret boundaries, `ReadOnly` vs `GovernedChange` enforcement, portfolio `AttentionInbox` deduplication/category separation/bounds, canonical `ActionReceiptAck` (replay, duplicate, late, cross-repo mismatch, revocation, interruption), historical vs current authoritative proof states, monochrome & narrow-width (`80x24`, `40x12`) `TestBackend` rendering, and backwards-compatible `--json` snapshots.
4. `decapod validate` — repository governance, living specs, and `repo.pr-readiness.v1` profile check.

## Promotion Gates
- All configured `[[proof.commands]]` (`cargo-clippy`, `cargo-fmt`, `cargo-test`) and `decapod validate` pass on the exact candidate commit before PR creation or merge.

## Regression Guardrails
- Negative tests enforce that `ReadOnly` mode blocks all mutating dispatches locally, selection contexts cannot escalate authority or leak secrets/raw source, local Pincher `ready`/`approval.granted`/`proof.verified` claims cannot assert `ReadyForReview` or `VerifiedCurrent`, and forged/replayed/cross-repo/late/post-interruption receipts never acknowledge decisions or runs.
- Narrow-terminal (`80x24`, `40x12`), monochrome badge, and terminal-escape injection tests prevent layout panics and escape leakage.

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
- Integration test targets (2): `tests/contextual_interaction.rs`, `tests/projection_replay.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `d9a80e273fac60fe4910d7015eda100985c2faa6d9fb5de95573d2b7a6976f26`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (2 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
