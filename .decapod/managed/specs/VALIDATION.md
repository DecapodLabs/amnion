# Validation

## Proof Surfaces
1. `cargo fmt --check` — formatting consistency gate.
2. `cargo clippy --all-targets --all-features -- -D warnings` — static analysis gate with `unsafe_code = "forbid"` and `clippy::all = "deny"`.
3. `cargo test` — 58 deterministic unit & integration tests across `src/` (34), `tests/contextual_interaction.rs` (15), and `tests/projection_replay.rs` (9) verifying `pincher.host.v1` parsing, `selection.context.v1` lifecycle/stale invalidation/secret boundaries, `ReadOnly` vs `GovernedChange` enforcement, `PincherClient` / `ActionExecutor` pass-through (`/v1/models`, `/v1/provider` with `reasoning_effort`, `/v1/init-repo`), run-bound `RunModelBinding` / `SessionSummary` and all 9 typed `ProviderErrorDisposition` variants, strict canonical `CanonicalValidationReceipt` (`verified && publication_ready && candidate_sha == head_sha`) `PrReady` vs read-only `Completed`, exact `decapod_confirmed` decision receipt clearing (rejecting `"unconfirmed"` substring traps), portfolio `AttentionInbox` deduplication (`repo_id:run_id:kind:decision_id` + ordinary activity filtering), canonical `ActionReceiptAck` (replay, duplicate, late, cross-repo mismatch, revocation, interruption), historical vs current authoritative proof states, monochrome & narrow-width (`80x24`, `40x12`) `TestBackend` rendering, and backwards-compatible `--json` snapshots.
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

- Repository signal fingerprint: `2b1b15e9137da70ca49252dfd55ba0a71da2ef971cb6ca081a91aa8f7e8276ae`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (2 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
