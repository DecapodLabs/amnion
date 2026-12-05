# Architecture

## Direction
Amnion is a single-crate foreground Rust library and CLI (`amnion` v0.2.0, edition 2024, `unsafe_code = "forbid"`, `clippy::all = "deny"`) built on `ratatui`, `crossterm`, `clap`, `ureq`, and `serde_json`. It runs strictly in the foreground with zero background daemons and zero governance databases.

## Topology
```mermaid
flowchart LR
  P[Pincher Runtime<br/>pincher.host.v1 JSONL / HTTP / CLI] --> PA[PincherSourceAdapter<br/>src/pincher_adapter.rs]
  D[Decapod Control Plane<br/>read-only CLI RPC / governance.json] --> DE[DecapodEnrichmentAdapter<br/>src/decapod_enrichment.rs]
  PA --> R[Deterministic Reducer<br/>src/projection.rs]
  DE --> R
  R --> A[App State & UI<br/>src/app.rs, src/ui.rs]
  A -->|ActionRequest| AR[PincherActionRouter<br/>src/actions.rs]
  AR -->|ActionReceipt| P
```

## Module Ownership
- `src/events.rs`: Transport-neutral `SourceEvent` schema supporting `pincher.host.v1` (`schema_version`, `sequence`, `correlation_id`, `transport`, `source_type`, `freshness`, custody IDs, payload) with strict timestamp validation.
- `src/projection.rs`: Deterministic `Reducer` producing `ProjectionState` and `IntentProjection` (`status`, `attention`, `authority`, `freshness`, `custody`, `conversation`, `denied_actions`, `pending_decisions`, `validation_history`, `recent_activity`, `unknown_events`). Enforces that `ReadyForReview` requires Decapod-sourced `validation == Passed` AND `proof == Passed` AND `authority == Confirmed`.
- `src/pincher_adapter.rs`: Live `PincherSourceAdapter` reading persisted `pincher.host.v1` JSONL logs, authenticated `pincher serve` HTTP endpoints, or `pincher` CLI output with cursor tracking and explicit freshness degradation.
- `src/decapod_enrichment.rs`: Read-only `DecapodEnrichmentAdapter` querying `decapod rpc --op observe.workspace|observe.timeline|state.resolve` (with read-only `.decapod/governance.json` fallback) to attach `SourceType::Decapod` authority facts.
- `src/actions.rs`: `ActionRouter` trait, `PincherActionRouter`, and `ReadOnlyActionRouter` routing receipt-backed human actions (`submit_intent`, `decide`, `send_message`, `cancel_run`, `resume_run`) without optimistic state mutation.
- `src/app.rs`, `src/ui.rs`, `src/main.rs`: Foreground Ratatui client with 5 drill-down tabs, 4 verbosity levels, intent composer, decision modals, `--monochrome` support, responsive `40x12` layout, `--json` projection output, and ephemeral UI state restoration (`~/.cache/amnion/ui-state.json`).
- `src/sources.rs`, `src/fixtures.rs`: `EventSourceAdapter` trait and 13 deterministic regression scenarios behind `--fixture`.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Core modules (11): `actions`, `app`, `decapod_enrichment`, `events`, `fixtures`, `lib`, `main`, `pincher_adapter`, `projection`, `sources`, `ui`
- Plugin/extension modules (0): none detected
- Build manifests (1): `Cargo.toml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `6f4805a2a6164dc2b25ed804d27c21766fd91c33a62412a5abda17807f2baf86`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
