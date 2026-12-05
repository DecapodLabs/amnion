# Architecture

## Direction
Amnion is a single-crate foreground Rust library and CLI (`amnion` v0.3.0, edition 2024, `unsafe_code = "forbid"`, `clippy::all = "deny"`) built on `ratatui`, `crossterm`, `clap`, `ureq`, and `serde_json`. It runs strictly in the foreground with zero background daemons and zero governance databases.

## Current Facts
- Single-crate Cargo package (`Cargo.toml`, version `0.3.0`, `rust-version = "1.90"`).
- Consumes `pincher.host.v1` events via JSONL logs, authenticated loopback HTTP, or `pincher` CLI, enriches read-only from Decapod, binds contextual requests with `selection.context.v1`, aggregates a bounded portfolio `AttentionInbox`, and verifies canonical `ActionReceiptAck` receipts in `ReceiptAckLedger`.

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

## Execution Path
1. `src/main.rs` parses CLI flags (`--repo`, `--pincher-bin`, `--pincher-url`, `--events-dir`, `--decapod-bin`, `--fixture`, `--monochrome`, `--json`, `--version`).
2. `src/pincher_adapter.rs` loads and incrementally tails `pincher.host.v1` events with sequence-cursor deduplication and explicit freshness states.
3. `src/decapod_enrichment.rs` queries read-only Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or `.decapod/governance.json` fallback to attach authoritative `SourceType::Decapod` evidence.
4. `src/projection.rs` reduces all events deterministically into `ProjectionState` and `IntentProjection` without ever allowing non-Decapod events to assert authoritative readiness.
5. `src/app.rs` & `src/ui.rs` render the calm TUI (or emit `--json` projection) and dispatch user decisions through `src/actions.rs` (`ActionRouter`) as receipt-backed requests.

## Concurrency and Runtime Model
- Single-process synchronous foreground event loop (250ms poll tick in TUI mode; one-shot exit in `--json` mode). Zero background daemons or orphaned child processes on quit.

## Deployment Topology
- Distributed both standalone (`cargo install` / GitHub release binary) and embedded as a version-pinned, SHA-256-verified component inside Darkmatter (`darkmatter amnion`).

## Data and Contracts
- Inbound `pincher.host.v1` envelopes (`src/events.rs`), versioned `selection.context.v1` (`SelectionContext`, `RequestMode`), reconciled `amnion.projection.v1` JSON snapshot with `projections`, `inbox` (`AttentionInbox`), and `selection_context` (`src/projection.rs`, `src/main.rs`), canonical `ActionReceiptAck` + `ReceiptAckLedger` (`src/actions.rs`), and ephemeral UI preferences (`~/.cache/amnion/ui-state.json`).

## Delivery Plan
- Maintain `pincher.host.v1` producer/consumer compatibility with Pincher and strict authority separation with Decapod across all releases.

## Risks and Mitigations
- **Stale or unreachable sources:** Mitigated by explicit `SourceFreshness::{Fresh, Stale, Unavailable}` surfacing and never fabricating healthy status.
- **Terminal escape injection:** Mitigated by sanitizing all untrusted strings in `src/ui.rs`.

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

- Repository signal fingerprint: `d9a80e273fac60fe4910d7015eda100985c2faa6d9fb5de95573d2b7a6976f26`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (2 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
