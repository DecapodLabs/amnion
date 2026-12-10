# Architecture

## Direction
Amnion is a single-crate foreground Rust library and CLI (`amnion` v0.3.2, edition 2024, `unsafe_code = "forbid"`, `clippy::all = "deny"`) built on `ratatui`, `crossterm`, `clap`, `ureq`, and `serde_json`. It runs strictly in the foreground with zero background daemons and zero governance databases, governed under the Decapod `v0.184.0` baseline.

## Current Facts
- Single-crate Cargo package (`Cargo.toml`, version `0.3.2`, `rust-version = "1.90"`), shipping PR `#14` Decapod `#2294` policy receipt routing and consent-channel projection with zero dependency changes from `v0.3.1`.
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
4. `src/projection.rs` (`Reducer` / `ProjectionEngine`) reduces all events deterministically into `ProjectionState` and `IntentProjection`, extracts `PendingDecision` authorization channel metadata (`consent_channel`, `consent_url`, `cloud_request_id`, `scope`, `authority_required`) from both flat and Pincher-nested `payload.decision` envelopes (`approval.requested` / `decision.requested`), parses Pincher/Decapod receipt payloads (`action.receipt.ack`, `decision.receipt`, `approval.granted`/`denied`, `handoff.accepted`/`rejected`), verifies them against `ProjectionState.ack_ledger`, and never allows non-Decapod events to assert authoritative readiness or bypass open approval gates.
5. `src/app.rs` & `src/ui.rs` render the calm TUI (or emit `--json` projection), dispatch keyboard-confirmed human decisions (`ConfirmDecision` with optional `policy_receipt_envelope`, `ConfirmCancel`, `ConfirmPause`, `ConfirmHandoff`, `ResumeRun`) through `src/actions.rs` (`ActionRouter::decide_with_policy_receipt`, `GuardedActionRouter`, `PincherActionRouter`) and `DecisionSubmissionRequest` (`src/pincher_adapter.rs`) with full `ActionCorrelation`, keep `ConfirmDecision` open with explicit fail-closed guidance on `LOCAL_AUTHORITY_RECEIPT_REQUIRED` / `CLOUD_AUTHORITY_UNVERIFIED` rejections, register `PendingActionRequest` entries into `ack_ledger` via `App::handle_key_with_router_and_reducer`, and periodically expire timed-out waits (`expire_timed_out_actions`) in `src/main.rs` without ever optimistically mutating projected governance state.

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

- Repository signal fingerprint: `0b5bfad59f9e76b556e1a88548ba6a9f645e4e6049a5bc468426d1191cad85d9`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (3 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
