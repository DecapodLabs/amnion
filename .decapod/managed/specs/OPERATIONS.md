# Operations

## Build, Packaging & Runtime Model
- **Foreground Execution:** Runs exclusively in the foreground (terminal TUI or one-shot `--json` snapshot) and exits cleanly with zero orphaned processes or background daemons.
- **Bundled & Standalone Distribution:** Ships independently via Cargo/GitHub releases and embedded as a version-pinned, SHA-256-verified component inside Darkmatter (`darkmatter amnion`).

## Service Level Objectives
- Event reduction and terminal frame rendering complete within the 250ms interactive refresh budget across bounded event windows; `--json` exits cleanly without blocking on absent sources.

## Monitoring
- Surfaces live source freshness (`Fresh`, `Stale { age_seconds }`, `Unavailable { reason }`), unknown event counts, and authoritative Decapod reconciliation status directly in the projection model and `--json` output.

## Incident Response
- If ephemeral UI state (`~/.cache/amnion/ui-state.json`) becomes corrupted, Amnion falls back cleanly to defaults without affecting Decapod governance state or Pincher run continuity.
- If Pincher or Decapod becomes unavailable, Amnion preserves last-known observations tagged `Unavailable`/`Stale` and recovers deterministically on reconnect/restart.
- If a dispatched human action times out (`PendingAckLifecycle::TimedOut` / `ReceiptState::TimedOut`) or hits an unsupported/unavailable Pincher endpoint (`404`/`501`/`503` -> `ReceiptState::Unavailable`), Amnion leaves projected governance state unchanged, rejects late receipts for timed-out requests, and links safe retries via `retry_of_request_id`.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Operational/deployment/workflow surfaces (1): `.github/workflows/decapod-validate.yml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `7387bd6730e5c170c1bb49ea0b0df795b1738e21ac105c3add833400ef77998e`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (3 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
