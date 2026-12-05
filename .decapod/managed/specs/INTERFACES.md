# Interfaces

## CLI Interface (`src/main.rs`)
- `amnion [--repo <path>] [--pincher-bin <path>] [--pincher-url <url>] [--events-dir <path>] [--decapod-bin <path>] [--fixture] [--monochrome] [--json]`
- `amnion --version` prints `amnion 0.2.0`.
- `--json` outputs `amnion.projection.v1` reconciled snapshot JSON and exits `0` without entering raw terminal mode.

## Inbound Contract (`pincher.host.v1`, `src/events.rs`)
Consumes transport-neutral `SourceEvent` envelopes carrying `event_id`, `event_type`, `source_timestamp`, `source_type` (`pincher` | `decapod` | `fixture` | `unknown`), `freshness` (`fresh` | `stale` | `unavailable` | `unknown`), optional `schema_version`, `sequence`, `correlation_id`, `transport`, custody references (`intent_id`, `run_id`, `decapod_session_id`, `agent_id`, `todo_id`, `work_unit_id`), and typed JSON `payload`. Unknown event types are preserved without crashing.

## Outbound Contracts
- **Pincher Action Routing (`src/actions.rs`):** Submits `submit_intent`, `decide` (`approve` | `deny` | `respond`), `send_message`, `cancel_run`, and `resume_run` via `--pincher-bin` CLI or authenticated `--pincher-url` (`PINCHER_AUTH_TOKEN` via Bearer header, never argv). Always returns typed `ActionReceipt` (`authoritative: false`) and waits for reconciled Pincher/Decapod events before updating status.
- **Decapod Read-Only Enrichment (`src/decapod_enrichment.rs`):** Invokes read-only Decapod RPCs (`observe.workspace`, `observe.timeline`, `state.resolve`) or reads `.decapod/governance.json` read-only. Never mutates `.decapod/`.

## Keyboard & Accessibility Contract (`src/app.rs`, `src/ui.rs`)
- Navigation: `↑`/`↓`/`j`/`k` (intent list), `1`–`5` (drill-down tabs), `Enter`/`d` (detail toggle), `v` (verbosity cycle: `Quiet` → `Summary` → `Detailed` → `Debug`).
- Actions: `n` (compose intent), `a` (approve decision), `x` (deny decision), `r` (reply), `c` (cancel run), `u` (resume run), `q`/`Esc` (cancel modal / quit).
- Non-color cues: Every status and attention state renders an explicit textual badge (`text_badge()`) so monochrome (`--monochrome` / `NO_COLOR`) and narrow (`40x12`) terminals remain legible.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CLI/RPC/protocol surfaces (2): `src/lib.rs`, `src/main.rs`
- Manifest authority path: `.decapod/managed/.manifest.json`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `6f4805a2a6164dc2b25ed804d27c21766fd91c33a62412a5abda17807f2baf86`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
