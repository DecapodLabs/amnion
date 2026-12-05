# Interfaces

## Inbound Contracts
- **CLI Interface (`src/main.rs`):** `amnion [--repo <path>] [--pincher-bin <path>] [--pincher-url <url>] [--events-dir <path>] [--decapod-bin <path>] [--fixture] [--monochrome] [--json]` and `amnion --version` (`0.2.0`).
- **Event Envelope (`pincher.host.v1`, `src/events.rs`):** Consumes transport-neutral `SourceEvent` JSON envelopes carrying `event_id`, `event_type`, `source_timestamp`, `source_type` (`pincher` | `decapod` | `fixture` | `unknown`), `freshness`, optional `schema_version`, `sequence`, `correlation_id`, `transport`, custody references (`intent_id`, `run_id`, `decapod_session_id`, `agent_id`, `todo_id`, `work_unit_id`), and `payload`. Unknown event types are preserved safely.
- **Keyboard & Accessibility Contract (`src/app.rs`, `src/ui.rs`):** Navigation (`↑`/`↓`/`j`/`k`, `1`–`5` drill-down tabs, `Enter`/`d`, `v` verbosity), actions (`n` compose, `a` approve, `x` deny, `r` reply, `c` cancel, `u` resume, `q`/`Esc`), and non-color `text_badge()` cues across monochrome and `40x12` terminals.

## Outbound Dependencies
- **Pincher Action Routing (`src/actions.rs`):** Routes `submit_intent`, `decide`, `send_message`, `cancel_run`, and `resume_run` to `--pincher-bin` or authenticated `--pincher-url` (`Authorization: Bearer` via `PINCHER_AUTH_TOKEN`, never argv).
- **Decapod Read-Only Enrichment (`src/decapod_enrichment.rs`):** Invokes read-only Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or reads `.decapod/governance.json` read-only.

## Data Ownership
- Amnion owns zero governance databases or repository mutations. Only ephemeral UI preferences (selected intent, active tab, verbosity) are persisted in `~/.cache/amnion/ui-state.json`.

## Failure Semantics
- Malformed timestamps or missing event IDs fail closed (`EventParseError`) and increment diagnostics without panicking.
- Unreachable Pincher/Decapod sources produce explicit `SourceFreshness::Unavailable` and `ActionReceiptState::Unavailable` states rather than blank or optimistic success.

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

- Repository signal fingerprint: `1d20383841441e34ee88f89973bf6daba230963cbb83cbaceaad1d487260be3b`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
