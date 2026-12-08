# Interfaces

## Inbound Contracts
- **CLI Interface (`src/main.rs`):** `amnion [--repo <path>] [--pincher-bin <path>] [--pincher-url <url>] [--events-dir <path>] [--decapod-bin <path>] [--fixture] [--monochrome] [--json]` and `amnion --version` (`0.3.1`). `--json` emits `amnion.projection.v1` with backwards-compatible `projections` plus `inbox` (`AttentionInbox`) and `selection_context` (`selection.context.v1`).
- **Event Envelope (`pincher.host.v1`, `src/events.rs`):** Consumes transport-neutral `SourceEvent` JSON envelopes carrying `event_id`, `event_type`, `source_timestamp`, `source_type` (`pincher` | `decapod` | `fixture` | `unknown`), `freshness`, optional `schema_version`, `sequence`, `correlation_id`, `transport`, `repo_id`, `accepted_rev`, `workspace_branch`, `selection_context`, custody references (`intent_id`, `run_id`, `decapod_session_id`, `agent_id`, `todo_id`, `work_unit_id`), and `payload`. Unknown event types are preserved safely.
- **Versioned Selection Context (`selection.context.v1`, `src/events.rs`):** `SelectionContext` carries `schema_version`, `repo_id`, `accepted_rev`, `workspace_branch`, `entity_kind`, `entity_id`, `label`, `provenance`, `freshness`, user-editable `scope`, and `source_refs`; `RequestMode` separates `ReadOnly` from `GovernedChange`.
- **Canonical Action Receipt Ack (`src/actions.rs`, `src/projection.rs`):** `ActionReceipt`, `PendingActionRequest`, and `ActionReceiptAck` carry full `(intent_id, run_id, session_id, work_unit_id, request_id)` correlation (`ActionCorrelation`). `ActionReceiptAck` binds `receipt_id`, `receipt_sha256`, `actor`, `repo_id`, `subject_rev`, `operation` (`approve` | `deny` | `cancel` | `pause` | `resume` | `handoff_accept` | `handoff_reject`), `scope`, `custody_id`, `request_id`, `freshness`, `status`, and optional Pincher/Decapod receipt metadata (`canonical_ack_sha256`, `authority_basis`, `external_decision_id`, `expires_at`), verified by `ReceiptAckLedger` before transitioning local state across `action.receipt.ack`, `decision.receipt`, `approval.granted`/`denied`, and `handoff.accepted`/`rejected` payloads.
- **Keyboard & Accessibility Contract (`src/app.rs`, `src/ui.rs`):** Navigation (`↑`/`↓`/`j`/`k`, `[`/`]` inbox, `1`–`6`/`i` drill-down tabs including Portfolio Inbox, `Enter`/`d`, `v` verbosity), contextual mode & prompt (`e` read-only explain, `m` toggle `ReadOnly`/`GovernedChange`, `R`/`C` refresh/clear selection), explicit confirmation modals for governed actions (`n` compose, `a` approve, `x` deny, `r` reply, `c` cancel, `p` pause, `u` resume, `h` accept handoff, `H` reject handoff, `Enter` confirm, `Esc` cancel/quit), calm default action state labels (`Requested`, `Acknowledged`, `Rejected`, `Timed out`, `Unavailable`) with raw receipts/correlation IDs in progressive detail, and non-color `text_badge()` cues (`[MODE:RO]`, `[MODE:GOV]`, `[PRF:CUR]`, `[PRF:HIS]`, `[PRF:CLM]`, `[PRF:BLK]`, `[PRF:INC]`, `[HUMAN]`, `[AUTO]`, `[STALE]`, `[UNAVAIL]`, `[INFO]`) across monochrome, 80-col, and `40x12` terminals.

## Outbound Dependencies
- **Pincher Action, Model Discovery & Init-Repo Routing (`src/actions.rs`, `src/pincher_adapter.rs`):** Routes `submit_contextual_request` (`explain` / `POST /v1/explain` for `ReadOnly`; `run` / `POST /v1/intents` with fresh intent for `GovernedChange`), `list_models` (`GET /v1/models`), `configure_provider` (`POST /v1/provider` with `reasoning_effort`), `init_repo` (`POST /v1/init-repo`), `submit_intent` (`POST /v1/intents`), `decide` (`POST /v1/runs/{run_id}/decisions` with `decision_id`, `request_id`, and `subject_rev` in JSON body), `send_message` (`POST /v1/runs/{run_id}/message`), `cancel_run` (`POST /v1/runs/{run_id}/cancel`), `pause_run` (`POST /v1/runs/{run_id}/pause`), `resume_run` (`POST /v1/runs/{run_id}/resume`), and `handoff_accept`/`handoff_reject` (`POST /v1/runs/{run_id}/handoff`) to `--pincher-bin` or authenticated `--pincher-url` (`Authorization: Bearer` via `PINCHER_AUTH_TOKEN`, never argv; `X-Amnion-Request-Id` header), enforced locally by `GuardedActionRouter` and `AttentionNotificationPolicy`. Maps HTTP `404`/`501`/`502`/`503` to `ReceiptState::Unavailable`, `408`/`504` to `ReceiptState::TimedOut`, and `403` to `ReceiptState::Rejected` without mutating projection state.
- **Decapod Read-Only Enrichment (`src/decapod_enrichment.rs`):** Invokes read-only Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or reads `.decapod/governance.json` read-only, preserving historical vs current proof states (`verified_current`, `historical`, `claimed_unverified`, `blocked`, `incomplete`).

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

- Repository signal fingerprint: `bf2aefab804cd11b670b70d02fc6ef2a6d21bacec42056927f3ab23fe8a52b40`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (3 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
