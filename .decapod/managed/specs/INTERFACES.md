# Interfaces

## Inbound Contracts
- **CLI Interface (`src/main.rs`):** `amnion [--repo <path>] [--pincher-bin <path>] [--pincher-url <url>] [--events-dir <path>] [--decapod-bin <path>] [--fixture] [--monochrome] [--json]` and `amnion --version` (`0.3.2`, shipping PR `#14` Decapod `#2294` policy receipt-consumption routing under the Decapod `v0.184.0` governance baseline). `--json` emits `amnion.projection.v1` with backwards-compatible `projections` plus `inbox` (`AttentionInbox`) and `selection_context` (`selection.context.v1`).
- **Event Envelope (`pincher.host.v1`, `src/events.rs`):** Consumes transport-neutral `SourceEvent` JSON envelopes carrying `event_id`, `event_type`, `source_timestamp`, `source_type` (`pincher` | `decapod` | `fixture` | `unknown`), `freshness`, optional `schema_version`, `sequence`, `correlation_id`, `transport`, `repo_id`, `accepted_rev`, `workspace_branch`, `selection_context`, custody references (`intent_id`, `run_id`, `decapod_session_id`, `agent_id`, `todo_id`, `work_unit_id`), and `payload`. Unknown event types are preserved safely.
- **Versioned Selection Context (`selection.context.v1`, `src/events.rs`):** `SelectionContext` carries `schema_version`, `repo_id`, `accepted_rev`, `workspace_branch`, `entity_kind`, `entity_id`, `label`, `provenance`, `freshness`, user-editable `scope`, and `source_refs`; `RequestMode` separates `ReadOnly` from `GovernedChange`.
- **Canonical Action Receipt Ack & Policy Receipt-Consumption DTO (`src/actions.rs`, `src/pincher_adapter.rs`, `src/projection.rs`):** `DecisionSubmissionRequest` serializes `POST /v1/runs/{run_id}/decisions` payloads carrying `repo`, `decision_id`, `action`, correlation identifiers, optional `external_decision_id`, and optional `policy_receipt_envelope: Option<String>` (omitted from JSON when `None` or whitespace-only) for Decapod #2294 / Pincher PR #23 local WebAuthn v2 and Ed25519 v1 receipt consumption. `PendingDecision` projects `consent_channel` (`cloud_portal`, `local`, `local_webauthn`), `consent_url` (`?governance_request=...`), `cloud_request_id`, `scope`, and `authority_required` from flat or nested `payload.decision` events. `ActionReceipt` (`authoritative: false` always), `PendingActionRequest`, and `ActionReceiptAck` carry full `(intent_id, run_id, session_id, work_unit_id, request_id)` correlation (`ActionCorrelation`), and `ActionReceipt::authority_error_code()` detects fail-closed `LOCAL_AUTHORITY_RECEIPT_REQUIRED` and `CLOUD_AUTHORITY_UNVERIFIED` responses. `ActionReceiptAck` binds `receipt_id`, `receipt_sha256`, `actor`, `repo_id`, `subject_rev`, `operation` (`approve` | `deny` | `cancel` | `pause` | `resume` | `handoff_accept` | `handoff_reject`), `scope`, `custody_id`, `request_id`, `freshness`, `status`, and optional Pincher/Decapod receipt metadata (`canonical_ack_sha256`, `authority_basis`, `external_decision_id`, `expires_at`), verified by `ReceiptAckLedger` before transitioning local state across `action.receipt.ack`, `decision.receipt`, `approval.granted`/`denied`, and `handoff.accepted`/`rejected` payloads.
- **Keyboard & Accessibility Contract (`src/app.rs`, `src/ui.rs`):** Navigation (`↑`/`↓`/`j`/`k`, `[`/`]` inbox, `1`–`6`/`i` drill-down tabs including Portfolio Inbox, `Enter`/`d`, `v` verbosity), contextual mode & prompt (`e` read-only explain, `m` toggle `ReadOnly`/`GovernedChange`, `R`/`C` refresh/clear selection), explicit confirmation modals for governed actions (`n` compose, `a` approve, `x` deny, `r` reply, `c` cancel, `p` pause, `u` resume, `h` accept handoff, `H` reject handoff, `Tab` switch comment vs `policy_receipt_envelope` field in `ConfirmDecision`, `Enter` confirm, `Esc` cancel/quit), `ConfirmDecision` modal rendering of `cloud_portal` (`?governance_request=` URL) vs `local`/`local_webauthn` (`decapod govern policy request`) guidance and fail-closed `LOCAL_AUTHORITY_RECEIPT_REQUIRED` / `CLOUD_AUTHORITY_UNVERIFIED` rejection banners, calm default action state labels (`Requested`, `Acknowledged`, `Rejected`, `Timed out`, `Unavailable`) with raw receipts/correlation IDs in progressive detail, and non-color `text_badge()` cues (`[MODE:RO]`, `[MODE:GOV]`, `[PRF:CUR]`, `[PRF:HIS]`, `[PRF:CLM]`, `[PRF:BLK]`, `[PRF:INC]`, `[HUMAN]`, `[AUTO]`, `[STALE]`, `[UNAVAIL]`, `[INFO]`) across monochrome, 80-col, and `40x12` terminals.

## Outbound Dependencies
- **Pincher Action, Model Discovery & Init-Repo Routing (`src/actions.rs`, `src/pincher_adapter.rs`):** Routes `submit_contextual_request` (`explain` / `POST /v1/explain` for `ReadOnly`; `run` / `POST /v1/intents` with fresh intent for `GovernedChange`), `list_models` (`GET /v1/models`), `configure_provider` (`POST /v1/provider` with `reasoning_effort`), `init_repo` (`POST /v1/init-repo`), `submit_intent` (`POST /v1/intents`), `decide` / `decide_with_policy_receipt` (`POST /v1/runs/{run_id}/decisions` via `DecisionSubmissionRequest` with `decision_id`, `request_id`, `subject_rev`, and optional `policy_receipt_envelope` omitted when `None`, or CLI `--policy-receipt-envelope`), `send_message` (`POST /v1/runs/{run_id}/message`), `cancel_run` (`POST /v1/runs/{run_id}/cancel`), `pause_run` (`POST /v1/runs/{run_id}/pause`), `resume_run` (`POST /v1/runs/{run_id}/resume`), and `handoff_accept`/`handoff_reject` (`POST /v1/runs/{run_id}/handoff`) to `--pincher-bin` or authenticated `--pincher-url` (`Authorization: Bearer` via `PINCHER_AUTH_TOKEN`, never argv; `X-Amnion-Request-Id` header), enforced locally by `GuardedActionRouter` and `AttentionNotificationPolicy`. Maps HTTP `404`/`501`/`502`/`503` to `ReceiptState::Unavailable`, `408`/`504` to `ReceiptState::TimedOut`, and `403` (preserving `LOCAL_AUTHORITY_RECEIPT_REQUIRED` and `CLOUD_AUTHORITY_UNVERIFIED` codes) to `ReceiptState::Rejected` without mutating projection state.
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

- Repository signal fingerprint: `0b5bfad59f9e76b556e1a88548ba6a9f645e4e6049a5bc468426d1191cad85d9`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (3 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
