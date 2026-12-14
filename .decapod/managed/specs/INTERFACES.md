# Interfaces

## Inbound Contracts
- **CLI Interface (`src/main.rs`):** `amnion [--repo <path>] [--pincher-bin <path>] [--pincher-url <url>] [--events-dir <path>] [--decapod-bin <path>] [--fixture] [--monochrome] [--json]` and `amnion --version` (governed under Decapod `v0.185.0`). `--json` emits `amnion.projection.v1` with `projections` (including `operational_state`, `external_blockers`, `contract_transitions`, and canonical `validation_receipt`), `inbox` (`AttentionInbox`), and `selection_context` (`selection.context.v1`).
- **Event Envelope (`pincher.host.v1`, `src/events.rs`):** Consumes transport-neutral `SourceEvent` JSON envelopes carrying `event_id`, `event_type`, `source_timestamp`, `source_type` (`pincher` | `decapod` | `fixture` | `unknown`), `freshness`, optional `schema_version`, `sequence`, `correlation_id`, `transport`, `repo_id`, `accepted_rev`, `candidate_sha` (alias `commit_sha`), `receipt_id`, `workspace_branch`, `selection_context`, custody references (`intent_id`, `run_id`, `decapod_session_id`, `agent_id`, `todo_id`, `work_unit_id`), and `payload`. Unknown event types are preserved safely.
- **Versioned Selection Context (`selection.context.v1`, `src/events.rs`):** `SelectionContext` carries `schema_version`, `repo_id`, `accepted_rev`, `workspace_branch`, `entity_kind` (including `ExternalBlocker` and `DeliveryReceipt`), `entity_id`, `label`, `provenance`, `freshness`, user-editable `scope`, and `source_refs`; `RequestMode` separates `ReadOnly` from `GovernedChange`.
- **Canonical Action Receipt Ack & Delivery Provenance (`src/actions.rs`, `src/projection.rs`):** `ActionReceipt` (`authoritative: false` always), `PendingActionRequest`, and `ActionReceiptAck` carry full `(intent_id, run_id, session_id, work_unit_id, request_id)` correlation (`ActionCorrelation`). `ActionReceiptAck` binds `receipt_id`, `receipt_sha256`, `actor`, `repo_id`, `subject_rev`, `operation` (`cancel` | `pause` | `resume` | `handoff_accept` | `handoff_reject`), `scope`, `custody_id`, `request_id`, `freshness`, `status`, and optional Pincher/Decapod receipt metadata (`canonical_ack_sha256`, `authority_basis`, `external_decision_id`, `expires_at`), verified by `ReceiptAckLedger` before transitioning local run/handoff state. `CanonicalValidationReceipt` binds `receipt_id`, `receipt_sha256`, `candidate_sha`, `head_sha`, `accepted_rev`, `repo_id`, `session_id`, `intent_id`, `verified`, `publication_ready`, and `revoked`, and `IntentProjection::provenance()` exposes `ProvenanceSummary`.
- **Keyboard & Accessibility Contract (`src/app.rs`, `src/ui.rs`):** Navigation (`↑`/`↓`/`j`/`k`, `[`/`]` inbox, `1`–`6`/`i` drill-down tabs including Portfolio Inbox, `Enter`/`d`, `v` verbosity), contextual mode & prompt (`e` read-only explain, `m` toggle `ReadOnly`/`GovernedChange`, `R`/`C` refresh/clear selection), optional session controls (`n` compose new intent, `r` optional conversation reply, `c` cancel, `p` pause, `u` resume, `h` accept handoff, `H` reject handoff, `Enter` confirm, `Esc` cancel/quit — with zero mandatory approval/passkey keys or modals), calm default action state labels (`Requested`, `Acknowledged`, `Rejected`, `Timed out`, `Unavailable`) with raw receipts/correlation IDs in progressive detail, and non-color `text_badge()` cues (`[AUTO:REP]`, `[PRF:PND]`, `[DENIED]`, `[EXT:BLK]`, `[DELIV:OK]`, `[MODE:RO]`, `[MODE:GOV]`, `[PRF:CUR]`, `[PRF:HIS]`, `[PRF:CLM]`, `[PRF:BLK]`, `[PRF:INC]`, `[STALE]`, `[UNAVAIL]`, `[INFO]`) across monochrome, 80-col, and `40x12` terminals.

## Outbound Dependencies
- **Pincher Optional Session Controls, Model Discovery & Init-Repo Routing (`src/actions.rs`, `src/pincher_adapter.rs`):** Routes `submit_contextual_request` (`explain` / `POST /v1/explain` for `ReadOnly`; `run` / `POST /v1/intents` with fresh intent for `GovernedChange`), `list_models` (`GET /v1/models`), `configure_provider` (`POST /v1/provider` with `reasoning_effort`), `init_repo` (`POST /v1/init-repo`), `submit_intent` (`POST /v1/intents`), `send_message` (`POST /v1/runs/{run_id}/message`), `cancel_run` (`POST /v1/runs/{run_id}/cancel`), `pause_run` (`POST /v1/runs/{run_id}/pause`), `resume_run` (`POST /v1/runs/{run_id}/resume`), and `handoff_accept`/`handoff_reject` (`POST /v1/runs/{run_id}/handoff`) to `--pincher-bin` or authenticated `--pincher-url` (`Authorization: Bearer` via `PINCHER_AUTH_TOKEN`, never argv; `X-Amnion-Request-Id` header), enforced locally by `GuardedActionRouter` and `AttentionNotificationPolicy`. Maps HTTP `404`/`501`/`502`/`503` to `ReceiptState::Unavailable`, `408`/`504` to `ReceiptState::TimedOut`, and `403` to `ReceiptState::Rejected` without mutating projection state.
- **Decapod Read-Only Enrichment (`src/decapod_enrichment.rs`):** Invokes read-only Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or reads `.decapod/governance.json` read-only, propagating exact `(repo_id, session_id, candidate_sha, accepted_rev, receipt_id)` provenance and preserving historical vs current proof states (`verified_current`, `historical`, `claimed_unverified`, `blocked`, `incomplete`), revocations, and truthful blocker categories.

## Data Ownership
- Amnion owns zero governance databases or repository mutations. Only ephemeral UI preferences (selected intent, active tab, verbosity) are persisted in `~/.cache/amnion/ui-state.json`.

## Failure Semantics
- Malformed timestamps or missing event IDs fail closed (`EventParseError`) and increment diagnostics without panicking.
- Unreachable Pincher/Decapod sources produce explicit `SourceFreshness::Unavailable` and `ActionReceiptState::Unavailable` states rather than blank or optimistic success.

## Paired Revision Comparison & Citation Contract (#18)
- `comparison.context.v1` (`ComparisonContext`, `ComparisonSubjectRef`, `ComparisonRole::{Before, After}`, `ComparisonCoverage`, `ComparisonVerdictCompleteness`, `ComparisonCitation`, `ComparisonTurnRecord` in `src/events.rs`) extends `ContextualRequest` (`ContextualRequest::read_only_comparison` in `src/actions.rs`) strictly in `RequestMode::ReadOnly` while preserving single-subject `selection.context.v1` workflows unchanged.
- `PincherActionRouter::submit_contextual_request` serializes `comparison_context` onto `POST /v1/explain` (and `--comparison-context` on CLI) and reads `run_id` / `intent_id` from both top-level and `/summary/*` Pincher `RunDetail` envelopes.
- `Reducer` consumes `comparison.bound`, `comparison.citations`, and comparison-bound `assistant.message` into `IntentProjection::comparisons`, matching strictly by `(comparison_id, pair_fingerprint)` so swapped Before/After order creates a distinguishable record without overwriting prior turns, and clamping `verdict_completeness` via `ComparisonTurnRecord::clamp_verdict_completeness` whenever either side is unavailable, truncated, missing, superseded, or unresolved.
- Keyboard-only navigation (`[`/`]` cycle citations in Conversation tab, `g` follows a citation onto `SelectionContext`, `Backspace` restores `SavedWorkFocus` via `App::return_from_citation`) keeps prior work intact and surfaces monochrome-safe `[BEFORE]`, `[AFTER]`, `[CMP:*]`, `[SUPERSEDED]`, and `[UNRESOLVED]` cues (`src/app.rs`, `src/ui.rs`).

## Observation Publication & Evidence-First Completion Projection (#19)
- Consumes `observation.publication.{pending,verified,unknown,failed,recovered}` events from `pincher.host.v1` into `ObservationPublicationState` (`src/events.rs`, `src/projection.rs`), exposed on `IntentProjection` and `SessionSummary`.
- Consumes `progress.observed`, `context.renewed`, and `assessment.observed` events into `IntentProjection::{progress_observations, context_renewals, assessments}` and derives `EvidenceCompletionSummary` via `IntentProjection::evidence_completion_summary()`, keeping `EvidenceApplicability::{Current, Historic, Stale, Missing, Unsupported, Unavailable, Unknown}` and `QuietActivityClass::{AutonomousActivity, CorrectionRetry, VerificationPending, ExternalPrerequisite, VerifiedCompletion, InterruptedResumed, EmptyHistory}` strictly distinct while guaranteeing `grants_readiness = false` and `VisualFunctionalObservation.proves_correctness = false`.
- Strictly separates observation publication disposition (`ObservationPublicationDisposition`) and coverage (`ObservationCoverageStatus::{Complete, Partial, Stale, Unsupported, Unknown}`) from accepted source, task custody, and `AuthoritativeProofState`.
- Anti-overclaim and replay determinism: any `verified`/`recovered` event with `readback_verified = false` downgrades to `PublishedUnverified`; verified receipts and distinct `evidence_refs` survive out-of-order and reload replay; autonomous recovery never triggers `Attention::ApprovalRequired`.
- Summary and Proofs panels (`src/ui.rs`) display monochrome-safe badges (`[OBS:*]`, `[ACT:*]`, `[APPL:*]`, `[PROG:*]`), coverage, readback state, attempt counts, reason codes, evidence references, and progressive `Quiet`/`Summary`/`Detailed` drilldown independently of authoritative proof readiness.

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

- Repository signal fingerprint: `8cfb82fecb013f2d6b76525bc54e4682d69b5aefa9a67b0c50be7c66fcdd1ce2`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (7 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
