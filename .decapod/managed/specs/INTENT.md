# Intent

## Project Purpose
Amnion is the calm, projection-first human interaction layer for session-native, Decapod-governed autonomous agent work backed by Pincher. It lets engineers submit conversational intents, observe unattended prompt-to-delivery execution across concurrent governed sessions, optionally converse, pause, resume, cancel, or inspect genuine external prerequisites, and progressively examine custody and canonical delivery proof without turning the terminal into a raw log firehose, routing ordinary governed transitions through mandatory human approval gates, or creating a second governance authority.

## Product Outcome & Users
- **Primary users:** Engineers delegating and observing Pincher-executed, Decapod-governed autonomous software delivery locally from the terminal (`amnion` or `darkmatter amnion`).
- **Core separation of authority:** Decapod (`v0.185.0` machine-adjudicated session-native contract transitions) is the sole authority for custody, contract transition adjudication, validation, proofs, and verified delivery; Pincher executes inference, tools, patches, and autonomous remediation; Amnion renders reconciled projections and routes optional receipt-backed session controls without mandatory approval routing.

## Implemented Capabilities (Issue #16 — Session-Native Autonomous Interaction)
- **Session-Native Operational Projection Vocabulary & Removal of Mandatory Approval Routing (`src/projection.rs`, `src/actions.rs`, `src/pincher_adapter.rs`, `src/app.rs`, `src/ui.rs`, `src/fixtures.rs`):** Aligns Amnion with Decapod `v0.185.0` machine-adjudicated contract transitions by strictly separating all five operational states (`OperationalState`: `autonomous_repair`, `authoritative_pending_proof`, `denied_or_invalid_operation`, `external_blocker`, `verified_delivery`) alongside exact provenance (`ProvenanceSummary`: `repo_id`, `session_id`, `intent_id`, `candidate_sha`, `accepted_rev`, `receipt_id`, `receipt_sha256`). Removes mandatory human approval routing (`DecisionAction`, `DecisionSubmissionRequest`, `PendingDecision`, `DecisionState`, `ActionOperation::{Approve, Deny}`, `IntentStatus::WaitingApproval`, `Attention::Approval`, `InputMode::ConfirmDecision`, WebAuthn/Cloud Portal passkey prompts, and `'a'`/`'x'` approval keybindings) while retaining optional conversation (`send_message` / `'r'`), fresh intent (`submit_intent` / `'n'`), read-only explain (`'e'`), pause/resume (`'p'`/`'u'`), cancel (`'c'`), optional handoff (`'h'`/`'H'`), and truthful `ExternalBlockerRecord` surfacing.
- **Exact Provenance, Fail-Closed Negatives & Strict Repo Scoping (`src/events.rs`, `src/pincher_adapter.rs`, `src/projection.rs`, `src/decapod_enrichment.rs`):** Propagates `candidate_sha` and `receipt_id` alongside `repo_id`, `decapod_session_id`, `intent_id`, and `accepted_rev` across Pincher streaming, Decapod RPC enrichment, and restart/reconnect. Enforces `PincherSourceConfig::{expected_repo_id, strict_repo_scope}`, `Reducer::for_repo`, and `CanonicalValidationReceipt::is_authoritative_delivery` so replay, duplicate, late/superseded-candidate, mismatched-`accepted_rev`, stale, revoked (`validation.revoked`/`proof.revoked`/`delivery.revoked`/`receipt.revoked`/`session.revoked`), wrong-repo, wrong-session, and non-Decapod optimistic `run.ready`/`validation.receipt` claims fail closed.
- **Versioned Selection Context & Mode-Bound Routing (`selection.context.v1`, `src/events.rs`, `src/actions.rs`, `src/pincher_adapter.rs`):** Defines `SelectionContext` (including `SelectionEntityKind::{ExternalBlocker, DeliveryReceipt}`) and `RequestMode` (`ReadOnly` | `GovernedChange`). Routes explain/investigate (`ReadOnly`) and fresh-intent governed changes (`GovernedChange`) through Pincher with user-editable scope while enforcing locally via `GuardedActionRouter` and `SelectionContext::validate_for_dispatch` that `ReadOnly` cannot dispatch mutating actions and selection never grants authorization or transfers secrets/raw source.
- **Portfolio-Wide Attention Inbox (`src/projection.rs`, `src/decapod_enrichment.rs`, `src/app.rs`, `src/ui.rs`):** Projects a bounded `AttentionInbox` (max 128 items with explicit truncation count) deduplicated across repositories, strictly separating `ExternalBlocker` (`[EXT:BLK]`), `DeniedOrInvalidOperation` (`[DENIED]`), `AutonomousRepair` (`[AUTO:REP]`), `AuthoritativePendingProof` (`[PRF:PND]`), `StaleEvidence` (`[STALE]`), `UnavailableSource` (`[UNAVAIL]`), and `Advisory` (`[INFO]`) without fabricating priority scores, progress percentages, or mandatory approval queues.
- **Canonical Receipt-Backed Session Control Ledger & Model/Init Pass-Through (`src/actions.rs`, `src/pincher_adapter.rs`, `src/projection.rs`, `src/app.rs`, `src/ui.rs`):** Routes optional keyboard-confirmed session controls (`Cancel`, `Pause`, `Resume`, `HandoffAccept`, `HandoffReject`, `send_message`) through Pincher (`POST /v1/runs/{run_id}/{message,cancel,pause,resume,handoff}`) with full `ActionCorrelation` (`intent_id`, `run_id`, `session_id`, `work_unit_id`, `request_id`), tracks `PendingActionRequest` in `ReceiptAckLedger` without optimistic local mutation, expires overdue waits cleanly to `PendingAckLifecycle::TimedOut` with `retry_of_request_id`, and exposes Pincher pass-through for `GET /v1/models`, `POST /v1/provider`, and `POST /v1/init-repo` plus 9 typed `ProviderErrorDisposition` variants.
- **Canonical `pincher.host.v1` Event Normalization & Deterministic Reducer (`src/events.rs`, `src/projection.rs`):** Processes `pincher.host.v1` envelopes including `contract.transition.{evaluated,admitted,denied}`, `autonomous.repair.*`, `external.blocker`, `operation.denied`, `validation.{started,passed,failed,receipt,revoked}`, `proof.*`, `session.revoked`, `remediation.*`, `action.receipt.ack`, `run.{interrupted,resumed,ready,failed}`, `handoff.*`, and `source.unavailable` deterministically; legacy `approval.requested` events project into `AutonomousRepair` without creating a waiting-for-human gate.
- **Live Pincher Source Adapter & Read-Only Decapod Enrichment (`src/pincher_adapter.rs`, `src/decapod_enrichment.rs`):** Tails persisted `pincher.host.v1` JSONL event logs, queries `pincher serve` over authenticated loopback HTTP, or invokes `--pincher-bin` CLI with canonical `repo_id` attribution, and reconciles read-only Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or `.decapod/governance.json` evidence without mutating `.decapod/`.
- **Thin Terminal TUI & Backwards-Compatible CLI (`src/app.rs`, `src/ui.rs`, `src/main.rs`):** Renders `Operational State` badges (`[AUTO:REP]`, `[PRF:PND]`, `[DENIED]`, `[EXT:BLK]`, `[DELIV:OK]`), exact `Provenance:` line (`repo`, `session`, `intent`, `candidate`, `rev`, `receipt`), selection context chip, `[MODE:RO]`/`[MODE:GOV]` indicator, proof badges, and keyboard-navigable monochrome Portfolio Inbox (`6`/`i`, narrow-width safe at 80 cols and `40x12`). `--json` emits `amnion.projection.v1` with `projections`, `inbox`, and `selection_context`.

## Scope
- Foreground Rust library and Ratatui terminal client (`src/main.rs`, `src/app.rs`, `src/ui.rs`), canonical `pincher.host.v1` event parser and deterministic reducer (`src/events.rs`, `src/projection.rs`), live Pincher source adapter (`src/pincher_adapter.rs`), read-only Decapod enrichment (`src/decapod_enrichment.rs`), receipt-backed human action router (`src/actions.rs`), and deterministic regression fixtures (`src/fixtures.rs`).

## Constraints
- Strictly foreground process with zero background daemons and zero parallel governance databases.
- Zero `unsafe` code (`unsafe_code = "forbid"`), zero Clippy warnings (`clippy::all = "deny"`), and strict terminal escape sanitization.
- Public MIT repository boundary: zero proprietary Darkmatter code or assets mirrored into `DecapodLabs/amnion`.

## Non-Goals (Falsifiable)
| Non-goal | How to falsify |
|---|---|
| Running an LLM inference loop or executing repository mutations directly | Amnion calls an LLM API or edits repository source files directly |
| Creating a parallel governance database | Amnion writes SQLite/governance state under `.decapod/` or treats local cache as authoritative |
| Optimistically flipping approvals, validation, or readiness | Any UI action transitions `AuthorityState::Confirmed` or `IntentStatus::ReadyForReview` without authoritative `SourceType::Decapod` evidence |
| Mirroring proprietary Darkmatter source code | Any proprietary Darkmatter file appears in public `DecapodLabs/amnion` |

## Acceptance Criteria
- [x] `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` pass with zero warnings (`unsafe_code = "forbid"`).
- [x] `amnion --fixture --json` and `amnion --json` reconcile projections truthfully without fabricating readiness.
- [x] `decapod validate` passes cleanly on the workbranch candidate.
- [x] Paired comparison questions and side-bound revision citations (`#18`, coordinated with `pincher#30`): `ComparisonContext` (`comparison.context.v1`), `ComparisonSubjectRef`, `ComparisonCitation`, and `ComparisonTurnRecord` (`src/events.rs`, `src/actions.rs`, `src/projection.rs`, `src/app.rs`, `src/ui.rs`) bind read-only comparison questions to ordered `Before`/`After` revisions with order-sensitive `pair_fingerprint`, clamp partial/missing/truncated/superseded verdicts so partial input never claims `Complete`, preserve in-flight replies across focus switches and new revisions, support keyboard-only citation navigation (`[`/`]`/`g`/`Backspace`) with `SavedWorkFocus` return, and keep inquiries strictly read-only (`tests/comparison_citations_18.rs`).
- [x] Evidence-first completion and quiet progress for governed intents (`#19`, coordinated with `pincher#33`): `EvidenceCompletionSummary` (`IntentProjection::evidence_completion_summary` in `src/projection.rs`), `ProgressObservationRecord`, `ContextRenewalRecord`, `AssessmentFindingRecord`, `AssessmentIdentityConflict`, `AssessmentConflictKind`, `EvidenceApplicability`, `QuietActivityClass`, and `VisualFunctionalObservation` (`src/events.rs`, `src/ui.rs`) project reconciled outcomes, material changes, observed progress, context renewals, failed/rejected/retested findings, explicit unresolved abstentions (even without free-form limitations, strictly distinct from observed failures), typed assessment identity/verdict conflicts (preserving per-subject and per-criterion receipt isolation across normal/reversed/reloaded replay and canonical supersession), non-authoritative visual/functional references (`proves_correctness = false`), exclusions/limitations, and progressive `Quiet`/`Summary`/`Detailed` + Validation-tab monochrome drilldown across deterministic fixtures (`tests/evidence_completion_19.rs`).
- [x] Direct Decapod todo authoring as an agent-neutral work queue (`#24`, coordinated with `pincher#37`): `src/decapod_todo.rs` (`DecapodTodoDraft`, `DecapodBackendPosture`, `detect_repo_backend`, `author_decapod_todo`, `list_decapod_todos`, `list_decapod_todos_with_status`, `agent_handoff_prompt`), CLI subcommands (`amnion todo add`, `amnion todo list` in `src/main.rs`), interactive TUI authoring modal (`InputMode::AuthorTodo` via `'t'` in `src/app.rs` & `src/ui.rs`), and optional `todo_id`-bound Pincher dispatch (`ActionRouter::submit_intent_for_todo` via `'T'` / `--dispatch-pincher` in `src/actions.rs`) allow humans to persist structured Decapod todos directly into the repository's elected Decapod backend (local SQLite or configured remote backend) without requiring an LLM provider, with `--` argument separation, fail-closed remote backend error reporting preserving resumable `operation_id` (zero silent SQLite fallback), copyable agent handoff prompts (`Work on Decapod todo <id>: <title>` / `do <id>`), and zero shadow task databases (`tests/decapod_todo_authoring_24.rs`).

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 24 across `.github/` (1), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `src/` (12), `tests/` (8)
- Core modules: 12 | Workflows: 1 | Integration targets: 8
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `900fde9e3e0ea0c654fe27d38b85984062293b26c0c1088040e1ef0b0554595d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (12 files), `tests/` (8 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
