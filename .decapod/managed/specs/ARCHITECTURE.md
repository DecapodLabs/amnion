# Architecture

## Direction
Amnion is a single-crate foreground Rust library and CLI (crates.io package `amnion-ai` v0.4.0, exposing `[lib] name = "amnion"` and `[[bin]] name = "amnion"`, edition 2024, `unsafe_code = "forbid"`, `clippy::all = "deny"`) built on `ratatui`, `crossterm`, `clap`, `ureq`, and `serde_json`. It runs strictly in the foreground with zero background daemons and zero governance databases, governed under the Decapod `v0.194.2` session-native baseline.

## Current Facts
- Single-crate Cargo package (`Cargo.toml`, `[package] name = "amnion-ai"`, `[lib] name = "amnion"`, `[[bin]] name = "amnion"`, version `0.4.0`, `rust-version = "1.90"`, crates.io-ready metadata `repository = "https://github.com/DecapodLabs/amnion"`, `readme = "README.md"`, `license = "MIT"`), consolidating PRs `#17`–`#39` across 18 core modules (`src/*.rs`) and 17 integration test suites (`tests/*.rs`). Keeping `[lib] name = "amnion"` and `[[bin]] name = "amnion"` preserves all `use amnion::...` imports and the `amnion` CLI executable name across `cargo install amnion-ai` and release binaries.
- Consumes `pincher.host.v1` events via JSONL logs, authenticated loopback HTTP, or `pincher` CLI (with optional fail-closed `strict_repo_scope`), enriches read-only from Decapod (`observe.workspace`, `observe.timeline`, `state.resolve`, `observe.supervisory`, `inquisition.*`, `observe.{sdlc,supply_chain,verification_envelopes,resource_accounting,compliance}`), projects all five distinct `OperationalState` values and exact `ProvenanceSummary`, binds contextual requests with `selection.context.v1`, `comparison.context.v1`, and `darkmatter.orchestration_envelope.v1`, aggregates a bounded multi-repo portfolio `AttentionInbox` and `ThreadReconciler`, and verifies canonical `ActionReceiptAck` and `CanonicalValidationReceipt` records fail-closed.

## Topology
```mermaid
flowchart LR
  TM[External Ticket Managers / Direct Prompt<br/>GitHub, Jira, Linear, GitLab, Shortcut, Manual] --> TI[TicketIntakeAdapter & Pipeline<br/>src/ticket_intake.rs]
  TI -->|decapod eval + todo add| D[Decapod Control Plane<br/>read-only CLI RPC / governance.json]
  P[Pincher Runtime<br/>pincher.host.v1 JSONL / HTTP / CLI] --> PA[PincherSourceAdapter<br/>src/pincher_adapter.rs]
  D --> DE[DecapodEnrichmentAdapter<br/>src/decapod_enrichment.rs]
  PA --> R[Deterministic Reducer<br/>src/projection.rs]
  DE -->|workspace, timeline, state, supervisory, inquisition.* & observe.*| R
  R --> A[App State & Terminal Lens UI<br/>src/app.rs, src/ui.rs]
  D -->|group.*, pr_manifest, scorecard| FW[Fleet, PR Workbench & War-Room<br/>src/fleet.rs, src/workbench.rs, src/warroom.rs]
  FW --> A
  A -->|SDLC/Postmortem/Fan-Out Todo Drafts| TD[DecapodTodoDraft<br/>src/decapod_todo.rs]
  TD -->|decapod todo add --ref --operation-id| D
  A -->|Optional Session Controls| AR[PincherActionRouter<br/>src/actions.rs]
  AR -->|ActionReceipt| P
```

## Execution Path
1. `src/main.rs` parses CLI flags (`--repo`, `--pincher-bin`, `--pincher-url`, `--events-dir`, `--decapod-bin`, `--fixture`, `--monochrome`, `--json`, `--version`) and direct Decapod todo subcommands (`amnion todo add`, `amnion todo list`) that delegate strictly to `src/decapod_todo.rs` without requiring an LLM provider.
2. `src/decapod_todo.rs` detects the repository's elected `[repo].backend` posture from `.decapod/config.toml` (`DecapodBackendPosture::{Local, Remote, Uninitialized}`), validates `DecapodTodoDraft` inputs, builds safe argv with `--` separation before `<TITLE>`, invokes `decapod todo add --format json --headless` / `decapod todo list --format json --headless` with `current_dir(repo_root)` and `DECAPOD_CLAIM_AUTORUN=0`, fails closed on remote backend failures while preserving any resumable `operation_id` (never falling back silently to local SQLite), and emits a concise copyable agent handoff prompt (`Work on Decapod todo <id>: <title>` / `do <id>`).
3. `src/pincher_adapter.rs` loads and incrementally tails `pincher.host.v1` events with sequence-cursor deduplication, optional `expected_repo_id` / `strict_repo_scope` filtering, and explicit freshness states.
4. `src/decapod_enrichment.rs` queries read-only Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or `.decapod/governance.json` fallback to attach authoritative `SourceType::Decapod` evidence, stamping `repo_id`, `session_id`, `accepted_rev`, and `candidate_sha` provenance, handling revoked receipts (`validation.revoked`), and classifying `state.resolve` blockers truthfully into `external.blocker`, `operation.denied`, or `remediation.started`.
5. `src/projection.rs` (`Reducer` / `ProjectionEngine`, including `Reducer::for_repo`) reduces all events deterministically into `ProjectionState` and `IntentProjection`, derives `OperationalState` (`AutonomousRepair`, `AuthoritativePendingProof`, `DeniedOrInvalidOperation`, `ExternalBlocker`, `VerifiedDelivery`, plus `Observing`, `ReadOnlyCompleted`, `PausedOrCancelled`), tracks `ContractEvolutionEvent` and `ExternalBlockerRecord`, verifies `CanonicalValidationReceipt` against exact `(repo_id, session_id, intent_id, candidate_sha, accepted_rev)` provenance plus replay/duplicate/late/revoked guards, and verifies optional session control acks (`Cancel`, `Pause`, `Resume`, `HandoffAccept`, `HandoffReject`) in `ReceiptAckLedger`. Non-Decapod events can never assert `VerifiedDelivery`, and legacy `approval.requested` events never create mandatory human approval gates.
6. `src/app.rs` & `src/ui.rs` render the calm TUI (or emit `--json` projection) showing `OperationalState` badges, exact `Provenance:` tuples, external prerequisites, denied operations, contract evolution, and verified delivery receipts; support direct Decapod todo authoring (`InputMode::AuthorTodo` via `'t'`) and optional `todo_id`-bound Pincher handoff (`'T'` -> `submit_intent_for_todo`); dispatch optional session controls (`ReplyMessage`, `ConfirmCancel`, `ConfirmPause`, `ConfirmHandoff`, `ResumeRun`, `ComposeIntent`, `ContextualPrompt`) through `src/actions.rs` (`GuardedActionRouter`, `PincherActionRouter`) with full `ActionCorrelation`; register `PendingActionRequest` entries into `ack_ledger` without optimistic local mutation; and periodically expire timed-out waits (`expire_timed_out_actions`) in `src/main.rs`.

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
- **Conflating observation publication or visual captures with proof readiness (#19):** Mitigated by projecting `ObservationPublicationState` and `EvidenceCompletionSummary` (`progress.observed`, `context.renewed`, `assessment.observed`) separately from authoritative Decapod proof (`src/projection.rs`), enforcing `readback_verified`, `grants_readiness = false`, `proves_correctness = false`, and monotonic out-of-order reconciliation without mutating `proof_state`, `pr_ready`, or `attention`.
- **Cross-subject, cross-revision, and silent-abstention evidence contamination on replay (#19):** Mitigated in `src/projection.rs` (`handle_assessment_observed`, `reconcile_assessments`, `handle_context_renewed`, `handle_comparison_citations`, `attach_comparison_answer_if_present`, `handle_observation_publication_event`) by matching assessment deduplication only on exact `(assessment_id, subject_sha, criterion, kind, result, applicability, supersedes_assessment_id)`, honoring order-independent canonical supersession (`supersedes_assessment_id`/`supersedes`), surfacing typed `AssessmentIdentityConflict` (`SubjectMismatch`, `CriterionMismatch`, `ContradictoryVerdict`, `SelfSupersession`) without ever attaching subject B's receipt to subject A's outcome, preserving silent abstentions (`result = "abstained"`) in `unresolved_abstentions` and `exclusions_and_limitations` distinctly from observed failures, keying `context.renewed` by `(renewal_id, custody_task_id, accepted_base_sha, worktree_head_sha)`, and rejecting ambiguous `comparison.citations` when multiple `pair_fingerprint`s share a `comparison_id` without specifying `pair_fingerprint`.
- **Context drift and citation ambiguity during comparison turns (#18):** Mitigated by snapshotting ordered `ComparisonContext` pairs (`pair_fingerprint`) at send time (`App::submit_comparison_question`, `Reducer` `comparison.bound`/`comparison.citations`), clamping completeness on missing/truncated/superseded/unresolved inputs, and saving/restoring `SavedWorkFocus` on citation follow/return without mutating governed work.
- **Silent backend downgrade or CLI flag injection during Decapod todo authoring (#24):** Mitigated in `src/decapod_todo.rs` by parsing `[repo].backend` from `.decapod/config.toml` read-only, classifying remote failures as `DecapodTodoError::RemoteBackendFailed` with preserved `operation_id` and zero silent local SQLite fallback, validating allowlisted priorities and bounded title/meta inputs, and always placing `--` before `<TITLE>` in `decapod todo add --format json --headless` argv.
- **Older Decapod binary capability skew or fabricated readiness during Inquisition & SDLC enrichment (#26):** Mitigated in `src/decapod_enrichment.rs` and `src/projection.rs` by classifying `unknown_op` / `unsupported_no_recovery` responses into typed `InquisitionCapabilityState::CapabilityUnavailable` / `Unsupported` badges, surfacing `Stale` badges and explicit `None` (`unavailable`) telemetry rather than synthetic percentages or zeros, harvesting read-only `0.192.0` fallback signals (`observe.supervisory`, `observe.telemetry`, `observe.validation_plan`, `observe.specs`), and unconditionally clamping `grants_current_readiness = false` in `InquisitionProjection::clamp_non_authoritative` and `handle_inquisition_observed`.
- **Secret leakage, authority escalation, or duplicate todos in ticket intake and SDLC/postmortem workflows (#27, #31):** Mitigated in `src/events.rs`, `src/decapod_todo.rs`, and `src/ticket_intake.rs` by running `redact_secrets` across all untrusted ticket/SDLC/postmortem text, rejecting raw tokens in `TicketAdapterConfig::validate_no_persisted_secrets`, enforcing host-only env var credential lookup and `opt_in_live_network = false` defaults, gating all ticket intake through fail-closed `DecapodEvalSafetyGate` (`decapod eval --stdin --format json`), enforcing `grants_authority = false` and canonical `sdlc:`/`xrepo:` refs, computing SHA-256 deterministic `--operation-id` (`intake_*`, `sdlc_*`, `pm_*`) and mirror deduplication digests (`<!-- decapod-mirror:... -->`), and rejecting unverified status transitions lacking exact `(commit_sha, branch, receipt_id)`.
- **Multi-repo authority spoofing, dispute flattening, transcript bloat, simulation overclaiming, and zero-denominator scorecard inflation (#28, #29, #30):** Mitigated in `src/fleet.rs`, `src/workbench.rs`, and `src/warroom.rs` by enforcing `atomic_global_snapshot = false` and `CrossRepoReceiptRef.grants_downstream_readiness = false`, rejecting premature `FleetDispute` adjudication whenever unresolved owners, unacknowledged abstentions, or missing independent receipts remain, bounding `HandoffEnvelopeV2` to `<= 256 KiB` while rejecting raw transcript keys and secret material, gating delivery approvals, per-repo todo fan-out, PR review dispositions, and rollback admission strictly behind `[MODE:GOV]` and `ObserveOnly` fail-closed refusal (`DELIVERY_EXECUTION_DISABLED`), labeling all simulation outputs `CounterfactualEstimate` (`authoritative = false`, `grants_current_readiness = false`), and normalizing any `observed_total == 0` scorecard dimension to `DimensionVerdict::Unobserved` (`"unobserved (0/0)"`, zero synthetic `%`) with strict minimum-tier group ceilings.
- **External signal confusion with commissioned work or verified completion (#34):** Mitigated in `src/ticket_intake.rs`, `src/events.rs`, `src/projection.rs`, and `src/ui.rs` via pure read-only `CandidateMappingPreviewer` (`decapod.intent.candidate_preview.v1`, `created_work = false`, `modified_external_system = false`, `grants_authority = false`), explicit `CandidateMappingDisposition` rejections (`RepoMismatch`, `UnavailableInput`, `UnknownRule`, `OutdatedRule`, `DeniedScope`, `DuplicateDelivery`, `LateDelivery`, `PayloadConflict`), restart-safe `SignalDeliveryLedger` and `IntentIntakePipeline::hydrate_from_decapod_readback`/`submit_authorized_with_readback` with live `decapod todo list` readback verification, custody-isolated `signal.candidate`/`external.status.reported` reduction, five distinct `QuietAttentionSignal` indicators, and `evaluate_mirror_truth` / `VerifiedStatusTransition::from_verified_projection` preventing source-reported success from advancing work without canonical Decapod verification.
- **Cross-thread interference, authority spoofing via alias/mention/room/relay/correlation, unbounded notification suppression, and raw transcript broadcast (#35):** Mitigated in `src/thread_interaction.rs`, `src/projection.rs`, and `src/ui.rs` by evaluating authority fail-closed via `evaluate_sender_authority` (requiring canonical `sender_id` match and verified Decapod or direct local operator session while preserving `origin_source`/`delivery_source`/`relayed_by`/`display_alias`), isolating `ThreadState` per `(thread_id, intent_id, repo_id)` so urgent authenticated intent changes interrupt only the target thread, clamping `CoalescingPolicy` windows (`1..=300s`) and per-bucket caps (`1..=64`) with explicit overflow splits and `promote_starving_deferred` anti-starvation, reconciling duplicate/reordered/delayed/cancelled/stale-source inputs order-independently by stable `input_id` and `supersedes_input_id`, and rejecting forbidden transcript keys fail-closed (`RawTranscriptBlocked`).
- **Keyword-scraping routing brittleness, non-canonical harness bloat, chat-log clutter, and quota exhaustion surprises (#38):** Mitigated in `src/orchestration.rs`, `src/actions.rs`, `src/pincher_adapter.rs`, and `src/projection.rs`: `OrchestrationEnvelope::new` preserves raw spoken/typed `user_prompt` byte-for-byte untouched without regex or keyword rewriting, attaching `.decapod/config.toml` `[agent.routing]` (`primary -> secondary -> tertiary`), canonical 4-harness metadata (`antigravity`, `claude`, `codex`, `pincher`), ordered `recent_intents` (`prompts_ago = 1, 2, ...`), and `orchestration_directive` so primary-orchestrator inference owns routing and worktree segregation; `OrchestrationEnvelope::validate` and `parse_agent_routing_from_toml` reject non-canonical bloat harnesses fail-closed (`UnsupportedHarness`); `UsageBudgetPosture::evaluate` / `from_resource_burn` surfaces honest `QuotaPressure` and `BudgetSteeringAction` (`Continue`, `StatusCheck`, `WrapUpAndHandoff` with `handoff_target` pointing to the next fallback route) without fabricating missing token metrics; and `LifecycleCard` / `StashedLifecycleTray` enforce clean `ack -> (question) -> result` state transitions (requiring non-empty question text on `Question` and prohibiting regression out of terminal `Result`).

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Core modules (18): `actions`, `app`, `decapod_enrichment`, `decapod_todo`, `events`, `fixtures`, `fleet`, `lib`, `main`, `orchestration`, `pincher_adapter`, `projection`, `sources`, `thread_interaction`, `ticket_intake`, `ui`, (+2 more)
- Plugin/extension modules (0): none detected
- Build manifests (1): `Cargo.toml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `7f571fda0d870575a6b702ae792f43e0a033fe923d760ac521594e2ce6a4064c`
- Significant implementation surfaces: `.github/` (2 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (18 files), `tests/` (17 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
