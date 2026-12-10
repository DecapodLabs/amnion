# Intent

## Project Purpose
Amnion is the calm, projection-first human interaction layer for Decapod-governed agent work backed by Pincher. It lets engineers submit conversational intents, navigate concurrent governed runs, respond to genuine human decision gates, and progressively inspect custody and proof evidence without turning the terminal into a raw log firehose or creating a second governance authority.

## Product Outcome & Users
- **Primary users:** Engineers overseeing and directing Pincher-executed, Decapod-governed software changes locally from the terminal (`amnion` or `darkmatter amnion`).
- **Core separation of authority:** Decapod is the sole authority for custody, approvals, validation, proofs, and promotion readiness; Pincher executes inference, tools, patches, and automatic governance; Amnion renders reconciled projections and routes receipt-backed human action requests.

## Implemented Capabilities (v0.3.2)
- **v0.3.2 Component Release:** Packages merged PR `#14` (Decapod `#2294` and Pincher PR `#23` policy receipt-consumption envelope `policy_receipt_envelope`, `cloud_portal` / `local` / `local_webauthn` consent channel projections, and fail-closed `LOCAL_AUTHORITY_RECEIPT_REQUIRED` / `CLOUD_AUTHORITY_UNVERIFIED` TUI handling) on top of the `v0.3.1` governed human-action routing (`#6`) baseline with zero dependency changes (`Cargo.toml` / `Cargo.lock` package `amnion` `0.3.1` -> `0.3.2`) and updates Decapod governance projections, managed Dockerfile pin, and agent entrypoints to released Decapod `v0.184.0`.
- **v0.3.1 Component Release Baseline:** Packages merged `#6` governed human-action routing, corrected live Pincher HTTP routes (`/v1/runs/{run_id}/decisions`, `/v1/runs/{run_id}/message`), `Pause`/`HandoffAccept`/`HandoffReject` operations, end-to-end correlation, and `TimedOut` safe-retry lifecycle on top of the `v0.3.0` contextual interaction baseline.
- **Versioned Selection Context & Mode-Bound Routing (`selection.context.v1`, `src/events.rs`, `src/actions.rs`, `src/pincher_adapter.rs`):** Defines `SelectionContext` (`schema_version`, `repo_id`, `accepted_rev`, `workspace_branch`, `entity_kind`, `entity_id`, `label`, `provenance`, `freshness`, `scope`, `source_refs`) and `RequestMode` (`ReadOnly` | `GovernedChange`). Routes explain/investigate (`ReadOnly`) and fresh-intent governed changes (`GovernedChange`) through Pincher with user-editable scope while enforcing locally via `GuardedActionRouter` and `SelectionContext::validate_for_dispatch` that `ReadOnly` cannot dispatch mutating actions and selection never grants authorization or transfers secrets/raw source. Detects stale revisions/branches and clears selection on repository change while preserving compatible selection across views.
- **Portfolio-Wide Human Attention & Decision Inbox (`src/projection.rs`, `src/decapod_enrichment.rs`, `src/app.rs`, `src/ui.rs`):** Projects a bounded `AttentionInbox` (max 128 items with explicit truncation count) deduplicated across repositories by `canonical_decision_id`, separating `HumanDecisionRequired`, `AutomatedRemediation`, `StaleEvidence`, `UnavailableSource`, and `Advisory` without fabricating priority scores, progress percentages, or aggregate success metrics. Surfaces authoritative Pincher #14 / Decapod proof states (`verified_current`, `historical`, `claimed_unverified`, `blocked`, `incomplete`).
- **Decapod #2294 & Pincher PR #23 Policy Receipt-Consumption Alignment (`src/pincher_adapter.rs`, `src/actions.rs`, `src/projection.rs`, `src/app.rs`, `src/ui.rs`):** Aligns Amnion's decision submission DTO (`DecisionSubmissionRequest`) with native local WebAuthn (`local` / `local_webauthn`) and Cloud Portal (`cloud_portal`) policy receipt-consumption contracts by carrying optional `policy_receipt_envelope: Option<String>` (omitted from serialized JSON when `None`) alongside `external_decision_id`. Projects `consent_channel`, `consent_url` (`?governance_request=...`), `cloud_request_id`, `scope`, and `authority_required` on `PendingDecision` (supporting both flat payloads and Pincher's nested `payload.decision` objects), displays channel-appropriate guidance (`cloud_portal` deep link vs `decapod govern policy request` local WebAuthn guidance) in the Summary pane and `ConfirmDecision` modal, and surfaces fail-closed `LOCAL_AUTHORITY_RECEIPT_REQUIRED` and `CLOUD_AUTHORITY_UNVERIFIED` rejections directly inside the TUI decision modal while keeping `ActionReceipt.authoritative == false` and local projections unmutated.
- **Canonical Receipt-Backed Action Acknowledgements, Governed Human-Action Routing (#6), & Model/Init Pass-Through (`src/actions.rs`, `src/pincher_adapter.rs`, `src/projection.rs`, `src/app.rs`, `src/ui.rs`):** Defines `ActionCorrelation`, `ActionReceiptAck`, `ReceiptAckLedger`, and `CanonicalValidationReceipt` strictly separating `pr_ready` from `completed` and enforcing exact `decapod_confirmed` receipt verification (rejecting `"unconfirmed"` substring traps, replay, duplicate, late, expired, cross-repo, correlation mismatch, and unauthorized sources). Routes explicit keyboard-confirmed human actions (`Approve`, `Deny`, `Cancel`, `Pause`, `Resume`, `HandoffAccept`, `HandoffReject`) through Pincher (`POST /v1/runs/{run_id}/decisions`, `POST /v1/runs/{run_id}/message`, `POST /v1/runs/{run_id}/cancel`, `POST /v1/runs/{run_id}/pause`, `POST /v1/runs/{run_id}/resume`, `POST /v1/runs/{run_id}/handoff`) carrying full `(intent_id, run_id, session_id, work_unit_id, request_id)` correlation, registers `PendingActionRequest` entries in `ReceiptAckLedger` on dispatch without optimistic local governance mutation, expires pending waits cleanly to `PendingAckLifecycle::TimedOut` with safe retry linking, and keeps the calm default view focused on concise action states while raw receipts and correlation IDs live in progressive detail. Exposes Pincher pass-through for `GET /v1/models`, `POST /v1/provider` (with `reasoning_effort`), and `POST /v1/init-repo`, surfaces effective run model/effort/egress binding and 9 `ProviderErrorDisposition` recovery dispositions on `RunProjection`/`SessionSummary`, and enforces `AttentionNotificationPolicy` (`repo_id:run_id:kind:decision_id` dedupe).
- **Canonical `pincher.host.v1` Event Normalization & Deterministic Reducer (`src/events.rs`, `src/projection.rs`):** Processes `pincher.host.v1` envelopes (`intent.created`, `run.started`, `assistant.delta`/`message`, `tool.*`, `action.admitted`/`denied`, `approval.*`, `validation.*`, `proof.*`, `proof.historical`, `remediation.*`, `advisory.recorded`, `action.receipt.ack`, `run.interrupted`/`resumed`/`ready`/`failed`, `handoff.*`, `source.unavailable`) deterministically with idempotent deduplication and strict Decapod-backed readiness gating.
- **Live Pincher Source Adapter & Read-Only Decapod Enrichment (`src/pincher_adapter.rs`, `src/decapod_enrichment.rs`):** Tails persisted `pincher.host.v1` JSONL event logs, queries `pincher serve` over authenticated loopback HTTP, or invokes `--pincher-bin` CLI with canonical `repo_id` attribution, and reconciles read-only Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or `.decapod/governance.json` evidence without mutating `.decapod/`.
- **Thin Terminal TUI & Backwards-Compatible CLI (`src/app.rs`, `src/ui.rs`, `src/main.rs`):** Renders selection context chip, `[MODE:RO]`/`[MODE:GOV]` indicator, historical vs current proof badges (`[PRF:CUR]`, `[PRF:HIS]`, `[PRF:CLM]`, `[PRF:BLK]`, `[PRF:INC]`), and keyboard-navigable monochrome Portfolio Inbox (`6`/`i`, narrow-width safe at 80 cols and 40x12). Extends `--json` output with `inbox` and `selection_context` alongside existing `projections`.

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

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 18 across `.github/` (1), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `src/` (11), `tests/` (3)
- Core modules: 11 | Workflows: 1 | Integration targets: 3
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `0b5bfad59f9e76b556e1a88548ba6a9f645e4e6049a5bc468426d1191cad85d9`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (3 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
