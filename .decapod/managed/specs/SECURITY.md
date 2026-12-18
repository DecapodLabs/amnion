# Security

## Threat Model
- **Terminal Escape Injection (`src/ui.rs`):** Untrusted model text, selection chips, inbox reasons, event payloads, and error strings are stripped of ESC and raw control characters before rendering.
- **Silent Mutation Escalation & Secret Leakage (`src/events.rs`, `src/actions.rs`, `src/app.rs`):** `RequestMode::ReadOnly` is enforced locally by `GuardedActionRouter` and `App::guard_mutating_key`, rejecting mutating actions before transport invocation. `SelectionContext::validate_for_dispatch` and `ComparisonContext::validate` reject `grants_authority = true`, `include_raw_source = true`, stale contexts for `GovernedChange`, mutating `GovernedChange` requests carrying `comparison_context` (`#18`), and sensitive/secret material (`.env`, private keys, bearer/API tokens, cookies) in prompts, scope, and source refs.
- **Receipt Forgery, Replay, Cross-Repo Confusion, Correlation Spoofing, Invented Approval Authority, & Revocation Bypass (`src/actions.rs`, `src/pincher_adapter.rs`, `src/projection.rs`, `src/app.rs`, `src/ui.rs`):** Amnion removes all mandatory human approval/passkey UI gates and never fabricates local UI-derived authority or privilege expansion. Both `ReceiptAckLedger` (for optional session controls) and `Reducer` canonical delivery verification (`CanonicalValidationReceipt::is_authoritative_delivery`) require canonical `SourceType::Decapod` authority, fresh status, and exact binding across `repo_id`, `session_id`, `intent_id`, `candidate_sha`/`head_sha`, `accepted_rev`, and `receipt_id`/`receipt_sha256` (plus actor, operation, scope, custody, and `request_id` for control acks). `PincherSourceAdapter` `strict_repo_scope` and `Reducer::for_repo` reject wrong-repo events fail-closed. Replayed, duplicate, late/superseded-candidate, mismatched-revision, expired, tampered, cross-repo, wrong-session, revoked (`validation.revoked`/`proof.revoked`/`delivery.revoked`/`receipt.revoked`/`session.revoked`), or post-timeout receipts are rejected without mutating state; revocation immediately demotes `VerifiedDelivery` and permanently blocks replay of that receipt; kernel-denied operations (`DeniedOrInvalidOperation`) and genuine external prerequisites (`ExternalBlocker`) are never convertible into a local approval prompt.
- **Optimistic Authority Escalation (`src/projection.rs`, `src/actions.rs`):** Prevented by strictly separating Pincher observations (`ObservedOnly` / `ClaimedUnverified`, `ProgressObservationRecord.grants_readiness = false`, `AssessmentFindingRecord.grants_readiness = false`, `VisualFunctionalObservation.proves_correctness = false`) from Decapod canonical readback (`Confirmed` / `VerifiedCurrent` / `VerifiedDelivery`), rejecting optimistic non-canonical `run.ready` or `Pincher` `validation.receipt` claims, and demoting `Historical` proofs whenever candidate/head advances or `stale_vs_head` is set.
- **Memory & Lint Safety (`Cargo.toml`):** `unsafe_code = "forbid"` and `clippy::all = "deny"`; bounded activity, event, conversation, receipt history, and `AttentionInbox` (128 items) buffers prevent unbounded memory growth.
- **External Ticket Intake, Candidate Previews, Secret Redaction & Host-Only Credentials (`src/ticket_intake.rs`, `src/events.rs`, `src/decapod_todo.rs`, `src/projection.rs`):** All external ticket adapter configurations (`TicketAdapterConfig`) store only uppercase host environment variable names (`token_env_var`, `email_env_var`) validated by `validate_no_persisted_secrets()`, default to `opt_in_live_network = false`, and never write credentials into `.decapod/`. Candidate mapping previews (`CandidateMappingPreviewer`) are strictly side-effect-free (`created_work = false`, `modified_external_system = false`, `grants_authority = false`), fail closed on wrong repo, unknown/outdated rules, denied scopes (`.decapod/`, `.github/workflows/`, path traversal, unlisted prefixes), missing inputs, sensitive material, and mutated payloads reusing an existing `event_id`. Every external ticket or direct prompt must pass fail-closed `DecapodEvalSafetyGate` (`decapod eval --stdin --format json`) before `decapod todo add`, untrusted event text NEVER grants authorization, and `signal.candidate`/`external.status.reported` events cannot overwrite active custody or advance completion status. `redact_secrets` scrubs PEM keys, Authorization/Bearer tokens, URL basic auth credentials, and provider API tokens across ticket prompts, candidate signals, SDLC empirical summaries, postmortem descriptions, and outbound mirror comments. External tickets and SDLC/postmortem signals strictly enforce `grants_authority = false`.
- **Read-Only Inquisition Boundary (`src/decapod_enrichment.rs`, `src/projection.rs`):** Read-only Inquisition and SDLC RPC queries never mutate `.decapod/` state and unconditionally clamp `grants_current_readiness = false` across projections and sub-receipts.
- **Multi-Repo Isolation, Zero-Transcript Handoffs & Policy-Bounded Delivery/Rollback Gates (`src/fleet.rs`, `src/workbench.rs`, `src/warroom.rs`):** Read-only `--group`/`--scan` discovery never mutates member repos and enforces `atomic_global_snapshot = false` plus `CrossRepoReceiptRef.grants_downstream_readiness = false` (no cross-repo authority spoofing). `HandoffEnvelopeV2` rejects forbidden raw transcript keys (`transcript`, `chat_history`, `raw_messages`, etc.), oversized payloads (`> 256 KiB`), secret material, and `grants_readiness = true`. Scoped delivery approvals, per-repo todo fan-out, PR review dispositions, and War-Room rollback admissions are strictly gated behind `[MODE:GOV]`, fail closed under `DeliveryPolicyPosture::ObserveOnly` (`DELIVERY_EXECUTION_DISABLED`), verify exact commit SHA + expiry + `decapod validate` proof prerequisites, require readback verification on rollbacks, and never fabricate readiness (`grants_validation_readiness = false`, `grants_merge_authority = false`, `grants_current_readiness = false`).
- **Independent-Sender Thread Authorization, Scope Isolation & No-Transcript-Broadcast (`src/thread_interaction.rs`, `src/projection.rs`, `src/ui.rs`):** `evaluate_sender_authority` enforces fail-closed sender verification so display aliases, mentions, room/channel membership, relays without canonical Decapod verification, unknown sources, wrong repositories, and correlated events alone NEVER grant authority, commission work, or interrupt threads. `ThreadReconciler::ingest` enforces strict `(thread_id, intent_id, repo_id)` scope binding (`ScopeConflict`), rejects changed payloads under reused `input_id` (`PayloadConflict`), blocks raw transcript keys (`transcript`, `raw_transcript`, `full_transcript`, `chat_history`, `raw_messages`, `conversation_dump`, `message_history`) and secret material fail-closed (`RawTranscriptBlocked`), and rejects non-Decapod completion claims (`UnverifiedCompletionClaim`).

## Authentication
- When communicating with a local `pincher serve` instance (`--pincher-url`), Amnion authenticates using `PINCHER_AUTH_TOKEN` sent exclusively via HTTP `Authorization: Bearer` headers (never CLI argv).

## Authorization
- Amnion holds zero direct mutation authority over repositories or `.decapod/` state and never hosts mandatory approval prompts for ordinary governed transitions. Optional session controls are submitted as explicit requests to Pincher, and Decapod remains the sole judge of custody, contract transitions, validation, proof, and verified delivery.

## Data Classification
- Ephemeral UI state (`~/.cache/amnion/ui-state.json`) contains only non-sensitive selection IDs and view settings; tokens, passwords, and API keys are never logged, rendered, or written to disk.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Security/policy/auth surfaces (1): `tests/decapod_todo_authoring_24.rs`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `2819cdc6508f818b3a56fbaad5ec424f950e93f4e4db0c8aa890e91e2d83ce9b`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (17 files), `tests/` (16 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
