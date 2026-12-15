# Semantics

## State Machines
- **Session-Native Operational State (`OperationalState`):** Strictly separates the five core operational states — `AutonomousRepair` (`[AUTO:REP]`, in-scope autonomous remediation or kernel-adjudicated contract transition), `AuthoritativePendingProof` (`[PRF:PND]`, checks/validation in progress), `DeniedOrInvalidOperation` (`[DENIED]`, kernel-rejected or invalid operation / revoked receipt), `ExternalBlocker` (`[EXT:BLK]`, genuine external prerequisite never converted into a Decapod approval prompt), and `VerifiedDelivery` (`[DELIV:OK]`, independently verified canonical Decapod readback) — alongside `Observing`, `ReadOnlyCompleted`, and `PausedOrCancelled`.
- **Intent Lifecycle (`IntentStatus`):** `Unknown`, `Working`, `AutonomousRepair`, `AuthoritativePendingProof`, `DeniedOrInvalidOperation`, `ExternalBlocker`, `VerifiedDelivery`, `WaitingForEvidence`, `Completed` (read-only explain/investigate completion, never `verified_delivery`), `Blocked`, `Failed`, `Interrupted`, `ReadyForReview`, `HandedOff`, `Stale`, `Unavailable`, `Conflicting`. (`WaitingApproval` is removed.)
- **Evidence Provenance (`AuthorityState`):** `NotProvided`, `ObservedOnly` (Pincher runtime events), `Confirmed` (authoritative `SourceType::Decapod` evidence), `Conflicting`, `Unavailable`.
- **Authoritative Proof States (`AuthoritativeProofState`):** `VerifiedCurrent` (`[PRF:CUR]`), `Historical` (`[PRF:HIS]`), `ClaimedUnverified` (`[PRF:CLM]`), `Blocked` (`[PRF:BLK]`), `Incomplete` (`[PRF:INC]`).
- **Provider Error Dispositions (`ProviderErrorDisposition`):** `auth_required`, `model_unavailable`, `capability_mismatch`, `rate_limited`, `quota_exhausted`, `timeout`, `cancelled`, `stream_incomplete`, `uncertain_effect` (`is_external_prerequisite()` distinguishes genuine external prerequisites without implying mandatory Decapod approval).
- **Portfolio Attention Categories (`AttentionCategory`) & Policy (`AttentionNotificationPolicy`):** `ExternalBlocker` (`[EXT:BLK]`), `DeniedOrInvalidOperation` (`[DENIED]`), `AutonomousRepair` (`[AUTO:REP]`), `AuthoritativePendingProof` (`[PRF:PND]`), `StaleEvidence` (`[STALE]`), `UnavailableSource` (`[UNAVAIL]`), `Advisory` (`[INFO]`), deduplicated via `repo_id:run_id:kind:decision_id` while excluding ordinary agent activity.
- **Pending Action Ack Lifecycle (`PendingAckLifecycle`):** `Pending` -> `Acknowledged` | `Rejected` | `Interrupted` | `TimedOut { elapsed_ms }`, and `Acknowledged` | `Pending` -> `Revoked`. `ReceiptAckLedger::expire_timed_out(now)` transitions overdue `Pending` optional control requests (`Cancel`, `Pause`, `Resume`, `HandoffAccept`, `HandoffReject`) cleanly to `TimedOut { elapsed_ms }` without mutating authoritative governance projections; late receipts targeting timed-out requests fail closed as `RequestAlreadyTerminal`, while safe retries register a fresh `request_id` linked via `retry_of_request_id`.

## Invariants
- **Precedence Invariant (`Reducer::refresh_derived_state`, `IntentProjection::derive_operational_state`, `handle_ready_event`):** `Stale` / `Unavailable` / `Conflicting` / `DeniedOrInvalidOperation` / `ExternalBlocker` / `ValidationFailed` / `ProofFailed` / `Blocked` / `Interrupted` strictly take precedence over `VerifiedDelivery`. Unverified `run.ready` or non-Decapod `validation.receipt` observations can never establish `VerifiedDelivery` or mask denied operations or external blockers.
- **Verified Delivery & Exact Provenance Invariant (`CanonicalValidationReceipt::is_authoritative_delivery`, `IntentProjection::is_verified_delivery`):** `VerifiedDelivery` (`is_verified_delivery() == true`) is reachable ONLY with an exact fresh canonical `SourceType::Decapod` `CanonicalValidationReceipt` (`verified == true && publication_ready == true && !revoked`) matching exact `(repo_id, session_id, intent_id, candidate_sha == head_sha, accepted_rev)` provenance, `proof_state == VerifiedCurrent`, `!proof_stale_vs_head`, `authority == Confirmed`, and zero unresolved external blockers or revocations. Advancing candidate/head commit, receiving `stale_vs_head`, or receiving `validation.revoked`/`proof.revoked`/`delivery.revoked`/`receipt.revoked`/`session.revoked` immediately demotes `VerifiedDelivery` and permanently blocks replay of the revoked receipt. Read-only `Completed` never sets `VerifiedDelivery`.
- **No Mandatory Approval Routing Invariant:** Legacy `approval.requested` or `waiting_approval` payloads never create a waiting-for-human approval gate or WebAuthn/Cloud passkey prompt; in-scope contract evolution projects as `AutonomousRepair`, kernel rejections as `DeniedOrInvalidOperation`, and genuine external prerequisites as `ExternalBlocker`.
- **Selection Context Invariant (`SelectionContext::revalidate` & `validate_for_dispatch`):** Repository change clears selection; accepted revision or workspace branch drift marks selection stale and blocks `GovernedChange` until re-anchored; compatible view navigation preserves selection and user-edited scope; `grants_authority` and `include_raw_source` must remain `false`.
- **Portfolio Inbox Truthfulness Invariant (`AttentionInbox::from_projections`):** Deduplicates repeated observations by `canonical_decision_id`, bounds items to 128 with explicit `truncated_count`, strictly separates external blockers, denied operations, autonomous repair, pending proof, stale/unavailable, and advisory items, and never fabricates priority scores, progress percentages, or mandatory approval queues.
- **Canonical Ack Invariant (`ReceiptAckLedger::verify_and_apply`):** Local optional run/handoff control state transitions to acknowledged only after verifying an exact authorized `SourceType::Decapod` `ActionReceiptAck` matching SHA-256 digest, valid optional `canonical_ack_sha256`/`expires_at`, freshness, actor, repo, revision, operation (`cancel`, `pause`, `resume`, `handoff_accept`, `handoff_reject`), scope, custody, full correlation (`intent_id`, `run_id`, `session_id`, `work_unit_id`), and `request_id`. Replay, duplicate, late, expired, cross-repo, correlation-mismatch, post-timeout, and post-interruption receipts are rejected.
- **Assessment Replay Identity, Canonical Supersession & Abstention Invariant (`handle_assessment_observed`, `reconcile_assessments`, `evidence_completion_summary`):** Replaying `assessment.observed` events is order-independent across forward, reversed, and cold-reloaded event streams. Exact duplicate retries match only on full `(assessment_id, subject_sha, criterion, kind, result, applicability, supersedes_assessment_id)` identity; distinct subjects, changed criteria, or contradictory verdicts never attach another subject's receipt to an outcome and emit deterministic `AssessmentIdentityConflict` records (`SubjectMismatch`, `CriterionMismatch`, `ContradictoryVerdict`, `SelfSupersession`). Canonical supersession (`supersedes_assessment_id` / `supersedes` targeting a distinct prior `assessment_id`) resolves cleanly in either arrival order without false conflicts while preserving historic receipts. Active explicit abstentions (`abstain`/`abstained`/`abstention`) with zero free-form limitations remain visible as unresolved in Summary, Detailed, and Validation views, strictly distinct from observed failures, with `grants_readiness = false` enforced unconditionally.
- **Adjacent Reducer Revision Isolation Invariant (`handle_context_renewed`, `handle_comparison_citations`, `handle_observation_publication_event`):** Context renewals never merge `verified_evidence_refs` across distinct `(custody_task_id, accepted_base_sha, worktree_head_sha)` bindings; comparison citations/answers reject ambiguous attachment when multiple `pair_fingerprint`s share `comparison_id` and `pair_fingerprint` is omitted; observation publication preserves newer verified/readback-confirmed receipts against strictly older out-of-order unverified obligations without mixing `evidence_refs`.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- State/schema/migration modules (0): none detected
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `10e412e1769b4bc861c766fb89ba8fbe121c06eaeb60790fc3edba834252e59c`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (13 files), `tests/` (11 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
