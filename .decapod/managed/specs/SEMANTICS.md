# Semantics

## State Machines
- **Intent Lifecycle (`IntentStatus`):** `Unknown`, `Working`, `WaitingApproval`, `WaitingForEvidence`, `Completed` (read-only explain/investigate completion, never `pr_ready`), `Blocked`, `Failed`, `Interrupted`, `ProofPending`, `ReadyForReview`, `PrReady` (canonical `CanonicalValidationReceipt` with `verified && publication_ready && candidate_sha == head_sha`), `HandedOff`, `Stale`, `Unavailable`, `Conflicting`.
- **Evidence Provenance (`AuthorityState`):** `NotProvided`, `ObservedOnly` (Pincher runtime events), `Confirmed` (authoritative `SourceType::Decapod` evidence), `Conflicting`, `Unavailable`.
- **Authoritative Proof States (`AuthoritativeProofState`):** `VerifiedCurrent` (`[PRF:CUR]`), `Historical` (`[PRF:HIS]`), `ClaimedUnverified` (`[PRF:CLM]`), `Blocked` (`[PRF:BLK]`), `Incomplete` (`[PRF:INC]`).
- **Provider Error Dispositions (`ProviderErrorDisposition`):** `auth_required`, `model_unavailable`, `capability_mismatch`, `rate_limited`, `quota_exhausted`, `timeout`, `cancelled`, `stream_incomplete`, `uncertain_effect` (surfaced explicitly without silent fallback).
- **Portfolio Attention Categories (`AttentionCategory`) & Policy (`AttentionNotificationPolicy`):** `HumanDecisionRequired` (`[HUMAN]`), `AutomatedRemediation` (`[AUTO]`), `StaleEvidence` (`[STALE]`), `UnavailableSource` (`[UNAVAIL]`), `Advisory` (`[INFO]`), deduplicated via `repo_id:run_id:kind:decision_id` while excluding ordinary agent activity.
- **Pending Action Ack Lifecycle (`PendingAckLifecycle`):** `Pending` -> `Acknowledged` | `Rejected` | `Interrupted`, and `Acknowledged` | `Pending` -> `Revoked`.

## Invariants
- **Precedence Invariant (`Reducer::refresh_derived_state`):** `Stale` > `Unavailable` > `Conflicting` > `ValidationFailed` > `ProofFailed` > `Blocked` / `WaitingApproval` / `Interrupted` > authoritative `PrReady` / `ReadyForReview`.
- **PR-Readiness & Proof Currency Invariant:** `PrReady` (`is_pr_ready() == true`) is reachable ONLY with an exact canonical `SourceType::Decapod` `CanonicalValidationReceipt` (`verified == true && publication_ready == true && candidate_sha == head_sha`), `proof_state == VerifiedCurrent`, `!proof_stale_vs_head`, `authority == Confirmed`, and zero open/revoked decisions. Advancing head commit or receiving `stale_vs_head` immediately demotes `PrReady`/`ReadyForReview` to `Historical`. Read-only `Completed` never sets `pr_ready`.
- **Exact Decision Confirmation Invariant (`verify_decapod_confirmed_decision_event`):** Pending human decisions clear ONLY on `SourceType::Decapod` events with exact `decapod_confirmed` (never substring `"confirmed"` matching), non-empty `receipt_id`, and exact matching `decision_id`.
- **Selection Context Invariant (`SelectionContext::revalidate` & `validate_for_dispatch`):** Repository change clears selection; accepted revision or workspace branch drift marks selection stale and blocks `GovernedChange` until re-anchored; compatible view navigation preserves selection and user-edited scope; `grants_authority` and `include_raw_source` must remain `false`.
- **Portfolio Inbox Truthfulness Invariant (`AttentionInbox::from_projections`):** Deduplicates repeated observations by `canonical_decision_id`, bounds items to 128 with explicit `truncated_count`, separates human decisions from automated remediation/stale/unavailable/advisory states, and never fabricates priority scores, progress percentages, or aggregate success metrics.
- **Canonical Ack Invariant (`ReceiptAckLedger::verify_and_apply`):** Local decision/run state transitions to acknowledged only after verifying an exact authorized `SourceType::Decapod` `ActionReceiptAck` matching SHA-256 digest, freshness, actor, repo, revision, operation, scope, custody, and request ID. Replay, duplicate, late, cross-repo, and post-interruption receipts are rejected; revocation re-opens human attention.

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

- Repository signal fingerprint: `2b1b15e9137da70ca49252dfd55ba0a71da2ef971cb6ca081a91aa8f7e8276ae`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (2 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
