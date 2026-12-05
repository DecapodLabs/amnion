# Semantics

## State Machines
- **Intent Lifecycle (`IntentStatus`):** `Unknown`, `Working`, `WaitingApproval`, `WaitingForEvidence`, `Blocked`, `Failed`, `Interrupted`, `ProofPending`, `ReadyForReview`, `HandedOff`, `Stale`, `Unavailable`, `Conflicting`.
- **Evidence Provenance (`AuthorityState`):** `NotProvided`, `ObservedOnly` (Pincher runtime events), `Confirmed` (authoritative `SourceType::Decapod` evidence), `Conflicting`, `Unavailable`.
- **Authoritative Proof States (`AuthoritativeProofState`):** `VerifiedCurrent` (`[PRF:CUR]`), `Historical` (`[PRF:HIS]`), `ClaimedUnverified` (`[PRF:CLM]`), `Blocked` (`[PRF:BLK]`), `Incomplete` (`[PRF:INC]`).
- **Portfolio Attention Categories (`AttentionCategory`):** `HumanDecisionRequired` (`[HUMAN]`), `AutomatedRemediation` (`[AUTO]`), `StaleEvidence` (`[STALE]`), `UnavailableSource` (`[UNAVAIL]`), `Advisory` (`[INFO]`).
- **Pending Action Ack Lifecycle (`PendingAckLifecycle`):** `Pending` -> `Acknowledged` | `Rejected` | `Interrupted`, and `Acknowledged` | `Pending` -> `Revoked`.

## Invariants
- **Precedence Invariant (`Reducer::refresh_derived_state`):** `Stale` > `Unavailable` > `Conflicting` > `ValidationFailed` > `ProofFailed` > `Blocked` / `WaitingApproval` / `Interrupted` > authoritative `ReadyForReview`.
- **Readiness & Proof Currency Invariant:** `ReadyForReview` is reachable ONLY when `validation.state == Passed` (`source == Decapod`), `proof.state == Passed` (`source == Decapod`), `proof_state == VerifiedCurrent`, `!proof_stale_vs_head`, `authority == Confirmed`, and zero open/revoked blocking decisions exist. Advancing head commit or receiving `stale_vs_head` demotes `VerifiedCurrent` to `Historical` and exits `ReadyForReview`.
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

- Repository signal fingerprint: `d9a80e273fac60fe4910d7015eda100985c2faa6d9fb5de95573d2b7a6976f26`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (2 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
