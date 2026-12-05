# Semantics

## State Machines
- **Intent Lifecycle (`IntentStatus`):** `Unknown`, `Working`, `WaitingApproval`, `WaitingForEvidence`, `Blocked`, `Failed`, `Interrupted`, `ProofPending`, `ReadyForReview`, `HandedOff`, `Unavailable`.
- **Evidence Provenance (`AuthorityState`):** `ObservedOnly` (Pincher runtime events), `Confirmed` (authoritative `SourceType::Decapod` evidence), `Stale`, `Conflicting`, `Unavailable`.

## Invariants
- **Precedence Invariant (`Reducer::refresh_derived_state`):** `Stale` > `Unavailable` > `Conflicting` > `ValidationFailed` > `ProofFailed` > `Blocked` / `WaitingApproval` / `Interrupted` > authoritative `ReadyForReview`.
- **Readiness Invariant:** `ReadyForReview` is reachable ONLY when both `validation.state == Passed` (`source == Decapod`) AND `proof.state == Passed` (`source == Decapod`) AND `authority == Confirmed` with zero open blocking decisions.
- **Validation Supersession Invariant:** A newer validation attempt (`validation_id` or newer timestamp after failure) supersedes the prior attempt while retaining failure history in `validation_history`; opposing verdicts for the same `validation_id` or commit SHA flag `EvidenceState::Conflicting`.
- **Non-Optimism Invariant:** Human actions recorded in `App::action_receipts` never mutate authoritative governance status locally before reconciled events arrive.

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

- Repository signal fingerprint: `59d49a135b4d416bb2066189034262ba16ca55223c95ba9865c338220fd5f15c`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
