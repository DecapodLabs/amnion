# Semantics

## State Machines & Invariants
- **Intent Lifecycle (`IntentStatus`):** `Unknown`, `Working`, `WaitingApproval`, `WaitingForEvidence`, `Blocked`, `Failed`, `Interrupted`, `ProofPending`, `ReadyForReview`, `HandedOff`, `Unavailable`.
- **Evidence Provenance (`AuthorityState`):** Separates `ObservedOnly` (Pincher runtime events) from `Confirmed` (authoritative `SourceType::Decapod` evidence), `Stale`, `Conflicting`, and `Unavailable`.
- **Precedence Invariant (`Reducer::refresh_derived_state`):** `Stale` > `Unavailable` > `Conflicting` > `ValidationFailed` > `ProofFailed` > `Blocked` / `WaitingApproval` / `Interrupted` > authoritative `ReadyForReview`.
- **Readiness Invariant:** `ReadyForReview` is reachable ONLY when both `validation.state == Passed` (with `source == Decapod`) AND `proof.state == Passed` (with `source == Decapod`) AND `authority == Confirmed` with zero open blocking decisions.
- **Validation Supersession Invariant:** A newer validation run (`validation_id` or newer timestamp after a failed attempt) supersedes the prior attempt while preserving failure history in `validation_history`; opposing verdicts for the same `validation_id` or commit SHA trigger `EvidenceState::Conflicting`.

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

- Repository signal fingerprint: `6f4805a2a6164dc2b25ed804d27c21766fd91c33a62412a5abda17807f2baf86`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
