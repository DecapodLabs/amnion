# Security

## Threat Model
- **Terminal Escape Injection (`src/ui.rs`):** Untrusted model text, selection chips, inbox reasons, event payloads, and error strings are stripped of ESC and raw control characters before rendering.
- **Silent Mutation Escalation & Secret Leakage (`src/events.rs`, `src/actions.rs`, `src/app.rs`):** `RequestMode::ReadOnly` is enforced locally by `GuardedActionRouter` and `App::guard_mutating_key`, rejecting mutating actions before transport invocation. `SelectionContext::validate_for_dispatch` rejects `grants_authority = true`, `include_raw_source = true`, stale contexts for `GovernedChange`, and sensitive/secret material (`.env`, private keys, bearer/API tokens, cookies) in prompts, scope, and source refs.
- **Receipt Forgery, Replay, Cross-Repo Confusion, Correlation Spoofing, Bare-Click Authority Escalation, & Revocation Bypass (`src/actions.rs`, `src/pincher_adapter.rs`, `src/projection.rs`, `src/app.rs`, `src/ui.rs`):** `ReceiptAckLedger` requires canonical `SourceType::Decapod` envelope authority (Pincher `approval.granted`/`handoff.accepted` envelopes cannot spoof `SourceType::Decapod`), recomputed SHA-256 digest verification, valid `canonical_ack_sha256`/`expires_at`, fresh status, and exact binding across `request_id`, `repo_id`, `subject_rev`, `actor`, `operation`, `scope`, `custody_id`, and `(intent_id, run_id, session_id, work_unit_id)` correlation. Replayed, duplicate, late, expired, tampered, cross-repo, or post-timeout receipts are rejected without mutating state; bare TUI approvals carry `authoritative: false` and never fabricate cryptographic authority for local WebAuthn (`local` / `local_webauthn`, requiring a signed `policy_receipt_envelope` obtained via `decapod govern policy request`) or Cloud Portal (`cloud_portal`, requiring independent `?governance_request=` approval) gates. Fail-closed Pincher `403` rejections (`LOCAL_AUTHORITY_RECEIPT_REQUIRED`, `CLOUD_AUTHORITY_UNVERIFIED`) remain visible inside the `ConfirmDecision` modal as unverified/not-authorized without closing silently or mutating local governance projections; HTTP failures (`403` -> `Rejected`, `404`/`501`/`503` -> `Unavailable`, `408`/`504` -> `TimedOut`) never mutate projections; revocation re-opens decision/handoff attention and demotes readiness; interruption invalidates pending requests.
- **Optimistic Authority Escalation (`src/projection.rs`, `src/actions.rs`):** Prevented by strictly separating Pincher observations (`ObservedOnly` / `ClaimedUnverified`) from Decapod authority (`Confirmed` / `VerifiedCurrent`) and demoting `Historical` proofs whenever head advances or `stale_vs_head` is set.
- **Memory & Lint Safety (`Cargo.toml`):** `unsafe_code = "forbid"` and `clippy::all = "deny"`; bounded activity, event, conversation, receipt history, and `AttentionInbox` (128 items) buffers prevent unbounded memory growth.

## Authentication
- When communicating with a local `pincher serve` instance (`--pincher-url`), Amnion authenticates using `PINCHER_AUTH_TOKEN` sent exclusively via HTTP `Authorization: Bearer` headers (never CLI argv).

## Authorization
- Amnion holds zero direct mutation authority over repositories or `.decapod/` state. Every human decision is submitted as an explicit request to Pincher, and Decapod remains the sole judge of custody, approvals, validation, and proof readiness.

## Data Classification
- Ephemeral UI state (`~/.cache/amnion/ui-state.json`) contains only non-sensitive selection IDs and view settings; tokens, passwords, and API keys are never logged, rendered, or written to disk.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Security/policy/auth surfaces (0): none detected
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `7387bd6730e5c170c1bb49ea0b0df795b1738e21ac105c3add833400ef77998e`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (3 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
