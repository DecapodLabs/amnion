# Security

## Threat Model
- **Terminal Escape Injection (`src/ui.rs`):** Untrusted model text, event payloads, and error strings are stripped of ESC and raw control characters before rendering.
- **Optimistic Authority Escalation (`src/projection.rs`, `src/actions.rs`):** Prevented by strictly separating Pincher observations (`ObservedOnly`) from Decapod authority (`Confirmed`) and refusing local approval/readiness transitions.
- **Memory & Lint Safety (`Cargo.toml`):** `unsafe_code = "forbid"` and `clippy::all = "deny"`; bounded activity and event buffers prevent unbounded memory growth.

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

- Repository signal fingerprint: `6f4805a2a6164dc2b25ed804d27c21766fd91c33a62412a5abda17807f2baf86`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
