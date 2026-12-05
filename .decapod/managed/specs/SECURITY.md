# Security

## Threat Model & Boundaries
- **Terminal Escape Injection (`src/ui.rs`):** All untrusted event text, titles, error strings, and conversation bodies are sanitized before rendering (stripping ESC and raw control characters except `\n`/`\t`).
- **Secret Isolation (`src/pincher_adapter.rs`, `src/actions.rs`):** Authentication tokens (`PINCHER_AUTH_TOKEN`) are transmitted only via HTTP `Authorization: Bearer` headers and are never placed in CLI argv, rendered in UI frames, serialized into `ActionReceipt`, or written to `~/.cache/amnion/ui-state.json`.
- **Authority Isolation (`src/projection.rs`, `src/actions.rs`):** Amnion cannot mint Decapod approvals, validation verdicts, or proof attestations. Non-Decapod `ready` or `approval.granted` events cannot clear `Attention` or set `ReadyForReview`.
- **Memory & Safety (`Cargo.toml`):** Enforces `unsafe_code = "forbid"` and `clippy::all = "deny"`. Event buffers and activity slices are bounded in memory.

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
