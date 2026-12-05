# Operations

## Runtime & Lifecycle
- **Foreground Execution:** Amnion runs exclusively in the foreground (terminal TUI or one-shot `--json` snapshot) and leaves zero background processes on exit.
- **Bundled & Standalone Distribution:** Ships both as a standalone Rust crate/binary (`cargo install` / GitHub releases) and as a version-pinned, SHA-256-verified component embedded inside Darkmatter (`darkmatter amnion`).
- **Ephemeral UI State:** Persists only non-authoritative UI preferences (selected intent, tab, verbosity) in `~/.cache/amnion/ui-state.json`. Deleting this file has zero effect on Decapod governance state or Pincher run continuity.
- **Failure Modes:** Missing or unreachable Pincher/Decapod sources render explicit `Unavailable` or `Stale` cues rather than blank or optimistic healthy screens.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Operational/deployment/workflow surfaces (1): `.github/workflows/decapod-validate.yml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `6f4805a2a6164dc2b25ed804d27c21766fd91c33a62412a5abda17807f2baf86`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
