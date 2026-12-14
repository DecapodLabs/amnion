# Amnion Living Specifications

Amnion is the calm, projection-first human interaction layer for session-native, Decapod-governed autonomous agent work backed by Pincher (governed under Decapod `v0.185.0`), projecting the five distinct operational states (`autonomous_repair`, `authoritative_pending_proof`, `denied_or_invalid_operation`, `external_blocker`, `verified_delivery`) and optional session controls without mandatory human approval routing or local governance mutation.

- [INTENT.md](./INTENT.md): Product purpose, boundaries, non-goals, and acceptance criteria.
- [ARCHITECTURE.md](./ARCHITECTURE.md): Crate topology, reducer architecture, and module ownership.
- [INTERFACES.md](./INTERFACES.md): CLI flags, `pincher.host.v1` event contract, action routing, and keyboard accessibility.
- [SEMANTICS.md](./SEMANTICS.md): Intent status precedence, authority separation, and validation supersession invariants.
- [SECURITY.md](./SECURITY.md): Escape sanitization, secret isolation, and non-authority enforcement.
- [OPERATIONS.md](./OPERATIONS.md): Foreground lifecycle, standalone/bundled distribution, and honest degradation.
- [VALIDATION.md](./VALIDATION.md): Cargo gates, semantic UI/adapter tests, and Decapod proof profile.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 24 across `.github/` (1), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `src/` (12), `tests/` (8)
- Core modules: 12 | Workflows: 1 | Integration targets: 8
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `900fde9e3e0ea0c654fe27d38b85984062293b26c0c1088040e1ef0b0554595d`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (12 files), `tests/` (8 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
