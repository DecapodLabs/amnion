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

- Tracked significant codebase files: 40 across `.github/` (2), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `src/` (18), `tests/` (17)
- Core modules: 18 | Workflows: 2 | Integration targets: 17
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `7f571fda0d870575a6b702ae792f43e0a033fe923d760ac521594e2ce6a4064c`
- Significant implementation surfaces: `.github/` (2 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (18 files), `tests/` (17 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
