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

- Tracked significant codebase files: 44 across `.github/` (2), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `src/` (19), `tests/` (20)
- Core modules: 19 | Workflows: 2 | Integration targets: 20
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `a57991d8e332ec49f6dc7504f98ff6ceb21cee00749255ed038f37bcfdf462b9`
- Significant implementation surfaces: `.github/` (2 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (19 files), `tests/` (20 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
