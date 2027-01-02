# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0](https://github.com/DecapodLabs/amnion/compare/v0.7.0...v0.8.0) - 2027-01-02

### Added

- *(local-models,continuity)* local open-weight wire parity, truthful model-swap projection, and cold-session continuity ([#84](https://github.com/DecapodLabs/amnion/pull/84))

## [0.7.0](https://github.com/DecapodLabs/amnion/compare/v0.6.2...v0.7.0) - 2027-01-01

### Added

- *(intake,attention)* qualify durable recovery, tracker plugin, coalescing, and additive digest ([#49](https://github.com/DecapodLabs/amnion/pull/49))

### Fixed

- *(intake)* construct CanonicalIntentEnvelope directly for tracker plugin candidates ([#49](https://github.com/DecapodLabs/amnion/pull/49))

### Other

- *(intake,attention)* fix TicketProviderKind and BlockageClassification signatures in #49 tests
- *(decapod)* refresh 0.208.0 entrypoints and reconcile reviewed_sources_digest
- *(govern)* record #49 living spec reviews

## [0.6.2](https://github.com/DecapodLabs/amnion/compare/v0.6.1...v0.6.2) - 2026-12-30

### Other

- Require a bound intent and unaddressed summary for live decisions ([#67](https://github.com/DecapodLabs/amnion/pull/67))

## [0.6.1](https://github.com/DecapodLabs/amnion/compare/v0.6.0...v0.6.1) - 2026-12-30

### Other

- Distinguish discovery failures and require active lease evidence (#76, #67)
- Separate decision lease fixtures from task revisions
- clarify agent-operated Decapod boundary and approve plan ([#67](https://github.com/DecapodLabs/amnion/pull/67))
- document The right to leave cross-session handoff ([#67](https://github.com/DecapodLabs/amnion/pull/67))

## [0.6.0](https://github.com/DecapodLabs/amnion/compare/v0.5.5...v0.6.0) - 2026-12-29

### Added

- *(runtime/cli)* wire locked decision responses and strict readback resume ([#61](https://github.com/DecapodLabs/amnion/pull/61))

## [0.5.5](https://github.com/DecapodLabs/amnion/compare/v0.5.4...v0.5.5) - 2026-12-28

### Fixed

- require receipt provenance to match the observed delivery
- isolate handoff scope and require exact readback without mutating snapshots
- *(handoff)* keep renewal evidence scoped to the current task and review the release inventory
- *(handoff)* separate reconstructed context from lease and proof authority

### Other

- *(governance)* record source-bound handoff contract reviews

## [0.5.4](https://github.com/DecapodLabs/amnion/compare/v0.5.3...v0.5.4) - 2026-12-27

### Other

- *(readme)* tighten public CLI usage comments and align v0.5.3 / Decapod v0.204.2

## [0.5.3](https://github.com/DecapodLabs/amnion/compare/v0.5.2...v0.5.3) - 2026-12-26

### Other

- *(decapod)* cut over amnion state to Memoria sidecar (amnion.decapod) ([#57](https://github.com/DecapodLabs/amnion/pull/57))

## [0.5.2](https://github.com/DecapodLabs/amnion/compare/v0.5.1...v0.5.2) - 2026-12-26

### Fixed

- *(ci)* remove CHANGE_EVENT spoof and gate decapod validate for verified release-only PRs

### Other

- *(governance)* bind canonical spec reviews to post-merge v0.5.1 origin/main diff
- reconcile with origin/main (v0.5.1 release)

## [0.5.1](https://github.com/DecapodLabs/amnion/compare/v0.5.0...v0.5.1) - 2026-12-26

### Added

- *(ui)* elevate Amnion TUI and CLI to Decapod Labs Molecular Continuity aesthetic
- *(release)* automate release-plz cuts, Apple Silicon assets, cascade dispatch, and release-only PR validation

### Fixed

- *(intake)* add sealed-PATH git resolution and backward-compatible readback_decapod_task_binding_strict ([#49](https://github.com/DecapodLabs/amnion/pull/49))
- *(intake)* enforce exclusive locked atomic DurableDecisionStore persistence and live Git/status readback ([#49](https://github.com/DecapodLabs/amnion/pull/49))

### Other

- *(governance)* bind canonical spec reviews to post-merge origin/main diff
- reconcile with origin/main (PR #54 Molecular TUI + PR #55 Decision Store)
- *(intake)* verify consumed_resumes response_id in concurrent lock test ([#49](https://github.com/DecapodLabs/amnion/pull/49))
- *(intake)* use pre-expiry timestamp in concurrent DurableDecisionStore lock test ([#49](https://github.com/DecapodLabs/amnion/pull/49))
- *(release)* add scripts/test_release_workflows.py contract suite and reconcile proof digest
- *(release)* add scripts/test_release_workflows.py contract suite and reconcile proof digest
- *(release)* automate release-plz cuts, Apple Silicon assets, cascade dispatch, and release-only validation
