# Intent

## Project Purpose
Amnion is the calm, projection-first human interaction layer for Decapod-governed agent work backed by Pincher. It lets engineers submit conversational intents, navigate concurrent governed runs, respond to genuine human decision gates, and progressively inspect custody and proof evidence without turning the terminal into a raw log firehose or creating a second governance authority.

## Product Outcome & Users
- **Primary users:** Engineers overseeing and directing Pincher-executed, Decapod-governed software changes locally from the terminal (`amnion` or `darkmatter amnion`).
- **Core separation of authority:** Decapod is the sole authority for custody, approvals, validation, proofs, and promotion readiness; Pincher executes inference, tools, patches, and automatic governance; Amnion renders reconciled projections and routes receipt-backed human action requests.

## Implemented Capabilities (v0.2.0)
- **Canonical `pincher.host.v1` Event Normalization & Deterministic Reducer (`src/events.rs`, `src/projection.rs`):** Processes `pincher.host.v1` envelopes (`intent.created`, `run.started`, `assistant.delta`/`message`, `tool.*`, `action.admitted`/`denied`, `approval.*`, `validation.*`, `proof.*`, `run.interrupted`/`resumed`/`ready`/`failed`, `handoff.*`, `source.unavailable`) deterministically with idempotent deduplication, validation-attempt supersession, conflict detection, and strict Decapod-backed readiness gating.
- **Live Pincher Source Adapter (`src/pincher_adapter.rs`):** Tails persisted `pincher.host.v1` JSONL event logs, queries `pincher serve` over authenticated loopback HTTP, or invokes `--pincher-bin` CLI with explicit freshness (`Fresh`, `Stale`, `Unavailable`).
- **Read-Only Decapod Enrichment (`src/decapod_enrichment.rs`):** Reconciles authoritative Decapod CLI RPC (`observe.workspace`, `observe.timeline`, `state.resolve`) or read-only `.decapod/governance.json` evidence onto Pincher runtime projections without mutating `.decapod/`.
- **Receipt-Backed Human Action Routing (`src/actions.rs`):** Routes `submit_intent`, `decide`, `send_message`, `cancel_run`, and `resume_run` to Pincher and tracks explicit `ActionReceipt` states (`Requested`, `Acknowledged`, `Rejected`, `TimedOut`, `Unavailable`) without optimistic governance mutations.
- **Accessible Calm Terminal UI & Restart Recovery (`src/app.rs`, `src/ui.rs`, `src/main.rs`):** Progressive disclosure tabs (`Summary/Custody`, `Conversation`, `Workspace/Files`, `Validation/Proofs`, `Events/Raw`), intent composer, decision/cancel/resume modals, `--monochrome`/`NO_COLOR` non-color text badges, narrow-width responsive rendering down to `40x12`, `--json` snapshot output, and ephemeral UI preference persistence in `~/.cache/amnion/ui-state.json`.

## Scope
- Foreground Rust library and Ratatui terminal client (`src/main.rs`, `src/app.rs`, `src/ui.rs`), canonical `pincher.host.v1` event parser and deterministic reducer (`src/events.rs`, `src/projection.rs`), live Pincher source adapter (`src/pincher_adapter.rs`), read-only Decapod enrichment (`src/decapod_enrichment.rs`), receipt-backed human action router (`src/actions.rs`), and deterministic regression fixtures (`src/fixtures.rs`).

## Constraints
- Strictly foreground process with zero background daemons and zero parallel governance databases.
- Zero `unsafe` code (`unsafe_code = "forbid"`), zero Clippy warnings (`clippy::all = "deny"`), and strict terminal escape sanitization.
- Public MIT repository boundary: zero proprietary Darkmatter code or assets mirrored into `DecapodLabs/amnion`.

## Non-Goals (Falsifiable)
| Non-goal | How to falsify |
|---|---|
| Running an LLM inference loop or executing repository mutations directly | Amnion calls an LLM API or edits repository source files directly |
| Creating a parallel governance database | Amnion writes SQLite/governance state under `.decapod/` or treats local cache as authoritative |
| Optimistically flipping approvals, validation, or readiness | Any UI action transitions `AuthorityState::Confirmed` or `IntentStatus::ReadyForReview` without authoritative `SourceType::Decapod` evidence |
| Mirroring proprietary Darkmatter source code | Any proprietary Darkmatter file appears in public `DecapodLabs/amnion` |

## Acceptance Criteria
- [x] `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` pass with zero warnings (`unsafe_code = "forbid"`).
- [x] `amnion --fixture --json` and `amnion --json` reconcile projections truthfully without fabricating readiness.
- [x] `decapod validate` passes cleanly on the workbranch candidate.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Tracked significant codebase files: 16 across `.github/` (1), `Cargo.lock/` (1), `Cargo.toml/` (1), `README.md/` (1), `src/` (11), `tests/` (1)
- Core modules: 11 | Workflows: 1 | Integration targets: 1
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `1d20383841441e34ee88f89973bf6daba230963cbb83cbaceaad1d487260be3b`
- Significant implementation surfaces: `.github/` (1 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (11 files), `tests/` (1 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
