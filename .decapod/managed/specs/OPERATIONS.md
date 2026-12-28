# Operations

## Build, Packaging & Runtime Model
- **Foreground Execution:** Runs exclusively in the foreground (terminal TUI or one-shot `--json` snapshot) and exits cleanly with zero orphaned processes or background daemons.
- **Decapod Memoria Sidecar State Operations (`#57`, `decapod 0.204.0`):** Repository governance runs on `[repo].backend = "local"` backed by `[state]` `backend = "sidecar"`, `suffix = ".decapod"`, `remote_url = "https://github.com/DecapodLabs/amnion.decapod.git"`, and `private_only = true` in `.decapod/config.toml`:
  - **Sidecar topology:** Plane 1 declarative code, `.decapod/config.toml`, `.decapod/governance.json`, and living specs live in `DecapodLabs/amnion`; Planes 2 & 3 operational state (tasks, remote-CAS leases, policy approvals, knowledge, and `refs/decapod/migration/sqlite-export/*` archives) live in the **private** sibling bare Git repository `DecapodLabs/amnion.decapod` (local `<parent>/amnion.decapod`, `935,276` bytes); Plane 4 host-local execution witnesses live in untracked `.decapod/data/witnesses.db`.
  - **Verified `v0.204.0` Lift-and-Shift ETL Receipt:** Migrated legacy `.decapod/data/decapod.db` (`15,491,072` bytes / `14.77 MiB`, SHA-256 `1c3ebda04d259334804f4aad1adbe5114fbccfa1ba6a04b54e0b9de42c789efb`) across all `36` tables (`27,766` source rows -> `6,240` exported rows; `21,526` ephemeral broker-read `events` rows / `9,618,680` est. bytes reclaimed; `15` active tasks, `16` archived completed tasks, `5` policy approvals migrated). Fresh-process `decapod state verify --format json` confirmed `verified_ok: true`, `backup_sha256_intact: true`, `tables_checked: 36`, `row_count_mismatches: []`, `sha256_mismatches: []`, and all four live-query parity checks (`active_frontier_task_count`, `knowledge_plane_count`, `plane4_witness_isolation`, `policy_approvals_count`) passing. `refs/decapod/*` refs were pushed explicitly (`refs/decapod/*:refs/decapod/*`) to private `DecapodLabs/amnion.decapod` prior to subsequent `decapod` control-plane fetches so `--prune` never drops local refs, and `.decapod/data/decapod.db` remains retired with zero recreation during active sidecar operation.
- **Bundled & Standalone Distribution:** Ships independently via crates.io as package `amnion-ai` (installed via `cargo install amnion-ai` while producing the `amnion` CLI binary) and native Apple Silicon GitHub Release assets (`amnion`, `amnion.sha256`, `amnion-aarch64-apple-darwin`, `amnion-aarch64-apple-darwin.sha256`), orchestrated by `.github/release.toml` and `.github/workflows/release.yml` (replacing legacy `.github/workflows/publish-crates.yml`):
  - `release-plz` runs on `main` pushes and `workflow_dispatch` (`release_pr_only` toggle), resolving credentials in `CASCADE_APP_*` -> `GH_APP_*` -> `github.token` order, maintaining `chore: release vX.Y.Z` PRs (`Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`), and upon merge tagging `vX.Y.Z`, publishing `amnion-ai` to crates.io with `CARGO_REGISTRY_TOKEN`, and creating the GitHub Release.
  - `release-assets` runs on `refs/tags/v*` pushes and `release: published` events on `macos-15` under per-tag concurrency (`cancel-in-progress: false`), verifying `arm64`, tag-vs-`Cargo.toml` alignment (`v${CARGO_VERSION}`), `cargo build --release --locked --bin amnion`, `./target/release/amnion --version`, and SHA-256 checksum verification before ensuring the GitHub Release exists and uploading all four assets with `--clobber`.
  - `emit-release-cascade` runs after `release-assets` succeeds, minting a scoped org GitHub App token (`CASCADE_APP_*` -> `GH_APP_*`, or recording a non-failing `skipped_unconfigured` step summary if unconfigured) and dispatching `repository_dispatch` (`event_type: "upstream-release-published"`, `decapodlabs.release_cascade.v1`) to `DecapodLabs/darkmatter` and `DecapodLabs/homebrew-tap` so Darkmatter (`darkmatter amnion`) and Homebrew taps stay updated.
  - `.github/workflows/decapod-validate.yml` installs the exact Decapod release pinned in `AGENTS.md` (`v0.204.2`) from verified GitHub Release `.tar.xz` + `.sha256` artifacts (no floating `cargo binstall`), always runs `cargo fmt --check`, `cargo test`, and `cargo clippy --all-targets --all-features -- -D warnings`, passes unmodified `CHANGE_EVENT: ${{ github.event_name }}` (zero provider-event spoofing), runs `decapod validate --refresh-specs` under `if: steps.classify_release.outputs.release_only != 'true'` (covering all normal PRs and post-merge `push` to `main`), and executes an explicit `Verified release-only PR (metadata-only diff)` step under `if: steps.classify_release.outputs.release_only == 'true'` that verifies `.decapod/` and agent entrypoints (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`) are untouched vs `CHANGE_BASE` and logs the verified `100644` `M`/`A` `{Cargo.toml, Cargo.lock, CHANGELOG.md}` diff transparently. Guarded permanently by `tests/release_liveness_41.rs`, `tests/release_workflow_contract.rs`, and `scripts/test_release_workflows.py`.
- **Proof Profile Source-Inventory Reconciliation (`.decapod/config.toml`):** `[proof.required_profile].reviewed_sources_digest` is reconciled to the current `v0.5.3` source inventory (`sha256:f68303c42ca6caf6da35b18020db0e8af605cd40707fbe8d9ba0cd4f4dead28b`) following metadata-only `release-plz` version bumps while preserving all accepted `repo.pr-readiness.v1` commands and coverage obligations unchanged.

## Service Level Objectives
- Event reduction and terminal frame rendering complete within the 250ms interactive refresh budget across bounded event windows; `--json` exits cleanly without blocking on absent sources.

## Monitoring
- Surfaces live source freshness (`Fresh`, `Stale { age_seconds }`, `Unavailable { reason }`), all five session-native `OperationalState` values (`autonomous_repair`, `authoritative_pending_proof`, `denied_or_invalid_operation`, `external_blocker`, `verified_delivery`), exact `ProvenanceSummary` (`repo_id`, `session_id`, `intent_id`, `candidate_sha`, `accepted_rev`, `receipt_id`), unknown event counts, and authoritative Decapod reconciliation status directly in the projection model and `--json` output.

## Incident Response
- If ephemeral UI state (`~/.cache/amnion/ui-state.json`) becomes corrupted, Amnion falls back cleanly to defaults without affecting Decapod governance state or Pincher run continuity.
- If Pincher or Decapod becomes unavailable, Amnion preserves last-known observations tagged `Unavailable`/`Stale` and recovers deterministically on reconnect/restart without losing provenance or filtering invariants (`strict_repo_scope`, `Reducer::for_repo`).
- If an optional session control action (`Pause`, `Resume`, `Cancel`, `HandoffAccept`, `HandoffReject`) times out (`PendingAckLifecycle::TimedOut` / `ReceiptState::TimedOut`) or hits an unsupported/unavailable Pincher endpoint (`404`/`501`/`503` -> `ReceiptState::Unavailable`), Amnion leaves projected governance state unchanged, rejects late receipts for timed-out requests, and links safe retries via `retry_of_request_id`.
- Genuine external prerequisites (`ExternalBlocker`) are surfaced truthfully in the Summary pane and Portfolio Inbox for external resolution without ever being converted into a mandatory Decapod approval UI.
- During active incidents when web UIs are unavailable, operators can switch directly to Tab `9` (`DetailTab::WarRoom`) or run `amnion warroom` for monochrome-safe incident timelines, deployment/rollback lineage anchored to commit SHAs, competing hypotheses, governed rollback `ActionAdmissionDecision` prompts (`ObserveOnly` fail-closed), live secret-redacted postmortem notes, and direct handoff into `PostmortemHardeningPlan`, while inspecting single-repo or group-wide `decapod.scorecard.v1` health via Tab `0` (`DetailTab::Scorecard`) or `amnion scorecard`.
- External issue/CI candidate signals (`#34`) and independent-sender thread notifications (`#35`) run purely inside Amnion's foreground projection and CLI without background dispatchers, webhook servers, or collaboration services; bounded coalescing caps and `promote_starving_deferred` keep attention responsive and starvation-free while stale, conflicting, or unverified remote inputs degrade cleanly to visible deferred/uncertain entries without interrupting unrelated work.
- Read-only Decapod Inquisition & `observe.*` enrichment (`#26`, `#37`) negotiates supported operations via `decapod capabilities --format json` before querying RPCs, aligns SDLC enrichment with `observe.causal_graph`/`observe.discover` and typed 40-char hex `CommitCorrelationRef` `observe.resource_accounting`, degrades unadvertised optional probes to explicit `NotAdvertised` without false error noise while keeping absent required capabilities explicitly `CapabilityUnavailable`, and surfaces actual/estimated/unknown resource accounting and source freshness without modal ceremony or readiness grants.
- Scheduled/polled signal intake, durable asynchronous human decisions, and pinned-cursor return-to-work digests (`#49`) operate foreground-only with JSON-serializable ledgers (`SignalIntakeCoordinator`, `WritebackMirrorLedger`, `DurableDecisionStore`, `DigestDeliveryLedger`) surviving absent UI/sessions and restarts without introducing background daemons, shadow task stores, or unsolicited notification channels; returning operators and terminal clients inspect the exact same minimal 6-section pinned-cursor digest and outstanding human-only decisions via `amnion digest` and `amnion decisions` in monochrome text or `--json`.
- If a sidecar state incident or remote sync failure occurs (`#57`), inspect health with `decapod state status --format json` and `decapod state verify --format json`, sync sidecar refs explicitly via `git -C ../amnion.decapod push origin 'refs/decapod/*:refs/decapod/*'`, and retain `.decapod/data/decapod.db.pre-v1-backup` (SHA-256 `1c3ebda04d259334804f4aad1adbe5114fbccfa1ba6a04b54e0b9de42c789efb`) exclusively on host disk for non-destructive `decapod state rollback --format json` recovery if ever required—never committing `.decapod/data/decapod.db`, `.decapod/data/decapod.db.pre-v1-backup`, or `.decapod/data/witnesses.db` into `DecapodLabs/amnion` or `DecapodLabs/amnion.decapod`.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Operational/deployment/workflow surfaces (2): `.github/workflows/decapod-validate.yml`, `.github/workflows/release.yml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `a8d772c16909a293e998fadf4d8179fb7d7b82d6b69aa4f5d70a19c50b988cfa`
- Significant implementation surfaces: `.github/` (2 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `scripts/` (1 files), `src/` (20 files), `tests/` (24 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
