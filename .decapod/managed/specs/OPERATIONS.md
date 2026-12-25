# Operations

## Build, Packaging & Runtime Model
- **Foreground Execution:** Runs exclusively in the foreground (terminal TUI or one-shot `--json` snapshot) and exits cleanly with zero orphaned processes or background daemons.
- **Bundled & Standalone Distribution:** Ships independently via crates.io as package `amnion-ai` (`.github/workflows/publish-crates.yml` triggered on `v*` tags and `workflow_dispatch` with `contents: read` permissions, fail-closed `github.ref_name == "v${VERSION}"` tag-vs-manifest verification, idempotent `crates.io/api/v1/crates/amnion-ai/${VERSION}` version check, and `cargo publish --locked` using `secrets.CARGO_REGISTRY_TOKEN`, guarded permanently by `tests/release_liveness_41.rs`; installed via `cargo install amnion-ai` while producing the `amnion` CLI binary) and GitHub releases (`amnion`, `amnion-aarch64-apple-darwin`, plus SHA-256 checksums), and embedded as a version-pinned, SHA-256-verified component inside Darkmatter (`darkmatter amnion`).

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

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- Operational/deployment/workflow surfaces (2): `.github/workflows/decapod-validate.yml`, `.github/workflows/publish-crates.yml`
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `911f6fef05b4448d562c7117ed0352a616c80963cef3081e445960cd9b1c4320`
- Significant implementation surfaces: `.github/` (2 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (20 files), `tests/` (22 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
