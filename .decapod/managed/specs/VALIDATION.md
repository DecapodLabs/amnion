# Validation

## Proof Surfaces
1. `cargo fmt --check` — formatting consistency gate.
2. `cargo clippy --all-targets --all-features -- -D warnings` — static analysis gate with `unsafe_code = "forbid"` and `clippy::all = "deny"`.
3. `cargo test` — 72 deterministic hermetic unit & integration tests across `src/` (36), `tests/contextual_interaction.rs` (15), `tests/human_action_routing.rs` (8), `tests/projection_replay.rs` (9), and `tests/session_native_autonomy.rs` (4) verifying all five distinct session-native `OperationalState` values (`autonomous_repair`, `authoritative_pending_proof`, `denied_or_invalid_operation`, `external_blocker`, `verified_delivery`), full unattended prompt-to-delivery flow including proof-relevant contract evolution and canonical Decapod `v0.185.0` CLI RPC readback (`observe.workspace`/`observe.timeline`/`state.resolve`) with zero mandatory human interventions, exact `(repo_id, session_id, intent_id, candidate_sha, accepted_rev, receipt_id)` provenance across live streaming/reconnect/restart and CLI `--json` + Ratatui TUI hosts, removal of mandatory approval/WebAuthn routing while retaining optional session controls (`send_message`, `cancel_run`, `pause_run`, `resume_run`, `handoff_accept`, `handoff_reject`) and `PendingAckLifecycle::TimedOut` safe-retry linking, `PincherSourceAdapter` `strict_repo_scope` and `Reducer::for_repo` wrong-repo rejection, `selection.context.v1` lifecycle/stale invalidation/secret boundaries and `ReadOnly` enforcement, `PincherClient` pass-through (`/v1/models`, `/v1/provider`, `/v1/init-repo`), run-bound `RunModelBinding`/`SessionSummary` and 9 `ProviderErrorDisposition` variants, portfolio `AttentionInbox` deduplication, adversarial negatives (replay, duplicate, late/superseded-candidate, mismatched-`accepted_rev`, stale, revoked receipt/session, wrong-repo, wrong-session, optimistic non-canonical `Pincher` `run.ready`/`validation.receipt`, legacy `approval.requested`), and narrow-width (`80x24`, `40x12`) monochrome `TestBackend` rendering.
4. `decapod validate` — repository governance, living specs, and `repo.pr-readiness.v1` profile check.

## Promotion Gates
- All configured `[[proof.commands]]` (`cargo-clippy`, `cargo-fmt`, `cargo-test`) and `decapod validate` pass on the exact candidate commit before PR creation or merge.

## Regression Guardrails
- Negative tests enforce that `ReadOnly` mode blocks all mutating dispatches locally (`submit_intent`, `send_message`, `pause_run`, `cancel_run`, `resume_run`, `handoff_accept`, `handoff_reject`), selection contexts cannot escalate authority or leak secrets/raw source, legacy `'a'`/`'x'` keys and `approval.requested` events never open mandatory approval or WebAuthn passkey UI gates, kernel-denied operations (`DeniedOrInvalidOperation`) and genuine external prerequisites (`ExternalBlocker`) are never converted into approval prompts, optimistic non-canonical Pincher `run.ready`/`validation.receipt` claims cannot establish `VerifiedDelivery`, and replayed/duplicate/late/stale/revoked/wrong-repo/wrong-session/expired/post-timeout receipts fail closed.
- Narrow-terminal (`80x24`, `40x12`), monochrome badge, and terminal-escape injection tests prevent layout panics and escape leakage.
- `tests/evidence_completion_19.rs` enforces deterministic replay coverage for `assessment.observed` across mixed subjects (forward, reversed, cold reload, exact duplicate retry), changed criterion, contradictory verdicts with and without canonical supersession, invalid self-supersession, explicit abstentions with empty limitations remaining visible as unresolved and distinct from observed failures with `grants_readiness = false`, monochrome Summary/Detailed/Validation UI rendering, adjacent reducer subject/revision isolation (`context.renewed`, `comparison.citations`, `observation.publication.*`), and live Decapod `0.193.0` `observe.supervisory` (`#2053`/`#2054`) material decision & genuine external blocker synthesis without manufacturing approval inboxes.
- `tests/ticket_intake_31.rs` verifies canonical `decapod.intent.intake.v1` normalization across GitHub Issues, Jira (including ADF), Linear, GitLab Issues, Shortcut, and zero-tracker Manual adapters, secret redaction and zero persisted credentials, fail-closed `decapod eval` prompt safety gating, deterministic `--operation-id` deduplication, proof-backed outbound status mirroring, and CLI `--json` roundtrips.
- `tests/inquisition_lens_26.rs` verifies full `inquisition.*` and `observe.*` parsing, `grants_current_readiness = false` clamping, graceful `CapabilityUnavailable`/`Stale` degradation with `0.192.0` read-only fallbacks, monochrome & narrow-width Terminal Inquisition Lens rendering (`DetailTab::Inquisition`), and CLI `amnion inquisition --fixture --json` / `--degraded` exports.
- `tests/sdlc_postmortem_todos_27.rs` verifies all 6 SDLC/compliance `SelectionEntityKind` variants with canonical `sdlc:`/`xrepo:` refs and exact `RevisionAnchor` (`grants_authority = false`), secret-redacted deterministic `DecapodTodoDraft::from_sdlc_selection` and `from_postmortem` (`decapod.postmortem.v1`) hardening plans, fail-closed Remote backend handling, TUI one-key confirmation modal (`InputMode::ConfirmSdlcTodo`), and CLI `amnion todo from-sdlc` / `from-postmortem`.
- `tests/fleet_portfolio_28.rs` verifies JSON/TOML `decapod.federation.group.v1` parsing (`atomic_global_snapshot = false`, non-spoofing `CrossRepoReceiptRef`), read-only `--scan` repo discovery, anti-flattening `FleetDispute` triage preserving conflicting receipts/abstentions/unresolved owners, bounded `<= 256 KiB` zero-transcript `HandoffEnvelopeV2` generation/validation, `[MODE:GOV]`-gated scoped delivery approval routing (blocking `ObserveOnly`, expired, mismatched, and unverified commits), per-repo confirmed todo fan-out with independent `ActionReceiptAck` records, and monochrome Portfolio Inbox rendering.
- `tests/pr_review_workbench_29.rs` verifies live `observe.pr_manifest` + `inquisition.impact` + `inquisition.simulate` + `RepoScorecardV1` synthesis, deterministic `PreMergeSimulationDrawer` precondition checks (`CounterfactualEstimate`, `authoritative = false`, `grants_current_readiness = false`, explicit `Unobserved`/`Unavailable` offline handling), `[MODE:GOV]` receipt-backed review dispositions routing targeted counterexamples to Decapod todos, and monochrome Tab `8` / Simulation Drawer toggling.
- `tests/warroom_scorecard_30.rs` verifies Incident War-Room timeline/lineage/hypothesis correlation, secret-redacted live postmortem capture and handoff into `PostmortemHardeningPlan`, `[MODE:GOV]` + `ObserveOnly` fail-closed rollback `ActionAdmissionDecision` confirmation, zero-false-positive `decapod.scorecard.v1` denominator normalization (`unobserved (0/0)`, zero synthetic `%`), strict minimum-tier `GroupScorecardRollup` ceilings, and monochrome/narrow Tab `9` + Tab `0` rendering.
- `tests/intent_intake_conformance_34.rs` verifies read-only versioned candidate mapping previews (`decapod.intent.candidate_preview.v1`) for external issue and CI events (`created_work = false`, `modified_external_system = false`, `grants_authority = false`), explicit repo mismatch, unavailable input, unknown/outdated rule, denied scope, duplicate/late deliveries, replay after restart, changed payload under same `event_id`, live `decapod todo list` readback deduplication and attempt distinction, non-authorizing event text, all five `QuietAttentionSignal` indicators in monochrome/narrow TUI and `AttentionInbox`, source-reported success vs independently verified Decapod completion separation without mandatory human approval routing, and `amnion --json intake preview` CLI output.
- `tests/thread_interaction_conformance_35.rs` verifies preserved sender/origin/delivery/reply/relay/alias/thread identity, fail-closed rejection of alias/mention/room/correlation/relay/unknown-source authority escalation, bounded coalescing with overflow splits and `promote_starving_deferred` anti-starvation, independent task scope isolation and targeted urgent authenticated interruption without affecting unrelated threads, order-independent reconciliation of duplicate, reordered, delayed, cancelled, stale-source, and superseded inputs with payload-conflict and raw-transcript-broadcast rejection, local and supported remote input paths (all 5 ticket adapters, loopback Pincher HTTP, and fail-closed `Remote` Decapod backend posture) with independently validated Decapod delivery receipts, and monochrome/narrow-width (`40x12`, `80x24`, `120x40`) accessible TUI rendering preserving existing keyboard semantics.

## Evidence Artifacts
- Governed plan, falsifiable claims, checkpoints, and proof references live in `.decapod/governance.json` and `.decapod/managed/.manifest.json`.

<!-- decapod:declared-capabilities:start -->

## Declared Capability Surfaces

These declarations select authoring and proof obligations; they do not attest implemented runtime guarantees.

- `event-driven`

<!-- decapod:declared-capabilities:end -->

<!-- decapod:codebase-contract:start -->

## Codebase Contract Snapshot

- CI workflows (2): `.github/workflows/decapod-validate.yml`, `.github/workflows/publish-crates.yml`
- Integration test targets (20): `tests/attention_routing_qualification_43.rs`, `tests/comparison_citations_18.rs`, `tests/contextual_interaction.rs`, `tests/decapod_todo_authoring_24.rs`, `tests/evidence_completion_19.rs`, `tests/fleet_portfolio_28.rs`, `tests/human_action_routing.rs`, `tests/inquisition_lens_26.rs`, `tests/intent_intake_conformance_34.rs`, `tests/observation_publication_19.rs`, `tests/orchestration_envelope_38.rs`, `tests/pr_review_workbench_29.rs`, `tests/projection_replay.rs`, `tests/release_liveness_41.rs`, `tests/sdlc_postmortem_todos_27.rs`, `tests/session_native_autonomy.rs`, (+4 more)
<!-- decapod:codebase-contract:end -->

<!-- decapod:codebase-attestation:start -->

## Codebase Attestation

- Repository signal fingerprint: `97538840ff187dc53f53d2d794660e4d65253da25bc1bc2779c92f461e025321`
- Significant implementation surfaces: `.github/` (2 files), `Cargo.lock/` (1 files), `Cargo.toml/` (1 files), `README.md/` (1 files), `src/` (19 files), `tests/` (20 files)
- Refreshed from the current codebase by `decapod rpc --op specs.refresh`
<!-- decapod:codebase-attestation:end -->
