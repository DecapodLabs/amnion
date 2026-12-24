use crate::events::{
    RevisionAnchor, SelectionEntityKind, SourceEvent, SourceFreshness, SourceType,
};
use crate::projection::{
    BlastRadiusRing, CbomBlocker, ComplianceControlFinding, CoverageProjection, DeliveryChainLink,
    DeliveryChainProjection, DeliveryLinkState, FlakyCheckBlocker, HandoffInquisitionProjection,
    INQUISITION_PROJECTION_SCHEMA_V1, ImpactProjection, InquisitionCapabilityState,
    InquisitionProjection, InquisitionReceiptMeta, MigrationBlocker, ResourceAccountingBasis,
    ResourceBurnSummary, RootCauseHypothesis, RootCauseProjection, SdlcEnrichmentProjection,
    SdlcSignalItem, StaleAssumptionRecord, StaleDrBlocker,
};
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureScenario {
    ActiveHealthy,
    AutonomousRepair,
    AuthoritativePendingProof,
    DeniedOrInvalidOperation,
    ExternalBlocker,
    VerifiedDelivery,
    Blocked,
    Interrupted,
    ValidationFailure,
    AuthoritativelyReady,
    Failed,
    HandedOff,
    Stale,
    Unavailable,
    UnknownFutureEvent,
    ConflictingEvidence,
}

pub fn all_scenarios() -> [FixtureScenario; 16] {
    [
        FixtureScenario::ActiveHealthy,
        FixtureScenario::AutonomousRepair,
        FixtureScenario::AuthoritativePendingProof,
        FixtureScenario::DeniedOrInvalidOperation,
        FixtureScenario::ExternalBlocker,
        FixtureScenario::VerifiedDelivery,
        FixtureScenario::Blocked,
        FixtureScenario::Interrupted,
        FixtureScenario::ValidationFailure,
        FixtureScenario::AuthoritativelyReady,
        FixtureScenario::Failed,
        FixtureScenario::HandedOff,
        FixtureScenario::Stale,
        FixtureScenario::Unavailable,
        FixtureScenario::UnknownFutureEvent,
        FixtureScenario::ConflictingEvidence,
    ]
}

pub fn title(scenario: FixtureScenario) -> &'static str {
    match scenario {
        FixtureScenario::ActiveHealthy => "Refactor workspace custody",
        FixtureScenario::AutonomousRepair => "Evolve proof contract autonomously",
        FixtureScenario::AuthoritativePendingProof => "Collect authoritative delivery proof",
        FixtureScenario::DeniedOrInvalidOperation => "Reject weakening contract mutation",
        FixtureScenario::ExternalBlocker => "Provide external registry credential",
        FixtureScenario::VerifiedDelivery => "Deliver verified session candidate",
        FixtureScenario::Blocked => "Resolve missing workspace",
        FixtureScenario::Interrupted => "Resume paused migration",
        FixtureScenario::ValidationFailure => "Repair failing validation",
        FixtureScenario::AuthoritativelyReady => "Review completed migration",
        FixtureScenario::Failed => "Recover failed handoff",
        FixtureScenario::HandedOff => "Review engineering handoff",
        FixtureScenario::Stale => "Reconnect stale projection",
        FixtureScenario::Unavailable => "Restore authority source",
        FixtureScenario::UnknownFutureEvent => "Inspect future event",
        FixtureScenario::ConflictingEvidence => "Reconcile evidence conflict",
    }
}

pub fn events_for(scenario: FixtureScenario) -> Vec<SourceEvent> {
    let intent = format!("fixture/{scenario:?}").to_lowercase();
    let title = title(scenario);
    let mut events = vec![
        base("001", "intent.created", &intent, SourceType::Fixture)
            .with_repo_id("repo:amnion-fixture")
            .with_accepted_rev("base-rev-001")
            .with_payload(json!({"title": title, "prompt": title})),
        base("002", "work.started", &intent, SourceType::Pincher)
            .with_repo_id("repo:amnion-fixture")
            .with_accepted_rev("base-rev-001")
            .with_candidate_sha("cand-sha-7f3e")
            .with_run("run-7f3e")
            .with_session("session-01J0-AMNION")
            .with_agent("agent-pincher-executor")
            .with_todo("todo-01J0-REFAC")
            .with_work_unit("workunit-01J0-REFAC")
            .with_transport("fixture")
            .with_payload(json!({
                "branch": "agent/pincher/refac",
                "workspace": ".decapod/workspaces/agent-pincher-refac",
                "workspace_known": true,
                "touched_files": ["src/adapter.rs", "tests/projection.rs"]
            })),
    ];

    match scenario {
        FixtureScenario::ActiveHealthy => {
            events.push(base("003", "work.progress", &intent, SourceType::Pincher));
            events.push(
                base("004", "assistant.message", &intent, SourceType::Pincher).with_payload(
                    json!({
                        "turn_id": "turn-1",
                        "content": "Updated custody adapter; preparing validation checks."
                    }),
                ),
            );
        }
        FixtureScenario::AutonomousRepair => {
            events.push(
                base(
                    "003",
                    "contract.transition.admitted",
                    &intent,
                    SourceType::Decapod,
                )
                .with_repo_id("repo:amnion-fixture")
                .with_session("session-01J0-AMNION")
                .with_payload(json!({
                    "transition_id": "tr-contract-01",
                    "scope": "repo.pr-readiness.v1",
                    "summary": "Kernel admitted additive proof check without human approval"
                })),
            );
        }
        FixtureScenario::AuthoritativePendingProof => {
            events.push(
                base("003", "proof.pending", &intent, SourceType::Pincher)
                    .with_repo_id("repo:amnion-fixture")
                    .with_session("session-01J0-AMNION")
                    .with_candidate_sha("cand-sha-7f3e")
                    .with_payload(
                        json!({"proof_id": "proof-7f3e", "criteria": "cargo test + decapod validate"}),
                    ),
            );
        }
        FixtureScenario::DeniedOrInvalidOperation => {
            events.push(
                base(
                    "003",
                    "contract.transition.denied",
                    &intent,
                    SourceType::Decapod,
                )
                .with_repo_id("repo:amnion-fixture")
                .with_session("session-01J0-AMNION")
                .with_payload(json!({
                    "transition_id": "tr-weaken-01",
                    "scope": "repo.pr-readiness.v1",
                    "reason": "Kernel rejected non-monotonic contract weakening"
                })),
            );
        }
        FixtureScenario::ExternalBlocker => {
            events.push(
                base("003", "external.blocker", &intent, SourceType::Pincher)
                    .with_repo_id("repo:amnion-fixture")
                    .with_session("session-01J0-AMNION")
                    .with_payload(json!({
                        "blocker_id": "ext-cred-7",
                        "kind": "credentials",
                        "prerequisite": "Configure external registry token",
                        "reason": "Upstream package registry returned 401 unauthorized"
                    })),
            );
        }
        FixtureScenario::VerifiedDelivery => {
            events.push(
                base("003", "validation.receipt", &intent, SourceType::Decapod)
                    .with_repo_id("repo:amnion-fixture")
                    .with_session("session-01J0-AMNION")
                    .with_accepted_rev("base-rev-001")
                    .with_candidate_sha("cand-sha-7f3e")
                    .with_receipt_id("rcpt-verified-7f3e")
                    .with_payload(json!({
                        "receipt_id": "rcpt-verified-7f3e",
                        "verified": true,
                        "publication_ready": true,
                        "candidate_sha": "cand-sha-7f3e",
                        "head_sha": "cand-sha-7f3e",
                        "accepted_rev": "base-rev-001",
                        "repo_id": "repo:amnion-fixture",
                        "session_id": "session-01J0-AMNION"
                    })),
            );
        }
        FixtureScenario::Blocked => {
            events.push(
                base("003", "blocked", &intent, SourceType::Pincher).with_payload(json!({
                    "blocker_id": "custody-missing-2",
                    "cause": "workspace path was not returned by the source"
                })),
            );
        }
        FixtureScenario::Interrupted => {
            events.push(
                base("003", "run.interrupted", &intent, SourceType::Pincher).with_payload(json!({
                    "reason": "Paused by operator; press 'u' to request resume"
                })),
            );
        }
        FixtureScenario::ValidationFailure => {
            events.push(
                base("003", "validation.failed", &intent, SourceType::Decapod).with_payload(
                    json!({
                        "validation_id": "validation-2026-07-21",
                        "gate": "projection-contract",
                        "errors": ["authoritative proof artifact is missing"]
                    }),
                ),
            );
            events.push(
                base("004", "inquisition.observed", &intent, SourceType::Decapod).with_payload(
                    json!({
                        "inquisition": demo_inquisition_projection()
                    }),
                ),
            );
        }
        FixtureScenario::AuthoritativelyReady => {
            events.push(
                base("003", "validation.passed", &intent, SourceType::Decapod)
                    .with_payload(json!({"validation_id": "validation-7f3e", "gate": "all"})),
            );
            events.push(
                base("004", "proof.verified", &intent, SourceType::Decapod)
                    .with_payload(json!({"proof_id": "proof-7f3e"})),
            );
            events.push(base("005", "ready", &intent, SourceType::Decapod));
        }
        FixtureScenario::Failed => {
            events.push(
                base("003", "failed", &intent, SourceType::Pincher).with_payload(json!({
                    "cause": "provider process exited before the handoff summary was written"
                })),
            );
        }
        FixtureScenario::HandedOff => {
            events.push(
                base("003", "handoff.requested", &intent, SourceType::Pincher)
                    .with_payload(json!({"handoff_id": "handoff-7f3e"})),
            );
            events.push(
                base("004", "handoff.accepted", &intent, SourceType::Decapod)
                    .with_payload(json!({"handoff_id": "handoff-7f3e"})),
            );
        }
        FixtureScenario::Stale => {
            events.push(
                base("003", "source.stale", &intent, SourceType::Pincher)
                    .with_freshness(SourceFreshness::Stale { age_seconds: 317 }),
            );
        }
        FixtureScenario::Unavailable => {
            events.push(
                base("003", "source.unavailable", &intent, SourceType::Decapod).with_freshness(
                    SourceFreshness::Unavailable {
                        reason: "Decapod query timed out".to_string(),
                    },
                ),
            );
            events.push(
                base("004", "inquisition.observed", &intent, SourceType::Decapod).with_payload(
                    json!({
                        "inquisition": degraded_inquisition_projection()
                    }),
                ),
            );
        }
        FixtureScenario::UnknownFutureEvent => {
            events.push(
                base("003", "execution.phase.v3", &intent, SourceType::Pincher)
                    .with_payload(json!({"phase": "review", "confidence": 0.99})),
            );
        }
        FixtureScenario::ConflictingEvidence => {
            events.push(
                base("003", "validation.passed", &intent, SourceType::Decapod)
                    .with_payload(json!({"validation_id": "validation-old", "gate": "all"})),
            );
            events.push(
                base("004", "validation.failed", &intent, SourceType::Decapod).with_payload(
                    json!({"validation_id": "validation-new", "errors": ["replay mismatch"]}),
                ),
            );
        }
    }
    events
}

pub fn demo_events() -> Vec<SourceEvent> {
    all_scenarios().into_iter().flat_map(events_for).collect()
}

/// Deterministic rich Terminal Inquisition Lens fixture covering all 5 inquisitions,
/// the 8-link delivery custody chain with pinned `first_broken_link`, zero-evidence
/// blind spots, competing root-cause hypotheses, flaky/stale-DR/migration/CBOM/compliance
/// blockers, selectable SDLC signals, and neutral token/retry burn (#26, #27).
pub fn demo_inquisition_projection() -> InquisitionProjection {
    let anchor = RevisionAnchor::new("cand-sha-7f3e9a1204bc")
        .with_branch("agent/pincher/refac")
        .with_tag("v0.3.2-rc1");
    let receipt = |op: &str| {
        Some(InquisitionReceiptMeta {
            operation: op.to_string(),
            query_digest: Some("sha256:1111aaaa2222bbbb".to_string()),
            snapshot_revision: Some("sha256:9999cccc8888dddd".to_string()),
            result_digest: Some("sha256:5555eeee4444ffff".to_string()),
            bounded_coverage: Some("bounded_exact".to_string()),
            commit_sha: Some(anchor.commit_sha.clone()),
            branch: anchor.branch.clone(),
            tag: anchor.tag.clone(),
            observed_at: "2026-07-21T00:00:04Z".to_string(),
            grants_current_readiness: false,
        })
    };
    InquisitionProjection {
        schema_version: INQUISITION_PROJECTION_SCHEMA_V1.to_string(),
        negotiated_decapod_version: None,
        commit_anchor: Some(anchor.clone()),
        overall_freshness: SourceFreshness::Fresh,
        impact: ImpactProjection {
            status: InquisitionCapabilityState::Available,
            receipt: receipt("inquisition.impact"),
            blast_radius_rings: vec![
                BlastRadiusRing {
                    hop: 1,
                    category: "proof_gates".to_string(),
                    targets: vec!["cargo-test".to_string(), "decapod-validate".to_string()],
                    risk_badge: "[HOP:1]".to_string(),
                },
                BlastRadiusRing {
                    hop: 2,
                    category: "iac_stacks".to_string(),
                    targets: vec!["infra/prod-api".to_string()],
                    risk_badge: "[HOP:2]".to_string(),
                },
                BlastRadiusRing {
                    hop: 3,
                    category: "slos".to_string(),
                    targets: vec!["slo:checkout-p99-latency".to_string()],
                    risk_badge: "[HOP:3]".to_string(),
                },
            ],
            unmapped_changed_paths: vec!["scripts/release_helper.sh".to_string()],
            structural_observation_absent: true,
            blind_spots: vec![
                "STRUCTURAL_OBSERVATION_ABSENT: scripts/release_helper.sh lacks dependency graph mapping"
                    .to_string(),
            ],
        },
        coverage: CoverageProjection {
            status: InquisitionCapabilityState::Available,
            receipt: receipt("inquisition.coverage"),
            verified_current: vec!["src/events.rs".to_string(), "src/decapod_todo.rs".to_string()],
            asserted_unproven: vec!["src/projection.rs#replay_edge".to_string()],
            stale_or_drifted: vec!["infra/prod-api/main.tf".to_string()],
            contradicted_or_counterexampled: vec!["tests/replay_mismatch".to_string()],
            abstained_or_inaccessible: vec!["external/registry-attestation".to_string()],
            zero_evidence_blind_spots: vec![
                "scripts/release_helper.sh".to_string(),
                "migrations/20260721_drop_legacy_col.sql".to_string(),
            ],
        },
        root_cause: RootCauseProjection {
            status: InquisitionCapabilityState::Available,
            receipt: receipt("inquisition.root_cause"),
            failure_signature: Some("sig:migration-lock-timeout:v1".to_string()),
            baseline_rev: Some("base-rev-001".to_string()),
            candidate_rev: Some(anchor.commit_sha.clone()),
            hypotheses: vec![
                RootCauseHypothesis {
                    hypothesis_id: "hyp-1".to_string(),
                    rank: 1,
                    domain: "migration_diff".to_string(),
                    summary: "Non-concurrent index lock in 20260721_drop_legacy_col.sql blocks checkout writes"
                        .to_string(),
                    warrant_refs: vec!["sdlc:ci/run-9042".to_string()],
                    retracted: false,
                    counterfactual_note: Some(
                        "Needs expand/contract migration replay before attributing latency spike solely to SQL"
                            .to_string(),
                    ),
                    confidence_class: "warranted_candidate".to_string(),
                },
                RootCauseHypothesis {
                    hypothesis_id: "hyp-2".to_string(),
                    rank: 2,
                    domain: "sbom_diff".to_string(),
                    summary: "Transitive TLS crate bump altered handshake timeout default"
                        .to_string(),
                    warrant_refs: vec!["sdlc:supply-chain/sbom-7f3e".to_string()],
                    retracted: true,
                    counterfactual_note: Some(
                        "Retracted: baseline commit exhibits identical TLS crate version"
                            .to_string(),
                    ),
                    confidence_class: "retracted".to_string(),
                },
            ],
            cause_unknown: false,
            broken_assumptions: vec![StaleAssumptionRecord {
                assumption_id: "assump-zero-downtime".to_string(),
                summary: "All DDL migrations run without table-level exclusive locks".to_string(),
                stale_reason: "Violated by DROP COLUMN in candidate revision".to_string(),
                revision_anchor: Some(anchor.commit_sha.clone()),
            }],
        },
        delivery_chain: DeliveryChainProjection {
            status: InquisitionCapabilityState::Available,
            receipt: receipt("inquisition.delivery_chain"),
            links: vec![
                DeliveryChainLink {
                    index: 1,
                    link_id: "intent".to_string(),
                    label: "Intent".to_string(),
                    state: DeliveryLinkState::Verified,
                    evidence_ref: Some("intent:fixture-01".to_string()),
                    commit_sha: Some(anchor.commit_sha.clone()),
                    detail: Some("Converged human intent recorded".to_string()),
                },
                DeliveryChainLink {
                    index: 2,
                    link_id: "decision_approval".to_string(),
                    label: "Decision / Approval".to_string(),
                    state: DeliveryLinkState::Verified,
                    evidence_ref: Some("adr:001-projection-first".to_string()),
                    commit_sha: Some(anchor.commit_sha.clone()),
                    detail: None,
                },
                DeliveryChainLink {
                    index: 3,
                    link_id: "living_spec".to_string(),
                    label: "Living Spec".to_string(),
                    state: DeliveryLinkState::Verified,
                    evidence_ref: Some(".decapod/managed/specs/INTERFACES.md".to_string()),
                    commit_sha: Some(anchor.commit_sha.clone()),
                    detail: None,
                },
                DeliveryChainLink {
                    index: 4,
                    link_id: "commit_branch_tag".to_string(),
                    label: "Commit / Branch / Tag".to_string(),
                    state: DeliveryLinkState::Verified,
                    evidence_ref: Some(anchor.compact_label()),
                    commit_sha: Some(anchor.commit_sha.clone()),
                    detail: None,
                },
                DeliveryChainLink {
                    index: 5,
                    link_id: "validation_proof".to_string(),
                    label: "Validation / Proof".to_string(),
                    state: DeliveryLinkState::Broken,
                    evidence_ref: Some("sdlc:ci/run-9042".to_string()),
                    commit_sha: Some(anchor.commit_sha.clone()),
                    detail: Some("Authoritative proof artifact missing for candidate SHA".to_string()),
                },
                DeliveryChainLink {
                    index: 6,
                    link_id: "ci_slsa_sbom".to_string(),
                    label: "CI / SLSA / SBOM".to_string(),
                    state: DeliveryLinkState::DegradedStale,
                    evidence_ref: Some("sdlc:supply-chain/sbom-7f3e".to_string()),
                    commit_sha: Some(anchor.commit_sha.clone()),
                    detail: Some("Lockfile SBOM present; SLSA provenance unsigned".to_string()),
                },
                DeliveryChainLink {
                    index: 7,
                    link_id: "iac_plan_drift".to_string(),
                    label: "IaC Plan / Drift".to_string(),
                    state: DeliveryLinkState::DegradedStale,
                    evidence_ref: Some("sdlc:iac/prod-api".to_string()),
                    commit_sha: Some(anchor.commit_sha.clone()),
                    detail: Some("Unapplied security group rule drift detected".to_string()),
                },
                DeliveryChainLink {
                    index: 8,
                    link_id: "deployed_env_slo".to_string(),
                    label: "Deployed Env / Rollout / SLO".to_string(),
                    state: DeliveryLinkState::Unobserved,
                    evidence_ref: None,
                    commit_sha: None,
                    detail: Some("Not yet promoted past staging".to_string()),
                },
            ],
            first_broken_link: Some("validation_proof".to_string()),
        },
        handoff: HandoffInquisitionProjection {
            status: InquisitionCapabilityState::Available,
            receipt: receipt("inquisition.handoff"),
            bundle_version: Some("decapod.handoff-envelope.v2".to_string()),
            rejected_alternatives: vec![
                "Rejected bypassing migration compatibility check with manual override".to_string(),
            ],
            open_epistemic_unknowns: vec![
                "Confirm staging failover RPO under peak write load".to_string(),
            ],
            stale_assumptions: vec![StaleAssumptionRecord {
                assumption_id: "assump-dr-ttl".to_string(),
                summary: "DR restore drill verified within 30-day TTL".to_string(),
                stale_reason: "Last restore drill is 47 days old".to_string(),
                revision_anchor: Some("base-rev-001".to_string()),
            }],
            pending_lesson_tasks: vec!["lesson:add-expand-contract-linter".to_string()],
        },
        sdlc: SdlcEnrichmentProjection {
            sdlc_status: InquisitionCapabilityState::Available,
            supply_chain_status: InquisitionCapabilityState::Available,
            verification_envelopes_status: InquisitionCapabilityState::Available,
            resource_accounting_status: InquisitionCapabilityState::Available,
            compliance_status: InquisitionCapabilityState::Available,
            supply_chain_provenance_tier: Some("lockfile_sbom_only".to_string()),
            signals: vec![
                SdlcSignalItem {
                    signal_id: "sig-ci-9042".to_string(),
                    entity_kind: SelectionEntityKind::CiRun,
                    canonical_ref: "sdlc:ci/github-actions/run-9042".to_string(),
                    title: "Repair failing projection-contract CI job".to_string(),
                    summary: "Job projection-contract failed with missing proof receipt on candidate revision"
                        .to_string(),
                    severity: "high".to_string(),
                    anchor: anchor.clone(),
                    artifact_or_check_id: Some("check:projection-contract".to_string()),
                    failure_signature: Some("sig:migration-lock-timeout:v1".to_string()),
                    scope_hint: Some("src/projection.rs".to_string()),
                    freshness: SourceFreshness::Fresh,
                },
                SdlcSignalItem {
                    signal_id: "sig-compliance-soc2".to_string(),
                    entity_kind: SelectionEntityKind::ComplianceGap,
                    canonical_ref: "xrepo:compliance/soc2.v1/CC7.2".to_string(),
                    title: "Close SOC2 CC7.2 stale DR restore evidence gap".to_string(),
                    summary: "Control CC7.2 degraded_stale: last DR restore drill exceeded 30-day policy window"
                        .to_string(),
                    severity: "high".to_string(),
                    anchor: anchor.clone(),
                    artifact_or_check_id: Some("soc2.v1:CC7.2".to_string()),
                    failure_signature: Some("sig:dr-ttl-expired".to_string()),
                    scope_hint: Some("infra/dr/".to_string()),
                    freshness: SourceFreshness::Stale { age_seconds: 86_400 },
                },
            ],
            flaky_checks: vec![FlakyCheckBlocker {
                check_name: "tests::replay_race_check".to_string(),
                classification: "flaky_pass_on_retry".to_string(),
                retry_pass_masked: true,
                detail: "Passed only on attempt 2/2; anti-masking keeps flake visible".to_string(),
                evidence_ref: Some("sdlc:verify/flakiness/run-9042".to_string()),
            }],
            stale_dr_drills: vec![StaleDrBlocker {
                drill_id: "dr-prod-postgres".to_string(),
                state: "verified_stale_ttl".to_string(),
                rpo_measured: Some("42s".to_string()),
                rto_measured: Some("6m15s".to_string()),
                evidence_ref: Some("sdlc:verify/chaos-dr/2026-06-04".to_string()),
            }],
            migration_blockers: vec![MigrationBlocker {
                migration_ref: "sdlc:migration/20260721_drop_legacy_col.sql".to_string(),
                classification: "destructive_data_loss".to_string(),
                detail: "DROP COLUMN requires backup receipt and expand-contract obligation"
                    .to_string(),
            }],
            cbom_blockers: vec![CbomBlocker {
                finding_id: "cbom-tls-legacy-1".to_string(),
                algorithm: "RSA-2048/SHA-1-sig".to_string(),
                posture: "pqc_migration_needed".to_string(),
                location: "infra/edge/tls.tf".to_string(),
                detail: "Legacy signature algorithm lacks hybrid ML-DSA-65 agility descriptor"
                    .to_string(),
            }],
            compliance_verdicts: vec![
                ComplianceControlFinding {
                    framework: "soc2.v1".to_string(),
                    control_id: "CC7.2".to_string(),
                    verdict: "degraded_stale".to_string(),
                    evidence_ref: Some("xrepo:compliance/soc2.v1/CC7.2".to_string()),
                    summary: "DR restore evidence exceeded 30-day freshness window".to_string(),
                },
                ComplianceControlFinding {
                    framework: "soc2.v1".to_string(),
                    control_id: "CC8.1".to_string(),
                    verdict: "satisfied_independently_observed".to_string(),
                    evidence_ref: Some("sdlc:ci/github-actions/run-9042".to_string()),
                    summary: "Change management workflow enforced on protected branch".to_string(),
                },
                ComplianceControlFinding {
                    framework: "eu_ai_act.v1".to_string(),
                    control_id: "ART-14".to_string(),
                    verdict: "failed_gap".to_string(),
                    evidence_ref: Some("xrepo:compliance/eu_ai_act.v1/ART-14".to_string()),
                    summary: "Missing signed evaluation lineage artifact for candidate workflow"
                        .to_string(),
                },
            ],
            resource_burn: ResourceBurnSummary {
                input_tokens: Some(142_500),
                output_tokens: Some(19_800),
                total_tokens: Some(162_300),
                retry_count: Some(3),
                ci_flake_waste_seconds: Some(245),
                regression_flags: vec!["ci_flake_waste_elevated".to_string()],
                telemetry_source: "observe.resource_accounting".to_string(),
                accounting_basis: ResourceAccountingBasis::Actual,
                source_freshness: SourceFreshness::Fresh,
                accounting_revision: None,
                partial: false,
                corrected: false,
                grants_current_readiness: false,
            },
            stale_assumptions: vec![StaleAssumptionRecord {
                assumption_id: "assump-zero-downtime".to_string(),
                summary: "All DDL migrations run without table-level exclusive locks".to_string(),
                stale_reason: "Violated by DROP COLUMN in candidate revision".to_string(),
                revision_anchor: Some(anchor.commit_sha),
            }],
        },
        causal_session_refs: Vec::new(),
        diagnostics: Vec::new(),
        grants_current_readiness: false,
    }
}

/// Deterministic degraded Inquisition Lens fixture simulating an older Decapod binary
/// where `inquisition.*` and newer `observe.*` RPCs return `CapabilityUnavailable` (#26).
pub fn degraded_inquisition_projection() -> InquisitionProjection {
    let unavail = |op: &str| InquisitionCapabilityState::CapabilityUnavailable {
        operation: op.to_string(),
        reason: "unknown_op on installed Decapod binary".to_string(),
    };
    InquisitionProjection {
        schema_version: INQUISITION_PROJECTION_SCHEMA_V1.to_string(),
        negotiated_decapod_version: None,
        commit_anchor: Some(RevisionAnchor::new("cand-sha-7f3e").with_branch("agent/pincher/refac")),
        overall_freshness: SourceFreshness::Stale { age_seconds: 317 },
        impact: ImpactProjection {
            status: unavail("inquisition.impact"),
            ..ImpactProjection::default()
        },
        coverage: CoverageProjection {
            status: unavail("inquisition.coverage"),
            ..CoverageProjection::default()
        },
        root_cause: RootCauseProjection {
            status: unavail("inquisition.root_cause"),
            ..RootCauseProjection::default()
        },
        delivery_chain: DeliveryChainProjection {
            status: unavail("inquisition.delivery_chain"),
            ..DeliveryChainProjection::default()
        },
        handoff: HandoffInquisitionProjection {
            status: unavail("inquisition.handoff"),
            ..HandoffInquisitionProjection::default()
        },
        sdlc: SdlcEnrichmentProjection {
            sdlc_status: unavail("observe.sdlc"),
            supply_chain_status: unavail("observe.supply_chain"),
            verification_envelopes_status: unavail("observe.verification_envelopes"),
            resource_accounting_status: unavail("observe.resource_accounting"),
            compliance_status: unavail("observe.compliance"),
            resource_burn: ResourceBurnSummary {
                input_tokens: None,
                output_tokens: None,
                total_tokens: None,
                retry_count: Some(1),
                ci_flake_waste_seconds: None,
                regression_flags: Vec::new(),
                telemetry_source: "observe.telemetry (fallback)".to_string(),
                accounting_basis: ResourceAccountingBasis::Unknown,
                source_freshness: SourceFreshness::Stale { age_seconds: 317 },
                accounting_revision: None,
                partial: true,
                corrected: false,
                grants_current_readiness: false,
            },
            ..SdlcEnrichmentProjection::default()
        },
        causal_session_refs: Vec::new(),
        diagnostics: vec![
            "Installed Decapod binary does not expose inquisition.* RPCs; rendering truthful unavailable/fallback badges"
                .to_string(),
        ],
        grants_current_readiness: false,
    }
}

fn base(id: &str, event_type: &str, intent: &str, source_type: SourceType) -> SourceEvent {
    SourceEvent::new(
        format!("evt-{id}-{intent}"),
        event_type,
        format!("2026-07-21T00:00:{id}Z"),
        source_type,
        intent,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projection::{Attention, IntentStatus, OperationalState, Reducer};

    #[test]
    fn every_fixture_projects_without_panicking() {
        for scenario in all_scenarios() {
            let state = Reducer::new().reduce(events_for(scenario));
            assert_eq!(state.projections().len(), 1, "{scenario:?}");
        }
    }

    #[test]
    fn fixture_states_cover_all_five_operational_states_and_boundaries() {
        let state = Reducer::new().reduce(demo_events());
        let projections = state.projections();
        assert!(
            projections
                .iter()
                .any(|p| p.operational_state == OperationalState::AutonomousRepair)
        );
        assert!(
            projections
                .iter()
                .any(|p| p.operational_state == OperationalState::AuthoritativePendingProof)
        );
        assert!(
            projections
                .iter()
                .any(|p| p.operational_state == OperationalState::DeniedOrInvalidOperation)
        );
        assert!(
            projections
                .iter()
                .any(|p| p.operational_state == OperationalState::ExternalBlocker)
        );
        assert!(
            projections
                .iter()
                .any(|p| p.operational_state == OperationalState::VerifiedDelivery)
        );
        assert!(
            projections
                .iter()
                .any(|p| p.attention == Attention::SourceConflict)
        );
        assert!(
            projections
                .iter()
                .any(|p| p.status == IntentStatus::Interrupted)
        );
    }
}
