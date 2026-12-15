use amnion::app::{App, DetailTab};
use amnion::decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, InquisitionRpcInputs, RpcOpOutcome,
    synthesize_inquisition_from_rpc_outputs,
};
use amnion::events::{RevisionAnchor, SourceEvent, SourceFreshness, SourceType};
use amnion::fixtures;
use amnion::projection::{
    AuthoritativeProofState, DeliveryLinkState, INQUISITION_PROJECTION_SCHEMA_V1,
    InquisitionCapabilityState, Reducer,
};
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    let mut perms = fs::metadata(&path).expect("metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod");
    path
}

fn render_screen(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| ui::draw(frame, app)).expect("draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn full_inquisition_and_sdlc_rpc_outputs_parse_truthfully_and_clamp_readiness_false() {
    let inputs = InquisitionRpcInputs {
        impact: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "grants_current_readiness": true,
                "commit_sha": "aaa111bbb222",
                "branch": "agent/inq/test",
                "blast_radius_rings": [
                    { "hop": 1, "category": "proof_gates", "targets": ["cargo-test"] },
                    { "hop": 2, "category": "iac_stacks", "targets": ["infra/edge"] }
                ],
                "unmapped_changed_paths": ["scripts/untracked.sh"],
                "structural_observation_absent": true
            }
        })),
        coverage: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "verified_current": ["src/events.rs"],
                "asserted_unproven": ["src/projection.rs"],
                "stale_or_drifted": ["infra/edge/main.tf"],
                "contradicted_or_counterexampled": ["tests/replay_edge"],
                "abstained_or_inaccessible": ["external/feed"],
                "zero_evidence_blind_spots": ["scripts/untracked.sh"]
            }
        })),
        root_cause: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "failure_signature": "sig:lock-timeout:v1",
                "cause_unknown": false,
                "hypotheses": [
                    {
                        "hypothesis_id": "h1",
                        "rank": 1,
                        "domain": "migration_diff",
                        "summary": "Exclusive table lock introduced",
                        "warrant_refs": ["sdlc:ci/run-7"],
                        "retracted": false
                    },
                    {
                        "hypothesis_id": "h2",
                        "rank": 2,
                        "domain": "sbom_diff",
                        "summary": "TLS crate bump",
                        "retracted": true,
                        "counterfactual_note": "Same crate on baseline"
                    }
                ],
                "broken_assumptions": [
                    { "assumption_id": "a1", "summary": "No exclusive locks", "stale_reason": "DROP COLUMN present" }
                ]
            }
        })),
        delivery_chain: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "links": [
                    { "index": 1, "link_id": "intent", "label": "Intent", "state": "verified" },
                    { "index": 2, "link_id": "decision_approval", "label": "Decision", "state": "verified" },
                    { "index": 3, "link_id": "living_spec", "label": "Living Spec", "state": "verified" },
                    { "index": 4, "link_id": "commit_branch_tag", "label": "Commit", "state": "verified" },
                    { "index": 5, "link_id": "validation_proof", "label": "Validation", "state": "broken", "detail": "missing receipt" },
                    { "index": 6, "link_id": "ci_slsa_sbom", "label": "CI/SLSA/SBOM", "state": "stale" },
                    { "index": 7, "link_id": "iac_plan_drift", "label": "IaC Drift", "state": "unobserved" },
                    { "index": 8, "link_id": "deployed_env_slo", "label": "Deployed Env", "state": "unobserved" }
                ],
                "first_broken_link": "validation_proof"
            }
        })),
        handoff: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "bundle_version": "decapod.handoff-envelope.v2",
                "rejected_alternatives": ["Skip migration check"],
                "open_epistemic_unknowns": ["Failover RPO under peak write load"]
            }
        })),
        sdlc: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "signals": [
                    {
                        "signal_id": "s1",
                        "entity_kind": "ci_run",
                        "canonical_ref": "sdlc:ci/run-7",
                        "title": "Fix migration lock",
                        "summary": "Exclusive lock caused timeout",
                        "severity": "high",
                        "commit_sha": "aaa111bbb222",
                        "branch": "agent/inq/test"
                    }
                ],
                "migration_blockers": [
                    { "migration_ref": "sdlc:migration/001.sql", "classification": "destructive_data_loss", "detail": "DROP COLUMN" }
                ]
            }
        })),
        supply_chain: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "provenance_tier": "lockfile_sbom_only",
                "cbom_blockers": [
                    { "finding_id": "cbom-1", "algorithm": "SHA-1", "posture": "pqc_migration_needed", "location": "tls.tf", "detail": "Upgrade to hybrid ML-DSA-65" }
                ]
            }
        })),
        verification_envelopes: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "flaky_checks": [
                    { "check_name": "replay_test", "classification": "flaky_pass_on_retry", "retry_pass_masked": true, "detail": "passed attempt 2/2" }
                ],
                "stale_dr_drills": [
                    { "drill_id": "dr-main", "state": "verified_stale_ttl", "rpo_measured": "30s", "rto_measured": "5m" }
                ]
            }
        })),
        resource_accounting: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "input_tokens": 12000,
                "output_tokens": 3000,
                "total_tokens": 15000,
                "retry_count": 2,
                "ci_flake_waste_seconds": 90,
                "regression_flags": ["retry_spike"]
            }
        })),
        compliance: RpcOpOutcome::Available(json!({
            "success": true,
            "result": {
                "controls": [
                    { "framework": "soc2.v1", "control_id": "CC7.2", "verdict": "failed_gap", "summary": "Missing fresh DR restore drill" }
                ]
            }
        })),
        ..InquisitionRpcInputs::default()
    };

    let proj = synthesize_inquisition_from_rpc_outputs(&inputs, "2026-12-15T19:00:00Z");
    assert_eq!(proj.schema_version, INQUISITION_PROJECTION_SCHEMA_V1);
    assert!(
        !proj.grants_current_readiness,
        "read-only inquisition must clamp grants_current_readiness to false"
    );
    assert!(
        !proj
            .impact
            .receipt
            .as_ref()
            .expect("impact receipt")
            .grants_current_readiness
    );
    assert_eq!(proj.impact.blast_radius_rings.len(), 2);
    assert!(proj.impact.structural_observation_absent);
    assert_eq!(
        proj.coverage.zero_evidence_blind_spots,
        vec!["scripts/untracked.sh"]
    );
    assert_eq!(proj.delivery_chain.links.len(), 8);
    assert_eq!(
        proj.delivery_chain.first_broken_link.as_deref(),
        Some("validation_proof")
    );
    assert_eq!(
        proj.delivery_chain.links[4].state,
        DeliveryLinkState::Broken
    );
    assert_eq!(proj.root_cause.hypotheses.len(), 2);
    assert!(proj.root_cause.hypotheses[1].retracted);
    assert_eq!(proj.sdlc.flaky_checks.len(), 1);
    assert_eq!(proj.sdlc.stale_dr_drills.len(), 1);
    assert_eq!(proj.sdlc.migration_blockers.len(), 1);
    assert_eq!(proj.sdlc.cbom_blockers.len(), 1);
    assert_eq!(proj.sdlc.compliance_verdicts[0].text_badge(), "[CMP:GAP]");
    assert_eq!(proj.sdlc.resource_burn.total_tokens, Some(15_000));
    assert_eq!(proj.unavailable_capability_count(), 0);
}

#[test]
fn older_decapod_binary_degrades_gracefully_with_capability_unavailable_and_fallback_signals() {
    let dir = tempdir().expect("tempdir");
    let fake_old_decapod = write_executable(
        dir.path(),
        "fake-old-decapod",
        r#"#!/bin/sh
set -eu
op="$3"
case "$op" in
  observe.supervisory)
    echo '{"success":true,"result":{"assumption_proof_delta":{"assump-legacy":{"summary":"Legacy TLS assumption","status":"drifted"}}}}'
    exit 0
    ;;
  observe.telemetry)
    echo '{"success":true,"result":{"cancelled_or_partial_runs":2,"total_tokens":null}}'
    exit 0
    ;;
  observe.validation_plan)
    echo '{"success":true,"result":{"applicable_receipt":{"base_commit_sha":"deadbeef1234","missing_binding_fields":["candidate_head_sha"]}}}'
    exit 0
    ;;
  *)
    echo "{\"success\":false,\"context_capsule\":{\"spec\":\"op=$op; code=unknown_op; class=unsupported_no_recovery; hint=unsupported\"}}"
    exit 1
    ;;
esac
"#,
    );

    let adapter = DecapodEnrichmentAdapter::new(
        DecapodEnrichmentConfig::for_repo(dir.path()).with_decapod_bin(&fake_old_decapod),
    );
    let inq = adapter.enrich_inquisition(Some(
        RevisionAnchor::new("deadbeef1234").with_branch("agent/legacy"),
    ));

    // All 10 newer inquisition.* / observe.* ops are truthfully reported CapabilityUnavailable.
    assert!(matches!(
        inq.impact.status,
        InquisitionCapabilityState::CapabilityUnavailable { .. }
    ));
    assert!(matches!(
        inq.coverage.status,
        InquisitionCapabilityState::CapabilityUnavailable { .. }
    ));
    assert!(matches!(
        inq.delivery_chain.status,
        InquisitionCapabilityState::CapabilityUnavailable { .. }
    ));
    assert_eq!(inq.unavailable_capability_count(), 10);

    // Fallback signals from 0.192.0 observe.supervisory & observe.telemetry are harvested truthfully,
    // with unavailable token counts preserved as `None` (never fabricated as 0).
    assert_eq!(inq.sdlc.stale_assumptions.len(), 1);
    assert_eq!(inq.sdlc.stale_assumptions[0].assumption_id, "assump-legacy");
    assert_eq!(inq.sdlc.resource_burn.total_tokens, None);
    assert_eq!(inq.sdlc.resource_burn.retry_count, Some(2));
    assert!(!inq.grants_current_readiness);

    // Stale RPC responses surface explicit Stale badge.
    let stale_inputs = InquisitionRpcInputs {
        impact: RpcOpOutcome::Available(json!({
            "success": true,
            "result": { "stale_vs_head": true, "stale_reason": "HEAD advanced by 2 commits" }
        })),
        ..InquisitionRpcInputs::default()
    };
    let stale_proj = synthesize_inquisition_from_rpc_outputs(&stale_inputs, "2026-12-15T19:00:00Z");
    assert_eq!(stale_proj.impact.status.text_badge(), "[INQ:STALE]");
    assert!(matches!(
        stale_proj.overall_freshness,
        SourceFreshness::Stale { .. }
    ));
}

#[test]
fn inquisition_events_never_grant_authoritative_proof_and_render_monochrome_lens() {
    let mut events = vec![
        SourceEvent::new(
            "e1",
            "intent.created",
            "2026-12-15T19:00:00Z",
            SourceType::Pincher,
            "intent/inq-26",
        )
        .with_payload(json!({ "title": "Inspect Inquisition Lens" })),
        SourceEvent::new(
            "e2",
            "inquisition.observed",
            "2026-12-15T19:00:05Z",
            SourceType::Decapod,
            "intent/inq-26",
        )
        .with_payload(json!({ "inquisition": fixtures::demo_inquisition_projection() })),
    ];
    let state = Reducer::new().reduce(events.drain(..).collect());
    let proj = state.projection("intent/inq-26").expect("projection");
    assert_eq!(proj.proof_state, AuthoritativeProofState::Incomplete);
    assert!(!proj.is_verified_delivery());
    assert!(!proj.pr_ready);
    assert!(proj.inquisition.is_some());

    // Render Terminal Inquisition Lens via key '7' / 'I' across monochrome & narrow terminals.
    let mut app = App::new(state.projections());
    app.set_monochrome(true);
    app.handle_key(KeyEvent::new(KeyCode::Char('7'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, DetailTab::Inquisition);

    let wide = render_screen(&app, 140, 65);
    assert!(wide.contains("Terminal Inquisition Lens"));
    assert!(wide.contains("grants_current_readiness=false"));
    assert!(wide.contains("[BROKEN:FIRST]"));
    assert!(wide.contains("validation_proof"));
    assert!(wide.contains("STRUCTURAL_OBSERVATION_ABSENT"));
    assert!(wide.contains("[BLIND:ZERO-EV]"));
    assert!(wide.contains("[FLAKY:MASKED]"));
    assert!(wide.contains("[DR:STALE]"));
    assert!(wide.contains("[MIG:BREAK]"));
    assert!(wide.contains("[CBOM:GAP]"));
    assert!(wide.contains("[CMP:GAP]"));
    assert!(wide.contains("[BURN]"));

    // Narrow 40x12 and degraded fixture also render cleanly without panicking.
    let _narrow = render_screen(&app, 40, 12);
    app.set_inquisition_override(Some(fixtures::degraded_inquisition_projection()));
    let degraded_app = {
        let mut a = App::new(Vec::new());
        a.set_monochrome(true);
        a.set_inquisition_override(Some(fixtures::degraded_inquisition_projection()));
        a.handle_key(KeyEvent::new(KeyCode::Char('I'), KeyModifiers::SHIFT));
        a
    };
    let degraded_screen = render_screen(&degraded_app, 120, 40);
    assert!(degraded_screen.contains("[INQ:UNAVAIL]"));
    assert!(degraded_screen.contains("tokens=unavailable"));
}

#[test]
fn cli_inquisition_fixture_and_projection_json_export_deterministic_schema() {
    let amnion_bin = env!("CARGO_BIN_EXE_amnion");

    let inq_out = Command::new(amnion_bin)
        .args(["--fixture", "--json", "inquisition"])
        .output()
        .expect("run amnion inquisition --fixture --json");
    assert!(
        inq_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&inq_out.stderr)
    );
    let inq_json: Value = serde_json::from_slice(&inq_out.stdout).expect("inquisition json");
    assert_eq!(inq_json["schema_version"], INQUISITION_PROJECTION_SCHEMA_V1);
    assert_eq!(inq_json["grants_current_readiness"], false);
    assert_eq!(
        inq_json["delivery_chain"]["first_broken_link"],
        "validation_proof"
    );

    let degraded_out = Command::new(amnion_bin)
        .args(["--fixture", "--json", "inquisition", "--degraded"])
        .output()
        .expect("run amnion inquisition --fixture --degraded --json");
    assert!(degraded_out.status.success());
    let degraded_json: Value = serde_json::from_slice(&degraded_out.stdout).expect("degraded json");
    assert_eq!(
        degraded_json["impact"]["status"]["state"],
        "capability_unavailable"
    );

    let snapshot_out = Command::new(amnion_bin)
        .args(["--fixture", "--json"])
        .output()
        .expect("run amnion --fixture --json");
    assert!(snapshot_out.status.success());
    let snapshot_json: Value = serde_json::from_slice(&snapshot_out.stdout).expect("snapshot json");
    assert_eq!(
        snapshot_json["inquisition"]["schema_version"],
        INQUISITION_PROJECTION_SCHEMA_V1
    );
}
