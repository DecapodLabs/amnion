use amnion::app::{App, DetailTab, InputMode};
use amnion::decapod_enrichment::RpcOpOutcome;
use amnion::events::RequestMode;
use amnion::projection::InquisitionCapabilityState;
use amnion::warroom::demo_repo_scorecard;
use amnion::workbench::{
    PrReviewWorkbench, PreconditionVerdict, ReviewDispositionKind, SimulationVerdict,
    WorkbenchError, demo_pr_workbench,
};
use amnion::{fixtures, projection::Reducer, ui};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn pr_review_workbench_combines_live_pr_manifest_inquisition_and_scorecard_29() {
    let pr_manifest = json!({
        "success": true,
        "result": {
            "publication_disposition": "not_published",
            "snapshot": {
                "repository": { "repo_id": "repo_amnion_live" },
                "worktree": {
                    "branch": "agent/wave2/pr-review",
                    "head_commit": "abcdef1234567890abcdef1234567890abcdef12"
                },
                "baseline": {
                    "baseline_moved_vs_change_base": false
                }
            },
            "prospective_pr": {
                "change_id": "change_01PR29",
                "proposed_title": "Add PR review workbench",
                "target_base_branch": "origin/main",
                "target_base_sha": "956124b2b8d298517bfcfd242963adb48bfd8d01",
                "included_branch": "agent/wave2/pr-review",
                "plan_approval_label": "approved",
                "readiness_verdict": "proven",
                "commits_since_base": ["abcdef1"],
                "changed_files": ["src/workbench.rs", ".decapod/managed/specs/INTERFACES.md"],
                "uncommitted_files": []
            },
            "correspondence": {
                "state": "aligned_candidate",
                "drift_flags": [],
                "details": []
            }
        }
    });

    let inq = fixtures::demo_inquisition_projection();
    let sc = demo_repo_scorecard();
    let wb = PrReviewWorkbench::synthesize_from_inputs(
        "DecapodLabs/amnion",
        &RpcOpOutcome::Available(pr_manifest),
        &RpcOpOutcome::capability_unavailable("inquisition.simulate", "not yet in 0.193.0"),
        &inq,
        sc,
        "2026-12-15T19:30:00Z",
    );

    assert_eq!(wb.diff.change_id, "change_01PR29");
    assert_eq!(wb.diff.living_spec_files_changed.len(), 1);
    assert_eq!(wb.diff.code_files_changed.len(), 1);
    assert!(!wb.grants_current_readiness);
    assert_eq!(wb.simulation.classification, "CounterfactualEstimate");
    assert!(!wb.simulation.authoritative);
    assert!(!wb.simulation.grants_current_readiness);
    assert!(matches!(
        wb.simulation.source_capability,
        InquisitionCapabilityState::CapabilityUnavailable { .. }
    ));
    assert!(
        wb.simulation
            .blind_spots
            .iter()
            .any(|b| b.contains("inquisition.simulate unavailable"))
    );
}

#[test]
fn pre_merge_simulation_marks_offline_as_unobserved_and_detects_precondition_failures_29() {
    let inq = fixtures::degraded_inquisition_projection();
    let sc = demo_repo_scorecard();

    // 1. Offline / missing pr_manifest MUST yield Unobserved/Unavailable (NEVER silent Pass!)
    let offline = PrReviewWorkbench::synthesize_from_inputs(
        "DecapodLabs/amnion",
        &RpcOpOutcome::capability_unavailable("observe.pr_manifest", "offline"),
        &RpcOpOutcome::capability_unavailable("inquisition.simulate", "offline"),
        &inq,
        sc.clone(),
        "2026-12-15T19:30:00Z",
    );
    assert_eq!(
        offline.simulation.overall_estimate,
        SimulationVerdict::UnobservedOrUnavailable
    );
    assert!(offline.simulation.preconditions.iter().all(|p| matches!(
        p.verdict,
        PreconditionVerdict::Unobserved | PreconditionVerdict::Unavailable
    )));
    assert!(!offline.simulation.grants_current_readiness);

    // 2. Dirty worktree + moved baseline + code without living-spec update + unproven validation => BlockedPrecondition
    let dirty_manifest = json!({
        "snapshot": {
            "worktree": { "head_commit": "deadbeef00000000000000000000000000000000" },
            "baseline": { "baseline_moved_vs_change_base": true }
        },
        "prospective_pr": {
            "change_id": "change_dirty",
            "proposed_title": "Dirty candidate",
            "target_base_branch": "origin/main",
            "target_base_sha": "1111111111111111111111111111111111111111",
            "included_branch": "agent/dirty",
            "readiness_verdict": "not_proven",
            "changed_files": ["src/main.rs"],
            "uncommitted_files": ["src/main.rs"]
        },
        "correspondence": {
            "state": "unpublished_plan_only",
            "drift_flags": ["uncommitted_edits_omitted", "validation_stale_or_missing"]
        }
    });
    let blocked = PrReviewWorkbench::synthesize_from_inputs(
        "DecapodLabs/amnion",
        &RpcOpOutcome::Available(dirty_manifest),
        &RpcOpOutcome::capability_unavailable("inquisition.simulate", "offline"),
        &inq,
        sc,
        "2026-12-15T19:30:00Z",
    );
    assert_eq!(
        blocked.simulation.overall_estimate,
        SimulationVerdict::BlockedPrecondition
    );
    assert!(
        blocked
            .simulation
            .preconditions
            .iter()
            .all(|p| p.verdict == PreconditionVerdict::Fail)
    );
    assert!(!blocked.simulation.grants_current_readiness);
}

#[test]
fn review_dispositions_are_mode_gov_gated_and_route_targeted_revisions_to_decapod_29() {
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join(".decapod")).unwrap();
    let fake_bin = dir.path().join("fake-decapod");
    fs::write(
        &fake_bin,
        "#!/bin/sh\necho '{\"status\":\"ok\",\"id\":\"todo_01REV29\"}'\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

    let mut wb = demo_pr_workbench(&fixtures::demo_inquisition_projection());

    // Blocked in ReadOnly mode
    assert!(matches!(
        wb.record_disposition(
            RequestMode::ReadOnly,
            ReviewDispositionKind::Approve {
                note: "LGTM".to_string()
            },
            "human:staff-rev",
            Some(dir.path()),
            Some(&fake_bin),
        ),
        Err(WorkbenchError::GovernedModeRequired(_))
    ));

    // Request targeted counterexample/revision routes through Decapod todo custody!
    let rev_rcpt = wb
        .record_disposition(
            RequestMode::GovernedChange,
            ReviewDispositionKind::RequestRevisionOrCounterexample {
                target_ref: "src/ledger_client.rs:42".to_string(),
                note: "Add lock-timeout regression counterexample".to_string(),
            },
            "human:staff-rev",
            Some(dir.path()),
            Some(&fake_bin),
        )
        .expect("revision disposition recorded");
    assert_eq!(rev_rcpt.receipt_sha256.len(), 64);
    assert!(!rev_rcpt.authoritative);
    assert!(!rev_rcpt.grants_merge_authority);
    assert_eq!(
        rev_rcpt.authored_todo.as_ref().map(|t| t.id.as_str()),
        Some("todo_01REV29")
    );
}

#[test]
fn review_workbench_tui_renders_and_toggles_simulation_drawer_in_monochrome_29() {
    let state = Reducer::new().reduce(fixtures::demo_events());
    let mut app = App::new(state.projections());
    app.set_pr_workbench(Some(demo_pr_workbench(
        &fixtures::demo_inquisition_projection(),
    )));
    app.monochrome = true;

    // Key '8' opens Review tab
    app.handle_key(KeyEvent::new(KeyCode::Char('8'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, DetailTab::Review);
    assert!(!app.simulation_drawer_open);

    let backend = TestBackend::new(130, 44);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let closed_txt = buffer_text(&terminal);
    assert!(
        closed_txt.contains("Agent-PR Review Workbench"),
        "{closed_txt}"
    );
    assert!(
        closed_txt.contains("Claim-to-Proof Bindings"),
        "{closed_txt}"
    );
    assert!(!closed_txt.contains("[PRE:PASS]"), "{closed_txt}");

    // Key 's' opens Pre-Merge Simulation Drawer
    app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    assert!(app.simulation_drawer_open);
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let open_txt = buffer_text(&terminal);
    assert!(
        open_txt.contains("Pre-Merge Simulation Drawer"),
        "{open_txt}"
    );
    assert!(open_txt.contains("CounterfactualEstimate"), "{open_txt}");
    assert!(
        open_txt.contains("grants_current_readiness=false"),
        "{open_txt}"
    );

    // Key 'x' in [MODE:GOV] opens revision disposition modal
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
    assert!(matches!(
        app.input_mode,
        InputMode::ConfirmReviewDisposition { kind_index: 1, .. }
    ));
}
