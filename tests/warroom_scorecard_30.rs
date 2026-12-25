use amnion::app::{App, DetailTab, InputMode};
use amnion::decapod_enrichment::RpcOpOutcome;
use amnion::events::RequestMode;
use amnion::fleet::DeliveryPolicyPosture;
use amnion::warroom::{
    DimensionVerdict, GroupScorecardRollup, IncidentWarRoomState, RepoScorecardV1,
    RollbackAdmissionStatus, ScorecardDimension, ScorecardTier, WarRoomError,
    confirm_rollback_admission, demo_group_scorecard, demo_repo_scorecard, demo_warroom_state,
};
use amnion::{fixtures, projection::Reducer, ui};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;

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
fn warroom_correlates_incident_enforces_rollback_policy_and_hands_off_to_postmortem_plan_30() {
    let inq = fixtures::demo_inquisition_projection();
    let mut wr = demo_warroom_state(&inq);
    assert!(!wr.grants_current_readiness);

    // 1. Live postmortem note capture redacts secrets automatically (runtime-assembled synthetic token).
    let synthetic_token = format!("{}{}", "ghp_", "1234567890abcdef1234");
    wr.capture_postmortem_note(&format!("Investigated with token {synthetic_token}"))
        .expect("capture note");
    let last_note = wr.live_postmortem_notes.last().unwrap();
    assert!(!last_note.contains(&synthetic_token));
    assert!(last_note.contains("REDACTED"));

    // 2. Closed-loop handoff directly into Wave 1 PostmortemHardeningPlan!
    let plan = wr
        .to_postmortem_hardening_plan(None)
        .expect("postmortem hardening plan");
    assert!(!plan.regression_claim_draft.grants_readiness);
    assert!(
        plan.remediation_todo
            .operation_id
            .as_deref()
            .unwrap_or("")
            .starts_with("pm_")
    );
    assert!(
        plan.remediation_todo
            .description
            .as_deref()
            .unwrap_or("")
            .contains("grants_authority=false")
    );

    // 3. Governed rollback ActionAdmissionDecision: fails in ReadOnly, fails under ObserveOnly, succeeds in [MODE:GOV].
    let prompt = wr.rollback_prompt.as_mut().expect("rollback prompt");
    assert!(matches!(
        confirm_rollback_admission(
            prompt,
            RequestMode::ReadOnly,
            true,
            "sre:oncall",
            "2026-12-15T19:40:00Z",
        ),
        Err(WarRoomError::GovernedModeRequired(_))
    ));

    let mut obs_prompt = prompt.clone();
    obs_prompt.delivery_posture = DeliveryPolicyPosture::ObserveOnly;
    assert!(matches!(
        confirm_rollback_admission(
            &mut obs_prompt,
            RequestMode::GovernedChange,
            true,
            "sre:oncall",
            "2026-12-15T19:40:00Z",
        ),
        Err(WarRoomError::DeliveryExecutionDisabled(_))
    ));
    assert_eq!(
        obs_prompt.admission_status,
        RollbackAdmissionStatus::BlockedObserveOnly
    );

    let rcpt = confirm_rollback_admission(
        prompt,
        RequestMode::GovernedChange,
        true,
        "sre:oncall",
        "2026-12-15T19:40:00Z",
    )
    .expect("rollback admission succeeds in MODE:GOV");
    assert_eq!(rcpt.receipt_sha256.len(), 64);
    assert!(rcpt.requires_readback_verification);
    assert!(!rcpt.authoritative);
    assert!(!rcpt.grants_current_readiness);
    assert_eq!(
        rcpt.admission_status,
        RollbackAdmissionStatus::AdmittedForExecution
    );
}

#[test]
fn maturity_scorecard_enforces_zero_false_positive_denominators_and_group_min_tier_ceiling_30() {
    // 1. A dimension with observed_total == 0 MUST normalize to Unobserved and NEVER show a synthetic %!
    let mut forged_dim = ScorecardDimension {
        dimension_id: "cbom_pq_readiness".to_string(),
        label: "CBOM / PQ Readiness".to_string(),
        verdict: DimensionVerdict::Pass,
        observed_pass: 0,
        observed_total: 0,
        evidence_digests: Vec::new(),
        remediation_hint: None,
        stale_reason: None,
    };
    forged_dim.normalize();
    assert_eq!(forged_dim.verdict, DimensionVerdict::Unobserved);
    assert_eq!(forged_dim.denominator_display(), "unobserved (0/0)");
    assert!(!forged_dim.denominator_display().contains('%'));

    // 2. Offline / empty inputs produce Unscored with zero synthetic passes.
    let offline = RepoScorecardV1::synthesize_from_inputs(
        "DecapodLabs/offline-repo",
        &RpcOpOutcome::capability_unavailable("observe.scorecard", "offline"),
        &RpcOpOutcome::capability_unavailable("observe.specs", "offline"),
        &RpcOpOutcome::capability_unavailable("observe.validation_plan", "offline"),
        None,
        "2026-12-15T19:45:00Z",
    );
    assert_eq!(offline.tier, ScorecardTier::Unscored);
    assert_eq!(offline.pass_dimension_count, 0);
    assert_eq!(offline.unobserved_dimension_count, 7);
    assert!(!offline.grants_current_readiness);

    // 3. Tier ceiling: demo_repo_scorecard has Bronze+Silver passing, DR Stale, CBOM Unobserved => capped at Silver!
    let silver = demo_repo_scorecard();
    assert_eq!(silver.tier, ScorecardTier::Silver);
    assert_eq!(silver.stale_dimension_count, 1);
    assert_eq!(silver.unobserved_dimension_count, 1);
    assert!(!silver.grants_current_readiness);

    // 4. Live observe.scorecard RPC with all 7 dimensions passing with non-zero denominators => Platinum!
    let plat_json = json!({
        "result": {
            "repo_id": "DecapodLabs/plat-repo",
            "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "branch": "main",
            "dimensions": [
                {"dimension_id": "governance_coverage", "label": "Governance Coverage", "verdict": "pass", "observed_pass": 10, "observed_total": 10},
                {"dimension_id": "proof_freshness", "label": "Proof Freshness", "verdict": "pass", "observed_pass": 3, "observed_total": 3},
                {"dimension_id": "living_spec_currency", "label": "Living-Spec Currency", "verdict": "pass", "observed_pass": 8, "observed_total": 8},
                {"dimension_id": "flake_budget", "label": "Flake Budget", "verdict": "pass", "observed_pass": 50, "observed_total": 50},
                {"dimension_id": "supply_chain_provenance", "label": "Supply-Chain Provenance", "verdict": "pass", "observed_pass": 2, "observed_total": 2},
                {"dimension_id": "dr_staleness", "label": "DR / Chaos Freshness", "verdict": "pass", "observed_pass": 1, "observed_total": 1},
                {"dimension_id": "cbom_pq_readiness", "label": "CBOM / PQ Readiness", "verdict": "pass", "observed_pass": 4, "observed_total": 4}
            ]
        }
    });
    let plat = RepoScorecardV1::synthesize_from_inputs(
        "DecapodLabs/plat-repo",
        &RpcOpOutcome::Available(plat_json),
        &RpcOpOutcome::capability_unavailable("observe.specs", "unused"),
        &RpcOpOutcome::capability_unavailable("observe.validation_plan", "unused"),
        None,
        "2026-12-15T19:45:00Z",
    );
    assert_eq!(plat.tier, ScorecardTier::Platinum);
    assert!(!plat.grants_current_readiness);

    // 5. Group scorecard rollup strictly caps at minimum member tier (Platinum + Unscored => Unscored, NEVER Gold!).
    let rollup = GroupScorecardRollup::aggregate("group:mixed", "Mixed Group", vec![plat, offline]);
    assert_eq!(rollup.effective_group_tier, ScorecardTier::Unscored);
    assert_eq!(rollup.unobserved_repo_count, 1);
    assert!(!rollup.grants_current_readiness);

    // 6. Live Decapod 0.201.2 `observe.scorecard` rules schema preserves passed/failed/unobserved rules and commit/branch fallback.
    let decapod_0201_json = json!({
        "result": {
            "schema_version": "decapod.scorecard.v1",
            "overall_tier": "unobserved",
            "rules": [
                {
                    "rule_id": "verify.bronze.required_profile",
                    "title": "Required proof profile declared",
                    "status": "passed",
                    "evidence_digest": "sha256:aaa111"
                },
                {
                    "rule_id": "specs.bronze.canonical_living_specs_present",
                    "title": "Canonical living specs present",
                    "status": "passed",
                    "evidence_digest": "sha256:bbb222"
                },
                {
                    "rule_id": "verify.silver.flakiness_budget",
                    "title": "Flakiness budget",
                    "status": "unobserved"
                }
            ]
        }
    });
    let specs_fallback = json!({
        "result": {
            "snapshot": {
                "worktree": {
                    "head_commit": "e488f222c2acb0ce3f8a7a53473376a191cdd827",
                    "branch": "agent/v050"
                }
            }
        }
    });
    let live_sc = RepoScorecardV1::synthesize_from_inputs(
        "DecapodLabs/amnion",
        &RpcOpOutcome::Available(decapod_0201_json),
        &RpcOpOutcome::Available(specs_fallback),
        &RpcOpOutcome::capability_unavailable("observe.validation_plan", "unused"),
        None,
        "2026-12-24T23:55:00Z",
    );
    assert_eq!(live_sc.pass_dimension_count, 2);
    assert_eq!(live_sc.unobserved_dimension_count, 1);
    assert_eq!(live_sc.tier, ScorecardTier::Unscored);
    assert_eq!(
        live_sc.commit_sha,
        "e488f222c2acb0ce3f8a7a53473376a191cdd827"
    );
    assert_eq!(live_sc.branch, "agent/v050");
    assert_eq!(
        live_sc.dimensions[0].label,
        "Required proof profile declared"
    );
    assert_eq!(live_sc.dimensions[0].denominator_display(), "1/1");
    assert_eq!(
        live_sc.dimensions[0].evidence_digests,
        vec!["sha256:aaa111".to_string()]
    );
    assert_eq!(
        live_sc.dimensions[2].denominator_display(),
        "unobserved (0/0)"
    );
}

#[test]
fn warroom_and_scorecard_tui_render_monochrome_safe_and_narrow_30() {
    let state = Reducer::new().reduce(fixtures::demo_events());
    let inq = fixtures::demo_inquisition_projection();
    let mut app = App::new(state.projections());
    app.set_warroom(Some(demo_warroom_state(&inq)));
    app.set_repo_scorecard(Some(demo_repo_scorecard()));
    app.set_group_scorecard(Some(demo_group_scorecard()));
    app.monochrome = true;

    // Tab 9: War-Room
    app.handle_key(KeyEvent::new(KeyCode::Char('9'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, DetailTab::WarRoom);
    let backend = TestBackend::new(130, 50);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let wr_txt = buffer_text(&terminal);
    assert!(wr_txt.contains("[SEV1]"), "{wr_txt}");
    assert!(wr_txt.contains("Incident Timeline"), "{wr_txt}");
    assert!(wr_txt.contains("Deployment & Rollback Lineage"), "{wr_txt}");
    assert!(wr_txt.contains("[DEP:DRIFT]"), "{wr_txt}");
    assert!(wr_txt.contains("[DEP:LKG]"), "{wr_txt}");
    assert!(wr_txt.contains("ActionAdmissionDecision"), "{wr_txt}");

    // 'N' opens live postmortem note capture modal; 'B' in [MODE:GOV] opens rollback admission modal.
    app.handle_key(KeyEvent::new(KeyCode::Char('N'), KeyModifiers::NONE));
    assert!(matches!(
        app.input_mode,
        InputMode::CaptureWarRoomNote { .. }
    ));
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Char('B'), KeyModifiers::NONE));
    assert!(matches!(
        app.input_mode,
        InputMode::ConfirmRollbackAdmission { .. }
    ));
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

    // Tab 0: Maturity Scorecard
    app.handle_key(KeyEvent::new(KeyCode::Char('0'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, DetailTab::Scorecard);
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let sc_txt = buffer_text(&terminal);
    assert!(sc_txt.contains("[TIER:SILVER]"), "{sc_txt}");
    assert!(sc_txt.contains("unobserved (0/0)"), "{sc_txt}");
    assert!(
        sc_txt.contains("Multi-Repo Group Scorecard Rollup"),
        "{sc_txt}"
    );
    assert!(sc_txt.contains("[TIER:UNSCORED]"), "{sc_txt}");

    // Also verify IncidentWarRoomState::from_inquisition renders cleanly at narrow 40x12.
    app.set_warroom(Some(IncidentWarRoomState::from_inquisition(
        "repo:narrow",
        &inq,
    )));
    app.active_tab = DetailTab::WarRoom;
    let narrow_term_backend = TestBackend::new(40, 12);
    let mut narrow_term = Terminal::new(narrow_term_backend).unwrap();
    narrow_term.draw(|f| ui::draw(f, &app)).unwrap();
}
