use amnion::actions::{ActionReceipt, ActionRouter, ReceiptState};
use amnion::app::{App, DetailTab, UiPreferences};
use amnion::decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodSourceMode,
    synthesize_from_governance_json, synthesize_from_rpc_outputs,
};
use amnion::events::{
    PINCHER_HOST_SCHEMA_V1, SourceEvent, SourceFreshness, SourceType, now_iso8601,
    parse_iso8601_unix_seconds,
};
use amnion::fixtures::{self, FixtureScenario};
use amnion::pincher_adapter::{PincherSourceAdapter, PincherSourceConfig};
use amnion::projection::{Attention, AuthorityState, EvidenceState, IntentStatus, Reducer};
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn the_fixture_adapter_exercises_each_contract_state() {
    for scenario in fixtures::all_scenarios() {
        let projection = Reducer::new()
            .reduce(fixtures::events_for(scenario))
            .projections()
            .pop()
            .expect("fixture projection");
        assert!(!projection.intent_id.is_empty());
        assert!(!projection.events.is_empty(), "{scenario:?}");
    }
}

#[test]
fn authoritative_ready_requires_decappod_validation_and_proof() {
    let ready = Reducer::new()
        .reduce(fixtures::events_for(FixtureScenario::AuthoritativelyReady))
        .projections()
        .pop()
        .expect("ready projection");
    assert_eq!(ready.status, IntentStatus::ReadyForReview);
    assert_eq!(ready.authority, AuthorityState::Confirmed);
    assert!(ready.has_authoritative_ready_evidence());
}

#[test]
fn pincher_host_v1_jsonl_replay_cursor_dedup_and_stale_handling() {
    let dir = tempdir().expect("tempdir");
    let jsonl_path = dir.path().join("run-live.jsonl");
    let mut file = File::create(&jsonl_path).expect("create jsonl");

    let lines = [
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "v1-1",
            "event_type": "intent.created",
            "source_timestamp": "2026-12-05T09:00:00Z",
            "source_type": "pincher",
            "sequence": 1,
            "correlation_id": "c-1",
            "transport": "jsonl",
            "intent_id": "intent/live-1",
            "payload": {"title": "Connect Pincher runtime", "prompt": "Connect Pincher runtime"}
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "v1-2",
            "event_type": "run.started",
            "source_timestamp": "2026-12-05T09:00:01Z",
            "source_type": "pincher",
            "sequence": 2,
            "intent_id": "intent/live-1",
            "run_id": "run-live-1",
            "todo_id": "todo-live-1",
            "payload": {"branch": "agent/live", "commit_sha": "111aaa", "workspace": ".decapod/workspaces/live"}
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "v1-3",
            "event_type": "assistant.delta",
            "source_timestamp": "2026-12-05T09:00:02Z",
            "source_type": "pincher",
            "sequence": 3,
            "correlation_id": "turn-1",
            "intent_id": "intent/live-1",
            "payload": {"delta": "Implementing "}
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "v1-4",
            "event_type": "assistant.delta",
            "source_timestamp": "2026-12-05T09:00:03Z",
            "source_type": "pincher",
            "sequence": 4,
            "correlation_id": "turn-1",
            "intent_id": "intent/live-1",
            "payload": {"delta": "adapter."}
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "v1-5",
            "event_type": "tool.finished",
            "source_timestamp": "2026-12-05T09:00:04Z",
            "source_type": "pincher",
            "sequence": 5,
            "intent_id": "intent/live-1",
            "payload": {"tool": "edit_file", "modified_files": ["src/pincher_adapter.rs"]}
        }),
    ];

    for line in &lines {
        writeln!(file, "{line}").expect("write jsonl");
    }
    // Write a duplicate event and a malformed line to verify resilience.
    writeln!(file, "{}", lines[1]).expect("write dup");
    writeln!(file, "{{\"broken_json\":").expect("write malformed");
    file.flush().expect("flush");

    let cfg = PincherSourceConfig::for_repo(dir.path())
        .with_events_dir(dir.path())
        .with_stale_after_seconds(60);
    let mut adapter = PincherSourceAdapter::new(cfg);

    let now_fresh = parse_iso8601_unix_seconds("2026-12-05T09:00:10Z").unwrap() as u64;
    let batch1 = adapter.poll_at(now_fresh);
    assert_eq!(batch1.events.len(), 5);
    assert_eq!(batch1.freshness, SourceFreshness::Fresh);
    assert!(
        batch1
            .diagnostics
            .iter()
            .any(|d| d.contains("malformed JSONL"))
    );

    let mut reducer = Reducer::new();
    reducer.apply_batch(batch1.events);
    let proj = reducer
        .state()
        .projection("intent/live-1")
        .expect("projection");
    assert_eq!(proj.status, IntentStatus::Working);
    assert_eq!(proj.branch.as_deref(), Some("agent/live"));
    assert_eq!(proj.commit_sha.as_deref(), Some("111aaa"));
    assert!(
        proj.custody
            .touched_files
            .contains(&"src/pincher_adapter.rs".to_string())
    );
    assert_eq!(proj.conversation.len(), 2); // Human prompt + aggregated assistant streaming turn
    assert_eq!(proj.conversation[1].content, "Implementing adapter.");
    assert!(proj.conversation[1].streaming);

    // Append finalized assistant.message and verify incremental cursor catches only it.
    writeln!(
        file,
        "{}",
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "v1-6",
            "event_type": "assistant.message",
            "source_timestamp": "2026-12-05T09:00:12Z",
            "source_type": "pincher",
            "sequence": 6,
            "correlation_id": "turn-1",
            "intent_id": "intent/live-1",
            "payload": {"content": "Implementing adapter. Done."}
        })
    )
    .expect("append");
    file.flush().expect("flush");

    let batch2 = adapter.poll_at(now_fresh + 5);
    assert_eq!(batch2.events.len(), 1);
    reducer.apply_batch(batch2.events);
    let proj2 = reducer
        .state()
        .projection("intent/live-1")
        .expect("projection");
    assert_eq!(proj2.conversation.len(), 2);
    assert!(!proj2.conversation[1].streaming);
    assert_eq!(proj2.conversation[1].content, "Implementing adapter. Done.");

    // Poll after stale threshold -> explicit Stale freshness.
    let stale_poll = adapter.poll_at(now_fresh + 500);
    assert!(matches!(
        stale_poll.freshness,
        SourceFreshness::Stale { age_seconds } if age_seconds >= 400
    ));
}

#[test]
fn decapod_enrichment_handles_conflict_stale_unavailable_and_file_fallback() {
    // 1. Conflict: Pincher claims validation.passed on commit abc, Decapod reports validation.failed on commit abc.
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "p-1",
            "intent.created",
            "2026-12-05T10:00:00Z",
            SourceType::Pincher,
            "intent/conflict",
        )
        .with_todo("todo-c1")
        .with_payload(json!({"title": "Conflict test"})),
        SourceEvent::new(
            "p-2",
            "validation.passed",
            "2026-12-05T10:00:05Z",
            SourceType::Pincher,
            "intent/conflict",
        )
        .with_todo("todo-c1")
        .with_payload(json!({"validation_id": "val-1", "commit_sha": "abc"})),
    ]);

    let ws_failed = json!({
        "success": true,
        "receipt": {"timestamp": "2026-12-05T10:00:10Z"},
        "result": {
            "evolution": {
                "intent_lineage": {"intent_id": "intent:change_c1", "refined_intent": "Conflict test"},
                "validation_receipt": {
                    "present": true,
                    "integrity_valid": true,
                    "forged_or_tampered": false,
                    "stale_vs_head": false,
                    "pass_count": 0,
                    "fail_count": 1,
                    "receipt_id": "val-decapod-1"
                }
            },
            "snapshot": {"worktree": {"head_commit": "abc"}}
        }
    });
    let tl = json!({"success": true, "result": {"entries": [{"task_id": "todo-c1"}]}});
    let report = synthesize_from_rpc_outputs(
        Some(&ws_failed),
        Some(&tl),
        None,
        &reducer.state().projections(),
        "2026-12-05T10:00:10Z",
    );
    reducer.apply_batch(report.events);
    let reconciled = reducer
        .state()
        .projection("intent/conflict")
        .expect("reconciled");
    assert_eq!(reconciled.status, IntentStatus::Conflicting);
    assert_eq!(reconciled.attention, Attention::SourceConflict);
    assert_eq!(reconciled.authority, AuthorityState::Conflicting);

    // 2. Stale Decapod validation receipt must NOT emit validation.passed.
    let ws_stale = json!({
        "success": true,
        "receipt": {"timestamp": "2026-12-05T10:00:10Z"},
        "result": {
            "evolution": {
                "intent_lineage": {"intent_id": "intent:stale", "refined_intent": "Stale test"},
                "validation_receipt": {
                    "present": true,
                    "integrity_valid": true,
                    "forged_or_tampered": false,
                    "stale_vs_head": true,
                    "pass_count": 5,
                    "fail_count": 0
                }
            }
        }
    });
    let stale_report =
        synthesize_from_rpc_outputs(Some(&ws_stale), None, None, &[], "2026-12-05T10:00:10Z");
    assert!(matches!(
        stale_report.freshness,
        SourceFreshness::Stale { .. }
    ));
    let stale_state = Reducer::new().reduce(stale_report.events);
    let stale_proj = stale_state.projection("intent:stale").expect("stale");
    assert_ne!(stale_proj.custody.validation.state, EvidenceState::Passed);
    assert!(!stale_proj.has_authoritative_ready_evidence());

    // 3. Governance.json read-only fallback when CLI is unavailable.
    let dir = tempdir().expect("tempdir");
    let decapod_dir = dir.path().join(".decapod");
    fs::create_dir_all(&decapod_dir).expect("mkdir .decapod");
    let gov_doc = json!({
        "sections": {
            "plan": {"title": "Fallback task", "todo_ids": ["todo-fb"], "updated_at": "1796468762Z"},
            "trajectory": {"intent_id": "intent:fb", "task_id": "todo-fb", "run_id": "run-fb", "modified_files": ["src/lib.rs"]}
        }
    });
    fs::write(
        decapod_dir.join("governance.json"),
        serde_json::to_string(&gov_doc).unwrap(),
    )
    .expect("write governance.json");

    let adapter = DecapodEnrichmentAdapter::new(
        DecapodEnrichmentConfig::for_repo(dir.path())
            .with_decapod_bin(dir.path().join("missing-decapod")),
    );
    let fb_report = adapter.enrich(&[]);
    assert_eq!(
        fb_report.source_mode,
        DecapodSourceMode::GovernanceFileFallback
    );
    let fb_state = Reducer::new().reduce(fb_report.events);
    let fb_proj = fb_state.projection("intent:fb").expect("fallback proj");
    assert!(!fb_proj.has_authoritative_ready_evidence());
    assert!(
        fb_proj
            .custody
            .touched_files
            .contains(&"src/lib.rs".to_string())
    );

    // Direct call to pure fallback helper without sqlite db emits diagnostic.
    let pure_fb = synthesize_from_governance_json(&gov_doc, false, &[], "2026-12-05T10:00:00Z");
    assert!(pure_fb.diagnostics.iter().any(|d| d.contains("decapod.db")));
}

#[test]
fn prohibited_optimistic_transitions_cannot_flip_approval_or_ready() {
    struct MockRouter;
    impl ActionRouter for MockRouter {
        fn submit_intent(&self, _repo: &Path, _prompt: &str) -> ActionReceipt {
            ActionReceipt {
                request_id: "r1".into(),
                action_kind: "submit_intent".into(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "ok".into(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
            ActionReceipt {
                request_id: "r3".into(),
                action_kind: "send_message".into(),
                intent_id: None,
                run_id: Some(run_id.into()),
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "routed".into(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn cancel_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
            ActionReceipt {
                request_id: "r4".into(),
                action_kind: "cancel_run".into(),
                intent_id: None,
                run_id: Some(run_id.into()),
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "routed".into(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn resume_run(&self, _repo: &Path, run_id: &str, _message: Option<&str>) -> ActionReceipt {
            ActionReceipt {
                request_id: "r5".into(),
                action_kind: "resume_run".into(),
                intent_id: None,
                run_id: Some(run_id.into()),
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "routed".into(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
    }

    // 1. Human switches to GovernedChange and pauses via UI -> receipt acknowledged, projection MUST remain AutonomousRepair!
    let state = Reducer::new().reduce(fixtures::events_for(FixtureScenario::AutonomousRepair));
    let mut app = App::new(state.projections());
    let router = MockRouter;
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
        &router,
        Path::new("."),
    );
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
        &router,
        Path::new("."),
    );
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &router,
        Path::new("."),
    );
    let proj = app.selected_projection().expect("proj");
    assert_eq!(proj.status, IntentStatus::AutonomousRepair);
    assert_eq!(proj.attention, Attention::None);
    assert_eq!(app.action_receipts.len(), 1);
    assert!(!app.action_receipts[0].authoritative);

    // 2. Pincher local validation.passed + proof.verified + run.ready MUST NOT produce ReadyForReview!
    let pincher_only = vec![
        SourceEvent::new(
            "po-1",
            "validation.passed",
            "2026-12-05T11:00:00Z",
            SourceType::Pincher,
            "intent/pincher-only",
        ),
        SourceEvent::new(
            "po-2",
            "proof.verified",
            "2026-12-05T11:00:01Z",
            SourceType::Pincher,
            "intent/pincher-only",
        ),
        SourceEvent::new(
            "po-3",
            "run.ready",
            "2026-12-05T11:00:02Z",
            SourceType::Pincher,
            "intent/pincher-only",
        ),
    ];
    let po_state = Reducer::new().reduce(pincher_only);
    let po_proj = po_state
        .projection("intent/pincher-only")
        .expect("pincher-only");
    assert_eq!(po_proj.status, IntentStatus::WaitingForEvidence);
    assert_eq!(po_proj.attention, Attention::EvidenceRequired);
    assert!(!po_proj.has_authoritative_ready_evidence());
}

#[test]
fn narrow_width_and_monochrome_render_all_required_states_with_text_cues() {
    let required_scenarios = [
        FixtureScenario::ActiveHealthy,
        FixtureScenario::AutonomousRepair,
        FixtureScenario::AuthoritativePendingProof,
        FixtureScenario::DeniedOrInvalidOperation,
        FixtureScenario::ExternalBlocker,
        FixtureScenario::VerifiedDelivery,
        FixtureScenario::Blocked,
        FixtureScenario::Failed,
        FixtureScenario::Stale,
        FixtureScenario::Unavailable,
        FixtureScenario::ConflictingEvidence,
        FixtureScenario::Interrupted,
        FixtureScenario::AuthoritativelyReady,
    ];

    for scenario in required_scenarios {
        let state = Reducer::new().reduce(fixtures::events_for(scenario));
        let proj = &state.projections()[0];
        for (width, height) in [(40, 12), (60, 20)] {
            let mut app = App::new(state.projections());
            app.set_monochrome(true);
            for tab in DetailTab::all() {
                app.active_tab = tab;
                let backend = TestBackend::new(width, height);
                let mut terminal = Terminal::new(backend).expect("terminal");
                terminal.draw(|frame| ui::draw(frame, &app)).expect("draw");

                if tab == DetailTab::Summary {
                    let buffer = terminal.backend().buffer();
                    let rendered: String =
                        buffer.content().iter().map(|cell| cell.symbol()).collect();
                    // Verify non-color textual badge is rendered in monochrome mode.
                    assert!(
                        rendered.contains(proj.status.text_badge()),
                        "scenario={scenario:?} ({width}x{height}) missing badge {}",
                        proj.status.text_badge()
                    );
                }
            }
        }
    }
}

#[test]
fn restart_and_recovery_replay_is_deterministic_and_preserves_ui_selection() {
    let dir = tempdir().expect("tempdir");
    let jsonl_path = dir.path().join("run-restart.jsonl");
    let prefs_path = dir.path().join("ui-state.json");

    let events = vec![
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "rs-1",
            "event_type": "intent.created",
            "source_timestamp": "2026-12-05T12:00:00Z",
            "source_type": "pincher",
            "sequence": 1,
            "intent_id": "intent/a",
            "payload": {"title": "First"}
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "rs-2",
            "event_type": "intent.created",
            "source_timestamp": "2026-12-05T12:00:01Z",
            "source_type": "pincher",
            "sequence": 2,
            "intent_id": "intent/b",
            "payload": {"title": "Second"}
        }),
        json!({
            "schema_version": PINCHER_HOST_SCHEMA_V1,
            "event_id": "rs-3",
            "event_type": "run.interrupted",
            "source_timestamp": "2026-12-05T12:00:02Z",
            "source_type": "pincher",
            "sequence": 3,
            "intent_id": "intent/b",
            "run_id": "run-b",
            "payload": {"reason": "network drop"}
        }),
    ];
    let mut f = File::create(&jsonl_path).expect("create");
    for ev in &events {
        writeln!(f, "{ev}").expect("write");
    }
    f.flush().expect("flush");

    // Session 1: poll, reduce, select intent/b on Validation tab, save UI prefs.
    let mut adapter1 = PincherSourceAdapter::new(
        PincherSourceConfig::for_repo(dir.path()).with_events_dir(dir.path()),
    );
    let run1_state = Reducer::new().reduce(adapter1.poll().events);
    let mut app1 = App::new(run1_state.projections());
    app1.next_intent();
    app1.active_tab = DetailTab::Validation;
    assert_eq!(app1.selected_projection().unwrap().intent_id, "intent/b");
    app1.to_preferences()
        .save_to(&prefs_path)
        .expect("save prefs");

    // Session 2 (restart): fresh adapter replays JSONL deterministically and restores UI prefs.
    let mut adapter2 = PincherSourceAdapter::new(
        PincherSourceConfig::for_repo(dir.path()).with_events_dir(dir.path()),
    );
    let run2_state = Reducer::new().reduce(adapter2.poll().events);
    assert_eq!(run1_state.projections(), run2_state.projections());

    let mut app2 = App::new(run2_state.projections());
    let prefs = UiPreferences::load_from(&prefs_path).expect("load prefs");
    app2.apply_preferences(&prefs);
    assert_eq!(app2.selected_projection().unwrap().intent_id, "intent/b");
    assert_eq!(app2.active_tab, DetailTab::Validation);
}

#[cfg(unix)]
#[test]
fn pincher_cli_adapter_and_action_router_work_end_to_end() {
    use amnion::actions::PincherActionRouter;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("tempdir");
    let mock_bin = dir.path().join("mock-pincher");
    let script = r#"#!/bin/sh
cmd="$1"
shift
case "$cmd" in
  runs)
    printf '{"runs":[{"run_id":"run-cli-1"}]}'
    ;;
  events)
    printf '{"events":[{"schema_version":"pincher.host.v1","event_id":"cli-1","event_type":"intent.created","source_timestamp":"2026-12-05T12:00:00Z","source_type":"pincher","freshness":"fresh","sequence":1,"intent_id":"intent/cli","run_id":"run-cli-1","inference_binding":{"provider":"nvidia","model":"mistralai/mistral-large-4-1t-a52b","egress_scope":"hosted","config_revision":"cfg_1"},"payload":{"title":"CLI Run"}}]}'
    ;;
  run)
    printf '{"request_id":"req-cli-submit","intent_id":"intent/new","message":"accepted by pincher"}'
    ;;
  pause)
    printf '{"request_id":"req-cli-pause","message":"pause recorded"}'
    ;;
  resume)
    for arg in "$@"; do
      if [ "$arg" = "--json" ]; then
        printf 'error: unexpected argument --json found' >&2
        exit 2
      fi
    done
    printf '{"request_id":"req-cli-resume","message":"resume recorded"}'
    ;;
  cancel)
    for arg in "$@"; do
      if [ "$arg" = "--json" ]; then
        printf 'error: unexpected argument --json found' >&2
        exit 2
      fi
    done
    printf 'not allowed' >&2
    exit 1
    ;;
  *)
    exit 2
    ;;
esac
"#;
    fs::write(&mock_bin, script).expect("write script");
    let mut perms = fs::metadata(&mock_bin).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_bin, perms).expect("chmod");

    let mut adapter = PincherSourceAdapter::new(
        PincherSourceConfig::for_repo(dir.path()).with_pincher_bin(&mock_bin),
    );
    let now_ts = parse_iso8601_unix_seconds("2026-12-05T12:00:10Z").unwrap() as u64;
    let poll = adapter.poll_at(now_ts);
    assert_eq!(poll.events.len(), 1);
    assert_eq!(poll.events[0].intent_id.as_deref(), Some("intent/cli"));
    assert_eq!(poll.freshness, SourceFreshness::Fresh);

    // Top-level pincher.host.v1 inference_binding flows into projection.model_binding.
    let reduced = Reducer::new().reduce(poll.events.clone());
    let cli_proj = reduced
        .projections()
        .into_iter()
        .find(|p| p.intent_id == "intent/cli")
        .expect("cli projection");
    assert_eq!(cli_proj.model_binding.provider.as_deref(), Some("nvidia"));
    assert_eq!(
        cli_proj.model_binding.model.as_deref(),
        Some("mistralai/mistral-large-4-1t-a52b")
    );

    // Second poll respects sequence cursor and returns no duplicate events.
    let poll2 = adapter.poll_at(now_ts + 5);
    assert!(poll2.events.is_empty());

    let router = PincherActionRouter::new(Some(mock_bin), None, None);
    let submit_receipt = router.submit_intent(dir.path(), "Build feature");
    assert_eq!(submit_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(submit_receipt.request_id, "req-cli-submit");
    assert!(!submit_receipt.authoritative);

    let pause_receipt = router.pause_run(dir.path(), "run-cli-1");
    assert_eq!(pause_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(pause_receipt.request_id, "req-cli-pause");
    assert!(!pause_receipt.authoritative);

    let resume_receipt = router.resume_run(dir.path(), "run-cli-1", Some("continue"));
    assert_eq!(resume_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(resume_receipt.request_id, "req-cli-resume");
    assert!(!resume_receipt.authoritative);

    let cancel_receipt = router.cancel_run(dir.path(), "run-cli-1");
    assert_eq!(cancel_receipt.state, ReceiptState::Rejected);
    assert!(cancel_receipt.message.contains("not allowed"));
}

#[test]
fn decapod_enrichment_promotes_pr_ready_only_with_exact_verified_publication_ready_receipt() {
    // 1. Receipt without publication_ready stays ReadyForReview (pr_ready == false).
    let ws_not_pub = json!({
        "success": true,
        "receipt": {"timestamp": "2026-12-06T05:00:00Z"},
        "result": {
            "evolution": {
                "intent_lineage": {"intent_id": "intent/enrich-pr"},
                "validation_receipt": {
                    "present": true,
                    "integrity_valid": true,
                    "verified": true,
                    "forged_or_tampered": false,
                    "stale_vs_head": false,
                    "publication_ready": false,
                    "pass_count": 5,
                    "fail_count": 0,
                    "receipt_id": "vr-no-pub",
                    "candidate_sha": "abc999"
                }
            },
            "snapshot": {"worktree": {"head_commit": "abc999"}}
        }
    });
    let st_pass = json!({
        "success": true,
        "receipt": {"timestamp": "2026-12-06T05:00:00Z"},
        "result": {
            "resolution": {
                "custody": {"intent_id": "intent/enrich-pr"},
                "proof": {"proof_states": [{"name": "pr-readiness", "status": "verified_current"}]}
            }
        }
    });
    let r1 = synthesize_from_rpc_outputs(
        Some(&ws_not_pub),
        None,
        Some(&st_pass),
        &[],
        "2026-12-06T05:00:00Z",
    );
    let s1 = Reducer::new().reduce(r1.events);
    let p1 = s1.projection("intent/enrich-pr").unwrap();
    assert!(!p1.is_pr_ready());

    // 2. Receipt with verified == true && publication_ready == true && matching candidate_sha promotes pr_ready!
    let ws_pub = json!({
        "success": true,
        "receipt": {"timestamp": "2026-12-06T05:01:00Z"},
        "result": {
            "evolution": {
                "intent_lineage": {"intent_id": "intent/enrich-pr-ok"},
                "validation_receipt": {
                    "present": true,
                    "integrity_valid": true,
                    "verified": true,
                    "forged_or_tampered": false,
                    "stale_vs_head": false,
                    "publication_ready": true,
                    "pass_count": 5,
                    "fail_count": 0,
                    "receipt_id": "vr-pub-ok",
                    "candidate_sha": "abc999"
                }
            },
            "snapshot": {"worktree": {"head_commit": "abc999"}}
        }
    });
    let r2 = synthesize_from_rpc_outputs(Some(&ws_pub), None, None, &[], "2026-12-06T05:01:00Z");
    let s2 = Reducer::new().reduce(r2.events);
    let p2 = s2.projection("intent/enrich-pr-ok").unwrap();
    assert!(p2.is_verified_delivery());
    assert!(p2.is_pr_ready());
    assert_eq!(p2.status, IntentStatus::VerifiedDelivery);
}
