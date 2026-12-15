use amnion::actions::ReadOnlyActionRouter;
use amnion::app::{App, DetailTab, InputMode};
use amnion::decapod_todo::{
    DecapodBackendPosture, DecapodTodoDraft, DecapodTodoError, POSTMORTEM_BUNDLE_SCHEMA_V1,
    PostmortemBundleV1, PostmortemHardeningPlan, SdlcEvidenceSelection, author_decapod_todo,
    build_todo_add_args,
};
use amnion::events::{
    RevisionAnchor, SelectionContext, SelectionContextError, SelectionEntityKind,
    SelectionProvenance, SourceType, contains_sensitive_material, is_canonical_sdlc_ref,
};
use amnion::fixtures;
use amnion::projection::Reducer;
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::Value;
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

fn write_config(repo: &Path, backend: &str) {
    let decapod_dir = repo.join(".decapod");
    fs::create_dir_all(&decapod_dir).expect("mkdir .decapod");
    fs::write(
        decapod_dir.join("config.toml"),
        format!("schema_version = \"1.0.0\"\n\n[repo]\nbackend = \"{backend}\"\n"),
    )
    .expect("write config.toml");
}

#[test]
fn selection_entity_kind_supports_all_six_sdlc_kinds_with_canonical_refs_and_no_authority() {
    let kinds = [
        (SelectionEntityKind::CiRun, "ci_run", "sdlc:ci/run-9042"),
        (
            SelectionEntityKind::IacStack,
            "iac_stack",
            "sdlc:iac/prod-api",
        ),
        (
            SelectionEntityKind::RuntimeService,
            "runtime_service",
            "xrepo:runtime/checkout-svc",
        ),
        (
            SelectionEntityKind::TelemetrySignal,
            "telemetry_signal",
            "sdlc:telemetry/p99-spike",
        ),
        (
            SelectionEntityKind::SupplyChainFinding,
            "supply_chain_finding",
            "xrepo:supply-chain/cve-2026-0001",
        ),
        (
            SelectionEntityKind::ComplianceGap,
            "compliance_gap",
            "xrepo:compliance/soc2.v1/CC7.2",
        ),
    ];

    let anchor = RevisionAnchor::new("0123456789abcdef0123456789abcdef01234567")
        .with_branch("agent/h1/hardening")
        .with_tag("v0.3.2");
    let prov = SelectionProvenance {
        source: SourceType::Decapod,
        transport: Some("decapod/inquisition".to_string()),
        observed_at: "2026-12-15T19:00:00Z".to_string(),
        authoritative: false,
    };

    for (kind, label, canonical_ref) in kinds {
        assert_eq!(kind.label(), label);
        assert!(kind.is_sdlc_or_compliance());
        assert!(is_canonical_sdlc_ref(canonical_ref));
        assert_eq!(
            SelectionEntityKind::parse_sdlc_kind(label),
            Some(kind.clone())
        );

        let ctx = SelectionContext::for_sdlc_signal(
            "repo:DecapodLabs/amnion",
            kind,
            canonical_ref,
            "Signal bearing Bearer supersecret123",
            &anchor,
            prov.clone(),
        )
        .expect("valid SDLC selection context");
        assert!(!ctx.scope.grants_authority);
        assert!(!ctx.scope.include_raw_source);
        assert_eq!(
            ctx.accepted_rev.as_deref(),
            Some(anchor.commit_sha.as_str())
        );
        assert_eq!(ctx.workspace_branch.as_deref(), Some("agent/h1/hardening"));
        assert!(ctx.source_refs.contains(&canonical_ref.to_string()));
        assert!(ctx.source_refs.contains(&"tag:v0.3.2".to_string()));
        assert!(!contains_sensitive_material(&ctx.label));
    }

    // Reject non-canonical ref and non-SDLC entity kind.
    assert!(matches!(
        SelectionContext::for_sdlc_signal(
            "repo:local",
            SelectionEntityKind::CiRun,
            "http://not-canonical",
            "Bad ref",
            &anchor,
            prov.clone(),
        ),
        Err(SelectionContextError::MissingField(_))
    ));
    assert!(matches!(
        SelectionContext::for_sdlc_signal(
            "repo:local",
            SelectionEntityKind::Intent,
            "sdlc:ci/run-1",
            "Wrong kind",
            &anchor,
            prov,
        ),
        Err(SelectionContextError::MissingField(_))
    ));
}

#[test]
fn decapod_todo_draft_from_sdlc_selection_redacts_secrets_dedupes_and_fails_closed_on_remote() {
    let anchor = RevisionAnchor::new("abcdef1234567890")
        .with_branch("agent/fix/ci")
        .with_tag("v0.3.2");
    let selection = SdlcEvidenceSelection::new(
        SelectionEntityKind::SupplyChainFinding,
        "xrepo:supply-chain/cve-2026-1234",
        anchor.clone(),
        "Patch CVE with token ghp_secret1234567890abcdef",
        "Scanner log: Authorization: Bearer topsecret999\n-----BEGIN PRIVATE KEY-----\nABCD\n-----END PRIVATE KEY-----\nUpgrade crate >= 1.2.3",
    )
    .with_artifact_or_check_id("sbom-check-42")
    .with_failure_signature("sig:cve-2026-1234:crate-x")
    .with_scope("Cargo.lock")
    .with_extra_tags(vec!["cve".to_string()]);

    let draft1 = DecapodTodoDraft::from_sdlc_selection(&selection).expect("valid SDLC draft");
    let draft2 = DecapodTodoDraft::from_sdlc_selection(&selection).expect("deterministic repeat");
    assert_eq!(draft1.operation_id, draft2.operation_id);
    assert!(
        draft1
            .operation_id
            .as_deref()
            .is_some_and(|op| op.starts_with("sdlc_"))
    );
    assert_eq!(
        draft1.reference.as_deref(),
        Some("xrepo:supply-chain/cve-2026-1234")
    );
    assert_eq!(draft1.scope.as_deref(), Some("Cargo.lock"));
    assert_eq!(draft1.priority.as_deref(), Some("high"));
    assert!(
        draft1
            .tags
            .as_deref()
            .unwrap_or("")
            .contains("supply_chain_finding")
    );
    assert!(!contains_sensitive_material(&draft1.title));
    let desc = draft1.description.as_deref().expect("description");
    assert!(!contains_sensitive_material(desc));
    assert!(!desc.contains("topsecret999"));
    assert!(!desc.contains("ghp_secret1234567890abcdef"));
    assert!(desc.contains("grants_authority=false"));
    assert!(desc.contains("sig:cve-2026-1234:crate-x"));
    assert!(desc.contains("sbom-check-42"));

    // Distinct commit SHA produces a distinct operation_id.
    let mut shifted = selection.clone();
    shifted.anchor = RevisionAnchor::new("9999999999999999").with_branch("agent/fix/ci");
    let draft_shifted = DecapodTodoDraft::from_sdlc_selection(&shifted).expect("shifted draft");
    assert_ne!(draft1.operation_id, draft_shifted.operation_id);

    // Reject grants_authority = true fail-closed.
    let mut escalated = selection.clone();
    escalated.grants_authority = true;
    assert!(matches!(
        DecapodTodoDraft::from_sdlc_selection(&escalated),
        Err(DecapodTodoError::Validation(_))
    ));

    // Verify safe argv construction passes --ref and --operation-id before `--`.
    let args = build_todo_add_args(&draft1).expect("argv");
    assert!(
        args.windows(2)
            .any(|w| w == ["--ref", "xrepo:supply-chain/cve-2026-1234"])
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--operation-id" && w[1] == draft1.operation_id.as_deref().unwrap())
    );

    // Fail-closed remote backend preserves deterministic operation_id without SQLite fallback.
    let dir = tempdir().expect("tempdir");
    let repo = dir.path().join("remote-repo");
    fs::create_dir_all(&repo).expect("mkdir");
    write_config(&repo, "remote");
    let fake_remote_fail = write_executable(
        dir.path(),
        "fake-decapod-remote-fail",
        r#"#!/bin/sh
echo '{"status":"error","code":"REMOTE_OFFLINE","message":"remote backend unreachable"}' >&2
exit 1
"#,
    );
    let err = author_decapod_todo(&repo, &draft1, Some(&fake_remote_fail))
        .expect_err("remote failure must fail closed");
    assert!(matches!(err, DecapodTodoError::RemoteBackendFailed { .. }));
    assert_eq!(err.operation_id(), draft1.operation_id.as_deref());
    assert!(!repo.join(".decapod/data/decapod.db").exists());
}

#[test]
fn postmortem_v1_generates_closed_loop_todo_regression_claim_living_spec_and_knowledge_drafts() {
    let bundle = PostmortemBundleV1 {
        schema_version: POSTMORTEM_BUNDLE_SCHEMA_V1.to_string(),
        postmortem_id: "pm-2026-07-21-lock".to_string(),
        incident_ref: "sdlc:incident/inc-404".to_string(),
        title: "Checkout table lock outage".to_string(),
        root_cause_summary:
            "Unchecked DROP COLUMN acquired ACCESS EXCLUSIVE lock; leaked token sk-ant-secret999999 in crash log"
                .to_string(),
        failure_signature: "sig:ddl-exclusive-lock:checkout".to_string(),
        anchor: RevisionAnchor::new("abcdef1234567890")
            .with_branch("main")
            .with_tag("v0.3.1"),
        affected_paths: vec![
            "migrations/20260721_drop_legacy_col.sql".to_string(),
            "src/projection.rs".to_string(),
        ],
        affected_specs: vec![
            ".decapod/managed/specs/ARCHITECTURE.md".to_string(),
            ".decapod/managed/specs/INTERFACES.md".to_string(),
        ],
        regression_counterexample: Some("Replaying DDL without expand-contract fails gate".into()),
        artifact_ids: vec!["sdlc:ci/run-9042".to_string()],
        priority: None,
        accepted: true,
        recurring_count: 2,
    };

    let todo = DecapodTodoDraft::from_postmortem(&bundle).expect("postmortem todo");
    assert_eq!(todo.priority.as_deref(), Some("critical")); // recurring_count >= 2
    assert_eq!(todo.reference.as_deref(), Some("sdlc:incident/inc-404"));
    assert!(
        todo.operation_id
            .as_deref()
            .is_some_and(|op| op.starts_with("pm_"))
    );
    assert!(
        todo.tags
            .as_deref()
            .unwrap_or("")
            .contains("recurring-failure")
    );
    assert!(
        !todo
            .description
            .as_deref()
            .unwrap()
            .contains("sk-ant-secret999999")
    );
    assert!(!contains_sensitive_material(
        todo.description.as_deref().unwrap()
    ));

    let plan = PostmortemHardeningPlan::from_bundle(&bundle).expect("hardening plan");
    assert_eq!(plan.remediation_todo, todo);
    assert!(!plan.regression_claim_draft.grants_readiness);
    assert_eq!(
        plan.regression_claim_draft.failure_signature,
        "sig:ddl-exclusive-lock:checkout"
    );
    assert_eq!(plan.living_spec_proposals.len(), 2);
    assert!(!plan.knowledge_artifact_draft.grants_readiness);
    assert_eq!(
        plan.knowledge_artifact_draft.remediation_operation_id,
        todo.operation_id.unwrap()
    );
    assert_eq!(plan.knowledge_artifact_draft.recurring_count, 2);

    // Reject unaccepted postmortem bundle fail-closed.
    let mut unaccepted = bundle.clone();
    unaccepted.accepted = false;
    assert!(matches!(
        DecapodTodoDraft::from_postmortem(&unaccepted),
        Err(DecapodTodoError::Validation(_))
    ));

    // Reject wrong schema version fail-closed.
    let mut bad_schema = bundle;
    bad_schema.schema_version = "decapod.postmortem.v0".to_string();
    assert!(matches!(
        DecapodTodoDraft::from_postmortem(&bad_schema),
        Err(DecapodTodoError::Validation(_))
    ));
}

#[test]
fn tui_inquisition_one_key_sdlc_todo_authoring_and_cli_from_sdlc_and_postmortem() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir");
    write_config(&repo, "local");

    let args_log = dir.path().join("todo_args.txt");
    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod",
        &format!(
            r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
echo '{{"cmd":"todo.add","id":"bugs_01m9sdlc0001","status":"ok","root":".decapod/data"}}'
"#,
            log = args_log.display(),
        ),
    );

    let state = Reducer::new().reduce(fixtures::demo_events());
    let mut app = App::new(state.projections());
    app.set_decapod_config(DecapodBackendPosture::Local, Some(fake_decapod.clone()));
    app.set_monochrome(true);

    // Switch to Inquisition Lens tab ('7'), navigate to second signal ('j'), press 't' to open one-key modal.
    let router = ReadOnlyActionRouter::fixture();
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('7'), KeyModifiers::NONE),
        &router,
        &repo,
    );
    assert_eq!(app.active_tab, DetailTab::Inquisition);
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
        &router,
        &repo,
    );
    assert_eq!(app.inquisition_signal_selected, 1);

    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
        &router,
        &repo,
    );
    assert!(matches!(app.input_mode, InputMode::ConfirmSdlcTodo { .. }));

    // Render ConfirmSdlcTodo modal cleanly in monochrome.
    let backend = TestBackend::new(84, 24);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| ui::draw(frame, &app)).expect("draw");

    // One Enter confirms and persists via Decapod CLI with canonical --ref and deterministic --operation-id.
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &router,
        &repo,
    );
    assert_eq!(app.input_mode, InputMode::Normal);
    assert_eq!(
        app.last_authored_todo.as_ref().map(|t| t.id.as_str()),
        Some("bugs_01m9sdlc0001")
    );
    let logged = fs::read_to_string(&args_log).expect("read args log");
    assert!(logged.contains("--ref xrepo:compliance/soc2.v1/CC7.2"));
    assert!(logged.contains("--operation-id sdlc_"));

    // CLI `amnion todo from-sdlc --dry-run --json` & `amnion todo from-postmortem --dry-run --json`.
    let amnion_bin = env!("CARGO_BIN_EXE_amnion");
    let sdlc_out = Command::new(amnion_bin)
        .args([
            "--json",
            "todo",
            "from-sdlc",
            "--kind",
            "ci_run",
            "--ref",
            "sdlc:ci/run-42",
            "--commit-sha",
            "abcdef123456",
            "--branch",
            "main",
            "--title",
            "Fix failing CI check",
            "--summary",
            "Failed with exit code 1",
            "--dry-run",
        ])
        .output()
        .expect("run todo from-sdlc");
    assert!(
        sdlc_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sdlc_out.stderr)
    );
    let sdlc_json: Value = serde_json::from_slice(&sdlc_out.stdout).expect("sdlc json");
    assert_eq!(sdlc_json["grants_authority"], false);
    assert_eq!(sdlc_json["draft"]["reference"], "sdlc:ci/run-42");

    let pm_file = dir.path().join("postmortem.json");
    let pm_bundle = PostmortemBundleV1 {
        schema_version: POSTMORTEM_BUNDLE_SCHEMA_V1.to_string(),
        postmortem_id: "pm-cli-1".to_string(),
        incident_ref: "sdlc:incident/cli-1".to_string(),
        title: "Queue stall recovery".to_string(),
        root_cause_summary: "Unbounded retry loop starved worker pool".to_string(),
        failure_signature: "sig:retry-starvation".to_string(),
        anchor: RevisionAnchor::new("abcdef123456").with_branch("main"),
        affected_paths: vec!["src/app.rs".to_string()],
        affected_specs: vec![".decapod/managed/specs/ARCHITECTURE.md".to_string()],
        regression_counterexample: None,
        artifact_ids: vec![],
        priority: Some("high".to_string()),
        accepted: true,
        recurring_count: 1,
    };
    fs::write(&pm_file, serde_json::to_string_pretty(&pm_bundle).unwrap()).expect("write pm");

    let pm_out = Command::new(amnion_bin)
        .args([
            "--json",
            "todo",
            "from-postmortem",
            "--file",
            &pm_file.to_string_lossy(),
            "--dry-run",
        ])
        .output()
        .expect("run todo from-postmortem");
    assert!(
        pm_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pm_out.stderr)
    );
    let pm_json: Value = serde_json::from_slice(&pm_out.stdout).expect("pm json");
    assert_eq!(pm_json["dry_run"], true);
    assert_eq!(
        pm_json["plan"]["regression_claim_draft"]["grants_readiness"],
        false
    );
    assert_eq!(
        pm_json["plan"]["living_spec_proposals"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
