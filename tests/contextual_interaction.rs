use amnion::actions::{
    ActionAckStatus, ActionExecutor, ActionOperation, ActionReceipt, ActionReceiptAck,
    ActionRouter, ContextualRequest, DecisionAction, GuardedActionRouter, PendingAckLifecycle,
    PendingActionRequest, PincherActionRouter, ReceiptAckOutcome, ReceiptAckRejection,
    ReceiptState,
};
use amnion::app::{App, DetailTab, InputMode};
use amnion::decapod_enrichment::synthesize_from_rpc_outputs;
use amnion::events::{
    PINCHER_HOST_SCHEMA_V1, ProviderErrorDisposition, RequestMode, SELECTION_CONTEXT_SCHEMA_V1,
    SelectionContext, SelectionContextError, SelectionEntityKind, SelectionProvenance,
    SelectionRevalidation, SelectionScope, SourceEvent, SourceFreshness, SourceType, now_iso8601,
};
use amnion::pincher_adapter::{PincherClient, PincherClientError, ProviderUpdateRequest};
use amnion::projection::{
    Attention, AttentionCategory, AttentionInbox, AttentionKind, AttentionNotificationPolicy,
    AuthoritativeProofState, DecisionState, IntentStatus, Reducer, RunProjection,
};
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingRouter {
    mutations: AtomicUsize,
    reads: AtomicUsize,
}

impl CountingRouter {
    fn new() -> Self {
        Self {
            mutations: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        }
    }
}

impl ActionRouter for CountingRouter {
    fn submit_intent(&self, _repo: &Path, _prompt: &str) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        ActionReceipt {
            request_id: "req-mut-1".to_string(),
            action_kind: "submit_intent".to_string(),
            intent_id: None,
            run_id: None,
            session_id: None,
            work_unit_id: None,
            decision_id: None,
            state: ReceiptState::Acknowledged,
            message: "submitted".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }

    fn decide(
        &self,
        _repo: &Path,
        run_id: &str,
        decision_id: &str,
        action: DecisionAction,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        ActionReceipt {
            request_id: "req-mut-2".to_string(),
            action_kind: format!("decide.{}", action.as_str()),
            intent_id: None,
            run_id: Some(run_id.to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: Some(decision_id.to_string()),
            state: ReceiptState::Acknowledged,
            message: "decided".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }

    fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        ActionReceipt {
            request_id: "req-mut-3".to_string(),
            action_kind: "send_message".to_string(),
            intent_id: None,
            run_id: Some(run_id.to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: None,
            state: ReceiptState::Acknowledged,
            message: "messaged".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }

    fn cancel_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        ActionReceipt {
            request_id: "req-mut-4".to_string(),
            action_kind: "cancel_run".to_string(),
            intent_id: None,
            run_id: Some(run_id.to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: None,
            state: ReceiptState::Acknowledged,
            message: "cancelled".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }

    fn resume_run(&self, _repo: &Path, run_id: &str, _message: Option<&str>) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        ActionReceipt {
            request_id: "req-mut-5".to_string(),
            action_kind: "resume_run".to_string(),
            intent_id: None,
            run_id: Some(run_id.to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: None,
            state: ReceiptState::Acknowledged,
            message: "resumed".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }

    fn submit_contextual_request(
        &self,
        _repo: &Path,
        request: &ContextualRequest,
    ) -> ActionReceipt {
        if let Err(err) = request.validate() {
            return ActionReceipt {
                request_id: "req-ctx-rej".to_string(),
                action_kind: format!("contextual.{}", request.mode.as_str()),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Rejected,
                message: err,
                timestamp: now_iso8601(),
                authoritative: false,
            };
        }
        match request.mode {
            RequestMode::ReadOnly => {
                self.reads.fetch_add(1, Ordering::SeqCst);
            }
            RequestMode::GovernedChange => {
                self.mutations.fetch_add(1, Ordering::SeqCst);
            }
        }
        ActionReceipt {
            request_id: "req-ctx-ok".to_string(),
            action_kind: format!("contextual.{}", request.mode.as_str()),
            intent_id: None,
            run_id: None,
            session_id: None,
            work_unit_id: None,
            decision_id: None,
            state: ReceiptState::Acknowledged,
            message: format!("routed {}", request.mode.as_str()),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
}

fn make_canonical_ack(
    receipt_id: &str,
    pending: &PendingActionRequest,
    status: ActionAckStatus,
) -> ActionReceiptAck {
    ActionReceiptAck {
        receipt_id: receipt_id.to_string(),
        receipt_sha256: String::new(),
        actor: pending.actor.clone(),
        repo_id: pending.repo_id.clone(),
        subject_rev: pending.subject_rev.clone(),
        operation: pending.operation,
        scope: pending.scope.clone(),
        custody_id: pending.custody_id.clone(),
        request_id: pending.request_id.clone(),
        freshness: SourceFreshness::Fresh,
        status,
        decision_id: pending.decision_id.clone(),
        run_id: pending.run_id.clone(),
        intent_id: Some(pending.intent_id.clone()),
        session_id: pending.session_id.clone(),
        work_unit_id: pending.work_unit_id.clone(),
        canonical_ack_sha256: None,
        authority_basis: None,
        external_decision_id: None,
        expires_at: None,
        issued_at: "2026-12-05T14:00:00Z".to_string(),
        authoritative_source: SourceType::Decapod,
    }
    .with_computed_sha256()
}

#[test]
fn selection_context_v1_lifecycle_revalidation_and_secret_boundaries() {
    let mut ctx = SelectionContext::new(
        "repo:amnion",
        SelectionEntityKind::Component,
        "comp:projection",
        "Deterministic Reducer",
        SelectionProvenance {
            source: SourceType::Decapod,
            transport: Some("decapod/rpc".to_string()),
            observed_at: "2026-12-05T14:00:00Z".to_string(),
            authoritative: true,
        },
    )
    .with_accepted_rev("e1f920c65e51")
    .with_workspace_branch("agent/antigravity-v4/amnion-10")
    .with_scope(
        SelectionScope::default()
            .with_paths(vec!["src/projection.rs".to_string()])
            .with_notes("Explain proof precedence"),
    )
    .with_source_refs(vec![
        "intent:intent/1".to_string(),
        "proof:proof-1".to_string(),
    ]);

    assert_eq!(ctx.schema_version, SELECTION_CONTEXT_SCHEMA_V1);
    ctx.validate_for_dispatch(RequestMode::ReadOnly)
        .expect("clean selection valid for read-only");
    ctx.validate_for_dispatch(RequestMode::GovernedChange)
        .expect("clean selection valid for governed change");

    // JSON roundtrip preserves exact schema version and fields.
    let encoded = serde_json::to_string(&ctx).expect("serialize");
    let decoded: SelectionContext = serde_json::from_str(&encoded).expect("deserialize");
    assert_eq!(decoded, ctx);

    // Compatible view navigation preserves selection and scope.
    assert_eq!(
        ctx.revalidate(
            "repo:amnion",
            Some("e1f920c65e51"),
            Some("agent/antigravity-v4/amnion-10")
        ),
        SelectionRevalidation::Preserved
    );
    assert!(!ctx.is_stale());

    // Accepted revision drift marks selection stale and blocks GovernedChange until revalidated.
    let rev_drift = ctx.revalidate(
        "repo:amnion",
        Some("deadbeef9999"),
        Some("agent/antigravity-v4/amnion-10"),
    );
    assert!(matches!(rev_drift, SelectionRevalidation::Stale { .. }));
    assert!(ctx.is_stale());
    assert!(matches!(
        ctx.validate_for_dispatch(RequestMode::GovernedChange),
        Err(SelectionContextError::StaleSelection(_))
    ));

    // Repository change clears selection.
    let repo_change = ctx.revalidate("repo:other", Some("deadbeef9999"), None);
    assert!(matches!(repo_change, SelectionRevalidation::Cleared { .. }));

    // Authority escalation attempt must fail closed.
    let mut bad_auth = decoded.clone();
    bad_auth.scope.grants_authority = true;
    assert_eq!(
        bad_auth.validate_for_dispatch(RequestMode::ReadOnly),
        Err(SelectionContextError::AuthorityEscalationAttempt)
    );

    // Raw source auto-transfer attempt must fail closed.
    let mut bad_raw = decoded.clone();
    bad_raw.scope.include_raw_source = true;
    assert_eq!(
        bad_raw.validate_for_dispatch(RequestMode::ReadOnly),
        Err(SelectionContextError::RawSourceTransferAttempt)
    );

    // Secrets / sensitive files / browser payloads must fail closed.
    for sensitive_ref in [
        ".env.production",
        "~/.ssh/id_rsa",
        "Authorization: Bearer secret-token",
        "ghp_1234567890abcdef",
        "document.cookie=session=xyz",
        "BEGIN PRIVATE KEY",
    ] {
        let mut leaky = decoded.clone();
        leaky.source_refs = vec![sensitive_ref.to_string()];
        assert!(
            matches!(
                leaky.validate_for_dispatch(RequestMode::ReadOnly),
                Err(SelectionContextError::SensitiveMaterial("source_refs"))
            ),
            "expected rejection for sensitive ref: {sensitive_ref}"
        );
    }
}

#[test]
fn app_preserves_selection_across_tabs_and_invalidates_on_snapshot_or_repo_change() {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "s-1",
            "intent.created",
            "2026-12-05T14:00:00Z",
            SourceType::Pincher,
            "intent/ctx",
        )
        .with_repo_id("repo:alpha")
        .with_accepted_rev("rev-111")
        .with_workspace_branch("agent/alpha-1")
        .with_payload(json!({"title": "Inspect context"})),
    ]);

    let mut app = App::new(reducer.state().projections());
    let initial = app.selection_context.clone().expect("initial selection");
    assert_eq!(initial.repo_id, "repo:alpha");
    assert_eq!(initial.accepted_rev.as_deref(), Some("rev-111"));

    // Navigate across compatible views (Summary -> Conversation -> Workspace -> Validation -> Events).
    for key in ['2', '3', '4', '5', '1'] {
        app.handle_key(KeyEvent::new(KeyCode::Char(key), KeyModifiers::NONE));
        assert_eq!(app.selection_context.as_ref(), Some(&initial));
    }

    // Update projection with new accepted_rev -> selection becomes stale.
    let mut updated = reducer.state().projections();
    updated[0].accepted_rev = Some("rev-222".to_string());
    app.update_projections(updated);
    assert!(app.selection_context.as_ref().unwrap().is_stale());
    assert!(
        app.selection_notice
            .as_deref()
            .is_some_and(|n| n.contains("stale"))
    );

    // Explicit refresh ('R') re-anchors to rev-222.
    app.handle_key(KeyEvent::new(KeyCode::Char('R'), KeyModifiers::NONE));
    let refreshed = app.selection_context.as_ref().expect("refreshed");
    assert!(!refreshed.is_stale());
    assert_eq!(refreshed.accepted_rev.as_deref(), Some("rev-222"));

    // Repo change clears selection completely.
    let outcome = app.revalidate_selection("repo:beta", Some("rev-999"), None);
    assert!(matches!(
        outcome,
        Some(SelectionRevalidation::Cleared { .. })
    ));
    assert!(app.selection_context.is_none());
}

#[test]
fn read_only_mode_blocks_all_mutating_actions_and_routes_explain_safely() {
    let router = CountingRouter::new();
    let guarded_ro = GuardedActionRouter::new(&router, RequestMode::ReadOnly);

    // Every mutating call is rejected locally without hitting the underlying router.
    assert_eq!(
        guarded_ro
            .submit_intent(Path::new("."), "Modify code")
            .state,
        ReceiptState::Rejected
    );
    assert_eq!(
        guarded_ro
            .decide(
                Path::new("."),
                "run-1",
                "dec-1",
                DecisionAction::Approve,
                None
            )
            .state,
        ReceiptState::Rejected
    );
    assert_eq!(
        guarded_ro.cancel_run(Path::new("."), "run-1").state,
        ReceiptState::Rejected
    );
    assert_eq!(
        guarded_ro.resume_run(Path::new("."), "run-1", None).state,
        ReceiptState::Rejected
    );
    assert_eq!(
        guarded_ro.send_message(Path::new("."), "run-1", "hi").state,
        ReceiptState::Rejected
    );
    let gov_req = ContextualRequest::governed_change("Change architecture", None);
    assert_eq!(
        guarded_ro
            .submit_contextual_request(Path::new("."), &gov_req)
            .state,
        ReceiptState::Rejected
    );
    assert_eq!(router.mutations.load(Ordering::SeqCst), 0);

    // Read-only explain request succeeds and records zero mutations.
    let ro_req = ContextualRequest::read_only("Explain why validation failed", None);
    let ro_receipt = guarded_ro.submit_contextual_request(Path::new("."), &ro_req);
    assert_eq!(ro_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(router.reads.load(Ordering::SeqCst), 1);
    assert_eq!(router.mutations.load(Ordering::SeqCst), 0);

    // Switching explicitly to GovernedChange allows governed request.
    let guarded_gov = GuardedActionRouter::new(&router, RequestMode::GovernedChange);
    let gov_receipt = guarded_gov.submit_contextual_request(Path::new("."), &gov_req);
    assert_eq!(gov_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(router.mutations.load(Ordering::SeqCst), 1);
}

#[cfg(unix)]
#[test]
fn pincher_cli_routes_read_only_explain_and_governed_change_with_selection_context() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    let dir = tempdir().expect("tempdir");
    let log_file = dir.path().join("invocations.log");
    let mock_bin = dir.path().join("mock-pincher");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncmd=\"$1\"\ncase \"$cmd\" in\n  explain)\n    printf '{{\"request_id\":\"req-exp-1\",\"message\":\"explanation ready\"}}'\n    ;;\n  run)\n    printf '{{\"request_id\":\"req-gov-1\",\"intent_id\":\"intent/fresh\",\"message\":\"fresh governed intent admitted\"}}'\n    ;;\n  *)\n    exit 2\n    ;;\nesac\n",
        log_file.display()
    );
    fs::write(&mock_bin, script).expect("write mock pincher");
    let mut perms = fs::metadata(&mock_bin).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_bin, perms).expect("chmod");

    let sel = SelectionContext::new(
        "repo:amnion",
        SelectionEntityKind::Intent,
        "intent/1",
        "Inspect inbox",
        SelectionProvenance {
            source: SourceType::Decapod,
            transport: Some("decapod/rpc".to_string()),
            observed_at: "2026-12-05T14:00:00Z".to_string(),
            authoritative: true,
        },
    )
    .with_accepted_rev("e1f920c65e51");

    let router = PincherActionRouter::new(Some(mock_bin), None, None);

    let ro = ContextualRequest::read_only("Why is this proof historical?", Some(sel.clone()))
        .with_scope_override(
            SelectionScope::default().with_paths(vec!["src/projection.rs".into()]),
        );
    let ro_receipt = router.submit_contextual_request(dir.path(), &ro);
    assert_eq!(ro_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(ro_receipt.request_id, "req-exp-1");

    let gov = ContextualRequest::governed_change("Add inbox tests", Some(sel));
    let gov_receipt = router.submit_contextual_request(dir.path(), &gov);
    assert_eq!(gov_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(gov_receipt.request_id, "req-gov-1");

    let logged = fs::read_to_string(&log_file).expect("read log");
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("explain "));
    assert!(lines[0].contains("--mode read_only"));
    assert!(lines[0].contains("selection.context.v1"));
    assert!(lines[0].contains("src/projection.rs"));
    assert!(lines[1].starts_with("run "));
    assert!(lines[1].contains("--mode governed_change"));
    assert!(lines[1].contains("selection.context.v1"));
}

#[test]
fn portfolio_inbox_deduplicates_canonical_decisions_and_separates_categories() {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        // Repo A: Human decision with shared canonical_decision_id (observed by Pincher).
        SourceEvent::new(
            "a-1",
            "intent.created",
            "2026-12-05T13:00:00Z",
            SourceType::Pincher,
            "intent/a",
        )
        .with_repo_id("repo:alpha")
        .with_payload(json!({"title": "Release Alpha"})),
        SourceEvent::new(
            "a-2",
            "approval.requested",
            "2026-12-05T13:00:05Z",
            SourceType::Pincher,
            "intent/a",
        )
        .with_repo_id("repo:alpha")
        .with_payload(json!({
            "decision_id": "dec-alpha-1",
            "canonical_decision_id": "canon:release-gate-42",
            "reason": "Protected release promotion"
        })),
        // Repo B: Duplicate observation of the SAME canonical_decision_id from Decapod!
        SourceEvent::new(
            "b-1",
            "intent.created",
            "2026-12-05T13:00:01Z",
            SourceType::Decapod,
            "intent/b",
        )
        .with_repo_id("repo:beta")
        .with_payload(json!({"title": "Release Beta"})),
        SourceEvent::new(
            "b-2",
            "approval.requested",
            "2026-12-05T13:00:10Z",
            SourceType::Decapod,
            "intent/b",
        )
        .with_repo_id("repo:beta")
        .with_payload(json!({
            "decision_id": "dec-beta-1",
            "canonical_decision_id": "canon:release-gate-42",
            "reason": "Protected release promotion"
        })),
        // Repo C: Automated remediation in progress (NOT HumanDecisionRequired!).
        SourceEvent::new(
            "c-1",
            "intent.created",
            "2026-12-05T13:00:02Z",
            SourceType::Pincher,
            "intent/c",
        )
        .with_repo_id("repo:gamma")
        .with_payload(json!({"title": "Auto-fix clippy"})),
        SourceEvent::new(
            "c-2",
            "remediation.started",
            "2026-12-05T13:00:15Z",
            SourceType::Pincher,
            "intent/c",
        )
        .with_repo_id("repo:gamma")
        .with_payload(json!({"summary": "Agent retrying cargo fmt + clippy"})),
        // Repo D: Historical/stale proof evidence.
        SourceEvent::new(
            "d-1",
            "intent.created",
            "2026-12-05T13:00:03Z",
            SourceType::Decapod,
            "intent/d",
        )
        .with_repo_id("repo:delta")
        .with_payload(json!({"title": "Stale proof repo"})),
        SourceEvent::new(
            "d-2",
            "proof.historical",
            "2026-12-05T13:00:20Z",
            SourceType::Decapod,
            "intent/d",
        )
        .with_repo_id("repo:delta")
        .with_payload(json!({"proof_id": "prf-old", "commit_sha": "old111"})),
        // Repo E: Unavailable backend.
        SourceEvent::new(
            "e-1",
            "source.unavailable",
            "2026-12-05T13:00:25Z",
            SourceType::Decapod,
            "intent/e",
        )
        .with_repo_id("repo:epsilon")
        .with_freshness(SourceFreshness::Unavailable {
            reason: "cloud profile unsupported".to_string(),
        }),
        // Repo F: Advisory only (local unverified ready claim).
        SourceEvent::new(
            "f-1",
            "run.ready",
            "2026-12-05T13:00:30Z",
            SourceType::Pincher,
            "intent/f",
        )
        .with_repo_id("repo:zeta"),
    ]);

    let inbox = reducer.state().attention_inbox();
    assert_eq!(inbox.repo_count, 6);
    assert_eq!(inbox.human_decision_count, 1); // deduplicated from 2 observations!
    assert_eq!(inbox.automated_remediation_count, 1);
    assert_eq!(inbox.stale_evidence_count, 1);
    assert_eq!(inbox.unavailable_source_count, 1);
    assert_eq!(inbox.advisory_count, 1);

    let human = inbox
        .items
        .iter()
        .find(|i| i.canonical_decision_id == "canon:release-gate-42")
        .expect("deduped canonical decision");
    assert_eq!(human.category, AttentionCategory::HumanDecisionRequired);
    assert!(human.actionable_by_human);
    assert_eq!(human.observation_count, 2);
    assert!(human.source_types.contains(&SourceType::Pincher));
    assert!(human.source_types.contains(&SourceType::Decapod));

    let auto = inbox
        .items
        .iter()
        .find(|i| i.category == AttentionCategory::AutomatedRemediation)
        .expect("automated remediation");
    assert!(!auto.actionable_by_human);

    // Ensure ZERO fabricated priority scores, progress percentages, or aggregate success metrics.
    let serialized = serde_json::to_string(&inbox).expect("serialize inbox");
    for forbidden in ["priority_score", "progress_percent", "success_rate"] {
        assert!(
            !serialized.contains(forbidden),
            "inbox must never fabricate {forbidden}"
        );
    }

    // Bounded cap verification (> 128 distinct canonical decisions truncates safely).
    let mut big_reducer = Reducer::new();
    for idx in 0..140 {
        big_reducer.apply(
            SourceEvent::new(
                format!("big-{idx}"),
                "approval.requested",
                "2026-12-05T13:10:00Z",
                SourceType::Pincher,
                format!("intent/big-{idx}"),
            )
            .with_repo_id(format!("repo:r{idx}"))
            .with_payload(json!({
                "decision_id": format!("dec-{idx}"),
                "canonical_decision_id": format!("canon-{idx:03}"),
                "reason": "gate"
            })),
        );
    }
    let big_inbox = AttentionInbox::from_projections(&big_reducer.state().projections());
    assert_eq!(big_inbox.items.len(), 128);
    assert_eq!(big_inbox.truncated_count, 12);
}

#[test]
fn receipt_backed_ack_handles_exact_ack_replay_duplicate_late_cross_repo_revocation_and_interruption()
 {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "ev-1",
            "intent.created",
            "2026-12-05T14:00:00Z",
            SourceType::Pincher,
            "intent/ack-1",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-ack-1")
        .with_payload(json!({"title": "Gate approval", "commit_sha": "aaa111"})),
        SourceEvent::new(
            "ev-2",
            "approval.requested",
            "2026-12-05T14:00:05Z",
            SourceType::Pincher,
            "intent/ack-1",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-ack-1")
        .with_payload(json!({
            "decision_id": "dec-ack-1",
            "canonical_decision_id": "canon-ack-1",
            "reason": "Promote v0.3.0"
        })),
    ]);

    let pending = PendingActionRequest {
        request_id: "req-100".to_string(),
        actor: "human:alex".to_string(),
        repo_id: "repo:amnion".to_string(),
        subject_rev: "aaa111".to_string(),
        operation: ActionOperation::Approve,
        scope: "decision:dec-ack-1".to_string(),
        custody_id: "custody-1".to_string(),
        intent_id: "intent/ack-1".to_string(),
        run_id: Some("run-ack-1".to_string()),
        session_id: None,
        work_unit_id: None,
        decision_id: Some("dec-ack-1".to_string()),
        requested_at: "2026-12-05T14:00:06Z".to_string(),
        timeout_ms: None,
        retry_of_request_id: None,
        state: PendingAckLifecycle::Pending,
    };
    reducer.register_pending_action(pending.clone());

    // 1. Unauthorized source (Pincher instead of Decapod) MUST be rejected.
    let mut bad_source = make_canonical_ack("rcpt-bad-src", &pending, ActionAckStatus::Accepted);
    bad_source.authoritative_source = SourceType::Pincher;
    assert_eq!(
        reducer.apply_action_receipt_ack(bad_source),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::UnauthorizedSource(SourceType::Pincher))
    );
    assert!(
        reducer
            .state()
            .projection("intent/ack-1")
            .unwrap()
            .has_open_decision()
    );

    // 2. Cross-repo, subject_rev, actor, operation, scope, custody mismatches MUST all be rejected.
    let mut wrong_repo_req = pending.clone();
    wrong_repo_req.repo_id = "repo:foreign".to_string();
    let cross_repo_ack =
        make_canonical_ack("rcpt-foreign", &wrong_repo_req, ActionAckStatus::Accepted);
    assert!(matches!(
        reducer.apply_action_receipt_ack(cross_repo_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::CrossRepoMismatch { .. })
    ));

    let mut wrong_rev_req = pending.clone();
    wrong_rev_req.subject_rev = "bbb222".to_string();
    assert!(matches!(
        reducer.apply_action_receipt_ack(make_canonical_ack(
            "rcpt-wrong-rev",
            &wrong_rev_req,
            ActionAckStatus::Accepted
        )),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::SubjectRevisionMismatch { .. })
    ));

    let mut wrong_actor_req = pending.clone();
    wrong_actor_req.actor = "human:other".to_string();
    assert!(matches!(
        reducer.apply_action_receipt_ack(make_canonical_ack(
            "rcpt-wrong-actor",
            &wrong_actor_req,
            ActionAckStatus::Accepted
        )),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::ActorMismatch { .. })
    ));

    let mut wrong_op_req = pending.clone();
    wrong_op_req.operation = ActionOperation::Deny;
    assert!(matches!(
        reducer.apply_action_receipt_ack(make_canonical_ack(
            "rcpt-wrong-op",
            &wrong_op_req,
            ActionAckStatus::Accepted
        )),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::OperationMismatch { .. })
    ));

    let mut wrong_scope_req = pending.clone();
    wrong_scope_req.scope = "decision:other".to_string();
    assert!(matches!(
        reducer.apply_action_receipt_ack(make_canonical_ack(
            "rcpt-wrong-scope",
            &wrong_scope_req,
            ActionAckStatus::Accepted
        )),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::ScopeMismatch { .. })
    ));

    let mut wrong_custody_req = pending.clone();
    wrong_custody_req.custody_id = "custody-foreign".to_string();
    assert!(matches!(
        reducer.apply_action_receipt_ack(make_canonical_ack(
            "rcpt-wrong-custody",
            &wrong_custody_req,
            ActionAckStatus::Accepted
        )),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::CustodyMismatch { .. })
    ));

    // 3. Stale receipt MUST be rejected.
    let mut stale_ack = make_canonical_ack("rcpt-stale", &pending, ActionAckStatus::Accepted);
    stale_ack.freshness = SourceFreshness::Stale { age_seconds: 90 };
    assert!(matches!(
        reducer.apply_action_receipt_ack(stale_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::StaleOrUnavailableReceipt(_))
    ));

    // 4. Tampered SHA-256 MUST be rejected.
    let mut tampered = make_canonical_ack("rcpt-tamper", &pending, ActionAckStatus::Accepted);
    tampered.receipt_sha256 = "0".repeat(64);
    assert_eq!(
        reducer.apply_action_receipt_ack(tampered),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::DigestMismatch)
    );

    // 5. Exact authorized canonical Decapod receipt transitions decision to Granted!
    let valid_ack = make_canonical_ack("rcpt-valid-1", &pending, ActionAckStatus::Accepted);
    assert_eq!(
        reducer.apply_action_receipt_ack(valid_ack.clone()),
        ReceiptAckOutcome::Acknowledged {
            request_id: "req-100".to_string(),
            receipt_id: "rcpt-valid-1".to_string(),
            operation: ActionOperation::Approve,
        }
    );
    let proj = reducer.state().projection("intent/ack-1").unwrap();
    assert!(!proj.has_open_decision());
    assert_eq!(proj.pending_decisions[0].state, DecisionState::Granted);
    assert_eq!(
        proj.pending_decisions[0].ack_receipt_id.as_deref(),
        Some("rcpt-valid-1")
    );

    // 6. Duplicate receipt for same request_id is rejected idempotently.
    assert_eq!(
        reducer.apply_action_receipt_ack(valid_ack.clone()),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::DuplicateReceipt {
            receipt_id: "rcpt-valid-1".to_string(),
        })
    );

    // 7. Replay of same receipt_id against a second pending request is rejected as ReplayDetected!
    let mut second_pending = pending.clone();
    second_pending.request_id = "req-200".to_string();
    reducer.register_pending_action(second_pending.clone());
    let replayed = make_canonical_ack("rcpt-valid-1", &second_pending, ActionAckStatus::Accepted);
    assert_eq!(
        reducer.apply_action_receipt_ack(replayed),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::ReplayDetected {
            receipt_id: "rcpt-valid-1".to_string(),
        })
    );

    // 8. Late receipt for unknown request_id is rejected as LateOrUnknownRequest.
    let mut unknown_req = pending.clone();
    unknown_req.request_id = "req-unknown-999".to_string();
    let late_ack = make_canonical_ack("rcpt-late-1", &unknown_req, ActionAckStatus::Accepted);
    assert_eq!(
        reducer.apply_action_receipt_ack(late_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::LateOrUnknownRequest(
            "req-unknown-999".to_string()
        ))
    );

    // 9. Revocation receipt re-opens the granted decision and restores human attention!
    let revoke_ack = make_canonical_ack("rcpt-revoke-1", &pending, ActionAckStatus::Revoked);
    assert_eq!(
        reducer.apply_action_receipt_ack(revoke_ack),
        ReceiptAckOutcome::Revoked {
            request_id: "req-100".to_string(),
            receipt_id: "rcpt-revoke-1".to_string(),
            operation: ActionOperation::Approve,
        }
    );
    let revoked_proj = reducer.state().projection("intent/ack-1").unwrap();
    assert_eq!(
        revoked_proj.pending_decisions[0].state,
        DecisionState::Revoked
    );
    assert!(revoked_proj.has_open_decision());
    assert_eq!(revoked_proj.attention, Attention::Approval);

    // 10. Interruption invalidates pending request so late Accepted receipt cannot acknowledge it!
    reducer.apply(
        SourceEvent::new(
            "ev-int",
            "run.interrupted",
            "2026-12-05T14:01:00Z",
            SourceType::Pincher,
            "intent/ack-1",
        )
        .with_run("run-ack-1")
        .with_payload(json!({"reason": "operator paused"})),
    );
    let post_interrupt_ack =
        make_canonical_ack("rcpt-after-int", &second_pending, ActionAckStatus::Accepted);
    assert!(matches!(
        reducer.apply_action_receipt_ack(post_interrupt_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::RequestAlreadyTerminal { .. })
    ));

    // 11. Envelope-delivered action.receipt.ack from Pincher CANNOT spoof SourceType::Decapod!
    let mut third_pending = pending.clone();
    third_pending.request_id = "req-300".to_string();
    third_pending.operation = ActionOperation::Resume;
    reducer.register_pending_action(third_pending.clone());
    let spoofed_payload = serde_json::to_value(make_canonical_ack(
        "rcpt-spoof",
        &third_pending,
        ActionAckStatus::Accepted,
    ))
    .unwrap();
    reducer.apply(
        SourceEvent::new(
            "ev-spoof",
            "action.receipt.ack",
            "2026-12-05T14:02:00Z",
            SourceType::Pincher,
            "intent/ack-1",
        )
        .with_payload(spoofed_payload),
    );
    assert_eq!(
        reducer.state().projection("intent/ack-1").unwrap().status,
        IntentStatus::Interrupted
    );

    // Same canonical receipt arriving from Decapod DOES acknowledge resume!
    let real_payload = serde_json::to_value(make_canonical_ack(
        "rcpt-resume-ok",
        &third_pending,
        ActionAckStatus::Accepted,
    ))
    .unwrap();
    reducer.apply(
        SourceEvent::new(
            "ev-resume-ack",
            "action.receipt.ack",
            "2026-12-05T14:02:05Z",
            SourceType::Decapod,
            "intent/ack-1",
        )
        .with_payload(real_payload),
    );
    assert_eq!(
        reducer.state().projection("intent/ack-1").unwrap().status,
        IntentStatus::Working
    );
}

#[test]
fn historical_vs_current_authoritative_proof_states_are_distinct() {
    // 1. Current Decapod validation + proof on exact commit -> VerifiedCurrent.
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "p-1",
            "run.started",
            "2026-12-05T14:00:00Z",
            SourceType::Pincher,
            "intent/proof",
        )
        .with_payload(json!({"commit_sha": "rev-111"})),
        SourceEvent::new(
            "p-2",
            "validation.passed",
            "2026-12-05T14:00:01Z",
            SourceType::Decapod,
            "intent/proof",
        )
        .with_payload(json!({"validation_id": "v1", "commit_sha": "rev-111"})),
        SourceEvent::new(
            "p-3",
            "proof.verified",
            "2026-12-05T14:00:02Z",
            SourceType::Decapod,
            "intent/proof",
        )
        .with_payload(json!({
            "proof_id": "prf-1",
            "commit_sha": "rev-111",
            "proof_state": "verified_current"
        })),
    ]);
    let current = reducer.state().projection("intent/proof").unwrap();
    assert_eq!(
        current.proof_state,
        AuthoritativeProofState::VerifiedCurrent
    );
    assert_eq!(current.status, IntentStatus::ReadyForReview);
    assert!(current.has_authoritative_ready_evidence());

    // 2. Head commit advances to rev-222 -> previous proof automatically becomes Historical!
    reducer.apply(
        SourceEvent::new(
            "p-4",
            "work.progress",
            "2026-12-05T14:00:10Z",
            SourceType::Pincher,
            "intent/proof",
        )
        .with_payload(json!({"commit_sha": "rev-222"})),
    );
    let historical = reducer.state().projection("intent/proof").unwrap();
    assert_eq!(historical.proof_state, AuthoritativeProofState::Historical);
    assert!(!historical.has_authoritative_ready_evidence());
    assert_ne!(historical.status, IntentStatus::ReadyForReview);

    // 3. Pincher claiming verified_current is downgraded to ClaimedUnverified!
    let claimed_state = Reducer::new().reduce(vec![
        SourceEvent::new(
            "c-1",
            "proof.verified",
            "2026-12-05T14:00:00Z",
            SourceType::Pincher,
            "intent/claimed",
        )
        .with_payload(json!({"proof_id": "p-local", "proof_state": "verified_current"})),
    ]);
    let claimed = claimed_state.projection("intent/claimed").unwrap();
    assert_eq!(
        claimed.proof_state,
        AuthoritativeProofState::ClaimedUnverified
    );
    assert!(!claimed.has_authoritative_ready_evidence());

    // 4. Decapod enrichment with historical proof_state in state.resolve produces Historical.
    let state_resolve = json!({
        "success": true,
        "receipt": {"timestamp": "2026-12-05T14:05:00Z"},
        "result": {
            "resolution": {
                "custody": {"intent_id": "intent/enrich-hist"},
                "proof": {
                    "proof_states": [{"name": "pr-readiness", "status": "historical"}]
                }
            }
        }
    });
    let report = synthesize_from_rpc_outputs(
        None,
        None,
        Some(&state_resolve),
        &[],
        "2026-12-05T14:05:00Z",
    );
    let enrich_state = Reducer::new().reduce(report.events);
    let enriched = enrich_state.projection("intent/enrich-hist").unwrap();
    assert_eq!(enriched.proof_state, AuthoritativeProofState::Historical);
    assert!(!enriched.has_authoritative_ready_evidence());
}

#[test]
fn narrow_width_80_col_monochrome_tui_renders_selection_mode_inbox_and_proof_badges() {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "u-1",
            "intent.created",
            "2026-12-05T14:00:00Z",
            SourceType::Pincher,
            "intent/ui-hist",
        )
        .with_schema_version(PINCHER_HOST_SCHEMA_V1)
        .with_repo_id("repo:amnion")
        .with_accepted_rev("e1f920c65e51")
        .with_payload(json!({"title": "Verify historical proof"})),
        SourceEvent::new(
            "u-2",
            "proof.historical",
            "2026-12-05T14:00:05Z",
            SourceType::Decapod,
            "intent/ui-hist",
        )
        .with_repo_id("repo:amnion")
        .with_payload(json!({"proof_id": "prf-old", "commit_sha": "old999"})),
        SourceEvent::new(
            "u-3",
            "approval.requested",
            "2026-12-05T14:00:06Z",
            SourceType::Pincher,
            "intent/ui-hist",
        )
        .with_repo_id("repo:amnion")
        .with_payload(json!({
            "decision_id": "dec-ui-1",
            "canonical_decision_id": "canon-ui-1",
            "reason": "Approve v0.3.0"
        })),
    ]);

    let mut app = App::new(reducer.state().projections());
    app.set_monochrome(true);

    // Render Summary tab at 80x24 monochrome: must include mode badge, selection chip, proof badge.
    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| ui::draw(frame, &app)).expect("draw");
    let summary_text: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(summary_text.contains("[MODE:RO]"));
    assert!(summary_text.contains("[CTX "));
    assert!(summary_text.contains("[PRF:HIS]"));

    // Jump to Inbox tab with 'i' and render at 80x24 monochrome.
    app.handle_key(KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE));
    assert_eq!(app.active_tab, DetailTab::Inbox);
    terminal
        .draw(|frame| ui::draw(frame, &app))
        .expect("draw inbox");
    let inbox_text: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(inbox_text.contains("[HUMAN]"));
    assert!(inbox_text.contains("[STALE]"));
    assert!(inbox_text.contains("canon-ui-1"));

    // Open ContextualPrompt modal with 'e' and render cleanly at narrow 40x12 monochrome.
    app.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert!(matches!(app.input_mode, InputMode::ContextualPrompt { .. }));
    let narrow_backend = TestBackend::new(40, 12);
    let mut narrow_term = Terminal::new(narrow_backend).expect("narrow terminal");
    narrow_term
        .draw(|frame| ui::draw(frame, &app))
        .expect("draw modal at 40x12");
}

#[test]
fn cli_json_output_is_backwards_compatible_and_includes_inbox_and_selection_context() {
    let bin = env!("CARGO_BIN_EXE_amnion");
    let output = Command::new(bin)
        .args(["--fixture", "--json"])
        .output()
        .expect("run amnion --fixture --json");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let doc: Value = serde_json::from_str(&stdout).expect("valid json");

    // Existing v0.2.0 fields remain intact.
    assert_eq!(doc["schema_version"], "amnion.projection.v1");
    assert_eq!(doc["amnion_version"], env!("CARGO_PKG_VERSION"));
    assert!(doc["projections"].is_array());
    assert!(!doc["projections"].as_array().unwrap().is_empty());
    assert!(doc["diagnostics"].is_array());

    // New v0.3.0 fields present and valid.
    assert!(doc["inbox"]["items"].is_array());
    assert!(doc["inbox"]["human_decision_count"].as_u64().unwrap() >= 1);
    assert_eq!(
        doc["selection_context"]["schema_version"],
        SELECTION_CONTEXT_SCHEMA_V1
    );
    assert_eq!(doc["selection_context"]["scope"]["grants_authority"], false);
    assert_eq!(
        doc["selection_context"]["scope"]["include_raw_source"],
        false
    );
}

#[test]
fn contextual_prompt_modal_edits_scope_and_dispatches_read_only_without_mutations() {
    let mut reducer = Reducer::new();
    reducer.apply(
        SourceEvent::new(
            "m-1",
            "intent.created",
            "2026-12-05T14:00:00Z",
            SourceType::Pincher,
            "intent/modal",
        )
        .with_repo_id("repo:amnion")
        .with_accepted_rev("rev-123")
        .with_payload(json!({"title": "Modal explain"})),
    );
    let mut app = App::new(reducer.state().projections());
    let router = CountingRouter::new();

    // Open read-only explain modal with 'e', type prompt, Tab to scope, type path, Enter.
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
        &router,
        Path::new("."),
    );
    for ch in "Why?".chars() {
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
    }
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
        &router,
        Path::new("."),
    );
    for ch in "src/ui.rs".chars() {
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
    }
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &router,
        Path::new("."),
    );

    assert_eq!(app.input_mode, InputMode::Normal);
    assert_eq!(router.reads.load(Ordering::SeqCst), 1);
    assert_eq!(router.mutations.load(Ordering::SeqCst), 0);
    assert_eq!(
        app.selection_context.as_ref().unwrap().scope.paths,
        vec!["src/ui.rs".to_string()]
    );
}

#[test]
fn canonical_deny_and_cancel_receipts_transition_decision_and_run_state() {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "dc-1",
            "intent.created",
            "2026-12-05T14:00:00Z",
            SourceType::Pincher,
            "intent/dc",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-dc")
        .with_payload(json!({"title": "Deny and cancel", "commit_sha": "ccc333"})),
        SourceEvent::new(
            "dc-2",
            "approval.requested",
            "2026-12-05T14:00:05Z",
            SourceType::Pincher,
            "intent/dc",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-dc")
        .with_payload(json!({"decision_id": "dec-dc", "reason": "Check deny"})),
    ]);

    let deny_req = PendingActionRequest {
        request_id: "req-deny-1".to_string(),
        actor: "human:alex".to_string(),
        repo_id: "repo:amnion".to_string(),
        subject_rev: "ccc333".to_string(),
        operation: ActionOperation::Deny,
        scope: "decision:dec-dc".to_string(),
        custody_id: "custody-dc".to_string(),
        intent_id: "intent/dc".to_string(),
        run_id: Some("run-dc".to_string()),
        session_id: None,
        work_unit_id: None,
        decision_id: Some("dec-dc".to_string()),
        requested_at: "2026-12-05T14:00:06Z".to_string(),
        timeout_ms: None,
        retry_of_request_id: None,
        state: PendingAckLifecycle::Pending,
    };
    reducer.register_pending_action(deny_req.clone());
    let deny_ack = make_canonical_ack("rcpt-deny-1", &deny_req, ActionAckStatus::Accepted);
    assert_eq!(
        reducer.apply_action_receipt_ack(deny_ack),
        ReceiptAckOutcome::Acknowledged {
            request_id: "req-deny-1".to_string(),
            receipt_id: "rcpt-deny-1".to_string(),
            operation: ActionOperation::Deny,
        }
    );
    let after_deny = reducer.state().projection("intent/dc").unwrap();
    assert_eq!(after_deny.pending_decisions[0].state, DecisionState::Denied);
    assert_eq!(after_deny.status, IntentStatus::Blocked);

    let cancel_req = PendingActionRequest {
        request_id: "req-cancel-1".to_string(),
        actor: "human:alex".to_string(),
        repo_id: "repo:amnion".to_string(),
        subject_rev: "ccc333".to_string(),
        operation: ActionOperation::Cancel,
        scope: "run:run-dc".to_string(),
        custody_id: "custody-dc".to_string(),
        intent_id: "intent/dc".to_string(),
        run_id: Some("run-dc".to_string()),
        session_id: None,
        work_unit_id: None,
        decision_id: None,
        requested_at: "2026-12-05T14:00:10Z".to_string(),
        timeout_ms: None,
        retry_of_request_id: None,
        state: PendingAckLifecycle::Pending,
    };
    reducer.register_pending_action(cancel_req.clone());
    let cancel_ack = make_canonical_ack("rcpt-cancel-1", &cancel_req, ActionAckStatus::Accepted);
    assert_eq!(
        reducer.apply_action_receipt_ack(cancel_ack),
        ReceiptAckOutcome::Acknowledged {
            request_id: "req-cancel-1".to_string(),
            receipt_id: "rcpt-cancel-1".to_string(),
            operation: ActionOperation::Cancel,
        }
    );
    let after_cancel = reducer.state().projection("intent/dc").unwrap();
    assert_eq!(after_cancel.status, IntentStatus::Interrupted);
}

struct RecordedHttpRequest {
    method: String,
    path: String,
    body: String,
}

struct MockPincherServer {
    base_url: String,
    recorded: std::sync::Arc<std::sync::Mutex<Vec<RecordedHttpRequest>>>,
    handle: std::thread::JoinHandle<()>,
}

fn spawn_mock_http_server(expected_requests: usize) -> MockPincherServer {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let recorded: Arc<Mutex<Vec<RecordedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    let handle = std::thread::spawn(move || {
        for _ in 0..expected_requests {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream);
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();

            let mut content_length: usize = 0;
            let mut auth_ok = false;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap_or(0);
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.eq_ignore_ascii_case("authorization: bearer test-secret-token") {
                    auth_ok = true;
                }
                if let Some((k, v)) = trimmed.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                }
            }

            let mut body_bytes = vec![0u8; content_length];
            if content_length > 0 {
                let _ = reader.read_exact(&mut body_bytes);
            }
            let body = String::from_utf8_lossy(&body_bytes).trim().to_string();

            recorded_clone.lock().unwrap().push(RecordedHttpRequest {
                method: method.clone(),
                path: path.clone(),
                body: body.clone(),
            });

            let (status_line, resp_body) = if !auth_ok {
                (
                    "HTTP/1.1 401 Unauthorized",
                    json!({
                        "disposition": "auth_required",
                        "message": "bearer token missing or invalid"
                    })
                    .to_string(),
                )
            } else if method == "GET" && path == "/v1/models" {
                (
                    "HTTP/1.1 200 OK",
                    json!({
                        "provider": "openai",
                        "active_model": "o3",
                        "active_reasoning_effort": "high",
                        "config_revision": "cfg-rev-7",
                        "models": [
                            {
                                "id": "o3",
                                "provider": "openai",
                                "display_name": "OpenAI o3",
                                "reasoning_efforts": ["low", "medium", "high"],
                                "supports_tools": true,
                                "context_window": 200000,
                                "available": true
                            },
                            {
                                "id": "gpt-4.1",
                                "provider": "openai",
                                "supports_tools": true,
                                "available": true
                            }
                        ]
                    })
                    .to_string(),
                )
            } else if method == "POST" && path == "/v1/provider" {
                let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                if parsed["model"].as_str() == Some("nonexistent-model") {
                    (
                        "HTTP/1.1 400 Bad Request",
                        json!({
                            "disposition": "model_unavailable",
                            "message": "model nonexistent-model is unavailable"
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "HTTP/1.1 200 OK",
                        json!({
                            "configured": true,
                            "provider_name": parsed["provider_name"].as_str().unwrap_or("openai"),
                            "model": parsed["model"].as_str().unwrap_or("o3"),
                            "reasoning_effort": parsed["reasoning_effort"].as_str(),
                            "egress_scope": parsed["egress_scope"].as_str().unwrap_or("api.openai.com"),
                            "config_revision": "cfg-rev-8",
                            "is_fixture": false
                        })
                        .to_string(),
                    )
                }
            } else if method == "POST" && path == "/v1/init-repo" {
                let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                (
                    "HTTP/1.1 200 OK",
                    json!({
                        "initialized": true,
                        "path": parsed["path"].as_str().unwrap_or(""),
                        "repo_id": "repo:init1234",
                        "git_created": parsed["create_git_if_missing"].as_bool().unwrap_or(false),
                        "decapod_initialized": true,
                        "message": "repository initialized"
                    })
                    .to_string(),
                )
            } else {
                (
                    "HTTP/1.1 404 Not Found",
                    json!({"message": "not found"}).to_string(),
                )
            };

            let response = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let mut stream = reader.into_inner();
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    MockPincherServer {
        base_url: format!("http://{addr}"),
        recorded,
        handle,
    }
}

#[test]
fn pincher_client_and_action_executor_proxy_models_provider_effort_and_init_repo() {
    let server = spawn_mock_http_server(5);
    let client = PincherClient::new(&server.base_url, Some("test-secret-token".to_string()));
    let executor = ActionExecutor::new(
        None,
        Some(server.base_url.clone()),
        Some("test-secret-token".to_string()),
    );

    // 1. Pass-through GET /v1/models (preserves exact Pincher catalog without fabricating tiers).
    let catalog = client.fetch_models().expect("fetch_models");
    assert_eq!(catalog.provider.as_deref(), Some("openai"));
    assert_eq!(catalog.active_model.as_deref(), Some("o3"));
    assert_eq!(catalog.active_reasoning_effort.as_deref(), Some("high"));
    assert_eq!(catalog.config_revision.as_deref(), Some("cfg-rev-7"));
    assert_eq!(catalog.models.len(), 2);
    assert_eq!(
        catalog.models[0].reasoning_efforts,
        vec!["low", "medium", "high"]
    );
    assert!(catalog.models[1].reasoning_efforts.is_empty());

    // 2. Pass-through POST /v1/provider with optional reasoning_effort via ActionExecutor.
    let updated = executor
        .update_provider(&ProviderUpdateRequest {
            provider_name: Some("openai".to_string()),
            model: Some("o3".to_string()),
            reasoning_effort: Some("medium".to_string()),
            egress_scope: Some("api.openai.com".to_string()),
            persist: false,
            ..ProviderUpdateRequest::default()
        })
        .expect("update_provider");
    assert!(updated.configured);
    assert_eq!(updated.model, "o3");
    assert_eq!(updated.reasoning_effort.as_deref(), Some("medium"));
    assert_eq!(updated.config_revision.as_deref(), Some("cfg-rev-8"));

    // 3. Typed provider error disposition (`model_unavailable`) surfaces cleanly without fallback.
    let err = executor
        .update_provider(&ProviderUpdateRequest {
            model: Some("nonexistent-model".to_string()),
            ..ProviderUpdateRequest::default()
        })
        .expect_err("unavailable model must return typed error");
    assert_eq!(
        err.disposition(),
        Some(ProviderErrorDisposition::ModelUnavailable)
    );

    // 4. Explicit bounded repository initialization (`POST /v1/init-repo`).
    let init = executor
        .init_repo(Path::new("/tmp/sample-repo"), true)
        .expect("init_repo");
    assert!(init.initialized);
    assert!(init.git_created);
    assert!(init.decapod_initialized);
    assert_eq!(init.repo_id.as_deref(), Some("repo:init1234"));

    // 5. Missing/wrong bearer token surfaces typed `auth_required` disposition.
    let unauth_client = PincherClient::new(&server.base_url, Some("wrong-token".to_string()));
    let auth_err = unauth_client.fetch_models().expect_err("auth required");
    assert_eq!(
        auth_err.disposition(),
        Some(ProviderErrorDisposition::AuthRequired)
    );

    server.handle.join().expect("server thread");

    // Verify exact wire paths and payloads sent.
    let log = server.recorded.lock().unwrap();
    assert_eq!(log.len(), 5);
    assert_eq!(
        (log[0].method.as_str(), log[0].path.as_str()),
        ("GET", "/v1/models")
    );
    assert_eq!(
        (log[1].method.as_str(), log[1].path.as_str()),
        ("POST", "/v1/provider")
    );
    let provider_body: Value = serde_json::from_str(&log[1].body).expect("provider json");
    assert_eq!(provider_body["reasoning_effort"], "medium");
    assert_eq!(
        (log[3].method.as_str(), log[3].path.as_str()),
        ("POST", "/v1/init-repo")
    );
    let init_body: Value = serde_json::from_str(&log[3].body).expect("init-repo json");
    assert_eq!(init_body["create_git_if_missing"], true);

    // Invalid empty path rejected locally before any network call.
    assert!(matches!(
        client.init_repo(Path::new(""), false),
        Err(PincherClientError::InvalidInput(_))
    ));
}

#[test]
fn run_projection_and_session_summary_project_model_binding_and_typed_provider_errors() {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "mb-1",
            "run.started",
            "2026-12-06T05:00:00Z",
            SourceType::Pincher,
            "intent/model-run",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-model-1")
        .with_session("sess-1")
        .with_payload(json!({
            "provider": "openai",
            "model": "o3",
            "reasoning_effort": "high",
            "egress_scope": "api.openai.com:443",
            "config_revision": "cfg-42"
        })),
    ]);

    let proj: &RunProjection = reducer.state().projection("intent/model-run").unwrap();
    let summary = proj.session_summary();
    assert_eq!(summary.provider.as_deref(), Some("openai"));
    assert_eq!(summary.model.as_deref(), Some("o3"));
    assert_eq!(summary.reasoning_effort.as_deref(), Some("high"));
    assert_eq!(summary.egress_scope.as_deref(), Some("api.openai.com:443"));
    assert_eq!(summary.config_revision.as_deref(), Some("cfg-42"));
    assert!(!summary.pr_ready);

    // Every single required ProviderErrorDisposition variant parses and projects truthfully.
    let all_dispositions = [
        ("auth_required", ProviderErrorDisposition::AuthRequired),
        (
            "model_unavailable",
            ProviderErrorDisposition::ModelUnavailable,
        ),
        (
            "capability_mismatch",
            ProviderErrorDisposition::CapabilityMismatch,
        ),
        ("rate_limited", ProviderErrorDisposition::RateLimited),
        ("quota_exhausted", ProviderErrorDisposition::QuotaExhausted),
        ("timeout", ProviderErrorDisposition::Timeout),
        ("cancelled", ProviderErrorDisposition::Cancelled),
        (
            "stream_incomplete",
            ProviderErrorDisposition::StreamIncomplete,
        ),
        (
            "uncertain_effect",
            ProviderErrorDisposition::UncertainEffect,
        ),
    ];

    for (idx, (wire, expected)) in all_dispositions.iter().enumerate() {
        let mut r = Reducer::new();
        r.apply(
            SourceEvent::new(
                format!("pe-{idx}"),
                "provider.error",
                "2026-12-06T05:01:00Z",
                SourceType::Pincher,
                format!("intent/err-{idx}"),
            )
            .with_repo_id("repo:amnion")
            .with_run(format!("run-err-{idx}"))
            .with_payload(json!({
                "disposition": wire,
                "message": format!("provider reported {wire}"),
                "provider": "openai",
                "model": "o3"
            })),
        );
        let p = r.state().projection(&format!("intent/err-{idx}")).unwrap();
        let err = p
            .last_provider_error
            .as_ref()
            .expect("typed provider error");
        assert_eq!(err.disposition, *expected);
        assert!(!p.pr_ready);
        assert_ne!(p.status, IntentStatus::Working);
        assert_ne!(p.status, IntentStatus::PrReady);
    }

    // Run without model metadata never invents model or reasoning_effort defaults.
    let bare_state = Reducer::new().reduce([SourceEvent::new(
        "bare-1",
        "run.started",
        "2026-12-06T05:00:00Z",
        SourceType::Pincher,
        "intent/bare",
    )]);
    let bare_summary = bare_state
        .projection("intent/bare")
        .unwrap()
        .session_summary();
    assert!(bare_summary.provider.is_none());
    assert!(bare_summary.model.is_none());
    assert!(bare_summary.reasoning_effort.is_none());
    assert!(bare_summary.egress_scope.is_none());
    assert!(bare_summary.config_revision.is_none());
}

#[test]
fn strict_canonical_pr_ready_and_decapod_confirmed_decision_receipt_clearing() {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        SourceEvent::new(
            "pr-1",
            "run.started",
            "2026-12-06T05:00:00Z",
            SourceType::Pincher,
            "intent/strict",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-strict-1")
        .with_payload(json!({"commit_sha": "sha-head-1"})),
        SourceEvent::new(
            "pr-2",
            "approval.requested",
            "2026-12-06T05:00:01Z",
            SourceType::Pincher,
            "intent/strict",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-strict-1")
        .with_payload(json!({"decision_id": "dec-strict-1", "reason": "Release gate"})),
    ]);

    // 1. Substring "confirmed" trap ("unconfirmed", "not_confirmed", "pincher_confirmed")
    //    MUST NOT clear the pending human decision, even from SourceType::Decapod!
    for bad_status in ["unconfirmed", "not_confirmed", "pincher_confirmed"] {
        reducer.apply(
            SourceEvent::new(
                format!("bad-dec-{bad_status}"),
                "approval.granted",
                "2026-12-06T05:00:02Z",
                SourceType::Decapod,
                "intent/strict",
            )
            .with_payload(json!({
                "decision_id": "dec-strict-1",
                "receipt_id": "rcpt-bad-1",
                "confirmation_status": bad_status
            })),
        );
        let p = reducer.state().projection("intent/strict").unwrap();
        assert!(
            p.has_open_decision(),
            "status '{bad_status}' must NEVER clear pending decision"
        );
        assert_eq!(p.attention, Attention::Approval);
    }

    // 2. Missing receipt_id or wrong decision_id MUST NOT clear pending decision!
    reducer.apply(
        SourceEvent::new(
            "bad-dec-no-rcpt",
            "approval.granted",
            "2026-12-06T05:00:03Z",
            SourceType::Decapod,
            "intent/strict",
        )
        .with_payload(json!({
            "decision_id": "dec-strict-1",
            "decapod_confirmed": true
        })),
    );
    assert!(
        reducer
            .state()
            .projection("intent/strict")
            .unwrap()
            .has_open_decision()
    );

    reducer.apply(
        SourceEvent::new(
            "bad-dec-wrong-id",
            "approval.granted",
            "2026-12-06T05:00:04Z",
            SourceType::Decapod,
            "intent/strict",
        )
        .with_payload(json!({
            "decision_id": "dec-other-999",
            "receipt_id": "rcpt-wrong-id",
            "confirmation_status": "decapod_confirmed"
        })),
    );
    assert!(
        reducer
            .state()
            .projection("intent/strict")
            .unwrap()
            .has_open_decision()
    );

    // 3. Exact canonical `decapod_confirmed` receipt with receipt_id + matching decision_id clears it!
    reducer.apply(
        SourceEvent::new(
            "ok-dec-1",
            "approval.granted",
            "2026-12-06T05:00:05Z",
            SourceType::Decapod,
            "intent/strict",
        )
        .with_payload(json!({
            "decision_id": "dec-strict-1",
            "receipt_id": "rcpt-dec-ok-1",
            "confirmation_status": "decapod_confirmed",
            "decapod_confirmed": true
        })),
    );
    let after_dec = reducer.state().projection("intent/strict").unwrap();
    assert!(!after_dec.has_open_decision());
    assert_eq!(after_dec.pending_decisions[0].state, DecisionState::Granted);
    assert_eq!(
        after_dec.pending_decisions[0].ack_receipt_id.as_deref(),
        Some("rcpt-dec-ok-1")
    );

    // 4. Unverified event flag `run.state.changed: pr_ready` MUST NOT set pr_ready!
    reducer.apply(
        SourceEvent::new(
            "fake-pr-ready",
            "run.state.changed",
            "2026-12-06T05:00:06Z",
            SourceType::Pincher,
            "intent/strict",
        )
        .with_payload(json!({"state": "pr_ready", "pr_ready": true})),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/strict")
            .unwrap()
            .is_pr_ready()
    );

    // 5. Stale-SHA canonical ValidationReceipt (`candidate_sha != head_sha`) MUST NOT promote pr_ready!
    reducer.apply(
        SourceEvent::new(
            "stale-rcpt",
            "validation.receipt",
            "2026-12-06T05:00:07Z",
            SourceType::Decapod,
            "intent/strict",
        )
        .with_payload(json!({
            "receipt_id": "vr-stale",
            "verified": true,
            "publication_ready": true,
            "candidate_sha": "sha-old-0",
            "head_sha": "sha-head-1"
        })),
    );
    let after_stale = reducer.state().projection("intent/strict").unwrap();
    assert!(!after_stale.is_pr_ready());
    assert_eq!(after_stale.proof_state, AuthoritativeProofState::Historical);

    // 6. Receipt with `publication_ready: false` MUST NOT promote pr_ready!
    reducer.apply(
        SourceEvent::new(
            "unpub-rcpt",
            "validation.receipt",
            "2026-12-06T05:00:08Z",
            SourceType::Decapod,
            "intent/strict",
        )
        .with_payload(json!({
            "receipt_id": "vr-unpub",
            "verified": true,
            "publication_ready": false,
            "candidate_sha": "sha-head-1"
        })),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/strict")
            .unwrap()
            .is_pr_ready()
    );

    // 7. Exact canonical Decapod ValidationReceipt (`verified && publication_ready && candidate_sha == head_sha`) promotes to PrReady!
    reducer.apply(
        SourceEvent::new(
            "valid-rcpt",
            "validation.receipt",
            "2026-12-06T05:00:09Z",
            SourceType::Decapod,
            "intent/strict",
        )
        .with_payload(json!({
            "receipt_id": "vr-valid-1",
            "verified": true,
            "publication_ready": true,
            "candidate_sha": "sha-head-1"
        })),
    );
    let pr_ready = reducer.state().projection("intent/strict").unwrap();
    assert!(pr_ready.is_pr_ready());
    assert_eq!(pr_ready.status, IntentStatus::PrReady);

    // 8. Advancing HEAD past candidate_sha immediately demotes pr_ready -> false & Historical!
    reducer.apply(
        SourceEvent::new(
            "head-moved",
            "work.progress",
            "2026-12-06T05:00:15Z",
            SourceType::Pincher,
            "intent/strict",
        )
        .with_payload(json!({"commit_sha": "sha-head-2"})),
    );
    let demoted = reducer.state().projection("intent/strict").unwrap();
    assert!(!demoted.is_pr_ready());
    assert_ne!(demoted.status, IntentStatus::PrReady);
    assert_eq!(demoted.proof_state, AuthoritativeProofState::Historical);

    // 9. Read-only Explain/Investigate completion produces `Completed`, NEVER `pr_ready`!
    let ro_state = Reducer::new().reduce([
        SourceEvent::new(
            "ro-1",
            "intent.created",
            "2026-12-06T05:00:00Z",
            SourceType::Pincher,
            "intent/explain-only",
        ),
        SourceEvent::new(
            "ro-2",
            "explain.completed",
            "2026-12-06T05:00:05Z",
            SourceType::Pincher,
            "intent/explain-only",
        )
        .with_payload(json!({"request_mode": "read_only"})),
    ]);
    let ro_proj = ro_state.projection("intent/explain-only").unwrap();
    assert_eq!(ro_proj.status, IntentStatus::Completed);
    assert!(!ro_proj.is_pr_ready());
    assert!(!ro_proj.has_authoritative_ready_evidence());
}

#[test]
fn attention_inbox_dedupes_by_repo_run_kind_decision_and_ignores_ordinary_activity() {
    let mut reducer = Reducer::new();
    reducer.apply_batch(vec![
        // Ordinary agent activity on repo:calm MUST produce ZERO inbox items.
        SourceEvent::new(
            "ord-1",
            "run.started",
            "2026-12-06T05:00:00Z",
            SourceType::Pincher,
            "intent/calm",
        )
        .with_repo_id("repo:calm")
        .with_run("run-calm"),
        SourceEvent::new(
            "ord-2",
            "work.progress",
            "2026-12-06T05:00:01Z",
            SourceType::Pincher,
            "intent/calm",
        )
        .with_repo_id("repo:calm")
        .with_run("run-calm"),
        SourceEvent::new(
            "ord-3",
            "assistant.delta",
            "2026-12-06T05:00:02Z",
            SourceType::Pincher,
            "intent/calm",
        )
        .with_repo_id("repo:calm")
        .with_run("run-calm")
        .with_payload(json!({"delta": "Reading files..."})),
        SourceEvent::new(
            "ord-4",
            "tool.finished",
            "2026-12-06T05:00:03Z",
            SourceType::Pincher,
            "intent/calm",
        )
        .with_repo_id("repo:calm")
        .with_run("run-calm")
        .with_payload(json!({"tool": "read_file"})),
        // Actionable run with repeated denied_action + validation failure + human decision.
        SourceEvent::new(
            "act-1",
            "run.started",
            "2026-12-06T05:00:00Z",
            SourceType::Pincher,
            "intent/act",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-act-1"),
        SourceEvent::new(
            "act-2",
            "action.denied",
            "2026-12-06T05:00:05Z",
            SourceType::Decapod,
            "intent/act",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-act-1")
        .with_payload(json!({"tool": "git_push", "reason": "requires validation"})),
        // Duplicate denied_action for same (repo:amnion, run-act-1, denied_action, git_push)!
        SourceEvent::new(
            "act-3",
            "action.denied",
            "2026-12-06T05:00:06Z",
            SourceType::Decapod,
            "intent/act",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-act-1")
        .with_payload(json!({"tool": "git_push", "reason": "requires validation"})),
        SourceEvent::new(
            "act-4",
            "validation.failed",
            "2026-12-06T05:00:07Z",
            SourceType::Decapod,
            "intent/act",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-act-1")
        .with_payload(json!({"validation_id": "val-1", "errors": ["clippy failed"]})),
        SourceEvent::new(
            "act-5",
            "approval.requested",
            "2026-12-06T05:00:08Z",
            SourceType::Pincher,
            "intent/act",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-act-1")
        .with_payload(json!({"decision_id": "dec-9", "reason": "Need human sign-off"})),
    ]);

    assert!(AttentionNotificationPolicy::is_ordinary_agent_activity(
        "work.progress"
    ));
    assert!(!AttentionNotificationPolicy::is_ordinary_agent_activity(
        "action.denied"
    ));

    let inbox = reducer.state().attention_inbox();
    assert_eq!(inbox.repo_count, 2);
    // Ordinary activity repo produced zero inbox items!
    assert!(!inbox.items.iter().any(|item| item.repo_id == "repo:calm"));

    // Exact dedupe keys (`repo_id:run_id:kind:decision_id`) and exact counts:
    assert_eq!(inbox.denied_action_count, 1);
    assert_eq!(inbox.validation_failure_count, 1);
    assert_eq!(inbox.human_decision_count, 3); // 1 decision + 1 validation failure + 1 deduped denied action

    let denied = inbox
        .items
        .iter()
        .find(|i| i.kind == AttentionKind::DeniedAction)
        .expect("denied action inbox item");
    assert_eq!(
        denied.dedupe_key,
        "repo:amnion:run-act-1:denied_action:git_push"
    );
    assert_eq!(denied.observation_count, 2);

    let dec = inbox
        .items
        .iter()
        .find(|i| i.kind == AttentionKind::HumanDecision)
        .expect("human decision inbox item");
    assert_eq!(dec.dedupe_key, "repo:amnion:run-act-1:human_decision:dec-9");

    let val = inbox
        .items
        .iter()
        .find(|i| i.kind == AttentionKind::ValidationFailure)
        .expect("validation failure inbox item");
    assert_eq!(
        val.dedupe_key,
        "repo:amnion:run-act-1:validation_failure:val-1"
    );
}
