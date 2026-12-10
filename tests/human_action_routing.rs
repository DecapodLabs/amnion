use amnion::actions::{
    ActionAckStatus, ActionCorrelation, ActionOperation, ActionReceipt, ActionReceiptAck,
    ActionRouter, DecisionAction, DecisionSubmissionRequest, ERR_CLOUD_AUTHORITY_UNVERIFIED,
    ERR_LOCAL_AUTHORITY_RECEIPT_REQUIRED, GuardedActionRouter, PendingAckLifecycle,
    PendingActionRequest, PincherActionRouter, ReadOnlyActionRouter, ReceiptAckOutcome,
    ReceiptAckRejection, ReceiptState,
};
use amnion::app::{App, DetailTab, InputMode, Verbosity};
use amnion::events::{RequestMode, SourceEvent, SourceFreshness, SourceType, now_iso8601};
use amnion::projection::{Attention, DecisionState, IntentStatus, ProjectionEngine, Reducer};
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    request_id_header: Option<String>,
    body: String,
}

struct MockHttpServer {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedHttpRequest>>>,
    handle: thread::JoinHandle<()>,
}

fn spawn_scripted_http_server(responses: Vec<(u16, String)>) -> MockHttpServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        for (status, resp_body) in responses {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            reader.read_line(&mut request_line).expect("request line");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_string();
            let path = parts.next().unwrap_or_default().to_string();

            let mut content_len = 0usize;
            let mut req_id_header = None;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).expect("header");
                let trimmed = header.trim();
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let key_lower = k.trim().to_ascii_lowercase();
                    if key_lower == "content-length" {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if key_lower == "x-amnion-request-id" {
                        req_id_header = Some(v.trim().to_string());
                    }
                }
            }

            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body_buf).expect("body");
            }
            let body = String::from_utf8_lossy(&body_buf).into_owned();

            captured_bg.lock().unwrap().push(CapturedHttpRequest {
                method,
                path,
                request_id_header: req_id_header,
                body,
            });

            let reason = match status {
                200 => "OK",
                202 => "Accepted",
                403 => "Forbidden",
                404 => "Not Found",
                408 => "Request Timeout",
                501 => "Not Implemented",
                503 => "Service Unavailable",
                504 => "Gateway Timeout",
                _ => "Error",
            };
            let reply = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(reply.as_bytes()).expect("write reply");
            let _ = stream.flush();
        }
    });

    MockHttpServer {
        base_url: format!("http://{addr}"),
        captured,
        handle,
    }
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn make_ack(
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
        authority_basis: Some("decapod.trusted_decision_channel.v1".to_string()),
        external_decision_id: pending.decision_id.clone(),
        expires_at: Some("2026-12-06T14:00:00Z".to_string()),
        issued_at: "2026-12-05T14:00:10Z".to_string(),
        authoritative_source: SourceType::Decapod,
    }
    .with_computed_sha256()
}

struct CorrelatedEchoRouter {
    state: ReceiptState,
    fixed_ts: Option<String>,
}

impl CorrelatedEchoRouter {
    fn queued(ts: Option<&str>) -> Self {
        Self {
            state: ReceiptState::Requested,
            fixed_ts: ts.map(str::to_owned),
        }
    }

    fn receipt(
        &self,
        action_kind: &str,
        run_id: Option<&str>,
        decision_id: Option<&str>,
        corr: &ActionCorrelation,
    ) -> ActionReceipt {
        ActionReceipt {
            request_id: corr
                .request_id
                .clone()
                .unwrap_or_else(|| "req-echo-fallback".to_string()),
            action_kind: action_kind.to_string(),
            intent_id: corr.intent_id.clone(),
            run_id: run_id.map(str::to_owned).or_else(|| corr.run_id.clone()),
            session_id: corr.session_id.clone(),
            work_unit_id: corr.work_unit_id.clone(),
            decision_id: decision_id.map(str::to_owned),
            state: self.state,
            message: format!("{action_kind} routed to Pincher"),
            timestamp: self.fixed_ts.clone().unwrap_or_else(now_iso8601),
            authoritative: false,
        }
    }
}

impl ActionRouter for CorrelatedEchoRouter {
    fn submit_intent(&self, _repo: &Path, _prompt: &str) -> ActionReceipt {
        self.receipt("submit_intent", None, None, &ActionCorrelation::default())
    }

    fn decide(
        &self,
        _repo: &Path,
        run_id: &str,
        decision_id: &str,
        action: DecisionAction,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        self.receipt(
            &format!("decide.{}", action.as_str()),
            Some(run_id),
            Some(decision_id),
            &ActionCorrelation::default(),
        )
    }

    fn decide_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        decision_id: &str,
        action: DecisionAction,
        _comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.receipt(
            &format!("decide.{}", action.as_str()),
            Some(run_id),
            Some(decision_id),
            correlation,
        )
    }

    fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
        self.receipt(
            "send_message",
            Some(run_id),
            None,
            &ActionCorrelation::default(),
        )
    }

    fn cancel_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        self.receipt(
            "cancel_run",
            Some(run_id),
            None,
            &ActionCorrelation::default(),
        )
    }

    fn cancel_run_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.receipt("cancel_run", Some(run_id), None, correlation)
    }

    fn pause_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        self.receipt(
            "pause_run",
            Some(run_id),
            None,
            &ActionCorrelation::default(),
        )
    }

    fn pause_run_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.receipt("pause_run", Some(run_id), None, correlation)
    }

    fn resume_run(&self, _repo: &Path, run_id: &str, _message: Option<&str>) -> ActionReceipt {
        self.receipt(
            "resume_run",
            Some(run_id),
            None,
            &ActionCorrelation::default(),
        )
    }

    fn resume_run_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        _message: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.receipt("resume_run", Some(run_id), None, correlation)
    }

    fn handoff_accept(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        self.receipt(
            "handoff_accept",
            Some(run_id),
            Some(handoff_id),
            &ActionCorrelation::default(),
        )
    }

    fn handoff_accept_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.receipt(
            "handoff_accept",
            Some(run_id),
            Some(handoff_id),
            correlation,
        )
    }

    fn handoff_reject(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
    ) -> ActionReceipt {
        self.receipt(
            "handoff_reject",
            Some(run_id),
            Some(handoff_id),
            &ActionCorrelation::default(),
        )
    }

    fn handoff_reject_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        handoff_id: &str,
        _comment: Option<&str>,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.receipt(
            "handoff_reject",
            Some(run_id),
            Some(handoff_id),
            correlation,
        )
    }
}

fn seed_correlated_approval_engine() -> ProjectionEngine {
    let mut engine = Reducer::new();
    let mut created = SourceEvent::new(
        "ev-c1",
        "intent.created",
        "2026-12-05T14:00:00Z",
        SourceType::Pincher,
        "intent/human-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_payload(json!({"title": "Governed human-action routing", "commit_sha": "rev-abc123"}));
    created.decapod_session_id = Some("sess-6".to_string());
    created.work_unit_id = Some("wu-6".to_string());

    let mut approval_req = SourceEvent::new(
        "ev-c2",
        "approval.requested",
        "2026-12-05T14:00:02Z",
        SourceType::Pincher,
        "intent/human-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_payload(json!({
        "decision_id": "dec-6",
        "canonical_decision_id": "canon-dec-6",
        "reason": "Confirm release promotion gate"
    }));
    approval_req.decapod_session_id = Some("sess-6".to_string());
    approval_req.work_unit_id = Some("wu-6".to_string());

    engine.apply_batch(vec![created, approval_req]);
    engine
}

#[test]
fn pincher_http_routes_match_live_server_and_handle_unavailable_and_authority_failures() {
    let server = spawn_scripted_http_server(vec![
        (
            202,
            json!({"request_id": "req-dec-1", "message": "decision queued"}).to_string(),
        ),
        (
            200,
            json!({"request_id": "req-msg-1", "message": "message accepted"}).to_string(),
        ),
        (404, json!({"error": "pause not implemented"}).to_string()),
        (501, json!({"error": "handoff not implemented"}).to_string()),
        (403, json!({"error": "authority denied"}).to_string()),
        (
            503,
            json!({"error": "decapod authority unavailable"}).to_string(),
        ),
        (504, json!({"error": "upstream timeout"}).to_string()),
    ]);

    let router = PincherActionRouter::new(None, Some(server.base_url.clone()), None);
    let corr = ActionCorrelation {
        intent_id: Some("intent/human-6".to_string()),
        run_id: Some("run-42".to_string()),
        session_id: Some("sess-42".to_string()),
        work_unit_id: Some("wu-42".to_string()),
        request_id: Some("req-dec-1".to_string()),
        subject_rev: Some("sha-deadbeef".to_string()),
        actor: Some("human:alex".to_string()),
        repo_id: Some("repo:amnion".to_string()),
        custody_id: Some("sess-42".to_string()),
        scope: Some("decision:dec-99".to_string()),
    };

    // 1. decide -> POST /v1/runs/{run_id}/decisions (NOT /decisions/{decision_id})
    let dec_receipt = router.decide_correlated(
        Path::new("/tmp/repo"),
        "run-42",
        "dec-99",
        DecisionAction::Approve,
        Some("Verified exact subject"),
        &corr,
    );
    assert_eq!(dec_receipt.state, ReceiptState::Requested);
    assert!(!dec_receipt.authoritative);
    assert_eq!(dec_receipt.intent_id.as_deref(), Some("intent/human-6"));
    assert_eq!(dec_receipt.run_id.as_deref(), Some("run-42"));
    assert_eq!(dec_receipt.session_id.as_deref(), Some("sess-42"));
    assert_eq!(dec_receipt.work_unit_id.as_deref(), Some("wu-42"));
    assert_eq!(dec_receipt.request_id, "req-dec-1");

    // 2. send_message -> POST /v1/runs/{run_id}/message (NOT /messages)
    let mut msg_corr = corr.clone();
    msg_corr.request_id = Some("req-msg-1".to_string());
    let msg_receipt = router.send_message_correlated(
        Path::new("/tmp/repo"),
        "run-42",
        "Check migration rollback",
        &msg_corr,
    );
    assert_eq!(msg_receipt.state, ReceiptState::Acknowledged);
    assert!(!msg_receipt.authoritative);

    // 3. pause -> 404 returns Unavailable (not Rejected, never mutates state)
    let pause_receipt = router.pause_run_correlated(Path::new("/tmp/repo"), "run-42", &corr);
    assert_eq!(pause_receipt.state, ReceiptState::Unavailable);
    assert!(!pause_receipt.authoritative);

    // 4. handoff_accept -> 501 returns Unavailable
    let handoff_receipt = router.handoff_accept_correlated(
        Path::new("/tmp/repo"),
        "run-42",
        "hoff-7",
        Some("LGTM"),
        &corr,
    );
    assert_eq!(handoff_receipt.state, ReceiptState::Unavailable);
    assert!(!handoff_receipt.authoritative);

    // 5. 403 -> Rejected (authority denial)
    let denied_receipt =
        router.handoff_reject_correlated(Path::new("/tmp/repo"), "run-42", "hoff-7", None, &corr);
    assert_eq!(denied_receipt.state, ReceiptState::Rejected);
    assert!(!denied_receipt.authoritative);

    // 6. 503 -> Unavailable (authority service unavailable)
    let unavail_receipt = router.cancel_run_correlated(Path::new("/tmp/repo"), "run-42", &corr);
    assert_eq!(unavail_receipt.state, ReceiptState::Unavailable);
    assert!(!unavail_receipt.authoritative);

    // 7. 504 -> TimedOut
    let timeout_receipt =
        router.resume_run_correlated(Path::new("/tmp/repo"), "run-42", None, &corr);
    assert_eq!(timeout_receipt.state, ReceiptState::TimedOut);
    assert!(!timeout_receipt.authoritative);

    server.handle.join().expect("server thread");

    let reqs = server.captured.lock().unwrap();
    assert_eq!(reqs.len(), 7);

    // Verify decide path + body contract
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/v1/runs/run-42/decisions");
    assert_eq!(reqs[0].request_id_header.as_deref(), Some("req-dec-1"));
    let dec_body: Value = serde_json::from_str(&reqs[0].body).expect("decide json");
    assert_eq!(dec_body["decision_id"], "dec-99");
    assert_eq!(dec_body["action"], "approve");
    assert_eq!(dec_body["request_id"], "req-dec-1");
    assert_eq!(dec_body["subject_rev"], "sha-deadbeef");
    assert_eq!(dec_body["intent_id"], "intent/human-6");
    assert_eq!(dec_body["session_id"], "sess-42");
    assert_eq!(dec_body["work_unit_id"], "wu-42");

    // Verify send_message path + body contract
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].path, "/v1/runs/run-42/message");
    let msg_body: Value = serde_json::from_str(&reqs[1].body).expect("message json");
    assert_eq!(msg_body["message"], "Check migration rollback");
    assert_eq!(msg_body["request_id"], "req-msg-1");

    // Verify pause & handoff routes
    assert_eq!(reqs[2].path, "/v1/runs/run-42/pause");
    assert_eq!(reqs[3].path, "/v1/runs/run-42/handoff");
    let handoff_accept_body: Value = serde_json::from_str(&reqs[3].body).expect("handoff json");
    assert_eq!(handoff_accept_body["handoff_id"], "hoff-7");
    assert_eq!(handoff_accept_body["action"], "accept");
    assert_eq!(handoff_accept_body["subject_rev"], "sha-deadbeef");

    assert_eq!(reqs[4].path, "/v1/runs/run-42/handoff");
    let handoff_reject_body: Value = serde_json::from_str(&reqs[4].body).expect("handoff json");
    assert_eq!(handoff_reject_body["action"], "reject");

    // Disconnect / unreachable port returns Unavailable safely without panicking.
    let dead_router = PincherActionRouter::new(None, Some("http://127.0.0.1:9".to_string()), None);
    let disconnect_receipt = dead_router.pause_run_correlated(Path::new("."), "run-42", &corr);
    assert_eq!(disconnect_receipt.state, ReceiptState::Unavailable);
    assert!(!disconnect_receipt.authoritative);
}

#[test]
fn keypress_confirmations_register_pending_actions_without_optimistic_approval_or_promotion() {
    let mut engine = seed_correlated_approval_engine();
    let mut app = App::new(engine.state().projections());
    app.set_actor("human:alex");
    let router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:00:05Z"));

    // ReadOnly mode blocks pause, cancel, approve, handoff locally via GuardedActionRouter.
    for blocked_key in ['a', 'x', 'c', 'p', 'u', 'h', 'H'] {
        app.handle_key_with_router_and_reducer(
            key(KeyCode::Char(blocked_key)),
            &router,
            Path::new("."),
            &mut engine,
        );
        assert_eq!(app.input_mode, InputMode::Normal);
    }
    assert!(engine.ack_ledger().pending_requests().is_empty());

    // Switch to GovernedChange via 'm'.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('m')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert_eq!(app.request_mode, RequestMode::GovernedChange);

    // Esc cancels confirmation modal cleanly without dispatching.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('p')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(app.input_mode, InputMode::ConfirmPause { .. }));
    app.handle_key_with_router_and_reducer(key(KeyCode::Esc), &router, Path::new("."), &mut engine);
    assert_eq!(app.input_mode, InputMode::Normal);
    assert!(engine.ack_ledger().pending_requests().is_empty());

    // Confirm Approve via 'a' + Enter -> registers PendingActionRequest with full correlation.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('a')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(app.input_mode, InputMode::ConfirmDecision { .. }));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert_eq!(app.input_mode, InputMode::Normal);

    let pending_list = engine.ack_ledger().pending_requests();
    assert_eq!(pending_list.len(), 1);
    let pending = pending_list[0].clone();
    assert_eq!(pending.operation, ActionOperation::Approve);
    assert_eq!(pending.intent_id, "intent/human-6");
    assert_eq!(pending.run_id.as_deref(), Some("run-6"));
    assert_eq!(pending.session_id.as_deref(), Some("sess-6"));
    assert_eq!(pending.work_unit_id.as_deref(), Some("wu-6"));
    assert_eq!(pending.decision_id.as_deref(), Some("dec-6"));
    assert_eq!(pending.subject_rev, "rev-abc123");
    assert_eq!(pending.state, PendingAckLifecycle::Pending);

    // PROHIBITED OPTIMISTIC TRANSITIONS: pending -> approved and ready -> promoted MUST NOT happen!
    let proj_after_dispatch = engine.state().projection("intent/human-6").unwrap();
    assert_eq!(proj_after_dispatch.status, IntentStatus::WaitingApproval);
    assert_eq!(proj_after_dispatch.attention, Attention::Approval);
    assert!(proj_after_dispatch.has_open_decision());
    assert!(!proj_after_dispatch.is_pr_ready());

    // Non-Decapod Pincher `run.ready` + `approval.granted` CANNOT promote or approve!
    let spoofed_ack = make_ack("rcpt-spoof-6", &pending, ActionAckStatus::Accepted);
    engine.apply(
        SourceEvent::new(
            "ev-spoof-approve",
            "approval.granted",
            "2026-12-05T14:00:08Z",
            SourceType::Pincher,
            "intent/human-6",
        )
        .with_run("run-6")
        .with_payload(json!({ "receipt": spoofed_ack })),
    );
    engine.apply(
        SourceEvent::new(
            "ev-spoof-ready",
            "run.ready",
            "2026-12-05T14:00:09Z",
            SourceType::Pincher,
            "intent/human-6",
        )
        .with_run("run-6")
        .with_payload(json!({"pr_ready": true})),
    );
    let proj_after_spoof = engine.state().projection("intent/human-6").unwrap();
    assert!(proj_after_spoof.has_open_decision());
    assert_eq!(proj_after_spoof.status, IntentStatus::WaitingApproval);
    assert!(!proj_after_spoof.is_pr_ready());

    // Authoritative Decapod `approval.granted` with Pincher's nested receipt shape settles approval!
    let valid_ack = make_ack("rcpt-auth-6", &pending, ActionAckStatus::Accepted);
    let mut auth_event = SourceEvent::new(
        "ev-auth-approve",
        "approval.granted",
        "2026-12-05T14:00:10Z",
        SourceType::Decapod,
        "intent/human-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_payload(json!({
        "receipt": {
            "receipt_id": valid_ack.receipt_id,
            "receipt_sha256": valid_ack.receipt_sha256,
            "canonical_ack_sha256": valid_ack.receipt_sha256,
            "authority_basis": "decapod.trusted_decision_channel.v1",
            "external_decision_id": "canon-dec-6",
            "expires_at": "2026-12-06T14:00:00Z",
            "actor": valid_ack.actor,
            "repo_id": valid_ack.repo_id,
            "subject_rev": valid_ack.subject_rev,
            "action": "approve",
            "scope": valid_ack.scope,
            "custody_id": valid_ack.custody_id,
            "request_id": valid_ack.request_id,
            "decision_id": "dec-6",
            "decided_at": "2026-12-05T14:00:10Z"
        }
    }));
    auth_event.decapod_session_id = Some("sess-6".to_string());
    auth_event.work_unit_id = Some("wu-6".to_string());

    engine.apply(auth_event);

    let proj_after_ack = engine.state().projection("intent/human-6").unwrap();
    assert!(!proj_after_ack.has_open_decision());
    assert_eq!(
        proj_after_ack.pending_decisions[0].state,
        DecisionState::Granted
    );
    assert_eq!(proj_after_ack.status, IntentStatus::Working);
    // STILL not pr_ready without a canonical ValidationReceipt!
    assert!(!proj_after_ack.is_pr_ready());
}

#[test]
fn timeout_transitions_cleanly_rejects_late_receipt_and_allows_correlated_safe_retry() {
    let mut engine = seed_correlated_approval_engine();
    let mut app = App::new(engine.state().projections());
    app.set_actor("human:alex");
    let router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:00:05Z"));

    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('m')),
        &router,
        Path::new("."),
        &mut engine,
    );
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('a')),
        &router,
        Path::new("."),
        &mut engine,
    );
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );

    let first_req = engine.ack_ledger().pending_requests()[0].clone();
    assert_eq!(first_req.state, PendingAckLifecycle::Pending);

    // Before timeout (10s elapsed < 30s default) -> still pending.
    assert!(
        engine
            .expire_timed_out_actions("2026-12-05T14:00:15Z")
            .is_empty()
    );

    // After timeout (45s elapsed >= 30s default) -> TimedOut { elapsed_ms: 45_000 }.
    let expired = engine.expire_timed_out_actions("2026-12-05T14:00:50Z");
    assert_eq!(expired, vec![first_req.request_id.clone()]);
    assert_eq!(
        engine
            .ack_ledger()
            .get(&first_req.request_id)
            .unwrap()
            .state,
        PendingAckLifecycle::TimedOut { elapsed_ms: 45_000 }
    );

    // Mirror timeout on App and verify projected governance state is STILL unchanged!
    app.expire_timed_out_actions("2026-12-05T14:00:50Z");
    assert_eq!(
        app.action_receipts.last().unwrap().state,
        ReceiptState::TimedOut
    );
    let proj_timed_out = engine.state().projection("intent/human-6").unwrap();
    assert_eq!(proj_timed_out.status, IntentStatus::WaitingApproval);
    assert!(proj_timed_out.has_open_decision());

    // Late receipt for the timed-out request MUST be safely rejected!
    let late_ack = make_ack(
        "rcpt-late-after-timeout",
        &first_req,
        ActionAckStatus::Accepted,
    );
    assert!(matches!(
        engine.apply_action_receipt_ack(late_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::RequestAlreadyTerminal { ref state })
            if state.contains("timed_out")
    ));
    assert!(
        engine
            .state()
            .projection("intent/human-6")
            .unwrap()
            .has_open_decision()
    );

    // Safe retry via App links `retry_of_request_id` automatically and carries full correlation!
    let retry_router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:01:00Z"));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('a')),
        &retry_router,
        Path::new("."),
        &mut engine,
    );
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &retry_router,
        Path::new("."),
        &mut engine,
    );

    let retry_req = engine
        .ack_ledger()
        .pending_requests()
        .into_iter()
        .find(|r| r.request_id != first_req.request_id)
        .expect("retry request registered")
        .clone();
    assert_eq!(
        retry_req.retry_of_request_id.as_deref(),
        Some(first_req.request_id.as_str())
    );
    assert_eq!(retry_req.intent_id, "intent/human-6");
    assert_eq!(retry_req.run_id.as_deref(), Some("run-6"));
    assert_eq!(retry_req.session_id.as_deref(), Some("sess-6"));
    assert_eq!(retry_req.work_unit_id.as_deref(), Some("wu-6"));
    assert_eq!(retry_req.state, PendingAckLifecycle::Pending);

    // Authoritative receipt for the retried request succeeds!
    let retry_ack = make_ack("rcpt-retry-ok", &retry_req, ActionAckStatus::Accepted);
    assert_eq!(
        engine.apply_action_receipt_ack(retry_ack),
        ReceiptAckOutcome::Acknowledged {
            request_id: retry_req.request_id.clone(),
            receipt_id: "rcpt-retry-ok".to_string(),
            operation: ActionOperation::Approve,
        }
    );
    assert!(
        !engine
            .state()
            .projection("intent/human-6")
            .unwrap()
            .has_open_decision()
    );
}

#[test]
fn correlation_mismatch_invalid_digest_expired_ack_and_handoff_pause_receipts() {
    let mut engine = Reducer::new();
    let mut created = SourceEvent::new(
        "ev-hp1",
        "intent.created",
        "2026-12-05T15:00:00Z",
        SourceType::Pincher,
        "intent/hp-1",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-hp-1")
    .with_payload(json!({"title": "Handoff & Pause", "commit_sha": "rev-hp1"}));
    created.decapod_session_id = Some("sess-hp-1".to_string());
    created.work_unit_id = Some("wu-hp-1".to_string());

    let mut handoff_req = SourceEvent::new(
        "ev-hp2",
        "handoff.requested",
        "2026-12-05T15:00:02Z",
        SourceType::Pincher,
        "intent/hp-1",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-hp-1")
    .with_payload(json!({"handoff_id": "hoff-99"}));
    handoff_req.decapod_session_id = Some("sess-hp-1".to_string());
    handoff_req.work_unit_id = Some("wu-hp-1".to_string());
    engine.apply_batch(vec![created, handoff_req]);

    let mut app = App::new(engine.state().projections());
    app.set_actor("human:alex");
    let router = CorrelatedEchoRouter::queued(Some("2026-12-05T15:00:05Z"));

    // Switch to GovernedChange, press 'h' -> ConfirmHandoff(accept=true) -> Enter.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('m')),
        &router,
        Path::new("."),
        &mut engine,
    );
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('h')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(
        app.input_mode,
        InputMode::ConfirmHandoff { accept: true, .. }
    ));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );

    // Projection handoff must STILL be unconfirmed ("requested", authoritative=false) before ack!
    let proj_before = engine.state().projection("intent/hp-1").unwrap();
    assert_eq!(proj_before.attention, Attention::HandoffDecision);
    assert!(!proj_before.custody.handoff.as_ref().unwrap().authoritative);

    let pending = engine.ack_ledger().pending_requests()[0].clone();
    assert_eq!(pending.operation, ActionOperation::HandoffAccept);

    // 1. Wrong session_id correlation MUST be rejected.
    let mut wrong_session = make_ack("rcpt-bad-sess", &pending, ActionAckStatus::Accepted);
    wrong_session.session_id = Some("sess-other".to_string());
    assert!(matches!(
        engine.apply_action_receipt_ack(wrong_session),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::CorrelationMismatch { ref field, .. })
            if field == "session_id"
    ));

    // 2. Wrong work_unit_id correlation MUST be rejected.
    let mut wrong_wu = make_ack("rcpt-bad-wu", &pending, ActionAckStatus::Accepted);
    wrong_wu.work_unit_id = Some("wu-other".to_string());
    assert!(matches!(
        engine.apply_action_receipt_ack(wrong_wu),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::CorrelationMismatch { ref field, .. })
            if field == "work_unit_id"
    ));

    // 3. Invalid canonical_ack_sha256 format MUST be rejected.
    let mut bad_canonical = make_ack("rcpt-bad-canon", &pending, ActionAckStatus::Accepted);
    bad_canonical.canonical_ack_sha256 = Some("not-a-hex-digest".to_string());
    assert!(matches!(
        engine.apply_action_receipt_ack(bad_canonical),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::InvalidReceiptFormat(ref f))
            if f == "canonical_ack_sha256"
    ));

    // 4. Expired ack (expires_at <= issued_at) MUST be rejected.
    let mut expired_ack = make_ack("rcpt-expired", &pending, ActionAckStatus::Accepted);
    expired_ack.issued_at = "2026-12-05T15:00:10Z".to_string();
    expired_ack.expires_at = Some("2026-12-05T15:00:01Z".to_string());
    assert!(matches!(
        engine.apply_action_receipt_ack(expired_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::StaleOrUnavailableReceipt(_))
    ));

    // 5. Valid Decapod `handoff.accepted` event settles handoff cleanly!
    let valid_handoff_ack = make_ack("rcpt-hoff-ok", &pending, ActionAckStatus::Accepted);
    let mut handoff_event = SourceEvent::new(
        "ev-hp-auth",
        "handoff.accepted",
        "2026-12-05T15:00:12Z",
        SourceType::Decapod,
        "intent/hp-1",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-hp-1")
    .with_payload(json!({ "receipt": valid_handoff_ack }));
    handoff_event.decapod_session_id = Some("sess-hp-1".to_string());
    handoff_event.work_unit_id = Some("wu-hp-1".to_string());
    engine.apply(handoff_event);

    let proj_after = engine.state().projection("intent/hp-1").unwrap();
    assert_eq!(proj_after.attention, Attention::None);
    let handoff = proj_after.custody.handoff.as_ref().unwrap();
    assert_eq!(handoff.state, "accepted");
    assert!(handoff.authoritative);

    // 6. Pause confirmation ('p' + Enter) + authoritative Decapod Pause ack.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('p')),
        &router,
        Path::new("."),
        &mut engine,
    );
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );
    let pause_pending = engine
        .ack_ledger()
        .pending_requests()
        .into_iter()
        .find(|r| r.operation == ActionOperation::Pause)
        .expect("pause pending")
        .clone();
    let pause_ack = make_ack("rcpt-pause-ok", &pause_pending, ActionAckStatus::Accepted);
    assert_eq!(
        engine.apply_action_receipt_ack(pause_ack),
        ReceiptAckOutcome::Acknowledged {
            request_id: pause_pending.request_id,
            receipt_id: "rcpt-pause-ok".to_string(),
            operation: ActionOperation::Pause,
        }
    );
    assert_eq!(
        engine.state().projection("intent/hp-1").unwrap().status,
        IntentStatus::Interrupted
    );
}

#[test]
fn guarded_and_readonly_routers_cover_pause_and_handoff_operations() {
    let ro = ReadOnlyActionRouter::fixture();
    let corr = ActionCorrelation {
        intent_id: Some("intent/1".to_string()),
        run_id: Some("run-1".to_string()),
        session_id: Some("sess-1".to_string()),
        work_unit_id: Some("wu-1".to_string()),
        request_id: Some("req-ro-1".to_string()),
        ..ActionCorrelation::default()
    };

    let pause_ro = ro.pause_run_correlated(Path::new("."), "run-1", &corr);
    assert_eq!(pause_ro.state, ReceiptState::Unavailable);
    assert_eq!(pause_ro.session_id.as_deref(), Some("sess-1"));
    assert_eq!(pause_ro.work_unit_id.as_deref(), Some("wu-1"));

    let ha_ro = ro.handoff_accept_correlated(Path::new("."), "run-1", "h-1", None, &corr);
    assert_eq!(ha_ro.state, ReceiptState::Unavailable);

    let hr_ro = ro.handoff_reject_correlated(Path::new("."), "run-1", "h-1", None, &corr);
    assert_eq!(hr_ro.state, ReceiptState::Unavailable);

    // GuardedActionRouter in ReadOnly mode blocks Pause/HandoffAccept/HandoffReject locally.
    let echo = CorrelatedEchoRouter::queued(None);
    let guarded = GuardedActionRouter::new(&echo, RequestMode::ReadOnly);
    assert_eq!(
        guarded
            .pause_run_correlated(Path::new("."), "run-1", &corr)
            .state,
        ReceiptState::Rejected
    );
    assert_eq!(
        guarded
            .handoff_accept_correlated(Path::new("."), "run-1", "h-1", None, &corr)
            .state,
        ReceiptState::Rejected
    );
    assert_eq!(
        guarded
            .handoff_reject_correlated(Path::new("."), "run-1", "h-1", None, &corr)
            .state,
        ReceiptState::Rejected
    );
}

#[test]
fn calm_default_view_hides_raw_receipts_while_progressive_detail_shows_correlation_and_modals_render()
 {
    let mut engine = seed_correlated_approval_engine();
    let mut app = App::new(engine.state().projections());
    app.set_actor("human:alex");
    let router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:00:05Z"));

    // Dispatch an approve request so there is an active pending action in `app.ack_ledger`.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('m')),
        &router,
        Path::new("."),
        &mut engine,
    );
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('a')),
        &router,
        Path::new("."),
        &mut engine,
    );
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );
    let req_id = app.action_receipts.last().unwrap().request_id.clone();

    let render_text = |app: &App| -> String {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal.draw(|frame| ui::draw(frame, app)).expect("draw");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    };

    // 1. Calm default view (Quiet + !detail_open): shows concise `[Requested] Approve` without raw correlation tuples.
    assert_eq!(app.verbosity, Verbosity::Quiet);
    assert!(!app.detail_open);
    let calm_screen = render_text(&app);
    assert!(calm_screen.contains("[Requested] Approve"));
    assert!(!calm_screen.contains("corr: intent="));
    assert!(!calm_screen.contains("work_unit="));

    // 2. Progressive detail (detail_open = true): surfaces raw request_id + full correlation tuple.
    app.detail_open = true;
    let detail_screen = render_text(&app);
    assert!(detail_screen.contains(&req_id));
    assert!(detail_screen.contains("session=sess-6"));
    assert!(detail_screen.contains("work_unit=wu-6"));

    // 3. Events tab also renders raw receipts cleanly.
    app.active_tab = DetailTab::Events;
    let events_screen = render_text(&app);
    assert!(events_screen.contains(&req_id));

    // 4. ConfirmPause and ConfirmHandoff modals render without panic.
    app.active_tab = DetailTab::Summary;
    app.input_mode = InputMode::ConfirmPause {
        run_id: "run-6".to_string(),
    };
    let pause_modal = render_text(&app);
    assert!(pause_modal.contains("Confirm Pause Run"));

    app.input_mode = InputMode::ConfirmHandoff {
        run_id: "run-6".to_string(),
        handoff_id: "hoff-1".to_string(),
        accept: true,
        comment: "ship it".to_string(),
    };
    let handoff_modal = render_text(&app);
    assert!(handoff_modal.contains("Confirm Accept Handoff"));
}

#[test]
fn deny_cancel_resume_and_handoff_reject_confirmations_and_duplicate_replay_guards() {
    let mut engine = seed_correlated_approval_engine();
    // Also add a requested handoff on the same intent so HandoffReject can be exercised cleanly.
    let mut handoff_req = SourceEvent::new(
        "ev-c3-handoff",
        "handoff.requested",
        "2026-12-05T14:00:03Z",
        SourceType::Pincher,
        "intent/human-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_payload(json!({"handoff_id": "hoff-6"}));
    handoff_req.decapod_session_id = Some("sess-6".to_string());
    handoff_req.work_unit_id = Some("wu-6".to_string());
    engine.apply(handoff_req);

    let mut app = App::new(engine.state().projections());
    app.set_actor("human:alex");
    let router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:00:05Z"));

    // Switch to GovernedChange via 'm'.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('m')),
        &router,
        Path::new("."),
        &mut engine,
    );

    // 1. Deny ('x' + Enter) -> registers PendingActionRequest(Deny) without mutating projection.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('x')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(
        app.input_mode,
        InputMode::ConfirmDecision {
            action: DecisionAction::Deny,
            ..
        }
    ));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );

    // 2. ConfirmCancel ('c' + Enter) -> registers PendingActionRequest(Cancel).
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('c')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(app.input_mode, InputMode::ConfirmCancel { .. }));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );

    // 3. ResumeRun ('u' + Enter) -> registers PendingActionRequest(Resume).
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('u')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(app.input_mode, InputMode::ResumeRun { .. }));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );

    // 4. ConfirmHandoff reject ('H' + Enter) -> registers PendingActionRequest(HandoffReject).
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('H')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(
        app.input_mode,
        InputMode::ConfirmHandoff { accept: false, .. }
    ));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );

    let pending_all: Vec<PendingActionRequest> = engine
        .ack_ledger()
        .pending_requests()
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(pending_all.len(), 4);

    // None of the 4 dispatches optimistically mutated decision or handoff!
    let proj_before = engine.state().projection("intent/human-6").unwrap();
    assert!(proj_before.has_open_decision());
    assert!(!proj_before.custody.handoff.as_ref().unwrap().authoritative);

    let deny_req = pending_all
        .iter()
        .find(|r| r.operation == ActionOperation::Deny)
        .unwrap()
        .clone();
    let reject_req = pending_all
        .iter()
        .find(|r| r.operation == ActionOperation::HandoffReject)
        .unwrap()
        .clone();
    let cancel_req = pending_all
        .iter()
        .find(|r| r.operation == ActionOperation::Cancel)
        .unwrap()
        .clone();

    // Authoritative Decapod `approval.denied` nested receipt settles Deny.
    let deny_ack = make_ack("rcpt-deny-6", &deny_req, ActionAckStatus::Accepted);
    let mut deny_ev = SourceEvent::new(
        "ev-auth-deny",
        "approval.denied",
        "2026-12-05T14:00:11Z",
        SourceType::Decapod,
        "intent/human-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_payload(json!({ "receipt": deny_ack }));
    deny_ev.decapod_session_id = Some("sess-6".to_string());
    deny_ev.work_unit_id = Some("wu-6".to_string());
    engine.apply(deny_ev);
    assert_eq!(
        engine
            .state()
            .projection("intent/human-6")
            .unwrap()
            .pending_decisions[0]
            .state,
        DecisionState::Denied
    );

    // Duplicate of rcpt-deny-6 is safely rejected as DuplicateReceipt.
    assert_eq!(
        engine.apply_action_receipt_ack(deny_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::DuplicateReceipt {
            receipt_id: "rcpt-deny-6".to_string(),
        })
    );

    // Replay of rcpt-deny-6 ID against cancel_req is safely rejected as ReplayDetected.
    let replayed = make_ack("rcpt-deny-6", &cancel_req, ActionAckStatus::Accepted);
    assert_eq!(
        engine.apply_action_receipt_ack(replayed),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::ReplayDetected {
            receipt_id: "rcpt-deny-6".to_string(),
        })
    );

    // Authoritative Decapod `handoff.rejected` nested receipt settles HandoffReject.
    let reject_ack = make_ack("rcpt-hoff-rej-6", &reject_req, ActionAckStatus::Accepted);
    let mut rej_ev = SourceEvent::new(
        "ev-auth-hoff-rej",
        "handoff.rejected",
        "2026-12-05T14:00:12Z",
        SourceType::Decapod,
        "intent/human-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_payload(json!({ "receipt": reject_ack }));
    rej_ev.decapod_session_id = Some("sess-6".to_string());
    rej_ev.work_unit_id = Some("wu-6".to_string());
    engine.apply(rej_ev);

    let proj_after = engine.state().projection("intent/human-6").unwrap();
    let handoff = proj_after.custody.handoff.as_ref().unwrap();
    assert_eq!(handoff.state, "rejected");
    assert!(handoff.authoritative);
    assert_eq!(proj_after.attention, Attention::HandoffDecision);
}

fn render_screen_text(app: &App, width: u16, height: u16) -> String {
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
fn decision_submission_dto_and_router_forward_optional_policy_receipt_envelope() {
    let without = DecisionSubmissionRequest::new("/tmp/repo", "dec-2294", "approve");
    let raw_without = serde_json::to_value(&without).expect("serialize without");
    assert!(
        raw_without.get("policy_receipt_envelope").is_none(),
        "policy_receipt_envelope must be omitted when None"
    );

    let envelope = r#"{"schema_version":2,"kind":"local_webauthn","assertion":"sig-2294"}"#;
    let with_env = DecisionSubmissionRequest::new("/tmp/repo", "dec-2294", "approve")
        .with_policy_receipt_envelope(Some(envelope));
    let raw_with = serde_json::to_value(&with_env).expect("serialize with");
    assert_eq!(raw_with["policy_receipt_envelope"], envelope);

    let server = spawn_scripted_http_server(vec![
        (
            202,
            r#"{"request_id":"req-bare","message":"queued without envelope"}"#.to_string(),
        ),
        (
            202,
            r#"{"request_id":"req-webauthn","message":"queued with webauthn receipt"}"#.to_string(),
        ),
    ]);

    let router = PincherActionRouter::new(None, Some(server.base_url.clone()), None);
    let corr_bare = ActionCorrelation {
        intent_id: Some("intent/2294".to_string()),
        run_id: Some("run-2294".to_string()),
        request_id: Some("req-bare".to_string()),
        subject_rev: Some("sha-2294".to_string()),
        ..ActionCorrelation::default()
    };
    let receipt_bare = router.decide_with_policy_receipt(
        Path::new("/tmp/repo"),
        "run-2294",
        "dec-2294",
        DecisionAction::Approve,
        Some("bare attempt"),
        None,
        &corr_bare,
    );
    assert_eq!(receipt_bare.state, ReceiptState::Requested);
    assert!(!receipt_bare.authoritative);

    let corr_signed = ActionCorrelation {
        request_id: Some("req-webauthn".to_string()),
        ..corr_bare
    };
    let receipt_signed = router.decide_with_policy_receipt(
        Path::new("/tmp/repo"),
        "run-2294",
        "dec-2294",
        DecisionAction::Approve,
        Some("signed webauthn"),
        Some(envelope),
        &corr_signed,
    );
    assert_eq!(receipt_signed.state, ReceiptState::Requested);
    assert!(!receipt_signed.authoritative);

    server.handle.join().expect("server thread");

    let reqs = server.captured.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].path, "/v1/runs/run-2294/decisions");
    let body0: Value = serde_json::from_str(&reqs[0].body).expect("body0 json");
    assert!(
        body0.get("policy_receipt_envelope").is_none(),
        "HTTP body must omit policy_receipt_envelope when None"
    );
    assert_eq!(body0["decision_id"], "dec-2294");
    assert_eq!(body0["action"], "approve");

    let body1: Value = serde_json::from_str(&reqs[1].body).expect("body1 json");
    assert_eq!(body1["policy_receipt_envelope"], envelope);
    assert_eq!(body1["decision_id"], "dec-2294");
    assert_eq!(body1["action"], "approve");
}

#[test]
fn projection_and_tui_render_cloud_portal_and_local_webauthn_consent_channels() {
    // 1. Cloud portal decision (nested Pincher `payload.decision` format with `?governance_request=` URL).
    let cloud_url =
        "https://portal.decapod.test/?governance_request=gov-2294&project_id=DecapodLabs%2Famnion";
    let cloud_events = vec![
        SourceEvent::new(
            "ev-c1",
            "intent.created",
            "2026-12-10T10:00:00Z",
            SourceType::Pincher,
            "intent/cloud-2294",
        )
        .with_run("run-cloud-2294")
        .with_payload(json!({"title": "Cloud proof contract transition"})),
        SourceEvent::new(
            "ev-c2",
            "approval.requested",
            "2026-12-10T10:00:01Z",
            SourceType::Decapod,
            "intent/cloud-2294",
        )
        .with_run("run-cloud-2294")
        .with_payload(json!({
            "decision": {
                "decision_id": "dec-cloud-2294",
                "category": "repository_contract_transition",
                "rationale": "Cloud Portal authorization required for proof contract transition",
                "options": [
                    {"id": "approve", "label": "Verify Cloud approval & resume"},
                    {"id": "deny", "label": "Reject transition"}
                ],
                "scope": "repo.pr-readiness.v1",
                "consent_channel": "cloud_portal",
                "consent_url": cloud_url,
                "cloud_request_id": "gov-2294"
            }
        })),
    ];

    let cloud_state = Reducer::new().reduce(cloud_events);
    let cloud_proj = cloud_state
        .projection("intent/cloud-2294")
        .expect("cloud projection");
    assert_eq!(cloud_proj.pending_decisions.len(), 1);
    let cloud_dec = &cloud_proj.pending_decisions[0];
    assert_eq!(cloud_dec.consent_channel.as_deref(), Some("cloud_portal"));
    assert_eq!(cloud_dec.consent_url.as_deref(), Some(cloud_url));
    assert_eq!(cloud_dec.cloud_request_id.as_deref(), Some("gov-2294"));
    assert!(cloud_dec.is_cloud_portal());

    let mut cloud_app = App::new(cloud_state.projections());
    cloud_app.verbosity = Verbosity::Detailed;
    let summary_text = render_screen_text(&cloud_app, 140, 36);
    assert!(
        summary_text.contains("cloud_portal"),
        "summary should render cloud_portal consent_channel:\n{summary_text}"
    );
    assert!(
        summary_text.contains("?governance_request=gov-2294"),
        "summary should render Cloud Portal ?governance_request= URL:\n{summary_text}"
    );

    // Open decision modal and confirm channel + URL render cleanly.
    let router = ReadOnlyActionRouter::fixture();
    cloud_app.handle_key_with_router(key(KeyCode::Char('m')), &router, Path::new("."));
    cloud_app.handle_key_with_router(key(KeyCode::Char('a')), &router, Path::new("."));
    let modal_text = render_screen_text(&cloud_app, 120, 36);
    assert!(
        modal_text.contains("cloud_portal"),
        "decision modal should display cloud_portal:\n{modal_text}"
    );
    assert!(
        modal_text.contains("?governance_request=gov-2294"),
        "decision modal should display ?governance_request= URL:\n{modal_text}"
    );

    // 2. Local / local_webauthn decision renders `decapod govern policy request` WebAuthn guidance.
    for channel in ["local", "local_webauthn"] {
        let local_events = vec![
            SourceEvent::new(
                format!("ev-l1-{channel}"),
                "intent.created",
                "2026-12-10T10:01:00Z",
                SourceType::Pincher,
                format!("intent/{channel}"),
            )
            .with_run(format!("run-{channel}"))
            .with_payload(json!({"title": "Local WebAuthn contract transition"})),
            SourceEvent::new(
                format!("ev-l2-{channel}"),
                "approval.requested",
                "2026-12-10T10:01:01Z",
                SourceType::Decapod,
                format!("intent/{channel}"),
            )
            .with_run(format!("run-{channel}"))
            .with_payload(json!({
                "decision_id": format!("dec-{channel}"),
                "decision_kind": "repository_contract_transition",
                "reason": "Local passkey/WebAuthn policy receipt required",
                "consent_channel": channel,
                "scope": "repo.pr-readiness.v1",
                "options": ["approve", "deny"]
            })),
        ];
        let local_state = Reducer::new().reduce(local_events);
        let local_proj = local_state
            .projection(&format!("intent/{channel}"))
            .expect("local projection");
        assert!(local_proj.pending_decisions[0].is_local_webauthn_channel());

        let mut local_app = App::new(local_state.projections());
        let local_summary = render_screen_text(&local_app, 140, 36);
        assert!(
            local_summary.contains("decapod govern policy request"),
            "summary should display WebAuthn guidance for {channel}:\n{local_summary}"
        );

        local_app.handle_key_with_router(key(KeyCode::Char('m')), &router, Path::new("."));
        local_app.handle_key_with_router(key(KeyCode::Char('a')), &router, Path::new("."));
        let local_modal = render_screen_text(&local_app, 120, 36);
        assert!(
            local_modal.contains(channel),
            "modal should display channel {channel}:\n{local_modal}"
        );
        assert!(
            local_modal.contains("decapod govern policy request"),
            "modal should display WebAuthn guidance for {channel}:\n{local_modal}"
        );
    }
}

#[test]
fn fail_closed_local_and_cloud_authority_rejections_keep_modal_open_and_unverified() {
    // 1. LOCAL_AUTHORITY_RECEIPT_REQUIRED -> fail closed, keep modal open, allow attaching receipt and retrying.
    let local_server = spawn_scripted_http_server(vec![
        (
            403,
            r#"{"code":"LOCAL_AUTHORITY_RECEIPT_REQUIRED","error":"LOCAL_AUTHORITY_RECEIPT_REQUIRED: initiate native local_webauthn approval via `decapod govern policy request`","status":403}"#.to_string(),
        ),
        (
            202,
            r#"{"request_id":"req-retry-ok","message":"queued signed receipt for Decapod reconciliation"}"#.to_string(),
        ),
    ]);
    let local_router = PincherActionRouter::new(None, Some(local_server.base_url.clone()), None);
    let local_events = vec![
        SourceEvent::new(
            "ev-fc-1",
            "intent.created",
            "2026-12-10T10:02:00Z",
            SourceType::Pincher,
            "intent/fc-local",
        )
        .with_run("run-fc-local")
        .with_payload(json!({"title": "Local fail-closed gate"})),
        SourceEvent::new(
            "ev-fc-2",
            "approval.requested",
            "2026-12-10T10:02:01Z",
            SourceType::Decapod,
            "intent/fc-local",
        )
        .with_run("run-fc-local")
        .with_payload(json!({
            "decision_id": "dec-fc-local",
            "decision_kind": "repository_contract_transition",
            "reason": "Requires WebAuthn policy receipt",
            "consent_channel": "local_webauthn"
        })),
    ];
    let local_state = Reducer::new().reduce(local_events);
    let mut local_app = App::new(local_state.projections());
    local_app.handle_key_with_router(
        key(KeyCode::Char('m')),
        &local_router,
        Path::new("/tmp/repo"),
    );
    local_app.handle_key_with_router(
        key(KeyCode::Char('a')),
        &local_router,
        Path::new("/tmp/repo"),
    );
    // Bare approval attempt (no policy_receipt_envelope) -> Pincher returns 403 LOCAL_AUTHORITY_RECEIPT_REQUIRED.
    local_app.handle_key_with_router(key(KeyCode::Enter), &local_router, Path::new("/tmp/repo"));

    assert_eq!(local_app.action_receipts.len(), 1);
    assert_eq!(local_app.action_receipts[0].state, ReceiptState::Rejected);
    assert!(!local_app.action_receipts[0].authoritative);
    assert_eq!(
        local_app.action_receipts[0].authority_error_code(),
        Some(ERR_LOCAL_AUTHORITY_RECEIPT_REQUIRED)
    );
    // Projection remains strictly WaitingApproval (never optimistically authorized!).
    let proj = local_app.selected_projection().expect("proj");
    assert_eq!(proj.status, IntentStatus::WaitingApproval);
    assert_eq!(proj.attention, Attention::Approval);
    assert!(proj.has_open_decision());
    // Decision modal remains open displaying the fail-closed error and focusing receipt input!
    assert!(matches!(
        local_app.input_mode,
        InputMode::ConfirmDecision {
            editing_receipt: true,
            last_error: Some(_),
            ..
        }
    ));
    let modal_after_reject = render_screen_text(&local_app, 120, 36);
    assert!(
        modal_after_reject.contains("LOCAL_AUTHORITY_RECEIPT_REQUIRED"),
        "modal should display LOCAL_AUTHORITY_RECEIPT_REQUIRED:\n{modal_after_reject}"
    );
    assert!(
        modal_after_reject.contains("NOT authorized"),
        "modal should explicitly state not authorized:\n{modal_after_reject}"
    );
    assert!(
        modal_after_reject.contains("decapod govern policy request"),
        "modal should display WebAuthn recovery command:\n{modal_after_reject}"
    );

    // User enters a receipt file path / envelope and resubmits cleanly.
    for ch in "/tmp/webauthn-receipt.json".chars() {
        local_app.handle_key_with_router(
            key(KeyCode::Char(ch)),
            &local_router,
            Path::new("/tmp/repo"),
        );
    }
    local_app.handle_key_with_router(key(KeyCode::Enter), &local_router, Path::new("/tmp/repo"));
    assert_eq!(local_app.input_mode, InputMode::Normal);
    assert_eq!(local_app.action_receipts.len(), 2);
    assert_eq!(local_app.action_receipts[1].state, ReceiptState::Requested);
    assert!(!local_app.action_receipts[1].authoritative);

    local_server.handle.join().expect("local server");
    let local_reqs = local_server.captured.lock().unwrap();
    assert_eq!(local_reqs.len(), 2);
    let first_body: Value = serde_json::from_str(&local_reqs[0].body).expect("first body");
    assert!(first_body.get("policy_receipt_envelope").is_none());
    let second_body: Value = serde_json::from_str(&local_reqs[1].body).expect("second body");
    assert_eq!(
        second_body["policy_receipt_envelope"],
        "/tmp/webauthn-receipt.json"
    );

    // 2. CLOUD_AUTHORITY_UNVERIFIED -> fail closed, keep modal open with Cloud Portal URL & error.
    let cloud_url = "https://portal.decapod.test/?governance_request=gov-unverified";
    let cloud_server = spawn_scripted_http_server(vec![(
        403,
        r#"{"code":"CLOUD_AUTHORITY_UNVERIFIED","error":"CLOUD_AUTHORITY_UNVERIFIED: no verified Cloud decision","status":403}"#.to_string(),
    )]);
    let cloud_router = PincherActionRouter::new(None, Some(cloud_server.base_url.clone()), None);
    let cloud_events = vec![
        SourceEvent::new(
            "ev-fc-c1",
            "intent.created",
            "2026-12-10T10:03:00Z",
            SourceType::Pincher,
            "intent/fc-cloud",
        )
        .with_run("run-fc-cloud")
        .with_payload(json!({"title": "Cloud fail-closed gate"})),
        SourceEvent::new(
            "ev-fc-c2",
            "approval.requested",
            "2026-12-10T10:03:01Z",
            SourceType::Decapod,
            "intent/fc-cloud",
        )
        .with_run("run-fc-cloud")
        .with_payload(json!({
            "decision_id": "dec-fc-cloud",
            "decision_kind": "repository_contract_transition",
            "reason": "Cloud portal decision required",
            "consent_channel": "cloud_portal",
            "consent_url": cloud_url
        })),
    ];
    let cloud_state = Reducer::new().reduce(cloud_events);
    let mut cloud_app = App::new(cloud_state.projections());
    cloud_app.handle_key_with_router(
        key(KeyCode::Char('m')),
        &cloud_router,
        Path::new("/tmp/repo"),
    );
    cloud_app.handle_key_with_router(
        key(KeyCode::Char('a')),
        &cloud_router,
        Path::new("/tmp/repo"),
    );
    cloud_app.handle_key_with_router(key(KeyCode::Enter), &cloud_router, Path::new("/tmp/repo"));

    cloud_server.handle.join().expect("cloud server");

    assert_eq!(cloud_app.action_receipts.len(), 1);
    assert_eq!(cloud_app.action_receipts[0].state, ReceiptState::Rejected);
    assert!(!cloud_app.action_receipts[0].authoritative);
    assert_eq!(
        cloud_app.action_receipts[0].authority_error_code(),
        Some(ERR_CLOUD_AUTHORITY_UNVERIFIED)
    );
    let cproj = cloud_app.selected_projection().expect("cloud proj");
    assert_eq!(cproj.status, IntentStatus::WaitingApproval);
    assert_eq!(cproj.attention, Attention::Approval);
    assert!(cproj.has_open_decision());
    assert!(matches!(
        cloud_app.input_mode,
        InputMode::ConfirmDecision {
            last_error: Some(_),
            ..
        }
    ));

    let cloud_modal = render_screen_text(&cloud_app, 120, 36);
    assert!(
        cloud_modal.contains("CLOUD_AUTHORITY_UNVERIFIED"),
        "cloud modal should display CLOUD_AUTHORITY_UNVERIFIED:\n{cloud_modal}"
    );
    assert!(
        cloud_modal.contains("?governance_request=gov-unverified"),
        "cloud modal should preserve Cloud Portal deep link:\n{cloud_modal}"
    );
    assert!(
        cloud_modal.contains("NOT authorized"),
        "cloud modal should explicitly indicate unverified fail-closed state:\n{cloud_modal}"
    );
}
