use amnion::actions::{
    ActionAckStatus, ActionCorrelation, ActionOperation, ActionReceipt, ActionReceiptAck,
    ActionRouter, GuardedActionRouter, PendingAckLifecycle, PendingActionRequest,
    PincherActionRouter, ReadOnlyActionRouter, ReceiptAckOutcome, ReceiptAckRejection,
    ReceiptState,
};
use amnion::app::{App, DetailTab, InputMode, Verbosity};
use amnion::events::{RequestMode, SourceEvent, SourceFreshness, SourceType, now_iso8601};
use amnion::projection::{Attention, IntentStatus, OperationalState, ProjectionEngine, Reducer};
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
        authority_basis: Some("decapod.session_control.v1".to_string()),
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

    fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
        self.receipt(
            "send_message",
            Some(run_id),
            None,
            &ActionCorrelation::default(),
        )
    }

    fn send_message_correlated(
        &self,
        _repo: &Path,
        run_id: &str,
        _message: &str,
        correlation: &ActionCorrelation,
    ) -> ActionReceipt {
        self.receipt("send_message", Some(run_id), None, correlation)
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

fn seed_correlated_session_engine() -> ProjectionEngine {
    let mut engine = Reducer::new();
    let mut created = SourceEvent::new(
        "ev-c1",
        "intent.created",
        "2026-12-05T14:00:00Z",
        SourceType::Pincher,
        "intent/session-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_candidate_sha("rev-abc123")
    .with_accepted_rev("main@100")
    .with_payload(json!({"title": "Session-native autonomous run", "commit_sha": "rev-abc123"}));
    created.decapod_session_id = Some("sess-6".to_string());
    created.work_unit_id = Some("wu-6".to_string());

    let mut working = SourceEvent::new(
        "ev-c2",
        "autonomous.repair.started",
        "2026-12-05T14:00:02Z",
        SourceType::Decapod,
        "intent/session-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_candidate_sha("rev-abc123")
    .with_accepted_rev("main@100")
    .with_payload(json!({
        "summary": "Kernel-adjudicated contract repair in progress",
        "from_contract": "v1",
        "to_contract": "v2",
        "disposition": "admitted"
    }));
    working.decapod_session_id = Some("sess-6".to_string());
    working.work_unit_id = Some("wu-6".to_string());

    engine.apply_batch(vec![created, working]);
    engine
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
fn pincher_http_routes_match_live_server_for_optional_session_controls() {
    let server = spawn_scripted_http_server(vec![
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
        intent_id: Some("intent/session-6".to_string()),
        run_id: Some("run-42".to_string()),
        session_id: Some("sess-42".to_string()),
        work_unit_id: Some("wu-42".to_string()),
        request_id: Some("req-msg-1".to_string()),
        subject_rev: Some("sha-deadbeef".to_string()),
        actor: Some("human:alex".to_string()),
        repo_id: Some("repo:amnion".to_string()),
        custody_id: Some("sess-42".to_string()),
        scope: Some("run:run-42".to_string()),
    };

    // 1. send_message -> POST /v1/runs/{run_id}/message
    let msg_receipt = router.send_message_correlated(
        Path::new("/tmp/repo"),
        "run-42",
        "Check migration rollback",
        &corr,
    );
    assert_eq!(msg_receipt.state, ReceiptState::Acknowledged);
    assert!(!msg_receipt.authoritative);
    assert_eq!(msg_receipt.intent_id.as_deref(), Some("intent/session-6"));
    assert_eq!(msg_receipt.run_id.as_deref(), Some("run-42"));
    assert_eq!(msg_receipt.session_id.as_deref(), Some("sess-42"));
    assert_eq!(msg_receipt.work_unit_id.as_deref(), Some("wu-42"));
    assert_eq!(msg_receipt.request_id, "req-msg-1");

    // 2. pause -> 404 returns Unavailable (not Rejected, never mutates state)
    let pause_receipt = router.pause_run_correlated(Path::new("/tmp/repo"), "run-42", &corr);
    assert_eq!(pause_receipt.state, ReceiptState::Unavailable);
    assert!(!pause_receipt.authoritative);

    // 3. handoff_accept -> 501 returns Unavailable
    let handoff_receipt = router.handoff_accept_correlated(
        Path::new("/tmp/repo"),
        "run-42",
        "hoff-7",
        Some("LGTM"),
        &corr,
    );
    assert_eq!(handoff_receipt.state, ReceiptState::Unavailable);
    assert!(!handoff_receipt.authoritative);

    // 4. 403 -> Rejected (authority denial)
    let denied_receipt =
        router.handoff_reject_correlated(Path::new("/tmp/repo"), "run-42", "hoff-7", None, &corr);
    assert_eq!(denied_receipt.state, ReceiptState::Rejected);
    assert!(!denied_receipt.authoritative);

    // 5. 503 -> Unavailable (authority service unavailable)
    let unavail_receipt = router.cancel_run_correlated(Path::new("/tmp/repo"), "run-42", &corr);
    assert_eq!(unavail_receipt.state, ReceiptState::Unavailable);
    assert!(!unavail_receipt.authoritative);

    // 6. 504 -> TimedOut
    let timeout_receipt =
        router.resume_run_correlated(Path::new("/tmp/repo"), "run-42", None, &corr);
    assert_eq!(timeout_receipt.state, ReceiptState::TimedOut);
    assert!(!timeout_receipt.authoritative);

    server.handle.join().expect("server thread");

    let reqs = server.captured.lock().unwrap();
    assert_eq!(reqs.len(), 6);

    // Verify send_message path + body contract
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/v1/runs/run-42/message");
    assert_eq!(reqs[0].request_id_header.as_deref(), Some("req-msg-1"));
    let msg_body: Value = serde_json::from_str(&reqs[0].body).expect("message json");
    assert_eq!(msg_body["message"], "Check migration rollback");
    assert_eq!(msg_body["request_id"], "req-msg-1");
    assert_eq!(msg_body["intent_id"], "intent/session-6");
    assert_eq!(msg_body["session_id"], "sess-42");
    assert_eq!(msg_body["work_unit_id"], "wu-42");

    // Verify pause & handoff routes
    assert_eq!(reqs[1].path, "/v1/runs/run-42/pause");
    assert_eq!(reqs[2].path, "/v1/runs/run-42/handoff");
    let handoff_accept_body: Value = serde_json::from_str(&reqs[2].body).expect("handoff json");
    assert_eq!(handoff_accept_body["handoff_id"], "hoff-7");
    assert_eq!(handoff_accept_body["action"], "accept");
    assert_eq!(handoff_accept_body["subject_rev"], "sha-deadbeef");

    assert_eq!(reqs[3].path, "/v1/runs/run-42/handoff");
    let handoff_reject_body: Value = serde_json::from_str(&reqs[3].body).expect("handoff json");
    assert_eq!(handoff_reject_body["action"], "reject");

    // Disconnect / unreachable port returns Unavailable safely without panicking.
    let dead_router = PincherActionRouter::new(None, Some("http://127.0.0.1:9".to_string()), None);
    let disconnect_receipt = dead_router.pause_run_correlated(Path::new("."), "run-42", &corr);
    assert_eq!(disconnect_receipt.state, ReceiptState::Unavailable);
    assert!(!disconnect_receipt.authoritative);
}

#[test]
fn optional_controls_register_pending_actions_without_optimistic_mutation_and_no_approval_keys() {
    let mut engine = seed_correlated_session_engine();
    let mut app = App::new(engine.state().projections());
    app.set_actor("human:alex");
    let router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:00:05Z"));

    // ReadOnly mode blocks all mutating optional controls locally via GuardedActionRouter.
    // Legacy approval keys ('a', 'x') are no-ops and NEVER open any approval modal.
    for blocked_key in ['a', 'x', 'r', 'c', 'p', 'u', 'h', 'H'] {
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

    // Even in GovernedChange, 'a' and 'x' NEVER open approval/decision modals.
    for removed_key in ['a', 'x'] {
        app.handle_key_with_router_and_reducer(
            key(KeyCode::Char(removed_key)),
            &router,
            Path::new("."),
            &mut engine,
        );
        assert_eq!(app.input_mode, InputMode::Normal);
    }
    assert!(engine.ack_ledger().pending_requests().is_empty());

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

    // Optional conversation ('r' + text + Enter) dispatches send_message without mutating governance state.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('r')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(app.input_mode, InputMode::ReplyMessage { .. }));
    for ch in "Keep migrations reversible".chars() {
        app.handle_key_with_router_and_reducer(
            key(KeyCode::Char(ch)),
            &router,
            Path::new("."),
            &mut engine,
        );
    }
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Enter),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert_eq!(app.input_mode, InputMode::Normal);
    assert_eq!(
        app.action_receipts.last().unwrap().action_kind,
        "send_message"
    );
    assert!(!app.action_receipts.last().unwrap().authoritative);

    // Confirm Pause via 'p' + Enter -> registers PendingActionRequest with full correlation.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('p')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(app.input_mode, InputMode::ConfirmPause { .. }));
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
    assert_eq!(pending.operation, ActionOperation::Pause);
    assert_eq!(pending.intent_id, "intent/session-6");
    assert_eq!(pending.run_id.as_deref(), Some("run-6"));
    assert_eq!(pending.session_id.as_deref(), Some("sess-6"));
    assert_eq!(pending.work_unit_id.as_deref(), Some("wu-6"));
    assert_eq!(pending.subject_rev, "main@100");
    assert_eq!(pending.state, PendingAckLifecycle::Pending);

    // PROHIBITED OPTIMISTIC TRANSITIONS: local Pause request MUST NOT mark run Interrupted or VerifiedDelivery!
    let proj_after_dispatch = engine.state().projection("intent/session-6").unwrap();
    assert_eq!(
        proj_after_dispatch.operational_state,
        OperationalState::AutonomousRepair
    );
    assert_eq!(proj_after_dispatch.status, IntentStatus::AutonomousRepair);
    assert!(!proj_after_dispatch.is_verified_delivery());

    // Non-Decapod Pincher `run.ready` CANNOT establish verified delivery!
    engine.apply(
        SourceEvent::new(
            "ev-spoof-ready",
            "run.ready",
            "2026-12-05T14:00:09Z",
            SourceType::Pincher,
            "intent/session-6",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-6")
        .with_payload(json!({"pr_ready": true})),
    );
    let proj_after_spoof = engine.state().projection("intent/session-6").unwrap();
    assert!(!proj_after_spoof.is_verified_delivery());
    assert!(!proj_after_spoof.is_pr_ready());

    // Authoritative Decapod Pause ack settles pause cleanly.
    let valid_ack = make_ack("rcpt-pause-auth-6", &pending, ActionAckStatus::Accepted);
    assert_eq!(
        engine.apply_action_receipt_ack(valid_ack),
        ReceiptAckOutcome::Acknowledged {
            request_id: pending.request_id.clone(),
            receipt_id: "rcpt-pause-auth-6".to_string(),
            operation: ActionOperation::Pause,
        }
    );

    let proj_after_ack = engine.state().projection("intent/session-6").unwrap();
    assert_eq!(proj_after_ack.status, IntentStatus::Interrupted);
    assert_eq!(
        proj_after_ack.operational_state,
        OperationalState::PausedOrCancelled
    );
    assert!(!proj_after_ack.is_verified_delivery());
}

#[test]
fn timeout_transitions_cleanly_rejects_late_receipt_and_allows_correlated_safe_retry() {
    let mut engine = seed_correlated_session_engine();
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
    let proj_timed_out = engine.state().projection("intent/session-6").unwrap();
    assert_eq!(proj_timed_out.status, IntentStatus::AutonomousRepair);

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
    assert_eq!(
        engine
            .state()
            .projection("intent/session-6")
            .unwrap()
            .status,
        IntentStatus::AutonomousRepair
    );

    // Safe retry via App links `retry_of_request_id` automatically and carries full correlation!
    let retry_router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:01:00Z"));
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('p')),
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
    assert_eq!(retry_req.intent_id, "intent/session-6");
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
            operation: ActionOperation::Pause,
        }
    );
    assert_eq!(
        engine
            .state()
            .projection("intent/session-6")
            .unwrap()
            .status,
        IntentStatus::Interrupted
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
    let mut engine = seed_correlated_session_engine();
    let mut app = App::new(engine.state().projections());
    app.set_actor("human:alex");
    let router = CorrelatedEchoRouter::queued(Some("2026-12-05T14:00:05Z"));

    // Dispatch a Pause request so there is an active pending action in `app.ack_ledger`.
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('m')),
        &router,
        Path::new("."),
        &mut engine,
    );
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
    let req_id = app.action_receipts.last().unwrap().request_id.clone();

    // 1. Calm default view (Quiet + !detail_open): shows concise `[Requested] Pause run` without raw correlation tuples.
    assert_eq!(app.verbosity, Verbosity::Quiet);
    assert!(!app.detail_open);
    let calm_screen = render_screen_text(&app, 120, 40);
    assert!(calm_screen.contains("[Requested] Pause run"));
    assert!(!calm_screen.contains("corr: intent="));
    assert!(!calm_screen.contains("work_unit="));
    // Footer must NOT advertise approval decision keys or passkey prompts.
    assert!(!calm_screen.contains("a/x dec"));
    assert!(!calm_screen.contains("webauthn"));

    // 2. Progressive detail (detail_open = true): surfaces raw request_id + full correlation tuple.
    app.detail_open = true;
    let detail_screen = render_screen_text(&app, 120, 40);
    assert!(detail_screen.contains(&req_id));
    assert!(detail_screen.contains("session=sess-6"));
    assert!(detail_screen.contains("work_unit=wu-6"));

    // 3. Events tab also renders raw receipts cleanly.
    app.active_tab = DetailTab::Events;
    let events_screen = render_screen_text(&app, 120, 40);
    assert!(events_screen.contains(&req_id));

    // 4. ConfirmPause, ReplyMessage, and ConfirmHandoff modals render without panic.
    app.active_tab = DetailTab::Summary;
    app.input_mode = InputMode::ConfirmPause {
        run_id: "run-6".to_string(),
    };
    let pause_modal = render_screen_text(&app, 120, 40);
    assert!(pause_modal.contains("Confirm Pause Run"));

    app.input_mode = InputMode::ReplyMessage {
        run_id: "run-6".to_string(),
        buffer: "Optional context note".to_string(),
    };
    let reply_modal = render_screen_text(&app, 120, 40);
    assert!(reply_modal.contains("Reply to Run (optional conversation)"));

    app.input_mode = InputMode::ConfirmHandoff {
        run_id: "run-6".to_string(),
        handoff_id: "hoff-1".to_string(),
        accept: true,
        comment: "ship it".to_string(),
    };
    let handoff_modal = render_screen_text(&app, 120, 40);
    assert!(handoff_modal.contains("Confirm Accept Handoff"));
}

#[test]
fn cancel_pause_resume_and_handoff_reject_confirmations_and_duplicate_replay_guards() {
    let mut engine = seed_correlated_session_engine();
    let mut handoff_req = SourceEvent::new(
        "ev-c3-handoff",
        "handoff.requested",
        "2026-12-05T14:00:03Z",
        SourceType::Pincher,
        "intent/session-6",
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

    // 1. ConfirmPause ('p' + Enter) -> registers PendingActionRequest(Pause).
    app.handle_key_with_router_and_reducer(
        key(KeyCode::Char('p')),
        &router,
        Path::new("."),
        &mut engine,
    );
    assert!(matches!(app.input_mode, InputMode::ConfirmPause { .. }));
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

    // None of the 4 dispatches optimistically mutated status or handoff!
    let proj_before = engine.state().projection("intent/session-6").unwrap();
    assert_eq!(proj_before.status, IntentStatus::HandedOff);
    assert!(!proj_before.custody.handoff.as_ref().unwrap().authoritative);

    let pause_req = pending_all
        .iter()
        .find(|r| r.operation == ActionOperation::Pause)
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

    // Authoritative Decapod Pause ack settles Pause.
    let pause_ack = make_ack("rcpt-pause-6", &pause_req, ActionAckStatus::Accepted);
    assert_eq!(
        engine.apply_action_receipt_ack(pause_ack.clone()),
        ReceiptAckOutcome::Acknowledged {
            request_id: pause_req.request_id.clone(),
            receipt_id: "rcpt-pause-6".to_string(),
            operation: ActionOperation::Pause,
        }
    );

    // Duplicate of rcpt-pause-6 is safely rejected as DuplicateReceipt.
    assert_eq!(
        engine.apply_action_receipt_ack(pause_ack),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::DuplicateReceipt {
            receipt_id: "rcpt-pause-6".to_string(),
        })
    );

    // Replay of rcpt-pause-6 ID against cancel_req is safely rejected as ReplayDetected.
    let replayed = make_ack("rcpt-pause-6", &cancel_req, ActionAckStatus::Accepted);
    assert_eq!(
        engine.apply_action_receipt_ack(replayed),
        ReceiptAckOutcome::Rejected(ReceiptAckRejection::ReplayDetected {
            receipt_id: "rcpt-pause-6".to_string(),
        })
    );

    // Authoritative Decapod `handoff.rejected` nested receipt settles HandoffReject.
    let reject_ack = make_ack("rcpt-hoff-rej-6", &reject_req, ActionAckStatus::Accepted);
    let mut rej_ev = SourceEvent::new(
        "ev-auth-hoff-rej",
        "handoff.rejected",
        "2026-12-05T14:00:12Z",
        SourceType::Decapod,
        "intent/session-6",
    )
    .with_repo_id("repo:amnion")
    .with_run("run-6")
    .with_payload(json!({ "receipt": reject_ack }));
    rej_ev.decapod_session_id = Some("sess-6".to_string());
    rej_ev.work_unit_id = Some("wu-6".to_string());
    engine.apply(rej_ev);

    let proj_after = engine.state().projection("intent/session-6").unwrap();
    let handoff = proj_after.custody.handoff.as_ref().unwrap();
    assert_eq!(handoff.state, "rejected");
    assert!(handoff.authoritative);
    assert_eq!(proj_after.attention, Attention::HandoffDecision);
}

#[test]
fn legacy_approval_events_never_create_mandatory_approval_routing_or_passkey_prompts() {
    let legacy_events = vec![
        SourceEvent::new(
            "ev-leg-1",
            "intent.created",
            "2026-12-10T10:00:00Z",
            SourceType::Pincher,
            "intent/legacy-2294",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-legacy-2294")
        .with_payload(json!({"title": "Contract transition without mandatory approval"})),
        SourceEvent::new(
            "ev-leg-2",
            "approval.requested",
            "2026-12-10T10:00:01Z",
            SourceType::Decapod,
            "intent/legacy-2294",
        )
        .with_repo_id("repo:amnion")
        .with_run("run-legacy-2294")
        .with_payload(json!({
            "decision": {
                "decision_id": "dec-legacy-2294",
                "category": "repository_contract_transition",
                "rationale": "Legacy proof contract transition payload",
                "consent_channel": "local_webauthn"
            }
        })),
    ];

    let state = Reducer::new().reduce(legacy_events);
    let proj = state
        .projection("intent/legacy-2294")
        .expect("legacy projection");
    assert_eq!(proj.operational_state, OperationalState::AutonomousRepair);
    assert_eq!(proj.status, IntentStatus::AutonomousRepair);
    assert!(!proj.is_verified_delivery());

    let mut app = App::new(state.projections());
    app.verbosity = Verbosity::Detailed;
    let rendered = render_screen_text(&app, 140, 36);
    assert!(rendered.contains("[AUTO:REP]") && rendered.contains("Autonomous repair"));
    assert!(!rendered.contains("decapod govern policy request"));
    assert!(!rendered.contains("local_webauthn"));
    assert!(!rendered.contains("Confirm Approve"));
}
