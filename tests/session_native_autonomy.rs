use amnion::actions::{
    ActionCorrelation, ActionRouter, ContextualRequest, GuardedActionRouter, PincherActionRouter,
    ReceiptState,
};
use amnion::app::{App, DetailTab, InputMode, UiPreferences, Verbosity};
use amnion::decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodSourceMode,
};
use amnion::events::{
    RequestMode, SelectionContext, SelectionEntityKind, SelectionProvenance, SourceEvent,
    SourceFreshness, SourceType,
};
use amnion::fixtures::demo_events;
use amnion::pincher_adapter::{PincherSourceAdapter, PincherSourceConfig};
use amnion::projection::{AttentionCategory, IntentStatus, OperationalState, Reducer};
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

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

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn spawn_intent_submit_server(
    reply_body: String,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut req_line = String::new();
        reader.read_line(&mut req_line).expect("req line");
        let mut content_len = 0usize;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).expect("header");
            let trimmed = header.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).expect("body");
        }
        captured_bg.lock().unwrap().push(format!(
            "{}|{}",
            req_line.trim(),
            String::from_utf8_lossy(&body)
        ));

        let reply = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
            reply_body.len()
        );
        stream.write_all(reply.as_bytes()).expect("write reply");
        let _ = stream.flush();
    });

    (format!("http://{addr}"), captured, handle)
}

fn write_mock_decapod_script(
    dir: &Path,
    observe_workspace_json: &str,
    observe_timeline_json: &str,
    state_resolve_json: &str,
) -> std::path::PathBuf {
    let script_path = dir.join("mock-decapod.sh");
    let ws_file = dir.join("observe_workspace.json");
    let tl_file = dir.join("observe_timeline.json");
    let sr_file = dir.join("state_resolve.json");
    fs::write(&ws_file, observe_workspace_json).expect("write ws json");
    fs::write(&tl_file, observe_timeline_json).expect("write tl json");
    fs::write(&sr_file, state_resolve_json).expect("write sr json");

    let script = format!(
        "#!/bin/sh\n\
         case \"$*\" in\n\
           *observe.workspace*) cat '{}' ;;\n\
           *observe.timeline*) cat '{}' ;;\n\
           *state.resolve*) cat '{}' ;;\n\
           *) echo '{{\"success\":false,\"error\":\"unsupported op\"}}'; exit 1 ;;\n\
         esac\n",
        ws_file.display(),
        tl_file.display(),
        sr_file.display(),
    );
    fs::write(&script_path, script).expect("write mock decapod");
    let mut perms = fs::metadata(&script_path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script_path, perms).expect("chmod");
    script_path
}

#[test]
fn five_operational_states_are_strictly_distinct_across_projection_inbox_json_and_tui() {
    let state = Reducer::new().reduce(demo_events());

    let repair = state
        .projection("fixture/autonomousrepair")
        .expect("autonomous_repair projection");
    let pending = state
        .projection("fixture/authoritativependingproof")
        .expect("authoritative_pending_proof projection");
    let denied = state
        .projection("fixture/deniedorinvalidoperation")
        .expect("denied_or_invalid_operation projection");
    let external = state
        .projection("fixture/externalblocker")
        .expect("external_blocker projection");
    let delivered = state
        .projection("fixture/verifieddelivery")
        .expect("verified_delivery projection");

    assert_eq!(repair.operational_state, OperationalState::AutonomousRepair);
    assert_eq!(
        pending.operational_state,
        OperationalState::AuthoritativePendingProof
    );
    assert_eq!(
        denied.operational_state,
        OperationalState::DeniedOrInvalidOperation
    );
    assert_eq!(
        external.operational_state,
        OperationalState::ExternalBlocker
    );
    assert_eq!(
        delivered.operational_state,
        OperationalState::VerifiedDelivery
    );

    // Only VerifiedDelivery reports verified delivery / PR readiness.
    assert!(!repair.is_verified_delivery());
    assert!(!pending.is_verified_delivery());
    assert!(!denied.is_verified_delivery());
    assert!(!external.is_verified_delivery());
    assert!(delivered.is_verified_delivery());
    assert!(delivered.is_pr_ready());

    // Exact provenance on verified delivery.
    let prov = delivered.provenance();
    assert_eq!(prov.repo_id.as_deref(), Some("repo:amnion-fixture"));
    assert_eq!(prov.session_id.as_deref(), Some("session-01J0-AMNION"));
    assert_eq!(prov.intent_id, "fixture/verifieddelivery");
    assert_eq!(prov.candidate_sha.as_deref(), Some("cand-sha-7f3e"));
    assert_eq!(prov.accepted_rev.as_deref(), Some("base-rev-001"));
    assert_eq!(prov.receipt_id.as_deref(), Some("rcpt-verified-7f3e"));

    // SessionSummary preserves operational_state, verified_delivery, and provenance.
    let summary = delivered.session_summary();
    assert_eq!(
        summary.operational_state,
        OperationalState::VerifiedDelivery
    );
    assert!(summary.verified_delivery);
    assert_eq!(summary.provenance, prov);

    // Inbox keeps external blockers, denied operations, repairs, and pending proof strictly separate.
    let inbox = state.attention_inbox();
    assert!(inbox.external_blocker_count >= 1);
    assert!(inbox.denied_operation_count >= 1);
    assert!(inbox.autonomous_repair_count >= 1);
    assert!(inbox.pending_proof_count >= 1);
    assert!(
        inbox
            .items
            .iter()
            .any(|item| item.category == AttentionCategory::ExternalBlocker
                && item.intent_id == "fixture/externalblocker")
    );
    assert!(inbox.items.iter().any(|item| item.category
        == AttentionCategory::DeniedOrInvalidOperation
        && item.intent_id == "fixture/deniedorinvalidoperation"));

    // Render TUI in narrow (40x12), standard (80x24), and wide (120x40) viewports for all 5 states.
    let mut app = App::new(state.projections());
    for (idx, target_id) in [
        "fixture/autonomousrepair",
        "fixture/authoritativependingproof",
        "fixture/deniedorinvalidoperation",
        "fixture/externalblocker",
        "fixture/verifieddelivery",
    ]
    .iter()
    .enumerate()
    {
        app.apply_preferences(&UiPreferences {
            selected_intent_id: Some((*target_id).to_string()),
            active_tab: DetailTab::Summary,
            verbosity: Verbosity::Detailed,
            detail_open: false,
        });
        assert_eq!(
            app.selected_projection().unwrap().intent_id,
            *target_id,
            "must select {target_id}"
        );
        for (w, h) in [(40, 12), (80, 24), (120, 40)] {
            let screen = render_screen(&app, w, h);
            assert!(
                !screen.contains("Confirm Approve"),
                "state #{idx} ({target_id}) at {w}x{h} must never render Confirm Approve:\n{screen}"
            );
            assert!(
                !screen.contains("decapod govern policy request"),
                "state #{idx} ({target_id}) at {w}x{h} must never render WebAuthn prompt:\n{screen}"
            );
            assert!(
                !screen.contains("a/x dec"),
                "state #{idx} ({target_id}) at {w}x{h} must never advertise a/x decision keys:\n{screen}"
            );
        }
        let wide = render_screen(&app, 120, 40);
        let op_state = app.selected_projection().unwrap().operational_state;
        assert!(
            wide.contains(op_state.text_badge()) && wide.contains(op_state.label()),
            "wide view must show exact operational_state badge '{}' and label '{}':\n{wide}",
            op_state.text_badge(),
            op_state.label()
        );
        assert!(
            wide.contains("Provenance:"),
            "wide view must render exact provenance line:\n{wide}"
        );
    }

    // Verify `amnion --fixture --json` CLI output contains exact operational_state and provenance.
    let output = Command::new(env!("CARGO_BIN_EXE_amnion"))
        .args(["--fixture", "--json"])
        .output()
        .expect("run amnion --fixture --json");
    assert!(
        output.status.success(),
        "amnion --fixture --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let snapshot: Value =
        serde_json::from_slice(&output.stdout).expect("parse amnion json snapshot");
    assert_eq!(snapshot["schema_version"], "amnion.projection.v1");
    let projections = snapshot["projections"]
        .as_array()
        .expect("projections array");
    let find_state = |id: &str| -> String {
        projections
            .iter()
            .find(|p| p["intent_id"] == id)
            .and_then(|p| p["operational_state"].as_str())
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(find_state("fixture/autonomousrepair"), "autonomous_repair");
    assert_eq!(
        find_state("fixture/authoritativependingproof"),
        "authoritative_pending_proof"
    );
    assert_eq!(
        find_state("fixture/deniedorinvalidoperation"),
        "denied_or_invalid_operation"
    );
    assert_eq!(find_state("fixture/externalblocker"), "external_blocker");
    assert_eq!(find_state("fixture/verifieddelivery"), "verified_delivery");
}

#[test]
fn unattended_prompt_to_delivery_with_contract_evolution_and_canonical_readback_zero_human_gates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let events_dir = tmp.path().join("events");
    fs::create_dir_all(&events_dir).expect("mkdir events");

    // 1. Single user prompt submitted via Pincher HTTP API (no human approvals thereafter).
    let (base_url, captured_http, server_handle) = spawn_intent_submit_server(
        json!({
            "request_id": "req-unattended-1",
            "intent_id": "intent/unattended-16",
            "message": "intent queued for session-native autonomous execution"
        })
        .to_string(),
    );
    let router = PincherActionRouter::new(None, Some(base_url), None);
    let submit_receipt = router.submit_intent(
        tmp.path(),
        "Implement session-native autonomous repair and publish once Decapod validates",
    );
    assert_eq!(submit_receipt.state, ReceiptState::Requested);
    assert!(!submit_receipt.authoritative);
    server_handle.join().expect("server thread");
    assert_eq!(captured_http.lock().unwrap().len(), 1);
    assert!(captured_http.lock().unwrap()[0].contains("POST /v1/intents"));

    // 2. Pincher JSONL event stream: session start -> proof-relevant contract evolution -> validation running
    //    -> optimistic non-canonical Pincher run.ready & validation.receipt (MUST BE REJECTED!).
    let events_file = events_dir.join("run-unattended-16.jsonl");
    let stream_events = vec![
        SourceEvent::new(
            "ev-u1",
            "intent.created",
            "2026-12-11T08:00:00Z",
            SourceType::Pincher,
            "intent/unattended-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-unattended-16")
        .with_session("sess-unattended-16")
        .with_candidate_sha("cand-16-v1")
        .with_accepted_rev("main@604ea61")
        .with_payload(json!({"title": "Unattended prompt-to-delivery with contract evolution"})),
        // Proof-relevant contract transition adjudicated autonomously by Decapod kernel (ZERO approval gate!)
        SourceEvent::new(
            "ev-u2",
            "contract.transition.admitted",
            "2026-12-11T08:00:05Z",
            SourceType::Decapod,
            "intent/unattended-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-unattended-16")
        .with_session("sess-unattended-16")
        .with_candidate_sha("cand-16-v2")
        .with_accepted_rev("main@604ea61")
        .with_payload(json!({
            "summary": "Autonomous repair tightened proof contract v1 -> v2 (no weakening)",
            "from_contract": "repo.proof.v1",
            "to_contract": "repo.proof.v2",
            "disposition": "admitted"
        })),
        // Validation starts -> AuthoritativePendingProof
        SourceEvent::new(
            "ev-u3",
            "validation.started",
            "2026-12-11T08:00:10Z",
            SourceType::Decapod,
            "intent/unattended-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-unattended-16")
        .with_session("sess-unattended-16")
        .with_candidate_sha("cand-16-v2")
        .with_accepted_rev("main@604ea61")
        .with_payload(json!({"title": "decapod validate running on cand-16-v2"})),
        // Adversarial optimistic non-canonical Pincher completion claims -> MUST NOT establish verified_delivery!
        SourceEvent::new(
            "ev-u4-optimistic",
            "run.ready",
            "2026-12-11T08:00:15Z",
            SourceType::Pincher,
            "intent/unattended-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-unattended-16")
        .with_session("sess-unattended-16")
        .with_candidate_sha("cand-16-v2")
        .with_accepted_rev("main@604ea61")
        .with_payload(json!({"pr_ready": true, "ready": true})),
        SourceEvent::new(
            "ev-u5-optimistic-receipt",
            "validation.receipt",
            "2026-12-11T08:00:16Z",
            SourceType::Pincher,
            "intent/unattended-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-unattended-16")
        .with_session("sess-unattended-16")
        .with_candidate_sha("cand-16-v2")
        .with_accepted_rev("main@604ea61")
        .with_receipt_id("rcpt-optimistic-pincher")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-optimistic-pincher",
            "receipt_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
            "candidate_sha": "cand-16-v2",
            "accepted_rev": "main@604ea61"
        })),
    ];

    let mut jsonl = String::new();
    for ev in &stream_events {
        jsonl.push_str(&serde_json::to_string(ev).expect("serialize ev"));
        jsonl.push('\n');
    }
    fs::write(&events_file, &jsonl).expect("write jsonl");

    // Ingest via PincherSourceAdapter with strict_repo_scope.
    let mut adapter = PincherSourceAdapter::new(
        PincherSourceConfig::for_repo(tmp.path())
            .with_events_dir(&events_dir)
            .with_expected_repo_id("repo:DecapodLabs/amnion")
            .with_strict_repo_scope(true),
    );
    let poll = adapter.poll();
    assert_eq!(poll.events.len(), 5);

    let mut reducer = Reducer::for_repo("repo:DecapodLabs/amnion");
    // Step through ev-u1 & ev-u2 first to verify AutonomousRepair state mid-flight.
    reducer.apply(poll.events[0].clone());
    reducer.apply(poll.events[1].clone());
    let mid_repair = reducer
        .state()
        .projection("intent/unattended-16")
        .expect("mid repair");
    assert_eq!(
        mid_repair.operational_state,
        OperationalState::AutonomousRepair
    );
    assert_eq!(mid_repair.contract_transitions.len(), 1);
    assert_eq!(mid_repair.contract_transitions[0].disposition, "admitted");
    assert!(
        mid_repair.contract_transitions[0]
            .summary
            .contains("tightened proof contract")
    );

    // Apply validation.started + optimistic Pincher claims -> MUST stay AuthoritativePendingProof!
    for ev in &poll.events[2..] {
        reducer.apply(ev.clone());
    }
    let pre_readback = reducer
        .state()
        .projection("intent/unattended-16")
        .expect("pre readback");
    assert_eq!(
        pre_readback.operational_state,
        OperationalState::AuthoritativePendingProof
    );
    assert!(
        !pre_readback.is_verified_delivery(),
        "optimistic Pincher ready/receipt must NEVER establish verified_delivery"
    );
    assert!(pre_readback.validation_receipt.is_none());

    // 3. Canonical Decapod v0.185.0 CLI readback (`observe.workspace` + `observe.timeline` + `state.resolve`)
    //    establishes VerifiedDelivery with zero human approvals!
    let canonical_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ws_json = json!({
        "success": true,
        "op": "observe.workspace",
        "receipt": { "timestamp": "2026-12-11T08:00:30Z" },
        "result": {
            "snapshot": {
                "repository": { "id": "repo:DecapodLabs/amnion" },
                "session_id": "sess-unattended-16",
                "worktree": {
                    "branch": "agent/antigravity/code_16-unattended",
                    "head_commit": "cand-16-v2"
                },
                "baseline": {
                    "pinned_commit": "main@604ea61"
                }
            },
            "evolution": {
                "intent_lineage": {
                    "intent_id": "intent/unattended-16",
                    "original_intent": "Unattended prompt-to-delivery with contract evolution"
                },
                "validation_receipt": {
                    "present": true,
                    "integrity_valid": true,
                    "forged_or_tampered": false,
                    "revoked": false,
                    "stale_vs_head": false,
                    "fail_count": 0,
                    "pass_count": 12,
                    "verified": true,
                    "publication_ready": true,
                    "receipt_id": "rcpt-decapod-canonical-16",
                    "receipt_sha256": canonical_sha256,
                    "candidate_sha": "cand-16-v2"
                }
            }
        }
    })
    .to_string();
    let tl_json = json!({
        "success": true,
        "op": "observe.timeline",
        "receipt": { "timestamp": "2026-12-11T08:00:30Z" },
        "result": {
            "snapshot": {
                "worktree": { "head_commit": "cand-16-v2" },
                "baseline": { "pinned_commit": "main@604ea61" }
            },
            "entries": []
        }
    })
    .to_string();
    let sr_json = json!({
        "success": true,
        "op": "state.resolve",
        "receipt": { "timestamp": "2026-12-11T08:00:30Z" },
        "result": {
            "resolution": {
                "identity": {
                    "run_id": "run-unattended-16",
                    "session_id": "sess-unattended-16"
                },
                "custody": {
                    "intent_id": "intent/unattended-16",
                    "session_id": "sess-unattended-16"
                },
                "proof": {
                    "proof_states": [
                        { "name": "decapod-validate", "status": "verified_current" }
                    ]
                },
                "blockers": []
            }
        }
    })
    .to_string();

    let mock_bin = write_mock_decapod_script(tmp.path(), &ws_json, &tl_json, &sr_json);
    let enricher = DecapodEnrichmentAdapter::new(
        DecapodEnrichmentConfig::for_repo(tmp.path()).with_decapod_bin(&mock_bin),
    );
    let existing = reducer.state().projections();
    let enrichment = enricher.enrich(&existing);
    assert_eq!(enrichment.source_mode, DecapodSourceMode::CliRpc);
    reducer.apply_batch(enrichment.events.clone());

    let delivered = reducer
        .state()
        .projection("intent/unattended-16")
        .expect("verified delivery projection");
    assert_eq!(
        delivered.operational_state,
        OperationalState::VerifiedDelivery
    );
    assert_eq!(delivered.status, IntentStatus::VerifiedDelivery);
    assert!(delivered.is_verified_delivery());
    assert!(delivered.is_pr_ready());

    // Exact provenance preserved across the entire pipeline.
    let prov = delivered.provenance();
    assert_eq!(prov.repo_id.as_deref(), Some("repo:DecapodLabs/amnion"));
    assert_eq!(prov.session_id.as_deref(), Some("sess-unattended-16"));
    assert_eq!(prov.intent_id, "intent/unattended-16");
    assert_eq!(prov.candidate_sha.as_deref(), Some("cand-16-v2"));
    assert_eq!(prov.accepted_rev.as_deref(), Some("main@604ea61"));
    assert_eq!(
        prov.receipt_id.as_deref(),
        Some("rcpt-decapod-canonical-16")
    );
    assert_eq!(prov.receipt_sha256.as_deref(), Some(canonical_sha256));

    // Headless Ratatui embedding host renders VerifiedDelivery & exact provenance with zero approval prompts.
    let mut app = App::new(reducer.state().projections());
    app.verbosity = Verbosity::Detailed;
    let tui_out = render_screen(&app, 140, 40);
    assert!(tui_out.contains("[DELIV:OK]") && tui_out.contains("Verified delivery"));
    assert!(tui_out.contains("repo:DecapodLabs/amnion"));
    assert!(tui_out.contains("sess-unattended-16"));
    assert!(tui_out.contains("cand-16-v2"));
    assert!(tui_out.contains("main@604ea61"));
    assert!(tui_out.contains("rcpt-decapod-canonical-16"));
    assert!(!tui_out.contains("Confirm Approve"));
    assert!(!tui_out.contains("webauthn"));

    // Embedding CLI host (`amnion --events-dir ... --decapod-bin ... --json`) produces verified_delivery end-to-end!
    let cli_out = Command::new(env!("CARGO_BIN_EXE_amnion"))
        .args([
            "--repo",
            tmp.path().to_str().unwrap(),
            "--events-dir",
            events_dir.to_str().unwrap(),
            "--decapod-bin",
            mock_bin.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run amnion cli");
    assert!(
        cli_out.status.success(),
        "amnion cli failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).expect("parse cli json");
    assert_eq!(cli_json["schema_version"], "amnion.projection.v1");
    let cli_proj = cli_json["projections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["intent_id"] == "intent/unattended-16")
        .expect("cli unattended projection");
    assert_eq!(cli_proj["operational_state"], "verified_delivery");
    assert_eq!(cli_proj["repo_id"], "repo:DecapodLabs/amnion");
    assert_eq!(
        cli_proj["custody"]["decapod_session_id"],
        "sess-unattended-16"
    );
    assert_eq!(cli_proj["commit_sha"], "cand-16-v2");
    assert_eq!(cli_proj["accepted_rev"], "main@604ea61");
    assert_eq!(
        cli_proj["validation_receipt"]["receipt_id"],
        "rcpt-decapod-canonical-16"
    );
}

#[test]
fn adversarial_negatives_replay_late_duplicate_revoked_wrong_repo_denied_external_and_readonly() {
    let mut reducer = Reducer::for_repo("repo:DecapodLabs/amnion");

    // 1. Seed a valid intent on repo:DecapodLabs/amnion.
    reducer.apply(
        SourceEvent::new(
            "ev-neg-1",
            "intent.created",
            "2026-12-11T09:00:00Z",
            SourceType::Pincher,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_candidate_sha("cand-v2")
        .with_accepted_rev("main@200")
        .with_payload(json!({"title": "Adversarial negative suite"})),
    );
    reducer.apply(
        SourceEvent::new(
            "ev-neg-2",
            "validation.started",
            "2026-12-11T09:00:05Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_candidate_sha("cand-v2")
        .with_accepted_rev("main@200"),
    );

    // 2. Wrong-repo event MUST be dropped fail-closed.
    reducer.apply(
        SourceEvent::new(
            "ev-wrong-repo",
            "validation.receipt",
            "2026-12-11T09:00:06Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:evil/other-repo")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_candidate_sha("cand-v2")
        .with_accepted_rev("main@200")
        .with_receipt_id("rcpt-wrong-repo")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-wrong-repo",
            "receipt_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "candidate_sha": "cand-v2",
            "accepted_rev": "main@200",
            "repo_id": "repo:evil/other-repo",
            "session_id": "sess-neg-16",
            "intent_id": "intent/neg-16"
        })),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .is_verified_delivery(),
        "wrong-repo receipt must never establish verified_delivery"
    );

    // 3. Wrong-session delivery receipt MUST be rejected.
    reducer.apply(
        SourceEvent::new(
            "ev-wrong-session",
            "validation.receipt",
            "2026-12-11T09:00:07Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-hijack-99")
        .with_candidate_sha("cand-v2")
        .with_accepted_rev("main@200")
        .with_receipt_id("rcpt-wrong-session")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-wrong-session",
            "receipt_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "candidate_sha": "cand-v2",
            "accepted_rev": "main@200",
            "repo_id": "repo:DecapodLabs/amnion",
            "session_id": "sess-hijack-99",
            "intent_id": "intent/neg-16"
        })),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .is_verified_delivery(),
        "wrong-session receipt must never establish verified_delivery"
    );

    // 4. Late delivery receipt for superseded candidate_sha (cand-v1 vs cand-v2) MUST be rejected.
    reducer.apply(
        SourceEvent::new(
            "ev-late-cand",
            "validation.receipt",
            "2026-12-11T09:00:08Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_candidate_sha("cand-v1")
        .with_accepted_rev("main@200")
        .with_receipt_id("rcpt-late-cand")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-late-cand",
            "receipt_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "candidate_sha": "cand-v1",
            "accepted_rev": "main@200",
            "repo_id": "repo:DecapodLabs/amnion",
            "session_id": "sess-neg-16",
            "intent_id": "intent/neg-16"
        })),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .is_verified_delivery(),
        "late superseded-candidate receipt must never establish verified_delivery"
    );

    // 5. Late delivery receipt for wrong accepted_rev (main@100 vs main@200) MUST be rejected.
    reducer.apply(
        SourceEvent::new(
            "ev-late-rev",
            "validation.receipt",
            "2026-12-11T09:00:09Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_candidate_sha("cand-v2")
        .with_accepted_rev("main@100")
        .with_receipt_id("rcpt-late-rev")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-late-rev",
            "receipt_sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "candidate_sha": "cand-v2",
            "accepted_rev": "main@100",
            "repo_id": "repo:DecapodLabs/amnion",
            "session_id": "sess-neg-16",
            "intent_id": "intent/neg-16"
        })),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .is_verified_delivery(),
        "mismatched accepted_rev receipt must never establish verified_delivery"
    );

    // 6. Stale delivery receipt (SourceFreshness::Stale) MUST be rejected.
    let mut stale_ev = SourceEvent::new(
        "ev-stale-rcpt",
        "validation.receipt",
        "2026-12-11T09:00:10Z",
        SourceType::Decapod,
        "intent/neg-16",
    )
    .with_repo_id("repo:DecapodLabs/amnion")
    .with_run("run-neg-16")
    .with_session("sess-neg-16")
    .with_candidate_sha("cand-v2")
    .with_accepted_rev("main@200")
    .with_receipt_id("rcpt-stale")
    .with_payload(json!({
        "verified": true,
        "publication_ready": true,
        "receipt_id": "rcpt-stale",
        "receipt_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "candidate_sha": "cand-v2",
        "accepted_rev": "main@200",
        "repo_id": "repo:DecapodLabs/amnion",
        "session_id": "sess-neg-16",
        "intent_id": "intent/neg-16"
    }));
    stale_ev.freshness = SourceFreshness::Stale { age_seconds: 600 };
    reducer.apply(stale_ev);
    assert!(
        !reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .is_verified_delivery(),
        "stale receipt must never establish verified_delivery"
    );

    // 7. Valid canonical receipt + proof.passed establishes VerifiedDelivery, then duplicate is idempotently ignored.
    let valid_rcpt_sha = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    reducer.apply(
        SourceEvent::new(
            "ev-proof-ok",
            "proof.passed",
            "2026-12-11T09:00:14Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_candidate_sha("cand-v2")
        .with_accepted_rev("main@200")
        .with_payload(json!({"proof_id": "proof-neg-16", "proof_state": "verified_current", "commit_sha": "cand-v2"})),
    );
    let valid_ev = SourceEvent::new(
        "ev-valid-1",
        "validation.receipt",
        "2026-12-11T09:00:15Z",
        SourceType::Decapod,
        "intent/neg-16",
    )
    .with_repo_id("repo:DecapodLabs/amnion")
    .with_run("run-neg-16")
    .with_session("sess-neg-16")
    .with_candidate_sha("cand-v2")
    .with_accepted_rev("main@200")
    .with_receipt_id("rcpt-valid-1")
    .with_payload(json!({
        "verified": true,
        "publication_ready": true,
        "receipt_id": "rcpt-valid-1",
        "receipt_sha256": valid_rcpt_sha,
        "candidate_sha": "cand-v2",
        "accepted_rev": "main@200",
        "repo_id": "repo:DecapodLabs/amnion",
        "session_id": "sess-neg-16",
        "intent_id": "intent/neg-16"
    }));
    reducer.apply(valid_ev.clone());
    assert_eq!(
        reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .operational_state,
        OperationalState::VerifiedDelivery
    );
    let event_count_before_dup = reducer
        .state()
        .projection("intent/neg-16")
        .unwrap()
        .events
        .len();
    reducer.apply(valid_ev);
    assert_eq!(
        reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .events
            .len(),
        event_count_before_dup,
        "duplicate event must be deduplicated idempotently"
    );

    // 8. Cross-intent replay of rcpt-valid-1 (same receipt_id or sha256) MUST be rejected!
    reducer.apply(
        SourceEvent::new(
            "ev-other-created",
            "intent.created",
            "2026-12-11T09:00:16Z",
            SourceType::Pincher,
            "intent/replay-target",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-replay-target")
        .with_session("sess-replay-target")
        .with_candidate_sha("cand-replay")
        .with_accepted_rev("main@200"),
    );
    reducer.apply(
        SourceEvent::new(
            "ev-replay-attack",
            "validation.receipt",
            "2026-12-11T09:00:17Z",
            SourceType::Decapod,
            "intent/replay-target",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-replay-target")
        .with_session("sess-replay-target")
        .with_candidate_sha("cand-replay")
        .with_accepted_rev("main@200")
        .with_receipt_id("rcpt-valid-1")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-valid-1",
            "receipt_sha256": valid_rcpt_sha,
            "candidate_sha": "cand-replay",
            "accepted_rev": "main@200",
            "repo_id": "repo:DecapodLabs/amnion",
            "session_id": "sess-replay-target",
            "intent_id": "intent/replay-target"
        })),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/replay-target")
            .unwrap()
            .is_verified_delivery(),
        "replayed receipt must be rejected on another intent"
    );

    // 9. Revocation of rcpt-valid-1 immediately demotes intent/neg-16 AND blocks future replay!
    reducer.apply(
        SourceEvent::new(
            "ev-revoke-1",
            "validation.revoked",
            "2026-12-11T09:00:20Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_receipt_id("rcpt-valid-1")
        .with_payload(json!({
            "receipt_id": "rcpt-valid-1",
            "receipt_sha256": valid_rcpt_sha,
            "reason": "Accepted base advanced; receipt superseded and revoked"
        })),
    );
    let after_revoke = reducer.state().projection("intent/neg-16").unwrap();
    assert!(!after_revoke.is_verified_delivery());
    assert_eq!(
        after_revoke.operational_state,
        OperationalState::DeniedOrInvalidOperation
    );

    // Attempting to re-apply the revoked receipt under a new event_id MUST fail closed!
    reducer.apply(
        SourceEvent::new(
            "ev-revoked-replay",
            "validation.receipt",
            "2026-12-11T09:00:25Z",
            SourceType::Decapod,
            "intent/neg-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-neg-16")
        .with_session("sess-neg-16")
        .with_candidate_sha("cand-v2")
        .with_accepted_rev("main@200")
        .with_receipt_id("rcpt-valid-1")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-valid-1",
            "receipt_sha256": valid_rcpt_sha,
            "candidate_sha": "cand-v2",
            "accepted_rev": "main@200",
            "repo_id": "repo:DecapodLabs/amnion",
            "session_id": "sess-neg-16",
            "intent_id": "intent/neg-16"
        })),
    );
    assert!(
        !reducer
            .state()
            .projection("intent/neg-16")
            .unwrap()
            .is_verified_delivery(),
        "revoked receipt must never be re-accepted"
    );

    // 10. Kernel-denied contract weakening -> DeniedOrInvalidOperation (NOT approval UI).
    reducer.apply(
        SourceEvent::new(
            "ev-denied-1",
            "intent.created",
            "2026-12-11T09:01:00Z",
            SourceType::Pincher,
            "intent/denied-weakening",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-denied-1")
        .with_session("sess-denied-1"),
    );
    reducer.apply(
        SourceEvent::new(
            "ev-denied-2",
            "contract.transition.denied",
            "2026-12-11T09:01:05Z",
            SourceType::Decapod,
            "intent/denied-weakening",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-denied-1")
        .with_session("sess-denied-1")
        .with_payload(json!({
            "code": "CONTRACT_WEAKENING_FORBIDDEN",
            "reason": "Candidate attempted to disable required validation check"
        })),
    );
    let denied_proj = reducer
        .state()
        .projection("intent/denied-weakening")
        .unwrap();
    assert_eq!(
        denied_proj.operational_state,
        OperationalState::DeniedOrInvalidOperation
    );
    assert!(!denied_proj.is_verified_delivery());

    // 11. Genuine external blocker -> ExternalBlocker (NEVER converted into mandatory Decapod approval UI).
    reducer.apply(
        SourceEvent::new(
            "ev-ext-1",
            "intent.created",
            "2026-12-11T09:02:00Z",
            SourceType::Pincher,
            "intent/ext-prereq",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-ext-1")
        .with_session("sess-ext-1"),
    );
    reducer.apply(
        SourceEvent::new(
            "ev-ext-2",
            "external.blocker",
            "2026-12-11T09:02:05Z",
            SourceType::Decapod,
            "intent/ext-prereq",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-ext-1")
        .with_session("sess-ext-1")
        .with_payload(json!({
            "blocker_id": "ext-cred-01",
            "kind": "missing_credential",
            "summary": "Cloud registry push token is absent in CI environment",
            "remediation": "Provision CI registry token in external secret store"
        })),
    );
    let ext_proj = reducer.state().projection("intent/ext-prereq").unwrap();
    assert_eq!(
        ext_proj.operational_state,
        OperationalState::ExternalBlocker
    );
    assert_eq!(ext_proj.external_blockers.len(), 1);
    assert!(!ext_proj.is_verified_delivery());

    // 12. Strict ReadOnly observation scope enforcement.
    let base_router = PincherActionRouter::new(None, None, None);
    let ro_guard = GuardedActionRouter::new(&base_router, RequestMode::ReadOnly);
    let corr = ActionCorrelation {
        intent_id: Some("intent/ext-prereq".to_string()),
        run_id: Some("run-ext-1".to_string()),
        session_id: Some("sess-ext-1".to_string()),
        ..ActionCorrelation::default()
    };
    assert_eq!(
        ro_guard.submit_intent(Path::new("."), "mutate repo").state,
        ReceiptState::Rejected
    );
    assert_eq!(
        ro_guard
            .send_message_correlated(Path::new("."), "run-ext-1", "hi", &corr)
            .state,
        ReceiptState::Rejected
    );
    assert_eq!(
        ro_guard
            .pause_run_correlated(Path::new("."), "run-ext-1", &corr)
            .state,
        ReceiptState::Rejected
    );
    assert_eq!(
        ro_guard
            .cancel_run_correlated(Path::new("."), "run-ext-1", &corr)
            .state,
        ReceiptState::Rejected
    );
    let governed_req = ContextualRequest::governed_change(
        "bypass readonly",
        Some(SelectionContext::new(
            "repo:DecapodLabs/amnion",
            SelectionEntityKind::ExternalBlocker,
            "ext-cred-01",
            "missing credential",
            SelectionProvenance {
                source: SourceType::Decapod,
                transport: Some("decapod/rpc".to_string()),
                observed_at: "2026-12-11T09:02:05Z".to_string(),
                authoritative: true,
            },
        )),
    );
    assert_eq!(
        ro_guard
            .submit_contextual_request(Path::new("."), &governed_req)
            .state,
        ReceiptState::Rejected
    );

    // App in ReadOnly mode allows 'e' (read-only explain) and blocks all mutating shortcuts.
    let mut app = App::new(reducer.state().projections());
    assert_eq!(app.request_mode, RequestMode::ReadOnly);
    app.handle_key_with_router(key(KeyCode::Char('e')), &base_router, Path::new("."));
    assert!(matches!(
        app.input_mode,
        InputMode::ContextualPrompt {
            mode: RequestMode::ReadOnly,
            ..
        }
    ));
    app.handle_key_with_router(key(KeyCode::Esc), &base_router, Path::new("."));
    assert_eq!(app.input_mode, InputMode::Normal);
}

#[test]
fn stable_deterministic_restart_and_reconnect_preserve_exact_provenance_and_states() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let events_dir = tmp.path().join("events");
    fs::create_dir_all(&events_dir).expect("mkdir events");
    let events_file = events_dir.join("restart-stream.jsonl");
    let prefs_file = tmp.path().join("ui-prefs.json");

    let valid_sha = "9999999999999999999999999999999999999999999999999999999999999999";
    let events = vec![
        SourceEvent::new(
            "ev-r1",
            "intent.created",
            "2026-12-11T10:00:00Z",
            SourceType::Pincher,
            "intent/restart-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-restart-16")
        .with_session("sess-restart-16")
        .with_candidate_sha("cand-restart-1")
        .with_accepted_rev("main@500")
        .with_payload(json!({"title": "Restart stability check"})),
        // Wrong-repo noise in the same stream MUST be filtered consistently across restarts!
        SourceEvent::new(
            "ev-r-noise",
            "intent.created",
            "2026-12-11T10:00:01Z",
            SourceType::Pincher,
            "intent/foreign-repo",
        )
        .with_repo_id("repo:other/foreign")
        .with_run("run-foreign"),
        SourceEvent::new(
            "ev-r2-proof",
            "proof.passed",
            "2026-12-11T10:00:09Z",
            SourceType::Decapod,
            "intent/restart-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-restart-16")
        .with_session("sess-restart-16")
        .with_candidate_sha("cand-restart-1")
        .with_accepted_rev("main@500")
        .with_payload(json!({"proof_id": "proof-restart-16", "proof_state": "verified_current", "commit_sha": "cand-restart-1"})),
        SourceEvent::new(
            "ev-r2",
            "validation.receipt",
            "2026-12-11T10:00:10Z",
            SourceType::Decapod,
            "intent/restart-16",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-restart-16")
        .with_session("sess-restart-16")
        .with_candidate_sha("cand-restart-1")
        .with_accepted_rev("main@500")
        .with_receipt_id("rcpt-restart-16")
        .with_payload(json!({
            "verified": true,
            "publication_ready": true,
            "receipt_id": "rcpt-restart-16",
            "receipt_sha256": valid_sha,
            "candidate_sha": "cand-restart-1",
            "accepted_rev": "main@500",
            "repo_id": "repo:DecapodLabs/amnion",
            "session_id": "sess-restart-16",
            "intent_id": "intent/restart-16"
        })),
    ];

    let mut content = String::new();
    for ev in &events {
        content.push_str(&serde_json::to_string(ev).unwrap());
        content.push('\n');
    }
    fs::write(&events_file, &content).expect("write stream");

    let run_once = || {
        let mut adapter = PincherSourceAdapter::new(
            PincherSourceConfig::for_repo(tmp.path())
                .with_events_dir(&events_dir)
                .with_expected_repo_id("repo:DecapodLabs/amnion")
                .with_strict_repo_scope(true),
        );
        let poll = adapter.poll();
        assert!(
            poll.diagnostics.iter().any(|d| d.contains("wrong-repo")),
            "strict_repo_scope must report wrong-repo filtering diagnostic: {:?}",
            poll.diagnostics
        );
        Reducer::for_repo("repo:DecapodLabs/amnion").reduce(poll.events)
    };

    // First session + save UI preferences.
    let first_state = run_once();
    let prefs = UiPreferences {
        selected_intent_id: Some("intent/restart-16".to_string()),
        active_tab: DetailTab::Validation,
        verbosity: Verbosity::Detailed,
        detail_open: true,
    };
    prefs.save_to(&prefs_file).expect("save prefs");

    // Simulated full process restart / reconnect.
    let second_state = run_once();
    let loaded_prefs = UiPreferences::load_from(&prefs_file);
    assert_eq!(loaded_prefs, Some(prefs));

    // Exact determinism across restart.
    assert_eq!(first_state.projections().len(), 1);
    assert_eq!(
        serde_json::to_value(first_state.projections()).unwrap(),
        serde_json::to_value(second_state.projections()).unwrap()
    );
    assert_eq!(
        serde_json::to_value(first_state.attention_inbox()).unwrap(),
        serde_json::to_value(second_state.attention_inbox()).unwrap()
    );

    let proj = second_state.projection("intent/restart-16").unwrap();
    assert_eq!(proj.operational_state, OperationalState::VerifiedDelivery);
    let prov = proj.provenance();
    assert_eq!(prov.repo_id.as_deref(), Some("repo:DecapodLabs/amnion"));
    assert_eq!(prov.session_id.as_deref(), Some("sess-restart-16"));
    assert_eq!(prov.candidate_sha.as_deref(), Some("cand-restart-1"));
    assert_eq!(prov.accepted_rev.as_deref(), Some("main@500"));
    assert_eq!(prov.receipt_id.as_deref(), Some("rcpt-restart-16"));
}
