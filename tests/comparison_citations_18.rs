use amnion::actions::{
    ActionReceipt, ActionRouter, ContextualRequest, PincherActionRouter, ReceiptState,
};
use amnion::app::{App, DetailTab};
use amnion::events::{
    COMPARISON_CONTEXT_SCHEMA_V1, ComparisonCitation, ComparisonContext, ComparisonCoverage,
    ComparisonRole, ComparisonSubjectRef, ComparisonVerdictCompleteness, PINCHER_HOST_SCHEMA_V1,
    RequestMode, SelectionEntityKind, SelectionProvenance, SelectionScope, SourceEvent,
    SourceFreshness, SourceType, now_iso8601,
};
use amnion::projection::Reducer;
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use tempfile::TempDir;

fn make_event(
    event_id: &str,
    sequence: u64,
    event_type: &str,
    source_type: SourceType,
    timestamp: &str,
    payload: Value,
) -> SourceEvent {
    let raw = json!({
        "schema_version": PINCHER_HOST_SCHEMA_V1,
        "event_id": event_id,
        "sequence": sequence,
        "event_type": event_type,
        "source_timestamp": timestamp,
        "source_type": match source_type {
            SourceType::Decapod => "decapod",
            SourceType::Pincher => "pincher",
            _ => "pincher",
        },
        "freshness": "fresh",
        "intent_id": "intent-cmp-18",
        "run_id": "run-cmp-18",
        "payload": payload,
    });
    SourceEvent::from_json(&raw.to_string()).expect("valid event")
}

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

fn git_bin() -> &'static str {
    for candidate in [
        "/usr/bin/git",
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
    ] {
        if Path::new(candidate).is_file() {
            return candidate;
        }
    }
    "git"
}

fn init_disposable_repo_with_rename() -> (TempDir, String, String) {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    let git = |args: &[&str]| {
        let out = Command::new(git_bin())
            .current_dir(root)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Alice Contributor"]);
    git(&["config", "user.email", "alice@example.com"]);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/auth.rs"),
        "pub fn verify() -> bool { true }\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "rev A: initial auth"]);
    let rev_a = git(&["rev-parse", "HEAD"]);

    // Rev B renames src/auth.rs -> src/session_auth.rs and changes author.
    git(&["config", "user.name", "Bob Reviewer"]);
    git(&["config", "user.email", "bob@example.com"]);
    git(&["mv", "src/auth.rs", "src/session_auth.rs"]);
    fs::write(
        root.join("src/session_auth.rs"),
        "pub fn verify() -> bool { true }\npub fn audit() {}\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "rev B: rename auth.rs to session_auth.rs"]);
    let rev_b = git(&["rev-parse", "HEAD"]);

    (dir, rev_a, rev_b)
}

struct ReadOnlyAuditRouter {
    mutations: AtomicUsize,
    reads: AtomicUsize,
}

impl ReadOnlyAuditRouter {
    fn new() -> Self {
        Self {
            mutations: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        }
    }
}

impl ActionRouter for ReadOnlyAuditRouter {
    fn submit_intent(&self, _repo: &Path, _prompt: &str) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        unreachable!("read-only comparison must never call submit_intent")
    }
    fn send_message(&self, _repo: &Path, _run_id: &str, _message: &str) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        unreachable!("read-only comparison must never call send_message")
    }
    fn cancel_run(&self, _repo: &Path, _run_id: &str) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        unreachable!("read-only comparison must never call cancel_run")
    }
    fn resume_run(&self, _repo: &Path, _run_id: &str, _message: Option<&str>) -> ActionReceipt {
        self.mutations.fetch_add(1, Ordering::SeqCst);
        unreachable!("read-only comparison must never call resume_run")
    }
    fn submit_contextual_request(
        &self,
        _repo: &Path,
        request: &ContextualRequest,
    ) -> ActionReceipt {
        assert_eq!(request.mode, RequestMode::ReadOnly);
        self.reads.fetch_add(1, Ordering::SeqCst);
        ActionReceipt {
            request_id: "req-cmp-ro-1".to_string(),
            action_kind: "contextual.read_only".to_string(),
            intent_id: Some("intent-cmp-18".to_string()),
            run_id: Some("run-cmp-18".to_string()),
            session_id: None,
            work_unit_id: None,
            decision_id: None,
            state: ReceiptState::Acknowledged,
            message: "comparison inquiry accepted (read-only)".to_string(),
            timestamp: now_iso8601(),
            authoritative: false,
        }
    }
}

#[test]
fn comparison_wire_roundtrip_rename_identical_labels_and_read_only_boundary_18() {
    let (repo, rev_a, rev_b) = init_disposable_repo_with_rename();

    // Spin up a loopback HTTP listener mimicking `pincher serve /v1/explain`
    // and capturing the exact serialized wire JSON sent by `PincherActionRouter`.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let captured_body = Arc::new(std::sync::Mutex::new(None::<Value>));
    let captured_clone = Arc::clone(&captured_body);

    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        assert!(
            request_line.starts_with("POST /v1/explain "),
            "expected POST /v1/explain, got {request_line}"
        );
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = rest.trim().parse().unwrap_or(0);
            }
        }
        let mut body_bytes = vec![0u8; content_length];
        reader.read_exact(&mut body_bytes).unwrap();
        let parsed: Value = serde_json::from_slice(&body_bytes).expect("valid JSON wire body");
        *captured_clone.lock().unwrap() = Some(parsed);

        let resp_body = json!({
            "summary": {
                "run_id": "run-wire-18",
                "intent_id": "intent-wire-18"
            }
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let before = ComparisonSubjectRef::new(
        ComparisonRole::Before,
        "repo:primary",
        &rev_a,
        SelectionEntityKind::Evidence,
        "obs-rev-a",
        "auth module",
    )
    .with_observation_id("obs-a-001")
    .with_coverage(ComparisonCoverage::Complete)
    .with_provenance(SelectionProvenance {
        source: SourceType::Decapod,
        transport: Some("cli-rpc".to_string()),
        observed_at: "2026-12-14T08:00:00Z".to_string(),
        authoritative: true,
    })
    .with_scope(SelectionScope::default().with_paths(vec!["src/auth.rs".to_string()]))
    .with_source_refs(vec!["src/auth.rs".to_string()]);

    let after = ComparisonSubjectRef::new(
        ComparisonRole::After,
        "repo:primary",
        &rev_b,
        SelectionEntityKind::Evidence,
        "obs-rev-b",
        "auth module", // Identical label to `before`!
    )
    .with_observation_id("obs-b-002")
    .with_coverage(ComparisonCoverage::Complete)
    .with_scope(SelectionScope::default().with_paths(vec!["src/session_auth.rs".to_string()]))
    .with_source_refs(vec!["src/session_auth.rs".to_string()]);

    let cmp_ab = ComparisonContext::new("cmp-ab-1", before.clone(), after.clone());
    assert_eq!(cmp_ab.schema_version, COMPARISON_CONTEXT_SCHEMA_V1);

    // Swapping Before and After MUST yield a distinct pair_fingerprint vs retry!
    let cmp_ba = ComparisonContext::new("cmp-ba-2", after.clone(), before.clone());
    assert_ne!(
        cmp_ab.pair_fingerprint, cmp_ba.pair_fingerprint,
        "swapping before/after must produce a distinct pair_fingerprint"
    );
    let cmp_ab_retry = ComparisonContext::new("cmp-ab-retry", before, after);
    assert_eq!(
        cmp_ab.pair_fingerprint, cmp_ab_retry.pair_fingerprint,
        "retrying the same ordered pair must produce the identical pair_fingerprint"
    );

    // Comparison requests must be strictly read-only (reject GovernedChange).
    let mut bad_mut_req =
        ContextualRequest::read_only_comparison("Attempt mutating comparison", cmp_ab.clone());
    bad_mut_req.mode = RequestMode::GovernedChange;
    bad_mut_req.require_fresh_intent = true;
    assert!(bad_mut_req.validate().is_err());

    // Live HTTP wire dispatch via PincherActionRouter.
    let router = PincherActionRouter::new(
        None,
        Some(format!("http://{addr}")),
        Some("test-token-18".to_string()),
    );
    let req = ContextualRequest::read_only_comparison(
        "What changed between these two revisions, who contributed and which checks still apply?",
        cmp_ab.clone(),
    );
    let receipt = router.submit_contextual_request(repo.path(), &req);
    assert_eq!(receipt.state, ReceiptState::Acknowledged);
    assert_eq!(receipt.run_id.as_deref(), Some("run-wire-18"));
    srv.join().unwrap();

    let wire = captured_body
        .lock()
        .unwrap()
        .clone()
        .expect("captured body");
    assert_eq!(wire["mode"], "read_only");
    assert_eq!(wire["grants_authority"], false);
    assert_eq!(wire["include_raw_source"], false);
    assert_eq!(
        wire["comparison_context"]["schema_version"],
        COMPARISON_CONTEXT_SCHEMA_V1
    );
    assert_eq!(wire["comparison_context"]["before"]["role"], "before");
    assert_eq!(wire["comparison_context"]["after"]["role"], "after");
    assert_eq!(wire["comparison_context"]["before"]["revision"], rev_a);
    assert_eq!(wire["comparison_context"]["after"]["revision"], rev_b);
    assert_eq!(
        wire["comparison_context"]["pair_fingerprint"],
        cmp_ab.pair_fingerprint
    );
}

#[test]
fn comparison_inflight_delayed_delivery_missing_side_restart_and_keyboard_navigation_18() {
    let (repo, rev_a, rev_b) = init_disposable_repo_with_rename();
    let rev_c = "cccccccccccccccccccccccccccccccccccccccc".to_string();

    let before_a = ComparisonSubjectRef::new(
        ComparisonRole::Before,
        "repo:primary",
        &rev_a,
        SelectionEntityKind::Evidence,
        "ent-auth-a",
        "auth module",
    )
    .with_source_refs(vec!["src/auth.rs".to_string()]);
    let after_b = ComparisonSubjectRef::new(
        ComparisonRole::After,
        "repo:primary",
        &rev_b,
        SelectionEntityKind::Evidence,
        "ent-auth-b",
        "auth module",
    )
    .with_source_refs(vec!["src/session_auth.rs".to_string()]);
    let cmp_1 = ComparisonContext::new("cmp-1", before_a.clone(), after_b.clone());

    // Second comparison with one missing side + second repo using identical label!
    let before_missing = ComparisonSubjectRef::new(
        ComparisonRole::Before,
        "repo:secondary",
        "1111111111111111111111111111111111111111",
        SelectionEntityKind::Evidence,
        "ent-auth-sec",
        "auth module",
    )
    .mark_unavailable("observation expired on remote mirror");
    let after_b_sec = ComparisonSubjectRef::new(
        ComparisonRole::After,
        "repo:primary",
        &rev_b,
        SelectionEntityKind::Evidence,
        "ent-auth-b",
        "auth module",
    );
    let cmp_2 = ComparisonContext::new("cmp-2", before_missing, after_b_sec);

    // Replay events simulating:
    // 1) intent.created
    // 2) comparison.bound for cmp-1 (in-flight)
    // 3) new revision rev_c appears while cmp-1 is in-flight!
    // 4) delayed comparison.citations arrives for cmp-1 (with superseded check + unresolved ref)
    // 5) fresh comparison cmp-2 with missing before side tries to claim "complete" -> MUST clamp to Inconclusive!
    let events = vec![
        make_event(
            "e1",
            1,
            "intent.created",
            SourceType::Pincher,
            "2026-12-14T08:00:00Z",
            json!({ "title": "Inspect auth rename and check applicability" }),
        ),
        make_event(
            "e2",
            2,
            "comparison.bound",
            SourceType::Pincher,
            "2026-12-14T08:00:01Z",
            json!({
                "comparison_id": "cmp-1",
                "question": "What changed between A and B, who contributed, and which checks still apply?",
                "context": cmp_1,
                "verdict_completeness": "complete",
                "coverage_notes": ["Decapod source-led trace unavailable; using git + recorded evidence fallback"]
            }),
        ),
        // New revision appears while cmp-1 is still in-flight!
        make_event(
            "e3",
            3,
            "run.state.changed",
            SourceType::Pincher,
            "2026-12-14T08:00:02Z",
            json!({ "state": "active", "commit_sha": rev_c }),
        ),
        // Delayed delivery for cmp-1 arrives after rev_c appeared.
        make_event(
            "e4",
            4,
            "comparison.citations",
            SourceType::Decapod,
            "2026-12-14T08:00:05Z",
            json!({
                "comparison_id": "cmp-1",
                "pair_fingerprint": cmp_1.pair_fingerprint,
                "verdict_completeness": "complete",
                "answer": "Alice authored src/auth.rs at A; Bob renamed it to src/session_auth.rs at B. check-old is superseded.",
                "citations": [
                    ComparisonCitation {
                        citation_id: "cit-before-1".to_string(),
                        side: ComparisonRole::Before,
                        repo_id: "repo:primary".to_string(),
                        revision: rev_a.clone(),
                        observation_id: Some("obs-a".to_string()),
                        entity_id: "ent-auth-a".to_string(),
                        label: "auth module".to_string(),
                        path_or_ref: "src/auth.rs".to_string(),
                        resolvable: true,
                        superseded: false,
                        limitation: None,
                        source_type: SourceType::Decapod,
                    },
                    ComparisonCitation {
                        citation_id: "cit-after-superseded".to_string(),
                        side: ComparisonRole::After,
                        repo_id: "repo:primary".to_string(),
                        revision: rev_b.clone(),
                        observation_id: Some("obs-b".to_string()),
                        entity_id: "check-old".to_string(),
                        label: "auth module".to_string(),
                        path_or_ref: "check:cargo-test@rev-a".to_string(),
                        resolvable: true,
                        superseded: true,
                        limitation: Some("superseded by rename at rev B".to_string()),
                        source_type: SourceType::Decapod,
                    },
                    ComparisonCitation {
                        citation_id: "cit-after-missing".to_string(),
                        side: ComparisonRole::After,
                        repo_id: "repo:primary".to_string(),
                        revision: rev_b.clone(),
                        observation_id: None,
                        entity_id: "art-gc".to_string(),
                        label: "archived check log".to_string(),
                        path_or_ref: "artifact:pruned-1".to_string(),
                        resolvable: false,
                        superseded: false,
                        limitation: Some("artifact expired from cache".to_string()),
                        source_type: SourceType::Pincher,
                    }
                ]
            }),
        ),
        make_event(
            "e5",
            5,
            "comparison.bound",
            SourceType::Pincher,
            "2026-12-14T08:00:08Z",
            json!({
                "comparison_id": "cmp-2",
                "question": "Compare secondary mirror against rev B",
                "context": cmp_2,
                "verdict_completeness": "complete"
            }),
        ),
    ];

    // Full replay (simulating restart) produces deterministic comparison records!
    let projections = Reducer::new().reduce(events.clone()).projections();
    assert_eq!(projections.len(), 1);
    let proj = &projections[0];
    assert_eq!(proj.comparisons.len(), 2);

    // cmp-1 remained attached to original (rev_a, rev_b) despite rev_c arriving in-flight!
    let rec1 = &proj.comparisons[0];
    assert_eq!(rec1.comparison_id, "cmp-1");
    assert_eq!(rec1.context.before.revision, rev_a);
    assert_eq!(rec1.context.after.revision, rev_b);
    assert!(!rec1.in_flight);
    // Because cit-after-superseded & cit-after-missing are superseded/unresolved, completeness downgraded to Partial!
    assert_eq!(
        rec1.verdict_completeness,
        ComparisonVerdictCompleteness::Partial
    );
    assert_eq!(rec1.citations.len(), 3);
    assert_eq!(rec1.citations[0].side, ComparisonRole::Before);
    assert_eq!(rec1.citations[1].side, ComparisonRole::After);
    assert!(rec1.citations[1].superseded);
    assert!(!rec1.citations[2].resolvable);

    // cmp-2 with missing before side CANNOT claim Complete -> clamped to Inconclusive!
    let rec2 = &proj.comparisons[1];
    assert_eq!(rec2.comparison_id, "cmp-2");
    assert_eq!(
        rec2.verdict_completeness,
        ComparisonVerdictCompleteness::Inconclusive
    );
    assert!(
        rec2.coverage_notes
            .iter()
            .any(|n| n.contains("Before side unavailable"))
    );

    // Keyboard-only navigation & focus preservation on App + TUI rendering!
    let mut app = App::new(projections);
    app.monochrome = true;
    app.active_tab = DetailTab::Conversation;
    app.detail_open = true;
    app.detail_scroll = 0;
    let saved_selection_before = app.selection_context.clone();

    let audit_router = ReadOnlyAuditRouter::new();
    // Submit another comparison via App — read-only, zero mutations!
    app.bind_comparison_pair(after_b, before_a);
    let receipt = app
        .submit_comparison_question(
            repo.path(),
            &audit_router,
            "cmp-3-reversed",
            "What changed in reverse order?",
        )
        .expect("comparison dispatched");
    assert_eq!(receipt.state, ReceiptState::Acknowledged);
    assert_eq!(audit_router.mutations.load(Ordering::SeqCst), 0);
    assert_eq!(audit_router.reads.load(Ordering::SeqCst), 1);

    // Render Conversation tab in monochrome and verify paired badges, citations, limitations.
    let backend = TestBackend::new(140, 48);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let rendered = buffer_text(&terminal);
    assert!(rendered.contains("[CMP:PARTIAL]"), "screen:\n{rendered}");
    assert!(rendered.contains("[BEFORE]"), "screen:\n{rendered}");
    assert!(rendered.contains("[AFTER]"), "screen:\n{rendered}");
    assert!(rendered.contains("[SUPERSEDED]"), "screen:\n{rendered}");
    assert!(rendered.contains("[UNRESOLVED]"), "screen:\n{rendered}");
    assert!(rendered.contains("[CMP:INCONCL]"), "screen:\n{rendered}");

    // Scroll slightly before following citation to prove exact scroll position is restored!
    app.detail_scroll = 3;

    // Keyboard-only: press ']' twice to highlight the unresolved citation, 'g' to follow, then Backspace to return!
    app.handle_key(KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Char(']'), KeyModifiers::NONE));
    assert_eq!(app.selected_citation, 2);
    app.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
    assert_eq!(app.focus_return_stack.len(), 1);
    assert!(
        matches!(
            app.selection_context.as_ref().unwrap().freshness,
            SourceFreshness::Unavailable { .. }
        ),
        "following unresolved citation must keep limitation explicit"
    );
    assert!(app.status_notice.as_deref().unwrap().contains("unresolved"));

    // Return via Backspace restores exact prior work focus!
    app.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert!(app.focus_return_stack.is_empty());
    assert_eq!(app.active_tab, DetailTab::Conversation);
    assert_eq!(app.detail_scroll, 3);
    assert_eq!(app.selection_context, saved_selection_before);
    // Selection, answers, and citations NEVER triggered governed work!
    assert_eq!(audit_router.mutations.load(Ordering::SeqCst), 0);
}
