use amnion::actions::{ActionRouter, GuardedActionRouter, PincherActionRouter, ReceiptState};
use amnion::events::{RequestMode, SourceEvent, SourceType};
use amnion::orchestration::{
    AvailableHarness, BudgetSteeringAction, CANONICAL_HARNESS_IDS, CanonicalHarness,
    ConciseLifecycleState, HarnessRoute, LIFECYCLE_CARD_SCHEMA_V1, LifecycleCard,
    ORCHESTRATION_ENVELOPE_SCHEMA_V1, OrchestrationEnvelope, OrchestrationError,
    OrchestratorPolicy, PromptSource, QuotaPressure, RouteSource, StashedLifecycleTray,
    UsageBudgetPosture, canonical_available_harnesses, is_canonical_harness,
    parse_agent_routing_from_toml,
};
use amnion::pincher_adapter::PincherClient;
use amnion::projection::{ProjectionEngine, ResourceBurnSummary};
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::thread;

#[test]
fn canonical_harness_lineup_and_toml_routing_reject_bloat() {
    assert_eq!(
        CANONICAL_HARNESS_IDS,
        ["antigravity", "claude", "codex", "pincher"]
    );
    assert!(is_canonical_harness("antigravity"));
    assert!(is_canonical_harness("claude"));
    assert!(is_canonical_harness("codex"));
    assert!(is_canonical_harness("pincher"));
    for bloat in ["opencode", "pi", "amp", "aider"] {
        assert!(!is_canonical_harness(bloat));
    }

    let catalog = canonical_available_harnesses();
    assert_eq!(catalog.len(), 4);
    let pincher = catalog.iter().find(|h| h.id == "pincher").unwrap();
    assert!(pincher.label.contains("NVIDIA NIM"));

    let toml = r#"
[agent.routing]
orchestrator_policy = "primary_first"

[agent.routing.primary]
harness = "antigravity"
model = "gemini-2.5-pro"

[agent.routing.secondary]
harness = "claude"
model = "claude-sonnet-4-5"

[agent.routing.tertiary]
harness = "pincher"
model = "meta/llama-3.3-70b-instruct"
"#;
    let parsed = parse_agent_routing_from_toml(toml)
        .expect("valid routing")
        .expect("routing section");
    assert_eq!(parsed.orchestrator_policy, OrchestratorPolicy::PrimaryFirst);
    assert_eq!(
        parsed.fallback_chain(),
        vec![
            HarnessRoute::new("antigravity", "gemini-2.5-pro"),
            HarnessRoute::new("claude", "claude-sonnet-4-5"),
            HarnessRoute::new("pincher", "meta/llama-3.3-70b-instruct"),
        ]
    );

    // Inline table syntax is also supported.
    let inline_toml = r#"
[agent.routing]
orchestrator_policy = "explicit_only"
primary = { harness = "codex", model = "gpt-5.3-codex" }
secondary = { harness = "pincher", model = "deepseek-ai/deepseek-r1" }
"#;
    let inline_parsed = parse_agent_routing_from_toml(inline_toml)
        .expect("inline routing")
        .expect("present");
    assert_eq!(
        inline_parsed.orchestrator_policy,
        OrchestratorPolicy::ExplicitOnly
    );
    assert_eq!(inline_parsed.fallback_chain().len(), 2);

    // Bloat harness in TOML rejected fail-closed.
    let bad_toml = r#"
[agent.routing]
primary = { harness = "opencode", model = "foo" }
"#;
    let err = parse_agent_routing_from_toml(bad_toml).expect_err("reject opencode");
    assert!(matches!(err, OrchestrationError::UnsupportedHarness { .. }));
    assert_eq!(
        CanonicalHarness::parse("antigravity"),
        Some(CanonicalHarness::Antigravity)
    );
}

#[test]
fn orchestration_envelope_preserves_raw_prompt_with_zero_keyword_heuristics() {
    let routing = parse_agent_routing_from_toml(
        r#"
[agent.routing]
orchestrator_policy = "primary_first"
primary = { harness = "claude", model = "claude-sonnet-4-5" }
secondary = { harness = "antigravity", model = "gemini-2.5-pro" }
tertiary = { harness = "pincher", model = "meta/llama-3.3-70b-instruct" }
"#,
    )
    .unwrap()
    .unwrap();

    // Even when user prose says "with antigravity" or "following up on 3 prompts ago",
    // Amnion MUST NOT keyword-scrape or mutate effective_route locally — it routes to the
    // repo's primary orchestrator and lets inference decide!
    let spoken = "following up on 3 prompts ago, please run the migration audit with antigravity";
    let env = OrchestrationEnvelope::new(
        spoken,
        PromptSource::Voice,
        "DecapodLabs/amnion",
        Some(&routing),
        None,
        vec![],
    );
    env.validate().expect("valid envelope");
    assert_eq!(env.schema_version, ORCHESTRATION_ENVELOPE_SCHEMA_V1);
    assert_eq!(env.user_prompt, spoken);
    assert_eq!(env.source, PromptSource::Voice);
    assert_eq!(env.orchestrator_policy, OrchestratorPolicy::PrimaryFirst);
    assert_eq!(
        env.effective_route,
        Some(HarnessRoute::new("claude", "claude-sonnet-4-5")),
        "zero keyword heuristics: primary route must not be locally rewritten from prose"
    );
    assert_eq!(env.route_source, RouteSource::RepoConfig);
    assert_eq!(env.fallback_chain.len(), 3);
    assert_eq!(env.available_harnesses.len(), 4);

    // Non-canonical harness inside available_harnesses rejected fail-closed.
    let bad_env = env.clone().with_available_harnesses(vec![AvailableHarness {
        id: "amp".to_string(),
        label: "Amp".to_string(),
        models: vec!["x".to_string()],
        available: true,
        unavailable_reason: None,
        quota_remaining_pct: None,
    }]);
    assert!(matches!(
        bad_env.validate(),
        Err(OrchestrationError::UnsupportedHarness { .. })
    ));
}

#[test]
fn usage_budget_steering_and_concise_lifecycle_tray_transitions() {
    let secondary = HarnessRoute::new("claude", "claude-sonnet-4-5");
    let burn = ResourceBurnSummary {
        input_tokens: Some(82_000),
        output_tokens: Some(8_000),
        total_tokens: Some(90_000),
        retry_count: Some(1),
        ci_flake_waste_seconds: None,
        regression_flags: vec![],
        telemetry_source: "pincher".to_string(),
        ..ResourceBurnSummary::default()
    };
    let critical =
        UsageBudgetPosture::from_resource_burn(&burn, Some(100_000), None, Some(secondary.clone()));
    assert_eq!(critical.quota_remaining_pct, Some(10));
    assert_eq!(critical.pressure, QuotaPressure::Critical);
    assert_eq!(
        critical.steering_action,
        BudgetSteeringAction::WrapUpAndHandoff
    );
    assert_eq!(critical.handoff_target, Some(secondary.clone()));
    assert!(critical.requires_steering_attention());

    let unknown = UsageBudgetPosture::evaluate(None, None, None, None, None, Some(secondary));
    assert_eq!(unknown.pressure, QuotaPressure::Unknown);
    assert_eq!(unknown.steering_action, BudgetSteeringAction::Continue);
    assert!(!unknown.requires_steering_attention());

    let mut tray = StashedLifecycleTray::new(8);
    let mut card1 = LifecycleCard::ack(
        "int_01",
        Some("run_01".to_string()),
        "DecapodLabs/amnion",
        "Add typed orchestration envelope",
        "Accepted on antigravity/gemini-2.5-pro",
        Some(HarnessRoute::new("antigravity", "gemini-2.5-pro")),
        "2026-12-18T21:00:00Z",
    );
    card1.todo_id = Some("feat_01".to_string());
    card1.worktree_path = Some(".decapod/workspaces/wt-1".to_string());
    tray.upsert(card1);

    // Transition ack -> question requires non-empty question text.
    assert!(
        tray.transition_card(
            "int_01",
            ConciseLifecycleState::Question,
            "Need input",
            None,
            None,
            "2026-12-18T21:01:00Z",
        )
        .is_err()
    );
    let asked = tray
        .transition_card(
            "int_01",
            ConciseLifecycleState::Question,
            "Awaiting target confirmation",
            Some("Should we target main or v2?".to_string()),
            Some(critical.clone()),
            "2026-12-18T21:01:30Z",
        )
        .expect("ack -> question");
    assert_eq!(asked.state, ConciseLifecycleState::Question);
    assert_eq!(asked.state.text_badge(), "[ASK]");
    assert_eq!(tray.cards_needing_attention().len(), 1);

    // Transition question -> result clears question and locks terminal state.
    let done = tray
        .transition_card(
            "int_01",
            ConciseLifecycleState::Result,
            "Merged cleanly with passing validation",
            None,
            None,
            "2026-12-18T21:05:00Z",
        )
        .expect("question -> result");
    assert_eq!(done.state, ConciseLifecycleState::Result);
    assert!(done.question.is_none());

    // Terminal result cannot regress to ack.
    assert!(
        tray.transition_card(
            "int_01",
            ConciseLifecycleState::Ack,
            "Reopen",
            None,
            None,
            "2026-12-18T21:06:00Z",
        )
        .is_err()
    );

    // Ordered recent_intents ledger emits prompts_ago = 1, 2, ...
    tray.upsert(LifecycleCard::ack(
        "int_02",
        Some("run_02".to_string()),
        "DecapodLabs/amnion",
        "Check quota posture",
        "Accepted on claude/claude-sonnet-4-5",
        Some(HarnessRoute::new("claude", "claude-sonnet-4-5")),
        "2026-12-18T21:10:00Z",
    ));
    let ledger = tray.to_recent_intents(5);
    assert_eq!(ledger.len(), 2);
    assert_eq!(ledger[0].prompts_ago, 1);
    assert_eq!(ledger[0].id, "int_02");
    assert_eq!(ledger[1].prompts_ago, 2);
    assert_eq!(ledger[1].id, "int_01");
    assert_eq!(ledger[1].todo_id.as_deref(), Some("feat_01"));
    assert_eq!(
        ledger[1].worktree_path.as_deref(),
        Some(".decapod/workspaces/wt-1")
    );
}

#[test]
fn projection_engine_emits_lifecycle_cards_and_recent_intents_ledger() {
    let engine = ProjectionEngine::for_repo("DecapodLabs/amnion");
    let mut created = SourceEvent::new(
        "ev-1",
        "intent.created",
        "2026-12-18T21:00:00Z",
        SourceType::Pincher,
        "int_proj_1",
    );
    created.repo_id = Some("DecapodLabs/amnion".to_string());
    created.payload = serde_json::json!({ "title": "Ship orchestration envelope" });

    let mut started = SourceEvent::new(
        "ev-2",
        "run.started",
        "2026-12-18T21:00:01Z",
        SourceType::Pincher,
        "int_proj_1",
    );
    started.repo_id = Some("DecapodLabs/amnion".to_string());
    started.run_id = Some("run_proj_1".to_string());

    let state = engine.reduce([created, started]);
    let proj = state.projection("int_proj_1").expect("projected intent");
    let card = proj.to_lifecycle_card(
        Some(HarnessRoute::new("antigravity", "gemini-2.5-pro")),
        &[
            HarnessRoute::new("antigravity", "gemini-2.5-pro"),
            HarnessRoute::new("claude", "claude-sonnet-4-5"),
        ],
        Some(100_000),
        Some(20),
    );
    assert_eq!(card.schema_version, LIFECYCLE_CARD_SCHEMA_V1);
    assert_eq!(card.state, ConciseLifecycleState::Ack);
    assert_eq!(card.run_id.as_deref(), Some("run_proj_1"));
    assert_eq!(
        card.usage_posture.as_ref().unwrap().pressure,
        QuotaPressure::Warning
    );
    assert_eq!(
        card.usage_posture.as_ref().unwrap().handoff_target,
        Some(HarnessRoute::new("claude", "claude-sonnet-4-5"))
    );

    let ledger = state.recent_intents_ledger(5);
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].prompts_ago, 1);
    assert_eq!(ledger[0].id, "int_proj_1");
}

#[test]
fn pincher_client_and_action_router_submit_orchestration_envelope_verbatim() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        // Handle two requests: one from PincherClient, one from PincherActionRouter.
        for expected_state in ["question", "ack"] {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_buf = vec![0u8; content_len];
            reader.read_exact(&mut body_buf).unwrap();
            let req_json: Value = serde_json::from_slice(&body_buf).unwrap();
            assert_eq!(
                req_json["orchestration_envelope"]["schema_version"],
                ORCHESTRATION_ENVELOPE_SCHEMA_V1
            );
            assert_eq!(
                req_json["prompt"],
                req_json["orchestration_envelope"]["user_prompt"]
            );

            let resp_body = if expected_state == "question" {
                serde_json::json!({
                    "schema_version": LIFECYCLE_CARD_SCHEMA_V1,
                    "run_id": "run_http_38_q",
                    "state": "question",
                    "summary": "Awaiting target branch confirmation",
                    "question": "Merge into main or release?",
                    "effective_route": { "harness": "claude", "model": "claude-sonnet-4-5" },
                    "usage_posture": {
                        "quota_remaining_pct": 12,
                        "pressure": "critical",
                        "steering_action": "wrap_up_and_handoff",
                        "handoff_target": { "harness": "pincher", "model": "meta/llama-3.3-70b-instruct" }
                    }
                })
                .to_string()
            } else {
                serde_json::json!({
                    "schema_version": LIFECYCLE_CARD_SCHEMA_V1,
                    "run_id": "run_http_38_ack",
                    "state": "ack",
                    "summary": "Accepted on antigravity/gemini-2.5-pro"
                })
                .to_string()
            };
            let http = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(http.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let base_url = format!("http://{addr}");
    let envelope = OrchestrationEnvelope::new(
        "please handle this with codex after checking 2 prompts ago",
        PromptSource::Voice,
        "DecapodLabs/amnion",
        None,
        Some(HarnessRoute::new("antigravity", "gemini-2.5-pro")),
        vec![],
    );

    // 1. PincherClient returns decoded concise LifecycleCard with usage_posture.
    let client = PincherClient::new(&base_url, Some("tok".to_string()));
    let card = client
        .submit_orchestration_envelope(Path::new("/tmp/repo"), &envelope)
        .expect("submit via PincherClient");
    assert_eq!(card.run_id.as_deref(), Some("run_http_38_q"));
    assert_eq!(card.state, ConciseLifecycleState::Question);
    assert_eq!(
        card.question.as_deref(),
        Some("Merge into main or release?")
    );
    assert_eq!(
        card.usage_posture.as_ref().unwrap().steering_action,
        BudgetSteeringAction::WrapUpAndHandoff
    );

    // 2. PincherActionRouter submits envelope and GuardedActionRouter blocks it in ReadOnly mode.
    let router = PincherActionRouter::new(None, Some(base_url.clone()), Some("tok".to_string()));
    let ro_guard = GuardedActionRouter::new(&router, RequestMode::ReadOnly);
    let ro_receipt = ro_guard.submit_orchestration_envelope(Path::new("/tmp/repo"), &envelope);
    assert_eq!(ro_receipt.state, ReceiptState::Rejected);

    let rw_guard = GuardedActionRouter::new(&router, RequestMode::GovernedChange);
    let rw_receipt = rw_guard.submit_orchestration_envelope(Path::new("/tmp/repo"), &envelope);
    assert_eq!(rw_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(rw_receipt.run_id.as_deref(), Some("run_http_38_ack"));

    server.join().expect("server thread");
}
