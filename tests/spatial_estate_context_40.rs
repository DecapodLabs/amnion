use amnion::actions::{ActionRouter, GuardedActionRouter, PincherActionRouter, ReceiptState};
use amnion::events::RequestMode;
use amnion::orchestration::{
    ConversationContextSession, FocusPosture, HarnessRoute, InteractionMode, LiveSpatialContext,
    MAX_SPATIAL_LABEL_LEN, OrchestrationEnvelope, OrchestrationError, PromptSource,
    SPATIAL_CONTEXT_SCHEMA_V1, SpatialContextRef, SpatialContextSnapshot, SpatialScale,
    WorkBlockReason, WorkDeliveryState,
};
use amnion::pincher_adapter::PincherClient;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;

#[test]
fn conversation_lifetime_is_independent_of_repo_and_agent_session() {
    let mut session = ConversationContextSession::new("conv-estate-01");
    assert_eq!(session.conversation_id(), "conv-estate-01");
    assert_eq!(
        session.live_context().focus_posture(),
        FocusPosture::Unselected
    );
    assert_eq!(session.active_agent_session_id(), None);

    // Attach an agent session, submit work at estate level (All Workspaces).
    session.switch_agent_session(Some("agent-sess-A".to_string()));
    let env1 = session
        .submit(
            "work-001",
            "Which repos have stalled releases right now?",
            PromptSource::Voice,
            InteractionMode::ReadOnlyInquiry,
            None,
            None,
            None,
            vec![],
            "2026-12-19T14:00:00Z",
        )
        .expect("unselected voice inquiry should succeed");
    assert_eq!(env1.conversation_id.as_deref(), Some("conv-estate-01"));
    assert_eq!(env1.repo_id, "");
    assert!(env1.is_unselected_estate_scope());

    // Switch repo focus and switch/detach agent sessions repeatedly.
    session
        .live_context_mut()
        .set_focus(SpatialContextRef::repo(
            "DecapodLabs/amnion",
            Some("bf675d0".to_string()),
        ))
        .expect("set repo focus");
    session.switch_agent_session(Some("agent-sess-B".to_string()));
    session.switch_agent_session(None);
    session.live_context_mut().clear_focus();

    // Conversation ID and prior submitted work survive unchanged.
    assert_eq!(session.conversation_id(), "conv-estate-01");
    let rec1 = session.work("work-001").expect("work-001 preserved");
    assert_eq!(rec1.conversation_id, "conv-estate-01");
    assert_eq!(
        rec1.submitted_context.focus_posture,
        FocusPosture::Unselected
    );
    assert!(rec1.submitted_context.active_focus.is_empty());
}

#[test]
fn all_workspaces_unselected_focus_voice_and_text_parity_without_inventing_repo() {
    let mut session = ConversationContextSession::new("conv-all-ws");

    // Both Voice and Text work identically with empty selection (All Workspaces).
    let voice_prompt = "Check why DecapodLabs/amnion releases stalled and summarize";
    let text_prompt = "Check why DecapodLabs/amnion releases stalled and summarize";

    let voice_env = session
        .submit(
            "work-voice-1",
            voice_prompt,
            PromptSource::Voice,
            InteractionMode::ReadOnlyInquiry,
            None,
            None,
            None,
            vec![],
            "2026-12-19T14:01:00Z",
        )
        .expect("voice unselected submit");
    let text_env = session
        .submit(
            "work-text-1",
            text_prompt,
            PromptSource::Text,
            InteractionMode::ReadOnlyInquiry,
            None,
            None,
            None,
            vec![],
            "2026-12-19T14:01:05Z",
        )
        .expect("text unselected submit");

    assert_eq!(voice_env.user_prompt, voice_prompt);
    assert_eq!(text_env.user_prompt, text_prompt);
    assert_eq!(voice_env.source, PromptSource::Voice);
    assert_eq!(text_env.source, PromptSource::Text);
    assert_eq!(voice_env.repo_id, "");
    assert_eq!(text_env.repo_id, "");
    assert!(voice_env.is_unselected_estate_scope());
    assert!(text_env.is_unselected_estate_scope());
    assert_eq!(
        voice_env.spatial_context.as_ref().unwrap().focus_posture,
        FocusPosture::Unselected
    );
    assert_eq!(
        text_env.spatial_context.as_ref().unwrap().focus_posture,
        FocusPosture::Unselected
    );
    // Zero keyword routing: even though prompt mentions "DecapodLabs/amnion", repo_id is NOT invented.
    assert_eq!(
        voice_env.spatial_context.as_ref().unwrap().snapshot_digest,
        text_env.spatial_context.as_ref().unwrap().snapshot_digest
    );

    // Fail-closed: an unselected snapshot paired with an invented repo_id is rejected.
    let mut forged = voice_env.clone();
    forged.repo_id = "DecapodLabs/invented-repo".to_string();
    assert!(matches!(
        forged.validate(),
        Err(OrchestrationError::InvalidEnvelope(_))
    ));
}

#[test]
fn all_spatial_scales_multi_selection_pinned_vs_dynamic_and_immutable_snapshot() {
    let mut session = ConversationContextSession::new("conv-scales");

    // Pin an org ref and a line ref (pinned = true).
    session
        .live_context_mut()
        .pin_attachment(SpatialContextRef::org("DecapodLabs", "DecapodLabs Org"))
        .expect("pin org");
    session
        .live_context_mut()
        .pin_attachment(SpatialContextRef::line(
            "DecapodLabs/amnion",
            "src/orchestration.rs",
            100,
            Some(140),
            Some("bf675d0".to_string()),
        ))
        .expect("pin line");

    // Set multi-selection dynamic focus across estate, repo, and component scales.
    session
        .live_context_mut()
        .set_multi_focus(vec![
            SpatialContextRef::estate("estate:local", "All Workspaces"),
            SpatialContextRef::repo("DecapodLabs/amnion", Some("bf675d0".to_string())),
            SpatialContextRef::component(
                "DecapodLabs/pincher",
                "src/server.rs",
                Some("abc1234".to_string()),
            ),
        ])
        .expect("set multi-focus");

    assert_eq!(
        session.live_context().focus_posture(),
        FocusPosture::Focused
    );
    assert_eq!(session.live_context().active_focus().len(), 3);
    assert!(
        session
            .live_context()
            .active_focus()
            .iter()
            .all(|r| !r.pinned)
    );
    assert_eq!(session.live_context().pinned_attachments().len(), 2);
    assert!(
        session
            .live_context()
            .pinned_attachments()
            .iter()
            .all(|r| r.pinned)
    );

    let env = session
        .submit(
            "work-multi-1",
            "Compare orchestration handling across pinned line and focused components",
            PromptSource::Text,
            InteractionMode::ReadOnlyInquiry,
            None,
            None,
            None,
            vec![],
            "2026-12-19T14:02:00Z",
        )
        .expect("submit multi-scale");

    // Multi-repo focus does not invent a single repo_id.
    assert_eq!(env.repo_id, "");
    let snap = env.spatial_context.as_ref().expect("snapshot present");
    assert_eq!(snap.schema_version, SPATIAL_CONTEXT_SCHEMA_V1);
    assert_eq!(snap.active_focus.len(), 3);
    assert_eq!(snap.active_focus[0].scale, SpatialScale::Estate);
    assert_eq!(snap.active_focus[1].scale, SpatialScale::Repo);
    assert_eq!(snap.active_focus[2].scale, SpatialScale::Component);
    assert_eq!(snap.pinned_attachments.len(), 2);
    assert_eq!(snap.pinned_attachments[0].scale, SpatialScale::Org);
    assert_eq!(snap.pinned_attachments[1].scale, SpatialScale::Line);
    let original_digest = snap.snapshot_digest.clone();

    // Subsequent navigation mutates live context ONLY (pinned attachments survive focus switch).
    session
        .live_context_mut()
        .set_focus(SpatialContextRef::repo("DecapodLabs/darkmatter", None))
        .expect("navigate to darkmatter");
    assert_eq!(session.live_context().active_focus().len(), 1);
    assert_eq!(session.live_context().pinned_attachments().len(), 2);

    // Clearing focus returns to All Workspaces while keeping pinned attachments; unpin removes only one.
    session.live_context_mut().clear_focus();
    assert_eq!(
        session.live_context().focus_posture(),
        FocusPosture::Unselected
    );
    assert!(
        session
            .live_context_mut()
            .unpin_attachment("org:DecapodLabs")
    );
    assert_eq!(session.live_context().pinned_attachments().len(), 1);

    // Submitted work snapshot is completely immutable and unaffected by subsequent navigation.
    let stored = session.work("work-multi-1").expect("stored work");
    assert_eq!(stored.submitted_context.snapshot_digest, original_digest);
    assert_eq!(stored.submitted_context.active_focus.len(), 3);
    assert_eq!(stored.submitted_context.pinned_attachments.len(), 2);
}

#[test]
fn async_correlation_truthful_ack_question_blocked_and_result() {
    let mut session = ConversationContextSession::new("conv-async");

    // Submit work -> starts strictly in Submitted (acknowledged = false; never fabricated!).
    let _env = session
        .submit(
            "work-100",
            "Upgrade Amnion release workflow",
            PromptSource::Voice,
            InteractionMode::GovernedExecution,
            None,
            None,
            None,
            vec![],
            "2026-12-19T14:03:00Z",
        )
        .expect("submit");
    let rec = session.work("work-100").unwrap();
    assert_eq!(rec.state, WorkDeliveryState::Submitted);
    assert!(!rec.acknowledged);
    assert!(rec.ack_receipt_id.is_none());

    // Fabricated ack with empty receipt ID is rejected fail-closed.
    assert!(
        session
            .record_ack(
                "work-100",
                "   ",
                Some("run-1".to_string()),
                None,
                "Fake ack",
                "2026-12-19T14:03:01Z",
            )
            .is_err()
    );
    assert!(!session.work("work-100").unwrap().acknowledged);

    // Actual backend ack with receipt ID transitions Submitted -> Acknowledged.
    let acked = session
        .record_ack(
            "work-100",
            "ack-rcpt-01",
            Some("run-100".to_string()),
            Some("feat_100".to_string()),
            "Accepted by primary orchestrator",
            "2026-12-19T14:03:02Z",
        )
        .expect("valid ack");
    assert_eq!(acked.state, WorkDeliveryState::Acknowledged);
    assert!(acked.acknowledged);
    assert_eq!(acked.ack_receipt_id.as_deref(), Some("ack-rcpt-01"));
    assert_eq!(acked.todo_id.as_deref(), Some("feat_100"));

    // Clarification question correlated by durable work_id.
    let asked = session
        .record_question(
            "work-100",
            "Which repository should receive the release workflow update?",
            "Clarification required for unselected estate scope",
            "2026-12-19T14:03:10Z",
        )
        .expect("record question");
    assert_eq!(asked.state, WorkDeliveryState::Question);

    // Submit correlated clarification turn (requires clarification_of_work_id).
    let clar_env = session
        .submit(
            "work-100-clar-1",
            "Target DecapodLabs/amnion",
            PromptSource::Text,
            InteractionMode::Clarification,
            Some("work-100".to_string()),
            None,
            None,
            vec![],
            "2026-12-19T14:03:15Z",
        )
        .expect("clarification submit");
    assert_eq!(clar_env.interaction_mode, InteractionMode::Clarification);
    assert_eq!(
        clar_env.clarification_of_work_id.as_deref(),
        Some("work-100")
    );

    // Terminal result locks state and prevents regression.
    let done = session
        .record_result(
            "work-100",
            "Release v0.4.1 published",
            "2026-12-19T14:05:00Z",
        )
        .expect("record result");
    assert_eq!(done.state, WorkDeliveryState::Result);
    assert!(
        session
            .record_question("work-100", "Late question", "Late", "2026-12-19T14:06:00Z")
            .is_err()
    );

    // Denied / disconnected controls record Blocked WITHOUT fabricating acknowledgement.
    let _disconnected_env = session
        .submit(
            "work-200",
            "Run estate audit",
            PromptSource::Text,
            InteractionMode::GovernedExecution,
            None,
            None,
            None,
            vec![],
            "2026-12-19T14:06:30Z",
        )
        .expect("submit disconnected");
    let blocked = session
        .record_blocked(
            "work-200",
            WorkBlockReason::Disconnected,
            "Pincher endpoint unreachable",
            "2026-12-19T14:06:31Z",
        )
        .expect("record blocked");
    assert_eq!(blocked.state, WorkDeliveryState::Blocked);
    assert_eq!(blocked.block_reason, Some(WorkBlockReason::Disconnected));
    assert!(!blocked.acknowledged);
    assert!(blocked.ack_receipt_id.is_none());
}

#[test]
fn rejects_spatial_authority_escalation_and_transcript_dumps_fail_closed() {
    let mut bad_auth_ref = SpatialContextRef::repo("DecapodLabs/amnion", None);
    bad_auth_ref.grants_authority = true;
    assert_eq!(
        bad_auth_ref.validate(),
        Err(OrchestrationError::SpatialAuthorityEscalation)
    );

    let mut bad_raw_ref = SpatialContextRef::component("DecapodLabs/amnion", "src/lib.rs", None);
    bad_raw_ref.include_raw_source = true;
    assert_eq!(
        bad_raw_ref.validate(),
        Err(OrchestrationError::RawTranscriptDumpRejected)
    );

    let mut oversized_label_ref =
        SpatialContextRef::estate("estate:1", "x".repeat(MAX_SPATIAL_LABEL_LEN + 1));
    assert_eq!(
        oversized_label_ref.validate(),
        Err(OrchestrationError::RawTranscriptDumpRejected)
    );
    oversized_label_ref.label = "All Workspaces".to_string();
    assert!(oversized_label_ref.validate().is_ok());

    let mut bad_snap = SpatialContextSnapshot::unselected("snap-1", "2026-12-19T14:00:00Z", vec![]);
    bad_snap.grants_authority = true;
    assert_eq!(
        bad_snap.validate(),
        Err(OrchestrationError::SpatialAuthorityEscalation)
    );

    // Clarification envelope without clarification_of_work_id fails closed.
    let missing_clar = OrchestrationEnvelope::new_unselected(
        "Yes, use amnion",
        PromptSource::Voice,
        "conv-1",
        "work-clar-missing",
        InteractionMode::Clarification,
        SpatialContextSnapshot::unselected("snap-2", "2026-12-19T14:00:00Z", vec![]),
        None,
        None,
        vec![],
    );
    assert!(matches!(
        missing_clar.validate(),
        Err(OrchestrationError::InvalidEnvelope(_))
    ));
}

#[test]
fn guarded_router_and_http_dispatch_enforce_modes_and_unselected_estate_scope() {
    // Spawn a minimal loopback HTTP server capturing request path + JSON body.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let mut captured = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_len = rest.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            reader.read_exact(&mut body_bytes).unwrap();
            let body: Value = serde_json::from_slice(&body_bytes).unwrap();
            captured.push((request_line.trim().to_string(), body));

            let resp_body = serde_json::json!({
                "lifecycle": {
                    "state": "ack",
                    "run_id": "run-estate-1",
                    "summary": "Accepted estate request"
                }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
        captured
    });

    let base_url = format!("http://{addr}");
    let raw_router = PincherActionRouter::new(None, Some(base_url.clone()), None);
    let ro_guarded = GuardedActionRouter::new(&raw_router, RequestMode::ReadOnly);

    let live = LiveSpatialContext::unselected();
    let snap = live.snapshot("snap-ro-1", "2026-12-19T14:10:00Z");

    // 1. GovernedExecution is BLOCKED in RequestMode::ReadOnly (denied, never hits server!).
    let gov_env = OrchestrationEnvelope::new_unselected(
        "Ship v0.4.1",
        PromptSource::Voice,
        "conv-http",
        "work-gov-denied",
        InteractionMode::GovernedExecution,
        snap.clone(),
        None,
        Some(HarnessRoute::new("antigravity", "gemini-2.5-pro")),
        vec![],
    );
    let denied = ro_guarded.submit_estate_orchestration_envelope(None, &gov_env);
    assert_eq!(denied.state, ReceiptState::Rejected);
    assert_eq!(denied.work_unit_id.as_deref(), Some("work-gov-denied"));
    assert!(!denied.authoritative);

    // 2. ReadOnlyInquiry IS allowed in RequestMode::ReadOnly and routes to POST /v1/explain with repo=null!
    let ro_env = OrchestrationEnvelope::new_unselected(
        "Which repositories need attention?",
        PromptSource::Voice,
        "conv-http",
        "work-ro-1",
        InteractionMode::ReadOnlyInquiry,
        snap.clone(),
        None,
        None,
        vec![],
    );
    let ro_receipt = ro_guarded.submit_estate_orchestration_envelope(None, &ro_env);
    assert_eq!(ro_receipt.state, ReceiptState::Acknowledged);
    assert_eq!(ro_receipt.work_unit_id.as_deref(), Some("work-ro-1"));
    assert!(!ro_receipt.authoritative);

    // 3. PincherClient::submit_orchestration_envelope_optional_repo(None, ...) sends repo=null to /v1/intents.
    let client = PincherClient::new(base_url, None);
    let card = client
        .submit_orchestration_envelope_optional_repo(None, &gov_env)
        .expect("estate governed submit via client");
    assert_eq!(card.run_id.as_deref(), Some("run-estate-1"));
    assert_eq!(card.repo_id, "");

    let captured = server.join().expect("server thread");
    assert_eq!(captured.len(), 2);
    assert!(captured[0].0.starts_with("POST /v1/explain "));
    assert!(captured[0].1["repo"].is_null());
    assert_eq!(captured[0].1["scope"], "estate_unselected");
    assert_eq!(captured[0].1["interaction_mode"], "read_only_inquiry");

    assert!(captured[1].0.starts_with("POST /v1/intents "));
    assert!(captured[1].1["repo"].is_null());
    assert_eq!(captured[1].1["scope"], "estate_unselected");
    assert_eq!(captured[1].1["interaction_mode"], "governed_execution");

    // 4. Disconnected router (no pincher_url) with None repo returns Unavailable truthfully (never invents repo!).
    let offline_router = PincherActionRouter::new(None, None, None);
    let offline_receipt = offline_router.submit_estate_orchestration_envelope(None, &ro_env);
    assert_eq!(offline_receipt.state, ReceiptState::Unavailable);
    assert!(!offline_receipt.authoritative);
}
