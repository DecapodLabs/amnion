//! Integration qualification suite for DecapodLabs/amnion#49:
//! 1. Durable crash-safe scoped correction delivery & recovery across peek, filter,
//!    higher stream positions, process exit between presentation and receipt,
//!    out-of-order/stale receipts, and strict separation of presentation,
//!    acknowledgement, action, and verification.
//! 2. Permission loss, withdrawal, supersession, authorized replacement vs unrelated
//!    same-display-name session, and preservation of unrelated pending items.
//! 3. Additional tracker adapter plugin qualification (equivalent poll & webhook,
//!    revised issue, adapter disable -> zero new authority or second outstanding decision).
//! 4. Attention coalescing across poll + notification, read-only inspection,
//!    interruption before acknowledgement, premise change before waking replacement,
//!    delayed old reply & recipient revocation.
//! 5. Optional additive `ReturnToWorkDigest` sections (`knowledge_state_deltas` and
//!    `governing_surface_proposals`) strictly from read-only supervisory receipts.

use amnion::attention_routing::{
    AttentionMessage, AttentionMessageClass, AttentionRoutingEngine, AttentionRoutingPolicy,
    CorrectionDeliveryStage, CorrectionReceipt, CorrectionReceiptRejection, DeliveryBoundary,
    EvidenceUsageRecord, RecipientRegistration, ResurfaceTrigger, ScopedCorrectionNotice,
};
use amnion::events::{SourceFreshness, SourceType};
use amnion::ticket_intake::TicketProviderKind;
use amnion::unattended_intake::{
    AdditionalTrackerAdapter, AuthenticatedIssuer, BlockageClassification,
    CanonicalDecapodReadback, DecisionContinuation, DecisionResumeRejection, DecisionSubject,
    DigestGoverningSurfaceProposal, DigestKnowledgeStateDelta, DurableDecisionStore,
    DurableHumanDecision, DurableHumanDecisionStatus, HumanDecisionResponse,
    HumanDecisionResponseKind, KnowledgeStateKind, NotificationChannelConfig,
    PinnedObservationCursor, ResumeVerificationRequest, ReturnToWorkDigest,
    SignalIntakeCoordinator, SignalIntakeDisposition, SignalMismatchKind, SignalTriggerKind,
    TrackerCandidateEnvelope, UnattendedIntakeError, VersionedSourceConfig, render_terminal_digest,
};
use serde_json::{Value, json};
use tempfile::tempdir;

fn make_usage(recipient: &str, session: &str, stable_ref: &str, rev: &str) -> EvidenceUsageRecord {
    EvidenceUsageRecord {
        recipient_id: recipient.to_string(),
        session_id: session.to_string(),
        evidence_ref: stable_ref.to_string(),
        used_revision: rev.to_string(),
        task_id: "code_01test49".to_string(),
        is_author: false,
        used_at: "2026-12-30T10:00:00Z".to_string(),
    }
}

fn make_correction(
    correction_id: &str,
    stable_ref: &str,
    prior_rev: &str,
    corrected_rev: &str,
    scope: &str,
    summary: &str,
    observed_at: &str,
) -> ScopedCorrectionNotice {
    ScopedCorrectionNotice {
        correction_id: correction_id.to_string(),
        stable_ref: stable_ref.to_string(),
        prior_revision: prior_rev.to_string(),
        corrected_revision: corrected_rev.to_string(),
        changed_scope: scope.to_string(),
        factual_summary: summary.to_string(),
        author_id: "agent:author".to_string(),
        required_scope: scope.to_string(),
        private_compartment: None,
        explicitly_addressed_recipient: None,
        explicitly_addressed_session: None,
        invalidates_mandatory_obligation: false,
        is_generic_finding: false,
        observed_at: observed_at.to_string(),
    }
}

#[test]
fn peek_filter_and_higher_stream_position_never_consume_unseen_item_or_wake_model_49() {
    let mut engine =
        AttentionRoutingEngine::new("repo:DecapodLabs/amnion", AttentionRoutingPolicy::default());
    engine.register_recipient(
        RecipientRegistration::online("agent:alice", "sess-a1", ["src/intake"])
            .with_display_name("Alice Reviewer"),
    );
    engine.record_evidence_usage(make_usage("agent:alice", "sess-a1", "mem:item-a", "rev-1"));
    engine.record_evidence_usage(make_usage("agent:alice", "sess-a1", "mem:item-b", "rev-1"));

    // Route two different eligible corrections to the same recipient.
    let rep_a = engine.route_scoped_correction(make_correction(
        "corr-a",
        "mem:item-a",
        "rev-1",
        "rev-2",
        "src/intake",
        "Item A corrected revision",
        "2026-12-30T10:01:00Z",
    ));
    let rep_b = engine.route_scoped_correction(make_correction(
        "corr-b",
        "mem:item-b",
        "rev-1",
        "rev-2",
        "src/intake",
        "Item B corrected revision",
        "2026-12-30T10:02:00Z",
    ));
    assert_eq!(rep_a.queued_online_recipients, vec!["agent:alice"]);
    assert_eq!(rep_b.queued_online_recipients, vec!["agent:alice"]);
    assert_eq!(engine.total_model_wakes, 0);

    // 1. Read-only peek sees both without consuming or changing stage.
    let peeked = engine.peek_corrections("agent:alice", "sess-a1", None);
    assert_eq!(peeked.len(), 2);
    assert_eq!(
        engine.correction_records["agent:alice|mem:item-a"].stage,
        CorrectionDeliveryStage::Queued
    );
    assert_eq!(
        engine.correction_records["agent:alice|mem:item-b"].stage,
        CorrectionDeliveryStage::Queued
    );

    // 2. Filter presentation to only item-a; item-b stays Queued (unseen).
    let presented_a = engine.present_corrections(
        "agent:alice",
        "sess-a1",
        DeliveryBoundary::ToolBoundary,
        Some("mem:item-a"),
        "2026-12-30T10:03:00Z",
    );
    assert_eq!(presented_a.len(), 1);
    assert_eq!(presented_a[0].stable_ref, "mem:item-a");
    assert_eq!(
        engine.correction_records["agent:alice|mem:item-a"].stage,
        CorrectionDeliveryStage::Presented
    );
    assert_eq!(
        engine.correction_records["agent:alice|mem:item-b"].stage,
        CorrectionDeliveryStage::Queued
    );

    // 3. Observe an unrelated later passive update advancing stream_position:
    //    must NOT wake the model or consume unseen item-b.
    let pos_before = engine.stream_position;
    let passive_outcome = engine.route_message(AttentionMessage {
        message_id: "msg-passive-later".to_string(),
        message_revision: "rev-1".to_string(),
        repo_id: "repo:DecapodLabs/amnion".to_string(),
        thread_id: "thread-passive".to_string(),
        target_recipient_id: "agent:alice".to_string(),
        target_session_id: Some("sess-a1".to_string()),
        class: AttentionMessageClass::PassiveUpdate,
        mandatory_obligation: false,
        authorized: true,
        freshness: SourceFreshness::Fresh,
        required_scope: "src/intake".to_string(),
        private_compartment: None,
        supersedes_revision: None,
        subject_rev: None,
        custody_id: None,
        summary: "Unrelated later status update".to_string(),
        observed_at: "2026-12-30T10:04:00Z".to_string(),
        resurface_triggers: ResurfaceTrigger::default(),
    });
    assert!(engine.stream_position > pos_before);
    assert_eq!(engine.total_model_wakes, 0);
    assert_eq!(engine.passive_model_wakes, 0);
    assert!(format!("{passive_outcome:?}").contains("SuppressedPassiveUpdate"));

    // 4. Reconnect through another authorized session: BOTH item-a (unacked) and
    //    item-b (unseen) survive and are recovered intact.
    let recovered =
        engine.recover_outstanding_corrections("agent:alice", "sess-a2", "2026-12-30T10:05:00Z");
    let refs: Vec<&str> = recovered.iter().map(|p| p.stable_ref.as_str()).collect();
    assert_eq!(refs, vec!["mem:item-a", "mem:item-b"]);
    assert!(recovered.iter().all(|p| p.session_id == "sess-a2"));
    assert_eq!(engine.total_model_wakes, 0);
}

#[test]
fn crash_after_fetch_recovers_latest_revision_and_enforces_stage_separation_and_stale_receipt_rejection_49()
 {
    let dir = tempdir().expect("tempdir");
    let store_path = dir.path().join("attention_engine.json");

    let mut engine =
        AttentionRoutingEngine::new("repo:DecapodLabs/amnion", AttentionRoutingPolicy::default());
    engine.register_recipient(RecipientRegistration::online(
        "agent:bob",
        "sess-b1",
        ["src/intake"],
    ));
    engine.record_evidence_usage(make_usage("agent:bob", "sess-b1", "mem:spec-1", "rev-1"));

    // Enqueue rev-2, present to sess-b1, persist atomically, then drop engine
    // (simulating recipient process kill after fetch and before receipt!).
    engine.route_scoped_correction(make_correction(
        "corr-spec-r2",
        "mem:spec-1",
        "rev-1",
        "rev-2",
        "src/intake",
        "Revision 2 update",
        "2026-12-30T11:00:00Z",
    ));
    let fetched = engine.present_corrections(
        "agent:bob",
        "sess-b1",
        DeliveryBoundary::ToolBoundary,
        None,
        "2026-12-30T11:01:00Z",
    );
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0].corrected_revision, "rev-2");
    engine.save_to_path(&store_path).expect("atomic save");
    drop(engine);

    // Reload from durable disk state after crash.
    let mut reloaded = AttentionRoutingEngine::load_from_path(&store_path).expect("reload");

    // Duplicate delivery of rev-2 is deduplicated without losing the presented obligation.
    let dup_rep = reloaded.route_scoped_correction(make_correction(
        "corr-spec-r2",
        "mem:spec-1",
        "rev-1",
        "rev-2",
        "src/intake",
        "Revision 2 update",
        "2026-12-30T11:01:30Z",
    ));
    assert_eq!(dup_rep.duplicate_suppressed_count, 1);

    // Newer revision rev-3 arrives while recipient is offline after crash -> supersedes rev-2.
    reloaded.set_recipient_online("agent:bob", false);
    reloaded.route_scoped_correction(make_correction(
        "corr-spec-r3",
        "mem:spec-1",
        "rev-2",
        "rev-3",
        "src/intake",
        "Revision 3 superseding update",
        "2026-12-30T11:02:00Z",
    ));
    assert_eq!(reloaded.correction_history.len(), 1);
    assert_eq!(
        reloaded.correction_history[0].stage,
        CorrectionDeliveryStage::Superseded
    );
    assert_eq!(
        reloaded.correction_history[0]
            .superseded_by_revision
            .as_deref(),
        Some("rev-3")
    );

    // Recipient reconnects on sess-b2 and recovers ONLY the latest rev-3.
    let recovered =
        reloaded.recover_outstanding_corrections("agent:bob", "sess-b2", "2026-12-30T11:03:00Z");
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].corrected_revision, "rev-3");
    assert_eq!(recovered[0].correction_id, "corr-spec-r3");

    // Late acknowledgement from old sess-b1 MUST fail closed and CANNOT clear rev-3!
    let old_sess_err = reloaded
        .record_correction_receipt(CorrectionReceipt::new(
            "rcpt-old-sess",
            "mem:spec-1",
            "corr-spec-r3",
            "rev-3",
            "agent:bob",
            "sess-b1",
            CorrectionDeliveryStage::Acknowledged,
            "2026-12-30T11:03:10Z",
            SourceType::Pincher,
        ))
        .unwrap_err();
    assert!(matches!(
        old_sess_err,
        CorrectionReceiptRejection::SessionMismatch { .. }
    ));

    // Late acknowledgement for superseded rev-2 on active sess-b2 MUST fail closed!
    let old_rev_err = reloaded
        .record_correction_receipt(CorrectionReceipt::new(
            "rcpt-old-rev",
            "mem:spec-1",
            "corr-spec-r2",
            "rev-2",
            "agent:bob",
            "sess-b2",
            CorrectionDeliveryStage::Acknowledged,
            "2026-12-30T11:03:20Z",
            SourceType::Pincher,
        ))
        .unwrap_err();
    assert!(matches!(
        old_rev_err,
        CorrectionReceiptRejection::StaleOrSupersededRevision { .. }
    ));
    assert_eq!(
        reloaded.correction_records["agent:bob|mem:spec-1"].stage,
        CorrectionDeliveryStage::Presented
    );

    // Valid Acknowledged receipt advances Presented -> Acknowledged (distinct from Acted/Verified).
    let ack_rcpt = CorrectionReceipt::new(
        "rcpt-ack-r3",
        "mem:spec-1",
        "corr-spec-r3",
        "rev-3",
        "agent:bob",
        "sess-b2",
        CorrectionDeliveryStage::Acknowledged,
        "2026-12-30T11:04:00Z",
        SourceType::Pincher,
    );
    assert!(!ack_rcpt.proves_adoption);
    assert!(!ack_rcpt.proves_comprehension);
    assert!(!ack_rcpt.grants_authority);
    assert_eq!(
        reloaded
            .record_correction_receipt(ack_rcpt.clone())
            .expect("ack succeeds"),
        CorrectionDeliveryStage::Acknowledged
    );
    // Duplicate receipt is rejected.
    assert!(matches!(
        reloaded.record_correction_receipt(ack_rcpt),
        Err(CorrectionReceiptRejection::DuplicateReceipt { .. })
    ));

    // Acted stage is distinct from Verified.
    assert_eq!(
        reloaded
            .record_correction_receipt(
                CorrectionReceipt::new(
                    "rcpt-act-r3",
                    "mem:spec-1",
                    "corr-spec-r3",
                    "rev-3",
                    "agent:bob",
                    "sess-b2",
                    CorrectionDeliveryStage::Acted,
                    "2026-12-30T11:05:00Z",
                    SourceType::Pincher,
                )
                .with_action_ref("commit:abc1234"),
            )
            .expect("acted succeeds"),
        CorrectionDeliveryStage::Acted
    );

    // Verified stage without canonical Decapod proof ref fails closed.
    assert!(matches!(
        reloaded.record_correction_receipt(CorrectionReceipt::new(
            "rcpt-ver-bad",
            "mem:spec-1",
            "corr-spec-r3",
            "rev-3",
            "agent:bob",
            "sess-b2",
            CorrectionDeliveryStage::Verified,
            "2026-12-30T11:06:00Z",
            SourceType::Pincher,
        )),
        Err(CorrectionReceiptRejection::VerificationRequiresDecapodProofRef)
    ));

    // Verified stage with canonical Decapod proof ref succeeds.
    let ver_rcpt = CorrectionReceipt::new(
        "rcpt-ver-ok",
        "mem:spec-1",
        "corr-spec-r3",
        "rev-3",
        "agent:bob",
        "sess-b2",
        CorrectionDeliveryStage::Verified,
        "2026-12-30T11:06:30Z",
        SourceType::Decapod,
    )
    .with_decapod_proof_ref("decapod:receipt:ve_49_verified");
    assert!(ver_rcpt.proves_adoption);
    assert!(!ver_rcpt.grants_authority);
    assert_eq!(
        reloaded
            .record_correction_receipt(ver_rcpt)
            .expect("verified succeeds"),
        CorrectionDeliveryStage::Verified
    );

    // Out-of-order late Acknowledged receipt after Verified is rejected and never regresses stage.
    assert!(matches!(
        reloaded.record_correction_receipt(CorrectionReceipt::new(
            "rcpt-late-ack",
            "mem:spec-1",
            "corr-spec-r3",
            "rev-3",
            "agent:bob",
            "sess-b2",
            CorrectionDeliveryStage::Acknowledged,
            "2026-12-30T11:07:00Z",
            SourceType::Pincher,
        )),
        Err(CorrectionReceiptRejection::StageAlreadyAdvanced {
            current_stage: CorrectionDeliveryStage::Verified,
            receipt_stage: CorrectionDeliveryStage::Acknowledged,
        })
    ));
}

#[test]
fn permission_loss_withdrawal_and_same_display_name_impostor_fail_closed_preserving_unrelated_items_49()
 {
    let mut engine =
        AttentionRoutingEngine::new("repo:DecapodLabs/amnion", AttentionRoutingPolicy::default());
    engine.register_recipient(
        RecipientRegistration::online("agent:alice", "sess-a1", ["src/intake"])
            .with_display_name("Alice Reviewer"),
    );
    // Authorized replacement with distinct recipient_id and matching scope.
    engine.register_recipient(
        RecipientRegistration::online("agent:alice-replacement", "sess-rep1", ["src/intake"])
            .with_display_name("Alice Backup"),
    );
    // Unrelated session sharing the EXACT SAME display_name ("Alice Reviewer") but lacking scope!
    engine.register_recipient(
        RecipientRegistration::online("agent:impostor", "sess-imp1", ["src/unrelated"])
            .with_display_name("Alice Reviewer"),
    );

    engine.record_evidence_usage(make_usage("agent:alice", "sess-a1", "mem:keep", "rev-1"));
    engine.record_evidence_usage(make_usage(
        "agent:alice",
        "sess-a1",
        "mem:withdraw",
        "rev-1",
    ));

    engine.route_scoped_correction(make_correction(
        "corr-keep",
        "mem:keep",
        "rev-1",
        "rev-2",
        "src/intake",
        "Unrelated pending item that must be preserved",
        "2026-12-30T12:00:00Z",
    ));
    engine.route_scoped_correction(make_correction(
        "corr-withdraw",
        "mem:withdraw",
        "rev-1",
        "rev-2",
        "src/intake",
        "Item that will be withdrawn",
        "2026-12-30T12:01:00Z",
    ));

    // Impostor with identical display_name gets ZERO summaries on peek/present/recover!
    assert!(
        engine
            .peek_corrections("agent:impostor", "sess-imp1", None)
            .is_empty()
    );
    assert!(
        engine
            .present_corrections(
                "agent:impostor",
                "sess-imp1",
                DeliveryBoundary::OnDemandPull,
                None,
                "2026-12-30T12:02:00Z"
            )
            .is_empty()
    );

    // Withdraw mem:withdraw -> strictly preserves unrelated pending item mem:keep!
    let withdrawn = engine.withdraw_correction(
        "mem:withdraw",
        "upstream evidence retracted",
        "2026-12-30T12:03:00Z",
    );
    assert_eq!(withdrawn, 1);
    let remaining_for_alice = engine.peek_corrections("agent:alice", "sess-a1", None);
    assert_eq!(remaining_for_alice.len(), 1);
    assert_eq!(remaining_for_alice[0].stable_ref, "mem:keep");

    // Revoke agent:alice permission -> access check blocks even summary preview!
    engine.revoke_recipient_permission("agent:alice");
    assert!(
        engine
            .peek_corrections("agent:alice", "sess-a1", None)
            .is_empty()
    );
    assert!(
        engine
            .recover_outstanding_corrections("agent:alice", "sess-a2", "2026-12-30T12:04:00Z")
            .is_empty()
    );

    // Attempting to transfer to impostor fails to move src/intake obligation (unauthorized).
    let impostor_transfer = engine
        .transfer_outstanding_to_replacement(
            "agent:alice",
            "agent:impostor",
            "2026-12-30T12:04:30Z",
        )
        .expect("transfer evaluates scope per obligation");
    assert!(impostor_transfer.is_empty());
    assert!(
        engine
            .peek_corrections("agent:impostor", "sess-imp1", None)
            .is_empty()
    );

    // Transfer to still-authorized replacement succeeds and preserves mem:keep!
    let transferred = engine
        .transfer_outstanding_to_replacement(
            "agent:alice",
            "agent:alice-replacement",
            "2026-12-30T12:05:00Z",
        )
        .expect("authorized replacement transfer");
    assert_eq!(transferred, vec!["mem:keep"]);
    let rep_items = engine.peek_corrections("agent:alice-replacement", "sess-rep1", None);
    assert_eq!(rep_items.len(), 1);
    assert_eq!(rep_items[0].stable_ref, "mem:keep");

    // Normal machine-recoverable blockage remains autonomous (zero human gate).
    let mut decisions = DurableDecisionStore::new();
    let machine_err = decisions
        .record_genuine_decision(
            &BlockageClassification::machine_recoverable("transient 503", "exponential_backoff"),
            DurableHumanDecision::new(
                "dec-auto-blocked",
                1,
                DecisionSubject {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    task_id: "code_auto".to_string(),
                    intent_id: "intent:auto".to_string(),
                    subject_rev: "abc1234".to_string(),
                },
                "src/intake",
                "human_owner",
                ["human:alice"],
                "2026-12-30T12:00:00Z",
                "2099-01-01T00:00:00Z",
                "Should not create human gate",
                "Routine machine recovery",
                DecisionContinuation {
                    admissible_action: "retry".to_string(),
                    allowed_scope: vec!["src/intake".to_string()],
                    next_step_summary: "Retry automatically".to_string(),
                },
            ),
            "2026-12-30T12:06:00Z",
        )
        .unwrap_err();
    assert!(matches!(
        machine_err,
        UnattendedIntakeError::RoutineHumanGateForbidden(_)
    ));
}

struct SyntheticExternalTrackerPlugin {
    candidates: Vec<TrackerCandidateEnvelope>,
}

impl AdditionalTrackerAdapter for SyntheticExternalTrackerPlugin {
    fn adapter_id(&self) -> &str {
        "plugin:synthetic_tracker_v1"
    }

    fn provider_kind(&self) -> TicketProviderKind {
        TicketProviderKind::GitHub
    }

    fn fetch_poll_candidates(
        &self,
        _cursor: &str,
        max_items: usize,
    ) -> Result<Vec<TrackerCandidateEnvelope>, UnattendedIntakeError> {
        Ok(self.candidates.iter().take(max_items).cloned().collect())
    }

    fn normalize_webhook_candidate(
        &self,
        raw: &Value,
    ) -> Result<TrackerCandidateEnvelope, UnattendedIntakeError> {
        Ok(TrackerCandidateEnvelope {
            source_identity: raw["source_identity"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            external_uri: raw["external_uri"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            original_link: raw["original_link"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            revision: raw["revision"].as_str().unwrap_or_default().to_string(),
            stable_operation_key: raw["stable_operation_key"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            title: raw["title"].as_str().unwrap_or_default().to_string(),
            prompt_body: raw["prompt_body"].as_str().unwrap_or_default().to_string(),
            actor: raw["actor"].as_str().unwrap_or_default().to_string(),
            observed_at: raw["observed_at"].as_str().unwrap_or_default().to_string(),
            source_revision: raw["source_revision"].as_str().map(str::to_owned),
            requested_scope: raw["requested_scope"].as_str().map(str::to_owned),
        })
    }
}

#[test]
fn additional_tracker_adapter_poll_webhook_revision_and_disable_produces_one_original_one_revision_zero_extra_decision_49()
 {
    let mut coord = SignalIntakeCoordinator::default_v1();
    coord
        .register_source(VersionedSourceConfig::read_only_intake(
            "src-plugin-1",
            TicketProviderKind::GitHub,
            "cfg.v1",
            "intake.rule.v1",
            "DecapodLabs/amnion",
        ))
        .expect("register source");

    let issuer = AuthenticatedIssuer::verified("svc:tracker-poller", "mtls");
    let orig_candidate = TrackerCandidateEnvelope {
        source_identity: "tracker:issue-900".to_string(),
        external_uri: "github:DecapodLabs/amnion#900".to_string(),
        original_link: "https://github.com/DecapodLabs/amnion/issues/900".to_string(),
        revision: "rev-1".to_string(),
        stable_operation_key: "op-issue-900-r1".to_string(),
        title: "Harden bounded intake cursor validation".to_string(),
        prompt_body: "Validate cursor bounds without introducing a second dispatcher.".to_string(),
        actor: "contributor:sam".to_string(),
        observed_at: "2026-12-30T13:00:00Z".to_string(),
        source_revision: Some("1111111111111111111111111111111111111111".to_string()),
        requested_scope: Some("src/unattended_intake.rs".to_string()),
    };

    let plugin = SyntheticExternalTrackerPlugin {
        candidates: vec![orig_candidate.clone()],
    };

    // 1. Poll delivery admits ONE original intent (grants_authority=false).
    let poll_outcomes = coord
        .poll_from_additional_adapter("src-plugin-1", &plugin, "cur-1", 10, issuer.clone())
        .expect("poll succeeds");
    assert_eq!(poll_outcomes.len(), 1);
    assert!(matches!(
        poll_outcomes[0].disposition,
        SignalIntakeDisposition::AdmittedNewIntent { .. }
    ));
    assert!(!poll_outcomes[0].grants_authority);
    assert_eq!(
        poll_outcomes[0]
            .canonical_envelope
            .as_ref()
            .and_then(|e| e.source_url.as_deref()),
        Some("https://github.com/DecapodLabs/amnion/issues/900")
    );

    // 2. Equivalent webhook delivery deduplicates cleanly (zero duplicate work).
    let webhook_cand = plugin
        .normalize_webhook_candidate(&json!({
            "source_identity": "tracker:issue-900",
            "external_uri": "github:DecapodLabs/amnion#900",
            "original_link": "https://github.com/DecapodLabs/amnion/issues/900",
            "revision": "rev-1",
            "stable_operation_key": "op-issue-900-r1",
            "title": "Harden bounded intake cursor validation",
            "prompt_body": "Validate cursor bounds without introducing a second dispatcher.",
            "actor": "contributor:sam",
            "observed_at": "2026-12-30T13:00:15Z",
            "source_revision": "1111111111111111111111111111111111111111",
            "requested_scope": "src/unattended_intake.rs"
        }))
        .expect("normalize webhook");
    let webhook_out = coord.ingest_tracker_candidate(
        "src-plugin-1",
        SignalTriggerKind::Webhook,
        "cur-1-wh",
        issuer.clone(),
        &webhook_cand,
    );
    assert!(matches!(
        webhook_out.disposition,
        SignalIntakeDisposition::DeduplicatedCrossTransport { .. }
    ));
    assert!(!webhook_out.created_work);
    assert!(!webhook_out.grants_authority);

    // Record ONE genuine decision for the admitted intent.
    let mut decisions = DurableDecisionStore::new();
    decisions
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Confirm scope boundary"),
            DurableHumanDecision::new(
                "dec-issue-900",
                1,
                DecisionSubject {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    task_id: "code_900".to_string(),
                    intent_id: "github:DecapodLabs/amnion#900".to_string(),
                    subject_rev: "1111111111111111111111111111111111111111".to_string(),
                },
                "src/unattended_intake.rs",
                "human_owner:maintainer",
                ["human:alice"],
                "2026-12-30T13:01:00Z",
                "2099-01-01T00:00:00Z",
                "Approve cursor bound change?",
                "Updates poll cursor validation",
                DecisionContinuation {
                    admissible_action: "resume_task".to_string(),
                    allowed_scope: vec!["src/unattended_intake.rs".to_string()],
                    next_step_summary: "Apply change and validate".to_string(),
                },
            ),
            "2026-12-30T13:01:00Z",
        )
        .expect("record r1 decision");

    // 3. Feed a revised issue -> admits ONE revision (revision_number == 2), zero new authority,
    //    and coalesces into the SAME single outstanding decision at rev 2.
    let revised_cand = TrackerCandidateEnvelope {
        revision: "rev-2".to_string(),
        stable_operation_key: "op-issue-900-r2".to_string(),
        prompt_body: "Validate cursor bounds and reject empty watermarks.".to_string(),
        observed_at: "2026-12-30T13:05:00Z".to_string(),
        ..orig_candidate.clone()
    };
    let rev_out = coord.ingest_tracker_candidate(
        "src-plugin-1",
        SignalTriggerKind::Webhook,
        "cur-2-wh",
        issuer.clone(),
        &revised_cand,
    );
    assert!(matches!(
        rev_out.disposition,
        SignalIntakeDisposition::MeaningfullyRevisedIntent {
            revision_number: 2,
            ..
        }
    ));
    assert!(!rev_out.grants_authority);
    assert_eq!(coord.seen_operations.len(), 2); // 1 original + 1 revision

    decisions
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Confirm revised scope boundary"),
            DurableHumanDecision::new(
                "dec-issue-900",
                2,
                DecisionSubject {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    task_id: "code_900".to_string(),
                    intent_id: "github:DecapodLabs/amnion#900".to_string(),
                    subject_rev: "2222222222222222222222222222222222222222".to_string(),
                },
                "src/unattended_intake.rs",
                "human_owner:maintainer",
                ["human:alice"],
                "2026-12-30T13:05:30Z",
                "2099-01-01T00:00:00Z",
                "Approve revised cursor + empty watermark check?",
                "Updates poll cursor and watermark validation",
                DecisionContinuation {
                    admissible_action: "resume_task".to_string(),
                    allowed_scope: vec!["src/unattended_intake.rs".to_string()],
                    next_step_summary: "Apply revised change and validate".to_string(),
                },
            ),
            "2026-12-30T13:05:30Z",
        )
        .expect("supersede to r2");

    // 4. Disable the adapter -> subsequent poll & webhook deliveries fail closed with
    //    IntakeNotOptedIn; zero new authority and still only ONE outstanding decision!
    coord
        .set_source_enabled("src-plugin-1", false)
        .expect("disable adapter");
    let post_disable_poll = coord
        .poll_from_additional_adapter("src-plugin-1", &plugin, "cur-3", 10, issuer.clone())
        .expect("disabled poll returns rejected outcome");
    assert_eq!(post_disable_poll.len(), 1);
    assert!(matches!(
        post_disable_poll[0].disposition,
        SignalIntakeDisposition::Rejected { ref mismatch }
            if matches!(mismatch.as_ref(), SignalMismatchKind::IntakeNotOptedIn { .. })
    ));
    assert!(!post_disable_poll[0].created_work);
    assert!(!post_disable_poll[0].grants_authority);

    let post_disable_wh = coord.ingest_tracker_candidate(
        "src-plugin-1",
        SignalTriggerKind::Webhook,
        "cur-4",
        issuer,
        &TrackerCandidateEnvelope {
            revision: "rev-3".to_string(),
            stable_operation_key: "op-issue-900-r3".to_string(),
            prompt_body: "Attempt after adapter disabled".to_string(),
            observed_at: "2026-12-30T13:10:00Z".to_string(),
            ..orig_candidate
        },
    );
    assert!(matches!(
        post_disable_wh.disposition,
        SignalIntakeDisposition::Rejected { ref mismatch }
            if matches!(mismatch.as_ref(), SignalMismatchKind::IntakeNotOptedIn { .. })
    ));
    assert_eq!(coord.seen_operations.len(), 2);
    let outstanding =
        decisions.retrieve_outstanding(Some("DecapodLabs/amnion"), "2026-12-30T13:11:00Z");
    assert_eq!(outstanding.len(), 1);
    assert_eq!(outstanding[0].decision_revision, 2);
    assert_eq!(decisions.decision_history.len(), 1);
    assert_eq!(
        decisions.decision_history[0].status,
        DurableHumanDecisionStatus::Superseded
    );
}

#[test]
fn coalesce_pending_request_across_poll_notification_premise_change_delayed_reply_and_revocation_49()
{
    let mut store = DurableDecisionStore::new();
    store
        .configure_notification_channel(NotificationChannelConfig::opt_in(
            "chan-ops",
            "slack_adapter",
            "ops-alerts",
        ))
        .expect("configure opt-in channel");

    // Record rev 1 -> emits 1 wake notification; idempotent duplicate emits 0.
    let dec_r1 = DurableHumanDecision::new(
        "dec-coalesce-49",
        1,
        DecisionSubject {
            repo_id: "repo:DecapodLabs/amnion".to_string(),
            task_id: "code_coalesce".to_string(),
            intent_id: "intent:coalesce".to_string(),
            subject_rev: "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111".to_string(),
        },
        "src/unattended_intake.rs",
        "human_owner:primary",
        ["human:alice"],
        "2026-12-30T14:00:00Z",
        "2099-01-01T00:00:00Z",
        "Original premise: approve rollout A?",
        "Rollout A boundary",
        DecisionContinuation {
            admissible_action: "resume_rollout".to_string(),
            allowed_scope: vec!["src/unattended_intake.rs".to_string()],
            next_step_summary: "Proceed with A".to_string(),
        },
    )
    .with_required_grant("grant-coalesce-1");

    let n1 = store
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Rollout decision"),
            dec_r1.clone(),
            "2026-12-30T14:00:00Z",
        )
        .expect("record r1");
    assert_eq!(n1.len(), 1);
    assert!(n1[0].is_wake_signal_only && !n1[0].grants_authority);

    // Duplicate delivery via second transport (poll + notification) emits ZERO duplicate alerts.
    let n_dup = store
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Rollout decision"),
            dec_r1,
            "2026-12-30T14:00:10Z",
        )
        .expect("idempotent duplicate");
    assert!(n_dup.is_empty());

    // Unrelated decision for another task to prove unrelated work is preserved undisturbed.
    store
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Unrelated task decision"),
            DurableHumanDecision::new(
                "dec-unrelated-49",
                1,
                DecisionSubject {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    task_id: "code_unrelated".to_string(),
                    intent_id: "intent:unrelated".to_string(),
                    subject_rev: "cccc3333cccc3333cccc3333cccc3333cccc3333".to_string(),
                },
                "src/ui.rs",
                "human_owner:ui",
                ["human:carol"],
                "2026-12-30T14:00:20Z",
                "2099-01-01T00:00:00Z",
                "Approve unrelated UI update?",
                "Scoped to src/ui.rs",
                DecisionContinuation {
                    admissible_action: "resume_ui".to_string(),
                    allowed_scope: vec!["src/ui.rs".to_string()],
                    next_step_summary: "Update UI".to_string(),
                },
            ),
            "2026-12-30T14:00:20Z",
        )
        .expect("record unrelated");

    // Inspect r1 as human:alice (read-only) — inspection alone CANNOT consume work!
    let preview_alice = store.inspect_outstanding_for_actor(
        "human:alice",
        Some("DecapodLabs/amnion"),
        "2026-12-30T14:01:00Z",
    );
    assert_eq!(preview_alice.len(), 1);
    assert_eq!(preview_alice[0].decision_revision, 1);
    // Wrong recipient human:eve sees ZERO summaries (no wrong-recipient disclosure).
    assert!(
        store
            .inspect_outstanding_for_actor(
                "human:eve",
                Some("DecapodLabs/amnion"),
                "2026-12-30T14:01:00Z"
            )
            .is_empty()
    );

    // Interrupt before acknowledgment and change premise before waking replacement (human:bob).
    let dec_r2 = DurableHumanDecision::new(
        "dec-coalesce-49",
        2,
        DecisionSubject {
            repo_id: "repo:DecapodLabs/amnion".to_string(),
            task_id: "code_coalesce".to_string(),
            intent_id: "intent:coalesce".to_string(),
            subject_rev: "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222".to_string(),
        },
        "src/unattended_intake.rs",
        "human_owner:replacement",
        ["human:bob"],
        "2026-12-30T14:02:00Z",
        "2099-01-01T00:00:00Z",
        "Revised premise: approve scoped rollout B?",
        "Rollout B narrowed boundary",
        DecisionContinuation {
            admissible_action: "resume_rollout_b".to_string(),
            allowed_scope: vec!["src/unattended_intake.rs".to_string()],
            next_step_summary: "Proceed with B".to_string(),
        },
    )
    .with_required_grant("grant-coalesce-2");

    let n2 = store
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Revised rollout decision"),
            dec_r2,
            "2026-12-30T14:02:00Z",
        )
        .expect("record r2");
    assert_eq!(n2.len(), 1);
    assert_eq!(n2[0].decision_revision, 2);

    // Old preview remains in durable history; exactly ONE actionable request for human:bob at rev 2.
    assert_eq!(store.decision_history.len(), 1);
    assert_eq!(store.decision_history[0].decision_revision, 1);
    assert_eq!(
        store.decision_history[0].status,
        DurableHumanDecisionStatus::Superseded
    );
    assert!(
        store
            .inspect_outstanding_for_actor(
                "human:alice",
                Some("DecapodLabs/amnion"),
                "2026-12-30T14:02:10Z"
            )
            .is_empty()
    );
    let bob_view = store.inspect_outstanding_for_actor(
        "human:bob",
        Some("DecapodLabs/amnion"),
        "2026-12-30T14:02:10Z",
    );
    assert_eq!(bob_view.len(), 1);
    assert_eq!(bob_view[0].decision_revision, 2);

    // Delayed old reply from human:alice for rev 1 MUST fail closed!
    let delayed_err = store
        .submit_response(
            HumanDecisionResponse {
                response_id: "resp-delayed-r1".to_string(),
                decision_id: "dec-coalesce-49".to_string(),
                decision_revision: 1,
                repo_id: "repo:DecapodLabs/amnion".to_string(),
                task_id: "code_coalesce".to_string(),
                subject_rev: "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222".to_string(),
                actor: "human:alice".to_string(),
                grant_id: Some("grant-coalesce-1".to_string()),
                kind: HumanDecisionResponseKind::Approve,
                rationale: "Delayed reply to old premise".to_string(),
                responded_at: "2026-12-30T14:03:00Z".to_string(),
                canonical_readback_verified: true,
                canonical_receipt_ref: Some("decapod:rcpt:old".to_string()),
            },
            "2026-12-30T14:03:00Z",
        )
        .unwrap_err();
    assert!(matches!(
        delayed_err,
        DecisionResumeRejection::OutOfOrderOrSuperseded {
            expected_revision: 2,
            actual_revision: 1,
        }
    ));

    // Revoke replacement recipient human:bob -> inspection discloses nothing and reply fails closed!
    store.revoke_actor("human:bob");
    assert!(
        store
            .inspect_outstanding_for_actor(
                "human:bob",
                Some("DecapodLabs/amnion"),
                "2026-12-30T14:04:00Z"
            )
            .is_empty()
    );
    let revoked_reply_err = store
        .submit_response(
            HumanDecisionResponse {
                response_id: "resp-revoked-bob".to_string(),
                decision_id: "dec-coalesce-49".to_string(),
                decision_revision: 2,
                repo_id: "repo:DecapodLabs/amnion".to_string(),
                task_id: "code_coalesce".to_string(),
                subject_rev: "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222".to_string(),
                actor: "human:bob".to_string(),
                grant_id: Some("grant-coalesce-2".to_string()),
                kind: HumanDecisionResponseKind::Approve,
                rationale: "Post-revocation attempt".to_string(),
                responded_at: "2026-12-30T14:04:10Z".to_string(),
                canonical_readback_verified: true,
                canonical_receipt_ref: Some("decapod:rcpt:bob".to_string()),
            },
            "2026-12-30T14:04:10Z",
        )
        .unwrap_err();
    assert!(matches!(
        revoked_reply_err,
        DecisionResumeRejection::ForeignActor { .. }
    ));

    // Resume check fails closed with no authority transfer.
    let rb = CanonicalDecapodReadback {
        repo_id: "repo:DecapodLabs/amnion".to_string(),
        task_id: "code_coalesce".to_string(),
        decision_id: "dec-coalesce-49".to_string(),
        subject_rev: "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222".to_string(),
        grant_id: Some("grant-coalesce-2".to_string()),
        grant_active: true,
        online_verified: true,
        receipt_ref: Some("decapod:rcpt:live".to_string()),
        diagnostic: None,
    };
    let verdict = store.verify_resume_admissibility(&ResumeVerificationRequest {
        agent_repo_id: "repo:DecapodLabs/amnion",
        agent_task_id: "code_coalesce",
        decision_id: "dec-coalesce-49",
        agent_subject_rev: "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222",
        readback: &rb,
        now: "2026-12-30T14:05:00Z",
    });
    assert!(!verdict.admissible);

    // Unrelated task decision for human:carol remains untouched and accessible.
    let carol_items = store.inspect_outstanding_for_actor(
        "human:carol",
        Some("DecapodLabs/amnion"),
        "2026-12-30T14:05:00Z",
    );
    assert_eq!(carol_items.len(), 1);
    assert_eq!(carol_items[0].decision_id, "dec-unrelated-49");
}

#[test]
fn return_to_work_digest_supports_optional_supervisory_knowledge_deltas_and_governing_proposals_fail_closed_49()
 {
    let cursor = PinnedObservationCursor {
        cursor_id: "cur-digest-49".to_string(),
        repo_id: "repo:DecapodLabs/amnion".to_string(),
        observed_at: "2026-12-30T15:00:00Z".to_string(),
        head_rev: Some("55ef1a48de49525688d172683925c085aef30423".to_string()),
        sequence_watermark: Some(42),
        receipt_count: 3,
    };
    let decisions = DurableDecisionStore::new();
    let base_digest =
        ReturnToWorkDigest::from_canonical_receipts(cursor, &[], &decisions, "2026-12-30T15:00:00Z")
            .expect("base digest");
    assert!(base_digest.knowledge_state_deltas.is_empty());
    assert!(base_digest.governing_surface_proposals.is_empty());
    let base_sha = base_digest.canonical_digest_sha256.clone();

    let enriched = base_digest
        .clone()
        .with_supervisory_additions(
            vec![
                DigestKnowledgeStateDelta {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    knowledge_id: "know:k1".to_string(),
                    state: KnowledgeStateKind::Accepted,
                    prior_state: Some(KnowledgeStateKind::Provisional),
                    receipt_ref: "decapod:sup:rcpt-1".to_string(),
                    summary: "Accepted durable receipt recovery invariant".to_string(),
                    observed_at: "2026-12-30T14:55:00Z".to_string(),
                },
                DigestKnowledgeStateDelta {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    knowledge_id: "know:k2".to_string(),
                    state: KnowledgeStateKind::Provisional,
                    prior_state: None,
                    receipt_ref: "decapod:sup:rcpt-2".to_string(),
                    summary: "Provisional tracker plugin observation".to_string(),
                    observed_at: "2026-12-30T14:56:00Z".to_string(),
                },
                DigestKnowledgeStateDelta {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    knowledge_id: "know:k3".to_string(),
                    state: KnowledgeStateKind::Superseded,
                    prior_state: Some(KnowledgeStateKind::Accepted),
                    receipt_ref: "decapod:sup:rcpt-3".to_string(),
                    summary: "Superseded legacy drain-only assumption".to_string(),
                    observed_at: "2026-12-30T14:57:00Z".to_string(),
                },
                DigestKnowledgeStateDelta {
                    repo_id: "repo:DecapodLabs/amnion".to_string(),
                    knowledge_id: "know:k4".to_string(),
                    state: KnowledgeStateKind::Withdrawn,
                    prior_state: Some(KnowledgeStateKind::Provisional),
                    receipt_ref: "decapod:sup:rcpt-4".to_string(),
                    summary: "Withdrawn stale cursor proposal".to_string(),
                    observed_at: "2026-12-30T14:58:00Z".to_string(),
                },
            ],
            vec![DigestGoverningSurfaceProposal {
                repo_id: "repo:DecapodLabs/amnion".to_string(),
                proposal_id: "prop:arch-49".to_string(),
                target_surface: ".decapod/managed/specs/ARCHITECTURE.md".to_string(),
                status: "proposed".to_string(),
                receipt_ref: "decapod:sup:rcpt-5".to_string(),
                summary: "Document durable correction receipt lifecycle".to_string(),
                observed_at: "2026-12-30T14:59:00Z".to_string(),
                grants_authority: false,
            }],
        )
        .expect("valid supervisory additions");

    assert_eq!(enriched.knowledge_state_deltas.len(), 4);
    assert_eq!(enriched.governing_surface_proposals.len(), 1);
    assert_ne!(enriched.canonical_digest_sha256, base_sha);
    assert!(enriched.is_wake_signal_only);
    assert!(!enriched.grants_authority);
    assert!(!enriched.claims_completion);

    let rendered = render_terminal_digest(&enriched);
    assert!(rendered.contains("7. Knowledge State Deltas (4):"));
    assert!(rendered.contains("[KNOW:ACCEPTED] know:k1"));
    assert!(rendered.contains("[KNOW:PROVISIONAL] know:k2"));
    assert!(rendered.contains("[KNOW:SUPERSEDED] know:k3"));
    assert!(rendered.contains("[KNOW:WITHDRAWN] know:k4"));
    assert!(rendered.contains("8. Governing Surface Proposals (1):"));
    assert!(rendered.contains("[PROP:PROPOSED] prop:arch-49"));
    assert!(!rendered.contains('\x1b'));

    // Fail-closed negative controls:
    // a) Missing supervisory receipt_ref
    let missing_rcpt = base_digest.clone().with_supervisory_additions(
        vec![DigestKnowledgeStateDelta {
            repo_id: "repo:DecapodLabs/amnion".to_string(),
            knowledge_id: "know:bad".to_string(),
            state: KnowledgeStateKind::Accepted,
            prior_state: None,
            receipt_ref: "   ".to_string(),
            summary: "Missing receipt".to_string(),
            observed_at: "2026-12-30T14:59:00Z".to_string(),
        }],
        vec![],
    );
    assert!(matches!(
        missing_rcpt,
        Err(UnattendedIntakeError::InvalidConfig(_))
    ));

    // b) Authority escalation on governing surface proposal
    let auth_prop = base_digest.clone().with_supervisory_additions(
        vec![],
        vec![DigestGoverningSurfaceProposal {
            repo_id: "repo:DecapodLabs/amnion".to_string(),
            proposal_id: "prop:bad-auth".to_string(),
            target_surface: ".decapod/managed/specs/INTENT.md".to_string(),
            status: "proposed".to_string(),
            receipt_ref: "decapod:sup:rcpt-6".to_string(),
            summary: "Attempt authority grant".to_string(),
            observed_at: "2026-12-30T14:59:00Z".to_string(),
            grants_authority: true,
        }],
    );
    assert!(matches!(
        auth_prop,
        Err(UnattendedIntakeError::AuthorityEscalationRejected(_))
    ));

    // c) FORBIDDEN_DIGEST_TEXT_MARKERS rejected fail-closed
    let forbidden_marker = base_digest.clone().with_supervisory_additions(
        vec![DigestKnowledgeStateDelta {
            repo_id: "repo:DecapodLabs/amnion".to_string(),
            knowledge_id: "know:leak".to_string(),
            state: KnowledgeStateKind::Provisional,
            prior_state: None,
            receipt_ref: "decapod:sup:rcpt-7".to_string(),
            summary: "Contains raw_transcript excerpt".to_string(),
            observed_at: "2026-12-30T14:59:00Z".to_string(),
        }],
        vec![],
    );
    assert!(matches!(
        forbidden_marker,
        Err(UnattendedIntakeError::SensitiveMaterialRejected(_))
    ));

    // d) Cross-repo mismatch rejected fail-closed
    let foreign_repo = base_digest.with_supervisory_additions(
        vec![DigestKnowledgeStateDelta {
            repo_id: "repo:DecapodLabs/other".to_string(),
            knowledge_id: "know:foreign".to_string(),
            state: KnowledgeStateKind::Accepted,
            prior_state: None,
            receipt_ref: "decapod:sup:rcpt-8".to_string(),
            summary: "Cross-repo delta".to_string(),
            observed_at: "2026-12-30T14:59:00Z".to_string(),
        }],
        vec![],
    );
    assert!(matches!(
        foreign_repo,
        Err(UnattendedIntakeError::InvalidConfig(_))
    ));
}
