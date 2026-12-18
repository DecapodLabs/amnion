use amnion::actions::{ActionRouter, PincherActionRouter, ReceiptState};
use amnion::app::{App, DetailTab, Verbosity};
use amnion::decapod_todo::{
    DecapodBackendPosture, DecapodTodoDraft, DecapodTodoError, author_decapod_todo,
    detect_repo_backend,
};
use amnion::events::{PINCHER_HOST_SCHEMA_V1, SourceEvent, SourceFreshness, SourceType};
use amnion::projection::{AttentionCategory, AttentionKind, OperationalState, Reducer};
use amnion::thread_interaction::{
    AuthorityProofClaim, CoalescingPolicy, DeferredUncertainReason, SenderAuthorityDecision,
    SenderIdentity, THREAD_INTERACTION_SCHEMA_V1, ThreadInputEvent, ThreadInputKind,
    ThreadLifecycleStatus, ThreadReconcileOutcome, ThreadReconciler, ThreadScope,
    evaluate_sender_authority,
};
use amnion::ticket_intake::{
    ExternalSignalEvent, GitHubIssuesAdapter, GitLabIssuesAdapter, JiraAdapter, LinearAdapter,
    ManualIntentAdapter, ShortcutAdapter, TicketAdapterConfig, TicketIntakeAdapter,
};
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use tempfile::tempdir;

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

fn synthetic_secret_token() -> String {
    ["ghp_", "synth9876543210fedcba99"].concat()
}

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    let mut perms = fs::metadata(&path).expect("metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod");
    path
}

fn spawn_pincher_loopback_message_server() -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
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
            reader.read_exact(&mut body).expect("read body");
        }
        let reply_body = json!({
            "request_id": "req-pincher-thread-35",
            "message": "message accepted by pincher"
        })
        .to_string();
        let reply = format!(
            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply_body}",
            reply_body.len()
        );
        stream.write_all(reply.as_bytes()).expect("write reply");
        let _ = stream.flush();
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn sender_source_and_thread_identity_preserved_across_reply_relay_alias_and_non_authorizing_signals()
 {
    let mut allowed = BTreeSet::new();
    allowed.insert("principal:alice".to_string());

    let scope = ThreadScope::new("thread:alpha", "intent/alpha", "repo:DecapodLabs/amnion")
        .with_task_id("code_01m9alpha")
        .with_parent_input_id("in-root-1")
        .with_correlation_id("corr-authorized-99");

    // 1. Reply + alias + relay preserves original sender_id, origin_source, delivery_source,
    //    reply_to_sender_id, display_alias, and relayed_by intact!
    let relayed_sender = SenderIdentity::direct("principal:bob", "github_issues")
        .with_alias("@alice") // Spoofs authorized principal's display alias!
        .with_room("#eng-maintainers")
        .with_mentions(vec!["@amnion".to_string(), "@agent".to_string()])
        .as_reply_to("principal:alice")
        .as_relayed_by("bridge:notifier", "relay:bridge-1");

    assert_eq!(relayed_sender.sender_id, "principal:bob");
    assert_eq!(relayed_sender.origin_source, "github_issues");
    assert_eq!(relayed_sender.delivery_source, "relay:bridge-1");
    assert_eq!(relayed_sender.display_alias.as_deref(), Some("@alice"));
    assert_eq!(
        relayed_sender.relayed_by.as_deref(),
        Some("bridge:notifier")
    );
    assert_eq!(
        relayed_sender.reply_to_sender_id.as_deref(),
        Some("principal:alice")
    );

    // 2. Alias match alone MUST NOT grant authority.
    let mut alias_proof = AuthorityProofClaim::decapod_authorized("principal:alice", "auth-alias");
    alias_proof.alias_match_only = true;
    let d_alias = evaluate_sender_authority(
        &relayed_sender,
        &scope,
        &alias_proof,
        "repo:DecapodLabs/amnion",
        &allowed,
    );
    assert!(!d_alias.is_authorized());
    assert!(matches!(
        d_alias,
        SenderAuthorityDecision::UnverifiedNotification { ref reason }
            if reason.contains("alias")
    ));

    // Even without the explicit flag, mismatched canonical sender vs authenticated principal fails closed!
    let spoof_proof = AuthorityProofClaim::decapod_authorized("principal:alice", "auth-spoof");
    let d_spoof = evaluate_sender_authority(
        &relayed_sender,
        &scope,
        &spoof_proof,
        "repo:DecapodLabs/amnion",
        &allowed,
    );
    assert!(!d_spoof.is_authorized());

    // 3. Mention alone MUST NOT grant authority.
    let alice_direct = SenderIdentity::direct("principal:alice", "github_issues")
        .with_mentions(vec!["@amnion".to_string()])
        .with_room("#eng-maintainers");
    let mut mention_proof =
        AuthorityProofClaim::decapod_authorized("principal:alice", "auth-mention");
    mention_proof.mention_only = true;
    assert!(
        !evaluate_sender_authority(
            &alice_direct,
            &scope,
            &mention_proof,
            "repo:DecapodLabs/amnion",
            &allowed,
        )
        .is_authorized()
    );

    // 4. Room membership alone MUST NOT grant authority.
    let mut room_proof = AuthorityProofClaim::decapod_authorized("principal:alice", "auth-room");
    room_proof.room_member_only = true;
    assert!(
        !evaluate_sender_authority(
            &alice_direct,
            &scope,
            &room_proof,
            "repo:DecapodLabs/amnion",
            &allowed,
        )
        .is_authorized()
    );

    // 5. Correlated event alone MUST NOT grant authority.
    let mut corr_proof = AuthorityProofClaim::decapod_authorized("principal:alice", "auth-corr");
    corr_proof.correlated_event_only = true;
    assert!(
        !evaluate_sender_authority(
            &alice_direct,
            &scope,
            &corr_proof,
            "repo:DecapodLabs/amnion",
            &allowed,
        )
        .is_authorized()
    );

    // 6. Relayed event without canonical Decapod verification MUST NOT grant authority.
    let alice_relayed = SenderIdentity::direct("principal:alice", "local_terminal")
        .as_relayed_by("bridge:relay", "relay:bridge-2");
    let local_proof = AuthorityProofClaim::local_operator_authorized("principal:alice", "sess-1");
    assert!(
        !evaluate_sender_authority(
            &alice_relayed,
            &scope,
            &local_proof,
            "repo:DecapodLabs/amnion",
            &allowed,
        )
        .is_authorized()
    );

    // 7. Unknown source MUST NOT grant authority.
    let unknown_sender = SenderIdentity::direct("principal:alice", "unknown_webhook");
    let decapod_proof = AuthorityProofClaim::decapod_authorized("principal:alice", "auth-1");
    assert!(
        !evaluate_sender_authority(
            &unknown_sender,
            &scope,
            &decapod_proof,
            "repo:DecapodLabs/amnion",
            &allowed,
        )
        .is_authorized()
    );

    // 8. Genuine authenticated canonical principal on matching repo IS AuthorizedIntent
    //    and requires ZERO mandatory human approval routing.
    let valid_decision = evaluate_sender_authority(
        &alice_direct,
        &scope,
        &decapod_proof,
        "repo:DecapodLabs/amnion",
        &allowed,
    );
    assert!(valid_decision.is_authorized());
    assert_eq!(valid_decision.text_badge(), "[AUTH:INTENT]");

    // Verify reconciler preserves sender/origin/relay/alias on ingested notification without commissioning work.
    let mut reconciler =
        ThreadReconciler::new("repo:DecapodLabs/amnion", CoalescingPolicy::default())
            .allow_principal("principal:alice");
    let relay_event = ThreadInputEvent::new(
        "in-relay-1",
        "2026-12-18T11:00:00Z",
        relayed_sender,
        scope,
        AuthorityProofClaim::unverified(SourceType::Unknown("relay:bridge-1".to_string())),
        ThreadInputKind::Notification {
            category: "issue_comment".to_string(),
            summary: "Forwarded status note from external thread".to_string(),
            harmless: true,
        },
    );
    let outcome = reconciler.ingest(relay_event);
    assert!(matches!(
        outcome,
        ThreadReconcileOutcome::CoalescedNotification {
            coalesced_count: 1,
            ..
        }
    ));
    let thread = reconciler.thread("thread:alpha").expect("thread alpha");
    let rec = thread.inputs.get("in-relay-1").expect("input record");
    assert_eq!(rec.sender.sender_id, "principal:bob");
    assert_eq!(rec.sender.origin_source, "github_issues");
    assert_eq!(rec.sender.relayed_by.as_deref(), Some("bridge:notifier"));
    assert_eq!(rec.sender.display_alias.as_deref(), Some("@alice"));
    assert!(!rec.authority.is_authorized());
    assert!(!rec.commissioned_work);
    assert!(!thread.requires_human_approval);
    assert_eq!(thread.unsolicited_work_count, 0);
}

#[test]
fn bounded_coalescing_scope_isolation_targeted_urgent_interruption_and_anti_starvation() {
    let policy = CoalescingPolicy {
        window_seconds: 30,
        max_coalesced_per_bucket: 3,
        max_deferred_age_seconds: 60,
        max_deferred_queue: 2,
    };
    let mut reconciler =
        ThreadReconciler::new("repo:DecapodLabs/amnion", policy).allow_principal("principal:alice");

    let scope_a = ThreadScope::new("thread:task-a", "intent/task-a", "repo:DecapodLabs/amnion")
        .with_task_id("code_01m9taska");
    let scope_b = ThreadScope::new("thread:task-b", "intent/task-b", "repo:DecapodLabs/amnion")
        .with_task_id("code_01m9taskb");
    reconciler.register_thread_scope(scope_a.clone(), Some("rev-a1".to_string()));
    reconciler.register_thread_scope(scope_b.clone(), Some("rev-b1".to_string()));

    // 1. Seed routine authorized intent on both independent threads (agent-directed, no mandatory approval).
    let auth_a = ThreadInputEvent::from_local_operator_intent(
        "in-a-0",
        "thread:task-a",
        "intent/task-a",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-local-a",
        "2026-12-18T12:00:00Z",
        "Implement bounded intake preview",
        false,
    )
    .with_source_revision("rev-a1");
    let auth_b = ThreadInputEvent::from_local_operator_intent(
        "in-b-0",
        "thread:task-b",
        "intent/task-b",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-local-b",
        "2026-12-18T12:00:01Z",
        "Keep unrelated background refactor running",
        false,
    )
    .with_source_revision("rev-b1");
    assert!(matches!(
        reconciler.ingest(auth_a),
        ThreadReconcileOutcome::AcceptedAuthorizedIntent {
            interrupted_target: false,
            requires_human_approval: false,
            ..
        }
    ));
    assert!(matches!(
        reconciler.ingest(auth_b),
        ThreadReconcileOutcome::AcceptedAuthorizedIntent {
            interrupted_target: false,
            requires_human_approval: false,
            ..
        }
    ));

    // 2. Harmless repeated notifications within 30s coalesce up to max_coalesced_per_bucket (3).
    //    The 4th notification opens a fresh bucket (overflow_split=true) preventing unbounded suppression!
    let bot_sender = SenderIdentity::direct("bot:ci-watcher", "github_actions");
    for (idx, ts) in [
        "2026-12-18T12:00:05Z",
        "2026-12-18T12:00:10Z",
        "2026-12-18T12:00:15Z",
        "2026-12-18T12:00:20Z",
    ]
    .iter()
    .enumerate()
    {
        let ev = ThreadInputEvent::new(
            format!("in-notify-{idx}"),
            *ts,
            bot_sender.clone(),
            scope_a.clone(),
            AuthorityProofClaim::unverified(SourceType::Unknown("github_actions".to_string())),
            ThreadInputKind::Notification {
                category: "ci_heartbeat".to_string(),
                summary: "CI runner heartbeat observed".to_string(),
                harmless: true,
            },
        );
        let res = reconciler.ingest(ev);
        match idx {
            0 => assert!(matches!(
                res,
                ThreadReconcileOutcome::CoalescedNotification {
                    coalesced_count: 1,
                    overflow_split: false,
                    ..
                }
            )),
            1 => assert!(matches!(
                res,
                ThreadReconcileOutcome::CoalescedNotification {
                    coalesced_count: 2,
                    overflow_split: false,
                    ..
                }
            )),
            2 => assert!(matches!(
                res,
                ThreadReconcileOutcome::CoalescedNotification {
                    coalesced_count: 3,
                    overflow_split: false,
                    ..
                }
            )),
            3 => assert!(matches!(
                res,
                ThreadReconcileOutcome::CoalescedNotification {
                    coalesced_count: 1,
                    overflow_split: true,
                    ..
                }
            )),
            _ => unreachable!(),
        }
    }
    // 5th notification outside the 30s window opens a fresh visible bucket too.
    let later_notif = ThreadInputEvent::new(
        "in-notify-after-window",
        "2026-12-18T12:01:05Z",
        bot_sender.clone(),
        scope_a.clone(),
        AuthorityProofClaim::unverified(SourceType::Unknown("github_actions".to_string())),
        ThreadInputKind::Notification {
            category: "ci_heartbeat".to_string(),
            summary: "CI runner heartbeat after window".to_string(),
            harmless: true,
        },
    );
    assert!(matches!(
        reconciler.ingest(later_notif),
        ThreadReconcileOutcome::CoalescedNotification {
            coalesced_count: 1,
            overflow_split: false,
            ..
        }
    ));
    let ta = reconciler.thread("thread:task-a").unwrap();
    assert_eq!(ta.notifications.len(), 3);
    assert_eq!(ta.notifications[0].coalesced_count, 3);
    assert!(ta.notifications[1].suppressed_overflow_split);

    // 3. Urgent AUTHENTICATED intent change targeting `thread:task-a` interrupts ONLY `thread:task-a`!
    let urgent_a = ThreadInputEvent::from_local_operator_intent(
        "in-a-urgent",
        "thread:task-a",
        "intent/task-a",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-local-a",
        "2026-12-18T12:01:10Z",
        "Pivot scope: narrow to read-only mapping rules",
        true,
    )
    .with_source_revision("rev-a1")
    .with_supersedes("in-a-0");
    assert!(matches!(
        reconciler.ingest(urgent_a),
        ThreadReconcileOutcome::AcceptedAuthorizedIntent {
            ref thread_id,
            interrupted_target: true,
            requires_human_approval: false,
            ..
        } if thread_id == "thread:task-a"
    ));

    // Verify `thread:task-a` is interrupted and superseded, while `thread:task-b` is COMPLETELY UNTOUCHED!
    let ta_after = reconciler.thread("thread:task-a").unwrap();
    let tb_after = reconciler.thread("thread:task-b").unwrap();
    assert!(matches!(
        ta_after.lifecycle,
        ThreadLifecycleStatus::InterruptedByIntentChange { ref by_input_id, .. }
            if by_input_id == "in-a-urgent"
    ));
    assert!(ta_after.inputs["in-a-0"].superseded);
    assert_eq!(
        ta_after.inputs["in-a-0"].superseded_by.as_deref(),
        Some("in-a-urgent")
    );
    assert_eq!(tb_after.lifecycle, ThreadLifecycleStatus::Active);
    assert_eq!(tb_after.interruptions_count, 0);
    assert_eq!(tb_after.active_intent_input_id.as_deref(), Some("in-b-0"));

    // 4. Unverified "urgent" attempt targeting `thread:task-b` fails closed, does NOT interrupt `thread:task-b`,
    //    and remains visible as deferred/unread/uncertain!
    let fake_urgent_b = ThreadInputEvent::new(
        "in-b-fake-urgent",
        "2026-12-18T12:01:15Z",
        SenderIdentity::direct("principal:stranger", "github_issues")
            .with_alias("@alice")
            .with_room("#eng-maintainers")
            .with_mentions(vec!["@amnion".to_string()]),
        scope_b.clone(),
        AuthorityProofClaim {
            authenticated_principal: None,
            authority_source: SourceType::Unknown("github_issues".to_string()),
            authorization_ref: None,
            alias_match_only: true,
            mention_only: true,
            room_member_only: true,
            correlated_event_only: false,
        },
        ThreadInputKind::AuthorizedIntentUpdate {
            summary: "URGENT: cancel everything and deploy".to_string(),
            urgent: true,
            interrupts_thread: true,
        },
    );
    assert!(matches!(
        reconciler.ingest(fake_urgent_b),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::UnverifiedUrgentAttempt,
            ..
        }
    ));
    assert_eq!(
        reconciler.thread("thread:task-b").unwrap().lifecycle,
        ThreadLifecycleStatus::Active
    );
    assert_eq!(
        reconciler
            .thread("thread:task-b")
            .unwrap()
            .deferred_and_uncertain
            .len(),
        1
    );

    // 5. Anti-starvation: advancing clock past `max_deferred_age_seconds` promotes deferred/uncertain
    //    items into visible notifications so nothing starves indefinitely!
    let promoted = reconciler.promote_starving_deferred("2026-12-18T12:03:00Z");
    assert_eq!(promoted, 1);
    let summary = reconciler.attention_summary();
    assert_eq!(summary.schema_version, THREAD_INTERACTION_SCHEMA_V1);
    assert_eq!(summary.thread_count, 2);
    assert_eq!(summary.interrupted_thread_count, 1);
    assert_eq!(summary.starvation_promoted_count, 1);
    assert_eq!(summary.uncertain_count, 1);
    assert!(summary.unread_count >= 1);
    assert_eq!(summary.raw_transcript_broadcast_count, 0);
    assert_eq!(summary.unsolicited_work_count, 0);
}

#[test]
fn reconciles_duplicate_reordered_delayed_cancelled_stale_source_supersession_and_blocks_transcript_broadcast()
 {
    let mut reconciler =
        ThreadReconciler::new("repo:DecapodLabs/amnion", CoalescingPolicy::default())
            .allow_principal("principal:alice");
    let scope = ThreadScope::new(
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
    );
    reconciler.register_thread_scope(scope.clone(), Some("rev-200".to_string()));

    // 1. Reordered supersession: newer event `in-v2` (superseding `in-v1`) arrives BEFORE `in-v1`!
    let ev_v2 = ThreadInputEvent::from_local_operator_intent(
        "in-v2",
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-r1",
        "2026-12-18T13:05:00Z",
        "Final authorized scope v2",
        false,
    )
    .with_source_revision("rev-200")
    .with_supersedes("in-v1");
    assert!(matches!(
        reconciler.ingest(ev_v2.clone()),
        ThreadReconcileOutcome::AcceptedAuthorizedIntent { .. }
    ));

    // Exact duplicate of `in-v2` is idempotent.
    assert_eq!(
        reconciler.ingest(ev_v2),
        ThreadReconcileOutcome::DuplicateIgnored {
            thread_id: "thread:reconcile".to_string(),
            input_id: "in-v2".to_string(),
            delivery_count: 2,
        }
    );

    // Changed payload under the SAME `input_id` (`in-v2`) fails closed as PayloadConflict!
    let tampered_v2 = ThreadInputEvent::from_local_operator_intent(
        "in-v2",
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-r1",
        "2026-12-18T13:05:01Z",
        "Tampered scope under reused input_id",
        true,
    )
    .with_source_revision("rev-200");
    assert!(matches!(
        reconciler.ingest(tampered_v2),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::PayloadConflict,
            ..
        }
    ));

    // Now older `in-v1` arrives late / out-of-order -> recognized as SupersededBeforeArrival and NEVER reverts `in-v2`!
    let ev_v1_late = ThreadInputEvent::from_local_operator_intent(
        "in-v1",
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-r1",
        "2026-12-18T13:00:00Z",
        "Older scope v1 arriving out of order",
        true,
    )
    .with_source_revision("rev-200");
    assert!(matches!(
        reconciler.ingest(ev_v1_late),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::SupersededBeforeArrival,
            ..
        }
    ));
    let tr = reconciler.thread("thread:reconcile").unwrap();
    assert_eq!(tr.active_intent_input_id.as_deref(), Some("in-v2"));
    assert!(tr.inputs["in-v1"].superseded);
    assert_eq!(tr.inputs["in-v1"].superseded_by.as_deref(), Some("in-v2"));

    // 2. Reordered cancellation: CancelInput arrives BEFORE the cancelled input `in-cancel-me` arrives!
    let cancel_ev = ThreadInputEvent::new(
        "in-cancel-cmd",
        "2026-12-18T13:06:00Z",
        SenderIdentity::direct("principal:alice", "local_terminal"),
        scope.clone(),
        AuthorityProofClaim::local_operator_authorized("principal:alice", "sess-r1"),
        ThreadInputKind::CancelInput {
            target_input_id: "in-cancel-me".to_string(),
            reason: "Superseded before execution".to_string(),
        },
    );
    assert!(matches!(
        reconciler.ingest(cancel_ev),
        ThreadReconcileOutcome::CancelledInput { ref target_input_id, .. }
            if target_input_id == "in-cancel-me"
    ));

    let delayed_cancelled = ThreadInputEvent::from_local_operator_intent(
        "in-cancel-me",
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-r1",
        "2026-12-18T13:05:30Z",
        "Cancelled urgent change arriving late",
        true,
    )
    .with_source_revision("rev-200");
    assert!(matches!(
        reconciler.ingest(delayed_cancelled),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::CancelledBeforeOrAfterArrival,
            ..
        }
    ));
    assert!(reconciler.thread("thread:reconcile").unwrap().inputs["in-cancel-me"].cancelled);
    assert_eq!(
        reconciler
            .thread("thread:reconcile")
            .unwrap()
            .interruptions_count,
        0
    );

    // 3. Delayed unsuperseded intent event older than thread watermark does NOT revert active intent.
    let delayed_ev = ThreadInputEvent::from_local_operator_intent(
        "in-delayed-other",
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-r1",
        "2026-12-18T12:55:00Z",
        "Delayed older command",
        true,
    )
    .with_source_revision("rev-200");
    assert!(matches!(
        reconciler.ingest(delayed_ev),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::DelayedOutOfOrder,
            ..
        }
    ));
    assert_eq!(
        reconciler
            .thread("thread:reconcile")
            .unwrap()
            .active_intent_input_id
            .as_deref(),
        Some("in-v2")
    );

    // 4. Stale-source event (Stale freshness AND stale revision mismatch) NEVER interrupts active work!
    let stale_freshness = ThreadInputEvent::from_local_operator_intent(
        "in-stale-1",
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-r1",
        "2026-12-18T13:07:00Z",
        "Stale cache update",
        true,
    )
    .with_source_revision("rev-200")
    .with_freshness(SourceFreshness::Stale { age_seconds: 600 });
    assert!(matches!(
        reconciler.ingest(stale_freshness),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::StaleSource,
            ..
        }
    ));

    let stale_rev = ThreadInputEvent::from_local_operator_intent(
        "in-stale-rev",
        "thread:reconcile",
        "intent/reconcile",
        "repo:DecapodLabs/amnion",
        "principal:alice",
        "sess-r1",
        "2026-12-18T13:07:10Z",
        "Outdated revision command",
        true,
    )
    .with_source_revision("rev-old-001");
    assert!(matches!(
        reconciler.ingest(stale_rev),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::StaleSource,
            ..
        }
    ));

    // 5. Raw transcript broadcast & embedded secret token blocked fail-closed!
    let tok = synthetic_secret_token();
    let transcript_ev = ThreadInputEvent::new(
        "in-raw-transcript",
        "2026-12-18T13:08:00Z",
        SenderIdentity::direct("principal:alice", "local_terminal"),
        scope.clone(),
        AuthorityProofClaim::local_operator_authorized("principal:alice", "sess-r1"),
        ThreadInputKind::Notification {
            category: "relay".to_string(),
            summary: "Relay summary".to_string(),
            harmless: true,
        },
    )
    .with_raw_metadata(json!({
        "raw_transcript": ["secret message", tok],
        "chat_history": ["full room dump"]
    }));
    assert!(matches!(
        reconciler.ingest(transcript_ev),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::RawTranscriptBlocked,
            ..
        }
    ));
    assert_eq!(
        reconciler
            .thread("thread:reconcile")
            .unwrap()
            .raw_transcript_broadcast_count,
        0
    );

    // 6. Unverified / non-Decapod completion claim MUST NOT fabricate completion!
    let fake_done = ThreadInputEvent::new(
        "in-fake-done",
        "2026-12-18T13:09:00Z",
        SenderIdentity::direct("bot:ci", "github_actions"),
        scope.clone(),
        AuthorityProofClaim::unverified(SourceType::Pincher),
        ThreadInputKind::VerifiedOutcome {
            receipt_id: "rcpt-optimistic".to_string(),
            candidate_sha: "rev-200".to_string(),
            verified: true,
            publication_ready: true,
        },
    );
    assert!(matches!(
        reconciler.ingest(fake_done),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::UnverifiedCompletionClaim,
            ..
        }
    ));
    assert_eq!(
        reconciler.thread("thread:reconcile").unwrap().lifecycle,
        ThreadLifecycleStatus::Active
    );

    // 7. ONLY canonical SourceType::Decapod verified outcome advances to VerifiedComplete!
    let real_done = ThreadInputEvent::new(
        "in-real-done",
        "2026-12-18T13:10:00Z",
        SenderIdentity::direct("decapod:validator", "decapod_rpc"),
        scope,
        AuthorityProofClaim::decapod_authorized("decapod:validator", "rcpt-decapod-35"),
        ThreadInputKind::VerifiedOutcome {
            receipt_id: "rcpt-decapod-35".to_string(),
            candidate_sha: "rev-200".to_string(),
            verified: true,
            publication_ready: true,
        },
    );
    assert_eq!(
        reconciler.ingest(real_done),
        ThreadReconcileOutcome::VerifiedOutcomeAccepted {
            thread_id: "thread:reconcile".to_string(),
            receipt_id: "rcpt-decapod-35".to_string(),
        }
    );
    assert_eq!(
        reconciler.thread("thread:reconcile").unwrap().lifecycle,
        ThreadLifecycleStatus::VerifiedComplete {
            receipt_id: "rcpt-decapod-35".to_string(),
            candidate_sha: "rev-200".to_string(),
        }
    );
}

#[test]
fn local_and_supported_remote_input_paths_synthetic_senders_conflicting_scope_and_accessible_tui() {
    let mut reconciler =
        ThreadReconciler::new("repo:DecapodLabs/amnion", CoalescingPolicy::default())
            .allow_principal("principal:local-eng");

    let local_scope = ThreadScope::new(
        "thread:delivery-35",
        "intent/delivery-35",
        "repo:DecapodLabs/amnion",
    )
    .with_task_id("code_01m9deliv35");
    reconciler.register_thread_scope(local_scope.clone(), Some("cand-35-sha".to_string()));

    // 1. Local input path: ManualIntentAdapter + local authenticated operator intent.
    let manual = ManualIntentAdapter::new();
    let manual_env = manual
        .from_prompt(
            "Deliver thread scope conformance",
            "Keep independent senders isolated.",
            Some("high"),
            Some("principal:local-eng"),
        )
        .expect("manual normalize");
    assert!(!manual_env.grants_authority);
    let local_ev = ThreadInputEvent::from_local_operator_intent(
        "in-local-35",
        "thread:delivery-35",
        "intent/delivery-35",
        "repo:DecapodLabs/amnion",
        "principal:local-eng",
        "sess-local-35",
        "2026-12-18T14:00:00Z",
        manual_env.title.clone(),
        false,
    )
    .with_source_revision("cand-35-sha");
    assert!(matches!(
        reconciler.ingest(local_ev),
        ThreadReconcileOutcome::AcceptedAuthorizedIntent {
            requires_human_approval: false,
            ..
        }
    ));

    // 2. Supported remote input paths (all 5 existing ticket adapters via redacted offline fixtures,
    //    ZERO live network calls!) bridged through #34 ExternalSignalEvent -> #35 ThreadInputEvent.
    let remote_fixtures: Vec<(Box<dyn TicketIntakeAdapter>, serde_json::Value, &str, &str)> = vec![
        (
            Box::new(GitHubIssuesAdapter::new(TicketAdapterConfig::default())),
            json!({
                "repository": { "full_name": "DecapodLabs/amnion" },
                "issue": {
                    "number": 3501,
                    "title": "Synthetic GitHub notification",
                    "body": "commit: cand-35-sha\nCheck thread isolation\x1b[31m-sanitized",
                    "user": { "login": "synth-gh" },
                    "labels": [{ "name": "thread" }]
                }
            }),
            "evt-gh-3501",
            "synth:gh-sender",
        ),
        (
            Box::new(JiraAdapter::new(TicketAdapterConfig::default())),
            json!({
                "key": "AMN-3502",
                "fields": {
                    "summary": "Synthetic Jira notification",
                    "description": "commit: cand-35-sha",
                    "reporter": { "displayName": "Synth Jira" },
                    "labels": ["thread"]
                }
            }),
            "evt-jira-3502",
            "synth:jira-sender",
        ),
        (
            Box::new(LinearAdapter::new(TicketAdapterConfig::default())),
            json!({
                "data": {
                    "identifier": "AMN-3503",
                    "title": "Synthetic Linear notification",
                    "description": "commit: cand-35-sha",
                    "creator": { "name": "Synth Linear" }
                }
            }),
            "evt-linear-3503",
            "synth:linear-sender",
        ),
        (
            Box::new(GitLabIssuesAdapter::new(TicketAdapterConfig::default())),
            json!({
                "project": { "path_with_namespace": "DecapodLabs/amnion" },
                "object_attributes": {
                    "iid": 3504,
                    "title": "Synthetic GitLab notification",
                    "description": "commit: cand-35-sha",
                    "author": { "username": "synth-gl" }
                }
            }),
            "evt-gitlab-3504",
            "synth:gitlab-sender",
        ),
        (
            Box::new(ShortcutAdapter::new(TicketAdapterConfig::default())),
            json!({
                "id": 3505,
                "name": "Synthetic Shortcut notification",
                "description": "commit: cand-35-sha",
                "requested_by_id": "synth-sc"
            }),
            "evt-sc-3505",
            "synth:shortcut-sender",
        ),
    ];

    for (idx, (adapter, payload, evt_id, sender_id)) in remote_fixtures.into_iter().enumerate() {
        let env = adapter
            .normalize_payload(&payload)
            .expect("normalize remote");
        let sig = ExternalSignalEvent::from_intent_envelope(
            evt_id,
            "DecapodLabs/amnion",
            "intake.rule.v1",
            format!("2026-12-18T14:00:{:02}Z", 10 + idx),
            &env,
        );
        let sender = SenderIdentity::direct(sender_id, adapter.adapter_name())
            .with_alias(format!("@alias-{idx}"))
            .as_relayed_by(
                "relay:intake-bridge",
                format!("bridge:{}", adapter.adapter_name()),
            );
        let tev = ThreadInputEvent::from_external_signal(
            &sig,
            "thread:delivery-35",
            "intent/delivery-35",
            sender,
        );
        let outcome = reconciler.ingest(tev);
        assert!(matches!(
            outcome,
            ThreadReconcileOutcome::CoalescedNotification { .. }
        ));
    }

    // 3. Supported remote Pincher loopback HTTP path (message routing preserves non-authoritative receipt).
    let (pincher_url, server_handle) = spawn_pincher_loopback_message_server();
    let router = PincherActionRouter::new(None, Some(pincher_url), None);
    let msg_receipt = router.send_message(Path::new("."), "run-35", "Follow-up thread note");
    server_handle.join().expect("pincher server");
    assert_eq!(msg_receipt.state, ReceiptState::Requested);
    assert!(!msg_receipt.authoritative);

    // 4. Configured remote Decapod backend posture fails closed without silent SQLite fallback.
    let dir = tempdir().expect("tempdir");
    let remote_repo = dir.path().join("remote-repo");
    fs::create_dir_all(remote_repo.join(".decapod")).expect("mkdir");
    fs::write(
        remote_repo.join(".decapod/config.toml"),
        "schema_version = \"1.0.0\"\n\n[repo]\nbackend = \"remote\"\n",
    )
    .expect("write remote config");
    assert_eq!(
        detect_repo_backend(&remote_repo),
        DecapodBackendPosture::Remote {
            backend: "remote".to_string()
        }
    );
    let fake_remote_err = write_executable(
        dir.path(),
        "fake-decapod-remote",
        "#!/bin/sh\nprintf '%s\\n' '{\"status\":\"error\",\"code\":\"REMOTE_UNAVAILABLE\",\"message\":\"remote store offline\",\"operation_id\":\"op_remote_35\"}' >&2\nexit 1\n",
    );
    let remote_draft = DecapodTodoDraft::new("Remote task check").with_operation_id("op_remote_35");
    let err = author_decapod_todo(&remote_repo, &remote_draft, Some(&fake_remote_err))
        .expect_err("remote backend must fail closed");
    assert!(matches!(err, DecapodTodoError::RemoteBackendFailed { .. }));
    assert!(!remote_repo.join(".decapod/data/decapod.db").exists());

    // 5. Conflicting scope (same thread_id targeting a DIFFERENT intent_id or DIFFERENT repo) fails closed!
    let conflict_intent_ev = ThreadInputEvent::new(
        "in-conflict-intent",
        "2026-12-18T14:01:00Z",
        SenderIdentity::direct("principal:local-eng", "local_terminal"),
        ThreadScope::new(
            "thread:delivery-35",
            "intent/OTHER-HIJACK",
            "repo:DecapodLabs/amnion",
        ),
        AuthorityProofClaim::local_operator_authorized("principal:local-eng", "sess-local-35"),
        ThreadInputKind::AuthorizedIntentUpdate {
            summary: "Hijack thread onto another intent".to_string(),
            urgent: true,
            interrupts_thread: true,
        },
    );
    assert!(matches!(
        reconciler.ingest(conflict_intent_ev),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::ScopeConflict,
            ..
        }
    ));
    let conflict_repo_ev = ThreadInputEvent::new(
        "in-conflict-repo",
        "2026-12-18T14:01:05Z",
        SenderIdentity::direct("principal:local-eng", "local_terminal"),
        ThreadScope::new(
            "thread:foreign",
            "intent/foreign",
            "repo:other/foreign-repo",
        ),
        AuthorityProofClaim::local_operator_authorized("principal:local-eng", "sess-local-35"),
        ThreadInputKind::AuthorizedIntentUpdate {
            summary: "Cross-repo write".to_string(),
            urgent: true,
            interrupts_thread: true,
        },
    );
    assert!(matches!(
        reconciler.ingest(conflict_repo_ev),
        ThreadReconcileOutcome::DeferredOrRejected {
            reason: DeferredUncertainReason::ScopeConflict,
            ..
        }
    ));

    // 6. Project into Amnion's existing Reducer + independently validated canonical Decapod delivery receipt!
    let mut reducer = Reducer::for_repo("repo:DecapodLabs/amnion");
    let receipt_sha = "f".repeat(64);
    reducer.apply_batch(vec![
        SourceEvent::new(
            "r35-1",
            "intent.created",
            "2026-12-18T14:00:00Z",
            SourceType::Pincher,
            "intent/delivery-35",
        )
        .with_schema_version(PINCHER_HOST_SCHEMA_V1)
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_run("run-35")
        .with_session("sess-35")
        .with_candidate_sha("cand-35-sha")
        .with_accepted_rev("base-35-rev")
        .with_workspace_branch("agent/test/35")
        .with_payload(json!({"title": "Deliver thread scope conformance"})),
    ]);
    reducer.apply_batch(reconciler.to_source_events());

    // Before independent Decapod validation, projection MUST NOT claim VerifiedDelivery!
    assert!(
        !reducer
            .state()
            .projection("intent/delivery-35")
            .unwrap()
            .is_verified_delivery()
    );

    // Apply independent canonical Decapod validation + proof + delivery receipt -> VerifiedDelivery!
    reducer.apply_batch(vec![
        SourceEvent::new(
            "r35-val",
            "validation.passed",
            "2026-12-18T14:02:00Z",
            SourceType::Decapod,
            "intent/delivery-35",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_candidate_sha("cand-35-sha")
        .with_payload(json!({"validation_id": "val-35", "commit_sha": "cand-35-sha"})),
        SourceEvent::new(
            "r35-prf",
            "proof.verified",
            "2026-12-18T14:02:01Z",
            SourceType::Decapod,
            "intent/delivery-35",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_candidate_sha("cand-35-sha")
        .with_payload(json!({"proof_id": "prf-35", "commit_sha": "cand-35-sha"})),
        SourceEvent::new(
            "r35-rcpt",
            "validation.receipt",
            "2026-12-18T14:02:02Z",
            SourceType::Decapod,
            "intent/delivery-35",
        )
        .with_repo_id("repo:DecapodLabs/amnion")
        .with_session("sess-35")
        .with_candidate_sha("cand-35-sha")
        .with_accepted_rev("base-35-rev")
        .with_receipt_id("rcpt-decapod-35-ok")
        .with_payload(json!({
            "receipt_id": "rcpt-decapod-35-ok",
            "receipt_sha256": receipt_sha,
            "candidate_sha": "cand-35-sha",
            "head_sha": "cand-35-sha",
            "accepted_rev": "base-35-rev",
            "repo_id": "repo:DecapodLabs/amnion",
            "session_id": "sess-35",
            "intent_id": "intent/delivery-35",
            "verified": true,
            "publication_ready": true
        })),
    ]);

    let proj = reducer
        .state()
        .projection("intent/delivery-35")
        .expect("projection");
    assert_eq!(proj.operational_state, OperationalState::VerifiedDelivery);
    assert!(proj.is_verified_delivery());
    assert!(proj.thread_notifications.len() >= 5);
    assert!(!proj.deferred_thread_events.is_empty());

    // Inbox keeps thread notifications & deferred/uncertain items visible as Advisory (no approval gate!).
    let inbox = reducer.state().attention_inbox();
    assert!(inbox.items.iter().any(|i| {
        i.kind == AttentionKind::ThreadNotification
            && i.category == AttentionCategory::Advisory
            && !i.requires_external_action
    }));

    // 7. Accessibility & existing interaction semantics preserved across monochrome/narrow terminals!
    let mut app = App::new(reducer.state().projections());
    app.set_monochrome(true);
    app.verbosity = Verbosity::Detailed;

    // Keyboard navigation across Summary (1), Conversation (2), Inbox (6) retains existing semantics.
    for (tab_key, expected_tab) in [
        ('1', DetailTab::Summary),
        ('2', DetailTab::Conversation),
        ('6', DetailTab::Inbox),
    ] {
        app.handle_key(key(KeyCode::Char(tab_key)));
        assert_eq!(app.active_tab, expected_tab);
        for (w, h) in [(40, 12), (80, 24), (120, 40)] {
            let screen = render_screen(&app, w, h);
            assert!(
                !screen.contains('\x1b'),
                "rendered TUI must sanitize ESC control sequences"
            );
            assert!(!screen.contains("Confirm Approve"));
            assert!(!screen.contains("webauthn"));
        }
    }

    // Check Summary tab renders monochrome Thread Attention cues cleanly.
    app.handle_key(key(KeyCode::Char('1')));
    let summary_wide = render_screen(&app, 120, 40);
    assert!(
        summary_wide.contains("Thread Attention:")
            && summary_wide.contains("[DEFERRED:")
            && summary_wide.contains("[UNCERTAIN:"),
        "Summary tab must render Thread Attention counts:\n{summary_wide}"
    );

    // Check Conversation tab distinguishes [AUTH:INTENT] vs [UNVER:NOTIF] and preserves sender/relay/alias!
    app.handle_key(key(KeyCode::Char('2')));
    let conv_wide = render_screen(&app, 140, 50);
    assert!(
        conv_wide.contains("[AUTH:INTENT]")
            && conv_wide.contains("[UNVER:NOTIF]")
            && conv_wide.contains("thread=thread:delivery-35")
            && conv_wide.contains("relayed_by=relay:intake-bridge"),
        "Conversation tab must show distinct authority badges and preserved relay/thread identity:\n{conv_wide}"
    );
}
