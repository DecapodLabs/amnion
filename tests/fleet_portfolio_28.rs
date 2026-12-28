use amnion::actions::{ActionAckStatus, ActionCorrelation};
use amnion::app::{App, DetailTab, InputMode};
use amnion::decapod_enrichment::RpcOpOutcome;
use amnion::decapod_todo::DecapodTodoDraft;
use amnion::events::{RequestMode, SourceEvent, SourceType};
use amnion::fleet::{
    CrossRepoReceiptRef, DeliveryApprovalDecision, DeliveryApprovalState, DeliveryPolicyPosture,
    FEDERATION_GROUP_SCHEMA_V1, FleetDisputeAction, FleetDisputeStatus, FleetError,
    GroupConvergenceProjection, GroupManifestV1, HANDOFF_ENVELOPE_SCHEMA_V2, HandoffEnvelopeV2,
    MAX_HANDOFF_ENVELOPE_BYTES, RepoFanOutTarget, demo_fleet_portfolio, discover_repos_in_dir,
    fan_out_governed_todos, route_scoped_delivery_approval,
};
use amnion::projection::{InquisitionCapabilityState, Reducer};
use amnion::{fixtures, ui};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use tempfile::tempdir;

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

#[test]
fn group_manifest_toml_and_json_preserve_non_atomic_and_non_spoofing_invariants_28() {
    let toml_manifest = r#"
[group]
schema_version = "decapod.federation.group.v1"
group_id = "group:platform-core"
name = "Platform Core Group"

[[repos]]
canonical_repo = "DecapodLabs/core-lib"
role = "library"
default_branch = "main"
local_path = "./core-lib"

[[repos]]
canonical_repo = "DecapodLabs/api-svc"
role = "service"
default_branch = "main"
local_path = "./api-svc"

[[edges]]
from_repo = "DecapodLabs/core-lib"
to_repo = "DecapodLabs/api-svc"
edge_kind = "contract"
pinned_ref = "xrepo:DecapodLabs/core-lib:schema:v2@abc1234"
drifted = true
drift_reason = "api-svc pins v1"

[[release_trains]]
train_id = "train-q4"
name = "Q4 Core Train"

[[release_trains.stages]]
stage_id = "s1"
label = "Libraries"
repos = ["DecapodLabs/core-lib"]
status = "ready"
"#;

    let parsed = GroupManifestV1::parse_str(toml_manifest).expect("valid TOML manifest");
    assert_eq!(parsed.schema_version, FEDERATION_GROUP_SCHEMA_V1);
    assert!(!parsed.atomic_global_snapshot);
    assert_eq!(parsed.repos.len(), 2);
    assert_eq!(parsed.edges.len(), 1);
    assert!(parsed.edges[0].drifted);
    assert_eq!(parsed.release_trains[0].stages.len(), 1);
    assert!(!parsed.release_trains[0].stages[0].grants_downstream_readiness);

    // Reject atomic_global_snapshot = true
    let bad_toml = r#"
[group]
group_id = "group:bad"
atomic_global_snapshot = true
"#;
    assert!(matches!(
        GroupManifestV1::parse_str(bad_toml),
        Err(FleetError::InvalidManifest(_))
    ));

    // CrossRepoReceiptRef enforces hard non-spoofing (grants_downstream_readiness must be false).
    let spoofing_rcpt = CrossRepoReceiptRef {
        xrepo_uri: "xrepo:DecapodLabs/core-lib:validation:ve_1".to_string(),
        upstream_repo_id: "DecapodLabs/core-lib".to_string(),
        commit_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        hash_alg: "sha1".to_string(),
        receipt_digest: "sha256:1234".to_string(),
        verified_as_precondition: true,
        grants_downstream_readiness: true,
    };
    assert!(matches!(
        spoofing_rcpt.validate(),
        Err(FleetError::InvalidManifest(_))
    ));

    // Synthesizing convergence with unavailable observe.group.* RPCs degrades gracefully.
    let conv = GroupConvergenceProjection::synthesize_from_rpc_outcomes(
        parsed,
        &RpcOpOutcome::capability_unavailable("observe.group.convergence", "not in 0.193.0"),
        &RpcOpOutcome::capability_unavailable("observe.group.blast_radius", "not in 0.193.0"),
        &RpcOpOutcome::capability_unavailable("observe.group.lineage", "not in 0.193.0"),
    );
    assert!(!conv.atomic_global_snapshot);
    assert!(!conv.grants_current_readiness);
    assert_eq!(conv.drifted_edge_count, 1);
    assert!(matches!(
        conv.convergence_capability,
        InquisitionCapabilityState::CapabilityUnavailable { .. }
    ));
}

#[test]
fn readonly_scan_dir_discovers_multiple_repos_without_mutating_them_28() {
    let dir = tempdir().expect("tempdir");
    let git_bin = [
        "/usr/bin/git",
        "/usr/local/bin/git",
        "/opt/homebrew/bin/git",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file());

    for (idx, name) in ["repo-alpha", "repo-beta"].into_iter().enumerate() {
        let repo_dir = dir.path().join(name);
        fs::create_dir_all(repo_dir.join(".decapod")).unwrap();
        if let Some(git) = git_bin {
            assert!(
                Command::new(git)
                    .current_dir(&repo_dir)
                    .args(["init", "-q"])
                    .status()
                    .unwrap()
                    .success()
            );
            fs::write(repo_dir.join("README.md"), format!("# {name}\n")).unwrap();
            assert!(
                Command::new(git)
                    .current_dir(&repo_dir)
                    .args(["add", "README.md"])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                Command::new(git)
                    .current_dir(&repo_dir)
                    .args([
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@example.com",
                        "commit",
                        "-q",
                        "-m",
                        "init",
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
        } else {
            fs::create_dir_all(repo_dir.join(".git/refs/heads")).unwrap();
            fs::write(repo_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            let sha = format!("{:040x}", idx + 1);
            fs::write(repo_dir.join(".git/refs/heads/main"), format!("{sha}\n")).unwrap();
        }
    }

    let discovered = discover_repos_in_dir(dir.path(), 2);
    assert_eq!(discovered.len(), 2);
    for member in &discovered {
        assert!(member.has_decapod_state);
        let wm = member.watermark.as_ref().expect("watermark");
        assert!(wm.observed);
        assert_eq!(wm.commit_sha.len(), 40);
        // Zero repo mutation: worktree stays clean!
        assert!(!wm.dirty);
    }
}

#[test]
fn fleet_dispute_state_machine_never_flattens_conflicts_abstentions_or_unresolved_owners_28() {
    let fleet = demo_fleet_portfolio();
    let mut dispute = fleet.disputes[0].clone();
    assert_eq!(dispute.status, FleetDisputeStatus::Open);
    assert_eq!(dispute.conflicting_receipt_refs.len(), 2);
    assert_eq!(dispute.abstentions.len(), 1);
    assert_eq!(dispute.unresolved_owners, vec!["agent:harness-beta"]);

    // 1. Attempting to adjudicate while owner is unresolved MUST fail closed.
    let err = dispute
        .apply_triage(FleetDisputeAction::Adjudicate {
            actor: "human:reviewer".to_string(),
            basis: "try premature close".to_string(),
            independent_receipt_ref: "rcpt:indep-1".to_string(),
        })
        .expect_err("unresolved owner must block adjudication");
    assert!(matches!(err, FleetError::DisputeTriageRejected(_)));
    assert_eq!(dispute.status, FleetDisputeStatus::Open);

    // 2. Assign missing owner -> still blocked by unacknowledged abstention!
    dispute
        .apply_triage(FleetDisputeAction::AssignOwner {
            owner_id: "agent:harness-beta".to_string(),
        })
        .expect("assign owner");
    assert!(dispute.unresolved_owners.is_empty());
    let err_abst = dispute
        .apply_triage(FleetDisputeAction::Adjudicate {
            actor: "human:reviewer".to_string(),
            basis: "ignore abstention".to_string(),
            independent_receipt_ref: "rcpt:indep-1".to_string(),
        })
        .expect_err("unacknowledged abstention must block adjudication");
    assert!(matches!(err_abst, FleetError::DisputeTriageRejected(_)));

    // 3. Acknowledge abstention -> still blocked if independent receipt_ref is empty!
    dispute
        .apply_triage(FleetDisputeAction::AcknowledgeAbstentions {
            actor: "human:reviewer".to_string(),
        })
        .expect("ack abstentions");
    let err_no_rcpt = dispute
        .apply_triage(FleetDisputeAction::Adjudicate {
            actor: "human:reviewer".to_string(),
            basis: "no receipt".to_string(),
            independent_receipt_ref: "   ".to_string(),
        })
        .expect_err("missing receipt must block adjudication");
    assert!(matches!(err_no_rcpt, FleetError::DisputeTriageRejected(_)));

    // 4. Valid adjudication preserves ALL conflicting receipts & abstentions verbatim and grants_readiness=false!
    let rcpt = dispute
        .apply_triage(FleetDisputeAction::Adjudicate {
            actor: "human:reviewer".to_string(),
            basis: "Independent replay reproduced timeout counterexample".to_string(),
            independent_receipt_ref: "rcpt:indep-chaos-99".to_string(),
        })
        .expect("valid adjudication");
    assert_eq!(rcpt.next_status, FleetDisputeStatus::Adjudicated);
    assert!(!rcpt.grants_readiness);
    assert!(!dispute.grants_readiness);
    assert_eq!(dispute.conflicting_receipt_refs.len(), 2);
    assert_eq!(dispute.abstentions.len(), 1);
}

#[test]
fn zero_transcript_handoff_envelope_v2_generates_validates_and_rejects_bloat_or_secrets_28() {
    let state = Reducer::new().reduce(fixtures::demo_events());
    let mut proj = state.projections().remove(0);
    proj.repo_id = Some("DecapodLabs/amnion".into());
    proj.commit_sha = Some("956124b2b8d298517bfcfd242963adb48bfd8d01".into());
    proj.branch = Some("agent/wave2/test".into());
    proj.custody.touched_files.push("unassigned/path".into());
    proj.custody.blockers.push(amnion::projection::Blocker {
        reference: None,
        canonical_decision_id: Some("dec-52".into()),
        cause: "Awaiting decision".into(),
    });

    let env = HandoffEnvelopeV2::generate_from_projection(
        &proj,
        "hoff-test-1",
        "DecapodLabs/amnion",
        "956124b2b8d298517bfcfd242963adb48bfd8d01",
        "sha1",
        "agent/wave2/test",
        2,
    )
    .expect("generate handoff envelope");
    assert_eq!(env.schema_version, HANDOFF_ENVELOPE_SCHEMA_V2);
    assert_ne!(env.schema_version, "decapod.handoff-envelope.v2");
    assert!(!env.lease_yielded);
    assert!(env.narrowed_delegation_paths.is_empty());
    assert!(
        env.unresolved_obligations
            .iter()
            .any(|o| o.contains("dec-52"))
    );
    for (repo, revision, branch) in [
        (
            "DecapodLabs/foreign",
            env.commit_sha.as_str(),
            env.branch.as_str(),
        ),
        (
            env.repo_id.as_str(),
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            env.branch.as_str(),
        ),
        (
            env.repo_id.as_str(),
            env.commit_sha.as_str(),
            "other-branch",
        ),
    ] {
        let gap = HandoffEnvelopeV2::generate_from_projection(
            &proj, "other", repo, revision, "sha1", branch, 2,
        )
        .unwrap();
        assert_eq!(gap.intent_anchor, "intent:unknown");
        assert_eq!(gap.from_principal, "agent:unknown");
        assert!(gap.verified_evidence_refs.is_empty());
        assert!(gap.open_assumptions.is_empty());
        assert!(gap.rejected_hypotheses.is_empty());
        assert!(gap.active_counterexamples.is_empty());
        assert_eq!(gap.unresolved_obligations.len(), 1);
        assert!(gap.unresolved_obligations[0].starts_with("Context unavailable"));
    }
    assert!(!env.contains_raw_transcript);
    assert!(!env.grants_readiness);
    assert!(env.encoded_bytes() <= MAX_HANDOFF_ENVELOPE_BYTES);

    // Roundtrip consumer validation
    let raw = serde_json::to_string(&env).unwrap();
    let parsed = HandoffEnvelopeV2::parse_and_validate(&raw).expect("valid consumer parse");
    assert_eq!(parsed, env);
    for (field, value) in [
        ("schema_version", json!("decapod.handoff-envelope.v2")),
        ("commit_sha", json!("abc")),
        ("hash_alg", json!("sha256")),
        ("lease_yielded", json!(true)),
        ("narrowed_delegation_paths", json!(["src"])),
        ("native_resume", json!(true)),
    ] {
        let mut changed = serde_json::to_value(&env).unwrap();
        changed[field] = value;
        assert!(
            HandoffEnvelopeV2::parse_and_validate(&changed.to_string()).is_err(),
            "{field}"
        );
    }

    // Reject forbidden raw transcript field
    let mut with_transcript: serde_json::Value = serde_json::from_str(&raw).unwrap();
    with_transcript["chat_history"] = json!(["user: hello", "assistant: dumping full chat"]);
    assert!(matches!(
        HandoffEnvelopeV2::parse_and_validate(&with_transcript.to_string()),
        Err(FleetError::RawTranscriptForbidden(_))
    ));

    // Reject oversized packet (>256 KiB)
    let mut bloated = env.clone();
    bloated
        .open_assumptions
        .push("x".repeat(MAX_HANDOFF_ENVELOPE_BYTES + 64));
    assert!(matches!(
        bloated.validate(),
        Err(FleetError::HandoffEnvelopeTooLarge { .. })
    ));

    // Reject grants_readiness = true
    let mut forged = env.clone();
    forged.grants_readiness = true;
    assert!(matches!(
        forged.validate(),
        Err(FleetError::InvalidHandoffEnvelope(_))
    ));

    // Reject secret leakage (synthetic runtime-assembled token, never a static credential literal)
    let mut leaky = env;
    let synthetic_token = format!("{}{}", "ghp_", "1234567890abcdef1234");
    leaky
        .open_assumptions
        .push(format!("token={synthetic_token}"));
    assert!(matches!(
        leaky.validate(),
        Err(FleetError::SensitiveMaterial(_))
    ));
}

#[test]
fn scoped_delivery_approval_enforces_mode_policy_commit_expiry_and_validation_proof_28() {
    let mut fleet = demo_fleet_portfolio();
    let base_req = fleet.delivery_approvals.remove(0);
    let sha = base_req.commit_sha.clone();

    // 1. ReadOnly mode MUST fail closed.
    let mut req = base_req.clone();
    assert!(matches!(
        route_scoped_delivery_approval(
            &mut req,
            RequestMode::ReadOnly,
            DeliveryApprovalDecision::ScopedApprove,
            &sha,
            "human:ops",
            "2026-12-15T20:00:00Z",
        ),
        Err(FleetError::GovernedModeRequired(_))
    ));

    // 2. ObserveOnly posture MUST fail closed with DELIVERY_EXECUTION_DISABLED.
    let mut obs_req = base_req.clone();
    obs_req.policy_posture = DeliveryPolicyPosture::ObserveOnly;
    assert!(matches!(
        route_scoped_delivery_approval(
            &mut obs_req,
            RequestMode::GovernedChange,
            DeliveryApprovalDecision::ScopedApprove,
            &sha,
            "human:ops",
            "2026-12-15T20:00:00Z",
        ),
        Err(FleetError::DeliveryExecutionDisabled(_))
    ));
    assert_eq!(
        obs_req.decision_state,
        DeliveryApprovalState::BlockedByPolicy
    );

    // 3. Commit SHA mismatch fails closed.
    let mut mismatch_req = base_req.clone();
    assert!(matches!(
        route_scoped_delivery_approval(
            &mut mismatch_req,
            RequestMode::GovernedChange,
            DeliveryApprovalDecision::ScopedApprove,
            "0000000000000000000000000000000000000000",
            "human:ops",
            "2026-12-15T20:00:00Z",
        ),
        Err(FleetError::CommitShaMismatch { .. })
    ));

    // 4. Expired approval request fails closed.
    let mut exp_req = base_req.clone();
    exp_req.expires_at = "2026-12-01T00:00:00Z".to_string();
    assert!(matches!(
        route_scoped_delivery_approval(
            &mut exp_req,
            RequestMode::GovernedChange,
            DeliveryApprovalDecision::ScopedApprove,
            &sha,
            "human:ops",
            "2026-12-15T20:00:00Z",
        ),
        Err(FleetError::ApprovalExpired { .. })
    ));
    assert_eq!(exp_req.decision_state, DeliveryApprovalState::Expired);

    // 5. Unverified commit cannot bypass `decapod validate`!
    let mut unval_req = base_req.clone();
    unval_req.validation_verified_for_commit = false;
    assert!(matches!(
        route_scoped_delivery_approval(
            &mut unval_req,
            RequestMode::GovernedChange,
            DeliveryApprovalDecision::ScopedApprove,
            &sha,
            "human:ops",
            "2026-12-15T20:00:00Z",
        ),
        Err(FleetError::ValidationProofRequired { .. })
    ));
    // Hold is still allowed on an unverified commit!
    let hold_rcpt = route_scoped_delivery_approval(
        &mut unval_req,
        RequestMode::GovernedChange,
        DeliveryApprovalDecision::Hold,
        &sha,
        "human:ops",
        "2026-12-15T20:00:00Z",
    )
    .expect("Hold allowed on unverified commit");
    assert_eq!(unval_req.decision_state, DeliveryApprovalState::Held);
    assert!(!hold_rcpt.grants_validation_readiness);

    // 6. Verified commit in [MODE:GOV] produces SHA-256 audit receipt preserving ActionCorrelation!
    let mut ok_req = base_req;
    let audit = route_scoped_delivery_approval(
        &mut ok_req,
        RequestMode::GovernedChange,
        DeliveryApprovalDecision::ScopedApprove,
        &sha,
        "human:ops",
        "2026-12-15T20:00:00Z",
    )
    .expect("verified scoped approval succeeds");
    assert_eq!(ok_req.decision_state, DeliveryApprovalState::Approved);
    assert_eq!(audit.receipt_sha256.len(), 64);
    assert!(!audit.authoritative);
    assert!(!audit.grants_validation_readiness);
    assert_eq!(
        audit.correlation.request_id.as_deref(),
        Some("req-core-promote-09")
    );
}

#[test]
fn per_repo_governed_todo_fan_out_produces_independent_action_receipt_acks_28() {
    let dir = tempdir().expect("tempdir");
    let repo_ok = dir.path().join("repo-ok");
    let repo_fail = dir.path().join("repo-fail");
    fs::create_dir_all(repo_ok.join(".decapod")).unwrap();
    fs::create_dir_all(repo_fail.join(".decapod")).unwrap();

    // Hermetic fake decapod script that succeeds in repo-ok and fails in repo-fail
    let fake_bin = dir.path().join("fake-decapod");
    let script = r#"#!/bin/sh
case "$PWD" in
  *repo-fail*)
    echo '{"error":"policy denied in repo-fail"}' >&2
    exit 1
    ;;
  *)
    echo '{"status":"ok","id":"todo_01FANOUT_OK"}'
    exit 0
    ;;
esac
"#;
    fs::write(&fake_bin, script).unwrap();
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

    let targets = vec![
        RepoFanOutTarget {
            repo_id: "DecapodLabs/repo-ok".to_string(),
            repo_root: repo_ok,
            subject_rev: "1111111111111111111111111111111111111111".to_string(),
            draft: DecapodTodoDraft::new("Upgrade shared schema"),
        },
        RepoFanOutTarget {
            repo_id: "DecapodLabs/repo-fail".to_string(),
            repo_root: repo_fail,
            subject_rev: "2222222222222222222222222222222222222222".to_string(),
            draft: DecapodTodoDraft::new("Upgrade shared schema"),
        },
    ];

    // Gated behind [MODE:GOV] and confirmation!
    assert!(matches!(
        fan_out_governed_todos(
            &targets,
            RequestMode::ReadOnly,
            true,
            "human:ops",
            Some(&fake_bin)
        ),
        Err(FleetError::GovernedModeRequired(_))
    ));
    assert!(matches!(
        fan_out_governed_todos(
            &targets,
            RequestMode::GovernedChange,
            false,
            "human:ops",
            Some(&fake_bin)
        ),
        Err(FleetError::ConfirmationRequired)
    ));

    let report = fan_out_governed_todos(
        &targets,
        RequestMode::GovernedChange,
        true,
        "human:ops",
        Some(&fake_bin),
    )
    .expect("fan-out report");
    assert!(!report.grants_cross_repo_authority);
    assert_eq!(report.succeeded_count, 1);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.results.len(), 2);

    let r0 = &report.results[0];
    let r1 = &report.results[1];
    assert_eq!(r0.ack.status, ActionAckStatus::Accepted);
    assert_eq!(r0.ack.repo_id, "DecapodLabs/repo-ok");
    assert_eq!(r0.ack.receipt_sha256, r0.ack.canonical_sha256());

    assert_eq!(r1.ack.status, ActionAckStatus::Rejected);
    assert_eq!(r1.ack.repo_id, "DecapodLabs/repo-fail");
    assert_eq!(r1.ack.receipt_sha256, r1.ack.canonical_sha256());
    assert_ne!(r0.ack.request_id, r1.ack.request_id);
    assert_ne!(r0.ack.receipt_sha256, r1.ack.receipt_sha256);
}

#[test]
fn portfolio_inbox_tui_renders_fleet_disputes_handoffs_and_mode_gov_modals_28() {
    let ev = SourceEvent::new(
        "ev-f1",
        "intent.created",
        "2026-12-15T19:00:00Z",
        SourceType::Pincher,
        "int-fleet-1",
    )
    .with_payload(json!({ "title": "Fleet convergence check" }));
    let projs = Reducer::new().reduce(vec![ev]).projections();
    let mut app = App::new(projs);
    app.set_fleet_portfolio(Some(demo_fleet_portfolio()));
    app.monochrome = true;
    app.active_tab = DetailTab::Inbox;

    let backend = TestBackend::new(140, 56);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let txt = buffer_text(&terminal);
    assert!(
        txt.contains("Multi-Repo Group: Payments & Edge Fleet"),
        "{txt}"
    );
    assert!(txt.contains("atomic_global_snapshot=false"), "{txt}");
    assert!(txt.contains("[EDGE:DRIFT]"), "{txt}");
    assert!(txt.contains("[DISPUTE:OPEN]"), "{txt}");
    assert!(txt.contains("[HANDOFF:V2]"), "{txt}");
    assert!(txt.contains("[APPR:PEND]"), "{txt}");
    assert!(txt.contains("[AutonomousContinue]"), "{txt}");
    assert!(txt.contains("[Hold]"), "{txt}");

    // Pressing 'a' in ReadOnly mode is rejected; switching to [MODE:GOV] opens approval modal.
    app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    assert!(matches!(app.input_mode, InputMode::Normal));
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    assert_eq!(app.request_mode, RequestMode::GovernedChange);
    app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    assert!(matches!(
        app.input_mode,
        InputMode::ConfirmDeliveryApproval { .. }
    ));
    terminal.draw(|f| ui::draw(f, &app)).unwrap();
    let modal_txt = buffer_text(&terminal);
    assert!(
        modal_txt.contains("Scoped Delivery Approval"),
        "{modal_txt}"
    );

    // Avoid unused import warning for ActionCorrelation
    let _corr = ActionCorrelation::default();
}
