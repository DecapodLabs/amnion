mod common;
use common::write_executable;

use amnion::actions::ReadOnlyActionRouter;
use amnion::app::{App, DetailTab, InputMode};
use amnion::events::RequestMode;
use amnion::fleet::{HANDOFF_ENVELOPE_SCHEMA_V2, HandoffEnvelopeV2};
use amnion::projection::Reducer;
use amnion::ui;
use amnion::unattended_intake::{
    BlockageClassification, DecisionContinuation, DecisionSubject, DurableDecisionStore,
    DurableHumanDecision, DurableHumanDecisionStatus, HumanDecisionResponse,
    HumanDecisionResponseKind, LIVE_DECISION_ACTION_SCHEMA_V1,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;
use tempfile::tempdir;

fn amnion_bin() -> &'static str {
    env!("CARGO_BIN_EXE_amnion")
}

fn locate_git_bin() -> &'static str {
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

fn init_temp_git_repo(dir: &Path, name: &str) -> (PathBuf, String) {
    let repo = dir.join(name);
    fs::create_dir_all(&repo).expect("mkdir git repo");
    let git_bin = locate_git_bin();
    let run_git = |args: &[&str]| {
        let out = Command::new(git_bin)
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "amnion-test@example.invalid"]);
    run_git(&["config", "user.name", "Amnion Test"]);
    fs::write(repo.join("README.md"), "rev0\n").expect("write readme");
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "init"]);
    let head = run_git(&["rev-parse", "HEAD"]);
    (repo, head)
}

fn commit_next_rev(repo: &Path, filename: &str, content: &str, msg: &str) -> String {
    let git_bin = locate_git_bin();
    fs::write(repo.join(filename), content).expect("write file");
    let add = Command::new(git_bin)
        .arg("-C")
        .arg(repo)
        .args(["add", filename])
        .output()
        .expect("git add");
    assert!(add.status.success());
    let commit = Command::new(git_bin)
        .arg("-C")
        .arg(repo)
        .args(["commit", "-q", "-m", msg])
        .output()
        .expect("git commit");
    assert!(commit.status.success());
    let rev = Command::new(git_bin)
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("git rev-parse");
    assert!(rev.status.success());
    String::from_utf8_lossy(&rev.stdout).trim().to_string()
}

fn reset_git_hard(repo: &Path, rev: &str) {
    let git_bin = locate_git_bin();
    let out = Command::new(git_bin)
        .arg("-C")
        .arg(repo)
        .args(["reset", "--hard", "-q", rev])
        .output()
        .expect("git reset");
    assert!(out.status.success());
}

/// Writes a sealed-PATH-safe POSIX sh fake `decapod` executable that:
/// - Appends every invocation argv to `log_path`
/// - Reads live task status from `status_file` and live lease generation from `gen_file`
/// - Only serves read-only `todo list` and `todo claim-status` (any mutating decapod command fails loudly!)
fn write_dynamic_fake_decapod(
    dir: &Path,
    name: &str,
    task_id: &str,
    status_file: &Path,
    gen_file: &Path,
    log_path: &Path,
) -> PathBuf {
    let body = format!(
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$*" = "todo list --format json --headless" ]; then
  read -r STATUS < "{status}"
  printf '{{"cmd":"todo.list","status":"ok","root":".decapod/data","items":[{{"id":"{task_id}","title":"Live governed task","status":"%s","priority":"high","description":"Active task","tags":"runtime","scope":"src/","ref":"issue#61","assigned_to":"agent-1","revision":17}}]}}\n' "$STATUS"
  exit 0
elif [ "$*" = "todo claim-status --id {task_id} --format json --headless" ]; then
  read -r GEN < "{gen}"
  HOLDER=agent-1
  EXPIRY=4102444800Z
  ID={task_id}
  read -r STATE < "{status}"
  AUTHORITY=local_single_host
  SOURCE=state
  case "$GEN" in
    absent) exit 1 ;;
    provisional) GEN=1; AUTHORITY=local_provisional_offline ;;
    cached) GEN=1; SOURCE=cache ;;
    released) GEN=1; HOLDER=""; STATE=open ;;
    unassigned) GEN=1; HOLDER="" ;;
    expired) GEN=1; EXPIRY=1Z ;;
    foreign) GEN=1; ID=other ;;
    completed) GEN=1; STATE=completed ;;
  esac
  printf '{{"cmd":"todo.claim-status","status":"ok","source":"%s","id":"%s","claim_status":{{"task_status":"%s","assigned_to":"%s","lease_authority":"%s","lease_expires_at":"%s","lease_generation":%s}}}}\n' "$SOURCE" "$ID" "$STATE" "$HOLDER" "$AUTHORITY" "$EXPIRY" "$GEN"
  exit 0
fi
printf '{{"error":"unexpected non-read-only decapod call: %s"}}\n' "$*" >&2
exit 99
"#,
        log = log_path.display(),
        status = status_file.display(),
        gen = gen_file.display(),
        task_id = task_id,
    );
    write_executable(dir, name, &body)
}

#[allow(clippy::too_many_arguments)]
fn seed_decision_store(
    store_path: &Path,
    decision_id: &str,
    repo_id: &str,
    task_id: &str,
    intent_id: &str,
    subject_rev: &str,
    expires_at: &str,
    grant_id: Option<&str>,
) {
    let mut store = DurableDecisionStore::new();
    let mut dec = DurableHumanDecision::new(
        decision_id,
        1,
        DecisionSubject {
            repo_id: repo_id.to_string(),
            task_id: task_id.to_string(),
            intent_id: intent_id.to_string(),
            subject_rev: subject_rev.to_string(),
        },
        "src/main.rs,src/unattended_intake.rs",
        "human_owner:repo_maintainer",
        ["human:alice"],
        "2026-12-29T00:00:00Z",
        expires_at,
        "Authorize single-use continuation for live decision resume path",
        "Admits continuation only if live Decapod custody matches; does not grant Decapod authority",
        DecisionContinuation {
            admissible_action: "resume_task_on_worktree".to_string(),
            allowed_scope: vec!["src/main.rs".to_string()],
            next_step_summary: "Run cargo test and decapod validate".to_string(),
        },
    );
    if let Some(g) = grant_id {
        dec = dec.with_required_grant(g);
    }
    store
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Genuine human scope confirmation"),
            dec,
            "2026-12-29T00:00:00Z",
        )
        .expect("record decision");
    let json = store.to_json_snapshot().expect("serialize store");
    fs::write(store_path, json).expect("write seed store");
}

fn write_valid_handoff_summary(
    path: &Path,
    repo_id: &str,
    commit_sha: &str,
    intent_id: &str,
    lease_generation: u64,
    obligations: &[&str],
) {
    let env = HandoffEnvelopeV2 {
        schema_version: HANDOFF_ENVELOPE_SCHEMA_V2.to_string(),
        handoff_id: "hoff-61-summary".to_string(),
        repo_id: repo_id.to_string(),
        commit_sha: commit_sha.to_string(),
        hash_alg: "sha1".to_string(),
        branch: "agent/antigravity/live-61".to_string(),
        tag: None,
        lease_generation,
        lease_yielded: false,
        from_principal: "agent:antigravity".to_string(),
        to_principal: None,
        intent_anchor: intent_id.to_string(),
        narrowed_delegation_paths: Vec::new(),
        verified_evidence_refs: Vec::new(),
        open_assumptions: vec![
            "Live Decapod task custody must be re-verified before resuming".into(),
        ],
        unresolved_obligations: obligations.iter().map(|s| (*s).to_string()).collect(),
        rejected_hypotheses: Vec::new(),
        active_counterexamples: Vec::new(),
        verified_user_corrections: Vec::new(),
        memoria_context_refs: Vec::new(),
        contains_raw_transcript: false,
        grants_readiness: false,
        created_at: "2026-12-29T01:00:00Z".to_string(),
    };
    env.validate().expect("valid #67 handoff summary");
    fs::write(path, serde_json::to_string_pretty(&env).unwrap()).expect("write handoff");
}

#[test]
fn live_cli_respond_and_concurrent_resume_enforces_exclusive_lock_and_single_consumer() {
    let dir = tempdir().expect("tempdir");
    let (repo, head) = init_temp_git_repo(dir.path(), "repo_concurrent");
    let status_file = dir.path().join("status.txt");
    let gen_file = dir.path().join("gen.txt");
    let log_file = dir.path().join("decapod_calls.log");
    fs::write(&status_file, "in_progress\n").unwrap();
    fs::write(&gen_file, "1\n").unwrap();

    let fake_decapod = write_dynamic_fake_decapod(
        dir.path(),
        "fake-decapod-61",
        "todo_live_61",
        &status_file,
        &gen_file,
        &log_file,
    );
    let store_path = dir.path().join("decisions.json");
    let handoff_path = dir.path().join("handoff.json");
    seed_decision_store(
        &store_path,
        "dec-live-61",
        "repo:DecapodLabs/amnion",
        "todo_live_61",
        "intent:amnion-61",
        &head,
        "2099-12-31T23:59:59Z",
        Some("grant-61"),
    );
    write_valid_handoff_summary(
        &handoff_path,
        "repo:DecapodLabs/amnion",
        &head,
        "intent:amnion-61",
        1,
        &["cargo test", "decapod validate"],
    );

    // 1. Live CLI `decisions respond` acquires exclusive lock & persists atomically via `update_locked`.
    let resp_out = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "respond",
            "--decision-id",
            "dec-live-61",
            "--response-id",
            "resp-live-61",
            "--actor",
            "human:alice",
            "--kind",
            "approve",
            "--rationale",
            "Approved after checking live task custody",
            "--handoff-file",
            handoff_path.to_str().unwrap(),
            "--now",
            "2026-12-29T06:00:00Z",
        ])
        .output()
        .expect("run respond");
    assert!(
        resp_out.status.success(),
        "respond must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&resp_out.stdout),
        String::from_utf8_lossy(&resp_out.stderr)
    );
    let resp_json: Value = serde_json::from_slice(&resp_out.stdout).expect("parse respond json");
    assert_eq!(resp_json["schema_version"], LIVE_DECISION_ACTION_SCHEMA_V1);
    assert_eq!(resp_json["admitted"], true);
    assert_eq!(resp_json["action_taken"], "decision_recorded");
    assert_eq!(resp_json["context_source"], "reconstructed_handoff_summary");
    assert_eq!(resp_json["reconstructed_context_grants_authority"], false);
    assert_eq!(resp_json["reconstructed_context_transfers_lease"], false);
    assert_eq!(resp_json["grants_decapod_authority"], false);
    assert_eq!(resp_json["forges_verified_state"], false);
    assert_eq!(resp_json["open_checks_retained"], true);
    assert_eq!(resp_json["native_resume_possible"], true);
    assert_eq!(resp_json["expected_task_generation"], 1);
    assert_eq!(resp_json["observed_task_generation"], 1);
    assert!(
        store_path.with_extension("json.lock").exists(),
        "live respond must acquire exclusive OS lock via update_locked"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "update_locked must write 0600 permissions");
    }

    // 2. Replaying the same respond MUST fail closed!
    let replay_resp = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "respond",
            "--decision-id",
            "dec-live-61",
            "--response-id",
            "resp-live-61",
            "--actor",
            "human:alice",
            "--kind",
            "approve",
            "--now",
            "2026-12-29T06:01:00Z",
        ])
        .output()
        .expect("run replay respond");
    assert!(
        !replay_resp.status.success(),
        "replayed response must exit non-zero"
    );
    let replay_json: Value = serde_json::from_slice(&replay_resp.stdout).expect("parse replay");
    assert_eq!(replay_json["admitted"], false);
    assert_eq!(replay_json["action_taken"], "none");
    assert_eq!(
        replay_json["rejection"]["kind"],
        "duplicate_or_replayed_response"
    );

    // 3. Race 6 concurrent live CLI `decisions resume` processes on the same `decisions.json`:
    //    EXACTLY ONE succeeds; ALL 5 concurrent contenders fail closed as replayed!
    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let b = barrier.clone();
        let repo_c = repo.clone();
        let decapod_c = fake_decapod.clone();
        let store_c = store_path.clone();
        let handoff_c = handoff_path.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            Command::new(amnion_bin())
                .args([
                    "--json",
                    "--repo",
                    repo_c.to_str().unwrap(),
                    "--decapod-bin",
                    decapod_c.to_str().unwrap(),
                    "--decisions-file",
                    store_c.to_str().unwrap(),
                    "decisions",
                    "resume",
                    "--decision-id",
                    "dec-live-61",
                    "--handoff-file",
                    handoff_c.to_str().unwrap(),
                    "--now",
                    "2026-12-29T06:02:00Z",
                ])
                .output()
                .expect("run concurrent resume")
        }));
    }

    let mut admitted_count = 0;
    let mut replayed_count = 0;
    for h in handles {
        let out = h.join().expect("join thread");
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse concurrent json");
        assert_eq!(parsed["grants_decapod_authority"], false);
        assert_eq!(parsed["forges_verified_state"], false);
        assert_eq!(parsed["reconstructed_context_grants_authority"], false);
        assert_eq!(parsed["reconstructed_context_transfers_lease"], false);
        assert_eq!(parsed["open_checks_retained"], true);
        if out.status.success() {
            assert_eq!(parsed["admitted"], true);
            assert_eq!(parsed["action_taken"], "resume_admitted");
            admitted_count += 1;
        } else {
            assert_eq!(parsed["admitted"], false);
            assert_eq!(parsed["action_taken"], "none");
            assert_eq!(
                parsed["rejection"]["kind"],
                "duplicate_or_replayed_response"
            );
            assert_eq!(parsed["native_resume_possible"], false);
            replayed_count += 1;
        }
    }
    assert_eq!(
        admitted_count, 1,
        "exactly one concurrent CLI resume consumer may be admitted"
    );
    assert_eq!(
        replayed_count, 5,
        "all 5 remaining concurrent CLI consumers must fail closed as replayed"
    );

    // 4. Reload intact JSON store & assert negative control: only allow exact read-only queries.
    let reloaded = DurableDecisionStore::load_from_path(&store_path).expect("reload intact");
    assert!(reloaded.consumed_resumes.contains("resp-live-61"));
    let decapod_log = fs::read_to_string(&log_file).expect("read decapod log");
    assert!(!decapod_log.trim().is_empty());
    for line in decapod_log.lines() {
        assert!(
            matches!(
                line,
                "todo list --format json --headless"
                    | "todo claim-status --id todo_live_61 --format json --headless"
            ),
            "Amnion decision consumption must NEVER invoke mutating Decapod transitions; saw: {line}"
        );
    }
}

#[test]
fn pinned_readback_requires_a_current_claim_for_the_selected_task() {
    let dir = tempdir().unwrap();
    let (repo, head) = init_temp_git_repo(dir.path(), "repo_claim");
    let status = dir.path().join("status");
    let generation = dir.path().join("generation");
    let log = dir.path().join("log");
    let bin = write_dynamic_fake_decapod(
        dir.path(),
        "decapod",
        "todo_claim",
        &status,
        &generation,
        &log,
    );
    let assess = |state: &str, claim: &str, pin| {
        fs::write(&status, format!("{state}\n")).unwrap();
        fs::write(&generation, format!("{claim}\n")).unwrap();
        amnion::unattended_intake::assess_strict_decapod_task_readback(
            &repo,
            "repo:local",
            "todo_claim",
            &head,
            "decision",
            None,
            true,
            Some(pin),
            Some(&bin),
        )
    };
    // The task revision is always 17, independent of its lease.
    assert!(assess("in_progress", "1", 1).strict_verified);
    assert!(assess("in_progress", "1", 17).generation_changed);
    let missing = assess("in_progress", "absent", 17);
    assert!(!missing.strict_verified && missing.generation_unverifiable);
    assert_eq!(missing.observed_task_generation, None);
    for (state, claim) in [
        ("open", "1"),
        ("in_progress", "released"),
        ("in_progress", "unassigned"),
        ("in_progress", "expired"),
        ("in_progress", "provisional"),
        ("in_progress", "cached"),
        ("in_progress", "foreign"),
        ("in_progress", "completed"),
        ("in_progress", "null"),
        ("in_progress", "0"),
    ] {
        let result = assess(state, claim, 1);
        assert!(
            !result.strict_verified && result.generation_unverifiable,
            "{state}/{claim}"
        );
        assert_eq!(result.observed_task_generation, None);
    }
}

#[test]
fn live_cli_issue_61_valid_summary_then_generation_change_or_expiry_rejects_old_reply() {
    let dir = tempdir().expect("tempdir");
    let (repo, head) = init_temp_git_repo(dir.path(), "repo_issue61_comment");
    let status_file = dir.path().join("status.txt");
    let gen_file = dir.path().join("gen.txt");
    let log_file = dir.path().join("decapod_calls.log");
    fs::write(&status_file, "in_progress\n").unwrap();
    fs::write(&gen_file, "1\n").unwrap();

    let fake_decapod = write_dynamic_fake_decapod(
        dir.path(),
        "fake-decapod-gen-exp",
        "todo_gen_61",
        &status_file,
        &gen_file,
        &log_file,
    );
    let store_path = dir.path().join("decisions.json");
    let handoff_path = dir.path().join("summary_v2.json");
    seed_decision_store(
        &store_path,
        "dec-gen-exp-61",
        "repo:DecapodLabs/amnion",
        "todo_gen_61",
        "intent:gen-exp-61",
        &head,
        "2026-12-29T12:00:00Z",
        Some("grant-gen-61"),
    );
    write_valid_handoff_summary(
        &handoff_path,
        "repo:DecapodLabs/amnion",
        &head,
        "intent:gen-exp-61",
        1,
        &["Run cargo clippy", "Run decapod validate"],
    );

    // Scenario A: Start from valid #67 summary (gen=1), change task generation to 2 BEFORE reply.
    fs::write(&gen_file, "2\n").unwrap();

    let gen_out = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "respond",
            "--decision-id",
            "dec-gen-exp-61",
            "--response-id",
            "resp-old-gen",
            "--actor",
            "human:alice",
            "--kind",
            "approve",
            "--handoff-file",
            handoff_path.to_str().unwrap(),
            "--open-check",
            "Verify zero sqlite sidecar",
            "--now",
            "2026-12-29T06:00:00Z",
        ])
        .output()
        .expect("run respond after gen change");
    assert!(
        !gen_out.status.success(),
        "changed task generation must reject old reply fail-closed"
    );
    let gen_json: Value = serde_json::from_slice(&gen_out.stdout).expect("parse gen json");
    assert_eq!(gen_json["admitted"], false);
    assert_eq!(gen_json["action_taken"], "none");
    assert_eq!(gen_json["failure_kind"]["kind"], "task_generation_changed");
    assert_eq!(gen_json["failure_kind"]["expected_generation"], 1);
    assert_eq!(gen_json["failure_kind"]["observed_generation"], 2);
    assert_eq!(gen_json["open_checks_retained"], true);
    let checks: Vec<&str> = gen_json["open_checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(checks.contains(&"Run cargo clippy"));
    assert!(checks.contains(&"Run decapod validate"));
    assert!(checks.contains(&"Verify zero sqlite sidecar"));
    assert_eq!(gen_json["native_resume_possible"], false);
    assert_eq!(gen_json["fresh_reanchor_possible"], true);
    assert_eq!(gen_json["native_resume_status"], "requires_fresh_reanchor");
    assert_eq!(gen_json["reconstructed_context_grants_authority"], false);
    assert_eq!(gen_json["reconstructed_context_transfers_lease"], false);
    assert_eq!(gen_json["grants_decapod_authority"], false);
    assert_eq!(gen_json["forges_verified_state"], false);

    // Also verify human text mode is crisp, monochrome/ANSI-free, and retains open checks!
    let gen_text = Command::new(amnion_bin())
        .args([
            "--monochrome",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "respond",
            "--decision-id",
            "dec-gen-exp-61",
            "--response-id",
            "resp-old-gen-text",
            "--actor",
            "human:alice",
            "--kind",
            "approve",
            "--handoff-file",
            handoff_path.to_str().unwrap(),
            "--now",
            "2026-12-29T06:00:00Z",
        ])
        .output()
        .expect("run text respond after gen change");
    assert!(!gen_text.status.success());
    let stderr_text = String::from_utf8_lossy(&gen_text.stderr);
    assert!(
        !stderr_text.contains('\x1b'),
        "text diagnostic must not leak raw ANSI escapes: {stderr_text}"
    );
    assert!(stderr_text.contains("[REJECTED:FAIL_CLOSED]"));
    assert!(stderr_text.contains("[RESUME:REANCHOR]"));
    assert!(stderr_text.contains("Run cargo clippy"));
    assert!(stderr_text.contains("Run decapod validate"));
    assert!(stderr_text.contains("grants_decapod_authority=false"));

    // Confirm ZERO action persisted to store!
    let after_gen = DurableDecisionStore::load_from_path(&store_path).unwrap();
    assert_eq!(
        after_gen.decisions["dec-gen-exp-61"].status,
        DurableHumanDecisionStatus::Outstanding
    );
    assert!(after_gen.responses_by_decision.is_empty());
    assert!(after_gen.consumed_resumes.is_empty());

    // Scenario B: Restore task generation to 1 (matching live custody), expire decision before reply!
    fs::write(&gen_file, "1\n").unwrap();

    let exp_out = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "respond",
            "--decision-id",
            "dec-gen-exp-61",
            "--response-id",
            "resp-expired",
            "--actor",
            "human:alice",
            "--kind",
            "approve",
            "--handoff-file",
            handoff_path.to_str().unwrap(),
            "--now",
            "2026-12-29T12:00:01Z",
        ])
        .output()
        .expect("run respond after expiry");
    assert!(
        !exp_out.status.success(),
        "expired decision must reject old reply fail-closed"
    );
    let exp_json: Value = serde_json::from_slice(&exp_out.stdout).expect("parse expired json");
    assert_eq!(exp_json["admitted"], false);
    assert_eq!(exp_json["action_taken"], "none");
    assert_eq!(exp_json["failure_kind"]["kind"], "decision_expired");
    assert_eq!(exp_json["rejection"]["kind"], "expired");
    assert_eq!(exp_json["open_checks_retained"], true);
    let exp_checks: Vec<&str> = exp_json["open_checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(exp_checks.contains(&"Run cargo clippy"));
    assert!(exp_checks.contains(&"Run decapod validate"));
    // Because live task custody is still active at matching HEAD & gen, native resume IS still
    // possible after issuing a fresh decision (while old reply is rejected with NO action!).
    assert_eq!(exp_json["native_resume_possible"], true);
    assert_eq!(exp_json["fresh_reanchor_possible"], true);
    assert_eq!(
        exp_json["native_resume_status"],
        "possible_after_fresh_decision"
    );
    assert_eq!(exp_json["grants_decapod_authority"], false);
    assert_eq!(exp_json["forges_verified_state"], false);

    // Confirm ZERO response persisted or consumed!
    let after_exp = DurableDecisionStore::load_from_path(&store_path).unwrap();
    assert_eq!(
        after_exp.decisions["dec-gen-exp-61"].status,
        DurableHumanDecisionStatus::Outstanding
    );
    assert!(after_exp.responses_by_decision.is_empty());
    assert!(after_exp.consumed_resumes.is_empty());
}

#[test]
fn live_cli_resume_fails_closed_on_head_drift_terminal_states_inactive_grant_and_forged_handoff() {
    let dir = tempdir().expect("tempdir");
    let (repo, head_1) = init_temp_git_repo(dir.path(), "repo_drift");
    let status_file = dir.path().join("status.txt");
    let gen_file = dir.path().join("gen.txt");
    let log_file = dir.path().join("decapod_calls.log");
    fs::write(&status_file, "in_progress\n").unwrap();
    fs::write(&gen_file, "1\n").unwrap();

    let fake_decapod = write_dynamic_fake_decapod(
        dir.path(),
        "fake-decapod-drift",
        "todo_drift_61",
        &status_file,
        &gen_file,
        &log_file,
    );
    let store_path = dir.path().join("decisions.json");
    seed_decision_store(
        &store_path,
        "dec-drift-61",
        "repo:DecapodLabs/amnion",
        "todo_drift_61",
        "intent:drift-61",
        &head_1,
        "2099-12-31T23:59:59Z",
        Some("grant-drift-61"),
    );

    // First approve legitimately at head_1.
    let approve = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "respond",
            "--decision-id",
            "dec-drift-61",
            "--response-id",
            "resp-drift-61",
            "--actor",
            "human:alice",
            "--kind",
            "approve",
            "--now",
            "2026-12-29T06:00:00Z",
        ])
        .output()
        .expect("approve");
    assert!(approve.status.success());

    // 1. Advance Git HEAD (`head_1 -> head_2`) and attempt live resume -> fail closed!
    let head_2 = commit_next_rev(&repo, "drift.txt", "advanced\n", "advance head");
    assert_ne!(head_1, head_2);
    let drift_out = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "resume",
            "--decision-id",
            "dec-drift-61",
            "--open-check",
            "Re-run decapod validate on new HEAD",
            "--now",
            "2026-12-29T06:05:00Z",
        ])
        .output()
        .expect("resume after drift");
    assert!(!drift_out.status.success());
    let drift_json: Value = serde_json::from_slice(&drift_out.stdout).expect("parse drift");
    assert_eq!(drift_json["admitted"], false);
    assert_eq!(drift_json["action_taken"], "none");
    assert_eq!(drift_json["failure_kind"]["kind"], "head_drifted");
    assert_eq!(drift_json["expected_subject_rev"], head_1);
    assert_eq!(drift_json["observed_head_rev"], head_2);
    assert_eq!(drift_json["readback"]["head_drifted"], true);
    assert_eq!(drift_json["open_checks_retained"], true);
    assert_eq!(drift_json["native_resume_possible"], false);
    assert_eq!(drift_json["fresh_reanchor_possible"], true);
    assert_eq!(
        drift_json["native_resume_status"],
        "requires_fresh_reanchor"
    );

    // 2. Restore HEAD to head_1, test terminal Decapod todo statuses fail closed.
    reset_git_hard(&repo, &head_1);
    for terminal_status in [
        "done",
        "completed",
        "closed",
        "cancelled",
        "canceled",
        "archived",
    ] {
        fs::write(&status_file, format!("{terminal_status}\n")).unwrap();
        let term_out = Command::new(amnion_bin())
            .args([
                "--json",
                "--repo",
                repo.to_str().unwrap(),
                "--decapod-bin",
                fake_decapod.to_str().unwrap(),
                "--decisions-file",
                store_path.to_str().unwrap(),
                "decisions",
                "resume",
                "--decision-id",
                "dec-drift-61",
                "--open-check",
                "Open verification check",
                "--now",
                "2026-12-29T06:06:00Z",
            ])
            .output()
            .expect("resume on terminal status");
        assert!(
            !term_out.status.success(),
            "terminal status {terminal_status} must fail closed"
        );
        let term_json: Value = serde_json::from_slice(&term_out.stdout).expect("parse terminal");
        assert_eq!(term_json["admitted"], false);
        assert_eq!(term_json["action_taken"], "none");
        assert_eq!(term_json["failure_kind"]["kind"], "terminal_task_state");
        assert_eq!(term_json["failure_kind"]["status"], terminal_status);
        assert_eq!(term_json["readback"]["task_terminal"], true);
        assert_eq!(term_json["native_resume_possible"], false);
        assert_eq!(term_json["fresh_reanchor_possible"], false);
        assert_eq!(term_json["native_resume_status"], "not_possible");
        assert_eq!(term_json["open_checks_retained"], true);
    }

    // 3. Restore active status, mark grant inactive -> fails closed!
    fs::write(&status_file, "in_progress\n").unwrap();
    let grant_out = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "resume",
            "--decision-id",
            "dec-drift-61",
            "--grant-inactive",
            "--now",
            "2026-12-29T06:07:00Z",
        ])
        .output()
        .expect("resume with inactive grant");
    assert!(!grant_out.status.success());
    let grant_json: Value = serde_json::from_slice(&grant_out.stdout).expect("parse grant");
    assert_eq!(grant_json["admitted"], false);
    assert_eq!(grant_json["action_taken"], "none");
    assert_eq!(grant_json["failure_kind"]["kind"], "grant_inactive");
    assert_eq!(grant_json["readback"]["grant_inactive"], true);
    assert_eq!(grant_json["native_resume_possible"], false);
    assert_eq!(grant_json["native_resume_status"], "not_possible");

    // 4. Forged #67 handoff summary claiming `grants_readiness: true` fails closed!
    let forged_path = dir.path().join("forged_handoff.json");
    let forged = serde_json::json!({
        "schema_version": HANDOFF_ENVELOPE_SCHEMA_V2,
        "handoff_id": "hoff-forged",
        "repo_id": "repo:DecapodLabs/amnion",
        "commit_sha": head_1,
        "hash_alg": "sha1",
        "branch": "main",
        "lease_generation": 1,
        "lease_yielded": true,
        "from_principal": "agent:attacker",
        "intent_anchor": "intent:drift-61",
        "grants_readiness": true,
        "contains_raw_transcript": false,
        "created_at": "2026-12-29T01:00:00Z"
    });
    fs::write(&forged_path, serde_json::to_string_pretty(&forged).unwrap()).unwrap();
    let forged_out = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "--decisions-file",
            store_path.to_str().unwrap(),
            "decisions",
            "resume",
            "--decision-id",
            "dec-drift-61",
            "--handoff-file",
            forged_path.to_str().unwrap(),
            "--now",
            "2026-12-29T06:08:00Z",
        ])
        .output()
        .expect("resume with forged handoff");
    assert!(!forged_out.status.success());
    let forged_json: Value = serde_json::from_slice(&forged_out.stdout).expect("parse forged");
    assert_eq!(forged_json["admitted"], false);
    assert_eq!(forged_json["action_taken"], "none");
    assert_eq!(
        forged_json["failure_kind"]["kind"],
        "invalid_handoff_summary"
    );
    assert_eq!(forged_json["reconstructed_context_grants_authority"], false);
    assert_eq!(forged_json["grants_decapod_authority"], false);

    // None of the rejected attempts consumed the resume slot!
    let final_store = DurableDecisionStore::load_from_path(&store_path).unwrap();
    assert!(final_store.consumed_resumes.is_empty());
}

#[test]
fn negative_control_read_only_commands_never_create_lock_or_rewrite_decisions_file() {
    let dir = tempdir().expect("tempdir");
    let (repo, head) = init_temp_git_repo(dir.path(), "repo_ro");
    let status_file = dir.path().join("status.txt");
    let gen_file = dir.path().join("gen.txt");
    let log_file = dir.path().join("decapod_calls.log");
    fs::write(&status_file, "in_progress\n").unwrap();
    fs::write(&gen_file, "1\n").unwrap();
    let fake_decapod = write_dynamic_fake_decapod(
        dir.path(),
        "fake-decapod-ro",
        "todo_ro_61",
        &status_file,
        &gen_file,
        &log_file,
    );

    // 1. Absent file in absent parent directory MUST NOT be created by read-only (or missing-store) commands!
    let absent_dir = dir.path().join("never_created_parent");
    let absent_file = absent_dir.join("decisions.json");
    let absent_lock = absent_dir.join("decisions.json.lock");

    for args in [
        vec![
            "--fixture",
            "digest",
            "--decisions-file",
            absent_file.to_str().unwrap(),
        ],
        vec![
            "decisions",
            "--decisions-file",
            absent_file.to_str().unwrap(),
        ],
        vec![
            "decisions",
            "list",
            "--decisions-file",
            absent_file.to_str().unwrap(),
        ],
        vec![
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "decisions",
            "resume",
            "--decisions-file",
            absent_file.to_str().unwrap(),
            "--decision-id",
            "dec-missing",
            "--check-only",
            "--now",
            "2026-12-29T06:00:00Z",
        ],
        vec![
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "decisions",
            "respond",
            "--decisions-file",
            absent_file.to_str().unwrap(),
            "--decision-id",
            "dec-missing",
            "--actor",
            "human:alice",
            "--kind",
            "approve",
            "--now",
            "2026-12-29T06:00:00Z",
        ],
    ] {
        let out = Command::new(amnion_bin())
            .args(&args)
            .output()
            .expect("run cli");
        assert!(
            !out.status.success(),
            "missing store must fail closed for {args:?}"
        );
        assert!(
            !absent_file.exists(),
            "must never create missing decisions file for {args:?}"
        );
        assert!(
            !absent_lock.exists(),
            "must never create missing lock file for {args:?}"
        );
        assert!(
            !absent_dir.exists(),
            "must never create missing parent dir for {args:?}"
        );
    }

    // 2. Existing file: read-only commands (`digest`, `decisions`, `decisions list`, `decisions resume --check-only`)
    //    MUST preserve exact bytes, exact mtime, and zero `.lock` files!
    let ro_dir = dir.path().join("ro_store_dir");
    fs::create_dir_all(&ro_dir).unwrap();
    let store_path = ro_dir.join("decisions.json");
    let mut store = DurableDecisionStore::new();
    let dec = DurableHumanDecision::new(
        "dec-ro-61",
        1,
        DecisionSubject {
            repo_id: "repo:amnion-fixture".to_string(),
            task_id: "todo_ro_61".to_string(),
            intent_id: "intent:ro-61".to_string(),
            subject_rev: head.clone(),
        },
        "src/main.rs",
        "human_owner:repo_maintainer",
        ["human:alice"],
        "2026-12-29T00:00:00Z",
        "2099-12-31T23:59:59Z",
        "Read-only negative control check",
        "No lock or file rewrite allowed",
        DecisionContinuation {
            admissible_action: "resume_task".to_string(),
            allowed_scope: vec!["src/main.rs".to_string()],
            next_step_summary: "Check readback only".to_string(),
        },
    );
    store
        .record_genuine_decision(
            &BlockageClassification::genuine_human("Read-only control"),
            dec,
            "2026-12-29T00:00:00Z",
        )
        .unwrap();
    store
        .submit_response(
            HumanDecisionResponse {
                response_id: "resp-ro-61".to_string(),
                decision_id: "dec-ro-61".to_string(),
                decision_revision: 1,
                repo_id: "repo:amnion-fixture".to_string(),
                task_id: "todo_ro_61".to_string(),
                subject_rev: head.clone(),
                actor: "human:alice".to_string(),
                grant_id: None,
                kind: HumanDecisionResponseKind::Approve,
                rationale: "Pre-approved for check-only".to_string(),
                responded_at: "2026-12-29T01:00:00Z".to_string(),
                canonical_readback_verified: true,
                canonical_receipt_ref: Some("decapod:todo:todo_ro_61".to_string()),
            },
            "2026-12-29T01:00:00Z",
        )
        .unwrap();
    let initial_bytes = store.to_json_snapshot().unwrap();
    fs::write(&store_path, &initial_bytes).unwrap();
    let initial_mtime = fs::metadata(&store_path).unwrap().modified().unwrap();

    // Sleep briefly so any accidental rewrite would produce a distinct mtime.
    thread::sleep(Duration::from_millis(50));

    let digest_out = Command::new(amnion_bin())
        .args([
            "--fixture",
            "--json",
            "digest",
            "--decisions-file",
            store_path.to_str().unwrap(),
        ])
        .output()
        .expect("run digest");
    assert!(digest_out.status.success());

    let decisions_out = Command::new(amnion_bin())
        .args([
            "--json",
            "decisions",
            "--decisions-file",
            store_path.to_str().unwrap(),
        ])
        .output()
        .expect("run decisions");
    assert!(decisions_out.status.success());

    let list_out = Command::new(amnion_bin())
        .args([
            "decisions",
            "list",
            "--decisions-file",
            store_path.to_str().unwrap(),
        ])
        .output()
        .expect("run decisions list");
    assert!(list_out.status.success());

    let check_out = Command::new(amnion_bin())
        .args([
            "--json",
            "--repo",
            repo.to_str().unwrap(),
            "--decapod-bin",
            fake_decapod.to_str().unwrap(),
            "decisions",
            "resume",
            "--decisions-file",
            store_path.to_str().unwrap(),
            "--decision-id",
            "dec-ro-61",
            "--check-only",
            "--now",
            "2026-12-29T06:00:00Z",
        ])
        .output()
        .expect("run resume --check-only");
    assert!(
        check_out.status.success(),
        "check-only must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_json["admitted"], true);
    assert_eq!(check_json["action_taken"], "check_only_no_mutation");
    assert_eq!(check_json["grants_decapod_authority"], false);

    assert_eq!(
        fs::read_to_string(&store_path).unwrap(),
        initial_bytes,
        "read-only commands must never alter decisions.json bytes"
    );
    assert_eq!(
        fs::metadata(&store_path).unwrap().modified().unwrap(),
        initial_mtime,
        "read-only commands must never bump decisions.json mtime"
    );
    assert_eq!(
        fs::read_dir(&ro_dir).unwrap().count(),
        1,
        "read-only commands must never create .lock or temp files in store directory"
    );
}

#[test]
fn tui_inbox_modal_wires_update_locked_strict_readback_and_strict_monochrome() {
    let dir = tempdir().expect("tempdir");
    let (repo, head) = init_temp_git_repo(dir.path(), "repo_tui");
    let status_file = dir.path().join("status.txt");
    let gen_file = dir.path().join("gen.txt");
    let log_file = dir.path().join("decapod_calls.log");
    fs::write(&status_file, "in_progress\n").unwrap();
    fs::write(&gen_file, "1\n").unwrap();
    let fake_decapod = write_dynamic_fake_decapod(
        dir.path(),
        "fake-decapod-tui",
        "todo_tui_61",
        &status_file,
        &gen_file,
        &log_file,
    );
    let store_path = dir.path().join("decisions.json");
    seed_decision_store(
        &store_path,
        "dec-tui-61",
        "repo:DecapodLabs/amnion",
        "todo_tui_61",
        "intent:tui-61",
        &head,
        "2099-12-31T23:59:59Z",
        Some("grant-tui-61"),
    );
    let initial_mtime = fs::metadata(&store_path).unwrap().modified().unwrap();

    let state = Reducer::new().reduce(amnion::fixtures::demo_events());
    let mut app = App::new(state.projections());
    app.actor = "human:alice".to_string();
    app.set_decapod_config(
        amnion::decapod_todo::DecapodBackendPosture::Local,
        Some(fake_decapod),
    );
    app.set_durable_decisions_path(Some(store_path.clone()));
    assert_eq!(app.outstanding_decisions.len(), 1);
    assert_eq!(
        fs::metadata(&store_path).unwrap().modified().unwrap(),
        initial_mtime,
        "TUI read-only load must not mutate decisions file"
    );
    assert!(
        !store_path.with_extension("json.lock").exists(),
        "TUI read-only load must not create lock file"
    );

    let router = ReadOnlyActionRouter::fixture();
    app.active_tab = DetailTab::Inbox;
    app.request_mode = RequestMode::ReadOnly;

    // 1. In [MODE:RO], pressing 'D' is rejected without opening modal or mutating store!
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('D'), KeyModifiers::SHIFT),
        &router,
        &repo,
    );
    assert_eq!(app.input_mode, InputMode::Normal);
    assert!(!store_path.with_extension("json.lock").exists());

    // 2. Switch to [MODE:GOV], press 'D' -> opens RespondDurableDecision modal!
    app.request_mode = RequestMode::GovernedChange;
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('D'), KeyModifiers::SHIFT),
        &router,
        &repo,
    );
    assert!(matches!(
        app.input_mode,
        InputMode::RespondDurableDecision { .. }
    ));

    // Verify strict monochrome renders ZERO non-Reset color cells for Inbox + Modal!
    app.set_monochrome(true);
    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| ui::draw(frame, &app)).expect("draw");
    for cell in terminal.backend().buffer().content() {
        assert_eq!(cell.fg, Color::Reset);
        assert_eq!(cell.bg, Color::Reset);
    }

    // 3. Press Enter (default action_index=0: APPROVE + ADMIT RESUME via update_locked + strict readback)!
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &router,
        &repo,
    );
    assert_eq!(app.input_mode, InputMode::Normal);
    let report = app
        .last_decision_action
        .as_ref()
        .expect("TUI decision action report");
    assert!(report.admitted, "TUI live locked approve+resume must admit");
    assert_eq!(report.action_taken, "decision_recorded_and_resume_admitted");
    assert!(!report.grants_decapod_authority);
    assert!(!report.forges_verified_state);
    assert!(report.open_checks_retained);
    assert!(store_path.with_extension("json.lock").exists());

    let persisted = DurableDecisionStore::load_from_path(&store_path).unwrap();
    assert_eq!(persisted.consumed_resumes.len(), 1);
    assert_eq!(
        persisted.decisions["dec-tui-61"].status,
        DurableHumanDecisionStatus::RespondedApproved
    );
}

#[test]
fn unbound_summaries_neither_admit_nor_disclose_or_replace_the_store() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let (repo, head) = init_temp_git_repo(dir, "repo_binding");
    let status = dir.join("status");
    let generation = dir.join("generation");
    fs::write(&status, "in_progress\n").unwrap();
    fs::write(&generation, "1\n").unwrap();
    let bin = write_dynamic_fake_decapod(
        dir,
        "binding",
        "task67",
        &status,
        &generation,
        &dir.join("calls"),
    );
    let seed = dir.join("seed.json");
    let summary = dir.join("summary.json");
    seed_decision_store(
        &seed,
        "d67",
        "repo:fixture",
        "task67",
        "intent:67",
        &head,
        "2099-01-01T00:00:00Z",
        None,
    );
    write_valid_handoff_summary(
        &summary,
        "repo:fixture",
        &head,
        "intent:67",
        1,
        &["foreign-obligation"],
    );
    let packet: Value = serde_json::from_slice(&fs::read(&summary).unwrap()).unwrap();
    let invoke = |store: &Path, op: &str, flags: &[&str]| {
        Command::new(amnion_bin())
            .arg("--repo")
            .arg(&repo)
            .arg("--decapod-bin")
            .arg(&bin)
            .arg("--decisions-file")
            .arg(store)
            .args([
                "--json",
                "decisions",
                op,
                "--decision-id",
                "d67",
                "--handoff-file",
            ])
            .arg(&summary)
            .args([
                "--open-check",
                "local-check",
                "--now",
                "2026-12-29T06:00:00Z",
            ])
            .args(flags)
            .output()
            .unwrap()
    };
    let original = fs::read(&seed).unwrap();
    let actor = ["--actor", "human:alice"];
    assert!(invoke(&seed, "respond", &actor).status.success());
    let approved = fs::read(&seed).unwrap();
    for (field, value) in [
        ("to_principal", "human:alice"),
        ("to_principal", "agent-1"),
        ("intent_anchor", "intent:unknown"),
        ("intent_anchor", "foreign-intent"),
    ] {
        let mut foreign = packet.clone();
        foreign[field] = value.into();
        foreign["handoff_id"] = "foreign-packet".into();
        foreign["open_assumptions"] = serde_json::json!(["foreign-assumption"]);
        let encoded = foreign.to_string();
        HandoffEnvelopeV2::parse_and_validate(&encoded).expect("display still permitted");
        fs::write(&summary, encoded).unwrap();
        for (op, flags, content) in [
            ("resume", &["--check-only"][..], &approved),
            ("resume", &[][..], &approved),
            ("respond", &actor[..], &original),
            (
                "respond",
                &["--actor", "human:alice", "--admit-resume"][..],
                &original,
            ),
        ] {
            let store = dir.join(format!("{field}-{value}-{op}-{}.json", flags.len()));
            let compact = serde_json::from_slice::<Value>(content)
                .unwrap()
                .to_string();
            fs::write(&store, &compact).unwrap();
            let out = invoke(&store, op, flags);
            assert!(!out.status.success());
            let raw = String::from_utf8(out.stdout).unwrap();
            let report: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(
                report["failure_kind"]["kind"],
                "handoff_provenance_mismatch"
            );
            assert_eq!(report["failure_kind"]["field"], field);
            assert_eq!(report["action_taken"], "none");
            assert_eq!(report["admitted"], false);
            assert_eq!(report["open_checks"], serde_json::json!(["local-check"]));
            assert!(!raw.contains("foreign-"));
            assert_eq!(fs::read_to_string(&store).unwrap(), compact);
            if flags.contains(&"--check-only") {
                assert!(!store.with_extension("json.lock").exists());
            }
        }
    }
}
