use amnion::unattended_intake::{
    BlockageClassification, DecisionContinuation, DecisionResumeRejection, DecisionSubject,
    DurableDecisionStore, DurableHumanDecision, HumanDecisionResponse, HumanDecisionResponseKind,
    ResumeVerificationRequest, readback_decapod_task_binding_strict,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::tempdir;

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

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write executable");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&path).expect("stat").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod");
    }
    path
}

#[test]
fn durable_decision_store_locked_atomic_persistence_and_strict_git_status_readback_49() {
    let dir = tempdir().expect("tempdir");
    let store_path = dir.path().join("decisions_locked.json");

    // 1. Seed a real git repository using explicit git binary lookup (sealed-PATH safe).
    let git_repo = dir.path().join("git_repo");
    fs::create_dir_all(&git_repo).expect("mkdir git_repo");
    let git_bin = locate_git_bin();
    let run_git = |args: &[&str]| {
        let out = Command::new(git_bin)
            .arg("-C")
            .arg(&git_repo)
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
    run_git(&["config", "user.email", "test@example.invalid"]);
    run_git(&["config", "user.name", "Test"]);
    fs::write(git_repo.join("README.md"), "r0\n").expect("write readme");
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "init"]);
    let actual_head = run_git(&["rev-parse", "HEAD"]);

    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod-status-49",
        r#"#!/bin/sh
set -eu
if [ "$1" = "todo" ] && [ "$2" = "list" ]; then
  printf '%s\n' '{"cmd":"todo.list","status":"ok","root":".decapod/data","items":[{"id":"code_active_49","title":"Active task","status":"in_progress","priority":"high","description":"Active","tags":"","scope":"src/","ref":"","owner":"agent-1"},{"id":"code_done_49","title":"Done task","status":"done","priority":"high","description":"Done","tags":"","scope":"src/","ref":"","owner":"agent-1"}]}'
  exit 0
fi
exit 1
"#,
    );

    // 1a. Active task at exact live HEAD verifies and binds observed HEAD.
    let ok_rb = readback_decapod_task_binding_strict(
        &git_repo,
        "repo:DecapodLabs/amnion",
        "code_active_49",
        &actual_head,
        "dec-lock-49",
        Some("grant-49"),
        true,
        Some(&fake_decapod),
    );
    assert!(
        ok_rb.online_verified,
        "active task at live HEAD must verify"
    );
    assert_eq!(ok_rb.subject_rev, actual_head);

    for (root, rev) in [
        (dir.path(), actual_head.as_str()),
        (git_repo.as_path(), &actual_head[..7]),
    ] {
        let readback = readback_decapod_task_binding_strict(
            root,
            "repo:DecapodLabs/amnion",
            "code_active_49",
            rev,
            "dec-lock-49",
            Some("grant-49"),
            true,
            Some(&fake_decapod),
        );
        assert!(!readback.online_verified);
        assert!(readback.receipt_ref.is_none());
        assert_ne!(readback.subject_rev, rev);
    }

    // 1b. Terminal (`done`) task MUST fail closed!
    let done_rb = readback_decapod_task_binding_strict(
        &git_repo,
        "repo:DecapodLabs/amnion",
        "code_done_49",
        &actual_head,
        "dec-lock-49",
        Some("grant-49"),
        true,
        Some(&fake_decapod),
    );
    assert!(
        !done_rb.online_verified,
        "terminal done task must fail closed on strict readback"
    );

    // 1c. Inactive grant MUST fail closed!
    let inactive_grant_rb = readback_decapod_task_binding_strict(
        &git_repo,
        "repo:DecapodLabs/amnion",
        "code_active_49",
        &actual_head,
        "dec-lock-49",
        Some("grant-49"),
        false,
        Some(&fake_decapod),
    );
    assert!(
        !inactive_grant_rb.online_verified,
        "inactive grant must fail closed on strict readback"
    );

    // 1d. Stale caller revision MUST fail closed and report observed live HEAD!
    let drift_rb = readback_decapod_task_binding_strict(
        &git_repo,
        "repo:DecapodLabs/amnion",
        "code_active_49",
        "0000000000000000000000000000000000000000",
        "dec-lock-49",
        Some("grant-49"),
        true,
        Some(&fake_decapod),
    );
    assert!(
        !drift_rb.online_verified,
        "drifted subject revision must fail closed"
    );
    assert_eq!(
        drift_rb.subject_rev, actual_head,
        "strict readback must report observed git HEAD rather than echoing caller input"
    );

    // 2. Concurrent multi-thread `DurableDecisionStore::update_locked` resume consumption:
    //    EXACTLY ONE worker is admitted; all 5 concurrent contenders fail closed as replayed!
    let mut seed = DurableDecisionStore::new();
    let mut dec = DurableHumanDecision::new(
        "dec-lock-49",
        1,
        DecisionSubject {
            repo_id: "repo:DecapodLabs/amnion".to_string(),
            task_id: "code_active_49".to_string(),
            intent_id: "intent:lock-49".to_string(),
            subject_rev: actual_head.clone(),
        },
        "src/unattended_intake.rs",
        "human_owner:repo_maintainer",
        ["human:alice"],
        "2026-12-24T12:00:00Z",
        "2099-12-31T23:59:59Z",
        "Confirm single-use resume fencing",
        "Only one concurrent worker may resume",
        DecisionContinuation {
            admissible_action: "resume_task_on_worktree".to_string(),
            allowed_scope: vec!["src/unattended_intake.rs".to_string()],
            next_step_summary: "Run decapod validate".to_string(),
        },
    );
    dec.required_grant_id = Some("grant-49".to_string());
    seed.record_genuine_decision(
        &BlockageClassification::genuine_human("Concurrent resume lock test"),
        dec,
        "2026-12-24T12:00:00Z",
    )
    .expect("record decision");
    seed.submit_response(
        HumanDecisionResponse {
            response_id: "resp-lock-1".to_string(),
            decision_id: "dec-lock-49".to_string(),
            decision_revision: 1,
            repo_id: "repo:DecapodLabs/amnion".to_string(),
            task_id: "code_active_49".to_string(),
            subject_rev: actual_head.clone(),
            actor: "human:alice".to_string(),
            grant_id: Some("grant-49".to_string()),
            kind: HumanDecisionResponseKind::Approve,
            rationale: "Single-use resume grant".to_string(),
            responded_at: "2026-12-24T12:05:00Z".to_string(),
            canonical_readback_verified: ok_rb.online_verified,
            canonical_receipt_ref: ok_rb.receipt_ref.clone(),
        },
        "2026-12-24T12:05:00Z",
    )
    .expect("submit response");
    seed.save_to_path(&store_path).expect("atomic locked save");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&store_path)
            .expect("stat store")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "decision store must be written with 0600 mode");
    }

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
    let mut handles = Vec::new();
    for _ in 0..6 {
        let p = store_path.clone();
        let head = actual_head.clone();
        let rb = ok_rb.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            DurableDecisionStore::update_locked(&p, |store| {
                store.admit_and_consume_resume(&ResumeVerificationRequest {
                    agent_repo_id: "repo:DecapodLabs/amnion",
                    agent_task_id: "code_active_49",
                    decision_id: "dec-lock-49",
                    agent_subject_rev: &head,
                    readback: &rb,
                    now: "2026-12-24T12:10:00Z",
                })
            })
            .expect("update_locked must succeed without torn writes")
        }));
    }
    let verdicts: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("join thread"))
        .collect();
    let admitted_count = verdicts.iter().filter(|v| v.admissible).count();
    let replayed_count = verdicts
        .iter()
        .filter(|v| {
            matches!(
                v.rejection,
                Some(DecisionResumeRejection::DuplicateOrReplayedResponse { .. })
            )
        })
        .count();
    assert_eq!(
        admitted_count, 1,
        "exactly one concurrent resume attempt may succeed under exclusive OS lock"
    );
    assert_eq!(
        replayed_count, 5,
        "all 5 remaining concurrent resume contenders must fail closed as DuplicateOrReplayedResponse"
    );
    let final_store = DurableDecisionStore::load_from_path(&store_path).expect("reload intact");
    assert!(final_store.consumed_resumes.contains("resp-lock-1"));
}

#[test]
fn reading_a_decision_snapshot_never_creates_files_or_directories() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("absent/decisions.json");
    assert!(DurableDecisionStore::load_from_path(&missing).is_err());
    assert!(!missing.parent().unwrap().exists());

    let path = dir.path().join("decisions.json");
    let json = DurableDecisionStore::new().to_json_snapshot().unwrap();
    fs::write(&path, &json).unwrap();
    DurableDecisionStore::load_from_path(&path).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), json);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}
