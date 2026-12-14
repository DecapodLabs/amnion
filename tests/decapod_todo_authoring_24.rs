use amnion::actions::{ActionReceipt, ActionRouter, PincherActionRouter, ReceiptState};
use amnion::app::{App, InputMode};
use amnion::decapod_todo::{
    DecapodBackendPosture, DecapodTodoDraft, DecapodTodoError, author_decapod_todo,
    detect_repo_backend, list_decapod_todos,
};
use amnion::events::RequestMode;
use amnion::ui;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write script");
    let mut perms = fs::metadata(&path).expect("metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod");
    path
}

fn write_config_toml(repo: &Path, backend: &str) {
    let decapod_dir = repo.join(".decapod");
    fs::create_dir_all(&decapod_dir).expect("mkdir .decapod");
    fs::write(
        decapod_dir.join("config.toml"),
        format!("schema_version = \"1.0.0\"\n\n[repo]\nbackend = \"{backend}\"\n"),
    )
    .expect("write config.toml");
}

#[test]
fn local_backend_author_and_list_roundtrip_with_leading_dash_and_metachars() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    write_config_toml(&repo, "local");
    assert_eq!(detect_repo_backend(&repo), DecapodBackendPosture::Local);

    let log_file = dir.path().join("invocations.log");
    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod",
        &format!(
            r#"#!/bin/sh
set -eu
printf 'PWD=%s\nAUTORUN=%s\nARGS=%s\n---\n' "$(pwd -P)" "${{DECAPOD_CLAIM_AUTORUN:-unset}}" "$*" >> "{log}"
sub="$1"
action="$2"
shift 2
if [ "$sub" = "todo" ] && [ "$action" = "add" ]; then
  # Parse options strictly up to --
  seen_sep=0
  while [ $# -gt 0 ]; do
    if [ "$1" = "--" ]; then
      seen_sep=1
      shift
      break
    fi
    shift
  done
  if [ "$seen_sep" -ne 1 ]; then
    echo '{{"status":"error","message":"missing -- separator"}}' >&2
    exit 2
  fi
  title="$1"
  printf '%s' "$title" > "{title_file}"
  echo '{{"cmd":"todo.add","id":"feat_01m9testlocal01","status":"ok","root":".decapod/data"}}'
  exit 0
fi
if [ "$sub" = "todo" ] && [ "$action" = "list" ]; then
  echo '{{"cmd":"todo.list","status":"ok","root":".decapod/data","items":[{{"id":"feat_01m9testlocal01","title":"-fix --flag $(echo nope) ; |","status":"open","priority":"high","description":"Safe literal title","tags":"cli,todo","scope":"src/","ref":"issue#24","owner":""}}]}}'
  exit 0
fi
exit 1
"#,
            log = log_file.display(),
            title_file = dir.path().join("captured_title.txt").display(),
        ),
    );

    let tricky_title = "-fix --flag $(echo nope) ; |";
    let draft = DecapodTodoDraft::new(tricky_title)
        .with_description("Safe literal title")
        .with_priority("high")
        .with_tags("cli,todo")
        .with_scope("src/")
        .with_ref("issue#24");

    let authored = author_decapod_todo(&repo, &draft, Some(&fake_decapod)).expect("author todo");
    assert_eq!(authored.id, "feat_01m9testlocal01");
    assert_eq!(authored.title, tricky_title);
    assert_eq!(authored.backend, DecapodBackendPosture::Local);
    assert_eq!(
        authored.handoff_prompt,
        format!("Work on Decapod todo feat_01m9testlocal01: {tricky_title}")
    );
    assert_eq!(authored.short_command, "do feat_01m9testlocal01");

    // Title must arrive verbatim with zero shell interpretation.
    let captured = fs::read_to_string(dir.path().join("captured_title.txt")).expect("read title");
    assert_eq!(captured, tricky_title);

    // Verify current_dir(repo_root) and DECAPOD_CLAIM_AUTORUN=0.
    let log = fs::read_to_string(&log_file).expect("read log");
    let canonical_repo = fs::canonicalize(&repo).expect("canonical repo");
    assert!(log.contains(&format!("PWD={}", canonical_repo.display())));
    assert!(log.contains("AUTORUN=0"));
    assert!(log.contains("--format json --headless"));

    // Verify readback via list_decapod_todos.
    let list = list_decapod_todos(&repo, Some(&fake_decapod)).expect("list todos");
    assert_eq!(list.backend, DecapodBackendPosture::Local);
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].id, "feat_01m9testlocal01");
    assert_eq!(list.items[0].title, tricky_title);
    assert_eq!(list.items[0].priority, "high");
    assert_eq!(list.items[0].reference, "issue#24");

    // Amnion must never create a shadow database or touch .decapod/data directly.
    assert!(!repo.join(".decapod/data/decapod.db").exists());
}

#[test]
fn remote_backend_fails_closed_preserving_operation_id_without_local_fallback() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path().join("remote-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    write_config_toml(&repo, "remote");
    assert_eq!(
        detect_repo_backend(&repo),
        DecapodBackendPosture::Remote {
            backend: "remote".to_string()
        }
    );

    let call_count = dir.path().join("calls.txt");
    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod-remote",
        &format!(
            r#"#!/bin/sh
set -eu
echo "call" >> "{calls}"
echo '{{"status":"error","code":"REMOTE_UNREACHABLE","message":"remote backend connection timed out","operation_id":"op_01m9resume99"}}' >&2
exit 1
"#,
            calls = call_count.display(),
        ),
    );

    let draft = DecapodTodoDraft::new("Sync remote task").with_priority("medium");
    let err = author_decapod_todo(&repo, &draft, Some(&fake_decapod))
        .expect_err("remote failure must fail closed");

    match &err {
        DecapodTodoError::RemoteBackendFailed {
            backend,
            message,
            operation_id,
            exit_code,
        } => {
            assert_eq!(backend, "remote");
            assert!(message.contains("REMOTE_UNREACHABLE"));
            assert_eq!(operation_id.as_deref(), Some("op_01m9resume99"));
            assert_eq!(*exit_code, Some(1));
        }
        other => panic!("expected RemoteBackendFailed, got {other:?}"),
    }
    assert!(err.to_string().contains("no local SQLite fallback"));
    assert!(err.to_string().contains("--operation-id op_01m9resume99"));

    // Exactly one invocation — no retry fallback to local SQLite.
    let calls = fs::read_to_string(&call_count).expect("calls");
    assert_eq!(calls.lines().count(), 1);
    assert!(!repo.join(".decapod/data/decapod.db").exists());

    // List must also fail closed on remote error.
    let list_err =
        list_decapod_todos(&repo, Some(&fake_decapod)).expect_err("remote list must fail closed");
    assert!(matches!(
        list_err,
        DecapodTodoError::RemoteBackendFailed { .. }
    ));
}

#[test]
fn cli_todo_add_and_list_work_without_llm_provider_keys() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path().join("cli-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    write_config_toml(&repo, "local");

    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod-cli",
        r#"#!/bin/sh
set -eu
if [ "$1" = "todo" ] && [ "$2" = "add" ]; then
  echo '{"cmd":"todo.add","id":"code_01m9cli00001","status":"ok","root":".decapod/data"}'
  exit 0
fi
if [ "$1" = "todo" ] && [ "$2" = "list" ]; then
  echo '{"cmd":"todo.list","status":"ok","root":".decapod/data","items":[{"id":"code_01m9cli00001","title":"-cli-safe-title","status":"open","priority":"critical","description":"","tags":"","scope":"root","ref":"","owner":""}]}'
  exit 0
fi
exit 1
"#,
    );

    let amnion_bin = env!("CARGO_BIN_EXE_amnion");

    // Add via CLI in JSON mode with all LLM env vars removed.
    let add_out = Command::new(amnion_bin)
        .env_remove("OPENAI_API_KEY")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .args([
            "--repo",
            &repo.to_string_lossy(),
            "--decapod-bin",
            &fake_decapod.to_string_lossy(),
            "--json",
            "todo",
            "add",
            "--priority",
            "critical",
            "--description",
            "Author without LLM key",
            "--",
            "-cli-safe-title",
        ])
        .output()
        .expect("run amnion todo add");
    assert!(
        add_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    let add_json: Value = serde_json::from_slice(&add_out.stdout).expect("json output");
    assert_eq!(add_json["schema_version"], "amnion.decapod_todo.v1");
    assert_eq!(add_json["id"], "code_01m9cli00001");
    assert_eq!(
        add_json["handoff_prompt"],
        "Work on Decapod todo code_01m9cli00001: -cli-safe-title"
    );
    assert_eq!(add_json["short_command"], "do code_01m9cli00001");

    // List via CLI in JSON mode.
    let list_out = Command::new(amnion_bin)
        .env_remove("OPENAI_API_KEY")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .args([
            "todo",
            "list",
            "--repo",
            &repo.to_string_lossy(),
            "--decapod-bin",
            &fake_decapod.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run amnion todo list");
    assert!(
        list_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("list json");
    assert_eq!(list_json["schema_version"], "amnion.decapod_todo_list.v1");
    assert_eq!(list_json["count"], 1);
    assert_eq!(list_json["items"][0]["id"], "code_01m9cli00001");
}

#[derive(Default)]
struct RecordingRouter {
    dispatched: Arc<Mutex<Vec<(String, String)>>>,
}

impl ActionRouter for RecordingRouter {
    fn submit_intent(&self, _repo: &Path, prompt: &str) -> ActionReceipt {
        ActionReceipt::requested("submit_intent", None, None, prompt)
    }

    fn submit_intent_for_todo(&self, _repo: &Path, prompt: &str, todo_id: &str) -> ActionReceipt {
        self.dispatched
            .lock()
            .expect("lock")
            .push((todo_id.to_string(), prompt.to_string()));
        let mut receipt = ActionReceipt::requested(
            "submit_intent_for_todo",
            Some("run-todo-1".to_string()),
            None,
            format!("dispatched {todo_id}"),
        );
        receipt.state = ReceiptState::Acknowledged;
        receipt.work_unit_id = Some(todo_id.to_string());
        receipt
    }

    fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
        ActionReceipt::requested("send_message", Some(run_id.to_string()), None, "sent")
    }

    fn cancel_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
        ActionReceipt::requested("cancel_run", Some(run_id.to_string()), None, "cancel")
    }

    fn resume_run(&self, _repo: &Path, run_id: &str, _message: Option<&str>) -> ActionReceipt {
        ActionReceipt::requested("resume_run", Some(run_id.to_string()), None, "resume")
    }
}

#[test]
fn tui_author_todo_modal_and_optional_pincher_handoff() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path().join("tui-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    write_config_toml(&repo, "local");

    let fake_decapod = write_executable(
        dir.path(),
        "fake-decapod-tui",
        r#"#!/bin/sh
set -eu
echo '{"cmd":"todo.add","id":"feat_01m9tui00001","status":"ok","root":".decapod/data"}'
"#,
    );

    let router = RecordingRouter::default();
    let mut app = App::new(Vec::new());
    app.set_decapod_config(DecapodBackendPosture::Local, Some(fake_decapod));
    assert_eq!(app.request_mode, RequestMode::ReadOnly);

    // Pressing 't' opens AuthorTodo even in ReadOnly mode (no LLM required).
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
        &router,
        &repo,
    );
    assert!(matches!(app.input_mode, InputMode::AuthorTodo { .. }));

    // Type title, Tab to description, type description, Tab to priority, cycle priority, render modal.
    for ch in "Harden parser".chars() {
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
            &router,
            &repo,
        );
    }
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
        &router,
        &repo,
    );
    for ch in "Add negative tests".chars() {
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE),
            &router,
            &repo,
        );
    }
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
        &router,
        &repo,
    );
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Left, KeyModifiers::NONE),
        &router,
        &repo,
    );

    // Render AuthorTodo modal cleanly in monochrome narrow terminal.
    app.set_monochrome(true);
    let backend = TestBackend::new(80, 20);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| ui::draw(frame, &app)).expect("draw");

    // Submit with Enter.
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        &router,
        &repo,
    );
    assert_eq!(app.input_mode, InputMode::Normal);
    let authored = app
        .last_authored_todo
        .as_ref()
        .expect("authored todo saved");
    assert_eq!(authored.id, "feat_01m9tui00001");
    assert_eq!(
        authored.handoff_prompt,
        "Work on Decapod todo feat_01m9tui00001: Harden parser"
    );

    // Render empty projection view showing copyable handoff prompt.
    terminal.draw(|frame| ui::draw(frame, &app)).expect("draw");

    // 'T' in ReadOnly mode must reject Pincher dispatch locally.
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('T'), KeyModifiers::SHIFT),
        &router,
        &repo,
    );
    assert!(router.dispatched.lock().expect("lock").is_empty());

    // Switch to GovernedChange ('m') and press 'T' to hand off to Pincher with todo_id.
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
        &router,
        &repo,
    );
    app.handle_key_with_router(
        KeyEvent::new(KeyCode::Char('T'), KeyModifiers::SHIFT),
        &router,
        &repo,
    );
    let dispatched = router.dispatched.lock().expect("lock");
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].0, "feat_01m9tui00001");
    assert_eq!(
        dispatched[0].1,
        "Work on Decapod todo feat_01m9tui00001: Harden parser"
    );
}

#[test]
fn pincher_action_router_forwards_todo_id_and_rejects_malformed_ids() {
    let dir = tempdir().expect("tempdir");
    let args_log = dir.path().join("pincher_args.txt");
    let fake_pincher = write_executable(
        dir.path(),
        "fake-pincher",
        &format!(
            r#"#!/bin/sh
set -eu
printf '%s\n' "$*" > "{log}"
echo '{{"run_id":"run-bound-1","intent_id":"intent-1","message":"bound"}}'
"#,
            log = args_log.display(),
        ),
    );

    let router = PincherActionRouter::new(Some(fake_pincher), None, None);

    // Malformed flag-like todo_id rejected locally before spawning pincher.
    let bad = router.submit_intent_for_todo(dir.path(), "Work on task", "--inject");
    assert_eq!(bad.state, ReceiptState::Rejected);
    assert!(!args_log.exists());

    // Valid todo_id forwarded via --todo-id.
    let ok = router.submit_intent_for_todo(
        dir.path(),
        "Work on Decapod todo feat_01m9abc: test",
        "feat_01m9abc",
    );
    assert_eq!(ok.state, ReceiptState::Acknowledged);
    assert_eq!(ok.work_unit_id.as_deref(), Some("feat_01m9abc"));
    let logged = fs::read_to_string(&args_log).expect("read log");
    assert!(logged.contains("--todo-id feat_01m9abc"));
}
