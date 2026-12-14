use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

pub const MAX_TODO_TITLE_LEN: usize = 256;
pub const MAX_TODO_DESCRIPTION_LEN: usize = 16_384;
pub const MAX_TODO_META_LEN: usize = 512;
pub const MAX_OPERATION_ID_LEN: usize = 128;

pub const ALLOWED_TODO_PRIORITIES: [&str; 4] = ["critical", "high", "medium", "low"];

/// Repository Decapod backend posture detected from `.decapod/config.toml`.
///
/// Amnion never opens or mutates Decapod storage directly; it inspects
/// `[repo].backend` strictly to surface the elected backend posture and enforce
/// fail-closed diagnostics when a remote backend fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecapodBackendPosture {
    Local,
    Remote { backend: String },
    Uninitialized,
}

impl DecapodBackendPosture {
    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }

    pub fn backend_name(&self) -> &str {
        match self {
            Self::Local => "local",
            Self::Remote { backend } => backend.as_str(),
            Self::Uninitialized => "uninitialized",
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Local => "local (SQLite)".to_string(),
            Self::Remote { backend } => format!("remote ({backend}, fail-closed)"),
            Self::Uninitialized => "uninitialized (.decapod/config.toml missing)".to_string(),
        }
    }

    pub fn text_badge(&self) -> String {
        match self {
            Self::Local => "[BACKEND:LOCAL]".to_string(),
            Self::Remote { backend } => format!("[BACKEND:REMOTE:{}]", backend.to_uppercase()),
            Self::Uninitialized => "[BACKEND:UNINIT]".to_string(),
        }
    }
}

/// Detects the repository's elected Decapod backend from `.decapod/config.toml`.
///
/// Reads `[repo].backend` strictly read-only. Returns `Local` when `[repo].backend`
/// is `"local"` or omitted in an initialized `.decapod/config.toml`, `Remote` for
/// any non-local configured backend, and `Uninitialized` when `.decapod/config.toml`
/// is absent.
pub fn detect_repo_backend(repo_root: &Path) -> DecapodBackendPosture {
    let config_path = repo_root.join(".decapod/config.toml");
    let Ok(raw) = fs::read_to_string(&config_path) else {
        return DecapodBackendPosture::Uninitialized;
    };
    parse_repo_backend_from_toml(&raw)
}

pub fn parse_repo_backend_from_toml(raw: &str) -> DecapodBackendPosture {
    let mut in_repo_section = false;
    for line in raw.lines() {
        let stripped = strip_toml_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            let section = stripped[1..stripped.len() - 1].trim();
            in_repo_section = section == "repo";
            continue;
        }
        if !in_repo_section {
            continue;
        }
        if let Some((key, val)) = stripped.split_once('=')
            && key.trim() == "backend"
        {
            let value = unquote_toml_string(val.trim());
            let normalized = value.trim();
            if normalized.is_empty() || normalized.eq_ignore_ascii_case("local") {
                return DecapodBackendPosture::Local;
            }
            return DecapodBackendPosture::Remote {
                backend: normalized.to_string(),
            };
        }
    }
    DecapodBackendPosture::Local
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_toml_string(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        raw[1..raw.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

/// Structured draft for authoring a Decapod todo directly from Amnion.
///
/// Requires no LLM provider or API key; persisted solely through `decapod todo add`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapodTodoDraft {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "ref")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

impl DecapodTodoDraft {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            ..Self::default()
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn with_priority(mut self, priority: impl Into<String>) -> Self {
        self.priority = Some(priority.into());
        self
    }

    pub fn with_tags(mut self, tags: impl Into<String>) -> Self {
        self.tags = Some(tags.into());
        self
    }

    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    pub fn with_ref(mut self, reference: impl Into<String>) -> Self {
        self.reference = Some(reference.into());
        self
    }

    pub fn with_operation_id(mut self, operation_id: impl Into<String>) -> Self {
        self.operation_id = Some(operation_id.into());
        self
    }

    pub fn validate(&self) -> Result<ValidatedTodoDraft, DecapodTodoError> {
        let title = self.title.trim();
        if title.is_empty() {
            return Err(DecapodTodoError::Validation(
                "Todo title cannot be empty".to_string(),
            ));
        }
        if title.chars().count() > MAX_TODO_TITLE_LEN {
            return Err(DecapodTodoError::Validation(format!(
                "Todo title exceeds maximum length of {MAX_TODO_TITLE_LEN} characters"
            )));
        }
        if title.chars().any(|ch| ch.is_control()) {
            return Err(DecapodTodoError::Validation(
                "Todo title cannot contain control characters or newlines".to_string(),
            ));
        }

        let description = match self.description.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.chars().count() > MAX_TODO_DESCRIPTION_LEN {
                    return Err(DecapodTodoError::Validation(format!(
                        "Todo description exceeds maximum length of {MAX_TODO_DESCRIPTION_LEN} characters"
                    )));
                } else if trimmed
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
                {
                    return Err(DecapodTodoError::Validation(
                        "Todo description contains invalid control characters".to_string(),
                    ));
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => None,
        };

        let priority = match self.priority.as_deref() {
            Some(raw) => {
                let normalized = raw.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    None
                } else if ALLOWED_TODO_PRIORITIES.contains(&normalized.as_str()) {
                    Some(normalized)
                } else {
                    return Err(DecapodTodoError::Validation(format!(
                        "Invalid todo priority '{raw}'; allowed values: {}",
                        ALLOWED_TODO_PRIORITIES.join(", ")
                    )));
                }
            }
            None => None,
        };

        let tags = validate_optional_meta("tags", self.tags.as_deref())?;
        let scope = validate_optional_meta("scope", self.scope.as_deref())?;
        let reference = validate_optional_meta("ref", self.reference.as_deref())?;
        let operation_id = validate_optional_operation_id(self.operation_id.as_deref())?;

        Ok(ValidatedTodoDraft {
            title: title.to_string(),
            description,
            priority,
            tags,
            scope,
            reference,
            operation_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTodoDraft {
    pub title: String,
    pub description: Option<String>,
    pub priority: Option<String>,
    pub tags: Option<String>,
    pub scope: Option<String>,
    pub reference: Option<String>,
    pub operation_id: Option<String>,
}

fn validate_optional_meta(
    field: &str,
    value: Option<&str>,
) -> Result<Option<String>, DecapodTodoError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_TODO_META_LEN {
        return Err(DecapodTodoError::Validation(format!(
            "Todo {field} exceeds maximum length of {MAX_TODO_META_LEN} characters"
        )));
    }
    if trimmed.chars().any(|ch| ch.is_control()) {
        return Err(DecapodTodoError::Validation(format!(
            "Todo {field} cannot contain control characters"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_optional_operation_id(value: Option<&str>) -> Result<Option<String>, DecapodTodoError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_OPERATION_ID_LEN {
        return Err(DecapodTodoError::Validation(format!(
            "operation_id exceeds maximum length of {MAX_OPERATION_ID_LEN} bytes"
        )));
    }
    if trimmed.starts_with('-')
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(DecapodTodoError::Validation(
            "operation_id must be a single non-flag token without whitespace or control characters"
                .to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Concise copyable agent handoff prompt for any Decapod-aware coding agent.
pub fn agent_handoff_prompt(todo_id: &str, title: &str) -> String {
    format!("Work on Decapod todo {todo_id}: {title}")
}

/// Short copyable agent prompt (`"do <todo-id>"`).
pub fn short_handoff_prompt(todo_id: &str) -> String {
    format!("do {todo_id}")
}

/// Result of authoring a structured Decapod todo via `decapod todo add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoredDecapodTodo {
    pub id: String,
    pub title: String,
    pub backend: DecapodBackendPosture,
    pub handoff_prompt: String,
    pub short_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    pub raw: Value,
}

/// Structured todo entry returned by `decapod todo list --format json --headless`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapodTodoRecord {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub priority: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default, rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Result of listing Decapod todos via `decapod todo list --format json --headless`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapodTodoList {
    pub backend: DecapodBackendPosture,
    pub items: Vec<DecapodTodoRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecapodTodoError {
    #[error("{0}")]
    Validation(String),
    #[error("Decapod CLI unavailable ({binary}): {message}")]
    Unavailable { binary: String, message: String },
    #[error("{}", format_remote_backend_error(backend, message, operation_id.as_deref()))]
    RemoteBackendFailed {
        backend: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    #[error("Decapod todo command failed on {}: {message}", backend.label())]
    CommandFailed {
        backend: DecapodBackendPosture,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    #[error("Invalid Decapod JSON output: {0}")]
    InvalidOutput(String),
}

impl DecapodTodoError {
    pub fn operation_id(&self) -> Option<&str> {
        match self {
            Self::RemoteBackendFailed { operation_id, .. }
            | Self::CommandFailed { operation_id, .. } => operation_id.as_deref(),
            Self::Validation(_) | Self::Unavailable { .. } | Self::InvalidOutput(_) => None,
        }
    }
}

fn format_remote_backend_error(backend: &str, message: &str, operation_id: Option<&str>) -> String {
    match operation_id {
        Some(op) => format!(
            "Remote Decapod backend '{backend}' failed (fail-closed; no local SQLite fallback): {message} [resume with --operation-id {op}]"
        ),
        None => format!(
            "Remote Decapod backend '{backend}' failed (fail-closed; no local SQLite fallback): {message}"
        ),
    }
}

fn resolve_decapod_bin(decapod_bin: Option<&Path>) -> PathBuf {
    decapod_bin
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("DECAPOD_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("decapod"))
}

/// Constructs safe argv for `decapod todo add --format json --headless ... -- <TITLE>`.
///
/// Always places `--` before `<TITLE>` so titles beginning with `-` or containing
/// shell metacharacters are passed verbatim as a positional title argument.
pub fn build_todo_add_args(draft: &DecapodTodoDraft) -> Result<Vec<String>, DecapodTodoError> {
    let valid = draft.validate()?;
    let mut args = vec![
        "todo".to_string(),
        "add".to_string(),
        "--format".to_string(),
        "json".to_string(),
        "--headless".to_string(),
    ];
    if let Some(desc) = valid.description {
        args.push("--description".to_string());
        args.push(desc);
    }
    if let Some(priority) = valid.priority {
        args.push("--priority".to_string());
        args.push(priority);
    }
    if let Some(tags) = valid.tags {
        args.push("--tags".to_string());
        args.push(tags);
    }
    if let Some(scope) = valid.scope {
        args.push("--scope".to_string());
        args.push(scope);
    }
    if let Some(reference) = valid.reference {
        args.push("--ref".to_string());
        args.push(reference);
    }
    if let Some(operation_id) = valid.operation_id {
        args.push("--operation-id".to_string());
        args.push(operation_id);
    }
    args.push("--".to_string());
    args.push(valid.title);
    Ok(args)
}

/// Constructs safe argv for `decapod todo list --format json --headless`.
pub fn build_todo_list_args(status: Option<&str>) -> Result<Vec<String>, DecapodTodoError> {
    let mut args = vec![
        "todo".to_string(),
        "list".to_string(),
        "--format".to_string(),
        "json".to_string(),
        "--headless".to_string(),
    ];
    if let Some(raw) = status {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if trimmed.starts_with('-')
                || trimmed
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(DecapodTodoError::Validation(format!(
                    "Invalid status filter '{raw}'"
                )));
            }
            args.push("--status".to_string());
            args.push(trimmed.to_string());
        }
    }
    Ok(args)
}

/// Authors a structured Decapod todo in `repo_root` by delegating strictly to
/// `decapod todo add --format json --headless ... -- <TITLE>`.
///
/// Runs with `current_dir(repo_root)` and `DECAPOD_CLAIM_AUTORUN=0`.
/// Never requires an LLM provider and never falls back silently to local SQLite
/// when a remote backend is configured and fails.
pub fn author_decapod_todo(
    repo_root: &Path,
    draft: &DecapodTodoDraft,
    decapod_bin: Option<&Path>,
) -> Result<AuthoredDecapodTodo, DecapodTodoError> {
    let valid = draft.validate()?;
    let args = build_todo_add_args(draft)?;
    let backend = detect_repo_backend(repo_root);
    let bin = resolve_decapod_bin(decapod_bin);

    let output = Command::new(&bin)
        .current_dir(repo_root)
        .env("DECAPOD_CLAIM_AUTORUN", "0")
        .args(&args)
        .output()
        .map_err(|err| DecapodTodoError::Unavailable {
            binary: bin.display().to_string(),
            message: err.to_string(),
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let parsed_stdout = parse_json_value(&stdout);
    let parsed_stderr = parse_json_value(&stderr);

    let json_reports_error = parsed_stdout.as_ref().is_some_and(value_indicates_error);
    if !output.status.success() || json_reports_error {
        let operation_id = extract_operation_id(
            parsed_stdout.as_ref(),
            parsed_stderr.as_ref(),
            &format!("{stdout}\n{stderr}"),
        )
        .or(valid.operation_id);
        let message = extract_error_message(
            parsed_stdout.as_ref(),
            parsed_stderr.as_ref(),
            &stdout,
            &stderr,
            output.status.code(),
        );
        return Err(classify_command_failure(
            backend,
            message,
            operation_id,
            output.status.code(),
        ));
    }

    let raw = parsed_stdout.ok_or_else(|| {
        DecapodTodoError::InvalidOutput(if stdout.is_empty() {
            "decapod todo add produced empty stdout".to_string()
        } else {
            format!("expected JSON object from decapod todo add, got: {stdout}")
        })
    })?;

    let id = raw
        .get("id")
        .or_else(|| raw.pointer("/item/id"))
        .or_else(|| raw.pointer("/result/id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DecapodTodoError::InvalidOutput(
                "decapod todo add response did not include a non-empty task id".to_string(),
            )
        })?
        .to_string();

    let returned_title = raw
        .get("title")
        .or_else(|| raw.pointer("/item/title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or(valid.title);

    let operation_id =
        extract_operation_id(Some(&raw), parsed_stderr.as_ref(), &stderr).or(valid.operation_id);
    let root = raw.get("root").and_then(Value::as_str).map(str::to_owned);
    let handoff_prompt = agent_handoff_prompt(&id, &returned_title);
    let short_command = short_handoff_prompt(&id);

    Ok(AuthoredDecapodTodo {
        id,
        title: returned_title,
        backend,
        handoff_prompt,
        short_command,
        operation_id,
        root,
        raw,
    })
}

/// Lists Decapod todos in `repo_root` by delegating strictly to
/// `decapod todo list --format json --headless`.
pub fn list_decapod_todos(
    repo_root: &Path,
    decapod_bin: Option<&Path>,
) -> Result<DecapodTodoList, DecapodTodoError> {
    list_decapod_todos_with_status(repo_root, None, decapod_bin)
}

/// Lists Decapod todos in `repo_root` with an optional `--status` filter.
pub fn list_decapod_todos_with_status(
    repo_root: &Path,
    status: Option<&str>,
    decapod_bin: Option<&Path>,
) -> Result<DecapodTodoList, DecapodTodoError> {
    let args = build_todo_list_args(status)?;
    let backend = detect_repo_backend(repo_root);
    let bin = resolve_decapod_bin(decapod_bin);

    let output = Command::new(&bin)
        .current_dir(repo_root)
        .env("DECAPOD_CLAIM_AUTORUN", "0")
        .args(&args)
        .output()
        .map_err(|err| DecapodTodoError::Unavailable {
            binary: bin.display().to_string(),
            message: err.to_string(),
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let parsed_stdout = parse_json_value(&stdout);
    let parsed_stderr = parse_json_value(&stderr);

    let json_reports_error = parsed_stdout.as_ref().is_some_and(value_indicates_error);
    if !output.status.success() || json_reports_error {
        let operation_id = extract_operation_id(
            parsed_stdout.as_ref(),
            parsed_stderr.as_ref(),
            &format!("{stdout}\n{stderr}"),
        );
        let message = extract_error_message(
            parsed_stdout.as_ref(),
            parsed_stderr.as_ref(),
            &stdout,
            &stderr,
            output.status.code(),
        );
        return Err(classify_command_failure(
            backend,
            message,
            operation_id,
            output.status.code(),
        ));
    }

    let raw = parsed_stdout.ok_or_else(|| {
        DecapodTodoError::InvalidOutput(if stdout.is_empty() {
            "decapod todo list produced empty stdout".to_string()
        } else {
            format!("expected JSON from decapod todo list, got: {stdout}")
        })
    })?;

    let items_val = raw
        .get("items")
        .or_else(|| raw.pointer("/result/items"))
        .or_else(|| raw.is_array().then_some(&raw))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            DecapodTodoError::InvalidOutput(
                "decapod todo list response did not contain an items array".to_string(),
            )
        })?;

    let mut items = Vec::with_capacity(items_val.len());
    for entry in items_val {
        let record: DecapodTodoRecord = serde_json::from_value(entry.clone()).map_err(|err| {
            DecapodTodoError::InvalidOutput(format!("failed to parse todo item: {err}"))
        })?;
        items.push(record);
    }

    let root = raw.get("root").and_then(Value::as_str).map(str::to_owned);
    Ok(DecapodTodoList {
        backend,
        items,
        root,
    })
}

fn classify_command_failure(
    backend: DecapodBackendPosture,
    message: String,
    operation_id: Option<String>,
    exit_code: Option<i32>,
) -> DecapodTodoError {
    match backend {
        DecapodBackendPosture::Remote { backend } => DecapodTodoError::RemoteBackendFailed {
            backend,
            message,
            operation_id,
            exit_code,
        },
        other => DecapodTodoError::CommandFailed {
            backend: other,
            message,
            operation_id,
            exit_code,
        },
    }
}

fn parse_json_value(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return Some(val);
    }
    // Some CLI invocations may emit a diagnostic line before a JSON object.
    if let Some(start) = trimmed.find('{')
        && let Ok(val) = serde_json::from_str::<Value>(&trimmed[start..])
    {
        return Some(val);
    }
    None
}

fn value_indicates_error(val: &Value) -> bool {
    if val.get("success").and_then(Value::as_bool) == Some(false) {
        return true;
    }
    if let Some(status) = val.get("status").and_then(Value::as_str)
        && !status.eq_ignore_ascii_case("ok")
        && !status.eq_ignore_ascii_case("success")
    {
        return true;
    }
    val.get("error").is_some_and(|e| !e.is_null())
        && val.get("id").is_none()
        && val.get("items").is_none()
}

fn extract_error_message(
    parsed_stdout: Option<&Value>,
    parsed_stderr: Option<&Value>,
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> String {
    for candidate in [parsed_stdout, parsed_stderr].into_iter().flatten() {
        if let Some(msg) = candidate
            .pointer("/error/message")
            .or_else(|| candidate.get("message"))
            .or_else(|| candidate.get("error"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(code) = candidate
                .pointer("/error/code")
                .or_else(|| candidate.get("code"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !msg.contains(code)
            {
                return format!("{code}: {msg}");
            }
            return msg.to_string();
        }
    }
    if !stderr.is_empty() {
        stderr.to_string()
    } else if !stdout.is_empty() {
        stdout.to_string()
    } else {
        format!("exited with code {exit_code:?}")
    }
}

fn extract_operation_id(
    parsed_stdout: Option<&Value>,
    parsed_stderr: Option<&Value>,
    raw_text: &str,
) -> Option<String> {
    for candidate in [parsed_stdout, parsed_stderr].into_iter().flatten() {
        for pointer in [
            "/operation_id",
            "/error/operation_id",
            "/result/operation_id",
            "/data/operation_id",
            "/details/operation_id",
        ] {
            if let Some(op) = candidate
                .pointer(pointer)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(op.to_string());
            }
        }
    }
    // Fallback token extraction for plain-text diagnostics mentioning `--operation-id <id>`
    // or `operation_id=<id>`.
    for token_prefix in ["--operation-id ", "operation_id=", "operation_id: "] {
        if let Some(idx) = raw_text.find(token_prefix) {
            let rest = raw_text[idx + token_prefix.len()..].trim_start();
            let op: String = rest
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | ':' | '.'))
                .collect();
            if !op.is_empty() {
                return Some(op);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_and_remote_backend_from_config_toml() {
        assert_eq!(
            parse_repo_backend_from_toml("[repo]\nbackend = \"local\"\n"),
            DecapodBackendPosture::Local
        );
        assert_eq!(
            parse_repo_backend_from_toml("[repo]\nmode = \"local\"\n"),
            DecapodBackendPosture::Local
        );
        assert_eq!(
            parse_repo_backend_from_toml("[repo]\nbackend = \"remote\" # hosted\n"),
            DecapodBackendPosture::Remote {
                backend: "remote".to_string()
            }
        );
        assert_eq!(
            parse_repo_backend_from_toml(
                "[other]\nbackend = \"remote\"\n[repo]\nbackend = 'cloud'\n"
            ),
            DecapodBackendPosture::Remote {
                backend: "cloud".to_string()
            }
        );
    }

    #[test]
    fn build_todo_add_args_always_separates_title_with_double_dash() {
        let draft = DecapodTodoDraft::new("-leading-dash --flag $(whoami)")
            .with_description("Keep literal title")
            .with_priority("HIGH")
            .with_tags("cli,decapod")
            .with_scope("src/")
            .with_ref("issue#24")
            .with_operation_id("op_12345");
        let args = build_todo_add_args(&draft).expect("valid draft");
        assert_eq!(
            args,
            vec![
                "todo",
                "add",
                "--format",
                "json",
                "--headless",
                "--description",
                "Keep literal title",
                "--priority",
                "high",
                "--tags",
                "cli,decapod",
                "--scope",
                "src/",
                "--ref",
                "issue#24",
                "--operation-id",
                "op_12345",
                "--",
                "-leading-dash --flag $(whoami)",
            ]
        );
    }

    #[test]
    fn draft_validation_rejects_empty_title_invalid_priority_and_flag_operation_id() {
        assert!(matches!(
            DecapodTodoDraft::new("   ").validate(),
            Err(DecapodTodoError::Validation(_))
        ));
        assert!(matches!(
            DecapodTodoDraft::new("Valid")
                .with_priority("urgent")
                .validate(),
            Err(DecapodTodoError::Validation(_))
        ));
        assert!(matches!(
            DecapodTodoDraft::new("Valid")
                .with_operation_id("--inject")
                .validate(),
            Err(DecapodTodoError::Validation(_))
        ));
        let long_title = "a".repeat(MAX_TODO_TITLE_LEN + 1);
        assert!(matches!(
            DecapodTodoDraft::new(long_title).validate(),
            Err(DecapodTodoError::Validation(_))
        ));
    }
}
