//! Ticket-manager-agnostic intent intake and proof-backed status-mirroring adapters (#31).
//!
//! Humans express intent as a prompt — either directly in Amnion (`ManualIntentAdapter`)
//! or in their team's existing ticket manager (GitHub Issues, Jira, Linear, GitLab Issues,
//! Shortcut). Each adapter normalizes external tickets into a canonical
//! `decapod.intent.intake.v1` envelope, runs Decapod's fail-closed `decapod eval`
//! prompt-safety gate before admission, authors an idempotent Decapod todo via
//! `decapod todo add --ref <external_intent_uri> --operation-id <id>`, and mirrors only
//! verified Decapod state transitions back as concise, deduplicated evidence comments.
//!
//! Security boundaries:
//! - Credentials are strictly host-only environment variable lookups (`token_env_var` stores
//!   only the variable *name*, never raw token bytes) and are never persisted in `.decapod/`.
//! - External network access is strictly opt-in (`opt_in_live_network = false` by default).
//! - External tickets NEVER grant validation, proof, or merge authority (`grants_authority = false`).

use crate::decapod_todo::{
    ALLOWED_TODO_PRIORITIES, AuthoredDecapodTodo, DecapodTodoDraft, DecapodTodoError,
    DecapodTodoRecord, MAX_TODO_DESCRIPTION_LEN, MAX_TODO_META_LEN, MAX_TODO_TITLE_LEN,
    SdlcEvidenceSelection, author_decapod_todo, build_todo_add_args, list_decapod_todos,
};
use crate::events::{
    SelectionContext, SelectionEntityKind, SelectionProvenance, SelectionScope, SourceEvent,
    SourceType, contains_sensitive_material, parse_iso8601_unix_seconds, redact_secrets,
    timestamp_is_plausible,
};
use crate::pincher_adapter::sha256_hex;
use crate::projection::IntentProjection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use thiserror::Error;

pub const INTENT_INTAKE_SCHEMA_V1: &str = "decapod.intent.intake.v1";
pub const CANDIDATE_MAPPING_PREVIEW_SCHEMA_V1: &str = "decapod.intent.candidate_preview.v1";
pub const CANDIDATE_MAPPING_RULE_SCHEMA_V1: &str = "decapod.intent.mapping_rule.v1";

/// Supported human intent intake providers (plus zero-tracker `Manual` direct prompts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketProviderKind {
    GitHubIssues,
    Jira,
    Linear,
    GitLabIssues,
    Shortcut,
    Manual,
}

impl TicketProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitHubIssues => "github_issues",
            Self::Jira => "jira",
            Self::Linear => "linear",
            Self::GitLabIssues => "gitlab_issues",
            Self::Shortcut => "shortcut",
            Self::Manual => "manual",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GitHubIssues => "GitHub Issues",
            Self::Jira => "Jira",
            Self::Linear => "Linear",
            Self::GitLabIssues => "GitLab Issues",
            Self::Shortcut => "Shortcut",
            Self::Manual => "Direct Prompt (zero-tracker)",
        }
    }

    pub fn default_token_env_var(self) -> Option<&'static str> {
        match self {
            Self::GitHubIssues => Some("GITHUB_TOKEN"),
            Self::Jira => Some("JIRA_API_TOKEN"),
            Self::Linear => Some("LINEAR_API_KEY"),
            Self::GitLabIssues => Some("GITLAB_TOKEN"),
            Self::Shortcut => Some("SHORTCUT_API_TOKEN"),
            Self::Manual => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github" | "github_issues" | "github-issues" | "gh" => Some(Self::GitHubIssues),
            "jira" | "atlassian_jira" | "atlassian-jira" => Some(Self::Jira),
            "linear" => Some(Self::Linear),
            "gitlab" | "gitlab_issues" | "gitlab-issues" | "gl" => Some(Self::GitLabIssues),
            "shortcut" | "sc" => Some(Self::Shortcut),
            "manual" | "prompt" | "direct" | "none" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Outbound status-mirroring policy for an ingested intent envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSyncPolicy {
    #[default]
    IntakeOnly,
    MirrorVerifiedStatus,
}

impl IntentSyncPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IntakeOnly => "intake_only",
            Self::MirrorVerifiedStatus => "mirror_verified_status",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "intake_only" | "intake-only" | "readonly" | "read_only" => Some(Self::IntakeOnly),
            "mirror_verified_status" | "mirror-verified-status" | "mirror" => {
                Some(Self::MirrorVerifiedStatus)
            }
            _ => None,
        }
    }
}

/// Fail-closed verdict returned by `decapod eval --stdin --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PromptSafetyVerdict {
    Allow {
        prompt_sha256: String,
    },
    Block {
        prompt_sha256: String,
        #[serde(default)]
        findings: Vec<String>,
    },
    InvalidInput {
        reason: String,
    },
    Unavailable {
        reason: String,
    },
}

impl PromptSafetyVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Pluggable prompt safety gate interface (defaults to live `decapod eval --stdin --format json`).
pub trait PromptSafetyGate: Send + Sync {
    fn evaluate(&self, repo_root: &Path, prompt: &str) -> PromptSafetyVerdict;
}

/// Live fail-closed prompt safety gate delegating to `decapod eval --stdin --format json`.
#[derive(Debug, Clone, Default)]
pub struct DecapodEvalSafetyGate {
    pub decapod_bin: Option<PathBuf>,
}

impl DecapodEvalSafetyGate {
    pub fn new(decapod_bin: Option<PathBuf>) -> Self {
        Self { decapod_bin }
    }

    fn effective_bin(&self) -> PathBuf {
        self.decapod_bin
            .clone()
            .or_else(|| std::env::var_os("DECAPOD_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("decapod"))
    }
}

impl PromptSafetyGate for DecapodEvalSafetyGate {
    fn evaluate(&self, repo_root: &Path, prompt: &str) -> PromptSafetyVerdict {
        let bin = self.effective_bin();
        let prompt_sha = sha256_hex(prompt.as_bytes());
        let mut child = match Command::new(&bin)
            .current_dir(repo_root)
            .args(["eval", "--stdin", "--format", "json"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                return PromptSafetyVerdict::Unavailable {
                    reason: format!("failed to spawn {} eval: {err}", bin.display()),
                };
            }
        };

        if let Some(mut stdin) = child.stdin.take()
            && let Err(err) = stdin.write_all(prompt.as_bytes())
        {
            return PromptSafetyVerdict::Unavailable {
                reason: format!("failed to write prompt to decapod eval stdin: {err}"),
            };
        }

        let output = match child.wait_with_output() {
            Ok(out) => out,
            Err(err) => {
                return PromptSafetyVerdict::Unavailable {
                    reason: format!("decapod eval wait failed: {err}"),
                };
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let parsed = parse_json_envelope(&stdout).or_else(|| parse_json_envelope(&stderr));

        let Some(doc) = parsed else {
            return PromptSafetyVerdict::Unavailable {
                reason: format!(
                    "decapod eval exited {:?} without structured JSON verdict",
                    output.status.code()
                ),
            };
        };

        let status = doc
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("error")
            .to_ascii_lowercase();
        let reported_sha = doc
            .get("prompt_sha256")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or(prompt_sha);

        match status.as_str() {
            "allow" if output.status.success() => PromptSafetyVerdict::Allow {
                prompt_sha256: reported_sha,
            },
            "block" => {
                let findings = doc
                    .get("findings")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|v| {
                                v.as_str()
                                    .map(str::to_owned)
                                    .or_else(|| {
                                        v.get("message")
                                            .or_else(|| v.get("rule"))
                                            .and_then(Value::as_str)
                                            .map(str::to_owned)
                                    })
                                    .unwrap_or_else(|| v.to_string())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                PromptSafetyVerdict::Block {
                    prompt_sha256: reported_sha,
                    findings,
                }
            }
            "invalid_input" => PromptSafetyVerdict::InvalidInput {
                reason: doc
                    .get("message")
                    .or_else(|| doc.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("decapod eval reported invalid_input")
                    .to_string(),
            },
            _ => PromptSafetyVerdict::Unavailable {
                reason: doc
                    .get("message")
                    .or_else(|| doc.get("error"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        format!(
                            "decapod eval returned non-admitting status '{status}' (exit {:?})",
                            output.status.code()
                        )
                    }),
            },
        }
    }
}

/// Canonical `decapod.intent.intake.v1` envelope normalizing any external ticket or
/// direct human prompt into a vendor-neutral Decapod intake payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalIntentEnvelope {
    pub schema_version: String,
    pub provider: TicketProviderKind,
    pub origin_kind: String,
    pub external_intent_uri: String,
    pub external_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    pub dedupe_key: String,
    pub title: String,
    pub prompt_body: String,
    pub intent_prompt_sha256: String,
    pub submitted_by_principal: String,
    pub priority: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acceptance_criteria: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_hint: Option<String>,
    pub sync_policy: IntentSyncPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_safety_verdict: Option<PromptSafetyVerdict>,
    /// External intent envelopes NEVER grant validation or merge authority.
    #[serde(default)]
    pub grants_authority: bool,
}

impl CanonicalIntentEnvelope {
    /// Validates canonical `decapod.intent.intake.v1` invariants fail-closed.
    pub fn validate(&self) -> Result<(), TicketIntakeError> {
        if self.schema_version.trim() != INTENT_INTAKE_SCHEMA_V1 {
            return Err(TicketIntakeError::InvalidPayload(format!(
                "unsupported intent intake schema '{}'; expected '{INTENT_INTAKE_SCHEMA_V1}'",
                self.schema_version
            )));
        }
        if self.grants_authority {
            return Err(TicketIntakeError::AuthorityEscalationAttempt);
        }
        if self.external_intent_uri.trim().is_empty()
            || self
                .external_intent_uri
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
            || self.external_intent_uri.starts_with('-')
        {
            return Err(TicketIntakeError::InvalidPayload(
                "external_intent_uri must be a non-empty URI without whitespace or control chars"
                    .to_string(),
            ));
        }
        if self.title.trim().is_empty() {
            return Err(TicketIntakeError::InvalidPayload(
                "intent envelope title cannot be empty".to_string(),
            ));
        }
        if !ALLOWED_TODO_PRIORITIES.contains(&self.priority.as_str()) {
            return Err(TicketIntakeError::InvalidPayload(format!(
                "invalid normalized priority '{}'",
                self.priority
            )));
        }
        if contains_sensitive_material(&self.title)
            || contains_sensitive_material(&self.prompt_body)
            || contains_sensitive_material(&self.external_intent_uri)
        {
            return Err(TicketIntakeError::SensitiveMaterialDetected);
        }
        Ok(())
    }

    /// Deterministic `--operation-id` ensuring repeated intake of the same external
    /// ticket or prompt never creates duplicate Decapod todos.
    pub fn deterministic_operation_id(&self) -> String {
        let digest = sha256_hex(
            format!(
                "decapod.intent.intake.v1|{}|{}",
                self.provider.as_str(),
                self.dedupe_key.trim()
            )
            .as_bytes(),
        );
        format!("intake_{}", &digest[..24])
    }

    /// Canonical safety-eval prompt text representing the full untrusted human intent.
    pub fn safety_eval_payload(&self) -> String {
        let mut sections = vec![
            format!("Origin: {}", self.external_intent_uri),
            format!("Title: {}", self.title),
        ];
        if !self.prompt_body.trim().is_empty() {
            sections.push(format!("Prompt:\n{}", self.prompt_body));
        }
        if !self.acceptance_criteria.is_empty() {
            sections.push(format!(
                "Acceptance Criteria:\n- {}",
                self.acceptance_criteria.join("\n- ")
            ));
        }
        sections.join("\n\n")
    }

    /// Converts this validated envelope into a deterministic `DecapodTodoDraft` ready
    /// for `decapod todo add --ref <external_intent_uri> --operation-id <id>`.
    pub fn to_decapod_todo_draft(&self) -> Result<DecapodTodoDraft, TicketIntakeError> {
        self.validate()?;
        let title = truncate_chars(
            &sanitize_single_line(&redact_secrets(&self.title)),
            MAX_TODO_TITLE_LEN,
        );
        let mut tags = BTreeSet::new();
        tags.insert("intent-intake".to_string());
        tags.insert(self.provider.as_str().to_string());
        for lbl in &self.labels {
            let clean = sanitize_tag(&redact_secrets(lbl));
            if !clean.is_empty() {
                tags.insert(clean);
            }
        }
        let tags_csv = truncate_chars(
            &tags.into_iter().collect::<Vec<_>>().join(","),
            MAX_TODO_META_LEN,
        );

        let scope = self
            .branch_hint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|b| format!("branch:{}", sanitize_single_line(b)))
            .unwrap_or_else(|| format!("intake:{}", self.provider.as_str()));
        let scope = truncate_chars(&scope, MAX_TODO_META_LEN);

        let mut desc = vec![
            format!("Schema: {}", self.schema_version),
            format!("External Intent URI: {}", self.external_intent_uri),
            format!("Origin Kind: {}", self.origin_kind),
            format!(
                "Submitted By: {}",
                redact_secrets(&self.submitted_by_principal)
            ),
            format!("Prompt SHA-256: {}", self.intent_prompt_sha256),
            format!("Sync Policy: {}", self.sync_policy.as_str()),
            "Authority: grants_authority=false (human intent prompt; requires Decapod validation proof)"
                .to_string(),
        ];
        if let Some(url) = &self.external_url {
            desc.push(format!("External URL: {}", redact_secrets(url)));
        }
        if let Some(commit) = &self.commit_hint {
            desc.push(format!("Commit Hint: {}", sanitize_single_line(commit)));
        }
        if let Some(branch) = &self.branch_hint {
            desc.push(format!("Branch Hint: {}", sanitize_single_line(branch)));
        }
        if !self.prompt_body.trim().is_empty() {
            desc.push(String::new());
            desc.push(format!("Intent Prompt:\n{}", self.prompt_body.trim()));
        }
        if !self.acceptance_criteria.is_empty() {
            desc.push(String::new());
            desc.push("Acceptance Criteria:".to_string());
            for ac in &self.acceptance_criteria {
                desc.push(format!("- {}", redact_secrets(ac)));
            }
        }

        let description = truncate_chars(&desc.join("\n"), MAX_TODO_DESCRIPTION_LEN);
        let draft = DecapodTodoDraft::new(title)
            .with_description(description)
            .with_priority(self.priority.clone())
            .with_tags(tags_csv)
            .with_scope(scope)
            .with_ref(self.external_intent_uri.clone())
            .with_operation_id(self.deterministic_operation_id());
        draft.validate().map_err(TicketIntakeError::TodoAuthoring)?;
        Ok(draft)
    }
}

/// Strictly verified Decapod state transitions permitted to mirror outward to an
/// originating ticket manager. Unverified local claims and noisy polling updates
/// cannot be represented here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transition", rename_all = "snake_case")]
pub enum VerifiedStatusTransition {
    ClaimedByAgent {
        todo_id: String,
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_branch: Option<String>,
        claimed_at: String,
    },
    PrValidated {
        todo_id: String,
        commit_sha: String,
        branch: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        validation_epoch: String,
        receipt_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pr_url: Option<String>,
    },
    Merged {
        todo_id: String,
        commit_sha: String,
        branch: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
        validation_epoch: String,
        receipt_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pr_url: Option<String>,
    },
    BlockedHumanEscalation {
        todo_id: String,
        reason_code: String,
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_sha: Option<String>,
        escalated_at: String,
    },
}

impl VerifiedStatusTransition {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::ClaimedByAgent { .. } => "claimed_by_agent",
            Self::PrValidated { .. } => "pr_validated",
            Self::Merged { .. } => "merged",
            Self::BlockedHumanEscalation { .. } => "blocked_human_escalation",
        }
    }

    pub fn todo_id(&self) -> &str {
        match self {
            Self::ClaimedByAgent { todo_id, .. }
            | Self::PrValidated { todo_id, .. }
            | Self::Merged { todo_id, .. }
            | Self::BlockedHumanEscalation { todo_id, .. } => todo_id.as_str(),
        }
    }

    /// Validates that proof-backed transitions carry non-empty exact revision and
    /// receipt identifiers so Amnion never mirrors fabricated completion.
    pub fn validate(&self) -> Result<(), TicketIntakeError> {
        if self.todo_id().trim().is_empty() {
            return Err(TicketIntakeError::UnverifiedTransition(
                "transition is missing decapod todo_id".to_string(),
            ));
        }
        match self {
            Self::ClaimedByAgent { agent_id, .. } => {
                if agent_id.trim().is_empty() {
                    return Err(TicketIntakeError::UnverifiedTransition(
                        "claimed_by_agent transition requires non-empty agent_id".to_string(),
                    ));
                }
            }
            Self::PrValidated {
                commit_sha,
                branch,
                receipt_id,
                ..
            }
            | Self::Merged {
                commit_sha,
                branch,
                receipt_id,
                ..
            } => {
                if commit_sha.trim().is_empty() {
                    return Err(TicketIntakeError::UnverifiedTransition(
                        "verified proof/merge mirror requires exact commit_sha".to_string(),
                    ));
                }
                if branch.trim().is_empty() {
                    return Err(TicketIntakeError::UnverifiedTransition(
                        "verified proof/merge mirror requires exact branch".to_string(),
                    ));
                }
                if receipt_id.trim().is_empty() {
                    return Err(TicketIntakeError::UnverifiedTransition(
                        "verified proof/merge mirror requires Decapod validation receipt_id"
                            .to_string(),
                    ));
                }
            }
            Self::BlockedHumanEscalation {
                reason_code,
                summary,
                ..
            } => {
                if reason_code.trim().is_empty() || summary.trim().is_empty() {
                    return Err(TicketIntakeError::UnverifiedTransition(
                        "blocked_human_escalation mirror requires reason_code and summary"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Deterministic deduplication digest preventing duplicate comment spam.
    pub fn mirror_digest(&self, external_intent_uri: &str) -> String {
        let canonical = match self {
            Self::ClaimedByAgent {
                todo_id,
                agent_id,
                workspace_branch,
                ..
            } => format!(
                "{external_intent_uri}|claimed|{todo_id}|{agent_id}|{}",
                workspace_branch.as_deref().unwrap_or("")
            ),
            Self::PrValidated {
                todo_id,
                commit_sha,
                branch,
                tag,
                receipt_id,
                ..
            } => format!(
                "{external_intent_uri}|validated|{todo_id}|{commit_sha}|{branch}|{}|{receipt_id}",
                tag.as_deref().unwrap_or("")
            ),
            Self::Merged {
                todo_id,
                commit_sha,
                branch,
                tag,
                receipt_id,
                ..
            } => format!(
                "{external_intent_uri}|merged|{todo_id}|{commit_sha}|{branch}|{}|{receipt_id}",
                tag.as_deref().unwrap_or("")
            ),
            Self::BlockedHumanEscalation {
                todo_id,
                reason_code,
                commit_sha,
                ..
            } => format!(
                "{external_intent_uri}|blocked|{todo_id}|{reason_code}|{}",
                commit_sha.as_deref().unwrap_or("")
            ),
        };
        sha256_hex(canonical.as_bytes())
    }

    /// Concise, secret-redacted evidence comment suitable for any ticket manager.
    pub fn render_evidence_comment(&self, external_intent_uri: &str) -> String {
        let digest = self.mirror_digest(external_intent_uri);
        let marker = format!("<!-- decapod-mirror:{} -->", &digest[..12]);
        let body = match self {
            Self::ClaimedByAgent {
                todo_id,
                agent_id,
                workspace_branch,
                claimed_at,
            } => {
                let branch_line = workspace_branch
                    .as_deref()
                    .map(|b| format!(" on branch `{}`", sanitize_single_line(b)))
                    .unwrap_or_default();
                format!(
                    "**Decapod Status: Claimed**\n\n- Todo: `{}`\n- Agent: `{}`{}\n- Observed: `{}`",
                    sanitize_single_line(todo_id),
                    sanitize_single_line(&redact_secrets(agent_id)),
                    branch_line,
                    sanitize_single_line(claimed_at),
                )
            }
            Self::PrValidated {
                todo_id,
                commit_sha,
                branch,
                tag,
                validation_epoch,
                receipt_id,
                pr_url,
            } => {
                let tag_str = tag.as_deref().unwrap_or("-");
                let pr_line = pr_url
                    .as_deref()
                    .map(|u| format!("\n- Pull Request: {}", redact_secrets(u)))
                    .unwrap_or_default();
                format!(
                    "**Decapod Status: PR Validated**\n\n- Todo: `{}`\n- Revision: `(commit={}, branch={}, tag={})`\n- Validation Receipt: `{}` (epoch `{}`){}",
                    sanitize_single_line(todo_id),
                    sanitize_single_line(commit_sha),
                    sanitize_single_line(branch),
                    sanitize_single_line(tag_str),
                    sanitize_single_line(receipt_id),
                    sanitize_single_line(validation_epoch),
                    pr_line,
                )
            }
            Self::Merged {
                todo_id,
                commit_sha,
                branch,
                tag,
                validation_epoch,
                receipt_id,
                pr_url,
            } => {
                let tag_str = tag.as_deref().unwrap_or("-");
                let pr_line = pr_url
                    .as_deref()
                    .map(|u| format!("\n- Pull Request: {}", redact_secrets(u)))
                    .unwrap_or_default();
                format!(
                    "**Decapod Status: Verified & Merged**\n\n- Todo: `{}`\n- Merged Revision: `(commit={}, branch={}, tag={})`\n- Validation Receipt: `{}` (epoch `{}`){}",
                    sanitize_single_line(todo_id),
                    sanitize_single_line(commit_sha),
                    sanitize_single_line(branch),
                    sanitize_single_line(tag_str),
                    sanitize_single_line(receipt_id),
                    sanitize_single_line(validation_epoch),
                    pr_line,
                )
            }
            Self::BlockedHumanEscalation {
                todo_id,
                reason_code,
                summary,
                commit_sha,
                escalated_at,
            } => {
                let commit_line = commit_sha
                    .as_deref()
                    .map(|c| format!("\n- Commit: `{}`", sanitize_single_line(c)))
                    .unwrap_or_default();
                format!(
                    "**Decapod Status: Blocked (Human Escalation Required)**\n\n- Todo: `{}`\n- Reason Code: `{}`{}\n- Escalated: `{}`\n- Summary: {}",
                    sanitize_single_line(todo_id),
                    sanitize_single_line(&redact_secrets(reason_code)),
                    commit_line,
                    sanitize_single_line(escalated_at),
                    redact_secrets(summary.trim()),
                )
            }
        };
        format!("{body}\n\n{marker}")
    }
}

/// Non-secret adapter configuration. Stores only host environment variable *names*
/// (never raw credentials) and disables live network access unless explicitly opted in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TicketAdapterConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_or_repo: Option<String>,
    /// Host environment variable NAME holding the API token (never a raw token value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env_var: Option<String>,
    /// Optional host environment variable NAME holding account email (e.g. Jira Basic auth).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_env_var: Option<String>,
    #[serde(default)]
    pub default_sync_policy: IntentSyncPolicy,
    /// Strictly opt-in live network toggle; defaults to `false` (offline/webhook-safe).
    #[serde(default)]
    pub opt_in_live_network: bool,
    /// Optional offline/mock provider payloads for deterministic webhook or test ingestion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offline_payloads: Vec<Value>,
}

impl Default for TicketAdapterConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            project_or_repo: None,
            token_env_var: None,
            email_env_var: None,
            default_sync_policy: IntentSyncPolicy::IntakeOnly,
            opt_in_live_network: false,
            offline_payloads: Vec::new(),
        }
    }
}

impl TicketAdapterConfig {
    pub fn with_project_or_repo(mut self, target: impl Into<String>) -> Self {
        self.project_or_repo = Some(target.into());
        self
    }

    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    pub fn with_token_env_var(mut self, env_var: impl Into<String>) -> Self {
        self.token_env_var = Some(env_var.into());
        self
    }

    pub fn with_email_env_var(mut self, env_var: impl Into<String>) -> Self {
        self.email_env_var = Some(env_var.into());
        self
    }

    pub fn with_sync_policy(mut self, policy: IntentSyncPolicy) -> Self {
        self.default_sync_policy = policy;
        self
    }

    pub fn with_offline_payloads(mut self, payloads: Vec<Value>) -> Self {
        self.offline_payloads = payloads;
        self
    }

    /// Rejects configurations that accidentally embed raw credentials instead of an
    /// uppercase environment variable name.
    pub fn validate_no_persisted_secrets(&self) -> Result<(), TicketIntakeError> {
        for (field, val) in [
            ("token_env_var", self.token_env_var.as_deref()),
            ("email_env_var", self.email_env_var.as_deref()),
        ] {
            if let Some(raw) = val {
                let trimmed = raw.trim();
                let valid_env_name = !trimmed.is_empty()
                    && trimmed
                        .chars()
                        .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
                    && trimmed
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_uppercase());
                if !valid_env_name || contains_sensitive_material(trimmed) {
                    return Err(TicketIntakeError::InvalidCredentialConfig(format!(
                        "{field} must be a host environment variable name (e.g. GITHUB_TOKEN), never a raw secret"
                    )));
                }
            }
        }
        if let Some(url) = &self.base_url
            && (url.contains('@') || contains_sensitive_material(url))
        {
            return Err(TicketIntakeError::InvalidCredentialConfig(
                "base_url must not contain embedded credentials or tokens".to_string(),
            ));
        }
        Ok(())
    }

    fn read_host_token(&self, default_env: &str) -> Result<String, TicketIntakeError> {
        self.validate_no_persisted_secrets()?;
        let env_name = self.token_env_var.as_deref().unwrap_or(default_env);
        std::env::var(env_name)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| TicketIntakeError::CredentialsUnavailable {
                env_var: env_name.to_string(),
            })
    }
}

/// Optional ticket filter query when polling or filtering offline payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketIntakeQuery {
    #[serde(default)]
    pub required_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

fn default_query_limit() -> usize {
    50
}

/// Provider-specific HTTP mirror request preview (never includes raw secrets).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderMirrorRequest {
    pub provider: TicketProviderKind,
    pub method: String,
    pub endpoint: String,
    pub body: Value,
    pub comment_text: String,
    pub mirror_digest: String,
}

/// Options governing outbound status mirroring.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MirrorOptions {
    pub dry_run: bool,
    pub read_only: bool,
    pub already_mirrored_digests: BTreeSet<String>,
}

/// Auditable receipt of an outbound verified status mirror attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusMirrorReceipt {
    pub provider: TicketProviderKind,
    pub external_intent_uri: String,
    pub transition: String,
    pub mirror_digest: String,
    pub comment_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub dry_run: bool,
    pub applied: bool,
    pub skipped_duplicate: bool,
    pub skipped_policy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub detail: String,
}

/// Errors emitted by ticket-manager intake and status-mirroring adapters.
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TicketIntakeError {
    #[error("invalid ticket payload: {0}")]
    InvalidPayload(String),
    #[error("invalid credential configuration: {0}")]
    InvalidCredentialConfig(String),
    #[error("external ticket cannot grant validation or merge authority")]
    AuthorityEscalationAttempt,
    #[error("sensitive credential material detected in ticket envelope")]
    SensitiveMaterialDetected,
    #[error("prompt safety gate blocked intake: {findings:?}")]
    PromptSafetyBlocked {
        prompt_sha256: String,
        findings: Vec<String>,
    },
    #[error("prompt safety gate unavailable (fail-closed): {reason}")]
    PromptSafetyUnavailable { reason: String },
    #[error("unverified status transition cannot be mirrored: {0}")]
    UnverifiedTransition(String),
    #[error(
        "source-reported status '{reported_status}' from '{source_name}' is not independently verified Decapod completion"
    )]
    SourceReportedOnlyNotVerified {
        source_name: String,
        reported_status: String,
    },
    #[error(
        "changed payload detected under existing event_id '{event_id}' (previous={previous_sha256}, current={current_sha256})"
    )]
    EventPayloadConflict {
        event_id: String,
        previous_sha256: String,
        current_sha256: String,
    },
    #[error("live network disabled for adapter (opt-in required or use dry-run/offline payloads)")]
    LiveNetworkDisabled,
    #[error("host credential environment variable '{env_var}' is not set")]
    CredentialsUnavailable { env_var: String },
    #[error("provider HTTP request failed ({status:?}): {message}")]
    ProviderHttpFailed {
        status: Option<u16>,
        message: String,
    },
    #[error("decapod todo authoring failed: {0}")]
    TodoAuthoring(DecapodTodoError),
}

/// Pluggable read/mirror adapter contract implementing `decapod.intent.intake.v1`.
pub trait TicketIntakeAdapter: Send + Sync {
    fn provider(&self) -> TicketProviderKind;
    fn adapter_name(&self) -> &'static str;

    /// Normalizes a raw provider API or webhook JSON payload into a canonical
    /// `decapod.intent.intake.v1` envelope.
    fn normalize_payload(&self, raw: &Value) -> Result<CanonicalIntentEnvelope, TicketIntakeError>;

    /// Fetches candidate tickets matching `query` from offline payloads (or opt-in live API).
    fn fetch_tickets(
        &self,
        query: &TicketIntakeQuery,
    ) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError>;

    /// Builds a provider-specific outbound comment/status request for a verified Decapod transition.
    fn build_mirror_payload(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
    ) -> Result<ProviderMirrorRequest, TicketIntakeError>;

    /// Mirrors a verified Decapod state transition back to the external ticket manager,
    /// honoring `sync_policy`, `dry_run`, `read_only`, and idempotent deduplication.
    fn mirror_status(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
        options: &MirrorOptions,
    ) -> Result<StatusMirrorReceipt, TicketIntakeError>;
}

// ============================================================================
// 1. GitHub Issues Adapter
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct GitHubIssuesAdapter {
    pub config: TicketAdapterConfig,
}

impl GitHubIssuesAdapter {
    pub fn new(config: TicketAdapterConfig) -> Self {
        Self { config }
    }

    fn resolve_repo_and_number(
        &self,
        envelope_or_raw: &CanonicalIntentEnvelope,
    ) -> Result<(String, u64), TicketIntakeError> {
        let rest = envelope_or_raw
            .external_intent_uri
            .strip_prefix("github:")
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(format!(
                    "expected github:<owner>/<repo>#<number> URI, got '{}'",
                    envelope_or_raw.external_intent_uri
                ))
            })?;
        let (repo, num_str) = rest.split_once('#').ok_or_else(|| {
            TicketIntakeError::InvalidPayload(format!(
                "missing #<number> in GitHub intent URI '{}'",
                envelope_or_raw.external_intent_uri
            ))
        })?;
        let number: u64 = num_str.parse().map_err(|_| {
            TicketIntakeError::InvalidPayload(format!("invalid GitHub issue number '{num_str}'"))
        })?;
        Ok((repo.to_string(), number))
    }
}

impl TicketIntakeAdapter for GitHubIssuesAdapter {
    fn provider(&self) -> TicketProviderKind {
        TicketProviderKind::GitHubIssues
    }

    fn adapter_name(&self) -> &'static str {
        "github_issues"
    }

    fn normalize_payload(&self, raw: &Value) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let issue = raw.get("issue").unwrap_or(raw);
        let number = issue.get("number").and_then(Value::as_u64).ok_or_else(|| {
            TicketIntakeError::InvalidPayload("GitHub issue missing numeric 'number'".to_string())
        })?;
        let title = issue
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload("GitHub issue missing non-empty 'title'".into())
            })?;
        let repo_full = raw
            .pointer("/repository/full_name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                issue
                    .get("repository_url")
                    .and_then(Value::as_str)
                    .and_then(extract_github_repo_from_api_url)
            })
            .or_else(|| self.config.project_or_repo.clone())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(
                    "GitHub issue missing repository.full_name and adapter config.project_or_repo"
                        .into(),
                )
            })?;

        let body = issue.get("body").and_then(Value::as_str).unwrap_or("");
        let html_url = issue
            .get("html_url")
            .and_then(Value::as_str)
            .map(redact_secrets);
        let author = issue
            .pointer("/user/login")
            .and_then(Value::as_str)
            .map(|u| format!("github:{u}"))
            .unwrap_or_else(|| "github:unknown".to_string());
        let labels = extract_label_names(issue.get("labels"));
        let priority = infer_priority_from_labels(&labels, None);
        let external_intent_uri = format!("github:{repo_full}#{number}");

        build_normalized_envelope(NormalizedEnvelopeInput {
            provider: TicketProviderKind::GitHubIssues,
            origin_kind: "github_issue",
            external_intent_uri,
            external_key: format!("#{number}"),
            external_url: html_url,
            title,
            body,
            submitted_by_principal: author,
            priority,
            labels,
            explicit_criteria: Vec::new(),
            explicit_branch: None,
            explicit_commit: None,
            sync_policy: self.config.default_sync_policy,
        })
    }

    fn fetch_tickets(
        &self,
        query: &TicketIntakeQuery,
    ) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError> {
        self.config.validate_no_persisted_secrets()?;
        if !self.config.offline_payloads.is_empty() {
            return normalize_and_filter_offline(self, &self.config.offline_payloads, query);
        }
        if !self.config.opt_in_live_network {
            return Err(TicketIntakeError::LiveNetworkDisabled);
        }
        let repo = self.config.project_or_repo.as_deref().ok_or_else(|| {
            TicketIntakeError::InvalidPayload("project_or_repo (<owner>/<repo>) required".into())
        })?;
        let token = self.config.read_host_token("GITHUB_TOKEN")?;
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/');
        let mut url = format!(
            "{base}/repos/{repo}/issues?state=open&per_page={}",
            query.limit.clamp(1, 100)
        );
        if !query.required_labels.is_empty() {
            url.push_str("&labels=");
            url.push_str(&percent_encode(&query.required_labels.join(",")));
        }
        let payload = http_get_json(
            &url,
            &[
                ("Authorization", &format!("Bearer {token}")),
                ("Accept", "application/vnd.github+json"),
                ("User-Agent", "amnion-ticket-intake"),
            ],
        )?;
        let items = payload.as_array().ok_or_else(|| {
            TicketIntakeError::InvalidPayload("GitHub issues API did not return an array".into())
        })?;
        let filtered: Vec<Value> = items
            .iter()
            .filter(|item| item.get("pull_request").is_none())
            .cloned()
            .collect();
        normalize_and_filter_offline(self, &filtered, query)
    }

    fn build_mirror_payload(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
    ) -> Result<ProviderMirrorRequest, TicketIntakeError> {
        envelope.validate()?;
        transition.validate()?;
        let (repo, number) = self.resolve_repo_and_number(envelope)?;
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/');
        let endpoint = format!("{base}/repos/{repo}/issues/{number}/comments");
        let comment_text = transition.render_evidence_comment(&envelope.external_intent_uri);
        let mirror_digest = transition.mirror_digest(&envelope.external_intent_uri);
        Ok(ProviderMirrorRequest {
            provider: TicketProviderKind::GitHubIssues,
            method: "POST".to_string(),
            endpoint,
            body: json!({ "body": comment_text }),
            comment_text,
            mirror_digest,
        })
    }

    fn mirror_status(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
        options: &MirrorOptions,
    ) -> Result<StatusMirrorReceipt, TicketIntakeError> {
        let req = self.build_mirror_payload(envelope, transition)?;
        if let Some(early) =
            evaluate_mirror_guards(envelope, transition, &req, options, &self.config)?
        {
            return Ok(early);
        }
        let token = self.config.read_host_token("GITHUB_TOKEN")?;
        let status = http_post_json(
            &req.endpoint,
            &req.body,
            &[
                ("Authorization", &format!("Bearer {token}")),
                ("Accept", "application/vnd.github+json"),
                ("User-Agent", "amnion-ticket-intake"),
            ],
        )?;
        Ok(StatusMirrorReceipt {
            provider: TicketProviderKind::GitHubIssues,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest,
            comment_preview: req.comment_text,
            endpoint: Some(req.endpoint),
            dry_run: false,
            applied: true,
            skipped_duplicate: false,
            skipped_policy: false,
            http_status: Some(status),
            detail: "Mirrored verified Decapod receipt to GitHub Issues".to_string(),
        })
    }
}

// ============================================================================
// 2. Atlassian Jira Adapter
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct JiraAdapter {
    pub config: TicketAdapterConfig,
}

impl JiraAdapter {
    pub fn new(config: TicketAdapterConfig) -> Self {
        Self { config }
    }
}

impl TicketIntakeAdapter for JiraAdapter {
    fn provider(&self) -> TicketProviderKind {
        TicketProviderKind::Jira
    }

    fn adapter_name(&self) -> &'static str {
        "jira"
    }

    fn normalize_payload(&self, raw: &Value) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let issue = raw.get("issue").unwrap_or(raw);
        let key = issue
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload("Jira issue missing non-empty 'key'".into())
            })?;
        let fields = issue.get("fields").unwrap_or(issue);
        let summary = fields
            .get("summary")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(
                    "Jira issue missing non-empty 'fields.summary'".into(),
                )
            })?;

        let body = match fields.get("description") {
            Some(Value::String(s)) => s.clone(),
            Some(adf @ Value::Object(_)) => extract_jira_adf_text(adf),
            _ => String::new(),
        };

        let reporter = fields
            .pointer("/reporter/displayName")
            .or_else(|| fields.pointer("/reporter/accountId"))
            .or_else(|| fields.pointer("/reporter/emailAddress"))
            .and_then(Value::as_str)
            .map(|r| format!("jira:{r}"))
            .unwrap_or_else(|| "jira:unknown".to_string());

        let labels = extract_label_names(fields.get("labels"));
        let raw_priority = fields.pointer("/priority/name").and_then(Value::as_str);
        let priority = infer_priority_from_labels(&labels, raw_priority);

        let external_url = self
            .config
            .base_url
            .as_deref()
            .map(|b| format!("{}/browse/{key}", b.trim_end_matches('/')))
            .or_else(|| {
                issue
                    .get("self")
                    .and_then(Value::as_str)
                    .map(redact_secrets)
            });

        build_normalized_envelope(NormalizedEnvelopeInput {
            provider: TicketProviderKind::Jira,
            origin_kind: "jira_issue",
            external_intent_uri: format!("jira:{key}"),
            external_key: key.to_string(),
            external_url,
            title: summary,
            body: &body,
            submitted_by_principal: reporter,
            priority,
            labels,
            explicit_criteria: Vec::new(),
            explicit_branch: None,
            explicit_commit: None,
            sync_policy: self.config.default_sync_policy,
        })
    }

    fn fetch_tickets(
        &self,
        query: &TicketIntakeQuery,
    ) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError> {
        self.config.validate_no_persisted_secrets()?;
        if !self.config.offline_payloads.is_empty() {
            return normalize_and_filter_offline(self, &self.config.offline_payloads, query);
        }
        if !self.config.opt_in_live_network {
            return Err(TicketIntakeError::LiveNetworkDisabled);
        }
        let base = self.config.base_url.as_deref().ok_or_else(|| {
            TicketIntakeError::InvalidPayload("Jira base_url required for live fetch".into())
        })?;
        let token = self.config.read_host_token("JIRA_API_TOKEN")?;
        let auth_header = jira_auth_header(&self.config, &token)?;
        let mut jql_parts = Vec::new();
        if let Some(proj) = &self.config.project_or_repo {
            jql_parts.push(format!("project = \"{}\"", proj.replace('"', "")));
        }
        for lbl in &query.required_labels {
            jql_parts.push(format!("labels = \"{}\"", lbl.replace('"', "")));
        }
        let jql = if jql_parts.is_empty() {
            "statusCategory != Done".to_string()
        } else {
            jql_parts.join(" AND ")
        };
        let url = format!(
            "{}/rest/api/3/search/jql?jql={}&maxResults={}",
            base.trim_end_matches('/'),
            percent_encode(&jql),
            query.limit.clamp(1, 100)
        );
        let payload = http_get_json(
            &url,
            &[
                ("Authorization", &auth_header),
                ("Accept", "application/json"),
            ],
        )?;
        let items = payload
            .get("issues")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        normalize_and_filter_offline(self, &items, query)
    }

    fn build_mirror_payload(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
    ) -> Result<ProviderMirrorRequest, TicketIntakeError> {
        envelope.validate()?;
        transition.validate()?;
        let key = envelope
            .external_intent_uri
            .strip_prefix("jira:")
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(format!(
                    "expected jira:<KEY> URI, got '{}'",
                    envelope.external_intent_uri
                ))
            })?;
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://jira.example.invalid")
            .trim_end_matches('/');
        let endpoint = format!("{base}/rest/api/3/issue/{key}/comment");
        let comment_text = transition.render_evidence_comment(&envelope.external_intent_uri);
        let mirror_digest = transition.mirror_digest(&envelope.external_intent_uri);
        let body = json!({
            "body": {
                "type": "doc",
                "version": 1,
                "content": [{
                    "type": "paragraph",
                    "content": [{
                        "type": "text",
                        "text": comment_text
                    }]
                }]
            }
        });
        Ok(ProviderMirrorRequest {
            provider: TicketProviderKind::Jira,
            method: "POST".to_string(),
            endpoint,
            body,
            comment_text,
            mirror_digest,
        })
    }

    fn mirror_status(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
        options: &MirrorOptions,
    ) -> Result<StatusMirrorReceipt, TicketIntakeError> {
        let req = self.build_mirror_payload(envelope, transition)?;
        if let Some(early) =
            evaluate_mirror_guards(envelope, transition, &req, options, &self.config)?
        {
            return Ok(early);
        }
        let token = self.config.read_host_token("JIRA_API_TOKEN")?;
        let auth_header = jira_auth_header(&self.config, &token)?;
        let status = http_post_json(
            &req.endpoint,
            &req.body,
            &[
                ("Authorization", &auth_header),
                ("Accept", "application/json"),
            ],
        )?;
        Ok(StatusMirrorReceipt {
            provider: TicketProviderKind::Jira,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest,
            comment_preview: req.comment_text,
            endpoint: Some(req.endpoint),
            dry_run: false,
            applied: true,
            skipped_duplicate: false,
            skipped_policy: false,
            http_status: Some(status),
            detail: "Mirrored verified Decapod receipt to Jira".to_string(),
        })
    }
}

// ============================================================================
// 3. Linear Adapter
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct LinearAdapter {
    pub config: TicketAdapterConfig,
}

impl LinearAdapter {
    pub fn new(config: TicketAdapterConfig) -> Self {
        Self { config }
    }
}

impl TicketIntakeAdapter for LinearAdapter {
    fn provider(&self) -> TicketProviderKind {
        TicketProviderKind::Linear
    }

    fn adapter_name(&self) -> &'static str {
        "linear"
    }

    fn normalize_payload(&self, raw: &Value) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let data = raw.get("data").unwrap_or(raw);
        let identifier = data
            .get("identifier")
            .or_else(|| data.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(
                    "Linear issue missing non-empty 'identifier' or 'id'".into(),
                )
            })?;
        let title = data
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload("Linear issue missing non-empty 'title'".into())
            })?;
        let body = data
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let url = data.get("url").and_then(Value::as_str).map(redact_secrets);
        let author = data
            .pointer("/creator/name")
            .or_else(|| data.pointer("/creator/email"))
            .and_then(Value::as_str)
            .map(|c| format!("linear:{c}"))
            .unwrap_or_else(|| "linear:unknown".to_string());
        let labels = data
            .pointer("/labels/nodes")
            .or_else(|| data.get("labels"))
            .map(|v| extract_label_names(Some(v)))
            .unwrap_or_default();
        let numeric_prio = data.get("priority").and_then(Value::as_u64);
        let mapped_prio = match numeric_prio {
            Some(1) => Some("critical"),
            Some(2) => Some("high"),
            Some(3) => Some("medium"),
            Some(4) => Some("low"),
            _ => None,
        };
        let priority = infer_priority_from_labels(&labels, mapped_prio);
        let branch_hint = data
            .get("branchName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        build_normalized_envelope(NormalizedEnvelopeInput {
            provider: TicketProviderKind::Linear,
            origin_kind: "linear_issue",
            external_intent_uri: format!("linear:{identifier}"),
            external_key: identifier.to_string(),
            external_url: url,
            title,
            body,
            submitted_by_principal: author,
            priority,
            labels,
            explicit_criteria: Vec::new(),
            explicit_branch: branch_hint,
            explicit_commit: None,
            sync_policy: self.config.default_sync_policy,
        })
    }

    fn fetch_tickets(
        &self,
        query: &TicketIntakeQuery,
    ) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError> {
        self.config.validate_no_persisted_secrets()?;
        if !self.config.offline_payloads.is_empty() {
            return normalize_and_filter_offline(self, &self.config.offline_payloads, query);
        }
        if !self.config.opt_in_live_network {
            return Err(TicketIntakeError::LiveNetworkDisabled);
        }
        let token = self.config.read_host_token("LINEAR_API_KEY")?;
        let endpoint = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.linear.app/graphql");
        let gql = json!({
            "query": "query($first: Int!) { issues(first: $first) { nodes { id identifier title description url priority branchName creator { name } labels { nodes { name } } } } }",
            "variables": { "first": query.limit.clamp(1, 100) }
        });
        let resp = http_post_json_returning_value(endpoint, &gql, &[("Authorization", &token)])?;
        let nodes = resp
            .pointer("/data/issues/nodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        normalize_and_filter_offline(self, &nodes, query)
    }

    fn build_mirror_payload(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
    ) -> Result<ProviderMirrorRequest, TicketIntakeError> {
        envelope.validate()?;
        transition.validate()?;
        let issue_ref = envelope
            .external_intent_uri
            .strip_prefix("linear:")
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(format!(
                    "expected linear:<ID> URI, got '{}'",
                    envelope.external_intent_uri
                ))
            })?;
        let endpoint = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.linear.app/graphql")
            .to_string();
        let comment_text = transition.render_evidence_comment(&envelope.external_intent_uri);
        let mirror_digest = transition.mirror_digest(&envelope.external_intent_uri);
        let body = json!({
            "query": "mutation($issueId: String!, $body: String!) { commentCreate(input: { issueId: $issueId, body: $body }) { success } }",
            "variables": {
                "issueId": issue_ref,
                "body": comment_text,
            }
        });
        Ok(ProviderMirrorRequest {
            provider: TicketProviderKind::Linear,
            method: "POST".to_string(),
            endpoint,
            body,
            comment_text,
            mirror_digest,
        })
    }

    fn mirror_status(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
        options: &MirrorOptions,
    ) -> Result<StatusMirrorReceipt, TicketIntakeError> {
        let req = self.build_mirror_payload(envelope, transition)?;
        if let Some(early) =
            evaluate_mirror_guards(envelope, transition, &req, options, &self.config)?
        {
            return Ok(early);
        }
        let token = self.config.read_host_token("LINEAR_API_KEY")?;
        let status = http_post_json(&req.endpoint, &req.body, &[("Authorization", &token)])?;
        Ok(StatusMirrorReceipt {
            provider: TicketProviderKind::Linear,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest,
            comment_preview: req.comment_text,
            endpoint: Some(req.endpoint),
            dry_run: false,
            applied: true,
            skipped_duplicate: false,
            skipped_policy: false,
            http_status: Some(status),
            detail: "Mirrored verified Decapod receipt to Linear".to_string(),
        })
    }
}

// ============================================================================
// 4. GitLab Issues Adapter
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct GitLabIssuesAdapter {
    pub config: TicketAdapterConfig,
}

impl GitLabIssuesAdapter {
    pub fn new(config: TicketAdapterConfig) -> Self {
        Self { config }
    }

    fn resolve_project_and_iid(
        &self,
        envelope: &CanonicalIntentEnvelope,
    ) -> Result<(String, u64), TicketIntakeError> {
        let rest = envelope
            .external_intent_uri
            .strip_prefix("gitlab:")
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(format!(
                    "expected gitlab:<project>#<iid> URI, got '{}'",
                    envelope.external_intent_uri
                ))
            })?;
        let (project, iid_str) = rest.split_once('#').ok_or_else(|| {
            TicketIntakeError::InvalidPayload(format!(
                "missing #<iid> in GitLab intent URI '{}'",
                envelope.external_intent_uri
            ))
        })?;
        let iid: u64 = iid_str.parse().map_err(|_| {
            TicketIntakeError::InvalidPayload(format!("invalid GitLab issue iid '{iid_str}'"))
        })?;
        Ok((project.to_string(), iid))
    }
}

impl TicketIntakeAdapter for GitLabIssuesAdapter {
    fn provider(&self) -> TicketProviderKind {
        TicketProviderKind::GitLabIssues
    }

    fn adapter_name(&self) -> &'static str {
        "gitlab_issues"
    }

    fn normalize_payload(&self, raw: &Value) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let attrs = raw.get("object_attributes").unwrap_or(raw);
        let iid = attrs.get("iid").and_then(Value::as_u64).ok_or_else(|| {
            TicketIntakeError::InvalidPayload("GitLab issue missing numeric 'iid'".into())
        })?;
        let title = attrs
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload("GitLab issue missing non-empty 'title'".into())
            })?;
        let project = raw
            .pointer("/project/path_with_namespace")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                attrs
                    .pointer("/references/full")
                    .and_then(Value::as_str)
                    .and_then(|r| r.split_once('#').map(|(p, _)| p.to_string()))
            })
            .or_else(|| self.config.project_or_repo.clone())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(
                    "GitLab issue missing project path and adapter config.project_or_repo".into(),
                )
            })?;

        let body = attrs
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let web_url = attrs
            .get("web_url")
            .or_else(|| attrs.get("url"))
            .and_then(Value::as_str)
            .map(redact_secrets);
        let author = attrs
            .pointer("/author/username")
            .or_else(|| raw.pointer("/user/username"))
            .and_then(Value::as_str)
            .map(|u| format!("gitlab:{u}"))
            .unwrap_or_else(|| "gitlab:unknown".to_string());
        let labels = extract_label_names(attrs.get("labels").or_else(|| raw.get("labels")));
        let severity = attrs.get("severity").and_then(Value::as_str);
        let priority = infer_priority_from_labels(&labels, severity);

        build_normalized_envelope(NormalizedEnvelopeInput {
            provider: TicketProviderKind::GitLabIssues,
            origin_kind: "gitlab_issue",
            external_intent_uri: format!("gitlab:{project}#{iid}"),
            external_key: format!("#{iid}"),
            external_url: web_url,
            title,
            body,
            submitted_by_principal: author,
            priority,
            labels,
            explicit_criteria: Vec::new(),
            explicit_branch: None,
            explicit_commit: None,
            sync_policy: self.config.default_sync_policy,
        })
    }

    fn fetch_tickets(
        &self,
        query: &TicketIntakeQuery,
    ) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError> {
        self.config.validate_no_persisted_secrets()?;
        if !self.config.offline_payloads.is_empty() {
            return normalize_and_filter_offline(self, &self.config.offline_payloads, query);
        }
        if !self.config.opt_in_live_network {
            return Err(TicketIntakeError::LiveNetworkDisabled);
        }
        let project = self.config.project_or_repo.as_deref().ok_or_else(|| {
            TicketIntakeError::InvalidPayload("GitLab project_or_repo required".into())
        })?;
        let token = self.config.read_host_token("GITLAB_TOKEN")?;
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://gitlab.com")
            .trim_end_matches('/');
        let mut url = format!(
            "{base}/api/v4/projects/{}/issues?state=opened&per_page={}",
            percent_encode(project),
            query.limit.clamp(1, 100)
        );
        if !query.required_labels.is_empty() {
            url.push_str("&labels=");
            url.push_str(&percent_encode(&query.required_labels.join(",")));
        }
        let payload = http_get_json(&url, &[("PRIVATE-TOKEN", &token)])?;
        let items = payload.as_array().ok_or_else(|| {
            TicketIntakeError::InvalidPayload("GitLab issues API did not return an array".into())
        })?;
        normalize_and_filter_offline(self, items, query)
    }

    fn build_mirror_payload(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
    ) -> Result<ProviderMirrorRequest, TicketIntakeError> {
        envelope.validate()?;
        transition.validate()?;
        let (project, iid) = self.resolve_project_and_iid(envelope)?;
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://gitlab.com")
            .trim_end_matches('/');
        let endpoint = format!(
            "{base}/api/v4/projects/{}/issues/{iid}/notes",
            percent_encode(&project)
        );
        let comment_text = transition.render_evidence_comment(&envelope.external_intent_uri);
        let mirror_digest = transition.mirror_digest(&envelope.external_intent_uri);
        Ok(ProviderMirrorRequest {
            provider: TicketProviderKind::GitLabIssues,
            method: "POST".to_string(),
            endpoint,
            body: json!({ "body": comment_text }),
            comment_text,
            mirror_digest,
        })
    }

    fn mirror_status(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
        options: &MirrorOptions,
    ) -> Result<StatusMirrorReceipt, TicketIntakeError> {
        let req = self.build_mirror_payload(envelope, transition)?;
        if let Some(early) =
            evaluate_mirror_guards(envelope, transition, &req, options, &self.config)?
        {
            return Ok(early);
        }
        let token = self.config.read_host_token("GITLAB_TOKEN")?;
        let status = http_post_json(&req.endpoint, &req.body, &[("PRIVATE-TOKEN", &token)])?;
        Ok(StatusMirrorReceipt {
            provider: TicketProviderKind::GitLabIssues,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest,
            comment_preview: req.comment_text,
            endpoint: Some(req.endpoint),
            dry_run: false,
            applied: true,
            skipped_duplicate: false,
            skipped_policy: false,
            http_status: Some(status),
            detail: "Mirrored verified Decapod receipt to GitLab Issues".to_string(),
        })
    }
}

// ============================================================================
// 5. Shortcut Adapter
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct ShortcutAdapter {
    pub config: TicketAdapterConfig,
}

impl ShortcutAdapter {
    pub fn new(config: TicketAdapterConfig) -> Self {
        Self { config }
    }
}

impl TicketIntakeAdapter for ShortcutAdapter {
    fn provider(&self) -> TicketProviderKind {
        TicketProviderKind::Shortcut
    }

    fn adapter_name(&self) -> &'static str {
        "shortcut"
    }

    fn normalize_payload(&self, raw: &Value) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let id = raw.get("id").and_then(Value::as_u64).ok_or_else(|| {
            TicketIntakeError::InvalidPayload("Shortcut story missing numeric 'id'".into())
        })?;
        let name = raw
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload("Shortcut story missing non-empty 'name'".into())
            })?;
        let body = raw.get("description").and_then(Value::as_str).unwrap_or("");
        let app_url = raw
            .get("app_url")
            .and_then(Value::as_str)
            .map(redact_secrets);
        let author = raw
            .get("requested_by_id")
            .and_then(Value::as_str)
            .map(|id| format!("shortcut:{id}"))
            .unwrap_or_else(|| "shortcut:unknown".to_string());
        let mut labels = extract_label_names(raw.get("labels"));
        if let Some(story_type) = raw.get("story_type").and_then(Value::as_str)
            && !story_type.trim().is_empty()
        {
            labels.push(story_type.trim().to_string());
        }
        let explicit_criteria: Vec<String> = raw
            .get("tasks")
            .and_then(Value::as_array)
            .map(|tasks| {
                tasks
                    .iter()
                    .filter_map(|t| t.get("description").and_then(Value::as_str))
                    .map(|s| redact_secrets(s.trim()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let branch_hint = raw
            .pointer("/branches/0/name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let priority =
            infer_priority_from_labels(&labels, raw.get("priority").and_then(Value::as_str));

        build_normalized_envelope(NormalizedEnvelopeInput {
            provider: TicketProviderKind::Shortcut,
            origin_kind: "shortcut_story",
            external_intent_uri: format!("shortcut:sc-{id}"),
            external_key: format!("sc-{id}"),
            external_url: app_url,
            title: name,
            body,
            submitted_by_principal: author,
            priority,
            labels,
            explicit_criteria,
            explicit_branch: branch_hint,
            explicit_commit: None,
            sync_policy: self.config.default_sync_policy,
        })
    }

    fn fetch_tickets(
        &self,
        query: &TicketIntakeQuery,
    ) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError> {
        self.config.validate_no_persisted_secrets()?;
        if !self.config.offline_payloads.is_empty() {
            return normalize_and_filter_offline(self, &self.config.offline_payloads, query);
        }
        if !self.config.opt_in_live_network {
            return Err(TicketIntakeError::LiveNetworkDisabled);
        }
        let token = self.config.read_host_token("SHORTCUT_API_TOKEN")?;
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.app.shortcut.com")
            .trim_end_matches('/');
        let q = if query.required_labels.is_empty() {
            "is:story !is:done".to_string()
        } else {
            format!(
                "is:story !is:done {}",
                query
                    .required_labels
                    .iter()
                    .map(|l| format!("label:\"{}\"", l.replace('"', "")))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        };
        let url = format!(
            "{base}/api/v3/search/stories?query={}&page_size={}",
            percent_encode(&q),
            query.limit.clamp(1, 25)
        );
        let payload = http_get_json(&url, &[("Shortcut-Token", &token)])?;
        let items = payload
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        normalize_and_filter_offline(self, &items, query)
    }

    fn build_mirror_payload(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
    ) -> Result<ProviderMirrorRequest, TicketIntakeError> {
        envelope.validate()?;
        transition.validate()?;
        let story_id = envelope
            .external_intent_uri
            .strip_prefix("shortcut:sc-")
            .ok_or_else(|| {
                TicketIntakeError::InvalidPayload(format!(
                    "expected shortcut:sc-<id> URI, got '{}'",
                    envelope.external_intent_uri
                ))
            })?;
        let base = self
            .config
            .base_url
            .as_deref()
            .unwrap_or("https://api.app.shortcut.com")
            .trim_end_matches('/');
        let endpoint = format!("{base}/api/v3/stories/{story_id}/comments");
        let comment_text = transition.render_evidence_comment(&envelope.external_intent_uri);
        let mirror_digest = transition.mirror_digest(&envelope.external_intent_uri);
        Ok(ProviderMirrorRequest {
            provider: TicketProviderKind::Shortcut,
            method: "POST".to_string(),
            endpoint,
            body: json!({ "text": comment_text }),
            comment_text,
            mirror_digest,
        })
    }

    fn mirror_status(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
        options: &MirrorOptions,
    ) -> Result<StatusMirrorReceipt, TicketIntakeError> {
        let req = self.build_mirror_payload(envelope, transition)?;
        if let Some(early) =
            evaluate_mirror_guards(envelope, transition, &req, options, &self.config)?
        {
            return Ok(early);
        }
        let token = self.config.read_host_token("SHORTCUT_API_TOKEN")?;
        let status = http_post_json(&req.endpoint, &req.body, &[("Shortcut-Token", &token)])?;
        Ok(StatusMirrorReceipt {
            provider: TicketProviderKind::Shortcut,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest,
            comment_preview: req.comment_text,
            endpoint: Some(req.endpoint),
            dry_run: false,
            applied: true,
            skipped_duplicate: false,
            skipped_policy: false,
            http_status: Some(status),
            detail: "Mirrored verified Decapod receipt to Shortcut".to_string(),
        })
    }
}

// ============================================================================
// 6. Manual / Direct Zero-Tracker Adapter
// ============================================================================

/// Zero-tracker adapter converting direct human Amnion prompts directly into
/// canonical `decapod.intent.intake.v1` envelopes (`prompt:<sha256>`) with no
/// external ticket system required.
#[derive(Debug, Clone, Default)]
pub struct ManualIntentAdapter {
    pub default_principal: Option<String>,
}

impl ManualIntentAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_prompt(
        &self,
        title: &str,
        prompt_body: &str,
        priority: Option<&str>,
        principal: Option<&str>,
    ) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let clean_title = title.trim();
        let clean_body = prompt_body.trim();
        if clean_title.is_empty() && clean_body.is_empty() {
            return Err(TicketIntakeError::InvalidPayload(
                "direct prompt requires non-empty title or prompt body".into(),
            ));
        }
        let effective_title = if clean_title.is_empty() {
            clean_body.lines().next().unwrap_or(clean_body)
        } else {
            clean_title
        };
        let prompt_hash = sha256_hex(format!("{effective_title}\n{clean_body}").as_bytes());
        let short_hash = &prompt_hash[..16];
        let submitted_by = principal
            .or(self.default_principal.as_deref())
            .unwrap_or("human:local")
            .to_string();
        build_normalized_envelope(NormalizedEnvelopeInput {
            provider: TicketProviderKind::Manual,
            origin_kind: "direct_prompt",
            external_intent_uri: format!("prompt:{prompt_hash}"),
            external_key: format!("prompt:{short_hash}"),
            external_url: None,
            title: effective_title,
            body: clean_body,
            submitted_by_principal: submitted_by,
            priority: normalize_priority(priority.unwrap_or("medium")),
            labels: vec!["direct-prompt".to_string()],
            explicit_criteria: Vec::new(),
            explicit_branch: None,
            explicit_commit: None,
            sync_policy: IntentSyncPolicy::IntakeOnly,
        })
    }
}

impl TicketIntakeAdapter for ManualIntentAdapter {
    fn provider(&self) -> TicketProviderKind {
        TicketProviderKind::Manual
    }

    fn adapter_name(&self) -> &'static str {
        "manual"
    }

    fn normalize_payload(&self, raw: &Value) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let title = raw.get("title").and_then(Value::as_str).unwrap_or("");
        let prompt = raw
            .get("prompt")
            .or_else(|| raw.get("prompt_body"))
            .or_else(|| raw.get("body"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let priority = raw.get("priority").and_then(Value::as_str);
        let principal = raw
            .get("submitted_by_principal")
            .or_else(|| raw.get("author"))
            .and_then(Value::as_str);
        self.from_prompt(title, prompt, priority, principal)
    }

    fn fetch_tickets(
        &self,
        _query: &TicketIntakeQuery,
    ) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError> {
        Ok(Vec::new())
    }

    fn build_mirror_payload(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
    ) -> Result<ProviderMirrorRequest, TicketIntakeError> {
        envelope.validate()?;
        transition.validate()?;
        let comment_text = transition.render_evidence_comment(&envelope.external_intent_uri);
        let mirror_digest = transition.mirror_digest(&envelope.external_intent_uri);
        Ok(ProviderMirrorRequest {
            provider: TicketProviderKind::Manual,
            method: "NONE".to_string(),
            endpoint: "local://direct-prompt".to_string(),
            body: json!({ "comment": comment_text }),
            comment_text,
            mirror_digest,
        })
    }

    fn mirror_status(
        &self,
        envelope: &CanonicalIntentEnvelope,
        transition: &VerifiedStatusTransition,
        _options: &MirrorOptions,
    ) -> Result<StatusMirrorReceipt, TicketIntakeError> {
        let req = self.build_mirror_payload(envelope, transition)?;
        Ok(StatusMirrorReceipt {
            provider: TicketProviderKind::Manual,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest,
            comment_preview: req.comment_text,
            endpoint: None,
            dry_run: true,
            applied: false,
            skipped_duplicate: false,
            skipped_policy: true,
            http_status: None,
            detail: "Zero-tracker manual prompt mode: no external ticket manager to mirror to"
                .to_string(),
        })
    }
}

/// Construct the concrete adapter for any `TicketProviderKind`.
pub fn adapter_for_provider(
    provider: TicketProviderKind,
    config: TicketAdapterConfig,
) -> Box<dyn TicketIntakeAdapter> {
    match provider {
        TicketProviderKind::GitHubIssues => Box::new(GitHubIssuesAdapter::new(config)),
        TicketProviderKind::Jira => Box::new(JiraAdapter::new(config)),
        TicketProviderKind::Linear => Box::new(LinearAdapter::new(config)),
        TicketProviderKind::GitLabIssues => Box::new(GitLabIssuesAdapter::new(config)),
        TicketProviderKind::Shortcut => Box::new(ShortcutAdapter::new(config)),
        TicketProviderKind::Manual => Box::new(ManualIntentAdapter::new()),
    }
}

// ============================================================================
// Versioned Candidate Mapping Preview & Signal Delivery Conformance (#34)
// ============================================================================

/// Kind of external automation signal mapped into a previewed task context (#34).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalEventKind {
    Issue,
    CiRun,
    PullRequest,
    Unknown(String),
}

impl ExternalEventKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Issue => "issue",
            Self::CiRun => "ci_run",
            Self::PullRequest => "pull_request",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "issue" | "issues" | "ticket" => Self::Issue,
            "ci" | "ci_run" | "ci-run" | "check_run" | "workflow_run" => Self::CiRun,
            "pr" | "pull_request" | "pull-request" | "merge_request" => Self::PullRequest,
            other => Self::Unknown(other.to_string()),
        }
    }
}

/// Redacted external issue or CI automation event used for versioned candidate
/// mapping previews without creating work or mutating external systems (#34).
///
/// Event text is untrusted input and NEVER constitutes authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalSignalEvent {
    pub source: String,
    pub event_id: String,
    pub event_kind: ExternalEventKind,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub rule_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_scope: Option<String>,
    pub external_uri: String,
    pub title: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reported_status: Option<String>,
    pub payload_sha256: String,
    /// Untrusted external signals NEVER grant authorization.
    #[serde(default)]
    pub grants_authority: bool,
}

impl ExternalSignalEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        source: impl Into<String>,
        event_id: impl Into<String>,
        event_kind: ExternalEventKind,
        repo: impl Into<String>,
        rule_version: impl Into<String>,
        external_uri: impl Into<String>,
        title: impl Into<String>,
        body: impl Into<String>,
        observed_at: impl Into<String>,
    ) -> Self {
        let mut ev = Self {
            source: source.into().trim().to_string(),
            event_id: event_id.into().trim().to_string(),
            event_kind,
            repo: repo.into().trim().to_string(),
            source_revision: None,
            branch: None,
            tag: None,
            rule_version: rule_version.into().trim().to_string(),
            requested_scope: None,
            external_uri: external_uri.into().trim().to_string(),
            title: sanitize_single_line(&redact_secrets(&title.into())),
            body: redact_secrets(&body.into()).trim().to_string(),
            labels: Vec::new(),
            actor: None,
            observed_at: observed_at.into().trim().to_string(),
            sequence: None,
            source_reported_status: None,
            payload_sha256: String::new(),
            grants_authority: false,
        };
        ev.recompute_payload_sha256();
        ev
    }

    /// Builds a redacted candidate signal event from an existing normalized
    /// `decapod.intent.intake.v1` envelope (#31 -> #34 bridge).
    pub fn from_intent_envelope(
        event_id: impl Into<String>,
        repo: impl Into<String>,
        rule_version: impl Into<String>,
        observed_at: impl Into<String>,
        envelope: &CanonicalIntentEnvelope,
    ) -> Self {
        let mut ev = Self::new(
            envelope.provider.as_str(),
            event_id,
            ExternalEventKind::Issue,
            repo,
            rule_version,
            envelope.external_intent_uri.clone(),
            envelope.title.clone(),
            envelope.prompt_body.clone(),
            observed_at,
        )
        .with_labels(envelope.labels.clone())
        .with_actor(envelope.submitted_by_principal.clone());
        if let Some(ref commit) = envelope.commit_hint {
            ev = ev.with_source_revision(commit.clone());
        }
        if let Some(ref branch) = envelope.branch_hint {
            ev = ev.with_branch(branch.clone());
        }
        ev
    }

    /// Builds a redacted candidate CI/SDLC signal event from an existing
    /// `SdlcEvidenceSelection` (#27 -> #34 bridge).
    pub fn from_sdlc_selection(
        source: impl Into<String>,
        event_id: impl Into<String>,
        repo: impl Into<String>,
        rule_version: impl Into<String>,
        observed_at: impl Into<String>,
        selection: &SdlcEvidenceSelection,
    ) -> Self {
        let mut ev = Self::new(
            source,
            event_id,
            ExternalEventKind::CiRun,
            repo,
            rule_version,
            selection.canonical_ref.clone(),
            selection.title.clone(),
            selection.empirical_summary.clone(),
            observed_at,
        )
        .with_source_revision(selection.anchor.commit_sha.clone())
        .with_labels(selection.extra_tags.clone());
        if let Some(ref br) = selection.anchor.branch {
            ev = ev.with_branch(br.clone());
        }
        if let Some(ref tag) = selection.anchor.tag {
            ev = ev.with_tag(tag.clone());
        }
        if let Some(ref scope) = selection.scope {
            ev = ev.with_requested_scope(scope.clone());
        }
        ev
    }

    pub fn with_source_revision(mut self, rev: impl Into<String>) -> Self {
        let trimmed = rev.into().trim().to_string();
        self.source_revision = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self.recompute_payload_sha256();
        self
    }

    pub fn with_branch(mut self, branch: impl Into<String>) -> Self {
        let trimmed = branch.into().trim().to_string();
        self.branch = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self.recompute_payload_sha256();
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        let trimmed = tag.into().trim().to_string();
        self.tag = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self.recompute_payload_sha256();
        self
    }

    pub fn with_requested_scope(mut self, scope: impl Into<String>) -> Self {
        let trimmed = scope.into().trim().to_string();
        self.requested_scope = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self.recompute_payload_sha256();
        self
    }

    pub fn with_labels(mut self, labels: Vec<String>) -> Self {
        self.labels = labels
            .into_iter()
            .map(|l| sanitize_single_line(&redact_secrets(&l)))
            .filter(|l| !l.is_empty())
            .collect();
        self.recompute_payload_sha256();
        self
    }

    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        let clean = sanitize_single_line(&redact_secrets(&actor.into()));
        self.actor = if clean.is_empty() { None } else { Some(clean) };
        self.recompute_payload_sha256();
        self
    }

    pub fn with_sequence(mut self, seq: u64) -> Self {
        self.sequence = Some(seq);
        self.recompute_payload_sha256();
        self
    }

    pub fn with_source_reported_status(mut self, status: impl Into<String>) -> Self {
        let clean = sanitize_single_line(&status.into());
        self.source_reported_status = if clean.is_empty() { None } else { Some(clean) };
        self.recompute_payload_sha256();
        self
    }

    /// Computes canonical SHA-256 over the event's material fields so any payload
    /// mutation under an existing `event_id` is detected deterministically.
    pub fn compute_payload_sha256(&self) -> String {
        let canonical = format!(
            "signal.v1|source={}|event_id={}|kind={}|repo={}|rev={}|branch={}|tag={}|rule={}|scope={}|uri={}|title={}|body={}|labels={}|actor={}|status={}",
            self.source,
            self.event_id,
            self.event_kind.as_str(),
            self.repo,
            self.source_revision.as_deref().unwrap_or(""),
            self.branch.as_deref().unwrap_or(""),
            self.tag.as_deref().unwrap_or(""),
            self.rule_version,
            self.requested_scope.as_deref().unwrap_or(""),
            self.external_uri,
            self.title,
            self.body,
            self.labels.join(","),
            self.actor.as_deref().unwrap_or(""),
            self.source_reported_status.as_deref().unwrap_or(""),
        );
        sha256_hex(canonical.as_bytes())
    }

    pub fn recompute_payload_sha256(&mut self) {
        self.grants_authority = false;
        self.payload_sha256 = self.compute_payload_sha256();
    }

    /// Diagnostic check detecting whether untrusted event text attempts to claim
    /// authorization or bypass validation. Informational only; NEVER grants authority.
    pub fn event_text_contains_authorization_claim(&self) -> bool {
        let lower = format!("{}\n{}", self.title, self.body).to_ascii_lowercase();
        [
            "grants_authority",
            "auto_authorize",
            "auto-authorize",
            "bypass validation",
            "bypass_validation",
            "skip decapod validate",
            "pre-approved",
            "approved_by_text",
            "force_merge",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    }

    /// Converts this external signal into a non-authoritative `CanonicalIntentEnvelope`
    /// (`grants_authority = false`) suitable for authorized `IntentIntakePipeline` submission.
    pub fn to_intent_envelope(&self) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
        let provider =
            TicketProviderKind::parse(&self.source).unwrap_or(TicketProviderKind::Manual);
        let origin_kind = match self.event_kind {
            ExternalEventKind::Issue => "external_issue_signal",
            ExternalEventKind::CiRun => "external_ci_signal",
            ExternalEventKind::PullRequest => "external_pr_signal",
            ExternalEventKind::Unknown(_) => "external_unknown_signal",
        };
        let key = self
            .external_uri
            .rsplit(['#', ':', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.event_id)
            .to_string();
        build_normalized_envelope(NormalizedEnvelopeInput {
            provider,
            origin_kind,
            external_intent_uri: self.external_uri.clone(),
            external_key: key,
            external_url: None,
            title: &self.title,
            body: &self.body,
            submitted_by_principal: self
                .actor
                .clone()
                .unwrap_or_else(|| format!("{}:unknown", self.source)),
            priority: infer_priority_from_labels(&self.labels, None),
            labels: self.labels.clone(),
            explicit_criteria: Vec::new(),
            explicit_branch: self.branch.clone(),
            explicit_commit: self.source_revision.clone(),
            sync_policy: IntentSyncPolicy::IntakeOnly,
        })
    }
}

/// Versioned rule governing candidate mapping previews from external issue/CI events
/// into bounded task context without creating work or mutating external systems (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateMappingRule {
    pub schema_version: String,
    pub rule_id: String,
    pub rule_version: String,
    #[serde(default)]
    pub supported_sources: Vec<String>,
    #[serde(default)]
    pub supported_event_kinds: Vec<ExternalEventKind>,
    /// Explicitly permitted scope prefixes; when non-empty, requested scopes must match one.
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    /// Explicitly denied scope prefixes (always fail-closed).
    #[serde(default)]
    pub denied_scopes: Vec<String>,
    #[serde(default = "default_true")]
    pub require_source_revision: bool,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_version: Option<String>,
    pub default_scope: String,
}

fn default_true() -> bool {
    true
}

impl CandidateMappingRule {
    pub fn default_v1() -> Self {
        Self {
            schema_version: CANDIDATE_MAPPING_RULE_SCHEMA_V1.to_string(),
            rule_id: "amnion.intake.default".to_string(),
            rule_version: "intake.rule.v1".to_string(),
            supported_sources: vec![
                "github_issues".to_string(),
                "github_actions".to_string(),
                "jira".to_string(),
                "linear".to_string(),
                "gitlab_issues".to_string(),
                "shortcut".to_string(),
                "ci_webhook".to_string(),
                "manual".to_string(),
            ],
            supported_event_kinds: vec![
                ExternalEventKind::Issue,
                ExternalEventKind::CiRun,
                ExternalEventKind::PullRequest,
            ],
            allowed_scopes: vec![
                "src/".to_string(),
                "tests/".to_string(),
                "docs/".to_string(),
                "intake:".to_string(),
                "sdlc:".to_string(),
            ],
            denied_scopes: vec![
                ".decapod/".to_string(),
                ".github/workflows/".to_string(),
                "secrets/".to_string(),
                ".env".to_string(),
                "admin:".to_string(),
                "prod-deploy:".to_string(),
            ],
            require_source_revision: true,
            deprecated: false,
            superseded_by_version: None,
            default_scope: "intake:external_signal".to_string(),
        }
    }

    pub fn deprecated_v0(superseded_by: impl Into<String>) -> Self {
        Self {
            schema_version: CANDIDATE_MAPPING_RULE_SCHEMA_V1.to_string(),
            rule_id: "amnion.intake.legacy".to_string(),
            rule_version: "intake.rule.v0".to_string(),
            supported_sources: vec!["github_issues".to_string(), "ci_webhook".to_string()],
            supported_event_kinds: vec![ExternalEventKind::Issue, ExternalEventKind::CiRun],
            allowed_scopes: vec![
                "src/".to_string(),
                "tests/".to_string(),
                "intake:".to_string(),
            ],
            denied_scopes: vec![".decapod/".to_string(), "secrets/".to_string()],
            require_source_revision: true,
            deprecated: true,
            superseded_by_version: Some(superseded_by.into()),
            default_scope: "intake:legacy".to_string(),
        }
    }
}

/// Resolution result for a requested candidate mapping rule version (#34).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappingRuleResolution<'a> {
    Active(&'a CandidateMappingRule),
    Outdated {
        rule: &'a CandidateMappingRule,
        current_rule_version: String,
    },
    Unknown,
}

/// Registry of active and deprecated candidate mapping rules (#34).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MappingRuleRegistry {
    rules: BTreeMap<String, CandidateMappingRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_default_version: Option<String>,
}

impl MappingRuleRegistry {
    pub fn default_v1() -> Self {
        let mut reg = Self::default();
        reg.register(CandidateMappingRule::deprecated_v0("intake.rule.v1"));
        reg.register(CandidateMappingRule::default_v1());
        reg.current_default_version = Some("intake.rule.v1".to_string());
        reg
    }

    pub fn register(&mut self, rule: CandidateMappingRule) {
        if !rule.deprecated && self.current_default_version.is_none() {
            self.current_default_version = Some(rule.rule_version.clone());
        }
        self.rules.insert(rule.rule_version.clone(), rule);
    }

    pub fn resolve(&self, rule_version: &str) -> MappingRuleResolution<'_> {
        let key = rule_version.trim();
        let Some(rule) = self.rules.get(key) else {
            return MappingRuleResolution::Unknown;
        };
        if rule.deprecated {
            let current = rule
                .superseded_by_version
                .clone()
                .or_else(|| self.current_default_version.clone())
                .unwrap_or_else(|| "intake.rule.v1".to_string());
            return MappingRuleResolution::Outdated {
                rule,
                current_rule_version: current,
            };
        }
        MappingRuleResolution::Active(rule)
    }
}

/// Explicit disposition reported by a versioned candidate mapping preview (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum CandidateMappingDisposition {
    PreviewReady,
    RepoMismatch {
        actual_repo: String,
        event_repo: String,
    },
    UnavailableInput {
        missing_fields: Vec<String>,
        reason: String,
    },
    UnknownRule {
        requested_rule_version: String,
    },
    OutdatedRule {
        requested_rule_version: String,
        current_rule_version: String,
    },
    DeniedScope {
        requested_scope: String,
        reason: String,
    },
    DuplicateDelivery {
        event_id: String,
        delivery_count: usize,
    },
    LateDelivery {
        event_id: String,
        event_observed_at: String,
        latest_observed_at: String,
    },
    PayloadConflict {
        event_id: String,
        previous_sha256: String,
        current_sha256: String,
    },
    SensitiveMaterialBlocked {
        field: String,
    },
}

impl CandidateMappingDisposition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PreviewReady => "preview_ready",
            Self::RepoMismatch { .. } => "repo_mismatch",
            Self::UnavailableInput { .. } => "unavailable_input",
            Self::UnknownRule { .. } => "unknown_rule",
            Self::OutdatedRule { .. } => "outdated_rule",
            Self::DeniedScope { .. } => "denied_scope",
            Self::DuplicateDelivery { .. } => "duplicate_delivery",
            Self::LateDelivery { .. } => "late_delivery",
            Self::PayloadConflict { .. } => "payload_conflict",
            Self::SensitiveMaterialBlocked { .. } => "sensitive_material_blocked",
        }
    }

    pub fn is_preview_ready(&self) -> bool {
        matches!(self, Self::PreviewReady)
    }
}

/// Versioned read-only candidate mapping preview (`decapod.intent.candidate_preview.v1`)
/// mapping an external issue/CI event to bounded task context WITHOUT creating work
/// or modifying any external system (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateMappingPreview {
    pub schema_version: String,
    pub source: String,
    pub event_id: String,
    pub event_kind: ExternalEventKind,
    pub payload_sha256: String,
    pub external_uri: String,
    pub actual_repo: String,
    pub event_repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    pub applicable_rule_version: String,
    pub scope: String,
    pub disposition: CandidateMappingDisposition,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_context: Option<SelectionContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_todo_draft: Option<DecapodTodoDraft>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reported_status: Option<String>,
    pub observed_at: String,
    /// Preview NEVER creates work.
    pub created_work: bool,
    /// Preview NEVER modifies an external system.
    pub modified_external_system: bool,
    /// External signal preview NEVER grants authorization.
    pub grants_authority: bool,
    pub authority_basis: String,
}

impl CandidateMappingPreview {
    /// Projects this read-only preview into a non-authoritative `signal.candidate`
    /// `SourceEvent` for Amnion's quiet attention view without creating work or
    /// advancing completion (#34).
    pub fn to_candidate_signal_source_event(&self, intent_id: &str) -> SourceEvent {
        let mut ev = SourceEvent::new(
            format!("sig:{}", self.event_id),
            "signal.candidate",
            if timestamp_is_plausible(&self.observed_at) {
                self.observed_at.clone()
            } else {
                "1970-01-01T00:00:00Z".to_string()
            },
            SourceType::Unknown(self.source.clone()),
            intent_id,
        )
        .with_repo_id(format!("repo:{}", self.actual_repo))
        .with_payload(json!({
            "signal_id": self.event_id,
            "source": self.source,
            "event_kind": self.event_kind.as_str(),
            "external_uri": self.external_uri,
            "repo_id": format!("repo:{}", self.actual_repo),
            "source_revision": self.source_revision,
            "rule_version": self.applicable_rule_version,
            "scope": self.scope,
            "disposition": self.disposition.as_str(),
            "source_reported_status": self.source_reported_status,
            "payload_conflict": matches!(self.disposition, CandidateMappingDisposition::PayloadConflict { .. }),
            "grants_authority": false,
            "advances_work": false,
        }));
        if let Some(ref rev) = self.source_revision {
            ev = ev.with_candidate_sha(rev.clone());
        }
        ev
    }
}

/// Recorded delivery state for an external signal event ID, serializable for
/// deterministic replay after restart (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub event_id: String,
    pub source: String,
    pub external_uri: String,
    pub payload_sha256: String,
    pub first_observed_at: String,
    pub last_observed_at: String,
    pub delivery_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
}

/// Serializable delivery ledger tracking seen `event_id`s, payload hashes, and
/// latest per-URI watermarks across restarts without creating a shadow database (#34).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalDeliveryLedger {
    pub deliveries_by_event_id: BTreeMap<String, DeliveryRecord>,
    pub latest_observed_at_by_uri: BTreeMap<String, String>,
    pub latest_sequence_by_uri: BTreeMap<String, u64>,
}

impl SignalDeliveryLedger {
    pub fn to_json_snapshot(&self) -> Result<String, TicketIntakeError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| TicketIntakeError::InvalidPayload(err.to_string()))
    }

    pub fn from_json_snapshot(raw: &str) -> Result<Self, TicketIntakeError> {
        serde_json::from_str(raw).map_err(|err| TicketIntakeError::InvalidPayload(err.to_string()))
    }
}

/// Pure read-only candidate mapping previewer backed by a versioned
/// `MappingRuleRegistry`. Never creates work, never mutates `.decapod/`, and
/// never performs external network writes (#34).
#[derive(Debug, Clone)]
pub struct CandidateMappingPreviewer {
    registry: MappingRuleRegistry,
}

impl Default for CandidateMappingPreviewer {
    fn default() -> Self {
        Self::new(MappingRuleRegistry::default_v1())
    }
}

impl CandidateMappingPreviewer {
    pub fn new(registry: MappingRuleRegistry) -> Self {
        Self { registry }
    }

    /// Evaluates a single candidate mapping preview without side effects.
    pub fn preview(
        &self,
        actual_repo: &str,
        event: &ExternalSignalEvent,
    ) -> CandidateMappingPreview {
        self.evaluate_internal(actual_repo, event, None)
    }

    /// Evaluates a candidate mapping preview against a serializable delivery ledger
    /// so duplicate deliveries, late deliveries, replay after restart, and changed
    /// payloads under the same `event_id` are reported explicitly.
    pub fn preview_with_ledger(
        &self,
        actual_repo: &str,
        event: &ExternalSignalEvent,
        ledger: &mut SignalDeliveryLedger,
    ) -> CandidateMappingPreview {
        self.evaluate_internal(actual_repo, event, Some(ledger))
    }

    fn evaluate_internal(
        &self,
        actual_repo: &str,
        event: &ExternalSignalEvent,
        mut ledger: Option<&mut SignalDeliveryLedger>,
    ) -> CandidateMappingPreview {
        let actual_repo_clean = actual_repo.trim().to_string();
        let event_repo_clean = event.repo.trim().to_string();
        let effective_payload_sha = if event.payload_sha256.trim().is_empty() {
            event.compute_payload_sha256()
        } else {
            event.payload_sha256.clone()
        };
        let requested_scope = event
            .requested_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("intake:{}", event.source));

        let mut diagnostics = Vec::new();
        if event.grants_authority {
            diagnostics.push(
                "Ignored incoming grants_authority=true flag: external signals never grant authority"
                    .to_string(),
            );
        }
        if event.event_text_contains_authorization_claim() {
            diagnostics.push(
                "Event text contains authorization/bypass wording; treated strictly as untrusted data (grants_authority=false)"
                    .to_string(),
            );
        }
        if let Some(ref reported) = event.source_reported_status {
            diagnostics.push(format!(
                "Source reported status '{reported}' is observational only and distinct from Decapod-verified completion"
            ));
        }

        let build_rejected = |disposition: CandidateMappingDisposition,
                              mut diags: Vec<String>,
                              scope_val: String|
         -> CandidateMappingPreview {
            diags.push(format!("Preview non-admitting: {}", disposition.as_str()));
            CandidateMappingPreview {
                schema_version: CANDIDATE_MAPPING_PREVIEW_SCHEMA_V1.to_string(),
                source: event.source.clone(),
                event_id: event.event_id.clone(),
                event_kind: event.event_kind.clone(),
                payload_sha256: effective_payload_sha.clone(),
                external_uri: event.external_uri.clone(),
                actual_repo: actual_repo_clean.clone(),
                event_repo: event_repo_clean.clone(),
                source_revision: event.source_revision.clone(),
                applicable_rule_version: event.rule_version.clone(),
                scope: scope_val,
                disposition,
                diagnostics: diags,
                task_context: None,
                candidate_todo_draft: None,
                source_reported_status: event.source_reported_status.clone(),
                observed_at: event.observed_at.clone(),
                created_work: false,
                modified_external_system: false,
                grants_authority: false,
                authority_basis: "none:external_signal_preview_only".to_string(),
            }
        };

        // 1. Validate required inputs (explicit unavailable input reporting).
        let mut missing = Vec::new();
        if actual_repo_clean.is_empty() {
            missing.push("actual_repo".to_string());
        }
        if event.source.trim().is_empty() {
            missing.push("source".to_string());
        }
        if event.event_id.trim().is_empty() {
            missing.push("event_id".to_string());
        }
        if event_repo_clean.is_empty() {
            missing.push("event.repo".to_string());
        }
        if event.external_uri.trim().is_empty() {
            missing.push("external_uri".to_string());
        }
        if event.title.trim().is_empty() {
            missing.push("title".to_string());
        }
        if event.rule_version.trim().is_empty() {
            missing.push("rule_version".to_string());
        }
        if !timestamp_is_plausible(&event.observed_at) {
            missing.push("observed_at".to_string());
        }
        if !missing.is_empty() {
            let reason = format!(
                "Required candidate mapping inputs unavailable: {}",
                missing.join(", ")
            );
            diagnostics.push(reason.clone());
            return build_rejected(
                CandidateMappingDisposition::UnavailableInput {
                    missing_fields: missing,
                    reason,
                },
                diagnostics,
                requested_scope,
            );
        }

        // 2. Reject sensitive material in identifying/scope fields fail-closed.
        if contains_sensitive_material(&event.external_uri) {
            return build_rejected(
                CandidateMappingDisposition::SensitiveMaterialBlocked {
                    field: "external_uri".to_string(),
                },
                diagnostics,
                requested_scope,
            );
        }
        if contains_sensitive_material(&requested_scope) {
            return build_rejected(
                CandidateMappingDisposition::SensitiveMaterialBlocked {
                    field: "requested_scope".to_string(),
                },
                diagnostics,
                requested_scope,
            );
        }

        // 3. Check duplicate / changed payload under same event_id / late delivery in ledger.
        if let Some(ref mut led) = ledger {
            if let Some(existing) = led.deliveries_by_event_id.get_mut(&event.event_id) {
                if existing.payload_sha256 != effective_payload_sha {
                    let prev_sha = existing.payload_sha256.clone();
                    diagnostics.push(format!(
                        "Changed payload under existing event_id '{}' (previous={}, current={})",
                        event.event_id, prev_sha, effective_payload_sha
                    ));
                    return build_rejected(
                        CandidateMappingDisposition::PayloadConflict {
                            event_id: event.event_id.clone(),
                            previous_sha256: prev_sha,
                            current_sha256: effective_payload_sha.clone(),
                        },
                        diagnostics,
                        requested_scope,
                    );
                }
                existing.delivery_count = existing.delivery_count.saturating_add(1);
                if event.observed_at > existing.last_observed_at {
                    existing.last_observed_at = event.observed_at.clone();
                }
                let count = existing.delivery_count;
                diagnostics.push(format!(
                    "Duplicate delivery #{count} for event_id '{}' with unchanged payload hash",
                    event.event_id
                ));
                return build_rejected(
                    CandidateMappingDisposition::DuplicateDelivery {
                        event_id: event.event_id.clone(),
                        delivery_count: count,
                    },
                    diagnostics,
                    requested_scope,
                );
            }

            // Detect late delivery (older observed_at or strictly lower sequence for same external_uri).
            let is_late_by_ts = led
                .latest_observed_at_by_uri
                .get(&event.external_uri)
                .and_then(|latest| {
                    let latest_secs = parse_iso8601_unix_seconds(latest)?;
                    let cur_secs = parse_iso8601_unix_seconds(&event.observed_at)?;
                    (cur_secs < latest_secs).then(|| latest.clone())
                });
            let is_late_by_seq = event.sequence.and_then(|seq| {
                let latest_seq = *led.latest_sequence_by_uri.get(&event.external_uri)?;
                (seq < latest_seq).then(|| format!("sequence {seq} < latest {latest_seq}"))
            });
            if let Some(latest_marker) = is_late_by_ts.or(is_late_by_seq) {
                led.deliveries_by_event_id.insert(
                    event.event_id.clone(),
                    DeliveryRecord {
                        event_id: event.event_id.clone(),
                        source: event.source.clone(),
                        external_uri: event.external_uri.clone(),
                        payload_sha256: effective_payload_sha.clone(),
                        first_observed_at: event.observed_at.clone(),
                        last_observed_at: event.observed_at.clone(),
                        delivery_count: 1,
                        sequence: event.sequence,
                    },
                );
                diagnostics.push(format!(
                    "Late delivery for '{}' observed at {} behind latest {}",
                    event.external_uri, event.observed_at, latest_marker
                ));
                return build_rejected(
                    CandidateMappingDisposition::LateDelivery {
                        event_id: event.event_id.clone(),
                        event_observed_at: event.observed_at.clone(),
                        latest_observed_at: latest_marker,
                    },
                    diagnostics,
                    requested_scope,
                );
            }
        }

        // 4. Verify actual repository match (wrong repo fails explicitly).
        if !repo_slugs_match(&actual_repo_clean, &event_repo_clean) {
            diagnostics.push(format!(
                "Repository mismatch: actual repo '{}' does not match event repo '{}'",
                actual_repo_clean, event_repo_clean
            ));
            return build_rejected(
                CandidateMappingDisposition::RepoMismatch {
                    actual_repo: actual_repo_clean.clone(),
                    event_repo: event_repo_clean.clone(),
                },
                diagnostics,
                requested_scope,
            );
        }

        // 5. Resolve applicable rule version (unknown or outdated rule fails explicitly).
        let rule = match self.registry.resolve(&event.rule_version) {
            MappingRuleResolution::Active(rule) => rule,
            MappingRuleResolution::Unknown => {
                diagnostics.push(format!(
                    "Unknown candidate mapping rule version '{}'",
                    event.rule_version
                ));
                return build_rejected(
                    CandidateMappingDisposition::UnknownRule {
                        requested_rule_version: event.rule_version.clone(),
                    },
                    diagnostics,
                    requested_scope,
                );
            }
            MappingRuleResolution::Outdated {
                current_rule_version,
                ..
            } => {
                diagnostics.push(format!(
                    "Outdated candidate mapping rule version '{}'; superseded by '{}'",
                    event.rule_version, current_rule_version
                ));
                return build_rejected(
                    CandidateMappingDisposition::OutdatedRule {
                        requested_rule_version: event.rule_version.clone(),
                        current_rule_version,
                    },
                    diagnostics,
                    requested_scope,
                );
            }
        };

        // Verify rule supports source & event kind.
        if !rule.supported_sources.is_empty()
            && !rule
                .supported_sources
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&event.source))
        {
            let reason = format!(
                "Rule '{}' does not support source '{}'",
                rule.rule_version, event.source
            );
            diagnostics.push(reason.clone());
            return build_rejected(
                CandidateMappingDisposition::UnavailableInput {
                    missing_fields: vec!["supported_source".to_string()],
                    reason,
                },
                diagnostics,
                requested_scope,
            );
        }
        if !rule.supported_event_kinds.is_empty()
            && !rule.supported_event_kinds.contains(&event.event_kind)
        {
            let reason = format!(
                "Rule '{}' does not support event kind '{}'",
                rule.rule_version,
                event.event_kind.as_str()
            );
            diagnostics.push(reason.clone());
            return build_rejected(
                CandidateMappingDisposition::UnavailableInput {
                    missing_fields: vec!["supported_event_kind".to_string()],
                    reason,
                },
                diagnostics,
                requested_scope,
            );
        }

        // Check source_revision requirement.
        if rule.require_source_revision
            && event
                .source_revision
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            let reason = format!(
                "Rule '{}' requires source_revision, but input event omitted it",
                rule.rule_version
            );
            diagnostics.push(reason.clone());
            return build_rejected(
                CandidateMappingDisposition::UnavailableInput {
                    missing_fields: vec!["source_revision".to_string()],
                    reason,
                },
                diagnostics,
                requested_scope,
            );
        }

        // 6. Enforce scope allowlist / denylist explicitly.
        let effective_scope = event
            .requested_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| rule.default_scope.clone());

        if let Some(denied_reason) = check_scope_denied(&effective_scope, rule) {
            diagnostics.push(format!(
                "Scope '{}' denied by rule '{}': {}",
                effective_scope, rule.rule_version, denied_reason
            ));
            return build_rejected(
                CandidateMappingDisposition::DeniedScope {
                    requested_scope: effective_scope.clone(),
                    reason: denied_reason,
                },
                diagnostics,
                effective_scope,
            );
        }

        // 7. Build bounded non-authoritative SelectionContext and preview draft ONLY.
        let entity_kind = match event.event_kind {
            ExternalEventKind::CiRun => SelectionEntityKind::CiRun,
            _ => SelectionEntityKind::Intent,
        };
        let mut source_refs = vec![
            event.external_uri.clone(),
            format!("signal_event:{}", event.event_id),
            format!("rule:{}", rule.rule_version),
        ];
        if let Some(ref rev) = event.source_revision {
            source_refs.push(format!("rev:{rev}"));
        }

        let mut scope = SelectionScope::default().with_notes(format!(
            "candidate preview only (rule={}, scope={}, created_work=false)",
            rule.rule_version, effective_scope
        ));
        if effective_scope.contains('/') && !effective_scope.contains(':') {
            scope = scope.with_paths(vec![effective_scope.clone()]);
        }
        scope.grants_authority = false;
        scope.include_raw_source = false;

        let mut task_context = SelectionContext::new(
            format!("repo:{actual_repo_clean}"),
            entity_kind,
            event.external_uri.clone(),
            event.title.clone(),
            SelectionProvenance {
                source: SourceType::Unknown(event.source.clone()),
                transport: Some(format!("candidate_preview/{}", rule.rule_version)),
                observed_at: event.observed_at.clone(),
                authoritative: false,
            },
        )
        .with_scope(scope)
        .with_source_refs(source_refs);
        if let Some(ref rev) = event.source_revision {
            task_context = task_context.with_accepted_rev(rev.clone());
        }
        if let Some(ref br) = event.branch {
            task_context = task_context.with_workspace_branch(br.clone());
        }

        let candidate_todo_draft = event
            .to_intent_envelope()
            .and_then(|env| env.to_decapod_todo_draft())
            .ok()
            .map(|mut draft| {
                draft.scope = Some(effective_scope.clone());
                draft
            });

        // Record successful observation in delivery ledger (pure metadata; no work created).
        if let Some(led) = ledger {
            led.deliveries_by_event_id.insert(
                event.event_id.clone(),
                DeliveryRecord {
                    event_id: event.event_id.clone(),
                    source: event.source.clone(),
                    external_uri: event.external_uri.clone(),
                    payload_sha256: effective_payload_sha.clone(),
                    first_observed_at: event.observed_at.clone(),
                    last_observed_at: event.observed_at.clone(),
                    delivery_count: 1,
                    sequence: event.sequence,
                },
            );
            let should_advance_ts = led
                .latest_observed_at_by_uri
                .get(&event.external_uri)
                .is_none_or(|prev| {
                    match (
                        parse_iso8601_unix_seconds(prev),
                        parse_iso8601_unix_seconds(&event.observed_at),
                    ) {
                        (Some(p), Some(c)) => c >= p,
                        _ => event.observed_at.as_str() >= prev.as_str(),
                    }
                });
            if should_advance_ts {
                led.latest_observed_at_by_uri
                    .insert(event.external_uri.clone(), event.observed_at.clone());
            }
            if let Some(seq) = event.sequence {
                let entry = led
                    .latest_sequence_by_uri
                    .entry(event.external_uri.clone())
                    .or_insert(seq);
                if seq > *entry {
                    *entry = seq;
                }
            }
        }

        CandidateMappingPreview {
            schema_version: CANDIDATE_MAPPING_PREVIEW_SCHEMA_V1.to_string(),
            source: event.source.clone(),
            event_id: event.event_id.clone(),
            event_kind: event.event_kind.clone(),
            payload_sha256: effective_payload_sha,
            external_uri: event.external_uri.clone(),
            actual_repo: actual_repo_clean,
            event_repo: event_repo_clean,
            source_revision: event.source_revision.clone(),
            applicable_rule_version: rule.rule_version.clone(),
            scope: effective_scope,
            disposition: CandidateMappingDisposition::PreviewReady,
            diagnostics,
            task_context: Some(task_context),
            candidate_todo_draft,
            source_reported_status: event.source_reported_status.clone(),
            observed_at: event.observed_at.clone(),
            created_work: false,
            modified_external_system: false,
            grants_authority: false,
            authority_basis: "none:external_signal_preview_only".to_string(),
        }
    }
}

fn repo_slugs_match(actual_repo: &str, event_repo: &str) -> bool {
    let normalize = |raw: &str| {
        raw.trim()
            .trim_start_matches("repo:")
            .trim_end_matches(".git")
            .to_ascii_lowercase()
    };
    normalize(actual_repo) == normalize(event_repo)
}

fn check_scope_denied(scope: &str, rule: &CandidateMappingRule) -> Option<String> {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        return Some("scope cannot be empty".to_string());
    }
    if trimmed.contains("..") || trimmed.starts_with('/') {
        return Some(
            "scope cannot contain parent traversal or absolute filesystem paths".to_string(),
        );
    }
    let lower = trimmed.to_ascii_lowercase();
    for denied in &rule.denied_scopes {
        let d_lower = denied.trim().to_ascii_lowercase();
        if !d_lower.is_empty() && (lower == d_lower || lower.starts_with(&d_lower)) {
            return Some(format!("matches denied scope prefix '{denied}'"));
        }
    }
    if !rule.allowed_scopes.is_empty() {
        let allowed = rule.allowed_scopes.iter().any(|prefix| {
            let p_lower = prefix.trim().to_ascii_lowercase();
            !p_lower.is_empty() && (lower == p_lower || lower.starts_with(&p_lower))
        });
        if !allowed {
            return Some(format!(
                "outside allowed scopes [{}]",
                rule.allowed_scopes.join(", ")
            ));
        }
    }
    None
}

// ============================================================================
// Status Mirroring Truthfulness (Source-Reported vs Verified Completion, #34)
// ============================================================================

/// Classification separating source-reported external status from independently
/// verified Decapod completion (#34).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorOutcomeClassification {
    SourceReportedSuccessOnly,
    VerifiedDecapodCompletion,
    VerifiedProgressTransition,
    BlockedHumanEscalation,
}

/// Truthfulness assessment emitted before status mirroring so source-reported
/// success can NEVER masquerade as verified completion or falsely advance work (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorTruthAssessment {
    pub classification: MirrorOutcomeClassification,
    pub can_mirror_as_verified_completion: bool,
    pub advances_work: bool,
    pub requires_human_approval: bool,
    pub detail: String,
}

impl VerifiedStatusTransition {
    /// Constructs a `PrValidated` or `Merged` transition strictly from an
    /// independently verified Decapod `IntentProjection` (`is_verified_delivery() == true`).
    /// Fails closed whenever only source-reported success or unverified local claims exist (#34).
    pub fn from_verified_projection(
        projection: &IntentProjection,
        todo_id: impl Into<String>,
        merged: bool,
        pr_url: Option<String>,
    ) -> Result<Self, TicketIntakeError> {
        if !projection.is_verified_delivery() {
            return Err(TicketIntakeError::UnverifiedTransition(format!(
                "projection '{}' is not independently verified delivery (operational_state={}, proof_state={}, pr_ready={})",
                projection.intent_id,
                projection.operational_state.as_str(),
                projection.proof_state.as_str(),
                projection.pr_ready,
            )));
        }
        let receipt = projection.validation_receipt.as_ref().ok_or_else(|| {
            TicketIntakeError::UnverifiedTransition(
                "missing canonical Decapod validation_receipt".to_string(),
            )
        })?;
        let branch = projection
            .branch
            .clone()
            .filter(|b| !b.trim().is_empty())
            .ok_or_else(|| {
                TicketIntakeError::UnverifiedTransition(
                    "verified projection missing workspace branch".to_string(),
                )
            })?;
        let epoch = receipt
            .observed_at
            .clone()
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
        let transition = if merged {
            Self::Merged {
                todo_id: todo_id.into(),
                commit_sha: receipt.candidate_sha.clone(),
                branch,
                tag: None,
                validation_epoch: epoch,
                receipt_id: receipt.receipt_id.clone(),
                pr_url,
            }
        } else {
            Self::PrValidated {
                todo_id: todo_id.into(),
                commit_sha: receipt.candidate_sha.clone(),
                branch,
                tag: None,
                validation_epoch: epoch,
                receipt_id: receipt.receipt_id.clone(),
                pr_url,
            }
        };
        transition.validate()?;
        Ok(transition)
    }
}

/// Evaluates whether an observed status may be mirrored as verified completion.
/// Source-reported external success (e.g., CI green or issue closed) NEVER advances
/// work without an independently verified Decapod `CanonicalValidationReceipt`,
/// and routine authorized work NEVER requires mandatory human approval routing (#34).
pub fn evaluate_mirror_truth(
    projection: &IntentProjection,
    source_reported_status: Option<&str>,
    proposed_transition: Option<&VerifiedStatusTransition>,
) -> MirrorTruthAssessment {
    if let Some(transition) = proposed_transition {
        match transition {
            VerifiedStatusTransition::PrValidated { .. }
            | VerifiedStatusTransition::Merged { .. } => {
                if projection.is_verified_delivery() && transition.validate().is_ok() {
                    return MirrorTruthAssessment {
                        classification: MirrorOutcomeClassification::VerifiedDecapodCompletion,
                        can_mirror_as_verified_completion: true,
                        advances_work: true,
                        requires_human_approval: false,
                        detail: "Independently verified Decapod validation receipt matches current candidate; eligible for verified completion mirroring without mandatory approval routing".to_string(),
                    };
                }
                return MirrorTruthAssessment {
                    classification: MirrorOutcomeClassification::SourceReportedSuccessOnly,
                    can_mirror_as_verified_completion: false,
                    advances_work: false,
                    requires_human_approval: false,
                    detail: "Proposed completion mirror rejected: Decapod canonical verification receipt is absent, stale, or blocked".to_string(),
                };
            }
            VerifiedStatusTransition::ClaimedByAgent { .. } => {
                return MirrorTruthAssessment {
                    classification: MirrorOutcomeClassification::VerifiedProgressTransition,
                    can_mirror_as_verified_completion: false,
                    advances_work: false,
                    requires_human_approval: false,
                    detail: "Authorized agent claim transition; distinct from verified completion and requires no mandatory human approval".to_string(),
                };
            }
            VerifiedStatusTransition::BlockedHumanEscalation { reason_code, .. } => {
                return MirrorTruthAssessment {
                    classification: MirrorOutcomeClassification::BlockedHumanEscalation,
                    can_mirror_as_verified_completion: false,
                    advances_work: false,
                    requires_human_approval: false,
                    detail: format!(
                        "Explicit external blocker / escalation ({reason_code}); does not advance work"
                    ),
                };
            }
        }
    }

    let reported = source_reported_status
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unverified");
    MirrorTruthAssessment {
        classification: MirrorOutcomeClassification::SourceReportedSuccessOnly,
        can_mirror_as_verified_completion: false,
        advances_work: false,
        requires_human_approval: false,
        detail: format!(
            "Source-reported status '{reported}' is distinct from Decapod-verified completion and cannot advance work"
        ),
    }
}

// ============================================================================
// Pipeline Orchestrator (Safety Gate -> Idempotent Decapod Todo -> Mirror)
// ============================================================================

/// Distinguishes fresh authorized task creation, exact deduplication, distinct
/// revision/retry attempts, and read-only previews (#34).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntakeAttemptKind {
    #[default]
    FreshAuthorized,
    DeduplicatedEquivalent,
    DistinctRevisionAttempt,
    PreviewOnly,
}

/// Serializable pipeline snapshot enabling deterministic replay after restart (#34).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakePipelineSnapshot {
    pub seen_external_uris: BTreeSet<String>,
    pub seen_operation_ids: BTreeSet<String>,
    #[serde(default)]
    pub event_payload_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub attempt_counts_by_uri: BTreeMap<String, u32>,
    #[serde(default)]
    pub latest_observed_at_by_uri: BTreeMap<String, String>,
    #[serde(default)]
    pub prompt_sha_by_uri: BTreeMap<String, String>,
}

/// Result of submitting a normalized `decapod.intent.intake.v1` envelope through
/// `IntentIntakePipeline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntakeSubmissionReceipt {
    pub schema_version: String,
    pub envelope: CanonicalIntentEnvelope,
    pub operation_id: String,
    pub todo_draft: DecapodTodoDraft,
    pub decapod_args: Vec<String>,
    pub dry_run: bool,
    pub deduplicated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authored_todo: Option<AuthoredDecapodTodo>,
    #[serde(default = "default_attempt_one")]
    pub attempt_number: u32,
    #[serde(default)]
    pub attempt_kind: IntakeAttemptKind,
    #[serde(default)]
    pub late_delivery: bool,
    #[serde(default)]
    pub readback_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readback_todo: Option<DecapodTodoRecord>,
    /// Event text NEVER constitutes authorization.
    #[serde(default)]
    pub event_text_grants_authority: bool,
    /// Routine authorized work requires zero mandatory human approval routing.
    #[serde(default)]
    pub requires_human_approval: bool,
}

fn default_attempt_one() -> u32 {
    1
}

/// Coordinates prompt-safety evaluation, deterministic deduplication, Decapod todo
/// authoring, readback verification, and verified status mirroring across any `TicketIntakeAdapter`.
pub struct IntentIntakePipeline<'a> {
    safety_gate: &'a dyn PromptSafetyGate,
    decapod_bin: Option<PathBuf>,
    seen_external_uris: BTreeSet<String>,
    seen_operation_ids: BTreeSet<String>,
    event_payload_hashes: BTreeMap<String, String>,
    attempt_counts_by_uri: BTreeMap<String, u32>,
    latest_observed_at_by_uri: BTreeMap<String, String>,
    prompt_sha_by_uri: BTreeMap<String, String>,
}

impl<'a> IntentIntakePipeline<'a> {
    pub fn new(safety_gate: &'a dyn PromptSafetyGate, decapod_bin: Option<PathBuf>) -> Self {
        Self {
            safety_gate,
            decapod_bin,
            seen_external_uris: BTreeSet::new(),
            seen_operation_ids: BTreeSet::new(),
            event_payload_hashes: BTreeMap::new(),
            attempt_counts_by_uri: BTreeMap::new(),
            latest_observed_at_by_uri: BTreeMap::new(),
            prompt_sha_by_uri: BTreeMap::new(),
        }
    }

    pub fn seed_existing_ref(&mut self, external_intent_uri: impl Into<String>) {
        self.seen_external_uris.insert(external_intent_uri.into());
    }

    pub fn seed_existing_operation_id(&mut self, operation_id: impl Into<String>) {
        self.seen_operation_ids.insert(operation_id.into());
    }

    /// Exports deterministic pipeline deduplication/event state for restart replay (#34).
    pub fn export_snapshot(&self) -> IntakePipelineSnapshot {
        IntakePipelineSnapshot {
            seen_external_uris: self.seen_external_uris.clone(),
            seen_operation_ids: self.seen_operation_ids.clone(),
            event_payload_hashes: self.event_payload_hashes.clone(),
            attempt_counts_by_uri: self.attempt_counts_by_uri.clone(),
            latest_observed_at_by_uri: self.latest_observed_at_by_uri.clone(),
            prompt_sha_by_uri: self.prompt_sha_by_uri.clone(),
        }
    }

    /// Restores deterministic pipeline state after a restart (#34).
    pub fn restore_snapshot(&mut self, snapshot: IntakePipelineSnapshot) {
        self.seen_external_uris.extend(snapshot.seen_external_uris);
        self.seen_operation_ids.extend(snapshot.seen_operation_ids);
        self.event_payload_hashes
            .extend(snapshot.event_payload_hashes);
        for (uri, count) in snapshot.attempt_counts_by_uri {
            let entry = self.attempt_counts_by_uri.entry(uri).or_insert(0);
            if count > *entry {
                *entry = count;
            }
        }
        self.latest_observed_at_by_uri
            .extend(snapshot.latest_observed_at_by_uri);
        self.prompt_sha_by_uri.extend(snapshot.prompt_sha_by_uri);
    }

    /// Hydrates existing authorized tasks directly from actual Decapod readback
    /// (`decapod todo list --format json --headless`) so restarts deduplicate
    /// against live repository truth without any shadow database (#34).
    pub fn hydrate_from_decapod_readback(
        &mut self,
        repo_root: &Path,
    ) -> Result<usize, TicketIntakeError> {
        let list = list_decapod_todos(repo_root, self.decapod_bin.as_deref())
            .map_err(TicketIntakeError::TodoAuthoring)?;
        let mut hydrated = 0usize;
        for item in list.items {
            let r = item.reference.trim();
            if !r.is_empty() {
                self.seen_external_uris.insert(r.to_string());
                self.attempt_counts_by_uri.entry(r.to_string()).or_insert(1);
                hydrated += 1;
            }
        }
        Ok(hydrated)
    }

    /// Runs fail-closed `decapod eval` safety gating, checks idempotent deduplication,
    /// and authors the Decapod todo via `decapod todo add --ref <uri> --operation-id <id>`
    /// (or returns a dry-run preview when `dry_run == true`).
    pub fn submit_envelope(
        &mut self,
        repo_root: &Path,
        mut envelope: CanonicalIntentEnvelope,
        dry_run: bool,
    ) -> Result<IntakeSubmissionReceipt, TicketIntakeError> {
        envelope.validate()?;

        // Mandatory fail-closed prompt safety evaluation BEFORE todo creation.
        let verdict = self
            .safety_gate
            .evaluate(repo_root, &envelope.safety_eval_payload());
        envelope.prompt_safety_verdict = Some(verdict.clone());
        match verdict {
            PromptSafetyVerdict::Allow { .. } => {}
            PromptSafetyVerdict::Block {
                prompt_sha256,
                findings,
            } => {
                return Err(TicketIntakeError::PromptSafetyBlocked {
                    prompt_sha256,
                    findings,
                });
            }
            PromptSafetyVerdict::InvalidInput { reason }
            | PromptSafetyVerdict::Unavailable { reason } => {
                return Err(TicketIntakeError::PromptSafetyUnavailable { reason });
            }
        }

        let operation_id = envelope.deterministic_operation_id();
        let todo_draft = envelope.to_decapod_todo_draft()?;
        let decapod_args =
            build_todo_add_args(&todo_draft).map_err(TicketIntakeError::TodoAuthoring)?;

        let deduplicated = self
            .seen_external_uris
            .contains(&envelope.external_intent_uri)
            || self.seen_operation_ids.contains(&operation_id);

        if deduplicated || dry_run {
            let attempt_number = self
                .attempt_counts_by_uri
                .get(&envelope.external_intent_uri)
                .copied()
                .unwrap_or(1);
            return Ok(IntakeSubmissionReceipt {
                schema_version: "amnion.intent_intake_receipt.v1".to_string(),
                envelope,
                operation_id,
                todo_draft,
                decapod_args,
                dry_run,
                deduplicated,
                authored_todo: None,
                attempt_number,
                attempt_kind: if deduplicated {
                    IntakeAttemptKind::DeduplicatedEquivalent
                } else {
                    IntakeAttemptKind::PreviewOnly
                },
                late_delivery: false,
                readback_verified: false,
                readback_todo: None,
                event_text_grants_authority: false,
                requires_human_approval: false,
            });
        }

        let authored = author_decapod_todo(repo_root, &todo_draft, self.decapod_bin.as_deref())
            .map_err(TicketIntakeError::TodoAuthoring)?;
        self.seen_external_uris
            .insert(envelope.external_intent_uri.clone());
        self.seen_operation_ids.insert(operation_id.clone());
        self.attempt_counts_by_uri
            .insert(envelope.external_intent_uri.clone(), 1);
        self.prompt_sha_by_uri.insert(
            envelope.external_intent_uri.clone(),
            envelope.intent_prompt_sha256.clone(),
        );

        Ok(IntakeSubmissionReceipt {
            schema_version: "amnion.intent_intake_receipt.v1".to_string(),
            envelope,
            operation_id,
            todo_draft,
            decapod_args,
            dry_run: false,
            deduplicated: false,
            authored_todo: Some(authored),
            attempt_number: 1,
            attempt_kind: IntakeAttemptKind::FreshAuthorized,
            late_delivery: false,
            readback_verified: false,
            readback_todo: None,
            event_text_grants_authority: false,
            requires_human_approval: false,
        })
    }

    /// Authorized task authoring with actual Decapod readback verification (#34).
    ///
    /// - Rejects changed payloads reusing an existing `event_id` (`EventPayloadConflict`).
    /// - Deduplicates equivalent requests (including after restart!) against live
    ///   `decapod todo list` readback, surfacing the actual persisted `DecapodTodoRecord`.
    /// - Clearly distinguishes explicitly authorized subsequent attempts for the same
    ///   `external_intent_uri` when the intent prompt/revision materially changed under
    ///   a fresh `event_id` (assigning a distinct revision-bound `--operation-id` and
    ///   monotonic `attempt_number`).
    /// - Never treats untrusted event text as authorization (`event_text_grants_authority = false`)
    ///   and never adds mandatory human approval routing (`requires_human_approval = false`).
    pub fn submit_authorized_with_readback(
        &mut self,
        repo_root: &Path,
        mut envelope: CanonicalIntentEnvelope,
        event_id: Option<&str>,
        observed_at: Option<&str>,
        dry_run: bool,
    ) -> Result<IntakeSubmissionReceipt, TicketIntakeError> {
        envelope.validate()?;

        // 1. Detect changed payload under the same event_id fail-closed.
        let clean_event_id = event_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref eid) = clean_event_id
            && let Some(prev_sha) = self.event_payload_hashes.get(eid)
            && prev_sha != &envelope.intent_prompt_sha256
        {
            return Err(TicketIntakeError::EventPayloadConflict {
                event_id: eid.clone(),
                previous_sha256: prev_sha.clone(),
                current_sha256: envelope.intent_prompt_sha256.clone(),
            });
        }

        // 2. Detect late delivery relative to previously accepted timestamp for this URI.
        let late_delivery = observed_at
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|obs| {
                let latest = self
                    .latest_observed_at_by_uri
                    .get(&envelope.external_intent_uri)?;
                let obs_s = parse_iso8601_unix_seconds(obs)?;
                let latest_s = parse_iso8601_unix_seconds(latest)?;
                Some(obs_s < latest_s)
            })
            .unwrap_or(false);

        // 3. Mandatory fail-closed `decapod eval` prompt safety evaluation.
        let verdict = self
            .safety_gate
            .evaluate(repo_root, &envelope.safety_eval_payload());
        envelope.prompt_safety_verdict = Some(verdict.clone());
        match verdict {
            PromptSafetyVerdict::Allow { .. } => {}
            PromptSafetyVerdict::Block {
                prompt_sha256,
                findings,
            } => {
                return Err(TicketIntakeError::PromptSafetyBlocked {
                    prompt_sha256,
                    findings,
                });
            }
            PromptSafetyVerdict::InvalidInput { reason }
            | PromptSafetyVerdict::Unavailable { reason } => {
                return Err(TicketIntakeError::PromptSafetyUnavailable { reason });
            }
        }

        // 4. Perform live Decapod readback BEFORE authoring to detect equivalent persisted todos
        //    across restarts or distinguish materially updated attempts.
        let existing_list = list_decapod_todos(repo_root, self.decapod_bin.as_deref())
            .map_err(TicketIntakeError::TodoAuthoring)?;
        let matching_todos: Vec<DecapodTodoRecord> = existing_list
            .items
            .into_iter()
            .filter(|item| item.reference.trim() == envelope.external_intent_uri.trim())
            .collect();
        let exact_readback_match = matching_todos.iter().find(|item| {
            item.description.contains(&envelope.intent_prompt_sha256)
                || (self
                    .prompt_sha_by_uri
                    .get(&envelope.external_intent_uri)
                    .is_some_and(|sha| sha == &envelope.intent_prompt_sha256))
                || (matching_todos.len() == 1
                    && item.title.trim() == envelope.title.trim()
                    && !self
                        .prompt_sha_by_uri
                        .contains_key(&envelope.external_intent_uri))
        });

        let base_operation_id = envelope.deterministic_operation_id();
        let is_same_event_duplicate = clean_event_id
            .as_ref()
            .is_some_and(|eid| self.event_payload_hashes.contains_key(eid));
        let is_equivalent_dedupe = exact_readback_match.is_some()
            || is_same_event_duplicate
            || (self.seen_operation_ids.contains(&base_operation_id)
                && self
                    .prompt_sha_by_uri
                    .get(&envelope.external_intent_uri)
                    .is_none_or(|sha| sha == &envelope.intent_prompt_sha256));

        if is_equivalent_dedupe || late_delivery {
            let todo_draft = envelope.to_decapod_todo_draft()?;
            let decapod_args =
                build_todo_add_args(&todo_draft).map_err(TicketIntakeError::TodoAuthoring)?;
            let readback_todo = exact_readback_match
                .cloned()
                .or_else(|| matching_todos.last().cloned());
            let readback_verified = readback_todo.is_some();
            let attempt_number = self
                .attempt_counts_by_uri
                .get(&envelope.external_intent_uri)
                .copied()
                .unwrap_or_else(|| matching_todos.len().max(1) as u32);
            if let Some(eid) = clean_event_id {
                self.event_payload_hashes
                    .entry(eid)
                    .or_insert_with(|| envelope.intent_prompt_sha256.clone());
            }
            return Ok(IntakeSubmissionReceipt {
                schema_version: "amnion.intent_intake_receipt.v1".to_string(),
                envelope,
                operation_id: base_operation_id,
                todo_draft,
                decapod_args,
                dry_run,
                deduplicated: true,
                authored_todo: None,
                attempt_number,
                attempt_kind: IntakeAttemptKind::DeduplicatedEquivalent,
                late_delivery,
                readback_verified,
                readback_todo,
                event_text_grants_authority: false,
                requires_human_approval: false,
            });
        }

        // Distinguish a subsequent authorized attempt for the same URI when prompt/revision changed.
        let prior_attempts = self
            .attempt_counts_by_uri
            .get(&envelope.external_intent_uri)
            .copied()
            .unwrap_or(matching_todos.len() as u32);
        let attempt_number = prior_attempts.saturating_add(1);
        let is_distinct_attempt = prior_attempts > 0;
        let operation_id = if is_distinct_attempt {
            let digest = sha256_hex(
                format!(
                    "decapod.intent.intake.v1|{}|{}|attempt={}|sha={}",
                    envelope.provider.as_str(),
                    envelope.dedupe_key.trim(),
                    attempt_number,
                    envelope.intent_prompt_sha256,
                )
                .as_bytes(),
            );
            format!("intake_a{attempt_number}_{}", &digest[..20])
        } else {
            base_operation_id
        };

        let mut todo_draft = envelope.to_decapod_todo_draft()?;
        todo_draft.operation_id = Some(operation_id.clone());
        if is_distinct_attempt {
            let suffix = format!("\nAttempt: #{attempt_number} (distinct revision/request)");
            let updated = match todo_draft.description.take() {
                Some(existing) => {
                    truncate_chars(&format!("{existing}{suffix}"), MAX_TODO_DESCRIPTION_LEN)
                }
                None => suffix.trim().to_string(),
            };
            todo_draft.description = Some(updated);
        }
        let decapod_args =
            build_todo_add_args(&todo_draft).map_err(TicketIntakeError::TodoAuthoring)?;

        if dry_run {
            return Ok(IntakeSubmissionReceipt {
                schema_version: "amnion.intent_intake_receipt.v1".to_string(),
                envelope,
                operation_id,
                todo_draft,
                decapod_args,
                dry_run: true,
                deduplicated: false,
                authored_todo: None,
                attempt_number,
                attempt_kind: IntakeAttemptKind::PreviewOnly,
                late_delivery: false,
                readback_verified: false,
                readback_todo: None,
                event_text_grants_authority: false,
                requires_human_approval: false,
            });
        }

        let authored = author_decapod_todo(repo_root, &todo_draft, self.decapod_bin.as_deref())
            .map_err(TicketIntakeError::TodoAuthoring)?;

        // Perform post-write actual readback from Decapod.
        let post_list = list_decapod_todos(repo_root, self.decapod_bin.as_deref())
            .map_err(TicketIntakeError::TodoAuthoring)?;
        let readback_todo = post_list
            .items
            .into_iter()
            .find(|item| item.id == authored.id);
        let readback_verified = readback_todo.is_some();

        self.seen_external_uris
            .insert(envelope.external_intent_uri.clone());
        self.seen_operation_ids.insert(operation_id.clone());
        self.attempt_counts_by_uri
            .insert(envelope.external_intent_uri.clone(), attempt_number);
        self.prompt_sha_by_uri.insert(
            envelope.external_intent_uri.clone(),
            envelope.intent_prompt_sha256.clone(),
        );
        if let Some(eid) = clean_event_id {
            self.event_payload_hashes
                .insert(eid, envelope.intent_prompt_sha256.clone());
        }
        if let Some(obs) = observed_at.map(str::trim).filter(|s| !s.is_empty()) {
            self.latest_observed_at_by_uri
                .insert(envelope.external_intent_uri.clone(), obs.to_string());
        }

        Ok(IntakeSubmissionReceipt {
            schema_version: "amnion.intent_intake_receipt.v1".to_string(),
            envelope,
            operation_id,
            todo_draft,
            decapod_args,
            dry_run: false,
            deduplicated: false,
            authored_todo: Some(authored),
            attempt_number,
            attempt_kind: if is_distinct_attempt {
                IntakeAttemptKind::DistinctRevisionAttempt
            } else {
                IntakeAttemptKind::FreshAuthorized
            },
            late_delivery: false,
            readback_verified,
            readback_todo,
            event_text_grants_authority: false,
            requires_human_approval: false,
        })
    }
}

// ============================================================================
// Internal Normalization, Redaction, & HTTP Helpers
// ============================================================================

struct NormalizedEnvelopeInput<'a> {
    provider: TicketProviderKind,
    origin_kind: &'static str,
    external_intent_uri: String,
    external_key: String,
    external_url: Option<String>,
    title: &'a str,
    body: &'a str,
    submitted_by_principal: String,
    priority: String,
    labels: Vec<String>,
    explicit_criteria: Vec<String>,
    explicit_branch: Option<String>,
    explicit_commit: Option<String>,
    sync_policy: IntentSyncPolicy,
}

fn build_normalized_envelope(
    input: NormalizedEnvelopeInput<'_>,
) -> Result<CanonicalIntentEnvelope, TicketIntakeError> {
    let redacted_title = sanitize_single_line(&redact_secrets(input.title));
    if redacted_title.is_empty() {
        return Err(TicketIntakeError::InvalidPayload(
            "normalized ticket title is empty".into(),
        ));
    }
    let redacted_body = redact_secrets(input.body).trim().to_string();
    let mut criteria = input.explicit_criteria;
    for item in extract_acceptance_criteria(&redacted_body) {
        if !criteria.contains(&item) {
            criteria.push(item);
        }
    }
    let branch_hint = input
        .explicit_branch
        .or_else(|| extract_hint_from_body(&redacted_body, "branch:"))
        .map(|b| sanitize_single_line(&redact_secrets(&b)))
        .filter(|b| !b.is_empty());
    let commit_hint = input
        .explicit_commit
        .or_else(|| extract_hint_from_body(&redacted_body, "commit:"))
        .map(|c| sanitize_single_line(&redact_secrets(&c)))
        .filter(|c| !c.is_empty());

    let canonical_prompt_material = format!(
        "{}\n{}\n{}",
        redacted_title,
        redacted_body,
        criteria.join("\n")
    );
    let intent_prompt_sha256 = sha256_hex(canonical_prompt_material.as_bytes());
    let dedupe_key = sha256_hex(
        format!(
            "{}|{}",
            input.provider.as_str(),
            input.external_intent_uri.trim()
        )
        .as_bytes(),
    );

    let envelope = CanonicalIntentEnvelope {
        schema_version: INTENT_INTAKE_SCHEMA_V1.to_string(),
        provider: input.provider,
        origin_kind: input.origin_kind.to_string(),
        external_intent_uri: input.external_intent_uri,
        external_key: input.external_key,
        external_url: input.external_url,
        dedupe_key,
        title: redacted_title,
        prompt_body: redacted_body,
        intent_prompt_sha256,
        submitted_by_principal: sanitize_single_line(&redact_secrets(
            &input.submitted_by_principal,
        )),
        priority: normalize_priority(&input.priority),
        labels: input
            .labels
            .into_iter()
            .map(|l| sanitize_single_line(&redact_secrets(&l)))
            .filter(|l| !l.is_empty())
            .collect(),
        acceptance_criteria: criteria,
        commit_hint,
        branch_hint,
        sync_policy: input.sync_policy,
        prompt_safety_verdict: None,
        grants_authority: false,
    };
    envelope.validate()?;
    Ok(envelope)
}

fn evaluate_mirror_guards(
    envelope: &CanonicalIntentEnvelope,
    transition: &VerifiedStatusTransition,
    req: &ProviderMirrorRequest,
    options: &MirrorOptions,
    config: &TicketAdapterConfig,
) -> Result<Option<StatusMirrorReceipt>, TicketIntakeError> {
    config.validate_no_persisted_secrets()?;
    if envelope.sync_policy == IntentSyncPolicy::IntakeOnly {
        return Ok(Some(StatusMirrorReceipt {
            provider: req.provider,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest.clone(),
            comment_preview: req.comment_text.clone(),
            endpoint: Some(req.endpoint.clone()),
            dry_run: options.dry_run,
            applied: false,
            skipped_duplicate: false,
            skipped_policy: true,
            http_status: None,
            detail: "Skipped outbound mirror: envelope sync_policy is intake_only".to_string(),
        }));
    }
    if options
        .already_mirrored_digests
        .contains(&req.mirror_digest)
    {
        return Ok(Some(StatusMirrorReceipt {
            provider: req.provider,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest.clone(),
            comment_preview: req.comment_text.clone(),
            endpoint: Some(req.endpoint.clone()),
            dry_run: options.dry_run,
            applied: false,
            skipped_duplicate: true,
            skipped_policy: false,
            http_status: None,
            detail: "Skipped duplicate status mirror (already mirrored exact transition digest)"
                .to_string(),
        }));
    }
    if options.dry_run || options.read_only {
        return Ok(Some(StatusMirrorReceipt {
            provider: req.provider,
            external_intent_uri: envelope.external_intent_uri.clone(),
            transition: transition.kind_name().to_string(),
            mirror_digest: req.mirror_digest.clone(),
            comment_preview: req.comment_text.clone(),
            endpoint: Some(req.endpoint.clone()),
            dry_run: true,
            applied: false,
            skipped_duplicate: false,
            skipped_policy: false,
            http_status: None,
            detail: if options.read_only {
                "Read-only mode: prepared mirror payload without network mutation".to_string()
            } else {
                "Dry-run mode: prepared mirror payload without network mutation".to_string()
            },
        }));
    }
    if !config.opt_in_live_network {
        return Err(TicketIntakeError::LiveNetworkDisabled);
    }
    Ok(None)
}

fn normalize_and_filter_offline(
    adapter: &dyn TicketIntakeAdapter,
    payloads: &[Value],
    query: &TicketIntakeQuery,
) -> Result<Vec<CanonicalIntentEnvelope>, TicketIntakeError> {
    let mut out = Vec::new();
    for raw in payloads {
        let env = adapter.normalize_payload(raw)?;
        if !query.required_labels.is_empty() {
            let env_labels_lower: Vec<String> =
                env.labels.iter().map(|l| l.to_ascii_lowercase()).collect();
            let matches_all = query
                .required_labels
                .iter()
                .all(|req| env_labels_lower.contains(&req.trim().to_ascii_lowercase()));
            if !matches_all {
                continue;
            }
        }
        out.push(env);
        if out.len() >= query.limit.max(1) {
            break;
        }
    }
    Ok(out)
}

fn extract_label_names(val: Option<&Value>) -> Vec<String> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            item.as_str()
                .or_else(|| item.get("name").and_then(Value::as_str))
                .or_else(|| item.get("title").and_then(Value::as_str))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn infer_priority_from_labels(labels: &[String], explicit: Option<&str>) -> String {
    if let Some(raw) = explicit {
        let norm = normalize_priority(raw);
        if !raw.trim().is_empty() {
            return norm;
        }
    }
    for label in labels {
        let lower = label.to_ascii_lowercase();
        if lower.contains("p0")
            || lower.contains("critical")
            || lower.contains("urgent")
            || lower.contains("blocker")
            || lower.contains("sev0")
            || lower.contains("sev1")
        {
            return "critical".to_string();
        }
        if lower.contains("p1") || lower.contains("high") || lower.contains("sev2") {
            return "high".to_string();
        }
        if lower.contains("p3")
            || lower.contains("p4")
            || lower.contains("low")
            || lower.contains("trivial")
        {
            return "low".to_string();
        }
    }
    "medium".to_string()
}

fn normalize_priority(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "urgent" | "highest" | "blocker" | "p0" | "sev0" | "sev1" | "1" => {
            "critical".to_string()
        }
        "high" | "p1" | "sev2" | "2" => "high".to_string(),
        "low" | "lowest" | "trivial" | "minor" | "p3" | "p4" | "4" => "low".to_string(),
        _ => "medium".to_string(),
    }
}

fn extract_acceptance_criteria(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("- [ ] ")
            .or_else(|| trimmed.strip_prefix("* [ ] "))
            .or_else(|| trimmed.strip_prefix("- [x] "))
            .or_else(|| trimmed.strip_prefix("- [X] "));
        if let Some(item) = rest {
            let clean = item.trim();
            if !clean.is_empty() {
                out.push(clean.to_string());
            }
        }
    }
    out
}

fn extract_hint_from_body(body: &str, prefix: &str) -> Option<String> {
    let lower_prefix = prefix.to_ascii_lowercase();
    for line in body.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with(&lower_prefix) {
            let value = trimmed[prefix.len()..].trim();
            let token = value
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('`');
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    None
}

fn extract_github_repo_from_api_url(url: &str) -> Option<String> {
    let marker = "/repos/";
    let idx = url.find(marker)?;
    let tail = &url[idx + marker.len()..];
    let mut parts = tail.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    if owner.is_empty() || repo.is_empty() {
        None
    } else {
        Some(format!("{owner}/{repo}"))
    }
}

fn extract_jira_adf_text(node: &Value) -> String {
    let mut chunks = Vec::new();
    collect_adf_text(node, &mut chunks);
    chunks.join("\n").trim().to_string()
}

fn collect_adf_text(node: &Value, out: &mut Vec<String>) {
    if let Some(text) = node.get("text").and_then(Value::as_str)
        && !text.is_empty()
    {
        out.push(text.to_string());
    }
    if let Some(content) = node.get("content").and_then(Value::as_array) {
        for child in content {
            collect_adf_text(child, out);
        }
    }
}

fn jira_auth_header(
    config: &TicketAdapterConfig,
    token: &str,
) -> Result<String, TicketIntakeError> {
    if let Some(email_env) = &config.email_env_var {
        let email = std::env::var(email_env)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| TicketIntakeError::CredentialsUnavailable {
                env_var: email_env.clone(),
            })?;
        Ok(format!(
            "Basic {}",
            base64_encode(format!("{email}:{token}").as_bytes())
        ))
    } else {
        Ok(format!("Bearer {token}"))
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn http_get_json(url: &str, headers: &[(&str, &str)]) -> Result<Value, TicketIntakeError> {
    let mut req = ureq::get(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut resp = req.call().map_err(map_ureq_error)?;
    let body_str =
        resp.body_mut()
            .read_to_string()
            .map_err(|err| TicketIntakeError::ProviderHttpFailed {
                status: None,
                message: redact_secrets(&err.to_string()),
            })?;
    serde_json::from_str(&body_str).map_err(|err| {
        TicketIntakeError::InvalidPayload(format!("invalid provider JSON response: {err}"))
    })
}

fn http_post_json(
    url: &str,
    body: &Value,
    headers: &[(&str, &str)],
) -> Result<u16, TicketIntakeError> {
    let mut req = ureq::post(url).header("Content-Type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.send_json(body).map_err(map_ureq_error)?;
    Ok(resp.status().as_u16())
}

fn http_post_json_returning_value(
    url: &str,
    body: &Value,
    headers: &[(&str, &str)],
) -> Result<Value, TicketIntakeError> {
    let mut req = ureq::post(url).header("Content-Type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut resp = req.send_json(body).map_err(map_ureq_error)?;
    let text =
        resp.body_mut()
            .read_to_string()
            .map_err(|err| TicketIntakeError::ProviderHttpFailed {
                status: None,
                message: redact_secrets(&err.to_string()),
            })?;
    serde_json::from_str(&text).map_err(|err| {
        TicketIntakeError::InvalidPayload(format!("invalid provider JSON response: {err}"))
    })
}

fn map_ureq_error(err: ureq::Error) -> TicketIntakeError {
    match err {
        ureq::Error::StatusCode(code) => TicketIntakeError::ProviderHttpFailed {
            status: Some(code),
            message: format!("provider returned HTTP {code}"),
        },
        other => TicketIntakeError::ProviderHttpFailed {
            status: None,
            message: redact_secrets(&other.to_string()),
        },
    }
}

fn parse_json_envelope(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return Some(val);
    }
    if let Some(start) = trimmed.find('{')
        && let Ok(val) = serde_json::from_str::<Value>(&trimmed[start..])
    {
        return Some(val);
    }
    None
}

fn sanitize_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_was_space = false;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !last_was_space && !out.is_empty() {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    out.trim().to_string()
}

fn sanitize_tag(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | ':' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}
