use crate::events::{RevisionAnchor, SelectionEntityKind, is_canonical_sdlc_ref, redact_secrets};
use crate::pincher_adapter::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

pub const MAX_TODO_TITLE_LEN: usize = 256;
pub const MAX_TODO_DESCRIPTION_LEN: usize = 16_384;
pub const MAX_TODO_META_LEN: usize = 512;
pub const MAX_OPERATION_ID_LEN: usize = 128;
pub const POSTMORTEM_BUNDLE_SCHEMA_V1: &str = "decapod.postmortem.v1";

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

    /// Authors a deterministic, secret-redacted Decapod todo draft anchored to an
    /// observed SDLC or compliance signal (#27).
    ///
    /// Enforces `grants_authority == false`, canonical `sdlc:` / `xrepo:` ref syntax,
    /// exact `(commit_sha, branch, tag)` revision binding, and deterministic
    /// `--operation-id` deduplication across Local and Remote backends.
    pub fn from_sdlc_selection(
        selection: &SdlcEvidenceSelection,
    ) -> Result<Self, DecapodTodoError> {
        if selection.grants_authority {
            return Err(DecapodTodoError::Validation(
                "SDLC evidence selection cannot grant authority (grants_authority must be false)"
                    .to_string(),
            ));
        }
        if !selection.entity_kind.is_sdlc_or_compliance() {
            return Err(DecapodTodoError::Validation(format!(
                "Entity kind '{}' is not an SDLC or compliance signal kind",
                selection.entity_kind.label()
            )));
        }
        let canonical_ref = selection.canonical_ref.trim();
        if !is_canonical_sdlc_ref(canonical_ref) {
            return Err(DecapodTodoError::Validation(format!(
                "SDLC reference '{canonical_ref}' must be a canonical sdlc: or xrepo: URI without whitespace"
            )));
        }
        selection.anchor.validate().map_err(|field| {
            DecapodTodoError::Validation(format!(
                "SDLC revision anchor has invalid or missing {field}"
            ))
        })?;

        let redacted_title = sanitize_single_line(&redact_secrets(&selection.title));
        if redacted_title.is_empty() {
            return Err(DecapodTodoError::Validation(
                "SDLC selection title cannot be empty".to_string(),
            ));
        }
        let title = truncate_chars(&redacted_title, MAX_TODO_TITLE_LEN);

        let redacted_summary = redact_secrets(selection.empirical_summary.trim());
        let redacted_sig = selection
            .failure_signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_single_line(&redact_secrets(s)));
        let redacted_check = selection
            .artifact_or_check_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_single_line(&redact_secrets(s)));

        let priority = match selection.priority.as_deref() {
            Some(raw) if !raw.trim().is_empty() => raw.trim().to_ascii_lowercase(),
            _ => match selection.entity_kind {
                SelectionEntityKind::CiRun
                | SelectionEntityKind::SupplyChainFinding
                | SelectionEntityKind::ComplianceGap => "high".to_string(),
                _ => "medium".to_string(),
            },
        };

        let scope = selection
            .scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_single_line(&redact_secrets(s)))
            .unwrap_or_else(|| format!("sdlc:{}", selection.entity_kind.label()));
        let scope = truncate_chars(&scope, MAX_TODO_META_LEN);

        let mut tags = BTreeSet::new();
        tags.insert("sdlc".to_string());
        tags.insert(selection.entity_kind.label().to_string());
        for tag in &selection.extra_tags {
            let clean = sanitize_tag(&redact_secrets(tag));
            if !clean.is_empty() {
                tags.insert(clean);
            }
        }
        let tags_csv = truncate_chars(
            &tags.into_iter().collect::<Vec<_>>().join(","),
            MAX_TODO_META_LEN,
        );

        let operation_id = selection.deterministic_operation_id();

        let mut desc_lines = vec![
            format!("Evidence Ref: {canonical_ref}"),
            format!("Entity Kind: {}", selection.entity_kind.label()),
            format!("Revision Anchor: {}", selection.anchor.compact_label()),
        ];
        if let Some(check_id) = &redacted_check {
            desc_lines.push(format!("Artifact/Check ID: {check_id}"));
        }
        if let Some(sig) = &redacted_sig {
            desc_lines.push(format!("Failure Signature: {sig}"));
        }
        desc_lines.push(
            "Authority: grants_authority=false (evidence-anchored trigger; proof still required via decapod validate)".to_string(),
        );
        if !redacted_summary.is_empty() {
            desc_lines.push(String::new());
            desc_lines.push(format!("Empirical Summary:\n{redacted_summary}"));
        }
        let description = truncate_chars(&desc_lines.join("\n"), MAX_TODO_DESCRIPTION_LEN);

        let draft = Self::new(title)
            .with_description(description)
            .with_priority(priority)
            .with_tags(tags_csv)
            .with_scope(scope)
            .with_ref(canonical_ref)
            .with_operation_id(operation_id);
        draft.validate()?;
        Ok(draft)
    }

    /// Authors a deterministic, secret-redacted remediation Decapod todo draft from
    /// an accepted `decapod.postmortem.v1` bundle (#27).
    pub fn from_postmortem(bundle: &PostmortemBundleV1) -> Result<Self, DecapodTodoError> {
        bundle.validate()?;
        let redacted_title = sanitize_single_line(&redact_secrets(&bundle.title));
        let title = truncate_chars(
            &format!("Postmortem hardening: {redacted_title}"),
            MAX_TODO_TITLE_LEN,
        );
        let redacted_root_cause = redact_secrets(bundle.root_cause_summary.trim());
        let redacted_sig = sanitize_single_line(&redact_secrets(bundle.failure_signature.trim()));
        let redacted_counterexample = bundle
            .regression_counterexample
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(redact_secrets);

        let priority = match bundle.priority.as_deref() {
            Some(raw) if !raw.trim().is_empty() => raw.trim().to_ascii_lowercase(),
            _ if bundle.recurring_count >= 2 => "critical".to_string(),
            _ => "high".to_string(),
        };

        let scope = if bundle.affected_paths.is_empty() {
            "postmortem".to_string()
        } else {
            truncate_chars(&bundle.affected_paths.join(","), MAX_TODO_META_LEN)
        };

        let mut tags = BTreeSet::new();
        tags.insert("postmortem".to_string());
        tags.insert("regression-hardening".to_string());
        tags.insert("sdlc".to_string());
        if bundle.recurring_count >= 2 {
            tags.insert("recurring-failure".to_string());
        }
        let tags_csv = tags.into_iter().collect::<Vec<_>>().join(",");
        let operation_id = bundle.deterministic_operation_id();

        let mut desc_lines = vec![
            format!("Postmortem ID: {}", bundle.postmortem_id.trim()),
            format!("Incident Ref: {}", bundle.incident_ref.trim()),
            format!("Failure Signature: {redacted_sig}"),
            format!("Recurring Count: {}", bundle.recurring_count.max(1)),
            format!("Revision Anchor: {}", bundle.anchor.compact_label()),
            "Authority: grants_authority=false (closed-loop postmortem proposal; requires Decapod validation proof)".to_string(),
            String::new(),
            format!("Root Cause Summary:\n{redacted_root_cause}"),
        ];
        if let Some(ce) = &redacted_counterexample {
            desc_lines.push(String::new());
            desc_lines.push(format!("Regression Counterexample:\n{ce}"));
        }
        if !bundle.artifact_ids.is_empty() {
            desc_lines.push(format!("Artifacts: {}", bundle.artifact_ids.join(", ")));
        }
        if !bundle.affected_specs.is_empty() {
            desc_lines.push(format!(
                "Living Spec Proposals: {}",
                bundle.affected_specs.join(", ")
            ));
        }
        let description = truncate_chars(&desc_lines.join("\n"), MAX_TODO_DESCRIPTION_LEN);

        let draft = Self::new(title)
            .with_description(description)
            .with_priority(priority)
            .with_tags(tags_csv)
            .with_scope(scope)
            .with_ref(bundle.incident_ref.trim())
            .with_operation_id(operation_id);
        draft.validate()?;
        Ok(draft)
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

/// Evidence-anchored SDLC or compliance signal selected for Decapod todo authoring (#27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdlcEvidenceSelection {
    pub entity_kind: SelectionEntityKind,
    pub canonical_ref: String,
    pub anchor: RevisionAnchor,
    pub title: String,
    pub empirical_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_or_check_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_tags: Vec<String>,
    /// Evidence selections NEVER grant authority (`false` enforced fail-closed).
    #[serde(default)]
    pub grants_authority: bool,
}

impl SdlcEvidenceSelection {
    pub fn new(
        entity_kind: SelectionEntityKind,
        canonical_ref: impl Into<String>,
        anchor: RevisionAnchor,
        title: impl Into<String>,
        empirical_summary: impl Into<String>,
    ) -> Self {
        Self {
            entity_kind,
            canonical_ref: canonical_ref.into(),
            anchor,
            title: title.into(),
            empirical_summary: empirical_summary.into(),
            artifact_or_check_id: None,
            failure_signature: None,
            priority: None,
            scope: None,
            extra_tags: Vec::new(),
            grants_authority: false,
        }
    }

    pub fn with_artifact_or_check_id(mut self, id: impl Into<String>) -> Self {
        self.artifact_or_check_id = Some(id.into());
        self
    }

    pub fn with_failure_signature(mut self, sig: impl Into<String>) -> Self {
        self.failure_signature = Some(sig.into());
        self
    }

    pub fn with_priority(mut self, priority: impl Into<String>) -> Self {
        self.priority = Some(priority.into());
        self
    }

    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    pub fn with_extra_tags(mut self, tags: Vec<String>) -> Self {
        self.extra_tags = tags;
        self
    }

    /// Deterministic deduplication operation ID keyed on exact evidence ref,
    /// revision anchor, artifact/check ID, and failure signature.
    pub fn deterministic_operation_id(&self) -> String {
        let canonical = format!(
            "sdlc-todo-v1|{}|{}|{}|{}|{}|{}|{}",
            self.entity_kind.label(),
            self.canonical_ref.trim(),
            self.anchor.commit_sha.trim(),
            self.anchor.branch.as_deref().unwrap_or("").trim(),
            self.anchor.tag.as_deref().unwrap_or("").trim(),
            self.artifact_or_check_id.as_deref().unwrap_or("").trim(),
            self.failure_signature.as_deref().unwrap_or("").trim(),
        );
        let digest = sha256_hex(canonical.as_bytes());
        format!("sdlc_{}", &digest[..24])
    }
}

/// Accepted `decapod.postmortem.v1` bundle for closed-loop postmortem hardening (#27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostmortemBundleV1 {
    pub schema_version: String,
    pub postmortem_id: String,
    pub incident_ref: String,
    pub title: String,
    pub root_cause_summary: String,
    pub failure_signature: String,
    pub anchor: RevisionAnchor,
    #[serde(default)]
    pub affected_paths: Vec<String>,
    #[serde(default)]
    pub affected_specs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regression_counterexample: Option<String>,
    #[serde(default)]
    pub artifact_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    #[serde(default)]
    pub accepted: bool,
    #[serde(default = "default_recurring_one")]
    pub recurring_count: u32,
}

fn default_recurring_one() -> u32 {
    1
}

impl PostmortemBundleV1 {
    pub fn validate(&self) -> Result<(), DecapodTodoError> {
        if self.schema_version.trim() != POSTMORTEM_BUNDLE_SCHEMA_V1 {
            return Err(DecapodTodoError::Validation(format!(
                "Unsupported postmortem bundle schema '{}'; expected '{POSTMORTEM_BUNDLE_SCHEMA_V1}'",
                self.schema_version
            )));
        }
        if !self.accepted {
            return Err(DecapodTodoError::Validation(
                "Postmortem bundle must be accepted before generating closed-loop hardening drafts"
                    .to_string(),
            ));
        }
        if self.postmortem_id.trim().is_empty() {
            return Err(DecapodTodoError::Validation(
                "Postmortem bundle is missing postmortem_id".to_string(),
            ));
        }
        if !is_canonical_sdlc_ref(&self.incident_ref) {
            return Err(DecapodTodoError::Validation(format!(
                "Postmortem incident_ref '{}' must be a canonical sdlc: or xrepo: URI",
                self.incident_ref
            )));
        }
        if self.title.trim().is_empty() {
            return Err(DecapodTodoError::Validation(
                "Postmortem bundle is missing title".to_string(),
            ));
        }
        if self.failure_signature.trim().is_empty() {
            return Err(DecapodTodoError::Validation(
                "Postmortem bundle is missing failure_signature".to_string(),
            ));
        }
        self.anchor.validate().map_err(|field| {
            DecapodTodoError::Validation(format!(
                "Postmortem revision anchor has invalid or missing {field}"
            ))
        })?;
        Ok(())
    }

    pub fn deterministic_operation_id(&self) -> String {
        let canonical = format!(
            "postmortem-v1|{}|{}|{}|{}|{}|{}",
            self.postmortem_id.trim(),
            self.incident_ref.trim(),
            self.failure_signature.trim(),
            self.anchor.commit_sha.trim(),
            self.anchor.branch.as_deref().unwrap_or("").trim(),
            self.anchor.tag.as_deref().unwrap_or("").trim(),
        );
        let digest = sha256_hex(canonical.as_bytes());
        format!("pm_{}", &digest[..24])
    }
}

/// Falsifiable regression claim proposal derived from an accepted `decapod.postmortem.v1` bundle.
/// Proposal-only (`grants_readiness: false`); requires independent test & `decapod validate` proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionClaimDraft {
    pub claim_id: String,
    pub statement: String,
    pub falsifier: String,
    pub failure_signature: String,
    pub anchor: RevisionAnchor,
    pub proof_refs: Vec<String>,
    pub grants_readiness: bool,
    pub cli_command_hint: String,
}

/// Targeted living-spec hardening proposal derived from an accepted `decapod.postmortem.v1` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivingSpecProposalDraft {
    pub spec_path: String,
    pub section: String,
    pub proposed_guardrail: String,
    pub affected_paths: Vec<String>,
    pub incident_ref: String,
}

/// Durable knowledge record proposal linking a recurring failure signature to its
/// closed-loop remediation todo operation ID without fabricating proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostmortemKnowledgeDraft {
    pub knowledge_id: String,
    pub postmortem_id: String,
    pub incident_ref: String,
    pub failure_signature: String,
    pub recurring_count: u32,
    pub remediation_operation_id: String,
    pub anchor: RevisionAnchor,
    pub lesson_summary: String,
    pub grants_readiness: bool,
}

/// Complete closed-loop hardening output for an accepted `decapod.postmortem.v1` bundle (#27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostmortemHardeningPlan {
    pub schema_version: String,
    pub postmortem_id: String,
    pub remediation_todo: DecapodTodoDraft,
    pub regression_claim_draft: RegressionClaimDraft,
    pub living_spec_proposals: Vec<LivingSpecProposalDraft>,
    pub knowledge_artifact_draft: PostmortemKnowledgeDraft,
}

impl PostmortemHardeningPlan {
    pub fn from_bundle(bundle: &PostmortemBundleV1) -> Result<Self, DecapodTodoError> {
        let remediation_todo = DecapodTodoDraft::from_postmortem(bundle)?;
        let redacted_sig = sanitize_single_line(&redact_secrets(bundle.failure_signature.trim()));
        let redacted_root = redact_secrets(bundle.root_cause_summary.trim());
        let redacted_title = sanitize_single_line(&redact_secrets(bundle.title.trim()));
        let operation_id = bundle.deterministic_operation_id();

        let claim_digest = sha256_hex(
            format!("claim|{}|{}", bundle.postmortem_id.trim(), redacted_sig).as_bytes(),
        );
        let claim_id = format!("claim-pm-{}", &claim_digest[..12]);
        let mut proof_refs = vec![bundle.incident_ref.trim().to_string()];
        proof_refs.extend(bundle.artifact_ids.iter().cloned());
        let statement = format!(
            "Regression guard prevents recurrence of '{}' ({}) anchored at {}",
            redacted_sig,
            bundle.incident_ref.trim(),
            bundle.anchor.compact_label()
        );
        let falsifier = format!(
            "Replaying failure signature '{}' or its regression counterexample reproduces the incident or fails decapod validate.",
            redacted_sig
        );
        let cli_command_hint = format!(
            "decapod govern artifacts claim --id {claim_id} --status open --proof-ref {}",
            bundle.incident_ref.trim()
        );

        let regression_claim_draft = RegressionClaimDraft {
            claim_id,
            statement,
            falsifier,
            failure_signature: redacted_sig.clone(),
            anchor: bundle.anchor.clone(),
            proof_refs,
            grants_readiness: false,
            cli_command_hint,
        };

        let target_specs: Vec<String> = if bundle.affected_specs.is_empty() {
            vec![
                ".decapod/managed/specs/ARCHITECTURE.md".to_string(),
                ".decapod/managed/specs/INTERFACES.md".to_string(),
            ]
        } else {
            bundle.affected_specs.clone()
        };
        let living_spec_proposals = target_specs
            .into_iter()
            .map(|spec_path| {
                let section = if spec_path.ends_with("INTENT.md") {
                    "Acceptance Criteria".to_string()
                } else if spec_path.ends_with("ARCHITECTURE.md") {
                    "Risks and Mitigations".to_string()
                } else {
                    "Failure Semantics".to_string()
                };
                LivingSpecProposalDraft {
                    spec_path,
                    section,
                    proposed_guardrail: format!(
                        "Guard against '{}' ({}): {}",
                        redacted_sig, redacted_title, redacted_root
                    ),
                    affected_paths: bundle.affected_paths.clone(),
                    incident_ref: bundle.incident_ref.trim().to_string(),
                }
            })
            .collect();

        let knowledge_digest = sha256_hex(
            format!("knowledge|{}|{}", redacted_sig, bundle.incident_ref.trim()).as_bytes(),
        );
        let knowledge_artifact_draft = PostmortemKnowledgeDraft {
            knowledge_id: format!("know_pm_{}", &knowledge_digest[..16]),
            postmortem_id: bundle.postmortem_id.trim().to_string(),
            incident_ref: bundle.incident_ref.trim().to_string(),
            failure_signature: redacted_sig,
            recurring_count: bundle.recurring_count.max(1),
            remediation_operation_id: operation_id,
            anchor: bundle.anchor.clone(),
            lesson_summary: redacted_root,
            grants_readiness: false,
        };

        Ok(Self {
            schema_version: "amnion.postmortem_hardening.v1".to_string(),
            postmortem_id: bundle.postmortem_id.trim().to_string(),
            remediation_todo,
            regression_claim_draft,
            living_spec_proposals,
            knowledge_artifact_draft,
        })
    }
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

/// Live Decapod todo entry pairing the canonical `DecapodTodoRecord` with its
/// optional lease generation observed from `decapod todo list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapodTodoLiveEntry {
    pub record: DecapodTodoRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_generation: Option<u64>,
}

/// Result of listing live Decapod todos with observed task generation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapodTodoLiveList {
    pub backend: DecapodBackendPosture,
    pub items: Vec<DecapodTodoLiveEntry>,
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
    let live = list_decapod_todos_live(repo_root, status, decapod_bin)?;
    Ok(DecapodTodoList {
        backend: live.backend,
        items: live.items.into_iter().map(|entry| entry.record).collect(),
        root: live.root,
    })
}

/// Lists live Decapod todos in `repo_root` together with their observed
/// lease generation, where available. A task revision tracks unrelated edits.
pub fn list_decapod_todos_live(
    repo_root: &Path,
    status: Option<&str>,
    decapod_bin: Option<&Path>,
) -> Result<DecapodTodoLiveList, DecapodTodoError> {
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
        let task_generation = extract_todo_generation(entry);
        items.push(DecapodTodoLiveEntry {
            record,
            task_generation,
        });
    }

    let root = raw.get("root").and_then(Value::as_str).map(str::to_owned);
    Ok(DecapodTodoLiveList {
        backend,
        items,
        root,
    })
}

fn extract_todo_generation(entry: &Value) -> Option<u64> {
    let value = entry
        .get("lease_generation")
        .or_else(|| entry.pointer("/lease/generation"))?;
    value
        .as_u64()
        .or_else(|| value.as_str()?.trim().parse().ok())
        .filter(|n| *n > 0)
}

/// A released task can retain its old generation. Require the live claim itself.
pub(crate) fn active_lease_generation(
    repo_root: &Path,
    task_id: &str,
    decapod_bin: Option<&Path>,
) -> Option<u64> {
    let output = Command::new(resolve_decapod_bin(decapod_bin))
        .current_dir(repo_root)
        .env("DECAPOD_CLAIM_AUTORUN", "0")
        .args([
            "todo",
            "claim-status",
            "--id",
            task_id,
            "--format",
            "json",
            "--headless",
        ])
        .output()
        .ok()?;
    let raw: Value = serde_json::from_slice(&output.stdout).ok()?;
    let claim = raw.get("claim_status")?;
    if !output.status.success()
        || raw["cmd"] != "todo.claim-status"
        || raw["source"] != "state"
        || raw["status"] != "ok"
        || raw["id"] != task_id
        || claim["task_status"] != "in_progress"
        || claim["assigned_to"].as_str()?.trim().is_empty()
        || !matches!(
            claim["lease_authority"].as_str()?,
            "local_single_host" | "remote_cas_authoritative"
        )
    {
        return None;
    }
    let expiry = claim["lease_expires_at"]
        .as_str()?
        .strip_suffix('Z')?
        .parse::<u64>()
        .ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    if expiry <= now {
        return None;
    }
    extract_todo_generation(claim)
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
