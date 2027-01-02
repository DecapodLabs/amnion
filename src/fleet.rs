//! Multi-repo group Portfolio Inbox, `FleetDispute` triage state machine,
//! reconstructed handoff summaries, scoped
//! high-materiality delivery approval routing, and per-repo confirmed
//! `GovernedChange` todo fan-out (#28).
//!
//! All multi-repo aggregation is strictly read-only (`atomic_global_snapshot: false`)
//! and preserves independent per-repo authority boundaries. Upstream receipts
//! act solely as input preconditions (`grants_downstream_readiness: false`) and
//! never satisfy or weaken downstream `decapod validate`.

use crate::actions::{
    ActionAckStatus, ActionCorrelation, ActionOperation, ActionReceiptAck, next_request_id,
};
use crate::decapod_enrichment::{RpcOpOutcome, run_decapod_rpc_typed};
use crate::decapod_todo::{AuthoredDecapodTodo, DecapodTodoDraft, author_decapod_todo};
use crate::events::{
    RequestMode, SourceFreshness, SourceType, contains_sensitive_material, now_iso8601,
    parse_iso8601_unix_seconds, redact_secrets, strip_private_prompt_and_reasoning,
};
use crate::pincher_adapter::{canonical_repo_id, sha256_hex};
use crate::projection::{
    ConversationRole, InquisitionCapabilityState, IntentProjection, ModelSwapRecord,
};
use crate::thread_interaction::ThreadState;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

pub const FEDERATION_GROUP_SCHEMA_V1: &str = "decapod.federation.group.v1";
pub const HANDOFF_ENVELOPE_SCHEMA_V2: &str = "amnion.handoff-summary.v2";
pub const COLD_HANDOFF_CONTINUITY_SCHEMA_V1: &str = "amnion.cold-handoff-continuity.v1";
pub const PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2: &str = "decapod.handoff-envelope.v2";
pub const FLEET_PORTFOLIO_SCHEMA_V1: &str = "amnion.fleet_portfolio.v1";
pub const MAX_HANDOFF_ENVELOPE_BYTES: usize = 256 * 1024;
pub const MAX_VERIFIED_CORRECTIONS: usize = 32;
pub const MAX_VERIFIED_CORRECTION_CHARS: usize = 512;
pub const MAX_MEMORIA_CONTEXT_REFS: usize = 16;

const FORBIDDEN_TRANSCRIPT_KEYS: &[&str] = &[
    "transcript",
    "raw_transcript",
    "chat_history",
    "chat_transcript",
    "conversation_dump",
    "conversation_history",
    "raw_messages",
    "messages",
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FleetError {
    #[error("invalid group manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid handoff envelope: {0}")]
    InvalidHandoffEnvelope(String),
    #[error("handoff envelope exceeds {MAX_HANDOFF_ENVELOPE_BYTES} byte limit ({actual} bytes)")]
    HandoffEnvelopeTooLarge { actual: usize },
    #[error("handoff envelope contains forbidden raw transcript content: {0}")]
    RawTranscriptForbidden(String),
    #[error("sensitive or secret material detected in {0}")]
    SensitiveMaterial(String),
    #[error("dispute triage transition rejected: {0}")]
    DisputeTriageRejected(String),
    #[error("MODE_GOVERNED_REQUIRED: {0}")]
    GovernedModeRequired(String),
    #[error("DELIVERY_EXECUTION_DISABLED: repository/environment posture is observe_only ({0})")]
    DeliveryExecutionDisabled(String),
    #[error("APPROVAL_EXPIRED: approval request '{approval_id}' expired at {expires_at}")]
    ApprovalExpired {
        approval_id: String,
        expires_at: String,
    },
    #[error("COMMIT_SHA_MISMATCH: expected '{expected}', got '{actual}'")]
    CommitShaMismatch { expected: String, actual: String },
    #[error(
        "VALIDATION_PROOF_REQUIRED: cannot approve delivery for commit '{commit_sha}' without a verified Decapod validation receipt"
    )]
    ValidationProofRequired { commit_sha: String },
    #[error("CONFIRMATION_REQUIRED: operator confirmation is required before per-repo fan-out")]
    ConfirmationRequired,
    #[error("I/O error: {0}")]
    Io(String),
}

// ---------------------------------------------------------------------------
// 1. Multi-Repo Group Manifest & Read-Only Discovery (`decapod.federation.group.v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoWatermark {
    pub commit_sha: String,
    #[serde(default = "default_hash_alg")]
    pub hash_alg: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_sha: Option<String>,
    pub observed_at: String,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default)]
    pub observed: bool,
}

fn default_hash_alg() -> String {
    "sha1".to_string()
}

impl RepoWatermark {
    pub fn unobserved(branch: impl Into<String>, observed_at: impl Into<String>) -> Self {
        Self {
            commit_sha: "unobserved".to_string(),
            hash_alg: "unknown".to_string(),
            branch: branch.into(),
            tag: None,
            tree_sha: None,
            observed_at: observed_at.into(),
            dirty: false,
            observed: false,
        }
    }

    pub fn short_sha(&self) -> String {
        if !self.observed {
            return "unobs".to_string();
        }
        self.commit_sha.chars().take(7).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberRepo {
    pub canonical_repo: String,
    pub role: String,
    pub default_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark: Option<RepoWatermark>,
    #[serde(default)]
    pub has_decapod_state: bool,
    #[serde(default)]
    pub freshness: SourceFreshness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossRepoEdge {
    pub from_repo: String,
    pub to_repo: String,
    pub edge_kind: String,
    pub pinned_ref: String,
    #[serde(default)]
    pub drifted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_reason: Option<String>,
}

/// Upstream cross-repo receipt reference enforcing hard non-spoofing:
/// an upstream repo's verified receipt acts strictly as an input precondition
/// and NEVER satisfies or weakens downstream `decapod validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossRepoReceiptRef {
    pub xrepo_uri: String,
    pub upstream_repo_id: String,
    pub commit_sha: String,
    #[serde(default = "default_hash_alg")]
    pub hash_alg: String,
    pub receipt_digest: String,
    #[serde(default)]
    pub verified_as_precondition: bool,
    #[serde(default)]
    pub grants_downstream_readiness: bool,
}

impl CrossRepoReceiptRef {
    pub fn validate(&self) -> Result<(), FleetError> {
        if !self.xrepo_uri.starts_with("xrepo:") || self.xrepo_uri.chars().any(char::is_whitespace)
        {
            return Err(FleetError::InvalidManifest(format!(
                "CrossRepoReceiptRef URI '{}' must start with 'xrepo:' and contain no whitespace",
                self.xrepo_uri
            )));
        }
        if self.upstream_repo_id.trim().is_empty() || self.commit_sha.trim().is_empty() {
            return Err(FleetError::InvalidManifest(
                "CrossRepoReceiptRef requires non-empty upstream_repo_id and commit_sha"
                    .to_string(),
            ));
        }
        if self.grants_downstream_readiness {
            return Err(FleetError::InvalidManifest(
                "CrossRepoReceiptRef cannot grant downstream readiness (hard non-spoofing invariant)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    pub fn clamp_non_spoofing(&mut self) {
        self.grants_downstream_readiness = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseTrainStageStatus {
    Ready,
    Drifted,
    Blocked,
    #[default]
    Unobserved,
}

impl ReleaseTrainStageStatus {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Ready => "[STAGE:READY]",
            Self::Drifted => "[STAGE:DRIFT]",
            Self::Blocked => "[STAGE:BLOCK]",
            Self::Unobserved => "[STAGE:UNOBS]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTrainStage {
    pub stage_id: String,
    pub label: String,
    #[serde(default)]
    pub repos: Vec<String>,
    #[serde(default)]
    pub status: ReleaseTrainStageStatus,
    #[serde(default)]
    pub blocking_reasons: Vec<String>,
    #[serde(default)]
    pub grants_downstream_readiness: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTrainProjection {
    pub train_id: String,
    pub name: String,
    #[serde(default)]
    pub stages: Vec<ReleaseTrainStage>,
    #[serde(default)]
    pub current_stage_index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupManifestV1 {
    #[serde(default = "default_group_schema")]
    pub schema_version: String,
    pub group_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub repos: Vec<GroupMemberRepo>,
    #[serde(default)]
    pub edges: Vec<CrossRepoEdge>,
    #[serde(default)]
    pub release_trains: Vec<ReleaseTrainProjection>,
    #[serde(default)]
    pub cross_repo_receipts: Vec<CrossRepoReceiptRef>,
    /// Multi-repo watermarks are collected per-repo independently; never claimed as a
    /// globally atomic snapshot.
    #[serde(default)]
    pub atomic_global_snapshot: bool,
}

fn default_group_schema() -> String {
    FEDERATION_GROUP_SCHEMA_V1.to_string()
}

impl GroupManifestV1 {
    /// Parses a `decapod.federation.group.v1` manifest from either JSON or
    /// lightweight TOML (`decapod-group.toml` / `.decapod/federation-group.toml`)
    /// without mutating any repository state.
    pub fn load_from_path(path: &Path) -> Result<Self, FleetError> {
        let raw = fs::read_to_string(path)
            .map_err(|err| FleetError::Io(format!("failed to read {}: {err}", path.display())))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut manifest = Self::parse_str(&raw)?;
        for repo in &mut manifest.repos {
            if let Some(rel) = repo.local_path.clone()
                && rel.is_relative()
            {
                repo.local_path = Some(base_dir.join(rel));
            }
        }
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn parse_str(raw: &str) -> Result<Self, FleetError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(FleetError::InvalidManifest(
                "group manifest is empty".to_string(),
            ));
        }
        let mut manifest = if trimmed.starts_with('{') {
            serde_json::from_str::<Self>(trimmed)
                .map_err(|err| FleetError::InvalidManifest(format!("invalid JSON: {err}")))?
        } else {
            parse_group_toml(trimmed)?
        };
        manifest.clamp_invariants();
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn clamp_invariants(&mut self) {
        self.atomic_global_snapshot = false;
        for train in &mut self.release_trains {
            for stage in &mut train.stages {
                stage.grants_downstream_readiness = false;
            }
        }
        for rcpt in &mut self.cross_repo_receipts {
            rcpt.clamp_non_spoofing();
        }
    }

    pub fn validate(&self) -> Result<(), FleetError> {
        if self.schema_version != FEDERATION_GROUP_SCHEMA_V1 {
            return Err(FleetError::InvalidManifest(format!(
                "unsupported schema_version '{}'; expected '{FEDERATION_GROUP_SCHEMA_V1}'",
                self.schema_version
            )));
        }
        if self.group_id.trim().is_empty() {
            return Err(FleetError::InvalidManifest(
                "group_id cannot be empty".to_string(),
            ));
        }
        if self.atomic_global_snapshot {
            return Err(FleetError::InvalidManifest(
                "atomic_global_snapshot must be false for independent per-repo watermarks"
                    .to_string(),
            ));
        }
        for repo in &self.repos {
            if repo.canonical_repo.trim().is_empty() {
                return Err(FleetError::InvalidManifest(
                    "member repo canonical_repo cannot be empty".to_string(),
                ));
            }
        }
        for rcpt in &self.cross_repo_receipts {
            rcpt.validate()?;
        }
        Ok(())
    }
}

fn parse_group_toml(raw: &str) -> Result<GroupManifestV1, FleetError> {
    let mut schema_version = FEDERATION_GROUP_SCHEMA_V1.to_string();
    let mut group_id = String::new();
    let mut name = String::new();
    let mut repos: Vec<GroupMemberRepo> = Vec::new();
    let mut edges: Vec<CrossRepoEdge> = Vec::new();
    let mut trains: Vec<ReleaseTrainProjection> = Vec::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Root,
        Group,
        Repo,
        Edge,
        Train,
        TrainStage,
    }
    let mut section = Section::Root;

    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[group]" {
            section = Section::Group;
            continue;
        }
        if line == "[[repos]]" || line == "[[members]]" {
            section = Section::Repo;
            repos.push(GroupMemberRepo {
                canonical_repo: String::new(),
                role: "service".to_string(),
                default_branch: "main".to_string(),
                local_path: None,
                watermark: None,
                has_decapod_state: false,
                freshness: SourceFreshness::Unknown,
            });
            continue;
        }
        if line == "[[edges]]" {
            section = Section::Edge;
            edges.push(CrossRepoEdge {
                from_repo: String::new(),
                to_repo: String::new(),
                edge_kind: "contract".to_string(),
                pinned_ref: String::new(),
                drifted: false,
                drift_reason: None,
            });
            continue;
        }
        if line == "[[release_trains]]" {
            section = Section::Train;
            trains.push(ReleaseTrainProjection {
                train_id: format!("train-{}", trains.len() + 1),
                name: String::new(),
                stages: Vec::new(),
                current_stage_index: 0,
            });
            continue;
        }
        if line == "[[release_trains.stages]]" {
            section = Section::TrainStage;
            if trains.is_empty() {
                trains.push(ReleaseTrainProjection {
                    train_id: "train-1".to_string(),
                    name: "default".to_string(),
                    stages: Vec::new(),
                    current_stage_index: 0,
                });
            }
            if let Some(train) = trains.last_mut() {
                train.stages.push(ReleaseTrainStage {
                    stage_id: format!("stage-{}", train.stages.len() + 1),
                    label: String::new(),
                    repos: Vec::new(),
                    status: ReleaseTrainStageStatus::Unobserved,
                    blocking_reasons: Vec::new(),
                    grants_downstream_readiness: false,
                });
            }
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let unquoted = strip_toml_quotes(val);

        match section {
            Section::Root | Section::Group => match key {
                "schema_version" => schema_version = unquoted,
                "group_id" | "id" => group_id = unquoted,
                "name" => name = unquoted,
                "atomic_global_snapshot" if val == "true" => {
                    return Err(FleetError::InvalidManifest(
                        "atomic_global_snapshot cannot be true".to_string(),
                    ));
                }
                _ => {}
            },
            Section::Repo => {
                if let Some(repo) = repos.last_mut() {
                    match key {
                        "canonical_repo" | "repo_id" => repo.canonical_repo = unquoted,
                        "role" => repo.role = unquoted,
                        "default_branch" | "branch" => repo.default_branch = unquoted,
                        "local_path" | "path" => repo.local_path = Some(PathBuf::from(unquoted)),
                        _ => {}
                    }
                }
            }
            Section::Edge => {
                if let Some(edge) = edges.last_mut() {
                    match key {
                        "from_repo" | "from" => edge.from_repo = unquoted,
                        "to_repo" | "to" => edge.to_repo = unquoted,
                        "edge_kind" | "kind" => edge.edge_kind = unquoted,
                        "pinned_ref" | "ref" => edge.pinned_ref = unquoted,
                        "drifted" => edge.drifted = val == "true",
                        "drift_reason" => edge.drift_reason = Some(unquoted),
                        _ => {}
                    }
                }
            }
            Section::Train => {
                if let Some(train) = trains.last_mut() {
                    match key {
                        "train_id" | "id" => train.train_id = unquoted,
                        "name" => train.name = unquoted,
                        _ => {}
                    }
                }
            }
            Section::TrainStage => {
                if let Some(stage) = trains.last_mut().and_then(|t| t.stages.last_mut()) {
                    match key {
                        "stage_id" | "id" => stage.stage_id = unquoted,
                        "label" | "name" => stage.label = unquoted,
                        "repos" => stage.repos = parse_toml_string_array(val),
                        "status" => {
                            stage.status = match unquoted.to_ascii_lowercase().as_str() {
                                "ready" => ReleaseTrainStageStatus::Ready,
                                "drifted" => ReleaseTrainStageStatus::Drifted,
                                "blocked" => ReleaseTrainStageStatus::Blocked,
                                _ => ReleaseTrainStageStatus::Unobserved,
                            };
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if name.is_empty() {
        name = group_id.clone();
    }

    Ok(GroupManifestV1 {
        schema_version,
        group_id,
        name,
        repos,
        edges,
        release_trains: trains,
        cross_repo_receipts: Vec::new(),
        atomic_global_snapshot: false,
    })
}

fn strip_toml_quotes(raw: &str) -> String {
    let s = raw.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .split(',')
        .map(strip_toml_quotes)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Strictly read-only local directory scanner discovering Decapod-managed
/// repositories (`--scan <dir>`). Never creates files, locks, or commits.
pub fn discover_repos_in_dir(scan_dir: &Path, max_depth: usize) -> Vec<GroupMemberRepo> {
    let mut found = Vec::new();
    let mut seen_paths = BTreeSet::new();
    scan_dir_recursive(scan_dir, 0, max_depth, &mut seen_paths, &mut found);
    found.sort_by(|a, b| a.canonical_repo.cmp(&b.canonical_repo));
    found
}

fn scan_dir_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    seen: &mut BTreeSet<PathBuf>,
    out: &mut Vec<GroupMemberRepo>,
) {
    if !dir.is_dir() {
        return;
    }
    let decapod_dir = dir.join(".decapod");
    if decapod_dir.is_dir() {
        let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if seen.insert(canonical.clone()) {
            out.push(inspect_local_repo_readonly(&canonical, None, None));
        }
        return;
    }
    if depth >= max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.') && n != "target" && n != "node_modules")
        })
        .collect();
    subdirs.sort();
    for sub in subdirs {
        scan_dir_recursive(&sub, depth + 1, max_depth, seen, out);
    }
}

/// Read-only inspection of a single repository root for independent watermark capture.
pub fn inspect_local_repo_readonly(
    repo_root: &Path,
    canonical_override: Option<&str>,
    role_override: Option<&str>,
) -> GroupMemberRepo {
    let observed_at = now_iso8601();
    let has_decapod_state = repo_root.join(".decapod").is_dir();
    let canonical_repo = canonical_override
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| canonical_repo_id(repo_root));
    let watermark = read_git_watermark_readonly(repo_root, &observed_at);
    let default_branch = watermark
        .as_ref()
        .map(|w| w.branch.clone())
        .filter(|b| !b.is_empty() && b != "HEAD")
        .unwrap_or_else(|| "main".to_string());
    let freshness = if watermark.as_ref().is_some_and(|w| w.observed) {
        SourceFreshness::Fresh
    } else if has_decapod_state {
        SourceFreshness::Unknown
    } else {
        SourceFreshness::Unavailable {
            reason: format!("no git/decapod state readable at {}", repo_root.display()),
        }
    };
    GroupMemberRepo {
        canonical_repo,
        role: role_override.unwrap_or("member").to_string(),
        default_branch,
        local_path: Some(repo_root.to_path_buf()),
        watermark,
        has_decapod_state,
        freshness,
    }
}

fn resolve_git_bin() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("git");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for fallback in [
        "/usr/bin/git",
        "/usr/local/bin/git",
        "/opt/homebrew/bin/git",
    ] {
        let p = Path::new(fallback);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn read_git_watermark_from_dotgit(repo_root: &Path, observed_at: &str) -> Option<RepoWatermark> {
    let head_path = repo_root.join(".git/HEAD");
    let raw_head = fs::read_to_string(&head_path).ok()?;
    let trimmed = raw_head.trim();
    let (branch, commit_sha) = if let Some(ref_rel) = trimmed.strip_prefix("ref:") {
        let ref_rel = ref_rel.trim();
        let branch = ref_rel
            .strip_prefix("refs/heads/")
            .unwrap_or(ref_rel)
            .to_string();
        let ref_file = repo_root.join(".git").join(ref_rel);
        let sha = fs::read_to_string(ref_file).ok()?.trim().to_string();
        (branch, sha)
    } else {
        ("HEAD".to_string(), trimmed.to_string())
    };
    if commit_sha.len() != 40 && commit_sha.len() != 64 {
        return None;
    }
    let hash_alg = if commit_sha.len() == 64 {
        "sha256".to_string()
    } else {
        "sha1".to_string()
    };
    Some(RepoWatermark {
        commit_sha,
        hash_alg,
        branch,
        tag: None,
        tree_sha: None,
        observed_at: observed_at.to_string(),
        dirty: false,
        observed: true,
    })
}

fn read_git_watermark_readonly(repo_root: &Path, observed_at: &str) -> Option<RepoWatermark> {
    let Some(git_bin) = resolve_git_bin() else {
        return read_git_watermark_from_dotgit(repo_root, observed_at)
            .or_else(|| Some(RepoWatermark::unobserved("unknown", observed_at)));
    };
    let head = Command::new(&git_bin)
        .current_dir(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok();
    let Some(head) = head.filter(|o| o.status.success()) else {
        return read_git_watermark_from_dotgit(repo_root, observed_at)
            .or_else(|| Some(RepoWatermark::unobserved("unknown", observed_at)));
    };
    let commit_sha = String::from_utf8_lossy(&head.stdout).trim().to_string();
    let hash_alg = if commit_sha.len() == 64 {
        "sha256".to_string()
    } else {
        "sha1".to_string()
    };
    let branch = Command::new(&git_bin)
        .current_dir(repo_root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HEAD".to_string());
    let tree_sha = Command::new(&git_bin)
        .current_dir(repo_root)
        .args(["rev-parse", "HEAD^{tree}"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    let tag = Command::new(&git_bin)
        .current_dir(repo_root)
        .args(["describe", "--tags", "--exact-match", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    let dirty = Command::new(&git_bin)
        .current_dir(repo_root)
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty());

    Some(RepoWatermark {
        commit_sha,
        hash_alg,
        branch,
        tag,
        tree_sha,
        observed_at: observed_at.to_string(),
        dirty,
        observed: true,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupConvergenceProjection {
    pub group_id: String,
    pub group_name: String,
    pub atomic_global_snapshot: bool,
    pub convergence_capability: InquisitionCapabilityState,
    pub blast_radius_capability: InquisitionCapabilityState,
    pub lineage_capability: InquisitionCapabilityState,
    #[serde(default)]
    pub repos: Vec<GroupMemberRepo>,
    #[serde(default)]
    pub edges: Vec<CrossRepoEdge>,
    #[serde(default)]
    pub release_trains: Vec<ReleaseTrainProjection>,
    #[serde(default)]
    pub cross_repo_receipts: Vec<CrossRepoReceiptRef>,
    pub drifted_edge_count: usize,
    pub unobserved_repo_count: usize,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    pub grants_current_readiness: bool,
}

impl GroupConvergenceProjection {
    pub fn from_manifest_and_rpcs(
        mut manifest: GroupManifestV1,
        decapod_bin: Option<&Path>,
        primary_repo: &Path,
    ) -> Self {
        manifest.clamp_invariants();
        let bin = decapod_bin
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("DECAPOD_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("decapod"));

        // Hydrate per-repo local watermarks read-only when local_path exists.
        for member in &mut manifest.repos {
            if let Some(ref local) = member.local_path
                && local.is_dir()
            {
                let inspected = inspect_local_repo_readonly(
                    local,
                    Some(&member.canonical_repo),
                    Some(&member.role),
                );
                member.watermark = inspected.watermark;
                member.has_decapod_state = inspected.has_decapod_state;
                member.freshness = inspected.freshness;
            } else if member.watermark.is_none() {
                member.watermark = Some(RepoWatermark::unobserved(
                    member.default_branch.clone(),
                    now_iso8601(),
                ));
                member.freshness = SourceFreshness::Unknown;
            }
        }

        let conv_rpc = run_decapod_rpc_typed(&bin, primary_repo, "observe.group.convergence");
        let blast_rpc = run_decapod_rpc_typed(&bin, primary_repo, "observe.group.blast_radius");
        let lin_rpc = run_decapod_rpc_typed(&bin, primary_repo, "observe.group.lineage");

        Self::synthesize_from_rpc_outcomes(manifest, &conv_rpc, &blast_rpc, &lin_rpc)
    }

    pub fn from_scan_dir(scan_dir: &Path, decapod_bin: Option<&Path>) -> Self {
        let repos = discover_repos_in_dir(scan_dir, 2);
        let group_name = scan_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("scanned-group")
            .to_string();
        let manifest = GroupManifestV1 {
            schema_version: FEDERATION_GROUP_SCHEMA_V1.to_string(),
            group_id: format!("scan:{group_name}"),
            name: format!("Scanned workspace ({group_name})"),
            repos,
            edges: Vec::new(),
            release_trains: Vec::new(),
            cross_repo_receipts: Vec::new(),
            atomic_global_snapshot: false,
        };
        let primary = manifest
            .repos
            .first()
            .and_then(|r| r.local_path.clone())
            .unwrap_or_else(|| scan_dir.to_path_buf());
        Self::from_manifest_and_rpcs(manifest, decapod_bin, &primary)
    }

    pub fn synthesize_from_rpc_outcomes(
        mut manifest: GroupManifestV1,
        convergence_rpc: &RpcOpOutcome,
        blast_radius_rpc: &RpcOpOutcome,
        lineage_rpc: &RpcOpOutcome,
    ) -> Self {
        manifest.clamp_invariants();
        let mut diagnostics = Vec::new();
        let convergence_capability = map_rpc_capability(
            "observe.group.convergence",
            convergence_rpc,
            &mut diagnostics,
        );
        let blast_radius_capability = map_rpc_capability(
            "observe.group.blast_radius",
            blast_radius_rpc,
            &mut diagnostics,
        );
        let lineage_capability =
            map_rpc_capability("observe.group.lineage", lineage_rpc, &mut diagnostics);

        if let Some(val) = convergence_rpc.ok_value() {
            let res = val.get("result").unwrap_or(val);
            if let Some(arr) = res.get("drifted_edges").and_then(Value::as_array) {
                for item in arr {
                    let from_repo = item
                        .get("from_repo")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let to_repo = item
                        .get("to_repo")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let reason = item
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(redact_secrets);
                    if let Some(existing) = manifest
                        .edges
                        .iter_mut()
                        .find(|e| e.from_repo == from_repo && e.to_repo == to_repo)
                    {
                        existing.drifted = true;
                        existing.drift_reason = reason;
                    } else {
                        manifest.edges.push(CrossRepoEdge {
                            from_repo,
                            to_repo,
                            edge_kind: item
                                .get("edge_kind")
                                .and_then(Value::as_str)
                                .unwrap_or("contract")
                                .to_string(),
                            pinned_ref: item
                                .get("pinned_ref")
                                .and_then(Value::as_str)
                                .unwrap_or("xrepo:unpinned")
                                .to_string(),
                            drifted: true,
                            drift_reason: reason,
                        });
                    }
                }
            }
        }

        let drifted_edge_count = manifest.edges.iter().filter(|e| e.drifted).count();
        let unobserved_repo_count = manifest
            .repos
            .iter()
            .filter(|r| !r.watermark.as_ref().is_some_and(|w| w.observed))
            .count();

        Self {
            group_id: manifest.group_id,
            group_name: manifest.name,
            atomic_global_snapshot: false,
            convergence_capability,
            blast_radius_capability,
            lineage_capability,
            repos: manifest.repos,
            edges: manifest.edges,
            release_trains: manifest.release_trains,
            cross_repo_receipts: manifest.cross_repo_receipts,
            drifted_edge_count,
            unobserved_repo_count,
            diagnostics,
            grants_current_readiness: false,
        }
    }
}

fn map_rpc_capability(
    op: &str,
    outcome: &RpcOpOutcome,
    diagnostics: &mut Vec<String>,
) -> InquisitionCapabilityState {
    match outcome {
        RpcOpOutcome::Available(_) => InquisitionCapabilityState::Available,
        RpcOpOutcome::NotAdvertised { operation, reason } => {
            InquisitionCapabilityState::NotAdvertised {
                operation: operation.clone(),
                reason: reason.clone(),
            }
        }
        RpcOpOutcome::CapabilityUnavailable { operation, reason }
        | RpcOpOutcome::TransportUnavailable { operation, reason } => {
            diagnostics.push(format!("{operation} unavailable: {reason}"));
            InquisitionCapabilityState::CapabilityUnavailable {
                operation: operation.clone(),
                reason: reason.clone(),
            }
        }
        RpcOpOutcome::Failed { operation, reason } => {
            diagnostics.push(format!("{op} failed: {reason}"));
            InquisitionCapabilityState::Unsupported {
                operation: operation.clone(),
                reason: reason.clone(),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. `FleetDispute` Triage State Machine (anti-flattening!)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetDisputeStatus {
    Open,
    UnderTriage,
    NeedsIndependentExecution,
    Adjudicated,
    Escalated,
    Abstained,
}

impl FleetDisputeStatus {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Open => "[DISPUTE:OPEN]",
            Self::UnderTriage => "[DISPUTE:TRIAGE]",
            Self::NeedsIndependentExecution => "[DISPUTE:EXEC]",
            Self::Adjudicated => "[DISPUTE:ADJ]",
            Self::Escalated => "[DISPUTE:ESC]",
            Self::Abstained => "[DISPUTE:ABSTAIN]",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisputePartyVerdict {
    Supported,
    Contradicted,
    Abstained,
    Unobserved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisputeClaimParty {
    pub principal_id: String,
    pub harness_kind: String,
    pub repo_id: String,
    pub candidate_sha: String,
    pub claim_id: String,
    pub verdict: DisputePartyVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterexample_ref: Option<String>,
    #[serde(default)]
    pub receipt_refs: Vec<String>,
    #[serde(default)]
    pub owner_resolved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDispute {
    pub dispute_id: String,
    pub repo_id: String,
    pub candidate_sha: String,
    pub requirement_id: String,
    pub summary: String,
    pub status: FleetDisputeStatus,
    #[serde(default)]
    pub parties: Vec<DisputeClaimParty>,
    /// Conflicting cross-repo or cross-agent receipt references — NEVER dropped!
    #[serde(default)]
    pub conflicting_receipt_refs: Vec<String>,
    /// Explicit abstentions preserved separately from observed failures or passes.
    #[serde(default)]
    pub abstentions: Vec<String>,
    /// Unresolved owners blocking premature adjudication.
    #[serde(default)]
    pub unresolved_owners: Vec<String>,
    #[serde(default)]
    pub counterexamples: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adjudication_basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adjudication_receipt_ref: Option<String>,
    #[serde(default)]
    pub abstentions_acknowledged: bool,
    #[serde(default)]
    pub grants_readiness: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetDisputeAction {
    StartTriage {
        actor: String,
    },
    AssignOwner {
        owner_id: String,
    },
    RequestIndependentExecution {
        actor: String,
        check_ref: String,
    },
    RecordAbstention {
        principal_id: String,
        reason: String,
    },
    AcknowledgeAbstentions {
        actor: String,
    },
    Adjudicate {
        actor: String,
        basis: String,
        independent_receipt_ref: String,
    },
    Escalate {
        actor: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDisputeTriageReceipt {
    pub dispute_id: String,
    pub previous_status: FleetDisputeStatus,
    pub next_status: FleetDisputeStatus,
    pub preserved_conflicting_receipts: usize,
    pub preserved_abstentions: usize,
    pub remaining_unresolved_owners: usize,
    pub recorded_at: String,
    pub grants_readiness: bool,
}

impl FleetDispute {
    /// Applies a typed triage state transition while strictly enforcing
    /// anti-flattening invariants:
    /// - Conflicting receipts and abstentions are NEVER erased or silently passed.
    /// - Adjudication fails closed if unresolved owners remain, abstentions are
    ///   unacknowledged, or no independent execution/adjudication receipt is supplied.
    pub fn apply_triage(
        &mut self,
        action: FleetDisputeAction,
    ) -> Result<FleetDisputeTriageReceipt, FleetError> {
        self.grants_readiness = false;
        let previous_status = self.status;

        // Reconcile unresolved owners & abstentions from party records first.
        for party in &self.parties {
            if !party.owner_resolved && !self.unresolved_owners.contains(&party.principal_id) {
                self.unresolved_owners.push(party.principal_id.clone());
            }
            if party.verdict == DisputePartyVerdict::Abstained {
                let tag = format!("{} ({})", party.principal_id, party.claim_id);
                if !self.abstentions.iter().any(|a| a.starts_with(&tag)) {
                    self.abstentions.push(tag);
                }
            }
            for r in &party.receipt_refs {
                if !self.conflicting_receipt_refs.contains(r) {
                    self.conflicting_receipt_refs.push(r.clone());
                }
            }
        }

        match action {
            FleetDisputeAction::StartTriage { actor } => {
                if actor.trim().is_empty() {
                    return Err(FleetError::DisputeTriageRejected(
                        "triage actor cannot be empty".to_string(),
                    ));
                }
                self.status = FleetDisputeStatus::UnderTriage;
            }
            FleetDisputeAction::AssignOwner { owner_id } => {
                let clean = owner_id.trim();
                if clean.is_empty() {
                    return Err(FleetError::DisputeTriageRejected(
                        "owner_id cannot be empty".to_string(),
                    ));
                }
                self.unresolved_owners.retain(|o| o != clean);
                for party in &mut self.parties {
                    if party.principal_id == clean {
                        party.owner_resolved = true;
                    }
                }
                if self.status == FleetDisputeStatus::Open {
                    self.status = FleetDisputeStatus::UnderTriage;
                }
            }
            FleetDisputeAction::RequestIndependentExecution { actor, check_ref } => {
                if actor.trim().is_empty() || check_ref.trim().is_empty() {
                    return Err(FleetError::DisputeTriageRejected(
                        "independent execution requires non-empty actor and check_ref".to_string(),
                    ));
                }
                self.status = FleetDisputeStatus::NeedsIndependentExecution;
            }
            FleetDisputeAction::RecordAbstention {
                principal_id,
                reason,
            } => {
                let entry = format!("{}: {}", principal_id.trim(), redact_secrets(reason.trim()));
                if !self.abstentions.contains(&entry) {
                    self.abstentions.push(entry);
                }
                self.abstentions_acknowledged = false;
                self.status = FleetDisputeStatus::Abstained;
            }
            FleetDisputeAction::AcknowledgeAbstentions { actor } => {
                if actor.trim().is_empty() {
                    return Err(FleetError::DisputeTriageRejected(
                        "acknowledgement actor cannot be empty".to_string(),
                    ));
                }
                self.abstentions_acknowledged = true;
            }
            FleetDisputeAction::Adjudicate {
                actor,
                basis,
                independent_receipt_ref,
            } => {
                if actor.trim().is_empty() || basis.trim().is_empty() {
                    return Err(FleetError::DisputeTriageRejected(
                        "adjudication requires non-empty actor and basis".to_string(),
                    ));
                }
                if independent_receipt_ref.trim().is_empty() {
                    return Err(FleetError::DisputeTriageRejected(
                        "cannot adjudicate dispute without an independent execution or scoped adjudication receipt_ref".to_string(),
                    ));
                }
                if !self.unresolved_owners.is_empty() {
                    return Err(FleetError::DisputeTriageRejected(format!(
                        "cannot flatten dispute into Adjudicated while unresolved owners remain: {}",
                        self.unresolved_owners.join(", ")
                    )));
                }
                if !self.abstentions.is_empty() && !self.abstentions_acknowledged {
                    return Err(FleetError::DisputeTriageRejected(
                        "cannot adjudicate dispute while abstentions remain unacknowledged"
                            .to_string(),
                    ));
                }
                self.adjudication_basis = Some(redact_secrets(basis.trim()));
                self.adjudication_receipt_ref = Some(independent_receipt_ref.trim().to_string());
                self.status = FleetDisputeStatus::Adjudicated;
            }
            FleetDisputeAction::Escalate { actor, reason } => {
                if actor.trim().is_empty() || reason.trim().is_empty() {
                    return Err(FleetError::DisputeTriageRejected(
                        "escalation requires non-empty actor and reason".to_string(),
                    ));
                }
                self.adjudication_basis =
                    Some(format!("escalated: {}", redact_secrets(reason.trim())));
                self.status = FleetDisputeStatus::Escalated;
            }
        }

        Ok(FleetDisputeTriageReceipt {
            dispute_id: self.dispute_id.clone(),
            previous_status,
            next_status: self.status,
            preserved_conflicting_receipts: self.conflicting_receipt_refs.len(),
            preserved_abstentions: self.abstentions.len(),
            remaining_unresolved_owners: self.unresolved_owners.len(),
            recorded_at: now_iso8601(),
            grants_readiness: false,
        })
    }
}

// ---------------------------------------------------------------------------
// 3. Zero-Transcript Handoff Envelope (`amnion.handoff-summary.v2`) &
//    Pincher Interop (`decapod.handoff-envelope.v2`), Verified User Corrections,
//    and Separately Authorized Memoria Context References (#28, #67, #83)
// ---------------------------------------------------------------------------

/// Bounded, secret-redacted active verified user correction preserved across
/// cold handoffs and model swaps (#83).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedUserCorrection {
    pub correction_id: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_input_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub recorded_at: String,
}

impl VerifiedUserCorrection {
    pub fn validate(&self) -> Result<(), FleetError> {
        if self.correction_id.trim().is_empty()
            || self.summary.trim().is_empty()
            || self.recorded_at.trim().is_empty()
        {
            return Err(FleetError::InvalidHandoffEnvelope(
                "verified_user_corrections entry requires non-empty correction_id, summary, and recorded_at"
                    .to_string(),
            ));
        }
        if self.summary.chars().count() > MAX_VERIFIED_CORRECTION_CHARS {
            return Err(FleetError::InvalidHandoffEnvelope(format!(
                "verified_user_corrections summary exceeds {MAX_VERIFIED_CORRECTION_CHARS} character bound"
            )));
        }
        for value in [
            self.correction_id.as_str(),
            self.summary.as_str(),
            self.recorded_at.as_str(),
            self.supersedes_input_id.as_deref().unwrap_or_default(),
            self.sender_id.as_deref().unwrap_or_default(),
            self.thread_id.as_deref().unwrap_or_default(),
        ] {
            if contains_sensitive_material(value) {
                return Err(FleetError::SensitiveMaterial(
                    "verified_user_corrections entry".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Optional separately authorized Memoria context reference carried across cold
/// session handoffs (#83).
///
/// Strictly non-authoritative: `grants_readiness` and `grants_task_authority`
/// MUST always be `false`. Every reference is validated fail-closed for repo,
/// scope, authorization receipt, SHA-256 integrity, and zero secret/cross-tenant
/// leakage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedMemoriaContextRef {
    pub artifact_id: String,
    pub content_sha256: String,
    pub repo_id: String,
    pub scope: String,
    pub authorization_receipt_id: String,
    #[serde(default)]
    pub grants_readiness: bool,
    #[serde(default)]
    pub grants_task_authority: bool,
}

/// Typed fail-closed rejection reasons when validating an
/// [`AuthorizedMemoriaContextRef`] (#83).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MemoriaContextRejection {
    #[error(
        "MEMORIA_AUTHORITY_ESCALATION: Memoria context ref '{artifact_id}' cannot grant readiness or task authority"
    )]
    AuthorityEscalation { artifact_id: String },
    #[error("MEMORIA_INVALID_METADATA: {reason}")]
    InvalidMetadata { reason: String },
    #[error("MEMORIA_INVALID_DIGEST: artifact '{artifact_id}' has invalid SHA-256 '{digest}'")]
    InvalidDigestFormat { artifact_id: String, digest: String },
    #[error(
        "MEMORIA_REPO_MISMATCH: artifact '{artifact_id}' targets repo '{observed}', expected '{expected}'"
    )]
    RepoMismatch {
        artifact_id: String,
        expected: String,
        observed: String,
    },
    #[error("MEMORIA_SCOPE_MISMATCH: artifact '{artifact_id}' scope '{scope}' is not permitted")]
    ScopeMismatch { artifact_id: String, scope: String },
    #[error(
        "MEMORIA_AUTH_REVOKED: authorization receipt '{receipt_id}' for artifact '{artifact_id}' is revoked"
    )]
    AuthorizationRevoked {
        artifact_id: String,
        receipt_id: String,
    },
    #[error(
        "MEMORIA_AUTH_MISSING: authorization receipt '{receipt_id}' for artifact '{artifact_id}' is missing or unverified"
    )]
    AuthorizationMissingOrUnverified {
        artifact_id: String,
        receipt_id: String,
    },
    #[error(
        "MEMORIA_CONTENT_MISSING: observed content for artifact '{artifact_id}' is unavailable for SHA-256 verification"
    )]
    ContentUnavailable { artifact_id: String },
    #[error(
        "MEMORIA_DIGEST_MISMATCH: artifact '{artifact_id}' expected SHA-256 '{expected}', observed '{observed}'"
    )]
    DigestMismatch {
        artifact_id: String,
        expected: String,
        observed: String,
    },
    #[error(
        "MEMORIA_SECRET_LEAKAGE: artifact '{artifact_id}' contains sensitive or secret material"
    )]
    SecretLeakage { artifact_id: String },
    #[error(
        "MEMORIA_CROSS_TENANT_LEAKAGE: artifact '{artifact_id}' contains foreign repository/tenant data ('{observed}' != '{expected}')"
    )]
    CrossTenantLeakage {
        artifact_id: String,
        expected: String,
        observed: String,
    },
}

/// Fail-closed verification policy for separately authorized Memoria context refs (#83).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoriaContextVerificationPolicy {
    pub expected_repo_id: String,
    pub expected_tenant_id: Option<String>,
    pub allowed_scopes: Vec<String>,
    pub active_authorization_receipts: BTreeSet<String>,
    pub revoked_authorization_receipts: BTreeSet<String>,
    pub observed_artifacts: BTreeMap<String, String>,
    pub require_content_verification: bool,
}

fn normalize_repo_identifier(raw: &str) -> String {
    raw.trim()
        .trim_end_matches(".git")
        .trim_matches('/')
        .to_ascii_lowercase()
}

fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_forbidden_memoria_scope(scope: &str) -> bool {
    let trimmed = scope.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('*') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "all" | "global" | "any" | "cross_tenant" | "cross-tenant" | "wildcard" | "/"
    ) || lower.contains("cross-tenant")
        || lower.contains("cross_tenant")
}

impl AuthorizedMemoriaContextRef {
    /// Performs structural fail-closed validation against `expected_repo_id`
    /// without requiring live Memoria store access.
    pub fn validate_structural(
        &self,
        expected_repo_id: &str,
    ) -> Result<(), MemoriaContextRejection> {
        if self.grants_readiness || self.grants_task_authority {
            return Err(MemoriaContextRejection::AuthorityEscalation {
                artifact_id: self.artifact_id.clone(),
            });
        }
        for (field, value) in [
            ("artifact_id", self.artifact_id.as_str()),
            ("content_sha256", self.content_sha256.as_str()),
            ("repo_id", self.repo_id.as_str()),
            ("scope", self.scope.as_str()),
            (
                "authorization_receipt_id",
                self.authorization_receipt_id.as_str(),
            ),
        ] {
            if value.trim().is_empty() {
                return Err(MemoriaContextRejection::InvalidMetadata {
                    reason: format!("missing required field '{field}'"),
                });
            }
            if contains_sensitive_material(value) {
                return Err(MemoriaContextRejection::SecretLeakage {
                    artifact_id: self.artifact_id.clone(),
                });
            }
        }
        if self.artifact_id.contains("..") || self.artifact_id.contains('\0') {
            return Err(MemoriaContextRejection::InvalidMetadata {
                reason: format!("invalid artifact_id '{}'", self.artifact_id),
            });
        }
        if normalize_sha256_hex(&self.content_sha256).is_none() {
            return Err(MemoriaContextRejection::InvalidDigestFormat {
                artifact_id: self.artifact_id.clone(),
                digest: self.content_sha256.clone(),
            });
        }
        if !expected_repo_id.trim().is_empty()
            && normalize_repo_identifier(&self.repo_id)
                != normalize_repo_identifier(expected_repo_id)
        {
            return Err(MemoriaContextRejection::RepoMismatch {
                artifact_id: self.artifact_id.clone(),
                expected: expected_repo_id.to_string(),
                observed: self.repo_id.clone(),
            });
        }
        if is_forbidden_memoria_scope(&self.scope) {
            return Err(MemoriaContextRejection::ScopeMismatch {
                artifact_id: self.artifact_id.clone(),
                scope: self.scope.clone(),
            });
        }
        Ok(())
    }
}

/// Validates a separately authorized Memoria context reference fail-closed
/// against repo/scope boundaries, active/revoked authorization receipts,
/// SHA-256 content integrity, and secret / cross-tenant leakage guards (#83).
pub fn verify_authorized_memoria_ref(
    ctx_ref: &AuthorizedMemoriaContextRef,
    policy: &MemoriaContextVerificationPolicy,
) -> Result<(), MemoriaContextRejection> {
    ctx_ref.validate_structural(&policy.expected_repo_id)?;

    if !policy.allowed_scopes.is_empty()
        && !policy
            .allowed_scopes
            .iter()
            .any(|allowed| allowed.trim() == ctx_ref.scope.trim())
    {
        return Err(MemoriaContextRejection::ScopeMismatch {
            artifact_id: ctx_ref.artifact_id.clone(),
            scope: ctx_ref.scope.clone(),
        });
    }

    if policy
        .revoked_authorization_receipts
        .contains(ctx_ref.authorization_receipt_id.trim())
    {
        return Err(MemoriaContextRejection::AuthorizationRevoked {
            artifact_id: ctx_ref.artifact_id.clone(),
            receipt_id: ctx_ref.authorization_receipt_id.clone(),
        });
    }

    if !policy
        .active_authorization_receipts
        .contains(ctx_ref.authorization_receipt_id.trim())
    {
        return Err(MemoriaContextRejection::AuthorizationMissingOrUnverified {
            artifact_id: ctx_ref.artifact_id.clone(),
            receipt_id: ctx_ref.authorization_receipt_id.clone(),
        });
    }

    if let Some(content) = policy.observed_artifacts.get(&ctx_ref.artifact_id) {
        let expected_hex = normalize_sha256_hex(&ctx_ref.content_sha256).ok_or_else(|| {
            MemoriaContextRejection::InvalidDigestFormat {
                artifact_id: ctx_ref.artifact_id.clone(),
                digest: ctx_ref.content_sha256.clone(),
            }
        })?;
        let observed_hex = sha256_hex(content.as_bytes());
        if observed_hex != expected_hex {
            return Err(MemoriaContextRejection::DigestMismatch {
                artifact_id: ctx_ref.artifact_id.clone(),
                expected: expected_hex,
                observed: observed_hex,
            });
        }
        if contains_sensitive_material(content) {
            return Err(MemoriaContextRejection::SecretLeakage {
                artifact_id: ctx_ref.artifact_id.clone(),
            });
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(content) {
            if let Some(content_repo) = parsed
                .get("repo_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !policy.expected_repo_id.trim().is_empty()
                && normalize_repo_identifier(content_repo)
                    != normalize_repo_identifier(&policy.expected_repo_id)
            {
                return Err(MemoriaContextRejection::CrossTenantLeakage {
                    artifact_id: ctx_ref.artifact_id.clone(),
                    expected: policy.expected_repo_id.clone(),
                    observed: content_repo.to_string(),
                });
            }
            if let (Some(expected_tenant), Some(content_tenant)) = (
                policy.expected_tenant_id.as_deref().map(str::trim),
                parsed
                    .get("tenant_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) && !expected_tenant.is_empty()
                && !content_tenant.eq_ignore_ascii_case(expected_tenant)
            {
                return Err(MemoriaContextRejection::CrossTenantLeakage {
                    artifact_id: ctx_ref.artifact_id.clone(),
                    expected: expected_tenant.to_string(),
                    observed: content_tenant.to_string(),
                });
            }
        }
    } else if policy.require_content_verification {
        return Err(MemoriaContextRejection::ContentUnavailable {
            artifact_id: ctx_ref.artifact_id.clone(),
        });
    }

    Ok(())
}

/// Validates every `AuthorizedMemoriaContextRef` attached to a handoff envelope
/// against the supplied policy fail-closed.
pub fn verify_handoff_memoria_refs(
    refs: &[AuthorizedMemoriaContextRef],
    policy: &MemoriaContextVerificationPolicy,
) -> Result<(), MemoriaContextRejection> {
    if refs.len() > MAX_MEMORIA_CONTEXT_REFS {
        return Err(MemoriaContextRejection::InvalidMetadata {
            reason: format!(
                "memoria_context_refs count {} exceeds max {MAX_MEMORIA_CONTEXT_REFS}",
                refs.len()
            ),
        });
    }
    for ctx_ref in refs {
        verify_authorized_memoria_ref(ctx_ref, policy)?;
    }
    Ok(())
}

fn truncate_correction_summary(raw: &str) -> String {
    let clean = strip_private_prompt_and_reasoning(&redact_secrets(raw));
    let single_line = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = single_line.chars();
    let bounded: String = chars.by_ref().take(MAX_VERIFIED_CORRECTION_CHARS).collect();
    if chars.next().is_some() {
        let mut short: String = bounded
            .chars()
            .take(MAX_VERIFIED_CORRECTION_CHARS.saturating_sub(3))
            .collect();
        short.push_str("...");
        short
    } else {
        bounded
    }
}

/// Extracts bounded, secret-redacted active verified user corrections from
/// `IntentProjection::conversation` superseding chains (#83).
///
/// Unverified turns (`verified_intent == false`) are never admitted and cannot
/// supersede verified user corrections.
pub fn extract_verified_user_corrections_from_projection(
    projection: &IntentProjection,
) -> Vec<VerifiedUserCorrection> {
    let mut superseded_ids: BTreeSet<String> = BTreeSet::new();
    for turn in &projection.conversation {
        if turn.role == ConversationRole::Human
            && turn.verified_intent
            && let Some(ref target) = turn.supersedes_input_id
            && !target.trim().is_empty()
        {
            superseded_ids.insert(target.trim().to_string());
        }
    }

    let mut corrections = Vec::new();
    for turn in &projection.conversation {
        if turn.role != ConversationRole::Human || !turn.verified_intent {
            continue;
        }
        if turn.supersedes_input_id.is_none() {
            continue;
        }
        let id = turn
            .input_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(turn.turn_id.as_str())
            .to_string();
        if turn.superseded_by.is_some() || superseded_ids.contains(&id) {
            continue;
        }
        let summary = truncate_correction_summary(&turn.content);
        if summary.is_empty() {
            continue;
        }
        corrections.push(VerifiedUserCorrection {
            correction_id: id,
            summary,
            supersedes_input_id: turn.supersedes_input_id.clone(),
            sender_id: turn.sender_id.clone().map(|s| redact_secrets(&s)),
            thread_id: turn.thread_id.clone().map(|s| redact_secrets(&s)),
            recorded_at: turn.timestamp.clone(),
        });
    }
    if corrections.len() > MAX_VERIFIED_CORRECTIONS {
        let excess = corrections.len() - MAX_VERIFIED_CORRECTIONS;
        corrections.drain(0..excess);
    }
    corrections
}

/// Extracts bounded, secret-redacted active verified user corrections from a
/// reconciled [`ThreadState`] superseding chain (#83).
pub fn extract_verified_user_corrections_from_thread(
    thread: &ThreadState,
) -> Vec<VerifiedUserCorrection> {
    let mut superseded_ids: BTreeSet<String> = BTreeSet::new();
    for rec in thread.inputs.values() {
        if rec.authority.is_authorized()
            && !rec.cancelled
            && let Some(ref target) = rec.supersedes_input_id
            && !target.trim().is_empty()
        {
            superseded_ids.insert(target.trim().to_string());
        }
    }

    let mut corrections = Vec::new();
    for rec in thread.inputs.values() {
        if !rec.authority.is_authorized() || rec.cancelled || rec.supersedes_input_id.is_none() {
            continue;
        }
        if rec.superseded
            || rec.superseded_by.is_some()
            || superseded_ids.contains(rec.input_id.trim())
        {
            continue;
        }
        let summary = truncate_correction_summary(&rec.summary);
        if summary.is_empty() {
            continue;
        }
        corrections.push(VerifiedUserCorrection {
            correction_id: rec.input_id.clone(),
            summary,
            supersedes_input_id: rec.supersedes_input_id.clone(),
            sender_id: Some(redact_secrets(&rec.sender.sender_id)),
            thread_id: Some(redact_secrets(&thread.thread_id)),
            recorded_at: rec.observed_at.clone(),
        });
    }
    if corrections.len() > MAX_VERIFIED_CORRECTIONS {
        let excess = corrections.len() - MAX_VERIFIED_CORRECTIONS;
        corrections.drain(0..excess);
    }
    corrections
}

/// Structured rejected-hypothesis record carried in Pincher's
/// `decapod.handoff-envelope.v2` wire contract (#83).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PincherRejectedHypothesisRecord {
    pub hypothesis_id: String,
    pub summary: String,
    pub failure_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    pub recorded_at: String,
}

/// Schema-verified interop representation of Pincher's
/// `decapod.handoff-envelope.v2` zero-transcript custody handoff packet (#83).
///
/// Preserves strict `#[serde(deny_unknown_fields)]`, SHA-256 `envelope_digest`
/// verification, zero-transcript checks, and non-readiness guards without
/// weakening [`HandoffEnvelopeV2`]'s fail-closed validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PincherHandoffEnvelopeV2 {
    pub schema_version: String,
    pub envelope_id: String,
    pub run_id: String,
    pub intent_id: String,
    pub correlation_id: String,
    pub converged_intent: String,
    pub terminal_state: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_unit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_assumptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_obligations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_hypotheses: Vec<PincherRejectedHypothesisRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumed_capsule_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_user_corrections: Vec<VerifiedUserCorrection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memoria_context_refs: Vec<AuthorizedMemoriaContextRef>,
    #[serde(default)]
    pub raw_transcript_included: bool,
    #[serde(default)]
    pub grants_readiness: bool,
    pub envelope_digest: String,
    pub created_at: String,
}

impl PincherHandoffEnvelopeV2 {
    /// Deterministic SHA-256 digest matching Pincher's `decapod.handoff-envelope.v2`
    /// canonical digest computation.
    pub fn compute_digest(&self) -> String {
        let mut canonical = serde_json::json!({
            "schema_version": &self.schema_version,
            "envelope_id": &self.envelope_id,
            "run_id": &self.run_id,
            "intent_id": &self.intent_id,
            "correlation_id": &self.correlation_id,
            "converged_intent": &self.converged_intent,
            "terminal_state": &self.terminal_state,
            "repo_id": &self.repo_id,
            "branch": &self.branch,
            "commit_sha": &self.commit_sha,
            "base_sha": &self.base_sha,
            "task_id": &self.task_id,
            "work_unit_id": &self.work_unit_id,
            "lease_generation": self.lease_generation,
            "evidence_refs": &self.evidence_refs,
            "unresolved_assumptions": &self.unresolved_assumptions,
            "open_obligations": &self.open_obligations,
            "rejected_hypotheses": &self.rejected_hypotheses,
            "consumed_capsule_digests": &self.consumed_capsule_digests,
            "raw_transcript_included": false,
            "grants_readiness": false,
            "created_at": &self.created_at,
        });
        if !self.verified_user_corrections.is_empty()
            && let Some(obj) = canonical.as_object_mut()
        {
            obj.insert(
                "verified_user_corrections".to_string(),
                serde_json::to_value(&self.verified_user_corrections).unwrap_or(Value::Null),
            );
        }
        if !self.memoria_context_refs.is_empty()
            && let Some(obj) = canonical.as_object_mut()
        {
            obj.insert(
                "memoria_context_refs".to_string(),
                serde_json::to_value(&self.memoria_context_refs).unwrap_or(Value::Null),
            );
        }
        format!("sha256:{}", sha256_hex(canonical.to_string().as_bytes()))
    }

    /// Computes `envelope_digest` and verifies all invariants before returning.
    pub fn finalize(mut self) -> Result<Self, FleetError> {
        self.schema_version = PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2.to_string();
        self.raw_transcript_included = false;
        self.grants_readiness = false;
        self.envelope_digest = self.compute_digest();
        self.validate()?;
        Ok(self)
    }

    /// Strictly parses and verifies a JSON `decapod.handoff-envelope.v2` packet.
    /// Rejects unknown fields, raw transcript keys, oversized packets, digest
    /// tampering, secret leakage, and authority escalation fail-closed.
    pub fn parse_and_validate(raw_json: &str) -> Result<Self, FleetError> {
        if raw_json.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: raw_json.len(),
            });
        }
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(format!("invalid JSON: {err}")))?;
        if let Some(obj) = val.as_object() {
            for forbidden in FORBIDDEN_TRANSCRIPT_KEYS {
                if obj.contains_key(*forbidden) {
                    return Err(FleetError::RawTranscriptForbidden(format!(
                        "forbidden field '{forbidden}' present in decapod.handoff-envelope.v2"
                    )));
                }
            }
        }
        let envelope: Self = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn validate(&self) -> Result<(), FleetError> {
        if self.schema_version != PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2 {
            return Err(FleetError::InvalidHandoffEnvelope(format!(
                "unsupported schema_version '{}'; expected '{PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2}'",
                self.schema_version
            )));
        }
        if self.raw_transcript_included {
            return Err(FleetError::RawTranscriptForbidden(
                "raw_transcript_included must be false".to_string(),
            ));
        }
        if self.grants_readiness {
            return Err(FleetError::InvalidHandoffEnvelope(
                "decapod.handoff-envelope.v2 cannot assert grants_readiness=true".to_string(),
            ));
        }
        for (name, value) in [
            ("envelope_id", self.envelope_id.as_str()),
            ("run_id", self.run_id.as_str()),
            ("intent_id", self.intent_id.as_str()),
            ("converged_intent", self.converged_intent.as_str()),
            ("repo_id", self.repo_id.as_str()),
            ("created_at", self.created_at.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(FleetError::InvalidHandoffEnvelope(format!(
                    "missing required field '{name}'"
                )));
            }
        }
        let expected_digest = self.compute_digest();
        if self.envelope_digest != expected_digest {
            return Err(FleetError::InvalidHandoffEnvelope(format!(
                "envelope_digest mismatch: expected '{expected_digest}', observed '{}'",
                self.envelope_digest
            )));
        }
        let encoded = serde_json::to_string(self)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        if encoded.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: encoded.len(),
            });
        }
        for field_val in self
            .evidence_refs
            .iter()
            .chain(&self.unresolved_assumptions)
            .chain(&self.open_obligations)
            .chain(&self.consumed_capsule_digests)
            .chain(&self.branch)
            .chain(&self.commit_sha)
            .chain(&self.base_sha)
            .chain(&self.task_id)
            .chain(&self.work_unit_id)
            .chain([
                &self.envelope_id,
                &self.run_id,
                &self.intent_id,
                &self.correlation_id,
                &self.converged_intent,
                &self.terminal_state,
                &self.repo_id,
                &self.created_at,
            ])
        {
            if contains_sensitive_material(field_val) {
                return Err(FleetError::SensitiveMaterial(
                    "decapod.handoff-envelope.v2 content".to_string(),
                ));
            }
        }
        for hyp in &self.rejected_hypotheses {
            for val in [
                hyp.hypothesis_id.as_str(),
                hyp.summary.as_str(),
                hyp.failure_reason.as_str(),
                hyp.recorded_at.as_str(),
            ]
            .into_iter()
            .chain(hyp.evidence_refs.iter().map(String::as_str))
            {
                if contains_sensitive_material(val) {
                    return Err(FleetError::SensitiveMaterial(
                        "decapod.handoff-envelope.v2 rejected_hypotheses".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Converts a verified Pincher `decapod.handoff-envelope.v2` packet into
    /// Amnion's strictly validated `amnion.handoff-summary.v2` (`HandoffEnvelopeV2`).
    ///
    /// Preserves `verified_user_corrections` and `memoria_context_refs` without
    /// upgrading Pincher runtime `evidence_refs` into authoritative Decapod
    /// `verified_evidence_refs` (they are retained in `open_assumptions` for
    /// independent re-verification).
    pub fn to_amnion_summary(&self) -> Result<HandoffEnvelopeV2, FleetError> {
        self.validate()?;
        let commit_sha = self
            .commit_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                FleetError::InvalidHandoffEnvelope(
                    "decapod.handoff-envelope.v2 missing required commit_sha for Amnion handoff summary conversion"
                        .to_string(),
                )
            })?
            .to_string();
        let hash_alg = match commit_sha.len() {
            40 => "sha1".to_string(),
            64 => "sha256".to_string(),
            _ => {
                return Err(FleetError::InvalidHandoffEnvelope(
                    "decapod.handoff-envelope.v2 commit_sha must be 40-char sha1 or 64-char sha256 hex"
                        .to_string(),
                ));
            }
        };
        let branch = self
            .branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                FleetError::InvalidHandoffEnvelope(
                    "decapod.handoff-envelope.v2 missing required branch for Amnion handoff summary conversion"
                        .to_string(),
                )
            })?
            .to_string();

        let mut open_assumptions: Vec<String> = self
            .unresolved_assumptions
            .iter()
            .map(|a| redact_secrets(a))
            .collect();
        open_assumptions.push(format!(
            "Converged intent ({}): {}",
            redact_secrets(&self.terminal_state),
            redact_secrets(&self.converged_intent)
        ));
        for ev_ref in &self.evidence_refs {
            open_assumptions.push(format!(
                "Check Pincher evidence reference {}",
                redact_secrets(ev_ref)
            ));
        }
        for corr in &self.verified_user_corrections {
            open_assumptions.push(format!(
                "Verified user correction [{}]: {}",
                redact_secrets(&corr.correction_id),
                redact_secrets(&corr.summary)
            ));
        }

        let rejected_hypotheses = self
            .rejected_hypotheses
            .iter()
            .map(|h| {
                format!(
                    "{}: {} ({})",
                    redact_secrets(&h.hypothesis_id),
                    redact_secrets(&h.summary),
                    redact_secrets(&h.failure_reason)
                )
            })
            .collect();

        let summary = HandoffEnvelopeV2 {
            schema_version: HANDOFF_ENVELOPE_SCHEMA_V2.to_string(),
            handoff_id: self.envelope_id.clone(),
            repo_id: self.repo_id.clone(),
            commit_sha,
            hash_alg,
            branch,
            tag: None,
            lease_generation: self.lease_generation.unwrap_or(0),
            lease_yielded: false,
            from_principal: format!("pincher:run:{}", self.run_id),
            to_principal: None,
            intent_anchor: self.intent_id.clone(),
            narrowed_delegation_paths: Vec::new(),
            // Pincher runtime evidence_refs are never promoted to authoritative Decapod
            // verified_evidence_refs without independent Decapod receipt readback.
            verified_evidence_refs: Vec::new(),
            open_assumptions,
            unresolved_obligations: self
                .open_obligations
                .iter()
                .map(|o| redact_secrets(o))
                .collect(),
            rejected_hypotheses,
            active_counterexamples: Vec::new(),
            contains_raw_transcript: false,
            grants_readiness: false,
            created_at: self.created_at.clone(),
        };
        summary.validate()?;
        Ok(summary)
    }

    /// Converts a verified Pincher `decapod.handoff-envelope.v2` packet into a
    /// full [`ColdHandoffContinuityEnvelope`] preserving structured
    /// `verified_user_corrections` and `memoria_context_refs`.
    pub fn to_continuity_envelope(&self) -> Result<ColdHandoffContinuityEnvelope, FleetError> {
        let handoff = self.to_amnion_summary()?;
        let bundle = ColdHandoffContinuityEnvelope {
            schema_version: COLD_HANDOFF_CONTINUITY_SCHEMA_V1.to_string(),
            handoff,
            verified_user_corrections: self.verified_user_corrections.clone(),
            memoria_context_refs: self.memoria_context_refs.clone(),
            model_swaps: Vec::new(),
            grants_readiness: false,
            grants_task_authority: false,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}

/// Portable cold-session continuity envelope (`amnion.cold-handoff-continuity.v1`)
/// pairing a strictly validated `amnion.handoff-summary.v2` with active verified
/// user corrections, truthful model-swap boundaries, and optional separately
/// authorized Memoria context references (#83).
///
/// Never weakens `HandoffEnvelopeV2`'s fail-closed wire contract or grants
/// readiness/task authority (`grants_readiness = false`, `grants_task_authority = false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColdHandoffContinuityEnvelope {
    pub schema_version: String,
    pub handoff: HandoffEnvelopeV2,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_user_corrections: Vec<VerifiedUserCorrection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memoria_context_refs: Vec<AuthorizedMemoriaContextRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_swaps: Vec<ModelSwapRecord>,
    #[serde(default)]
    pub grants_readiness: bool,
    #[serde(default)]
    pub grants_task_authority: bool,
}

impl ColdHandoffContinuityEnvelope {
    pub fn generate_from_projection(
        projection: &IntentProjection,
        handoff_id: impl Into<String>,
        repo_id: impl Into<String>,
        commit_sha: impl Into<String>,
        hash_alg: impl Into<String>,
        branch: impl Into<String>,
        lease_generation: u64,
    ) -> Result<Self, FleetError> {
        let handoff = HandoffEnvelopeV2::generate_from_projection(
            projection,
            handoff_id,
            repo_id,
            commit_sha,
            hash_alg,
            branch,
            lease_generation,
        )?;
        let context_matches = projection.repo_id.as_ref() == Some(&handoff.repo_id)
            && projection.commit_sha.as_ref() == Some(&handoff.commit_sha)
            && projection.branch.as_ref() == Some(&handoff.branch);
        let verified_user_corrections = if context_matches {
            extract_verified_user_corrections_from_projection(projection)
        } else {
            Vec::new()
        };
        let model_swaps = if context_matches {
            projection.model_swaps.clone()
        } else {
            Vec::new()
        };
        let bundle = Self {
            schema_version: COLD_HANDOFF_CONTINUITY_SCHEMA_V1.to_string(),
            handoff,
            verified_user_corrections,
            memoria_context_refs: Vec::new(),
            model_swaps,
            grants_readiness: false,
            grants_task_authority: false,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    pub fn with_verified_corrections(
        mut self,
        corrections: Vec<VerifiedUserCorrection>,
    ) -> Result<Self, FleetError> {
        for corr in corrections {
            if !self
                .verified_user_corrections
                .iter()
                .any(|existing| existing.correction_id == corr.correction_id)
            {
                self.verified_user_corrections.push(corr);
            }
        }
        if self.verified_user_corrections.len() > MAX_VERIFIED_CORRECTIONS {
            let excess = self.verified_user_corrections.len() - MAX_VERIFIED_CORRECTIONS;
            self.verified_user_corrections.drain(0..excess);
        }
        self.validate()?;
        Ok(self)
    }

    pub fn with_authorized_memoria_refs(
        mut self,
        refs: Vec<AuthorizedMemoriaContextRef>,
        policy: &MemoriaContextVerificationPolicy,
    ) -> Result<Self, FleetError> {
        verify_handoff_memoria_refs(&refs, policy)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        self.memoria_context_refs = refs;
        self.validate()?;
        Ok(self)
    }

    pub fn parse_and_validate(raw_json: &str) -> Result<Self, FleetError> {
        if raw_json.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: raw_json.len(),
            });
        }
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(format!("invalid JSON: {err}")))?;
        if let Some(obj) = val.as_object() {
            for forbidden in FORBIDDEN_TRANSCRIPT_KEYS {
                if obj.contains_key(*forbidden) {
                    return Err(FleetError::RawTranscriptForbidden(format!(
                        "forbidden field '{forbidden}' present in cold handoff continuity envelope"
                    )));
                }
            }
        }
        let bundle: Self = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        bundle.validate()?;
        Ok(bundle)
    }

    /// Parses any supported handoff schema (`amnion.cold-handoff-continuity.v1`,
    /// `amnion.handoff-summary.v2`, or Pincher `decapod.handoff-envelope.v2`)
    /// fail-closed into a validated [`ColdHandoffContinuityEnvelope`].
    pub fn parse_and_validate_interop(raw_json: &str) -> Result<Self, FleetError> {
        if raw_json.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: raw_json.len(),
            });
        }
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(format!("invalid JSON: {err}")))?;
        let schema = val
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match schema {
            COLD_HANDOFF_CONTINUITY_SCHEMA_V1 => Self::parse_and_validate(raw_json),
            HANDOFF_ENVELOPE_SCHEMA_V2 => {
                let handoff = HandoffEnvelopeV2::parse_and_validate(raw_json)?;
                let bundle = Self {
                    schema_version: COLD_HANDOFF_CONTINUITY_SCHEMA_V1.to_string(),
                    handoff,
                    verified_user_corrections: Vec::new(),
                    memoria_context_refs: Vec::new(),
                    model_swaps: Vec::new(),
                    grants_readiness: false,
                    grants_task_authority: false,
                };
                bundle.validate()?;
                Ok(bundle)
            }
            PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2 => {
                PincherHandoffEnvelopeV2::parse_and_validate(raw_json)?.to_continuity_envelope()
            }
            other => Err(FleetError::InvalidHandoffEnvelope(format!(
                "unsupported schema_version '{other}'; expected '{COLD_HANDOFF_CONTINUITY_SCHEMA_V1}', '{HANDOFF_ENVELOPE_SCHEMA_V2}', or '{PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2}'"
            ))),
        }
    }

    pub fn validate(&self) -> Result<(), FleetError> {
        if self.schema_version != COLD_HANDOFF_CONTINUITY_SCHEMA_V1 {
            return Err(FleetError::InvalidHandoffEnvelope(format!(
                "unsupported schema_version '{}'; expected '{COLD_HANDOFF_CONTINUITY_SCHEMA_V1}'",
                self.schema_version
            )));
        }
        if self.grants_readiness || self.grants_task_authority {
            return Err(FleetError::InvalidHandoffEnvelope(
                "cold handoff continuity envelope cannot assert grants_readiness or grants_task_authority"
                    .to_string(),
            ));
        }
        self.handoff.validate()?;
        if self.verified_user_corrections.len() > MAX_VERIFIED_CORRECTIONS {
            return Err(FleetError::InvalidHandoffEnvelope(format!(
                "verified_user_corrections count {} exceeds {MAX_VERIFIED_CORRECTIONS}",
                self.verified_user_corrections.len()
            )));
        }
        for corr in &self.verified_user_corrections {
            corr.validate()?;
        }
        if self.memoria_context_refs.len() > MAX_MEMORIA_CONTEXT_REFS {
            return Err(FleetError::InvalidHandoffEnvelope(format!(
                "memoria_context_refs count {} exceeds {MAX_MEMORIA_CONTEXT_REFS}",
                self.memoria_context_refs.len()
            )));
        }
        for mref in &self.memoria_context_refs {
            mref.validate_structural(&self.handoff.repo_id)
                .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        }
        let encoded = serde_json::to_string(self)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        if encoded.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: encoded.len(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffEnvelopeV2 {
    pub schema_version: String,
    pub handoff_id: String,
    pub repo_id: String,
    pub commit_sha: String,
    pub hash_alg: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub lease_generation: u64,
    #[serde(default)]
    pub lease_yielded: bool,
    pub from_principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_principal: Option<String>,
    pub intent_anchor: String,
    #[serde(default)]
    pub narrowed_delegation_paths: Vec<String>,
    #[serde(default)]
    pub verified_evidence_refs: Vec<String>,
    #[serde(default)]
    pub open_assumptions: Vec<String>,
    #[serde(default)]
    pub unresolved_obligations: Vec<String>,
    #[serde(default)]
    pub rejected_hypotheses: Vec<String>,
    #[serde(default)]
    pub active_counterexamples: Vec<String>,
    #[serde(default)]
    pub contains_raw_transcript: bool,
    #[serde(default)]
    pub grants_readiness: bool,
    pub created_at: String,
}

impl HandoffEnvelopeV2 {
    /// Reconstructs bounded context for display from a reconciled
    /// `IntentProjection` and explicit Git revision coordinates `(repo_id, commit_sha, hash_alg, branch)`.
    pub fn generate_from_projection(
        projection: &IntentProjection,
        handoff_id: impl Into<String>,
        repo_id: impl Into<String>,
        commit_sha: impl Into<String>,
        hash_alg: impl Into<String>,
        branch: impl Into<String>,
        lease_generation: u64,
    ) -> Result<Self, FleetError> {
        let mut envelope = Self {
            schema_version: HANDOFF_ENVELOPE_SCHEMA_V2.to_string(),
            handoff_id: handoff_id.into(),
            repo_id: repo_id.into(),
            commit_sha: commit_sha.into(),
            hash_alg: hash_alg.into(),
            branch: branch.into(),
            tag: None,
            lease_generation,
            lease_yielded: false,
            from_principal: "agent:unknown".into(),
            to_principal: None,
            intent_anchor: "intent:unknown".into(),
            narrowed_delegation_paths: Vec::new(),
            verified_evidence_refs: Vec::new(),
            open_assumptions: Vec::new(),
            unresolved_obligations: Vec::new(),
            rejected_hypotheses: Vec::new(),
            active_counterexamples: Vec::new(),
            contains_raw_transcript: false,
            grants_readiness: false,
            created_at: now_iso8601(),
        };
        // Display the coverage gap without copying even the intent or agent
        // identity from a different repository, branch or revision.
        if projection.repo_id.as_ref() == Some(&envelope.repo_id)
            && projection.commit_sha.as_ref() == Some(&envelope.commit_sha)
            && projection.branch.as_ref() == Some(&envelope.branch)
        {
            envelope.include_context(projection);
        } else {
            envelope.unresolved_obligations.push(
                "Context unavailable. Obtain a projection for this repository, commit and branch."
                    .into(),
            );
        }
        envelope.validate()?;
        Ok(envelope)
    }

    fn include_context(&mut self, projection: &IntentProjection) {
        if let Some(agent) = &projection.custody.agent_id {
            self.from_principal.clone_from(agent);
        }
        self.intent_anchor.clone_from(&projection.intent_id);
        let summary = projection.evidence_completion_summary();
        // The summary also contains observations and historic receipts.
        self.open_assumptions = summary
            .exclusions_and_limitations
            .into_iter()
            .map(|s| redact_secrets(&s))
            .collect();
        for corr in extract_verified_user_corrections_from_projection(projection) {
            let entry = format!(
                "Verified user correction [{}]: {}",
                redact_secrets(&corr.correction_id),
                redact_secrets(&corr.summary)
            );
            if !self.open_assumptions.contains(&entry) {
                self.open_assumptions.push(entry);
            }
        }
        if let Some(receipt) = &projection.validation_receipt {
            let reference = format!("validation_receipt:{}", receipt.receipt_id);
            if projection.freshness == SourceFreshness::Fresh && projection.is_verified_delivery() {
                self.verified_evidence_refs.push(reference);
            } else {
                self.open_assumptions.push(format!("Check {reference}"));
            }
        }
        if let Some(inq) = &projection.inquisition {
            for assump in &inq.handoff.stale_assumptions {
                let entry = format!(
                    "{}: {}",
                    assump.assumption_id,
                    redact_secrets(&assump.summary)
                );
                if !self.open_assumptions.contains(&entry) {
                    self.open_assumptions.push(entry);
                }
            }
            for hyp in &inq.root_cause.hypotheses {
                if hyp.retracted {
                    self.rejected_hypotheses.push(format!(
                        "{}: {}",
                        hyp.hypothesis_id,
                        redact_secrets(&hyp.summary)
                    ));
                }
            }
            for c in &inq.coverage.contradicted_or_counterexampled {
                self.active_counterexamples.push(redact_secrets(c));
            }
        }

        if let Some(next) = summary.next_action {
            self.unresolved_obligations.push(redact_secrets(&next));
        }
        for abst in summary.unresolved_abstentions {
            self.unresolved_obligations
                .push(format!("abstention: {}", redact_secrets(&abst)));
        }
        for conflict in summary.assessment_conflicts {
            self.unresolved_obligations
                .push(format!("conflict: {}", redact_secrets(&conflict)));
        }

        for blocker in &projection.custody.blockers {
            if let Some(decision) = &blocker.canonical_decision_id {
                self.unresolved_obligations
                    .push(format!("Decision pending {}", redact_secrets(decision)));
            }
        }
        if let (Some(renewal), Some(todo)) =
            (projection.context_renewals.last(), &projection.custody.todo)
            && !renewal.stale_context_rejected
            && renewal.worktree_head_sha.as_ref() == Some(&self.commit_sha)
            && renewal.custody_task_id.as_ref() == Some(&todo.id)
            && renewal
                .accepted_base_sha
                .as_ref()
                .is_none_or(|base| Some(base) == projection.accepted_rev.as_ref())
        {
            self.unresolved_obligations.extend(
                renewal
                    .outstanding_criteria
                    .iter()
                    .map(|c| redact_secrets(c)),
            );
            self.open_assumptions.extend(
                renewal
                    .verified_evidence_refs
                    .iter()
                    .map(|r| format!("Check evidence reference {}", redact_secrets(r))),
            );
        }
    }

    /// Consumes and strictly validates a JSON `amnion.handoff-summary.v2` packet.
    /// Rejects raw transcript fields, oversized payloads (>256 KiB), missing anchor
    /// fields, secret leakage, and authority escalation (`grants_readiness == true`).
    pub fn parse_and_validate(raw_json: &str) -> Result<Self, FleetError> {
        if raw_json.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: raw_json.len(),
            });
        }
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(format!("invalid JSON: {err}")))?;
        if let Some(obj) = val.as_object() {
            for forbidden in FORBIDDEN_TRANSCRIPT_KEYS {
                if obj.contains_key(*forbidden) {
                    return Err(FleetError::RawTranscriptForbidden(format!(
                        "forbidden field '{forbidden}' present in handoff packet"
                    )));
                }
            }
        }
        // Decode the original bytes so duplicate identity fields are rejected.
        let envelope: Self = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Explicit schema-verified interop parser accepting either Amnion's
    /// `amnion.handoff-summary.v2` or Pincher's `decapod.handoff-envelope.v2`
    /// (converting the latter after full `#[serde(deny_unknown_fields)]` and
    /// SHA-256 digest verification) (#83).
    pub fn parse_and_validate_interop(raw_json: &str) -> Result<Self, FleetError> {
        if raw_json.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: raw_json.len(),
            });
        }
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(format!("invalid JSON: {err}")))?;
        let schema = val
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match schema {
            HANDOFF_ENVELOPE_SCHEMA_V2 => Self::parse_and_validate(raw_json),
            COLD_HANDOFF_CONTINUITY_SCHEMA_V1 => {
                Ok(ColdHandoffContinuityEnvelope::parse_and_validate(raw_json)?.handoff)
            }
            PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2 => {
                PincherHandoffEnvelopeV2::parse_and_validate(raw_json)?.to_amnion_summary()
            }
            other => Err(FleetError::InvalidHandoffEnvelope(format!(
                "unsupported schema_version '{other}'; expected '{HANDOFF_ENVELOPE_SCHEMA_V2}', '{COLD_HANDOFF_CONTINUITY_SCHEMA_V1}', or '{PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2}'"
            ))),
        }
    }

    pub fn validate(&self) -> Result<(), FleetError> {
        if self.schema_version != HANDOFF_ENVELOPE_SCHEMA_V2 {
            return Err(FleetError::InvalidHandoffEnvelope(format!(
                "unsupported schema_version '{}'; expected '{HANDOFF_ENVELOPE_SCHEMA_V2}'",
                self.schema_version
            )));
        }
        if self.contains_raw_transcript {
            return Err(FleetError::RawTranscriptForbidden(
                "contains_raw_transcript must be false".to_string(),
            ));
        }
        if self.grants_readiness || self.lease_yielded || !self.narrowed_delegation_paths.is_empty()
        {
            return Err(FleetError::InvalidHandoffEnvelope(
                "a reconstructed summary cannot assert readiness, yield a lease or delegate paths"
                    .into(),
            ));
        }
        for (name, value) in [
            ("handoff_id", self.handoff_id.as_str()),
            ("from_principal", self.from_principal.as_str()),
            ("created_at", self.created_at.as_str()),
            ("repo_id", self.repo_id.as_str()),
            ("commit_sha", self.commit_sha.as_str()),
            ("hash_alg", self.hash_alg.as_str()),
            ("branch", self.branch.as_str()),
            ("intent_anchor", self.intent_anchor.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(FleetError::InvalidHandoffEnvelope(format!(
                    "missing required field '{name}'"
                )));
            }
        }
        if !matches!(
            (
                self.hash_alg.to_ascii_lowercase().as_str(),
                self.commit_sha.len()
            ),
            ("sha1", 40) | ("sha256", 64)
        ) || !self.commit_sha.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(FleetError::InvalidHandoffEnvelope(
                "expected a full commit ID matching sha1 or sha256".into(),
            ));
        }
        let encoded = serde_json::to_string(self)
            .map_err(|err| FleetError::InvalidHandoffEnvelope(err.to_string()))?;
        if encoded.len() > MAX_HANDOFF_ENVELOPE_BYTES {
            return Err(FleetError::HandoffEnvelopeTooLarge {
                actual: encoded.len(),
            });
        }
        for field_val in self
            .open_assumptions
            .iter()
            .chain(&self.unresolved_obligations)
            .chain(&self.rejected_hypotheses)
            .chain(&self.active_counterexamples)
            .chain(&self.verified_evidence_refs)
            .chain(&self.tag)
            .chain(&self.to_principal)
            .chain([
                &self.handoff_id,
                &self.from_principal,
                &self.intent_anchor,
                &self.repo_id,
                &self.branch,
                &self.created_at,
            ])
        {
            if contains_sensitive_material(field_val) {
                return Err(FleetError::SensitiveMaterial(
                    "handoff envelope content".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn encoded_bytes(&self) -> usize {
        serde_json::to_string(self).map(|s| s.len()).unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// 4. Scoped Delivery Approval Routing (`[MODE:GOV]` + Commit + Expiry + Audit)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryPolicyPosture {
    #[default]
    ObserveOnly,
    OperatorGovernedExecute,
    AutonomousHookDelivery,
}

impl DeliveryPolicyPosture {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::ObserveOnly => "[POSTURE:OBS-ONLY]",
            Self::OperatorGovernedExecute => "[POSTURE:OP-GOV]",
            Self::AutonomousHookDelivery => "[POSTURE:AUTO-HOOK]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum DeliveryApprovalAlternative {
    AutonomousContinue {
        summary: String,
        preconditions_met: bool,
    },
    Hold {
        reason: String,
    },
    ScopedApprove {
        scope: String,
        expires_at: String,
    },
    Reject {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryApprovalState {
    #[default]
    Pending,
    Approved,
    Held,
    AutonomousContinued,
    Rejected,
    Expired,
    BlockedByPolicy,
}

impl DeliveryApprovalState {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Pending => "[APPR:PEND]",
            Self::Approved => "[APPR:OK]",
            Self::Held => "[APPR:HOLD]",
            Self::AutonomousContinued => "[APPR:AUTO]",
            Self::Rejected => "[APPR:REJ]",
            Self::Expired => "[APPR:EXP]",
            Self::BlockedByPolicy => "[APPR:BLK]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedDeliveryApprovalRequest {
    pub approval_id: String,
    pub repo_id: String,
    pub commit_sha: String,
    #[serde(default = "default_hash_alg")]
    pub hash_alg: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub environment: String,
    pub action_verb: String,
    pub materiality: String,
    pub policy_posture: DeliveryPolicyPosture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_receipt_ref: Option<String>,
    #[serde(default)]
    pub validation_verified_for_commit: bool,
    pub expires_at: String,
    pub correlation: ActionCorrelation,
    #[serde(default)]
    pub alternatives: Vec<DeliveryApprovalAlternative>,
    #[serde(default)]
    pub decision_state: DeliveryApprovalState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryApprovalDecision {
    ScopedApprove,
    AutonomousContinue,
    Hold,
    Reject,
}

impl DeliveryApprovalDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScopedApprove => "scoped_approve",
            Self::AutonomousContinue => "autonomous_continue",
            Self::Hold => "hold",
            Self::Reject => "reject",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedDeliveryAuditReceipt {
    pub audit_receipt_id: String,
    pub receipt_sha256: String,
    pub approval_id: String,
    pub repo_id: String,
    pub commit_sha: String,
    pub hash_alg: String,
    pub branch: String,
    pub environment: String,
    pub action_verb: String,
    pub decision: DeliveryApprovalDecision,
    pub actor: String,
    pub expires_at: String,
    pub recorded_at: String,
    pub validation_receipt_ref: Option<String>,
    pub correlation: ActionCorrelation,
    /// Operator routing receipts record scoped decision intent; they NEVER replace
    /// `decapod validate` or fabricate readiness.
    pub authoritative: bool,
    pub grants_validation_readiness: bool,
}

/// Evaluates and routes a scoped high-materiality delivery approval decision.
///
/// Enforces:
/// 1. Strictly gated behind `[MODE:GOV]` (`RequestMode::GovernedChange`).
/// 2. `DeliveryPolicyPosture::ObserveOnly` fails closed (`DELIVERY_EXECUTION_DISABLED`)
///    for executing approvals (`ScopedApprove` / `AutonomousContinue`).
/// 3. Exact `commit_sha` binding (`COMMIT_SHA_MISMATCH`).
/// 4. Explicit expiry enforcement (`APPROVAL_EXPIRED`).
/// 5. Verified Decapod validation receipt required for `ScopedApprove` / `AutonomousContinue`
///    (`VALIDATION_PROOF_REQUIRED`) — never bypasses `decapod validate`.
pub fn route_scoped_delivery_approval(
    req: &mut ScopedDeliveryApprovalRequest,
    mode: RequestMode,
    decision: DeliveryApprovalDecision,
    expected_commit_sha: &str,
    actor: &str,
    now_iso: &str,
) -> Result<ScopedDeliveryAuditReceipt, FleetError> {
    if mode != RequestMode::GovernedChange {
        return Err(FleetError::GovernedModeRequired(
            "Scoped delivery approval routing requires [MODE:GOV] (RequestMode::GovernedChange)"
                .to_string(),
        ));
    }
    if expected_commit_sha.trim() != req.commit_sha.trim() {
        return Err(FleetError::CommitShaMismatch {
            expected: req.commit_sha.clone(),
            actual: expected_commit_sha.to_string(),
        });
    }
    if let (Some(now_s), Some(exp_s)) = (
        parse_iso8601_unix_seconds(now_iso),
        parse_iso8601_unix_seconds(&req.expires_at),
    ) && now_s > exp_s
    {
        req.decision_state = DeliveryApprovalState::Expired;
        return Err(FleetError::ApprovalExpired {
            approval_id: req.approval_id.clone(),
            expires_at: req.expires_at.clone(),
        });
    }

    let is_executing_decision = matches!(
        decision,
        DeliveryApprovalDecision::ScopedApprove | DeliveryApprovalDecision::AutonomousContinue
    );
    if is_executing_decision {
        if req.policy_posture == DeliveryPolicyPosture::ObserveOnly {
            req.decision_state = DeliveryApprovalState::BlockedByPolicy;
            return Err(FleetError::DeliveryExecutionDisabled(format!(
                "{} / {}",
                req.repo_id, req.environment
            )));
        }
        if !req.validation_verified_for_commit
            || req
                .validation_receipt_ref
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            return Err(FleetError::ValidationProofRequired {
                commit_sha: req.commit_sha.clone(),
            });
        }
    }

    req.decision_state = match decision {
        DeliveryApprovalDecision::ScopedApprove => DeliveryApprovalState::Approved,
        DeliveryApprovalDecision::AutonomousContinue => DeliveryApprovalState::AutonomousContinued,
        DeliveryApprovalDecision::Hold => DeliveryApprovalState::Held,
        DeliveryApprovalDecision::Reject => DeliveryApprovalState::Rejected,
    };

    let audit_receipt_id = format!("dlv-audit-{}", next_request_id());
    let canonical = format!(
        "v1|audit_id={}|approval_id={}|repo={}|sha={}|alg={}|env={}|verb={}|decision={}|actor={}|exp={}",
        audit_receipt_id,
        req.approval_id,
        req.repo_id,
        req.commit_sha,
        req.hash_alg,
        req.environment,
        req.action_verb,
        decision.as_str(),
        actor,
        req.expires_at,
    );
    let receipt_sha256 = sha256_hex(canonical.as_bytes());

    Ok(ScopedDeliveryAuditReceipt {
        audit_receipt_id,
        receipt_sha256,
        approval_id: req.approval_id.clone(),
        repo_id: req.repo_id.clone(),
        commit_sha: req.commit_sha.clone(),
        hash_alg: req.hash_alg.clone(),
        branch: req.branch.clone(),
        environment: req.environment.clone(),
        action_verb: req.action_verb.clone(),
        decision,
        actor: actor.to_string(),
        expires_at: req.expires_at.clone(),
        recorded_at: now_iso.to_string(),
        validation_receipt_ref: req.validation_receipt_ref.clone(),
        correlation: req.correlation.clone(),
        authoritative: false,
        grants_validation_readiness: false,
    })
}

// ---------------------------------------------------------------------------
// 5. Per-Repo Confirmed `GovernedChange` Todo Fan-Out with Independent `ActionReceiptAck`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFanOutTarget {
    pub repo_id: String,
    pub repo_root: PathBuf,
    pub subject_rev: String,
    pub draft: DecapodTodoDraft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerRepoFanOutResult {
    pub repo_id: String,
    pub repo_root: String,
    pub subject_rev: String,
    pub ack: ActionReceiptAck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authored_todo: Option<AuthoredDecapodTodo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetFanOutReport {
    pub correlation_batch_id: String,
    pub actor: String,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub results: Vec<PerRepoFanOutResult>,
    pub grants_cross_repo_authority: bool,
}

/// Executes per-repo confirmed `GovernedChange` todo fan-out across independent
/// repository roots, producing an independent `ActionReceiptAck` per repository.
/// Failure in one repository never cancels or fabricates success for another.
pub fn fan_out_governed_todos(
    targets: &[RepoFanOutTarget],
    mode: RequestMode,
    confirmed: bool,
    actor: &str,
    decapod_bin: Option<&Path>,
) -> Result<FleetFanOutReport, FleetError> {
    if mode != RequestMode::GovernedChange {
        return Err(FleetError::GovernedModeRequired(
            "Per-repo todo fan-out requires [MODE:GOV] (RequestMode::GovernedChange)".to_string(),
        ));
    }
    if !confirmed {
        return Err(FleetError::ConfirmationRequired);
    }

    let batch_id = format!("fanout-{}", next_request_id());
    let mut results = Vec::with_capacity(targets.len());
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;

    for target in targets {
        let req_id = next_request_id();
        let issued_at = now_iso8601();
        let scope = target
            .draft
            .scope
            .clone()
            .unwrap_or_else(|| format!("repo:{}", target.repo_id));
        match author_decapod_todo(&target.repo_root, &target.draft, decapod_bin) {
            Ok(authored) => {
                succeeded_count += 1;
                let ack = ActionReceiptAck {
                    receipt_id: format!("ack-fanout-{}-{}", target.repo_id, authored.id),
                    receipt_sha256: String::new(),
                    actor: actor.to_string(),
                    repo_id: target.repo_id.clone(),
                    subject_rev: target.subject_rev.clone(),
                    operation: ActionOperation::GovernedTodoFanOut,
                    scope,
                    custody_id: format!("todo:{}", authored.id),
                    request_id: req_id,
                    freshness: SourceFreshness::Fresh,
                    status: ActionAckStatus::Accepted,
                    decision_id: Some(batch_id.clone()),
                    run_id: None,
                    intent_id: None,
                    session_id: None,
                    work_unit_id: Some(authored.id.clone()),
                    canonical_ack_sha256: None,
                    authority_basis: Some(format!("decapod.todo.add:{}", authored.backend.label())),
                    external_decision_id: None,
                    expires_at: None,
                    issued_at,
                    authoritative_source: SourceType::Decapod,
                }
                .with_computed_sha256();
                results.push(PerRepoFanOutResult {
                    repo_id: target.repo_id.clone(),
                    repo_root: target.repo_root.to_string_lossy().into_owned(),
                    subject_rev: target.subject_rev.clone(),
                    ack,
                    authored_todo: Some(authored),
                    error: None,
                });
            }
            Err(err) => {
                failed_count += 1;
                let ack = ActionReceiptAck {
                    receipt_id: format!("ack-fanout-rej-{}-{}", target.repo_id, req_id),
                    receipt_sha256: String::new(),
                    actor: actor.to_string(),
                    repo_id: target.repo_id.clone(),
                    subject_rev: target.subject_rev.clone(),
                    operation: ActionOperation::GovernedTodoFanOut,
                    scope,
                    custody_id: format!("custody:{}", target.repo_id),
                    request_id: req_id,
                    freshness: SourceFreshness::Fresh,
                    status: ActionAckStatus::Rejected,
                    decision_id: Some(batch_id.clone()),
                    run_id: None,
                    intent_id: None,
                    session_id: None,
                    work_unit_id: None,
                    canonical_ack_sha256: None,
                    authority_basis: Some(format!("rejected: {err}")),
                    external_decision_id: None,
                    expires_at: None,
                    issued_at,
                    authoritative_source: SourceType::Decapod,
                }
                .with_computed_sha256();
                results.push(PerRepoFanOutResult {
                    repo_id: target.repo_id.clone(),
                    repo_root: target.repo_root.to_string_lossy().into_owned(),
                    subject_rev: target.subject_rev.clone(),
                    ack,
                    authored_todo: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(FleetFanOutReport {
        correlation_batch_id: batch_id,
        actor: actor.to_string(),
        succeeded_count,
        failed_count,
        results,
        grants_cross_repo_authority: false,
    })
}

// ---------------------------------------------------------------------------
// 6. Unified Multi-Repo Fleet Portfolio Projection (`amnion.fleet_portfolio.v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetPortfolioProjection {
    pub schema_version: String,
    pub group: GroupConvergenceProjection,
    #[serde(default)]
    pub disputes: Vec<FleetDispute>,
    #[serde(default)]
    pub handoffs: Vec<HandoffEnvelopeV2>,
    #[serde(default)]
    pub delivery_approvals: Vec<ScopedDeliveryApprovalRequest>,
    #[serde(default)]
    pub audit_receipts: Vec<ScopedDeliveryAuditReceipt>,
    #[serde(default)]
    pub fan_out_reports: Vec<FleetFanOutReport>,
    pub grants_current_readiness: bool,
}

impl FleetPortfolioProjection {
    pub fn from_group(group: GroupConvergenceProjection) -> Self {
        Self {
            schema_version: FLEET_PORTFOLIO_SCHEMA_V1.to_string(),
            group,
            disputes: Vec::new(),
            handoffs: Vec::new(),
            delivery_approvals: Vec::new(),
            audit_receipts: Vec::new(),
            fan_out_reports: Vec::new(),
            grants_current_readiness: false,
        }
    }

    pub fn open_dispute_count(&self) -> usize {
        self.disputes
            .iter()
            .filter(|d| !matches!(d.status, FleetDisputeStatus::Adjudicated))
            .count()
    }

    pub fn pending_approval_count(&self) -> usize {
        self.delivery_approvals
            .iter()
            .filter(|a| a.decision_state == DeliveryApprovalState::Pending)
            .count()
    }

    pub fn summary_counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        counts.insert("repos", self.group.repos.len());
        counts.insert("drifted_edges", self.group.drifted_edge_count);
        counts.insert("unobserved_repos", self.group.unobserved_repo_count);
        counts.insert("open_disputes", self.open_dispute_count());
        counts.insert("handoffs_v2", self.handoffs.len());
        counts.insert("pending_approvals", self.pending_approval_count());
        counts
    }
}

/// Deterministic multi-repo fixture for TUI/CLI tests and `--fixture` mode (#28).
pub fn demo_fleet_portfolio() -> FleetPortfolioProjection {
    let ts = "2026-12-15T19:00:00Z".to_string();
    let repos = vec![
        GroupMemberRepo {
            canonical_repo: "DecapodLabs/core-ledger".to_string(),
            role: "core-library".to_string(),
            default_branch: "main".to_string(),
            local_path: Some(PathBuf::from("./core-ledger")),
            watermark: Some(RepoWatermark {
                commit_sha: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string(),
                hash_alg: "sha1".to_string(),
                branch: "main".to_string(),
                tag: Some("v2.4.0".to_string()),
                tree_sha: Some("111122223333444455556666777788889999aaaa".to_string()),
                observed_at: ts.clone(),
                dirty: false,
                observed: true,
            }),
            has_decapod_state: true,
            freshness: SourceFreshness::Fresh,
        },
        GroupMemberRepo {
            canonical_repo: "DecapodLabs/checkout-service".to_string(),
            role: "service".to_string(),
            default_branch: "main".to_string(),
            local_path: Some(PathBuf::from("./checkout-service")),
            watermark: Some(RepoWatermark {
                commit_sha: "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".to_string(),
                hash_alg: "sha1".to_string(),
                branch: "agent/fleet/checkout-v2".to_string(),
                tag: None,
                tree_sha: Some("22223333444455556666777788889999aaaabbbb".to_string()),
                observed_at: ts.clone(),
                dirty: false,
                observed: true,
            }),
            has_decapod_state: true,
            freshness: SourceFreshness::Fresh,
        },
        GroupMemberRepo {
            canonical_repo: "DecapodLabs/edge-gateway".to_string(),
            role: "gateway".to_string(),
            default_branch: "main".to_string(),
            local_path: Some(PathBuf::from("./edge-gateway")),
            watermark: Some(RepoWatermark::unobserved("main", ts.clone())),
            has_decapod_state: false,
            freshness: SourceFreshness::Unknown,
        },
    ];

    let edges = vec![
        CrossRepoEdge {
            from_repo: "DecapodLabs/core-ledger".to_string(),
            to_repo: "DecapodLabs/checkout-service".to_string(),
            edge_kind: "contract".to_string(),
            pinned_ref: "xrepo:DecapodLabs/core-ledger:schema:ledger.v2@9f8e7d6c".to_string(),
            drifted: true,
            drift_reason: Some(
                "checkout-service still pins ledger.v1 while core-ledger published v2.4.0"
                    .to_string(),
            ),
        },
        CrossRepoEdge {
            from_repo: "DecapodLabs/checkout-service".to_string(),
            to_repo: "DecapodLabs/edge-gateway".to_string(),
            edge_kind: "artifact".to_string(),
            pinned_ref: "xrepo:DecapodLabs/checkout-service:openapi:checkout.v2".to_string(),
            drifted: false,
            drift_reason: None,
        },
    ];

    let release_trains = vec![ReleaseTrainProjection {
        train_id: "train-2026-w51".to_string(),
        name: "Payments & Edge Train".to_string(),
        current_stage_index: 1,
        stages: vec![
            ReleaseTrainStage {
                stage_id: "stage-1-core".to_string(),
                label: "Core Libraries".to_string(),
                repos: vec!["DecapodLabs/core-ledger".to_string()],
                status: ReleaseTrainStageStatus::Ready,
                blocking_reasons: Vec::new(),
                grants_downstream_readiness: false,
            },
            ReleaseTrainStage {
                stage_id: "stage-2-services".to_string(),
                label: "Domain Services".to_string(),
                repos: vec!["DecapodLabs/checkout-service".to_string()],
                status: ReleaseTrainStageStatus::Drifted,
                blocking_reasons: vec!["ledger.v2 contract drift unresolved".to_string()],
                grants_downstream_readiness: false,
            },
            ReleaseTrainStage {
                stage_id: "stage-3-edge".to_string(),
                label: "Edge Rollout".to_string(),
                repos: vec!["DecapodLabs/edge-gateway".to_string()],
                status: ReleaseTrainStageStatus::Unobserved,
                blocking_reasons: vec!["edge-gateway watermark unobserved".to_string()],
                grants_downstream_readiness: false,
            },
        ],
    }];

    let cross_repo_receipts = vec![CrossRepoReceiptRef {
        xrepo_uri: "xrepo:DecapodLabs/core-ledger:validation:ve_core_240@a1b2c3d4".to_string(),
        upstream_repo_id: "DecapodLabs/core-ledger".to_string(),
        commit_sha: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string(),
        hash_alg: "sha1".to_string(),
        receipt_digest: "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
            .to_string(),
        verified_as_precondition: true,
        grants_downstream_readiness: false,
    }];

    let group = GroupConvergenceProjection {
        group_id: "group:payments-fleet".to_string(),
        group_name: "Payments & Edge Fleet".to_string(),
        atomic_global_snapshot: false,
        convergence_capability: InquisitionCapabilityState::Available,
        blast_radius_capability: InquisitionCapabilityState::Available,
        lineage_capability: InquisitionCapabilityState::Available,
        repos,
        edges,
        release_trains,
        cross_repo_receipts,
        drifted_edge_count: 1,
        unobserved_repo_count: 1,
        diagnostics: vec![
            "Independent per-repo watermarks observed (atomic_global_snapshot=false)".to_string(),
        ],
        grants_current_readiness: false,
    };

    let disputes = vec![FleetDispute {
        dispute_id: "disp-checkout-ledger-01".to_string(),
        repo_id: "DecapodLabs/checkout-service".to_string(),
        candidate_sha: "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".to_string(),
        requirement_id: "req.idempotency.ledger_v2".to_string(),
        summary: "Conflicting retry-idempotency claims across concurrent agent harnesses"
            .to_string(),
        status: FleetDisputeStatus::Open,
        parties: vec![
            DisputeClaimParty {
                principal_id: "agent:harness-alpha".to_string(),
                harness_kind: "cli-agent".to_string(),
                repo_id: "DecapodLabs/checkout-service".to_string(),
                candidate_sha: "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".to_string(),
                claim_id: "clm-alpha-1".to_string(),
                verdict: DisputePartyVerdict::Supported,
                counterexample_ref: None,
                receipt_refs: vec!["rcpt:alpha-unit-ok".to_string()],
                owner_resolved: true,
            },
            DisputeClaimParty {
                principal_id: "agent:harness-beta".to_string(),
                harness_kind: "verifier-agent".to_string(),
                repo_id: "DecapodLabs/checkout-service".to_string(),
                candidate_sha: "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".to_string(),
                claim_id: "clm-beta-2".to_string(),
                verdict: DisputePartyVerdict::Contradicted,
                counterexample_ref: Some("ce:duplicate-charge-on-timeout-42".to_string()),
                receipt_refs: vec!["rcpt:beta-chaos-fail".to_string()],
                owner_resolved: false,
            },
            DisputeClaimParty {
                principal_id: "agent:security-auditor".to_string(),
                harness_kind: "audit-agent".to_string(),
                repo_id: "DecapodLabs/checkout-service".to_string(),
                candidate_sha: "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".to_string(),
                claim_id: "clm-sec-3".to_string(),
                verdict: DisputePartyVerdict::Abstained,
                counterexample_ref: None,
                receipt_refs: Vec::new(),
                owner_resolved: true,
            },
        ],
        conflicting_receipt_refs: vec![
            "rcpt:alpha-unit-ok".to_string(),
            "rcpt:beta-chaos-fail".to_string(),
        ],
        abstentions: vec!["agent:security-auditor (clm-sec-3): offline KMS replay".to_string()],
        unresolved_owners: vec!["agent:harness-beta".to_string()],
        counterexamples: vec!["ce:duplicate-charge-on-timeout-42".to_string()],
        adjudication_basis: None,
        adjudication_receipt_ref: None,
        abstentions_acknowledged: false,
        grants_readiness: false,
    }];

    let handoffs = vec![HandoffEnvelopeV2 {
        schema_version: HANDOFF_ENVELOPE_SCHEMA_V2.to_string(),
        handoff_id: "hoff-v2-checkout-07".to_string(),
        repo_id: "DecapodLabs/checkout-service".to_string(),
        commit_sha: "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".to_string(),
        hash_alg: "sha1".to_string(),
        branch: "agent/fleet/checkout-v2".to_string(),
        tag: None,
        lease_generation: 3,
        lease_yielded: false,
        from_principal: "agent:harness-alpha".to_string(),
        to_principal: Some("agent:harness-gamma".to_string()),
        intent_anchor: "intent:todo:feat_checkout_v2".to_string(),
        narrowed_delegation_paths: Vec::new(),
        verified_evidence_refs: vec![
            "xrepo:DecapodLabs/core-ledger:validation:ve_core_240".to_string(),
        ],
        open_assumptions: vec!["Timeout jitter <= 250ms under retry backoff".to_string()],
        unresolved_obligations: vec![
            "Resolve FleetDispute disp-checkout-ledger-01 via independent execution".to_string(),
        ],
        rejected_hypotheses: vec!["hyp-1: connection pool exhaustion (retracted)".to_string()],
        active_counterexamples: vec!["ce:duplicate-charge-on-timeout-42".to_string()],
        contains_raw_transcript: false,
        grants_readiness: false,
        created_at: ts,
    }];

    let delivery_approvals = vec![ScopedDeliveryApprovalRequest {
        approval_id: "dlv-req-prod-promote-09".to_string(),
        repo_id: "DecapodLabs/core-ledger".to_string(),
        commit_sha: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string(),
        hash_alg: "sha1".to_string(),
        branch: "main".to_string(),
        tag: Some("v2.4.0".to_string()),
        environment: "production-us-east".to_string(),
        action_verb: "promote".to_string(),
        materiality: "high".to_string(),
        policy_posture: DeliveryPolicyPosture::OperatorGovernedExecute,
        validation_receipt_ref: Some("ve_core_240_verified".to_string()),
        validation_verified_for_commit: true,
        expires_at: "2027-12-31T23:59:59Z".to_string(),
        correlation: ActionCorrelation {
            intent_id: Some("intent:release-core-240".to_string()),
            run_id: Some("run-core-240".to_string()),
            session_id: Some("sess-core-240".to_string()),
            work_unit_id: Some("wu-core-240".to_string()),
            request_id: Some("req-core-promote-09".to_string()),
            subject_rev: Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string()),
            actor: Some("human:release-operator".to_string()),
            repo_id: Some("DecapodLabs/core-ledger".to_string()),
            custody_id: Some("custody:core-ledger:v2.4.0".to_string()),
            scope: Some("env:production-us-east".to_string()),
        },
        alternatives: vec![
            DeliveryApprovalAlternative::AutonomousContinue {
                summary: "Proceed via autonomous release hook after canary SLO window".to_string(),
                preconditions_met: true,
            },
            DeliveryApprovalAlternative::Hold {
                reason: "Hold promotion until checkout-service ledger.v2 dispute settles"
                    .to_string(),
            },
            DeliveryApprovalAlternative::ScopedApprove {
                scope: "env:production-us-east@a1b2c3d".to_string(),
                expires_at: "2027-12-31T23:59:59Z".to_string(),
            },
        ],
        decision_state: DeliveryApprovalState::Pending,
    }];

    FleetPortfolioProjection {
        schema_version: FLEET_PORTFOLIO_SCHEMA_V1.to_string(),
        group,
        disputes,
        handoffs,
        delivery_approvals,
        audit_receipts: Vec::new(),
        fan_out_reports: Vec::new(),
        grants_current_readiness: false,
    }
}
