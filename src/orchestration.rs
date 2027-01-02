//! Intelligence-first Darkmatter orchestration envelope (`darkmatter.orchestration_envelope.v1`),
//! canonical harness lineup (`antigravity`, `claude`, `codex`, `pincher`), usage/budget
//! steering posture, and concise `ack -> (question) -> result` lifecycle cards (#38).
//!
//! Architectural invariant: **zero keyword-scraping heuristics**. Raw spoken or typed
//! `user_prompt` prose is preserved untouched inside `OrchestrationEnvelope` alongside
//! the structured routing table (`[agent.routing]` `primary -> secondary -> tertiary`),
//! canonical harness catalog, ordered `recent_intents` ledger, and `usage_posture`
//! metadata so the primary orchestrator agent's intelligence decides whether to absorb,
//! delegate, reroute, hand off on low quota, or isolate into a segregated Decapod todo
//! + worktree.

use crate::events::{contains_sensitive_material, redact_secrets};
use crate::pincher_adapter::{ModelCatalogResponse, sha256_hex};
use crate::projection::ResourceBurnSummary;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

pub const ORCHESTRATION_ENVELOPE_SCHEMA_V1: &str = "darkmatter.orchestration_envelope.v1";
pub const LIFECYCLE_CARD_SCHEMA_V1: &str = "darkmatter.lifecycle_card.v1";
pub const SPATIAL_CONTEXT_SCHEMA_V1: &str = "amnion.spatial_context.v1";
pub const MAX_SPATIAL_REFS: usize = 32;
pub const MAX_SPATIAL_LABEL_LEN: usize = 256;

/// Canonical harness lineup supported across Darkmatter, Amnion, and Pincher.
///
/// Explicitly excludes non-canonical bloat harnesses (e.g. opencode/pi/amp).
pub const CANONICAL_HARNESS_IDS: [&str; 4] = ["antigravity", "claude", "codex", "pincher"];

/// Canonical agent harness identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalHarness {
    Antigravity,
    Claude,
    Codex,
    /// Pincher direct runtime routing to NVIDIA NIM and free open-source endpoints.
    Pincher,
}

impl CanonicalHarness {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" => Some(Self::Antigravity),
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "pincher" => Some(Self::Pincher),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Pincher => "pincher",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Antigravity => "Antigravity",
            Self::Claude => "Claude",
            Self::Codex => "Codex",
            Self::Pincher => "Pincher (NVIDIA NIM / Open-Source)",
        }
    }

    pub const fn default_models(self) -> &'static [&'static str] {
        match self {
            Self::Antigravity => &["gemini-2.5-pro", "gemini-2.5-flash"],
            Self::Claude => &["claude-sonnet-4-5", "claude-opus-4-1"],
            Self::Codex => &["gpt-5.3-codex", "o4-mini"],
            Self::Pincher => &[
                "meta/llama-3.3-70b-instruct",
                "deepseek-ai/deepseek-r1",
                "qwen/qwen2.5-coder-32b-instruct",
            ],
        }
    }

    pub const fn all() -> [Self; 4] {
        [Self::Antigravity, Self::Claude, Self::Codex, Self::Pincher]
    }
}

pub fn is_canonical_harness(id: &str) -> bool {
    CanonicalHarness::parse(id).is_some()
}

fn harness_binary_observed_on_path(harness: CanonicalHarness) -> (bool, Option<String>) {
    let bin = harness.as_str();
    let found = std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            let candidate = dir.join(bin);
            candidate.is_file()
        })
    });
    if found {
        (true, None)
    } else {
        (
            false,
            Some(format!("harness `{bin}` executable not observed on PATH")),
        )
    }
}

/// Returns the canonical 4-harness catalog with observed local availability
/// (never unconditionally claiming `available: true` for unobserved harnesses).
pub fn canonical_available_harnesses() -> Vec<AvailableHarness> {
    canonical_available_harnesses_with_probe(harness_binary_observed_on_path)
}

/// Returns the canonical 4-harness catalog using an explicit caller-provided
/// availability probe so tests and hosts can supply observed readiness truth.
pub fn canonical_available_harnesses_with_probe<F>(probe: F) -> Vec<AvailableHarness>
where
    F: Fn(CanonicalHarness) -> (bool, Option<String>),
{
    CanonicalHarness::all()
        .into_iter()
        .map(|h| {
            let (available, unavailable_reason) = probe(h);
            AvailableHarness {
                id: h.as_str().to_string(),
                label: h.label().to_string(),
                models: h
                    .default_models()
                    .iter()
                    .map(|m| (*m).to_string())
                    .collect(),
                available,
                unavailable_reason,
                quota_remaining_pct: None,
            }
        })
        .collect()
}

/// Builds the canonical 4-harness catalog enriched with observed Pincher model
/// discovery (`GET /v1/models`) so Pincher exposes actual discovered model IDs
/// and availability rather than hardcoded hosted defaults.
pub fn canonical_available_harnesses_from_models(
    catalog: &ModelCatalogResponse,
) -> Vec<AvailableHarness> {
    let discovered_models: Vec<String> = catalog
        .models
        .iter()
        .filter(|m| m.available != Some(false))
        .map(|m| m.id.clone())
        .collect();
    let pincher_available = !discovered_models.is_empty()
        || catalog
            .active_model
            .as_deref()
            .is_some_and(|m| !m.trim().is_empty());

    canonical_available_harnesses_with_probe(|h| match h {
        CanonicalHarness::Pincher => {
            if pincher_available {
                (true, None)
            } else {
                (
                    false,
                    Some("Pincher reported no available models".to_string()),
                )
            }
        }
        other => harness_binary_observed_on_path(other),
    })
    .into_iter()
    .map(|mut entry| {
        if entry.id == CanonicalHarness::Pincher.as_str() {
            entry.models = discovered_models.clone();
        }
        entry
    })
    .collect()
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OrchestrationError {
    #[error("invalid orchestration envelope: {0}")]
    InvalidEnvelope(String),
    #[error(
        "unsupported harness `{harness}` (canonical lineup: antigravity, claude, codex, pincher)"
    )]
    UnsupportedHarness { harness: String },
    #[error("invalid `[agent.routing]` configuration: {0}")]
    InvalidRoutingConfig(String),
    #[error("invalid lifecycle card transition: {0}")]
    InvalidLifecycleTransition(String),
    #[error("lifecycle card `{0}` not found")]
    CardNotFound(String),
    #[error("spatial context cannot grant authorization")]
    SpatialAuthorityEscalation,
    #[error("spatial context cannot dump raw source or transcripts")]
    RawTranscriptDumpRejected,
    #[error("work item `{0}` not found")]
    WorkNotFound(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptSource {
    #[default]
    Text,
    Voice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrchestratorPolicy {
    #[default]
    PrimaryFirst,
    ExplicitOnly,
}

impl OrchestratorPolicy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "primary_first" => Some(Self::PrimaryFirst),
            "explicit_only" => Some(Self::ExplicitOnly),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryFirst => "primary_first",
            Self::ExplicitOnly => "explicit_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSource {
    RepoConfig,
    LocalOverride,
    ExplicitRequest,
    #[default]
    Default,
}

impl RouteSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RepoConfig => "repo_config",
            Self::LocalOverride => "local_override",
            Self::ExplicitRequest => "explicit_request",
            Self::Default => "default",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HarnessRoute {
    pub harness: String,
    pub model: String,
}

impl HarnessRoute {
    pub fn new(harness: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            harness: harness.into().trim().to_ascii_lowercase(),
            model: model.into().trim().to_string(),
        }
    }

    pub fn validate(&self) -> Result<CanonicalHarness, OrchestrationError> {
        let Some(canonical) = CanonicalHarness::parse(&self.harness) else {
            return Err(OrchestrationError::UnsupportedHarness {
                harness: self.harness.clone(),
            });
        };
        if self.model.trim().is_empty() {
            return Err(OrchestrationError::InvalidEnvelope(format!(
                "route for harness `{}` requires a non-empty `model`",
                canonical.as_str()
            )));
        }
        Ok(canonical)
    }

    pub fn display_label(&self) -> String {
        format!("{}/{}", self.harness, self.model)
    }
}

/// Repository `[agent.routing]` table parsed from `.decapod/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AgentRoutingConfig {
    #[serde(default)]
    pub orchestrator_policy: OrchestratorPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<HarnessRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary: Option<HarnessRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tertiary: Option<HarnessRoute>,
}

impl AgentRoutingConfig {
    pub fn fallback_chain(&self) -> Vec<HarnessRoute> {
        [&self.primary, &self.secondary, &self.tertiary]
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }
}

/// Parse optional `[agent.routing]` from `.decapod/config.toml` without external TOML crates.
pub fn parse_agent_routing_from_toml(
    raw: &str,
) -> Result<Option<AgentRoutingConfig>, OrchestrationError> {
    let mut found_routing = false;
    let mut section = String::new();
    let mut policy = OrchestratorPolicy::PrimaryFirst;
    let mut slot_harness: [Option<String>; 3] = [None, None, None];
    let mut slot_model: [Option<String>; 3] = [None, None, None];

    for line in raw.lines() {
        let stripped = strip_toml_comment(line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            section = stripped[1..stripped.len() - 1].trim().to_string();
            if section == "agent.routing"
                || section == "agent.routing.primary"
                || section == "agent.routing.secondary"
                || section == "agent.routing.tertiary"
            {
                found_routing = true;
            }
            continue;
        }
        let Some((raw_key, raw_val)) = stripped.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = unquote_toml_string(raw_val.trim());

        match section.as_str() {
            "agent.routing" => {
                if key == "orchestrator_policy" {
                    policy = OrchestratorPolicy::parse(&val).ok_or_else(|| {
                        OrchestrationError::InvalidRoutingConfig(format!(
                            "invalid `orchestrator_policy` `{val}`"
                        ))
                    })?;
                } else if matches!(key, "primary" | "secondary" | "tertiary") {
                    // Support inline table syntax: primary = { harness = "...", model = "..." }
                    let idx = match key {
                        "primary" => 0,
                        "secondary" => 1,
                        _ => 2,
                    };
                    let (h, m) = parse_inline_route_table(raw_val.trim(), key)?;
                    slot_harness[idx] = Some(h);
                    slot_model[idx] = Some(m);
                } else {
                    return Err(OrchestrationError::InvalidRoutingConfig(format!(
                        "unknown key `{key}` in `[agent.routing]`"
                    )));
                }
            }
            "agent.routing.primary" | "agent.routing.secondary" | "agent.routing.tertiary" => {
                let idx = match section.as_str() {
                    "agent.routing.primary" => 0,
                    "agent.routing.secondary" => 1,
                    _ => 2,
                };
                match key {
                    "harness" => slot_harness[idx] = Some(val),
                    "model" => slot_model[idx] = Some(val),
                    other => {
                        return Err(OrchestrationError::InvalidRoutingConfig(format!(
                            "unknown key `{other}` in `[{section}]`"
                        )));
                    }
                }
            }
            _ => {}
        }
    }

    if !found_routing {
        return Ok(None);
    }

    let build_slot = |idx: usize, name: &str| -> Result<Option<HarnessRoute>, OrchestrationError> {
        match (&slot_harness[idx], &slot_model[idx]) {
            (None, None) => Ok(None),
            (Some(h), Some(m)) => {
                let route = HarnessRoute::new(h, m);
                route.validate()?;
                Ok(Some(route))
            }
            _ => Err(OrchestrationError::InvalidRoutingConfig(format!(
                "`[agent.routing.{name}]` requires both `harness` and `model`"
            ))),
        }
    };

    Ok(Some(AgentRoutingConfig {
        orchestrator_policy: policy,
        primary: build_slot(0, "primary")?,
        secondary: build_slot(1, "secondary")?,
        tertiary: build_slot(2, "tertiary")?,
    }))
}

pub fn load_repo_agent_routing(
    repo_root: &Path,
) -> Result<Option<AgentRoutingConfig>, OrchestrationError> {
    let cfg = repo_root.join(".decapod").join("config.toml");
    if !cfg.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&cfg)
        .map_err(|e| OrchestrationError::InvalidRoutingConfig(e.to_string()))?;
    parse_agent_routing_from_toml(&raw)
}

fn parse_inline_route_table(
    raw: &str,
    slot_name: &str,
) -> Result<(String, String), OrchestrationError> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return Err(OrchestrationError::InvalidRoutingConfig(format!(
            "`[agent.routing].{slot_name}` must be a table"
        )));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut harness = None;
    let mut model = None;
    for part in inner.split(',') {
        let piece = part.trim();
        if piece.is_empty() {
            continue;
        }
        let Some((k, v)) = piece.split_once('=') else {
            return Err(OrchestrationError::InvalidRoutingConfig(format!(
                "malformed entry `{piece}` in `{slot_name}`"
            )));
        };
        match k.trim() {
            "harness" => harness = Some(unquote_toml_string(v.trim())),
            "model" => model = Some(unquote_toml_string(v.trim())),
            other => {
                return Err(OrchestrationError::InvalidRoutingConfig(format!(
                    "unknown key `{other}` in `{slot_name}`"
                )));
            }
        }
    }
    match (harness, model) {
        (Some(h), Some(m)) => Ok((h, m)),
        _ => Err(OrchestrationError::InvalidRoutingConfig(format!(
            "`{slot_name}` inline table requires both `harness` and `model`"
        ))),
    }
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
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableHarness {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default = "default_true_bool")]
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_remaining_pct: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentIntentRef {
    pub prompts_ago: u32,
    pub id: String,
    pub repo_id: String,
    pub prompt: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub todo_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// Token / quota pressure posture surfaced for transparent budget steering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPressure {
    Healthy,
    Warning,
    Critical,
    Exhausted,
    #[default]
    Unknown,
}

impl QuotaPressure {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Exhausted => "exhausted",
            Self::Unknown => "unknown",
        }
    }

    pub const fn text_badge(self) -> &'static str {
        match self {
            Self::Healthy => "[QUOTA:OK]",
            Self::Warning => "[QUOTA:WARN]",
            Self::Critical => "[QUOTA:LOW]",
            Self::Exhausted => "[QUOTA:0%]",
            Self::Unknown => "[QUOTA:?]",
        }
    }
}

/// Steering recommendation emitted from honest token/quota posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetSteeringAction {
    #[default]
    Continue,
    StatusCheck,
    WrapUpAndHandoff,
}

impl BudgetSteeringAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::StatusCheck => "status_check",
            Self::WrapUpAndHandoff => "wrap_up_and_handoff",
        }
    }
}

/// Usage/budget steering metadata attached to envelopes and lifecycle cards.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsageBudgetPosture {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_remaining_pct: Option<u8>,
    #[serde(default)]
    pub pressure: QuotaPressure,
    #[serde(default)]
    pub steering_action: BudgetSteeringAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_target: Option<HarnessRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl UsageBudgetPosture {
    /// Evaluate usage/quota posture honestly without fabricating missing metrics.
    pub fn evaluate(
        input_tokens: Option<u64>,
        output_tokens: Option<u64>,
        total_tokens: Option<u64>,
        token_budget: Option<u64>,
        explicit_quota_remaining_pct: Option<u8>,
        next_fallback_route: Option<HarnessRoute>,
    ) -> Self {
        let computed_total = total_tokens.or_else(|| match (input_tokens, output_tokens) {
            (Some(i), Some(o)) => Some(i.saturating_add(o)),
            _ => None,
        });
        let derived_pct = match (computed_total, token_budget) {
            (Some(used), Some(budget)) if budget > 0 => {
                let remaining = budget.saturating_sub(used);
                let pct = remaining.saturating_mul(100) / budget;
                Some(pct.min(100) as u8)
            }
            _ => None,
        };
        let remaining_pct = match (
            explicit_quota_remaining_pct.map(|p| p.min(100)),
            derived_pct,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let (pressure, steering_action, handoff_target, note) = match remaining_pct {
            None => (
                QuotaPressure::Unknown,
                BudgetSteeringAction::Continue,
                None,
                None,
            ),
            Some(0) => {
                let note = match &next_fallback_route {
                    Some(target) => format!(
                        "Quota exhausted (0% remaining); wrap up immediately and hand off to {}.",
                        target.display_label()
                    ),
                    None => "Quota exhausted (0% remaining); wrap up cleanly and report state."
                        .to_string(),
                };
                (
                    QuotaPressure::Exhausted,
                    BudgetSteeringAction::WrapUpAndHandoff,
                    next_fallback_route,
                    Some(note),
                )
            }
            Some(1..=15) => {
                let note = match &next_fallback_route {
                    Some(target) => format!(
                        "Quota nearly exhausted ({}% remaining); checkpoint cleanly and hand off to {}.",
                        remaining_pct.unwrap_or(0),
                        target.display_label()
                    ),
                    None => format!(
                        "Quota nearly exhausted ({}% remaining); wrap up current unit cleanly.",
                        remaining_pct.unwrap_or(0)
                    ),
                };
                (
                    QuotaPressure::Critical,
                    BudgetSteeringAction::WrapUpAndHandoff,
                    next_fallback_route,
                    Some(note),
                )
            }
            Some(16..=30) => (
                QuotaPressure::Warning,
                BudgetSteeringAction::StatusCheck,
                next_fallback_route,
                Some(format!(
                    "Quota below 30% ({}% remaining); surface concise status and prepare handoff if needed.",
                    remaining_pct.unwrap_or(0)
                )),
            ),
            Some(_) => (
                QuotaPressure::Healthy,
                BudgetSteeringAction::Continue,
                None,
                None,
            ),
        };

        Self {
            input_tokens,
            output_tokens,
            total_tokens: computed_total,
            token_budget,
            quota_remaining_pct: remaining_pct,
            pressure,
            steering_action,
            handoff_target,
            note,
        }
    }

    pub fn from_resource_burn(
        burn: &ResourceBurnSummary,
        token_budget: Option<u64>,
        quota_remaining_pct: Option<u8>,
        next_fallback_route: Option<HarnessRoute>,
    ) -> Self {
        Self::evaluate(
            burn.input_tokens,
            burn.output_tokens,
            burn.total_tokens,
            token_budget,
            quota_remaining_pct,
            next_fallback_route,
        )
    }

    pub fn requires_steering_attention(&self) -> bool {
        matches!(
            self.steering_action,
            BudgetSteeringAction::StatusCheck | BudgetSteeringAction::WrapUpAndHandoff
        )
    }
}

/// Intelligence-first Darkmatter orchestration envelope (`darkmatter.orchestration_envelope.v1`).
///
/// Preserves raw `user_prompt` byte-for-byte with zero keyword-scraping heuristics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestrationEnvelope {
    pub schema_version: String,
    pub user_prompt: String,
    #[serde(default)]
    pub source: PromptSource,
    #[serde(default)]
    pub repo_id: String,
    #[serde(default)]
    pub orchestrator_policy: OrchestratorPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_route: Option<HarnessRoute>,
    #[serde(default)]
    pub route_source: RouteSource,
    #[serde(default)]
    pub fallback_chain: Vec<HarnessRoute>,
    #[serde(default)]
    pub available_harnesses: Vec<AvailableHarness>,
    #[serde(default)]
    pub recent_intents: Vec<RecentIntentRef>,
    #[serde(default)]
    pub orchestration_directive: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_posture: Option<UsageBudgetPosture>,
    /// Conversation identity independent of any repository or agent session (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    /// Durable work identifier correlating async submitted/ack/question/blocked/result (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_id: Option<String>,
    /// Distinguishes read-only inquiry, clarification, and governed execution (#40).
    #[serde(default)]
    pub interaction_mode: InteractionMode,
    /// Immutable spatial context snapshot captured at submission time (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spatial_context: Option<SpatialContextSnapshot>,
    /// Correlated work ID when `interaction_mode == InteractionMode::Clarification` (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clarification_of_work_id: Option<String>,
    /// Optional explicit egress policy (`"local_only"` or `"hosted"`) requested by caller (#83).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_scope: Option<String>,
}

impl OrchestrationEnvelope {
    pub const fn default_directive() -> &'static str {
        "Use inference (never brittle keyword rules) to interpret the raw user_prompt, harness/model requests (canonical lineup: antigravity, claude, codex, pincher), follow-ups referencing recent_intents, and usage_posture budget steering. Decide whether to absorb into an active thread, delegate to a sibling harness, reroute/hand off when quota is low, or spawn an isolated segregated Decapod todo + worktree."
    }

    /// Construct a typed `darkmatter.orchestration_envelope.v1` preserving `user_prompt`
    /// untouched (no keyword parsing or rewriting).
    ///
    /// Never hardcodes a hosted model ID when neither `local_override` nor
    /// `[agent.routing]` specifies an explicit route; leaves `effective_route`
    /// as `None` so Pincher's configured local or runtime provider applies.
    pub fn new(
        user_prompt: impl Into<String>,
        source: PromptSource,
        repo_id: impl Into<String>,
        routing: Option<&AgentRoutingConfig>,
        local_override: Option<HarnessRoute>,
        recent_intents: Vec<RecentIntentRef>,
    ) -> Self {
        let orchestrator_policy = routing
            .map(|r| r.orchestrator_policy)
            .unwrap_or(OrchestratorPolicy::PrimaryFirst);
        let fallback_chain = routing
            .map(AgentRoutingConfig::fallback_chain)
            .unwrap_or_default();
        let (effective_route, route_source) = if let Some(override_route) = local_override {
            (Some(override_route), RouteSource::LocalOverride)
        } else if let Some(primary) = fallback_chain.first().cloned() {
            (Some(primary), RouteSource::RepoConfig)
        } else {
            (None, RouteSource::Default)
        };

        Self {
            schema_version: ORCHESTRATION_ENVELOPE_SCHEMA_V1.to_string(),
            user_prompt: user_prompt.into(),
            source,
            repo_id: repo_id.into(),
            orchestrator_policy,
            effective_route,
            route_source,
            fallback_chain,
            available_harnesses: canonical_available_harnesses(),
            recent_intents,
            orchestration_directive: Self::default_directive().to_string(),
            usage_posture: None,
            conversation_id: None,
            work_id: None,
            interaction_mode: InteractionMode::GovernedExecution,
            spatial_context: None,
            clarification_of_work_id: None,
            egress_scope: None,
        }
    }

    /// Construct an estate-level `OrchestrationEnvelope` with explicit unselected focus
    /// (e.g., Darkmatter `All Workspaces` / no selected repository), preserving empty
    /// `repo_id` without inventing or defaulting to an arbitrary repository (#40).
    #[allow(clippy::too_many_arguments)]
    pub fn new_unselected(
        user_prompt: impl Into<String>,
        source: PromptSource,
        conversation_id: impl Into<String>,
        work_id: impl Into<String>,
        interaction_mode: InteractionMode,
        snapshot: SpatialContextSnapshot,
        routing: Option<&AgentRoutingConfig>,
        local_override: Option<HarnessRoute>,
        recent_intents: Vec<RecentIntentRef>,
    ) -> Self {
        Self::new(
            user_prompt,
            source,
            "",
            routing,
            local_override,
            recent_intents,
        )
        .with_conversation_id(conversation_id)
        .with_work_id(work_id)
        .with_interaction_mode(interaction_mode)
        .with_spatial_context(snapshot)
    }

    pub fn with_conversation_id(mut self, conversation_id: impl Into<String>) -> Self {
        let trimmed = conversation_id.into().trim().to_string();
        self.conversation_id = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    pub fn with_work_id(mut self, work_id: impl Into<String>) -> Self {
        let trimmed = work_id.into().trim().to_string();
        self.work_id = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    pub fn with_interaction_mode(mut self, mode: InteractionMode) -> Self {
        self.interaction_mode = mode;
        self
    }

    pub fn with_spatial_context(mut self, snapshot: SpatialContextSnapshot) -> Self {
        self.spatial_context = Some(snapshot);
        self
    }

    pub fn with_egress_scope(mut self, scope: impl Into<String>) -> Self {
        let trimmed = scope.into().trim().to_string();
        self.egress_scope = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    pub fn with_local_only(self) -> Self {
        self.with_egress_scope("local_only")
    }

    pub fn with_clarification_of(mut self, work_id: impl Into<String>) -> Self {
        let trimmed = work_id.into().trim().to_string();
        self.clarification_of_work_id = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Returns true when the envelope explicitly targets estate-level unselected focus
    /// (`All Workspaces` / no selected repository).
    pub fn is_unselected_estate_scope(&self) -> bool {
        self.repo_id.trim().is_empty()
            && self
                .spatial_context
                .as_ref()
                .is_none_or(|ctx| ctx.focus_posture == FocusPosture::Unselected)
    }

    pub fn with_available_harnesses(mut self, harnesses: Vec<AvailableHarness>) -> Self {
        self.available_harnesses = harnesses;
        self
    }

    pub fn with_usage_posture(mut self, posture: UsageBudgetPosture) -> Self {
        self.usage_posture = Some(posture);
        self
    }

    pub fn with_directive(mut self, directive: impl Into<String>) -> Self {
        self.orchestration_directive = directive.into();
        self
    }

    pub fn validate(&self) -> Result<(), OrchestrationError> {
        if self.schema_version.trim() != ORCHESTRATION_ENVELOPE_SCHEMA_V1 {
            return Err(OrchestrationError::InvalidEnvelope(format!(
                "unsupported schema_version `{}` (expected `{ORCHESTRATION_ENVELOPE_SCHEMA_V1}`)",
                self.schema_version
            )));
        }
        if self.user_prompt.trim().is_empty() {
            return Err(OrchestrationError::InvalidEnvelope(
                "`user_prompt` must not be empty".to_string(),
            ));
        }
        if contains_sensitive_material(&self.repo_id) {
            return Err(OrchestrationError::InvalidEnvelope(
                "`repo_id` contains sensitive material".to_string(),
            ));
        }
        if let Some(ref route) = self.effective_route {
            route.validate()?;
        }
        for route in &self.fallback_chain {
            route.validate()?;
        }
        for harness in &self.available_harnesses {
            if !is_canonical_harness(&harness.id) {
                return Err(OrchestrationError::UnsupportedHarness {
                    harness: harness.id.clone(),
                });
            }
        }
        if let Some(ref conv_id) = self.conversation_id
            && (conv_id.trim().is_empty() || contains_sensitive_material(conv_id))
        {
            return Err(OrchestrationError::InvalidEnvelope(
                "`conversation_id` must be non-empty and free of sensitive material".to_string(),
            ));
        }
        if let Some(ref wid) = self.work_id
            && (wid.trim().is_empty() || contains_sensitive_material(wid))
        {
            return Err(OrchestrationError::InvalidEnvelope(
                "`work_id` must be non-empty and free of sensitive material".to_string(),
            ));
        }
        if self.interaction_mode == InteractionMode::Clarification
            && self
                .clarification_of_work_id
                .as_deref()
                .is_none_or(|id| id.trim().is_empty())
        {
            return Err(OrchestrationError::InvalidEnvelope(
                "clarification envelopes must specify `clarification_of_work_id`".to_string(),
            ));
        }
        if let Some(ref ctx) = self.spatial_context {
            ctx.validate()?;
            if ctx.focus_posture == FocusPosture::Unselected && !self.repo_id.trim().is_empty() {
                return Err(OrchestrationError::InvalidEnvelope(
                    "unselected estate focus must not invent or default `repo_id`".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Concise three-state lifecycle for discreet Darkmatter/Amnion stashed task cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConciseLifecycleState {
    Ack,
    Question,
    Result,
}

impl ConciseLifecycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ack => "ack",
            Self::Question => "question",
            Self::Result => "result",
        }
    }

    pub const fn text_badge(self) -> &'static str {
        match self {
            Self::Ack => "[ACK]",
            Self::Question => "[ASK]",
            Self::Result => "[DONE]",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (Self::Ack, Self::Ack | Self::Question | Self::Result) => true,
            (Self::Question, Self::Ack | Self::Question | Self::Result) => true,
            (Self::Result, Self::Result) => true,
            (Self::Result, Self::Ack | Self::Question) => false,
        }
    }
}

/// Concise SDLC lifecycle card (`ack -> (question) -> result`) rendered in a discreet
/// stashed tray instead of a chat log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleCard {
    pub schema_version: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default)]
    pub repo_id: String,
    #[serde(default)]
    pub prompt: String,
    pub state: ConciseLifecycleState,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_route: Option<HarnessRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_source: Option<RouteSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub todo_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_posture: Option<UsageBudgetPosture>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

impl LifecycleCard {
    pub fn ack(
        id: impl Into<String>,
        run_id: Option<String>,
        repo_id: impl Into<String>,
        prompt: impl Into<String>,
        summary: impl Into<String>,
        effective_route: Option<HarnessRoute>,
        created_at: impl Into<String>,
    ) -> Self {
        let ts = created_at.into();
        Self {
            schema_version: LIFECYCLE_CARD_SCHEMA_V1.to_string(),
            id: id.into(),
            run_id,
            repo_id: repo_id.into(),
            prompt: redact_secrets(&prompt.into()),
            state: ConciseLifecycleState::Ack,
            summary: redact_secrets(&summary.into()),
            question: None,
            effective_route,
            route_source: None,
            todo_id: None,
            worktree_path: None,
            usage_posture: None,
            created_at: ts.clone(),
            updated_at: ts,
        }
    }

    pub fn transition(
        &mut self,
        next_state: ConciseLifecycleState,
        summary: impl Into<String>,
        question: Option<String>,
        usage_posture: Option<UsageBudgetPosture>,
        updated_at: impl Into<String>,
    ) -> Result<(), OrchestrationError> {
        if !self.state.can_transition_to(next_state) {
            return Err(OrchestrationError::InvalidLifecycleTransition(format!(
                "cannot transition card `{}` from `{}` to `{}`",
                self.id,
                self.state.as_str(),
                next_state.as_str()
            )));
        }
        let clean_question = question
            .map(|q| redact_secrets(q.trim()))
            .filter(|q| !q.is_empty());
        if next_state == ConciseLifecycleState::Question && clean_question.is_none() {
            return Err(OrchestrationError::InvalidLifecycleTransition(format!(
                "card `{}` transitioning to `question` requires a non-empty question",
                self.id
            )));
        }
        self.state = next_state;
        self.summary = redact_secrets(summary.into().trim());
        self.question = if next_state == ConciseLifecycleState::Question {
            clean_question
        } else {
            None
        };
        if let Some(posture) = usage_posture {
            self.usage_posture = Some(posture);
        }
        self.updated_at = updated_at.into();
        Ok(())
    }

    pub fn needs_attention(&self) -> bool {
        self.state == ConciseLifecycleState::Question
            || self
                .usage_posture
                .as_ref()
                .is_some_and(UsageBudgetPosture::requires_steering_attention)
    }

    pub fn to_recent_intent(&self, prompts_ago: u32) -> RecentIntentRef {
        RecentIntentRef {
            prompts_ago,
            id: self.id.clone(),
            repo_id: self.repo_id.clone(),
            prompt: self.prompt.clone(),
            state: self.state.as_str().to_string(),
            summary: Some(self.summary.clone()),
            run_id: self.run_id.clone(),
            todo_id: self.todo_id.clone(),
            worktree_path: self.worktree_path.clone(),
            created_at: Some(self.created_at.clone()),
        }
    }
}

/// Discreet stashed activity tray holding ordered `ack -> (question) -> result` cards.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StashedLifecycleTray {
    cards: Vec<LifecycleCard>,
    max_cards: usize,
}

impl StashedLifecycleTray {
    pub fn new(max_cards: usize) -> Self {
        Self {
            cards: Vec::new(),
            max_cards: max_cards.max(1),
        }
    }

    pub fn cards(&self) -> &[LifecycleCard] {
        &self.cards
    }

    pub fn upsert(&mut self, card: LifecycleCard) {
        if let Some(pos) = self.cards.iter().position(|c| c.id == card.id) {
            self.cards.remove(pos);
        }
        self.cards.insert(0, card);
        if self.cards.len() > self.max_cards {
            self.cards.truncate(self.max_cards);
        }
    }

    pub fn transition_card(
        &mut self,
        id: &str,
        next_state: ConciseLifecycleState,
        summary: impl Into<String>,
        question: Option<String>,
        usage_posture: Option<UsageBudgetPosture>,
        updated_at: impl Into<String>,
    ) -> Result<&LifecycleCard, OrchestrationError> {
        let idx = self
            .cards
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| OrchestrationError::CardNotFound(id.to_string()))?;
        self.cards[idx].transition(next_state, summary, question, usage_posture, updated_at)?;
        Ok(&self.cards[idx])
    }

    /// Build the ordered `recent_intents` ledger (`prompts_ago = 1, 2, 3, ...`) for
    /// the next `OrchestrationEnvelope`.
    pub fn to_recent_intents(&self, limit: usize) -> Vec<RecentIntentRef> {
        self.cards
            .iter()
            .take(limit)
            .enumerate()
            .map(|(idx, card)| card.to_recent_intent((idx + 1) as u32))
            .collect()
    }

    /// Return cards requiring human decision or quota steering attention.
    pub fn cards_needing_attention(&self) -> Vec<&LifecycleCard> {
        self.cards.iter().filter(|c| c.needs_attention()).collect()
    }
}

// ---------------------------------------------------------------------------
// Estate-level voice/text intent & live spatial context (#40)
// ---------------------------------------------------------------------------

/// Scale of a compact typed spatial context reference across the engineering estate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpatialScale {
    Estate,
    Org,
    Repo,
    Component,
    Line,
}

impl SpatialScale {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Estate => "estate",
            Self::Org => "org",
            Self::Repo => "repo",
            Self::Component => "component",
            Self::Line => "line",
        }
    }
}

/// Whether the operator currently has an explicit spatial focus or is at the
/// unselected estate level (e.g., Darkmatter `All Workspaces` with no selected repo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusPosture {
    #[default]
    Unselected,
    Focused,
}

impl FocusPosture {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unselected => "unselected",
            Self::Focused => "focused",
        }
    }
}

/// Interaction intent mode separating non-mutating inquiry, clarification of
/// material ambiguity, and governed execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionMode {
    ReadOnlyInquiry,
    Clarification,
    #[default]
    GovernedExecution,
}

impl InteractionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyInquiry => "read_only_inquiry",
            Self::Clarification => "clarification",
            Self::GovernedExecution => "governed_execution",
        }
    }

    pub const fn requires_governed_change_mode(self) -> bool {
        matches!(self, Self::GovernedExecution)
    }
}

/// Compact typed spatial context reference (`estate` / `org` / `repo` / `component` / `line`).
///
/// Spatial focus is strictly contextual: `grants_authority` and `include_raw_source`
/// are validated fail-closed to remain `false` (no implicit authority, no transcript
/// or raw-source dumping).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpatialContextRef {
    pub scale: SpatialScale,
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_start: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// `true` for explicit pinned attachments that persist across navigation;
    /// `false` for dynamic live focus that tracks the current viewport/selection.
    #[serde(default)]
    pub pinned: bool,
    /// Must always remain `false`; spatial focus never grants execution authority.
    #[serde(default)]
    pub grants_authority: bool,
    /// Must always remain `false`; compact typed references never dump raw source/transcripts.
    #[serde(default)]
    pub include_raw_source: bool,
}

impl SpatialContextRef {
    pub fn estate(id: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            scale: SpatialScale::Estate,
            id: id.into(),
            label: label.into(),
            org_id: None,
            repo_id: None,
            component_path: None,
            line_start: None,
            line_end: None,
            revision: None,
            pinned: false,
            grants_authority: false,
            include_raw_source: false,
        }
    }

    pub fn org(org_id: impl Into<String>, label: impl Into<String>) -> Self {
        let org = org_id.into();
        Self {
            scale: SpatialScale::Org,
            id: format!("org:{org}"),
            label: label.into(),
            org_id: Some(org),
            repo_id: None,
            component_path: None,
            line_start: None,
            line_end: None,
            revision: None,
            pinned: false,
            grants_authority: false,
            include_raw_source: false,
        }
    }

    pub fn repo(repo_id: impl Into<String>, revision: Option<String>) -> Self {
        let repo = repo_id.into();
        let org = repo.split_once('/').map(|(o, _)| o.to_string());
        Self {
            scale: SpatialScale::Repo,
            id: format!("repo:{repo}"),
            label: repo.clone(),
            org_id: org,
            repo_id: Some(repo),
            component_path: None,
            line_start: None,
            line_end: None,
            revision,
            pinned: false,
            grants_authority: false,
            include_raw_source: false,
        }
    }

    pub fn component(
        repo_id: impl Into<String>,
        component_path: impl Into<String>,
        revision: Option<String>,
    ) -> Self {
        let repo = repo_id.into();
        let path = component_path.into();
        let org = repo.split_once('/').map(|(o, _)| o.to_string());
        Self {
            scale: SpatialScale::Component,
            id: format!("component:{repo}:{path}"),
            label: format!("{repo}:{path}"),
            org_id: org,
            repo_id: Some(repo),
            component_path: Some(path),
            line_start: None,
            line_end: None,
            revision,
            pinned: false,
            grants_authority: false,
            include_raw_source: false,
        }
    }

    pub fn line(
        repo_id: impl Into<String>,
        component_path: impl Into<String>,
        line_start: u32,
        line_end: Option<u32>,
        revision: Option<String>,
    ) -> Self {
        let repo = repo_id.into();
        let path = component_path.into();
        let org = repo.split_once('/').map(|(o, _)| o.to_string());
        let range = match line_end {
            Some(end) if end != line_start => format!("{line_start}-{end}"),
            _ => line_start.to_string(),
        };
        Self {
            scale: SpatialScale::Line,
            id: format!("line:{repo}:{path}:{range}"),
            label: format!("{repo}:{path}:{range}"),
            org_id: org,
            repo_id: Some(repo),
            component_path: Some(path),
            line_start: Some(line_start),
            line_end,
            revision,
            pinned: false,
            grants_authority: false,
            include_raw_source: false,
        }
    }

    pub fn as_pinned(mut self) -> Self {
        self.pinned = true;
        self
    }

    pub fn as_dynamic(mut self) -> Self {
        self.pinned = false;
        self
    }

    pub fn validate(&self) -> Result<(), OrchestrationError> {
        if self.grants_authority {
            return Err(OrchestrationError::SpatialAuthorityEscalation);
        }
        if self.include_raw_source {
            return Err(OrchestrationError::RawTranscriptDumpRejected);
        }
        if self.id.trim().is_empty() || self.label.trim().is_empty() {
            return Err(OrchestrationError::InvalidEnvelope(
                "spatial context reference requires non-empty `id` and `label`".to_string(),
            ));
        }
        if self.label.len() > MAX_SPATIAL_LABEL_LEN {
            return Err(OrchestrationError::RawTranscriptDumpRejected);
        }
        for field in [
            Some(self.id.as_str()),
            Some(self.label.as_str()),
            self.org_id.as_deref(),
            self.repo_id.as_deref(),
            self.component_path.as_deref(),
            self.revision.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if contains_sensitive_material(field) {
                return Err(OrchestrationError::InvalidEnvelope(
                    "spatial context reference contains sensitive material".to_string(),
                ));
            }
        }
        match self.scale {
            SpatialScale::Estate => {}
            SpatialScale::Org => {
                if self.org_id.as_deref().is_none_or(|v| v.trim().is_empty()) {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "org spatial reference requires `org_id`".to_string(),
                    ));
                }
            }
            SpatialScale::Repo => {
                if self.repo_id.as_deref().is_none_or(|v| v.trim().is_empty()) {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "repo spatial reference requires `repo_id`".to_string(),
                    ));
                }
            }
            SpatialScale::Component => {
                if self.repo_id.as_deref().is_none_or(|v| v.trim().is_empty())
                    || self
                        .component_path
                        .as_deref()
                        .is_none_or(|v| v.trim().is_empty())
                {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "component spatial reference requires `repo_id` and `component_path`"
                            .to_string(),
                    ));
                }
            }
            SpatialScale::Line => {
                if self.repo_id.as_deref().is_none_or(|v| v.trim().is_empty())
                    || self
                        .component_path
                        .as_deref()
                        .is_none_or(|v| v.trim().is_empty())
                {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "line spatial reference requires `repo_id` and `component_path`"
                            .to_string(),
                    ));
                }
                let Some(start) = self.line_start else {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "line spatial reference requires `line_start`".to_string(),
                    ));
                };
                if start == 0 {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "`line_start` must be >= 1".to_string(),
                    ));
                }
                if let Some(end) = self.line_end
                    && end < start
                {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "`line_end` must be >= `line_start`".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Immutable spatial context snapshot captured at intent/clarification submission time (#40).
///
/// Subsequent navigation in the live UI never mutates or retargets a captured snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpatialContextSnapshot {
    pub schema_version: String,
    pub snapshot_id: String,
    pub captured_at: String,
    pub focus_posture: FocusPosture,
    /// Dynamic live focus references at submission time (empty when `Unselected`;
    /// 1 entry for single selection; N entries for multi-selection; all `pinned: false`).
    #[serde(default)]
    pub active_focus: Vec<SpatialContextRef>,
    /// Explicit pinned attachments at submission time (all `pinned: true`).
    #[serde(default)]
    pub pinned_attachments: Vec<SpatialContextRef>,
    /// Deterministic SHA-256 digest of the canonical snapshot contents.
    pub snapshot_digest: String,
    /// Must always remain `false`; spatial snapshots never grant authority.
    #[serde(default)]
    pub grants_authority: bool,
}

impl SpatialContextSnapshot {
    /// Construct an immutable snapshot for explicit unselected estate focus (`All Workspaces`).
    pub fn unselected(
        snapshot_id: impl Into<String>,
        captured_at: impl Into<String>,
        pinned_attachments: Vec<SpatialContextRef>,
    ) -> Self {
        Self::build(
            snapshot_id.into(),
            captured_at.into(),
            FocusPosture::Unselected,
            Vec::new(),
            pinned_attachments
                .into_iter()
                .map(SpatialContextRef::as_pinned)
                .collect(),
        )
    }

    pub fn build(
        snapshot_id: String,
        captured_at: String,
        focus_posture: FocusPosture,
        active_focus: Vec<SpatialContextRef>,
        pinned_attachments: Vec<SpatialContextRef>,
    ) -> Self {
        let digest_input = serde_json::json!({
            "schema_version": SPATIAL_CONTEXT_SCHEMA_V1,
            "focus_posture": focus_posture,
            "active_focus": &active_focus,
            "pinned_attachments": &pinned_attachments,
        });
        let snapshot_digest = sha256_hex(digest_input.to_string().as_bytes());
        Self {
            schema_version: SPATIAL_CONTEXT_SCHEMA_V1.to_string(),
            snapshot_id,
            captured_at,
            focus_posture,
            active_focus,
            pinned_attachments,
            snapshot_digest,
            grants_authority: false,
        }
    }

    /// Returns the single focused `repo_id` only if active focus unambiguously resolves
    /// to one repository; returns `None` for unselected (`All Workspaces`) or multi-repo focus.
    pub fn unambiguous_focus_repo_id(&self) -> Option<&str> {
        if self.focus_posture == FocusPosture::Unselected {
            return None;
        }
        let mut unique: Option<&str> = None;
        for item in &self.active_focus {
            let repo = item.repo_id.as_deref()?;
            match unique {
                None => unique = Some(repo),
                Some(prev) if prev == repo => {}
                Some(_) => return None,
            }
        }
        unique
    }

    pub fn validate(&self) -> Result<(), OrchestrationError> {
        if self.schema_version.trim() != SPATIAL_CONTEXT_SCHEMA_V1 {
            return Err(OrchestrationError::InvalidEnvelope(format!(
                "unsupported spatial snapshot schema `{}` (expected `{SPATIAL_CONTEXT_SCHEMA_V1}`)",
                self.schema_version
            )));
        }
        if self.grants_authority {
            return Err(OrchestrationError::SpatialAuthorityEscalation);
        }
        if self.snapshot_id.trim().is_empty() || self.snapshot_digest.trim().is_empty() {
            return Err(OrchestrationError::InvalidEnvelope(
                "spatial snapshot requires non-empty `snapshot_id` and `snapshot_digest`"
                    .to_string(),
            ));
        }
        if self.active_focus.len() + self.pinned_attachments.len() > MAX_SPATIAL_REFS {
            return Err(OrchestrationError::RawTranscriptDumpRejected);
        }
        match self.focus_posture {
            FocusPosture::Unselected => {
                if !self.active_focus.is_empty() {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "unselected focus posture must have empty `active_focus`".to_string(),
                    ));
                }
            }
            FocusPosture::Focused => {
                if self.active_focus.is_empty() {
                    return Err(OrchestrationError::InvalidEnvelope(
                        "focused posture requires at least one `active_focus` reference"
                            .to_string(),
                    ));
                }
            }
        }
        for item in &self.active_focus {
            if item.pinned {
                return Err(OrchestrationError::InvalidEnvelope(
                    "dynamic `active_focus` references must have `pinned = false`".to_string(),
                ));
            }
            item.validate()?;
        }
        for item in &self.pinned_attachments {
            if !item.pinned {
                return Err(OrchestrationError::InvalidEnvelope(
                    "`pinned_attachments` references must have `pinned = true`".to_string(),
                ));
            }
            item.validate()?;
        }
        Ok(())
    }
}

/// Mutable live spatial context tracking current viewport focus and explicit pinned attachments.
///
/// Navigation mutates `LiveSpatialContext` only; previously captured `SpatialContextSnapshot`s
/// remain completely immutable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSpatialContext {
    active_focus: Vec<SpatialContextRef>,
    pinned_attachments: Vec<SpatialContextRef>,
}

impl LiveSpatialContext {
    /// Start in `All Workspaces` (explicit unselected estate focus).
    pub fn unselected() -> Self {
        Self::default()
    }

    pub fn focus_posture(&self) -> FocusPosture {
        if self.active_focus.is_empty() {
            FocusPosture::Unselected
        } else {
            FocusPosture::Focused
        }
    }

    pub fn active_focus(&self) -> &[SpatialContextRef] {
        &self.active_focus
    }

    pub fn pinned_attachments(&self) -> &[SpatialContextRef] {
        &self.pinned_attachments
    }

    /// Clear dynamic focus back to `All Workspaces` (preserves explicit pinned attachments).
    pub fn clear_focus(&mut self) {
        self.active_focus.clear();
    }

    /// Navigate dynamic focus to a single spatial reference (preserves pinned attachments).
    pub fn set_focus(&mut self, reference: SpatialContextRef) -> Result<(), OrchestrationError> {
        let dynamic = reference.as_dynamic();
        dynamic.validate()?;
        self.active_focus = vec![dynamic];
        Ok(())
    }

    /// Navigate dynamic focus to a multi-selection of spatial references.
    pub fn set_multi_focus(
        &mut self,
        references: Vec<SpatialContextRef>,
    ) -> Result<(), OrchestrationError> {
        if references.len() + self.pinned_attachments.len() > MAX_SPATIAL_REFS {
            return Err(OrchestrationError::RawTranscriptDumpRejected);
        }
        let mut normalized = Vec::with_capacity(references.len());
        for reference in references {
            let dynamic = reference.as_dynamic();
            dynamic.validate()?;
            if !normalized
                .iter()
                .any(|existing: &SpatialContextRef| existing.id == dynamic.id)
            {
                normalized.push(dynamic);
            }
        }
        self.active_focus = normalized;
        Ok(())
    }

    /// Pin an explicit attachment (`pinned: true`) that persists across subsequent navigation.
    pub fn pin_attachment(
        &mut self,
        reference: SpatialContextRef,
    ) -> Result<(), OrchestrationError> {
        let pinned = reference.as_pinned();
        pinned.validate()?;
        if !self.pinned_attachments.iter().any(|r| r.id == pinned.id) {
            if self.active_focus.len() + self.pinned_attachments.len() + 1 > MAX_SPATIAL_REFS {
                return Err(OrchestrationError::RawTranscriptDumpRejected);
            }
            self.pinned_attachments.push(pinned);
        }
        Ok(())
    }

    /// Remove an explicit pinned attachment by reference ID.
    pub fn unpin_attachment(&mut self, ref_id: &str) -> bool {
        let before = self.pinned_attachments.len();
        self.pinned_attachments.retain(|r| r.id != ref_id);
        self.pinned_attachments.len() != before
    }

    /// Capture an immutable [`SpatialContextSnapshot`] at submission time.
    pub fn snapshot(
        &self,
        snapshot_id: impl Into<String>,
        captured_at: impl Into<String>,
    ) -> SpatialContextSnapshot {
        SpatialContextSnapshot::build(
            snapshot_id.into(),
            captured_at.into(),
            self.focus_posture(),
            self.active_focus.clone(),
            self.pinned_attachments.clone(),
        )
    }
}

/// Asynchronous delivery and correlation state for a submitted work item (#40).
///
/// Strictly distinguishes `Submitted` (client-side only) from `Acknowledged`
/// (requires an actual backend receipt ID; never fabricated locally).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkDeliveryState {
    Submitted,
    Acknowledged,
    Question,
    Blocked,
    Result,
}

impl WorkDeliveryState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Acknowledged => "acknowledged",
            Self::Question => "question",
            Self::Blocked => "blocked",
            Self::Result => "result",
        }
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (
                Self::Submitted,
                Self::Acknowledged | Self::Question | Self::Blocked | Self::Result,
            ) => true,
            (
                Self::Acknowledged,
                Self::Acknowledged | Self::Question | Self::Blocked | Self::Result,
            ) => true,
            (
                Self::Question,
                Self::Acknowledged | Self::Question | Self::Blocked | Self::Result,
            ) => true,
            (Self::Blocked, Self::Acknowledged | Self::Question | Self::Blocked | Self::Result) => {
                true
            }
            (Self::Result, Self::Result) => true,
            (Self::Result, _) => false,
            (_, Self::Submitted) => false,
        }
    }
}

/// Truthful reason why a submitted work item is blocked without fabricating acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkBlockReason {
    Denied,
    Disconnected,
    AmbiguousScope,
    ExternalBlocker,
}

impl WorkBlockReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::Disconnected => "disconnected",
            Self::AmbiguousScope => "ambiguous_scope",
            Self::ExternalBlocker => "external_blocker",
        }
    }
}

/// Correlated work item bound to an immutable submission snapshot and durable `work_id` (#40).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmittedWorkRecord {
    pub work_id: String,
    pub conversation_id: String,
    pub source: PromptSource,
    pub interaction_mode: InteractionMode,
    pub user_prompt: String,
    pub submitted_context: SpatialContextSnapshot,
    pub state: WorkDeliveryState,
    /// True ONLY after an actual backend acknowledgement receipt has been recorded.
    pub acknowledged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_receipt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub todo_id: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<WorkBlockReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clarification_of_work_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Ephemeral in-memory conversation context session whose lifetime is strictly independent
/// of any repository selection or agent session (#40).
///
/// Architectural invariants:
/// - **No new task store**: Decapod remains the sole authoritative task store.
/// - **No keyword routing**: Raw voice/text prompts pass through untouched.
/// - **Immutable submission snapshots**: Navigating `live_context` never mutates submitted work.
/// - **Truthful async correlation**: `Submitted` never fabricates `Acknowledged`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationContextSession {
    conversation_id: String,
    live_context: LiveSpatialContext,
    active_agent_session_id: Option<String>,
    submitted_work: Vec<SubmittedWorkRecord>,
    next_seq: u64,
}

impl ConversationContextSession {
    pub fn new(conversation_id: impl Into<String>) -> Self {
        Self {
            conversation_id: conversation_id.into(),
            live_context: LiveSpatialContext::unselected(),
            active_agent_session_id: None,
            submitted_work: Vec::new(),
            next_seq: 1,
        }
    }

    pub fn conversation_id(&self) -> &str {
        &self.conversation_id
    }

    pub fn live_context(&self) -> &LiveSpatialContext {
        &self.live_context
    }

    pub fn live_context_mut(&mut self) -> &mut LiveSpatialContext {
        &mut self.live_context
    }

    pub fn active_agent_session_id(&self) -> Option<&str> {
        self.active_agent_session_id.as_deref()
    }

    /// Attach or switch the observed agent session without resetting conversation lifetime
    /// or altering any submitted work snapshots.
    pub fn switch_agent_session(&mut self, session_id: Option<String>) {
        self.active_agent_session_id = session_id;
    }

    pub fn submitted_work(&self) -> &[SubmittedWorkRecord] {
        &self.submitted_work
    }

    pub fn work(&self, work_id: &str) -> Option<&SubmittedWorkRecord> {
        self.submitted_work.iter().find(|w| w.work_id == work_id)
    }

    /// Submit a voice or text prompt with the current live spatial context captured as an
    /// immutable snapshot. Accepts empty selection (`All Workspaces`) without inventing a repo,
    /// and starts truthfully in `WorkDeliveryState::Submitted` (`acknowledged: false`).
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &mut self,
        work_id: impl Into<String>,
        user_prompt: impl Into<String>,
        source: PromptSource,
        interaction_mode: InteractionMode,
        clarification_of_work_id: Option<String>,
        routing: Option<&AgentRoutingConfig>,
        local_override: Option<HarnessRoute>,
        recent_intents: Vec<RecentIntentRef>,
        submitted_at: impl Into<String>,
    ) -> Result<OrchestrationEnvelope, OrchestrationError> {
        let work_id = work_id.into();
        if work_id.trim().is_empty() {
            return Err(OrchestrationError::InvalidEnvelope(
                "`work_id` must not be empty".to_string(),
            ));
        }
        let ts = submitted_at.into();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let snapshot = self.live_context.snapshot(
            format!("snap-{}-{seq:04}", self.conversation_id),
            ts.clone(),
        );
        snapshot.validate()?;

        let prompt = user_prompt.into();
        // Preserve explicit unselected estate focus (empty repo_id) when no single repo is focused.
        let repo_id = snapshot
            .unambiguous_focus_repo_id()
            .unwrap_or("")
            .to_string();

        let mut envelope = OrchestrationEnvelope::new(
            prompt.clone(),
            source,
            repo_id,
            routing,
            local_override,
            recent_intents,
        )
        .with_conversation_id(self.conversation_id.clone())
        .with_work_id(work_id.clone())
        .with_interaction_mode(interaction_mode)
        .with_spatial_context(snapshot.clone());

        if let Some(ref target_work_id) = clarification_of_work_id {
            envelope = envelope.with_clarification_of(target_work_id.clone());
        }
        envelope.validate()?;

        self.submitted_work.push(SubmittedWorkRecord {
            work_id,
            conversation_id: self.conversation_id.clone(),
            source,
            interaction_mode,
            user_prompt: redact_secrets(&prompt),
            submitted_context: snapshot,
            state: WorkDeliveryState::Submitted,
            acknowledged: false,
            ack_receipt_id: None,
            run_id: None,
            todo_id: None,
            summary: "Submitted (awaiting backend acknowledgement)".to_string(),
            question: None,
            block_reason: None,
            clarification_of_work_id,
            created_at: ts.clone(),
            updated_at: ts,
        });

        Ok(envelope)
    }

    /// Record an actual backend acknowledgement correlated by durable `work_id`.
    /// Rejects empty `ack_receipt_id` so acknowledgements can never be fabricated.
    pub fn record_ack(
        &mut self,
        work_id: &str,
        ack_receipt_id: impl Into<String>,
        run_id: Option<String>,
        todo_id: Option<String>,
        summary: impl Into<String>,
        updated_at: impl Into<String>,
    ) -> Result<&SubmittedWorkRecord, OrchestrationError> {
        let receipt_id = ack_receipt_id.into();
        if receipt_id.trim().is_empty() {
            return Err(OrchestrationError::InvalidLifecycleTransition(
                "acknowledgement requires a non-empty backend `ack_receipt_id`".to_string(),
            ));
        }
        let rec = self
            .submitted_work
            .iter_mut()
            .find(|w| w.work_id == work_id)
            .ok_or_else(|| OrchestrationError::WorkNotFound(work_id.to_string()))?;
        if !rec.state.can_transition_to(WorkDeliveryState::Acknowledged) {
            return Err(OrchestrationError::InvalidLifecycleTransition(format!(
                "cannot acknowledge work `{work_id}` from state `{}`",
                rec.state.as_str()
            )));
        }
        rec.state = WorkDeliveryState::Acknowledged;
        rec.acknowledged = true;
        rec.ack_receipt_id = Some(receipt_id);
        if run_id.is_some() {
            rec.run_id = run_id;
        }
        if todo_id.is_some() {
            rec.todo_id = todo_id;
        }
        rec.summary = redact_secrets(summary.into().trim());
        rec.block_reason = None;
        rec.question = None;
        rec.updated_at = updated_at.into();
        Ok(rec)
    }

    /// Record a clarification question correlated by durable `work_id`.
    pub fn record_question(
        &mut self,
        work_id: &str,
        question: impl Into<String>,
        summary: impl Into<String>,
        updated_at: impl Into<String>,
    ) -> Result<&SubmittedWorkRecord, OrchestrationError> {
        let clean_q = redact_secrets(question.into().trim());
        if clean_q.is_empty() {
            return Err(OrchestrationError::InvalidLifecycleTransition(
                "question transition requires non-empty question text".to_string(),
            ));
        }
        let rec = self
            .submitted_work
            .iter_mut()
            .find(|w| w.work_id == work_id)
            .ok_or_else(|| OrchestrationError::WorkNotFound(work_id.to_string()))?;
        if !rec.state.can_transition_to(WorkDeliveryState::Question) {
            return Err(OrchestrationError::InvalidLifecycleTransition(format!(
                "cannot ask question on work `{work_id}` from state `{}`",
                rec.state.as_str()
            )));
        }
        rec.state = WorkDeliveryState::Question;
        rec.question = Some(clean_q);
        rec.summary = redact_secrets(summary.into().trim());
        rec.updated_at = updated_at.into();
        Ok(rec)
    }

    /// Record a truthful blocked state (denied, disconnected, ambiguous scope, or external
    /// blocker) without fabricating acknowledgement.
    pub fn record_blocked(
        &mut self,
        work_id: &str,
        reason: WorkBlockReason,
        summary: impl Into<String>,
        updated_at: impl Into<String>,
    ) -> Result<&SubmittedWorkRecord, OrchestrationError> {
        let rec = self
            .submitted_work
            .iter_mut()
            .find(|w| w.work_id == work_id)
            .ok_or_else(|| OrchestrationError::WorkNotFound(work_id.to_string()))?;
        if !rec.state.can_transition_to(WorkDeliveryState::Blocked) {
            return Err(OrchestrationError::InvalidLifecycleTransition(format!(
                "cannot block work `{work_id}` from state `{}`",
                rec.state.as_str()
            )));
        }
        rec.state = WorkDeliveryState::Blocked;
        rec.block_reason = Some(reason);
        rec.summary = redact_secrets(summary.into().trim());
        rec.updated_at = updated_at.into();
        Ok(rec)
    }

    /// Record a terminal result correlated by durable `work_id`.
    pub fn record_result(
        &mut self,
        work_id: &str,
        summary: impl Into<String>,
        updated_at: impl Into<String>,
    ) -> Result<&SubmittedWorkRecord, OrchestrationError> {
        let rec = self
            .submitted_work
            .iter_mut()
            .find(|w| w.work_id == work_id)
            .ok_or_else(|| OrchestrationError::WorkNotFound(work_id.to_string()))?;
        if !rec.state.can_transition_to(WorkDeliveryState::Result) {
            return Err(OrchestrationError::InvalidLifecycleTransition(format!(
                "cannot complete work `{work_id}` from state `{}`",
                rec.state.as_str()
            )));
        }
        rec.state = WorkDeliveryState::Result;
        rec.question = None;
        rec.block_reason = None;
        rec.summary = redact_secrets(summary.into().trim());
        rec.updated_at = updated_at.into();
        Ok(rec)
    }
}
