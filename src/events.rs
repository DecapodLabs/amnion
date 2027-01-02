use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const PINCHER_HOST_SCHEMA_V1: &str = "pincher.host.v1";
pub const SELECTION_CONTEXT_SCHEMA_V1: &str = "selection.context.v1";
pub const COMPARISON_CONTEXT_SCHEMA_V1: &str = "comparison.context.v1";

/// Typed provider error dispositions surfaced from Pincher without silent fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderErrorDisposition {
    AuthRequired,
    ModelUnavailable,
    CapabilityMismatch,
    ContextLengthExceeded,
    RateLimited,
    QuotaExhausted,
    Timeout,
    Cancelled,
    InvalidOutput,
    StreamIncomplete,
    UncertainEffect,
}

impl ProviderErrorDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthRequired => "auth_required",
            Self::ModelUnavailable => "model_unavailable",
            Self::CapabilityMismatch => "capability_mismatch",
            Self::ContextLengthExceeded => "context_length_exceeded",
            Self::RateLimited => "rate_limited",
            Self::QuotaExhausted => "quota_exhausted",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::InvalidOutput => "invalid_output",
            Self::StreamIncomplete => "stream_incomplete",
            Self::UncertainEffect => "uncertain_effect",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AuthRequired => "Authentication required",
            Self::ModelUnavailable => "Model unavailable",
            Self::CapabilityMismatch => "Model capability mismatch",
            Self::ContextLengthExceeded => "Context length exceeded",
            Self::RateLimited => "Provider rate limited",
            Self::QuotaExhausted => "Provider quota exhausted",
            Self::Timeout => "Provider request timed out",
            Self::Cancelled => "Provider request cancelled",
            Self::InvalidOutput => "Provider returned invalid output",
            Self::StreamIncomplete => "Provider stream incomplete",
            Self::UncertainEffect => "Uncertain execution effect (reconcile before retry)",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::AuthRequired => "[ERR:AUTH]",
            Self::ModelUnavailable => "[ERR:MODEL]",
            Self::CapabilityMismatch => "[ERR:CAP]",
            Self::ContextLengthExceeded => "[ERR:CTX]",
            Self::RateLimited => "[ERR:RATE]",
            Self::QuotaExhausted => "[ERR:QUOTA]",
            Self::Timeout => "[ERR:TIME]",
            Self::Cancelled => "[ERR:CANC]",
            Self::InvalidOutput => "[ERR:OUT]",
            Self::StreamIncomplete => "[ERR:STRM]",
            Self::UncertainEffect => "[ERR:UNCT]",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "auth_required" => Some(Self::AuthRequired),
            "model_unavailable" => Some(Self::ModelUnavailable),
            "capability_mismatch" => Some(Self::CapabilityMismatch),
            "context_length_exceeded" | "context_window_exceeded" | "max_context_exceeded" => {
                Some(Self::ContextLengthExceeded)
            }
            "rate_limited" => Some(Self::RateLimited),
            "quota_exhausted" => Some(Self::QuotaExhausted),
            "timeout" => Some(Self::Timeout),
            "cancelled" | "canceled" => Some(Self::Cancelled),
            "invalid_output" | "malformed_output" => Some(Self::InvalidOutput),
            "stream_incomplete" => Some(Self::StreamIncomplete),
            "uncertain_effect" => Some(Self::UncertainEffect),
            _ => None,
        }
    }

    pub fn is_external_prerequisite(self) -> bool {
        matches!(
            self,
            Self::AuthRequired
                | Self::ModelUnavailable
                | Self::CapabilityMismatch
                | Self::ContextLengthExceeded
                | Self::QuotaExhausted
                | Self::UncertainEffect
        )
    }
}

/// Structured provider failure observation projected onto a run without silent fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderErrorEvent {
    pub disposition: ProviderErrorDisposition,
    pub message: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub retry_after_seconds: Option<u64>,
    #[serde(default)]
    pub observed_at: String,
}

/// Canonical disposition for an authorized observation publication obligation (#19).
///
/// Kept strictly separate from accepted source, task completion, and proof readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationPublicationDisposition {
    Pending,
    InFlight,
    PublishedUnverified,
    Verified,
    Unknown,
    Failed,
    Recovered,
}

impl ObservationPublicationDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InFlight => "in_flight",
            Self::PublishedUnverified => "published_unverified",
            Self::Verified => "verified",
            Self::Unknown => "unknown",
            Self::Failed => "failed",
            Self::Recovered => "recovered",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Observation publication pending",
            Self::InFlight => "Observation publication in flight",
            Self::PublishedUnverified => "Published (readback unverified)",
            Self::Verified => "Observation publication verified",
            Self::Unknown => "Observation publication unknown",
            Self::Failed => "Observation publication failed",
            Self::Recovered => "Observation publication recovered",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Pending => "[OBS:PEND]",
            Self::InFlight => "[OBS:FLY]",
            Self::PublishedUnverified => "[OBS:UNVER]",
            Self::Verified => "[OBS:VER]",
            Self::Unknown => "[OBS:UNK]",
            Self::Failed => "[OBS:FAIL]",
            Self::Recovered => "[OBS:REC]",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" | "required" => Some(Self::Pending),
            "in_flight" | "running" => Some(Self::InFlight),
            "published_unverified" | "unverified" => Some(Self::PublishedUnverified),
            "verified" => Some(Self::Verified),
            "unknown" => Some(Self::Unknown),
            "failed" => Some(Self::Failed),
            "recovered" => Some(Self::Recovered),
            _ => None,
        }
    }

    pub fn is_verified(self) -> bool {
        matches!(self, Self::Verified | Self::Recovered)
    }

    pub fn precedence_rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Pending => 1,
            Self::InFlight => 2,
            Self::Failed => 3,
            Self::PublishedUnverified => 4,
            Self::Verified => 5,
            Self::Recovered => 6,
        }
    }
}

/// Truthful coverage status carried alongside observation publication receipts (#19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationCoverageStatus {
    Complete,
    Partial,
    Stale,
    Unsupported,
    #[default]
    Unknown,
}

impl ObservationCoverageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Stale => "stale",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "complete" => Some(Self::Complete),
            "partial" => Some(Self::Partial),
            "stale" => Some(Self::Stale),
            "unsupported" => Some(Self::Unsupported),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Projected canonical receipt for an authorized observation publication obligation (#19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationPublicationState {
    pub obligation_id: String,
    #[serde(default)]
    pub repo_id: Option<String>,
    pub commit_sha: String,
    #[serde(default)]
    pub tree_sha: Option<String>,
    #[serde(default)]
    pub predecessor_sha: Option<String>,
    pub disposition: ObservationPublicationDisposition,
    #[serde(default)]
    pub coverage: ObservationCoverageStatus,
    pub readback_verified: bool,
    #[serde(default)]
    pub attempt_count: u32,
    #[serde(default)]
    pub max_attempts: u32,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub observed_at: String,
}

/// Canonical conversational text-generation modality identifier.
pub const CONVERSATIONAL_MODALITY: &str = "text_generation";

/// Known non-conversational modalities that cannot back conversational turns
/// unless `text_generation` is also explicitly advertised.
pub const NON_CONVERSATIONAL_MODALITIES: [&str; 4] = ["embedding", "vision", "asr", "tts"];

/// Returns the sorted, deduplicated non-conversational modalities when a model
/// explicitly declares `modalities` that omit `text_generation`.
///
/// Empty `modalities` means the backend did not advertise modality metadata
/// (unknown rather than proven incompatible), so this returns an empty vector.
pub fn incompatible_conversational_modalities(modalities: &[String]) -> Vec<String> {
    let normalized: Vec<String> = modalities
        .iter()
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
        .collect();
    if normalized.is_empty()
        || normalized
            .iter()
            .any(|m| m == CONVERSATIONAL_MODALITY || m == "text" || m == "chat")
    {
        return Vec::new();
    }
    let mut incompatible = normalized;
    incompatible.sort();
    incompatible.dedup();
    incompatible
}

/// Run-bound effective model configuration projected from Pincher/Decapod events.
///
/// Amnion never invents model IDs or reasoning effort tiers; every field is a
/// pure pass-through observation of the run's bound configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RunModelBinding {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default)]
    pub reasoning_effort: Option<String>,
    #[serde(default)]
    pub egress_scope: Option<String>,
    #[serde(default)]
    pub config_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_tools: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modalities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_streaming: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
}

impl RunModelBinding {
    pub fn is_empty(&self) -> bool {
        self.provider.is_none()
            && self.model.is_none()
            && self.account.is_none()
            && self.reasoning_effort.is_none()
            && self.egress_scope.is_none()
            && self.config_revision.is_none()
            && self.model_version.is_none()
            && self.model_digest.is_none()
            && self.endpoint_host.is_none()
            && self.context_window.is_none()
            && self.supports_tools.is_none()
            && self.quantization.is_none()
            && self.parameter_size.is_none()
            && self.family.is_none()
            && self.modalities.is_empty()
            && self.backend_kind.is_none()
            && self.backend_version.is_none()
            && self.supports_streaming.is_none()
            && self.max_output_tokens.is_none()
    }

    pub fn has_identity(&self) -> bool {
        self.model.as_deref().is_some_and(|m| !m.trim().is_empty())
            || self
                .provider
                .as_deref()
                .is_some_and(|p| !p.trim().is_empty())
    }

    /// Returns true when core observed model identity changed between two bound
    /// snapshots (provider, model, model_version, model_digest, egress_scope, or endpoint_host).
    /// Pure metadata enrichment (filling a previously `None` optional field for the
    /// same model) is not misclassified as a swap.
    pub fn is_model_swap(&self, next: &Self) -> bool {
        if !self.has_identity() || !next.has_identity() {
            return false;
        }
        let changed_if_both = |a: &Option<String>, b: &Option<String>| -> bool {
            match (a.as_deref().map(str::trim), b.as_deref().map(str::trim)) {
                (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => x != y,
                _ => false,
            }
        };
        changed_if_both(&self.model, &next.model)
            || changed_if_both(&self.provider, &next.provider)
            || changed_if_both(&self.model_version, &next.model_version)
            || changed_if_both(&self.model_digest, &next.model_digest)
            || changed_if_both(&self.egress_scope, &next.egress_scope)
            || changed_if_both(&self.endpoint_host, &next.endpoint_host)
    }

    /// Returns non-conversational modalities if the model advertises modalities
    /// that do not include `text_generation`.
    pub fn incompatible_conversational_modalities(&self) -> Vec<String> {
        incompatible_conversational_modalities(&self.modalities)
    }

    /// Returns true when the bound model explicitly advertises `supports_tools = false`.
    pub fn has_tool_capability_mismatch(&self) -> bool {
        self.supports_tools == Some(false)
    }

    /// Compact per-turn provenance attribution label for conversation rendering.
    pub fn short_attribution(&self) -> String {
        let mut parts = Vec::new();
        match (self.provider.as_deref(), self.model.as_deref()) {
            (Some(p), Some(m)) => parts.push(format!("{p}/{m}")),
            (None, Some(m)) => parts.push(m.to_string()),
            (Some(p), None) => parts.push(p.to_string()),
            (None, None) => {}
        }
        if let Some(ref v) = self.model_version
            && !v.trim().is_empty()
        {
            parts.push(format!("v={v}"));
        }
        if let Some(ref d) = self.model_digest
            && !d.trim().is_empty()
        {
            let short = if d.len() > 19 { &d[..19] } else { d.as_str() };
            parts.push(format!("digest={short}"));
        }
        if let Some(ref scope) = self.egress_scope
            && !scope.trim().is_empty()
        {
            parts.push(format!("egress={scope}"));
        }
        if parts.is_empty() {
            "unbound".to_string()
        } else {
            parts.join(" ")
        }
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref p) = self.provider {
            parts.push(format!("provider={p}"));
        }
        if let Some(ref m) = self.model {
            parts.push(format!("model={m}"));
        }
        if let Some(ref v) = self.model_version {
            parts.push(format!("version={v}"));
        }
        if let Some(ref d) = self.model_digest {
            let short = if d.len() > 19 { &d[..19] } else { d.as_str() };
            parts.push(format!("digest={short}"));
        }
        if let Some(ref q) = self.quantization {
            parts.push(format!("quant={q}"));
        }
        if let Some(ref ps) = self.parameter_size {
            parts.push(format!("params={ps}"));
        }
        if let Some(ref fam) = self.family {
            parts.push(format!("family={fam}"));
        }
        if let Some(ctx) = self.context_window {
            parts.push(format!("ctx={ctx}"));
        }
        if let Some(tools) = self.supports_tools {
            parts.push(format!("tools={tools}"));
        }
        if let Some(ref e) = self.reasoning_effort {
            parts.push(format!("effort={e}"));
        }
        if let Some(ref scope) = self.egress_scope {
            parts.push(format!("egress={scope}"));
        }
        if let Some(ref bk) = self.backend_kind {
            if let Some(ref bv) = self.backend_version {
                parts.push(format!("backend={bk}/{bv}"));
            } else {
                parts.push(format!("backend={bk}"));
            }
        }
        if let Some(ref host) = self.endpoint_host {
            parts.push(format!("endpoint={host}"));
        }
        if !self.modalities.is_empty() {
            parts.push(format!("modalities={}", self.modalities.join(",")));
        }
        if let Some(ref rev) = self.config_revision {
            parts.push(format!("cfg={rev}"));
        }
        if parts.is_empty() {
            "unbound".to_string()
        } else {
            parts.join(" ")
        }
    }
}

/// Request execution mode separating non-mutating explanation/investigation from
/// governed changes that require fresh Decapod intent, custody, and admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RequestMode {
    #[default]
    ReadOnly,
    GovernedChange,
}

impl RequestMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::GovernedChange => "governed_change",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "Read-only (explain/investigate)",
            Self::GovernedChange => "Governed change (fresh intent + admission)",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::ReadOnly => "[MODE:RO]",
            Self::GovernedChange => "[MODE:GOV]",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::ReadOnly => Self::GovernedChange,
            Self::GovernedChange => Self::ReadOnly,
        }
    }

    pub fn allows_mutation(self) -> bool {
        matches!(self, Self::GovernedChange)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionEntityKind {
    Intent,
    Task,
    Obligation,
    Component,
    Evidence,
    ExternalBlocker,
    DeliveryReceipt,
    Decision,
    Proof,
    Run,
    Workspace,
    CiRun,
    IacStack,
    RuntimeService,
    TelemetrySignal,
    SupplyChainFinding,
    ComplianceGap,
    Unknown(String),
}

impl SelectionEntityKind {
    pub fn label(&self) -> &str {
        match self {
            Self::Intent => "intent",
            Self::Task => "task",
            Self::Obligation => "obligation",
            Self::Component => "component",
            Self::Evidence => "evidence",
            Self::ExternalBlocker => "external_blocker",
            Self::DeliveryReceipt => "delivery_receipt",
            Self::Decision => "decision",
            Self::Proof => "proof",
            Self::Run => "run",
            Self::Workspace => "workspace",
            Self::CiRun => "ci_run",
            Self::IacStack => "iac_stack",
            Self::RuntimeService => "runtime_service",
            Self::TelemetrySignal => "telemetry_signal",
            Self::SupplyChainFinding => "supply_chain_finding",
            Self::ComplianceGap => "compliance_gap",
            Self::Unknown(value) => value.as_str(),
        }
    }

    pub fn is_sdlc_or_compliance(&self) -> bool {
        matches!(
            self,
            Self::CiRun
                | Self::IacStack
                | Self::RuntimeService
                | Self::TelemetrySignal
                | Self::SupplyChainFinding
                | Self::ComplianceGap
        )
    }

    pub fn parse_sdlc_kind(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ci_run" | "ci-run" | "ci" => Some(Self::CiRun),
            "iac_stack" | "iac-stack" | "iac" => Some(Self::IacStack),
            "runtime_service" | "runtime-service" | "runtime" => Some(Self::RuntimeService),
            "telemetry_signal" | "telemetry-signal" | "telemetry" => Some(Self::TelemetrySignal),
            "supply_chain_finding" | "supply-chain-finding" | "supply_chain" | "cve" => {
                Some(Self::SupplyChainFinding)
            }
            "compliance_gap" | "compliance-gap" | "compliance" => Some(Self::ComplianceGap),
            _ => None,
        }
    }
}

/// Exact Git revision anchor `(commit_sha, branch, tag)` binding SDLC, compliance,
/// inquisition, and postmortem signals to immutable repository state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionAnchor {
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

impl RevisionAnchor {
    pub fn new(commit_sha: impl Into<String>) -> Self {
        Self {
            commit_sha: commit_sha.into(),
            branch: None,
            tag: None,
        }
    }

    pub fn with_branch(mut self, branch: impl Into<String>) -> Self {
        let trimmed = branch.into().trim().to_string();
        self.branch = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        let trimmed = tag.into().trim().to_string();
        self.tag = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let sha = self.commit_sha.trim();
        if sha.is_empty()
            || sha.len() > 64
            || sha.chars().any(|ch| ch.is_whitespace() || ch.is_control())
            || sha.starts_with('-')
        {
            return Err("commit_sha");
        }
        if let Some(br) = &self.branch
            && (br.trim().is_empty() || br.chars().any(|ch| ch.is_whitespace() || ch.is_control()))
        {
            return Err("branch");
        }
        if let Some(tag) = &self.tag
            && (tag.trim().is_empty()
                || tag.chars().any(|ch| ch.is_whitespace() || ch.is_control()))
        {
            return Err("tag");
        }
        Ok(())
    }

    pub fn compact_label(&self) -> String {
        let short_sha: String = self.commit_sha.chars().take(12).collect();
        let br = self.branch.as_deref().unwrap_or("-");
        let tag = self.tag.as_deref().unwrap_or("-");
        format!("({short_sha}, branch={br}, tag={tag})")
    }
}

/// Returns true iff `reference` is a well-formed canonical `sdlc:` or `xrepo:` handle.
pub fn is_canonical_sdlc_ref(reference: &str) -> bool {
    let trimmed = reference.trim();
    let body = trimmed
        .strip_prefix("sdlc:")
        .or_else(|| trimmed.strip_prefix("xrepo:"));
    let Some(body) = body else {
        return false;
    };
    !body.is_empty()
        && !trimmed.starts_with('-')
        && !trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionProvenance {
    pub source: SourceType,
    #[serde(default)]
    pub transport: Option<String>,
    pub observed_at: String,
    #[serde(default)]
    pub authoritative: bool,
}

/// User-editable scope attached to a `SelectionContext`.
///
/// Selection is strictly contextual: `grants_authority` and `include_raw_source`
/// are validated to remain `false` before any request dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SelectionScope {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub grants_authority: bool,
    #[serde(default)]
    pub include_raw_source: bool,
}

impl SelectionScope {
    pub fn with_paths(mut self, paths: Vec<String>) -> Self {
        self.paths = paths;
        self
    }

    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        let trimmed = notes.into().trim().to_string();
        self.notes = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.paths.is_empty() {
            parts.push(format!("paths={}", self.paths.join(",")));
        }
        if let Some(notes) = &self.notes
            && !notes.is_empty()
        {
            parts.push(format!("notes={notes}"));
        }
        if parts.is_empty() {
            "default (reference-only)".to_string()
        } else {
            parts.join(" ")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionRevalidation {
    Preserved,
    Stale { reason: String },
    Cleared { reason: String },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SelectionContextError {
    #[error("unsupported selection schema version: {0}")]
    UnsupportedSchema(String),
    #[error("selection context is missing {0}")]
    MissingField(&'static str),
    #[error("selection context cannot grant authorization")]
    AuthorityEscalationAttempt,
    #[error("selection context must not automatically transfer raw source")]
    RawSourceTransferAttempt,
    #[error("selection context contains sensitive or secret material in {0}")]
    SensitiveMaterial(&'static str),
    #[error("selection context is stale or unavailable: {0}")]
    StaleSelection(String),
}

/// Versioned selection context (`selection.context.v1`) over host/Decapod references.
///
/// Selection is context, never authorization, and never transfers secrets,
/// raw source bodies, or arbitrary browser payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionContext {
    pub schema_version: String,
    pub repo_id: String,
    #[serde(default)]
    pub accepted_rev: Option<String>,
    #[serde(default)]
    pub workspace_branch: Option<String>,
    pub entity_kind: SelectionEntityKind,
    pub entity_id: String,
    pub label: String,
    pub provenance: SelectionProvenance,
    #[serde(default)]
    pub freshness: SourceFreshness,
    #[serde(default)]
    pub scope: SelectionScope,
    #[serde(default)]
    pub source_refs: Vec<String>,
}

impl SelectionContext {
    pub fn new(
        repo_id: impl Into<String>,
        entity_kind: SelectionEntityKind,
        entity_id: impl Into<String>,
        label: impl Into<String>,
        provenance: SelectionProvenance,
    ) -> Self {
        Self {
            schema_version: SELECTION_CONTEXT_SCHEMA_V1.to_string(),
            repo_id: repo_id.into(),
            accepted_rev: None,
            workspace_branch: None,
            entity_kind,
            entity_id: entity_id.into(),
            label: label.into(),
            provenance,
            freshness: SourceFreshness::Fresh,
            scope: SelectionScope::default(),
            source_refs: Vec::new(),
        }
    }

    pub fn with_accepted_rev(mut self, rev: impl Into<String>) -> Self {
        self.accepted_rev = Some(rev.into());
        self
    }

    pub fn with_workspace_branch(mut self, branch: impl Into<String>) -> Self {
        self.workspace_branch = Some(branch.into());
        self
    }

    pub fn with_freshness(mut self, freshness: SourceFreshness) -> Self {
        self.freshness = freshness;
        self
    }

    pub fn with_scope(mut self, scope: SelectionScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_source_refs(mut self, refs: Vec<String>) -> Self {
        self.source_refs = refs;
        self
    }

    /// Constructs a selection context anchored to an SDLC or compliance signal (#27).
    ///
    /// Enforces canonical `sdlc:` / `xrepo:` ref syntax, exact `(commit_sha, branch, tag)`
    /// revision binding, and `grants_authority: false` / `include_raw_source: false`.
    pub fn for_sdlc_signal(
        repo_id: impl Into<String>,
        entity_kind: SelectionEntityKind,
        canonical_ref: impl Into<String>,
        label: impl Into<String>,
        anchor: &RevisionAnchor,
        provenance: SelectionProvenance,
    ) -> Result<Self, SelectionContextError> {
        if !entity_kind.is_sdlc_or_compliance() {
            return Err(SelectionContextError::MissingField("sdlc_entity_kind"));
        }
        let canonical_ref = canonical_ref.into();
        if !is_canonical_sdlc_ref(&canonical_ref) {
            return Err(SelectionContextError::MissingField(
                "canonical sdlc:/xrepo: ref",
            ));
        }
        anchor
            .validate()
            .map_err(SelectionContextError::MissingField)?;

        let mut source_refs = vec![
            canonical_ref.clone(),
            format!("commit:{}", anchor.commit_sha.trim()),
        ];
        if let Some(ref br) = anchor.branch {
            source_refs.push(format!("branch:{}", br.trim()));
        }
        if let Some(ref tag) = anchor.tag {
            source_refs.push(format!("tag:{}", tag.trim()));
        }

        let mut ctx = Self::new(
            repo_id,
            entity_kind,
            canonical_ref,
            redact_secrets(&label.into()),
            provenance,
        )
        .with_accepted_rev(anchor.commit_sha.trim())
        .with_source_refs(source_refs);
        if let Some(ref br) = anchor.branch {
            ctx = ctx.with_workspace_branch(br.trim());
        }
        ctx.scope.grants_authority = false;
        ctx.scope.include_raw_source = false;
        ctx.validate_for_dispatch(RequestMode::ReadOnly)?;
        Ok(ctx)
    }

    pub fn is_stale(&self) -> bool {
        matches!(
            self.freshness,
            SourceFreshness::Stale { .. } | SourceFreshness::Unavailable { .. }
        )
    }

    /// Revalidates the selection against the current repository identity and
    /// observed snapshot/revision.
    ///
    /// - Repository change -> `Cleared` (must not carry context across repositories).
    /// - Accepted revision or workspace branch drift -> marks freshness `Stale` and returns `Stale`.
    /// - Compatible repository and snapshot -> `Preserved` across views.
    pub fn revalidate(
        &mut self,
        current_repo_id: &str,
        current_accepted_rev: Option<&str>,
        current_workspace_branch: Option<&str>,
    ) -> SelectionRevalidation {
        if self.repo_id != current_repo_id {
            let reason = format!(
                "repository changed ({} -> {})",
                self.repo_id, current_repo_id
            );
            self.freshness = SourceFreshness::Stale { age_seconds: 0 };
            return SelectionRevalidation::Cleared { reason };
        }
        if let (Some(prev_rev), Some(next_rev)) =
            (self.accepted_rev.as_deref(), current_accepted_rev)
            && prev_rev != next_rev
        {
            let reason = format!("accepted revision changed ({prev_rev} -> {next_rev})");
            self.freshness = SourceFreshness::Stale { age_seconds: 0 };
            return SelectionRevalidation::Stale { reason };
        }
        if let (Some(prev_br), Some(next_br)) =
            (self.workspace_branch.as_deref(), current_workspace_branch)
            && prev_br != next_br
        {
            let reason = format!("workspace branch changed ({prev_br} -> {next_br})");
            self.freshness = SourceFreshness::Stale { age_seconds: 0 };
            return SelectionRevalidation::Stale { reason };
        }
        SelectionRevalidation::Preserved
    }

    /// Validates that the selection context obeys all safety boundaries prior to
    /// dispatch through Pincher.
    pub fn validate_for_dispatch(&self, mode: RequestMode) -> Result<(), SelectionContextError> {
        if self.schema_version != SELECTION_CONTEXT_SCHEMA_V1 {
            return Err(SelectionContextError::UnsupportedSchema(
                self.schema_version.clone(),
            ));
        }
        if self.repo_id.trim().is_empty() {
            return Err(SelectionContextError::MissingField("repo_id"));
        }
        if self.entity_id.trim().is_empty() {
            return Err(SelectionContextError::MissingField("entity_id"));
        }
        if self.scope.grants_authority {
            return Err(SelectionContextError::AuthorityEscalationAttempt);
        }
        if self.scope.include_raw_source {
            return Err(SelectionContextError::RawSourceTransferAttempt);
        }
        if contains_sensitive_material(&self.label) {
            return Err(SelectionContextError::SensitiveMaterial("label"));
        }
        if let Some(notes) = &self.scope.notes
            && contains_sensitive_material(notes)
        {
            return Err(SelectionContextError::SensitiveMaterial("scope.notes"));
        }
        for path in &self.scope.paths {
            if contains_sensitive_material(path) || is_sensitive_path(path) {
                return Err(SelectionContextError::SensitiveMaterial("scope.paths"));
            }
        }
        for reference in &self.source_refs {
            if contains_sensitive_material(reference) || is_sensitive_path(reference) {
                return Err(SelectionContextError::SensitiveMaterial("source_refs"));
            }
        }
        if mode == RequestMode::GovernedChange && self.is_stale() {
            return Err(SelectionContextError::StaleSelection(
                self.freshness.label(),
            ));
        }
        Ok(())
    }

    /// Compact, narrow-width-safe selection chip label for terminal headers.
    pub fn chip_label(&self) -> String {
        let rev = self
            .accepted_rev
            .as_deref()
            .map(|r| {
                let short: String = r.chars().take(7).collect();
                format!("@{short}")
            })
            .unwrap_or_default();
        let state = if self.is_stale() { "CTX:STALE" } else { "CTX" };
        let short_label: String = self.label.chars().take(24).collect();
        format!(
            "[{state} {}:{}{rev}]",
            self.entity_kind.label(),
            short_label
        )
    }
}

/// Explicit ordered role for a subject in a paired read-only comparison (#18 / pincher#30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonRole {
    Before,
    After,
}

impl ComparisonRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Before => "before",
            Self::After => "after",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Before => "[BEFORE]",
            Self::After => "[AFTER]",
        }
    }
}

/// Coverage status reported for a single side of a paired comparison (#18 / pincher#30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonCoverage {
    Complete,
    Partial,
    Truncated,
    Missing,
    #[default]
    Unsupported,
}

impl ComparisonCoverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Truncated => "truncated",
            Self::Missing => "missing",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Overall verdict completeness for a comparison turn.
/// Partial, truncated, missing, or unsupported input can NEVER produce `Complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonVerdictCompleteness {
    Complete,
    Partial,
    #[default]
    Inconclusive,
    Unsupported,
}

impl ComparisonVerdictCompleteness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Inconclusive => "inconclusive",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Complete => "[CMP:COMPLETE]",
            Self::Partial => "[CMP:PARTIAL]",
            Self::Inconclusive => "[CMP:INCONCL]",
            Self::Unsupported => "[CMP:UNSUPP]",
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ComparisonContextError {
    #[error("unsupported comparison schema version: {0}")]
    UnsupportedSchema(String),
    #[error("comparison side {0} is missing {1}")]
    MissingField(&'static str, &'static str),
    #[error("comparison role mismatch: expected {expected}, got {actual}")]
    RoleMismatch {
        expected: &'static str,
        actual: &'static str,
    },
    #[error("comparison subject cannot grant authorization")]
    AuthorityEscalationAttempt,
    #[error("comparison subject must not automatically transfer raw source")]
    RawSourceTransferAttempt,
    #[error("comparison subject contains sensitive material in {0}")]
    SensitiveMaterial(&'static str),
}

/// Typed reference to one side (`Before` or `After`) of a bounded paired comparison (#18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonSubjectRef {
    pub role: ComparisonRole,
    pub repo_id: String,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    pub entity_kind: SelectionEntityKind,
    pub entity_id: String,
    pub label: String,
    #[serde(default)]
    pub coverage: ComparisonCoverage,
    #[serde(default)]
    pub freshness: SourceFreshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<SelectionProvenance>,
    #[serde(default)]
    pub scope: SelectionScope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_refs: Vec<String>,
    #[serde(default)]
    pub total_source_refs: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default = "default_true_bool")]
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

fn default_true_bool() -> bool {
    true
}

impl ComparisonSubjectRef {
    pub fn new(
        role: ComparisonRole,
        repo_id: impl Into<String>,
        revision: impl Into<String>,
        entity_kind: SelectionEntityKind,
        entity_id: impl Into<String>,
        label: impl Into<String>,
    ) -> Self {
        Self {
            role,
            repo_id: repo_id.into(),
            revision: revision.into(),
            observation_id: None,
            entity_kind,
            entity_id: entity_id.into(),
            label: label.into(),
            coverage: ComparisonCoverage::Complete,
            freshness: SourceFreshness::Fresh,
            provenance: None,
            scope: SelectionScope::default(),
            source_refs: Vec::new(),
            total_source_refs: 0,
            truncated: false,
            available: true,
            unavailable_reason: None,
        }
    }

    pub fn with_observation_id(mut self, obs: impl Into<String>) -> Self {
        self.observation_id = Some(obs.into());
        self
    }

    pub fn with_coverage(mut self, coverage: ComparisonCoverage) -> Self {
        self.coverage = coverage;
        self
    }

    pub fn with_freshness(mut self, freshness: SourceFreshness) -> Self {
        self.freshness = freshness;
        self
    }

    pub fn with_provenance(mut self, provenance: SelectionProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    pub fn with_scope(mut self, scope: SelectionScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_source_refs(mut self, refs: Vec<String>) -> Self {
        self.total_source_refs = refs.len();
        self.source_refs = refs;
        self
    }

    pub fn mark_unavailable(mut self, reason: impl Into<String>) -> Self {
        let reason_str = reason.into();
        self.available = false;
        self.coverage = ComparisonCoverage::Missing;
        self.freshness = SourceFreshness::Unavailable {
            reason: reason_str.clone(),
        };
        self.unavailable_reason = Some(reason_str);
        self
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
            || self.total_source_refs > self.source_refs.len()
            || self.coverage == ComparisonCoverage::Truncated
    }

    pub fn validate(&self, side_name: &'static str) -> Result<(), ComparisonContextError> {
        if self.repo_id.trim().is_empty() {
            return Err(ComparisonContextError::MissingField(side_name, "repo_id"));
        }
        if self.revision.trim().is_empty()
            && self
                .observation_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(ComparisonContextError::MissingField(side_name, "revision"));
        }
        if self.entity_id.trim().is_empty() {
            return Err(ComparisonContextError::MissingField(side_name, "entity_id"));
        }
        if self.scope.grants_authority {
            return Err(ComparisonContextError::AuthorityEscalationAttempt);
        }
        if self.scope.include_raw_source {
            return Err(ComparisonContextError::RawSourceTransferAttempt);
        }
        if contains_sensitive_material(&self.label) {
            return Err(ComparisonContextError::SensitiveMaterial("label"));
        }
        if let Some(notes) = &self.scope.notes
            && contains_sensitive_material(notes)
        {
            return Err(ComparisonContextError::SensitiveMaterial("scope.notes"));
        }
        for path in &self.scope.paths {
            if contains_sensitive_material(path) || is_sensitive_path(path) {
                return Err(ComparisonContextError::SensitiveMaterial("scope.paths"));
            }
        }
        for reference in &self.source_refs {
            if contains_sensitive_material(reference) || is_sensitive_path(reference) {
                return Err(ComparisonContextError::SensitiveMaterial("source_refs"));
            }
        }
        Ok(())
    }

    pub fn short_rev(&self) -> String {
        self.revision.chars().take(7).collect()
    }
}

/// Ordered pair of typed subject references bound at send time for a read-only
/// comparison turn (`comparison.context.v1`, #18 / pincher#30).
///
/// Order is strictly significant: swapping `before` and `after` yields a distinct
/// `pair_fingerprint` so reversed comparisons are never conflated with retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonContext {
    pub schema_version: String,
    pub comparison_id: String,
    pub before: ComparisonSubjectRef,
    pub after: ComparisonSubjectRef,
    pub pair_fingerprint: String,
}

impl ComparisonContext {
    pub fn compute_pair_fingerprint(
        before: &ComparisonSubjectRef,
        after: &ComparisonSubjectRef,
    ) -> String {
        let canonical = format!(
            "v1|before|{}|{}|{}|{}|after|{}|{}|{}|{}",
            before.repo_id.trim(),
            before.revision.trim(),
            before.observation_id.as_deref().unwrap_or("").trim(),
            before.entity_id.trim(),
            after.repo_id.trim(),
            after.revision.trim(),
            after.observation_id.as_deref().unwrap_or("").trim(),
            after.entity_id.trim(),
        );
        crate::pincher_adapter::sha256_hex(canonical.as_bytes())
    }

    pub fn new(
        comparison_id: impl Into<String>,
        mut before: ComparisonSubjectRef,
        mut after: ComparisonSubjectRef,
    ) -> Self {
        before.role = ComparisonRole::Before;
        after.role = ComparisonRole::After;
        let pair_fingerprint = Self::compute_pair_fingerprint(&before, &after);
        Self {
            schema_version: COMPARISON_CONTEXT_SCHEMA_V1.to_string(),
            comparison_id: comparison_id.into(),
            before,
            after,
            pair_fingerprint,
        }
    }

    pub fn validate(&self) -> Result<(), ComparisonContextError> {
        if self.schema_version != COMPARISON_CONTEXT_SCHEMA_V1 {
            return Err(ComparisonContextError::UnsupportedSchema(
                self.schema_version.clone(),
            ));
        }
        if self.comparison_id.trim().is_empty() {
            return Err(ComparisonContextError::MissingField(
                "comparison",
                "comparison_id",
            ));
        }
        if self.before.role != ComparisonRole::Before {
            return Err(ComparisonContextError::RoleMismatch {
                expected: "before",
                actual: self.before.role.as_str(),
            });
        }
        if self.after.role != ComparisonRole::After {
            return Err(ComparisonContextError::RoleMismatch {
                expected: "after",
                actual: self.after.role.as_str(),
            });
        }
        self.before.validate("before")?;
        self.after.validate("after")?;
        Ok(())
    }

    /// Compute the strictest verdict completeness permitted by the bound inputs.
    /// Partial, truncated, missing, unavailable, or unsupported inputs can NEVER
    /// claim `ComparisonVerdictCompleteness::Complete`.
    pub fn max_verdict_completeness(&self) -> ComparisonVerdictCompleteness {
        if !self.before.available || !self.after.available {
            return ComparisonVerdictCompleteness::Inconclusive;
        }
        if self.before.coverage == ComparisonCoverage::Unsupported
            && self.after.coverage == ComparisonCoverage::Unsupported
        {
            return ComparisonVerdictCompleteness::Unsupported;
        }
        if self.before.coverage == ComparisonCoverage::Missing
            || self.after.coverage == ComparisonCoverage::Missing
        {
            return ComparisonVerdictCompleteness::Inconclusive;
        }
        if self.before.is_truncated()
            || self.after.is_truncated()
            || self.before.coverage != ComparisonCoverage::Complete
            || self.after.coverage != ComparisonCoverage::Complete
        {
            return ComparisonVerdictCompleteness::Partial;
        }
        ComparisonVerdictCompleteness::Complete
    }

    pub fn chip_label(&self) -> String {
        format!(
            "[CMP {}@{} -> {}@{}]",
            self.before.label.chars().take(16).collect::<String>(),
            self.before.short_rev(),
            self.after.label.chars().take(16).collect::<String>(),
            self.after.short_rev(),
        )
    }
}

/// Side-bound citation linking a comparison answer back to its originating
/// repository, revision, and observation even when labels or filenames match (#18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonCitation {
    pub citation_id: String,
    pub side: ComparisonRole,
    pub repo_id: String,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    pub entity_id: String,
    pub label: String,
    pub path_or_ref: String,
    #[serde(default = "default_true_bool")]
    pub resolvable: bool,
    #[serde(default)]
    pub superseded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
    #[serde(default = "default_source_type_pincher")]
    pub source_type: SourceType,
}

fn default_source_type_pincher() -> SourceType {
    SourceType::Pincher
}

impl ComparisonCitation {
    pub fn to_selection_context(&self) -> SelectionContext {
        let mut ctx = SelectionContext::new(
            self.repo_id.clone(),
            SelectionEntityKind::Evidence,
            self.entity_id.clone(),
            format!("{} {}", self.side.text_badge(), self.label),
            SelectionProvenance {
                source: self.source_type.clone(),
                transport: Some("comparison.citation".to_string()),
                observed_at: now_iso8601(),
                authoritative: self.source_type == SourceType::Decapod,
            },
        )
        .with_accepted_rev(self.revision.clone())
        .with_source_refs(vec![self.path_or_ref.clone()]);
        if !self.resolvable {
            ctx = ctx.with_freshness(SourceFreshness::Unavailable {
                reason: self
                    .limitation
                    .clone()
                    .unwrap_or_else(|| "cited reference no longer resolves".to_string()),
            });
        } else if self.superseded {
            ctx = ctx.with_freshness(SourceFreshness::Stale { age_seconds: 0 });
        }
        ctx
    }
}

/// Durable comparison turn attached to its original question, ordered pair,
/// citations, coverage notes, and completeness verdict (#18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonTurnRecord {
    pub comparison_id: String,
    pub question: String,
    pub context: ComparisonContext,
    pub verdict_completeness: ComparisonVerdictCompleteness,
    #[serde(default)]
    pub coverage_notes: Vec<String>,
    #[serde(default)]
    pub citations: Vec<ComparisonCitation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(default)]
    pub in_flight: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

impl ComparisonTurnRecord {
    /// Downgrade any claimed verdict completeness that exceeds what the bound
    /// input coverage and availability can actually support.
    pub fn clamp_verdict_completeness(
        context: &ComparisonContext,
        claimed: ComparisonVerdictCompleteness,
    ) -> ComparisonVerdictCompleteness {
        let max_allowed = context.max_verdict_completeness();
        match (max_allowed, claimed) {
            (ComparisonVerdictCompleteness::Complete, other) => other,
            (ComparisonVerdictCompleteness::Partial, ComparisonVerdictCompleteness::Complete) => {
                ComparisonVerdictCompleteness::Partial
            }
            (ComparisonVerdictCompleteness::Partial, other) => other,
            (
                ComparisonVerdictCompleteness::Inconclusive,
                ComparisonVerdictCompleteness::Complete | ComparisonVerdictCompleteness::Partial,
            ) => ComparisonVerdictCompleteness::Inconclusive,
            (ComparisonVerdictCompleteness::Inconclusive, other) => other,
            (ComparisonVerdictCompleteness::Unsupported, _) => {
                ComparisonVerdictCompleteness::Unsupported
            }
        }
    }
}

/// Observational progress kind surfaced by Pincher (#19 / pincher#33).
/// Explicitly observational: never authoritative phases or mandatory linear steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressObservationKind {
    RiskFirstExperiment,
    Implementation,
    ObservedCheck,
    CorrectiveIteration,
    ContextRenewal,
    ProofPending,
    TerminalBlocker,
    VerifiedResult,
}

impl ProgressObservationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RiskFirstExperiment => "risk_first_experiment",
            Self::Implementation => "implementation",
            Self::ObservedCheck => "observed_check",
            Self::CorrectiveIteration => "corrective_iteration",
            Self::ContextRenewal => "context_renewal",
            Self::ProofPending => "proof_pending",
            Self::TerminalBlocker => "terminal_blocker",
            Self::VerifiedResult => "verified_result",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::RiskFirstExperiment => "[PROG:EXP]",
            Self::Implementation => "[PROG:IMPL]",
            Self::ObservedCheck => "[PROG:CHK]",
            Self::CorrectiveIteration => "[PROG:FIX]",
            Self::ContextRenewal => "[PROG:REN]",
            Self::ProofPending => "[PROG:PND]",
            Self::TerminalBlocker => "[PROG:BLK]",
            Self::VerifiedResult => "[PROG:VER]",
        }
    }
}

/// Qualified progress delta distinguishing real progress from unchanged retries (#19 / pincher#33).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressDeltaKind {
    NewVerifiedFact,
    CriterionClosed,
    AuthorizedDecisionRevised,
    ConcreteNewBlocker,
    NoProgressUnchangedRetry,
}

impl ProgressDeltaKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewVerifiedFact => "new_verified_fact",
            Self::CriterionClosed => "criterion_closed",
            Self::AuthorizedDecisionRevised => "authorized_decision_revised",
            Self::ConcreteNewBlocker => "concrete_new_blocker",
            Self::NoProgressUnchangedRetry => "no_progress_unchanged_retry",
        }
    }
}

/// Strict applicability classification keeping unknown, stale, unsupported,
/// missing, unavailable, historic, and current evidence distinct (#19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceApplicability {
    Current,
    Historic,
    Stale,
    Missing,
    Unsupported,
    Unavailable,
    #[default]
    Unknown,
}

impl EvidenceApplicability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Historic => "historic",
            Self::Stale => "stale",
            Self::Missing => "missing",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Current => "[APPL:CUR]",
            Self::Historic => "[APPL:HIST]",
            Self::Stale => "[APPL:STALE]",
            Self::Missing => "[APPL:MISS]",
            Self::Unsupported => "[APPL:UNSUP]",
            Self::Unavailable => "[APPL:UNAV]",
            Self::Unknown => "[APPL:UNK]",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "current" => Self::Current,
            "historic" | "historical" => Self::Historic,
            "stale" => Self::Stale,
            "missing" => Self::Missing,
            "unsupported" => Self::Unsupported,
            "unavailable" => Self::Unavailable,
            _ => Self::Unknown,
        }
    }
}

/// Quiet activity classification distinguishing autonomous work, retry,
/// pending proof, genuine external prerequisites, and verified completion (#19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuietActivityClass {
    AutonomousActivity,
    CorrectionRetry,
    VerificationPending,
    ExternalPrerequisite,
    VerifiedCompletion,
    InterruptedResumed,
    #[default]
    EmptyHistory,
}

impl QuietActivityClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutonomousActivity => "autonomous_activity",
            Self::CorrectionRetry => "correction_retry",
            Self::VerificationPending => "verification_pending",
            Self::ExternalPrerequisite => "external_prerequisite",
            Self::VerifiedCompletion => "verified_completion",
            Self::InterruptedResumed => "interrupted_resumed",
            Self::EmptyHistory => "empty_history",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AutonomousActivity => "Normal autonomous activity (quiet)",
            Self::CorrectionRetry => "Autonomous correction / retry",
            Self::VerificationPending => "Verification pending",
            Self::ExternalPrerequisite => "External prerequisite needed",
            Self::VerifiedCompletion => "Verified completion",
            Self::InterruptedResumed => "Interrupted / resumed from canonical custody",
            Self::EmptyHistory => "Empty history (no observations yet)",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::AutonomousActivity => "[ACT:AUTO]",
            Self::CorrectionRetry => "[ACT:RETRY]",
            Self::VerificationPending => "[ACT:PEND]",
            Self::ExternalPrerequisite => "[ACT:EXT]",
            Self::VerifiedCompletion => "[ACT:DONE]",
            Self::InterruptedResumed => "[ACT:RESUMED]",
            Self::EmptyHistory => "[ACT:EMPTY]",
        }
    }
}

/// Typed progress observation emitted by Pincher (`progress.observed`, #19 / pincher#33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressObservationRecord {
    pub event_id: String,
    pub timestamp: String,
    pub kind: ProgressObservationKind,
    pub delta: ProgressDeltaKind,
    #[serde(default)]
    pub attempt: u32,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_sha: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub limitations: Vec<String>,
    /// Observational records NEVER grant readiness.
    #[serde(default)]
    pub grants_readiness: bool,
}

/// Bounded context renewal record emitted on interruption/resume (`context.renewed`, #19 / pincher#33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextRenewalRecord {
    pub renewal_id: String,
    pub timestamp: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_base_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_head_sha: Option<String>,
    #[serde(default)]
    pub path_scope: Vec<String>,
    #[serde(default)]
    pub outstanding_criteria: Vec<String>,
    #[serde(default)]
    pub verified_evidence_refs: Vec<String>,
    #[serde(default)]
    pub skipped_completed_effects: usize,
    #[serde(default)]
    pub stale_context_rejected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_reason: Option<String>,
}

/// Typed identity or verdict conflict observed while replaying `assessment.observed` events (#19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssessmentConflictKind {
    /// Same `assessment_id` arrived for distinct `subject_sha` revisions.
    SubjectMismatch,
    /// Same `assessment_id` arrived for distinct criteria.
    CriterionMismatch,
    /// Contradictory verdicts or applicability observed without canonical supersession.
    ContradictoryVerdict,
    /// Invalid self-supersession (`supersedes_assessment_id == assessment_id`).
    SelfSupersession,
}

impl AssessmentConflictKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SubjectMismatch => "subject_mismatch",
            Self::CriterionMismatch => "criterion_mismatch",
            Self::ContradictoryVerdict => "contradictory_verdict",
            Self::SelfSupersession => "self_supersession",
        }
    }
}

/// Deterministic conflict record preserving assessment identity violations across replay (#19).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AssessmentIdentityConflict {
    pub assessment_id: String,
    pub kind: AssessmentConflictKind,
    #[serde(default)]
    pub subjects: Vec<String>,
    #[serde(default)]
    pub criteria: Vec<String>,
    #[serde(default)]
    pub results: Vec<String>,
    pub detail: String,
}

/// Typed finding from an independently observed check, assessment, or
/// visual/functional artifact (`assessment.observed`, #19 / pincher#33).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentFindingRecord {
    pub assessment_id: String,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criterion: Option<String>,
    pub kind: String,
    pub result: String,
    #[serde(default)]
    pub applicability: EvidenceApplicability,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub limitations: Vec<String>,
    /// Optional canonical supersession target (`supersedes_assessment_id` / `supersedes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_assessment_id: Option<String>,
    /// True when superseded by a canonical superseding assessment or marked superseded upstream.
    #[serde(default)]
    pub superseded: bool,
    /// Assessment ID that superseded this record, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    /// True when this assessment participates in an identity or verdict conflict.
    #[serde(default)]
    pub identity_conflict: bool,
    /// Deterministic conflict descriptions attached to this record.
    #[serde(default)]
    pub conflict_details: Vec<String>,
    /// Assessments/screenshots NEVER self-grant readiness or prove correctness.
    #[serde(default)]
    pub grants_readiness: bool,
}

impl AssessmentFindingRecord {
    pub fn normalized_result(&self) -> String {
        self.result.trim().to_ascii_lowercase()
    }

    /// True when this assessment explicitly abstained from issuing a verdict.
    /// Abstentions remain unresolved and strictly distinct from observed failures.
    pub fn is_abstention(&self) -> bool {
        matches!(
            self.normalized_result().as_str(),
            "abstain" | "abstained" | "abstention"
        )
    }

    /// True when this assessment recorded an observed failure, rejection, retest, or unsupported/inconclusive finding.
    pub fn is_observed_failure(&self) -> bool {
        matches!(
            self.normalized_result().as_str(),
            "failed" | "fail" | "rejected" | "retested" | "inconclusive" | "unsupported"
        )
    }

    /// True when this assessment has not been canonically superseded.
    pub fn is_active(&self) -> bool {
        !self.superseded
    }
}

/// Accessible non-authoritative visual or functional observation reference (#19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualFunctionalObservation {
    pub reference: String,
    pub observation: String,
    pub applicability: EvidenceApplicability,
    /// Explicitly false: a screenshot or visual ref never proves correctness.
    pub proves_correctness: bool,
}

/// Quiet attention indicator distinguishing uncommissioned external signals,
/// accepted tasks, independently established effects, pending obligations, and
/// external blockers without introducing mandatory human approval routing (#34).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuietAttentionSignal {
    CandidateSignal,
    AcceptedTask,
    IndependentlyEstablishedEffect,
    PendingObligation,
    ExternalBlocker,
}

impl QuietAttentionSignal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CandidateSignal => "candidate_signal",
            Self::AcceptedTask => "accepted_task",
            Self::IndependentlyEstablishedEffect => "independently_established_effect",
            Self::PendingObligation => "pending_obligation",
            Self::ExternalBlocker => "external_blocker",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::CandidateSignal => "Candidate signal (uncommissioned)",
            Self::AcceptedTask => "Accepted task",
            Self::IndependentlyEstablishedEffect => "Independently established effect",
            Self::PendingObligation => "Pending obligation",
            Self::ExternalBlocker => "External blocker",
        }
    }

    /// Non-color textual cue for monochrome and screen-reader accessibility.
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::CandidateSignal => "[SIG:CAND]",
            Self::AcceptedTask => "[TASK:ACC]",
            Self::IndependentlyEstablishedEffect => "[EFF:EST]",
            Self::PendingObligation => "[OBL:PEND]",
            Self::ExternalBlocker => "[EXT:BLK]",
        }
    }
}

/// Concrete quiet-attention entry surfaced for an intent without fabricating
/// authority or mandatory human approval gates (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietAttentionIndicator {
    pub signal: QuietAttentionSignal,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    pub authoritative: bool,
}

/// Projected record for an observed external candidate signal (issue or CI event)
/// kept strictly distinct from accepted tasks and verified outcomes (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSignalRecord {
    pub signal_id: String,
    pub source: String,
    pub event_kind: String,
    pub external_uri: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    pub rule_version: String,
    pub scope: String,
    pub disposition: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reported_status: Option<String>,
    pub observed_at: String,
    #[serde(default)]
    pub delivery_count: usize,
    #[serde(default)]
    pub payload_conflict: bool,
    /// Candidate signals NEVER grant authorization or advance work.
    #[serde(default)]
    pub grants_authority: bool,
    #[serde(default)]
    pub advances_work: bool,
}

/// Projected record of a source-reported external status (such as CI reporting green
/// or an issue being marked done) kept strictly distinct from Decapod-verified
/// completion so external claims can never falsely advance work (#34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceReportedOutcome {
    pub source: String,
    pub event_id: String,
    pub external_uri: String,
    pub reported_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    pub observed_at: String,
    /// Source-reported status is NEVER verified completion and NEVER advances work.
    #[serde(default)]
    pub verified_completion: bool,
    #[serde(default)]
    pub advances_work: bool,
}

/// Intent-scoped evidence-first completion summary derived purely from
/// reconciled facts (#19). Never fabricates scores, percentages, or green verdicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCompletionSummary {
    pub intent_id: String,
    pub original_outcome: Option<String>,
    pub activity_class: QuietActivityClass,
    pub proof_applicability: EvidenceApplicability,
    pub material_changes: Vec<String>,
    pub observed_facts: Vec<String>,
    pub applicable_proof_refs: Vec<String>,
    pub exclusions_and_limitations: Vec<String>,
    #[serde(default)]
    pub unresolved_abstentions: Vec<String>,
    #[serde(default)]
    pub assessment_conflicts: Vec<String>,
    pub failed_rejected_retested: Vec<String>,
    pub visual_functional_refs: Vec<VisualFunctionalObservation>,
    pub next_action: Option<String>,
}

pub fn contains_sensitive_material(text: &str) -> bool {
    let lower = text.to_lowercase();
    let markers = [
        "begin private key",
        "begin rsa private key",
        "begin openssh private key",
        "authorization:",
        "bearer ",
        "cookie:",
        "set-cookie:",
        "pincher_auth_token",
        "decapod_session_password",
        "ghp_",
        "gho_",
        "github_pat_",
        "glpat-",
        "lin_api_",
        "atatt",
        "shortcut-token:",
        "private-token:",
        "sk-ant-",
        "sk-proj-",
        "akia",
        "x-api-key",
        "document.cookie",
        "localstorage",
    ];
    markers.iter().any(|marker| lower.contains(marker))
}

/// Deterministic secret redactor for human-facing empirical summaries, ticket intake
/// bodies, and postmortem/todo descriptions.
///
/// Replaces PEM private key blocks, Authorization/Bearer tokens, provider API tokens
/// (`ghp_`, `github_pat_`, `glpat-`, `lin_api_`, `ATATT`, `sk-`, `AKIA`, `xox*`),
/// URL embedded credentials (`scheme://user:pass@host`), and common `key=value` secret
/// assignments with `[REDACTED]`.
pub fn redact_secrets(input: &str) -> String {
    let mut text = input.to_string();

    // 1. Scrub PEM private key blocks end-to-end.
    while let Some(start) = find_ascii_case_insensitive(&text, "-----BEGIN ") {
        let rest = &text[start..];
        let is_private_key = find_ascii_case_insensitive(rest, "PRIVATE KEY-----").is_some();
        if !is_private_key {
            break;
        }
        let end = find_ascii_case_insensitive(rest, "-----END ")
            .and_then(|rel_end| {
                let tail = &rest[rel_end..];
                tail.find("-----").and_then(|first| {
                    tail[first + 5..]
                        .find("-----")
                        .map(|second| start + rel_end + first + 5 + second + 5)
                })
            })
            .unwrap_or(text.len());
        text.replace_range(start..end, "[REDACTED_PRIVATE_KEY]");
    }

    // 2. Scrub URLs containing embedded basic-auth credentials (`https://user:pass@host`).
    text = redact_url_credentials(&text);

    // 3. Scrub line-by-line header/key=value patterns and token prefixes.
    let mut out_lines = Vec::new();
    for line in text.lines() {
        out_lines.push(redact_line_secrets(line));
    }
    let mut joined = out_lines.join("\n");
    if text.ends_with('\n') && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let h_lower = haystack.to_ascii_lowercase();
    let n_lower = needle.to_ascii_lowercase();
    h_lower.find(&n_lower)
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = input[cursor..].find("://") {
        let scheme_end = cursor + rel + 3;
        out.push_str(&input[cursor..scheme_end]);
        let after = &input[scheme_end..];
        let token_end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | ']'))
            .unwrap_or(after.len());
        let segment = &after[..token_end];
        if let Some(at_pos) = segment.find('@') {
            let authority_prefix = &segment[..at_pos];
            if !authority_prefix.contains('/') {
                out.push_str("[REDACTED]@");
                out.push_str(&segment[at_pos + 1..]);
                cursor = scheme_end + token_end;
                continue;
            }
        }
        out.push_str(segment);
        cursor = scheme_end + token_end;
    }
    out.push_str(&input[cursor..]);
    out
}

fn redact_line_secrets(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for header in [
        "authorization:",
        "x-api-key:",
        "private-token:",
        "shortcut-token:",
        "cookie:",
        "set-cookie:",
    ] {
        if let Some(pos) = lower.find(header) {
            let prefix = line[..pos].trim_end();
            if prefix.is_empty() {
                return "[REDACTED_HEADER]".to_string();
            }
            return format!("{prefix} [REDACTED_HEADER]");
        }
    }

    let mut result = String::with_capacity(line.len());
    let mut tokens = line.split_inclusive(char::is_whitespace).peekable();
    while let Some(chunk) = tokens.next() {
        let trimmed = chunk.trim_end_matches(char::is_whitespace);
        let ws = &chunk[trimmed.len()..];
        let lower_tok = trimmed.to_ascii_lowercase();

        if lower_tok == "bearer" || lower_tok == "basic" {
            if let Some(next_chunk) = tokens.next() {
                let next_trimmed = next_chunk.trim_end_matches(char::is_whitespace);
                let next_ws = &next_chunk[next_trimmed.len()..];
                result.push_str("[REDACTED_AUTH]");
                result.push_str(next_ws);
            } else {
                result.push_str("[REDACTED_AUTH]");
                result.push_str(ws);
            }
            continue;
        }

        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            let lhs_lower = lhs.to_ascii_lowercase();
            let rhs_clean = rhs.trim_end_matches([',', ';', '.', ')']);
            let is_numeric_token_counter = matches!(
                lhs_lower.as_str(),
                "total_tokens"
                    | "input_tokens"
                    | "output_tokens"
                    | "token_budget"
                    | "max_tokens"
                    | "tokens"
            ) && !rhs_clean.is_empty()
                && rhs_clean.chars().all(|c| c.is_ascii_digit());
            let sensitive_key = !is_numeric_token_counter
                && [
                    "token",
                    "password",
                    "passwd",
                    "secret",
                    "api_key",
                    "apikey",
                    "access_key",
                    "private_key",
                    "session_password",
                    "auth_token",
                    "credential",
                ]
                .iter()
                .any(|k| lhs_lower.contains(k));
            if sensitive_key && !rhs.is_empty() {
                if lhs_lower.contains("decapod_session_password")
                    || lhs_lower.contains("pincher_auth_token")
                {
                    result.push_str("[REDACTED_ENV_SECRET]");
                } else {
                    result.push_str(lhs);
                    result.push_str("=[REDACTED]");
                }
                result.push_str(ws);
                continue;
            }
        }

        if looks_like_secret_token(trimmed) {
            result.push_str("[REDACTED]");
            result.push_str(ws);
        } else {
            result.push_str(chunk);
        }
    }
    result
}

fn looks_like_secret_token(token: &str) -> bool {
    let cleaned = token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']' | '{' | '}' | '<' | '>' | '.'
        )
    });
    let lower = cleaned.to_ascii_lowercase();
    let prefixes = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "lin_api_",
        "atatt",
        "sk-ant-",
        "sk-proj-",
        "sk-live-",
        "sk-test-",
        "akia",
        "asia",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "decapod_session_password",
        "pincher_auth_token",
    ];
    prefixes
        .iter()
        .any(|p| lower.starts_with(p) && cleaned.len() > p.len() + 3)
}

fn is_sensitive_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    file_name == ".env"
        || file_name.starts_with(".env.")
        || file_name == "id_rsa"
        || file_name == "id_ed25519"
        || file_name.ends_with(".pem")
        || file_name.ends_with(".key")
        || lower.contains("/.ssh/")
        || lower.contains("credentials.json")
}

/// Returns true for JSON keys that carry raw/system prompts or hidden reasoning
/// and MUST NEVER leak into read-only Amnion projections or telemetry views (#37).
///
/// Benign public configuration keys like `reasoning_effort` are explicitly preserved.
pub fn is_forbidden_private_telemetry_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "raw_prompt"
            | "system_prompt"
            | "developer_prompt"
            | "full_prompt"
            | "raw_system_prompt"
            | "prompt_messages"
            | "raw_messages"
            | "raw_transcript"
            | "full_transcript"
            | "hidden_instructions"
            | "system_instructions"
            | "reasoning"
            | "hidden_reasoning"
            | "reasoning_content"
            | "reasoning_trace"
            | "reasoning_tokens_text"
            | "chain_of_thought"
            | "thought"
            | "thoughts"
            | "thinking"
            | "thinking_content"
            | "internal_monologue"
            | "scratchpad"
            | "private_reasoning"
            | "redacted_thinking"
            | "encrypted_thinking"
    )
}

/// Strips embedded hidden-reasoning and raw/system-prompt blocks (including unclosed
/// streaming fragments) and redacts secrets so read-only projections never leak
/// private prompts or hidden reasoning (#37).
pub fn strip_private_prompt_and_reasoning(input: &str) -> String {
    strip_private_prompt_and_reasoning_inner(input, true)
}

/// Variant of [`strip_private_prompt_and_reasoning`] that preserves intentional leading/trailing
/// whitespace and newlines for incremental streaming token deltas (#37).
pub fn strip_private_prompt_and_reasoning_preserving_whitespace(input: &str) -> String {
    strip_private_prompt_and_reasoning_inner(input, false)
}

fn strip_private_prompt_and_reasoning_inner(input: &str, trim_edges: bool) -> String {
    const TAGS: [&str; 8] = [
        "thinking",
        "thought",
        "reasoning",
        "hidden_reasoning",
        "system_prompt",
        "developer_prompt",
        "scratchpad",
        "internal_monologue",
    ];

    let mut text = input.to_string();
    for tag in TAGS {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");
        while let Some(start) = find_ascii_case_insensitive(&text, &open) {
            // Ensure this is an actual opening tag (`<tag>` or `<tag ...>`), not a prefix word.
            let after_name = text[start + open.len()..].chars().next();
            if !matches!(after_name, Some('>') | Some(' ') | Some('\t') | Some('\n')) {
                break;
            }
            let Some(open_end_rel) = text[start..].find('>') else {
                // Unclosed opening tag fragment: drop to end of string.
                text.truncate(start);
                break;
            };
            let content_start = start + open_end_rel + 1;
            if let Some(close_rel) = find_ascii_case_insensitive(&text[content_start..], &close) {
                let end = content_start + close_rel + close.len();
                text.replace_range(start..end, "");
            } else {
                // Unclosed reasoning/prompt block (e.g., partial stream): scrub tail fail-closed.
                text.truncate(start);
                break;
            }
        }
    }

    // Also scrub standalone `System prompt:` / `Hidden reasoning:` / `Chain of thought:` lines.
    let mut kept_lines = Vec::new();
    for line in text.split('\n') {
        let trimmed_lower = line.trim_start().to_ascii_lowercase();
        if trimmed_lower.starts_with("system prompt:")
            || trimmed_lower.starts_with("developer prompt:")
            || trimmed_lower.starts_with("raw prompt:")
            || trimmed_lower.starts_with("hidden reasoning:")
            || trimmed_lower.starts_with("chain of thought:")
            || trimmed_lower.starts_with("internal monologue:")
        {
            continue;
        }
        kept_lines.push(line);
    }
    let cleaned = kept_lines.join("\n");
    if trim_edges {
        redact_secrets(cleaned.trim())
    } else {
        redact_secrets(&cleaned)
    }
}

/// Recursively strips raw-prompt and hidden-reasoning keys (including streaming
/// hidden-reasoning channel payloads) and scrubs private tags and secrets from
/// observed JSON payloads before storing them in read-only projections (#37).
pub fn sanitize_observed_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let is_private_channel = map
                .get("channel")
                .or_else(|| map.get("kind"))
                .and_then(Value::as_str)
                .is_some_and(|ch| {
                    matches!(
                        ch.trim().to_ascii_lowercase().as_str(),
                        "thinking"
                            | "reasoning"
                            | "hidden_reasoning"
                            | "thought"
                            | "scratchpad"
                            | "system_prompt"
                            | "developer_prompt"
                            | "raw_prompt"
                    )
                });
            let mut clean = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_forbidden_private_telemetry_key(k) {
                    continue;
                }
                let key_lower = k.trim().to_ascii_lowercase();
                if is_private_channel
                    && matches!(key_lower.as_str(), "delta" | "text" | "content" | "message")
                {
                    continue;
                }
                let sanitized = if key_lower == "delta"
                    && let Value::String(s) = v
                {
                    Value::String(strip_private_prompt_and_reasoning_preserving_whitespace(s))
                } else {
                    sanitize_observed_value(v)
                };
                clean.insert(k.clone(), sanitized);
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_observed_value).collect()),
        Value::String(s) => Value::String(strip_private_prompt_and_reasoning(s)),
        other => other.clone(),
    }
}

/// The producer boundary identifies where an event originated.
/// `Fixture` is intentionally distinct from live Pincher and authoritative Decapod producers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    Pincher,
    Decapod,
    Fixture,
    Unknown(String),
}

impl SourceType {
    pub fn label(&self) -> &str {
        match self {
            Self::Pincher => "Pincher",
            Self::Decapod => "Decapod",
            Self::Fixture => "fixture",
            Self::Unknown(value) => value.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SourceFreshness {
    Fresh,
    Stale {
        age_seconds: u64,
    },
    Unavailable {
        reason: String,
    },
    #[default]
    Unknown,
}

impl<'de> Deserialize<'de> for SourceFreshness {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::String(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "fresh" => Ok(Self::Fresh),
                "unknown" => Ok(Self::Unknown),
                // Pincher `pincher.host.v1` `HostFreshness` encodes these as unit strings.
                "stale" => Ok(Self::Stale { age_seconds: 0 }),
                "unavailable" => Ok(Self::Unavailable {
                    reason: "source reported unavailable".to_string(),
                }),
                other => Err(serde::de::Error::unknown_variant(
                    other,
                    &["fresh", "stale", "unavailable", "unknown"],
                )),
            },
            Value::Object(map) => {
                if map.contains_key("fresh") {
                    return Ok(Self::Fresh);
                }
                if map.contains_key("unknown") {
                    return Ok(Self::Unknown);
                }
                if let Some(stale) = map.get("stale") {
                    let age_seconds = stale
                        .get("age_seconds")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    return Ok(Self::Stale { age_seconds });
                }
                if let Some(unavail) = map.get("unavailable") {
                    let reason = unavail
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| "source reported unavailable".to_string());
                    return Ok(Self::Unavailable { reason });
                }
                Err(serde::de::Error::custom(
                    "invalid SourceFreshness object; expected fresh, stale, unavailable, or unknown",
                ))
            }
            _ => Err(serde::de::Error::custom(
                "invalid SourceFreshness value; expected string or tagged object",
            )),
        }
    }
}

impl SourceFreshness {
    pub fn label(&self) -> String {
        match self {
            Self::Fresh => "Fresh".to_string(),
            Self::Stale { age_seconds } => format!("Stale ({age_seconds}s)"),
            Self::Unavailable { reason } => format!("Unavailable: {reason}"),
            Self::Unknown => "Unknown freshness".to_string(),
        }
    }
}

/// Transport-neutral event envelope compatible with `pincher.host.v1` and
/// synthesized Decapod read-only observations.
///
/// The string `event_type` is intentional: unknown future events must survive
/// projection instead of being discarded during deserialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceEvent {
    #[serde(default)]
    pub schema_version: Option<String>,
    pub event_id: String,
    #[serde(alias = "kind")]
    pub event_type: String,
    #[serde(alias = "timestamp")]
    pub source_timestamp: String,
    #[serde(alias = "source")]
    pub source_type: SourceType,
    #[serde(default)]
    pub sequence: Option<u64>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub freshness: SourceFreshness,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default, alias = "session_id")]
    pub decapod_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_session_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub todo_id: Option<String>,
    #[serde(default)]
    pub work_unit_id: Option<String>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub accepted_rev: Option<String>,
    #[serde(default, alias = "commit_sha")]
    pub candidate_sha: Option<String>,
    #[serde(default)]
    pub receipt_id: Option<String>,
    #[serde(default)]
    pub workspace_branch: Option<String>,
    #[serde(default)]
    pub selection_context: Option<SelectionContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference_binding: Option<RunModelBinding>,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Debug, Error)]
pub enum EventParseError {
    #[error("invalid source event JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("source event is missing {0}")]
    MissingField(&'static str),
    #[error("source event has invalid {0}")]
    InvalidField(&'static str),
}

impl SourceEvent {
    pub fn new(
        event_id: impl Into<String>,
        event_type: impl Into<String>,
        timestamp: impl Into<String>,
        source_type: SourceType,
        intent_id: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: None,
            event_id: event_id.into(),
            event_type: event_type.into(),
            source_timestamp: timestamp.into(),
            source_type,
            sequence: None,
            correlation_id: None,
            transport: None,
            freshness: SourceFreshness::Fresh,
            intent_id: Some(intent_id.into()),
            run_id: None,
            decapod_session_id: None,
            parent_session_id: None,
            child_session_id: None,
            agent_id: None,
            todo_id: None,
            work_unit_id: None,
            repo_id: None,
            accepted_rev: None,
            candidate_sha: None,
            receipt_id: None,
            workspace_branch: None,
            selection_context: None,
            inference_binding: None,
            payload: Value::Object(serde_json::Map::new()),
        }
    }

    pub fn from_json(input: &str) -> Result<Self, EventParseError> {
        let mut event: Self = serde_json::from_str(input)?;
        if event.event_id.trim().is_empty() {
            return Err(EventParseError::MissingField("event_id"));
        }
        if event.event_type.trim().is_empty() {
            return Err(EventParseError::MissingField("event_type"));
        }
        if event.source_timestamp.trim().is_empty() {
            return Err(EventParseError::MissingField("source_timestamp"));
        }
        if !timestamp_is_plausible(&event.source_timestamp) {
            return Err(EventParseError::InvalidField("source_timestamp"));
        }
        if event.payload.is_null() {
            event.payload = Value::Object(serde_json::Map::new());
        }
        Ok(event)
    }

    pub fn with_schema_version(mut self, version: impl Into<String>) -> Self {
        self.schema_version = Some(version.into());
        self
    }

    pub fn with_sequence(mut self, sequence: u64) -> Self {
        self.sequence = Some(sequence);
        self
    }

    pub fn with_correlation_id(mut self, correlation_id: impl Into<String>) -> Self {
        self.correlation_id = Some(correlation_id.into());
        self
    }

    pub fn with_transport(mut self, transport: impl Into<String>) -> Self {
        self.transport = Some(transport.into());
        self
    }

    pub fn with_payload(mut self, payload: Value) -> Self {
        self.payload = payload;
        self
    }

    pub fn with_run(mut self, run_id: impl Into<String>) -> Self {
        self.run_id = Some(run_id.into());
        self
    }

    pub fn with_session(mut self, session_id: impl Into<String>) -> Self {
        self.decapod_session_id = Some(session_id.into());
        self
    }

    pub fn with_parent_session(mut self, parent_session_id: impl Into<String>) -> Self {
        self.parent_session_id = Some(parent_session_id.into());
        self
    }

    pub fn with_child_session(mut self, child_session_id: impl Into<String>) -> Self {
        self.child_session_id = Some(child_session_id.into());
        self
    }

    pub fn with_agent(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = Some(agent_id.into());
        self
    }

    pub fn with_todo(mut self, todo_id: impl Into<String>) -> Self {
        self.todo_id = Some(todo_id.into());
        self
    }

    pub fn with_work_unit(mut self, work_unit_id: impl Into<String>) -> Self {
        self.work_unit_id = Some(work_unit_id.into());
        self
    }

    pub fn with_repo_id(mut self, repo_id: impl Into<String>) -> Self {
        self.repo_id = Some(repo_id.into());
        self
    }

    pub fn with_accepted_rev(mut self, rev: impl Into<String>) -> Self {
        self.accepted_rev = Some(rev.into());
        self
    }

    pub fn with_candidate_sha(mut self, sha: impl Into<String>) -> Self {
        self.candidate_sha = Some(sha.into());
        self
    }

    pub fn with_receipt_id(mut self, receipt_id: impl Into<String>) -> Self {
        self.receipt_id = Some(receipt_id.into());
        self
    }

    pub fn with_workspace_branch(mut self, branch: impl Into<String>) -> Self {
        self.workspace_branch = Some(branch.into());
        self
    }

    pub fn with_selection_context(mut self, selection: SelectionContext) -> Self {
        self.selection_context = Some(selection);
        self
    }

    pub fn with_freshness(mut self, freshness: SourceFreshness) -> Self {
        self.freshness = freshness;
        self
    }

    pub fn payload_string(&self, key: &str) -> Option<String> {
        self.payload
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    pub fn payload_bool(&self, key: &str) -> Option<bool> {
        self.payload.get(key).and_then(Value::as_bool)
    }

    pub fn payload_strings(&self, key: &str) -> Vec<String> {
        self.payload
            .get(key)
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }
}

pub(crate) fn timestamp_is_plausible(timestamp: &str) -> bool {
    let bytes = timestamp.as_bytes();
    bytes.len() >= 20
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && bytes.get(10) == Some(&b'T')
        && (timestamp.ends_with('Z')
            || timestamp
                .bytes()
                .skip(19)
                .any(|byte| byte == b'+' || byte == b'-'))
}

pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_iso8601() -> String {
    unix_seconds_to_iso8601(now_unix_seconds())
}

/// Converts a Unix timestamp (seconds since 1970-01-01T00:00:00Z) into RFC3339 UTC.
pub fn unix_seconds_to_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Civil-from-days algorithm (Howard Hinnant), UTC proleptic Gregorian.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Normalizes either an RFC3339 timestamp or a Decapod epoch-second timestamp
/// (e.g. `"1796468762Z"` or `"1796468762"`) into RFC3339 UTC.
pub fn normalize_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if timestamp_is_plausible(trimmed) {
        return Some(trimmed.to_string());
    }
    let digits = trimmed.strip_suffix('Z').unwrap_or(trimmed);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        let secs = digits.parse::<u64>().ok()?;
        return Some(unix_seconds_to_iso8601(secs));
    }
    None
}

/// Parses an RFC3339 UTC/offset timestamp into approximate Unix seconds for
/// freshness age calculations.
pub fn parse_iso8601_unix_seconds(timestamp: &str) -> Option<i64> {
    if !timestamp_is_plausible(timestamp) {
        return None;
    }
    let year: i64 = timestamp.get(0..4)?.parse().ok()?;
    let month: u32 = timestamp.get(5..7)?.parse().ok()?;
    let day: u32 = timestamp.get(8..10)?.parse().ok()?;
    let hour: i64 = timestamp.get(11..13)?.parse().ok()?;
    let minute: i64 = timestamp.get(14..16)?.parse().ok()?;
    let second: i64 = timestamp.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    // Days-from-civil algorithm (Howard Hinnant).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;

    let mut total = days * 86_400 + hour * 3_600 + minute * 60 + second;

    // Handle optional ±HH:MM timezone offset.
    if let Some(tail) = timestamp.get(19..)
        && let Some(pos) = tail.find(['+', '-'])
    {
        let sign = if tail.as_bytes()[pos] == b'+' { 1 } else { -1 };
        let offset = &tail[pos + 1..];
        let mut parts = offset.split(':');
        if let (Some(oh), Some(om)) = (parts.next(), parts.next())
            && let (Ok(oh_val), Ok(om_val)) = (oh.parse::<i64>(), om.parse::<i64>())
        {
            total -= sign * (oh_val * 3_600 + om_val * 60);
        }
    }

    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_external_event_is_rejected_without_guessing_success() {
        let error = SourceEvent::from_json(
            r#"{"event_type":"ready","source_timestamp":"2026-07-21T00:00:00Z"}"#,
        )
        .expect_err("missing event id must fail closed");
        assert!(error.to_string().contains("event_id"));
    }

    #[test]
    fn malformed_timestamp_is_rejected() {
        let input = r#"{"event_id":"e1","event_type":"ready","source_timestamp":"later","source_type":"pincher","intent_id":"i1"}"#;
        assert!(matches!(
            SourceEvent::from_json(input),
            Err(EventParseError::InvalidField("source_timestamp"))
        ));
    }

    #[test]
    fn pincher_host_v1_fields_deserialize_and_backwards_compat_holds() {
        let v1 = r#"{
            "schema_version": "pincher.host.v1",
            "event_id": "evt-100",
            "event_type": "run.started",
            "source_timestamp": "2026-12-05T11:00:00Z",
            "source_type": "pincher",
            "sequence": 42,
            "correlation_id": "corr-7",
            "transport": "jsonl",
            "intent_id": "intent-1",
            "run_id": "run-1",
            "payload": {"branch": "agent/main-task"}
        }"#;
        let parsed = SourceEvent::from_json(v1).expect("pincher.host.v1 event");
        assert_eq!(parsed.schema_version.as_deref(), Some("pincher.host.v1"));
        assert_eq!(parsed.sequence, Some(42));
        assert_eq!(parsed.correlation_id.as_deref(), Some("corr-7"));
        assert_eq!(parsed.transport.as_deref(), Some("jsonl"));

        // Legacy minimal envelope without v1 fields still parses cleanly.
        let legacy = r#"{
            "event_id": "evt-legacy",
            "event_type": "work.started",
            "source_timestamp": "2026-07-21T00:00:00Z",
            "source_type": "pincher",
            "intent_id": "intent-legacy"
        }"#;
        let parsed_legacy = SourceEvent::from_json(legacy).expect("legacy event");
        assert_eq!(parsed_legacy.schema_version, None);
        assert_eq!(parsed_legacy.sequence, None);
    }

    #[test]
    fn epoch_and_iso8601_timestamp_roundtrip() {
        let ts = unix_seconds_to_iso8601(1_700_000_000);
        assert_eq!(ts, "2023-11-14T22:13:20Z");
        assert_eq!(parse_iso8601_unix_seconds(&ts), Some(1_700_000_000));
        assert_eq!(
            normalize_timestamp("1700000000Z").as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
    }

    #[test]
    fn pincher_host_v1_unit_freshness_strings_and_top_level_inference_binding_deserialize() {
        let stale_ev = r#"{
            "schema_version": "pincher.host.v1",
            "event_id": "evt_stale_1",
            "sequence": 7,
            "event_type": "run.state.changed",
            "source_timestamp": "2026-12-24T23:53:26.452524Z",
            "source_type": "pincher",
            "freshness": "stale",
            "intent_id": "int_1",
            "run_id": "run_1",
            "inference_binding": {
                "provider": "nvidia",
                "model": "mistralai/mistral-large-4-1t-a52b",
                "egress_scope": "hosted",
                "config_revision": "cfg_c8bf400e5c887aa1"
            },
            "payload": {"from": "active", "to": "stale"}
        }"#;
        let parsed_stale = SourceEvent::from_json(stale_ev).expect("pincher stale freshness");
        assert_eq!(
            parsed_stale.freshness,
            SourceFreshness::Stale { age_seconds: 0 }
        );
        let binding = parsed_stale
            .inference_binding
            .expect("top-level inference_binding");
        assert_eq!(binding.provider.as_deref(), Some("nvidia"));
        assert_eq!(
            binding.model.as_deref(),
            Some("mistralai/mistral-large-4-1t-a52b")
        );
        assert_eq!(binding.egress_scope.as_deref(), Some("hosted"));
        assert_eq!(
            binding.config_revision.as_deref(),
            Some("cfg_c8bf400e5c887aa1")
        );

        let unavail_ev = r#"{
            "schema_version": "pincher.host.v1",
            "event_id": "evt_unavail_1",
            "sequence": 8,
            "event_type": "source.unavailable",
            "source_timestamp": "2026-12-24T23:53:27Z",
            "source_type": "pincher",
            "freshness": "unavailable",
            "intent_id": "int_1",
            "run_id": "run_1",
            "payload": {"reason": "kernel unreachable"}
        }"#;
        let parsed_unavail =
            SourceEvent::from_json(unavail_ev).expect("pincher unavailable freshness");
        assert!(matches!(
            parsed_unavail.freshness,
            SourceFreshness::Unavailable { .. }
        ));

        // Existing Amnion tagged struct forms continue to round-trip identically.
        let tagged: SourceFreshness =
            serde_json::from_str(r#"{"stale":{"age_seconds":42}}"#).expect("tagged stale");
        assert_eq!(tagged, SourceFreshness::Stale { age_seconds: 42 });
        let tagged_unavail: SourceFreshness =
            serde_json::from_str(r#"{"unavailable":{"reason":"offline"}}"#)
                .expect("tagged unavailable");
        assert_eq!(
            tagged_unavail,
            SourceFreshness::Unavailable {
                reason: "offline".to_string()
            }
        );
    }
}
