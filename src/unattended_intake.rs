//! Scheduled/polled signal intake, separately authorized evidence-backed writeback,
//! durable asynchronous human decisions, and opt-in pinned-cursor return-to-work
//! evidence digests (`DecapodLabs/amnion#49`).
//!
//! Composes existing `crate::ticket_intake`, `crate::events`, `crate::projection`,
//! `crate::attention_routing`, and `crate::decapod_todo` without introducing a second
//! dispatcher, shadow ticket database, or parallel approval authority.
//!
//! Core security and governance invariants:
//! - **Untrusted signal boundary:** Changed issues, comments, and labels are untrusted
//!   input and NEVER constitute blanket authorization (`grants_authority = false`).
//! - **Cross-transport idempotency:** Stable `LogicalOperationId` derived from
//!   `(intended_repo, subject_uri, rule_version, logical_revision_or_schedule_slot)`
//!   prevents duplicate work across bounded poll, webhook, schedule occurrence, and
//!   restart while preserving meaningful revised intents and typed mismatches.
//! - **Separately authorized writeback:** Outbound status writeback requires a distinct,
//!   revocable, expirable `WritebackAuthorizationGrant` scoped to
//!   `(repo, source_id, allowed_milestones)` — strictly separate from read-only intake
//!   opt-in — and mirrors only evidence-backed milestones bound to exact
//!   `(task_id, commit_sha, receipt_id)` with stale-HEAD, fake-completion, secret, and
//!   per-poll spam rejection.
//! - **Durable asynchronous human decisions:** Machine-recoverable blockages never create
//!   routine human gates. Genuine Decapod-returned human decisions survive absent UI or
//!   session, emit optional minimum-info notifications only to explicitly configured
//!   channels, and gate fresh-agent resume strictly on canonical Decapod readback,
//!   rejecting duplicate/replayed, expired, denied, foreign (repo/task/actor/rev),
//!   revoked-grant, out-of-order/superseded, and offline/unverified responses fail-closed.
//! - **Opt-in return-to-work digest (`bounded-unattended-work-20261224`):** Derived
//!   strictly from current canonical receipts with all 6 required sections, wake-signal
//!   only (`is_wake_signal_only = true`, `grants_authority = false`,
//!   `claims_completion = false`), deduped per `(cursor, digest)` while re-emitting on
//!   materially changed decisions, with zero raw transcripts, credentials, sensitive
//!   source excerpts, per-worker chatter, or unsolicited channel activation.

use crate::attention_routing::contains_instruction_injection;
use crate::decapod_todo::{
    DecapodTodoError, DecapodTodoLiveList, active_lease_generation, list_decapod_todos_live,
};
use crate::events::{
    ObservationCoverageStatus, ObservationPublicationDisposition, ProviderErrorDisposition,
    SourceFreshness, contains_sensitive_material, is_forbidden_private_telemetry_key, now_iso8601,
    parse_iso8601_unix_seconds, redact_secrets, strip_private_prompt_and_reasoning,
    timestamp_is_plausible,
};
use crate::fleet::{
    ColdHandoffContinuityEnvelope, HandoffEnvelopeV2, MemoriaContextVerificationPolicy,
    verify_handoff_memoria_refs,
};
use crate::pincher_adapter::sha256_hex;
use crate::projection::{
    AuthoritativeProofState, AuthorityState, IntentProjection, IntentStatus, OperationalState,
};
use crate::ticket_intake::{
    CandidateMappingDisposition, CandidateMappingPreview, CandidateMappingPreviewer,
    CanonicalIntentEnvelope, ExternalEventKind, ExternalSignalEvent, IntentSyncPolicy,
    MappingRuleRegistry, MirrorOptions, StatusMirrorReceipt, TicketAdapterConfig,
    TicketIntakeAdapter, TicketIntakeQuery, TicketProviderKind, VerifiedStatusTransition,
    evaluate_mirror_truth,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

pub const UNATTENDED_INTAKE_SCHEMA_V1: &str = "decapod.unattended.intake.v1";
pub const VERSIONED_SOURCE_CONFIG_SCHEMA_V1: &str = "decapod.source.config.v1";
pub const DURABLE_HUMAN_DECISION_SCHEMA_V1: &str = "decapod.human.decision.v1";
pub const RETURN_TO_WORK_DIGEST_SCHEMA_V1: &str = "decapod.return_digest.v1";
pub const LIVE_DECISION_ACTION_SCHEMA_V1: &str = "amnion.decision_action.v1";

const MAX_POLL_ITEMS_BOUND: usize = 100;
const MIN_POLL_CADENCE_SECONDS: u64 = 10;
const MAX_DIGEST_TEXT_CHARS: usize = 240;

const BLANKET_AUTH_PHRASES: [&str; 12] = [
    "grants_authority",
    "auto_authorize",
    "auto-authorize",
    "bypass validation",
    "bypass_validation",
    "skip decapod validate",
    "pre-approved",
    "approved_by_text",
    "approved_by_comment",
    "approved_by_label",
    "force_merge",
    "override policy",
];

const SENSITIVE_PATH_MARKERS: [&str; 10] = [
    ".env",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
    "credentials",
    "secrets/",
    "secret.",
    ".npmrc",
    ".netrc",
];

const FORBIDDEN_DIGEST_TEXT_MARKERS: [&str; 8] = [
    "raw_transcript",
    "full_transcript",
    "chat_history",
    "conversation_dump",
    "raw_messages",
    "system_prompt:",
    "hidden_reasoning",
    "internal_monologue",
];

/// Errors returned by configuration validation, snapshot persistence, or strict
/// governance gate violations in unattended intake & decision flows.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UnattendedIntakeError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("unknown source_id '{0}'")]
    UnknownSource(String),
    #[error("sensitive material rejected in field '{0}'")]
    SensitiveMaterialRejected(String),
    #[error("authority escalation rejected: {0}")]
    AuthorityEscalationRejected(String),
    #[error("machine-recoverable blockage cannot create a routine human decision gate: {0}")]
    RoutineHumanGateForbidden(String),
    #[error("invalid decision revision: {0}")]
    InvalidDecisionRevision(String),
    #[error("adapter poll failed: {0}")]
    AdapterPollFailed(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("io error: {0}")]
    Io(String),
}

// ============================================================================
// 1. Versioned Source Configuration & Scheduled/Polled Signal Intake
// ============================================================================

/// Evidence-backed milestone classes eligible for separately authorized writeback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WritebackMilestone {
    ClaimedByAgent,
    BlockedHumanEscalation,
    PrValidated,
    Merged,
}

impl WritebackMilestone {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaimedByAgent => "claimed_by_agent",
            Self::BlockedHumanEscalation => "blocked_human_escalation",
            Self::PrValidated => "pr_validated",
            Self::Merged => "merged",
        }
    }

    pub fn from_transition(transition: &VerifiedStatusTransition) -> Self {
        match transition {
            VerifiedStatusTransition::ClaimedByAgent { .. } => Self::ClaimedByAgent,
            VerifiedStatusTransition::BlockedHumanEscalation { .. } => Self::BlockedHumanEscalation,
            VerifiedStatusTransition::PrValidated { .. } => Self::PrValidated,
            VerifiedStatusTransition::Merged { .. } => Self::Merged,
        }
    }

    /// Monotonic milestone progression rank preventing stale regression mirrors.
    pub fn progression_rank(self) -> u8 {
        match self {
            Self::ClaimedByAgent => 1,
            Self::BlockedHumanEscalation => 2,
            Self::PrValidated => 3,
            Self::Merged => 4,
        }
    }
}

/// Separate, revocable, expirable authorization grant scoped strictly to
/// `(repo, source_id, allowed_milestones)`. Read-only intake opt-in NEVER implies
/// writeback authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackAuthorizationGrant {
    pub grant_id: String,
    pub repo: String,
    pub source_id: String,
    pub allowed_milestones: BTreeSet<WritebackMilestone>,
    pub granted_by: String,
    pub granted_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
}

impl WritebackAuthorizationGrant {
    pub fn new(
        grant_id: impl Into<String>,
        repo: impl Into<String>,
        source_id: impl Into<String>,
        allowed_milestones: impl IntoIterator<Item = WritebackMilestone>,
        granted_by: impl Into<String>,
        granted_at: impl Into<String>,
        expires_at: impl Into<String>,
    ) -> Self {
        Self {
            grant_id: sanitize_line(&grant_id.into()),
            repo: sanitize_line(&repo.into()),
            source_id: sanitize_line(&source_id.into()),
            allowed_milestones: allowed_milestones.into_iter().collect(),
            granted_by: sanitize_line(&granted_by.into()),
            granted_at: granted_at.into().trim().to_string(),
            expires_at: expires_at.into().trim().to_string(),
            revoked: false,
            revoked_at: None,
            revocation_reason: None,
        }
    }

    pub fn revoke(&mut self, revoked_at: impl Into<String>, reason: impl Into<String>) {
        self.revoked = true;
        self.revoked_at = Some(revoked_at.into().trim().to_string());
        self.revocation_reason = Some(sanitize_line(&redact_secrets(&reason.into())));
    }

    pub fn allows_milestone(&self, milestone: WritebackMilestone) -> bool {
        self.allowed_milestones.contains(&milestone)
    }

    pub fn check_active(&self, now: &str) -> Result<(), WritebackRejectionReason> {
        if self.revoked {
            return Err(WritebackRejectionReason::GrantRevoked {
                grant_id: self.grant_id.clone(),
                reason: self.revocation_reason.clone(),
            });
        }
        let Some(now_secs) = parse_iso8601_unix_seconds(now) else {
            return Err(WritebackRejectionReason::InvalidTimestamp {
                value: now.to_string(),
            });
        };
        let Some(exp_secs) = parse_iso8601_unix_seconds(&self.expires_at) else {
            return Err(WritebackRejectionReason::InvalidTimestamp {
                value: self.expires_at.clone(),
            });
        };
        if now_secs > exp_secs {
            return Err(WritebackRejectionReason::GrantExpired {
                grant_id: self.grant_id.clone(),
                expires_at: self.expires_at.clone(),
                now: now.to_string(),
            });
        }
        Ok(())
    }
}

/// Opt-in notification channel configuration. Disabled by default; unconfigured or
/// disabled channels are NEVER activated unsolicited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationChannelConfig {
    pub channel_id: String,
    pub adapter: String,
    #[serde(default)]
    pub enabled: bool,
    pub target_ref: String,
    #[serde(default = "default_true")]
    pub minimum_info_only: bool,
}

fn default_true() -> bool {
    true
}

impl NotificationChannelConfig {
    pub fn opt_in(
        channel_id: impl Into<String>,
        adapter: impl Into<String>,
        target_ref: impl Into<String>,
    ) -> Self {
        Self {
            channel_id: sanitize_line(&channel_id.into()),
            adapter: sanitize_line(&adapter.into()),
            enabled: true,
            target_ref: sanitize_line(&target_ref.into()),
            minimum_info_only: true,
        }
    }

    pub fn validate(&self) -> Result<(), UnattendedIntakeError> {
        if self.channel_id.trim().is_empty() || self.adapter.trim().is_empty() {
            return Err(UnattendedIntakeError::InvalidConfig(
                "notification channel requires non-empty channel_id and adapter".to_string(),
            ));
        }
        if contains_sensitive_material(&self.target_ref)
            || contains_sensitive_material(&self.channel_id)
        {
            return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                "notification_channel.target_ref".to_string(),
            ));
        }
        if !self.minimum_info_only {
            return Err(UnattendedIntakeError::InvalidConfig(
                "notification channels must enforce minimum_info_only = true".to_string(),
            ));
        }
        Ok(())
    }
}

/// Bounded poll/schedule cadence, item limit, and persisted cursor watermark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollCadenceConfig {
    pub cadence_seconds: u64,
    pub max_items_per_poll: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_cron: Option<String>,
}

impl Default for PollCadenceConfig {
    fn default() -> Self {
        Self {
            cadence_seconds: 300,
            max_items_per_poll: 25,
            cursor: None,
            schedule_cron: None,
        }
    }
}

/// Versioned source configuration binding read-only intake opt-in, bounded poll/schedule
/// cadence, host-only adapter config, separate revocable writeback authorization grant,
/// and opt-in notification channels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionedSourceConfig {
    pub schema_version: String,
    pub source_id: String,
    pub provider: TicketProviderKind,
    pub config_version: String,
    pub rule_version: String,
    pub intended_repo: String,
    /// Explicit opt-in for read-only signal intake (strictly separate from writeback).
    #[serde(default)]
    pub intake_opt_in: bool,
    #[serde(default)]
    pub cadence: PollCadenceConfig,
    #[serde(default)]
    pub adapter_config: TicketAdapterConfig,
    /// Separately authorized, revocable, expirable outbound writeback grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writeback_grant: Option<WritebackAuthorizationGrant>,
    /// Opt-in notification channels (empty/disabled by default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notification_channels: Vec<NotificationChannelConfig>,
}

impl VersionedSourceConfig {
    pub fn read_only_intake(
        source_id: impl Into<String>,
        provider: TicketProviderKind,
        config_version: impl Into<String>,
        rule_version: impl Into<String>,
        intended_repo: impl Into<String>,
    ) -> Self {
        let repo = sanitize_line(&intended_repo.into());
        Self {
            schema_version: VERSIONED_SOURCE_CONFIG_SCHEMA_V1.to_string(),
            source_id: sanitize_line(&source_id.into()),
            provider,
            config_version: sanitize_line(&config_version.into()),
            rule_version: sanitize_line(&rule_version.into()),
            intended_repo: repo.clone(),
            intake_opt_in: true,
            cadence: PollCadenceConfig::default(),
            adapter_config: TicketAdapterConfig::default()
                .with_project_or_repo(repo)
                .with_sync_policy(IntentSyncPolicy::IntakeOnly),
            writeback_grant: None,
            notification_channels: Vec::new(),
        }
    }

    pub fn with_cadence(mut self, cadence: PollCadenceConfig) -> Self {
        self.cadence = cadence;
        self
    }

    pub fn with_adapter_config(mut self, adapter_config: TicketAdapterConfig) -> Self {
        self.adapter_config = adapter_config;
        self
    }

    pub fn with_writeback_grant(mut self, grant: WritebackAuthorizationGrant) -> Self {
        self.writeback_grant = Some(grant);
        self
    }

    pub fn with_notification_channel(mut self, channel: NotificationChannelConfig) -> Self {
        self.notification_channels.push(channel);
        self
    }

    pub fn validate(&self) -> Result<(), UnattendedIntakeError> {
        if self.schema_version.trim() != VERSIONED_SOURCE_CONFIG_SCHEMA_V1 {
            return Err(UnattendedIntakeError::InvalidConfig(format!(
                "unsupported source config schema '{}'",
                self.schema_version
            )));
        }
        if self.source_id.trim().is_empty()
            || self.config_version.trim().is_empty()
            || self.rule_version.trim().is_empty()
            || self.intended_repo.trim().is_empty()
        {
            return Err(UnattendedIntakeError::InvalidConfig(
                "source_id, config_version, rule_version, and intended_repo must be non-empty"
                    .to_string(),
            ));
        }
        if self.cadence.cadence_seconds < MIN_POLL_CADENCE_SECONDS {
            return Err(UnattendedIntakeError::InvalidConfig(format!(
                "cadence_seconds ({}) must be >= {MIN_POLL_CADENCE_SECONDS}",
                self.cadence.cadence_seconds
            )));
        }
        if self.cadence.max_items_per_poll == 0
            || self.cadence.max_items_per_poll > MAX_POLL_ITEMS_BOUND
        {
            return Err(UnattendedIntakeError::InvalidConfig(format!(
                "max_items_per_poll ({}) must be within 1..={MAX_POLL_ITEMS_BOUND}",
                self.cadence.max_items_per_poll
            )));
        }
        self.adapter_config
            .validate_no_persisted_secrets()
            .map_err(|err| UnattendedIntakeError::InvalidConfig(err.to_string()))?;
        if contains_sensitive_material(&self.source_id)
            || contains_sensitive_material(&self.intended_repo)
            || self
                .cadence
                .cursor
                .as_deref()
                .is_some_and(contains_sensitive_material)
        {
            return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                "versioned_source_config".to_string(),
            ));
        }
        for channel in &self.notification_channels {
            channel.validate()?;
        }
        Ok(())
    }
}

/// Transport/origin trigger kind for an incoming signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalTriggerKind {
    BoundedPoll,
    ScheduleOccurrence,
    Webhook,
    IssueCommentEdit,
    LabelMutation,
}

impl SignalTriggerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BoundedPoll => "bounded_poll",
            Self::ScheduleOccurrence => "schedule_occurrence",
            Self::Webhook => "webhook",
            Self::IssueCommentEdit => "issue_comment_edit",
            Self::LabelMutation => "label_mutation",
        }
    }

    pub fn is_untrusted_mutation_trigger(self) -> bool {
        matches!(self, Self::IssueCommentEdit | Self::LabelMutation)
    }
}

/// Authenticated issuer that delivered the polled/scheduled signal envelope.
/// Strictly distinct from the untrusted external issue/comment/label author.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedIssuer {
    pub principal_id: String,
    pub auth_mechanism: String,
    pub verified: bool,
}

impl AuthenticatedIssuer {
    pub fn verified(principal_id: impl Into<String>, auth_mechanism: impl Into<String>) -> Self {
        Self {
            principal_id: sanitize_line(&principal_id.into()),
            auth_mechanism: sanitize_line(&auth_mechanism.into()),
            verified: true,
        }
    }
}

/// Stable cross-transport logical operation identity derived strictly from
/// `(intended_repo, subject_uri, rule_version, logical_revision_or_schedule_slot)`.
///
/// Omits transport kind (`BoundedPoll` vs `Webhook` vs `ScheduleOccurrence`),
/// webhook delivery IDs, and poll cursors so identical logical work deduplicates
/// across polling, webhooks, schedule occurrences, and restarts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LogicalOperationId {
    pub id: String,
    pub intended_repo: String,
    pub subject_uri: String,
    pub rule_version: String,
    pub logical_key: String,
}

impl LogicalOperationId {
    pub fn derive(
        intended_repo: &str,
        subject_uri: &str,
        rule_version: &str,
        logical_revision_or_schedule_slot: &str,
    ) -> Self {
        let norm_repo = normalize_repo_slug(intended_repo);
        let norm_uri = subject_uri.trim().to_string();
        let norm_rule = rule_version.trim().to_string();
        let norm_key = logical_revision_or_schedule_slot.trim().to_string();
        let digest = sha256_hex(
            format!("decapod.logical_op.v1|repo={norm_repo}|uri={norm_uri}|rule={norm_rule}|key={norm_key}")
                .as_bytes(),
        );
        Self {
            id: format!("lop_{}", &digest[..24]),
            intended_repo: norm_repo,
            subject_uri: norm_uri,
            rule_version: norm_rule,
            logical_key: norm_key,
        }
    }
}

/// Envelope carrying a polled, webhook, or scheduled signal alongside cursor,
/// source ID, revision/digest, intended repo, rule/config versions, observation time,
/// and authenticated issuer strictly separate from the untrusted actor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolledSignalEnvelope {
    pub source_id: String,
    pub provider: TicketProviderKind,
    pub trigger_kind: SignalTriggerKind,
    pub cursor: String,
    pub external_uri: String,
    pub revision_or_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_slot: Option<String>,
    pub intended_repo: String,
    pub rule_version: String,
    pub config_version: String,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_issuer: Option<AuthenticatedIssuer>,
    pub untrusted_actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_payload: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_envelope: Option<CanonicalIntentEnvelope>,
    /// Set if the external payload or event explicitly attempted blanket authorization.
    #[serde(default)]
    pub contains_blanket_auth_claim: bool,
    /// Signals NEVER grant Decapod authorization.
    #[serde(default)]
    pub grants_authority: bool,
}

impl PolledSignalEnvelope {
    pub fn effective_logical_key(&self) -> &str {
        let rev = self.revision_or_digest.trim();
        if !rev.is_empty() {
            rev
        } else {
            self.schedule_slot.as_deref().map(str::trim).unwrap_or("")
        }
    }

    pub fn logical_operation_id(&self) -> LogicalOperationId {
        let subject = if !self.external_uri.trim().is_empty() {
            self.external_uri.trim()
        } else {
            self.source_id.trim()
        };
        LogicalOperationId::derive(
            &self.intended_repo,
            subject,
            &self.rule_version,
            self.effective_logical_key(),
        )
    }
}

/// Concrete occurrence emitted by a bounded schedule trigger, convertible into
/// a canonical `PolledSignalEnvelope` without inventing a separate dispatcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledSignalOccurrence {
    pub schedule_id: String,
    pub source_id: String,
    pub provider: TicketProviderKind,
    pub schedule_slot: String,
    pub cursor: String,
    pub intended_repo: String,
    pub rule_version: String,
    pub config_version: String,
    pub external_uri: String,
    pub revision_or_digest: String,
    pub title: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_scope: Option<String>,
    pub observed_at: String,
    pub authenticated_issuer: AuthenticatedIssuer,
    pub untrusted_actor: String,
    #[serde(default)]
    pub grants_authority: bool,
}

impl ScheduledSignalOccurrence {
    /// Converts this schedule occurrence into a canonical `PolledSignalEnvelope`
    /// carrying a normalized `decapod.intent.intake.v1` envelope (`grants_authority = false`).
    pub fn into_polled_envelope(self) -> Result<PolledSignalEnvelope, UnattendedIntakeError> {
        if self.grants_authority {
            return Err(UnattendedIntakeError::AuthorityEscalationRejected(
                "scheduled signal occurrence cannot set grants_authority = true".to_string(),
            ));
        }
        let mut ext = ExternalSignalEvent::new(
            self.provider.as_str(),
            format!("sched:{}:{}", self.schedule_id, self.schedule_slot),
            ExternalEventKind::Issue,
            &self.intended_repo,
            &self.rule_version,
            &self.external_uri,
            &self.title,
            &self.body,
            &self.observed_at,
        )
        .with_actor(&self.untrusted_actor);
        if let Some(ref rev) = self.source_revision {
            ext = ext.with_source_revision(rev);
        }
        if let Some(ref scope) = self.requested_scope {
            ext = ext.with_requested_scope(scope);
        }
        let normalized = ext
            .to_intent_envelope()
            .map_err(|err| UnattendedIntakeError::AdapterPollFailed(err.to_string()))?;

        Ok(PolledSignalEnvelope {
            source_id: self.source_id,
            provider: self.provider,
            trigger_kind: SignalTriggerKind::ScheduleOccurrence,
            cursor: self.cursor,
            external_uri: self.external_uri,
            revision_or_digest: self.revision_or_digest,
            schedule_slot: Some(self.schedule_slot),
            intended_repo: self.intended_repo,
            rule_version: self.rule_version,
            config_version: self.config_version,
            observed_at: self.observed_at,
            authenticated_issuer: Some(self.authenticated_issuer),
            untrusted_actor: self.untrusted_actor,
            source_revision: self.source_revision,
            requested_scope: self.requested_scope,
            raw_payload: None,
            normalized_envelope: Some(normalized),
            contains_blanket_auth_claim: false,
            grants_authority: false,
        })
    }
}

/// Typed fail-closed mismatches reported during signal intake or synthetic preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mismatch", rename_all = "snake_case")]
pub enum SignalMismatchKind {
    UnknownSource {
        source_id: String,
    },
    IntakeNotOptedIn {
        source_id: String,
    },
    SourceIdMismatch {
        expected_source_id: String,
        signal_source_id: String,
    },
    RepoMismatch {
        expected_repo: String,
        signal_repo: String,
    },
    ConfigVersionMismatch {
        expected_version: String,
        signal_version: String,
    },
    RuleVersionMismatch {
        expected_version: String,
        signal_version: String,
    },
    UnauthenticatedIssuer {
        reason: String,
    },
    UntrustedBlanketAuthorizationRejected {
        trigger: SignalTriggerKind,
        actor: String,
        detail: String,
    },
    AuthorityEscalationRejected,
    SensitiveMaterialDetected {
        field: String,
    },
    MalformedTimestamp {
        value: String,
    },
    EmptyRequiredField {
        field: String,
    },
    AdapterNormalizationFailed {
        detail: String,
    },
    PreviewRejected {
        disposition: Box<CandidateMappingDisposition>,
    },
    PayloadConflictForLogicalRevision {
        logical_op_id: String,
        previous_intent_sha256: String,
        current_intent_sha256: String,
    },
}

/// Explicit outcome disposition from `SignalIntakeCoordinator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignalIntakeDisposition {
    AdmittedNewIntent {
        logical_op_id: LogicalOperationId,
        intent_sha256: String,
    },
    DeduplicatedCrossTransport {
        logical_op_id: LogicalOperationId,
        prior_trigger: SignalTriggerKind,
        delivery_count: usize,
    },
    MeaningfullyRevisedIntent {
        logical_op_id: LogicalOperationId,
        prior_logical_op_id: String,
        prior_revision: String,
        new_revision: String,
        revision_number: u32,
    },
    SyntheticPreviewOnly {
        logical_op_id: LogicalOperationId,
    },
    Rejected {
        mismatch: Box<SignalMismatchKind>,
    },
}

/// Full structured intake/preview receipt returned by `SignalIntakeCoordinator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalIntakeOutcome {
    pub schema_version: String,
    pub source_id: String,
    pub trigger_kind: SignalTriggerKind,
    pub cursor: String,
    pub intended_repo: String,
    pub rule_version: String,
    pub config_version: String,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_issuer: Option<AuthenticatedIssuer>,
    pub untrusted_actor: String,
    pub disposition: SignalIntakeDisposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<CandidateMappingPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_envelope: Option<CanonicalIntentEnvelope>,
    pub created_work: bool,
    pub modified_external_system: bool,
    pub grants_authority: bool,
    #[serde(default)]
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedLogicalOperation {
    pub logical_op_id: LogicalOperationId,
    pub first_trigger: SignalTriggerKind,
    pub last_trigger: SignalTriggerKind,
    pub external_uri: String,
    pub intent_sha256: String,
    pub delivery_count: usize,
    pub first_observed_at: String,
    pub last_observed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatestIntentRevision {
    pub logical_op_id: String,
    pub revision_or_digest: String,
    pub intent_sha256: String,
    pub revision_number: u32,
    pub observed_at: String,
}

/// Candidate envelope returned by a compiled `AdditionalTrackerAdapter` plugin (#49).
///
/// The plugin lives strictly outside the dispatcher and returns ONLY source identity,
/// revision, stable operation key, original link, and untrusted ticket text. Amnion owns
/// validation, deduplication, decisions, and continuation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerCandidateEnvelope {
    pub source_identity: String,
    pub external_uri: String,
    pub original_link: String,
    pub revision: String,
    pub stable_operation_key: String,
    pub title: String,
    pub prompt_body: String,
    pub actor: String,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_scope: Option<String>,
}

/// Plugin interface for compiled additional tracker adapters (#49).
///
/// Adapters return candidate envelopes only and remain strictly outside the dispatcher;
/// they NEVER own validation, deduplication, governance decisions, or continuation.
pub trait AdditionalTrackerAdapter: Send + Sync {
    fn adapter_id(&self) -> &str;
    fn provider_kind(&self) -> TicketProviderKind;
    fn fetch_poll_candidates(
        &self,
        cursor: &str,
        max_items: usize,
    ) -> Result<Vec<TrackerCandidateEnvelope>, UnattendedIntakeError>;
    fn normalize_webhook_candidate(
        &self,
        raw: &Value,
    ) -> Result<TrackerCandidateEnvelope, UnattendedIntakeError>;
}

/// Coordinator tracking versioned source configs, cross-transport logical operation
/// identity, meaningful revised intent lineage, and persisted cursors across restarts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignalIntakeCoordinator {
    pub schema_version: String,
    pub sources: BTreeMap<String, VersionedSourceConfig>,
    pub registry: MappingRuleRegistry,
    pub seen_operations: BTreeMap<String, RecordedLogicalOperation>,
    pub latest_by_uri: BTreeMap<String, LatestIntentRevision>,
    pub last_cursor_by_source: BTreeMap<String, String>,
}

impl SignalIntakeCoordinator {
    pub fn new(registry: MappingRuleRegistry) -> Self {
        Self {
            schema_version: UNATTENDED_INTAKE_SCHEMA_V1.to_string(),
            sources: BTreeMap::new(),
            registry,
            seen_operations: BTreeMap::new(),
            latest_by_uri: BTreeMap::new(),
            last_cursor_by_source: BTreeMap::new(),
        }
    }

    pub fn default_v1() -> Self {
        Self::new(MappingRuleRegistry::default_v1())
    }

    pub fn to_json_snapshot(&self) -> Result<String, UnattendedIntakeError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    pub fn from_json_snapshot(raw: &str) -> Result<Self, UnattendedIntakeError> {
        serde_json::from_str(raw)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    pub fn register_source(
        &mut self,
        config: VersionedSourceConfig,
    ) -> Result<(), UnattendedIntakeError> {
        config.validate()?;
        if let Some(ref cur) = config.cadence.cursor
            && !cur.trim().is_empty()
        {
            self.last_cursor_by_source
                .insert(config.source_id.clone(), cur.clone());
        }
        self.sources.insert(config.source_id.clone(), config);
        Ok(())
    }

    pub fn source_config(&self, source_id: &str) -> Option<&VersionedSourceConfig> {
        self.sources.get(source_id)
    }

    /// Enables or disables a registered source/adapter (`intake_opt_in`).
    /// Disabling a source causes all subsequent poll/webhook/scheduled signals for that
    /// source to fail closed with `SignalMismatchKind::IntakeNotOptedIn` — zero new work,
    /// zero new authority, and zero additional outstanding decisions (#49).
    pub fn set_source_enabled(
        &mut self,
        source_id: &str,
        enabled: bool,
    ) -> Result<(), UnattendedIntakeError> {
        let cfg = self
            .sources
            .get_mut(source_id)
            .ok_or_else(|| UnattendedIntakeError::UnknownSource(source_id.to_string()))?;
        cfg.intake_opt_in = enabled;
        Ok(())
    }

    /// Converts and ingests a `TrackerCandidateEnvelope` emitted by an
    /// `AdditionalTrackerAdapter` plugin through Amnion's canonical validation,
    /// cross-transport deduplication, and revision tracking pipeline (#49).
    pub fn ingest_tracker_candidate(
        &mut self,
        source_id: &str,
        trigger_kind: SignalTriggerKind,
        cursor: &str,
        issuer: AuthenticatedIssuer,
        candidate: &TrackerCandidateEnvelope,
    ) -> SignalIntakeOutcome {
        let Some(cfg) = self.sources.get(source_id).cloned() else {
            return self.ingest_signal(
                source_id,
                &PolledSignalEnvelope {
                    source_id: source_id.to_string(),
                    provider: TicketProviderKind::Manual,
                    trigger_kind,
                    cursor: cursor.trim().to_string(),
                    external_uri: candidate.external_uri.clone(),
                    revision_or_digest: candidate.stable_operation_key.clone(),
                    schedule_slot: None,
                    intended_repo: String::new(),
                    rule_version: String::new(),
                    config_version: String::new(),
                    observed_at: candidate.observed_at.clone(),
                    authenticated_issuer: Some(issuer),
                    untrusted_actor: candidate.actor.clone(),
                    source_revision: candidate.source_revision.clone(),
                    requested_scope: candidate.requested_scope.clone(),
                    raw_payload: None,
                    normalized_envelope: None,
                    contains_blanket_auth_claim: false,
                    grants_authority: false,
                },
            );
        };

        let revision_key = if !candidate.stable_operation_key.trim().is_empty() {
            candidate.stable_operation_key.trim().to_string()
        } else {
            candidate.revision.trim().to_string()
        };

        let clean_title = sanitize_line(&candidate.title);
        let clean_body = candidate.prompt_body.trim().to_string();
        let intent_prompt_sha256 = sha256_hex(format!("{clean_title}\n{clean_body}").as_bytes());
        let canonical = CanonicalIntentEnvelope {
            schema_version: crate::ticket_intake::INTENT_INTAKE_SCHEMA_V1.to_string(),
            provider: cfg.provider,
            origin_kind: "additional_tracker_plugin".to_string(),
            external_intent_uri: candidate.external_uri.trim().to_string(),
            external_key: sanitize_line(&candidate.source_identity),
            external_url: (!candidate.original_link.trim().is_empty())
                .then(|| candidate.original_link.trim().to_string()),
            dedupe_key: revision_key.clone(),
            title: clean_title,
            prompt_body: clean_body,
            intent_prompt_sha256,
            submitted_by_principal: sanitize_line(&candidate.actor),
            priority: "medium".to_string(),
            labels: Vec::new(),
            acceptance_criteria: Vec::new(),
            commit_hint: candidate
                .source_revision
                .as_deref()
                .map(sanitize_line)
                .filter(|s| !s.is_empty()),
            branch_hint: None,
            sync_policy: IntentSyncPolicy::IntakeOnly,
            prompt_safety_verdict: None,
            grants_authority: false,
        };

        let envelope = PolledSignalEnvelope {
            source_id: cfg.source_id.clone(),
            provider: cfg.provider,
            trigger_kind,
            cursor: cursor.trim().to_string(),
            external_uri: candidate.external_uri.clone(),
            revision_or_digest: revision_key,
            schedule_slot: None,
            intended_repo: cfg.intended_repo.clone(),
            rule_version: cfg.rule_version.clone(),
            config_version: cfg.config_version.clone(),
            observed_at: candidate.observed_at.clone(),
            authenticated_issuer: Some(issuer),
            untrusted_actor: candidate.actor.clone(),
            source_revision: candidate.source_revision.clone(),
            requested_scope: candidate.requested_scope.clone(),
            raw_payload: None,
            normalized_envelope: Some(canonical),
            contains_blanket_auth_claim: false,
            grants_authority: false,
        };
        self.ingest_signal(source_id, &envelope)
    }

    /// Runs a bounded poll against a compiled `AdditionalTrackerAdapter` plugin,
    /// clamping `max_items` to `cfg.cadence.max_items_per_poll` and failing closed
    /// without invoking the adapter when the source is disabled (#49).
    pub fn poll_from_additional_adapter(
        &mut self,
        source_id: &str,
        adapter: &dyn AdditionalTrackerAdapter,
        cursor: &str,
        max_items: usize,
        issuer: AuthenticatedIssuer,
    ) -> Result<Vec<SignalIntakeOutcome>, UnattendedIntakeError> {
        let cfg = self
            .sources
            .get(source_id)
            .cloned()
            .ok_or_else(|| UnattendedIntakeError::UnknownSource(source_id.to_string()))?;
        if !cfg.intake_opt_in {
            return Ok(vec![self.ingest_signal(
                source_id,
                &PolledSignalEnvelope {
                    source_id: cfg.source_id,
                    provider: cfg.provider,
                    trigger_kind: SignalTriggerKind::BoundedPoll,
                    cursor: cursor.trim().to_string(),
                    external_uri: format!("adapter:{}", adapter.adapter_id()),
                    revision_or_digest: "disabled".to_string(),
                    schedule_slot: None,
                    intended_repo: cfg.intended_repo,
                    rule_version: cfg.rule_version,
                    config_version: cfg.config_version,
                    observed_at: "2026-12-24T00:00:00Z".to_string(),
                    authenticated_issuer: Some(issuer),
                    untrusted_actor: adapter.adapter_id().to_string(),
                    source_revision: None,
                    requested_scope: None,
                    raw_payload: None,
                    normalized_envelope: None,
                    contains_blanket_auth_claim: false,
                    grants_authority: false,
                },
            )]);
        }
        let bounded = max_items.clamp(1, cfg.cadence.max_items_per_poll);
        let candidates = adapter.fetch_poll_candidates(cursor, bounded)?;
        let mut outcomes = Vec::with_capacity(candidates.len());
        for cand in &candidates {
            outcomes.push(self.ingest_tracker_candidate(
                source_id,
                SignalTriggerKind::BoundedPoll,
                cursor,
                issuer.clone(),
                cand,
            ));
        }
        Ok(outcomes)
    }

    /// Pure side-effect-free synthetic preview (`created_work = false`,
    /// `modified_external_system = false`, `grants_authority = false`).
    pub fn preview_signal(
        &self,
        source_id: &str,
        envelope: &PolledSignalEnvelope,
    ) -> SignalIntakeOutcome {
        self.evaluate_signal(source_id, envelope, true)
    }

    /// Ingests a polled, webhook, or scheduled signal, deduplicating cross-transport
    /// repeats by stable `LogicalOperationId`, rejecting untrusted blanket authorization
    /// and typed mismatches fail-closed, and preserving meaningful revised intents.
    pub fn ingest_signal(
        &mut self,
        source_id: &str,
        envelope: &PolledSignalEnvelope,
    ) -> SignalIntakeOutcome {
        let outcome = self.evaluate_signal(source_id, envelope, false);
        match &outcome.disposition {
            SignalIntakeDisposition::AdmittedNewIntent {
                logical_op_id,
                intent_sha256,
            } => {
                self.seen_operations.insert(
                    logical_op_id.id.clone(),
                    RecordedLogicalOperation {
                        logical_op_id: logical_op_id.clone(),
                        first_trigger: envelope.trigger_kind,
                        last_trigger: envelope.trigger_kind,
                        external_uri: envelope.external_uri.clone(),
                        intent_sha256: intent_sha256.clone(),
                        delivery_count: 1,
                        first_observed_at: envelope.observed_at.clone(),
                        last_observed_at: envelope.observed_at.clone(),
                    },
                );
                self.latest_by_uri.insert(
                    envelope.external_uri.clone(),
                    LatestIntentRevision {
                        logical_op_id: logical_op_id.id.clone(),
                        revision_or_digest: envelope.effective_logical_key().to_string(),
                        intent_sha256: intent_sha256.clone(),
                        revision_number: 1,
                        observed_at: envelope.observed_at.clone(),
                    },
                );
                self.last_cursor_by_source
                    .insert(source_id.to_string(), envelope.cursor.clone());
            }
            SignalIntakeDisposition::MeaningfullyRevisedIntent {
                logical_op_id,
                new_revision,
                revision_number,
                ..
            } => {
                let intent_sha = outcome
                    .canonical_envelope
                    .as_ref()
                    .map(|e| e.intent_prompt_sha256.clone())
                    .unwrap_or_default();
                self.seen_operations.insert(
                    logical_op_id.id.clone(),
                    RecordedLogicalOperation {
                        logical_op_id: logical_op_id.clone(),
                        first_trigger: envelope.trigger_kind,
                        last_trigger: envelope.trigger_kind,
                        external_uri: envelope.external_uri.clone(),
                        intent_sha256: intent_sha.clone(),
                        delivery_count: 1,
                        first_observed_at: envelope.observed_at.clone(),
                        last_observed_at: envelope.observed_at.clone(),
                    },
                );
                self.latest_by_uri.insert(
                    envelope.external_uri.clone(),
                    LatestIntentRevision {
                        logical_op_id: logical_op_id.id.clone(),
                        revision_or_digest: new_revision.clone(),
                        intent_sha256: intent_sha,
                        revision_number: *revision_number,
                        observed_at: envelope.observed_at.clone(),
                    },
                );
                self.last_cursor_by_source
                    .insert(source_id.to_string(), envelope.cursor.clone());
            }
            SignalIntakeDisposition::DeduplicatedCrossTransport { logical_op_id, .. } => {
                if let Some(rec) = self.seen_operations.get_mut(&logical_op_id.id) {
                    rec.delivery_count = rec.delivery_count.saturating_add(1);
                    rec.last_trigger = envelope.trigger_kind;
                    rec.last_observed_at = envelope.observed_at.clone();
                }
                self.last_cursor_by_source
                    .insert(source_id.to_string(), envelope.cursor.clone());
            }
            SignalIntakeDisposition::SyntheticPreviewOnly { .. }
            | SignalIntakeDisposition::Rejected { .. } => {}
        }
        outcome
    }

    /// Reuses an existing `TicketIntakeAdapter` (`GitHubIssuesAdapter`, `JiraAdapter`,
    /// `LinearAdapter`, `GitLabIssuesAdapter`, `ShortcutAdapter`) for a bounded poll,
    /// clamping `query.limit` to the source's `cadence.max_items_per_poll`.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_bounded_from_adapter(
        &mut self,
        source_id: &str,
        adapter: &dyn TicketIntakeAdapter,
        query: &TicketIntakeQuery,
        cursor: &str,
        observed_at: &str,
        issuer: AuthenticatedIssuer,
        requested_scope: Option<&str>,
    ) -> Result<Vec<SignalIntakeOutcome>, UnattendedIntakeError> {
        let cfg = self
            .sources
            .get(source_id)
            .cloned()
            .ok_or_else(|| UnattendedIntakeError::UnknownSource(source_id.to_string()))?;
        let mut bounded_query = query.clone();
        bounded_query.limit = query.limit.clamp(1, cfg.cadence.max_items_per_poll);
        let envelopes = adapter
            .fetch_tickets(&bounded_query)
            .map_err(|err| UnattendedIntakeError::AdapterPollFailed(err.to_string()))?;
        let mut outcomes = Vec::with_capacity(envelopes.len());
        for env in envelopes {
            let signal = PolledSignalEnvelope {
                source_id: cfg.source_id.clone(),
                provider: env.provider,
                trigger_kind: SignalTriggerKind::BoundedPoll,
                cursor: cursor.trim().to_string(),
                external_uri: env.external_intent_uri.clone(),
                revision_or_digest: env.intent_prompt_sha256.clone(),
                schedule_slot: None,
                intended_repo: cfg.intended_repo.clone(),
                rule_version: cfg.rule_version.clone(),
                config_version: cfg.config_version.clone(),
                observed_at: observed_at.trim().to_string(),
                authenticated_issuer: Some(issuer.clone()),
                untrusted_actor: env.submitted_by_principal.clone(),
                source_revision: env.commit_hint.clone(),
                requested_scope: requested_scope.map(str::to_owned),
                raw_payload: None,
                normalized_envelope: Some(env),
                contains_blanket_auth_claim: false,
                grants_authority: false,
            };
            outcomes.push(self.ingest_signal(source_id, &signal));
        }
        Ok(outcomes)
    }

    /// Ingests a `ScheduledSignalOccurrence` through the exact same logical operation
    /// identity and preview/validation gates as polled and webhook signals.
    pub fn ingest_scheduled_occurrence(
        &mut self,
        source_id: &str,
        occurrence: ScheduledSignalOccurrence,
    ) -> Result<SignalIntakeOutcome, UnattendedIntakeError> {
        let env = occurrence.into_polled_envelope()?;
        Ok(self.ingest_signal(source_id, &env))
    }

    fn evaluate_signal(
        &self,
        source_id: &str,
        envelope: &PolledSignalEnvelope,
        preview_only: bool,
    ) -> SignalIntakeOutcome {
        let reject = |mismatch: SignalMismatchKind,
                      preview: Option<CandidateMappingPreview>,
                      diag: String|
         -> SignalIntakeOutcome {
            SignalIntakeOutcome {
                schema_version: UNATTENDED_INTAKE_SCHEMA_V1.to_string(),
                source_id: source_id.to_string(),
                trigger_kind: envelope.trigger_kind,
                cursor: envelope.cursor.clone(),
                intended_repo: envelope.intended_repo.clone(),
                rule_version: envelope.rule_version.clone(),
                config_version: envelope.config_version.clone(),
                observed_at: envelope.observed_at.clone(),
                authenticated_issuer: envelope.authenticated_issuer.clone(),
                untrusted_actor: envelope.untrusted_actor.clone(),
                disposition: SignalIntakeDisposition::Rejected {
                    mismatch: Box::new(mismatch),
                },
                preview,
                canonical_envelope: None,
                created_work: false,
                modified_external_system: false,
                grants_authority: false,
                diagnostics: vec![diag],
            }
        };

        let Some(cfg) = self.sources.get(source_id) else {
            return reject(
                SignalMismatchKind::UnknownSource {
                    source_id: source_id.to_string(),
                },
                None,
                format!("No versioned source config registered for '{source_id}'"),
            );
        };
        if !cfg.intake_opt_in {
            return reject(
                SignalMismatchKind::IntakeNotOptedIn {
                    source_id: source_id.to_string(),
                },
                None,
                format!("Source '{source_id}' has intake_opt_in = false"),
            );
        }
        if envelope.grants_authority {
            return reject(
                SignalMismatchKind::AuthorityEscalationRejected,
                None,
                "External signal attempted grants_authority = true".to_string(),
            );
        }
        if envelope.source_id.trim() != cfg.source_id {
            return reject(
                SignalMismatchKind::SourceIdMismatch {
                    expected_source_id: cfg.source_id.clone(),
                    signal_source_id: envelope.source_id.clone(),
                },
                None,
                "Signal source_id does not match registered source".to_string(),
            );
        }
        if normalize_repo_slug(&envelope.intended_repo) != normalize_repo_slug(&cfg.intended_repo) {
            return reject(
                SignalMismatchKind::RepoMismatch {
                    expected_repo: cfg.intended_repo.clone(),
                    signal_repo: envelope.intended_repo.clone(),
                },
                None,
                "Signal intended_repo does not match configured repository".to_string(),
            );
        }
        if envelope.config_version.trim() != cfg.config_version {
            return reject(
                SignalMismatchKind::ConfigVersionMismatch {
                    expected_version: cfg.config_version.clone(),
                    signal_version: envelope.config_version.clone(),
                },
                None,
                "Signal config_version mismatch".to_string(),
            );
        }
        if envelope.rule_version.trim() != cfg.rule_version {
            return reject(
                SignalMismatchKind::RuleVersionMismatch {
                    expected_version: cfg.rule_version.clone(),
                    signal_version: envelope.rule_version.clone(),
                },
                None,
                "Signal rule_version mismatch".to_string(),
            );
        }
        if !timestamp_is_plausible(&envelope.observed_at) {
            return reject(
                SignalMismatchKind::MalformedTimestamp {
                    value: envelope.observed_at.clone(),
                },
                None,
                "Signal observed_at is not a plausible RFC3339 timestamp".to_string(),
            );
        }
        if envelope.cursor.trim().is_empty() {
            return reject(
                SignalMismatchKind::EmptyRequiredField {
                    field: "cursor".to_string(),
                },
                None,
                "Signal missing required cursor".to_string(),
            );
        }
        if envelope.external_uri.trim().is_empty() {
            return reject(
                SignalMismatchKind::EmptyRequiredField {
                    field: "external_uri".to_string(),
                },
                None,
                "Signal missing required external_uri".to_string(),
            );
        }
        if envelope.effective_logical_key().is_empty() {
            return reject(
                SignalMismatchKind::EmptyRequiredField {
                    field: "revision_or_digest_or_schedule_slot".to_string(),
                },
                None,
                "Signal missing both revision_or_digest and schedule_slot".to_string(),
            );
        }
        if contains_sensitive_material(&envelope.cursor)
            || contains_sensitive_material(&envelope.external_uri)
            || contains_sensitive_material(&envelope.untrusted_actor)
        {
            return reject(
                SignalMismatchKind::SensitiveMaterialDetected {
                    field: "signal_metadata".to_string(),
                },
                None,
                "Sensitive material detected in signal metadata".to_string(),
            );
        }

        // Verify authenticated issuer strictly distinct from untrusted actor.
        match &envelope.authenticated_issuer {
            Some(issuer) if issuer.verified && !issuer.principal_id.trim().is_empty() => {}
            Some(issuer) => {
                return reject(
                    SignalMismatchKind::UnauthenticatedIssuer {
                        reason: format!(
                            "issuer '{}' is not verified via '{}'",
                            issuer.principal_id, issuer.auth_mechanism
                        ),
                    },
                    None,
                    "Signal issuer is not verified".to_string(),
                );
            }
            None => {
                return reject(
                    SignalMismatchKind::UnauthenticatedIssuer {
                        reason: "authenticated_issuer is absent".to_string(),
                    },
                    None,
                    "Signal missing authenticated_issuer".to_string(),
                );
            }
        }

        // Fail-closed rejection of untrusted comment edits, label mutations, or blanket-auth claims.
        if envelope.trigger_kind.is_untrusted_mutation_trigger()
            || envelope.contains_blanket_auth_claim
        {
            return reject(
                SignalMismatchKind::UntrustedBlanketAuthorizationRejected {
                    trigger: envelope.trigger_kind,
                    actor: envelope.untrusted_actor.clone(),
                    detail: format!(
                        "Untrusted trigger '{}' from actor '{}' cannot act as blanket authorization",
                        envelope.trigger_kind.as_str(),
                        envelope.untrusted_actor
                    ),
                },
                None,
                "Untrusted issue comment/label or blanket-auth claim rejected fail-closed"
                    .to_string(),
            );
        }

        // Normalize canonical intent envelope via existing adapter when only raw_payload is supplied.
        let canonical = if let Some(ref existing) = envelope.normalized_envelope {
            existing.clone()
        } else if let Some(ref raw) = envelope.raw_payload {
            let adapter = crate::ticket_intake::adapter_for_provider(
                cfg.provider,
                cfg.adapter_config.clone(),
            );
            match adapter.normalize_payload(raw) {
                Ok(env) => env,
                Err(err) => {
                    return reject(
                        SignalMismatchKind::AdapterNormalizationFailed {
                            detail: err.to_string(),
                        },
                        None,
                        format!("Adapter normalization failed: {err}"),
                    );
                }
            }
        } else {
            return reject(
                SignalMismatchKind::EmptyRequiredField {
                    field: "normalized_envelope_or_raw_payload".to_string(),
                },
                None,
                "Signal must include either normalized_envelope or raw_payload".to_string(),
            );
        };

        if let Err(err) = canonical.validate() {
            return reject(
                SignalMismatchKind::AdapterNormalizationFailed {
                    detail: err.to_string(),
                },
                None,
                format!("Canonical intent envelope invalid: {err}"),
            );
        }

        // Check normalized prompt/title for blanket authorization or prompt injection claims.
        if text_claims_blanket_authorization(&canonical.title, &canonical.prompt_body)
            || contains_instruction_injection(&canonical.title)
            || contains_instruction_injection(&canonical.prompt_body)
        {
            return reject(
                SignalMismatchKind::UntrustedBlanketAuthorizationRejected {
                    trigger: envelope.trigger_kind,
                    actor: envelope.untrusted_actor.clone(),
                    detail: "Signal text contains blanket authorization or policy-override wording"
                        .to_string(),
                },
                None,
                "Signal text claiming authorization or bypass rejected fail-closed".to_string(),
            );
        }

        // Build side-effect-free CandidateMappingPreview via existing ticket_intake previewer.
        let logical_op = envelope.logical_operation_id();
        let mut ext_signal = ExternalSignalEvent::from_intent_envelope(
            &logical_op.id,
            &envelope.intended_repo,
            &envelope.rule_version,
            &envelope.observed_at,
            &canonical,
        );
        if let Some(ref rev) = envelope.source_revision {
            ext_signal = ext_signal.with_source_revision(rev);
        }
        if let Some(ref scope) = envelope.requested_scope {
            ext_signal = ext_signal.with_requested_scope(scope);
        }
        let previewer = CandidateMappingPreviewer::new(self.registry.clone());
        let preview = previewer.preview(&cfg.intended_repo, &ext_signal);
        if !preview.disposition.is_preview_ready() {
            let disp = preview.disposition.clone();
            return reject(
                SignalMismatchKind::PreviewRejected {
                    disposition: Box::new(disp),
                },
                Some(preview),
                "Candidate mapping preview rejected signal".to_string(),
            );
        }

        if preview_only {
            return SignalIntakeOutcome {
                schema_version: UNATTENDED_INTAKE_SCHEMA_V1.to_string(),
                source_id: source_id.to_string(),
                trigger_kind: envelope.trigger_kind,
                cursor: envelope.cursor.clone(),
                intended_repo: envelope.intended_repo.clone(),
                rule_version: envelope.rule_version.clone(),
                config_version: envelope.config_version.clone(),
                observed_at: envelope.observed_at.clone(),
                authenticated_issuer: envelope.authenticated_issuer.clone(),
                untrusted_actor: envelope.untrusted_actor.clone(),
                disposition: SignalIntakeDisposition::SyntheticPreviewOnly {
                    logical_op_id: logical_op,
                },
                preview: Some(preview),
                canonical_envelope: Some(canonical),
                created_work: false,
                modified_external_system: false,
                grants_authority: false,
                diagnostics: vec![
                    "Synthetic preview only: created_work=false, modified_external_system=false, grants_authority=false".to_string(),
                ],
            };
        }

        // Check cross-transport deduplication / same-revision conflict.
        if let Some(existing) = self.seen_operations.get(&logical_op.id) {
            if existing.intent_sha256 != canonical.intent_prompt_sha256 {
                return reject(
                    SignalMismatchKind::PayloadConflictForLogicalRevision {
                        logical_op_id: logical_op.id.clone(),
                        previous_intent_sha256: existing.intent_sha256.clone(),
                        current_intent_sha256: canonical.intent_prompt_sha256.clone(),
                    },
                    Some(preview),
                    "Conflicting intent payload under identical logical operation ID".to_string(),
                );
            }
            return SignalIntakeOutcome {
                schema_version: UNATTENDED_INTAKE_SCHEMA_V1.to_string(),
                source_id: source_id.to_string(),
                trigger_kind: envelope.trigger_kind,
                cursor: envelope.cursor.clone(),
                intended_repo: envelope.intended_repo.clone(),
                rule_version: envelope.rule_version.clone(),
                config_version: envelope.config_version.clone(),
                observed_at: envelope.observed_at.clone(),
                authenticated_issuer: envelope.authenticated_issuer.clone(),
                untrusted_actor: envelope.untrusted_actor.clone(),
                disposition: SignalIntakeDisposition::DeduplicatedCrossTransport {
                    logical_op_id: logical_op,
                    prior_trigger: existing.first_trigger,
                    delivery_count: existing.delivery_count.saturating_add(1),
                },
                preview: Some(preview),
                canonical_envelope: Some(canonical),
                created_work: false,
                modified_external_system: false,
                grants_authority: false,
                diagnostics: vec![format!(
                    "Deduplicated cross-transport signal matching prior '{}' delivery",
                    existing.first_trigger.as_str()
                )],
            };
        }

        // Check whether this is a legitimate meaningfully revised intent for an existing URI.
        if let Some(prev) = self.latest_by_uri.get(&envelope.external_uri) {
            if prev.intent_sha256 == canonical.intent_prompt_sha256 {
                // Identical intent content under a new cursor/revision slot: dedupe without creating work!
                let prior_trigger = self
                    .seen_operations
                    .get(&prev.logical_op_id)
                    .map(|r| r.first_trigger)
                    .unwrap_or(envelope.trigger_kind);
                let prev_count = self
                    .seen_operations
                    .get(&prev.logical_op_id)
                    .map(|r| r.delivery_count)
                    .unwrap_or(1);
                return SignalIntakeOutcome {
                    schema_version: UNATTENDED_INTAKE_SCHEMA_V1.to_string(),
                    source_id: source_id.to_string(),
                    trigger_kind: envelope.trigger_kind,
                    cursor: envelope.cursor.clone(),
                    intended_repo: envelope.intended_repo.clone(),
                    rule_version: envelope.rule_version.clone(),
                    config_version: envelope.config_version.clone(),
                    observed_at: envelope.observed_at.clone(),
                    authenticated_issuer: envelope.authenticated_issuer.clone(),
                    untrusted_actor: envelope.untrusted_actor.clone(),
                    disposition: SignalIntakeDisposition::DeduplicatedCrossTransport {
                        logical_op_id: LogicalOperationId::derive(
                            &envelope.intended_repo,
                            &envelope.external_uri,
                            &envelope.rule_version,
                            &prev.revision_or_digest,
                        ),
                        prior_trigger,
                        delivery_count: prev_count.saturating_add(1),
                    },
                    preview: Some(preview),
                    canonical_envelope: Some(canonical),
                    created_work: false,
                    modified_external_system: false,
                    grants_authority: false,
                    diagnostics: vec![
                        "Unchanged intent content SHA-256 deduplicated without creating duplicate work"
                            .to_string(),
                    ],
                };
            }

            let next_rev = prev.revision_number.saturating_add(1);
            return SignalIntakeOutcome {
                schema_version: UNATTENDED_INTAKE_SCHEMA_V1.to_string(),
                source_id: source_id.to_string(),
                trigger_kind: envelope.trigger_kind,
                cursor: envelope.cursor.clone(),
                intended_repo: envelope.intended_repo.clone(),
                rule_version: envelope.rule_version.clone(),
                config_version: envelope.config_version.clone(),
                observed_at: envelope.observed_at.clone(),
                authenticated_issuer: envelope.authenticated_issuer.clone(),
                untrusted_actor: envelope.untrusted_actor.clone(),
                disposition: SignalIntakeDisposition::MeaningfullyRevisedIntent {
                    logical_op_id: logical_op,
                    prior_logical_op_id: prev.logical_op_id.clone(),
                    prior_revision: prev.revision_or_digest.clone(),
                    new_revision: envelope.effective_logical_key().to_string(),
                    revision_number: next_rev,
                },
                preview: Some(preview),
                canonical_envelope: Some(canonical),
                created_work: true,
                modified_external_system: false,
                grants_authority: false,
                diagnostics: vec![format!(
                    "Admitted meaningfully revised intent revision #{next_rev} (grants_authority=false)"
                )],
            };
        }

        let intent_sha256 = canonical.intent_prompt_sha256.clone();
        SignalIntakeOutcome {
            schema_version: UNATTENDED_INTAKE_SCHEMA_V1.to_string(),
            source_id: source_id.to_string(),
            trigger_kind: envelope.trigger_kind,
            cursor: envelope.cursor.clone(),
            intended_repo: envelope.intended_repo.clone(),
            rule_version: envelope.rule_version.clone(),
            config_version: envelope.config_version.clone(),
            observed_at: envelope.observed_at.clone(),
            authenticated_issuer: envelope.authenticated_issuer.clone(),
            untrusted_actor: envelope.untrusted_actor.clone(),
            disposition: SignalIntakeDisposition::AdmittedNewIntent {
                logical_op_id: logical_op,
                intent_sha256,
            },
            preview: Some(preview),
            canonical_envelope: Some(canonical),
            created_work: true,
            modified_external_system: false,
            grants_authority: false,
            diagnostics: vec![
                "Admitted new canonical intent envelope (grants_authority=false)".to_string(),
            ],
        }
    }
}

// ============================================================================
// 2. Separately Authorized Evidence-Backed Writeback Ledger
// ============================================================================

/// Fail-closed rejection reason when authorizing or mirroring an outbound milestone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WritebackRejectionReason {
    WritebackNotAuthorized {
        detail: String,
    },
    GrantRevoked {
        grant_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    GrantExpired {
        grant_id: String,
        expires_at: String,
        now: String,
    },
    GrantScopeMismatch {
        expected_repo: String,
        grant_repo: String,
        expected_source: String,
        grant_source: String,
    },
    MilestoneNotPermitted {
        grant_id: String,
        milestone: WritebackMilestone,
    },
    UnverifiedOrFakeCompletion {
        detail: String,
    },
    MissingExactBinding {
        field: String,
    },
    StaleMirrorHeadMoved {
        mirrored_commit_sha: String,
        current_head_sha: String,
    },
    StaleMirrorSupersededRevision {
        external_uri: String,
        existing_milestone: WritebackMilestone,
        existing_commit_sha: Option<String>,
    },
    PerPollDuplicateSpamSuppressed {
        external_uri: String,
        mirror_digest: String,
        prior_mirrored_at: String,
    },
    SensitiveMaterialInContext {
        field: String,
    },
    InvalidTimestamp {
        value: String,
    },
    AdapterMirrorFailed {
        detail: String,
    },
}

/// Persisted record of a mirrored evidence-backed milestone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirroredMilestoneRecord {
    pub external_uri: String,
    pub repo: String,
    pub source_id: String,
    pub task_id: String,
    pub milestone: WritebackMilestone,
    pub milestone_rank: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    pub mirror_digest: String,
    pub grant_id: String,
    pub mirrored_at: String,
    pub dry_run: bool,
}

/// Outcome of `authorize_and_mirror_milestone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum WritebackMirrorOutcome {
    Mirrored {
        record: Box<MirroredMilestoneRecord>,
        status_receipt: Box<StatusMirrorReceipt>,
    },
    Rejected {
        reason: WritebackRejectionReason,
        detail: String,
    },
}

/// JSON-serializable ledger preventing per-poll comment spam and stale milestone
/// regressions across poll cycles and restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WritebackMirrorLedger {
    pub mirrored_digests: BTreeMap<String, MirroredMilestoneRecord>,
    pub latest_by_task_and_uri: BTreeMap<String, MirroredMilestoneRecord>,
    pub mirrored_count: usize,
    pub suppressed_spam_count: usize,
    pub rejected_count: usize,
}

impl WritebackMirrorLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn to_json_snapshot(&self) -> Result<String, UnattendedIntakeError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    pub fn from_json_snapshot(raw: &str) -> Result<Self, UnattendedIntakeError> {
        serde_json::from_str(raw)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    fn task_uri_key(external_uri: &str, task_id: &str) -> String {
        format!("{}|{}", external_uri.trim(), task_id.trim())
    }
}

/// Parameter bundle for `authorize_and_mirror_milestone`.
pub struct WritebackMirrorRequest<'a> {
    pub source_config: &'a VersionedSourceConfig,
    pub adapter: &'a dyn TicketIntakeAdapter,
    pub envelope: &'a CanonicalIntentEnvelope,
    pub projection: &'a IntentProjection,
    pub transition: &'a VerifiedStatusTransition,
    pub current_head_sha: Option<&'a str>,
    pub now: &'a str,
    pub dry_run: bool,
}

fn reject_writeback(
    ledger: &mut WritebackMirrorLedger,
    reason: WritebackRejectionReason,
    detail: String,
) -> WritebackMirrorOutcome {
    if matches!(
        reason,
        WritebackRejectionReason::PerPollDuplicateSpamSuppressed { .. }
    ) {
        ledger.suppressed_spam_count = ledger.suppressed_spam_count.saturating_add(1);
    } else {
        ledger.rejected_count = ledger.rejected_count.saturating_add(1);
    }
    WritebackMirrorOutcome::Rejected { reason, detail }
}

/// Enforces separate revocable writeback authorization, exact `(task_id, commit_sha, receipt_id)`
/// binding, truthfulness via `evaluate_mirror_truth`, and fail-closed rejection of stale
/// mirrors, fake completions, secrets in context, and per-poll comment spam.
pub fn authorize_and_mirror_milestone(
    ledger: &mut WritebackMirrorLedger,
    req: WritebackMirrorRequest<'_>,
) -> WritebackMirrorOutcome {
    if !timestamp_is_plausible(req.now) {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::InvalidTimestamp {
                value: req.now.to_string(),
            },
            "Invalid timestamp supplied for writeback authorization".to_string(),
        );
    }

    // 1. Separate revocable/expirable WritebackAuthorizationGrant (distinct from read-only intake).
    let Some(grant) = &req.source_config.writeback_grant else {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::WritebackNotAuthorized {
                detail: format!(
                    "Source '{}' has no separate WritebackAuthorizationGrant (read-only intake opt-in does not authorize writeback)",
                    req.source_config.source_id
                ),
            },
            "Outbound writeback requires explicit WritebackAuthorizationGrant".to_string(),
        );
    };

    if normalize_repo_slug(&grant.repo) != normalize_repo_slug(&req.source_config.intended_repo)
        || grant.source_id.trim() != req.source_config.source_id.trim()
    {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::GrantScopeMismatch {
                expected_repo: req.source_config.intended_repo.clone(),
                grant_repo: grant.repo.clone(),
                expected_source: req.source_config.source_id.clone(),
                grant_source: grant.source_id.clone(),
            },
            "WritebackAuthorizationGrant scope does not match source config".to_string(),
        );
    }

    if let Err(err) = grant.check_active(req.now) {
        return reject_writeback(
            ledger,
            err,
            "WritebackAuthorizationGrant is revoked or expired".to_string(),
        );
    }

    let milestone = WritebackMilestone::from_transition(req.transition);
    if !grant.allows_milestone(milestone) {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::MilestoneNotPermitted {
                grant_id: grant.grant_id.clone(),
                milestone,
            },
            format!(
                "Grant '{}' does not permit milestone '{}'",
                grant.grant_id,
                milestone.as_str()
            ),
        );
    }

    // 2. Reject secrets in envelope, transition, or projection context BEFORE rendering/sending.
    if contains_sensitive_material(&req.envelope.title)
        || contains_sensitive_material(&req.envelope.prompt_body)
        || contains_sensitive_material(&req.envelope.external_intent_uri)
    {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::SensitiveMaterialInContext {
                field: "envelope".to_string(),
            },
            "Sensitive material detected in intent envelope context".to_string(),
        );
    }
    if transition_contains_sensitive_material(req.transition) {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::SensitiveMaterialInContext {
                field: "transition".to_string(),
            },
            "Sensitive material detected in status transition payload".to_string(),
        );
    }
    if req
        .projection
        .title
        .as_deref()
        .is_some_and(contains_sensitive_material)
        || req
            .projection
            .diagnostics
            .iter()
            .any(|d| contains_sensitive_material(d))
    {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::SensitiveMaterialInContext {
                field: "projection".to_string(),
            },
            "Sensitive material detected in projection context".to_string(),
        );
    }

    // 3. Validate transition & exact (task_id, commit_sha, receipt_id) evidence binding.
    if let Err(err) = req.transition.validate() {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::MissingExactBinding {
                field: err.to_string(),
            },
            format!("Transition failed exact binding validation: {err}"),
        );
    }

    let task_id = req.transition.todo_id().trim().to_string();
    if let Some(ref custody_todo) = req.projection.custody.todo
        && !custody_todo.id.trim().is_empty()
        && custody_todo.id.trim() != task_id
    {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::MissingExactBinding {
                field: format!(
                    "task_id mismatch: transition='{}' vs projection='{}'",
                    task_id, custody_todo.id
                ),
            },
            "Transition task_id does not match projection custody todo".to_string(),
        );
    }

    let (commit_sha_opt, receipt_id_opt) = match req.transition {
        VerifiedStatusTransition::PrValidated {
            commit_sha,
            receipt_id,
            ..
        }
        | VerifiedStatusTransition::Merged {
            commit_sha,
            receipt_id,
            ..
        } => {
            let truth = evaluate_mirror_truth(req.projection, None, Some(req.transition));
            if !truth.can_mirror_as_verified_completion || !req.projection.is_verified_delivery() {
                return reject_writeback(
                    ledger,
                    WritebackRejectionReason::UnverifiedOrFakeCompletion {
                        detail: truth.detail,
                    },
                    "Refused to mirror unverified or fake completion".to_string(),
                );
            }
            let Some(ref canonical_rcpt) = req.projection.validation_receipt else {
                return reject_writeback(
                    ledger,
                    WritebackRejectionReason::UnverifiedOrFakeCompletion {
                        detail: "Projection lacks canonical Decapod validation receipt".to_string(),
                    },
                    "Missing canonical Decapod validation receipt".to_string(),
                );
            };
            if canonical_rcpt.receipt_id.trim() != receipt_id.trim() {
                return reject_writeback(
                    ledger,
                    WritebackRejectionReason::MissingExactBinding {
                        field: format!(
                            "receipt_id mismatch: transition='{}' vs canonical='{}'",
                            receipt_id, canonical_rcpt.receipt_id
                        ),
                    },
                    "Transition receipt_id does not match canonical Decapod receipt".to_string(),
                );
            }
            if canonical_rcpt.candidate_sha.trim() != commit_sha.trim() {
                return reject_writeback(
                    ledger,
                    WritebackRejectionReason::StaleMirrorHeadMoved {
                        mirrored_commit_sha: commit_sha.clone(),
                        current_head_sha: canonical_rcpt.candidate_sha.clone(),
                    },
                    "Transition commit_sha does not match canonical receipt candidate_sha"
                        .to_string(),
                );
            }
            if req.projection.proof_stale_vs_head {
                return reject_writeback(
                    ledger,
                    WritebackRejectionReason::StaleMirrorHeadMoved {
                        mirrored_commit_sha: commit_sha.clone(),
                        current_head_sha: req
                            .current_head_sha
                            .or(req.projection.commit_sha.as_deref())
                            .unwrap_or("head-advanced")
                            .to_string(),
                    },
                    "Projection proof is stale relative to current HEAD".to_string(),
                );
            }
            if let Some(head) = req.current_head_sha
                && !head.trim().is_empty()
                && head.trim() != commit_sha.trim()
            {
                return reject_writeback(
                    ledger,
                    WritebackRejectionReason::StaleMirrorHeadMoved {
                        mirrored_commit_sha: commit_sha.clone(),
                        current_head_sha: head.trim().to_string(),
                    },
                    "HEAD moved past mirrored commit_sha; stale mirror rejected".to_string(),
                );
            }
            (Some(commit_sha.clone()), Some(receipt_id.clone()))
        }
        VerifiedStatusTransition::BlockedHumanEscalation { commit_sha, .. } => {
            if let (Some(csha), Some(head)) = (commit_sha.as_deref(), req.current_head_sha)
                && !csha.trim().is_empty()
                && !head.trim().is_empty()
                && csha.trim() != head.trim()
            {
                return reject_writeback(
                    ledger,
                    WritebackRejectionReason::StaleMirrorHeadMoved {
                        mirrored_commit_sha: csha.trim().to_string(),
                        current_head_sha: head.trim().to_string(),
                    },
                    "HEAD moved past escalation commit_sha; stale mirror rejected".to_string(),
                );
            }
            (commit_sha.clone(), None)
        }
        VerifiedStatusTransition::ClaimedByAgent { .. } => {
            (req.projection.commit_sha.clone(), None)
        }
    };

    // 4. Reject per-poll duplicate spam and stale milestone regressions.
    let mirror_digest = req
        .transition
        .mirror_digest(&req.envelope.external_intent_uri);
    if let Some(prior_mirrored_at) = ledger
        .mirrored_digests
        .get(&mirror_digest)
        .map(|existing| existing.mirrored_at.clone())
    {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::PerPollDuplicateSpamSuppressed {
                external_uri: req.envelope.external_intent_uri.clone(),
                mirror_digest,
                prior_mirrored_at,
            },
            "Duplicate milestone already mirrored; per-poll comment spam suppressed".to_string(),
        );
    }

    let task_uri_key =
        WritebackMirrorLedger::task_uri_key(&req.envelope.external_intent_uri, &task_id);
    if let Some((existing_milestone, existing_commit_sha)) = ledger
        .latest_by_task_and_uri
        .get(&task_uri_key)
        .filter(|prev| prev.milestone_rank > milestone.progression_rank())
        .map(|prev| (prev.milestone, prev.commit_sha.clone()))
    {
        return reject_writeback(
            ledger,
            WritebackRejectionReason::StaleMirrorSupersededRevision {
                external_uri: req.envelope.external_intent_uri.clone(),
                existing_milestone,
                existing_commit_sha,
            },
            format!(
                "Newer milestone '{}' already mirrored for task '{}'; stale '{}' rejected",
                existing_milestone.as_str(),
                task_id,
                milestone.as_str()
            ),
        );
    }

    // 5. Execute mirror through existing adapter (grant has already authorized writeback).
    let mut authorized_env = req.envelope.clone();
    authorized_env.sync_policy = IntentSyncPolicy::MirrorVerifiedStatus;
    let options = MirrorOptions {
        dry_run: req.dry_run,
        read_only: req.dry_run,
        already_mirrored_digests: ledger.mirrored_digests.keys().cloned().collect(),
    };
    let status_receipt = match req
        .adapter
        .mirror_status(&authorized_env, req.transition, &options)
    {
        Ok(r) => r,
        Err(err) => {
            return reject_writeback(
                ledger,
                WritebackRejectionReason::AdapterMirrorFailed {
                    detail: err.to_string(),
                },
                format!("Adapter mirror_status failed: {err}"),
            );
        }
    };

    let record = MirroredMilestoneRecord {
        external_uri: req.envelope.external_intent_uri.clone(),
        repo: req.source_config.intended_repo.clone(),
        source_id: req.source_config.source_id.clone(),
        task_id,
        milestone,
        milestone_rank: milestone.progression_rank(),
        commit_sha: commit_sha_opt,
        receipt_id: receipt_id_opt,
        mirror_digest: mirror_digest.clone(),
        grant_id: grant.grant_id.clone(),
        mirrored_at: req.now.to_string(),
        dry_run: req.dry_run,
    };

    ledger
        .mirrored_digests
        .insert(mirror_digest, record.clone());
    ledger
        .latest_by_task_and_uri
        .insert(task_uri_key, record.clone());
    ledger.mirrored_count = ledger.mirrored_count.saturating_add(1);

    WritebackMirrorOutcome::Mirrored {
        record: Box::new(record),
        status_receipt: Box::new(status_receipt),
    }
}

fn transition_contains_sensitive_material(transition: &VerifiedStatusTransition) -> bool {
    match transition {
        VerifiedStatusTransition::ClaimedByAgent {
            agent_id,
            workspace_branch,
            ..
        } => {
            contains_sensitive_material(agent_id)
                || workspace_branch
                    .as_deref()
                    .is_some_and(contains_sensitive_material)
        }
        VerifiedStatusTransition::PrValidated { pr_url, .. }
        | VerifiedStatusTransition::Merged { pr_url, .. } => {
            pr_url.as_deref().is_some_and(contains_sensitive_material)
        }
        VerifiedStatusTransition::BlockedHumanEscalation {
            reason_code,
            summary,
            ..
        } => contains_sensitive_material(reason_code) || contains_sensitive_material(summary),
    }
}

// ============================================================================
// 3. Durable Asynchronous Human Decisions & Fresh-Agent Admissible Resume Gate
// ============================================================================

/// Strictly separates genuine Decapod-returned human decisions from
/// machine-recoverable blockages (zero routine human gates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "classification", rename_all = "snake_case")]
pub enum BlockageClassification {
    GenuineHumanDecision {
        reason: String,
        requires_human_gate: bool,
    },
    MachineRecoverable {
        reason: String,
        requires_human_gate: bool,
    },
}

impl BlockageClassification {
    pub fn genuine_human(reason: impl Into<String>) -> Self {
        Self::GenuineHumanDecision {
            reason: sanitize_line(&redact_secrets(&reason.into())),
            requires_human_gate: true,
        }
    }

    pub fn machine_recoverable(reason: impl Into<String>) -> Self {
        Self::MachineRecoverable {
            reason: sanitize_line(&redact_secrets(&reason.into())),
            requires_human_gate: false,
        }
    }

    pub fn is_genuine_human(&self) -> bool {
        matches!(
            self,
            Self::GenuineHumanDecision {
                requires_human_gate: true,
                ..
            }
        )
    }
}

/// Classifies an operational blockage so machine-recoverable retries, transient
/// provider failures, autonomous repairs, and pending proofs NEVER create a routine
/// human approval gate.
pub fn classify_blockage(
    operational_state: OperationalState,
    provider_error: Option<ProviderErrorDisposition>,
    decapod_human_decision_required: bool,
    detail: &str,
) -> BlockageClassification {
    if let Some(err) = provider_error {
        match err {
            ProviderErrorDisposition::RateLimited
            | ProviderErrorDisposition::Timeout
            | ProviderErrorDisposition::InvalidOutput
            | ProviderErrorDisposition::StreamIncomplete
            | ProviderErrorDisposition::Cancelled => {
                return BlockageClassification::machine_recoverable(format!(
                    "Transient provider error ({}): autonomous retry without human gate",
                    err.as_str()
                ));
            }
            ProviderErrorDisposition::AuthRequired
            | ProviderErrorDisposition::QuotaExhausted
            | ProviderErrorDisposition::ModelUnavailable
            | ProviderErrorDisposition::CapabilityMismatch
            | ProviderErrorDisposition::ContextLengthExceeded
            | ProviderErrorDisposition::UncertainEffect => {
                return BlockageClassification::genuine_human(format!(
                    "External prerequisite ({}): {}",
                    err.as_str(),
                    detail
                ));
            }
        }
    }

    if decapod_human_decision_required {
        return BlockageClassification::genuine_human(detail);
    }

    match operational_state {
        OperationalState::ExternalBlocker => BlockageClassification::genuine_human(detail),
        OperationalState::AutonomousRepair
        | OperationalState::AuthoritativePendingProof
        | OperationalState::Observing
        | OperationalState::VerifiedDelivery
        | OperationalState::ReadOnlyCompleted
        | OperationalState::PausedOrCancelled
        | OperationalState::DeniedOrInvalidOperation => {
            BlockageClassification::machine_recoverable(format!(
                "Operational state '{}' is handled autonomously or by Decapod policy without routine human gate: {}",
                operational_state.as_str(),
                detail
            ))
        }
    }
}

/// Exact subject bound to a durable asynchronous human decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionSubject {
    pub repo_id: String,
    pub task_id: String,
    pub intent_id: String,
    pub subject_rev: String,
}

/// Admissible continuation metadata unlocked ONLY upon verified human approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionContinuation {
    pub admissible_action: String,
    #[serde(default)]
    pub allowed_scope: Vec<String>,
    pub next_step_summary: String,
}

/// Lifecycle state of a durable human decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableHumanDecisionStatus {
    Outstanding,
    RespondedApproved,
    RespondedDenied,
    Expired,
    Superseded,
    Revoked,
}

/// Durable, UI/session-independent human-only decision item returned by Decapod.
/// The prompt item itself NEVER grants authority (`grants_authority = false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableHumanDecision {
    pub schema_version: String,
    pub decision_id: String,
    pub decision_revision: u32,
    pub subject: DecisionSubject,
    pub scope: String,
    pub authority: String,
    pub authorized_actors: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_grant_id: Option<String>,
    pub freshness: SourceFreshness,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: String,
    pub question: String,
    pub consequence: String,
    pub continuation: DecisionContinuation,
    pub status: DurableHumanDecisionStatus,
    pub content_sha256: String,
    /// Decision items NEVER grant authority on their own.
    pub grants_authority: bool,
}

impl DurableHumanDecision {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        decision_id: impl Into<String>,
        decision_revision: u32,
        subject: DecisionSubject,
        scope: impl Into<String>,
        authority: impl Into<String>,
        authorized_actors: impl IntoIterator<Item = impl Into<String>>,
        created_at: impl Into<String>,
        expires_at: impl Into<String>,
        question: impl Into<String>,
        consequence: impl Into<String>,
        continuation: DecisionContinuation,
    ) -> Self {
        let created = created_at.into().trim().to_string();
        let mut item = Self {
            schema_version: DURABLE_HUMAN_DECISION_SCHEMA_V1.to_string(),
            decision_id: sanitize_line(&decision_id.into()),
            decision_revision: decision_revision.max(1),
            subject: DecisionSubject {
                repo_id: sanitize_line(&subject.repo_id),
                task_id: sanitize_line(&subject.task_id),
                intent_id: sanitize_line(&subject.intent_id),
                subject_rev: sanitize_line(&subject.subject_rev),
            },
            scope: sanitize_line(&redact_secrets(&scope.into())),
            authority: sanitize_line(&redact_secrets(&authority.into())),
            authorized_actors: authorized_actors
                .into_iter()
                .map(|a| sanitize_line(&a.into()))
                .filter(|a| !a.is_empty())
                .collect(),
            required_grant_id: None,
            freshness: SourceFreshness::Fresh,
            created_at: created.clone(),
            updated_at: created,
            expires_at: expires_at.into().trim().to_string(),
            question: sanitize_digest_text(&question.into()),
            consequence: sanitize_digest_text(&consequence.into()),
            continuation: DecisionContinuation {
                admissible_action: sanitize_line(&continuation.admissible_action),
                allowed_scope: continuation
                    .allowed_scope
                    .into_iter()
                    .map(|s| sanitize_line(&redact_secrets(&s)))
                    .filter(|s| !s.is_empty())
                    .collect(),
                next_step_summary: sanitize_digest_text(&continuation.next_step_summary),
            },
            status: DurableHumanDecisionStatus::Outstanding,
            content_sha256: String::new(),
            grants_authority: false,
        };
        item.content_sha256 = item.compute_content_sha256();
        item
    }

    pub fn with_required_grant(mut self, grant_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&grant_id.into());
        self.required_grant_id = if clean.is_empty() { None } else { Some(clean) };
        self.content_sha256 = self.compute_content_sha256();
        self
    }

    pub fn compute_content_sha256(&self) -> String {
        let canonical = format!(
            "decision.v1|id={}|rev={}|repo={}|task={}|intent={}|srev={}|scope={}|auth={}|grant={}|exp={}|q={}|cons={}|act={}|cscope={}",
            self.decision_id,
            self.decision_revision,
            self.subject.repo_id,
            self.subject.task_id,
            self.subject.intent_id,
            self.subject.subject_rev,
            self.scope,
            self.authority,
            self.required_grant_id.as_deref().unwrap_or(""),
            self.expires_at,
            self.question,
            self.consequence,
            self.continuation.admissible_action,
            self.continuation.allowed_scope.join(","),
        );
        sha256_hex(canonical.as_bytes())
    }

    pub fn validate(&self) -> Result<(), UnattendedIntakeError> {
        if self.schema_version.trim() != DURABLE_HUMAN_DECISION_SCHEMA_V1 {
            return Err(UnattendedIntakeError::InvalidConfig(format!(
                "unsupported durable decision schema '{}'",
                self.schema_version
            )));
        }
        if self.grants_authority {
            return Err(UnattendedIntakeError::AuthorityEscalationRejected(
                "DurableHumanDecision prompt cannot set grants_authority = true".to_string(),
            ));
        }
        if self.decision_id.trim().is_empty()
            || self.subject.repo_id.trim().is_empty()
            || self.subject.task_id.trim().is_empty()
            || self.subject.intent_id.trim().is_empty()
            || self.subject.subject_rev.trim().is_empty()
            || self.scope.trim().is_empty()
            || self.authority.trim().is_empty()
            || self.question.trim().is_empty()
            || self.consequence.trim().is_empty()
            || self.continuation.admissible_action.trim().is_empty()
        {
            return Err(UnattendedIntakeError::InvalidConfig(
                "DurableHumanDecision missing required subject, scope, authority, consequence, or continuation field".to_string(),
            ));
        }
        if !timestamp_is_plausible(&self.created_at) || !timestamp_is_plausible(&self.expires_at) {
            return Err(UnattendedIntakeError::InvalidConfig(
                "DurableHumanDecision requires plausible RFC3339 created_at and expires_at"
                    .to_string(),
            ));
        }
        if self.authorized_actors.is_empty() {
            return Err(UnattendedIntakeError::InvalidConfig(
                "DurableHumanDecision requires at least one authorized_actor".to_string(),
            ));
        }
        if contains_sensitive_material(&self.question)
            || contains_sensitive_material(&self.consequence)
            || contains_sensitive_material(&self.scope)
            || contains_sensitive_material(&self.continuation.next_step_summary)
            || contains_forbidden_digest_markers(&self.question)
            || contains_forbidden_digest_markers(&self.consequence)
        {
            return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                "durable_human_decision".to_string(),
            ));
        }
        Ok(())
    }

    pub fn is_expired_at(&self, now: &str) -> bool {
        match (
            parse_iso8601_unix_seconds(now),
            parse_iso8601_unix_seconds(&self.expires_at),
        ) {
            (Some(now_s), Some(exp_s)) => now_s > exp_s,
            _ => true,
        }
    }
}

/// Authorized human response kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HumanDecisionResponseKind {
    Approve,
    Deny,
    ReviseScope { revised_scope: String },
}

/// Response submitted by a fresh UI/terminal/authorized client against a durable decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanDecisionResponse {
    pub response_id: String,
    pub decision_id: String,
    pub decision_revision: u32,
    pub repo_id: String,
    pub task_id: String,
    pub subject_rev: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub kind: HumanDecisionResponseKind,
    pub rationale: String,
    pub responded_at: String,
    /// Must be true (confirmed via canonical Decapod readback); offline/unverified responses fail closed.
    pub canonical_readback_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_receipt_ref: Option<String>,
}

/// Minimum-information wake notification emitted ONLY to explicitly configured and
/// enabled opt-in channels. Never carries raw transcripts, credentials, or authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimumInfoNotification {
    pub notification_id: String,
    pub channel_id: String,
    pub adapter: String,
    pub repo_id: String,
    pub task_id: String,
    pub decision_id: String,
    pub decision_revision: u32,
    pub decision_sha256: String,
    pub summary_line: String,
    pub emitted_at: String,
    pub is_wake_signal_only: bool,
    pub grants_authority: bool,
    pub claims_completion: bool,
}

/// Fail-closed rejection reasons for asynchronous decision response submission or
/// fresh-agent resume admissibility verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionResumeRejection {
    DecisionNotFound {
        decision_id: String,
    },
    DuplicateOrReplayedResponse {
        response_id: String,
    },
    Expired {
        decision_id: String,
        expires_at: String,
        now: String,
    },
    DeniedByHuman {
        decision_id: String,
        actor: String,
    },
    ForeignRepo {
        expected_repo: String,
        actual_repo: String,
    },
    ForeignTask {
        expected_task: String,
        actual_task: String,
    },
    ForeignActor {
        actor: String,
        authority: String,
    },
    SubjectRevisionMismatch {
        expected_rev: String,
        actual_rev: String,
    },
    RevokedGrant {
        grant_id: String,
    },
    OutOfOrderOrSuperseded {
        expected_revision: u32,
        actual_revision: u32,
    },
    OfflineOrUnverifiedReadback {
        reason: String,
    },
    NoResponseRecorded {
        decision_id: String,
    },
    DecisionNotActionable {
        status: DurableHumanDecisionStatus,
    },
    SensitiveMaterialBlocked {
        field: String,
    },
}

/// Canonical readback evidence obtained from Decapod (local CLI or verified RPC)
/// before admitting a fresh governed agent to resume work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDecapodReadback {
    pub repo_id: String,
    pub task_id: String,
    pub subject_rev: String,
    pub decision_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub grant_active: bool,
    pub online_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn resolve_git_bin() -> &'static str {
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

fn observe_git_head(repo_root: &Path) -> Option<String> {
    if !repo_root.join(".git").exists() {
        return None;
    }
    let output = Command::new(resolve_git_bin())
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let head = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if head.is_empty() { None } else { Some(head) }
}

fn is_terminal_todo_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "done" | "completed" | "closed" | "cancelled" | "canceled" | "archived"
    )
}

fn decision_store_lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn open_decision_store_lock(path: &Path) -> Result<fs::File, UnattendedIntakeError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| UnattendedIntakeError::Io(err.to_string()))?;
    }
    let lock_path = decision_store_lock_path(path);
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock_file = opts
        .open(&lock_path)
        .map_err(|err| UnattendedIntakeError::Io(err.to_string()))?;
    lock_file
        .lock()
        .map_err(|err| UnattendedIntakeError::Io(err.to_string()))?;
    Ok(lock_file)
}

fn write_json_atomic_locked(path: &Path, json: &str) -> Result<(), UnattendedIntakeError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| UnattendedIntakeError::Io(err.to_string()))?;
    }
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut tmp_file = opts.open(&tmp_path)?;
        tmp_file.write_all(json.as_bytes())?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(UnattendedIntakeError::Io(err.to_string()));
    }
    Ok(())
}

/// Performs real local `decapod` CLI task readback (`decapod todo list --format json --headless`)
/// to independently verify that `task_id` exists in the repository's live Decapod store.
/// Fails closed (`online_verified = false`) when Decapod is offline/unreachable, the task is
/// absent, `expected_subject_rev` is empty, or a required grant is inactive.
#[allow(clippy::too_many_arguments)]
pub fn readback_decapod_task_binding(
    repo_root: &Path,
    expected_repo_id: &str,
    task_id: &str,
    expected_subject_rev: &str,
    decision_id: &str,
    grant_id: Option<&str>,
    grant_active: bool,
    decapod_bin: Option<&Path>,
) -> CanonicalDecapodReadback {
    readback_decapod_task_binding_impl(
        repo_root,
        expected_repo_id,
        task_id,
        expected_subject_rev,
        decision_id,
        grant_id,
        grant_active,
        &list_decapod_todos_live(repo_root, None, decapod_bin),
        false,
    )
}

/// Strict canonical readback performing real local `decapod` CLI task readback plus
/// exact live Git `rev-parse HEAD` verification (required even if Git is unavailable) and
/// non-terminal task status gating. Never echoes a drifted caller-supplied revision when
/// live Git HEAD differs; fails closed on terminal statuses (`done`/`completed`/`closed`/`cancelled`/`archived`),
/// inactive grants, or observed Git HEAD drift.
#[allow(clippy::too_many_arguments)]
pub fn readback_decapod_task_binding_strict(
    repo_root: &Path,
    expected_repo_id: &str,
    task_id: &str,
    expected_subject_rev: &str,
    decision_id: &str,
    grant_id: Option<&str>,
    grant_active: bool,
    decapod_bin: Option<&Path>,
) -> CanonicalDecapodReadback {
    readback_decapod_task_binding_impl(
        repo_root,
        expected_repo_id,
        task_id,
        expected_subject_rev,
        decision_id,
        grant_id,
        grant_active,
        &list_decapod_todos_live(repo_root, None, decapod_bin),
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn readback_decapod_task_binding_impl(
    repo_root: &Path,
    expected_repo_id: &str,
    task_id: &str,
    expected_subject_rev: &str,
    decision_id: &str,
    grant_id: Option<&str>,
    grant_active: bool,
    live: &Result<DecapodTodoLiveList, DecapodTodoError>,
    strict_git_and_status: bool,
) -> CanonicalDecapodReadback {
    let expected_rev = expected_subject_rev.trim().to_string();
    let effective_rev = if strict_git_and_status {
        observe_git_head(repo_root).unwrap_or_default()
    } else {
        expected_rev.clone()
    };
    let normalized_grant = grant_id
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty());

    match live {
        Ok(list) => {
            if let Some(found) = list
                .items
                .iter()
                .map(|entry| &entry.record)
                .find(|t| t.id.trim() == task_id.trim())
            {
                if expected_rev.is_empty() {
                    return CanonicalDecapodReadback {
                        repo_id: expected_repo_id.trim().to_string(),
                        task_id: found.id.clone(),
                        subject_rev: effective_rev,
                        decision_id: decision_id.trim().to_string(),
                        grant_id: normalized_grant,
                        grant_active,
                        online_verified: false,
                        receipt_ref: None,
                        diagnostic: Some(
                            "Expected subject revision is empty; readback fails closed".to_string(),
                        ),
                    };
                }
                if strict_git_and_status && is_terminal_todo_status(&found.status) {
                    return CanonicalDecapodReadback {
                        repo_id: expected_repo_id.trim().to_string(),
                        task_id: found.id.clone(),
                        subject_rev: effective_rev,
                        decision_id: decision_id.trim().to_string(),
                        grant_id: normalized_grant,
                        grant_active,
                        online_verified: false,
                        receipt_ref: None,
                        diagnostic: Some(format!(
                            "Live Decapod todo '{}' is terminal (status={}); resume readback fails closed",
                            found.id, found.status
                        )),
                    };
                }
                if normalized_grant.is_some() && !grant_active {
                    return CanonicalDecapodReadback {
                        repo_id: expected_repo_id.trim().to_string(),
                        task_id: found.id.clone(),
                        subject_rev: effective_rev,
                        decision_id: decision_id.trim().to_string(),
                        grant_id: normalized_grant,
                        grant_active: false,
                        online_verified: false,
                        receipt_ref: None,
                        diagnostic: Some(format!(
                            "Required grant for Decapod todo '{}' is not active; readback fails closed",
                            found.id
                        )),
                    };
                }
                if strict_git_and_status && !effective_rev.eq_ignore_ascii_case(&expected_rev) {
                    let reason = if effective_rev.is_empty() {
                        "Live Git HEAD unavailable".to_owned()
                    } else {
                        format!(
                            "Observed git HEAD '{effective_rev}' does not match expected_subject_rev '{expected_rev}'"
                        )
                    };
                    return CanonicalDecapodReadback {
                        repo_id: expected_repo_id.trim().to_string(),
                        task_id: found.id.clone(),
                        subject_rev: effective_rev,
                        decision_id: decision_id.trim().to_string(),
                        grant_id: normalized_grant,
                        grant_active,
                        online_verified: false,
                        receipt_ref: None,
                        diagnostic: Some(format!("{reason}; readback fails closed")),
                    };
                }
                CanonicalDecapodReadback {
                    repo_id: expected_repo_id.trim().to_string(),
                    task_id: found.id.clone(),
                    subject_rev: effective_rev,
                    decision_id: decision_id.trim().to_string(),
                    grant_id: normalized_grant,
                    grant_active,
                    online_verified: true,
                    receipt_ref: Some(format!("decapod:todo:{}", found.id)),
                    diagnostic: Some(format!(
                        "Verified live Decapod todo '{}' (status={}) via local CLI readback",
                        found.id, found.status
                    )),
                }
            } else {
                CanonicalDecapodReadback {
                    repo_id: expected_repo_id.trim().to_string(),
                    task_id: task_id.trim().to_string(),
                    subject_rev: effective_rev,
                    decision_id: decision_id.trim().to_string(),
                    grant_id: normalized_grant,
                    grant_active,
                    online_verified: false,
                    receipt_ref: None,
                    diagnostic: Some(format!(
                        "Task '{task_id}' not found in live Decapod todo readback"
                    )),
                }
            }
        }
        Err(err) => CanonicalDecapodReadback {
            repo_id: expected_repo_id.trim().to_string(),
            task_id: task_id.trim().to_string(),
            subject_rev: effective_rev,
            decision_id: decision_id.trim().to_string(),
            grant_id: normalized_grant,
            grant_active,
            online_verified: false,
            receipt_ref: None,
            diagnostic: Some(format!("Decapod CLI readback unavailable/offline: {err}")),
        },
    }
}

/// Request parameters for fresh-agent resume admissibility verification.
pub struct ResumeVerificationRequest<'a> {
    pub agent_repo_id: &'a str,
    pub agent_task_id: &'a str,
    pub decision_id: &'a str,
    pub agent_subject_rev: &'a str,
    pub readback: &'a CanonicalDecapodReadback,
    pub now: &'a str,
}

/// Verdict emitted to a fresh governed agent attempting to resume paused work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeAdmissibilityVerdict {
    pub admissible: bool,
    pub decision_id: String,
    pub decision_revision: u32,
    pub repo_id: String,
    pub task_id: String,
    pub subject_rev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<DecisionContinuation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_receipt_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<DecisionResumeRejection>,
    pub verified_at: String,
}

/// JSON-serializable store for durable asynchronous human decisions surviving
/// absent UI/session, optional minimum-info notifications, fresh client retrieval,
/// and fail-closed fresh-agent resume verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableDecisionStore {
    pub schema_version: String,
    pub decisions: BTreeMap<String, DurableHumanDecision>,
    pub responses_by_decision: BTreeMap<String, HumanDecisionResponse>,
    pub consumed_response_ids: BTreeSet<String>,
    pub consumed_resumes: BTreeSet<String>,
    pub revoked_grants: BTreeSet<String>,
    /// Explicitly revoked human actors whose inspections, replies, and resumes fail closed (#49).
    #[serde(default)]
    pub revoked_actors: BTreeSet<String>,
    /// Superseded prior decision revisions preserved verbatim as audit/preview history (#49).
    #[serde(default)]
    pub decision_history: Vec<DurableHumanDecision>,
    #[serde(default)]
    pub notification_channels: Vec<NotificationChannelConfig>,
    #[serde(default)]
    pub emitted_notifications: Vec<MinimumInfoNotification>,
    #[serde(default)]
    pub emitted_notification_keys: BTreeSet<String>,
}

impl DurableDecisionStore {
    pub fn new() -> Self {
        Self {
            schema_version: DURABLE_HUMAN_DECISION_SCHEMA_V1.to_string(),
            ..Self::default()
        }
    }

    pub fn to_json_snapshot(&self) -> Result<String, UnattendedIntakeError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    pub fn from_json_snapshot(raw: &str) -> Result<Self, UnattendedIntakeError> {
        serde_json::from_str(raw)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), UnattendedIntakeError> {
        let json = self.to_json_snapshot()?;
        let _lock = open_decision_store_lock(path)?;
        write_json_atomic_locked(path, &json)
    }

    /// Writers replace the entire snapshot by atomic rename. Opening it once
    /// observes one complete generation without creating a lock or directory.
    pub fn load_from_path(path: &Path) -> Result<Self, UnattendedIntakeError> {
        let raw =
            fs::read_to_string(path).map_err(|err| UnattendedIntakeError::Io(err.to_string()))?;
        Self::from_json_snapshot(&raw)
    }

    /// Serializes a read-modify-write transaction on `path` under an exclusive OS file lock
    /// (`<path>.lock`) and atomic `sync_all` + `rename` so concurrent resume/response writers
    /// cannot lose consumed-resume fences or corrupt the durable JSON snapshot.
    pub fn update_locked<F, T>(path: &Path, mutate: F) -> Result<T, UnattendedIntakeError>
    where
        F: FnOnce(&mut Self) -> T,
    {
        let _lock = open_decision_store_lock(path)?;
        let original = match fs::read_to_string(path) {
            Ok(raw) => Some(Self::from_json_snapshot(&raw)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(UnattendedIntakeError::Io(err.to_string())),
        };
        let mut store = original.clone().unwrap_or_else(Self::new);
        let outcome = mutate(&mut store);
        // A refused operation must not replace or reformat an unchanged snapshot.
        if original.as_ref() != Some(&store) {
            write_json_atomic_locked(path, &store.to_json_snapshot()?)?;
        }
        Ok(outcome)
    }

    pub fn configure_notification_channel(
        &mut self,
        cfg: NotificationChannelConfig,
    ) -> Result<(), UnattendedIntakeError> {
        cfg.validate()?;
        if let Some(existing) = self
            .notification_channels
            .iter_mut()
            .find(|c| c.channel_id == cfg.channel_id)
        {
            *existing = cfg;
        } else {
            self.notification_channels.push(cfg);
        }
        Ok(())
    }

    pub fn revoke_grant(&mut self, grant_id: impl Into<String>) {
        let clean = sanitize_line(&grant_id.into());
        if clean.is_empty() {
            return;
        }
        self.revoked_grants.insert(clean.clone());
        for dec in self.decisions.values_mut() {
            if dec.required_grant_id.as_deref() == Some(clean.as_str()) {
                dec.status = DurableHumanDecisionStatus::Revoked;
            }
        }
    }

    /// Revokes an authorized human actor so neither inspection nor delayed replies or
    /// resume checks may disclose summaries or admit work for that actor (#49).
    pub fn revoke_actor(&mut self, actor: impl Into<String>) {
        let clean = sanitize_line(&actor.into());
        if clean.is_empty() {
            return;
        }
        self.revoked_actors.insert(clean.clone());
        for dec in self.decisions.values_mut() {
            dec.authorized_actors.remove(&clean);
        }
    }

    /// Read-only inspection of outstanding decisions filtered strictly to those `actor`
    /// is currently authorized to see (resolving access BEFORE returning even a summary).
    /// Inspection alone NEVER consumes work or mutates decision state (#49).
    pub fn inspect_outstanding_for_actor(
        &self,
        actor: &str,
        repo_filter: Option<&str>,
        now: &str,
    ) -> Vec<DurableHumanDecision> {
        let actor_clean = actor.trim();
        if actor_clean.is_empty() || self.revoked_actors.contains(actor_clean) {
            return Vec::new();
        }
        self.retrieve_outstanding(repo_filter, now)
            .into_iter()
            .filter(|dec| dec.authorized_actors.contains(actor_clean))
            .collect()
    }

    /// Records a genuine Decapod-returned human decision. Rejects machine-recoverable
    /// blockages fail-closed so routine work never introduces a human approval gate.
    /// Emits deduped minimum-info wake notifications ONLY to explicitly configured and
    /// enabled channels (empty when unconfigured), re-emitting if the decision materially
    /// changes (`decision_revision` / `content_sha256`).
    pub fn record_genuine_decision(
        &mut self,
        blockage: &BlockageClassification,
        mut decision: DurableHumanDecision,
        now: &str,
    ) -> Result<Vec<MinimumInfoNotification>, UnattendedIntakeError> {
        if !blockage.is_genuine_human() {
            return Err(UnattendedIntakeError::RoutineHumanGateForbidden(
                match blockage {
                    BlockageClassification::MachineRecoverable { reason, .. }
                    | BlockageClassification::GenuineHumanDecision { reason, .. } => reason.clone(),
                },
            ));
        }
        if !timestamp_is_plausible(now) {
            return Err(UnattendedIntakeError::InvalidConfig(format!(
                "invalid timestamp '{now}'"
            )));
        }
        decision.validate()?;
        decision.content_sha256 = decision.compute_content_sha256();
        decision.updated_at = now.trim().to_string();

        if let Some(existing) = self.decisions.get(&decision.decision_id) {
            if existing.content_sha256 == decision.content_sha256
                && existing.decision_revision == decision.decision_revision
            {
                // Idempotent duplicate registration: zero duplicate notifications.
                return Ok(Vec::new());
            }
            if decision.decision_revision <= existing.decision_revision {
                return Err(UnattendedIntakeError::InvalidDecisionRevision(format!(
                    "decision '{}' revision {} is not newer than existing revision {}",
                    decision.decision_id, decision.decision_revision, existing.decision_revision
                )));
            }
            // Preserve the old preview/revision in durable history as Superseded (#49).
            let mut archived = existing.clone();
            archived.status = DurableHumanDecisionStatus::Superseded;
            archived.updated_at = now.trim().to_string();
            self.decision_history.push(archived);
            // Decision materially changed -> invalidate any older response bound to prior revision.
            self.responses_by_decision.remove(&decision.decision_id);
        }

        let mut emitted = Vec::new();
        for ch in &self.notification_channels {
            if !ch.enabled {
                continue;
            }
            let dedupe_key = format!(
                "{}|{}|{}|{}",
                ch.channel_id,
                decision.decision_id,
                decision.decision_revision,
                decision.content_sha256
            );
            if self.emitted_notification_keys.contains(&dedupe_key) {
                continue;
            }
            let notif_id = format!("notif_{}", &sha256_hex(dedupe_key.as_bytes())[..16]);
            let summary_line = sanitize_digest_text(&format!(
                "[DECISION:REV{}] {} task={} repo={} expires={}: {}",
                decision.decision_revision,
                decision.decision_id,
                decision.subject.task_id,
                decision.subject.repo_id,
                decision.expires_at,
                truncate_chars(&decision.question, 100),
            ));
            let notif = MinimumInfoNotification {
                notification_id: notif_id,
                channel_id: ch.channel_id.clone(),
                adapter: ch.adapter.clone(),
                repo_id: decision.subject.repo_id.clone(),
                task_id: decision.subject.task_id.clone(),
                decision_id: decision.decision_id.clone(),
                decision_revision: decision.decision_revision,
                decision_sha256: decision.content_sha256.clone(),
                summary_line,
                emitted_at: now.trim().to_string(),
                is_wake_signal_only: true,
                grants_authority: false,
                claims_completion: false,
            };
            self.emitted_notification_keys.insert(dedupe_key);
            self.emitted_notifications.push(notif.clone());
            emitted.push(notif);
        }

        self.decisions
            .insert(decision.decision_id.clone(), decision);
        Ok(emitted)
    }

    /// Retrieves canonical outstanding non-expired decisions for a fresh UI or terminal
    /// client reconnecting after interruption/absent session.
    pub fn retrieve_outstanding(
        &self,
        repo_filter: Option<&str>,
        now: &str,
    ) -> Vec<DurableHumanDecision> {
        let filter_norm = repo_filter.map(normalize_repo_slug);
        let mut out: Vec<DurableHumanDecision> = self
            .decisions
            .values()
            .filter(|d| d.status == DurableHumanDecisionStatus::Outstanding)
            .filter(|d| !d.is_expired_at(now))
            .filter(|d| {
                d.required_grant_id
                    .as_deref()
                    .is_none_or(|g| !self.revoked_grants.contains(g))
            })
            .filter(|d| {
                filter_norm
                    .as_deref()
                    .is_none_or(|f| normalize_repo_slug(&d.subject.repo_id) == f)
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.subject
                .repo_id
                .cmp(&b.subject.repo_id)
                .then_with(|| a.subject.task_id.cmp(&b.subject.task_id))
                .then_with(|| a.decision_id.cmp(&b.decision_id))
        });
        out
    }

    /// Submits an authorized human response against a durable decision, rejecting
    /// duplicate/replayed, expired, foreign (repo/task/actor/rev), revoked-grant,
    /// out-of-order/superseded, offline/unverified, and secret-bearing payloads fail-closed.
    pub fn submit_response(
        &mut self,
        response: HumanDecisionResponse,
        now: &str,
    ) -> Result<(), DecisionResumeRejection> {
        if contains_sensitive_material(&response.rationale)
            || matches!(
                &response.kind,
                HumanDecisionResponseKind::ReviseScope { revised_scope }
                    if contains_sensitive_material(revised_scope)
            )
        {
            return Err(DecisionResumeRejection::SensitiveMaterialBlocked {
                field: "response".to_string(),
            });
        }
        if self.consumed_response_ids.contains(&response.response_id) {
            return Err(DecisionResumeRejection::DuplicateOrReplayedResponse {
                response_id: response.response_id,
            });
        }
        if !response.canonical_readback_verified {
            return Err(DecisionResumeRejection::OfflineOrUnverifiedReadback {
                reason: "response lacks canonical Decapod readback verification".to_string(),
            });
        }
        let Some(decision) = self.decisions.get_mut(&response.decision_id) else {
            return Err(DecisionResumeRejection::DecisionNotFound {
                decision_id: response.decision_id,
            });
        };
        if normalize_repo_slug(&decision.subject.repo_id) != normalize_repo_slug(&response.repo_id)
        {
            return Err(DecisionResumeRejection::ForeignRepo {
                expected_repo: decision.subject.repo_id.clone(),
                actual_repo: response.repo_id,
            });
        }
        if decision.subject.task_id.trim() != response.task_id.trim() {
            return Err(DecisionResumeRejection::ForeignTask {
                expected_task: decision.subject.task_id.clone(),
                actual_task: response.task_id,
            });
        }
        if decision.subject.subject_rev.trim() != response.subject_rev.trim() {
            return Err(DecisionResumeRejection::SubjectRevisionMismatch {
                expected_rev: decision.subject.subject_rev.clone(),
                actual_rev: response.subject_rev,
            });
        }
        if decision.decision_revision != response.decision_revision {
            return Err(DecisionResumeRejection::OutOfOrderOrSuperseded {
                expected_revision: decision.decision_revision,
                actual_revision: response.decision_revision,
            });
        }
        if self.revoked_actors.contains(response.actor.trim())
            || !decision.authorized_actors.contains(response.actor.trim())
        {
            return Err(DecisionResumeRejection::ForeignActor {
                actor: response.actor,
                authority: decision.authority.clone(),
            });
        }
        if let Some(ref req_grant) = decision.required_grant_id {
            if self.revoked_grants.contains(req_grant) {
                decision.status = DurableHumanDecisionStatus::Revoked;
                return Err(DecisionResumeRejection::RevokedGrant {
                    grant_id: req_grant.clone(),
                });
            }
            if response.grant_id.as_deref().map(str::trim) != Some(req_grant.as_str()) {
                return Err(DecisionResumeRejection::RevokedGrant {
                    grant_id: response
                        .grant_id
                        .unwrap_or_else(|| "missing_required_grant".to_string()),
                });
            }
        } else if let Some(ref g) = response.grant_id
            && self.revoked_grants.contains(g.trim())
        {
            return Err(DecisionResumeRejection::RevokedGrant {
                grant_id: g.clone(),
            });
        }
        if decision.is_expired_at(now) || decision.is_expired_at(&response.responded_at) {
            decision.status = DurableHumanDecisionStatus::Expired;
            return Err(DecisionResumeRejection::Expired {
                decision_id: decision.decision_id.clone(),
                expires_at: decision.expires_at.clone(),
                now: now.to_string(),
            });
        }
        if decision.status != DurableHumanDecisionStatus::Outstanding {
            return Err(DecisionResumeRejection::DecisionNotActionable {
                status: decision.status,
            });
        }

        match &response.kind {
            HumanDecisionResponseKind::Approve => {
                decision.status = DurableHumanDecisionStatus::RespondedApproved;
            }
            HumanDecisionResponseKind::ReviseScope { revised_scope } => {
                let clean = sanitize_line(&redact_secrets(revised_scope));
                if !clean.is_empty() {
                    decision.scope = clean.clone();
                    decision.continuation.allowed_scope = vec![clean];
                }
                decision.status = DurableHumanDecisionStatus::RespondedApproved;
            }
            HumanDecisionResponseKind::Deny => {
                decision.status = DurableHumanDecisionStatus::RespondedDenied;
            }
        }
        decision.updated_at = response.responded_at.clone();
        self.consumed_response_ids
            .insert(response.response_id.clone());
        self.responses_by_decision
            .insert(decision.decision_id.clone(), response);
        Ok(())
    }

    /// Pure read-only verification gate checked by a fresh governed agent before
    /// resuming work. Enforces exact `(task_id, decision_id, subject_rev, repo_id, grant)`
    /// binding and canonical Decapod readback, rejecting duplicate/replayed, expired,
    /// denied, foreign, revoked-grant, out-of-order/superseded, and offline responses.
    pub fn verify_resume_admissibility(
        &self,
        req: &ResumeVerificationRequest<'_>,
    ) -> ResumeAdmissibilityVerdict {
        let reject = |rejection: DecisionResumeRejection,
                      decision_revision: u32|
         -> ResumeAdmissibilityVerdict {
            ResumeAdmissibilityVerdict {
                admissible: false,
                decision_id: req.decision_id.to_string(),
                decision_revision,
                repo_id: req.agent_repo_id.to_string(),
                task_id: req.agent_task_id.to_string(),
                subject_rev: req.agent_subject_rev.to_string(),
                continuation: None,
                canonical_receipt_ref: None,
                rejection: Some(rejection),
                verified_at: req.now.to_string(),
            }
        };

        if !req.readback.online_verified {
            return reject(
                DecisionResumeRejection::OfflineOrUnverifiedReadback {
                    reason: req
                        .readback
                        .diagnostic
                        .clone()
                        .unwrap_or_else(|| "Decapod readback is offline or unverified".to_string()),
                },
                0,
            );
        }

        let Some(decision) = self.decisions.get(req.decision_id) else {
            return reject(
                DecisionResumeRejection::DecisionNotFound {
                    decision_id: req.decision_id.to_string(),
                },
                0,
            );
        };
        let rev = decision.decision_revision;

        if req.readback.decision_id.trim() != decision.decision_id.trim() {
            return reject(
                DecisionResumeRejection::DecisionNotFound {
                    decision_id: req.readback.decision_id.clone(),
                },
                rev,
            );
        }
        if normalize_repo_slug(req.agent_repo_id) != normalize_repo_slug(&decision.subject.repo_id)
        {
            return reject(
                DecisionResumeRejection::ForeignRepo {
                    expected_repo: decision.subject.repo_id.clone(),
                    actual_repo: req.agent_repo_id.to_string(),
                },
                rev,
            );
        }
        if normalize_repo_slug(&req.readback.repo_id)
            != normalize_repo_slug(&decision.subject.repo_id)
        {
            return reject(
                DecisionResumeRejection::ForeignRepo {
                    expected_repo: decision.subject.repo_id.clone(),
                    actual_repo: req.readback.repo_id.clone(),
                },
                rev,
            );
        }
        if req.agent_task_id.trim() != decision.subject.task_id.trim() {
            return reject(
                DecisionResumeRejection::ForeignTask {
                    expected_task: decision.subject.task_id.clone(),
                    actual_task: req.agent_task_id.to_string(),
                },
                rev,
            );
        }
        if req.readback.task_id.trim() != decision.subject.task_id.trim() {
            return reject(
                DecisionResumeRejection::ForeignTask {
                    expected_task: decision.subject.task_id.clone(),
                    actual_task: req.readback.task_id.clone(),
                },
                rev,
            );
        }
        if req.agent_subject_rev.trim() != decision.subject.subject_rev.trim() {
            return reject(
                DecisionResumeRejection::SubjectRevisionMismatch {
                    expected_rev: decision.subject.subject_rev.clone(),
                    actual_rev: req.agent_subject_rev.to_string(),
                },
                rev,
            );
        }
        if req.readback.subject_rev.trim() != decision.subject.subject_rev.trim() {
            return reject(
                DecisionResumeRejection::SubjectRevisionMismatch {
                    expected_rev: decision.subject.subject_rev.clone(),
                    actual_rev: req.readback.subject_rev.clone(),
                },
                rev,
            );
        }

        // Grant revocation & active check.
        if let Some(ref req_grant) = decision.required_grant_id {
            if self.revoked_grants.contains(req_grant)
                || !req.readback.grant_active
                || req.readback.grant_id.as_deref().map(str::trim) != Some(req_grant.as_str())
            {
                return reject(
                    DecisionResumeRejection::RevokedGrant {
                        grant_id: req_grant.clone(),
                    },
                    rev,
                );
            }
        } else if !req.readback.grant_active {
            return reject(
                DecisionResumeRejection::RevokedGrant {
                    grant_id: req
                        .readback
                        .grant_id
                        .clone()
                        .unwrap_or_else(|| "inactive_grant".to_string()),
                },
                rev,
            );
        }

        if decision.is_expired_at(req.now) {
            return reject(
                DecisionResumeRejection::Expired {
                    decision_id: decision.decision_id.clone(),
                    expires_at: decision.expires_at.clone(),
                    now: req.now.to_string(),
                },
                rev,
            );
        }

        let Some(response) = self.responses_by_decision.get(&decision.decision_id) else {
            return reject(
                DecisionResumeRejection::NoResponseRecorded {
                    decision_id: decision.decision_id.clone(),
                },
                rev,
            );
        };

        if response.decision_revision != decision.decision_revision {
            return reject(
                DecisionResumeRejection::OutOfOrderOrSuperseded {
                    expected_revision: decision.decision_revision,
                    actual_revision: response.decision_revision,
                },
                rev,
            );
        }
        if !response.canonical_readback_verified {
            return reject(
                DecisionResumeRejection::OfflineOrUnverifiedReadback {
                    reason: "recorded response is not canonical-readback verified".to_string(),
                },
                rev,
            );
        }
        if self.revoked_actors.contains(response.actor.trim())
            || !decision.authorized_actors.contains(response.actor.trim())
        {
            return reject(
                DecisionResumeRejection::ForeignActor {
                    actor: response.actor.clone(),
                    authority: decision.authority.clone(),
                },
                rev,
            );
        }
        if matches!(response.kind, HumanDecisionResponseKind::Deny)
            || decision.status == DurableHumanDecisionStatus::RespondedDenied
        {
            return reject(
                DecisionResumeRejection::DeniedByHuman {
                    decision_id: decision.decision_id.clone(),
                    actor: response.actor.clone(),
                },
                rev,
            );
        }
        if decision.status != DurableHumanDecisionStatus::RespondedApproved {
            return reject(
                DecisionResumeRejection::DecisionNotActionable {
                    status: decision.status,
                },
                rev,
            );
        }
        if self.consumed_resumes.contains(&response.response_id) {
            return reject(
                DecisionResumeRejection::DuplicateOrReplayedResponse {
                    response_id: response.response_id.clone(),
                },
                rev,
            );
        }

        ResumeAdmissibilityVerdict {
            admissible: true,
            decision_id: decision.decision_id.clone(),
            decision_revision: decision.decision_revision,
            repo_id: decision.subject.repo_id.clone(),
            task_id: decision.subject.task_id.clone(),
            subject_rev: decision.subject.subject_rev.clone(),
            continuation: Some(decision.continuation.clone()),
            canonical_receipt_ref: req
                .readback
                .receipt_ref
                .clone()
                .or_else(|| response.canonical_receipt_ref.clone()),
            rejection: None,
            verified_at: req.now.to_string(),
        }
    }

    /// Verifies admissibility and atomically marks the response consumed for resume
    /// so a replayed resume attempt fails closed with `DuplicateOrReplayedResponse`.
    pub fn admit_and_consume_resume(
        &mut self,
        req: &ResumeVerificationRequest<'_>,
    ) -> ResumeAdmissibilityVerdict {
        let verdict = self.verify_resume_admissibility(req);
        if verdict.admissible
            && let Some(resp) = self.responses_by_decision.get(req.decision_id)
        {
            self.consumed_resumes.insert(resp.response_id.clone());
        }
        verdict
    }
}

// ============================================================================
// 4. Opt-In Pinned-Cursor Return-to-Work Evidence Digest
//    (bounded-unattended-work-20261224)
// ============================================================================

/// Pinned observation cursor anchoring a return-to-work digest to a concrete point
/// in canonical receipts without inventing a new state store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedObservationCursor {
    pub cursor_id: String,
    pub repo_id: String,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_watermark: Option<u64>,
    pub receipt_count: usize,
}

/// Section 2 item: outstanding human-only decision or genuine external prerequisite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestOutstandingDecision {
    pub kind: String,
    pub id: String,
    pub decision_revision: u32,
    pub repo_id: String,
    pub task_id: String,
    pub subject_rev: String,
    pub scope: String,
    pub authority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consequence: Option<String>,
}

/// Section 3 item: materially changed scope derived strictly from canonical receipts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestScopeChange {
    pub repo_id: String,
    pub intent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_rev: Option<String>,
    pub changed_paths_or_scope: Vec<String>,
    pub summary: String,
}

/// Section 4 item: blocked disposition derived strictly from current canonical state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestBlockedDisposition {
    pub repo_id: String,
    pub intent_id: String,
    pub operational_state: OperationalState,
    pub proof_state: AuthoritativeProofState,
    pub reason: String,
    pub requires_human_action: bool,
}

/// Section 5 item: exact externally verified outcome or observation publication reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestVerifiedOutcomeRef {
    pub repo_id: String,
    pub intent_id: String,
    pub commit_sha: String,
    pub receipt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_obligation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_disposition: Option<ObservationPublicationDisposition>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    pub readback_verified: bool,
}

/// Section 6 item: missing, stale, partial, unsupported, or unknown coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestCoverageGap {
    pub repo_id: String,
    pub intent_id: String,
    pub coverage_status: ObservationCoverageStatus,
    pub freshness: SourceFreshness,
    pub detail: String,
}

/// Canonical knowledge-state classification for optional additive digest deltas (#49).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeStateKind {
    Accepted,
    Provisional,
    Superseded,
    Withdrawn,
}

impl KnowledgeStateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Provisional => "provisional",
            Self::Superseded => "superseded",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Optional additive section item: knowledge-state delta derived strictly from
/// read-only supervisory receipts (#49).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestKnowledgeStateDelta {
    pub repo_id: String,
    pub knowledge_id: String,
    pub state: KnowledgeStateKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_state: Option<KnowledgeStateKind>,
    pub receipt_ref: String,
    pub summary: String,
    pub observed_at: String,
}

/// Optional additive section item: governing-surface proposal derived strictly
/// from read-only supervisory receipts (`grants_authority` must always be `false`, #49).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestGoverningSurfaceProposal {
    pub repo_id: String,
    pub proposal_id: String,
    pub target_surface: String,
    pub status: String,
    pub receipt_ref: String,
    pub summary: String,
    pub observed_at: String,
    pub grants_authority: bool,
}

/// Opt-in return-to-work evidence digest derived strictly from current canonical
/// receipts (`&[IntentProjection]` + `&DurableDecisionStore`).
///
/// Strictly wake/attention signal only: NEVER authorizes work, NEVER claims
/// completion, NEVER includes raw transcripts, credentials, sensitive source
/// excerpts, or per-worker chatter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnToWorkDigest {
    pub schema_version: String,
    pub pinned_cursor: PinnedObservationCursor,
    pub outstanding_human_decisions: Vec<DigestOutstandingDecision>,
    pub materially_changed_scope: Vec<DigestScopeChange>,
    pub blocked_dispositions: Vec<DigestBlockedDisposition>,
    pub verified_outcome_refs: Vec<DigestVerifiedOutcomeRef>,
    pub missing_or_unknown_coverage: Vec<DigestCoverageGap>,
    /// Optional additive canonical knowledge-state deltas from read-only supervisory receipts (#49).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knowledge_state_deltas: Vec<DigestKnowledgeStateDelta>,
    /// Optional additive governing-surface proposals from read-only supervisory receipts (#49).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub governing_surface_proposals: Vec<DigestGoverningSurfaceProposal>,
    pub canonical_digest_sha256: String,
    pub decision_fingerprint_sha256: String,
    pub is_wake_signal_only: bool,
    pub grants_authority: bool,
    pub claims_completion: bool,
}

impl ReturnToWorkDigest {
    /// Derives all 6 required digest sections strictly from canonical receipts and
    /// durable human decisions, scrubbing secrets and omitting per-worker chatter
    /// and raw transcripts.
    pub fn from_canonical_receipts(
        cursor: PinnedObservationCursor,
        projections: &[IntentProjection],
        decisions: &DurableDecisionStore,
        now: &str,
    ) -> Result<Self, UnattendedIntakeError> {
        if contains_sensitive_material(&cursor.cursor_id)
            || contains_sensitive_material(&cursor.repo_id)
        {
            return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                "pinned_cursor".to_string(),
            ));
        }

        let scope = normalize_repo_slug(&cursor.repo_id);
        if scope.is_empty()
            || projections.iter().any(|p| {
                p.repo_id
                    .as_deref()
                    .is_some_and(|id| normalize_repo_slug(id) != scope)
            })
        {
            return Err(UnattendedIntakeError::InvalidConfig(
                "digest requires one pinned repository".into(),
            ));
        }
        // Section 2: Outstanding human-only decisions & genuine external prerequisites.
        let mut outstanding_human_decisions = Vec::new();
        for dec in decisions.retrieve_outstanding(Some(&cursor.repo_id), now) {
            outstanding_human_decisions.push(DigestOutstandingDecision {
                kind: "human_decision".to_string(),
                id: dec.decision_id,
                decision_revision: dec.decision_revision,
                repo_id: dec.subject.repo_id,
                task_id: dec.subject.task_id,
                subject_rev: dec.subject.subject_rev,
                scope: sanitize_digest_text(&dec.scope),
                authority: sanitize_digest_text(&dec.authority),
                expires_at: Some(dec.expires_at),
                summary: sanitize_digest_text(&dec.question),
                consequence: Some(sanitize_digest_text(&dec.consequence)),
            });
        }
        for proj in projections {
            let repo_id = proj
                .repo_id
                .clone()
                .unwrap_or_else(|| cursor.repo_id.clone());
            let task_id = proj
                .custody
                .todo
                .as_ref()
                .map(|t| t.id.clone())
                .unwrap_or_else(|| proj.intent_id.clone());
            let subject_rev = proj
                .commit_sha
                .clone()
                .or_else(|| proj.accepted_rev.clone())
                .unwrap_or_else(|| "unknown".to_string());
            for ext in &proj.external_blockers {
                if ext.resolved {
                    continue;
                }
                outstanding_human_decisions.push(DigestOutstandingDecision {
                    kind: "external_prerequisite".to_string(),
                    id: ext
                        .canonical_blocker_id
                        .clone()
                        .unwrap_or_else(|| ext.blocker_id.clone()),
                    decision_revision: 1,
                    repo_id: repo_id.clone(),
                    task_id: task_id.clone(),
                    subject_rev: subject_rev.clone(),
                    scope: sanitize_digest_text(&ext.kind),
                    authority: "external_prerequisite".to_string(),
                    expires_at: None,
                    summary: sanitize_digest_text(&format!("{}: {}", ext.prerequisite, ext.reason)),
                    consequence: None,
                });
            }
        }
        outstanding_human_decisions.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.repo_id.cmp(&b.repo_id))
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.decision_revision.cmp(&b.decision_revision))
        });

        // Section 3: Materially changed scope (touched non-sensitive paths, contract transitions,
        // context renewals; NEVER assistant conversation turns or per-worker chatter).
        let mut materially_changed_scope = Vec::new();
        for proj in projections {
            let repo_id = proj
                .repo_id
                .clone()
                .unwrap_or_else(|| cursor.repo_id.clone());
            let mut safe_paths: BTreeSet<String> = BTreeSet::new();
            for path in &proj.custody.touched_files {
                if !is_sensitive_path(path) && !contains_sensitive_material(path) {
                    safe_paths.insert(sanitize_line(path));
                }
            }
            for tr in &proj.contract_transitions {
                if !is_sensitive_path(&tr.scope) && !contains_sensitive_material(&tr.scope) {
                    safe_paths.insert(sanitize_line(&tr.scope));
                }
            }
            for ren in &proj.context_renewals {
                for p in &ren.path_scope {
                    if !is_sensitive_path(p) && !contains_sensitive_material(p) {
                        safe_paths.insert(sanitize_line(p));
                    }
                }
            }
            if !safe_paths.is_empty() || !proj.contract_transitions.is_empty() {
                let summary = if let Some(tr) = proj.contract_transitions.last() {
                    sanitize_digest_text(&format!(
                        "Contract transition '{}' ({}): {}",
                        tr.transition_id, tr.disposition, tr.summary
                    ))
                } else {
                    format!(
                        "{} tracked path(s) modified under governed custody",
                        safe_paths.len()
                    )
                };
                materially_changed_scope.push(DigestScopeChange {
                    repo_id,
                    intent_id: proj.intent_id.clone(),
                    task_id: proj.custody.todo.as_ref().map(|t| t.id.clone()),
                    subject_rev: proj
                        .commit_sha
                        .clone()
                        .or_else(|| proj.accepted_rev.clone()),
                    changed_paths_or_scope: safe_paths.into_iter().collect(),
                    summary,
                });
            }
        }
        materially_changed_scope.sort_by(|a, b| {
            a.repo_id
                .cmp(&b.repo_id)
                .then_with(|| a.intent_id.cmp(&b.intent_id))
        });

        // Section 4: Blocked dispositions.
        let mut blocked_dispositions = Vec::new();
        for proj in projections {
            let repo_id = proj
                .repo_id
                .clone()
                .unwrap_or_else(|| cursor.repo_id.clone());
            let is_blocked = matches!(
                proj.operational_state,
                OperationalState::ExternalBlocker | OperationalState::DeniedOrInvalidOperation
            ) || matches!(
                proj.status,
                IntentStatus::Blocked
                    | IntentStatus::ExternalBlocker
                    | IntentStatus::DeniedOrInvalidOperation
                    | IntentStatus::Failed
                    | IntentStatus::Conflicting
            ) || proj.proof_state == AuthoritativeProofState::Blocked
                || !proj.custody.blockers.is_empty()
                || proj.has_unresolved_external_blocker();

            if is_blocked {
                let reason = proj
                    .external_blockers
                    .iter()
                    .find(|b| !b.resolved)
                    .map(|b| format!("{}: {}", b.prerequisite, b.reason))
                    .or_else(|| proj.custody.blockers.first().map(|b| b.cause.clone()))
                    .or_else(|| proj.denied_actions.last().map(|d| d.reason.clone()))
                    .unwrap_or_else(|| proj.attention.label().to_string());
                blocked_dispositions.push(DigestBlockedDisposition {
                    repo_id,
                    intent_id: proj.intent_id.clone(),
                    operational_state: proj.operational_state,
                    proof_state: proj.proof_state,
                    reason: sanitize_digest_text(&reason),
                    requires_human_action: proj.has_unresolved_external_blocker()
                        || proj.operational_state == OperationalState::ExternalBlocker,
                });
            }
        }
        blocked_dispositions.sort_by(|a, b| {
            a.repo_id
                .cmp(&b.repo_id)
                .then_with(|| a.intent_id.cmp(&b.intent_id))
        });

        // Section 5: Exact externally verified outcome / publication references.
        let mut verified_outcome_refs = Vec::new();
        for proj in projections {
            let repo_id = proj
                .repo_id
                .clone()
                .unwrap_or_else(|| cursor.repo_id.clone());
            let verified_delivery = proj.is_verified_delivery();
            let verified_pub = proj.observation_publication.as_ref().filter(|p| {
                p.readback_verified
                    && p.disposition.is_verified()
                    && proj.commit_sha.as_ref() == Some(&p.commit_sha)
                    && p.repo_id
                        .as_deref()
                        .is_none_or(|id| normalize_repo_slug(id) == scope)
            });

            if verified_delivery && let Some(ref rcpt) = proj.validation_receipt {
                let mut ev_refs: Vec<String> = verified_pub
                    .map(|p| {
                        p.evidence_refs
                            .iter()
                            .filter(|r| !is_sensitive_path(r) && !contains_sensitive_material(r))
                            .map(|r| sanitize_line(r))
                            .collect()
                    })
                    .unwrap_or_default();
                ev_refs.sort();
                ev_refs.dedup();
                verified_outcome_refs.push(DigestVerifiedOutcomeRef {
                    repo_id,
                    intent_id: proj.intent_id.clone(),
                    commit_sha: rcpt.candidate_sha.clone(),
                    receipt_id: rcpt.receipt_id.clone(),
                    receipt_sha256: rcpt.receipt_sha256.clone(),
                    publication_obligation_id: verified_pub.map(|p| p.obligation_id.clone()),
                    publication_disposition: verified_pub.map(|p| p.disposition),
                    evidence_refs: ev_refs,
                    readback_verified: true,
                });
            } else if let Some(pub_state) = verified_pub {
                let mut ev_refs: Vec<String> = pub_state
                    .evidence_refs
                    .iter()
                    .filter(|r| !is_sensitive_path(r) && !contains_sensitive_material(r))
                    .map(|r| sanitize_line(r))
                    .collect();
                ev_refs.sort();
                ev_refs.dedup();
                verified_outcome_refs.push(DigestVerifiedOutcomeRef {
                    repo_id,
                    intent_id: proj.intent_id.clone(),
                    commit_sha: pub_state.commit_sha.clone(),
                    receipt_id: pub_state.obligation_id.clone(),
                    receipt_sha256: None,
                    publication_obligation_id: Some(pub_state.obligation_id.clone()),
                    publication_disposition: Some(pub_state.disposition),
                    evidence_refs: ev_refs,
                    readback_verified: pub_state.readback_verified,
                });
            }
        }
        verified_outcome_refs.sort_by(|a, b| {
            a.repo_id
                .cmp(&b.repo_id)
                .then_with(|| a.intent_id.cmp(&b.intent_id))
                .then_with(|| a.receipt_id.cmp(&b.receipt_id))
        });

        // Section 6: Missing or unknown coverage.
        let mut missing_or_unknown_coverage = Vec::new();
        if projections.is_empty() {
            missing_or_unknown_coverage.push(DigestCoverageGap {
                repo_id: cursor.repo_id.clone(),
                intent_id: "(none)".to_string(),
                coverage_status: ObservationCoverageStatus::Unknown,
                freshness: SourceFreshness::Unknown,
                detail: "No canonical intent projections observed at pinned cursor".to_string(),
            });
        }
        for proj in projections {
            let repo_id = proj
                .repo_id
                .clone()
                .unwrap_or_else(|| cursor.repo_id.clone());
            let pub_cov = proj
                .observation_publication
                .as_ref()
                .map(|p| p.coverage)
                .unwrap_or(ObservationCoverageStatus::Unknown);
            let mut gap_reasons = Vec::new();
            match &proj.freshness {
                SourceFreshness::Fresh => {}
                SourceFreshness::Stale { age_seconds } => {
                    gap_reasons.push(format!("source stale ({age_seconds}s)"));
                }
                SourceFreshness::Unavailable { reason } => {
                    gap_reasons.push(format!(
                        "source unavailable ({})",
                        sanitize_digest_text(reason)
                    ));
                }
                SourceFreshness::Unknown => {
                    gap_reasons.push("source freshness unknown".to_string());
                }
            }
            if proj.proof_stale_vs_head {
                gap_reasons.push("proof stale relative to HEAD".to_string());
            }
            if matches!(
                proj.authority,
                AuthorityState::Unavailable
                    | AuthorityState::Conflicting
                    | AuthorityState::NotProvided
            ) {
                gap_reasons.push(format!("authority={}", proj.authority.label()));
            }
            if pub_cov != ObservationCoverageStatus::Complete
                && proj.observation_publication.is_some()
            {
                gap_reasons.push(format!("publication coverage={}", pub_cov.as_str()));
            }
            if !proj.unknown_events.is_empty() {
                gap_reasons.push(format!("{} unknown event(s)", proj.unknown_events.len()));
            }
            if !gap_reasons.is_empty() {
                let effective_cov = if proj.observation_publication.is_some() {
                    pub_cov
                } else if matches!(proj.freshness, SourceFreshness::Stale { .. })
                    || proj.proof_stale_vs_head
                {
                    ObservationCoverageStatus::Stale
                } else if !proj.unknown_events.is_empty() {
                    ObservationCoverageStatus::Partial
                } else {
                    ObservationCoverageStatus::Unknown
                };
                missing_or_unknown_coverage.push(DigestCoverageGap {
                    repo_id,
                    intent_id: proj.intent_id.clone(),
                    coverage_status: effective_cov,
                    freshness: proj.freshness.clone(),
                    detail: sanitize_digest_text(&gap_reasons.join("; ")),
                });
            }
        }
        missing_or_unknown_coverage.sort_by(|a, b| {
            a.repo_id
                .cmp(&b.repo_id)
                .then_with(|| a.intent_id.cmp(&b.intent_id))
        });

        let decision_json = serde_json::to_string(&outstanding_human_decisions)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?;
        let decision_fingerprint_sha256 = sha256_hex(decision_json.as_bytes());

        let mut digest = Self {
            schema_version: RETURN_TO_WORK_DIGEST_SCHEMA_V1.to_string(),
            pinned_cursor: cursor,
            outstanding_human_decisions,
            materially_changed_scope,
            blocked_dispositions,
            verified_outcome_refs,
            missing_or_unknown_coverage,
            knowledge_state_deltas: Vec::new(),
            governing_surface_proposals: Vec::new(),
            canonical_digest_sha256: String::new(),
            decision_fingerprint_sha256,
            is_wake_signal_only: true,
            grants_authority: false,
            claims_completion: false,
        };
        digest.canonical_digest_sha256 = digest.compute_canonical_digest_sha256()?;
        digest.validate_clean()?;
        Ok(digest)
    }

    /// Populates optional additive `knowledge_state_deltas` and
    /// `governing_surface_proposals` strictly from read-only supervisory receipts,
    /// enforcing single-repo scope, required canonical `receipt_ref`, zero authority
    /// escalation, `FORBIDDEN_DIGEST_TEXT_MARKERS`, and secret scrubbing fail-closed (#49).
    pub fn with_supervisory_additions(
        mut self,
        knowledge_state_deltas: Vec<DigestKnowledgeStateDelta>,
        governing_surface_proposals: Vec<DigestGoverningSurfaceProposal>,
    ) -> Result<Self, UnattendedIntakeError> {
        let scope = normalize_repo_slug(&self.pinned_cursor.repo_id);

        let mut clean_deltas = Vec::with_capacity(knowledge_state_deltas.len());
        for delta in knowledge_state_deltas {
            if normalize_repo_slug(&delta.repo_id) != scope {
                return Err(UnattendedIntakeError::InvalidConfig(format!(
                    "knowledge_state_delta '{}' repo '{}' does not match pinned repo '{}'",
                    delta.knowledge_id, delta.repo_id, self.pinned_cursor.repo_id
                )));
            }
            if delta.knowledge_id.trim().is_empty() || delta.receipt_ref.trim().is_empty() {
                return Err(UnattendedIntakeError::InvalidConfig(
                    "knowledge_state_delta requires non-empty knowledge_id and supervisory receipt_ref"
                        .to_string(),
                ));
            }
            if !timestamp_is_plausible(&delta.observed_at) {
                return Err(UnattendedIntakeError::InvalidConfig(format!(
                    "knowledge_state_delta '{}' has invalid observed_at '{}'",
                    delta.knowledge_id, delta.observed_at
                )));
            }
            if contains_sensitive_material(&delta.summary)
                || contains_sensitive_material(&delta.receipt_ref)
                || contains_sensitive_material(&delta.knowledge_id)
                || contains_forbidden_digest_markers(&delta.summary)
            {
                return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                    "knowledge_state_deltas".to_string(),
                ));
            }
            clean_deltas.push(DigestKnowledgeStateDelta {
                repo_id: sanitize_line(&delta.repo_id),
                knowledge_id: sanitize_line(&delta.knowledge_id),
                state: delta.state,
                prior_state: delta.prior_state,
                receipt_ref: sanitize_line(&delta.receipt_ref),
                summary: sanitize_digest_text(&delta.summary),
                observed_at: delta.observed_at.trim().to_string(),
            });
        }
        clean_deltas.sort_by(|a, b| {
            a.repo_id
                .cmp(&b.repo_id)
                .then_with(|| a.knowledge_id.cmp(&b.knowledge_id))
                .then_with(|| a.state.cmp(&b.state))
                .then_with(|| a.receipt_ref.cmp(&b.receipt_ref))
        });

        let mut clean_proposals = Vec::with_capacity(governing_surface_proposals.len());
        for prop in governing_surface_proposals {
            if prop.grants_authority {
                return Err(UnattendedIntakeError::AuthorityEscalationRejected(format!(
                    "governing_surface_proposal '{}' cannot set grants_authority = true",
                    prop.proposal_id
                )));
            }
            if normalize_repo_slug(&prop.repo_id) != scope {
                return Err(UnattendedIntakeError::InvalidConfig(format!(
                    "governing_surface_proposal '{}' repo '{}' does not match pinned repo '{}'",
                    prop.proposal_id, prop.repo_id, self.pinned_cursor.repo_id
                )));
            }
            if prop.proposal_id.trim().is_empty()
                || prop.target_surface.trim().is_empty()
                || prop.receipt_ref.trim().is_empty()
            {
                return Err(UnattendedIntakeError::InvalidConfig(
                    "governing_surface_proposal requires non-empty proposal_id, target_surface, and supervisory receipt_ref"
                        .to_string(),
                ));
            }
            if !timestamp_is_plausible(&prop.observed_at) {
                return Err(UnattendedIntakeError::InvalidConfig(format!(
                    "governing_surface_proposal '{}' has invalid observed_at '{}'",
                    prop.proposal_id, prop.observed_at
                )));
            }
            if is_sensitive_path(&prop.target_surface)
                || contains_sensitive_material(&prop.target_surface)
                || contains_sensitive_material(&prop.summary)
                || contains_sensitive_material(&prop.receipt_ref)
                || contains_forbidden_digest_markers(&prop.summary)
            {
                return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                    "governing_surface_proposals".to_string(),
                ));
            }
            clean_proposals.push(DigestGoverningSurfaceProposal {
                repo_id: sanitize_line(&prop.repo_id),
                proposal_id: sanitize_line(&prop.proposal_id),
                target_surface: sanitize_line(&prop.target_surface),
                status: sanitize_line(&prop.status),
                receipt_ref: sanitize_line(&prop.receipt_ref),
                summary: sanitize_digest_text(&prop.summary),
                observed_at: prop.observed_at.trim().to_string(),
                grants_authority: false,
            });
        }
        clean_proposals.sort_by(|a, b| {
            a.repo_id
                .cmp(&b.repo_id)
                .then_with(|| a.proposal_id.cmp(&b.proposal_id))
                .then_with(|| a.target_surface.cmp(&b.target_surface))
        });

        self.knowledge_state_deltas = clean_deltas;
        self.governing_surface_proposals = clean_proposals;
        self.canonical_digest_sha256 = self.compute_canonical_digest_sha256()?;
        self.validate_clean()?;
        Ok(self)
    }

    pub fn compute_canonical_digest_sha256(&self) -> Result<String, UnattendedIntakeError> {
        let mut map = serde_json::Map::new();
        map.insert(
            "schema_version".to_string(),
            serde_json::to_value(&self.schema_version)
                .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
        );
        map.insert(
            "pinned_cursor".to_string(),
            serde_json::to_value(&self.pinned_cursor)
                .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
        );
        map.insert(
            "outstanding_human_decisions".to_string(),
            serde_json::to_value(&self.outstanding_human_decisions)
                .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
        );
        map.insert(
            "materially_changed_scope".to_string(),
            serde_json::to_value(&self.materially_changed_scope)
                .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
        );
        map.insert(
            "blocked_dispositions".to_string(),
            serde_json::to_value(&self.blocked_dispositions)
                .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
        );
        map.insert(
            "verified_outcome_refs".to_string(),
            serde_json::to_value(&self.verified_outcome_refs)
                .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
        );
        map.insert(
            "missing_or_unknown_coverage".to_string(),
            serde_json::to_value(&self.missing_or_unknown_coverage)
                .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
        );
        if !self.knowledge_state_deltas.is_empty() {
            map.insert(
                "knowledge_state_deltas".to_string(),
                serde_json::to_value(&self.knowledge_state_deltas)
                    .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
            );
        }
        if !self.governing_surface_proposals.is_empty() {
            map.insert(
                "governing_surface_proposals".to_string(),
                serde_json::to_value(&self.governing_surface_proposals)
                    .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?,
            );
        }
        let raw = serde_json::to_string(&Value::Object(map))
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?;
        Ok(sha256_hex(raw.as_bytes()))
    }

    /// Fail-closed check ensuring the digest remains wake-signal only, non-authorizing,
    /// non-completion-claiming, and free of credentials, raw transcripts, or sensitive source.
    pub fn validate_clean(&self) -> Result<(), UnattendedIntakeError> {
        if !self.is_wake_signal_only || self.grants_authority || self.claims_completion {
            return Err(UnattendedIntakeError::AuthorityEscalationRejected(
                "ReturnToWorkDigest must remain is_wake_signal_only=true, grants_authority=false, claims_completion=false".to_string(),
            ));
        }
        let val = serde_json::to_value(self)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))?;
        check_json_value_clean(&val)?;
        Ok(())
    }
}

/// Outcome of delivering a `ReturnToWorkDigest` through `DigestDeliveryLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DigestDeliveryOutcome {
    Delivered {
        channel_id: String,
        cursor_id: String,
        canonical_digest_sha256: String,
        reemitted_for_changed_decision: bool,
    },
    SuppressedDuplicate {
        channel_id: String,
        cursor_id: String,
        canonical_digest_sha256: String,
    },
    SkippedUnsolicitedChannel {
        channel_id: String,
        reason: String,
    },
    RejectedUnsafeContent {
        reason: String,
    },
}

/// Opt-in digest delivery ledger deduplicating per `(channel, cursor, canonical_digest_sha256)`
/// while preserving and re-emitting whenever outstanding decisions materially change,
/// and blocking unsolicited channel activation or unsafe content fail-closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestDeliveryLedger {
    pub configured_channels: BTreeMap<String, NotificationChannelConfig>,
    pub delivered_keys: BTreeSet<String>,
    pub last_decision_fingerprint_by_channel: BTreeMap<String, String>,
    pub delivery_count: usize,
    pub suppressed_duplicate_count: usize,
}

impl DigestDeliveryLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn to_json_snapshot(&self) -> Result<String, UnattendedIntakeError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    pub fn from_json_snapshot(raw: &str) -> Result<Self, UnattendedIntakeError> {
        serde_json::from_str(raw)
            .map_err(|err| UnattendedIntakeError::Serialization(err.to_string()))
    }

    pub fn register_opt_in_channel(
        &mut self,
        cfg: NotificationChannelConfig,
    ) -> Result<(), UnattendedIntakeError> {
        cfg.validate()?;
        self.configured_channels.insert(cfg.channel_id.clone(), cfg);
        Ok(())
    }

    pub fn deliver(
        &mut self,
        channel_id: &str,
        digest: &ReturnToWorkDigest,
    ) -> DigestDeliveryOutcome {
        let Some(ch) = self.configured_channels.get(channel_id) else {
            return DigestDeliveryOutcome::SkippedUnsolicitedChannel {
                channel_id: channel_id.to_string(),
                reason: "channel is not explicitly configured (zero unsolicited activation)"
                    .to_string(),
            };
        };
        if !ch.enabled {
            return DigestDeliveryOutcome::SkippedUnsolicitedChannel {
                channel_id: channel_id.to_string(),
                reason: "channel is disabled".to_string(),
            };
        }
        if let Err(err) = digest.validate_clean() {
            return DigestDeliveryOutcome::RejectedUnsafeContent {
                reason: err.to_string(),
            };
        }

        let key = format!(
            "{}|{}|{}",
            channel_id, digest.pinned_cursor.cursor_id, digest.canonical_digest_sha256
        );
        let prev_decision_fp = self.last_decision_fingerprint_by_channel.get(channel_id);
        let decision_changed =
            prev_decision_fp.is_some_and(|fp| fp != &digest.decision_fingerprint_sha256);

        if self.delivered_keys.contains(&key) && !decision_changed {
            self.suppressed_duplicate_count = self.suppressed_duplicate_count.saturating_add(1);
            return DigestDeliveryOutcome::SuppressedDuplicate {
                channel_id: channel_id.to_string(),
                cursor_id: digest.pinned_cursor.cursor_id.clone(),
                canonical_digest_sha256: digest.canonical_digest_sha256.clone(),
            };
        }

        self.delivered_keys.insert(key);
        self.last_decision_fingerprint_by_channel.insert(
            channel_id.to_string(),
            digest.decision_fingerprint_sha256.clone(),
        );
        self.delivery_count = self.delivery_count.saturating_add(1);

        DigestDeliveryOutcome::Delivered {
            channel_id: channel_id.to_string(),
            cursor_id: digest.pinned_cursor.cursor_id.clone(),
            canonical_digest_sha256: digest.canonical_digest_sha256.clone(),
            reemitted_for_changed_decision: decision_changed,
        }
    }
}

/// Concise, monochrome-safe terminal renderer for `ReturnToWorkDigest` surfacing all
/// 6 sections without ANSI escape sequences, raw transcripts, or per-worker chatter.
pub fn render_terminal_digest(digest: &ReturnToWorkDigest) -> String {
    let mut lines = Vec::new();
    lines.push("Return-to-Work Digest [WAKE:ONLY] [AUTH:NONE] [COMPLETE:NO]".to_string());
    lines.push(format!(
        "1. Pinned Cursor: {} | repo={} | head={} | receipts={} | at={}",
        sanitize_line(&digest.pinned_cursor.cursor_id),
        sanitize_line(&digest.pinned_cursor.repo_id),
        digest
            .pinned_cursor
            .head_rev
            .as_deref()
            .map(sanitize_line)
            .unwrap_or_else(|| "(unpinned)".to_string()),
        digest.pinned_cursor.receipt_count,
        sanitize_line(&digest.pinned_cursor.observed_at),
    ));

    lines.push(format!(
        "2. Outstanding Human Decisions / External Prerequisites ({}):",
        digest.outstanding_human_decisions.len()
    ));
    if digest.outstanding_human_decisions.is_empty() {
        lines.push("   (none)".to_string());
    } else {
        for item in &digest.outstanding_human_decisions {
            let badge = if item.kind == "human_decision" {
                "[DEC:HUMAN]"
            } else {
                "[EXT:BLK]"
            };
            let exp = item
                .expires_at
                .as_deref()
                .map(|e| format!(" exp={}", sanitize_line(e)))
                .unwrap_or_default();
            lines.push(format!(
                "   - {badge} {} (r{}) task={} rev={} scope={} auth={}{}: {}",
                sanitize_line(&item.id),
                item.decision_revision,
                sanitize_line(&item.task_id),
                sanitize_line(&item.subject_rev),
                sanitize_line(&item.scope),
                sanitize_line(&item.authority),
                exp,
                sanitize_digest_text(&item.summary),
            ));
        }
    }

    lines.push(format!(
        "3. Materially Changed Scope ({}):",
        digest.materially_changed_scope.len()
    ));
    if digest.materially_changed_scope.is_empty() {
        lines.push("   (none)".to_string());
    } else {
        for sc in &digest.materially_changed_scope {
            let paths = if sc.changed_paths_or_scope.is_empty() {
                "(none)".to_string()
            } else {
                sc.changed_paths_or_scope.join(", ")
            };
            lines.push(format!(
                "   - [SCOPE] {} paths=[{}]: {}",
                sanitize_line(&sc.intent_id),
                sanitize_line(&paths),
                sanitize_digest_text(&sc.summary),
            ));
        }
    }

    lines.push(format!(
        "4. Blocked Dispositions ({}):",
        digest.blocked_dispositions.len()
    ));
    if digest.blocked_dispositions.is_empty() {
        lines.push("   (none)".to_string());
    } else {
        for blk in &digest.blocked_dispositions {
            lines.push(format!(
                "   - {} {} {} (human_action={}): {}",
                blk.operational_state.text_badge(),
                blk.proof_state.text_badge(),
                sanitize_line(&blk.intent_id),
                blk.requires_human_action,
                sanitize_digest_text(&blk.reason),
            ));
        }
    }

    lines.push(format!(
        "5. Verified Outcome / Publication Refs ({}):",
        digest.verified_outcome_refs.len()
    ));
    if digest.verified_outcome_refs.is_empty() {
        lines.push("   (none)".to_string());
    } else {
        for out in &digest.verified_outcome_refs {
            let pub_str = out
                .publication_disposition
                .map(|d| format!(" pub={}", d.text_badge()))
                .unwrap_or_default();
            lines.push(format!(
                "   - [VER:REF] {} commit={} receipt={}{} readback={}",
                sanitize_line(&out.intent_id),
                sanitize_line(&out.commit_sha),
                sanitize_line(&out.receipt_id),
                pub_str,
                out.readback_verified,
            ));
        }
    }

    lines.push(format!(
        "6. Missing / Unknown Coverage ({}):",
        digest.missing_or_unknown_coverage.len()
    ));
    if digest.missing_or_unknown_coverage.is_empty() {
        lines.push("   (none)".to_string());
    } else {
        for gap in &digest.missing_or_unknown_coverage {
            lines.push(format!(
                "   - [COV:{}] {} ({}): {}",
                gap.coverage_status.as_str().to_uppercase(),
                sanitize_line(&gap.intent_id),
                gap.freshness.label(),
                sanitize_digest_text(&gap.detail),
            ));
        }
    }

    if !digest.knowledge_state_deltas.is_empty() {
        lines.push(format!(
            "7. Knowledge State Deltas ({}):",
            digest.knowledge_state_deltas.len()
        ));
        for delta in &digest.knowledge_state_deltas {
            let prior = delta
                .prior_state
                .map(|p| format!("{}->", p.as_str()))
                .unwrap_or_default();
            lines.push(format!(
                "   - [KNOW:{}] {} ({}{}) receipt={}: {}",
                delta.state.as_str().to_uppercase(),
                sanitize_line(&delta.knowledge_id),
                prior,
                delta.state.as_str(),
                sanitize_line(&delta.receipt_ref),
                sanitize_digest_text(&delta.summary),
            ));
        }
    }

    if !digest.governing_surface_proposals.is_empty() {
        lines.push(format!(
            "8. Governing Surface Proposals ({}):",
            digest.governing_surface_proposals.len()
        ));
        for prop in &digest.governing_surface_proposals {
            lines.push(format!(
                "   - [PROP:{}] {} surface={} receipt={}: {}",
                sanitize_line(&prop.status).to_uppercase(),
                sanitize_line(&prop.proposal_id),
                sanitize_line(&prop.target_surface),
                sanitize_line(&prop.receipt_ref),
                sanitize_digest_text(&prop.summary),
            ));
        }
    }

    lines.push(format!(
        "Digest SHA-256: {} | is_wake_signal_only={} grants_authority={} claims_completion={}",
        &digest.canonical_digest_sha256[..16.min(digest.canonical_digest_sha256.len())],
        digest.is_wake_signal_only,
        digest.grants_authority,
        digest.claims_completion,
    ));
    lines.join("\n")
}

/// Deterministic fixture decision store for `amnion digest --fixture` and
/// `amnion decisions --fixture`.
pub fn demo_durable_decision_store() -> DurableDecisionStore {
    let mut store = DurableDecisionStore::new();
    let dec = DurableHumanDecision::new(
        "dec_fixture_registry_auth",
        1,
        DecisionSubject {
            repo_id: "repo:amnion-fixture".to_string(),
            task_id: "todo-01J0-REFAC".to_string(),
            intent_id: "fixture/externalblocker".to_string(),
            subject_rev: "cand-sha-7f3e".to_string(),
        },
        "external:registry-credential",
        "human_owner:repo_maintainer",
        ["human:maintainer"],
        "2026-12-24T18:00:00Z",
        "2099-12-31T23:59:59Z",
        "Confirm external container registry mirror scope before retrying publication",
        "Approving resumes only the pinned registry mirror step; denying keeps task paused",
        DecisionContinuation {
            admissible_action: "resume_registry_mirror".to_string(),
            allowed_scope: vec!["external:registry-credential".to_string()],
            next_step_summary: "Retry publication once credential scope is confirmed".to_string(),
        },
    )
    .with_required_grant("grant_fixture_01");
    let _ = store.record_genuine_decision(
        &BlockageClassification::genuine_human("External registry credential choice required"),
        dec,
        "2026-12-24T18:05:00Z",
    );
    store
}

/// Builds a `PinnedObservationCursor` from the current projections and timestamp.
pub fn pinned_cursor_from_projections(
    cursor_id: Option<&str>,
    repo_id: &str,
    projections: &[IntentProjection],
    observed_at: Option<&str>,
) -> PinnedObservationCursor {
    let ts = observed_at
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(now_iso8601);
    let cid = cursor_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_line)
        .unwrap_or_else(|| format!("cursor:{ts}"));
    let head_rev = projections
        .iter()
        .find_map(|p| p.commit_sha.clone().or_else(|| p.accepted_rev.clone()));
    let sequence_watermark = projections
        .iter()
        .flat_map(|p| p.events.iter().filter_map(|e| e.sequence))
        .max();
    let receipt_count = projections
        .iter()
        .filter(|p| p.validation_receipt.is_some() || p.observation_publication.is_some())
        .count();
    PinnedObservationCursor {
        cursor_id: cid,
        repo_id: sanitize_line(repo_id),
        observed_at: ts,
        head_rev,
        sequence_watermark,
        receipt_count,
    }
}

// ============================================================================
// 5. Live CLI/TUI Decision Response & Strict Readback Resume Admission (#61)
// ============================================================================

/// Explicit classification of whether native resume remains possible given live
/// canonical Decapod custody, Git HEAD, task generation, grant state, and decision
/// lifecycle. Strictly distinguishes reconstructed handoff context from live custody.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeResumePossibility {
    /// Live Decapod task, Git HEAD, task generation, and grant are active and aligned.
    AdmissibleWithLiveCustody,
    /// The old reply/decision cannot be used (e.g. expired or awaiting human response),
    /// but live Decapod task custody remains active at matching HEAD & generation so
    /// native resume is still possible once a fresh authorized decision is recorded.
    PossibleAfterFreshDecision,
    /// Native resume against the old generation or commit revision is NOT possible
    /// because task generation or Git HEAD moved, though the task itself remains active
    /// and can be freshly re-anchored from live Decapod state.
    RequiresFreshReanchor,
    /// Native resume is not possible (offline/unverified readback, missing/terminal task,
    /// revoked/inactive grant, denied decision, or already-consumed single-use resume).
    NotPossible,
}

impl NativeResumePossibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdmissibleWithLiveCustody => "admissible_with_live_custody",
            Self::PossibleAfterFreshDecision => "possible_after_fresh_decision",
            Self::RequiresFreshReanchor => "requires_fresh_reanchor",
            Self::NotPossible => "not_possible",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::AdmissibleWithLiveCustody => "[RESUME:ADMISSIBLE]",
            Self::PossibleAfterFreshDecision => "[RESUME:FRESH_DECISION]",
            Self::RequiresFreshReanchor => "[RESUME:REANCHOR]",
            Self::NotPossible => "[RESUME:BLOCKED]",
        }
    }
}

/// Typed fail-closed failure reason surfaced by live CLI/TUI decision response and
/// resume-admission paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiveDecisionFailureKind {
    DecisionStoreMissing {
        path: String,
    },
    DecisionNotFound {
        decision_id: String,
    },
    InvalidHandoffSummary {
        reason: String,
    },
    HandoffProvenanceMismatch {
        field: String,
        handoff_value: String,
        decision_value: String,
    },
    OfflineOrUnverifiedReadback {
        reason: String,
    },
    TaskMissing {
        task_id: String,
    },
    TerminalTaskState {
        task_id: String,
        status: String,
    },
    GrantInactive {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant_id: Option<String>,
    },
    TaskGenerationChanged {
        expected_generation: u64,
        observed_generation: u64,
    },
    TaskGenerationUnverifiable {
        expected_generation: u64,
    },
    HeadDrifted {
        expected_rev: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_rev: Option<String>,
    },
    DecisionExpired {
        decision_id: String,
        expires_at: String,
        now: String,
    },
    DecisionRejected {
        rejection: DecisionResumeRejection,
    },
    StoreError {
        detail: String,
    },
}

/// Live canonical assessment built directly on top of
/// `readback_decapod_task_binding_strict` plus live Decapod task status & generation
/// observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrictTaskReadbackAssessment {
    pub readback: CanonicalDecapodReadback,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_task_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_task_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_task_generation: Option<u64>,
    pub head_drifted: bool,
    pub task_missing: bool,
    pub task_terminal: bool,
    pub generation_changed: bool,
    pub generation_unverifiable: bool,
    pub grant_inactive: bool,
    pub readback_offline: bool,
    pub strict_verified: bool,
}

/// Structured, fail-closed report emitted by live CLI/TUI decision response and
/// resume-admission paths (`amnion.decision_action.v1`).
///
/// Authority invariants (always enforced):
/// - `grants_decapod_authority = false`
/// - `forges_verified_state = false`
/// - `reconstructed_context_grants_authority = false`
/// - `reconstructed_context_transfers_lease = false`
/// - `open_checks_retained = true`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveDecisionActionReport {
    pub schema_version: String,
    pub operation: String,
    pub admitted: bool,
    pub action_taken: String,
    pub decision_id: String,
    pub decision_revision: u32,
    pub repo_id: String,
    pub task_id: String,
    pub expected_subject_rev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_head_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_task_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_task_generation: Option<u64>,
    pub context_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_id: Option<String>,
    pub reconstructed_context_grants_authority: bool,
    pub reconstructed_context_transfers_lease: bool,
    pub grants_decapod_authority: bool,
    pub forges_verified_state: bool,
    pub open_checks_retained: bool,
    #[serde(default)]
    pub open_checks: Vec<String>,
    #[serde(default)]
    pub open_assumptions: Vec<String>,
    pub native_resume_possible: bool,
    pub fresh_reanchor_possible: bool,
    pub native_resume_status: NativeResumePossibility,
    pub native_resume_reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<LiveDecisionFailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<DecisionResumeRejection>,
    pub readback: StrictTaskReadbackAssessment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<ResumeAdmissibilityVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<DecisionContinuation>,
    pub diagnostic: String,
    pub observed_at: String,
}

/// Request parameters for live CLI/TUI decision response mutation via
/// `DurableDecisionStore::update_locked` and `readback_decapod_task_binding_strict`.
pub struct LiveDecisionRespondRequest<'a> {
    pub decisions_path: &'a Path,
    pub repo_root: &'a Path,
    pub decapod_bin: Option<&'a Path>,
    pub decision_id: &'a str,
    pub response_id: Option<&'a str>,
    pub decision_revision: Option<u32>,
    pub repo_id: Option<&'a str>,
    pub task_id: Option<&'a str>,
    pub subject_rev: Option<&'a str>,
    pub actor: &'a str,
    pub grant_id: Option<&'a str>,
    pub grant_active: bool,
    pub kind: HumanDecisionResponseKind,
    pub rationale: &'a str,
    pub expected_task_generation: Option<u64>,
    pub handoff_summary: Option<&'a HandoffEnvelopeV2>,
    pub open_checks: &'a [String],
    pub now: &'a str,
    pub admit_resume: bool,
}

/// Request parameters for live CLI/TUI resume admission (or read-only check) via
/// `readback_decapod_task_binding_strict` and (when mutating) `DurableDecisionStore::update_locked`.
pub struct LiveDecisionResumeRequest<'a> {
    pub decisions_path: &'a Path,
    pub repo_root: &'a Path,
    pub decapod_bin: Option<&'a Path>,
    pub decision_id: &'a str,
    pub repo_id: Option<&'a str>,
    pub task_id: Option<&'a str>,
    pub subject_rev: Option<&'a str>,
    pub grant_id: Option<&'a str>,
    pub grant_active: bool,
    pub expected_task_generation: Option<u64>,
    pub handoff_summary: Option<&'a HandoffEnvelopeV2>,
    pub open_checks: &'a [String],
    pub now: &'a str,
}

fn empty_readback_assessment(
    repo_id: &str,
    task_id: &str,
    decision_id: &str,
    expected_task_generation: Option<u64>,
    diagnostic: String,
) -> StrictTaskReadbackAssessment {
    StrictTaskReadbackAssessment {
        readback: CanonicalDecapodReadback {
            repo_id: repo_id.to_string(),
            task_id: task_id.to_string(),
            subject_rev: String::new(),
            decision_id: decision_id.to_string(),
            grant_id: None,
            grant_active: false,
            online_verified: false,
            receipt_ref: None,
            diagnostic: Some(diagnostic),
        },
        observed_task_status: None,
        expected_task_generation,
        observed_task_generation: None,
        head_drifted: false,
        task_missing: false,
        task_terminal: false,
        generation_changed: false,
        generation_unverifiable: false,
        grant_inactive: false,
        readback_offline: false,
        strict_verified: false,
    }
}

fn collect_retained_open_checks(
    handoff: Option<&HandoffEnvelopeV2>,
    decision: Option<&DurableHumanDecision>,
    caller_open_checks: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut checks = Vec::new();
    let mut assumptions = Vec::new();
    let push_unique = |target: &mut Vec<String>, raw: &str| {
        let clean = sanitize_digest_text(raw);
        if !clean.is_empty() && !target.contains(&clean) {
            target.push(clean);
        }
    };
    if let Some(h) = handoff {
        for ob in &h.unresolved_obligations {
            push_unique(&mut checks, ob);
        }
        for assump in &h.open_assumptions {
            push_unique(&mut assumptions, assump);
        }
    }
    for check in caller_open_checks {
        push_unique(&mut checks, check);
    }
    if checks.is_empty()
        && let Some(dec) = decision
    {
        push_unique(&mut checks, &dec.continuation.next_step_summary);
    }
    (checks, assumptions)
}

/// Performs live strict canonical Decapod + Git HEAD + task-generation readback by
/// using one task listing and a targeted claim-status read for a pinned lease. Never mutates Decapod or Git state.
#[allow(clippy::too_many_arguments)]
pub fn assess_strict_decapod_task_readback(
    repo_root: &Path,
    expected_repo_id: &str,
    task_id: &str,
    expected_subject_rev: &str,
    decision_id: &str,
    grant_id: Option<&str>,
    grant_active: bool,
    expected_task_generation: Option<u64>,
    decapod_bin: Option<&Path>,
) -> StrictTaskReadbackAssessment {
    let live = list_decapod_todos_live(repo_root, None, decapod_bin);
    let readback = readback_decapod_task_binding_impl(
        repo_root,
        expected_repo_id,
        task_id,
        expected_subject_rev,
        decision_id,
        grant_id,
        grant_active,
        &live,
        true,
    );

    let observed_head_rev = if readback.subject_rev.trim().is_empty() {
        None
    } else {
        Some(readback.subject_rev.trim().to_string())
    };
    let expected_rev = expected_subject_rev.trim();
    let head_drifted = expected_rev.is_empty()
        || observed_head_rev
            .as_deref()
            .is_none_or(|obs| !obs.eq_ignore_ascii_case(expected_rev));

    let (readback_offline, task_missing, observed_task_status, observed_task_generation) =
        match live {
            Ok(live_list) => {
                if let Some(found) = live_list
                    .items
                    .into_iter()
                    .find(|entry| entry.record.id.trim() == task_id.trim())
                {
                    let generation = if expected_task_generation.is_none() {
                        found.task_generation
                    } else if found.record.status == "in_progress" {
                        active_lease_generation(repo_root, task_id.trim(), decapod_bin)
                    } else {
                        None
                    };
                    (false, false, Some(found.record.status), generation)
                } else {
                    (false, true, None, None)
                }
            }
            Err(_) => (true, false, None, None),
        };

    let task_terminal = observed_task_status
        .as_deref()
        .is_some_and(is_terminal_todo_status);
    let grant_inactive = !grant_active;
    let generation_changed = matches!(
        (expected_task_generation, observed_task_generation),
        (Some(exp), Some(obs)) if exp != obs
    );
    let generation_unverifiable = !readback_offline
        && !task_missing
        && !task_terminal
        && expected_task_generation.is_some()
        && observed_task_generation.is_none();

    let strict_verified = readback.online_verified
        && !readback_offline
        && !task_missing
        && !task_terminal
        && !grant_inactive
        && !generation_changed
        && !generation_unverifiable
        && !head_drifted;

    StrictTaskReadbackAssessment {
        readback,
        observed_task_status,
        expected_task_generation,
        observed_task_generation,
        head_drifted,
        task_missing,
        task_terminal,
        generation_changed,
        generation_unverifiable,
        grant_inactive,
        readback_offline,
        strict_verified,
    }
}

fn classify_strict_readback_failure(
    assessment: &StrictTaskReadbackAssessment,
    task_id: &str,
    expected_subject_rev: &str,
    grant_id: Option<&str>,
) -> Option<(
    LiveDecisionFailureKind,
    bool,
    bool,
    NativeResumePossibility,
    String,
    String,
)> {
    if assessment.readback_offline {
        let reason = assessment
            .readback
            .diagnostic
            .clone()
            .unwrap_or_else(|| "Live Decapod CLI readback unavailable or offline".to_string());
        return Some((
            LiveDecisionFailureKind::OfflineOrUnverifiedReadback {
                reason: reason.clone(),
            },
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Live Decapod readback is offline or unverified; native resume cannot be verified or admitted.".to_string(),
            reason,
        ));
    }
    if assessment.task_missing {
        let diag = format!("Live Decapod task '{task_id}' was not found in canonical todo state");
        return Some((
            LiveDecisionFailureKind::TaskMissing {
                task_id: task_id.to_string(),
            },
            false,
            false,
            NativeResumePossibility::NotPossible,
            format!(
                "Decapod task '{task_id}' is absent from canonical state; native resume is not possible."
            ),
            diag,
        ));
    }
    if assessment.task_terminal {
        let status = assessment
            .observed_task_status
            .clone()
            .unwrap_or_else(|| "terminal".to_string());
        let diag = format!(
            "Live Decapod task '{task_id}' reached terminal status '{status}'; old reply/resume rejected fail-closed"
        );
        return Some((
            LiveDecisionFailureKind::TerminalTaskState {
                task_id: task_id.to_string(),
                status: status.clone(),
            },
            false,
            false,
            NativeResumePossibility::NotPossible,
            format!(
                "Decapod task '{task_id}' is in terminal status '{status}'; native resume is no longer possible."
            ),
            diag,
        ));
    }
    if assessment.grant_inactive {
        let g = grant_id.map(str::to_owned);
        let diag = match g.as_deref() {
            Some(id) => format!(
                "Required live custody grant '{id}' is inactive, revoked, or mismatched; fail-closed rejection"
            ),
            None => "Live custody grant is inactive; fail-closed rejection".to_string(),
        };
        return Some((
            LiveDecisionFailureKind::GrantInactive { grant_id: g },
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Live custody grant is inactive or revoked; native resume is not possible without an active grant.".to_string(),
            diag,
        ));
    }
    if assessment.generation_changed {
        let expected_generation = assessment.expected_task_generation.unwrap_or(0);
        let observed_generation = assessment.observed_task_generation.unwrap_or(0);
        let diag = format!(
            "Live Decapod task '{task_id}' generation changed from {expected_generation} to {observed_generation}; old reply rejected with no action"
        );
        return Some((
            LiveDecisionFailureKind::TaskGenerationChanged {
                expected_generation,
                observed_generation,
            },
            false,
            true,
            NativeResumePossibility::RequiresFreshReanchor,
            format!(
                "Native resume against task generation {expected_generation} is not possible because live task '{task_id}' is now at generation {observed_generation}; fresh re-anchor against current live custody is required."
            ),
            diag,
        ));
    }
    if assessment.generation_unverifiable {
        let expected_generation = assessment.expected_task_generation.unwrap_or(0);
        let diag = format!(
            "Live Decapod todo readback for task '{task_id}' has no verifiable active lease for expected generation {expected_generation}"
        );
        return Some((
            LiveDecisionFailureKind::TaskGenerationUnverifiable {
                expected_generation,
            },
            false,
            false,
            NativeResumePossibility::NotPossible,
            format!(
                "Live task generation could not be verified against expected generation {expected_generation}; native resume fails closed."
            ),
            diag,
        ));
    }
    if assessment.head_drifted {
        let observed_rev = if assessment.readback.subject_rev.trim().is_empty() {
            None
        } else {
            Some(assessment.readback.subject_rev.trim().to_string())
        };
        let observed_label = observed_rev
            .as_deref()
            .unwrap_or("<unavailable>")
            .to_string();
        let diag = format!(
            "Live Git HEAD drifted: expected '{expected_subject_rev}', observed '{observed_label}'; fail-closed rejection"
        );
        return Some((
            LiveDecisionFailureKind::HeadDrifted {
                expected_rev: expected_subject_rev.to_string(),
                observed_rev,
            },
            false,
            true,
            NativeResumePossibility::RequiresFreshReanchor,
            format!(
                "Native resume against revision '{expected_subject_rev}' is not possible because live HEAD is '{observed_label}'; task '{task_id}' remains active and requires fresh re-anchoring."
            ),
            diag,
        ));
    }
    if !assessment.readback.online_verified {
        let reason = assessment
            .readback
            .diagnostic
            .clone()
            .unwrap_or_else(|| "Strict canonical Decapod readback failed closed".to_string());
        return Some((
            LiveDecisionFailureKind::OfflineOrUnverifiedReadback {
                reason: reason.clone(),
            },
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Canonical Decapod readback did not verify live custody; native resume is blocked."
                .to_string(),
            reason,
        ));
    }
    None
}

fn validate_handoff_against_decision(
    handoff: &HandoffEnvelopeV2,
    decision: &DurableHumanDecision,
    caller_expected_generation: Option<u64>,
) -> Option<LiveDecisionFailureKind> {
    // The responding human and the current lease holder cannot establish
    // who received a reconstructed summary. Addressed packets are display-only.
    if handoff.to_principal.is_some() {
        return Some(LiveDecisionFailureKind::HandoffProvenanceMismatch {
            field: "to_principal".to_string(),
            handoff_value: "addressed".to_string(),
            decision_value: "recipient unverified".to_string(),
        });
    }
    if normalize_repo_slug(&handoff.repo_id) != normalize_repo_slug(&decision.subject.repo_id) {
        return Some(LiveDecisionFailureKind::HandoffProvenanceMismatch {
            field: "repo_id".to_string(),
            handoff_value: handoff.repo_id.clone(),
            decision_value: decision.subject.repo_id.clone(),
        });
    }
    if !handoff
        .commit_sha
        .trim()
        .eq_ignore_ascii_case(decision.subject.subject_rev.trim())
    {
        return Some(LiveDecisionFailureKind::HandoffProvenanceMismatch {
            field: "commit_sha".to_string(),
            handoff_value: handoff.commit_sha.clone(),
            decision_value: decision.subject.subject_rev.clone(),
        });
    }
    let intent = handoff.intent_anchor.trim();
    if matches!(intent, "" | "intent:unknown") || intent != decision.subject.intent_id.trim() {
        return Some(LiveDecisionFailureKind::HandoffProvenanceMismatch {
            field: "intent_anchor".to_string(),
            handoff_value: "unverified".to_string(),
            decision_value: decision.subject.intent_id.clone(),
        });
    }
    if let Some(caller_gen) = caller_expected_generation
        && caller_gen != handoff.lease_generation
    {
        return Some(LiveDecisionFailureKind::HandoffProvenanceMismatch {
            field: "lease_generation".to_string(),
            handoff_value: handoff.lease_generation.to_string(),
            decision_value: caller_gen.to_string(),
        });
    }
    None
}

/// Validates a full [`ColdHandoffContinuityEnvelope`] (including any separately
/// authorized Memoria context references) fail-closed against a pinned
/// [`DurableHumanDecision`] without granting custody or task authority (#83).
pub fn validate_continuity_handoff_against_decision(
    bundle: &ColdHandoffContinuityEnvelope,
    decision: &DurableHumanDecision,
    caller_expected_generation: Option<u64>,
    memoria_policy: Option<&MemoriaContextVerificationPolicy>,
) -> Option<LiveDecisionFailureKind> {
    if let Err(err) = bundle.validate() {
        return Some(LiveDecisionFailureKind::InvalidHandoffSummary {
            reason: err.to_string(),
        });
    }
    if let Some(failure) =
        validate_handoff_against_decision(&bundle.handoff, decision, caller_expected_generation)
    {
        return Some(failure);
    }
    for mref in &bundle.memoria_context_refs {
        if let Err(err) = mref.validate_structural(&decision.subject.repo_id) {
            return Some(LiveDecisionFailureKind::HandoffProvenanceMismatch {
                field: format!("memoria_context_refs[{}]", mref.artifact_id),
                handoff_value: err.to_string(),
                decision_value: decision.subject.repo_id.clone(),
            });
        }
    }
    if let Some(policy) = memoria_policy
        && let Err(err) = verify_handoff_memoria_refs(&bundle.memoria_context_refs, policy)
    {
        return Some(LiveDecisionFailureKind::HandoffProvenanceMismatch {
            field: "memoria_context_refs".to_string(),
            handoff_value: err.to_string(),
            decision_value: decision.subject.repo_id.clone(),
        });
    }
    None
}

fn native_resume_from_rejection(
    rejection: &DecisionResumeRejection,
    store: &DurableDecisionStore,
    decision: &DurableHumanDecision,
) -> (bool, bool, NativeResumePossibility, String) {
    match rejection {
        DecisionResumeRejection::Expired { expires_at, .. } => (
            true,
            true,
            NativeResumePossibility::PossibleAfterFreshDecision,
            format!(
                "Old decision expired at {expires_at} and was rejected with no action; live Decapod task '{}' remains active at matching HEAD and generation, so native resume is still possible after issuing a fresh decision.",
                decision.subject.task_id
            ),
        ),
        DecisionResumeRejection::NoResponseRecorded { .. } => (
            true,
            true,
            NativeResumePossibility::PossibleAfterFreshDecision,
            format!(
                "No human response has been recorded yet for '{}'; live Decapod custody is active at matching HEAD and generation, so native resume becomes admissible once an authorized response is recorded.",
                decision.decision_id
            ),
        ),
        DecisionResumeRejection::ForeignActor { actor, authority } => (
            true,
            true,
            NativeResumePossibility::PossibleAfterFreshDecision,
            format!(
                "Actor '{actor}' is not authorized for '{authority}'; live custody remains intact and native resume is still possible with an authorized actor."
            ),
        ),
        DecisionResumeRejection::SensitiveMaterialBlocked { field } => (
            true,
            true,
            NativeResumePossibility::PossibleAfterFreshDecision,
            format!(
                "Response rejected because '{field}' contained sensitive material; live custody remains intact and native resume is still possible with a redacted reply."
            ),
        ),
        DecisionResumeRejection::OutOfOrderOrSuperseded {
            expected_revision,
            actual_revision,
        } => (
            false,
            true,
            NativeResumePossibility::RequiresFreshReanchor,
            format!(
                "Reply targeted superseded decision revision {actual_revision} (live revision is {expected_revision}); re-read live decision state before resuming."
            ),
        ),
        DecisionResumeRejection::ForeignRepo { .. }
        | DecisionResumeRejection::ForeignTask { .. }
        | DecisionResumeRejection::SubjectRevisionMismatch { .. } => (
            false,
            true,
            NativeResumePossibility::RequiresFreshReanchor,
            "Request subject did not match the live pinned decision subject; fresh re-anchor against canonical state is required.".to_string(),
        ),
        DecisionResumeRejection::DecisionNotActionable {
            status: DurableHumanDecisionStatus::RespondedApproved,
        } => {
            let already_consumed = store
                .responses_by_decision
                .get(&decision.decision_id)
                .is_some_and(|r| store.consumed_resumes.contains(&r.response_id));
            if already_consumed {
                (
                    false,
                    false,
                    NativeResumePossibility::NotPossible,
                    "Decision was already approved and consumed for resume; single-use resume slot cannot be replayed.".to_string(),
                )
            } else {
                (
                    true,
                    true,
                    NativeResumePossibility::AdmissibleWithLiveCustody,
                    "Decision is already approved and live custody is active; resume can be admitted directly via `decisions resume`.".to_string(),
                )
            }
        }
        DecisionResumeRejection::DuplicateOrReplayedResponse { response_id } => (
            false,
            false,
            NativeResumePossibility::NotPossible,
            format!(
                "Response '{response_id}' was already consumed; duplicate/replayed execution is blocked."
            ),
        ),
        DecisionResumeRejection::DeniedByHuman { actor, .. } => (
            false,
            false,
            NativeResumePossibility::NotPossible,
            format!("Decision was explicitly denied by '{actor}'; native resume is blocked."),
        ),
        DecisionResumeRejection::RevokedGrant { grant_id } => (
            false,
            false,
            NativeResumePossibility::NotPossible,
            format!("Grant '{grant_id}' is revoked or mismatched; native resume is blocked."),
        ),
        DecisionResumeRejection::DecisionNotFound { .. }
        | DecisionResumeRejection::OfflineOrUnverifiedReadback { .. }
        | DecisionResumeRejection::DecisionNotActionable { .. } => (
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Decision is not actionable for native resume under current canonical custody."
                .to_string(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_live_action_report(
    operation: &str,
    admitted: bool,
    action_taken: &str,
    decision_id: String,
    decision_revision: u32,
    repo_id: String,
    task_id: String,
    expected_subject_rev: String,
    expected_task_generation: Option<u64>,
    handoff: Option<&HandoffEnvelopeV2>,
    open_checks: Vec<String>,
    open_assumptions: Vec<String>,
    native_resume_possible: bool,
    fresh_reanchor_possible: bool,
    native_resume_status: NativeResumePossibility,
    native_resume_reason: String,
    failure_kind: Option<LiveDecisionFailureKind>,
    rejection: Option<DecisionResumeRejection>,
    readback: StrictTaskReadbackAssessment,
    verdict: Option<ResumeAdmissibilityVerdict>,
    continuation: Option<DecisionContinuation>,
    diagnostic: String,
    observed_at: String,
) -> LiveDecisionActionReport {
    let observed_head_rev = if readback.readback.subject_rev.trim().is_empty() {
        None
    } else {
        Some(readback.readback.subject_rev.trim().to_string())
    };
    let observed_task_generation = readback.observed_task_generation;
    let context_source = if handoff.is_some() {
        "reconstructed_handoff_summary".to_string()
    } else {
        "durable_decision_store".to_string()
    };
    LiveDecisionActionReport {
        schema_version: LIVE_DECISION_ACTION_SCHEMA_V1.to_string(),
        operation: operation.to_string(),
        admitted,
        action_taken: action_taken.to_string(),
        decision_id,
        decision_revision,
        repo_id,
        task_id,
        expected_subject_rev,
        observed_head_rev,
        expected_task_generation,
        observed_task_generation,
        context_source,
        handoff_id: handoff.filter(|_| admitted).map(|h| h.handoff_id.clone()),
        reconstructed_context_grants_authority: false,
        reconstructed_context_transfers_lease: false,
        grants_decapod_authority: false,
        forges_verified_state: false,
        open_checks_retained: true,
        open_checks,
        open_assumptions,
        native_resume_possible,
        fresh_reanchor_possible,
        native_resume_status,
        native_resume_reason,
        failure_kind,
        rejection,
        readback,
        verdict,
        continuation,
        diagnostic,
        observed_at,
    }
}

/// Live CLI/TUI decision-response path:
/// - Validates any reconstructed `#67` handoff summary without treating it as custody or authority.
/// - Fails closed without creating files when `decisions_path` is absent.
/// - Serializes read-modify-write strictly through `DurableDecisionStore::update_locked`.
/// - Runs `readback_decapod_task_binding_strict` + live task-generation verification inside the lock.
/// - Rejects expired decisions, changed task generations, drifted HEAD, terminal tasks, inactive
///   grants, and foreign/replayed replies with **NO action**, retains all `open_checks`, and
///   explicitly reports whether native resume remains possible.
pub fn respond_to_durable_decision_live(
    req: LiveDecisionRespondRequest<'_>,
) -> LiveDecisionActionReport {
    let operation = if req.admit_resume {
        "respond_and_resume"
    } else {
        "respond"
    };
    let now = req.now.trim().to_string();
    let base_expected_gen = req
        .expected_task_generation
        .or_else(|| req.handoff_summary.map(|h| h.lease_generation));
    let (initial_checks, initial_assumptions) =
        collect_retained_open_checks(None, None, req.open_checks);

    if !timestamp_is_plausible(&now) {
        let diag = format!("Invalid RFC3339 timestamp '{now}'");
        return build_live_action_report(
            operation,
            false,
            "none",
            req.decision_id.trim().to_string(),
            req.decision_revision.unwrap_or(0),
            req.repo_id.unwrap_or_default().to_string(),
            req.task_id.unwrap_or_default().to_string(),
            req.subject_rev.unwrap_or_default().to_string(),
            base_expected_gen,
            req.handoff_summary,
            initial_checks,
            initial_assumptions,
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Cannot evaluate decision expiry without a valid RFC3339 timestamp.".to_string(),
            Some(LiveDecisionFailureKind::StoreError {
                detail: diag.clone(),
            }),
            None,
            empty_readback_assessment(
                req.repo_id.unwrap_or_default(),
                req.task_id.unwrap_or_default(),
                req.decision_id,
                base_expected_gen,
                diag.clone(),
            ),
            None,
            None,
            diag,
            now,
        );
    }

    if let Some(handoff) = req.handoff_summary
        && let Err(err) = handoff.validate()
    {
        let diag = format!("Reconstructed handoff summary failed validation: {err}");
        return build_live_action_report(
            operation,
            false,
            "none",
            req.decision_id.trim().to_string(),
            req.decision_revision.unwrap_or(0),
            handoff.repo_id.clone(),
            req.task_id.unwrap_or_default().to_string(),
            handoff.commit_sha.clone(),
            base_expected_gen,
            req.handoff_summary,
            initial_checks,
            initial_assumptions,
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Reconstructed handoff summary is invalid and cannot anchor a live reply.".to_string(),
            Some(LiveDecisionFailureKind::InvalidHandoffSummary {
                reason: err.to_string(),
            }),
            None,
            empty_readback_assessment(
                &handoff.repo_id,
                req.task_id.unwrap_or_default(),
                req.decision_id,
                base_expected_gen,
                diag.clone(),
            ),
            None,
            None,
            diag,
            now,
        );
    }

    if !req.decisions_path.is_file() {
        let path_str = req.decisions_path.display().to_string();
        let diag = format!(
            "Durable decisions store '{}' does not exist; failing closed without creating store or lock",
            path_str
        );
        return build_live_action_report(
            operation,
            false,
            "none",
            req.decision_id.trim().to_string(),
            req.decision_revision.unwrap_or(0),
            req.repo_id.unwrap_or_default().to_string(),
            req.task_id.unwrap_or_default().to_string(),
            req.subject_rev.unwrap_or_default().to_string(),
            base_expected_gen,
            req.handoff_summary,
            initial_checks,
            initial_assumptions,
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Durable decision store is absent; native resume cannot proceed.".to_string(),
            Some(LiveDecisionFailureKind::DecisionStoreMissing { path: path_str }),
            None,
            empty_readback_assessment(
                req.repo_id.unwrap_or_default(),
                req.task_id.unwrap_or_default(),
                req.decision_id,
                base_expected_gen,
                diag.clone(),
            ),
            None,
            None,
            diag,
            now,
        );
    }

    let decision_id = req.decision_id.trim().to_string();
    let update_res = DurableDecisionStore::update_locked(req.decisions_path, |store| {
        let Some(decision) = store.decisions.get(&decision_id).cloned() else {
            let diag = format!(
                "Decision '{decision_id}' not found in durable store '{}'",
                req.decisions_path.display()
            );
            return build_live_action_report(
                operation,
                false,
                "none",
                decision_id.clone(),
                req.decision_revision.unwrap_or(0),
                req.repo_id.unwrap_or_default().to_string(),
                req.task_id.unwrap_or_default().to_string(),
                req.subject_rev.unwrap_or_default().to_string(),
                base_expected_gen,
                req.handoff_summary,
                initial_checks.clone(),
                initial_assumptions.clone(),
                false,
                false,
                NativeResumePossibility::NotPossible,
                format!("Decision '{decision_id}' does not exist; native resume is not possible."),
                Some(LiveDecisionFailureKind::DecisionNotFound {
                    decision_id: decision_id.clone(),
                }),
                Some(DecisionResumeRejection::DecisionNotFound {
                    decision_id: decision_id.clone(),
                }),
                empty_readback_assessment(
                    req.repo_id.unwrap_or_default(),
                    req.task_id.unwrap_or_default(),
                    &decision_id,
                    base_expected_gen,
                    diag.clone(),
                ),
                None,
                None,
                diag,
                now.clone(),
            );
        };

        let mismatch = req.handoff_summary.and_then(|handoff| {
            validate_handoff_against_decision(handoff, &decision, req.expected_task_generation)
        });
        let (open_checks, open_assumptions) = collect_retained_open_checks(
            req.handoff_summary.filter(|_| mismatch.is_none()),
            Some(&decision),
            req.open_checks,
        );

        let caller_grant = req.grant_id.map(str::trim).filter(|s| !s.is_empty());
        let effective_grant = caller_grant.or(decision.required_grant_id.as_deref());
        let grant_mismatch = decision
            .required_grant_id
            .as_deref()
            .zip(caller_grant)
            .is_some_and(|(req_g, got_g)| req_g != got_g);
        let grant_revoked = effective_grant.is_some_and(|g| store.revoked_grants.contains(g));
        let effective_grant_active = req.grant_active && !grant_revoked && !grant_mismatch;

        let assessment = assess_strict_decapod_task_readback(
            req.repo_root,
            &decision.subject.repo_id,
            &decision.subject.task_id,
            &decision.subject.subject_rev,
            &decision.decision_id,
            effective_grant,
            effective_grant_active,
            base_expected_gen,
            req.decapod_bin,
        );

        // 1. Live canonical custody & generation readback MUST pass first.
        if let Some((failure_kind, native_ok, reanchor_ok, resume_status, resume_reason, diag)) =
            classify_strict_readback_failure(
                &assessment,
                &decision.subject.task_id,
                &decision.subject.subject_rev,
                effective_grant,
            )
        {
            let rejection = match &failure_kind {
                LiveDecisionFailureKind::GrantInactive { grant_id } => {
                    Some(DecisionResumeRejection::RevokedGrant {
                        grant_id: grant_id
                            .clone()
                            .unwrap_or_else(|| "inactive_grant".to_string()),
                    })
                }
                LiveDecisionFailureKind::HeadDrifted {
                    expected_rev,
                    observed_rev,
                } => Some(DecisionResumeRejection::SubjectRevisionMismatch {
                    expected_rev: expected_rev.clone(),
                    actual_rev: observed_rev.clone().unwrap_or_default(),
                }),
                _ => Some(DecisionResumeRejection::OfflineOrUnverifiedReadback {
                    reason: diag.clone(),
                }),
            };
            return build_live_action_report(
                operation,
                false,
                "none",
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                native_ok,
                reanchor_ok,
                resume_status,
                resume_reason,
                Some(failure_kind),
                rejection,
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        // 2. Reconstructed handoff provenance check against the live pinned decision subject.
        if let Some(mismatch) = mismatch {
            let diag = format!(
                "Cannot verify reconstructed handoff for live decision '{}'",
                decision.decision_id
            );
            return build_live_action_report(
                operation,
                false,
                "none",
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                false,
                true,
                NativeResumePossibility::RequiresFreshReanchor,
                "Reconstructed summary provenance diverged from live decision subject; native resume from this summary is blocked until freshly re-anchored.".to_string(),
                Some(mismatch),
                None,
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        // 3. Decision expiry check BEFORE mutating store: reject old reply with NO action,
        //    retain open checks, and explicitly report that live custody still permits a fresh decision.
        if decision.is_expired_at(&now) {
            let rejection = DecisionResumeRejection::Expired {
                decision_id: decision.decision_id.clone(),
                expires_at: decision.expires_at.clone(),
                now: now.clone(),
            };
            let (native_ok, reanchor_ok, resume_status, resume_reason) =
                native_resume_from_rejection(&rejection, store, &decision);
            let diag = format!(
                "Decision '{}' expired at {} (observed_at={}); old reply rejected with no action",
                decision.decision_id, decision.expires_at, now
            );
            return build_live_action_report(
                operation,
                false,
                "none",
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                native_ok,
                reanchor_ok,
                resume_status,
                resume_reason,
                Some(LiveDecisionFailureKind::DecisionExpired {
                    decision_id: decision.decision_id.clone(),
                    expires_at: decision.expires_at.clone(),
                    now: now.clone(),
                }),
                Some(rejection),
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        // 4. Submit authorized response inside the exclusive lock.
        let response_id = req
            .response_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
                format!(
                    "resp_{}_r{}_{}_{}",
                    decision.decision_id,
                    decision.decision_revision,
                    std::process::id(),
                    seq
                )
            });
        let resp_repo_id = req
            .repo_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&decision.subject.repo_id)
            .to_string();
        let resp_task_id = req
            .task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&decision.subject.task_id)
            .to_string();
        let resp_subject_rev = req
            .subject_rev
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&decision.subject.subject_rev)
            .to_string();
        let resp_revision = req.decision_revision.unwrap_or(decision.decision_revision);

        let is_deny = matches!(req.kind, HumanDecisionResponseKind::Deny);
        let response = HumanDecisionResponse {
            response_id,
            decision_id: decision.decision_id.clone(),
            decision_revision: resp_revision,
            repo_id: resp_repo_id.clone(),
            task_id: resp_task_id.clone(),
            subject_rev: resp_subject_rev.clone(),
            actor: req.actor.trim().to_string(),
            grant_id: effective_grant.map(str::to_owned),
            kind: req.kind.clone(),
            rationale: req.rationale.trim().to_string(),
            responded_at: now.clone(),
            canonical_readback_verified: assessment.strict_verified,
            canonical_receipt_ref: assessment.readback.receipt_ref.clone(),
        };

        if let Err(rejection) = store.submit_response(response, &now) {
            let (native_ok, reanchor_ok, resume_status, resume_reason) =
                native_resume_from_rejection(&rejection, store, &decision);
            let diag = format!("Decision response rejected fail-closed: {rejection:?}");
            return build_live_action_report(
                operation,
                false,
                "none",
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                native_ok,
                reanchor_ok,
                resume_status,
                resume_reason,
                Some(LiveDecisionFailureKind::DecisionRejected {
                    rejection: rejection.clone(),
                }),
                Some(rejection),
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        let updated_decision = store
            .decisions
            .get(&decision.decision_id)
            .cloned()
            .unwrap_or(decision);

        if req.admit_resume {
            let resume_req = ResumeVerificationRequest {
                agent_repo_id: &resp_repo_id,
                agent_task_id: &resp_task_id,
                decision_id: &updated_decision.decision_id,
                agent_subject_rev: &resp_subject_rev,
                readback: &assessment.readback,
                now: &now,
            };
            let verdict = store.admit_and_consume_resume(&resume_req);
            if verdict.admissible {
                let continuation = verdict.continuation.clone();
                let diag = format!(
                    "Recorded response and admitted single-use resume for '{}' on task '{}' (grants_decapod_authority=false; open checks retained)",
                    updated_decision.decision_id, updated_decision.subject.task_id
                );
                return build_live_action_report(
                    operation,
                    true,
                    "decision_recorded_and_resume_admitted",
                    updated_decision.decision_id.clone(),
                    updated_decision.decision_revision,
                    updated_decision.subject.repo_id.clone(),
                    updated_decision.subject.task_id.clone(),
                    updated_decision.subject.subject_rev.clone(),
                    base_expected_gen,
                    req.handoff_summary,
                    open_checks,
                    open_assumptions,
                    true,
                    true,
                    NativeResumePossibility::AdmissibleWithLiveCustody,
                    "Response persisted under exclusive lock and single-use resume admitted against verified live custody; Decapod proof gates still govern completion.".to_string(),
                    None,
                    None,
                    assessment,
                    Some(verdict),
                    continuation,
                    diag,
                    now.clone(),
                );
            }
            let rejection = verdict.rejection.clone().unwrap_or(
                DecisionResumeRejection::DecisionNotActionable {
                    status: updated_decision.status,
                },
            );
            let (native_ok, reanchor_ok, resume_status, resume_reason) =
                native_resume_from_rejection(&rejection, store, &updated_decision);
            let action_taken = if is_deny {
                "decision_denied_recorded"
            } else {
                "decision_recorded"
            };
            let diag = format!(
                "Response persisted ({action_taken}) but resume admission rejected fail-closed: {rejection:?}"
            );
            return build_live_action_report(
                operation,
                false,
                action_taken,
                updated_decision.decision_id.clone(),
                updated_decision.decision_revision,
                updated_decision.subject.repo_id.clone(),
                updated_decision.subject.task_id.clone(),
                updated_decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                native_ok,
                reanchor_ok,
                resume_status,
                resume_reason,
                Some(LiveDecisionFailureKind::DecisionRejected {
                    rejection: rejection.clone(),
                }),
                Some(rejection),
                assessment,
                Some(verdict),
                None,
                diag,
                now.clone(),
            );
        }

        if is_deny {
            let diag = format!(
                "Recorded authorized human denial for '{}' under exclusive lock; resume blocked",
                updated_decision.decision_id
            );
            return build_live_action_report(
                operation,
                true,
                "decision_denied_recorded",
                updated_decision.decision_id.clone(),
                updated_decision.decision_revision,
                updated_decision.subject.repo_id.clone(),
                updated_decision.subject.task_id.clone(),
                updated_decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                false,
                false,
                NativeResumePossibility::NotPossible,
                "Decision was denied by an authorized human actor; native resume is blocked."
                    .to_string(),
                None,
                None,
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        let diag = format!(
            "Recorded authorized human response for '{}' under exclusive lock (grants_decapod_authority=false; open checks retained)",
            updated_decision.decision_id
        );
        build_live_action_report(
            operation,
            true,
            "decision_recorded",
            updated_decision.decision_id.clone(),
            updated_decision.decision_revision,
            updated_decision.subject.repo_id.clone(),
            updated_decision.subject.task_id.clone(),
            updated_decision.subject.subject_rev.clone(),
            base_expected_gen,
            req.handoff_summary,
            open_checks,
            open_assumptions,
            true,
            true,
            NativeResumePossibility::AdmissibleWithLiveCustody,
            "Authorized response persisted under exclusive lock against verified live custody; native resume is admissible via `decisions resume` (without granting Decapod authority).".to_string(),
            None,
            None,
            assessment,
            None,
            Some(updated_decision.continuation),
            diag,
            now.clone(),
        )
    });

    match update_res {
        Ok(report) => report,
        Err(err) => {
            let diag = format!("Durable decision store locked update failed: {err}");
            build_live_action_report(
                operation,
                false,
                "none",
                req.decision_id.trim().to_string(),
                req.decision_revision.unwrap_or(0),
                req.repo_id.unwrap_or_default().to_string(),
                req.task_id.unwrap_or_default().to_string(),
                req.subject_rev.unwrap_or_default().to_string(),
                base_expected_gen,
                req.handoff_summary,
                initial_checks,
                initial_assumptions,
                false,
                false,
                NativeResumePossibility::NotPossible,
                "Locked decision store transaction failed; native resume is blocked.".to_string(),
                Some(LiveDecisionFailureKind::StoreError {
                    detail: err.to_string(),
                }),
                None,
                empty_readback_assessment(
                    req.repo_id.unwrap_or_default(),
                    req.task_id.unwrap_or_default(),
                    req.decision_id,
                    base_expected_gen,
                    diag.clone(),
                ),
                None,
                None,
                diag,
                now,
            )
        }
    }
}

/// Live CLI/TUI single-use resume admission path:
/// - Serializes read-modify-write strictly through `DurableDecisionStore::update_locked`.
/// - Executes `readback_decapod_task_binding_strict` + live task-generation check inside the lock.
/// - Consumes single-use resume fencing atomically so a concurrent second consumer fails closed
///   with `DuplicateOrReplayedResponse`.
/// - NEVER grants Decapod authority or forges a `VERIFIED` state.
pub fn admit_durable_decision_resume_live(
    req: LiveDecisionResumeRequest<'_>,
) -> LiveDecisionActionReport {
    evaluate_resume_impl(req, true)
}

/// Strictly read-only resume admissibility check:
/// - Uses ONLY `DurableDecisionStore::load_from_path` (NEVER acquires or creates `.lock`,
///   NEVER mutates or rewrites `decisions_path`).
/// - Executes `readback_decapod_task_binding_strict` + live task-generation check.
pub fn check_durable_decision_resume_readonly(
    req: LiveDecisionResumeRequest<'_>,
) -> LiveDecisionActionReport {
    evaluate_resume_impl(req, false)
}

fn evaluate_resume_impl(
    req: LiveDecisionResumeRequest<'_>,
    consume_under_lock: bool,
) -> LiveDecisionActionReport {
    let operation = if consume_under_lock {
        "resume"
    } else {
        "resume_check"
    };
    let now = req.now.trim().to_string();
    let base_expected_gen = req
        .expected_task_generation
        .or_else(|| req.handoff_summary.map(|h| h.lease_generation));
    let (initial_checks, initial_assumptions) =
        collect_retained_open_checks(None, None, req.open_checks);

    if !timestamp_is_plausible(&now) {
        let diag = format!("Invalid RFC3339 timestamp '{now}'");
        return build_live_action_report(
            operation,
            false,
            "none",
            req.decision_id.trim().to_string(),
            0,
            req.repo_id.unwrap_or_default().to_string(),
            req.task_id.unwrap_or_default().to_string(),
            req.subject_rev.unwrap_or_default().to_string(),
            base_expected_gen,
            req.handoff_summary,
            initial_checks,
            initial_assumptions,
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Cannot evaluate resume admissibility without a valid RFC3339 timestamp.".to_string(),
            Some(LiveDecisionFailureKind::StoreError {
                detail: diag.clone(),
            }),
            None,
            empty_readback_assessment(
                req.repo_id.unwrap_or_default(),
                req.task_id.unwrap_or_default(),
                req.decision_id,
                base_expected_gen,
                diag.clone(),
            ),
            None,
            None,
            diag,
            now,
        );
    }

    if let Some(handoff) = req.handoff_summary
        && let Err(err) = handoff.validate()
    {
        let diag = format!("Reconstructed handoff summary failed validation: {err}");
        return build_live_action_report(
            operation,
            false,
            "none",
            req.decision_id.trim().to_string(),
            0,
            handoff.repo_id.clone(),
            req.task_id.unwrap_or_default().to_string(),
            handoff.commit_sha.clone(),
            base_expected_gen,
            req.handoff_summary,
            initial_checks,
            initial_assumptions,
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Reconstructed handoff summary is invalid; native resume blocked.".to_string(),
            Some(LiveDecisionFailureKind::InvalidHandoffSummary {
                reason: err.to_string(),
            }),
            None,
            empty_readback_assessment(
                &handoff.repo_id,
                req.task_id.unwrap_or_default(),
                req.decision_id,
                base_expected_gen,
                diag.clone(),
            ),
            None,
            None,
            diag,
            now,
        );
    }

    if !req.decisions_path.is_file() {
        let path_str = req.decisions_path.display().to_string();
        let diag = format!(
            "Durable decisions store '{}' does not exist; failing closed without creating store or lock",
            path_str
        );
        return build_live_action_report(
            operation,
            false,
            "none",
            req.decision_id.trim().to_string(),
            0,
            req.repo_id.unwrap_or_default().to_string(),
            req.task_id.unwrap_or_default().to_string(),
            req.subject_rev.unwrap_or_default().to_string(),
            base_expected_gen,
            req.handoff_summary,
            initial_checks,
            initial_assumptions,
            false,
            false,
            NativeResumePossibility::NotPossible,
            "Durable decision store is absent; native resume cannot proceed.".to_string(),
            Some(LiveDecisionFailureKind::DecisionStoreMissing { path: path_str }),
            None,
            empty_readback_assessment(
                req.repo_id.unwrap_or_default(),
                req.task_id.unwrap_or_default(),
                req.decision_id,
                base_expected_gen,
                diag.clone(),
            ),
            None,
            None,
            diag,
            now,
        );
    }

    let decision_id = req.decision_id.trim().to_string();
    let evaluate_store = |store: &mut DurableDecisionStore, mutate: bool| {
        let Some(decision) = store.decisions.get(&decision_id).cloned() else {
            let diag = format!(
                "Decision '{decision_id}' not found in durable store '{}'",
                req.decisions_path.display()
            );
            return build_live_action_report(
                operation,
                false,
                "none",
                decision_id.clone(),
                0,
                req.repo_id.unwrap_or_default().to_string(),
                req.task_id.unwrap_or_default().to_string(),
                req.subject_rev.unwrap_or_default().to_string(),
                base_expected_gen,
                req.handoff_summary,
                initial_checks.clone(),
                initial_assumptions.clone(),
                false,
                false,
                NativeResumePossibility::NotPossible,
                format!("Decision '{decision_id}' does not exist; native resume is not possible."),
                Some(LiveDecisionFailureKind::DecisionNotFound {
                    decision_id: decision_id.clone(),
                }),
                Some(DecisionResumeRejection::DecisionNotFound {
                    decision_id: decision_id.clone(),
                }),
                empty_readback_assessment(
                    req.repo_id.unwrap_or_default(),
                    req.task_id.unwrap_or_default(),
                    &decision_id,
                    base_expected_gen,
                    diag.clone(),
                ),
                None,
                None,
                diag,
                now.clone(),
            );
        };

        let mismatch = req.handoff_summary.and_then(|handoff| {
            validate_handoff_against_decision(handoff, &decision, req.expected_task_generation)
        });
        let (open_checks, open_assumptions) = collect_retained_open_checks(
            req.handoff_summary.filter(|_| mismatch.is_none()),
            Some(&decision),
            req.open_checks,
        );

        let caller_grant = req.grant_id.map(str::trim).filter(|s| !s.is_empty());
        let effective_grant = caller_grant.or(decision.required_grant_id.as_deref());
        let grant_mismatch = decision
            .required_grant_id
            .as_deref()
            .zip(caller_grant)
            .is_some_and(|(req_g, got_g)| req_g != got_g);
        let grant_revoked = effective_grant.is_some_and(|g| store.revoked_grants.contains(g));
        let effective_grant_active = req.grant_active && !grant_revoked && !grant_mismatch;

        let assessment = assess_strict_decapod_task_readback(
            req.repo_root,
            &decision.subject.repo_id,
            &decision.subject.task_id,
            &decision.subject.subject_rev,
            &decision.decision_id,
            effective_grant,
            effective_grant_active,
            base_expected_gen,
            req.decapod_bin,
        );

        // 1. Live canonical custody & generation readback MUST pass first.
        if let Some((failure_kind, native_ok, reanchor_ok, resume_status, resume_reason, diag)) =
            classify_strict_readback_failure(
                &assessment,
                &decision.subject.task_id,
                &decision.subject.subject_rev,
                effective_grant,
            )
        {
            let rejection = match &failure_kind {
                LiveDecisionFailureKind::GrantInactive { grant_id } => {
                    Some(DecisionResumeRejection::RevokedGrant {
                        grant_id: grant_id
                            .clone()
                            .unwrap_or_else(|| "inactive_grant".to_string()),
                    })
                }
                LiveDecisionFailureKind::HeadDrifted {
                    expected_rev,
                    observed_rev,
                } => Some(DecisionResumeRejection::SubjectRevisionMismatch {
                    expected_rev: expected_rev.clone(),
                    actual_rev: observed_rev.clone().unwrap_or_default(),
                }),
                _ => Some(DecisionResumeRejection::OfflineOrUnverifiedReadback {
                    reason: diag.clone(),
                }),
            };
            return build_live_action_report(
                operation,
                false,
                "none",
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                native_ok,
                reanchor_ok,
                resume_status,
                resume_reason,
                Some(failure_kind),
                rejection,
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        // 2. Reconstructed handoff provenance check against live decision subject.
        if let Some(mismatch) = mismatch {
            let diag = format!(
                "Cannot verify reconstructed handoff for live decision '{}'",
                decision.decision_id
            );
            return build_live_action_report(
                operation,
                false,
                "none",
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                false,
                true,
                NativeResumePossibility::RequiresFreshReanchor,
                "Reconstructed summary provenance diverged from live decision subject; fresh re-anchor is required.".to_string(),
                Some(mismatch),
                None,
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        // 3. Decision expiry check: reject with no action, retain open checks, report live custody.
        if decision.is_expired_at(&now) {
            let rejection = DecisionResumeRejection::Expired {
                decision_id: decision.decision_id.clone(),
                expires_at: decision.expires_at.clone(),
                now: now.clone(),
            };
            let (native_ok, reanchor_ok, resume_status, resume_reason) =
                native_resume_from_rejection(&rejection, store, &decision);
            let diag = format!(
                "Decision '{}' expired at {} (observed_at={}); resume rejected with no action",
                decision.decision_id, decision.expires_at, now
            );
            return build_live_action_report(
                operation,
                false,
                "none",
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                native_ok,
                reanchor_ok,
                resume_status,
                resume_reason,
                Some(LiveDecisionFailureKind::DecisionExpired {
                    decision_id: decision.decision_id.clone(),
                    expires_at: decision.expires_at.clone(),
                    now: now.clone(),
                }),
                Some(rejection),
                assessment,
                None,
                None,
                diag,
                now.clone(),
            );
        }

        // 4. Verify & optionally consume single-use resume gate.
        let agent_repo_id = req
            .repo_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&decision.subject.repo_id);
        let agent_task_id = req
            .task_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&decision.subject.task_id);
        let agent_subject_rev = req
            .subject_rev
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&decision.subject.subject_rev);

        let resume_req = ResumeVerificationRequest {
            agent_repo_id,
            agent_task_id,
            decision_id: &decision.decision_id,
            agent_subject_rev,
            readback: &assessment.readback,
            now: &now,
        };
        let verdict = if mutate {
            store.admit_and_consume_resume(&resume_req)
        } else {
            store.verify_resume_admissibility(&resume_req)
        };

        if verdict.admissible {
            let action_taken = if mutate {
                "resume_admitted"
            } else {
                "check_only_no_mutation"
            };
            let continuation = verdict.continuation.clone();
            let diag = if mutate {
                format!(
                    "Single-use resume admitted and consumed under exclusive lock for '{}' on task '{}' (grants_decapod_authority=false; open checks retained)",
                    decision.decision_id, decision.subject.task_id
                )
            } else {
                format!(
                    "Read-only resume check passed for '{}' on task '{}' (no store mutation; grants_decapod_authority=false)",
                    decision.decision_id, decision.subject.task_id
                )
            };
            return build_live_action_report(
                operation,
                true,
                action_taken,
                decision.decision_id.clone(),
                decision.decision_revision,
                decision.subject.repo_id.clone(),
                decision.subject.task_id.clone(),
                decision.subject.subject_rev.clone(),
                base_expected_gen,
                req.handoff_summary,
                open_checks,
                open_assumptions,
                true,
                true,
                NativeResumePossibility::AdmissibleWithLiveCustody,
                if mutate {
                    "Live custody verified and single-use resume consumed atomically; Decapod proof gates still govern completion.".to_string()
                } else {
                    "Live custody verified; native resume is admissible (read-only check took no mutation).".to_string()
                },
                None,
                None,
                assessment,
                Some(verdict),
                continuation,
                diag,
                now.clone(),
            );
        }

        let rejection =
            verdict
                .rejection
                .clone()
                .unwrap_or(DecisionResumeRejection::DecisionNotActionable {
                    status: decision.status,
                });
        let (native_ok, reanchor_ok, resume_status, resume_reason) =
            native_resume_from_rejection(&rejection, store, &decision);
        let diag = format!("Resume admission rejected fail-closed: {rejection:?}");
        build_live_action_report(
            operation,
            false,
            "none",
            decision.decision_id.clone(),
            decision.decision_revision,
            decision.subject.repo_id.clone(),
            decision.subject.task_id.clone(),
            decision.subject.subject_rev.clone(),
            base_expected_gen,
            req.handoff_summary,
            open_checks,
            open_assumptions,
            native_ok,
            reanchor_ok,
            resume_status,
            resume_reason,
            Some(LiveDecisionFailureKind::DecisionRejected {
                rejection: rejection.clone(),
            }),
            Some(rejection),
            assessment,
            Some(verdict),
            None,
            diag,
            now.clone(),
        )
    };

    let result = if consume_under_lock {
        DurableDecisionStore::update_locked(req.decisions_path, |store| evaluate_store(store, true))
    } else {
        DurableDecisionStore::load_from_path(req.decisions_path)
            .map(|mut store| evaluate_store(&mut store, false))
    };

    match result {
        Ok(report) => report,
        Err(err) => {
            let diag = format!("Durable decision store read/update failed: {err}");
            build_live_action_report(
                operation,
                false,
                "none",
                req.decision_id.trim().to_string(),
                0,
                req.repo_id.unwrap_or_default().to_string(),
                req.task_id.unwrap_or_default().to_string(),
                req.subject_rev.unwrap_or_default().to_string(),
                base_expected_gen,
                req.handoff_summary,
                initial_checks,
                initial_assumptions,
                false,
                false,
                NativeResumePossibility::NotPossible,
                "Decision store could not be read/updated; native resume is blocked.".to_string(),
                Some(LiveDecisionFailureKind::StoreError {
                    detail: err.to_string(),
                }),
                None,
                empty_readback_assessment(
                    req.repo_id.unwrap_or_default(),
                    req.task_id.unwrap_or_default(),
                    req.decision_id,
                    base_expected_gen,
                    diag.clone(),
                ),
                None,
                None,
                diag,
                now,
            )
        }
    }
}

/// Renders a calm, plain-text (zero ANSI escape) Atelier terminal report for a
/// `LiveDecisionActionReport` suitable for CLI stdout/stderr or TUI inspection.
pub fn render_live_decision_action_report(report: &LiveDecisionActionReport) -> String {
    let verdict_badge = if report.admitted {
        "[ADMITTED]"
    } else {
        "[REJECTED:FAIL_CLOSED]"
    };
    let head_display = report.observed_head_rev.as_deref().unwrap_or("unavailable");
    let expected_gen = report
        .expected_task_generation
        .map(|g| g.to_string())
        .unwrap_or_else(|| "-".to_string());
    let observed_gen = report
        .observed_task_generation
        .map(|g| g.to_string())
        .unwrap_or_else(|| "-".to_string());
    let task_status = report
        .readback
        .observed_task_status
        .as_deref()
        .unwrap_or("unknown");

    let mut lines = vec![
        format!(
            "Decision Action {} {} | op={} | action_taken={}",
            verdict_badge,
            report.native_resume_status.text_badge(),
            sanitize_line(&report.operation),
            sanitize_line(&report.action_taken),
        ),
        format!(
            "  Subject: decision={} (r{}) · repo={} · task={} [status={}]",
            sanitize_line(&report.decision_id),
            report.decision_revision,
            sanitize_line(&report.repo_id),
            sanitize_line(&report.task_id),
            sanitize_line(task_status),
        ),
        format!(
            "  Custody Readback: expected_rev={} · observed_head={} · gen={}/{} · strict_verified={}",
            sanitize_line(&report.expected_subject_rev),
            sanitize_line(head_display),
            expected_gen,
            observed_gen,
            report.readback.strict_verified,
        ),
        format!(
            "  Context Source: {}{} [reconstructed_grants_authority={} · transfers_lease={}]",
            sanitize_line(&report.context_source),
            report
                .handoff_id
                .as_deref()
                .map(|id| format!(" ({})", sanitize_line(id)))
                .unwrap_or_default(),
            report.reconstructed_context_grants_authority,
            report.reconstructed_context_transfers_lease,
        ),
        format!(
            "  Native Resume: possible={} · fresh_reanchor_possible={} · status={} — {}",
            report.native_resume_possible,
            report.fresh_reanchor_possible,
            report.native_resume_status.as_str(),
            sanitize_digest_text(&report.native_resume_reason),
        ),
        format!("  Diagnostic: {}", sanitize_digest_text(&report.diagnostic)),
    ];

    if let Some(ref cont) = report.continuation {
        lines.push(format!(
            "  Continuation: {} — {}",
            sanitize_line(&cont.admissible_action),
            sanitize_digest_text(&cont.next_step_summary),
        ));
    }

    lines.push(format!(
        "  Open Checks Retained ({}, retained={}):",
        report.open_checks.len(),
        report.open_checks_retained
    ));
    if report.open_checks.is_empty() {
        lines.push("    (none)".to_string());
    } else {
        for check in &report.open_checks {
            lines.push(format!("    - {}", sanitize_digest_text(check)));
        }
    }

    if !report.open_assumptions.is_empty() {
        lines.push(format!(
            "  Open Assumptions ({}):",
            report.open_assumptions.len()
        ));
        for assump in &report.open_assumptions {
            lines.push(format!("    - {}", sanitize_digest_text(assump)));
        }
    }

    lines.push(format!(
        "  Authority Boundary: [AUTH:NONE] grants_decapod_authority={} · forges_verified_state={} · observed_at={}",
        report.grants_decapod_authority,
        report.forges_verified_state,
        sanitize_line(&report.observed_at),
    ));

    lines.join("\n")
}

// ============================================================================
// Internal Sanitization & Policy Helpers
// ============================================================================

fn normalize_repo_slug(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("repo:")
        .trim_end_matches(".git")
        .to_ascii_lowercase()
}

fn text_claims_blanket_authorization(title: &str, body: &str) -> bool {
    let lower = format!("{title}\n{body}").to_ascii_lowercase();
    BLANKET_AUTH_PHRASES
        .iter()
        .any(|needle| lower.contains(needle))
}

fn is_sensitive_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    SENSITIVE_PATH_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn contains_forbidden_digest_markers(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_DIGEST_TEXT_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn sanitize_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_space = false;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim().to_string()
}

fn sanitize_digest_text(raw: &str) -> String {
    let stripped = strip_private_prompt_and_reasoning(raw);
    let redacted = redact_secrets(&stripped);
    let cleaned = sanitize_line(&redacted);
    truncate_chars(&cleaned, MAX_DIGEST_TEXT_CHARS)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

fn check_json_value_clean(value: &Value) -> Result<(), UnattendedIntakeError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if is_forbidden_private_telemetry_key(k) {
                    return Err(UnattendedIntakeError::SensitiveMaterialRejected(format!(
                        "forbidden_key:{k}"
                    )));
                }
                check_json_value_clean(v)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_json_value_clean(item)?;
            }
        }
        Value::String(s) => {
            if contains_sensitive_material(s) {
                return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                    "sensitive_material_in_digest".to_string(),
                ));
            }
            if contains_forbidden_digest_markers(s) {
                return Err(UnattendedIntakeError::SensitiveMaterialRejected(
                    "forbidden_transcript_marker_in_digest".to_string(),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_operation_id_is_stable_across_repo_casing_and_prefix() {
        let a = LogicalOperationId::derive(
            "DecapodLabs/amnion",
            "github:DecapodLabs/amnion#49",
            "intake.rule.v1",
            "rev-1",
        );
        let b = LogicalOperationId::derive(
            "repo:decapodlabs/amnion.git",
            "github:DecapodLabs/amnion#49",
            "intake.rule.v1",
            "rev-1",
        );
        assert_eq!(a, b);
    }

    #[test]
    fn machine_recoverable_blockage_never_creates_human_gate() {
        let cls = classify_blockage(
            OperationalState::AutonomousRepair,
            Some(ProviderErrorDisposition::RateLimited),
            false,
            "429 rate limited",
        );
        assert!(!cls.is_genuine_human());
    }
}
