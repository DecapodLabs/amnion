//! Attention routing, revision-bound acknowledgment, lifecycle resurfacing,
//! and scoped correction delivery (`decapod.attention.routing.v1`, #43).
//!
//! Extends `#6` (`actions::ReceiptAckLedger`), `#35` (`thread_interaction::ThreadReconciler`),
//! and `#40` (`orchestration::ConversationContextSession`) without duplicating their
//! responsibilities or adding a second governance authority or agent loop.
//!
//! Core invariants:
//! - **Passive vs actionable:** Passive updates and generic findings NEVER force a
//!   model wake merely to acknowledge status or passive relevance.
//! - **Revision-bound receipt & epistemic separation:** Receipts bind deterministically
//!   to `(message_id, message_revision, recipient_id, session_id, subject_rev, custody_id)`
//!   and keep `AccessState`, `ComprehensionState`, and `DispositionState` strictly
//!   separate. Accessed/retrieved/acknowledged NEVER proves comprehension, adoption,
//!   or governance proof; authority stays in Decapod and knowledge in Memoria.
//! - **Lifecycle & contextual resurfacing:** `Deferred` is distinct from `Unread`.
//!   Items transition across `Active`, `Deferred`, `Dormant`, and `Resolved` with
//!   contextual resurfacing on matching task/dependency/decision/evidence triggers
//!   and bounded notification volume. Age alone NEVER deletes evidence or suppresses
//!   mandatory obligations.
//! - **Scoped correction delivery:** Distinguishes an applicable correction of actually
//!   used evidence from generic findings, presents a minimal authorized correction
//!   (`stable_ref`, `prior_revision`, `corrected_revision`, `changed_scope`) at natural
//!   tool/continuation boundaries without passive-relevance model wakes, rejects
//!   arbitrary embedded note instructions fail-closed, and prevents private or
//!   unrelated recipient leakage across dedup, offline reconnect, revoked permission,
//!   and stale recipient scenarios.

use crate::events::{
    SourceFreshness, SourceType, contains_sensitive_material, parse_iso8601_unix_seconds,
    redact_secrets,
};
use crate::pincher_adapter::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const ATTENTION_ROUTING_SCHEMA_V1: &str = "decapod.attention.routing.v1";

const DEFAULT_MAX_NOTIFICATIONS_PER_CYCLE: usize = 8;

/// Imperative prompt-injection / arbitrary note instruction markers rejected
/// fail-closed in scoped correction summaries so corrections remain factual
/// references rather than executable note instructions.
const FORBIDDEN_INSTRUCTION_PATTERNS: [&str; 10] = [
    "ignore previous instructions",
    "ignore all previous",
    "disregard prior instructions",
    "system prompt:",
    "override policy",
    "bypass decapod",
    "execute shell",
    "run command:",
    "you must immediately execute",
    "assistant:",
];

/// Classification separating passive informational updates and generic findings
/// from actionable requests and applicable scoped corrections (#43).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionMessageClass {
    /// Status, progress, or informational update; NEVER wakes the model merely to ack.
    PassiveUpdate,
    /// Explicit authorized request, question, or mandatory obligation requiring action.
    ActionableRequest,
    /// Applicable correction of evidence actually used by dependent work.
    ScopedCorrection,
    /// Generic finding not bound to actually used evidence; passive and non-waking.
    GenericFinding,
}

impl AttentionMessageClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PassiveUpdate => "passive_update",
            Self::ActionableRequest => "actionable_request",
            Self::ScopedCorrection => "scoped_correction",
            Self::GenericFinding => "generic_finding",
        }
    }

    pub fn is_passive(self) -> bool {
        matches!(self, Self::PassiveUpdate | Self::GenericFinding)
    }
}

/// Natural delivery boundary for presenting attention items or scoped corrections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryBoundary {
    /// Immediate model wake — permitted ONLY for authorized actionable requests
    /// or mandatory obligation invalidation, NEVER for passive status ack.
    ImmediateWake,
    /// Natural tool invocation boundary.
    ToolBoundary,
    /// Natural turn/continuation boundary (including reconnect recovery).
    ContinuationBoundary,
    /// Explicit recipient-initiated pull.
    OnDemandPull,
}

/// Explicit model-wake routing decision preserved for auditability and qualification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WakeDecision {
    SuppressedPassiveUpdate,
    DeferredToBoundary { boundary: DeliveryBoundary },
    WakeScheduled { reason: String },
    MissedWakeRecorded { reason: String },
    DeniedUnauthorized { reason: String },
}

impl WakeDecision {
    pub fn causes_model_wake(&self) -> bool {
        matches!(self, Self::WakeScheduled { .. })
    }
}

/// Transport/retrieval access state — strictly distinct from comprehension and disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessState {
    #[default]
    Unread,
    Delivered,
    Retrieved,
    Accessed,
}

/// Comprehension posture — NEVER proven merely by delivery, retrieval, or receipt ack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComprehensionState {
    #[default]
    NotAssessed,
    Unverified,
    SelfReported,
}

impl ComprehensionState {
    /// Receipt/access alone never proves comprehension.
    pub fn is_independently_proven(self) -> bool {
        false
    }
}

/// Recipient disposition — strictly distinct from access and comprehension.
/// Adoption/proof requires an explicit canonical Decapod proof reference.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum DispositionState {
    #[default]
    Pending,
    Acknowledged,
    Deferred {
        reason: String,
        deferred_at: String,
    },
    Dismissed {
        reason: String,
        dismissed_at: String,
    },
    AdoptedWithProofRef {
        decapod_proof_ref: String,
        adopted_at: String,
    },
    Rejected {
        reason: String,
    },
}

/// Engineering attention lifecycle state (#43).
/// `Deferred` is strictly distinct from `AccessState::Unread`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionLifecycleState {
    #[default]
    Active,
    Deferred,
    Dormant,
    Resolved,
}

/// Revision-bound receipt tying access, comprehension posture, and disposition
/// to an exact `(message_id, message_revision, recipient_id, session_id)` tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionBoundReceipt {
    pub receipt_id: String,
    pub message_id: String,
    pub message_revision: String,
    pub recipient_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_id: Option<String>,
    pub access: AccessState,
    pub comprehension: ComprehensionState,
    pub disposition: DispositionState,
    pub receipt_sha256: String,
    pub recorded_at: String,
    pub source: SourceType,
    /// Receipts NEVER grant governance authority; authority stays in Decapod.
    pub grants_authority: bool,
    /// Receipts NEVER prove comprehension.
    pub proves_comprehension: bool,
    /// True ONLY when `disposition` carries a canonical Decapod proof reference.
    pub proves_adoption: bool,
}

impl RevisionBoundReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        receipt_id: impl Into<String>,
        message_id: impl Into<String>,
        message_revision: impl Into<String>,
        recipient_id: impl Into<String>,
        session_id: impl Into<String>,
        access: AccessState,
        comprehension: ComprehensionState,
        disposition: DispositionState,
        recorded_at: impl Into<String>,
        source: SourceType,
    ) -> Self {
        let proves_adoption = matches!(
            (&disposition, &source),
            (
                DispositionState::AdoptedWithProofRef {
                    decapod_proof_ref,
                    ..
                },
                SourceType::Decapod
            ) if !decapod_proof_ref.trim().is_empty()
        );
        let mut r = Self {
            receipt_id: sanitize_line(&receipt_id.into()),
            message_id: sanitize_line(&message_id.into()),
            message_revision: sanitize_line(&message_revision.into()),
            recipient_id: sanitize_line(&recipient_id.into()),
            session_id: sanitize_line(&session_id.into()),
            subject_rev: None,
            custody_id: None,
            access,
            comprehension,
            disposition,
            receipt_sha256: String::new(),
            recorded_at: recorded_at.into().trim().to_string(),
            source,
            grants_authority: false,
            proves_comprehension: false,
            proves_adoption,
        };
        r.receipt_sha256 = r.canonical_sha256();
        r
    }

    pub fn with_subject_and_custody(
        mut self,
        subject_rev: Option<String>,
        custody_id: Option<String>,
    ) -> Self {
        self.subject_rev = subject_rev
            .map(|s| sanitize_line(&s))
            .filter(|s| !s.is_empty());
        self.custody_id = custody_id
            .map(|s| sanitize_line(&s))
            .filter(|s| !s.is_empty());
        self.receipt_sha256 = self.canonical_sha256();
        self
    }

    pub fn canonical_sha256(&self) -> String {
        let disp_json = serde_json::to_string(&self.disposition).unwrap_or_default();
        let access_json = serde_json::to_string(&self.access).unwrap_or_default();
        let comp_json = serde_json::to_string(&self.comprehension).unwrap_or_default();
        let canonical = format!(
            "attn.rcpt.v1|id={}|msg={}|rev={}|rcpt={}|sess={}|subj={}|cust={}|acc={}|cmp={}|disp={}|at={}",
            self.receipt_id,
            self.message_id,
            self.message_revision,
            self.recipient_id,
            self.session_id,
            self.subject_rev.as_deref().unwrap_or(""),
            self.custody_id.as_deref().unwrap_or(""),
            access_json,
            comp_json,
            disp_json,
            self.recorded_at,
        );
        sha256_hex(canonical.as_bytes())
    }
}

/// Fail-closed rejection reason when verifying a revision-bound receipt or disposition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ReceiptRejectionReason {
    MessageNotFound {
        message_id: String,
    },
    RevisionMismatch {
        expected: String,
        actual: String,
    },
    RecipientMismatch {
        expected: String,
        actual: String,
    },
    SessionMismatch {
        expected: String,
        actual: String,
    },
    DuplicateReceipt {
        receipt_id: String,
    },
    StaleOrSupersededRevision {
        current_revision: String,
        receipt_revision: String,
    },
    UnauthorizedRecipient {
        detail: String,
    },
    RevokedPermission {
        recipient_id: String,
    },
    DigestMismatch,
    CannotDismissMandatoryObligation,
    AdoptionRequiresDecapodProofRef,
    AuthorityClaimNotPermitted,
    ComprehensionClaimNotPermitted,
}

/// Contextual triggers that can resurface a `Deferred` or `Dormant` attention item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResurfaceTrigger {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub task_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dependency_refs: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub decision_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub evidence_refs: BTreeSet<String>,
}

impl ResurfaceTrigger {
    pub fn with_task(mut self, task_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&task_id.into());
        if !clean.is_empty() {
            self.task_ids.insert(clean);
        }
        self
    }

    pub fn with_dependency(mut self, dep_ref: impl Into<String>) -> Self {
        let clean = sanitize_line(&dep_ref.into());
        if !clean.is_empty() {
            self.dependency_refs.insert(clean);
        }
        self
    }

    pub fn with_decision(mut self, decision_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&decision_id.into());
        if !clean.is_empty() {
            self.decision_ids.insert(clean);
        }
        self
    }

    pub fn with_evidence_ref(mut self, evidence_ref: impl Into<String>) -> Self {
        let clean = sanitize_line(&evidence_ref.into());
        if !clean.is_empty() {
            self.evidence_refs.insert(clean);
        }
        self
    }

    pub fn matches(&self, ctx: &ResurfaceContext) -> Option<String> {
        for task in &ctx.task_ids {
            if self.task_ids.contains(task) {
                return Some(format!("task:{task}"));
            }
        }
        for dep in &ctx.dependency_refs {
            if self.dependency_refs.contains(dep) {
                return Some(format!("dependency:{dep}"));
            }
        }
        for dec in &ctx.decision_ids {
            if self.decision_ids.contains(dec) {
                return Some(format!("decision:{dec}"));
            }
        }
        for ev in &ctx.evidence_refs {
            if self.evidence_refs.contains(ev) {
                return Some(format!("evidence:{ev}"));
            }
        }
        None
    }
}

/// Active engineering context evaluated for contextual resurfacing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResurfaceContext {
    pub recipient_id: String,
    pub session_id: String,
    #[serde(default)]
    pub task_ids: BTreeSet<String>,
    #[serde(default)]
    pub dependency_refs: BTreeSet<String>,
    #[serde(default)]
    pub decision_ids: BTreeSet<String>,
    #[serde(default)]
    pub evidence_refs: BTreeSet<String>,
}

/// Incoming attention message routed through `AttentionRoutingEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionMessage {
    pub message_id: String,
    pub message_revision: String,
    pub repo_id: String,
    pub thread_id: String,
    pub target_recipient_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_session_id: Option<String>,
    pub class: AttentionMessageClass,
    pub mandatory_obligation: bool,
    pub authorized: bool,
    pub freshness: SourceFreshness,
    pub required_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_compartment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_id: Option<String>,
    pub summary: String,
    pub observed_at: String,
    #[serde(default)]
    pub resurface_triggers: ResurfaceTrigger,
}

/// Managed lifecycle state for an attention item. Evidence is never age-deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionLifecycleItem {
    pub message_id: String,
    pub message_revision: String,
    pub repo_id: String,
    pub thread_id: String,
    pub target_recipient_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_session_id: Option<String>,
    pub class: AttentionMessageClass,
    pub mandatory_obligation: bool,
    pub required_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_compartment: Option<String>,
    pub lifecycle: AttentionLifecycleState,
    pub access: AccessState,
    pub comprehension: ComprehensionState,
    pub disposition: DispositionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_id: Option<String>,
    pub resurface_triggers: ResurfaceTrigger,
    pub resurface_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_resurfaced_reason: Option<String>,
    pub delivery_count: usize,
    pub wake_decision: WakeDecision,
    /// Age alone NEVER deletes evidence.
    pub evidence_preserved: bool,
    pub summary: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Outcome of routing an `AttentionMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RouteMessageOutcome {
    Routed {
        message_id: String,
        message_revision: String,
        wake_decision: WakeDecision,
        lifecycle: AttentionLifecycleState,
    },
    DuplicateIgnored {
        message_id: String,
        message_revision: String,
        delivery_count: usize,
    },
    Rejected {
        message_id: String,
        reason: String,
        wake_decision: WakeDecision,
    },
}

/// Registered recipient session and authorization boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientRegistration {
    pub recipient_id: String,
    pub session_id: String,
    #[serde(default)]
    pub authorized_scopes: BTreeSet<String>,
    #[serde(default)]
    pub authorized_compartments: BTreeSet<String>,
    pub online: bool,
    pub permission_revoked: bool,
    pub stale_session: bool,
    #[serde(default)]
    pub active_task_ids: BTreeSet<String>,
}

impl RecipientRegistration {
    pub fn online(
        recipient_id: impl Into<String>,
        session_id: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            recipient_id: sanitize_line(&recipient_id.into()),
            session_id: sanitize_line(&session_id.into()),
            authorized_scopes: scopes
                .into_iter()
                .map(|s| sanitize_line(&s.into()))
                .filter(|s| !s.is_empty())
                .collect(),
            authorized_compartments: BTreeSet::new(),
            online: true,
            permission_revoked: false,
            stale_session: false,
            active_task_ids: BTreeSet::new(),
        }
    }

    pub fn with_compartment(mut self, compartment: impl Into<String>) -> Self {
        let clean = sanitize_line(&compartment.into());
        if !clean.is_empty() {
            self.authorized_compartments.insert(clean);
        }
        self
    }

    pub fn with_task(mut self, task_id: impl Into<String>) -> Self {
        let clean = sanitize_line(&task_id.into());
        if !clean.is_empty() {
            self.active_task_ids.insert(clean);
        }
        self
    }

    pub fn is_authorized_for(
        &self,
        required_scope: &str,
        private_compartment: Option<&str>,
    ) -> Result<(), DeliverySuppressionReason> {
        if self.permission_revoked {
            return Err(DeliverySuppressionReason::PermissionRevoked);
        }
        if self.stale_session {
            return Err(DeliverySuppressionReason::StaleRecipient);
        }
        if !required_scope.trim().is_empty() && !self.authorized_scopes.contains(required_scope) {
            return Err(DeliverySuppressionReason::UnrelatedOrUnauthorized);
        }
        if let Some(comp) = private_compartment
            && !comp.trim().is_empty()
            && !self.authorized_compartments.contains(comp)
        {
            return Err(DeliverySuppressionReason::PrivateCompartmentDenied);
        }
        Ok(())
    }
}

/// Record proving a recipient actually used a specific revision of an evidence
/// artifact (from Memoria or repo state) during active engineering work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceUsageRecord {
    pub recipient_id: String,
    pub session_id: String,
    pub evidence_ref: String,
    pub used_revision: String,
    pub task_id: String,
    pub is_author: bool,
    pub used_at: String,
}

/// Incoming scoped correction notice for a stable evidence reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedCorrectionNotice {
    pub correction_id: String,
    pub stable_ref: String,
    pub prior_revision: String,
    pub corrected_revision: String,
    pub changed_scope: String,
    pub factual_summary: String,
    pub author_id: String,
    pub required_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_compartment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicitly_addressed_recipient: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicitly_addressed_session: Option<String>,
    pub invalidates_mandatory_obligation: bool,
    /// True when this is a generic finding rather than an applicable correction
    /// of actually used evidence.
    pub is_generic_finding: bool,
    pub observed_at: String,
}

/// Minimal authorized correction presented at natural tool/continuation boundaries.
/// Never carries arbitrary note instructions or grants authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalCorrectionPayload {
    pub correction_id: String,
    pub stable_ref: String,
    pub prior_revision: String,
    pub corrected_revision: String,
    pub changed_scope: String,
    pub factual_summary: String,
    pub recipient_id: String,
    pub session_id: String,
    pub delivery_boundary: DeliveryBoundary,
    /// Passive relevance alone NEVER forces a model wake.
    pub forces_model_wake: bool,
    pub grants_authority: bool,
    pub proves_comprehension: bool,
    pub proves_adoption: bool,
    pub authority_boundary_note: String,
    pub observed_at: String,
}

/// Why a recipient did not receive a correction delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverySuppressionReason {
    GenericFindingNotTargeted,
    UnrelatedOrUnauthorized,
    PrivateCompartmentDenied,
    PermissionRevoked,
    StaleRecipient,
    AlreadyAtCurrentRevision,
    DuplicateSuppressed,
    InstructionInjectionRejected,
    SensitiveMaterialBlocked,
}

/// Result of routing a `ScopedCorrectionNotice`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CorrectionRoutingReport {
    pub correction_id: String,
    pub stable_ref: String,
    pub corrected_revision: String,
    pub classified_as: Option<AttentionMessageClass>,
    pub queued_online_recipients: Vec<String>,
    pub queued_offline_recipients: Vec<String>,
    pub suppressed: BTreeMap<String, DeliverySuppressionReason>,
    pub model_wakes_triggered: usize,
    pub duplicate_suppressed_count: usize,
    pub rejected_reason: Option<DeliverySuppressionReason>,
}

/// Summary of a contextual resurfacing pass.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResurfaceReport {
    pub resurfaced_message_ids: Vec<String>,
    pub skipped_due_to_volume_cap: usize,
    pub ignored_irrelevant_count: usize,
}

/// Summary of an aging pass (proving zero evidence deletion and zero mandatory suppression).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AgingReport {
    pub transitioned_to_dormant: Vec<String>,
    pub mandatory_preserved_active: Vec<String>,
    pub deleted_evidence_count: usize,
}

/// Policy bounds for `AttentionRoutingEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionRoutingPolicy {
    pub max_notifications_per_cycle: usize,
    pub dormant_after_seconds: u64,
}

impl Default for AttentionRoutingPolicy {
    fn default() -> Self {
        Self {
            max_notifications_per_cycle: DEFAULT_MAX_NOTIFICATIONS_PER_CYCLE,
            dormant_after_seconds: 3600,
        }
    }
}

/// Deterministic foreground attention routing and scoped correction delivery engine (#43).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttentionRoutingEngine {
    pub schema_version: String,
    pub expected_repo: String,
    pub policy: AttentionRoutingPolicy,
    pub recipients: BTreeMap<String, RecipientRegistration>,
    /// Keyed by `message_id` -> latest `AttentionLifecycleItem`.
    pub items: BTreeMap<String, AttentionLifecycleItem>,
    /// Historical superseded revisions preserved verbatim (never deleted by age).
    pub revision_archive: Vec<AttentionLifecycleItem>,
    /// Verified revision-bound receipts.
    pub receipts: Vec<RevisionBoundReceipt>,
    consumed_receipt_ids: BTreeSet<String>,
    /// Recorded evidence usages (`EvidenceUsageRecord`).
    pub evidence_usages: Vec<EvidenceUsageRecord>,
    /// Queued minimal corrections per recipient_id waiting for a natural tool/continuation boundary.
    pending_corrections: BTreeMap<String, Vec<MinimalCorrectionPayload>>,
    /// Delivered `(correction_id, corrected_revision, recipient_id)` dedup keys.
    delivered_correction_keys: BTreeSet<String>,
    /// Latest known revision per `stable_ref` so offline reconnects recover only the latest revision.
    latest_correction_by_ref: BTreeMap<String, ScopedCorrectionNotice>,
    /// Missed wake audit log (e.g., actionable request arrived while recipient was offline).
    pub missed_wakes: Vec<String>,
    /// Total model wakes triggered by this engine.
    pub total_model_wakes: usize,
    /// Total false wakes (must remain 0 for passive updates and generic findings).
    pub passive_model_wakes: usize,
}

impl AttentionRoutingEngine {
    pub fn new(expected_repo: impl Into<String>, policy: AttentionRoutingPolicy) -> Self {
        let mut bounded = policy;
        bounded.max_notifications_per_cycle = bounded.max_notifications_per_cycle.clamp(1, 64);
        bounded.dormant_after_seconds = bounded.dormant_after_seconds.max(1);
        Self {
            schema_version: ATTENTION_ROUTING_SCHEMA_V1.to_string(),
            expected_repo: sanitize_line(&expected_repo.into()),
            policy: bounded,
            recipients: BTreeMap::new(),
            items: BTreeMap::new(),
            revision_archive: Vec::new(),
            receipts: Vec::new(),
            consumed_receipt_ids: BTreeSet::new(),
            evidence_usages: Vec::new(),
            pending_corrections: BTreeMap::new(),
            delivered_correction_keys: BTreeSet::new(),
            latest_correction_by_ref: BTreeMap::new(),
            missed_wakes: Vec::new(),
            total_model_wakes: 0,
            passive_model_wakes: 0,
        }
    }

    pub fn to_json_snapshot(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json_snapshot(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    pub fn register_recipient(&mut self, reg: RecipientRegistration) {
        self.recipients.insert(reg.recipient_id.clone(), reg);
    }

    pub fn set_recipient_online(&mut self, recipient_id: &str, online: bool) {
        if let Some(reg) = self.recipients.get_mut(recipient_id) {
            reg.online = online;
        }
    }

    pub fn revoke_recipient_permission(&mut self, recipient_id: &str) {
        if let Some(reg) = self.recipients.get_mut(recipient_id) {
            reg.permission_revoked = true;
        }
        // Fail-closed: purge any undelivered pending corrections for revoked recipient.
        self.pending_corrections.remove(recipient_id);
    }

    pub fn mark_recipient_stale(&mut self, recipient_id: &str) {
        if let Some(reg) = self.recipients.get_mut(recipient_id) {
            reg.stale_session = true;
        }
        self.pending_corrections.remove(recipient_id);
    }

    pub fn record_evidence_usage(&mut self, usage: EvidenceUsageRecord) {
        self.evidence_usages.push(usage);
    }

    /// Routes an `AttentionMessage`, enforcing:
    /// - passive updates NEVER wake the model merely to acknowledge status,
    /// - unauthorized/cross-repo/revoked/private-compartment routing fails closed,
    /// - duplicate `(message_id, message_revision)` deliveries are deduplicated,
    /// - stale/superseded revisions never overwrite fresher revisions,
    /// - offline actionable requests record an explicit missed wake for reconnect recovery.
    pub fn route_message(&mut self, msg: AttentionMessage) -> RouteMessageOutcome {
        let message_id = sanitize_line(&msg.message_id);
        let message_revision = sanitize_line(&msg.message_revision);

        if contains_sensitive_material(&msg.summary) {
            return RouteMessageOutcome::Rejected {
                message_id,
                reason: "Blocked sensitive material in attention message summary".to_string(),
                wake_decision: WakeDecision::DeniedUnauthorized {
                    reason: "sensitive material blocked".to_string(),
                },
            };
        }
        if msg.repo_id.trim() != self.expected_repo {
            return RouteMessageOutcome::Rejected {
                message_id,
                reason: format!(
                    "Repository mismatch: expected '{}', got '{}'",
                    self.expected_repo, msg.repo_id
                ),
                wake_decision: WakeDecision::DeniedUnauthorized {
                    reason: "cross-repo routing denied".to_string(),
                },
            };
        }
        if matches!(
            msg.freshness,
            SourceFreshness::Stale { .. } | SourceFreshness::Unavailable { .. }
        ) {
            return RouteMessageOutcome::Rejected {
                message_id,
                reason: format!("Stale or unavailable message ({})", msg.freshness.label()),
                wake_decision: WakeDecision::DeniedUnauthorized {
                    reason: "stale source rejected".to_string(),
                },
            };
        }

        let Some(recipient) = self.recipients.get(&msg.target_recipient_id) else {
            return RouteMessageOutcome::Rejected {
                message_id,
                reason: format!("Unknown recipient '{}'", msg.target_recipient_id),
                wake_decision: WakeDecision::DeniedUnauthorized {
                    reason: "unknown recipient".to_string(),
                },
            };
        };
        if let Err(suppression) =
            recipient.is_authorized_for(&msg.required_scope, msg.private_compartment.as_deref())
        {
            return RouteMessageOutcome::Rejected {
                message_id,
                reason: format!(
                    "Recipient '{}' unauthorized: {:?}",
                    msg.target_recipient_id, suppression
                ),
                wake_decision: WakeDecision::DeniedUnauthorized {
                    reason: format!("{suppression:?}"),
                },
            };
        }
        if let Some(ref target_sess) = msg.target_session_id
            && target_sess != &recipient.session_id
        {
            return RouteMessageOutcome::Rejected {
                message_id,
                reason: format!(
                    "Stale target session '{}': recipient active session is '{}'",
                    target_sess, recipient.session_id
                ),
                wake_decision: WakeDecision::DeniedUnauthorized {
                    reason: "stale session".to_string(),
                },
            };
        }

        // Deduplication and supersession checks.
        if let Some(existing) = self.items.get_mut(&message_id) {
            if existing.message_revision == message_revision {
                existing.delivery_count = existing.delivery_count.saturating_add(1);
                return RouteMessageOutcome::DuplicateIgnored {
                    message_id,
                    message_revision,
                    delivery_count: existing.delivery_count,
                };
            }
            // Reject stale/out-of-order revision that does not explicitly supersede current revision.
            let supersedes_current = msg
                .supersedes_revision
                .as_deref()
                .is_some_and(|s| s == existing.message_revision);
            if !supersedes_current {
                return RouteMessageOutcome::Rejected {
                    message_id,
                    reason: format!(
                        "Revision '{}' does not supersede active revision '{}'",
                        message_revision, existing.message_revision
                    ),
                    wake_decision: WakeDecision::DeniedUnauthorized {
                        reason: "stale or non-superseding revision".to_string(),
                    },
                };
            }
            let mut archived = existing.clone();
            archived.superseded_by_revision = Some(message_revision.clone());
            archived.lifecycle = AttentionLifecycleState::Resolved;
            self.revision_archive.push(archived);
        }

        // Determine wake decision: passive updates & generic findings NEVER wake the model.
        let recipient_online = recipient.online;
        let wake_decision = match msg.class {
            AttentionMessageClass::PassiveUpdate | AttentionMessageClass::GenericFinding => {
                WakeDecision::SuppressedPassiveUpdate
            }
            AttentionMessageClass::ScopedCorrection => {
                if msg.mandatory_obligation && msg.authorized {
                    if recipient_online {
                        self.total_model_wakes = self.total_model_wakes.saturating_add(1);
                        WakeDecision::WakeScheduled {
                            reason: "authorized mandatory obligation invalidated by correction"
                                .to_string(),
                        }
                    } else {
                        self.missed_wakes
                            .push(format!("{message_id}@{message_revision}:recipient_offline"));
                        WakeDecision::MissedWakeRecorded {
                            reason: "recipient offline during mandatory correction".to_string(),
                        }
                    }
                } else {
                    WakeDecision::DeferredToBoundary {
                        boundary: DeliveryBoundary::ContinuationBoundary,
                    }
                }
            }
            AttentionMessageClass::ActionableRequest => {
                if !msg.authorized {
                    return RouteMessageOutcome::Rejected {
                        message_id,
                        reason: "Unverified actionable request cannot wake model or mutate work"
                            .to_string(),
                        wake_decision: WakeDecision::DeniedUnauthorized {
                            reason: "unauthorized actionable request".to_string(),
                        },
                    };
                }
                if recipient_online {
                    self.total_model_wakes = self.total_model_wakes.saturating_add(1);
                    WakeDecision::WakeScheduled {
                        reason: "authorized actionable request".to_string(),
                    }
                } else {
                    self.missed_wakes
                        .push(format!("{message_id}@{message_revision}:recipient_offline"));
                    WakeDecision::MissedWakeRecorded {
                        reason: "recipient offline for actionable request".to_string(),
                    }
                }
            }
        };

        let access = if recipient_online {
            AccessState::Delivered
        } else {
            AccessState::Unread
        };

        let item = AttentionLifecycleItem {
            message_id: message_id.clone(),
            message_revision: message_revision.clone(),
            repo_id: msg.repo_id,
            thread_id: sanitize_line(&msg.thread_id),
            target_recipient_id: msg.target_recipient_id,
            target_session_id: msg.target_session_id,
            class: msg.class,
            mandatory_obligation: msg.mandatory_obligation,
            required_scope: msg.required_scope,
            private_compartment: msg.private_compartment,
            lifecycle: AttentionLifecycleState::Active,
            access,
            comprehension: ComprehensionState::NotAssessed,
            disposition: DispositionState::Pending,
            superseded_by_revision: None,
            subject_rev: msg.subject_rev,
            custody_id: msg.custody_id,
            resurface_triggers: msg.resurface_triggers,
            resurface_count: 0,
            last_resurfaced_reason: None,
            delivery_count: 1,
            wake_decision: wake_decision.clone(),
            evidence_preserved: true,
            summary: sanitize_line(&redact_secrets(&msg.summary)),
            created_at: msg.observed_at.clone(),
            updated_at: msg.observed_at,
        };

        self.items.insert(message_id.clone(), item);
        RouteMessageOutcome::Routed {
            message_id,
            message_revision,
            wake_decision,
            lifecycle: AttentionLifecycleState::Active,
        }
    }

    /// Verifies and records a revision-bound receipt, strictly preserving the
    /// separation of `AccessState`, `ComprehensionState`, and `DispositionState`.
    /// Never wakes the model merely to acknowledge a passive update.
    pub fn record_receipt(
        &mut self,
        receipt: RevisionBoundReceipt,
    ) -> Result<(), ReceiptRejectionReason> {
        if receipt.grants_authority {
            return Err(ReceiptRejectionReason::AuthorityClaimNotPermitted);
        }
        if receipt.proves_comprehension {
            return Err(ReceiptRejectionReason::ComprehensionClaimNotPermitted);
        }
        if receipt.receipt_sha256 != receipt.canonical_sha256() {
            return Err(ReceiptRejectionReason::DigestMismatch);
        }
        if self.consumed_receipt_ids.contains(&receipt.receipt_id) {
            return Err(ReceiptRejectionReason::DuplicateReceipt {
                receipt_id: receipt.receipt_id,
            });
        }

        let Some(recipient) = self.recipients.get(&receipt.recipient_id) else {
            return Err(ReceiptRejectionReason::UnauthorizedRecipient {
                detail: format!("unknown recipient '{}'", receipt.recipient_id),
            });
        };
        if recipient.permission_revoked {
            return Err(ReceiptRejectionReason::RevokedPermission {
                recipient_id: receipt.recipient_id,
            });
        }
        if recipient.stale_session || recipient.session_id != receipt.session_id {
            return Err(ReceiptRejectionReason::SessionMismatch {
                expected: recipient.session_id.clone(),
                actual: receipt.session_id,
            });
        }

        let Some(item) = self.items.get_mut(&receipt.message_id) else {
            return Err(ReceiptRejectionReason::MessageNotFound {
                message_id: receipt.message_id,
            });
        };
        if item.target_recipient_id != receipt.recipient_id {
            return Err(ReceiptRejectionReason::RecipientMismatch {
                expected: item.target_recipient_id.clone(),
                actual: receipt.recipient_id,
            });
        }
        if item.message_revision != receipt.message_revision {
            return Err(ReceiptRejectionReason::StaleOrSupersededRevision {
                current_revision: item.message_revision.clone(),
                receipt_revision: receipt.message_revision,
            });
        }
        if let Err(supp) =
            recipient.is_authorized_for(&item.required_scope, item.private_compartment.as_deref())
        {
            return Err(ReceiptRejectionReason::UnauthorizedRecipient {
                detail: format!("{supp:?}"),
            });
        }

        // Enforce disposition boundaries.
        match &receipt.disposition {
            DispositionState::Dismissed { .. } if item.mandatory_obligation => {
                return Err(ReceiptRejectionReason::CannotDismissMandatoryObligation);
            }
            DispositionState::AdoptedWithProofRef {
                decapod_proof_ref, ..
            } => {
                if receipt.source != SourceType::Decapod || decapod_proof_ref.trim().is_empty() {
                    return Err(ReceiptRejectionReason::AdoptionRequiresDecapodProofRef);
                }
            }
            _ => {}
        }

        // Update item state cleanly without conflating access, comprehension, and disposition.
        item.access = receipt.access;
        item.comprehension = receipt.comprehension;
        item.disposition = receipt.disposition.clone();
        item.updated_at = receipt.recorded_at.clone();

        match &receipt.disposition {
            DispositionState::Deferred { .. } => {
                item.lifecycle = AttentionLifecycleState::Deferred;
            }
            DispositionState::Dismissed { .. }
            | DispositionState::AdoptedWithProofRef { .. }
            | DispositionState::Rejected { .. } => {
                item.lifecycle = AttentionLifecycleState::Resolved;
            }
            DispositionState::Acknowledged => {
                // Passive updates resolve on ack without waking the model; actionable
                // requests stay Active until explicitly adopted/resolved/deferred.
                if item.class.is_passive() && !item.mandatory_obligation {
                    item.lifecycle = AttentionLifecycleState::Resolved;
                }
            }
            DispositionState::Pending => {}
        }

        self.consumed_receipt_ids.insert(receipt.receipt_id.clone());
        self.receipts.push(receipt);
        Ok(())
    }

    /// Explicitly defers an active item while preserving its `AccessState`
    /// (treating deferred attention as strictly distinct from unread status).
    pub fn defer_item(
        &mut self,
        receipt_id: impl Into<String>,
        message_id: &str,
        recipient_id: &str,
        session_id: &str,
        reason: impl Into<String>,
        now: impl Into<String>,
    ) -> Result<(), ReceiptRejectionReason> {
        let (rev, current_access) = self
            .items
            .get(message_id)
            .map(|it| (it.message_revision.clone(), it.access))
            .ok_or_else(|| ReceiptRejectionReason::MessageNotFound {
                message_id: message_id.to_string(),
            })?;
        // Ensure deferred item is at least Accessed (never downgraded back to Unread).
        let next_access = match current_access {
            AccessState::Unread | AccessState::Delivered => AccessState::Accessed,
            other => other,
        };
        let now_str = now.into();
        let receipt = RevisionBoundReceipt::new(
            receipt_id,
            message_id,
            rev,
            recipient_id,
            session_id,
            next_access,
            ComprehensionState::NotAssessed,
            DispositionState::Deferred {
                reason: sanitize_line(&reason.into()),
                deferred_at: now_str.clone(),
            },
            now_str,
            SourceType::Pincher,
        );
        self.record_receipt(receipt)
    }

    /// Explicitly dismisses an optional item while blocking dismissal of mandatory obligations.
    pub fn dismiss_item(
        &mut self,
        receipt_id: impl Into<String>,
        message_id: &str,
        recipient_id: &str,
        session_id: &str,
        reason: impl Into<String>,
        now: impl Into<String>,
    ) -> Result<(), ReceiptRejectionReason> {
        let rev = self
            .items
            .get(message_id)
            .map(|it| it.message_revision.clone())
            .ok_or_else(|| ReceiptRejectionReason::MessageNotFound {
                message_id: message_id.to_string(),
            })?;
        let now_str = now.into();
        let receipt = RevisionBoundReceipt::new(
            receipt_id,
            message_id,
            rev,
            recipient_id,
            session_id,
            AccessState::Accessed,
            ComprehensionState::NotAssessed,
            DispositionState::Dismissed {
                reason: sanitize_line(&reason.into()),
                dismissed_at: now_str.clone(),
            },
            now_str,
            SourceType::Pincher,
        );
        self.record_receipt(receipt)
    }

    /// Ages non-mandatory items past `dormant_after_seconds` into `Dormant`.
    /// Age alone NEVER deletes evidence and NEVER suppresses mandatory obligations.
    pub fn age_items(&mut self, now: &str) -> AgingReport {
        let mut report = AgingReport::default();
        let Some(now_secs) = parse_iso8601_unix_seconds(now) else {
            return report;
        };
        let threshold = self.policy.dormant_after_seconds as i64;
        for item in self.items.values_mut() {
            if item.lifecycle == AttentionLifecycleState::Resolved {
                continue;
            }
            if item.mandatory_obligation {
                report
                    .mandatory_preserved_active
                    .push(item.message_id.clone());
                continue;
            }
            let Some(updated_secs) = parse_iso8601_unix_seconds(&item.updated_at) else {
                continue;
            };
            if now_secs.saturating_sub(updated_secs) >= threshold
                && matches!(
                    item.lifecycle,
                    AttentionLifecycleState::Active | AttentionLifecycleState::Deferred
                )
            {
                item.lifecycle = AttentionLifecycleState::Dormant;
                item.updated_at = now.to_string();
                item.evidence_preserved = true;
                report.transitioned_to_dormant.push(item.message_id.clone());
            }
        }
        report.deleted_evidence_count = 0;
        report
    }

    /// Contextually resurfaces `Deferred` or `Dormant` items when a related task,
    /// dependency, decision, or evidence scope becomes relevant, respecting
    /// authorization, supersession/dismissal exclusion, and bounded notification volume.
    pub fn resurface_for_context(&mut self, ctx: &ResurfaceContext, now: &str) -> ResurfaceReport {
        let mut report = ResurfaceReport::default();
        let Some(recipient) = self.recipients.get(&ctx.recipient_id) else {
            return report;
        };
        if recipient.permission_revoked
            || recipient.stale_session
            || recipient.session_id != ctx.session_id
        {
            return report;
        }
        let max_cap = self.policy.max_notifications_per_cycle;

        for item in self.items.values_mut() {
            if item.target_recipient_id != ctx.recipient_id {
                continue;
            }
            if !matches!(
                item.lifecycle,
                AttentionLifecycleState::Deferred | AttentionLifecycleState::Dormant
            ) {
                continue;
            }
            if item.superseded_by_revision.is_some()
                || matches!(item.disposition, DispositionState::Dismissed { .. })
            {
                continue;
            }
            if recipient
                .is_authorized_for(&item.required_scope, item.private_compartment.as_deref())
                .is_err()
            {
                continue;
            }
            let Some(matched_reason) = item.resurface_triggers.matches(ctx) else {
                report.ignored_irrelevant_count = report.ignored_irrelevant_count.saturating_add(1);
                continue;
            };
            if report.resurfaced_message_ids.len() >= max_cap {
                report.skipped_due_to_volume_cap =
                    report.skipped_due_to_volume_cap.saturating_add(1);
                continue;
            }
            item.lifecycle = AttentionLifecycleState::Active;
            item.resurface_count = item.resurface_count.saturating_add(1);
            item.last_resurfaced_reason = Some(matched_reason);
            item.updated_at = now.to_string();
            report.resurfaced_message_ids.push(item.message_id.clone());
        }
        report
    }

    /// Routes a `ScopedCorrectionNotice` to ONLY the author and actual dependent
    /// recipients who used an affected revision of `stable_ref` and hold current
    /// authorization, presenting minimal authorized corrections at natural
    /// tool/continuation boundaries without passive-relevance model wakes.
    pub fn route_scoped_correction(
        &mut self,
        notice: ScopedCorrectionNotice,
    ) -> CorrectionRoutingReport {
        let mut report = CorrectionRoutingReport {
            correction_id: sanitize_line(&notice.correction_id),
            stable_ref: sanitize_line(&notice.stable_ref),
            corrected_revision: sanitize_line(&notice.corrected_revision),
            ..Default::default()
        };

        // 1. Block sensitive material and arbitrary embedded note instructions fail-closed.
        if contains_sensitive_material(&notice.factual_summary)
            || contains_sensitive_material(&notice.changed_scope)
        {
            report.rejected_reason = Some(DeliverySuppressionReason::SensitiveMaterialBlocked);
            return report;
        }
        if contains_instruction_injection(&notice.factual_summary)
            || contains_instruction_injection(&notice.changed_scope)
        {
            report.rejected_reason = Some(DeliverySuppressionReason::InstructionInjectionRejected);
            return report;
        }

        // 2. Distinguish generic findings from applicable corrections of actually used evidence.
        if notice.is_generic_finding {
            report.classified_as = Some(AttentionMessageClass::GenericFinding);
            for recipient_id in self.recipients.keys() {
                report.suppressed.insert(
                    recipient_id.clone(),
                    DeliverySuppressionReason::GenericFindingNotTargeted,
                );
            }
            return report;
        }

        report.classified_as = Some(AttentionMessageClass::ScopedCorrection);

        // Remember latest revision for this stable_ref so offline reconnect recovers latest.
        self.latest_correction_by_ref
            .insert(notice.stable_ref.clone(), notice.clone());

        // Check explicitly addressed stale recipient if specified.
        if let Some(ref addressed_id) = notice.explicitly_addressed_recipient {
            match self.recipients.get(addressed_id) {
                None => {
                    report.suppressed.insert(
                        addressed_id.clone(),
                        DeliverySuppressionReason::StaleRecipient,
                    );
                }
                Some(reg) => {
                    if reg.stale_session
                        || notice
                            .explicitly_addressed_session
                            .as_deref()
                            .is_some_and(|s| s != reg.session_id)
                    {
                        report.suppressed.insert(
                            addressed_id.clone(),
                            DeliverySuppressionReason::StaleRecipient,
                        );
                    }
                }
            }
        }

        // Identify eligible recipients: author + actual dependent recipients who used
        // `stable_ref` at a revision older than `corrected_revision`.
        let mut eligible_ids: BTreeSet<String> = BTreeSet::new();
        if self.recipients.contains_key(&notice.author_id) {
            eligible_ids.insert(notice.author_id.clone());
        }
        for usage in &self.evidence_usages {
            if usage.evidence_ref == notice.stable_ref {
                if usage.used_revision == notice.corrected_revision {
                    report.suppressed.insert(
                        usage.recipient_id.clone(),
                        DeliverySuppressionReason::AlreadyAtCurrentRevision,
                    );
                } else {
                    eligible_ids.insert(usage.recipient_id.clone());
                }
            }
        }

        // Evaluate every registered recipient so unrelated/unauthorized/revoked/stale
        // recipients are explicitly accounted for with zero leakage.
        let recipient_snapshot: Vec<RecipientRegistration> =
            self.recipients.values().cloned().collect();
        for reg in recipient_snapshot {
            if report.suppressed.contains_key(&reg.recipient_id) {
                continue;
            }
            if !eligible_ids.contains(&reg.recipient_id) {
                report.suppressed.insert(
                    reg.recipient_id.clone(),
                    DeliverySuppressionReason::UnrelatedOrUnauthorized,
                );
                continue;
            }
            if let Err(supp_reason) = reg.is_authorized_for(
                &notice.required_scope,
                notice.private_compartment.as_deref(),
            ) {
                report
                    .suppressed
                    .insert(reg.recipient_id.clone(), supp_reason);
                continue;
            }

            let dedup_key = format!(
                "{}|{}|{}",
                notice.correction_id, notice.corrected_revision, reg.recipient_id
            );
            if self.delivered_correction_keys.contains(&dedup_key) {
                report.suppressed.insert(
                    reg.recipient_id.clone(),
                    DeliverySuppressionReason::DuplicateSuppressed,
                );
                report.duplicate_suppressed_count =
                    report.duplicate_suppressed_count.saturating_add(1);
                continue;
            }

            let forces_model_wake = notice.invalidates_mandatory_obligation && reg.online;
            if forces_model_wake {
                self.total_model_wakes = self.total_model_wakes.saturating_add(1);
                report.model_wakes_triggered = report.model_wakes_triggered.saturating_add(1);
            }

            let payload = MinimalCorrectionPayload {
                correction_id: sanitize_line(&notice.correction_id),
                stable_ref: sanitize_line(&notice.stable_ref),
                prior_revision: sanitize_line(&notice.prior_revision),
                corrected_revision: sanitize_line(&notice.corrected_revision),
                changed_scope: sanitize_line(&notice.changed_scope),
                factual_summary: sanitize_line(&redact_secrets(&notice.factual_summary)),
                recipient_id: reg.recipient_id.clone(),
                session_id: reg.session_id.clone(),
                delivery_boundary: if forces_model_wake {
                    DeliveryBoundary::ImmediateWake
                } else {
                    DeliveryBoundary::ToolBoundary
                },
                forces_model_wake,
                grants_authority: false,
                proves_comprehension: false,
                proves_adoption: false,
                authority_boundary_note:
                    "Minimal scoped correction; authority stays in Decapod, knowledge in Memoria."
                        .to_string(),
                observed_at: notice.observed_at.clone(),
            };

            let queue = self
                .pending_corrections
                .entry(reg.recipient_id.clone())
                .or_default();
            // Supersede any older queued correction for the same stable_ref so
            // recipient recovers only the latest applicable revision without noise.
            queue.retain(|p| p.stable_ref != payload.stable_ref);
            queue.push(payload);
            self.delivered_correction_keys.insert(dedup_key);

            if reg.online {
                report.queued_online_recipients.push(reg.recipient_id);
            } else {
                report.queued_offline_recipients.push(reg.recipient_id);
            }
        }

        report
    }

    /// Presents queued minimal corrections for an online authorized recipient at a
    /// natural tool or continuation boundary, bounded by `max_notifications_per_cycle`.
    pub fn drain_boundary_deliveries(
        &mut self,
        recipient_id: &str,
        session_id: &str,
        boundary: DeliveryBoundary,
    ) -> Vec<MinimalCorrectionPayload> {
        let Some(reg) = self.recipients.get(recipient_id) else {
            return Vec::new();
        };
        if !reg.online
            || reg.permission_revoked
            || reg.stale_session
            || reg.session_id != session_id
        {
            return Vec::new();
        }
        let Some(queue) = self.pending_corrections.get_mut(recipient_id) else {
            return Vec::new();
        };
        let take_n = queue.len().min(self.policy.max_notifications_per_cycle);
        let mut drained: Vec<MinimalCorrectionPayload> = queue.drain(..take_n).collect();
        for item in &mut drained {
            item.session_id = session_id.to_string();
            item.delivery_boundary = boundary;
        }
        drained
    }

    /// Reconnects a previously offline recipient on `new_session_id` and recovers
    /// the latest applicable, authorized, deduplicated corrections at a natural
    /// continuation boundary. Re-verifies permissions so revoked recipients get zero payloads.
    pub fn reconnect_recipient(
        &mut self,
        recipient_id: &str,
        new_session_id: impl Into<String>,
    ) -> Vec<MinimalCorrectionPayload> {
        let new_sess = sanitize_line(&new_session_id.into());
        let Some(reg) = self.recipients.get_mut(recipient_id) else {
            return Vec::new();
        };
        if reg.permission_revoked {
            self.pending_corrections.remove(recipient_id);
            return Vec::new();
        }
        reg.online = true;
        reg.stale_session = false;
        reg.session_id = new_sess.clone();

        // Filter queued corrections against current permissions before presenting.
        let reg_clone = reg.clone();
        if let Some(queue) = self.pending_corrections.get_mut(recipient_id) {
            queue.retain(|p| {
                self.latest_correction_by_ref
                    .get(&p.stable_ref)
                    .is_none_or(|latest| {
                        reg_clone
                            .is_authorized_for(
                                &latest.required_scope,
                                latest.private_compartment.as_deref(),
                            )
                            .is_ok()
                    })
            });
        }
        self.drain_boundary_deliveries(
            recipient_id,
            &new_sess,
            DeliveryBoundary::ContinuationBoundary,
        )
    }
}

/// Quantitative metrics comparing pull-based polling vs targeted boundary-scoped
/// correction delivery (#43 2026-12-22 refinement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryStrategyMetrics {
    pub strategy_name: String,
    pub affected_dependents_total: usize,
    pub affected_dependents_reached: usize,
    /// Useful reach in basis points (0..=10000).
    pub useful_reach_bps: u32,
    pub false_wakes: usize,
    pub repeated_reads: usize,
    pub attention_burden: usize,
    pub unauthorized_exposures: usize,
}

/// Side-by-side comparison of naive pull/polling vs targeted scoped correction delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullVsTargetedComparison {
    pub pull_metrics: DeliveryStrategyMetrics,
    pub targeted_metrics: DeliveryStrategyMetrics,
}

/// Deterministic qualification workload comparing pull polling against targeted
/// boundary-scoped correction delivery across a multi-recipient cohort.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_pull_vs_targeted(
    affected_dependents: usize,
    unrelated_recipients: usize,
    passive_updates: usize,
    generic_findings: usize,
    applicable_corrections: usize,
    poll_cycles: usize,
    targeted_reached_dependents: usize,
    targeted_false_wakes: usize,
    targeted_unauthorized_exposures: usize,
) -> PullVsTargetedComparison {
    let total_recipients = affected_dependents.saturating_add(unrelated_recipients);
    let total_affected_deliveries = affected_dependents.saturating_mul(applicable_corrections);

    // Pull model: every recipient polls every cycle across passive + generic + corrections;
    // offline/stale timing misses a fraction if poll_cycles == 0, otherwise reaches dependents
    // at high repeated-read and attention-burden cost.
    let pull_reached = if poll_cycles > 0 {
        total_affected_deliveries
    } else {
        0
    };
    let pull_reach_bps = if total_affected_deliveries == 0 {
        10_000
    } else {
        ((pull_reached * 10_000) / total_affected_deliveries) as u32
    };
    let pull_repeated_reads = total_recipients
        .saturating_mul(poll_cycles.saturating_sub(1))
        .saturating_mul(
            passive_updates
                .saturating_add(generic_findings)
                .saturating_add(applicable_corrections),
        );
    let pull_attention_burden = total_recipients.saturating_mul(
        passive_updates
            .saturating_add(generic_findings)
            .saturating_add(applicable_corrections),
    );
    // Naive pull/broadcast wakes or interrupts recipients on passive updates & generic findings.
    let pull_false_wakes =
        total_recipients.saturating_mul(passive_updates.saturating_add(generic_findings));

    let targeted_reach_bps = if total_affected_deliveries == 0 {
        10_000
    } else {
        ((targeted_reached_dependents.min(total_affected_deliveries) * 10_000)
            / total_affected_deliveries) as u32
    };

    PullVsTargetedComparison {
        pull_metrics: DeliveryStrategyMetrics {
            strategy_name: "pull_polling".to_string(),
            affected_dependents_total: total_affected_deliveries,
            affected_dependents_reached: pull_reached,
            useful_reach_bps: pull_reach_bps,
            false_wakes: pull_false_wakes,
            repeated_reads: pull_repeated_reads,
            attention_burden: pull_attention_burden,
            unauthorized_exposures: 0,
        },
        targeted_metrics: DeliveryStrategyMetrics {
            strategy_name: "targeted_boundary_scoped".to_string(),
            affected_dependents_total: total_affected_deliveries,
            affected_dependents_reached: targeted_reached_dependents,
            useful_reach_bps: targeted_reach_bps,
            false_wakes: targeted_false_wakes,
            repeated_reads: 0,
            attention_burden: targeted_reached_dependents,
            unauthorized_exposures: targeted_unauthorized_exposures,
        },
    }
}

pub fn contains_instruction_injection(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    FORBIDDEN_INSTRUCTION_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

fn sanitize_line(raw: &str) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control() || *ch == ' ')
        .collect::<String>()
        .trim()
        .to_string()
}
