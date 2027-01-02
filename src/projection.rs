use crate::actions::{
    ActionAckStatus, ActionOperation, ActionReceiptAck, PendingActionRequest, ReceiptAckLedger,
    ReceiptAckOutcome,
};
use crate::decapod_todo::SdlcEvidenceSelection;
use crate::events::{
    AssessmentConflictKind, AssessmentFindingRecord, AssessmentIdentityConflict,
    CandidateSignalRecord, ComparisonCitation, ComparisonContext, ComparisonTurnRecord,
    ComparisonVerdictCompleteness, ContextRenewalRecord, EvidenceApplicability,
    EvidenceCompletionSummary, ObservationCoverageStatus, ObservationPublicationDisposition,
    ObservationPublicationState, ProgressDeltaKind, ProgressObservationKind,
    ProgressObservationRecord, ProviderErrorDisposition, ProviderErrorEvent, QuietActivityClass,
    QuietAttentionIndicator, QuietAttentionSignal, RequestMode, RevisionAnchor, RunModelBinding,
    SelectionContext, SelectionEntityKind, SelectionProvenance, SourceEvent, SourceFreshness,
    SourceReportedOutcome, SourceType, VisualFunctionalObservation, contains_sensitive_material,
    parse_iso8601_unix_seconds, sanitize_observed_value, strip_private_prompt_and_reasoning,
    strip_private_prompt_and_reasoning_preserving_whitespace, timestamp_is_plausible,
};
use crate::orchestration::{
    CanonicalHarness, ConciseLifecycleState, HarnessRoute, LIFECYCLE_CARD_SCHEMA_V1, LifecycleCard,
    RecentIntentRef, StashedLifecycleTray, UsageBudgetPosture,
};
use crate::thread_interaction::{CoalescedNotificationBucket, DeferredOrUncertainRecord};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const INQUISITION_PROJECTION_SCHEMA_V1: &str = "amnion.inquisition.v1";

const MAX_RECENT_ACTIVITY: usize = 30;
const MAX_OBSERVED_EVENTS: usize = 256;
const MAX_CONVERSATION_TURNS: usize = 128;
const MAX_INBOX_ITEMS: usize = 128;
const MAX_ACK_OUTCOMES: usize = 32;
const MAX_PROVIDER_ERRORS: usize = 32;
const MAX_MODEL_SWAPS: usize = 64;

fn default_truthful_boundary() -> bool {
    true
}

/// Distinct session-native operational states under Decapod v0.185.0.
///
/// Ordinary governed transitions execute autonomously without mandatory human
/// approval routing. These states remain strictly distinct and are never
/// conflated with one another or with optimistic local completion claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OperationalState {
    #[default]
    Observing,
    AutonomousRepair,
    AuthoritativePendingProof,
    DeniedOrInvalidOperation,
    ExternalBlocker,
    VerifiedDelivery,
    ReadOnlyCompleted,
    PausedOrCancelled,
}

impl OperationalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observing => "observing",
            Self::AutonomousRepair => "autonomous_repair",
            Self::AuthoritativePendingProof => "authoritative_pending_proof",
            Self::DeniedOrInvalidOperation => "denied_or_invalid_operation",
            Self::ExternalBlocker => "external_blocker",
            Self::VerifiedDelivery => "verified_delivery",
            Self::ReadOnlyCompleted => "read_only_completed",
            Self::PausedOrCancelled => "paused_or_cancelled",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Observing => "Observing",
            Self::AutonomousRepair => "Autonomous repair",
            Self::AuthoritativePendingProof => "Authoritative pending proof",
            Self::DeniedOrInvalidOperation => "Denied / invalid operation",
            Self::ExternalBlocker => "External blocker",
            Self::VerifiedDelivery => "Verified delivery",
            Self::ReadOnlyCompleted => "Completed (read-only)",
            Self::PausedOrCancelled => "Paused / cancelled",
        }
    }

    /// Non-color textual cue for monochrome / screen-reader accessibility.
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Observing => "[OBS]",
            Self::AutonomousRepair => "[AUTO:REP]",
            Self::AuthoritativePendingProof => "[PRF:PND]",
            Self::DeniedOrInvalidOperation => "[DENIED]",
            Self::ExternalBlocker => "[EXT:BLK]",
            Self::VerifiedDelivery => "[DELIV:OK]",
            Self::ReadOnlyCompleted => "[DONE:RO]",
            Self::PausedOrCancelled => "[PAUSED]",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "observing" | "working" | "running" | "active" => Some(Self::Observing),
            "autonomous_repair" | "remediating" | "remediation" | "contract_evolution" => {
                Some(Self::AutonomousRepair)
            }
            "authoritative_pending_proof" | "proof_pending" | "validating" => {
                Some(Self::AuthoritativePendingProof)
            }
            "denied_or_invalid_operation" | "denied" | "invalid_operation" | "policy_denied" => {
                Some(Self::DeniedOrInvalidOperation)
            }
            "external_blocker" | "external_prerequisite" => Some(Self::ExternalBlocker),
            "verified_delivery" => Some(Self::VerifiedDelivery),
            "read_only_completed" | "completed" => Some(Self::ReadOnlyCompleted),
            "paused_or_cancelled" | "paused" | "cancelled" | "canceled" | "interrupted" => {
                Some(Self::PausedOrCancelled)
            }
            _ => None,
        }
    }
}

/// Exact provenance tuple preserved across live streaming, reconnect, and restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProvenanceSummary {
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub intent_id: String,
    #[serde(default)]
    pub candidate_sha: Option<String>,
    #[serde(default)]
    pub accepted_rev: Option<String>,
    #[serde(default)]
    pub receipt_id: Option<String>,
    #[serde(default)]
    pub receipt_sha256: Option<String>,
}

/// Canonical Decapod validation/delivery receipt required before any run may enter
/// `verified_delivery` (`pr_ready`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalValidationReceipt {
    pub receipt_id: String,
    pub verified: bool,
    pub publication_ready: bool,
    pub candidate_sha: String,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub accepted_rev: Option<String>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub receipt_sha256: Option<String>,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub source: Option<SourceType>,
    #[serde(default)]
    pub revoked: bool,
}

impl CanonicalValidationReceipt {
    /// Returns `true` ONLY when this receipt is canonical Decapod-verified,
    /// explicitly marked `publication_ready`, not revoked, and bound to the
    /// exact current HEAD SHA.
    pub fn is_authoritatively_pr_ready(&self, current_head_sha: Option<&str>) -> bool {
        self.is_authoritative_delivery(None, None, None, current_head_sha, None)
    }

    /// Full provenance-bound check verifying canonical Decapod delivery readback
    /// across repo, session, intent, candidate/head SHA, accepted revision, and
    /// revocation status.
    pub fn is_authoritative_delivery(
        &self,
        expected_repo: Option<&str>,
        expected_session: Option<&str>,
        expected_intent: Option<&str>,
        current_head_sha: Option<&str>,
        expected_accepted_rev: Option<&str>,
    ) -> bool {
        if !self.verified || !self.publication_ready || self.revoked {
            return false;
        }
        if self.source != Some(SourceType::Decapod) {
            return false;
        }
        if self.receipt_id.trim().is_empty() || self.candidate_sha.trim().is_empty() {
            return false;
        }
        // A missing binding is not a match. A receipt must also agree
        // with its own HEAD even if the projection has a newer HEAD.
        let candidate = self.candidate_sha.as_str();
        current_head_sha == Some(candidate)
            && self.head_sha.as_deref() == Some(candidate)
            && [
                (expected_repo, self.repo_id.as_deref()),
                (expected_session, self.session_id.as_deref()),
                (expected_intent, self.intent_id.as_deref()),
                (expected_accepted_rev, self.accepted_rev.as_deref()),
            ]
            .into_iter()
            .all(|(expected, actual)| {
                expected.is_none_or(|id| !id.trim().is_empty() && actual == Some(id))
            })
    }
}

/// Truthful genuine external prerequisite (missing credentials, upstream access
/// denial, missing external dependency, etc.) — never converted into a mandatory
/// Decapod approval UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalBlockerRecord {
    pub blocker_id: String,
    #[serde(default)]
    pub canonical_blocker_id: Option<String>,
    pub kind: String,
    pub prerequisite: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    pub observed_at: String,
    #[serde(default)]
    pub resolved: bool,
    pub source: SourceType,
}

/// Observed kernel-adjudicated contract evolution or autonomous repair transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractEvolutionEvent {
    pub transition_id: String,
    pub scope: String,
    pub disposition: String,
    pub summary: String,
    pub observed_at: String,
    pub source: SourceType,
}

/// Fine-grained attention kind distinguishing genuine external blockers,
/// kernel-denied/invalid operations, validation failures, provider errors,
/// autonomous repair, authoritative pending proof, stale evidence, unavailable
/// sources, and advisories from ordinary agent activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionKind {
    ExternalBlocker,
    DeniedOrInvalidOperation,
    ValidationFailure,
    ProviderError,
    AutonomousRepair,
    AuthoritativePendingProof,
    StaleEvidence,
    UnavailableSource,
    CandidateSignal,
    ThreadNotification,
    Advisory,
}

impl AttentionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExternalBlocker => "external_blocker",
            Self::DeniedOrInvalidOperation => "denied_or_invalid_operation",
            Self::ValidationFailure => "validation_failure",
            Self::ProviderError => "provider_error",
            Self::AutonomousRepair => "autonomous_repair",
            Self::AuthoritativePendingProof => "authoritative_pending_proof",
            Self::StaleEvidence => "stale_evidence",
            Self::UnavailableSource => "unavailable_source",
            Self::CandidateSignal => "candidate_signal",
            Self::ThreadNotification => "thread_notification",
            Self::Advisory => "advisory",
        }
    }
}

/// Policy helper inspired by Clack's `AttentionNotificationPolicy` ensuring
/// exact `repo_id:run_id:kind:decision_id` deduplication and separating human
/// attention items from ordinary agent activity.
pub struct AttentionNotificationPolicy;

impl AttentionNotificationPolicy {
    pub fn dedupe_key(
        repo_id: &str,
        run_id: Option<&str>,
        kind: AttentionKind,
        decision_id: Option<&str>,
    ) -> String {
        let run = run_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        let dec = decision_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        format!("{repo_id}:{run}:{}:{dec}", kind.as_str())
    }

    pub fn is_ordinary_agent_activity(event_type: &str) -> bool {
        matches!(
            event_type,
            "run.started"
                | "agent.started"
                | "work.started"
                | "work.progress"
                | "context.resolved"
                | "assistant.delta"
                | "assistant.message"
                | "tool.proposed"
                | "action.admitted"
                | "tool.started"
                | "tool.finished"
                | "provider.token"
                | "command.output"
                | "explain.completed"
                | "turn.completed"
                | "provider.configured"
                | "provider.updated"
                | "model.selected"
                | "contract.transition.evaluated"
                | "contract.transition.admitted"
                | "autonomous.repair.started"
                | "autonomous.repair.in_progress"
                | "autonomous.repair.finished"
        )
    }
}

/// Authoritative proof states surfaced by Pincher #14 and Decapod receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthoritativeProofState {
    VerifiedCurrent,
    Historical,
    ClaimedUnverified,
    Blocked,
    #[default]
    Incomplete,
}

impl AuthoritativeProofState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedCurrent => "verified_current",
            Self::Historical => "historical",
            Self::ClaimedUnverified => "claimed_unverified",
            Self::Blocked => "blocked",
            Self::Incomplete => "incomplete",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::VerifiedCurrent => "Verified (current)",
            Self::Historical => "Historical (superseded)",
            Self::ClaimedUnverified => "Claimed (unverified)",
            Self::Blocked => "Blocked",
            Self::Incomplete => "Incomplete",
        }
    }

    /// Non-color textual cue for monochrome terminals.
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::VerifiedCurrent => "[PRF:CUR]",
            Self::Historical => "[PRF:HIS]",
            Self::ClaimedUnverified => "[PRF:CLM]",
            Self::Blocked => "[PRF:BLK]",
            Self::Incomplete => "[PRF:INC]",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_lowercase().as_str() {
            "verified_current" => Some(Self::VerifiedCurrent),
            "historical" | "superseded" | "stale_vs_head" => Some(Self::Historical),
            "claimed_unverified" | "observed_only" => Some(Self::ClaimedUnverified),
            "blocked" | "failed" | "rejected" | "forged" => Some(Self::Blocked),
            "incomplete" | "pending" | "absent" => Some(Self::Incomplete),
            _ => None,
        }
    }
}

/// Explicit portfolio-wide attention categories without fabricated priority scores
/// or mandatory human approval routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionCategory {
    ExternalBlocker,
    DeniedOrInvalidOperation,
    AutonomousRepair,
    AuthoritativePendingProof,
    StaleEvidence,
    UnavailableSource,
    Advisory,
}

impl AttentionCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::ExternalBlocker => "External blocker",
            Self::DeniedOrInvalidOperation => "Denied / invalid operation",
            Self::AutonomousRepair => "Autonomous repair",
            Self::AuthoritativePendingProof => "Authoritative pending proof",
            Self::StaleEvidence => "Stale evidence",
            Self::UnavailableSource => "Unavailable source",
            Self::Advisory => "Advisory",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::ExternalBlocker => "[EXT:BLK]",
            Self::DeniedOrInvalidOperation => "[DENIED]",
            Self::AutonomousRepair => "[AUTO:REP]",
            Self::AuthoritativePendingProof => "[PRF:PND]",
            Self::StaleEvidence => "[STALE]",
            Self::UnavailableSource => "[UNAVAIL]",
            Self::Advisory => "[INFO]",
        }
    }
}

/// A deduplicated attention item in the portfolio-wide inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionItem {
    pub canonical_decision_id: String,
    pub dedupe_key: String,
    pub kind: AttentionKind,
    pub category: AttentionCategory,
    pub repo_id: String,
    pub intent_id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub decision_id: Option<String>,
    #[serde(default)]
    pub subject_rev: Option<String>,
    pub title: String,
    pub reason: String,
    pub proof_state: AuthoritativeProofState,
    pub source_types: Vec<SourceType>,
    pub observation_count: usize,
    pub first_observed_at: String,
    pub last_observed_at: String,
    /// True ONLY when an external prerequisite outside Decapod requires user/environment setup.
    /// Never implies a mandatory Decapod approval UI gate.
    pub requires_external_action: bool,
}

/// Bounded cross-repository attention inbox.
///
/// Deduplicates repeated observations by `canonical_decision_id` (or
/// `repo_id:run_id:kind:decision_id`) and explicitly separates genuine external
/// blockers, kernel-denied/invalid operations, autonomous repair, authoritative
/// pending proof, stale evidence, unavailable sources, and advisory items from
/// ordinary agent activity.
/// Never fabricates priority scores, progress percentages, or aggregate success metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AttentionInbox {
    pub items: Vec<AttentionItem>,
    pub truncated_count: usize,
    pub repo_count: usize,
    pub external_blocker_count: usize,
    pub denied_operation_count: usize,
    pub validation_failure_count: usize,
    pub autonomous_repair_count: usize,
    pub pending_proof_count: usize,
    pub stale_evidence_count: usize,
    pub unavailable_source_count: usize,
    pub advisory_count: usize,
}

impl AttentionInbox {
    pub fn from_projections(projections: &[IntentProjection]) -> Self {
        let mut by_key: BTreeMap<String, AttentionItem> = BTreeMap::new();
        let mut repos: BTreeSet<String> = BTreeSet::new();

        for proj in projections {
            let repo_id = proj
                .repo_id
                .clone()
                .unwrap_or_else(|| "repo:local".to_string());
            repos.insert(repo_id.clone());
            let title = proj.title.clone().unwrap_or_else(|| proj.intent_id.clone());
            let observed_at = proj
                .latest_activity()
                .map(|a| a.timestamp.clone())
                .or_else(|| proj.events.last().map(|e| e.source_timestamp.clone()))
                .unwrap_or_default();
            let default_source = proj
                .events
                .last()
                .map(|e| e.source_type.clone())
                .unwrap_or(SourceType::Pincher);

            // 1. Genuine external prerequisites (NEVER converted into mandatory Decapod approval UI).
            for ext in &proj.external_blockers {
                if ext.resolved {
                    continue;
                }
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::ExternalBlocker,
                    Some(&ext.blocker_id),
                );
                let canonical = ext
                    .canonical_blocker_id
                    .clone()
                    .unwrap_or_else(|| dedupe_key.clone());
                upsert_inbox_item(
                    &mut by_key,
                    canonical.clone(),
                    AttentionItem {
                        canonical_decision_id: canonical,
                        dedupe_key,
                        kind: AttentionKind::ExternalBlocker,
                        category: AttentionCategory::ExternalBlocker,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(ext.blocker_id.clone()),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: format!(
                            "External prerequisite ({}): {} — {}",
                            ext.kind, ext.prerequisite, ext.reason
                        ),
                        proof_state: proj.proof_state,
                        source_types: vec![ext.source.clone()],
                        observation_count: 1,
                        first_observed_at: ext.observed_at.clone(),
                        last_observed_at: ext.observed_at.clone(),
                        requires_external_action: true,
                    },
                );
            }

            // 2. Autonomous repair / kernel-adjudicated contract evolution (non-human, no approval gate).
            if proj.automated_remediation_active
                || proj.operational_state == OperationalState::AutonomousRepair
            {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::AutonomousRepair,
                    Some(&proj.intent_id),
                );
                let canonical = proj
                    .remediation_canonical_id
                    .clone()
                    .unwrap_or_else(|| dedupe_key.clone());
                upsert_inbox_item(
                    &mut by_key,
                    canonical.clone(),
                    AttentionItem {
                        canonical_decision_id: canonical,
                        dedupe_key,
                        kind: AttentionKind::AutonomousRepair,
                        category: AttentionCategory::AutonomousRepair,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: None,
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: proj
                            .remediation_summary
                            .clone()
                            .unwrap_or_else(|| "Autonomous repair in progress".to_string()),
                        proof_state: proj.proof_state,
                        source_types: vec![default_source.clone()],
                        observation_count: 1,
                        first_observed_at: observed_at.clone(),
                        last_observed_at: observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            // 3. Authoritative pending proof (checks/validation in progress; never optimistic delivery).
            if proj.operational_state == OperationalState::AuthoritativePendingProof {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::AuthoritativePendingProof,
                    Some(&proj.intent_id),
                );
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::AuthoritativePendingProof,
                        category: AttentionCategory::AuthoritativePendingProof,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: proj.custody.proof.reference.clone(),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: "Authoritative Decapod proof/validation in progress".to_string(),
                        proof_state: proj.proof_state,
                        source_types: vec![default_source.clone()],
                        observation_count: 1,
                        first_observed_at: observed_at.clone(),
                        last_observed_at: observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            // 4. Stale or historical evidence.
            if proj.proof_state == AuthoritativeProofState::Historical
                || proj.proof_stale_vs_head
                || matches!(proj.freshness, SourceFreshness::Stale { .. })
                || proj.attention == Attention::StaleSource
            {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::StaleEvidence,
                    Some(&proj.intent_id),
                );
                let reason = if proj.proof_state == AuthoritativeProofState::Historical
                    || proj.proof_stale_vs_head
                {
                    "Proof or validation receipt is historical/superseded against current revision"
                        .to_string()
                } else {
                    format!("Source freshness is {}", proj.freshness.label())
                };
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::StaleEvidence,
                        category: AttentionCategory::StaleEvidence,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: None,
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason,
                        proof_state: proj.proof_state,
                        source_types: vec![
                            proj.custody
                                .proof
                                .source
                                .clone()
                                .unwrap_or_else(|| default_source.clone()),
                        ],
                        observation_count: 1,
                        first_observed_at: observed_at.clone(),
                        last_observed_at: observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            // 5. Unavailable or unsupported source.
            if matches!(proj.freshness, SourceFreshness::Unavailable { .. })
                || matches!(
                    proj.attention,
                    Attention::AuthorityUnavailable | Attention::UnsupportedSource
                )
            {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::UnavailableSource,
                    Some(&proj.intent_id),
                );
                let reason = match &proj.freshness {
                    SourceFreshness::Unavailable { reason } => reason.clone(),
                    _ => proj.attention.label().to_string(),
                };
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::UnavailableSource,
                        category: AttentionCategory::UnavailableSource,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: None,
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason,
                        proof_state: proj.proof_state,
                        source_types: vec![default_source.clone()],
                        observation_count: 1,
                        first_observed_at: observed_at.clone(),
                        last_observed_at: observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            // 6. Typed provider errors surfaced truthfully as external prerequisites or unavailable sources.
            if let Some(ref err) = proj.last_provider_error {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::ProviderError,
                    Some(err.disposition.as_str()),
                );
                let is_external = err.disposition.is_external_prerequisite();
                let category = if is_external {
                    AttentionCategory::ExternalBlocker
                } else {
                    AttentionCategory::UnavailableSource
                };
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::ProviderError,
                        category,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(err.disposition.as_str().to_string()),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: format!("{}: {}", err.disposition.label(), err.message),
                        proof_state: proj.proof_state,
                        source_types: vec![default_source.clone()],
                        observation_count: 1,
                        first_observed_at: err.observed_at.clone(),
                        last_observed_at: err.observed_at.clone(),
                        requires_external_action: is_external,
                    },
                );
            }

            // 7. Kernel-denied or invalid operations (strictly distinct from external blockers).
            for denied in &proj.denied_actions {
                let target = denied.tool.as_deref().unwrap_or(&denied.action);
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::DeniedOrInvalidOperation,
                    Some(target),
                );
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::DeniedOrInvalidOperation,
                        category: AttentionCategory::DeniedOrInvalidOperation,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(target.to_string()),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: format!("Denied/invalid operation ({target}): {}", denied.reason),
                        proof_state: proj.proof_state,
                        source_types: vec![denied.source.clone()],
                        observation_count: 1,
                        first_observed_at: denied.timestamp.clone(),
                        last_observed_at: denied.timestamp.clone(),
                        requires_external_action: false,
                    },
                );
            }

            // 8. Validation failures, proof failures, conflicts, custody issues, or residual blockers
            //    (when not actively in autonomous repair).
            let has_non_repair_failure = matches!(
                proj.attention,
                Attention::Blocked
                    | Attention::Interrupted
                    | Attention::ValidationFailure
                    | Attention::ProofFailure
                    | Attention::HandoffDecision
                    | Attention::SourceConflict
                    | Attention::CustodyMissing
            );
            if has_non_repair_failure && !proj.automated_remediation_active {
                let (kind, category, is_external) = if proj.attention
                    == Attention::ValidationFailure
                    || proj.custody.validation.state == EvidenceState::Failed
                {
                    (
                        AttentionKind::ValidationFailure,
                        AttentionCategory::DeniedOrInvalidOperation,
                        false,
                    )
                } else if matches!(
                    proj.attention,
                    Attention::ProofFailure | Attention::SourceConflict | Attention::CustodyMissing
                ) {
                    (
                        AttentionKind::DeniedOrInvalidOperation,
                        AttentionCategory::DeniedOrInvalidOperation,
                        false,
                    )
                } else {
                    (
                        AttentionKind::ExternalBlocker,
                        AttentionCategory::ExternalBlocker,
                        true,
                    )
                };
                if !proj.custody.blockers.is_empty() {
                    for (idx, blocker) in proj.custody.blockers.iter().enumerate() {
                        let dec_ref = blocker
                            .reference
                            .clone()
                            .unwrap_or_else(|| format!("idx-{idx}"));
                        let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                            &repo_id,
                            proj.custody.run_id.as_deref(),
                            kind,
                            Some(&dec_ref),
                        );
                        let canonical = blocker
                            .canonical_decision_id
                            .clone()
                            .unwrap_or_else(|| dedupe_key.clone());
                        upsert_inbox_item(
                            &mut by_key,
                            canonical.clone(),
                            AttentionItem {
                                canonical_decision_id: canonical,
                                dedupe_key,
                                kind,
                                category,
                                repo_id: repo_id.clone(),
                                intent_id: proj.intent_id.clone(),
                                run_id: proj.custody.run_id.clone(),
                                decision_id: blocker.reference.clone(),
                                subject_rev: proj
                                    .commit_sha
                                    .clone()
                                    .or_else(|| proj.accepted_rev.clone()),
                                title: title.clone(),
                                reason: blocker.cause.clone(),
                                proof_state: proj.proof_state,
                                source_types: vec![default_source.clone()],
                                observation_count: 1,
                                first_observed_at: observed_at.clone(),
                                last_observed_at: observed_at.clone(),
                                requires_external_action: is_external,
                            },
                        );
                    }
                } else {
                    let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                        &repo_id,
                        proj.custody.run_id.as_deref(),
                        kind,
                        Some(&proj.intent_id),
                    );
                    upsert_inbox_item(
                        &mut by_key,
                        dedupe_key.clone(),
                        AttentionItem {
                            canonical_decision_id: dedupe_key.clone(),
                            dedupe_key,
                            kind,
                            category,
                            repo_id: repo_id.clone(),
                            intent_id: proj.intent_id.clone(),
                            run_id: proj.custody.run_id.clone(),
                            decision_id: None,
                            subject_rev: proj
                                .commit_sha
                                .clone()
                                .or_else(|| proj.accepted_rev.clone()),
                            title: title.clone(),
                            reason: proj.attention.label().to_string(),
                            proof_state: proj.proof_state,
                            source_types: vec![default_source.clone()],
                            observation_count: 1,
                            first_observed_at: observed_at.clone(),
                            last_observed_at: observed_at.clone(),
                            requires_external_action: is_external,
                        },
                    );
                }
            }

            // 9. Advisory items (unverified local claims, explicit advisories).
            if proj.attention == Attention::EvidenceRequired
                || proj.proof_state == AuthoritativeProofState::ClaimedUnverified
            {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::Advisory,
                    Some(&format!("unverified:{}", proj.intent_id)),
                );
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::Advisory,
                        category: AttentionCategory::Advisory,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: None,
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: "Local completion/proof claim awaits canonical Decapod readback"
                            .to_string(),
                        proof_state: proj.proof_state,
                        source_types: vec![default_source.clone()],
                        observation_count: 1,
                        first_observed_at: observed_at.clone(),
                        last_observed_at: observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            for advisory in &proj.advisories {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::Advisory,
                    Some(&advisory.id),
                );
                let canonical = advisory
                    .canonical_decision_id
                    .clone()
                    .unwrap_or_else(|| dedupe_key.clone());
                upsert_inbox_item(
                    &mut by_key,
                    canonical.clone(),
                    AttentionItem {
                        canonical_decision_id: canonical,
                        dedupe_key,
                        kind: AttentionKind::Advisory,
                        category: AttentionCategory::Advisory,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: None,
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: advisory.message.clone(),
                        proof_state: proj.proof_state,
                        source_types: vec![advisory.source.clone()],
                        observation_count: 1,
                        first_observed_at: advisory.observed_at.clone(),
                        last_observed_at: advisory.observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            // 10. Uncommissioned external candidate signals (strictly distinct from accepted tasks
            //     and never routed into mandatory human approval queues, #34).
            for sig in &proj.candidate_signals {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::CandidateSignal,
                    Some(&sig.signal_id),
                );
                let conflict_note = if sig.payload_conflict {
                    " [payload conflict]"
                } else {
                    ""
                };
                let status_note = sig
                    .source_reported_status
                    .as_deref()
                    .map(|s| format!(" (source_reported={s}; unverified)"))
                    .unwrap_or_default();
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::CandidateSignal,
                        category: AttentionCategory::Advisory,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(sig.signal_id.clone()),
                        subject_rev: sig
                            .source_revision
                            .clone()
                            .or_else(|| proj.commit_sha.clone())
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: format!(
                            "Candidate signal ({}) {} [rule={} scope={} disp={}]{conflict_note}{status_note}",
                            sig.source,
                            sig.external_uri,
                            sig.rule_version,
                            sig.scope,
                            sig.disposition,
                        ),
                        proof_state: proj.proof_state,
                        source_types: vec![SourceType::Unknown(sig.source.clone())],
                        observation_count: sig.delivery_count.max(1),
                        first_observed_at: sig.observed_at.clone(),
                        last_observed_at: sig.observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            // 11. Coalesced thread notifications & deferred/uncertain thread events (#35).
            for notif in &proj.thread_notifications {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::ThreadNotification,
                    Some(&notif.bucket_id),
                );
                let relay_note = notif
                    .relayed_by
                    .as_deref()
                    .map(|r| format!(" relayed_by={r}"))
                    .unwrap_or_default();
                let alias_note = notif
                    .display_alias
                    .as_deref()
                    .map(|a| format!(" alias={a}"))
                    .unwrap_or_default();
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::ThreadNotification,
                        category: AttentionCategory::Advisory,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(notif.bucket_id.clone()),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: format!(
                            "{} thread={} from={} ({}){alias_note}{relay_note}: {}",
                            notif.text_badge(),
                            notif.thread_id,
                            notif.sender_id,
                            notif.origin_source,
                            notif.summary,
                        ),
                        proof_state: proj.proof_state,
                        source_types: vec![SourceType::Unknown(notif.origin_source.clone())],
                        observation_count: notif.coalesced_count.max(1),
                        first_observed_at: notif.first_observed_at.clone(),
                        last_observed_at: notif.last_observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }

            for def in &proj.deferred_thread_events {
                let key_id = format!("{}:{}", def.input_id, def.reason.as_str());
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::ThreadNotification,
                    Some(&key_id),
                );
                let promo = if def.starvation_promoted {
                    " [STARVATION-PROMOTED]"
                } else {
                    ""
                };
                let state_tag = if def.uncertain {
                    "[UNCERTAIN]"
                } else {
                    "[DEFERRED]"
                };
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::ThreadNotification,
                        category: AttentionCategory::Advisory,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(def.input_id.clone()),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: format!(
                            "{state_tag} {}{promo} thread={} from={} ({}): {}",
                            def.reason.text_badge(),
                            def.thread_id,
                            def.sender_id,
                            def.origin_source,
                            def.detail,
                        ),
                        proof_state: proj.proof_state,
                        source_types: vec![SourceType::Unknown(def.origin_source.clone())],
                        observation_count: 1,
                        first_observed_at: def.observed_at.clone(),
                        last_observed_at: def.observed_at.clone(),
                        requires_external_action: false,
                    },
                );
            }
        }

        let mut all_items: Vec<AttentionItem> = by_key.into_values().collect();
        // Deterministic category/kind/repo/id order (no fabricated priority scores).
        all_items.sort_by(|left, right| {
            left.category
                .cmp(&right.category)
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.repo_id.cmp(&right.repo_id))
                .then_with(|| left.canonical_decision_id.cmp(&right.canonical_decision_id))
        });

        let truncated_count = all_items.len().saturating_sub(MAX_INBOX_ITEMS);
        all_items.truncate(MAX_INBOX_ITEMS);

        let mut inbox = Self {
            repo_count: repos.len(),
            truncated_count,
            ..Self::default()
        };
        for item in &all_items {
            match item.category {
                AttentionCategory::ExternalBlocker => inbox.external_blocker_count += 1,
                AttentionCategory::DeniedOrInvalidOperation => inbox.denied_operation_count += 1,
                AttentionCategory::AutonomousRepair => inbox.autonomous_repair_count += 1,
                AttentionCategory::AuthoritativePendingProof => inbox.pending_proof_count += 1,
                AttentionCategory::StaleEvidence => inbox.stale_evidence_count += 1,
                AttentionCategory::UnavailableSource => inbox.unavailable_source_count += 1,
                AttentionCategory::Advisory => inbox.advisory_count += 1,
            }
            if item.kind == AttentionKind::ValidationFailure {
                inbox.validation_failure_count += 1;
            }
        }
        inbox.items = all_items;
        inbox
    }
}

fn upsert_inbox_item(
    map: &mut BTreeMap<String, AttentionItem>,
    key: String,
    incoming: AttentionItem,
) {
    if let Some(existing) = map.get_mut(&key) {
        existing.observation_count = existing.observation_count.saturating_add(1);
        for src in incoming.source_types {
            if !existing.source_types.contains(&src) {
                existing.source_types.push(src);
            }
        }
        if !incoming.first_observed_at.is_empty()
            && (existing.first_observed_at.is_empty()
                || incoming.first_observed_at < existing.first_observed_at)
        {
            existing.first_observed_at = incoming.first_observed_at;
        }
        if incoming.last_observed_at > existing.last_observed_at {
            existing.last_observed_at = incoming.last_observed_at;
        }
        // Higher-severity category is never silently downgraded.
        if incoming.category < existing.category {
            existing.category = incoming.category;
            existing.requires_external_action = incoming.requires_external_action;
        }
        if existing.proof_state != AuthoritativeProofState::VerifiedCurrent
            && incoming.proof_state == AuthoritativeProofState::VerifiedCurrent
        {
            existing.proof_state = incoming.proof_state;
        }
    } else {
        map.insert(key, incoming);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryNote {
    pub id: String,
    #[serde(default)]
    pub canonical_decision_id: Option<String>,
    pub message: String,
    pub observed_at: String,
    pub source: SourceType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    #[default]
    Absent,
    Pending,
    Passed,
    Failed,
    Unavailable,
    Conflicting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Evidence {
    pub state: EvidenceState,
    pub reference: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    pub details: Vec<String>,
    pub source: Option<SourceType>,
    pub observed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationAttempt {
    pub validation_id: Option<String>,
    pub commit_sha: Option<String>,
    pub state: EvidenceState,
    pub details: Vec<String>,
    pub source: SourceType,
    pub observed_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityState {
    NotProvided,
    ObservedOnly,
    Confirmed,
    Unavailable,
    Conflicting,
}

impl AuthorityState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotProvided => "No authority evidence",
            Self::ObservedOnly => "Observed only",
            Self::Confirmed => "Decapod evidence present",
            Self::Unavailable => "Authority unavailable",
            Self::Conflicting => "Conflicting evidence",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Unknown,
    Working,
    AutonomousRepair,
    AuthoritativePendingProof,
    DeniedOrInvalidOperation,
    ExternalBlocker,
    VerifiedDelivery,
    Blocked,
    Interrupted,
    Failed,
    WaitingForEvidence,
    Completed,
    ReadyForReview,
    HandedOff,
    Stale,
    Unavailable,
    Conflicting,
}

impl IntentStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Working => "Working",
            Self::AutonomousRepair => "Autonomous repair",
            Self::AuthoritativePendingProof => "Authoritative pending proof",
            Self::DeniedOrInvalidOperation => "Denied / invalid operation",
            Self::ExternalBlocker => "External blocker",
            Self::VerifiedDelivery => "Verified delivery (canonical readback)",
            Self::Blocked => "Blocked",
            Self::Interrupted => "Paused / interrupted",
            Self::Failed => "Failed",
            Self::WaitingForEvidence => "Ready observed; canonical proof missing",
            Self::Completed => "Completed (read-only)",
            Self::ReadyForReview => "Verified (awaiting delivery receipt)",
            Self::HandedOff => "Handed off",
            Self::Stale => "Stale source",
            Self::Unavailable => "Source unavailable",
            Self::Conflicting => "Conflicting evidence",
        }
    }

    /// Non-color textual cue for monochrome / screen-reader accessibility.
    pub fn text_badge(&self) -> &'static str {
        match self {
            Self::Unknown => "[?]",
            Self::Working => "[..]",
            Self::AutonomousRepair => "[AUTO:REP]",
            Self::AuthoritativePendingProof => "[PRF:PND]",
            Self::DeniedOrInvalidOperation => "[DENIED]",
            Self::ExternalBlocker => "[EXT:BLK]",
            Self::VerifiedDelivery => "[DELIV:OK]",
            Self::Blocked => "[!BLK]",
            Self::Interrupted => "[||]",
            Self::Failed => "[!ERR]",
            Self::WaitingForEvidence => "[!EVD]",
            Self::Completed => "[DONE]",
            Self::ReadyForReview => "[OK]",
            Self::HandedOff => "[HO]",
            Self::Stale => "[!STL]",
            Self::Unavailable => "[!UNV]",
            Self::Conflicting => "[!CNF]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attention {
    None,
    ExternalBlocker,
    DeniedOrInvalidOperation,
    Blocked,
    Interrupted,
    ValidationFailure,
    ProofFailure,
    HandoffDecision,
    SourceConflict,
    AuthorityUnavailable,
    StaleSource,
    CustodyMissing,
    EvidenceRequired,
    UnsupportedSource,
}

impl Attention {
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "No action needed",
            Self::ExternalBlocker => "External prerequisite required",
            Self::DeniedOrInvalidOperation => "Denied / invalid operation",
            Self::Blocked => "Blocked",
            Self::Interrupted => "Paused / interrupted (optional resume)",
            Self::ValidationFailure => "Validation failed",
            Self::ProofFailure => "Proof failed",
            Self::HandoffDecision => "Optional handoff review",
            Self::SourceConflict => "Source conflict",
            Self::AuthorityUnavailable => "Authority unavailable",
            Self::StaleSource => "Source is stale",
            Self::CustodyMissing => "Custody is incomplete",
            Self::EvidenceRequired => "Awaiting authoritative evidence",
            Self::UnsupportedSource => "Unsupported source event",
        }
    }

    pub fn requires_attention(&self) -> bool {
        !matches!(self, Self::None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoClaimState {
    Unknown,
    Claimed,
    Unclaimed,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoClaim {
    pub id: String,
    pub state: TodoClaimState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceReference {
    pub reference: String,
    pub known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeniedAction {
    pub event_id: String,
    pub timestamp: String,
    pub action: String,
    pub tool: Option<String>,
    pub reason: String,
    pub policy_ref: Option<String>,
    pub source: SourceType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationRole {
    Human,
    Assistant,
    System,
}

impl ConversationRole {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Human => "Human",
            Self::Assistant => "Assistant",
            Self::System => "System",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTurn {
    pub turn_id: String,
    pub role: ConversationRole,
    pub timestamp: String,
    pub content: String,
    pub streaming: bool,
    pub source: SourceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_binding: Option<RunModelBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed_by: Option<String>,
    #[serde(default)]
    pub verified_intent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_input_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
}

/// Truthful mid-conversation model-swap boundary recorded whenever observed
/// model identity changes across events (#83).
///
/// Prior turns retain their exact `ConversationTurn::model_binding` snapshot so
/// swapping models never rewrites historical provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSwapRecord {
    pub from_binding: RunModelBinding,
    pub to_binding: RunModelBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_sequence: Option<u64>,
    pub at_timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_turn_index: Option<usize>,
    #[serde(default = "default_truthful_boundary")]
    pub truthful_boundary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocker {
    pub reference: Option<String>,
    #[serde(default)]
    pub canonical_decision_id: Option<String>,
    pub cause: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handoff {
    pub state: String,
    pub reference: Option<String>,
    pub authoritative: bool,
}

/// Causal establishment status for session/child lineage references (#37, Pincher #60, Darkmatter #130).
/// Only explicitly established causal references are projected; heuristic/speculative links are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalLinkStatus {
    Established,
    #[default]
    Unestablished,
}

/// Established read-only parent/child session causal reference (#37).
/// Observed causal references never grant current readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCausalReference {
    pub relation: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    pub source: SourceType,
    #[serde(default)]
    pub status: CausalLinkStatus,
    #[serde(default)]
    pub grants_current_readiness: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Custody {
    pub run_id: Option<String>,
    pub decapod_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_session_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causal_session_refs: Vec<SessionCausalReference>,
    pub agent_id: Option<String>,
    pub todo: Option<TodoClaim>,
    pub work_unit_id: Option<String>,
    pub workspace: Option<WorkspaceReference>,
    pub touched_files: Vec<String>,
    pub blockers: Vec<Blocker>,
    pub validation: Evidence,
    pub proof: Evidence,
    pub handoff: Option<Handoff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEvent {
    pub event_id: String,
    pub event_type: String,
    pub source_timestamp: String,
    pub source_type: SourceType,
    #[serde(default)]
    pub sequence: Option<u64>,
    #[serde(default)]
    pub schema_version: Option<String>,
    pub payload: Value,
}

impl From<&SourceEvent> for ObservedEvent {
    fn from(event: &SourceEvent) -> Self {
        Self {
            event_id: event.event_id.clone(),
            event_type: event.event_type.clone(),
            source_timestamp: event.source_timestamp.clone(),
            source_type: event.source_type.clone(),
            sequence: event.sequence,
            schema_version: event.schema_version.clone(),
            payload: sanitize_observed_value(&event.payload),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    pub event_id: String,
    pub timestamp: String,
    pub text: String,
    pub meaningful: bool,
}

/// Alias for `IntentProjection` emphasizing run-bound projection fields.
pub type RunProjection = IntentProjection;

/// Compact run/session projection surfacing run-bound effective model
/// configuration, session-native operational state, exact provenance, proof
/// readiness, and typed provider error state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub intent_id: String,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub decapod_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_session_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causal_session_refs: Vec<SessionCausalReference>,
    pub status: IntentStatus,
    #[serde(default)]
    pub operational_state: OperationalState,
    pub proof_state: AuthoritativeProofState,
    pub pr_ready: bool,
    #[serde(default)]
    pub verified_delivery: bool,
    #[serde(default)]
    pub provenance: ProvenanceSummary,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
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
    pub backend_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modalities: Vec<String>,
    #[serde(default)]
    pub model_swap_count: usize,
    #[serde(default)]
    pub last_provider_error: Option<ProviderErrorEvent>,
    #[serde(default)]
    pub observation_publication: Option<ObservationPublicationState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_burn: Option<ResourceBurnSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentProjection {
    pub intent_id: String,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub accepted_rev: Option<String>,
    pub title: Option<String>,
    pub status: IntentStatus,
    #[serde(default)]
    pub operational_state: OperationalState,
    pub attention: Attention,
    pub authority: AuthorityState,
    #[serde(default)]
    pub proof_state: AuthoritativeProofState,
    #[serde(default)]
    pub proof_stale_vs_head: bool,
    #[serde(default)]
    pub pr_ready: bool,
    #[serde(default)]
    pub validation_receipt: Option<CanonicalValidationReceipt>,
    #[serde(default)]
    pub observation_publication: Option<ObservationPublicationState>,
    #[serde(default)]
    pub model_binding: RunModelBinding,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_swaps: Vec<ModelSwapRecord>,
    #[serde(default)]
    pub last_provider_error: Option<ProviderErrorEvent>,
    #[serde(default)]
    pub provider_errors: Vec<ProviderErrorEvent>,
    #[serde(default)]
    pub automated_remediation_active: bool,
    #[serde(default)]
    pub remediation_canonical_id: Option<String>,
    #[serde(default)]
    pub remediation_summary: Option<String>,
    #[serde(default)]
    pub external_blockers: Vec<ExternalBlockerRecord>,
    #[serde(default)]
    pub contract_transitions: Vec<ContractEvolutionEvent>,
    pub freshness: SourceFreshness,
    pub branch: Option<String>,
    pub transport: Option<String>,
    pub commit_sha: Option<String>,
    pub custody: Custody,
    pub validation_history: Vec<ValidationAttempt>,
    pub denied_actions: Vec<DeniedAction>,
    pub conversation: Vec<ConversationTurn>,
    #[serde(default)]
    pub comparisons: Vec<ComparisonTurnRecord>,
    #[serde(default)]
    pub progress_observations: Vec<ProgressObservationRecord>,
    #[serde(default)]
    pub context_renewals: Vec<ContextRenewalRecord>,
    #[serde(default)]
    pub assessments: Vec<AssessmentFindingRecord>,
    #[serde(default)]
    pub assessment_conflicts: Vec<AssessmentIdentityConflict>,
    #[serde(default)]
    pub advisories: Vec<AdvisoryNote>,
    #[serde(default)]
    pub candidate_signals: Vec<CandidateSignalRecord>,
    #[serde(default)]
    pub source_reported_outcomes: Vec<SourceReportedOutcome>,
    #[serde(default)]
    pub thread_notifications: Vec<CoalescedNotificationBucket>,
    #[serde(default)]
    pub deferred_thread_events: Vec<DeferredOrUncertainRecord>,
    #[serde(default)]
    pub ack_outcomes: Vec<ReceiptAckOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inquisition: Option<InquisitionProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_burn: Option<ResourceBurnSummary>,
    pub events: Vec<ObservedEvent>,
    pub unknown_events: Vec<ObservedEvent>,
    pub diagnostics: Vec<String>,
    pub recent_activity: Vec<Activity>,
}

impl IntentProjection {
    fn new(intent_id: String) -> Self {
        Self {
            intent_id,
            repo_id: None,
            accepted_rev: None,
            title: None,
            status: IntentStatus::Unknown,
            operational_state: OperationalState::Observing,
            attention: Attention::None,
            authority: AuthorityState::NotProvided,
            proof_state: AuthoritativeProofState::Incomplete,
            proof_stale_vs_head: false,
            pr_ready: false,
            validation_receipt: None,
            observation_publication: None,
            model_binding: RunModelBinding::default(),
            model_swaps: Vec::new(),
            last_provider_error: None,
            provider_errors: Vec::new(),
            automated_remediation_active: false,
            remediation_canonical_id: None,
            remediation_summary: None,
            external_blockers: Vec::new(),
            contract_transitions: Vec::new(),
            freshness: SourceFreshness::Unknown,
            branch: None,
            transport: None,
            commit_sha: None,
            custody: Custody::default(),
            validation_history: Vec::new(),
            denied_actions: Vec::new(),
            conversation: Vec::new(),
            comparisons: Vec::new(),
            progress_observations: Vec::new(),
            context_renewals: Vec::new(),
            assessments: Vec::new(),
            assessment_conflicts: Vec::new(),
            advisories: Vec::new(),
            candidate_signals: Vec::new(),
            source_reported_outcomes: Vec::new(),
            thread_notifications: Vec::new(),
            deferred_thread_events: Vec::new(),
            ack_outcomes: Vec::new(),
            inquisition: None,
            resource_burn: None,
            events: Vec::new(),
            unknown_events: Vec::new(),
            diagnostics: Vec::new(),
            recent_activity: Vec::new(),
        }
    }

    pub fn provenance(&self) -> ProvenanceSummary {
        ProvenanceSummary {
            repo_id: self.repo_id.clone(),
            session_id: self.custody.decapod_session_id.clone(),
            intent_id: self.intent_id.clone(),
            candidate_sha: self.commit_sha.clone(),
            accepted_rev: self.accepted_rev.clone(),
            receipt_id: self
                .validation_receipt
                .as_ref()
                .map(|r| r.receipt_id.clone())
                .or_else(|| self.custody.proof.reference.clone())
                .or_else(|| self.custody.validation.reference.clone()),
            receipt_sha256: self
                .validation_receipt
                .as_ref()
                .and_then(|r| r.receipt_sha256.clone()),
        }
    }

    /// Project this governed intent into a concise `ack -> (question) -> result`
    /// lifecycle card with honest usage/budget steering posture (#38).
    pub fn to_lifecycle_card(
        &self,
        effective_route: Option<HarnessRoute>,
        fallback_chain: &[HarnessRoute],
        token_budget: Option<u64>,
        quota_remaining_pct: Option<u8>,
    ) -> LifecycleCard {
        let resolved_route = effective_route.or_else(|| {
            let model = self.model_binding.model.as_deref()?.trim();
            if model.is_empty() {
                return None;
            }
            let harness = self
                .model_binding
                .provider
                .as_deref()
                .and_then(CanonicalHarness::parse)
                .map(|h| h.as_str().to_string())
                .unwrap_or_else(|| "pincher".to_string());
            Some(HarnessRoute::new(harness, model))
        });

        let next_fallback = resolved_route.as_ref().and_then(|active| {
            fallback_chain
                .iter()
                .find(|candidate| {
                    candidate.harness != active.harness || candidate.model != active.model
                })
                .cloned()
        });

        let usage_posture = self
            .inquisition
            .as_ref()
            .map(|inq| {
                UsageBudgetPosture::from_resource_burn(
                    &inq.sdlc.resource_burn,
                    token_budget,
                    quota_remaining_pct,
                    next_fallback.clone(),
                )
            })
            .or_else(|| {
                if token_budget.is_some() || quota_remaining_pct.is_some() {
                    Some(UsageBudgetPosture::evaluate(
                        None,
                        None,
                        None,
                        token_budget,
                        quota_remaining_pct,
                        next_fallback,
                    ))
                } else {
                    None
                }
            });

        let prompt = self
            .title
            .clone()
            .or_else(|| {
                self.conversation
                    .iter()
                    .find(|t| t.role == ConversationRole::Human)
                    .map(|t| t.content.clone())
            })
            .unwrap_or_else(|| self.intent_id.clone());

        let created_at = self
            .events
            .first()
            .map(|e| e.source_timestamp.clone())
            .unwrap_or_default();
        let updated_at = self
            .events
            .last()
            .map(|e| e.source_timestamp.clone())
            .unwrap_or_else(|| created_at.clone());

        let (state, summary, question) = if self.attention == Attention::HandoffDecision
            || self.has_unresolved_external_blocker()
        {
            let q = self
                .external_blockers
                .iter()
                .find(|b| !b.resolved)
                .map(|b| b.reason.clone())
                .or_else(|| self.custody.blockers.first().map(|b| b.cause.clone()))
                .unwrap_or_else(|| self.attention.label().to_string());
            (
                ConciseLifecycleState::Question,
                format!("Input needed: {}", self.attention.label()),
                Some(q),
            )
        } else if matches!(
            self.status,
            IntentStatus::VerifiedDelivery
                | IntentStatus::Completed
                | IntentStatus::ReadyForReview
                | IntentStatus::HandedOff
                | IntentStatus::Failed
                | IntentStatus::Blocked
                | IntentStatus::DeniedOrInvalidOperation
        ) || matches!(
            self.operational_state,
            OperationalState::VerifiedDelivery | OperationalState::ReadOnlyCompleted
        ) {
            let summary = self
                .conversation
                .iter()
                .rev()
                .find(|t| t.role == ConversationRole::Assistant)
                .map(|t| t.content.chars().take(240).collect::<String>())
                .or_else(|| self.remediation_summary.clone())
                .unwrap_or_else(|| self.operational_state.label().to_string());
            (ConciseLifecycleState::Result, summary, None)
        } else {
            let route_note = resolved_route
                .as_ref()
                .map(|r| format!(" via {}", r.display_label()))
                .unwrap_or_default();
            (
                ConciseLifecycleState::Ack,
                format!("{}{route_note}", self.operational_state.label()),
                None,
            )
        };

        LifecycleCard {
            schema_version: LIFECYCLE_CARD_SCHEMA_V1.to_string(),
            id: self.intent_id.clone(),
            run_id: self.custody.run_id.clone(),
            repo_id: self.repo_id.clone().unwrap_or_default(),
            prompt: crate::events::redact_secrets(&prompt),
            state,
            summary: crate::events::redact_secrets(&summary),
            question: question.map(|q| crate::events::redact_secrets(&q)),
            effective_route: resolved_route,
            route_source: None,
            todo_id: self.custody.todo.as_ref().map(|t| t.id.clone()),
            worktree_path: self
                .custody
                .workspace
                .as_ref()
                .filter(|w| w.known)
                .map(|w| w.reference.clone()),
            usage_posture,
            created_at,
            updated_at,
        }
    }

    pub fn has_unresolved_external_blocker(&self) -> bool {
        self.external_blockers.iter().any(|b| !b.resolved)
    }

    pub fn has_authoritative_ready_evidence(&self) -> bool {
        self.custody.validation.state == EvidenceState::Passed
            && self.custody.validation.source == Some(SourceType::Decapod)
            && self.custody.proof.state == EvidenceState::Passed
            && self.custody.proof.source == Some(SourceType::Decapod)
            && self.proof_state == AuthoritativeProofState::VerifiedCurrent
            && !self.proof_stale_vs_head
            && self.authority == AuthorityState::Confirmed
            && !self.has_unresolved_external_blocker()
            && self.attention == Attention::None
    }

    /// True ONLY when an exact canonical `CanonicalValidationReceipt` confirms
    /// `verified == true && publication_ready == true && !revoked` with exact
    /// repo, session, intent, candidate/HEAD SHA, and accepted_rev provenance
    /// alongside current Decapod proof and zero active external blockers/denials.
    pub fn is_verified_delivery(&self) -> bool {
        self.pr_ready
            && self.validation_receipt.as_ref().is_some_and(|rcpt| {
                rcpt.is_authoritative_delivery(
                    self.repo_id.as_deref(),
                    self.custody.decapod_session_id.as_deref(),
                    Some(self.intent_id.as_str()),
                    self.commit_sha.as_deref(),
                    self.accepted_rev.as_deref(),
                )
            })
            && self.proof_state == AuthoritativeProofState::VerifiedCurrent
            && !self.proof_stale_vs_head
            && self.authority == AuthorityState::Confirmed
            && !self.has_unresolved_external_blocker()
            && self.attention == Attention::None
            && !matches!(
                self.status,
                IntentStatus::Completed
                    | IntentStatus::Blocked
                    | IntentStatus::ExternalBlocker
                    | IntentStatus::DeniedOrInvalidOperation
                    | IntentStatus::Failed
                    | IntentStatus::Interrupted
                    | IntentStatus::Conflicting
                    | IntentStatus::Stale
                    | IntentStatus::Unavailable
            )
    }

    /// Alias preserving backwards-compatible naming for canonical delivery readiness.
    pub fn is_pr_ready(&self) -> bool {
        self.is_verified_delivery()
    }

    pub fn effective_resource_burn(&self) -> Option<&ResourceBurnSummary> {
        self.resource_burn
            .as_ref()
            .or_else(|| self.inquisition.as_ref().map(|i| &i.sdlc.resource_burn))
    }

    pub fn session_summary(&self) -> SessionSummary {
        let verified = self.is_verified_delivery();
        SessionSummary {
            intent_id: self.intent_id.clone(),
            repo_id: self.repo_id.clone(),
            run_id: self.custody.run_id.clone(),
            decapod_session_id: self.custody.decapod_session_id.clone(),
            parent_session_id: self.custody.parent_session_id.clone(),
            child_session_ids: self.custody.child_session_ids.clone(),
            causal_session_refs: self.custody.causal_session_refs.clone(),
            status: self.status.clone(),
            operational_state: self.operational_state,
            proof_state: self.proof_state,
            pr_ready: verified,
            verified_delivery: verified,
            provenance: self.provenance(),
            provider: self.model_binding.provider.clone(),
            model: self.model_binding.model.clone(),
            reasoning_effort: self.model_binding.reasoning_effort.clone(),
            egress_scope: self.model_binding.egress_scope.clone(),
            config_revision: self.model_binding.config_revision.clone(),
            model_version: self.model_binding.model_version.clone(),
            model_digest: self.model_binding.model_digest.clone(),
            endpoint_host: self.model_binding.endpoint_host.clone(),
            context_window: self.model_binding.context_window,
            supports_tools: self.model_binding.supports_tools,
            backend_kind: self.model_binding.backend_kind.clone(),
            modalities: self.model_binding.modalities.clone(),
            model_swap_count: self.model_swaps.len(),
            last_provider_error: self.last_provider_error.clone(),
            observation_publication: self.observation_publication.clone(),
            resource_burn: self.effective_resource_burn().cloned(),
        }
    }

    /// Derives a `selection.context.v1` reference snapshot for this projection.
    /// Never grants authority and never attaches raw source or secrets.
    pub fn to_selection_context(&self, default_repo_id: &str) -> SelectionContext {
        let repo_id = self
            .repo_id
            .clone()
            .unwrap_or_else(|| default_repo_id.to_string());
        let label = self.title.clone().unwrap_or_else(|| self.intent_id.clone());
        let observed_at = self
            .latest_activity()
            .map(|a| a.timestamp.clone())
            .or_else(|| self.events.last().map(|e| e.source_timestamp.clone()))
            .unwrap_or_default();
        let source = self
            .events
            .last()
            .map(|e| e.source_type.clone())
            .unwrap_or(SourceType::Pincher);
        let mut refs = vec![format!("intent:{}", self.intent_id)];
        if let Some(ref run_id) = self.custody.run_id {
            refs.push(format!("run:{run_id}"));
        }
        if let Some(ref session_id) = self.custody.decapod_session_id {
            refs.push(format!("session:{session_id}"));
        }
        if let Some(ref todo) = self.custody.todo {
            refs.push(format!("todo:{}", todo.id));
        }
        if let Some(ref wu) = self.custody.work_unit_id {
            refs.push(format!("work_unit:{wu}"));
        }
        if let Some(ref val_ref) = self.custody.validation.reference {
            refs.push(format!("validation:{val_ref}"));
        }
        if let Some(ref proof_ref) = self.custody.proof.reference {
            refs.push(format!("proof:{proof_ref}"));
        }
        if let Some(ref rcpt) = self.validation_receipt {
            refs.push(format!("receipt:{}", rcpt.receipt_id));
        }
        if let Some(ext) = self.external_blockers.iter().find(|b| !b.resolved) {
            refs.push(format!("external_blocker:{}", ext.blocker_id));
        }

        let mut ctx = SelectionContext::new(
            repo_id,
            SelectionEntityKind::Intent,
            self.intent_id.clone(),
            label,
            SelectionProvenance {
                source,
                transport: self.transport.clone(),
                observed_at,
                authoritative: self.authority == AuthorityState::Confirmed,
            },
        )
        .with_freshness(self.freshness.clone())
        .with_source_refs(refs);

        if let Some(rev) = self.accepted_rev.as_deref().or(self.commit_sha.as_deref()) {
            ctx = ctx.with_accepted_rev(rev);
        }
        if let Some(ref branch) = self.branch {
            ctx = ctx.with_workspace_branch(branch);
        }
        ctx
    }

    pub fn latest_activity(&self) -> Option<&Activity> {
        self.recent_activity.last()
    }

    /// Derive a concise, evidence-first completion & quiet-progress summary
    /// strictly from reconciled facts (#19). Never fabricates scores or readiness.
    pub fn evidence_completion_summary(&self) -> EvidenceCompletionSummary {
        let mut material_changes = Vec::new();
        for f in &self.custody.touched_files {
            material_changes.push(format!("file:{f}"));
        }
        for tr in &self.contract_transitions {
            material_changes.push(format!(
                "decision:{} [{}] {}",
                tr.transition_id, tr.disposition, tr.summary
            ));
        }

        let mut observed_facts = Vec::new();
        for obs in &self.progress_observations {
            observed_facts.push(format!(
                "{} ({}) #{} — {}",
                obs.kind.text_badge(),
                obs.delta.as_str(),
                obs.attempt,
                obs.summary
            ));
        }
        for ren in &self.context_renewals {
            let stale_tag = if ren.stale_context_rejected {
                " [STALE-REJECTED]"
            } else {
                ""
            };
            observed_facts.push(format!(
                "[PROG:REN] renewal={} reason={} skipped_effects={}{stale_tag}",
                ren.renewal_id, ren.reason, ren.skipped_completed_effects
            ));
        }

        let proof_applicability = match (&self.freshness, self.proof_state, self.authority.clone())
        {
            (SourceFreshness::Unavailable { .. }, _, _) => EvidenceApplicability::Unavailable,
            (_, _, AuthorityState::Unavailable) => EvidenceApplicability::Unavailable,
            (_, AuthoritativeProofState::VerifiedCurrent, AuthorityState::Confirmed)
                if !self.proof_stale_vs_head =>
            {
                EvidenceApplicability::Current
            }
            (_, AuthoritativeProofState::Historical, _) => EvidenceApplicability::Historic,
            (SourceFreshness::Stale { .. }, _, _) => EvidenceApplicability::Stale,
            _ if self.proof_stale_vs_head => EvidenceApplicability::Stale,
            (_, AuthoritativeProofState::Incomplete, AuthorityState::NotProvided)
                if self.events.is_empty() =>
            {
                EvidenceApplicability::Unknown
            }
            (
                _,
                AuthoritativeProofState::Incomplete | AuthoritativeProofState::ClaimedUnverified,
                _,
            ) => EvidenceApplicability::Missing,
            (_, AuthoritativeProofState::Blocked, _) => EvidenceApplicability::Missing,
            _ => EvidenceApplicability::Unknown,
        };

        let mut applicable_proof_refs = Vec::new();
        if let Some(rcpt) = &self.validation_receipt {
            applicable_proof_refs.push(format!(
                "receipt:{} (verified={}, pub_ready={}, revoked={})",
                rcpt.receipt_id, rcpt.verified, rcpt.publication_ready, rcpt.revoked
            ));
        }
        if let Some(ref r) = self.custody.proof.reference
            && !applicable_proof_refs.iter().any(|x| x.contains(r))
        {
            applicable_proof_refs.push(format!("proof:{r}"));
        }
        if let Some(ref r) = self.custody.validation.reference
            && !applicable_proof_refs.iter().any(|x| x.contains(r))
        {
            applicable_proof_refs.push(format!("validation:{r}"));
        }
        for obs in &self.progress_observations {
            for r in &obs.evidence_refs {
                if !applicable_proof_refs.contains(r) {
                    applicable_proof_refs.push(r.clone());
                }
            }
        }
        for ren in &self.context_renewals {
            for r in &ren.verified_evidence_refs {
                if !applicable_proof_refs.contains(r) {
                    applicable_proof_refs.push(r.clone());
                }
            }
        }

        let mut exclusions_and_limitations = Vec::new();
        if self.authority == AuthorityState::Conflicting
            || self.status == IntentStatus::Conflicting
            || self.attention == Attention::SourceConflict
        {
            exclusions_and_limitations.push(
                "Conflicting claims detected between sources; requires reconciliation".to_string(),
            );
        }
        if self.proof_stale_vs_head || proof_applicability == EvidenceApplicability::Stale {
            exclusions_and_limitations
                .push("Proof evidence is stale relative to current candidate revision".to_string());
        }
        if proof_applicability == EvidenceApplicability::Historic {
            exclusions_and_limitations
                .push("Recorded proof is historic and does not cover the current HEAD".to_string());
        }
        if proof_applicability == EvidenceApplicability::Missing && !self.events.is_empty() {
            exclusions_and_limitations
                .push("Authoritative Decapod proof receipt is missing or incomplete".to_string());
        }
        if let Some(obs_pub) = &self.observation_publication
            && obs_pub.coverage != ObservationCoverageStatus::Complete
        {
            exclusions_and_limitations.push(format!(
                "Observation publication coverage is {} (disposition={})",
                obs_pub.coverage.as_str(),
                obs_pub.disposition.as_str()
            ));
        }
        for obs in &self.progress_observations {
            for lim in &obs.limitations {
                if !exclusions_and_limitations.contains(lim) {
                    exclusions_and_limitations.push(lim.clone());
                }
            }
        }
        let mut unresolved_abstentions = Vec::new();
        let mut assessment_conflicts = Vec::new();
        for conflict in &self.assessment_conflicts {
            let line = format!(
                "assessment:{} [CONFLICT:{}] {}",
                conflict.assessment_id,
                conflict.kind.as_str(),
                conflict.detail
            );
            if !assessment_conflicts.contains(&line) {
                assessment_conflicts.push(line.clone());
            }
            if !exclusions_and_limitations.contains(&line) {
                exclusions_and_limitations.push(line);
            }
        }
        for ass in &self.assessments {
            if !ass.is_active() {
                continue;
            }
            if ass.is_abstention() {
                let subj = ass.subject_sha.as_deref().unwrap_or("-");
                let scope = ass.criterion.as_deref().unwrap_or(&ass.kind);
                let abst_entry = format!(
                    "assessment:{} [ABSTAIN {}] {} (subject={subj}; unresolved — distinct from observed failure)",
                    ass.assessment_id,
                    ass.applicability.text_badge(),
                    scope
                );
                if !unresolved_abstentions.contains(&abst_entry) {
                    unresolved_abstentions.push(abst_entry);
                }
                let lim_note = format!(
                    "Unresolved abstention: assessment:{} ({}, subject={}, applicability={}) — abstained without verdict (distinct from observed failure)",
                    ass.assessment_id,
                    scope,
                    subj,
                    ass.applicability.as_str()
                );
                if !exclusions_and_limitations.contains(&lim_note) {
                    exclusions_and_limitations.push(lim_note);
                }
            }
            if matches!(
                ass.applicability,
                EvidenceApplicability::Stale
                    | EvidenceApplicability::Historic
                    | EvidenceApplicability::Unsupported
                    | EvidenceApplicability::Missing
                    | EvidenceApplicability::Unavailable
                    | EvidenceApplicability::Unknown
            ) {
                let note = format!(
                    "Assessment {} ({}) applicability={}",
                    ass.assessment_id,
                    ass.result,
                    ass.applicability.as_str()
                );
                if !exclusions_and_limitations.contains(&note) {
                    exclusions_and_limitations.push(note);
                }
            }
            for lim in &ass.limitations {
                if !exclusions_and_limitations.contains(lim) {
                    exclusions_and_limitations.push(lim.clone());
                }
            }
        }

        let mut failed_rejected_retested = Vec::new();
        for attempt in &self.validation_history {
            if matches!(
                attempt.state,
                EvidenceState::Failed | EvidenceState::Conflicting
            ) {
                let id = attempt.validation_id.as_deref().unwrap_or("validation");
                let detail = attempt
                    .details
                    .first()
                    .map(String::as_str)
                    .unwrap_or("failed");
                failed_rejected_retested
                    .push(format!("validation:{id} [{:?}] — {detail}", attempt.state));
            }
        }
        for denied in &self.denied_actions {
            failed_rejected_retested.push(format!(
                "rejected:{} — {}",
                denied.tool.as_deref().unwrap_or(&denied.action),
                denied.reason
            ));
        }
        for ass in &self.assessments {
            if ass.is_observed_failure() && !ass.is_abstention() {
                let sup_suffix = if let Some(ref by) = ass.superseded_by {
                    format!(" [superseded by {by}]")
                } else if ass.superseded {
                    " [superseded]".to_string()
                } else {
                    String::new()
                };
                failed_rejected_retested.push(format!(
                    "assessment:{} [{} {}] {}{sup_suffix}",
                    ass.assessment_id,
                    ass.result,
                    ass.applicability.text_badge(),
                    ass.criterion.as_deref().unwrap_or(&ass.kind)
                ));
            }
        }

        let mut visual_functional_refs = Vec::new();
        for ass in &self.assessments {
            if matches!(
                ass.kind.as_str(),
                "visual_observation" | "functional_observation" | "screenshot" | "ui_capture"
            ) {
                let reference = ass
                    .evidence_refs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| ass.assessment_id.clone());
                let observation = ass
                    .criterion
                    .clone()
                    .unwrap_or_else(|| format!("{} ({})", ass.kind, ass.result));
                visual_functional_refs.push(VisualFunctionalObservation {
                    reference,
                    observation,
                    applicability: ass.applicability,
                    proves_correctness: false,
                });
            }
        }

        let activity_class = if self.events.is_empty()
            && self.progress_observations.is_empty()
            && self.context_renewals.is_empty()
            && self.assessments.is_empty()
        {
            QuietActivityClass::EmptyHistory
        } else if self.is_verified_delivery() || self.has_authoritative_ready_evidence() {
            QuietActivityClass::VerifiedCompletion
        } else if self.has_unresolved_external_blocker()
            || self.operational_state == OperationalState::ExternalBlocker
        {
            QuietActivityClass::ExternalPrerequisite
        } else if self.status == IntentStatus::Interrupted || !self.context_renewals.is_empty() {
            QuietActivityClass::InterruptedResumed
        } else if self.automated_remediation_active
            || self.operational_state == OperationalState::AutonomousRepair
            || self
                .progress_observations
                .iter()
                .any(|o| o.kind == ProgressObservationKind::CorrectiveIteration)
        {
            QuietActivityClass::CorrectionRetry
        } else if self.operational_state == OperationalState::AuthoritativePendingProof
            || self.status == IntentStatus::AuthoritativePendingProof
            || self.status == IntentStatus::WaitingForEvidence
        {
            QuietActivityClass::VerificationPending
        } else {
            QuietActivityClass::AutonomousActivity
        };

        let next_action = match activity_class {
            QuietActivityClass::ExternalPrerequisite => self
                .external_blockers
                .iter()
                .find(|b| !b.resolved)
                .map(|b| {
                    format!(
                        "Resolve external prerequisite: {} ({})",
                        b.prerequisite, b.reason
                    )
                }),
            QuietActivityClass::VerifiedCompletion => None,
            QuietActivityClass::EmptyHistory => {
                Some("No events observed yet; waiting for Pincher/Decapod observations".to_string())
            }
            QuietActivityClass::InterruptedResumed => Some(
                "Review renewed custody/evidence or resume via Pincher if still paused".to_string(),
            ),
            QuietActivityClass::VerificationPending => {
                Some("Awaiting authoritative Decapod validation/proof readback".to_string())
            }
            QuietActivityClass::CorrectionRetry | QuietActivityClass::AutonomousActivity => {
                if self.authority == AuthorityState::Conflicting {
                    Some(
                        "Reconcile conflicting source claims before relying on readiness"
                            .to_string(),
                    )
                } else if self.proof_stale_vs_head {
                    Some("Re-run authoritative validation on current candidate HEAD".to_string())
                } else {
                    None
                }
            }
        };

        EvidenceCompletionSummary {
            intent_id: self.intent_id.clone(),
            original_outcome: self.title.clone(),
            activity_class,
            proof_applicability,
            material_changes,
            observed_facts,
            applicable_proof_refs,
            exclusions_and_limitations,
            unresolved_abstentions,
            assessment_conflicts,
            failed_rejected_retested,
            visual_functional_refs,
            next_action,
        }
    }

    /// Derives the explicit quiet-attention indicators separating candidate signals,
    /// accepted tasks, independently established effects, pending obligations, and
    /// external blockers without introducing mandatory human approval routing (#34).
    pub fn quiet_attention_signals(&self) -> Vec<QuietAttentionIndicator> {
        let mut indicators = Vec::new();

        // 1. Candidate signal (uncommissioned external issue/CI signal; never authorization).
        for sig in &self.candidate_signals {
            let status_note = sig
                .source_reported_status
                .as_deref()
                .map(|s| format!("; source_reported={s} (unverified)"))
                .unwrap_or_default();
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::CandidateSignal,
                summary: format!(
                    "{} via {} [rule={} scope={} disp={}]{status_note}",
                    sig.external_uri, sig.source, sig.rule_version, sig.scope, sig.disposition
                ),
                source_ref: Some(sig.external_uri.clone()),
                authoritative: false,
            });
        }

        // 2. Accepted task (commissioned Decapod todo / work unit).
        if let Some(ref todo) = self.custody.todo {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::AcceptedTask,
                summary: format!("Decapod todo {} ({:?})", todo.id, todo.state),
                source_ref: Some(todo.id.clone()),
                authoritative: self.authority == AuthorityState::Confirmed,
            });
        } else if let Some(ref work_unit) = self.custody.work_unit_id {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::AcceptedTask,
                summary: format!("Accepted work unit {work_unit}"),
                source_ref: Some(work_unit.clone()),
                authoritative: self.authority == AuthorityState::Confirmed,
            });
        }

        // 3. Independently established effect (canonical Decapod delivery/proof or
        //    readback-verified observation publication; NEVER source-reported success alone).
        if self.is_verified_delivery() {
            let receipt_ref = self
                .validation_receipt
                .as_ref()
                .map(|r| r.receipt_id.clone());
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::IndependentlyEstablishedEffect,
                summary: format!(
                    "Verified Decapod delivery receipt {}",
                    receipt_ref.as_deref().unwrap_or("canonical")
                ),
                source_ref: receipt_ref,
                authoritative: true,
            });
        } else if self.has_authoritative_ready_evidence() {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::IndependentlyEstablishedEffect,
                summary: "Independently verified Decapod validation & proof".to_string(),
                source_ref: self
                    .custody
                    .proof
                    .reference
                    .clone()
                    .or_else(|| self.custody.validation.reference.clone()),
                authoritative: true,
            });
        }
        if let Some(ref obs) = self.observation_publication
            && obs.readback_verified
            && obs.disposition.is_verified()
        {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::IndependentlyEstablishedEffect,
                summary: format!(
                    "Readback-verified observation publication {} (coverage={})",
                    obs.obligation_id,
                    obs.coverage.as_str()
                ),
                source_ref: Some(obs.obligation_id.clone()),
                authoritative: true,
            });
        }

        // 4. Pending obligation (outstanding verification, unverified publication, or
        //    accepted task awaiting canonical Decapod proof).
        let mut added_pending = false;
        if self.operational_state == OperationalState::AuthoritativePendingProof
            || self.status == IntentStatus::AuthoritativePendingProof
            || self.status == IntentStatus::WaitingForEvidence
        {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::PendingObligation,
                summary: "Authoritative Decapod validation/proof obligation pending".to_string(),
                source_ref: self
                    .custody
                    .validation
                    .reference
                    .clone()
                    .or_else(|| self.custody.proof.reference.clone()),
                authoritative: false,
            });
            added_pending = true;
        }
        if let Some(ref obs) = self.observation_publication
            && (!obs.readback_verified || !obs.disposition.is_verified())
        {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::PendingObligation,
                summary: format!(
                    "Observation publication {} ({}, readback={})",
                    obs.obligation_id,
                    obs.disposition.as_str(),
                    obs.readback_verified
                ),
                source_ref: Some(obs.obligation_id.clone()),
                authoritative: false,
            });
            added_pending = true;
        }
        if !added_pending
            && self.custody.todo.is_some()
            && !self.is_verified_delivery()
            && !self.has_authoritative_ready_evidence()
            && !self.has_unresolved_external_blocker()
        {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::PendingObligation,
                summary: "Accepted task awaits independent Decapod verification".to_string(),
                source_ref: self.custody.todo.as_ref().map(|t| t.id.clone()),
                authoritative: false,
            });
        }

        // 5. External blocker (genuine external prerequisite outside Decapod).
        for ext in self.external_blockers.iter().filter(|b| !b.resolved) {
            indicators.push(QuietAttentionIndicator {
                signal: QuietAttentionSignal::ExternalBlocker,
                summary: format!("{} ({}): {}", ext.prerequisite, ext.kind, ext.reason),
                source_ref: Some(ext.blocker_id.clone()),
                authoritative: ext.source == SourceType::Decapod,
            });
        }

        indicators
    }
}

#[derive(Debug, Default)]
pub struct ProjectionState {
    intents: BTreeMap<String, IntentProjection>,
    seen_event_ids: BTreeSet<String>,
    strict_repo_id: Option<String>,
    consumed_delivery_receipts: BTreeMap<String, String>,
    consumed_delivery_digests: BTreeMap<String, String>,
    revoked_delivery_receipts: BTreeSet<String>,
    revoked_sessions: BTreeSet<String>,
    pub ack_ledger: ReceiptAckLedger,
    pub unscoped_events: Vec<ObservedEvent>,
    pub diagnostics: Vec<String>,
}

impl ProjectionState {
    pub fn projections(&self) -> Vec<IntentProjection> {
        self.intents.values().cloned().collect()
    }

    pub fn projection(&self, intent_id: &str) -> Option<&IntentProjection> {
        self.intents.get(intent_id)
    }

    /// Project an ordered `recent_intents` ledger (`prompts_ago = 1, 2, 3, ...`) from
    /// current governed intents for `darkmatter.orchestration_envelope.v1` (#38).
    pub fn recent_intents_ledger(&self, limit: usize) -> Vec<RecentIntentRef> {
        let mut ordered: Vec<&IntentProjection> = self.intents.values().collect();
        ordered.sort_by(|a, b| {
            let ta = a
                .events
                .last()
                .map(|e| e.source_timestamp.as_str())
                .unwrap_or("");
            let tb = b
                .events
                .last()
                .map(|e| e.source_timestamp.as_str())
                .unwrap_or("");
            tb.cmp(ta).then_with(|| b.intent_id.cmp(&a.intent_id))
        });
        ordered
            .into_iter()
            .take(limit)
            .enumerate()
            .map(|(idx, intent)| {
                intent
                    .to_lifecycle_card(None, &[], None, None)
                    .to_recent_intent((idx + 1) as u32)
            })
            .collect()
    }

    /// Build a discreet stashed lifecycle tray of concise `ack -> (question) -> result`
    /// cards from all projected intents (#38).
    pub fn stashed_lifecycle_tray(
        &self,
        max_cards: usize,
        fallback_chain: &[HarnessRoute],
    ) -> StashedLifecycleTray {
        let mut ordered: Vec<&IntentProjection> = self.intents.values().collect();
        ordered.sort_by(|a, b| {
            let ta = a
                .events
                .last()
                .map(|e| e.source_timestamp.as_str())
                .unwrap_or("");
            let tb = b
                .events
                .last()
                .map(|e| e.source_timestamp.as_str())
                .unwrap_or("");
            ta.cmp(tb).then_with(|| a.intent_id.cmp(&b.intent_id))
        });
        let mut tray = StashedLifecycleTray::new(max_cards);
        for intent in ordered {
            tray.upsert(intent.to_lifecycle_card(None, fallback_chain, None, None));
        }
        tray
    }

    pub fn seen_event_count(&self) -> usize {
        self.seen_event_ids.len()
    }

    pub fn attention_inbox(&self) -> AttentionInbox {
        AttentionInbox::from_projections(&self.projections())
    }

    pub fn ack_ledger(&self) -> &ReceiptAckLedger {
        &self.ack_ledger
    }
}

/// Alias for `Reducer` exposing the projection state and receipt acknowledgement ledger.
pub type ProjectionEngine = Reducer;

#[derive(Debug, Default)]
pub struct Reducer {
    state: ProjectionState,
}

impl Reducer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a reducer strictly scoped to a single repository identity;
    /// any event declaring a different `repo_id` is rejected fail-closed.
    pub fn for_repo(repo_id: impl Into<String>) -> Self {
        Self {
            state: ProjectionState {
                strict_repo_id: Some(repo_id.into()),
                ..ProjectionState::default()
            },
        }
    }

    pub fn reduce(mut self, events: impl IntoIterator<Item = SourceEvent>) -> ProjectionState {
        self.apply_batch(events);
        self.state
    }

    pub fn apply_batch(&mut self, events: impl IntoIterator<Item = SourceEvent>) {
        let mut ordered: Vec<_> = events.into_iter().collect();
        ordered.sort_by(|left, right| {
            left.source_timestamp
                .cmp(&right.source_timestamp)
                .then_with(|| left.sequence.cmp(&right.sequence))
                .then_with(|| left.event_id.cmp(&right.event_id))
        });
        for event in ordered {
            self.apply(event);
        }
    }

    pub fn apply(&mut self, event: SourceEvent) {
        if !self.state.seen_event_ids.insert(event.event_id.clone()) {
            return;
        }

        let event_repo = event
            .repo_id
            .clone()
            .or_else(|| event.payload_string("repo_id"));
        if let (Some(expected_repo), Some(actual_repo)) =
            (self.state.strict_repo_id.as_deref(), event_repo.as_deref())
            && expected_repo != actual_repo
        {
            self.state.diagnostics.push(format!(
                "wrong-repo event {} rejected: expected {}, got {}",
                event.event_id, expected_repo, actual_repo
            ));
            return;
        }

        let Some(intent_id) = event.intent_id.clone() else {
            self.state.unscoped_events.push(ObservedEvent::from(&event));
            self.state.diagnostics.push(format!(
                "event {} has no intent_id; preserved outside intent projections",
                event.event_id
            ));
            return;
        };

        // Fail-closed per-intent wrong-repo guard: never let a foreign repository's
        // event mutate an established intent projection.
        if let Some(existing) = self.state.intents.get_mut(&intent_id)
            && let (Some(expected_repo), Some(actual_repo)) =
                (existing.repo_id.as_deref(), event_repo.as_deref())
            && expected_repo != actual_repo
        {
            existing.diagnostics.push(format!(
                "wrong-repo event {} rejected for intent {}: expected {}, got {}",
                event.event_id, intent_id, expected_repo, actual_repo
            ));
            return;
        }

        let is_decapod = event.source_type == SourceType::Decapod;
        let event_type = event.event_type.as_str();

        // Handle receipt/session revocation events before borrowing `projection` mutably
        // so `self.state.revoked_*` ledgers update atomically alongside the projection.
        if matches!(
            event_type,
            "validation.revoked"
                | "proof.revoked"
                | "delivery.revoked"
                | "receipt.revoked"
                | "session.revoked"
        ) {
            self.handle_revocation_event(intent_id, event, is_decapod);
            return;
        }

        // Handle canonical validation/delivery receipt events with replay, duplicate,
        // late, revoked, wrong-repo, and wrong-session verification.
        if matches!(event_type, "validation.receipt" | "delivery.verified") {
            self.handle_delivery_receipt_event(intent_id, event, is_decapod);
            return;
        }

        let projection = self
            .state
            .intents
            .entry(intent_id)
            .or_insert_with_key(|key| IntentProjection::new(key.clone()));

        push_bounded_event(projection, ObservedEvent::from(&event));
        let is_uncommissioned_signal = matches!(
            event_type,
            "signal.candidate"
                | "intake.signal.observed"
                | "external.status.reported"
                | "thread.notification"
                | "thread.deferred.observed"
        );
        if is_uncommissioned_signal {
            if projection.repo_id.is_none() {
                projection.repo_id = event
                    .repo_id
                    .clone()
                    .or_else(|| event.payload_string("repo_id"));
            }
            if projection.freshness == SourceFreshness::Unknown {
                projection.freshness = event.freshness.clone();
            }
        } else {
            projection.freshness = event.freshness.clone();
            copy_custody_and_context(projection, &event);
        }

        if !timestamp_is_plausible(&event.source_timestamp) {
            projection.unknown_events.push(ObservedEvent::from(&event));
            projection.attention = Attention::UnsupportedSource;
            projection.diagnostics.push(format!(
                "event {} has malformed source timestamp; state transition ignored",
                event.event_id
            ));
            add_activity(
                projection,
                &event,
                "Malformed source event preserved",
                false,
            );
            refresh_derived_state(projection);
            return;
        }

        match event.freshness {
            SourceFreshness::Stale { .. } => {
                projection.status = IntentStatus::Stale;
                projection.attention = Attention::StaleSource;
                add_activity(projection, &event, "Source became stale", true);
                refresh_derived_state(projection);
                return;
            }
            SourceFreshness::Unavailable { ref reason } => {
                projection.status = IntentStatus::Unavailable;
                projection.attention = Attention::AuthorityUnavailable;
                projection.authority = AuthorityState::Unavailable;
                add_activity(
                    projection,
                    &event,
                    &format!("Source unavailable: {reason}"),
                    true,
                );
                refresh_derived_state(projection);
                return;
            }
            SourceFreshness::Fresh | SourceFreshness::Unknown => {}
        }

        match event_type {
            "intent.created" => {
                let title = event
                    .payload_string("title")
                    .or_else(|| event.payload_string("prompt"))
                    .or_else(|| event.payload_string("intent"))
                    .map(|t| strip_private_prompt_and_reasoning(&t))
                    .filter(|t| !t.is_empty());
                if title.is_some() {
                    projection.title = title;
                }
                if let Some(prompt) = event
                    .payload_string("prompt")
                    .or_else(|| event.payload_string("message"))
                    .map(|p| strip_private_prompt_and_reasoning(&p))
                    .filter(|p| !p.is_empty())
                {
                    push_conversation_turn(
                        projection,
                        ConversationTurn {
                            turn_id: event.event_id.clone(),
                            role: ConversationRole::Human,
                            timestamp: event.source_timestamp.clone(),
                            content: prompt,
                            streaming: false,
                            source: event.source_type.clone(),
                            model_binding: None,
                            thread_id: event.payload_string("thread_id"),
                            sender_id: event.payload_string("sender_id"),
                            origin_source: event.payload_string("origin_source"),
                            display_alias: event.payload_string("display_alias"),
                            relayed_by: event.payload_string("relayed_by"),
                            verified_intent: event.payload_bool("verified_intent").unwrap_or(true),
                            input_id: event.payload_string("input_id"),
                            supersedes_input_id: event.payload_string("supersedes_input_id"),
                            superseded_by: event.payload_string("superseded_by"),
                        },
                    );
                }
                if projection.status == IntentStatus::Unknown {
                    projection.status = IntentStatus::Unknown;
                }
                add_activity(projection, &event, "Intent became visible", true);
            }
            "run.started" | "agent.started" | "work.started" | "work.progress" => {
                if !matches!(projection.status, IntentStatus::Conflicting) {
                    projection.status = IntentStatus::Working;
                }
                if projection.attention == Attention::Interrupted {
                    projection.attention = Attention::None;
                }
                let text = match event_type {
                    "run.started" => "Run started",
                    "agent.started" => "Agent started",
                    _ => "Working",
                };
                add_activity(projection, &event, text, event_type != "work.progress");
            }
            "run.state.changed" => {
                handle_run_state_changed(projection, &event, is_decapod);
            }
            "context.resolved" => {
                if is_decapod
                    && matches!(
                        projection.authority,
                        AuthorityState::NotProvided | AuthorityState::ObservedOnly
                    )
                {
                    projection.authority = AuthorityState::Confirmed;
                }
                if projection.status == IntentStatus::Unknown {
                    projection.status = IntentStatus::Working;
                }
                let summary = event
                    .payload_string("summary")
                    .unwrap_or_else(|| "Context resolved".to_string());
                add_activity(projection, &event, &summary, false);
            }
            "assistant.delta" => {
                handle_assistant_delta(projection, &event);
            }
            "assistant.message" => {
                handle_assistant_message(projection, &event);
                attach_comparison_answer_if_present(projection, &event);
            }
            "human.message" | "user.message" => {
                let text = event
                    .payload_string("content")
                    .or_else(|| event.payload_string("text"))
                    .or_else(|| event.payload_string("message"))
                    .map(|t| strip_private_prompt_and_reasoning(&t))
                    .unwrap_or_default();
                if !text.is_empty() {
                    push_conversation_turn(
                        projection,
                        ConversationTurn {
                            turn_id: event
                                .payload_string("turn_id")
                                .or_else(|| event.payload_string("message_id"))
                                .unwrap_or_else(|| event.event_id.clone()),
                            role: ConversationRole::Human,
                            timestamp: event.source_timestamp.clone(),
                            content: text.clone(),
                            streaming: false,
                            source: event.source_type.clone(),
                            model_binding: None,
                            thread_id: event.payload_string("thread_id"),
                            sender_id: event.payload_string("sender_id"),
                            origin_source: event.payload_string("origin_source"),
                            display_alias: event.payload_string("display_alias"),
                            relayed_by: event.payload_string("relayed_by"),
                            verified_intent: event.payload_bool("verified_intent").unwrap_or(
                                matches!(
                                    event.source_type,
                                    SourceType::Decapod | SourceType::Pincher
                                ),
                            ),
                            input_id: event.payload_string("input_id"),
                            supersedes_input_id: event.payload_string("supersedes_input_id"),
                            superseded_by: event.payload_string("superseded_by"),
                        },
                    );
                    add_activity(
                        projection,
                        &event,
                        &format!("Human: {}", summarize_line(&text, 72)),
                        true,
                    );
                }
            }
            "tool.proposed" => {
                let tool = event
                    .payload_string("tool")
                    .or_else(|| event.payload_string("name"))
                    .unwrap_or_else(|| "tool".to_string());
                add_activity(projection, &event, &format!("Proposed tool: {tool}"), false);
            }
            "action.admitted" => {
                let action = event
                    .payload_string("action")
                    .or_else(|| event.payload_string("tool"))
                    .unwrap_or_else(|| "action".to_string());
                add_activity(projection, &event, &format!("Admitted: {action}"), false);
            }
            "action.denied"
            | "operation.denied"
            | "operation.invalid"
            | "contract.transition.denied"
            | "policy.denied" => {
                let tool = event.payload_string("tool");
                let action = event
                    .payload_string("action")
                    .or_else(|| event.payload_string("operation"))
                    .or_else(|| tool.clone())
                    .unwrap_or_else(|| event_type.to_string());
                let reason = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .or_else(|| event.payload_string("error"))
                    .unwrap_or_else(|| {
                        "Denied or invalid operation rejected by kernel".to_string()
                    });
                let policy_ref = event
                    .payload_string("policy_ref")
                    .or_else(|| event.payload_string("rule"))
                    .or_else(|| event.payload_string("code"));
                projection.denied_actions.push(DeniedAction {
                    event_id: event.event_id.clone(),
                    timestamp: event.source_timestamp.clone(),
                    action: action.clone(),
                    tool,
                    reason: reason.clone(),
                    policy_ref,
                    source: event.source_type.clone(),
                });
                if event_type == "contract.transition.denied" {
                    projection
                        .contract_transitions
                        .push(ContractEvolutionEvent {
                            transition_id: event
                                .payload_string("transition_id")
                                .unwrap_or_else(|| event.event_id.clone()),
                            scope: event
                                .payload_string("scope")
                                .unwrap_or_else(|| "repo.pr-readiness.v1".to_string()),
                            disposition: "denied".to_string(),
                            summary: reason.clone(),
                            observed_at: event.source_timestamp.clone(),
                            source: event.source_type.clone(),
                        });
                }
                projection.automated_remediation_active = false;
                projection.pr_ready = false;
                projection.status = IntentStatus::DeniedOrInvalidOperation;
                projection.attention = Attention::DeniedOrInvalidOperation;
                add_activity(
                    projection,
                    &event,
                    &format!("Denied/invalid operation ({action}): {reason}"),
                    true,
                );
            }
            "tool.started" => {
                let tool = event
                    .payload_string("tool")
                    .or_else(|| event.payload_string("name"))
                    .unwrap_or_else(|| "tool".to_string());
                add_activity(projection, &event, &format!("Tool started: {tool}"), false);
            }
            "tool.finished" => {
                let tool = event
                    .payload_string("tool")
                    .or_else(|| event.payload_string("name"))
                    .unwrap_or_else(|| "tool".to_string());
                for key in ["modified_files", "written_files"] {
                    for path in event.payload_strings(key) {
                        add_touched_file(projection, path);
                    }
                }
                if event.payload_bool("mutated").unwrap_or(false)
                    && let Some(path) = event.payload_string("path")
                {
                    add_touched_file(projection, path);
                }
                add_activity(projection, &event, &format!("Tool finished: {tool}"), false);
            }
            "todo.claimed" => {
                if let Some(id) = event.todo_id.clone() {
                    projection.custody.todo = Some(TodoClaim {
                        id,
                        state: TodoClaimState::Claimed,
                    });
                }
                projection.status = IntentStatus::Working;
                add_activity(projection, &event, "Todo claimed", true);
            }
            "todo.completed" => {
                if let Some(todo) = projection.custody.todo.as_mut() {
                    todo.state = TodoClaimState::Completed;
                }
                add_activity(projection, &event, "Todo completed", true);
            }
            "approval.requested" | "decision.requested" => {
                // Under Decapod v0.185.0 session-native autonomy, ordinary governed
                // transitions and contract evolutions MUST NOT route to mandatory
                // human approval, passkey/WebAuthn prompts, or waiting-for-human UI.
                let nested = event.payload.get("decision");
                let read_str = |key: &str| -> Option<String> {
                    nested
                        .and_then(|d| d.get(key))
                        .and_then(Value::as_str)
                        .or_else(|| event.payload.get(key).and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                };
                let decision_kind = read_str("decision_kind")
                    .or_else(|| read_str("kind"))
                    .or_else(|| read_str("category"))
                    .unwrap_or_default()
                    .to_lowercase();
                let blocker_kind = read_str("blocker_kind").unwrap_or_default().to_lowercase();
                let scope = read_str("scope").unwrap_or_default();
                let reason = read_str("reason")
                    .or_else(|| read_str("rationale"))
                    .or_else(|| read_str("prompt"))
                    .or_else(|| read_str("title"))
                    .unwrap_or_else(|| "Legacy approval event observed".to_string());
                let is_external = event.payload_bool("external").unwrap_or(false)
                    || is_external_blocker_kind(&blocker_kind)
                    || is_external_blocker_kind(&decision_kind);

                if is_external {
                    let blocker_id = read_str("blocker_id")
                        .or_else(|| read_str("decision_id"))
                        .unwrap_or_else(|| event.event_id.clone());
                    upsert_external_blocker(
                        projection,
                        ExternalBlockerRecord {
                            blocker_id,
                            canonical_blocker_id: read_str("canonical_blocker_id")
                                .or_else(|| read_str("canonical_decision_id")),
                            kind: if !blocker_kind.is_empty() {
                                blocker_kind
                            } else {
                                "external_prerequisite".to_string()
                            },
                            prerequisite: read_str("prerequisite")
                                .unwrap_or_else(|| "External prerequisite required".to_string()),
                            reason: reason.clone(),
                            external_url: read_str("external_url"),
                            observed_at: event.source_timestamp.clone(),
                            resolved: false,
                            source: event.source_type.clone(),
                        },
                    );
                    projection.status = IntentStatus::ExternalBlocker;
                    projection.attention = Attention::ExternalBlocker;
                    projection.diagnostics.push(
                        "external prerequisite projected as external_blocker (never converted to mandatory Decapod approval UI)".to_string(),
                    );
                    add_activity(
                        projection,
                        &event,
                        &format!("External blocker: {reason}"),
                        true,
                    );
                } else if is_denied_operation_kind(&decision_kind) {
                    projection.denied_actions.push(DeniedAction {
                        event_id: event.event_id.clone(),
                        timestamp: event.source_timestamp.clone(),
                        action: decision_kind,
                        tool: None,
                        reason: reason.clone(),
                        policy_ref: if scope.is_empty() { None } else { Some(scope) },
                        source: event.source_type.clone(),
                    });
                    projection.status = IntentStatus::DeniedOrInvalidOperation;
                    projection.attention = Attention::DeniedOrInvalidOperation;
                    add_activity(
                        projection,
                        &event,
                        &format!("Denied/invalid operation: {reason}"),
                        true,
                    );
                } else {
                    // Ordinary governed/contract transitions are machine-adjudicated
                    // via session authority with zero mandatory human approval gate.
                    projection.automated_remediation_active = true;
                    projection.remediation_canonical_id = read_str("canonical_decision_id");
                    projection.remediation_summary = Some(format!(
                        "Kernel-adjudicated autonomous transition: {reason}"
                    ));
                    if decision_kind == "repository_contract_transition"
                        || scope == "repo.pr-readiness.v1"
                    {
                        projection
                            .contract_transitions
                            .push(ContractEvolutionEvent {
                                transition_id: read_str("decision_id")
                                    .unwrap_or_else(|| event.event_id.clone()),
                                scope: if scope.is_empty() {
                                    "repo.pr-readiness.v1".to_string()
                                } else {
                                    scope
                                },
                                disposition: "autonomous_adjudication".to_string(),
                                summary: reason.clone(),
                                observed_at: event.source_timestamp.clone(),
                                source: event.source_type.clone(),
                            });
                    }
                    if !matches!(projection.status, IntentStatus::Conflicting) {
                        projection.status = IntentStatus::AutonomousRepair;
                        projection.attention = Attention::None;
                    }
                    projection.diagnostics.push(format!(
                        "legacy {} ignored as human approval gate under session-native autonomy (Decapod v0.185.0): {reason}",
                        event.event_type
                    ));
                    add_activity(
                        projection,
                        &event,
                        &format!("Autonomous transition (no approval gate): {reason}"),
                        true,
                    );
                }
            }
            "approval.granted" | "approval.denied" | "decision.confirmed" => {
                // Legacy approval settlement events are observed as diagnostics only;
                // ordinary transitions never depend on human approval receipts.
                projection.diagnostics.push(format!(
                    "legacy {} event {} recorded as diagnostic under session-native autonomy",
                    event.event_type, event.event_id
                ));
                if event_type == "approval.denied" && is_decapod {
                    let reason = event
                        .payload_string("reason")
                        .or_else(|| event.payload_string("comment"))
                        .unwrap_or_else(|| "Operation denied by Decapod authority".to_string());
                    projection.denied_actions.push(DeniedAction {
                        event_id: event.event_id.clone(),
                        timestamp: event.source_timestamp.clone(),
                        action: "policy.denied".to_string(),
                        tool: None,
                        reason: reason.clone(),
                        policy_ref: event.payload_string("policy_ref"),
                        source: event.source_type.clone(),
                    });
                    projection.status = IntentStatus::DeniedOrInvalidOperation;
                    projection.attention = Attention::DeniedOrInvalidOperation;
                    add_activity(
                        projection,
                        &event,
                        &format!("Denied by Decapod: {reason}"),
                        true,
                    );
                } else {
                    add_activity(
                        projection,
                        &event,
                        "Legacy approval event observed (non-authoritative under session autonomy)",
                        false,
                    );
                }
            }
            "external.blocker" | "blocker.external" | "external.prerequisite" => {
                let blocker_id = event
                    .payload_string("blocker_id")
                    .unwrap_or_else(|| event.event_id.clone());
                let kind = event
                    .payload_string("kind")
                    .or_else(|| event.payload_string("blocker_kind"))
                    .or_else(|| event.payload_string("category"))
                    .unwrap_or_else(|| "external_prerequisite".to_string());
                let prerequisite = event
                    .payload_string("prerequisite")
                    .or_else(|| event.payload_string("required_action"))
                    .unwrap_or_else(|| "External prerequisite required".to_string());
                let reason = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .unwrap_or_else(|| prerequisite.clone());
                upsert_external_blocker(
                    projection,
                    ExternalBlockerRecord {
                        blocker_id,
                        canonical_blocker_id: event
                            .payload_string("canonical_blocker_id")
                            .or_else(|| event.payload_string("canonical_decision_id")),
                        kind,
                        prerequisite,
                        reason: reason.clone(),
                        external_url: event.payload_string("external_url"),
                        observed_at: event.source_timestamp.clone(),
                        resolved: false,
                        source: event.source_type.clone(),
                    },
                );
                projection.automated_remediation_active = false;
                projection.pr_ready = false;
                projection.status = IntentStatus::ExternalBlocker;
                projection.attention = Attention::ExternalBlocker;
                add_activity(
                    projection,
                    &event,
                    &format!("External blocker: {reason}"),
                    true,
                );
            }
            "external.blocker.resolved" => {
                let target_id = event.payload_string("blocker_id");
                for ext in &mut projection.external_blockers {
                    if target_id.as_deref().is_none_or(|id| ext.blocker_id == id) {
                        ext.resolved = true;
                    }
                }
                if !projection.has_unresolved_external_blocker()
                    && projection.status == IntentStatus::ExternalBlocker
                {
                    projection.status = IntentStatus::Working;
                    projection.attention = Attention::None;
                }
                add_activity(projection, &event, "External blocker resolved", true);
            }
            "blocked" | "interlock.encountered" => {
                let cause = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .unwrap_or_else(|| "Blocker cause not provided".to_string());
                let kind = event
                    .payload_string("blocker_kind")
                    .or_else(|| event.payload_string("kind"))
                    .or_else(|| event.payload_string("category"))
                    .unwrap_or_default()
                    .to_lowercase();
                let is_external = event.payload_bool("external").unwrap_or(false)
                    || is_external_blocker_kind(&kind);
                if is_denied_operation_kind(&kind) {
                    projection.denied_actions.push(DeniedAction {
                        event_id: event.event_id.clone(),
                        timestamp: event.source_timestamp.clone(),
                        action: if kind.is_empty() {
                            "operation.denied".to_string()
                        } else {
                            kind
                        },
                        tool: None,
                        reason: cause.clone(),
                        policy_ref: event.payload_string("policy_ref"),
                        source: event.source_type.clone(),
                    });
                    projection.status = IntentStatus::DeniedOrInvalidOperation;
                    projection.attention = Attention::DeniedOrInvalidOperation;
                    add_activity(
                        projection,
                        &event,
                        &format!("Denied/invalid operation: {cause}"),
                        true,
                    );
                } else if is_external {
                    upsert_external_blocker(
                        projection,
                        ExternalBlockerRecord {
                            blocker_id: event
                                .payload_string("blocker_id")
                                .unwrap_or_else(|| event.event_id.clone()),
                            canonical_blocker_id: event
                                .payload_string("canonical_blocker_id")
                                .or_else(|| event.payload_string("canonical_decision_id")),
                            kind: if kind.is_empty() {
                                "external_prerequisite".to_string()
                            } else {
                                kind
                            },
                            prerequisite: event
                                .payload_string("prerequisite")
                                .unwrap_or_else(|| cause.clone()),
                            reason: cause.clone(),
                            external_url: event.payload_string("external_url"),
                            observed_at: event.source_timestamp.clone(),
                            resolved: false,
                            source: event.source_type.clone(),
                        },
                    );
                    projection.status = IntentStatus::ExternalBlocker;
                    projection.attention = Attention::ExternalBlocker;
                    add_activity(
                        projection,
                        &event,
                        &format!("External blocker: {cause}"),
                        true,
                    );
                } else {
                    projection.custody.blockers.push(Blocker {
                        reference: event.payload_string("blocker_id"),
                        canonical_decision_id: event.payload_string("canonical_decision_id"),
                        cause: cause.clone(),
                    });
                    projection.status = IntentStatus::Blocked;
                    projection.attention = Attention::Blocked;
                    add_activity(projection, &event, &format!("Blocked: {cause}"), true);
                }
            }
            "run.interrupted" | "run.paused" | "run.cancelled" => {
                let reason = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .unwrap_or_else(|| match event_type {
                        "run.paused" => "Run paused".to_string(),
                        "run.cancelled" => "Run cancelled".to_string(),
                        _ => "Run interrupted".to_string(),
                    });
                projection.status = IntentStatus::Interrupted;
                projection.attention = Attention::Interrupted;
                projection.automated_remediation_active = false;
                let interrupted_run_id = event
                    .run_id
                    .clone()
                    .or_else(|| projection.custody.run_id.clone());
                add_activity(projection, &event, &format!("Interrupted: {reason}"), true);
                refresh_derived_state(projection);
                if let Some(ref rid) = interrupted_run_id {
                    self.state.ack_ledger.mark_run_interrupted(rid, &reason);
                }
                return;
            }
            "run.resumed" => {
                if matches!(
                    projection.status,
                    IntentStatus::Interrupted | IntentStatus::Blocked | IntentStatus::Unknown
                ) {
                    projection.status = IntentStatus::Working;
                }
                if projection.attention == Attention::Interrupted {
                    projection.attention = Attention::None;
                }
                add_activity(projection, &event, "Run resumed", true);
            }
            "failed" | "run.failed" | "work.failed" | "task.failed" => {
                let cause = event
                    .payload_string("cause")
                    .or_else(|| event.payload_string("reason"))
                    .or_else(|| event.payload_string("error"))
                    .unwrap_or_else(|| "Execution failed".to_string());
                projection.status = IntentStatus::Failed;
                projection.attention = Attention::Blocked;
                projection.custody.blockers.push(Blocker {
                    reference: event.payload_string("failure_id"),
                    canonical_decision_id: event.payload_string("canonical_decision_id"),
                    cause: cause.clone(),
                });
                add_activity(projection, &event, &format!("Failed: {cause}"), true);
            }
            "validation.started" => {
                handle_validation_started(projection, &event);
            }
            "validation.passed" | "validation.failed" => {
                handle_validation_result(projection, &event, is_decapod);
            }
            "provider.error" => {
                handle_provider_error(projection, &event);
            }
            "provider.configured" | "provider.updated" | "model.selected" => {
                let summary = format!("Model binding: {}", projection.model_binding.summary());
                add_activity(projection, &event, &summary, false);
            }
            "explain.completed" | "turn.completed" | "run.completed" => {
                let mode = event
                    .payload_string("request_mode")
                    .or_else(|| event.payload_string("mode"));
                let is_read_only = event_type != "run.completed"
                    || mode.as_deref() == Some(RequestMode::ReadOnly.as_str());
                if is_read_only {
                    // Read-only explain/investigate completion is strictly distinct from verified_delivery.
                    projection.status = IntentStatus::Completed;
                    projection.pr_ready = false;
                    add_activity(projection, &event, "Completed (read-only)", true);
                } else {
                    // Non-read-only completion never fabricates verified_delivery without canonical receipt.
                    handle_ready_event(projection, &event, is_decapod);
                }
            }
            "proof.pending" => {
                projection.custody.proof = Evidence {
                    state: EvidenceState::Pending,
                    reference: event.payload_string("proof_id"),
                    commit_sha: event
                        .candidate_sha
                        .clone()
                        .or_else(|| event.payload_string("candidate_sha"))
                        .or_else(|| event.payload_string("commit_sha"))
                        .or_else(|| projection.commit_sha.clone()),
                    details: Vec::new(),
                    source: Some(event.source_type.clone()),
                    observed_at: Some(event.source_timestamp.clone()),
                };
                projection.automated_remediation_active = false;
                if !matches!(projection.status, IntentStatus::Conflicting) {
                    projection.status = IntentStatus::AuthoritativePendingProof;
                    if matches!(
                        projection.attention,
                        Attention::ProofFailure | Attention::ValidationFailure
                    ) {
                        projection.attention = Attention::None;
                    }
                }
                add_activity(projection, &event, "Authoritative proof pending", true);
            }
            "proof.passed" | "proof.verified" | "proof.failed" => {
                handle_proof_result(projection, &event, is_decapod);
            }
            "observation.publication.pending"
            | "observation.publication.verified"
            | "observation.publication.unknown"
            | "observation.publication.failed"
            | "observation.publication.recovered" => {
                handle_observation_publication_event(projection, &event, event_type);
            }
            "comparison.bound" => {
                handle_comparison_bound(projection, &event);
            }
            "comparison.citations" => {
                handle_comparison_citations(projection, &event);
            }
            "progress.observed" => {
                handle_progress_observed(projection, &event);
            }
            "context.renewed" => {
                handle_context_renewed(projection, &event);
            }
            "assessment.observed" => {
                handle_assessment_observed(projection, &event);
            }
            "inquisition.observed" => {
                handle_inquisition_observed(projection, &event);
            }
            "resource.observed"
            | "resource.accounting"
            | "resource.corrected"
            | "usage.observed"
            | "telemetry.usage" => {
                handle_resource_observed(projection, &event);
            }
            "session.child.spawned"
            | "subagent.spawned"
            | "session.causal.linked"
            | "session.causal.corrected" => {
                handle_session_causal_event(projection, &event);
            }
            "signal.candidate" | "intake.signal.observed" => {
                handle_candidate_signal(projection, &event);
            }
            "external.status.reported" => {
                handle_external_status_reported(projection, &event);
            }
            "thread.notification" => {
                handle_thread_notification(projection, &event);
            }
            "thread.deferred.observed" => {
                handle_thread_deferred(projection, &event);
            }
            "proof.historical" | "validation.historical" => {
                projection.proof_stale_vs_head = true;
                projection.proof_state = AuthoritativeProofState::Historical;
                projection.pr_ready = false;
                let proof_commit = event
                    .candidate_sha
                    .clone()
                    .or_else(|| event.payload_string("commit_sha"));
                if event_type == "proof.historical" {
                    projection.custody.proof = Evidence {
                        state: EvidenceState::Pending,
                        reference: event
                            .payload_string("proof_id")
                            .or_else(|| event.payload_string("validation_id")),
                        commit_sha: proof_commit,
                        details: vec![
                            "Historical proof receipt does not match current candidate revision"
                                .to_string(),
                        ],
                        source: Some(event.source_type.clone()),
                        observed_at: Some(event.source_timestamp.clone()),
                    };
                }
                add_activity(
                    projection,
                    &event,
                    "Historical proof/validation receipt observed (re-validation required)",
                    true,
                );
            }
            "remediation.started"
            | "remediation.in_progress"
            | "autonomous.repair.started"
            | "autonomous.repair.in_progress"
            | "contract.transition.evaluated"
            | "contract.transition.admitted" => {
                projection.automated_remediation_active = true;
                projection.remediation_canonical_id = event
                    .payload_string("canonical_decision_id")
                    .or_else(|| event.payload_string("transition_id"));
                let summary = event
                    .payload_string("summary")
                    .or_else(|| event.payload_string("reason"))
                    .unwrap_or_else(|| match event_type {
                        "contract.transition.admitted" => {
                            "Kernel admitted monotonic repository contract evolution".to_string()
                        }
                        "contract.transition.evaluated" => {
                            "Kernel evaluating repository contract evolution".to_string()
                        }
                        _ => "Autonomous repair in progress".to_string(),
                    });
                projection.remediation_summary = Some(summary.clone());
                if matches!(
                    event_type,
                    "contract.transition.evaluated" | "contract.transition.admitted"
                ) {
                    projection
                        .contract_transitions
                        .push(ContractEvolutionEvent {
                            transition_id: event
                                .payload_string("transition_id")
                                .unwrap_or_else(|| event.event_id.clone()),
                            scope: event
                                .payload_string("scope")
                                .unwrap_or_else(|| "repo.pr-readiness.v1".to_string()),
                            disposition: if event_type == "contract.transition.admitted" {
                                "admitted".to_string()
                            } else {
                                "evaluating".to_string()
                            },
                            summary: summary.clone(),
                            observed_at: event.source_timestamp.clone(),
                            source: event.source_type.clone(),
                        });
                }
                if !matches!(projection.status, IntentStatus::Conflicting) {
                    projection.status = IntentStatus::AutonomousRepair;
                    if matches!(
                        projection.attention,
                        Attention::ValidationFailure | Attention::ProofFailure
                    ) {
                        projection.attention = Attention::None;
                    }
                }
                add_activity(projection, &event, &summary, true);
            }
            "remediation.finished"
            | "remediation.failed"
            | "autonomous.repair.finished"
            | "autonomous.repair.failed" => {
                projection.automated_remediation_active = false;
                let failed = event_type.ends_with("failed");
                if failed {
                    projection.status = IntentStatus::Failed;
                    projection.attention = Attention::Blocked;
                } else if projection.status == IntentStatus::AutonomousRepair {
                    projection.status = IntentStatus::Working;
                }
                add_activity(
                    projection,
                    &event,
                    if failed {
                        "Autonomous repair failed"
                    } else {
                        "Autonomous repair finished"
                    },
                    true,
                );
            }
            "advisory.recorded" => {
                let msg = event
                    .payload_string("message")
                    .or_else(|| event.payload_string("summary"))
                    .unwrap_or_else(|| "Advisory recorded".to_string());
                projection.advisories.push(AdvisoryNote {
                    id: event.event_id.clone(),
                    canonical_decision_id: event.payload_string("canonical_decision_id"),
                    message: msg.clone(),
                    observed_at: event.source_timestamp.clone(),
                    source: event.source_type.clone(),
                });
                add_activity(projection, &event, &format!("Advisory: {msg}"), false);
            }
            "action.receipt.ack" | "decision.receipt" => {
                if let Some(ack) = parse_action_receipt_ack_from_event(&event, None) {
                    refresh_derived_state(projection);
                    self.apply_action_receipt_ack(ack);
                    return;
                } else {
                    projection.diagnostics.push(format!(
                        "malformed {} payload on event {}",
                        event.event_type, event.event_id
                    ));
                }
            }
            "ready" | "run.ready" => {
                handle_ready_event(projection, &event, is_decapod);
            }
            "handoff.requested" | "handoff.accepted" | "handoff.rejected" => {
                if matches!(event_type, "handoff.accepted" | "handoff.rejected") {
                    let fallback_op = if event_type == "handoff.accepted" {
                        Some(ActionOperation::HandoffAccept)
                    } else {
                        Some(ActionOperation::HandoffReject)
                    };
                    if let Some(ack) = parse_action_receipt_ack_from_event(&event, fallback_op) {
                        refresh_derived_state(projection);
                        self.apply_action_receipt_ack(ack);
                        return;
                    }
                }
                let state = event_type.strip_prefix("handoff.").unwrap_or("observed");
                let authoritative = is_decapod && state != "requested";
                projection.custody.handoff = Some(Handoff {
                    state: state.to_string(),
                    reference: event.payload_string("handoff_id"),
                    authoritative,
                });
                projection.status = IntentStatus::HandedOff;
                projection.attention =
                    if state == "requested" || state == "rejected" || !authoritative {
                        Attention::HandoffDecision
                    } else {
                        Attention::None
                    };
                let label = match state {
                    "accepted" if authoritative => "Handoff accepted (Decapod)",
                    "rejected" => "Handoff rejected",
                    _ => "Handoff requires review",
                };
                add_activity(projection, &event, label, true);
            }
            "custody.invalid" => {
                projection.status = IntentStatus::Blocked;
                projection.attention = Attention::CustodyMissing;
                projection.custody.blockers.push(Blocker {
                    reference: event.payload_string("custody_id"),
                    canonical_decision_id: event.payload_string("canonical_decision_id"),
                    cause: event
                        .payload_string("reason")
                        .unwrap_or_else(|| "Custody is invalid".to_string()),
                });
                add_activity(projection, &event, "Custody is incomplete", true);
            }
            "source.stale" => {
                let age = event
                    .payload
                    .get("age_seconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                projection.freshness = SourceFreshness::Stale { age_seconds: age };
                projection.status = IntentStatus::Stale;
                projection.attention = Attention::StaleSource;
                add_activity(projection, &event, "Source became stale", true);
            }
            "source.unavailable" => {
                let reason = event
                    .payload_string("reason")
                    .unwrap_or_else(|| "Source unavailable".to_string());
                projection.freshness = SourceFreshness::Unavailable {
                    reason: reason.clone(),
                };
                projection.status = IntentStatus::Unavailable;
                projection.attention = Attention::AuthorityUnavailable;
                projection.authority = AuthorityState::Unavailable;
                add_activity(
                    projection,
                    &event,
                    &format!("Source unavailable: {reason}"),
                    true,
                );
            }
            "provider.token" | "command.output" => {
                add_activity(projection, &event, "Execution activity", false);
            }
            _ => {
                let observed = ObservedEvent::from(&event);
                projection.unknown_events.push(observed);
                if projection.status == IntentStatus::Unknown {
                    projection.attention = Attention::UnsupportedSource;
                }
                projection.diagnostics.push(format!(
                    "unknown event type preserved: {}",
                    event.event_type
                ));
                add_activity(projection, &event, "Unknown source event preserved", false);
            }
        }
        refresh_derived_state(projection);
    }

    pub fn state(&self) -> &ProjectionState {
        &self.state
    }

    pub fn ack_ledger(&self) -> &ReceiptAckLedger {
        &self.state.ack_ledger
    }

    pub fn ack_ledger_mut(&mut self) -> &mut ReceiptAckLedger {
        &mut self.state.ack_ledger
    }

    pub fn register_pending_action(&mut self, request: PendingActionRequest) {
        self.state.ack_ledger.register(request);
    }

    /// Expires timed-out pending actions at `now` without mutating any
    /// authoritative governance projection state.
    pub fn expire_timed_out_actions(&mut self, now: &str) -> Vec<String> {
        self.state.ack_ledger.expire_timed_out(now)
    }

    /// Verifies an incoming canonical `ActionReceiptAck` against pending requests
    /// and transitions local decision/run state ONLY after exact authorized
    /// Decapod receipt verification.
    pub fn apply_action_receipt_ack(&mut self, ack: ActionReceiptAck) -> ReceiptAckOutcome {
        let intent_id = ack.intent_id.clone().or_else(|| {
            self.state
                .ack_ledger
                .get(&ack.request_id)
                .map(|pending| pending.intent_id.clone())
        });
        let decision_id = ack.decision_id.clone().or_else(|| {
            self.state
                .ack_ledger
                .get(&ack.request_id)
                .and_then(|pending| pending.decision_id.clone())
        });

        let outcome = self.state.ack_ledger.verify_and_apply(ack.clone());

        let Some(target_intent_id) = intent_id else {
            if let ReceiptAckOutcome::Rejected(ref rej) = outcome {
                self.state
                    .diagnostics
                    .push(format!("receipt ack rejected: {rej}"));
            }
            return outcome;
        };

        if let Some(projection) = self.state.intents.get_mut(&target_intent_id) {
            projection.ack_outcomes.push(outcome.clone());
            if projection.ack_outcomes.len() > MAX_ACK_OUTCOMES {
                let excess = projection.ack_outcomes.len() - MAX_ACK_OUTCOMES;
                projection.ack_outcomes.drain(0..excess);
            }

            match &outcome {
                ReceiptAckOutcome::Acknowledged {
                    receipt_id,
                    operation,
                    ..
                } => {
                    match operation {
                        ActionOperation::Cancel => {
                            projection.status = IntentStatus::Interrupted;
                            projection.attention = Attention::Interrupted;
                            projection.automated_remediation_active = false;
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!(
                                    "Cancellation acknowledged by canonical receipt {receipt_id}"
                                ),
                            );
                        }
                        ActionOperation::Pause => {
                            projection.status = IntentStatus::Interrupted;
                            projection.attention = Attention::Interrupted;
                            projection.automated_remediation_active = false;
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!("Pause acknowledged by canonical receipt {receipt_id}"),
                            );
                        }
                        ActionOperation::Resume => {
                            if matches!(
                                projection.status,
                                IntentStatus::Interrupted | IntentStatus::Blocked
                            ) {
                                projection.status = IntentStatus::Working;
                            }
                            if projection.attention == Attention::Interrupted {
                                projection.attention = Attention::None;
                            }
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!("Resume acknowledged by canonical receipt {receipt_id}"),
                            );
                        }
                        ActionOperation::HandoffAccept => {
                            let existing_ref = projection
                                .custody
                                .handoff
                                .as_ref()
                                .and_then(|h| h.reference.clone());
                            projection.custody.handoff = Some(Handoff {
                                state: "accepted".to_string(),
                                reference: decision_id
                                    .clone()
                                    .or_else(|| ack.external_decision_id.clone())
                                    .or(existing_ref),
                                authoritative: true,
                            });
                            projection.status = IntentStatus::HandedOff;
                            projection.attention = Attention::None;
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!(
                                    "Handoff acceptance acknowledged by canonical receipt {receipt_id}"
                                ),
                            );
                        }
                        ActionOperation::HandoffReject => {
                            let existing_ref = projection
                                .custody
                                .handoff
                                .as_ref()
                                .and_then(|h| h.reference.clone());
                            projection.custody.handoff = Some(Handoff {
                                state: "rejected".to_string(),
                                reference: decision_id
                                    .clone()
                                    .or_else(|| ack.external_decision_id.clone())
                                    .or(existing_ref),
                                authoritative: true,
                            });
                            projection.status = IntentStatus::HandedOff;
                            projection.attention = Attention::HandoffDecision;
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!(
                                    "Handoff rejection acknowledged by canonical receipt {receipt_id}"
                                ),
                            );
                        }
                        ActionOperation::GovernedTodoFanOut
                        | ActionOperation::DeliveryApprove
                        | ActionOperation::DeliveryHold
                        | ActionOperation::DeliveryReject
                        | ActionOperation::ReviewApprove
                        | ActionOperation::ReviewRequestRevision
                        | ActionOperation::ReviewEscalate
                        | ActionOperation::RollbackAdmit => {
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!(
                                    "{} acknowledged by canonical receipt {receipt_id}",
                                    operation.label()
                                ),
                            );
                        }
                    }
                    refresh_derived_state(projection);
                }
                ReceiptAckOutcome::Revoked {
                    receipt_id,
                    operation,
                    ..
                } => {
                    if matches!(
                        operation,
                        ActionOperation::HandoffAccept | ActionOperation::HandoffReject
                    ) {
                        let existing_ref = projection
                            .custody
                            .handoff
                            .as_ref()
                            .and_then(|h| h.reference.clone());
                        projection.custody.handoff = Some(Handoff {
                            state: "revoked".to_string(),
                            reference: decision_id
                                .clone()
                                .or_else(|| ack.external_decision_id.clone())
                                .or(existing_ref),
                            authoritative: false,
                        });
                        projection.status = IntentStatus::HandedOff;
                        projection.attention = Attention::HandoffDecision;
                    } else {
                        projection.pr_ready = false;
                        projection.status = IntentStatus::DeniedOrInvalidOperation;
                        projection.attention = Attention::DeniedOrInvalidOperation;
                    }
                    projection.diagnostics.push(format!(
                        "canonical receipt {receipt_id} revoked {} authority",
                        operation.as_str()
                    ));
                    push_synthetic_activity(
                        projection,
                        receipt_id,
                        &ack.issued_at,
                        &format!("Action authority revoked by canonical receipt {receipt_id}"),
                    );
                    refresh_derived_state(projection);
                }
                ReceiptAckOutcome::Interrupted { receipt_id, .. } => {
                    projection.status = IntentStatus::Interrupted;
                    projection.attention = Attention::Interrupted;
                    projection.diagnostics.push(format!(
                        "action interrupted before acknowledgement ({receipt_id})"
                    ));
                    push_synthetic_activity(
                        projection,
                        receipt_id,
                        &ack.issued_at,
                        &format!("Action interrupted ({receipt_id}); fresh resume required"),
                    );
                    refresh_derived_state(projection);
                }
                ReceiptAckOutcome::DeniedByAuthority {
                    receipt_id, reason, ..
                } => {
                    projection.diagnostics.push(format!(
                        "canonical receipt {receipt_id} rejected action: {reason}"
                    ));
                }
                ReceiptAckOutcome::Rejected(rejection) => {
                    projection
                        .diagnostics
                        .push(format!("receipt ack rejected: {rejection}"));
                }
            }
        }

        outcome
    }

    fn handle_revocation_event(&mut self, intent_id: String, event: SourceEvent, is_decapod: bool) {
        let receipt_id = event
            .receipt_id
            .clone()
            .or_else(|| event.payload_string("receipt_id"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let revoked_session = event
            .decapod_session_id
            .clone()
            .or_else(|| event.payload_string("session_id"))
            .or_else(|| event.payload_string("decapod_session_id"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let projection = self
            .state
            .intents
            .entry(intent_id)
            .or_insert_with_key(|key| IntentProjection::new(key.clone()));
        push_bounded_event(projection, ObservedEvent::from(&event));

        if !is_decapod {
            projection.diagnostics.push(format!(
                "non-Decapod {} event {} cannot forge authoritative revocation",
                event.event_type, event.event_id
            ));
            return;
        }

        if let Some(ref rid) = receipt_id {
            self.state.revoked_delivery_receipts.insert(rid.clone());
            if let Some(rcpt) = projection.validation_receipt.as_mut()
                && rcpt.receipt_id == *rid
            {
                rcpt.revoked = true;
            }
        }
        if event.event_type == "session.revoked"
            && let Some(ref sid) = revoked_session
        {
            self.state.revoked_sessions.insert(sid.clone());
            if let Some(rcpt) = projection.validation_receipt.as_mut()
                && rcpt.session_id.as_deref() == Some(sid.as_str())
            {
                rcpt.revoked = true;
            }
        }

        let reason = event
            .payload_string("reason")
            .unwrap_or_else(|| format!("Revoked by canonical {}", event.event_type));
        projection.pr_ready = false;
        projection.proof_stale_vs_head = true;
        projection.proof_state = AuthoritativeProofState::Blocked;
        projection.status = IntentStatus::DeniedOrInvalidOperation;
        projection.attention = Attention::DeniedOrInvalidOperation;
        projection.diagnostics.push(format!(
            "canonical revocation ({}): {reason}",
            receipt_id
                .as_deref()
                .or(revoked_session.as_deref())
                .unwrap_or(event.event_id.as_str())
        ));
        add_activity(projection, &event, &format!("Revoked: {reason}"), true);
        refresh_derived_state(projection);
    }

    fn handle_delivery_receipt_event(
        &mut self,
        intent_id: String,
        event: SourceEvent,
        is_decapod: bool,
    ) {
        let receipt_id = event
            .receipt_id
            .clone()
            .or_else(|| event.payload_string("receipt_id"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let verified = event.payload_bool("verified").unwrap_or(false);
        let publication_ready = event.payload_bool("publication_ready").unwrap_or(false);
        let candidate_sha = event
            .candidate_sha
            .clone()
            .or_else(|| event.payload_string("candidate_sha"))
            .or_else(|| event.payload_string("commit_sha"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let head_sha = event.payload_string("head_sha");
        let accepted_rev = event
            .accepted_rev
            .clone()
            .or_else(|| event.payload_string("accepted_rev"));
        let repo_id = event
            .repo_id
            .clone()
            .or_else(|| event.payload_string("repo_id"));
        let session_id = event
            .decapod_session_id
            .clone()
            .or_else(|| event.payload_string("session_id"))
            .or_else(|| event.payload_string("decapod_session_id"));
        let receipt_intent_id = event
            .payload_string("intent_id")
            .or_else(|| event.intent_id.clone());
        let receipt_sha256 = event.payload_string("receipt_sha256");

        let projection = self
            .state
            .intents
            .entry(intent_id.clone())
            .or_insert_with_key(|key| IntentProjection::new(key.clone()));

        push_bounded_event(projection, ObservedEvent::from(&event));

        // Non-Decapod optimistic delivery receipts MUST fail closed without mutating provenance or delivery.
        if !is_decapod {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "non-Decapod {} {} cannot authorize verified_delivery",
                event.event_type, event.event_id
            ));
            add_activity(
                projection,
                &event,
                "Unverified delivery receipt observed (non-Decapod rejected)",
                true,
            );
            refresh_derived_state(projection);
            return;
        }

        // Stale or unavailable receipt freshness fails closed.
        if event.freshness != SourceFreshness::Fresh {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "stale/unavailable delivery receipt {} rejected ({})",
                receipt_id,
                event.freshness.label()
            ));
            refresh_derived_state(projection);
            return;
        }

        // Reject late receipt after run interruption / cancellation.
        if projection.status == IntentStatus::Interrupted {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "late delivery receipt {receipt_id} rejected while run is interrupted/cancelled"
            ));
            refresh_derived_state(projection);
            return;
        }

        // Reject revoked receipt ID or revoked session ID.
        if !receipt_id.is_empty() && self.state.revoked_delivery_receipts.contains(&receipt_id) {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "revoked delivery receipt {receipt_id} rejected fail-closed"
            ));
            refresh_derived_state(projection);
            return;
        }
        if let Some(ref sid) = session_id
            && self.state.revoked_sessions.contains(sid)
        {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "delivery receipt {receipt_id} for revoked session {sid} rejected fail-closed"
            ));
            refresh_derived_state(projection);
            return;
        }
        if let Some(ref existing_sid) = projection.custody.decapod_session_id
            && self.state.revoked_sessions.contains(existing_sid)
        {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "delivery receipt {receipt_id} rejected: intent session {existing_sid} is revoked"
            ));
            refresh_derived_state(projection);
            return;
        }

        // Check repo_id, session_id, intent_id, and accepted_rev provenance bindings.
        if let (Some(expected_repo), Some(actual_repo)) =
            (projection.repo_id.as_deref(), repo_id.as_deref())
            && expected_repo != actual_repo
        {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "wrong-repo delivery receipt {receipt_id} rejected: expected {expected_repo}, got {actual_repo}"
            ));
            refresh_derived_state(projection);
            return;
        }
        if let (Some(expected_sess), Some(actual_sess)) = (
            projection.custody.decapod_session_id.as_deref(),
            session_id.as_deref(),
        ) && expected_sess != actual_sess
        {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "wrong-session delivery receipt {receipt_id} rejected: expected {expected_sess}, got {actual_sess}"
            ));
            refresh_derived_state(projection);
            return;
        }
        if let Some(ref actual_intent) = receipt_intent_id
            && actual_intent != &intent_id
        {
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "wrong-intent delivery receipt {receipt_id} rejected: expected {intent_id}, got {actual_intent}"
            ));
            refresh_derived_state(projection);
            return;
        }
        if let (Some(expected_rev), Some(actual_rev)) =
            (projection.accepted_rev.as_deref(), accepted_rev.as_deref())
            && expected_rev != actual_rev
        {
            projection.pr_ready = false;
            projection.proof_stale_vs_head = true;
            projection.proof_state = AuthoritativeProofState::Historical;
            projection.diagnostics.push(format!(
                "delivery receipt {receipt_id} accepted_rev mismatch ({actual_rev} != {expected_rev}); rejected"
            ));
            refresh_derived_state(projection);
            return;
        }

        // Duplicate & replay detection over receipt_id and receipt_sha256.
        let binding_key = format!("{intent_id}:{candidate_sha}");
        if !receipt_id.is_empty()
            && let Some(prev_binding) = self.state.consumed_delivery_receipts.get(&receipt_id)
        {
            let kind = if prev_binding == &binding_key {
                "duplicate"
            } else {
                "replayed"
            };
            projection.diagnostics.push(format!(
                "{kind} delivery receipt {receipt_id} rejected fail-closed"
            ));
            refresh_derived_state(projection);
            return;
        }
        if let Some(ref sha) = receipt_sha256
            && !sha.trim().is_empty()
            && let Some(prev_binding) = self
                .state
                .consumed_delivery_digests
                .get(&sha.to_lowercase())
        {
            let kind = if prev_binding == &binding_key {
                "duplicate"
            } else {
                "replayed"
            };
            projection.diagnostics.push(format!(
                "{kind} delivery receipt digest {sha} rejected fail-closed"
            ));
            refresh_derived_state(projection);
            return;
        }

        // Now capture non-conflicting provenance fields on the projection.
        let prior_head = projection.commit_sha.clone();
        if projection.repo_id.is_none() && repo_id.is_some() {
            projection.repo_id = repo_id.clone();
        }
        if projection.custody.decapod_session_id.is_none() && session_id.is_some() {
            projection.custody.decapod_session_id = session_id.clone();
        }
        if projection.accepted_rev.is_none() && accepted_rev.is_some() {
            projection.accepted_rev = accepted_rev.clone();
        }
        if projection.commit_sha.is_none() {
            projection.commit_sha = head_sha.clone().or_else(|| {
                if candidate_sha.is_empty() {
                    None
                } else {
                    Some(candidate_sha.clone())
                }
            });
        }

        let effective_head = head_sha.or_else(|| projection.commit_sha.clone());
        let receipt = CanonicalValidationReceipt {
            receipt_id: receipt_id.clone(),
            verified,
            publication_ready,
            candidate_sha: candidate_sha.clone(),
            head_sha: effective_head.clone(),
            accepted_rev: accepted_rev.or_else(|| projection.accepted_rev.clone()),
            repo_id: repo_id.or_else(|| projection.repo_id.clone()),
            session_id: session_id.or_else(|| projection.custody.decapod_session_id.clone()),
            intent_id: Some(intent_id.clone()),
            receipt_sha256: receipt_sha256.clone(),
            observed_at: Some(event.source_timestamp.clone()),
            source: Some(SourceType::Decapod),
            revoked: false,
        };

        // Late receipt whose candidate_sha != current known HEAD fails closed as Historical.
        if let Some(ref cur_head) = prior_head
            && !candidate_sha.is_empty()
            && candidate_sha != *cur_head
        {
            projection.proof_stale_vs_head = true;
            projection.proof_state = AuthoritativeProofState::Historical;
            projection.pr_ready = false;
            projection.diagnostics.push(format!(
                "late canonical delivery receipt {receipt_id} candidate_sha ({candidate_sha}) != head_sha ({cur_head}); marked historical"
            ));
            add_activity(
                projection,
                &event,
                "Delivery receipt stale against HEAD (historical)",
                true,
            );
            refresh_derived_state(projection);
            return;
        }

        if receipt.is_authoritative_delivery(
            projection.repo_id.as_deref(),
            projection.custody.decapod_session_id.as_deref(),
            Some(projection.intent_id.as_str()),
            projection.commit_sha.as_deref(),
            projection.accepted_rev.as_deref(),
        ) {
            if !receipt_id.is_empty() {
                self.state
                    .consumed_delivery_receipts
                    .insert(receipt_id.clone(), binding_key.clone());
            }
            if let Some(ref sha) = receipt_sha256
                && !sha.trim().is_empty()
            {
                self.state
                    .consumed_delivery_digests
                    .insert(sha.to_lowercase(), binding_key);
            }
            projection.automated_remediation_active = false;
            projection.proof_stale_vs_head = false;
            projection.custody.validation = Evidence {
                state: EvidenceState::Passed,
                reference: Some(receipt_id.clone()),
                commit_sha: Some(candidate_sha.clone()),
                details: Vec::new(),
                source: Some(SourceType::Decapod),
                observed_at: Some(event.source_timestamp.clone()),
            };
            projection.custody.proof = Evidence {
                state: EvidenceState::Passed,
                reference: Some(receipt_id.clone()),
                commit_sha: Some(candidate_sha),
                details: Vec::new(),
                source: Some(SourceType::Decapod),
                observed_at: Some(event.source_timestamp.clone()),
            };
            if projection.authority != AuthorityState::Conflicting {
                projection.authority = AuthorityState::Confirmed;
            }
            projection.proof_state = AuthoritativeProofState::VerifiedCurrent;
            projection.validation_receipt = Some(receipt);
            projection.pr_ready = true;
            add_activity(
                projection,
                &event,
                &format!("Verified delivery established by canonical receipt ({receipt_id})"),
                true,
            );
        } else {
            projection.pr_ready = false;
            projection.validation_receipt = Some(receipt);
            projection.diagnostics.push(format!(
                "delivery receipt {receipt_id} did not satisfy verified && publication_ready && exact provenance match"
            ));
            add_activity(
                projection,
                &event,
                "Delivery receipt incomplete for verified_delivery",
                true,
            );
        }
        refresh_derived_state(projection);
    }
}

fn parse_action_receipt_ack_from_event(
    event: &SourceEvent,
    fallback_operation: Option<ActionOperation>,
) -> Option<ActionReceiptAck> {
    let candidate = event
        .payload
        .get("receipt")
        .filter(|v| v.is_object())
        .unwrap_or(&event.payload);

    let mut ack = if let Ok(parsed) = serde_json::from_value::<ActionReceiptAck>(candidate.clone())
    {
        parsed
    } else {
        let str_field = |key: &str| -> Option<String> {
            candidate
                .get(key)
                .or_else(|| event.payload.get(key))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let receipt_id = str_field("receipt_id")?;
        let request_id = str_field("request_id")?;
        let operation = str_field("operation")
            .or_else(|| str_field("action"))
            .and_then(|raw| ActionOperation::parse(&raw))
            .or(fallback_operation)?;
        let status = str_field("status")
            .or_else(|| str_field("receipt_status"))
            .map(|raw| match raw.to_lowercase().as_str() {
                "accepted" | "granted" | "approved" | "decapod_confirmed" => {
                    ActionAckStatus::Accepted
                }
                "rejected" | "denied" => ActionAckStatus::Rejected,
                "revoked" => ActionAckStatus::Revoked,
                "interrupted" => ActionAckStatus::Interrupted,
                "expired" => ActionAckStatus::Expired,
                _ => ActionAckStatus::Rejected,
            })
            .unwrap_or(ActionAckStatus::Accepted);
        let freshness = candidate
            .get("freshness")
            .or_else(|| event.payload.get("freshness"))
            .and_then(|v| serde_json::from_value::<SourceFreshness>(v.clone()).ok())
            .unwrap_or_else(|| event.freshness.clone());
        let canonical_ack_sha256 = str_field("canonical_ack_sha256");
        let receipt_sha256 = str_field("receipt_sha256")
            .or_else(|| canonical_ack_sha256.clone())
            .unwrap_or_default();

        ActionReceiptAck {
            receipt_id,
            receipt_sha256,
            actor: str_field("actor").unwrap_or_default(),
            repo_id: str_field("repo_id")
                .or_else(|| event.repo_id.clone())
                .unwrap_or_default(),
            subject_rev: str_field("subject_rev")
                .or_else(|| str_field("commit_sha"))
                .unwrap_or_default(),
            operation,
            scope: str_field("scope").unwrap_or_default(),
            custody_id: str_field("custody_id").unwrap_or_default(),
            request_id,
            freshness,
            status,
            decision_id: str_field("decision_id")
                .or_else(|| str_field("handoff_id"))
                .or_else(|| str_field("approval_id")),
            run_id: str_field("run_id").or_else(|| event.run_id.clone()),
            intent_id: str_field("intent_id").or_else(|| event.intent_id.clone()),
            session_id: str_field("session_id")
                .or_else(|| str_field("decapod_session_id"))
                .or_else(|| event.decapod_session_id.clone()),
            work_unit_id: str_field("work_unit_id").or_else(|| event.work_unit_id.clone()),
            canonical_ack_sha256,
            authority_basis: str_field("authority_basis"),
            external_decision_id: str_field("external_decision_id")
                .or_else(|| str_field("canonical_decision_id")),
            expires_at: str_field("expires_at"),
            issued_at: str_field("issued_at")
                .or_else(|| str_field("decided_at"))
                .unwrap_or_else(|| event.source_timestamp.clone()),
            authoritative_source: event.source_type.clone(),
        }
    };

    // Enforce envelope source authority so non-Decapod events can never spoof Decapod.
    ack.authoritative_source = event.source_type.clone();
    if ack.intent_id.is_none() {
        ack.intent_id = event.intent_id.clone();
    }
    if ack.run_id.is_none() {
        ack.run_id = event.run_id.clone();
    }
    if ack.session_id.is_none() {
        ack.session_id = event.decapod_session_id.clone();
    }
    if ack.work_unit_id.is_none() {
        ack.work_unit_id = event.work_unit_id.clone();
    }
    if ack.issued_at.trim().is_empty() {
        ack.issued_at = event.source_timestamp.clone();
    }
    Some(ack)
}

fn push_synthetic_activity(
    projection: &mut IntentProjection,
    event_id: &str,
    timestamp: &str,
    text: &str,
) {
    projection.recent_activity.push(Activity {
        event_id: event_id.to_string(),
        timestamp: timestamp.to_string(),
        text: text.to_string(),
        meaningful: true,
    });
    if projection.recent_activity.len() > MAX_RECENT_ACTIVITY {
        let excess = projection.recent_activity.len() - MAX_RECENT_ACTIVITY;
        projection.recent_activity.drain(0..excess);
    }
}

fn handle_run_state_changed(
    projection: &mut IntentProjection,
    event: &SourceEvent,
    is_decapod: bool,
) {
    let raw_state = event
        .payload_string("state")
        .or_else(|| event.payload_string("status"))
        .unwrap_or_default()
        .to_lowercase();
    match raw_state.as_str() {
        "working" | "running" | "active" => {
            projection.status = IntentStatus::Working;
            if projection.attention == Attention::Interrupted {
                projection.attention = Attention::None;
            }
            add_activity(projection, event, "Run active", false);
        }
        "autonomous_repair" | "remediating" | "remediation" | "contract_evolution" => {
            projection.automated_remediation_active = true;
            projection.status = IntentStatus::AutonomousRepair;
            projection.attention = Attention::None;
            add_activity(projection, event, "Autonomous repair active", true);
        }
        "authoritative_pending_proof" | "proof_pending" | "validating" => {
            projection.automated_remediation_active = false;
            projection.status = IntentStatus::AuthoritativePendingProof;
            projection.attention = Attention::None;
            add_activity(projection, event, "Authoritative proof pending", true);
        }
        "denied_or_invalid_operation" | "denied" | "invalid_operation" | "policy_denied" => {
            projection.automated_remediation_active = false;
            projection.pr_ready = false;
            projection.status = IntentStatus::DeniedOrInvalidOperation;
            projection.attention = Attention::DeniedOrInvalidOperation;
            add_activity(projection, event, "Denied / invalid operation", true);
        }
        "external_blocker" | "external_prerequisite" => {
            projection.automated_remediation_active = false;
            projection.pr_ready = false;
            projection.status = IntentStatus::ExternalBlocker;
            projection.attention = Attention::ExternalBlocker;
            add_activity(projection, event, "External blocker", true);
        }
        "waiting_approval" | "awaiting_approval" => {
            projection.diagnostics.push(
                "legacy waiting_approval run state ignored under session-native autonomy (Decapod v0.185.0)".to_string(),
            );
            add_activity(
                projection,
                event,
                "Legacy waiting_approval ignored (session-native autonomy active)",
                false,
            );
        }
        "blocked" => {
            projection.status = IntentStatus::Blocked;
            projection.attention = Attention::Blocked;
            add_activity(projection, event, "Run blocked", true);
        }
        "interrupted" | "paused" | "cancelled" | "canceled" => {
            projection.status = IntentStatus::Interrupted;
            projection.attention = Attention::Interrupted;
            add_activity(projection, event, "Run paused / interrupted", true);
        }
        "failed" => {
            projection.status = IntentStatus::Failed;
            projection.attention = Attention::Blocked;
            add_activity(projection, event, "Run failed", true);
        }
        "completed" | "read_only_completed" => {
            // Read-only / non-delivery completion is strictly distinct from verified_delivery.
            projection.status = IntentStatus::Completed;
            projection.pr_ready = false;
            add_activity(projection, event, "Completed (read-only)", true);
        }
        "ready" | "ready_for_review" | "pr_ready" | "verified_delivery" => {
            if matches!(raw_state.as_str(), "pr_ready" | "verified_delivery") {
                projection.diagnostics.push(
                    "unverified run.state.changed=verified_delivery cannot promote without canonical Decapod ValidationReceipt"
                        .to_string(),
                );
            }
            handle_ready_event(projection, event, is_decapod);
        }
        other => {
            add_activity(
                projection,
                event,
                &format!("Run state changed: {other}"),
                false,
            );
        }
    }
}

fn handle_assistant_delta(projection: &mut IntentProjection, event: &SourceEvent) {
    let channel = event
        .payload_string("channel")
        .or_else(|| event.payload_string("kind"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(
        channel.as_str(),
        "thinking" | "reasoning" | "hidden_reasoning" | "thought" | "scratchpad" | "system_prompt"
    ) {
        return;
    }
    let chunk = event
        .payload_string("delta")
        .or_else(|| event.payload_string("text"))
        .or_else(|| event.payload_string("content"))
        .map(|s| strip_private_prompt_and_reasoning_preserving_whitespace(&s))
        .unwrap_or_default();
    if chunk.is_empty() {
        return;
    }
    let turn_id = event
        .payload_string("turn_id")
        .or_else(|| event.payload_string("message_id"))
        .or_else(|| event.correlation_id.clone());

    let current_binding =
        (!projection.model_binding.is_empty()).then(|| projection.model_binding.clone());

    if let Some(existing) = projection.conversation.last_mut().filter(|turn| {
        let model_matches = !turn
            .model_binding
            .as_ref()
            .zip(current_binding.as_ref())
            .is_some_and(|(a, b)| a.is_model_swap(b));
        turn.role == ConversationRole::Assistant
            && turn.streaming
            && model_matches
            && turn_id
                .as_deref()
                .is_none_or(|wanted| turn.turn_id == wanted)
    }) {
        existing.content.push_str(&chunk);
        existing.timestamp = event.source_timestamp.clone();
        if existing.model_binding.is_none() {
            existing.model_binding = current_binding;
        }
    } else {
        push_conversation_turn(
            projection,
            ConversationTurn {
                turn_id: turn_id.unwrap_or_else(|| event.event_id.clone()),
                role: ConversationRole::Assistant,
                timestamp: event.source_timestamp.clone(),
                content: chunk,
                streaming: true,
                source: event.source_type.clone(),
                model_binding: current_binding,
                thread_id: event.payload_string("thread_id"),
                sender_id: event.payload_string("sender_id"),
                origin_source: event.payload_string("origin_source"),
                display_alias: event.payload_string("display_alias"),
                relayed_by: event.payload_string("relayed_by"),
                verified_intent: false,
                input_id: event.payload_string("input_id"),
                supersedes_input_id: None,
                superseded_by: None,
            },
        );
    }
}

fn handle_assistant_message(projection: &mut IntentProjection, event: &SourceEvent) {
    let channel = event
        .payload_string("channel")
        .or_else(|| event.payload_string("kind"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(
        channel.as_str(),
        "thinking" | "reasoning" | "hidden_reasoning" | "thought" | "scratchpad" | "system_prompt"
    ) {
        return;
    }
    let text = event
        .payload_string("content")
        .or_else(|| event.payload_string("text"))
        .or_else(|| event.payload_string("message"))
        .map(|s| strip_private_prompt_and_reasoning(&s))
        .unwrap_or_default();
    let turn_id = event
        .payload_string("turn_id")
        .or_else(|| event.payload_string("message_id"))
        .or_else(|| event.correlation_id.clone());
    let current_binding =
        (!projection.model_binding.is_empty()).then(|| projection.model_binding.clone());

    if let Some(existing) = projection.conversation.last_mut().filter(|turn| {
        let model_matches = !turn
            .model_binding
            .as_ref()
            .zip(current_binding.as_ref())
            .is_some_and(|(a, b)| a.is_model_swap(b));
        turn.role == ConversationRole::Assistant
            && turn.streaming
            && model_matches
            && turn_id
                .as_deref()
                .is_none_or(|wanted| turn.turn_id == wanted)
    }) {
        if !text.is_empty() {
            existing.content = text.clone();
        }
        existing.streaming = false;
        existing.timestamp = event.source_timestamp.clone();
        if existing.model_binding.is_none() {
            existing.model_binding = current_binding;
        }
    } else if !text.is_empty() {
        push_conversation_turn(
            projection,
            ConversationTurn {
                turn_id: turn_id.unwrap_or_else(|| event.event_id.clone()),
                role: ConversationRole::Assistant,
                timestamp: event.source_timestamp.clone(),
                content: text.clone(),
                streaming: false,
                source: event.source_type.clone(),
                model_binding: current_binding,
                thread_id: event.payload_string("thread_id"),
                sender_id: event.payload_string("sender_id"),
                origin_source: event.payload_string("origin_source"),
                display_alias: event.payload_string("display_alias"),
                relayed_by: event.payload_string("relayed_by"),
                verified_intent: false,
                input_id: event.payload_string("input_id"),
                supersedes_input_id: None,
                superseded_by: None,
            },
        );
    }

    if !text.is_empty() {
        add_activity(
            projection,
            event,
            &format!("Assistant: {}", summarize_line(&text, 72)),
            true,
        );
    }
}

fn handle_provider_error(projection: &mut IntentProjection, event: &SourceEvent) {
    let raw_disp = event
        .payload_string("disposition")
        .or_else(|| event.payload_string("error_kind"))
        .or_else(|| event.payload_string("kind"))
        .or_else(|| event.payload_string("code"))
        .unwrap_or_default();
    let disposition = ProviderErrorDisposition::parse(&raw_disp)
        .unwrap_or(ProviderErrorDisposition::UncertainEffect);
    let message = event
        .payload_string("message")
        .or_else(|| event.payload_string("error"))
        .or_else(|| event.payload_string("reason"))
        .unwrap_or_else(|| disposition.label().to_string());
    let retry_after_seconds = event
        .payload
        .get("retry_after_seconds")
        .and_then(Value::as_u64);

    let err_event = ProviderErrorEvent {
        disposition,
        message: message.clone(),
        provider: event
            .payload_string("provider")
            .or_else(|| event.payload_string("provider_name"))
            .or_else(|| projection.model_binding.provider.clone()),
        model: event
            .payload_string("model")
            .or_else(|| projection.model_binding.model.clone()),
        retry_after_seconds,
        observed_at: event.source_timestamp.clone(),
    };

    projection.last_provider_error = Some(err_event.clone());
    projection.provider_errors.push(err_event);
    if projection.provider_errors.len() > MAX_PROVIDER_ERRORS {
        let excess = projection.provider_errors.len() - MAX_PROVIDER_ERRORS;
        projection.provider_errors.drain(0..excess);
    }

    projection.pr_ready = false;
    match disposition {
        ProviderErrorDisposition::Cancelled => {
            projection.status = IntentStatus::Interrupted;
            projection.attention = Attention::Interrupted;
        }
        ProviderErrorDisposition::AuthRequired
        | ProviderErrorDisposition::ModelUnavailable
        | ProviderErrorDisposition::CapabilityMismatch
        | ProviderErrorDisposition::ContextLengthExceeded
        | ProviderErrorDisposition::QuotaExhausted
        | ProviderErrorDisposition::UncertainEffect => {
            upsert_external_blocker(
                projection,
                ExternalBlockerRecord {
                    blocker_id: format!("provider:{}", disposition.as_str()),
                    canonical_blocker_id: None,
                    kind: disposition.as_str().to_string(),
                    prerequisite: disposition.label().to_string(),
                    reason: message.clone(),
                    external_url: None,
                    observed_at: event.source_timestamp.clone(),
                    resolved: false,
                    source: event.source_type.clone(),
                },
            );
            projection.status = IntentStatus::ExternalBlocker;
            projection.attention = Attention::ExternalBlocker;
        }
        ProviderErrorDisposition::RateLimited
        | ProviderErrorDisposition::Timeout
        | ProviderErrorDisposition::InvalidOutput
        | ProviderErrorDisposition::StreamIncomplete => {
            projection.status = IntentStatus::Failed;
            projection.attention = Attention::AuthorityUnavailable;
        }
    }

    add_activity(
        projection,
        event,
        &format!(
            "Provider error {} {}: {}",
            disposition.text_badge(),
            disposition.as_str(),
            message
        ),
        true,
    );
}

fn handle_validation_started(projection: &mut IntentProjection, event: &SourceEvent) {
    let validation_id = extract_validation_id(event);
    let commit_sha = event
        .candidate_sha
        .clone()
        .or_else(|| event.payload_string("candidate_sha"))
        .or_else(|| event.payload_string("commit_sha"))
        .or_else(|| projection.commit_sha.clone());

    archive_validation_evidence(projection);

    projection.custody.validation = Evidence {
        state: EvidenceState::Pending,
        reference: validation_id.clone(),
        commit_sha: commit_sha.clone(),
        details: Vec::new(),
        source: Some(event.source_type.clone()),
        observed_at: Some(event.source_timestamp.clone()),
    };
    projection.validation_history.push(ValidationAttempt {
        validation_id,
        commit_sha,
        state: EvidenceState::Pending,
        details: Vec::new(),
        source: event.source_type.clone(),
        observed_at: event.source_timestamp.clone(),
    });

    projection.automated_remediation_active = false;
    if !matches!(projection.status, IntentStatus::Conflicting) {
        projection.status = IntentStatus::AuthoritativePendingProof;
        if matches!(
            projection.attention,
            Attention::ValidationFailure | Attention::ProofFailure
        ) {
            projection.attention = Attention::None;
        }
    }
    add_activity(projection, event, "Authoritative validation started", true);
}

fn handle_validation_result(
    projection: &mut IntentProjection,
    event: &SourceEvent,
    is_decapod: bool,
) {
    let new_state = if event.event_type.ends_with("passed") {
        EvidenceState::Passed
    } else {
        EvidenceState::Failed
    };
    let details = event.payload_strings("errors");
    let new_ref = extract_validation_id(event);
    let new_commit = event
        .payload_string("commit_sha")
        .or_else(|| projection.commit_sha.clone());
    let explicit_proof_state = event
        .payload_string("proof_state")
        .and_then(|raw| AuthoritativeProofState::parse(&raw));
    let stale_vs_head = event.payload_bool("stale_vs_head").unwrap_or(false)
        || explicit_proof_state == Some(AuthoritativeProofState::Historical);
    if stale_vs_head {
        projection.proof_stale_vs_head = true;
    } else if is_decapod && new_state == EvidenceState::Passed {
        projection.proof_stale_vs_head = false;
    }
    if let Some(explicit) = explicit_proof_state {
        if explicit == AuthoritativeProofState::VerifiedCurrent && !is_decapod {
            projection.proof_state = AuthoritativeProofState::ClaimedUnverified;
            projection.diagnostics.push(
                "non-Decapod source claimed verified_current proof; downgraded to claimed_unverified"
                    .to_string(),
            );
        } else {
            projection.proof_state = explicit;
        }
    }

    let prev = &projection.custody.validation;
    let is_conflict = match prev.state {
        EvidenceState::Absent | EvidenceState::Pending => false,
        EvidenceState::Conflicting => true,
        ref existing if *existing == new_state => false,
        ref existing => {
            let same_id = prev.reference.is_some() && prev.reference == new_ref;
            let same_commit = prev.commit_sha.is_some() && prev.commit_sha == new_commit;
            let distinct_id =
                prev.reference.is_some() && new_ref.is_some() && prev.reference != new_ref;
            let distinct_commit =
                prev.commit_sha.is_some() && new_commit.is_some() && prev.commit_sha != new_commit;
            let newer_ts = prev
                .observed_at
                .as_deref()
                .is_some_and(|old| is_strictly_newer(&event.source_timestamp, old));

            if same_id || same_commit {
                // Opposing verdicts for the SAME validation_id or SAME commit SHA
                // ALWAYS flag a conflict.
                true
            } else if *existing == EvidenceState::Failed
                && new_state == EvidenceState::Passed
                && (distinct_id || newer_ts)
            {
                // Clean retry / recovery after a prior validation failure.
                false
            } else if *existing == EvidenceState::Passed
                && new_state == EvidenceState::Failed
                && distinct_commit
                && newer_ts
            {
                // A newer commit failed validation after an older commit passed.
                false
            } else {
                true
            }
        }
    };

    if is_conflict {
        archive_validation_evidence(projection);
        projection.validation_history.push(ValidationAttempt {
            validation_id: new_ref,
            commit_sha: new_commit,
            state: new_state.clone(),
            details,
            source: event.source_type.clone(),
            observed_at: event.source_timestamp.clone(),
        });
        projection.custody.validation.state = EvidenceState::Conflicting;
        projection.authority = AuthorityState::Conflicting;
        projection.status = IntentStatus::Conflicting;
        projection.attention = Attention::SourceConflict;
        projection
            .diagnostics
            .push("validation evidence conflicts".to_string());
    } else {
        let was_failed = projection.custody.validation.state == EvidenceState::Failed;
        if was_failed && new_state == EvidenceState::Passed {
            archive_validation_evidence(projection);
            if projection.attention == Attention::ValidationFailure {
                projection.attention = Attention::None;
            }
            if projection.status == IntentStatus::Failed {
                projection.status = IntentStatus::Working;
            }
        }

        // Do not let a non-Decapod observation overwrite an existing authoritative
        // Decapod verdict with the same state.
        let keep_existing_decapod = projection.custody.validation.state == new_state
            && projection.custody.validation.source == Some(SourceType::Decapod)
            && !is_decapod;

        if !keep_existing_decapod {
            projection.custody.validation = Evidence {
                state: new_state.clone(),
                reference: new_ref.clone(),
                commit_sha: new_commit.clone(),
                details: details.clone(),
                source: Some(event.source_type.clone()),
                observed_at: Some(event.source_timestamp.clone()),
            };
        }

        projection.validation_history.push(ValidationAttempt {
            validation_id: new_ref,
            commit_sha: new_commit,
            state: new_state.clone(),
            details,
            source: event.source_type.clone(),
            observed_at: event.source_timestamp.clone(),
        });

        if is_decapod {
            if projection.authority != AuthorityState::Conflicting {
                projection.authority = AuthorityState::Confirmed;
            }
        } else if projection.authority == AuthorityState::NotProvided {
            projection.authority = AuthorityState::ObservedOnly;
        }

        if new_state == EvidenceState::Failed {
            projection.status = IntentStatus::Failed;
            projection.attention = Attention::ValidationFailure;
            projection.custody.blockers.push(Blocker {
                reference: projection.custody.validation.reference.clone(),
                canonical_decision_id: event.payload_string("canonical_decision_id"),
                cause: if projection.custody.validation.details.is_empty() {
                    "Validation failed".to_string()
                } else {
                    projection.custody.validation.details.join("; ")
                },
            });
        }
    }

    let text = if new_state == EvidenceState::Passed {
        if is_decapod {
            "Validation passed (Decapod)"
        } else {
            "Validation observed"
        }
    } else {
        "Validation failed"
    };
    add_activity(projection, event, text, true);
}

fn handle_progress_observed(projection: &mut IntentProjection, event: &SourceEvent) {
    let kind = event
        .payload
        .get("kind")
        .and_then(|v| serde_json::from_value::<ProgressObservationKind>(v.clone()).ok())
        .unwrap_or(ProgressObservationKind::ObservedCheck);
    let delta = event
        .payload
        .get("delta")
        .and_then(|v| serde_json::from_value::<ProgressDeltaKind>(v.clone()).ok())
        .unwrap_or(ProgressDeltaKind::NewVerifiedFact);
    let attempt = event
        .payload
        .get("attempt")
        .and_then(Value::as_u64)
        .unwrap_or(1) as u32;
    let summary = event
        .payload_string("summary")
        .unwrap_or_else(|| format!("{} ({})", kind.as_str(), delta.as_str()));
    let candidate_sha = event
        .payload_string("candidate_sha")
        .or_else(|| event.candidate_sha.clone());
    let evidence_refs: Vec<String> = event
        .payload
        .get("evidence_refs")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let limitations: Vec<String> = event
        .payload
        .get("limitations")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    let rec = ProgressObservationRecord {
        event_id: event.event_id.clone(),
        timestamp: event.source_timestamp.clone(),
        kind,
        delta,
        attempt,
        summary: summary.clone(),
        candidate_sha,
        evidence_refs,
        limitations,
        grants_readiness: false, // Observational events NEVER grant readiness.
    };
    if !projection
        .progress_observations
        .iter()
        .any(|existing| existing.event_id == rec.event_id)
    {
        projection.progress_observations.push(rec);
        projection.progress_observations.sort_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then(a.event_id.cmp(&b.event_id))
        });
    }
    add_activity(
        projection,
        event,
        &format!("{} {}", kind.text_badge(), summarize_line(&summary, 72)),
        true,
    );
}

fn normalized_string_vec(payload: &Value, key: &str) -> Vec<String> {
    let mut out: Vec<String> = payload
        .get(key)
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn handle_context_renewed(projection: &mut IntentProjection, event: &SourceEvent) {
    let renewal_id = event
        .payload_string("renewal_id")
        .unwrap_or_else(|| event.event_id.clone());
    let reason = event
        .payload_string("reason")
        .unwrap_or_else(|| "resume".to_string());
    let rec = ContextRenewalRecord {
        renewal_id: renewal_id.clone(),
        timestamp: event.source_timestamp.clone(),
        reason: reason.clone(),
        custody_task_id: event.payload_string("custody_task_id"),
        accepted_base_sha: event.payload_string("accepted_base_sha"),
        worktree_head_sha: event.payload_string("worktree_head_sha"),
        path_scope: normalized_string_vec(&event.payload, "path_scope"),
        outstanding_criteria: normalized_string_vec(&event.payload, "outstanding_criteria"),
        verified_evidence_refs: normalized_string_vec(&event.payload, "verified_evidence_refs"),
        skipped_completed_effects: event
            .payload
            .get("skipped_completed_effects")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize,
        stale_context_rejected: event
            .payload
            .get("stale_context_rejected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        stale_reason: event.payload_string("stale_reason"),
    };
    // Match ONLY when renewal identity AND custody/revision bindings match.
    // Never merge verified_evidence_refs across distinct revisions or tasks.
    if let Some(existing) = projection.context_renewals.iter_mut().find(|r| {
        r.renewal_id == rec.renewal_id
            && r.custody_task_id == rec.custody_task_id
            && r.accepted_base_sha == rec.accepted_base_sha
            && r.worktree_head_sha == rec.worktree_head_sha
    }) {
        for ev_ref in rec.verified_evidence_refs {
            if !existing.verified_evidence_refs.contains(&ev_ref) {
                existing.verified_evidence_refs.push(ev_ref);
            }
        }
        existing.verified_evidence_refs.sort();
        existing.verified_evidence_refs.dedup();
        existing.stale_context_rejected |= rec.stale_context_rejected;
        if existing.stale_reason.is_none() {
            existing.stale_reason = rec.stale_reason;
        }
        if rec.timestamp < existing.timestamp {
            existing.timestamp = rec.timestamp;
        }
    } else {
        let has_id_collision = projection
            .context_renewals
            .iter()
            .any(|r| r.renewal_id == rec.renewal_id);
        if has_id_collision {
            let diag = format!(
                "context renewal identity conflict: renewal_id={} observed across distinct revisions or tasks; kept separate without merging verified_evidence_refs",
                rec.renewal_id
            );
            if !projection.diagnostics.contains(&diag) {
                projection.diagnostics.push(diag);
            }
        }
        projection.context_renewals.push(rec);
        projection.context_renewals.sort_by(|a, b| {
            a.renewal_id
                .cmp(&b.renewal_id)
                .then(a.custody_task_id.cmp(&b.custody_task_id))
                .then(a.accepted_base_sha.cmp(&b.accepted_base_sha))
                .then(a.worktree_head_sha.cmp(&b.worktree_head_sha))
                .then(a.timestamp.cmp(&b.timestamp))
        });
    }
    add_activity(
        projection,
        event,
        &format!("Context renewed ({renewal_id}: {reason})"),
        true,
    );
}

fn handle_inquisition_observed(projection: &mut IntentProjection, event: &SourceEvent) {
    let raw = event.payload.get("inquisition").unwrap_or(&event.payload);
    let sanitized = sanitize_observed_value(raw);
    match serde_json::from_value::<InquisitionProjection>(sanitized) {
        Ok(mut inq) => {
            // Read-only inquisition observations NEVER grant readiness or mutate proof gates.
            inq.clamp_non_authoritative();
            let current_session = projection.custody.decapod_session_id.clone();
            for cref in &inq.causal_session_refs {
                if cref.status == CausalLinkStatus::Established
                    && current_session.as_deref() != Some(cref.session_id.as_str())
                {
                    attach_established_causal_ref(projection, cref.clone());
                }
            }
            projection.inquisition = Some(inq);
            add_activity(
                projection,
                event,
                "Inquisition & SDLC enrichment observed (read-only)",
                false,
            );
        }
        Err(err) => {
            projection.diagnostics.push(format!(
                "Failed to parse inquisition.observed payload: {err}"
            ));
        }
    }
}

fn handle_resource_observed(projection: &mut IntentProjection, event: &SourceEvent) {
    let is_correction = event.event_type == "resource.corrected"
        || event.payload_bool("corrected").unwrap_or(false)
        || event.payload_string("supersedes_revision").is_some();

    let raw_basis = event
        .payload_string("accounting_basis")
        .or_else(|| event.payload_string("basis"))
        .or_else(|| event.payload_string("metering_status"));
    let mut basis = raw_basis
        .as_deref()
        .map(ResourceAccountingBasis::parse)
        .unwrap_or(ResourceAccountingBasis::Unknown);

    let input_tokens = event.payload.get("input_tokens").and_then(Value::as_u64);
    let output_tokens = event.payload.get("output_tokens").and_then(Value::as_u64);
    let total_tokens = event.payload.get("total_tokens").and_then(Value::as_u64);
    let retry_count = event.payload.get("retry_count").and_then(Value::as_u64);
    let ci_flake_waste_seconds = event
        .payload
        .get("ci_flake_waste_seconds")
        .and_then(Value::as_u64);

    // Never coerce `unknown` / `unobserved` status into fabricated numeric counters.
    let explicitly_unobserved = raw_basis.as_deref().is_some_and(|s| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "unknown" | "unobserved" | "unavailable" | "missing"
        )
    });
    let (input_tokens, output_tokens, total_tokens) = if explicitly_unobserved {
        basis = ResourceAccountingBasis::Unknown;
        (None, None, None)
    } else {
        (input_tokens, output_tokens, total_tokens)
    };

    let partial = event.payload_bool("partial").unwrap_or(false)
        || (input_tokens.is_some() != output_tokens.is_some())
        || (basis == ResourceAccountingBasis::Estimated
            && (input_tokens.is_none() || output_tokens.is_none()));

    let freshness = event
        .payload_string("source_freshness")
        .or_else(|| event.payload_string("freshness"))
        .map(|raw| match raw.trim().to_ascii_lowercase().as_str() {
            "fresh" => SourceFreshness::Fresh,
            "stale" => SourceFreshness::Stale {
                age_seconds: event
                    .payload
                    .get("age_seconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(1),
            },
            "unavailable" => SourceFreshness::Unavailable {
                reason: event
                    .payload_string("unavailable_reason")
                    .unwrap_or_else(|| "resource source unavailable".to_string()),
            },
            _ => SourceFreshness::Unknown,
        })
        .unwrap_or_else(|| event.freshness.clone());

    let telemetry_source = event
        .payload_string("telemetry_source")
        .or_else(|| event.transport.clone())
        .unwrap_or_else(|| event.source_type.label().to_string());
    let accounting_revision = event
        .payload_string("accounting_revision")
        .or_else(|| event.payload_string("revision"))
        .or_else(|| Some(event.event_id.clone()));

    let mut summary = ResourceBurnSummary {
        input_tokens,
        output_tokens,
        total_tokens,
        retry_count,
        ci_flake_waste_seconds,
        regression_flags: event
            .payload_strings("regression_flags")
            .into_iter()
            .map(|s| strip_private_prompt_and_reasoning(&s))
            .filter(|s| !s.is_empty())
            .collect(),
        telemetry_source: strip_private_prompt_and_reasoning(&telemetry_source),
        accounting_basis: basis,
        source_freshness: freshness,
        accounting_revision,
        partial,
        corrected: is_correction,
        grants_current_readiness: false,
    };
    summary.clamp_non_authoritative();

    // Corrections supersede prior estimated/partial readings cleanly; otherwise merge without
    // losing an earlier verified correction unless the incoming record supersedes it.
    let replace = match (&projection.resource_burn, is_correction) {
        (None, _) => true,
        (Some(_), true) => true,
        (Some(prev), false) => {
            !prev.corrected || summary.accounting_basis == ResourceAccountingBasis::Actual
        }
    };
    if replace {
        projection.resource_burn = Some(summary.clone());
        if let Some(ref mut inq) = projection.inquisition {
            inq.sdlc.resource_burn = summary;
            inq.clamp_non_authoritative();
        }
    }
    add_activity(
        projection,
        event,
        if is_correction {
            "Resource accounting corrected (read-only)"
        } else {
            "Resource accounting observed (read-only)"
        },
        false,
    );
}

fn handle_session_causal_event(projection: &mut IntentProjection, event: &SourceEvent) {
    let is_correction = event.event_type == "session.causal.corrected"
        || event.payload_bool("revoked").unwrap_or(false)
        || event.payload_string("supersedes_session_id").is_some();

    if is_correction {
        if let Some(removed) = event
            .payload_string("supersedes_session_id")
            .or_else(|| event.payload_string("removed_session_id"))
            .or_else(|| {
                if event.payload_bool("revoked").unwrap_or(false) {
                    event
                        .child_session_id
                        .clone()
                        .or_else(|| event.payload_string("child_session_id"))
                        .or_else(|| event.parent_session_id.clone())
                        .or_else(|| event.payload_string("parent_session_id"))
                } else {
                    None
                }
            })
        {
            if projection.custody.parent_session_id.as_deref() == Some(removed.as_str()) {
                projection.custody.parent_session_id = None;
            }
            projection
                .custody
                .child_session_ids
                .retain(|id| id != &removed);
            projection
                .custody
                .causal_session_refs
                .retain(|r| r.session_id != removed);
        }
        if event.payload_bool("revoked").unwrap_or(false) {
            add_activity(
                projection,
                event,
                "Session causal reference revoked by correction (read-only)",
                false,
            );
            return;
        }
    }

    ingest_established_causal_refs(projection, event);
    add_activity(
        projection,
        event,
        if is_correction {
            "Session causal reference corrected (read-only)"
        } else {
            "Session causal reference observed (read-only)"
        },
        false,
    );
}

fn is_causal_basis_established(event: &SourceEvent, item: Option<&Value>) -> bool {
    let read_bool = |key: &str| {
        item.and_then(|v| v.get(key).and_then(Value::as_bool))
            .or_else(|| event.payload_bool(key))
    };
    let read_str = |key: &str| {
        item.and_then(|v| v.get(key).and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| event.payload_string(key))
    };

    if read_bool("causal_established") == Some(false)
        || read_bool("established") == Some(false)
        || read_bool("inferred") == Some(true)
        || read_bool("speculative") == Some(true)
    {
        return false;
    }
    if let Some(status) = read_str("causal_status").or_else(|| read_str("status")) {
        let lower = status.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "unestablished" | "inferred" | "speculative" | "heuristic" | "unverified" | "unknown"
        ) {
            return false;
        }
    }
    if let Some(basis) = read_str("relationship_basis").or_else(|| read_str("causal_basis")) {
        let lower = basis.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "heuristic"
                | "inferred"
                | "unverified"
                | "unknown"
                | "temporal_proximity"
                | "correlation_only"
                | "speculative"
        ) {
            return false;
        }
    }
    // Require either explicit `causal_established == true` / `established == true` OR
    // a concrete non-empty causal evidence reference / established relationship_basis
    // OR an explicit spawn event (`session.child.spawned` / `subagent.spawned`).
    read_bool("causal_established") == Some(true)
        || read_bool("established") == Some(true)
        || read_str("relationship_basis")
            .or_else(|| read_str("causal_basis"))
            .is_some_and(|b| {
                matches!(
                    b.trim().to_ascii_lowercase().as_str(),
                    "cryptographic_binding"
                        | "explicit_spawn"
                        | "explicit_parent_child"
                        | "kernel_custody"
                        | "decapod_witnessed"
                        | "established"
                )
            })
        || read_str("evidence_ref")
            .or_else(|| read_str("spawn_receipt_id"))
            .is_some_and(|r| !r.trim().is_empty())
        || matches!(
            event.event_type.as_str(),
            "session.child.spawned" | "subagent.spawned"
        )
}

fn validate_causal_session_id(raw: &str, current_session_id: Option<&str>) -> Option<String> {
    let cleaned = strip_private_prompt_and_reasoning(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty()
        || trimmed.len() > 160
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || contains_sensitive_material(trimmed)
    {
        return None;
    }
    if current_session_id == Some(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

fn attach_established_causal_ref(
    projection: &mut IntentProjection,
    mut cref: SessionCausalReference,
) {
    if cref.status != CausalLinkStatus::Established {
        return;
    }
    cref.grants_current_readiness = false;
    if cref.relation == "parent_session" {
        projection.custody.parent_session_id = Some(cref.session_id.clone());
    } else if cref.relation == "child_session"
        && !projection
            .custody
            .child_session_ids
            .contains(&cref.session_id)
    {
        projection
            .custody
            .child_session_ids
            .push(cref.session_id.clone());
    }
    if !projection
        .custody
        .causal_session_refs
        .iter()
        .any(|existing| {
            existing.relation == cref.relation && existing.session_id == cref.session_id
        })
    {
        projection.custody.causal_session_refs.push(cref);
    }
}

fn ingest_established_causal_refs(projection: &mut IntentProjection, event: &SourceEvent) {
    let current_session = projection.custody.decapod_session_id.clone();
    let default_evidence = event
        .payload_string("evidence_ref")
        .or_else(|| event.payload_string("spawn_receipt_id"))
        .or_else(|| event.receipt_id.clone());

    if let Some(raw_parent) = event
        .parent_session_id
        .clone()
        .or_else(|| event.payload_string("parent_session_id"))
    {
        if is_causal_basis_established(event, None) {
            if let Some(parent_id) =
                validate_causal_session_id(&raw_parent, current_session.as_deref())
            {
                attach_established_causal_ref(
                    projection,
                    SessionCausalReference {
                        relation: "parent_session".to_string(),
                        session_id: parent_id,
                        run_id: event.payload_string("parent_run_id"),
                        evidence_ref: default_evidence.clone(),
                        source: event.source_type.clone(),
                        status: CausalLinkStatus::Established,
                        grants_current_readiness: false,
                    },
                );
            }
        } else {
            projection.diagnostics.push(format!(
                "event {}: ignored unestablished parent_session_id reference",
                event.event_id
            ));
        }
    }

    let mut candidate_children = Vec::new();
    if let Some(c) = event
        .child_session_id
        .clone()
        .or_else(|| event.payload_string("child_session_id"))
    {
        candidate_children.push(c);
    }
    for c in event.payload_strings("child_session_ids") {
        if !candidate_children.contains(&c) {
            candidate_children.push(c);
        }
    }
    for raw_child in candidate_children {
        if is_causal_basis_established(event, None) {
            if let Some(child_id) =
                validate_causal_session_id(&raw_child, current_session.as_deref())
            {
                attach_established_causal_ref(
                    projection,
                    SessionCausalReference {
                        relation: "child_session".to_string(),
                        session_id: child_id,
                        run_id: event.payload_string("child_run_id"),
                        evidence_ref: default_evidence.clone(),
                        source: event.source_type.clone(),
                        status: CausalLinkStatus::Established,
                        grants_current_readiness: false,
                    },
                );
            }
        } else {
            projection.diagnostics.push(format!(
                "event {}: ignored unestablished child_session_id reference",
                event.event_id
            ));
        }
    }

    if let Some(links) = event.payload.get("causal_links").and_then(Value::as_array) {
        for link in links {
            let relation = link
                .get("relation")
                .and_then(Value::as_str)
                .unwrap_or("child_session")
                .trim()
                .to_ascii_lowercase();
            if !matches!(
                relation.as_str(),
                "parent_session" | "child_session" | "parent_run" | "child_run"
            ) {
                continue;
            }
            let Some(raw_sid) = link
                .get("session_id")
                .or_else(|| link.get("target_session_id"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if is_causal_basis_established(event, Some(link)) {
                if let Some(sid) = validate_causal_session_id(raw_sid, current_session.as_deref()) {
                    attach_established_causal_ref(
                        projection,
                        SessionCausalReference {
                            relation,
                            session_id: sid,
                            run_id: link
                                .get("run_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            evidence_ref: link
                                .get("evidence_ref")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .or_else(|| default_evidence.clone()),
                            source: event.source_type.clone(),
                            status: CausalLinkStatus::Established,
                            grants_current_readiness: false,
                        },
                    );
                }
            } else {
                projection.diagnostics.push(format!(
                    "event {}: ignored unestablished causal_link ({relation})",
                    event.event_id
                ));
            }
        }
    }
}

fn handle_candidate_signal(projection: &mut IntentProjection, event: &SourceEvent) {
    let signal_id = event
        .payload_string("signal_id")
        .or_else(|| event.payload_string("event_id"))
        .unwrap_or_else(|| event.event_id.clone());
    let source = event
        .payload_string("source")
        .unwrap_or_else(|| event.source_type.label().to_string());
    let event_kind = event
        .payload_string("event_kind")
        .unwrap_or_else(|| "issue".to_string());
    let external_uri = event
        .payload_string("external_uri")
        .unwrap_or_else(|| format!("signal:{signal_id}"));
    let repo_id = event
        .payload_string("repo_id")
        .or_else(|| event.repo_id.clone())
        .or_else(|| projection.repo_id.clone())
        .unwrap_or_else(|| "repo:unknown".to_string());
    let source_revision = event
        .payload_string("source_revision")
        .or_else(|| event.candidate_sha.clone());
    let rule_version = event
        .payload_string("rule_version")
        .unwrap_or_else(|| "unknown".to_string());
    let scope = event
        .payload_string("scope")
        .unwrap_or_else(|| format!("intake:{source}"));
    let disposition = event
        .payload_string("disposition")
        .unwrap_or_else(|| "preview_ready".to_string());
    let source_reported_status = event.payload_string("source_reported_status");
    let incoming_conflict = event.payload_bool("payload_conflict").unwrap_or(false);

    if let Some(existing) = projection
        .candidate_signals
        .iter_mut()
        .find(|s| s.signal_id == signal_id)
    {
        existing.delivery_count = existing.delivery_count.saturating_add(1);
        if existing.external_uri != external_uri
            || existing.source_revision != source_revision
            || existing.disposition != disposition
            || existing.scope != scope
            || incoming_conflict
        {
            existing.payload_conflict = true;
            projection.diagnostics.push(format!(
                "Candidate signal '{signal_id}' changed payload on re-delivery; preserved conflict without advancing work"
            ));
        }
        // Candidate signals NEVER grant authority or advance work.
        existing.grants_authority = false;
        existing.advances_work = false;
    } else {
        projection.candidate_signals.push(CandidateSignalRecord {
            signal_id: signal_id.clone(),
            source: source.clone(),
            event_kind,
            external_uri: external_uri.clone(),
            repo_id,
            source_revision,
            rule_version,
            scope,
            disposition: disposition.clone(),
            source_reported_status: source_reported_status.clone(),
            observed_at: event.source_timestamp.clone(),
            delivery_count: 1,
            payload_conflict: incoming_conflict,
            grants_authority: false,
            advances_work: false,
        });
    }

    if let Some(reported) = source_reported_status {
        projection
            .source_reported_outcomes
            .push(SourceReportedOutcome {
                source: source.clone(),
                event_id: signal_id.clone(),
                external_uri: external_uri.clone(),
                reported_status: reported,
                commit_sha: event.candidate_sha.clone(),
                observed_at: event.source_timestamp.clone(),
                verified_completion: false,
                advances_work: false,
            });
    }

    add_activity(
        projection,
        event,
        &format!(
            "Candidate signal observed ({source}: {external_uri}, disp={disposition}, grants_authority=false)"
        ),
        false,
    );
}

fn handle_external_status_reported(projection: &mut IntentProjection, event: &SourceEvent) {
    let source = event
        .payload_string("source")
        .unwrap_or_else(|| event.source_type.label().to_string());
    let external_uri = event
        .payload_string("external_uri")
        .unwrap_or_else(|| projection.intent_id.clone());
    let reported_status = event
        .payload_string("reported_status")
        .or_else(|| event.payload_string("status"))
        .unwrap_or_else(|| "unknown".to_string());
    let commit_sha = event
        .payload_string("commit_sha")
        .or_else(|| event.candidate_sha.clone());

    projection
        .source_reported_outcomes
        .push(SourceReportedOutcome {
            source: source.clone(),
            event_id: event.event_id.clone(),
            external_uri: external_uri.clone(),
            reported_status: reported_status.clone(),
            commit_sha,
            observed_at: event.source_timestamp.clone(),
            verified_completion: false,
            advances_work: false,
        });

    // Source-reported status (even "success" / "passed" / "completed") NEVER advances
    // pr_ready, VerifiedDelivery, or AuthoritativeProofState.
    add_activity(
        projection,
        event,
        &format!(
            "Source-reported status ({source}: {reported_status}; unverified, does not advance work)"
        ),
        false,
    );
}

fn handle_thread_notification(projection: &mut IntentProjection, event: &SourceEvent) {
    match serde_json::from_value::<CoalescedNotificationBucket>(event.payload.clone()) {
        Ok(bucket) => {
            if let Some(existing) = projection
                .thread_notifications
                .iter_mut()
                .find(|b| b.bucket_id == bucket.bucket_id)
            {
                *existing = bucket.clone();
            } else {
                projection.thread_notifications.push(bucket.clone());
            }
            add_activity(
                projection,
                event,
                &format!(
                    "Thread notification {} thread={} from={} ({})",
                    bucket.text_badge(),
                    bucket.thread_id,
                    bucket.sender_id,
                    bucket.origin_source
                ),
                false,
            );
        }
        Err(err) => {
            projection.diagnostics.push(format!(
                "Failed to parse thread.notification payload: {err}"
            ));
        }
    }
}

fn handle_thread_deferred(projection: &mut IntentProjection, event: &SourceEvent) {
    match serde_json::from_value::<DeferredOrUncertainRecord>(event.payload.clone()) {
        Ok(record) => {
            let duplicate = projection.deferred_thread_events.iter().any(|d| {
                d.input_id == record.input_id
                    && d.thread_id == record.thread_id
                    && d.reason == record.reason
            });
            if !duplicate {
                projection.deferred_thread_events.push(record.clone());
            }
            add_activity(
                projection,
                event,
                &format!(
                    "Deferred/uncertain thread event {} thread={} from={}",
                    record.reason.text_badge(),
                    record.thread_id,
                    record.sender_id
                ),
                false,
            );
        }
        Err(err) => {
            projection.diagnostics.push(format!(
                "Failed to parse thread.deferred.observed payload: {err}"
            ));
        }
    }
}

/// Truthful capability availability state for read-only Decapod Inquisition & SDLC surfaces (#26, #37).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum InquisitionCapabilityState {
    Available,
    Stale {
        reason: String,
    },
    /// Optional read-only probe gated off after negotiating `decapod capabilities --format json`
    /// because the installed Decapod release does not advertise this `observe.*` operation.
    /// Explicitly distinct from `Available` (never fabricates data) and from `CapabilityUnavailable`
    /// (does not emit a false error diagnostic for unadvertised optional probes).
    NotAdvertised {
        operation: String,
        reason: String,
    },
    CapabilityUnavailable {
        operation: String,
        reason: String,
    },
    Unsupported {
        operation: String,
        reason: String,
    },
    #[default]
    Degraded,
}

impl InquisitionCapabilityState {
    pub fn text_badge(&self) -> &'static str {
        match self {
            Self::Available => "[INQ:OK]",
            Self::Stale { .. } => "[INQ:STALE]",
            Self::NotAdvertised { .. } => "[INQ:NOT-ADV]",
            Self::CapabilityUnavailable { .. } => "[INQ:UNAVAIL]",
            Self::Unsupported { .. } => "[INQ:UNSUPP]",
            Self::Degraded => "[INQ:DEGRADED]",
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Available => "Available".to_string(),
            Self::Stale { reason } => format!("Stale ({reason})"),
            Self::NotAdvertised { operation, reason } => {
                format!("Not advertised ({operation}: {reason})")
            }
            Self::CapabilityUnavailable { operation, reason } => {
                format!("Unavailable ({operation}: {reason})")
            }
            Self::Unsupported { operation, reason } => {
                format!("Unsupported ({operation}: {reason})")
            }
            Self::Degraded => "Degraded (fallback observation)".to_string(),
        }
    }

    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    pub fn is_not_advertised(&self) -> bool {
        matches!(self, Self::NotAdvertised { .. })
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(
            self,
            Self::CapabilityUnavailable { .. } | Self::Unsupported { .. }
        )
    }

    pub fn is_stale(&self) -> bool {
        matches!(self, Self::Stale { .. })
    }
}

/// Non-authoritative read-only receipt metadata emitted by Decapod Inquisition RPCs (#26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InquisitionReceiptMeta {
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounded_coverage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub observed_at: String,
    /// Strictly false: read-only inquisition receipts never grant validation readiness.
    #[serde(default)]
    pub grants_current_readiness: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusRing {
    pub hop: u32,
    pub category: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub risk_badge: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImpactProjection {
    #[serde(default)]
    pub status: InquisitionCapabilityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<InquisitionReceiptMeta>,
    #[serde(default)]
    pub blast_radius_rings: Vec<BlastRadiusRing>,
    #[serde(default)]
    pub unmapped_changed_paths: Vec<String>,
    #[serde(default)]
    pub structural_observation_absent: bool,
    #[serde(default)]
    pub blind_spots: Vec<String>,
}

/// Epistemic coverage matrix (`inquisition.coverage`). Never computes synthetic summary percentages.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CoverageProjection {
    #[serde(default)]
    pub status: InquisitionCapabilityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<InquisitionReceiptMeta>,
    #[serde(default)]
    pub verified_current: Vec<String>,
    #[serde(default)]
    pub asserted_unproven: Vec<String>,
    #[serde(default)]
    pub stale_or_drifted: Vec<String>,
    #[serde(default)]
    pub contradicted_or_counterexampled: Vec<String>,
    #[serde(default)]
    pub abstained_or_inaccessible: Vec<String>,
    #[serde(default)]
    pub zero_evidence_blind_spots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCauseHypothesis {
    pub hypothesis_id: String,
    pub rank: u32,
    pub domain: String,
    pub summary: String,
    #[serde(default)]
    pub warrant_refs: Vec<String>,
    #[serde(default)]
    pub retracted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterfactual_note: Option<String>,
    #[serde(default)]
    pub confidence_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleAssumptionRecord {
    pub assumption_id: String,
    pub summary: String,
    pub stale_reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_anchor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RootCauseProjection {
    #[serde(default)]
    pub status: InquisitionCapabilityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<InquisitionReceiptMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_rev: Option<String>,
    #[serde(default)]
    pub hypotheses: Vec<RootCauseHypothesis>,
    #[serde(default)]
    pub cause_unknown: bool,
    #[serde(default)]
    pub broken_assumptions: Vec<StaleAssumptionRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryLinkState {
    Verified,
    DegradedStale,
    Broken,
    #[default]
    Unobserved,
    Unavailable,
}

impl DeliveryLinkState {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Verified => "[LINK:OK]",
            Self::DegradedStale => "[LINK:STALE]",
            Self::Broken => "[LINK:BROKEN]",
            Self::Unobserved => "[LINK:UNOBS]",
            Self::Unavailable => "[LINK:UNAVAIL]",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "verified" | "passed" | "ok" | "satisfied" => Self::Verified,
            "degraded_stale" | "stale" | "drifted" | "degraded" => Self::DegradedStale,
            "broken" | "failed" | "missing" | "missing_required" | "present_unverified" | "gap"
            | "mismatch" => Self::Broken,
            "unavailable" | "unsupported" => Self::Unavailable,
            _ => Self::Unobserved,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryChainLink {
    pub index: u8,
    pub link_id: String,
    pub label: String,
    pub state: DeliveryLinkState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeliveryChainProjection {
    #[serde(default)]
    pub status: InquisitionCapabilityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<InquisitionReceiptMeta>,
    #[serde(default)]
    pub links: Vec<DeliveryChainLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_broken_link: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HandoffInquisitionProjection {
    #[serde(default)]
    pub status: InquisitionCapabilityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<InquisitionReceiptMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    #[serde(default)]
    pub rejected_alternatives: Vec<String>,
    #[serde(default)]
    pub open_epistemic_unknowns: Vec<String>,
    #[serde(default)]
    pub stale_assumptions: Vec<StaleAssumptionRecord>,
    #[serde(default)]
    pub pending_lesson_tasks: Vec<String>,
}

/// Selectable SDLC or compliance finding surfaced in the Terminal Inquisition Lens
/// and directly authorable as an evidence-anchored Decapod todo (#26, #27).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdlcSignalItem {
    pub signal_id: String,
    pub entity_kind: SelectionEntityKind,
    pub canonical_ref: String,
    pub title: String,
    pub summary: String,
    pub severity: String,
    pub anchor: RevisionAnchor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_or_check_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_hint: Option<String>,
    #[serde(default)]
    pub freshness: SourceFreshness,
}

impl SdlcSignalItem {
    pub fn to_evidence_selection(&self) -> SdlcEvidenceSelection {
        let mut sel = SdlcEvidenceSelection::new(
            self.entity_kind.clone(),
            self.canonical_ref.clone(),
            self.anchor.clone(),
            self.title.clone(),
            self.summary.clone(),
        );
        if let Some(ref check_id) = self.artifact_or_check_id {
            sel = sel.with_artifact_or_check_id(check_id.clone());
        }
        if let Some(ref sig) = self.failure_signature {
            sel = sel.with_failure_signature(sig.clone());
        }
        if let Some(ref scope) = self.scope_hint {
            sel = sel.with_scope(scope.clone());
        }
        let prio = match self.severity.trim().to_ascii_lowercase().as_str() {
            "critical" | "p0" | "sev0" | "sev1" => "critical",
            "high" | "p1" | "sev2" => "high",
            "low" | "p3" | "info" => "low",
            _ => "medium",
        };
        sel = sel.with_priority(prio);
        sel
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlakyCheckBlocker {
    pub check_name: String,
    pub classification: String,
    #[serde(default)]
    pub retry_pass_masked: bool,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleDrBlocker {
    pub drill_id: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpo_measured: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rto_measured: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationBlocker {
    pub migration_ref: String,
    pub classification: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomBlocker {
    pub finding_id: String,
    pub algorithm: String,
    pub posture: String,
    pub location: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceControlFinding {
    pub framework: String,
    pub control_id: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    pub summary: String,
}

impl ComplianceControlFinding {
    pub fn text_badge(&self) -> &'static str {
        match self.verdict.trim().to_ascii_lowercase().as_str() {
            "satisfied_independently_observed" => "[CMP:OBS]",
            "satisfied_asserted_only" => "[CMP:ASSERT]",
            "degraded_stale" => "[CMP:STALE]",
            "failed_gap" => "[CMP:GAP]",
            "out_of_scope_human_process" => "[CMP:HUMAN]",
            _ => "[CMP:UNK]",
        }
    }
}

/// Accuracy class for observed resource accounting (#37, Pincher #60, Darkmatter #130).
/// Strictly separates measured actuals, partial/heuristic estimates, and unknown/unobserved metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceAccountingBasis {
    Actual,
    Estimated,
    #[default]
    Unknown,
}

impl ResourceAccountingBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Actual => "actual",
            Self::Estimated => "estimated",
            Self::Unknown => "unknown",
        }
    }

    pub const fn text_badge(self) -> &'static str {
        match self {
            Self::Actual => "[METER:ACTUAL]",
            Self::Estimated => "[METER:EST]",
            Self::Unknown => "[METER:UNK]",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "actual" | "measured" | "exact" | "observed" => Self::Actual,
            "estimated" | "estimate" | "approximate" | "incomplete" => Self::Estimated,
            _ => Self::Unknown,
        }
    }
}

/// Neutral exact-numeric token and retry burn summary. Unavailable metrics stay `None`.
/// Preserves actual/estimated/unknown accounting basis, source freshness, partial/corrected
/// flags, and strictly `grants_current_readiness = false` (#37).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceBurnSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_flake_waste_seconds: Option<u64>,
    #[serde(default)]
    pub regression_flags: Vec<String>,
    #[serde(default)]
    pub telemetry_source: String,
    #[serde(default)]
    pub accounting_basis: ResourceAccountingBasis,
    #[serde(default)]
    pub source_freshness: SourceFreshness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounting_revision: Option<String>,
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub corrected: bool,
    /// Observed resource telemetry NEVER grants validation or publication readiness.
    #[serde(default)]
    pub grants_current_readiness: bool,
}

impl ResourceBurnSummary {
    pub fn clamp_non_authoritative(&mut self) {
        self.grants_current_readiness = false;
        if self.input_tokens.is_some() != self.output_tokens.is_some() {
            self.partial = true;
        }
        if self.input_tokens.is_none()
            && self.output_tokens.is_none()
            && self.total_tokens.is_none()
            && self.retry_count.is_none()
            && self.ci_flake_waste_seconds.is_none()
            && self.accounting_basis == ResourceAccountingBasis::Actual
        {
            self.accounting_basis = ResourceAccountingBasis::Unknown;
        }
        self.telemetry_source = strip_private_prompt_and_reasoning(&self.telemetry_source);
        self.regression_flags = self
            .regression_flags
            .iter()
            .map(|f| strip_private_prompt_and_reasoning(f))
            .filter(|f| !f.is_empty())
            .collect();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SdlcEnrichmentProjection {
    #[serde(default)]
    pub sdlc_status: InquisitionCapabilityState,
    #[serde(default)]
    pub supply_chain_status: InquisitionCapabilityState,
    #[serde(default)]
    pub verification_envelopes_status: InquisitionCapabilityState,
    #[serde(default)]
    pub resource_accounting_status: InquisitionCapabilityState,
    #[serde(default)]
    pub compliance_status: InquisitionCapabilityState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supply_chain_provenance_tier: Option<String>,
    #[serde(default)]
    pub signals: Vec<SdlcSignalItem>,
    #[serde(default)]
    pub flaky_checks: Vec<FlakyCheckBlocker>,
    #[serde(default)]
    pub stale_dr_drills: Vec<StaleDrBlocker>,
    #[serde(default)]
    pub migration_blockers: Vec<MigrationBlocker>,
    #[serde(default)]
    pub cbom_blockers: Vec<CbomBlocker>,
    #[serde(default)]
    pub compliance_verdicts: Vec<ComplianceControlFinding>,
    #[serde(default)]
    pub resource_burn: ResourceBurnSummary,
    #[serde(default)]
    pub stale_assumptions: Vec<StaleAssumptionRecord>,
}

/// Reconciled read-only Terminal Inquisition & SDLC enrichment projection (`amnion.inquisition.v1`, #26, #37).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InquisitionProjection {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_decapod_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_anchor: Option<RevisionAnchor>,
    #[serde(default)]
    pub overall_freshness: SourceFreshness,
    #[serde(default)]
    pub impact: ImpactProjection,
    #[serde(default)]
    pub coverage: CoverageProjection,
    #[serde(default)]
    pub root_cause: RootCauseProjection,
    #[serde(default)]
    pub delivery_chain: DeliveryChainProjection,
    #[serde(default)]
    pub handoff: HandoffInquisitionProjection,
    #[serde(default)]
    pub sdlc: SdlcEnrichmentProjection,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causal_session_refs: Vec<SessionCausalReference>,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    /// Read-only inquisition projections NEVER grant validation or publication readiness.
    #[serde(default)]
    pub grants_current_readiness: bool,
}

impl Default for InquisitionProjection {
    fn default() -> Self {
        Self {
            schema_version: INQUISITION_PROJECTION_SCHEMA_V1.to_string(),
            negotiated_decapod_version: None,
            commit_anchor: None,
            overall_freshness: SourceFreshness::Unknown,
            impact: ImpactProjection::default(),
            coverage: CoverageProjection::default(),
            root_cause: RootCauseProjection::default(),
            delivery_chain: DeliveryChainProjection::default(),
            handoff: HandoffInquisitionProjection::default(),
            sdlc: SdlcEnrichmentProjection::default(),
            causal_session_refs: Vec::new(),
            diagnostics: Vec::new(),
            grants_current_readiness: false,
        }
    }
}

impl InquisitionProjection {
    /// Clamps `grants_current_readiness = false`, strips unestablished causal refs,
    /// and scrubs hidden reasoning / raw prompts across this projection and every sub-receipt.
    pub fn clamp_non_authoritative(&mut self) {
        self.grants_current_readiness = false;
        for receipt in [
            &mut self.impact.receipt,
            &mut self.coverage.receipt,
            &mut self.root_cause.receipt,
            &mut self.delivery_chain.receipt,
            &mut self.handoff.receipt,
        ]
        .into_iter()
        .flatten()
        {
            receipt.grants_current_readiness = false;
        }
        self.sdlc.resource_burn.clamp_non_authoritative();
        self.causal_session_refs.retain(|r| {
            r.status == CausalLinkStatus::Established && !r.session_id.trim().is_empty()
        });
        for cref in &mut self.causal_session_refs {
            cref.grants_current_readiness = false;
        }
        self.diagnostics = self
            .diagnostics
            .iter()
            .map(|d| strip_private_prompt_and_reasoning(d))
            .filter(|d| !d.is_empty())
            .collect();
        for hyp in &mut self.root_cause.hypotheses {
            hyp.summary = strip_private_prompt_and_reasoning(&hyp.summary);
            if let Some(ref mut note) = hyp.counterfactual_note {
                *note = strip_private_prompt_and_reasoning(note);
            }
        }
        for assump in &mut self.root_cause.broken_assumptions {
            assump.summary = strip_private_prompt_and_reasoning(&assump.summary);
            assump.stale_reason = strip_private_prompt_and_reasoning(&assump.stale_reason);
        }
        for assump in &mut self.handoff.stale_assumptions {
            assump.summary = strip_private_prompt_and_reasoning(&assump.summary);
            assump.stale_reason = strip_private_prompt_and_reasoning(&assump.stale_reason);
        }
        for assump in &mut self.sdlc.stale_assumptions {
            assump.summary = strip_private_prompt_and_reasoning(&assump.summary);
            assump.stale_reason = strip_private_prompt_and_reasoning(&assump.stale_reason);
        }
        for link in &mut self.delivery_chain.links {
            if let Some(ref mut detail) = link.detail {
                *detail = strip_private_prompt_and_reasoning(detail);
            }
        }
        for sig in &mut self.sdlc.signals {
            sig.title = strip_private_prompt_and_reasoning(&sig.title);
            sig.summary = strip_private_prompt_and_reasoning(&sig.summary);
        }
    }

    pub fn unavailable_capability_count(&self) -> usize {
        [
            &self.impact.status,
            &self.coverage.status,
            &self.root_cause.status,
            &self.delivery_chain.status,
            &self.handoff.status,
            &self.sdlc.sdlc_status,
            &self.sdlc.supply_chain_status,
            &self.sdlc.verification_envelopes_status,
            &self.sdlc.resource_accounting_status,
            &self.sdlc.compliance_status,
        ]
        .into_iter()
        .filter(|s| s.is_unavailable())
        .count()
    }
}

fn handle_assessment_observed(projection: &mut IntentProjection, event: &SourceEvent) {
    let assessment_id = event
        .payload_string("assessment_id")
        .unwrap_or_else(|| event.event_id.clone());
    let kind = event
        .payload_string("kind")
        .unwrap_or_else(|| "independent_check".to_string());
    let result = event
        .payload_string("result")
        .unwrap_or_else(|| "unknown".to_string());
    let applicability = event
        .payload_string("applicability")
        .map(|s| EvidenceApplicability::parse(&s))
        .unwrap_or(EvidenceApplicability::Unknown);
    let supersedes_assessment_id = event
        .payload_string("supersedes_assessment_id")
        .or_else(|| event.payload_string("supersedes"));
    let superseded_by = event.payload_string("superseded_by");
    let superseded = event.payload_bool("superseded").unwrap_or(false) || superseded_by.is_some();

    let rec = AssessmentFindingRecord {
        assessment_id: assessment_id.clone(),
        timestamp: event.source_timestamp.clone(),
        subject_sha: event
            .payload_string("subject_sha")
            .or_else(|| event.candidate_sha.clone()),
        criterion: event.payload_string("criterion"),
        kind: kind.clone(),
        result: result.clone(),
        applicability,
        evidence_refs: normalized_string_vec(&event.payload, "evidence_refs"),
        limitations: normalized_string_vec(&event.payload, "limitations"),
        supersedes_assessment_id,
        superseded,
        superseded_by,
        identity_conflict: false,
        conflict_details: Vec::new(),
        grants_readiness: false, // Independent observations NEVER self-grant readiness.
    };

    // Exact-identity idempotent match ONLY: every identity & outcome dimension
    // (assessment_id, subject_sha, criterion, kind, result, applicability, supersession target)
    // must match before deduplicating/merging retries. Distinct subjects, criteria,
    // or contradictory verdicts remain isolated so B's receipt can NEVER attach to A's outcome.
    if let Some(existing) = projection.assessments.iter_mut().find(|a| {
        a.assessment_id == rec.assessment_id
            && a.subject_sha == rec.subject_sha
            && a.criterion == rec.criterion
            && a.kind == rec.kind
            && a.result.eq_ignore_ascii_case(&rec.result)
            && a.applicability == rec.applicability
            && a.supersedes_assessment_id == rec.supersedes_assessment_id
    }) {
        for r in rec.evidence_refs {
            if !existing.evidence_refs.contains(&r) {
                existing.evidence_refs.push(r);
            }
        }
        existing.evidence_refs.sort();
        existing.evidence_refs.dedup();
        for l in rec.limitations {
            if !existing.limitations.contains(&l) {
                existing.limitations.push(l);
            }
        }
        existing.limitations.sort();
        existing.limitations.dedup();
        if rec.timestamp < existing.timestamp {
            existing.timestamp = rec.timestamp;
        }
        existing.superseded |= rec.superseded;
        if let Some(sb) = rec.superseded_by {
            match &existing.superseded_by {
                Some(cur) if sb < *cur => existing.superseded_by = Some(sb),
                None => existing.superseded_by = Some(sb),
                _ => {}
            }
        }
        existing.grants_readiness = false;
    } else {
        projection.assessments.push(rec);
    }

    reconcile_assessments(projection);

    add_activity(
        projection,
        event,
        &format!(
            "Assessment observed: {assessment_id} ({kind}={result}, {})",
            applicability.text_badge()
        ),
        true,
    );
}

/// Deterministically reconcile canonical assessment supersession links, identity/verdict
/// conflicts, and canonical ordering across arbitrary arrival orders and reloads (#19).
fn reconcile_assessments(projection: &mut IntentProjection) {
    // 1. Canonical ordering first so all downstream indexing is arrival-order invariant.
    for ass in &mut projection.assessments {
        ass.grants_readiness = false;
        ass.identity_conflict = false;
        ass.conflict_details.clear();
        ass.evidence_refs.sort();
        ass.evidence_refs.dedup();
        ass.limitations.sort();
        ass.limitations.dedup();
    }
    projection.assessments.sort_by(|a, b| {
        a.assessment_id
            .cmp(&b.assessment_id)
            .then(a.subject_sha.cmp(&b.subject_sha))
            .then(a.criterion.cmp(&b.criterion))
            .then(a.kind.cmp(&b.kind))
            .then(a.normalized_result().cmp(&b.normalized_result()))
            .then(a.applicability.as_str().cmp(b.applicability.as_str()))
            .then(a.supersedes_assessment_id.cmp(&b.supersedes_assessment_id))
            .then(a.timestamp.cmp(&b.timestamp))
    });

    let mut conflicts: Vec<AssessmentIdentityConflict> = Vec::new();

    // 2. Resolve canonical supersession links (order-independent across out-of-order replay).
    let supersession_edges: Vec<(usize, String, String, Option<String>)> = projection
        .assessments
        .iter()
        .enumerate()
        .filter_map(|(idx, ass)| {
            ass.supersedes_assessment_id.as_ref().map(|target| {
                (
                    idx,
                    ass.assessment_id.clone(),
                    target.clone(),
                    ass.criterion.clone(),
                )
            })
        })
        .collect();

    for (src_idx, superseder_id, target_id, superseder_criterion) in supersession_edges {
        if superseder_id == target_id {
            let detail =
                format!("assessment_id={superseder_id} attempted invalid self-supersession");
            let src = &mut projection.assessments[src_idx];
            src.identity_conflict = true;
            if !src.conflict_details.contains(&detail) {
                src.conflict_details.push(detail.clone());
            }
            conflicts.push(AssessmentIdentityConflict {
                assessment_id: superseder_id,
                kind: AssessmentConflictKind::SelfSupersession,
                subjects: src.subject_sha.iter().cloned().collect(),
                criteria: src.criterion.iter().cloned().collect(),
                results: vec![src.normalized_result()],
                detail,
            });
            continue;
        }

        let target_indices: Vec<usize> = projection
            .assessments
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.assessment_id == target_id)
            .map(|(i, _)| i)
            .collect();
        let multiple_targets = target_indices.len() > 1;
        for tidx in target_indices {
            let target = &mut projection.assessments[tidx];
            // If target_id itself had a criterion collision, only supersede the matching criterion.
            if multiple_targets
                && superseder_criterion.is_some()
                && target.criterion != superseder_criterion
            {
                continue;
            }
            target.superseded = true;
            match &target.superseded_by {
                Some(cur) if superseder_id < *cur => {
                    target.superseded_by = Some(superseder_id.clone());
                }
                None => {
                    target.superseded_by = Some(superseder_id.clone());
                }
                _ => {}
            }
        }
    }

    // 3. Detect identity & verdict collisions sharing the same `assessment_id`.
    let mut by_id: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, ass) in projection.assessments.iter().enumerate() {
        by_id
            .entry(ass.assessment_id.clone())
            .or_default()
            .push(idx);
    }

    for (assessment_id, indices) in by_id {
        if indices.len() <= 1 {
            continue;
        }
        let subjects_set: BTreeSet<String> = indices
            .iter()
            .map(|&i| {
                projection.assessments[i]
                    .subject_sha
                    .clone()
                    .unwrap_or_else(|| "<none>".to_string())
            })
            .collect();
        let criteria_set: BTreeSet<String> = indices
            .iter()
            .map(|&i| {
                projection.assessments[i]
                    .criterion
                    .clone()
                    .unwrap_or_else(|| "<none>".to_string())
            })
            .collect();
        let results_set: BTreeSet<String> = indices
            .iter()
            .map(|&i| projection.assessments[i].normalized_result())
            .collect();
        let subjects: Vec<String> = subjects_set.into_iter().collect();
        let criteria: Vec<String> = criteria_set.into_iter().collect();
        let results: Vec<String> = results_set.into_iter().collect();

        if subjects.len() > 1 {
            let detail = format!(
                "assessment_id={assessment_id} reused across distinct subjects [{}] (verdicts: [{}]); receipts kept isolated per subject",
                subjects.join(", "),
                results.join(", ")
            );
            for &i in &indices {
                let rec = &mut projection.assessments[i];
                rec.identity_conflict = true;
                if !rec.conflict_details.contains(&detail) {
                    rec.conflict_details.push(detail.clone());
                }
            }
            conflicts.push(AssessmentIdentityConflict {
                assessment_id: assessment_id.clone(),
                kind: AssessmentConflictKind::SubjectMismatch,
                subjects: subjects.clone(),
                criteria: criteria.clone(),
                results: results.clone(),
                detail,
            });
        }

        if criteria.len() > 1 {
            let detail = format!(
                "assessment_id={assessment_id} reused across distinct criteria [{}] (verdicts: [{}]); receipts kept isolated per criterion",
                criteria.join(", "),
                results.join(", ")
            );
            for &i in &indices {
                let rec = &mut projection.assessments[i];
                rec.identity_conflict = true;
                if !rec.conflict_details.contains(&detail) {
                    rec.conflict_details.push(detail.clone());
                }
            }
            conflicts.push(AssessmentIdentityConflict {
                assessment_id: assessment_id.clone(),
                kind: AssessmentConflictKind::CriterionMismatch,
                subjects: subjects.clone(),
                criteria: criteria.clone(),
                results: results.clone(),
                detail,
            });
        }

        // Same assessment_id + same (subject_sha, criterion) with contradictory result/applicability/kind.
        let mut by_scope: BTreeMap<(Option<String>, Option<String>), Vec<usize>> = BTreeMap::new();
        for &i in &indices {
            let rec = &projection.assessments[i];
            by_scope
                .entry((rec.subject_sha.clone(), rec.criterion.clone()))
                .or_default()
                .push(i);
        }
        for ((subj, crit), scope_indices) in by_scope {
            if scope_indices.len() <= 1 {
                continue;
            }
            let scope_results: Vec<String> = scope_indices
                .iter()
                .map(|&i| {
                    format!(
                        "{}({})",
                        projection.assessments[i].normalized_result(),
                        projection.assessments[i].applicability.as_str()
                    )
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let detail = format!(
                "assessment_id={assessment_id} recorded contradictory outcomes [{}] on subject={} criterion={} without canonical supersession",
                scope_results.join(", "),
                subj.as_deref().unwrap_or("<none>"),
                crit.as_deref().unwrap_or("<none>")
            );
            for &i in &scope_indices {
                let rec = &mut projection.assessments[i];
                rec.identity_conflict = true;
                if !rec.conflict_details.contains(&detail) {
                    rec.conflict_details.push(detail.clone());
                }
            }
            conflicts.push(AssessmentIdentityConflict {
                assessment_id: assessment_id.clone(),
                kind: AssessmentConflictKind::ContradictoryVerdict,
                subjects: subj.into_iter().collect(),
                criteria: crit.into_iter().collect(),
                results: scope_results,
                detail,
            });
        }
    }

    // 4. Detect contradictory active (non-superseded) verdicts across distinct assessment_ids
    //    targeting the same (subject_sha, criterion) at Current applicability without supersession.
    let mut active_by_scope: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (idx, ass) in projection.assessments.iter().enumerate() {
        if ass.is_active()
            && ass.applicability == EvidenceApplicability::Current
            && let (Some(subj), Some(crit)) = (&ass.subject_sha, &ass.criterion)
        {
            active_by_scope
                .entry((subj.clone(), crit.clone()))
                .or_default()
                .push(idx);
        }
    }
    for ((subj, crit), scope_indices) in active_by_scope {
        let distinct_ids: BTreeSet<String> = scope_indices
            .iter()
            .map(|&i| projection.assessments[i].assessment_id.clone())
            .collect();
        let distinct_results: BTreeSet<String> = scope_indices
            .iter()
            .map(|&i| projection.assessments[i].normalized_result())
            .collect();
        if distinct_ids.len() > 1 && distinct_results.len() > 1 {
            let ids_joined = distinct_ids.into_iter().collect::<Vec<_>>().join("+");
            let results: Vec<String> = distinct_results.into_iter().collect();
            let detail = format!(
                "contradictory active verdicts [{}] for subject={subj} criterion={crit} across assessment_ids=[{ids_joined}] without canonical supersession",
                results.join(", ")
            );
            for &i in &scope_indices {
                let rec = &mut projection.assessments[i];
                rec.identity_conflict = true;
                if !rec.conflict_details.contains(&detail) {
                    rec.conflict_details.push(detail.clone());
                }
            }
            conflicts.push(AssessmentIdentityConflict {
                assessment_id: ids_joined,
                kind: AssessmentConflictKind::ContradictoryVerdict,
                subjects: vec![subj],
                criteria: vec![crit],
                results,
                detail,
            });
        }
    }

    for ass in &mut projection.assessments {
        ass.conflict_details.sort();
        ass.conflict_details.dedup();
    }
    conflicts.sort();
    conflicts.dedup();
    for conflict in &conflicts {
        let diag = format!(
            "assessment identity conflict [{}] ({}): {}",
            conflict.kind.as_str(),
            conflict.assessment_id,
            conflict.detail
        );
        if !projection.diagnostics.contains(&diag) {
            projection.diagnostics.push(diag);
        }
    }
    projection.assessment_conflicts = conflicts;
}

fn handle_comparison_bound(projection: &mut IntentProjection, event: &SourceEvent) {
    let Some(ctx_val) = event
        .payload
        .get("context")
        .or_else(|| event.payload.get("comparison_context"))
    else {
        return;
    };
    let Ok(context) = serde_json::from_value::<ComparisonContext>(ctx_val.clone()) else {
        projection.diagnostics.push(format!(
            "event {}: invalid comparison.bound context payload",
            event.event_id
        ));
        return;
    };
    let comparison_id = event
        .payload_string("comparison_id")
        .unwrap_or_else(|| context.comparison_id.clone());
    let question = event
        .payload_string("question")
        .or_else(|| event.payload_string("prompt"))
        .unwrap_or_default();
    let claimed = event
        .payload
        .get("verdict_completeness")
        .and_then(|v| serde_json::from_value::<ComparisonVerdictCompleteness>(v.clone()).ok())
        .unwrap_or_else(|| context.max_verdict_completeness());
    let verdict_completeness = ComparisonTurnRecord::clamp_verdict_completeness(&context, claimed);
    let mut coverage_notes: Vec<String> = event
        .payload
        .get("coverage_notes")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .unwrap_or_default();
    if !context.before.available {
        let note = format!(
            "Before side unavailable ({})",
            context
                .before
                .unavailable_reason
                .as_deref()
                .unwrap_or("missing")
        );
        if !coverage_notes.contains(&note) {
            coverage_notes.push(note);
        }
    }
    if !context.after.available {
        let note = format!(
            "After side unavailable ({})",
            context
                .after
                .unavailable_reason
                .as_deref()
                .unwrap_or("missing")
        );
        if !coverage_notes.contains(&note) {
            coverage_notes.push(note);
        }
    }
    if context.before.is_truncated() {
        let note = format!(
            "Before side references truncated ({}/{})",
            context.before.source_refs.len(),
            context
                .before
                .total_source_refs
                .max(context.before.source_refs.len())
        );
        if !coverage_notes.contains(&note) {
            coverage_notes.push(note);
        }
    }
    if context.after.is_truncated() {
        let note = format!(
            "After side references truncated ({}/{})",
            context.after.source_refs.len(),
            context
                .after
                .total_source_refs
                .max(context.after.source_refs.len())
        );
        if !coverage_notes.contains(&note) {
            coverage_notes.push(note);
        }
    }

    // Never silently overwrite an existing record with a different pair_fingerprint (#18).
    if let Some(existing) = projection.comparisons.iter_mut().find(|c| {
        c.comparison_id == comparison_id && c.context.pair_fingerprint == context.pair_fingerprint
    }) {
        if existing.question.is_empty() && !question.is_empty() {
            existing.question = question;
        }
        existing.verdict_completeness = ComparisonTurnRecord::clamp_verdict_completeness(
            &existing.context,
            verdict_completeness,
        );
        for note in coverage_notes {
            if !existing.coverage_notes.contains(&note) {
                existing.coverage_notes.push(note);
            }
        }
    } else {
        let label = context.chip_label();
        projection.comparisons.push(ComparisonTurnRecord {
            comparison_id,
            question,
            context,
            verdict_completeness,
            coverage_notes,
            citations: Vec::new(),
            answer: None,
            in_flight: true,
            run_id: event.run_id.clone(),
        });
        add_activity(
            projection,
            event,
            &format!("Comparison bound (read-only): {label}"),
            true,
        );
    }
}

fn handle_comparison_citations(projection: &mut IntentProjection, event: &SourceEvent) {
    let Some(comparison_id) = event.payload_string("comparison_id") else {
        return;
    };
    let expected_fp = event.payload_string("pair_fingerprint");
    let citations: Vec<ComparisonCitation> = event
        .payload
        .get("citations")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let answer = event.payload_string("answer");
    let notes: Vec<String> = event
        .payload
        .get("coverage_notes")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let claimed = event
        .payload
        .get("verdict_completeness")
        .and_then(|v| serde_json::from_value::<ComparisonVerdictCompleteness>(v.clone()).ok());

    if expected_fp.is_none() {
        let matching_count = projection
            .comparisons
            .iter()
            .filter(|c| c.comparison_id == comparison_id)
            .count();
        if matching_count > 1 {
            let diag = format!(
                "comparison.citations for ambiguous comparison_id={} rejected: {} distinct pair_fingerprints exist and event omitted pair_fingerprint",
                comparison_id, matching_count
            );
            if !projection.diagnostics.contains(&diag) {
                projection.diagnostics.push(diag);
            }
            return;
        }
    }

    let Some(record) = projection.comparisons.iter_mut().find(|c| {
        c.comparison_id == comparison_id
            && expected_fp
                .as_deref()
                .is_none_or(|fp| fp == c.context.pair_fingerprint)
    }) else {
        return;
    };

    for cit in citations {
        if !record
            .citations
            .iter()
            .any(|existing| existing.citation_id == cit.citation_id && existing.side == cit.side)
        {
            record.citations.push(cit);
        }
    }
    for note in notes {
        if !record.coverage_notes.contains(&note) {
            record.coverage_notes.push(note);
        }
    }
    if let Some(ans) = answer
        && !ans.is_empty()
    {
        record.answer = Some(ans);
        record.in_flight = false;
    }
    let has_unresolved_or_superseded = record
        .citations
        .iter()
        .any(|c| !c.resolvable || c.superseded);
    let mut effective = claimed.unwrap_or(record.verdict_completeness);
    if has_unresolved_or_superseded && effective == ComparisonVerdictCompleteness::Complete {
        effective = ComparisonVerdictCompleteness::Partial;
    }
    record.verdict_completeness =
        ComparisonTurnRecord::clamp_verdict_completeness(&record.context, effective);
    let count = record.citations.len();
    let badge = record.verdict_completeness.text_badge();
    add_activity(
        projection,
        event,
        &format!("Comparison citations recorded ({count}) {badge}"),
        true,
    );
}

fn attach_comparison_answer_if_present(projection: &mut IntentProjection, event: &SourceEvent) {
    let Some(comparison_id) = event.payload_string("comparison_id") else {
        return;
    };
    let expected_fp = event.payload_string("pair_fingerprint");
    let content = event
        .payload_string("content")
        .or_else(|| event.payload_string("text"))
        .or_else(|| event.payload_string("message"))
        .unwrap_or_default();
    if content.is_empty() {
        return;
    }
    if expected_fp.is_none() {
        let matching_count = projection
            .comparisons
            .iter()
            .filter(|c| c.comparison_id == comparison_id)
            .count();
        if matching_count > 1 {
            let diag = format!(
                "assistant.message answer for ambiguous comparison_id={} rejected: {} distinct pair_fingerprints exist and event omitted pair_fingerprint",
                comparison_id, matching_count
            );
            if !projection.diagnostics.contains(&diag) {
                projection.diagnostics.push(diag);
            }
            return;
        }
    }
    if let Some(record) = projection.comparisons.iter_mut().find(|c| {
        c.comparison_id == comparison_id
            && expected_fp
                .as_deref()
                .is_none_or(|fp| fp == c.context.pair_fingerprint)
    }) {
        record.answer = Some(content);
        record.in_flight = false;
    }
}

fn handle_observation_publication_event(
    projection: &mut IntentProjection,
    event: &SourceEvent,
    event_type: &str,
) {
    let parsed_disposition = event
        .payload_string("disposition")
        .and_then(|raw| ObservationPublicationDisposition::parse(&raw))
        .unwrap_or(match event_type {
            "observation.publication.verified" => ObservationPublicationDisposition::Verified,
            "observation.publication.recovered" => ObservationPublicationDisposition::Recovered,
            "observation.publication.failed" => ObservationPublicationDisposition::Failed,
            "observation.publication.unknown" => ObservationPublicationDisposition::Unknown,
            _ => ObservationPublicationDisposition::Pending,
        });

    let readback_verified = event
        .payload
        .get("readback_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // Anti-overclaim invariant (#19): never project Verified or Recovered without
    // independent persisted readback confirmation.
    let effective_disposition = if parsed_disposition.is_verified() && !readback_verified {
        ObservationPublicationDisposition::PublishedUnverified
    } else {
        parsed_disposition
    };

    let coverage = event
        .payload_string("coverage")
        .and_then(|raw| ObservationCoverageStatus::parse(&raw))
        .unwrap_or(ObservationCoverageStatus::Unknown);

    let obligation_id = event
        .payload_string("obligation_id")
        .unwrap_or_else(|| format!("obs:{}", projection.intent_id));
    let commit_sha = event
        .payload_string("commit_sha")
        .or_else(|| event.candidate_sha.clone())
        .or_else(|| projection.commit_sha.clone())
        .unwrap_or_default();
    let attempt_count = event
        .payload
        .get("attempt_count")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or(0);
    let max_attempts = event
        .payload
        .get("max_attempts")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or(3);
    let incoming_repo_id = event
        .payload_string("repo_id")
        .or_else(|| projection.repo_id.clone());
    let incoming_tree_sha = event.payload_string("tree_sha");
    let incoming_observed_at = event
        .payload_string("observed_at")
        .unwrap_or_else(|| event.source_timestamp.clone());
    let mut evidence_refs: Vec<String> = event
        .payload
        .get("evidence_refs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    evidence_refs.sort();
    evidence_refs.dedup();
    if let Some(existing) = &projection.observation_publication {
        let compatible_repo = match (&existing.repo_id, &incoming_repo_id) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        let compatible_tree = match (&existing.tree_sha, &incoming_tree_sha) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        if existing.obligation_id == obligation_id
            && existing.commit_sha == commit_sha
            && compatible_repo
            && compatible_tree
        {
            // Merge distinct evidence refs deterministically across out-of-order/reload delivery.
            for r in &existing.evidence_refs {
                if !evidence_refs.contains(r) {
                    evidence_refs.push(r.clone());
                }
            }
            evidence_refs.sort();
            evidence_refs.dedup();
            // Do not regress a verified/recovered receipt back to an earlier pending/unknown state
            // when events arrive out of order.
            if existing.disposition.is_verified()
                && existing.readback_verified
                && (!effective_disposition.is_verified() || !readback_verified)
            {
                let mut preserved = existing.clone();
                preserved.evidence_refs = evidence_refs;
                projection.observation_publication = Some(preserved);
                add_activity(
                    projection,
                    event,
                    "Observation publication event (out-of-order; preserved verified receipt)",
                    false,
                );
                return;
            }
            if existing.attempt_count > attempt_count
                && existing.disposition.precedence_rank() >= effective_disposition.precedence_rank()
            {
                let mut preserved = existing.clone();
                preserved.evidence_refs = evidence_refs;
                projection.observation_publication = Some(preserved);
                return;
            }
        } else if existing.disposition.is_verified()
            && existing.readback_verified
            && (!effective_disposition.is_verified() || !readback_verified)
            && is_strictly_newer(&existing.observed_at, &incoming_observed_at)
        {
            // Out-of-order older unverified observation event for a different obligation/commit
            // must not overwrite a newer verified receipt or mix evidence refs across subjects.
            add_activity(
                projection,
                event,
                "Observation publication event (older out-of-order obligation; preserved newer verified receipt)",
                false,
            );
            return;
        }
    }

    let state = ObservationPublicationState {
        obligation_id,
        repo_id: incoming_repo_id,
        commit_sha,
        tree_sha: incoming_tree_sha,
        predecessor_sha: event.payload_string("predecessor_sha"),
        disposition: effective_disposition,
        coverage,
        readback_verified,
        attempt_count,
        max_attempts,
        evidence_refs,
        reason_code: event.payload_string("reason_code"),
        observed_at: incoming_observed_at,
    };

    let activity_label = format!(
        "{} ({}, coverage={})",
        state.disposition.text_badge(),
        state.disposition.label(),
        state.coverage.as_str()
    );
    projection.observation_publication = Some(state);
    // Observation publication updates never alter proof_state, pr_ready, or create an approval inbox.
    add_activity(projection, event, &activity_label, true);
}

fn handle_proof_result(projection: &mut IntentProjection, event: &SourceEvent, is_decapod: bool) {
    let new_state = if event.event_type.ends_with("failed") {
        EvidenceState::Failed
    } else {
        EvidenceState::Passed
    };
    let new_ref = event.payload_string("proof_id");
    let new_commit = event
        .payload_string("commit_sha")
        .or_else(|| projection.commit_sha.clone());
    let explicit_proof_state = event
        .payload_string("proof_state")
        .and_then(|raw| AuthoritativeProofState::parse(&raw));
    let stale_vs_head = event.payload_bool("stale_vs_head").unwrap_or(false)
        || explicit_proof_state == Some(AuthoritativeProofState::Historical);
    if stale_vs_head {
        projection.proof_stale_vs_head = true;
    } else if is_decapod && new_state == EvidenceState::Passed {
        projection.proof_stale_vs_head = false;
    }
    if let Some(explicit) = explicit_proof_state {
        if explicit == AuthoritativeProofState::VerifiedCurrent && !is_decapod {
            projection.proof_state = AuthoritativeProofState::ClaimedUnverified;
            projection.diagnostics.push(
                "non-Decapod source claimed verified_current proof; downgraded to claimed_unverified"
                    .to_string(),
            );
        } else {
            projection.proof_state = explicit;
        }
    }

    let prev = &projection.custody.proof;
    let is_conflict = match prev.state {
        EvidenceState::Absent | EvidenceState::Pending => false,
        EvidenceState::Conflicting => true,
        ref existing if *existing == new_state => false,
        ref existing => {
            let same_id = prev.reference.is_some() && prev.reference == new_ref;
            let same_commit = prev.commit_sha.is_some() && prev.commit_sha == new_commit;
            let distinct_id =
                prev.reference.is_some() && new_ref.is_some() && prev.reference != new_ref;
            let newer_ts = prev
                .observed_at
                .as_deref()
                .is_some_and(|old| is_strictly_newer(&event.source_timestamp, old));
            if same_id || same_commit {
                true
            } else {
                !(*existing == EvidenceState::Failed
                    && new_state == EvidenceState::Passed
                    && (distinct_id || newer_ts))
            }
        }
    };

    if is_conflict {
        projection.custody.proof.state = EvidenceState::Conflicting;
        projection.authority = AuthorityState::Conflicting;
        projection.status = IntentStatus::Conflicting;
        projection.attention = Attention::SourceConflict;
        projection
            .diagnostics
            .push("proof evidence conflicts".to_string());
    } else {
        let was_failed = projection.custody.proof.state == EvidenceState::Failed;
        if was_failed && new_state == EvidenceState::Passed {
            if projection.attention == Attention::ProofFailure {
                projection.attention = Attention::None;
            }
            if projection.status == IntentStatus::Failed {
                projection.status = IntentStatus::Working;
            }
        }

        let keep_existing_decapod = projection.custody.proof.state == new_state
            && projection.custody.proof.source == Some(SourceType::Decapod)
            && !is_decapod;
        if !keep_existing_decapod {
            projection.custody.proof = Evidence {
                state: new_state.clone(),
                reference: new_ref,
                commit_sha: new_commit,
                details: event.payload_strings("errors"),
                source: Some(event.source_type.clone()),
                observed_at: Some(event.source_timestamp.clone()),
            };
        }

        if is_decapod {
            if projection.authority != AuthorityState::Conflicting {
                projection.authority = AuthorityState::Confirmed;
            }
        } else if projection.authority == AuthorityState::NotProvided {
            projection.authority = AuthorityState::ObservedOnly;
        }

        if new_state == EvidenceState::Failed {
            projection.status = IntentStatus::Failed;
            projection.attention = Attention::ProofFailure;
        }
    }

    add_activity(
        projection,
        event,
        if new_state == EvidenceState::Failed {
            "Proof failed"
        } else if is_decapod {
            "Proof verified (Decapod)"
        } else {
            "Proof observed"
        },
        true,
    );
}

fn handle_ready_event(projection: &mut IntentProjection, event: &SourceEvent, is_decapod: bool) {
    let decapod_evidence_complete = projection.custody.validation.state == EvidenceState::Passed
        && projection.custody.validation.source == Some(SourceType::Decapod)
        && projection.custody.proof.state == EvidenceState::Passed
        && projection.custody.proof.source == Some(SourceType::Decapod)
        && !projection.proof_stale_vs_head;

    if is_decapod {
        if projection.authority != AuthorityState::Conflicting {
            projection.authority = AuthorityState::Confirmed;
        }
    } else if !decapod_evidence_complete && projection.authority == AuthorityState::NotProvided {
        projection.authority = AuthorityState::ObservedOnly;
    }

    if decapod_evidence_complete
        && projection.authority == AuthorityState::Confirmed
        && !projection.has_unresolved_external_blocker()
    {
        projection.status = IntentStatus::ReadyForReview;
        projection.attention = Attention::None;
        add_activity(
            projection,
            event,
            "Verified (awaiting delivery receipt)",
            true,
        );
    } else if projection.has_unresolved_external_blocker() {
        projection.status = IntentStatus::ExternalBlocker;
        projection.attention = Attention::ExternalBlocker;
        projection
            .diagnostics
            .push("local ready observation cannot bypass unresolved external blocker".to_string());
        add_activity(
            projection,
            event,
            "Ready observed; external prerequisite unresolved",
            true,
        );
    } else {
        projection.status = IntentStatus::WaitingForEvidence;
        projection.attention = Attention::EvidenceRequired;
        projection
            .diagnostics
            .push("local ready observation did not assert authoritative completion".to_string());
        add_activity(projection, event, "Ready observed; evidence missing", true);
    }
}

fn archive_validation_evidence(projection: &mut IntentProjection) {
    let current = &projection.custody.validation;
    if matches!(current.state, EvidenceState::Absent) {
        return;
    }
    let already_recorded = projection.validation_history.iter().any(|item| {
        item.validation_id == current.reference
            && item.state == current.state
            && current.observed_at.as_deref() == Some(item.observed_at.as_str())
    });
    if !already_recorded
        && let (Some(source), Some(observed_at)) = (&current.source, &current.observed_at)
    {
        projection.validation_history.push(ValidationAttempt {
            validation_id: current.reference.clone(),
            commit_sha: current.commit_sha.clone(),
            state: current.state.clone(),
            details: current.details.clone(),
            source: source.clone(),
            observed_at: observed_at.clone(),
        });
    }
}

fn extract_validation_id(event: &SourceEvent) -> Option<String> {
    event.payload_string("validation_id").or_else(|| {
        event
            .payload_string("gate")
            .map(|gate| format!("gate:{gate}"))
    })
}

fn is_strictly_newer(candidate: &str, previous: &str) -> bool {
    match (
        parse_iso8601_unix_seconds(candidate),
        parse_iso8601_unix_seconds(previous),
    ) {
        (Some(new_s), Some(old_s)) if new_s != old_s => new_s > old_s,
        _ => candidate > previous,
    }
}

fn copy_custody_and_context(projection: &mut IntentProjection, event: &SourceEvent) {
    if event.run_id.is_some() {
        projection.custody.run_id = event.run_id.clone();
    }
    if event.decapod_session_id.is_some() {
        projection.custody.decapod_session_id = event.decapod_session_id.clone();
    }
    if event.parent_session_id.is_some()
        || event.child_session_id.is_some()
        || event.payload.get("parent_session_id").is_some()
        || event.payload.get("child_session_id").is_some()
        || event.payload.get("child_session_ids").is_some()
        || event.payload.get("causal_links").is_some()
    {
        ingest_established_causal_refs(projection, event);
    }
    if event.agent_id.is_some() {
        projection.custody.agent_id = event.agent_id.clone();
    }
    if event.todo_id.is_some() && projection.custody.todo.is_none() {
        projection.custody.todo = event.todo_id.clone().map(|id| TodoClaim {
            id,
            state: TodoClaimState::Unknown,
        });
    }
    if event.work_unit_id.is_some() {
        projection.custody.work_unit_id = event.work_unit_id.clone();
    }
    if let Some(transport) = event
        .transport
        .clone()
        .or_else(|| event.payload_string("transport"))
    {
        projection.transport = Some(transport);
    }
    if let Some(repo_id) = event
        .repo_id
        .clone()
        .or_else(|| event.payload_string("repo_id"))
    {
        projection.repo_id = Some(repo_id);
    }
    if let Some(accepted_rev) = event
        .accepted_rev
        .clone()
        .or_else(|| event.payload_string("accepted_rev"))
    {
        projection.accepted_rev = Some(accepted_rev);
    }
    if let Some(branch) = event
        .workspace_branch
        .clone()
        .or_else(|| event.payload_string("branch"))
    {
        projection.branch = Some(branch);
    }
    if let Some(commit_sha) = event
        .candidate_sha
        .clone()
        .or_else(|| event.payload_string("candidate_sha"))
        .or_else(|| event.payload_string("commit_sha"))
        .or_else(|| event.payload_string("head_sha"))
    {
        // If head moved past an earlier verified proof commit or canonical receipt,
        // that proof/receipt is now historical and can no longer certify pr_ready.
        if let Some(ref proof_sha) = projection.custody.proof.commit_sha
            && proof_sha != &commit_sha
            && projection.custody.proof.state == EvidenceState::Passed
        {
            projection.proof_stale_vs_head = true;
            projection.proof_state = AuthoritativeProofState::Historical;
            projection.pr_ready = false;
        }
        if let Some(ref rcpt) = projection.validation_receipt
            && rcpt.candidate_sha != commit_sha
        {
            projection.proof_stale_vs_head = true;
            projection.proof_state = AuthoritativeProofState::Historical;
            projection.pr_ready = false;
        }
        projection.commit_sha = Some(commit_sha);
    }
    // Pass-through run-bound model configuration (never inventing defaults in Amnion).
    let incoming_binding = extract_event_model_binding(event);
    if !incoming_binding.is_empty() {
        let previous_binding = projection.model_binding.clone();
        apply_incoming_model_binding(&mut projection.model_binding, &incoming_binding);
        if previous_binding.is_model_swap(&projection.model_binding) {
            let swap = ModelSwapRecord {
                from_binding: previous_binding.clone(),
                to_binding: projection.model_binding.clone(),
                at_sequence: event.sequence,
                at_timestamp: event.source_timestamp.clone(),
                at_turn_index: Some(projection.conversation.len()),
                truthful_boundary: true,
            };
            let duplicate = projection.model_swaps.iter().any(|existing| {
                existing.at_sequence == swap.at_sequence
                    && existing.at_timestamp == swap.at_timestamp
                    && existing.from_binding == swap.from_binding
                    && existing.to_binding == swap.to_binding
            });
            if !duplicate {
                projection.model_swaps.push(swap);
                if projection.model_swaps.len() > MAX_MODEL_SWAPS {
                    let excess = projection.model_swaps.len() - MAX_MODEL_SWAPS;
                    projection.model_swaps.drain(0..excess);
                }
                add_activity(
                    projection,
                    event,
                    &format!(
                        "Model swapped: {} -> {}",
                        previous_binding.short_attribution(),
                        projection.model_binding.short_attribution()
                    ),
                    true,
                );
            }
        }
    }
    if let Some(workspace) = event.payload_string("workspace") {
        projection.custody.workspace = Some(WorkspaceReference {
            reference: workspace,
            known: event
                .payload
                .get("workspace_known")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        });
    }
    for path in event.payload_strings("touched_files") {
        add_touched_file(projection, path);
    }
}

fn extract_event_model_binding(event: &SourceEvent) -> RunModelBinding {
    let mut incoming = RunModelBinding::default();
    let non_empty = |opt: &Option<String>| -> Option<String> {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    if let Some(ref b) = event.inference_binding {
        incoming.provider = non_empty(&b.provider);
        incoming.model = non_empty(&b.model);
        incoming.account = non_empty(&b.account);
        incoming.reasoning_effort = non_empty(&b.reasoning_effort);
        incoming.egress_scope = non_empty(&b.egress_scope);
        incoming.config_revision = non_empty(&b.config_revision);
        incoming.model_version = non_empty(&b.model_version);
        incoming.model_digest = non_empty(&b.model_digest);
        incoming.endpoint_host = non_empty(&b.endpoint_host);
        incoming.context_window = b.context_window;
        incoming.supports_tools = b.supports_tools;
        incoming.quantization = non_empty(&b.quantization);
        incoming.parameter_size = non_empty(&b.parameter_size);
        incoming.family = non_empty(&b.family);
        incoming.modalities = b
            .modalities
            .iter()
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect();
        incoming.backend_kind = non_empty(&b.backend_kind);
        incoming.backend_version = non_empty(&b.backend_version);
        incoming.supports_streaming = b.supports_streaming;
        incoming.max_output_tokens = b.max_output_tokens;
    }
    if let Some(v) = event
        .payload_string("provider")
        .or_else(|| event.payload_string("provider_name"))
    {
        incoming.provider = Some(v);
    }
    if let Some(v) = event.payload_string("model") {
        incoming.model = Some(v);
    }
    if let Some(v) = event.payload_string("account") {
        incoming.account = Some(v);
    }
    if let Some(v) = event.payload_string("reasoning_effort") {
        incoming.reasoning_effort = Some(v);
    }
    if let Some(v) = event.payload_string("egress_scope") {
        incoming.egress_scope = Some(v);
    }
    if let Some(v) = event.payload_string("config_revision") {
        incoming.config_revision = Some(v);
    }
    if let Some(v) = event.payload_string("model_version") {
        incoming.model_version = Some(v);
    }
    if let Some(v) = event.payload_string("model_digest") {
        incoming.model_digest = Some(v);
    }
    if let Some(v) = event.payload_string("endpoint_host") {
        incoming.endpoint_host = Some(v);
    }
    if let Some(v) = event.payload.get("context_window").and_then(Value::as_u64) {
        incoming.context_window = Some(v);
    }
    if let Some(v) = event.payload.get("supports_tools").and_then(Value::as_bool) {
        incoming.supports_tools = Some(v);
    }
    if let Some(v) = event.payload_string("quantization") {
        incoming.quantization = Some(v);
    }
    if let Some(v) = event.payload_string("parameter_size") {
        incoming.parameter_size = Some(v);
    }
    if let Some(v) = event.payload_string("family") {
        incoming.family = Some(v);
    }
    let payload_mods = event.payload_strings("modalities");
    if !payload_mods.is_empty() {
        incoming.modalities = payload_mods;
    }
    if let Some(v) = event.payload_string("backend_kind") {
        incoming.backend_kind = Some(v);
    }
    if let Some(v) = event.payload_string("backend_version") {
        incoming.backend_version = Some(v);
    }
    if let Some(v) = event
        .payload
        .get("supports_streaming")
        .and_then(Value::as_bool)
    {
        incoming.supports_streaming = Some(v);
    }
    if let Some(v) = event
        .payload
        .get("max_output_tokens")
        .and_then(Value::as_u64)
    {
        incoming.max_output_tokens = Some(v);
    }
    incoming
}

fn apply_incoming_model_binding(current: &mut RunModelBinding, incoming: &RunModelBinding) {
    if current.is_model_swap(incoming) {
        // When model identity swaps, clear stale per-model metadata from the previous model
        // while keeping provider/egress/endpoint only if the incoming event omitted them.
        let prev_provider = current.provider.clone();
        let prev_egress = current.egress_scope.clone();
        let prev_endpoint = current.endpoint_host.clone();
        let prev_backend_kind = current.backend_kind.clone();
        let prev_backend_version = current.backend_version.clone();
        *current = incoming.clone();
        if current.provider.is_none() {
            current.provider = prev_provider;
        }
        if current.egress_scope.is_none() {
            current.egress_scope = prev_egress;
        }
        if current.endpoint_host.is_none() {
            current.endpoint_host = prev_endpoint;
        }
        if current.backend_kind.is_none() {
            current.backend_kind = prev_backend_kind;
        }
        if current.backend_version.is_none() {
            current.backend_version = prev_backend_version;
        }
        return;
    }

    if incoming.provider.is_some() {
        current.provider = incoming.provider.clone();
    }
    if incoming.model.is_some() {
        current.model = incoming.model.clone();
    }
    if incoming.account.is_some() {
        current.account = incoming.account.clone();
    }
    if incoming.reasoning_effort.is_some() {
        current.reasoning_effort = incoming.reasoning_effort.clone();
    }
    if incoming.egress_scope.is_some() {
        current.egress_scope = incoming.egress_scope.clone();
    }
    if incoming.config_revision.is_some() {
        current.config_revision = incoming.config_revision.clone();
    }
    if incoming.model_version.is_some() {
        current.model_version = incoming.model_version.clone();
    }
    if incoming.model_digest.is_some() {
        current.model_digest = incoming.model_digest.clone();
    }
    if incoming.endpoint_host.is_some() {
        current.endpoint_host = incoming.endpoint_host.clone();
    }
    if incoming.context_window.is_some() {
        current.context_window = incoming.context_window;
    }
    if incoming.supports_tools.is_some() {
        current.supports_tools = incoming.supports_tools;
    }
    if incoming.quantization.is_some() {
        current.quantization = incoming.quantization.clone();
    }
    if incoming.parameter_size.is_some() {
        current.parameter_size = incoming.parameter_size.clone();
    }
    if incoming.family.is_some() {
        current.family = incoming.family.clone();
    }
    if !incoming.modalities.is_empty() {
        current.modalities = incoming.modalities.clone();
    }
    if incoming.backend_kind.is_some() {
        current.backend_kind = incoming.backend_kind.clone();
    }
    if incoming.backend_version.is_some() {
        current.backend_version = incoming.backend_version.clone();
    }
    if incoming.supports_streaming.is_some() {
        current.supports_streaming = incoming.supports_streaming;
    }
    if incoming.max_output_tokens.is_some() {
        current.max_output_tokens = incoming.max_output_tokens;
    }
}

fn add_touched_file(projection: &mut IntentProjection, path: String) {
    if !path.is_empty() && !projection.custody.touched_files.contains(&path) {
        projection.custody.touched_files.push(path);
    }
}

fn is_external_blocker_kind(kind: &str) -> bool {
    matches!(
        kind,
        "external"
            | "external_blocker"
            | "external_prerequisite"
            | "credentials"
            | "auth_required"
            | "access_denied"
            | "missing_dependency"
            | "upstream_unavailable"
            | "quota"
            | "quota_exhausted"
            | "environment_prerequisite"
    )
}

fn is_denied_operation_kind(kind: &str) -> bool {
    matches!(
        kind,
        "denied"
            | "denied_or_invalid_operation"
            | "policy_denied"
            | "invalid_operation"
            | "contract_weakening"
            | "forbidden"
            | "unauthorized"
    )
}

fn upsert_external_blocker(projection: &mut IntentProjection, blocker: ExternalBlockerRecord) {
    if let Some(existing) = projection
        .external_blockers
        .iter_mut()
        .find(|item| item.blocker_id == blocker.blocker_id)
    {
        *existing = blocker;
    } else {
        projection.external_blockers.push(blocker);
    }
}

fn push_bounded_event(projection: &mut IntentProjection, observed: ObservedEvent) {
    projection.events.push(observed);
    if projection.events.len() > MAX_OBSERVED_EVENTS {
        let excess = projection.events.len() - MAX_OBSERVED_EVENTS;
        projection.events.drain(0..excess);
    }
}

fn push_conversation_turn(projection: &mut IntentProjection, turn: ConversationTurn) {
    projection.conversation.push(turn);
    if projection.conversation.len() > MAX_CONVERSATION_TURNS {
        let excess = projection.conversation.len() - MAX_CONVERSATION_TURNS;
        projection.conversation.drain(0..excess);
    }
}

fn summarize_line(text: &str, max_chars: usize) -> String {
    let first_line = text.lines().next().unwrap_or(text).trim();
    let mut chars = first_line.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

fn add_activity(
    projection: &mut IntentProjection,
    event: &SourceEvent,
    text: &str,
    meaningful: bool,
) {
    let safe_text = strip_private_prompt_and_reasoning(text);
    projection.recent_activity.push(Activity {
        event_id: event.event_id.clone(),
        timestamp: event.source_timestamp.clone(),
        text: if safe_text.is_empty() {
            text.to_string()
        } else {
            safe_text
        },
        meaningful,
    });
    if projection.recent_activity.len() > MAX_RECENT_ACTIVITY {
        let excess = projection.recent_activity.len() - MAX_RECENT_ACTIVITY;
        projection.recent_activity.drain(0..excess);
    }
}

fn refresh_derived_state(projection: &mut IntentProjection) {
    // Recompute authoritative proof state truthfully on every transition.
    let proof_commit_mismatch = projection
        .custody
        .proof
        .commit_sha
        .as_deref()
        .zip(projection.commit_sha.as_deref())
        .is_some_and(|(proof_sha, head_sha)| proof_sha != head_sha);
    let validation_commit_mismatch = projection
        .custody
        .validation
        .commit_sha
        .as_deref()
        .zip(projection.commit_sha.as_deref())
        .is_some_and(|(val_sha, head_sha)| val_sha != head_sha);

    if projection.custody.validation.state == EvidenceState::Conflicting
        || projection.custody.proof.state == EvidenceState::Conflicting
        || projection.custody.validation.state == EvidenceState::Failed
        || projection.custody.proof.state == EvidenceState::Failed
    {
        projection.proof_state = AuthoritativeProofState::Blocked;
    } else if projection.proof_stale_vs_head
        || (projection.custody.proof.state == EvidenceState::Passed
            && projection.custody.proof.source == Some(SourceType::Decapod)
            && (proof_commit_mismatch || validation_commit_mismatch))
    {
        projection.proof_state = AuthoritativeProofState::Historical;
    } else if projection.custody.proof.state == EvidenceState::Passed
        && projection.custody.proof.source == Some(SourceType::Decapod)
        && projection.custody.validation.state == EvidenceState::Passed
        && projection.custody.validation.source == Some(SourceType::Decapod)
    {
        projection.proof_state = AuthoritativeProofState::VerifiedCurrent;
    } else if (projection.custody.proof.state == EvidenceState::Passed
        && projection.custody.proof.source != Some(SourceType::Decapod))
        || (projection.custody.validation.state == EvidenceState::Passed
            && projection.custody.validation.source != Some(SourceType::Decapod))
    {
        projection.proof_state = AuthoritativeProofState::ClaimedUnverified;
    } else if matches!(
        projection.status,
        IntentStatus::Blocked
            | IntentStatus::ExternalBlocker
            | IntentStatus::DeniedOrInvalidOperation
    ) {
        projection.proof_state = AuthoritativeProofState::Blocked;
    } else if projection.proof_state == AuthoritativeProofState::VerifiedCurrent {
        // Never allow verified_current without current Decapod validation + proof.
        projection.proof_state = AuthoritativeProofState::Incomplete;
    }

    if matches!(projection.freshness, SourceFreshness::Stale { .. }) {
        projection.status = IntentStatus::Stale;
        projection.attention = Attention::StaleSource;
        projection.pr_ready = false;
        projection.operational_state = derive_operational_state(projection);
        return;
    }
    if matches!(projection.freshness, SourceFreshness::Unavailable { .. }) {
        projection.status = IntentStatus::Unavailable;
        projection.attention = Attention::AuthorityUnavailable;
        projection.pr_ready = false;
        projection.operational_state = derive_operational_state(projection);
        return;
    }
    if projection.custody.validation.state == EvidenceState::Conflicting
        || projection.custody.proof.state == EvidenceState::Conflicting
    {
        projection.status = IntentStatus::Conflicting;
        projection.attention = Attention::SourceConflict;
        projection.authority = AuthorityState::Conflicting;
        projection.pr_ready = false;
        projection.operational_state = derive_operational_state(projection);
        return;
    }
    if projection.custody.validation.state == EvidenceState::Failed {
        projection.status = IntentStatus::Failed;
        projection.attention = Attention::ValidationFailure;
        projection.pr_ready = false;
        projection.operational_state = derive_operational_state(projection);
        return;
    }
    if projection.custody.proof.state == EvidenceState::Failed {
        projection.status = IntentStatus::Failed;
        projection.attention = Attention::ProofFailure;
        projection.pr_ready = false;
        projection.operational_state = derive_operational_state(projection);
        return;
    }

    let decapod_validation = projection.custody.validation.state == EvidenceState::Passed
        && projection.custody.validation.source == Some(SourceType::Decapod);
    let decapod_proof = projection.custody.proof.state == EvidenceState::Passed
        && projection.custody.proof.source == Some(SourceType::Decapod);
    let canonical_delivery = projection.validation_receipt.as_ref().is_some_and(|rcpt| {
        rcpt.is_authoritative_delivery(
            projection.repo_id.as_deref(),
            projection.custody.decapod_session_id.as_deref(),
            Some(projection.intent_id.as_str()),
            projection.commit_sha.as_deref(),
            projection.accepted_rev.as_deref(),
        )
    });

    if decapod_validation
        && decapod_proof
        && projection.proof_state == AuthoritativeProofState::VerifiedCurrent
        && !projection.proof_stale_vs_head
        && projection.authority == AuthorityState::Confirmed
        && !projection.has_unresolved_external_blocker()
        && !matches!(
            projection.status,
            IntentStatus::HandedOff
                | IntentStatus::Interrupted
                | IntentStatus::Blocked
                | IntentStatus::ExternalBlocker
                | IntentStatus::DeniedOrInvalidOperation
                | IntentStatus::Completed
        )
    {
        if canonical_delivery {
            projection.pr_ready = true;
            projection.status = IntentStatus::VerifiedDelivery;
        } else {
            projection.pr_ready = false;
            projection.status = IntentStatus::ReadyForReview;
        }
        projection.attention = Attention::None;
    } else {
        projection.pr_ready = false;
        if matches!(
            projection.status,
            IntentStatus::ReadyForReview | IntentStatus::VerifiedDelivery
        ) && (projection.proof_state != AuthoritativeProofState::VerifiedCurrent
            || projection.has_unresolved_external_blocker())
        {
            // Historical, incomplete proof, or unresolved external blocker demotes readiness.
            projection.status = if projection.has_unresolved_external_blocker() {
                IntentStatus::ExternalBlocker
            } else {
                IntentStatus::WaitingForEvidence
            };
            projection.attention = if projection.has_unresolved_external_blocker() {
                Attention::ExternalBlocker
            } else if projection.proof_state == AuthoritativeProofState::Historical {
                Attention::StaleSource
            } else {
                Attention::EvidenceRequired
            };
        }
    }

    projection.operational_state = derive_operational_state(projection);
}

fn derive_operational_state(projection: &IntentProjection) -> OperationalState {
    if projection.is_verified_delivery() && projection.status == IntentStatus::VerifiedDelivery {
        return OperationalState::VerifiedDelivery;
    }
    if projection.status == IntentStatus::Completed {
        return OperationalState::ReadOnlyCompleted;
    }
    if projection.status == IntentStatus::Interrupted {
        return OperationalState::PausedOrCancelled;
    }
    if projection.status == IntentStatus::DeniedOrInvalidOperation
        || projection.attention == Attention::DeniedOrInvalidOperation
    {
        return OperationalState::DeniedOrInvalidOperation;
    }
    if projection.status == IntentStatus::ExternalBlocker
        || projection.attention == Attention::ExternalBlocker
        || projection.has_unresolved_external_blocker()
    {
        return OperationalState::ExternalBlocker;
    }
    if projection.status == IntentStatus::AuthoritativePendingProof
        || projection.custody.proof.state == EvidenceState::Pending
        || projection.custody.validation.state == EvidenceState::Pending
    {
        return OperationalState::AuthoritativePendingProof;
    }
    if projection.status == IntentStatus::AutonomousRepair
        || projection.automated_remediation_active
    {
        return OperationalState::AutonomousRepair;
    }
    OperationalState::Observing
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::SourceEvent;
    use serde_json::json;

    fn event(id: &str, kind: &str, source: SourceType) -> SourceEvent {
        SourceEvent::new(id, kind, "2026-07-21T00:00:00Z", source, "intent/test")
    }

    fn timed_event(id: &str, kind: &str, ts: &str, source: SourceType) -> SourceEvent {
        SourceEvent::new(id, kind, ts, source, "intent/test")
    }

    #[test]
    fn local_ready_does_not_become_authoritative() {
        let state = Reducer::new().reduce([event("1", "ready", SourceType::Pincher)]);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.status, IntentStatus::WaitingForEvidence);
        assert_eq!(intent.authority, AuthorityState::ObservedOnly);
        assert!(!intent.has_authoritative_ready_evidence());
    }

    #[test]
    fn pincher_validation_plus_decapod_proof_cannot_become_ready_for_review() {
        let events = vec![
            timed_event(
                "1",
                "validation.passed",
                "2026-12-05T10:00:01Z",
                SourceType::Pincher,
            )
            .with_payload(json!({"validation_id": "v1"})),
            timed_event(
                "2",
                "proof.verified",
                "2026-12-05T10:00:02Z",
                SourceType::Decapod,
            )
            .with_payload(json!({"proof_id": "p1"})),
            timed_event(
                "3",
                "run.ready",
                "2026-12-05T10:00:03Z",
                SourceType::Pincher,
            ),
        ];
        let state = Reducer::new().reduce(events);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.status, IntentStatus::WaitingForEvidence);
        assert_eq!(intent.attention, Attention::EvidenceRequired);
        assert!(!intent.has_authoritative_ready_evidence());
    }

    #[test]
    fn validation_retry_with_distinct_id_recovers_cleanly_and_retains_history() {
        let events = vec![
            timed_event(
                "1",
                "validation.failed",
                "2026-12-05T10:00:01Z",
                SourceType::Decapod,
            )
            .with_payload(json!({"validation_id": "v1", "errors": ["clippy failed"]})),
            timed_event(
                "2",
                "validation.started",
                "2026-12-05T10:01:00Z",
                SourceType::Pincher,
            )
            .with_payload(json!({"validation_id": "v2"})),
            timed_event(
                "3",
                "validation.passed",
                "2026-12-05T10:01:30Z",
                SourceType::Decapod,
            )
            .with_payload(json!({"validation_id": "v2"})),
        ];
        let state = Reducer::new().reduce(events);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.custody.validation.state, EvidenceState::Passed);
        assert_eq!(intent.custody.validation.reference.as_deref(), Some("v2"));
        assert_ne!(intent.status, IntentStatus::Conflicting);
        assert!(
            intent
                .validation_history
                .iter()
                .any(|h| h.state == EvidenceState::Failed
                    && h.validation_id.as_deref() == Some("v1"))
        );
    }

    #[test]
    fn opposing_verdicts_for_same_validation_id_or_commit_flag_conflict() {
        let same_id_events = vec![
            timed_event(
                "1",
                "validation.failed",
                "2026-12-05T10:00:01Z",
                SourceType::Decapod,
            )
            .with_payload(json!({"validation_id": "v1"})),
            timed_event(
                "2",
                "validation.passed",
                "2026-12-05T10:00:05Z",
                SourceType::Decapod,
            )
            .with_payload(json!({"validation_id": "v1"})),
        ];
        let state = Reducer::new().reduce(same_id_events);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.status, IntentStatus::Conflicting);
        assert_eq!(intent.attention, Attention::SourceConflict);

        let same_commit_events = vec![
            timed_event(
                "1",
                "validation.failed",
                "2026-12-05T10:00:01Z",
                SourceType::Decapod,
            )
            .with_payload(json!({"validation_id": "v1", "commit_sha": "abc123"})),
            timed_event(
                "2",
                "validation.passed",
                "2026-12-05T10:00:05Z",
                SourceType::Pincher,
            )
            .with_payload(json!({"validation_id": "v2", "commit_sha": "abc123"})),
        ];
        let state2 = Reducer::new().reduce(same_commit_events);
        let intent2 = state2.projection("intent/test").expect("projection");
        assert_eq!(intent2.status, IntentStatus::Conflicting);
        assert_eq!(intent2.attention, Attention::SourceConflict);
    }

    #[test]
    fn assistant_deltas_aggregate_into_single_turn_without_activity_spam() {
        let events = vec![
            timed_event(
                "1",
                "assistant.delta",
                "2026-12-05T10:00:01Z",
                SourceType::Pincher,
            )
            .with_sequence(1)
            .with_payload(json!({"turn_id": "t1", "delta": "Checking "})),
            timed_event(
                "2",
                "assistant.delta",
                "2026-12-05T10:00:01Z",
                SourceType::Pincher,
            )
            .with_sequence(2)
            .with_payload(json!({"turn_id": "t1", "delta": "custody."})),
            timed_event(
                "3",
                "assistant.message",
                "2026-12-05T10:00:02Z",
                SourceType::Pincher,
            )
            .with_sequence(3)
            .with_payload(json!({"turn_id": "t1", "content": "Checking custody."})),
        ];
        let state = Reducer::new().reduce(events);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.conversation.len(), 1);
        assert_eq!(intent.conversation[0].content, "Checking custody.");
        assert!(!intent.conversation[0].streaming);
        assert_eq!(intent.recent_activity.len(), 1);
    }

    #[test]
    fn action_denied_and_legacy_approval_do_not_create_waiting_for_human_gate() {
        let events = vec![
            timed_event("1", "run.started", "2026-12-05T10:00:01Z", SourceType::Pincher)
                .with_transport("jsonl")
                .with_payload(json!({"branch": "agent/a", "commit_sha": "deadbeef"})),
            timed_event("2", "action.denied", "2026-12-05T10:00:02Z", SourceType::Decapod)
                .with_payload(json!({"tool": "git_push", "reason": "validation required", "policy_ref": "gate.validation"})),
        ];
        let state = Reducer::new().reduce(events);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.branch.as_deref(), Some("agent/a"));
        assert_eq!(intent.transport.as_deref(), Some("jsonl"));
        assert_eq!(intent.commit_sha.as_deref(), Some("deadbeef"));
        assert_eq!(intent.denied_actions.len(), 1);
        assert_eq!(intent.denied_actions[0].tool.as_deref(), Some("git_push"));
        assert_eq!(intent.status, IntentStatus::DeniedOrInvalidOperation);
        assert_eq!(
            intent.operational_state,
            OperationalState::DeniedOrInvalidOperation
        );
        assert_eq!(intent.attention, Attention::DeniedOrInvalidOperation);

        // Legacy approval.requested for contract transition projects as autonomous_repair (no human gate).
        let legacy = vec![
            timed_event(
                "3",
                "approval.requested",
                "2026-12-05T10:00:03Z",
                SourceType::Pincher,
            )
            .with_payload(json!({
                "decision_id": "dec-1",
                "decision_kind": "repository_contract_transition",
                "scope": "repo.pr-readiness.v1",
                "consent_channel": "local_webauthn",
                "reason": "Additive proof check"
            })),
        ];
        let legacy_state = Reducer::new().reduce(legacy);
        let legacy_intent = legacy_state.projection("intent/test").expect("legacy");
        assert_eq!(
            legacy_intent.operational_state,
            OperationalState::AutonomousRepair
        );
        assert_eq!(legacy_intent.attention, Attention::None);
        assert_eq!(legacy_intent.contract_transitions.len(), 1);
    }

    #[test]
    fn conflicting_validation_is_visible() {
        let mut passed = event("1", "validation.passed", SourceType::Decapod);
        passed.payload = json!({"validation_id":"v1"});
        let mut failed = event("2", "validation.failed", SourceType::Decapod);
        failed.payload = json!({"errors":["gate failed"]});
        let state = Reducer::new().reduce([passed, failed]);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.status, IntentStatus::Conflicting);
        assert_eq!(intent.attention, Attention::SourceConflict);
    }

    #[test]
    fn replay_is_deterministic_and_duplicate_events_are_idempotent() {
        let first = event("2", "work.started", SourceType::Pincher).with_run("run-2");
        let second = event("1", "work.progress", SourceType::Pincher);
        let ordered = Reducer::new().reduce([first.clone(), second.clone()]);
        let replayed = Reducer::new().reduce([second, first.clone(), first]);
        assert_eq!(ordered.projections(), replayed.projections());
        assert_eq!(replayed.seen_event_count(), 2);
    }

    #[test]
    fn unknown_events_are_preserved_without_becoming_success() {
        let state = Reducer::new().reduce([event("1", "future.phase.v4", SourceType::Pincher)]);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.unknown_events.len(), 1);
        assert_ne!(intent.status, IntentStatus::ReadyForReview);
    }

    #[test]
    fn stale_and_unavailable_sources_remain_visible() {
        let stale = event("1", "source.stale", SourceType::Pincher)
            .with_freshness(SourceFreshness::Stale { age_seconds: 9 });
        let unavailable = event("2", "source.unavailable", SourceType::Decapod).with_freshness(
            SourceFreshness::Unavailable {
                reason: "timeout".to_string(),
            },
        );
        let stale_state = Reducer::new().reduce([stale]);
        let unavailable_state = Reducer::new().reduce([unavailable]);
        assert_eq!(
            stale_state
                .projection("intent/test")
                .expect("projection")
                .status,
            IntentStatus::Stale
        );
        assert_eq!(
            unavailable_state
                .projection("intent/test")
                .expect("projection")
                .authority,
            AuthorityState::Unavailable
        );
    }

    #[test]
    fn custody_ids_survive_projection() {
        let event = event("1", "work.started", SourceType::Pincher)
            .with_run("run-1")
            .with_session("session-1")
            .with_agent("agent-1")
            .with_todo("todo-1")
            .with_work_unit("workunit-1");
        let state = Reducer::new().reduce([event]);
        let custody = &state.projection("intent/test").expect("projection").custody;
        assert_eq!(custody.run_id.as_deref(), Some("run-1"));
        assert_eq!(custody.decapod_session_id.as_deref(), Some("session-1"));
        assert_eq!(custody.agent_id.as_deref(), Some("agent-1"));
        assert_eq!(
            custody.todo.as_ref().map(|todo| todo.id.as_str()),
            Some("todo-1")
        );
        assert_eq!(custody.work_unit_id.as_deref(), Some("workunit-1"));
    }

    #[test]
    fn failure_causes_remain_inspectable() {
        let mut failed = event("1", "failed", SourceType::Pincher);
        failed.payload = json!({"cause":"provider exited"});
        let state = Reducer::new().reduce([failed]);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.status, IntentStatus::Failed);
        assert!(
            intent
                .custody
                .blockers
                .iter()
                .any(|blocker| blocker.cause == "provider exited")
        );
    }
}
