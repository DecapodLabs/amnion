use crate::actions::{
    ActionAckStatus, ActionOperation, ActionReceiptAck, PendingActionRequest, ReceiptAckLedger,
    ReceiptAckOutcome,
};
use crate::events::{
    ProviderErrorDisposition, ProviderErrorEvent, RequestMode, RunModelBinding, SelectionContext,
    SelectionEntityKind, SelectionProvenance, SourceEvent, SourceFreshness, SourceType,
    parse_iso8601_unix_seconds, timestamp_is_plausible,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_RECENT_ACTIVITY: usize = 30;
const MAX_OBSERVED_EVENTS: usize = 256;
const MAX_CONVERSATION_TURNS: usize = 128;
const MAX_INBOX_ITEMS: usize = 128;
const MAX_ACK_OUTCOMES: usize = 32;
const MAX_PROVIDER_ERRORS: usize = 32;

/// Canonical Decapod validation receipt required before any run may enter `pr_ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalValidationReceipt {
    pub receipt_id: String,
    pub verified: bool,
    pub publication_ready: bool,
    pub candidate_sha: String,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub receipt_sha256: Option<String>,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub source: Option<SourceType>,
}

impl CanonicalValidationReceipt {
    /// Returns `true` ONLY when this receipt is canonical Decapod-verified,
    /// explicitly marked `publication_ready`, and bound to the exact current HEAD SHA.
    pub fn is_authoritatively_pr_ready(&self, current_head_sha: Option<&str>) -> bool {
        if !self.verified || !self.publication_ready {
            return false;
        }
        if self.source != Some(SourceType::Decapod) {
            return false;
        }
        if self.receipt_id.trim().is_empty() || self.candidate_sha.trim().is_empty() {
            return false;
        }
        let expected_head = current_head_sha.or(self.head_sha.as_deref());
        match expected_head {
            Some(head) if !head.trim().is_empty() => self.candidate_sha == head,
            _ => false,
        }
    }
}

/// Fine-grained attention kind distinguishing genuine human decisions, validation
/// failures, denied actions, and provider failures from ordinary agent activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionKind {
    HumanDecision,
    ValidationFailure,
    DeniedAction,
    ProviderError,
    AutomatedRemediation,
    StaleEvidence,
    UnavailableSource,
    Advisory,
}

impl AttentionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HumanDecision => "human_decision",
            Self::ValidationFailure => "validation_failure",
            Self::DeniedAction => "denied_action",
            Self::ProviderError => "provider_error",
            Self::AutomatedRemediation => "automated_remediation",
            Self::StaleEvidence => "stale_evidence",
            Self::UnavailableSource => "unavailable_source",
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

/// Explicit portfolio-wide attention categories without fabricated priority scores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttentionCategory {
    HumanDecisionRequired,
    AutomatedRemediation,
    StaleEvidence,
    UnavailableSource,
    Advisory,
}

impl AttentionCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::HumanDecisionRequired => "Human decision required",
            Self::AutomatedRemediation => "Automated remediation",
            Self::StaleEvidence => "Stale evidence",
            Self::UnavailableSource => "Unavailable source",
            Self::Advisory => "Advisory",
        }
    }

    pub fn text_badge(self) -> &'static str {
        match self {
            Self::HumanDecisionRequired => "[HUMAN]",
            Self::AutomatedRemediation => "[AUTO]",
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
    pub actionable_by_human: bool,
}

/// Bounded cross-repository attention inbox.
///
/// Deduplicates repeated observations by `canonical_decision_id` (or
/// `repo_id:run_id:kind:decision_id`) and explicitly separates human decisions,
/// validation failures, denied actions, automated remediation, stale evidence,
/// unavailable sources, and advisory items from ordinary agent activity.
/// Never fabricates priority scores, progress percentages, or aggregate success metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AttentionInbox {
    pub items: Vec<AttentionItem>,
    pub truncated_count: usize,
    pub repo_count: usize,
    pub human_decision_count: usize,
    pub validation_failure_count: usize,
    pub denied_action_count: usize,
    pub automated_remediation_count: usize,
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

            // 1. Open or revoked human decisions.
            for dec in &proj.pending_decisions {
                if !dec.state.is_open() {
                    continue;
                }
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::HumanDecision,
                    Some(&dec.decision_id),
                );
                let canonical = dec
                    .canonical_decision_id
                    .clone()
                    .unwrap_or_else(|| dedupe_key.clone());
                let reason = if dec.state == DecisionState::Revoked {
                    format!("Revoked decision requires fresh authority: {}", dec.reason)
                } else {
                    dec.reason.clone()
                };
                upsert_inbox_item(
                    &mut by_key,
                    canonical.clone(),
                    AttentionItem {
                        canonical_decision_id: canonical,
                        dedupe_key,
                        kind: AttentionKind::HumanDecision,
                        category: AttentionCategory::HumanDecisionRequired,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(dec.decision_id.clone()),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason,
                        proof_state: proj.proof_state,
                        source_types: vec![dec.source.clone()],
                        observation_count: 1,
                        first_observed_at: dec.requested_at.clone(),
                        last_observed_at: dec.requested_at.clone(),
                        actionable_by_human: true,
                    },
                );
            }

            // 2. Automated remediation (non-human self-repair in progress).
            if proj.automated_remediation_active {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::AutomatedRemediation,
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
                        kind: AttentionKind::AutomatedRemediation,
                        category: AttentionCategory::AutomatedRemediation,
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
                            .unwrap_or_else(|| "Automated remediation in progress".to_string()),
                        proof_state: proj.proof_state,
                        source_types: vec![default_source.clone()],
                        observation_count: 1,
                        first_observed_at: observed_at.clone(),
                        last_observed_at: observed_at.clone(),
                        actionable_by_human: false,
                    },
                );
            }

            // 3. Stale or historical evidence.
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
                        actionable_by_human: false,
                    },
                );
            }

            // 4. Unavailable or unsupported source.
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
                        actionable_by_human: false,
                    },
                );
            }

            // 5. Typed provider errors surfaced without silent fallback.
            if let Some(ref err) = proj.last_provider_error {
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::ProviderError,
                    Some(err.disposition.as_str()),
                );
                let needs_human = err.disposition.requires_human_intervention();
                let category = if needs_human {
                    AttentionCategory::HumanDecisionRequired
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
                        actionable_by_human: needs_human,
                    },
                );
            }

            // 6. Denied actions (deduplicated per repo_id:run_id:denied_action:target).
            for denied in &proj.denied_actions {
                let target = denied.tool.as_deref().unwrap_or(&denied.action);
                let dedupe_key = AttentionNotificationPolicy::dedupe_key(
                    &repo_id,
                    proj.custody.run_id.as_deref(),
                    AttentionKind::DeniedAction,
                    Some(target),
                );
                upsert_inbox_item(
                    &mut by_key,
                    dedupe_key.clone(),
                    AttentionItem {
                        canonical_decision_id: dedupe_key.clone(),
                        dedupe_key,
                        kind: AttentionKind::DeniedAction,
                        category: AttentionCategory::HumanDecisionRequired,
                        repo_id: repo_id.clone(),
                        intent_id: proj.intent_id.clone(),
                        run_id: proj.custody.run_id.clone(),
                        decision_id: Some(target.to_string()),
                        subject_rev: proj
                            .commit_sha
                            .clone()
                            .or_else(|| proj.accepted_rev.clone()),
                        title: title.clone(),
                        reason: format!("Action denied ({target}): {}", denied.reason),
                        proof_state: proj.proof_state,
                        source_types: vec![denied.source.clone()],
                        observation_count: 1,
                        first_observed_at: denied.timestamp.clone(),
                        last_observed_at: denied.timestamp.clone(),
                        actionable_by_human: true,
                    },
                );
            }

            // 7. Genuine human blockers/validation failures/conflicts/interruption/handoffs
            //    (when not under automated remediation).
            let needs_human_intervention = matches!(
                proj.attention,
                Attention::Blocked
                    | Attention::Interrupted
                    | Attention::ValidationFailure
                    | Attention::ProofFailure
                    | Attention::HandoffDecision
                    | Attention::SourceConflict
                    | Attention::CustodyMissing
            );
            if needs_human_intervention && !proj.automated_remediation_active {
                let kind = if proj.attention == Attention::ValidationFailure
                    || proj.custody.validation.state == EvidenceState::Failed
                {
                    AttentionKind::ValidationFailure
                } else {
                    AttentionKind::HumanDecision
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
                                category: AttentionCategory::HumanDecisionRequired,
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
                                actionable_by_human: true,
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
                            category: AttentionCategory::HumanDecisionRequired,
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
                            actionable_by_human: true,
                        },
                    );
                }
            }

            // 8. Advisory items (unverified local claims, explicit advisories).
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
                        reason: "Local completion/proof claim awaits authoritative Decapod receipt"
                            .to_string(),
                        proof_state: proj.proof_state,
                        source_types: vec![default_source.clone()],
                        observation_count: 1,
                        first_observed_at: observed_at.clone(),
                        last_observed_at: observed_at.clone(),
                        actionable_by_human: false,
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
                        actionable_by_human: false,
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
                AttentionCategory::HumanDecisionRequired => inbox.human_decision_count += 1,
                AttentionCategory::AutomatedRemediation => inbox.automated_remediation_count += 1,
                AttentionCategory::StaleEvidence => inbox.stale_evidence_count += 1,
                AttentionCategory::UnavailableSource => inbox.unavailable_source_count += 1,
                AttentionCategory::Advisory => inbox.advisory_count += 1,
            }
            match item.kind {
                AttentionKind::ValidationFailure => inbox.validation_failure_count += 1,
                AttentionKind::DeniedAction => inbox.denied_action_count += 1,
                _ => {}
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
        // Authoritative human authority requirement is never silently downgraded.
        if incoming.category < existing.category {
            existing.category = incoming.category;
            existing.actionable_by_human = incoming.actionable_by_human;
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
    WaitingApproval,
    Blocked,
    Interrupted,
    Failed,
    ProofPending,
    WaitingForEvidence,
    Completed,
    ReadyForReview,
    PrReady,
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
            Self::WaitingApproval => "Waiting for approval",
            Self::Blocked => "Blocked",
            Self::Interrupted => "Interrupted",
            Self::Failed => "Failed",
            Self::ProofPending => "Proof pending",
            Self::WaitingForEvidence => "Ready observed; evidence missing",
            Self::Completed => "Completed (read-only)",
            Self::ReadyForReview => "Ready for review",
            Self::PrReady => "PR ready (canonical receipt)",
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
            Self::WaitingApproval => "[!APR]",
            Self::Blocked => "[!BLK]",
            Self::Interrupted => "[||]",
            Self::Failed => "[!ERR]",
            Self::ProofPending => "[PRF]",
            Self::WaitingForEvidence => "[!EVD]",
            Self::Completed => "[DONE]",
            Self::ReadyForReview => "[OK]",
            Self::PrReady => "[PR:OK]",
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
    Approval,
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
            Self::Approval => "Needs your decision",
            Self::Blocked => "Blocked",
            Self::Interrupted => "Interrupted (resume or inspect)",
            Self::ValidationFailure => "Validation failed",
            Self::ProofFailure => "Proof failed",
            Self::HandoffDecision => "Needs handoff decision",
            Self::SourceConflict => "Source conflict",
            Self::AuthorityUnavailable => "Authority unavailable",
            Self::StaleSource => "Source is stale",
            Self::CustodyMissing => "Custody is incomplete",
            Self::EvidenceRequired => "Needs authoritative evidence",
            Self::UnsupportedSource => "Unsupported source event",
        }
    }

    pub fn requires_human(&self) -> bool {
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
pub struct ApprovalReference {
    pub id: String,
    pub state: String,
    pub source: SourceType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionState {
    Pending,
    ObservedGranted,
    ObservedDenied,
    Granted,
    Denied,
    Revoked,
    Responded,
}

impl DecisionState {
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Pending | Self::ObservedGranted | Self::Revoked)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ObservedGranted => "observed-granted (unconfirmed)",
            Self::ObservedDenied => "observed-denied",
            Self::Granted => "granted (Decapod)",
            Self::Denied => "denied (Decapod)",
            Self::Revoked => "revoked (re-approval required)",
            Self::Responded => "responded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDecision {
    pub decision_id: String,
    #[serde(default)]
    pub canonical_decision_id: Option<String>,
    pub decision_kind: String,
    pub reason: String,
    pub options: Vec<String>,
    pub requested_at: String,
    pub state: DecisionState,
    pub comment: Option<String>,
    #[serde(default)]
    pub ack_receipt_id: Option<String>,
    /// Independent consent channel (`"cloud_portal"`, `"local"`, or `"local_webauthn"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_channel: Option<String>,
    /// Propodus Cloud Portal deep link when `consent_channel == "cloud_portal"`
    /// (`<portal_url>/?governance_request=<id>&project_id=<encoded_repo_slug>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_url: Option<String>,
    /// Independent Cloud governance request / transition identifier when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_request_id: Option<String>,
    /// Authoritative Decapod scope bound to this gate (e.g. `repo.pr-readiness.v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Required authority basis / level when declared by Decapod or Pincher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_required: Option<String>,
    pub source: SourceType,
}

impl PendingDecision {
    pub fn is_cloud_portal(&self) -> bool {
        self.consent_channel.as_deref() == Some("cloud_portal")
    }

    pub fn is_local_webauthn_channel(&self) -> bool {
        matches!(
            self.consent_channel.as_deref(),
            Some("local" | "local_webauthn")
        ) || (!self.is_cloud_portal()
            && (self.decision_kind == "repository_contract_transition"
                || self.scope.as_deref() == Some("repo.pr-readiness.v1")))
    }

    pub fn consent_guidance(&self) -> String {
        if self.is_cloud_portal() {
            if let Some(url) = self.consent_url.as_deref().filter(|s| !s.trim().is_empty()) {
                format!(
                    "Cloud Portal approval required: {url} (independent Cloud decision required; bare TUI approval cannot authorize)"
                )
            } else if let Some(req_id) = self
                .cloud_request_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                format!(
                    "Cloud Portal approval required (?governance_request={req_id}); bare TUI approval cannot authorize"
                )
            } else {
                "Cloud Portal approval required; bare TUI approval cannot authorize".to_string()
            }
        } else if self.is_local_webauthn_channel() {
            "Local WebAuthn approval required: run `decapod govern policy request` to obtain a signed passkey/WebAuthn receipt envelope and attach it (bare TUI approval cannot authorize)".to_string()
        } else {
            "Submits receipt only; Decapod/Pincher confirms authoritative state.".to_string()
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Custody {
    pub run_id: Option<String>,
    pub decapod_session_id: Option<String>,
    pub agent_id: Option<String>,
    pub todo: Option<TodoClaim>,
    pub work_unit_id: Option<String>,
    pub workspace: Option<WorkspaceReference>,
    pub touched_files: Vec<String>,
    pub approvals: Vec<ApprovalReference>,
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
            payload: event.payload.clone(),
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
/// configuration, proof readiness, and typed provider error state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub intent_id: String,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub decapod_session_id: Option<String>,
    pub status: IntentStatus,
    pub proof_state: AuthoritativeProofState,
    pub pr_ready: bool,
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
    #[serde(default)]
    pub last_provider_error: Option<ProviderErrorEvent>,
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
    pub model_binding: RunModelBinding,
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
    pub freshness: SourceFreshness,
    pub branch: Option<String>,
    pub transport: Option<String>,
    pub commit_sha: Option<String>,
    pub custody: Custody,
    pub validation_history: Vec<ValidationAttempt>,
    pub denied_actions: Vec<DeniedAction>,
    pub conversation: Vec<ConversationTurn>,
    pub pending_decisions: Vec<PendingDecision>,
    #[serde(default)]
    pub advisories: Vec<AdvisoryNote>,
    #[serde(default)]
    pub ack_outcomes: Vec<ReceiptAckOutcome>,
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
            attention: Attention::None,
            authority: AuthorityState::NotProvided,
            proof_state: AuthoritativeProofState::Incomplete,
            proof_stale_vs_head: false,
            pr_ready: false,
            validation_receipt: None,
            model_binding: RunModelBinding::default(),
            last_provider_error: None,
            provider_errors: Vec::new(),
            automated_remediation_active: false,
            remediation_canonical_id: None,
            remediation_summary: None,
            freshness: SourceFreshness::Unknown,
            branch: None,
            transport: None,
            commit_sha: None,
            custody: Custody::default(),
            validation_history: Vec::new(),
            denied_actions: Vec::new(),
            conversation: Vec::new(),
            pending_decisions: Vec::new(),
            advisories: Vec::new(),
            ack_outcomes: Vec::new(),
            events: Vec::new(),
            unknown_events: Vec::new(),
            diagnostics: Vec::new(),
            recent_activity: Vec::new(),
        }
    }

    pub fn has_authoritative_ready_evidence(&self) -> bool {
        self.custody.validation.state == EvidenceState::Passed
            && self.custody.validation.source == Some(SourceType::Decapod)
            && self.custody.proof.state == EvidenceState::Passed
            && self.custody.proof.source == Some(SourceType::Decapod)
            && self.proof_state == AuthoritativeProofState::VerifiedCurrent
            && !self.proof_stale_vs_head
            && self.authority == AuthorityState::Confirmed
            && !self.has_open_decision()
            && self.attention == Attention::None
    }

    /// True ONLY when an exact canonical `CanonicalValidationReceipt` confirms
    /// `verified == true && publication_ready == true && candidate_sha == head_sha`
    /// alongside current Decapod proof and zero open decisions.
    pub fn is_pr_ready(&self) -> bool {
        self.pr_ready
            && self
                .validation_receipt
                .as_ref()
                .is_some_and(|rcpt| rcpt.is_authoritatively_pr_ready(self.commit_sha.as_deref()))
            && self.proof_state == AuthoritativeProofState::VerifiedCurrent
            && !self.proof_stale_vs_head
            && self.authority == AuthorityState::Confirmed
            && !self.has_open_decision()
            && self.attention == Attention::None
            && !matches!(
                self.status,
                IntentStatus::Completed
                    | IntentStatus::Blocked
                    | IntentStatus::Failed
                    | IntentStatus::Interrupted
                    | IntentStatus::Conflicting
                    | IntentStatus::Stale
                    | IntentStatus::Unavailable
            )
    }

    pub fn session_summary(&self) -> SessionSummary {
        SessionSummary {
            intent_id: self.intent_id.clone(),
            repo_id: self.repo_id.clone(),
            run_id: self.custody.run_id.clone(),
            decapod_session_id: self.custody.decapod_session_id.clone(),
            status: self.status.clone(),
            proof_state: self.proof_state,
            pr_ready: self.is_pr_ready(),
            provider: self.model_binding.provider.clone(),
            model: self.model_binding.model.clone(),
            reasoning_effort: self.model_binding.reasoning_effort.clone(),
            egress_scope: self.model_binding.egress_scope.clone(),
            config_revision: self.model_binding.config_revision.clone(),
            last_provider_error: self.last_provider_error.clone(),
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
        if let Some(dec) = self.first_open_decision() {
            refs.push(format!("decision:{}", dec.decision_id));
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

    pub fn has_open_decision(&self) -> bool {
        self.pending_decisions
            .iter()
            .any(|decision| decision.state.is_open())
    }

    pub fn first_open_decision(&self) -> Option<&PendingDecision> {
        self.pending_decisions
            .iter()
            .find(|decision| decision.state.is_open())
    }

    pub fn latest_activity(&self) -> Option<&Activity> {
        self.recent_activity.last()
    }
}

#[derive(Debug, Default)]
pub struct ProjectionState {
    intents: BTreeMap<String, IntentProjection>,
    seen_event_ids: BTreeSet<String>,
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

        let Some(intent_id) = event.intent_id.clone() else {
            self.state.unscoped_events.push(ObservedEvent::from(&event));
            self.state.diagnostics.push(format!(
                "event {} has no intent_id; preserved outside intent projections",
                event.event_id
            ));
            return;
        };

        let projection = self
            .state
            .intents
            .entry(intent_id)
            .or_insert_with_key(|key| IntentProjection::new(key.clone()));

        push_bounded_event(projection, ObservedEvent::from(&event));
        projection.freshness = event.freshness.clone();
        copy_custody_and_context(projection, &event);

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
            return;
        }

        match event.freshness {
            SourceFreshness::Stale { .. } => {
                projection.status = IntentStatus::Stale;
                projection.attention = Attention::StaleSource;
                add_activity(projection, &event, "Source became stale", true);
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
                return;
            }
            SourceFreshness::Fresh | SourceFreshness::Unknown => {}
        }

        let event_type = event.event_type.as_str();
        let is_decapod = event.source_type == SourceType::Decapod;

        match event_type {
            "intent.created" => {
                let title = event
                    .payload_string("title")
                    .or_else(|| event.payload_string("prompt"))
                    .or_else(|| event.payload_string("intent"));
                if title.is_some() {
                    projection.title = title;
                }
                if let Some(prompt) = event
                    .payload_string("prompt")
                    .or_else(|| event.payload_string("message"))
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
                        },
                    );
                }
                if projection.status == IntentStatus::Unknown {
                    projection.status = IntentStatus::Unknown;
                }
                add_activity(projection, &event, "Intent became visible", true);
            }
            "run.started" | "agent.started" | "work.started" | "work.progress" => {
                if !matches!(
                    projection.status,
                    IntentStatus::WaitingApproval | IntentStatus::Conflicting
                ) {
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
            }
            "human.message" | "user.message" => {
                let text = event
                    .payload_string("content")
                    .or_else(|| event.payload_string("text"))
                    .or_else(|| event.payload_string("message"))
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
            "action.denied" => {
                let tool = event.payload_string("tool");
                let action = event
                    .payload_string("action")
                    .or_else(|| tool.clone())
                    .unwrap_or_else(|| "action".to_string());
                let reason = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .unwrap_or_else(|| "Denied by governance policy".to_string());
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
                add_activity(
                    projection,
                    &event,
                    &format!("Action denied ({action}): {reason}"),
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
                let decision_id = read_str("decision_id")
                    .or_else(|| read_str("approval_id"))
                    .or_else(|| read_str("interlock_id"))
                    .unwrap_or_else(|| event.event_id.clone());
                let decision_kind = read_str("decision_kind")
                    .or_else(|| read_str("kind"))
                    .or_else(|| read_str("category"))
                    .unwrap_or_else(|| "approval".to_string());
                let reason = read_str("reason")
                    .or_else(|| read_str("rationale"))
                    .or_else(|| read_str("prompt"))
                    .or_else(|| read_str("title"))
                    .unwrap_or_else(|| "Human approval required".to_string());
                let mut options = extract_decision_options(
                    nested
                        .and_then(|d| d.get("options"))
                        .or_else(|| event.payload.get("options")),
                );
                if options.is_empty() {
                    options = vec!["approve".to_string(), "deny".to_string()];
                }
                let comment = read_str("comment");
                let consent_channel = read_str("consent_channel");
                let consent_url = read_str("consent_url");
                let cloud_request_id = read_str("cloud_request_id");
                let scope = read_str("scope");
                let authority_required = read_str("authority_required");

                push_approval(
                    projection,
                    ApprovalReference {
                        id: decision_id.clone(),
                        state: "requested".to_string(),
                        source: event.source_type.clone(),
                    },
                );
                let canonical_decision_id = read_str("canonical_decision_id");
                upsert_pending_decision(
                    projection,
                    PendingDecision {
                        decision_id,
                        canonical_decision_id,
                        decision_kind,
                        reason: reason.clone(),
                        options,
                        requested_at: event.source_timestamp.clone(),
                        state: DecisionState::Pending,
                        comment,
                        ack_receipt_id: None,
                        consent_channel,
                        consent_url,
                        cloud_request_id,
                        scope,
                        authority_required,
                        source: event.source_type.clone(),
                    },
                );
                projection.status = IntentStatus::WaitingApproval;
                projection.attention = Attention::Approval;
                add_activity(
                    projection,
                    &event,
                    &format!("Waiting for approval: {reason}"),
                    true,
                );
            }
            "approval.granted" | "approval.denied" | "decision.confirmed" => {
                let fallback_op = match event_type {
                    "approval.granted" => Some(ActionOperation::Approve),
                    "approval.denied" => Some(ActionOperation::Deny),
                    _ => None,
                };
                if let Some(ack) = parse_action_receipt_ack_from_event(&event, fallback_op) {
                    refresh_derived_state(projection);
                    self.apply_action_receipt_ack(ack);
                    return;
                }
                handle_approval_resolution(projection, &event, is_decapod);
            }
            "blocked" | "interlock.encountered" => {
                let cause = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .unwrap_or_else(|| "Blocker cause not provided".to_string());
                projection.custody.blockers.push(Blocker {
                    reference: event.payload_string("blocker_id"),
                    canonical_decision_id: event.payload_string("canonical_decision_id"),
                    cause: cause.clone(),
                });
                projection.status = IntentStatus::Blocked;
                projection.attention = Attention::Blocked;
                add_activity(projection, &event, &format!("Blocked: {cause}"), true);
            }
            "run.interrupted" => {
                let reason = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .unwrap_or_else(|| "Run interrupted".to_string());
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
            "validation.receipt" => {
                handle_validation_receipt(projection, &event, is_decapod);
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
                    // Read-only explain/investigate completion is strictly distinct from pr_ready.
                    projection.status = IntentStatus::Completed;
                    projection.pr_ready = false;
                    add_activity(projection, &event, "Completed (read-only)", true);
                } else {
                    // Non-read-only completion never fabricates pr_ready without canonical receipt.
                    handle_ready_event(projection, &event, is_decapod);
                }
            }
            "proof.pending" => {
                projection.custody.proof = Evidence {
                    state: EvidenceState::Pending,
                    reference: event.payload_string("proof_id"),
                    commit_sha: event
                        .payload_string("commit_sha")
                        .or_else(|| projection.commit_sha.clone()),
                    details: Vec::new(),
                    source: Some(event.source_type.clone()),
                    observed_at: Some(event.source_timestamp.clone()),
                };
                if !matches!(
                    projection.status,
                    IntentStatus::WaitingApproval | IntentStatus::Conflicting
                ) {
                    projection.status = IntentStatus::ProofPending;
                    if projection.attention == Attention::ProofFailure {
                        projection.attention = Attention::None;
                    }
                }
                add_activity(projection, &event, "Proof pending", true);
            }
            "proof.passed" | "proof.verified" | "proof.failed" => {
                handle_proof_result(projection, &event, is_decapod);
            }
            "proof.historical" | "validation.historical" => {
                projection.proof_stale_vs_head = true;
                projection.proof_state = AuthoritativeProofState::Historical;
                let proof_commit = event.payload_string("commit_sha");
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
            "remediation.started" | "remediation.in_progress" => {
                projection.automated_remediation_active = true;
                projection.remediation_canonical_id = event.payload_string("canonical_decision_id");
                projection.remediation_summary = event
                    .payload_string("summary")
                    .or_else(|| event.payload_string("reason"));
                if !matches!(
                    projection.status,
                    IntentStatus::WaitingApproval | IntentStatus::Conflicting
                ) {
                    projection.status = IntentStatus::Working;
                }
                let summary = projection
                    .remediation_summary
                    .clone()
                    .unwrap_or_else(|| "Automated remediation in progress".to_string());
                add_activity(projection, &event, &summary, true);
            }
            "remediation.finished" | "remediation.failed" => {
                projection.automated_remediation_active = false;
                add_activity(
                    projection,
                    &event,
                    if event_type == "remediation.finished" {
                        "Automated remediation finished"
                    } else {
                        "Automated remediation failed"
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
                        ActionOperation::Approve => {
                            if let Some(dec) = find_decision_mut(projection, decision_id.as_deref())
                            {
                                dec.state = DecisionState::Granted;
                                dec.ack_receipt_id = Some(receipt_id.clone());
                            }
                            if !projection.has_open_decision() {
                                projection.attention = Attention::None;
                                if projection.status == IntentStatus::WaitingApproval {
                                    projection.status = IntentStatus::Working;
                                }
                            }
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!("Approval acknowledged by canonical receipt {receipt_id}"),
                            );
                        }
                        ActionOperation::Deny => {
                            if let Some(dec) = find_decision_mut(projection, decision_id.as_deref())
                            {
                                dec.state = DecisionState::Denied;
                                dec.ack_receipt_id = Some(receipt_id.clone());
                            }
                            projection.status = IntentStatus::Blocked;
                            projection.attention = Attention::Blocked;
                            push_synthetic_activity(
                                projection,
                                receipt_id,
                                &ack.issued_at,
                                &format!("Denial acknowledged by canonical receipt {receipt_id}"),
                            );
                        }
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
                    }
                    refresh_derived_state(projection);
                }
                ReceiptAckOutcome::Revoked {
                    receipt_id,
                    operation,
                    ..
                } => {
                    if matches!(operation, ActionOperation::Approve | ActionOperation::Deny) {
                        if let Some(dec) = find_decision_mut(projection, decision_id.as_deref()) {
                            dec.state = DecisionState::Revoked;
                            dec.ack_receipt_id = Some(receipt_id.clone());
                        }
                        projection.status = IntentStatus::WaitingApproval;
                        projection.attention = Attention::Approval;
                    } else if matches!(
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
                        projection.status = IntentStatus::Blocked;
                        projection.attention = Attention::Blocked;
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

fn find_decision_mut<'a>(
    projection: &'a mut IntentProjection,
    decision_id: Option<&str>,
) -> Option<&'a mut PendingDecision> {
    match decision_id {
        Some(id) => projection
            .pending_decisions
            .iter_mut()
            .find(|dec| dec.decision_id == id || dec.canonical_decision_id.as_deref() == Some(id)),
        None => projection
            .pending_decisions
            .iter_mut()
            .rev()
            .find(|dec| dec.state.is_open()),
    }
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
        "waiting_approval" | "awaiting_approval" => {
            projection.status = IntentStatus::WaitingApproval;
            projection.attention = Attention::Approval;
            add_activity(projection, event, "Waiting for approval", true);
        }
        "blocked" => {
            projection.status = IntentStatus::Blocked;
            projection.attention = Attention::Blocked;
            add_activity(projection, event, "Run blocked", true);
        }
        "interrupted" | "paused" => {
            projection.status = IntentStatus::Interrupted;
            projection.attention = Attention::Interrupted;
            add_activity(projection, event, "Run interrupted", true);
        }
        "proof_pending" => {
            projection.status = IntentStatus::ProofPending;
            add_activity(projection, event, "Proof pending", true);
        }
        "failed" => {
            projection.status = IntentStatus::Failed;
            projection.attention = Attention::Blocked;
            add_activity(projection, event, "Run failed", true);
        }
        "completed" => {
            // Read-only / non-PR completion is strictly distinct from pr_ready.
            projection.status = IntentStatus::Completed;
            projection.pr_ready = false;
            add_activity(projection, event, "Completed (read-only)", true);
        }
        "ready" | "ready_for_review" | "pr_ready" => {
            if raw_state == "pr_ready" {
                projection.diagnostics.push(
                    "unverified run.state.changed=pr_ready cannot promote without canonical ValidationReceipt"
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
    let chunk = event
        .payload_string("delta")
        .or_else(|| event.payload_string("text"))
        .or_else(|| event.payload_string("content"))
        .unwrap_or_default();
    if chunk.is_empty() {
        return;
    }
    let turn_id = event
        .payload_string("turn_id")
        .or_else(|| event.payload_string("message_id"))
        .or_else(|| event.correlation_id.clone());

    if let Some(existing) = projection.conversation.last_mut().filter(|turn| {
        turn.role == ConversationRole::Assistant
            && turn.streaming
            && turn_id
                .as_deref()
                .is_none_or(|wanted| turn.turn_id == wanted)
    }) {
        existing.content.push_str(&chunk);
        existing.timestamp = event.source_timestamp.clone();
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
            },
        );
    }
}

fn handle_assistant_message(projection: &mut IntentProjection, event: &SourceEvent) {
    let text = event
        .payload_string("content")
        .or_else(|| event.payload_string("text"))
        .or_else(|| event.payload_string("message"))
        .unwrap_or_default();
    let turn_id = event
        .payload_string("turn_id")
        .or_else(|| event.payload_string("message_id"))
        .or_else(|| event.correlation_id.clone());

    if let Some(existing) = projection.conversation.last_mut().filter(|turn| {
        turn.role == ConversationRole::Assistant
            && turn.streaming
            && turn_id
                .as_deref()
                .is_none_or(|wanted| turn.turn_id == wanted)
    }) {
        if !text.is_empty() {
            existing.content = text.clone();
        }
        existing.streaming = false;
        existing.timestamp = event.source_timestamp.clone();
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

fn handle_approval_resolution(
    projection: &mut IntentProjection,
    event: &SourceEvent,
    is_decapod: bool,
) {
    let state_label = match event.event_type.as_str() {
        "decision.confirmed" => event
            .payload_string("action")
            .or_else(|| event.payload_string("outcome"))
            .unwrap_or_else(|| "granted".to_string()),
        other => other
            .strip_prefix("approval.")
            .unwrap_or("observed")
            .to_string(),
    };
    let state_label = state_label.as_str();
    let target_id = event
        .payload_string("decision_id")
        .or_else(|| event.payload_string("approval_id"))
        .or_else(|| event.payload_string("interlock_id"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let comment = event
        .payload_string("comment")
        .or_else(|| event.payload_string("reason"));

    // Strict canonical decision receipt verification:
    // NEVER clear a pending human decision based on unverified event flags or
    // substring "confirmed" matching (e.g. "unconfirmed".contains("confirmed")).
    let canonical_receipt =
        verify_decapod_confirmed_decision_event(event, is_decapod, target_id.as_deref());

    match canonical_receipt {
        Ok((receipt_id, matched_id)) => {
            if let Some(approval) = projection
                .custody
                .approvals
                .iter_mut()
                .find(|existing| existing.id == matched_id)
            {
                approval.state = state_label.to_string();
                approval.source = SourceType::Decapod;
            }

            let decision_match = projection.pending_decisions.iter_mut().find(|existing| {
                existing.decision_id == matched_id
                    || existing.canonical_decision_id.as_deref() == Some(matched_id.as_str())
            });

            if let Some(decision) = decision_match {
                if comment.is_some() {
                    decision.comment = comment.clone();
                }
                decision.ack_receipt_id = Some(receipt_id.clone());
                decision.state = match state_label {
                    "granted" | "approve" | "approved" => DecisionState::Granted,
                    "denied" | "deny" => DecisionState::Denied,
                    _ => DecisionState::Responded,
                };
            } else {
                projection.diagnostics.push(format!(
                    "canonical decision receipt {receipt_id} referenced unknown decision_id '{matched_id}'; no open decision cleared"
                ));
                return;
            }

            add_activity(
                projection,
                event,
                &format!("Approval {state_label} (decapod_confirmed receipt={receipt_id})"),
                true,
            );
            if matches!(state_label, "granted" | "approve" | "approved") {
                if !projection.has_open_decision() {
                    projection.attention = Attention::None;
                    if projection.status == IntentStatus::WaitingApproval {
                        projection.status = IntentStatus::Working;
                    }
                }
            } else if matches!(state_label, "denied" | "deny") {
                projection.status = IntentStatus::Blocked;
                projection.attention = Attention::Blocked;
                if let Some(reason) = comment {
                    projection.custody.blockers.push(Blocker {
                        reference: Some(matched_id),
                        canonical_decision_id: event.payload_string("canonical_decision_id"),
                        cause: format!("Approval denied: {reason}"),
                    });
                }
            }
        }
        Err(reason) => {
            // Unverified / non-canonical observation: NEVER clear pending approval!
            if let Some(id) = target_id.as_deref()
                && let Some(decision) = projection.pending_decisions.iter_mut().find(|existing| {
                    existing.decision_id == id
                        || existing.canonical_decision_id.as_deref() == Some(id)
                })
            {
                if comment.is_some() {
                    decision.comment = comment.clone();
                }
                decision.state = match state_label {
                    "granted" | "approve" | "approved" => DecisionState::ObservedGranted,
                    "denied" | "deny" => DecisionState::ObservedDenied,
                    _ => decision.state.clone(),
                };
            }
            projection.diagnostics.push(format!(
                "{} cannot clear human decision: {reason}",
                event.event_id
            ));
            add_activity(
                projection,
                event,
                &format!("Approval {state_label} (unconfirmed)"),
                true,
            );
            if matches!(state_label, "denied" | "deny") {
                projection.status = IntentStatus::Blocked;
                projection.attention = Attention::Blocked;
            }
        }
    }
}

fn verify_decapod_confirmed_decision_event(
    event: &SourceEvent,
    is_decapod: bool,
    target_id: Option<&str>,
) -> Result<(String, String), String> {
    if !is_decapod {
        return Err("source is not authoritative Decapod".to_string());
    }
    let Some(decision_id) = target_id else {
        return Err("missing exact decision_id".to_string());
    };
    let Some(receipt_id) = event
        .payload_string("receipt_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return Err("missing canonical receipt_id".to_string());
    };

    // Exact confirmation check — NEVER substring `.contains("confirmed")`.
    let status_fields = [
        event.payload_string("receipt_status"),
        event.payload_string("confirmation_status"),
        event.payload_string("decision_status"),
        event.payload_string("status"),
    ];
    let mut exact_status_confirmed = false;
    for field in status_fields.into_iter().flatten() {
        let trimmed = field.trim();
        if trimmed == "decapod_confirmed" {
            exact_status_confirmed = true;
        } else {
            return Err(format!(
                "decision receipt status '{trimmed}' is not exact 'decapod_confirmed'"
            ));
        }
    }

    let bool_confirmed = event.payload_bool("decapod_confirmed");
    if bool_confirmed == Some(false) {
        return Err("decapod_confirmed flag is false".to_string());
    }
    if !(exact_status_confirmed || bool_confirmed == Some(true)) {
        return Err("missing exact decapod_confirmed confirmation".to_string());
    }

    Ok((receipt_id, decision_id.to_string()))
}

fn handle_validation_receipt(
    projection: &mut IntentProjection,
    event: &SourceEvent,
    is_decapod: bool,
) {
    let receipt_id = event
        .payload_string("receipt_id")
        .unwrap_or_default()
        .trim()
        .to_string();
    let verified = event.payload_bool("verified").unwrap_or(false);
    let publication_ready = event.payload_bool("publication_ready").unwrap_or(false);
    let candidate_sha = event
        .payload_string("candidate_sha")
        .or_else(|| event.payload_string("commit_sha"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let head_sha = event
        .payload_string("head_sha")
        .or_else(|| projection.commit_sha.clone());
    let receipt_sha256 = event.payload_string("receipt_sha256");

    let receipt = CanonicalValidationReceipt {
        receipt_id: receipt_id.clone(),
        verified,
        publication_ready,
        candidate_sha: candidate_sha.clone(),
        head_sha: head_sha.clone(),
        receipt_sha256,
        observed_at: Some(event.source_timestamp.clone()),
        source: Some(event.source_type.clone()),
    };

    if !is_decapod {
        projection.pr_ready = false;
        projection.diagnostics.push(format!(
            "non-Decapod validation.receipt {} cannot authorize pr_ready",
            event.event_id
        ));
        add_activity(
            projection,
            event,
            "Unverified validation receipt observed (non-Decapod)",
            true,
        );
        return;
    }

    if let Some(ref cur_head) = projection.commit_sha
        && !candidate_sha.is_empty()
        && candidate_sha != *cur_head
    {
        projection.proof_stale_vs_head = true;
        projection.proof_state = AuthoritativeProofState::Historical;
        projection.pr_ready = false;
        projection.validation_receipt = Some(receipt);
        projection.diagnostics.push(format!(
            "canonical validation receipt {receipt_id} candidate_sha ({candidate_sha}) != head_sha ({cur_head}); marked historical"
        ));
        add_activity(
            projection,
            event,
            "Validation receipt stale against HEAD (historical)",
            true,
        );
        return;
    }

    if receipt.is_authoritatively_pr_ready(projection.commit_sha.as_deref()) {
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
            event,
            &format!("Canonical validation receipt verified ({receipt_id})"),
            true,
        );
    } else {
        projection.pr_ready = false;
        projection.validation_receipt = Some(receipt);
        projection.diagnostics.push(format!(
            "validation receipt {receipt_id} did not satisfy verified && publication_ready && candidate_sha == head_sha"
        ));
        add_activity(
            projection,
            event,
            "Validation receipt incomplete for pr_ready",
            true,
        );
    }
}

fn handle_provider_error(projection: &mut IntentProjection, event: &SourceEvent) {
    let raw_disp = event
        .payload_string("disposition")
        .or_else(|| event.payload_string("error_kind"))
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
        | ProviderErrorDisposition::QuotaExhausted
        | ProviderErrorDisposition::UncertainEffect => {
            projection.status = IntentStatus::Blocked;
            projection.attention = Attention::Blocked;
        }
        ProviderErrorDisposition::RateLimited
        | ProviderErrorDisposition::Timeout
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
        .payload_string("commit_sha")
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

    if projection.status == IntentStatus::Failed
        && projection.attention == Attention::ValidationFailure
    {
        projection.status = IntentStatus::Working;
        projection.attention = Attention::None;
    }
    add_activity(projection, event, "Validation started", true);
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
        && !projection.has_open_decision()
    {
        projection.status = IntentStatus::ReadyForReview;
        projection.attention = Attention::None;
        add_activity(projection, event, "Ready for review", true);
    } else if projection.has_open_decision() {
        projection.status = IntentStatus::WaitingApproval;
        projection.attention = Attention::Approval;
        projection
            .diagnostics
            .push("local ready observation cannot bypass open human approval decision".to_string());
        add_activity(
            projection,
            event,
            "Ready observed; approval still required",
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
        .payload_string("commit_sha")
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
    if let Some(provider) = event
        .payload_string("provider")
        .or_else(|| event.payload_string("provider_name"))
    {
        projection.model_binding.provider = Some(provider);
    }
    if let Some(model) = event.payload_string("model") {
        projection.model_binding.model = Some(model);
    }
    if let Some(effort) = event.payload_string("reasoning_effort") {
        projection.model_binding.reasoning_effort = Some(effort);
    }
    if let Some(egress) = event.payload_string("egress_scope") {
        projection.model_binding.egress_scope = Some(egress);
    }
    if let Some(cfg_rev) = event.payload_string("config_revision") {
        projection.model_binding.config_revision = Some(cfg_rev);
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

fn add_touched_file(projection: &mut IntentProjection, path: String) {
    if !path.is_empty() && !projection.custody.touched_files.contains(&path) {
        projection.custody.touched_files.push(path);
    }
}

fn push_approval(projection: &mut IntentProjection, approval: ApprovalReference) {
    if !projection
        .custody
        .approvals
        .iter()
        .any(|existing| existing.id == approval.id)
    {
        projection.custody.approvals.push(approval);
    }
}

fn extract_decision_options(value: Option<&Value>) -> Vec<String> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            item.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    item.get("id")
                        .or_else(|| item.get("label"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
        })
        .collect()
}

fn upsert_pending_decision(projection: &mut IntentProjection, decision: PendingDecision) {
    if let Some(existing) = projection
        .pending_decisions
        .iter_mut()
        .find(|item| item.decision_id == decision.decision_id)
    {
        *existing = decision;
    } else {
        projection.pending_decisions.push(decision);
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
    projection.recent_activity.push(Activity {
        event_id: event.event_id.clone(),
        timestamp: event.source_timestamp.clone(),
        text: text.to_string(),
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
    } else if projection.status == IntentStatus::Blocked {
        projection.proof_state = AuthoritativeProofState::Blocked;
    } else if projection.proof_state == AuthoritativeProofState::VerifiedCurrent {
        // Never allow verified_current without current Decapod validation + proof.
        projection.proof_state = AuthoritativeProofState::Incomplete;
    }

    if matches!(projection.freshness, SourceFreshness::Stale { .. }) {
        projection.status = IntentStatus::Stale;
        projection.attention = Attention::StaleSource;
        return;
    }
    if matches!(projection.freshness, SourceFreshness::Unavailable { .. }) {
        projection.status = IntentStatus::Unavailable;
        projection.attention = Attention::AuthorityUnavailable;
        return;
    }
    if projection.custody.validation.state == EvidenceState::Conflicting
        || projection.custody.proof.state == EvidenceState::Conflicting
    {
        projection.status = IntentStatus::Conflicting;
        projection.attention = Attention::SourceConflict;
        projection.authority = AuthorityState::Conflicting;
        return;
    }
    if projection.custody.validation.state == EvidenceState::Failed {
        projection.status = IntentStatus::Failed;
        projection.attention = Attention::ValidationFailure;
        return;
    }
    if projection.custody.proof.state == EvidenceState::Failed {
        projection.status = IntentStatus::Failed;
        projection.attention = Attention::ProofFailure;
        return;
    }

    let decapod_validation = projection.custody.validation.state == EvidenceState::Passed
        && projection.custody.validation.source == Some(SourceType::Decapod);
    let decapod_proof = projection.custody.proof.state == EvidenceState::Passed
        && projection.custody.proof.source == Some(SourceType::Decapod);
    let canonical_pr_ready = projection
        .validation_receipt
        .as_ref()
        .is_some_and(|rcpt| rcpt.is_authoritatively_pr_ready(projection.commit_sha.as_deref()));

    if decapod_validation
        && decapod_proof
        && projection.proof_state == AuthoritativeProofState::VerifiedCurrent
        && !projection.proof_stale_vs_head
        && projection.authority == AuthorityState::Confirmed
        && !projection.has_open_decision()
        && !matches!(
            projection.status,
            IntentStatus::HandedOff
                | IntentStatus::Interrupted
                | IntentStatus::Blocked
                | IntentStatus::Completed
        )
    {
        if canonical_pr_ready {
            projection.pr_ready = true;
            projection.status = IntentStatus::PrReady;
        } else {
            projection.pr_ready = false;
            projection.status = IntentStatus::ReadyForReview;
        }
        projection.attention = Attention::None;
    } else {
        projection.pr_ready = false;
        if matches!(
            projection.status,
            IntentStatus::ReadyForReview | IntentStatus::PrReady
        ) && (projection.proof_state != AuthoritativeProofState::VerifiedCurrent
            || projection.has_open_decision())
        {
            // Historical, incomplete proof, or open/revoked decision demotes readiness.
            projection.status = if projection.has_open_decision() {
                IntentStatus::WaitingApproval
            } else {
                IntentStatus::WaitingForEvidence
            };
            projection.attention = if projection.has_open_decision() {
                Attention::Approval
            } else if projection.proof_state == AuthoritativeProofState::Historical {
                Attention::StaleSource
            } else {
                Attention::EvidenceRequired
            };
        }
    }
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
    fn action_denied_and_interrupt_resume_and_decisions_are_tracked() {
        let events = vec![
            timed_event("1", "run.started", "2026-12-05T10:00:01Z", SourceType::Pincher)
                .with_transport("jsonl")
                .with_payload(json!({"branch": "agent/a", "commit_sha": "deadbeef"})),
            timed_event("2", "action.denied", "2026-12-05T10:00:02Z", SourceType::Decapod)
                .with_payload(json!({"tool": "git_push", "reason": "validation required", "policy_ref": "gate.validation"})),
            timed_event("3", "approval.requested", "2026-12-05T10:00:03Z", SourceType::Pincher)
                .with_payload(json!({"decision_id": "dec-1", "decision_kind": "release", "options": ["approve", "deny"], "reason": "Protected branch"})),
            timed_event("4", "approval.granted", "2026-12-05T10:00:04Z", SourceType::Pincher)
                .with_payload(json!({"decision_id": "dec-1", "comment": "local click"})),
        ];
        let state = Reducer::new().reduce(events);
        let intent = state.projection("intent/test").expect("projection");
        assert_eq!(intent.branch.as_deref(), Some("agent/a"));
        assert_eq!(intent.transport.as_deref(), Some("jsonl"));
        assert_eq!(intent.commit_sha.as_deref(), Some("deadbeef"));
        assert_eq!(intent.denied_actions.len(), 1);
        assert_eq!(intent.denied_actions[0].tool.as_deref(), Some("git_push"));
        assert_eq!(intent.pending_decisions.len(), 1);
        // Local Pincher approval.granted must NOT clear Attention::Approval!
        assert_eq!(intent.attention, Attention::Approval);
        assert!(intent.has_open_decision());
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
