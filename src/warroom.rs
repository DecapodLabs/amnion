//! Terminal Incident War-Room & Engineering Maturity Scorecard Monitor (#30).
//!
//! Provides:
//! 1. A monochrome-safe Incident War-Room projection (`amnion.warroom.v1`) correlating
//!    active incident timelines, `inquisition.root_cause` competing hypotheses,
//!    structural blast-radius, commit-anchored deployment/rollback lineage, active
//!    mitigations, governed rollback `ActionAdmissionDecision` confirmation prompts,
//!    and live postmortem capture feeding directly into Wave 1's `PostmortemHardeningPlan`.
//! 2. An Engineering Maturity Scorecard monitor (`decapod.scorecard.v1`) across single
//!    repositories and multi-repo groups (`#28`) computing deterministic rubric verdicts
//!    with strict zero-false-positive denominator preservation (zero synthetic percentages
//!    when denominators are zero or unobserved).

use crate::actions::{ActionCorrelation, next_request_id};
use crate::decapod_enrichment::{RpcOpOutcome, run_decapod_rpc_typed};
use crate::decapod_todo::{
    DecapodTodoError, POSTMORTEM_BUNDLE_SCHEMA_V1, PostmortemBundleV1, PostmortemHardeningPlan,
};
use crate::events::{RequestMode, RevisionAnchor, now_iso8601, redact_secrets};
use crate::fleet::{DeliveryPolicyPosture, GroupConvergenceProjection};
use crate::pincher_adapter::sha256_hex;
use crate::projection::{
    ImpactProjection, InquisitionCapabilityState, InquisitionProjection, RootCauseProjection,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const WARROOM_SCHEMA_V1: &str = "amnion.warroom.v1";
pub const SCORECARD_SCHEMA_V1: &str = "decapod.scorecard.v1";
pub const GROUP_SCORECARD_SCHEMA_V1: &str = "amnion.group_scorecard.v1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WarRoomError {
    #[error("MODE_GOVERNED_REQUIRED: {0}")]
    GovernedModeRequired(String),
    #[error("DELIVERY_EXECUTION_DISABLED: rollback blocked under observe_only posture ({0})")]
    DeliveryExecutionDisabled(String),
    #[error("INVALID_ROLLBACK_TARGET: {0}")]
    InvalidRollbackTarget(String),
    #[error("POSTMORTEM_ERROR: {0}")]
    Postmortem(String),
}

// ---------------------------------------------------------------------------
// 1. Terminal Incident War-Room (`amnion.warroom.v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    Sev1,
    Sev2,
    Sev3,
    #[default]
    Unclassified,
}

impl IncidentSeverity {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Sev1 => "[SEV1]",
            Self::Sev2 => "[SEV2]",
            Self::Sev3 => "[SEV3]",
            Self::Unclassified => "[SEV:UNK]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentTimelineEntry {
    pub timestamp: String,
    pub source: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentNodeState {
    Active,
    Drifted,
    PreviousKnownGood,
    RolledBack,
    #[default]
    Unobserved,
}

impl DeploymentNodeState {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Active => "[DEP:ACTIVE]",
            Self::Drifted => "[DEP:DRIFT]",
            Self::PreviousKnownGood => "[DEP:LKG]",
            Self::RolledBack => "[DEP:ROLLEDBACK]",
            Self::Unobserved => "[DEP:UNOBS]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentLineageNode {
    pub release_id: String,
    pub environment: String,
    pub commit_sha: String,
    pub hash_alg: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub deployed_at: String,
    pub state: DeploymentNodeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_summary: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitigationStatus {
    #[default]
    Proposed,
    InProgress,
    Verified,
    Reverted,
}

impl MitigationStatus {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Proposed => "[MIT:PROP]",
            Self::InProgress => "[MIT:WIP]",
            Self::Verified => "[MIT:VER]",
            Self::Reverted => "[MIT:REV]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveMitigation {
    pub mitigation_id: String,
    pub summary: String,
    pub owner: String,
    pub status: MitigationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackAdmissionStatus {
    #[default]
    AwaitingOperatorConfirmation,
    AdmittedForExecution,
    BlockedObserveOnly,
    Rejected,
    UnknownOutcome,
}

impl RollbackAdmissionStatus {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::AwaitingOperatorConfirmation => "[RB:AWAIT]",
            Self::AdmittedForExecution => "[RB:ADMITTED]",
            Self::BlockedObserveOnly => "[RB:OBS-ONLY]",
            Self::Rejected => "[RB:REJ]",
            Self::UnknownOutcome => "[RB:UNK]",
        }
    }
}

/// Governed rollback `ActionAdmissionDecision` confirmation prompt anchored to
/// exact `(from_commit_sha, target_commit_sha, hash_alg, branch, tag)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackAdmissionPrompt {
    pub decision_id: String,
    pub repo_id: String,
    pub environment: String,
    pub from_commit_sha: String,
    pub target_commit_sha: String,
    pub hash_alg: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub delivery_posture: DeliveryPolicyPosture,
    pub admission_status: RollbackAdmissionStatus,
    pub reason: String,
    pub correlation: ActionCorrelation,
    /// Independent readback verification is always required after rollback execution;
    /// transport ambiguity fails closed to `UnknownOutcome`.
    pub requires_readback_verification: bool,
    pub grants_current_readiness: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackAdmissionReceipt {
    pub receipt_id: String,
    pub receipt_sha256: String,
    pub decision_id: String,
    pub repo_id: String,
    pub environment: String,
    pub from_commit_sha: String,
    pub target_commit_sha: String,
    pub hash_alg: String,
    pub actor: String,
    pub approved: bool,
    pub admission_status: RollbackAdmissionStatus,
    pub requires_readback_verification: bool,
    pub recorded_at: String,
    pub correlation: ActionCorrelation,
    pub authoritative: bool,
    pub grants_current_readiness: bool,
}

/// Evaluates an operator's rollback confirmation against `[MODE:GOV]`, delivery policy
/// posture (`ObserveOnly` fails closed with `DELIVERY_EXECUTION_DISABLED`), and commit
/// anchor integrity without fabricating completion before independent readback.
pub fn confirm_rollback_admission(
    prompt: &mut RollbackAdmissionPrompt,
    mode: RequestMode,
    approve: bool,
    actor: &str,
    now_iso: &str,
) -> Result<RollbackAdmissionReceipt, WarRoomError> {
    prompt.requires_readback_verification = true;
    prompt.grants_current_readiness = false;

    if mode != RequestMode::GovernedChange {
        return Err(WarRoomError::GovernedModeRequired(
            "Governed rollback admission requires [MODE:GOV] (RequestMode::GovernedChange)"
                .to_string(),
        ));
    }
    if prompt.target_commit_sha.trim().is_empty()
        || prompt.from_commit_sha.trim().is_empty()
        || prompt.target_commit_sha.trim() == prompt.from_commit_sha.trim()
    {
        return Err(WarRoomError::InvalidRollbackTarget(
            "rollback requires distinct, non-empty from_commit_sha and target_commit_sha"
                .to_string(),
        ));
    }
    if approve && prompt.delivery_posture == DeliveryPolicyPosture::ObserveOnly {
        prompt.admission_status = RollbackAdmissionStatus::BlockedObserveOnly;
        return Err(WarRoomError::DeliveryExecutionDisabled(format!(
            "{} / {}",
            prompt.repo_id, prompt.environment
        )));
    }

    prompt.admission_status = if approve {
        RollbackAdmissionStatus::AdmittedForExecution
    } else {
        RollbackAdmissionStatus::Rejected
    };

    let receipt_id = format!("rb-admit-{}", next_request_id());
    let canonical = format!(
        "v1|id={}|dec={}|repo={}|env={}|from={}|to={}|alg={}|actor={}|approved={}",
        receipt_id,
        prompt.decision_id,
        prompt.repo_id,
        prompt.environment,
        prompt.from_commit_sha,
        prompt.target_commit_sha,
        prompt.hash_alg,
        actor,
        approve
    );
    let receipt_sha256 = sha256_hex(canonical.as_bytes());

    Ok(RollbackAdmissionReceipt {
        receipt_id,
        receipt_sha256,
        decision_id: prompt.decision_id.clone(),
        repo_id: prompt.repo_id.clone(),
        environment: prompt.environment.clone(),
        from_commit_sha: prompt.from_commit_sha.clone(),
        target_commit_sha: prompt.target_commit_sha.clone(),
        hash_alg: prompt.hash_alg.clone(),
        actor: actor.to_string(),
        approved: approve,
        admission_status: prompt.admission_status,
        requires_readback_verification: true,
        recorded_at: now_iso.to_string(),
        correlation: prompt.correlation.clone(),
        authoritative: false,
        grants_current_readiness: false,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentWarRoomState {
    pub schema_version: String,
    pub incident_id: String,
    pub incident_ref: String,
    pub repo_id: String,
    pub title: String,
    pub severity: IncidentSeverity,
    pub active: bool,
    #[serde(default)]
    pub timeline: Vec<IncidentTimelineEntry>,
    pub root_cause: RootCauseProjection,
    pub blast_radius: ImpactProjection,
    #[serde(default)]
    pub deployment_lineage: Vec<DeploymentLineageNode>,
    #[serde(default)]
    pub mitigations: Vec<ActiveMitigation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_prompt: Option<RollbackAdmissionPrompt>,
    #[serde(default)]
    pub rollback_receipts: Vec<RollbackAdmissionReceipt>,
    #[serde(default)]
    pub live_postmortem_notes: Vec<String>,
    pub grants_current_readiness: bool,
}

impl IncidentWarRoomState {
    /// Constructs a War-Room state anchored to an existing `InquisitionProjection`
    /// without fabricating hypotheses or deployment lineage when unobserved.
    pub fn from_inquisition(
        repo_id: impl Into<String>,
        inquisition: &InquisitionProjection,
    ) -> Self {
        let repo_id = repo_id.into();
        let failure_sig = inquisition
            .root_cause
            .failure_signature
            .clone()
            .unwrap_or_else(|| "incident.unclassified".to_string());
        let commit = inquisition
            .commit_anchor
            .as_ref()
            .map(|a| a.commit_sha.clone());
        let mut timeline = Vec::new();
        for link in &inquisition.delivery_chain.links {
            if link.state == crate::projection::DeliveryLinkState::Broken {
                timeline.push(IncidentTimelineEntry {
                    timestamp: now_iso8601(),
                    source: "inquisition.delivery_chain".to_string(),
                    kind: "drift".to_string(),
                    commit_sha: commit.clone(),
                    summary: format!(
                        "Broken delivery link {}: {}",
                        link.label,
                        link.detail.as_deref().unwrap_or("unspecified failure")
                    ),
                    evidence_ref: link.evidence_ref.clone(),
                });
            }
        }
        for hyp in &inquisition.root_cause.hypotheses {
            timeline.push(IncidentTimelineEntry {
                timestamp: now_iso8601(),
                source: "inquisition.root_cause".to_string(),
                kind: "hypothesis".to_string(),
                commit_sha: commit.clone(),
                summary: format!(
                    "#{} [{}] {} (retracted={})",
                    hyp.rank, hyp.domain, hyp.summary, hyp.retracted
                ),
                evidence_ref: hyp.warrant_refs.first().cloned(),
            });
        }
        let active = !timeline.is_empty()
            || !inquisition.root_cause.hypotheses.is_empty()
            || inquisition.delivery_chain.first_broken_link.is_some();

        Self {
            schema_version: WARROOM_SCHEMA_V1.to_string(),
            incident_id: format!("inc-{}", &sha256_hex(failure_sig.as_bytes())[..8]),
            incident_ref: format!("sdlc:incident:{failure_sig}"),
            repo_id,
            title: format!("War-Room: {failure_sig}"),
            severity: if active {
                IncidentSeverity::Sev2
            } else {
                IncidentSeverity::Unclassified
            },
            active,
            timeline,
            root_cause: inquisition.root_cause.clone(),
            blast_radius: inquisition.impact.clone(),
            deployment_lineage: Vec::new(),
            mitigations: Vec::new(),
            rollback_prompt: None,
            rollback_receipts: Vec::new(),
            live_postmortem_notes: Vec::new(),
            grants_current_readiness: false,
        }
    }

    /// Appends a secret-redacted operator postmortem note during live incident triage.
    pub fn capture_postmortem_note(&mut self, note: &str) -> Result<(), WarRoomError> {
        let clean = redact_secrets(note.trim());
        if clean.is_empty() {
            return Err(WarRoomError::Postmortem(
                "postmortem note cannot be empty".to_string(),
            ));
        }
        self.live_postmortem_notes.push(clean.clone());
        self.timeline.push(IncidentTimelineEntry {
            timestamp: now_iso8601(),
            source: "operator.warroom".to_string(),
            kind: "note".to_string(),
            commit_sha: self
                .deployment_lineage
                .first()
                .map(|d| d.commit_sha.clone()),
            summary: clean,
            evidence_ref: Some(self.incident_ref.clone()),
        });
        Ok(())
    }

    /// Builds a valid, secret-redacted `decapod.postmortem.v1` bundle from live War-Room
    /// observations so it hands off cleanly into Wave 1's `PostmortemHardeningPlan`.
    pub fn to_postmortem_bundle(
        &self,
        anchor_override: Option<RevisionAnchor>,
    ) -> Result<PostmortemBundleV1, DecapodTodoError> {
        let anchor = anchor_override
            .or_else(|| {
                self.deployment_lineage.first().map(|node| {
                    let mut a = RevisionAnchor::new(&node.commit_sha).with_branch(&node.branch);
                    if let Some(ref tag) = node.tag {
                        a = a.with_tag(tag);
                    }
                    a
                })
            })
            .or_else(|| {
                self.root_cause
                    .candidate_rev
                    .as_deref()
                    .map(RevisionAnchor::new)
            })
            .ok_or_else(|| {
                DecapodTodoError::Validation(
                    "War-Room postmortem handoff requires a commit revision anchor".to_string(),
                )
            })?;

        let failure_signature = self
            .root_cause
            .failure_signature
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("warroom:{}", self.incident_id));

        let mut summary_parts = Vec::new();
        if self.root_cause.cause_unknown {
            summary_parts.push(
                "Root cause remains unresolved (counterfactual humility preserved)".to_string(),
            );
        }
        for hyp in self.root_cause.hypotheses.iter().filter(|h| !h.retracted) {
            summary_parts.push(format!(
                "Hypothesis #{} [{}]: {}",
                hyp.rank, hyp.domain, hyp.summary
            ));
        }
        for note in &self.live_postmortem_notes {
            summary_parts.push(format!("Operator note: {note}"));
        }
        if summary_parts.is_empty() {
            summary_parts.push(format!(
                "Incident {} observed in War-Room",
                self.incident_id
            ));
        }

        let mut affected_paths = BTreeSet::new();
        for ring in &self.blast_radius.blast_radius_rings {
            for target in &ring.targets {
                if target.contains('/') || target.ends_with(".rs") {
                    affected_paths.insert(target.clone());
                }
            }
        }
        for path in &self.blast_radius.unmapped_changed_paths {
            affected_paths.insert(path.clone());
        }

        let mut artifact_ids = BTreeSet::new();
        for entry in &self.timeline {
            if let Some(ref ev) = entry.evidence_ref {
                artifact_ids.insert(ev.clone());
            }
        }

        let counterexample = self
            .root_cause
            .hypotheses
            .iter()
            .find(|h| !h.retracted)
            .and_then(|h| h.counterfactual_note.clone());

        let bundle = PostmortemBundleV1 {
            schema_version: POSTMORTEM_BUNDLE_SCHEMA_V1.to_string(),
            postmortem_id: format!("pm-{}", self.incident_id),
            incident_ref: self.incident_ref.clone(),
            title: redact_secrets(&self.title),
            failure_signature: redact_secrets(&failure_signature),
            root_cause_summary: redact_secrets(&summary_parts.join("\n")),
            regression_counterexample: counterexample.map(|c| redact_secrets(&c)),
            anchor,
            affected_paths: affected_paths.into_iter().collect(),
            affected_specs: vec![
                ".decapod/managed/specs/ARCHITECTURE.md".to_string(),
                ".decapod/managed/specs/OPERATIONS.md".to_string(),
            ],
            artifact_ids: artifact_ids.into_iter().collect(),
            recurring_count: match self.severity {
                IncidentSeverity::Sev1 => 2,
                _ => 1,
            },
            priority: match self.severity {
                IncidentSeverity::Sev1 => Some("critical".to_string()),
                IncidentSeverity::Sev2 => Some("high".to_string()),
                _ => Some("medium".to_string()),
            },
            accepted: true,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    /// Generates Wave 1's complete closed-loop `PostmortemHardeningPlan` directly from
    /// this live War-Room incident.
    pub fn to_postmortem_hardening_plan(
        &self,
        anchor_override: Option<RevisionAnchor>,
    ) -> Result<PostmortemHardeningPlan, DecapodTodoError> {
        let bundle = self.to_postmortem_bundle(anchor_override)?;
        PostmortemHardeningPlan::from_bundle(&bundle)
    }
}

// ---------------------------------------------------------------------------
// 2. Engineering Maturity Scorecard Monitor (`decapod.scorecard.v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScorecardTier {
    #[default]
    Unscored,
    Bronze,
    Silver,
    Gold,
    Platinum,
}

impl ScorecardTier {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Unscored => "[TIER:UNSCORED]",
            Self::Bronze => "[TIER:BRONZE]",
            Self::Silver => "[TIER:SILVER]",
            Self::Gold => "[TIER:GOLD]",
            Self::Platinum => "[TIER:PLATINUM]",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Unscored => "Unscored",
            Self::Bronze => "Bronze",
            Self::Silver => "Silver",
            Self::Gold => "Gold",
            Self::Platinum => "Platinum",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DimensionVerdict {
    Pass,
    Fail,
    Stale,
    #[default]
    Unobserved,
}

impl DimensionVerdict {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Pass => "[PASS]",
            Self::Fail => "[FAIL]",
            Self::Stale => "[STALE]",
            Self::Unobserved => "[UNOBS]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScorecardDimension {
    pub dimension_id: String,
    pub label: String,
    pub verdict: DimensionVerdict,
    pub observed_pass: u64,
    pub observed_total: u64,
    #[serde(default)]
    pub evidence_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_reason: Option<String>,
}

impl ScorecardDimension {
    pub fn unobserved(
        dimension_id: impl Into<String>,
        label: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            dimension_id: dimension_id.into(),
            label: label.into(),
            verdict: DimensionVerdict::Unobserved,
            observed_pass: 0,
            observed_total: 0,
            evidence_digests: Vec::new(),
            remediation_hint: Some(hint.into()),
            stale_reason: None,
        }
    }

    /// Strict anti-false-positive normalization:
    /// - A zero denominator (`observed_total == 0`) MUST be `Unobserved` (NEVER `Pass`).
    /// - `observed_pass` is clamped to `observed_total`.
    /// - If `verdict == Pass` but `observed_pass < observed_total`, downgrades to `Fail`.
    pub fn normalize(&mut self) {
        if self.observed_total == 0 {
            self.observed_pass = 0;
            self.verdict = DimensionVerdict::Unobserved;
            return;
        }
        if self.observed_pass > self.observed_total {
            self.observed_pass = self.observed_total;
        }
        if self.verdict == DimensionVerdict::Pass && self.observed_pass < self.observed_total {
            self.verdict = DimensionVerdict::Fail;
        }
    }

    /// Deterministic denominator display — NEVER fabricates a percentage when
    /// `observed_total == 0` or `verdict == Unobserved`.
    pub fn denominator_display(&self) -> String {
        if self.observed_total == 0 || self.verdict == DimensionVerdict::Unobserved {
            "unobserved (0/0)".to_string()
        } else {
            format!("{}/{}", self.observed_pass, self.observed_total)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoScorecardV1 {
    pub schema_version: String,
    pub repo_id: String,
    pub commit_sha: String,
    pub branch: String,
    pub source_capability: InquisitionCapabilityState,
    pub tier: ScorecardTier,
    pub tier_ceiling_reason: String,
    pub dimensions: Vec<ScorecardDimension>,
    pub pass_dimension_count: usize,
    pub fail_dimension_count: usize,
    pub stale_dimension_count: usize,
    pub unobserved_dimension_count: usize,
    pub observed_at: String,
    pub grants_current_readiness: bool,
}

impl RepoScorecardV1 {
    /// Recomputes counts and tier strictly from normalized dimensions, enforcing zero
    /// false-positive promotion (unobserved checks NEVER score as passed).
    pub fn recompute(&mut self) {
        for dim in &mut self.dimensions {
            dim.normalize();
        }
        self.pass_dimension_count = self
            .dimensions
            .iter()
            .filter(|d| d.verdict == DimensionVerdict::Pass)
            .count();
        self.fail_dimension_count = self
            .dimensions
            .iter()
            .filter(|d| d.verdict == DimensionVerdict::Fail)
            .count();
        self.stale_dimension_count = self
            .dimensions
            .iter()
            .filter(|d| d.verdict == DimensionVerdict::Stale)
            .count();
        self.unobserved_dimension_count = self
            .dimensions
            .iter()
            .filter(|d| d.verdict == DimensionVerdict::Unobserved)
            .count();

        let dim_passes = |id: &str| {
            self.dimensions
                .iter()
                .find(|d| d.dimension_id == id)
                .is_some_and(|d| d.verdict == DimensionVerdict::Pass && d.observed_total > 0)
        };

        let bronze_ok = dim_passes("governance_coverage") && dim_passes("proof_freshness");
        let silver_ok =
            bronze_ok && dim_passes("living_spec_currency") && dim_passes("flake_budget");
        let gold_ok =
            silver_ok && dim_passes("supply_chain_provenance") && dim_passes("dr_staleness");
        let platinum_ok = gold_ok
            && dim_passes("cbom_pq_readiness")
            && self.fail_dimension_count == 0
            && self.stale_dimension_count == 0
            && self.unobserved_dimension_count == 0;

        let (tier, reason) = if platinum_ok {
            (
                ScorecardTier::Platinum,
                "All 7 rubric dimensions passed with non-zero verified denominators".to_string(),
            )
        } else if gold_ok {
            (
                ScorecardTier::Gold,
                "Capped at Gold: cbom_pq_readiness or remaining dimension not yet passing"
                    .to_string(),
            )
        } else if silver_ok {
            (
                ScorecardTier::Silver,
                "Capped at Silver: supply_chain_provenance or dr_staleness unobserved/failing/stale"
                    .to_string(),
            )
        } else if bronze_ok {
            (
                ScorecardTier::Bronze,
                "Capped at Bronze: living_spec_currency or flake_budget unobserved/failing/stale"
                    .to_string(),
            )
        } else {
            (
                ScorecardTier::Unscored,
                "Unscored: baseline governance_coverage or proof_freshness is unobserved, stale, or failing"
                    .to_string(),
            )
        };

        self.tier = tier;
        self.tier_ceiling_reason = reason;
        self.grants_current_readiness = false;
    }

    /// Queries live Decapod `observe.scorecard` (or synthesizes honestly from
    /// `observe.specs`, `observe.validation_plan`, and `InquisitionProjection` while
    /// keeping missing dimensions strictly `Unobserved` with `0/0` denominators).
    pub fn evaluate_live(
        repo: &Path,
        repo_id: &str,
        inquisition: Option<&InquisitionProjection>,
        decapod_bin: Option<&Path>,
    ) -> Self {
        let bin = decapod_bin
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("DECAPOD_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("decapod"));
        let sc_rpc = run_decapod_rpc_typed(&bin, repo, "observe.scorecard");
        let specs_rpc = run_decapod_rpc_typed(&bin, repo, "observe.specs");
        let vp_rpc = run_decapod_rpc_typed(&bin, repo, "observe.validation_plan");
        Self::synthesize_from_inputs(
            repo_id,
            &sc_rpc,
            &specs_rpc,
            &vp_rpc,
            inquisition,
            &now_iso8601(),
        )
    }

    pub fn synthesize_from_inputs(
        repo_id: &str,
        scorecard_rpc: &RpcOpOutcome,
        specs_rpc: &RpcOpOutcome,
        validation_plan_rpc: &RpcOpOutcome,
        inquisition: Option<&InquisitionProjection>,
        observed_at: &str,
    ) -> Self {
        let fallback_commit_sha = inquisition
            .and_then(|i| i.commit_anchor.as_ref().map(|a| a.commit_sha.clone()))
            .or_else(|| {
                specs_rpc
                    .ok_value()
                    .and_then(|v| {
                        v.pointer("/result/snapshot/worktree/head_commit")
                            .or_else(|| v.pointer("/snapshot/worktree/head_commit"))
                    })
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "unobserved".to_string());
        let fallback_branch = inquisition
            .and_then(|i| i.commit_anchor.as_ref().and_then(|a| a.branch.clone()))
            .or_else(|| {
                specs_rpc
                    .ok_value()
                    .and_then(|v| {
                        v.pointer("/result/snapshot/worktree/branch")
                            .or_else(|| v.pointer("/snapshot/worktree/branch"))
                    })
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "unknown".to_string());

        if let Some(val) = scorecard_rpc.ok_value()
            && let Some(parsed) = parse_scorecard_rpc(
                repo_id,
                val,
                observed_at,
                &fallback_commit_sha,
                &fallback_branch,
            )
        {
            return parsed;
        }

        let source_capability = match scorecard_rpc {
            RpcOpOutcome::NotAdvertised { operation, reason } => {
                InquisitionCapabilityState::NotAdvertised {
                    operation: operation.clone(),
                    reason: reason.clone(),
                }
            }
            RpcOpOutcome::CapabilityUnavailable { operation, reason }
            | RpcOpOutcome::TransportUnavailable { operation, reason } => {
                InquisitionCapabilityState::CapabilityUnavailable {
                    operation: operation.clone(),
                    reason: reason.clone(),
                }
            }
            RpcOpOutcome::Failed { operation, reason } => InquisitionCapabilityState::Unsupported {
                operation: operation.clone(),
                reason: reason.clone(),
            },
            RpcOpOutcome::Available(_) => InquisitionCapabilityState::Degraded,
        };

        let commit_sha = fallback_commit_sha;
        let branch = fallback_branch;

        // 1. Governance coverage (from inquisition.coverage or observe.validation_plan)
        let gov_dim = if let Some(inq) = inquisition
            && inq.coverage.status.is_available()
        {
            let pass = inq.coverage.verified_current.len() as u64;
            let total = pass
                + inq.coverage.asserted_unproven.len() as u64
                + inq.coverage.stale_or_drifted.len() as u64
                + inq.coverage.contradicted_or_counterexampled.len() as u64
                + inq.coverage.abstained_or_inaccessible.len() as u64
                + inq.coverage.zero_evidence_blind_spots.len() as u64;
            let verdict = if total == 0 {
                DimensionVerdict::Unobserved
            } else if pass == total {
                DimensionVerdict::Pass
            } else if !inq.coverage.stale_or_drifted.is_empty()
                && inq.coverage.contradicted_or_counterexampled.is_empty()
                && inq.coverage.asserted_unproven.is_empty()
            {
                DimensionVerdict::Stale
            } else {
                DimensionVerdict::Fail
            };
            ScorecardDimension {
                dimension_id: "governance_coverage".to_string(),
                label: "Governance Coverage".to_string(),
                verdict,
                observed_pass: pass,
                observed_total: total,
                evidence_digests: inq
                    .coverage
                    .receipt
                    .as_ref()
                    .and_then(|r| r.result_digest.clone())
                    .into_iter()
                    .collect(),
                remediation_hint: (verdict != DimensionVerdict::Pass)
                    .then(|| "Close unproven claims and zero-evidence blind spots".to_string()),
                stale_reason: None,
            }
        } else if let Some(sp) = specs_rpc.ok_value()
            && let Some(claims) = sp
                .get("result")
                .unwrap_or(sp)
                .pointer("/governance/claims")
                .and_then(Value::as_array)
            && !claims.is_empty()
        {
            let total = claims.len() as u64;
            let pass = claims
                .iter()
                .filter(|c| {
                    c.get("status")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("supported"))
                })
                .count() as u64;
            let verdict = if pass == total {
                DimensionVerdict::Pass
            } else {
                DimensionVerdict::Fail
            };
            ScorecardDimension {
                dimension_id: "governance_coverage".to_string(),
                label: "Governance Coverage".to_string(),
                verdict,
                observed_pass: pass,
                observed_total: total,
                evidence_digests: sp
                    .get("result")
                    .unwrap_or(sp)
                    .pointer("/snapshot/snapshot_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .into_iter()
                    .collect(),
                remediation_hint: (pass < total)
                    .then(|| format!("Verify {} open governance claim(s)", total - pass)),
                stale_reason: None,
            }
        } else {
            ScorecardDimension::unobserved(
                "governance_coverage",
                "Governance Coverage",
                "Run `decapod validate` or enable observe.scorecard to measure governance coverage",
            )
        };

        // 2. Proof freshness (from observe.validation_plan — supports live 0.193.0 schema)
        let proof_dim = if let Some(vp) = validation_plan_rpc.ok_value() {
            let res = vp.get("result").unwrap_or(vp);
            let applicable = res
                .pointer("/applicable_receipt/applicable")
                .or_else(|| res.pointer("/applicable_receipt/valid_for_current_candidate"))
                .and_then(Value::as_bool);
            let assurance = res
                .pointer("/applicable_receipt/assurance_class")
                .and_then(Value::as_str)
                .unwrap_or("");
            let missing_fields = res
                .pointer("/applicable_receipt/missing_binding_fields")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            let digest = res
                .pointer("/snapshot/governance_doc_sha256")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if (applicable == Some(true)
                || assurance.eq_ignore_ascii_case("proven")
                || assurance.eq_ignore_ascii_case("verified"))
                && missing_fields == 0
            {
                ScorecardDimension {
                    dimension_id: "proof_freshness".to_string(),
                    label: "Proof Freshness".to_string(),
                    verdict: DimensionVerdict::Pass,
                    observed_pass: 1,
                    observed_total: 1,
                    evidence_digests: digest.into_iter().collect(),
                    remediation_hint: None,
                    stale_reason: None,
                }
            } else if applicable == Some(false)
                || assurance.eq_ignore_ascii_case("unproven")
                || missing_fields > 0
            {
                ScorecardDimension {
                    dimension_id: "proof_freshness".to_string(),
                    label: "Proof Freshness".to_string(),
                    verdict: DimensionVerdict::Stale,
                    observed_pass: 0,
                    observed_total: 1,
                    evidence_digests: digest.into_iter().collect(),
                    remediation_hint: Some("Re-run `decapod validate` on current HEAD".to_string()),
                    stale_reason: Some(format!(
                        "validation receipt unproven or missing {missing_fields} binding field(s)"
                    )),
                }
            } else {
                ScorecardDimension::unobserved(
                    "proof_freshness",
                    "Proof Freshness",
                    "No current-candidate validation receipt observed yet",
                )
            }
        } else {
            ScorecardDimension::unobserved(
                "proof_freshness",
                "Proof Freshness",
                "Run `decapod observe validation-plan` or `decapod validate`",
            )
        };

        // 3. Living-spec currency (from observe.specs — supports live 0.193.0 `specs_tree` & `coverage.total`)
        let specs_dim = if let Some(sp) = specs_rpc.ok_value() {
            let res = sp.get("result").unwrap_or(sp);
            let spec_count = res
                .get("specs")
                .or_else(|| res.get("specs_tree"))
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
                .or_else(|| res.pointer("/coverage/total").and_then(Value::as_u64))
                .unwrap_or(0);
            let stale_count = res
                .get("stale_specs")
                .or_else(|| res.get("missing_obligations"))
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
                .unwrap_or(0);
            if spec_count > 0 {
                let pass = spec_count.saturating_sub(stale_count);
                let verdict = if stale_count == 0 {
                    DimensionVerdict::Pass
                } else {
                    DimensionVerdict::Stale
                };
                ScorecardDimension {
                    dimension_id: "living_spec_currency".to_string(),
                    label: "Living-Spec Currency".to_string(),
                    verdict,
                    observed_pass: pass,
                    observed_total: spec_count,
                    evidence_digests: res
                        .pointer("/snapshot/snapshot_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .into_iter()
                        .collect(),
                    remediation_hint: (stale_count > 0)
                        .then(|| "Update living specs and run specs.refresh".to_string()),
                    stale_reason: (stale_count > 0)
                        .then(|| format!("{stale_count} living spec(s) stale")),
                }
            } else {
                ScorecardDimension::unobserved(
                    "living_spec_currency",
                    "Living-Spec Currency",
                    "No living spec inventory reported by observe.specs",
                )
            }
        } else {
            ScorecardDimension::unobserved(
                "living_spec_currency",
                "Living-Spec Currency",
                "Run `decapod observe specs` to verify living-spec currency",
            )
        };

        // 4. Flake budget (from inquisition.sdlc.verification_envelopes_status / flaky_checks)
        let flake_dim = if let Some(inq) = inquisition
            && inq.sdlc.verification_envelopes_status.is_available()
        {
            let flaky_n = inq.sdlc.flaky_checks.len() as u64;
            if flaky_n == 0 {
                ScorecardDimension {
                    dimension_id: "flake_budget".to_string(),
                    label: "Flake Budget".to_string(),
                    verdict: DimensionVerdict::Pass,
                    observed_pass: 1,
                    observed_total: 1,
                    evidence_digests: Vec::new(),
                    remediation_hint: None,
                    stale_reason: None,
                }
            } else {
                ScorecardDimension {
                    dimension_id: "flake_budget".to_string(),
                    label: "Flake Budget".to_string(),
                    verdict: DimensionVerdict::Fail,
                    observed_pass: 0,
                    observed_total: flaky_n,
                    evidence_digests: Vec::new(),
                    remediation_hint: Some(format!(
                        "Eliminate {flaky_n} flaky/retry-masked verification check(s)"
                    )),
                    stale_reason: None,
                }
            }
        } else {
            ScorecardDimension::unobserved(
                "flake_budget",
                "Flake Budget",
                "Verification envelopes unobserved; no synthetic 100% assumed",
            )
        };

        // 5. Supply-chain provenance
        let sc_dim = if let Some(inq) = inquisition
            && inq.sdlc.supply_chain_status.is_available()
            && let Some(ref tier) = inq.sdlc.supply_chain_provenance_tier
        {
            let ok = !tier.eq_ignore_ascii_case("unverified") && !tier.eq_ignore_ascii_case("none");
            ScorecardDimension {
                dimension_id: "supply_chain_provenance".to_string(),
                label: "Supply-Chain Provenance".to_string(),
                verdict: if ok {
                    DimensionVerdict::Pass
                } else {
                    DimensionVerdict::Fail
                },
                observed_pass: u64::from(ok),
                observed_total: 1,
                evidence_digests: vec![format!("provenance_tier:{tier}")],
                remediation_hint: (!ok)
                    .then(|| "Attach SLSA/SBOM supply-chain attestation".to_string()),
                stale_reason: None,
            }
        } else {
            ScorecardDimension::unobserved(
                "supply_chain_provenance",
                "Supply-Chain Provenance",
                "Supply-chain attestation surface unobserved",
            )
        };

        // 6. DR staleness
        let dr_dim = if let Some(inq) = inquisition
            && inq.sdlc.verification_envelopes_status.is_available()
        {
            let stale_dr = inq.sdlc.stale_dr_drills.len() as u64;
            if stale_dr > 0 {
                ScorecardDimension {
                    dimension_id: "dr_staleness".to_string(),
                    label: "DR / Chaos Freshness".to_string(),
                    verdict: DimensionVerdict::Stale,
                    observed_pass: 0,
                    observed_total: stale_dr,
                    evidence_digests: inq
                        .sdlc
                        .stale_dr_drills
                        .iter()
                        .map(|d| d.drill_id.clone())
                        .collect(),
                    remediation_hint: Some("Execute and attest fresh DR restore drill".to_string()),
                    stale_reason: Some(format!("{stale_dr} stale DR drill(s)")),
                }
            } else {
                ScorecardDimension::unobserved(
                    "dr_staleness",
                    "DR / Chaos Freshness",
                    "No explicit passing DR drill evidence observed",
                )
            }
        } else {
            ScorecardDimension::unobserved(
                "dr_staleness",
                "DR / Chaos Freshness",
                "DR/Chaos drill evidence unobserved",
            )
        };

        // 7. CBOM / Post-Quantum readiness
        let cbom_dim = if let Some(inq) = inquisition
            && inq.sdlc.compliance_status.is_available()
        {
            let gaps = inq.sdlc.cbom_blockers.len() as u64;
            if gaps > 0 {
                ScorecardDimension {
                    dimension_id: "cbom_pq_readiness".to_string(),
                    label: "CBOM / PQ Readiness".to_string(),
                    verdict: DimensionVerdict::Fail,
                    observed_pass: 0,
                    observed_total: gaps,
                    evidence_digests: inq
                        .sdlc
                        .cbom_blockers
                        .iter()
                        .map(|c| c.finding_id.clone())
                        .collect(),
                    remediation_hint: Some(format!(
                        "Remediate {gaps} classical/deprecated cryptographic finding(s)"
                    )),
                    stale_reason: None,
                }
            } else {
                ScorecardDimension::unobserved(
                    "cbom_pq_readiness",
                    "CBOM / PQ Readiness",
                    "No CBOM cryptographic inventory denominator observed",
                )
            }
        } else {
            ScorecardDimension::unobserved(
                "cbom_pq_readiness",
                "CBOM / PQ Readiness",
                "CBOM/PQ compliance surface unobserved",
            )
        };

        let mut card = Self {
            schema_version: SCORECARD_SCHEMA_V1.to_string(),
            repo_id: repo_id.to_string(),
            commit_sha,
            branch,
            source_capability,
            tier: ScorecardTier::Unscored,
            tier_ceiling_reason: String::new(),
            dimensions: vec![
                gov_dim, proof_dim, specs_dim, flake_dim, sc_dim, dr_dim, cbom_dim,
            ],
            pass_dimension_count: 0,
            fail_dimension_count: 0,
            stale_dimension_count: 0,
            unobserved_dimension_count: 0,
            observed_at: observed_at.to_string(),
            grants_current_readiness: false,
        };
        card.recompute();
        card
    }
}

fn parse_scorecard_rpc(
    repo_id: &str,
    val: &Value,
    observed_at: &str,
    fallback_commit_sha: &str,
    fallback_branch: &str,
) -> Option<RepoScorecardV1> {
    let res = val.get("result").unwrap_or(val);
    let is_rules_schema = res.get("dimensions").is_none() && res.get("rules").is_some();
    let dims_arr = res
        .get("dimensions")
        .or_else(|| res.get("rules"))
        .and_then(Value::as_array)?;
    let mut dimensions = Vec::new();
    for item in dims_arr {
        let id = item
            .get("dimension_id")
            .or_else(|| item.get("rule_id"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let label = item
            .get("label")
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(&id)
            .to_string();
        let verdict = match item
            .get("verdict")
            .or_else(|| item.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("unobserved")
            .to_ascii_lowercase()
            .as_str()
        {
            "pass" | "passed" => DimensionVerdict::Pass,
            "fail" | "failed" => DimensionVerdict::Fail,
            "stale" => DimensionVerdict::Stale,
            _ => DimensionVerdict::Unobserved,
        };
        let has_explicit_counts =
            item.get("observed_pass").is_some() || item.get("observed_total").is_some();
        let (observed_pass, observed_total) = if has_explicit_counts {
            (
                item.get("observed_pass")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                item.get("observed_total")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            )
        } else if is_rules_schema {
            match verdict {
                DimensionVerdict::Pass => (1, 1),
                DimensionVerdict::Fail | DimensionVerdict::Stale => (0, 1),
                DimensionVerdict::Unobserved => (0, 0),
            }
        } else {
            (0, 0)
        };
        let mut evidence_digests: Vec<String> = item
            .get("evidence_digests")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if evidence_digests.is_empty()
            && let Some(digest) = item
                .get("evidence_digest")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            evidence_digests.push(digest.to_string());
        }
        let remediation_hint = item
            .get("remediation_hint")
            .and_then(Value::as_str)
            .map(redact_secrets);
        let stale_reason = item
            .get("stale_reason")
            .and_then(Value::as_str)
            .map(redact_secrets);
        let mut dim = ScorecardDimension {
            dimension_id: id,
            label,
            verdict,
            observed_pass,
            observed_total,
            evidence_digests,
            remediation_hint,
            stale_reason,
        };
        dim.normalize();
        dimensions.push(dim);
    }

    let mut card = RepoScorecardV1 {
        schema_version: SCORECARD_SCHEMA_V1.to_string(),
        repo_id: res
            .get("repo_id")
            .and_then(Value::as_str)
            .unwrap_or(repo_id)
            .to_string(),
        commit_sha: res
            .get("commit_sha")
            .and_then(Value::as_str)
            .unwrap_or(fallback_commit_sha)
            .to_string(),
        branch: res
            .get("branch")
            .and_then(Value::as_str)
            .unwrap_or(fallback_branch)
            .to_string(),
        source_capability: InquisitionCapabilityState::Available,
        tier: ScorecardTier::Unscored,
        tier_ceiling_reason: String::new(),
        dimensions,
        pass_dimension_count: 0,
        fail_dimension_count: 0,
        stale_dimension_count: 0,
        unobserved_dimension_count: 0,
        observed_at: observed_at.to_string(),
        grants_current_readiness: false,
    };
    card.recompute();
    if is_rules_schema
        && let Some(overall_tier) = res.get("overall_tier").and_then(Value::as_str)
        && card.pass_dimension_count > 0
    {
        let parsed_tier = match overall_tier.trim().to_ascii_lowercase().as_str() {
            "bronze" => ScorecardTier::Bronze,
            "silver" => ScorecardTier::Silver,
            "gold" => ScorecardTier::Gold,
            "platinum"
                if card.fail_dimension_count == 0
                    && card.stale_dimension_count == 0
                    && card.unobserved_dimension_count == 0 =>
            {
                ScorecardTier::Platinum
            }
            _ => ScorecardTier::Unscored,
        };
        if parsed_tier != ScorecardTier::Unscored {
            card.tier = parsed_tier;
            card.tier_ceiling_reason = format!(
                "Decapod observe.scorecard overall_tier={overall_tier} (pass={} fail={} stale={} unobs={})",
                card.pass_dimension_count,
                card.fail_dimension_count,
                card.stale_dimension_count,
                card.unobserved_dimension_count
            );
        }
    }
    Some(card)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupScorecardRollup {
    pub schema_version: String,
    pub group_id: String,
    pub group_name: String,
    /// Strictly bounded by the minimum tier across all member repos — never averages
    /// away an `Unscored` or failing repo into a passing group tier.
    pub effective_group_tier: ScorecardTier,
    pub repo_scorecards: Vec<RepoScorecardV1>,
    pub unobserved_repo_count: usize,
    pub grants_current_readiness: bool,
}

impl GroupScorecardRollup {
    pub fn aggregate(
        group_id: impl Into<String>,
        group_name: impl Into<String>,
        mut repo_scorecards: Vec<RepoScorecardV1>,
    ) -> Self {
        for sc in &mut repo_scorecards {
            sc.recompute();
        }
        let effective_group_tier = repo_scorecards
            .iter()
            .map(|r| r.tier)
            .min()
            .unwrap_or(ScorecardTier::Unscored);
        let unobserved_repo_count = repo_scorecards
            .iter()
            .filter(|r| r.tier == ScorecardTier::Unscored || r.unobserved_dimension_count > 0)
            .count();
        Self {
            schema_version: GROUP_SCORECARD_SCHEMA_V1.to_string(),
            group_id: group_id.into(),
            group_name: group_name.into(),
            effective_group_tier,
            repo_scorecards,
            unobserved_repo_count,
            grants_current_readiness: false,
        }
    }

    pub fn evaluate_group_live(
        group: &GroupConvergenceProjection,
        decapod_bin: Option<&Path>,
    ) -> Self {
        let mut cards = Vec::new();
        for member in &group.repos {
            if let Some(ref local) = member.local_path
                && local.is_dir()
            {
                cards.push(RepoScorecardV1::evaluate_live(
                    local,
                    &member.canonical_repo,
                    None,
                    decapod_bin,
                ));
            } else {
                let mut unobserved = RepoScorecardV1::synthesize_from_inputs(
                    &member.canonical_repo,
                    &RpcOpOutcome::capability_unavailable(
                        "observe.scorecard",
                        "member repo local path unavailable",
                    ),
                    &RpcOpOutcome::capability_unavailable(
                        "observe.specs",
                        "member repo local path unavailable",
                    ),
                    &RpcOpOutcome::capability_unavailable(
                        "observe.validation_plan",
                        "member repo local path unavailable",
                    ),
                    None,
                    &now_iso8601(),
                );
                unobserved.recompute();
                cards.push(unobserved);
            }
        }
        Self::aggregate(&group.group_id, &group.group_name, cards)
    }
}

// ---------------------------------------------------------------------------
// 3. Deterministic War-Room & Scorecard Fixtures (#30)
// ---------------------------------------------------------------------------

pub fn demo_warroom_state(inquisition: &InquisitionProjection) -> IncidentWarRoomState {
    let ts = "2026-12-15T19:15:00Z".to_string();
    let bad_sha = "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3".to_string();
    let good_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string();
    IncidentWarRoomState {
        schema_version: WARROOM_SCHEMA_V1.to_string(),
        incident_id: "inc-2026-1215-checkout".to_string(),
        incident_ref: "sdlc:incident:checkout-retry-spike-42".to_string(),
        repo_id: "DecapodLabs/checkout-service".to_string(),
        title: "Checkout 5xx spike after ledger v2 rollout".to_string(),
        severity: IncidentSeverity::Sev1,
        active: true,
        timeline: vec![
            IncidentTimelineEntry {
                timestamp: "2026-12-15T19:02:00Z".to_string(),
                source: "delivery.lineage".to_string(),
                kind: "deploy".to_string(),
                commit_sha: Some(bad_sha.clone()),
                summary: "Deployed checkout-service v2.4.1-rc1 to production-us-east".to_string(),
                evidence_ref: Some("deploy:prod-us-east:rel-904".to_string()),
            },
            IncidentTimelineEntry {
                timestamp: "2026-12-15T19:06:30Z".to_string(),
                source: "telemetry.slo".to_string(),
                kind: "alert".to_string(),
                commit_sha: Some(bad_sha.clone()),
                summary: "Idempotency conflict rate exceeded 2.4% burn budget".to_string(),
                evidence_ref: Some("sdlc:telemetry:checkout-5xx-burn".to_string()),
            },
            IncidentTimelineEntry {
                timestamp: ts,
                source: "inquisition.root_cause".to_string(),
                kind: "hypothesis".to_string(),
                commit_sha: Some(bad_sha.clone()),
                summary: "Hypothesis #1: schema lock timeout on ledger_entries retry path"
                    .to_string(),
                evidence_ref: Some("inquisition:rca-checkout-42".to_string()),
            },
        ],
        root_cause: inquisition.root_cause.clone(),
        blast_radius: inquisition.impact.clone(),
        deployment_lineage: vec![
            DeploymentLineageNode {
                release_id: "rel-904".to_string(),
                environment: "production-us-east".to_string(),
                commit_sha: bad_sha.clone(),
                hash_alg: "sha1".to_string(),
                branch: "main".to_string(),
                tag: Some("v2.4.1-rc1".to_string()),
                deployed_at: "2026-12-15T19:02:00Z".to_string(),
                state: DeploymentNodeState::Drifted,
                drift_summary: Some(
                    "Runtime pod config drifted from pinned migration lock timeout".to_string(),
                ),
            },
            DeploymentLineageNode {
                release_id: "rel-903".to_string(),
                environment: "production-us-east".to_string(),
                commit_sha: good_sha.clone(),
                hash_alg: "sha1".to_string(),
                branch: "main".to_string(),
                tag: Some("v2.4.0".to_string()),
                deployed_at: "2026-12-14T16:40:00Z".to_string(),
                state: DeploymentNodeState::PreviousKnownGood,
                drift_summary: None,
            },
        ],
        mitigations: vec![
            ActiveMitigation {
                mitigation_id: "mit-01".to_string(),
                summary: "Shift 50% canary traffic back to rel-903 pool".to_string(),
                owner: "sre:oncall-primary".to_string(),
                status: MitigationStatus::InProgress,
                commit_sha: Some(good_sha.clone()),
            },
            ActiveMitigation {
                mitigation_id: "mit-02".to_string(),
                summary: "Prepare governed rollback to v2.4.0 (a1b2c3d)".to_string(),
                owner: "sre:oncall-primary".to_string(),
                status: MitigationStatus::Proposed,
                commit_sha: Some(good_sha.clone()),
            },
        ],
        rollback_prompt: Some(RollbackAdmissionPrompt {
            decision_id: "adm-rb-prod-903".to_string(),
            repo_id: "DecapodLabs/checkout-service".to_string(),
            environment: "production-us-east".to_string(),
            from_commit_sha: bad_sha,
            target_commit_sha: good_sha,
            hash_alg: "sha1".to_string(),
            branch: "main".to_string(),
            tag: Some("v2.4.0".to_string()),
            delivery_posture: DeliveryPolicyPosture::OperatorGovernedExecute,
            admission_status: RollbackAdmissionStatus::AwaitingOperatorConfirmation,
            reason:
                "Restore last-known-good v2.4.0 while ledger_entries lock regression is hardened"
                    .to_string(),
            correlation: ActionCorrelation {
                intent_id: Some("intent:inc-2026-1215-checkout".to_string()),
                run_id: Some("run-warroom-903".to_string()),
                session_id: Some("sess-warroom-01".to_string()),
                work_unit_id: Some("wu-rollback-903".to_string()),
                request_id: Some("req-rb-903".to_string()),
                subject_rev: Some("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string()),
                actor: Some("sre:oncall-primary".to_string()),
                repo_id: Some("DecapodLabs/checkout-service".to_string()),
                custody_id: Some("custody:checkout-service:rel-903".to_string()),
                scope: Some("env:production-us-east:rollback".to_string()),
            },
            requires_readback_verification: true,
            grants_current_readiness: false,
        }),
        rollback_receipts: Vec::new(),
        live_postmortem_notes: vec![
            "Observed 14s lock wait spikes on ledger_entries immediately after rel-904 rollout"
                .to_string(),
        ],
        grants_current_readiness: false,
    }
}

pub fn demo_repo_scorecard() -> RepoScorecardV1 {
    let mut card = RepoScorecardV1 {
        schema_version: SCORECARD_SCHEMA_V1.to_string(),
        repo_id: "DecapodLabs/amnion".to_string(),
        commit_sha: "956124b2b8d298517bfcfd242963adb48bfd8d01".to_string(),
        branch: "main".to_string(),
        source_capability: InquisitionCapabilityState::Available,
        tier: ScorecardTier::Unscored,
        tier_ceiling_reason: String::new(),
        dimensions: vec![
            ScorecardDimension {
                dimension_id: "governance_coverage".to_string(),
                label: "Governance Coverage".to_string(),
                verdict: DimensionVerdict::Pass,
                observed_pass: 14,
                observed_total: 14,
                evidence_digests: vec!["sha256:gov-cov-14of14".to_string()],
                remediation_hint: None,
                stale_reason: None,
            },
            ScorecardDimension {
                dimension_id: "proof_freshness".to_string(),
                label: "Proof Freshness".to_string(),
                verdict: DimensionVerdict::Pass,
                observed_pass: 3,
                observed_total: 3,
                evidence_digests: vec!["ve_current_verified".to_string()],
                remediation_hint: None,
                stale_reason: None,
            },
            ScorecardDimension {
                dimension_id: "living_spec_currency".to_string(),
                label: "Living-Spec Currency".to_string(),
                verdict: DimensionVerdict::Pass,
                observed_pass: 8,
                observed_total: 8,
                evidence_digests: vec!["sha256:specs-manifest-fresh".to_string()],
                remediation_hint: None,
                stale_reason: None,
            },
            ScorecardDimension {
                dimension_id: "flake_budget".to_string(),
                label: "Flake Budget".to_string(),
                verdict: DimensionVerdict::Pass,
                observed_pass: 104,
                observed_total: 104,
                evidence_digests: vec!["cargo-test:0-retries".to_string()],
                remediation_hint: None,
                stale_reason: None,
            },
            ScorecardDimension {
                dimension_id: "supply_chain_provenance".to_string(),
                label: "Supply-Chain Provenance".to_string(),
                verdict: DimensionVerdict::Pass,
                observed_pass: 2,
                observed_total: 2,
                evidence_digests: vec!["slsa-l3:verified".to_string()],
                remediation_hint: None,
                stale_reason: None,
            },
            ScorecardDimension {
                dimension_id: "dr_staleness".to_string(),
                label: "DR / Chaos Freshness".to_string(),
                verdict: DimensionVerdict::Stale,
                observed_pass: 0,
                observed_total: 1,
                evidence_digests: vec!["dr-drill-2026-10".to_string()],
                remediation_hint: Some("Run restore drill within 30-day SLO window".to_string()),
                stale_reason: Some("Last attested DR restore drill is 46 days old".to_string()),
            },
            ScorecardDimension::unobserved(
                "cbom_pq_readiness",
                "CBOM / PQ Readiness",
                "Run CBOM inventory scanner; unobserved checks never promote tier",
            ),
        ],
        pass_dimension_count: 0,
        fail_dimension_count: 0,
        stale_dimension_count: 0,
        unobserved_dimension_count: 0,
        observed_at: "2026-12-15T19:15:00Z".to_string(),
        grants_current_readiness: false,
    };
    card.recompute();
    card
}

pub fn demo_group_scorecard() -> GroupScorecardRollup {
    let mut core = demo_repo_scorecard();
    core.repo_id = "DecapodLabs/core-ledger".to_string();
    core.dimensions[5] = ScorecardDimension {
        dimension_id: "dr_staleness".to_string(),
        label: "DR / Chaos Freshness".to_string(),
        verdict: DimensionVerdict::Pass,
        observed_pass: 2,
        observed_total: 2,
        evidence_digests: vec!["dr-drill-2026-12-10".to_string()],
        remediation_hint: None,
        stale_reason: None,
    };
    core.recompute();

    let checkout = demo_repo_scorecard();
    let mut edge = RepoScorecardV1::synthesize_from_inputs(
        "DecapodLabs/edge-gateway",
        &RpcOpOutcome::capability_unavailable("observe.scorecard", "edge repo offline"),
        &RpcOpOutcome::capability_unavailable("observe.specs", "edge repo offline"),
        &RpcOpOutcome::capability_unavailable("observe.validation_plan", "edge repo offline"),
        None,
        "2026-12-15T19:15:00Z",
    );
    edge.recompute();

    GroupScorecardRollup::aggregate(
        "group:payments-fleet",
        "Payments & Edge Fleet",
        vec![core, checkout, edge],
    )
}
