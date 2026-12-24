//! Interactive Agent-PR Review Workbench & Pre-Merge Simulation Drawer (#29).
//!
//! Combines `observe.pr_manifest` (live in Decapod 0.193.0), Wave 1 `inquisition.impact`
//! structural blast-radius, `inquisition.simulate` (`decapod.simulation-report.v1`), and
//! `decapod.scorecard.v1` into a terminal-native review workbench with receipt-backed
//! review dispositions routed cleanly through Decapod custody.
//!
//! Hard invariants:
//! - Simulation is strictly labeled `CounterfactualEstimate` (`authoritative: false`,
//!   `grants_current_readiness: false`).
//! - Missing or offline surfaces remain explicitly `Unobserved` / `Unavailable` —
//!   never silently flattened into passing checks.
//! - Review dispositions are strictly gated behind `[MODE:GOV]` and never fabricate
//!   `decapod validate` proof readiness.

use crate::actions::{ActionCorrelation, ActionOperation, next_request_id};
use crate::decapod_enrichment::{RpcOpOutcome, run_decapod_rpc_typed};
use crate::decapod_todo::{AuthoredDecapodTodo, DecapodTodoDraft, author_decapod_todo};
use crate::events::{RequestMode, now_iso8601, redact_secrets};
use crate::pincher_adapter::sha256_hex;
use crate::projection::{
    BlastRadiusRing, ImpactProjection, InquisitionCapabilityState, InquisitionProjection,
    StaleAssumptionRecord,
};
use crate::warroom::{DimensionVerdict, RepoScorecardV1, demo_repo_scorecard};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const PR_WORKBENCH_SCHEMA_V1: &str = "amnion.pr_workbench.v1";
pub const SIMULATION_REPORT_SCHEMA_V1: &str = "decapod.simulation-report.v1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WorkbenchError {
    #[error("MODE_GOVERNED_REQUIRED: {0}")]
    GovernedModeRequired(String),
    #[error("INVALID_DISPOSITION: {0}")]
    InvalidDisposition(String),
}

// ---------------------------------------------------------------------------
// 1. Candidate vs Base Diff, Claim Bindings, and IaC/Schema Compatibility
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateDiffSummary {
    pub repo_id: String,
    pub change_id: String,
    pub proposed_title: String,
    pub target_base_branch: String,
    pub target_base_sha: String,
    pub candidate_sha: String,
    pub included_branch: String,
    pub plan_approval_label: String,
    pub readiness_verdict: String,
    pub publication_disposition: String,
    pub correspondence_state: String,
    pub baseline_moved_vs_change_base: bool,
    pub commits_since_base: Vec<String>,
    pub changed_files: Vec<String>,
    pub uncommitted_files: Vec<String>,
    pub living_spec_files_changed: Vec<String>,
    pub code_files_changed: Vec<String>,
    pub drift_flags: Vec<String>,
    pub correspondence_details: Vec<String>,
    pub diff_stat_observed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimBindingStatus {
    VerifiedCurrent,
    Unproven,
    Stale,
    Contradicted,
    Abstained,
    #[default]
    Unobserved,
}

impl ClaimBindingStatus {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::VerifiedCurrent => "[CLM:VER]",
            Self::Unproven => "[CLM:UNPRV]",
            Self::Stale => "[CLM:STALE]",
            Self::Contradicted => "[CLM:CNTR]",
            Self::Abstained => "[CLM:ABST]",
            Self::Unobserved => "[CLM:UNOBS]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimProofBinding {
    pub claim_id: String,
    pub statement: String,
    pub proof_gate: String,
    pub status: ClaimBindingStatus,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_sha: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityProofSummary {
    pub iac_status: String,
    pub schema_status: String,
    pub lock_risk: String,
    #[serde(default)]
    pub breaking_consumers: Vec<String>,
    pub capability_state: InquisitionCapabilityState,
}

// ---------------------------------------------------------------------------
// 2. Pre-Merge Simulation Drawer (`decapod.simulation-report.v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreconditionVerdict {
    Pass,
    Warning,
    Fail,
    #[default]
    Unobserved,
    Unavailable,
}

impl PreconditionVerdict {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::Pass => "[PRE:PASS]",
            Self::Warning => "[PRE:WARN]",
            Self::Fail => "[PRE:FAIL]",
            Self::Unobserved => "[PRE:UNOBS]",
            Self::Unavailable => "[PRE:UNAVAIL]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationPrecondition {
    pub id: String,
    pub label: String,
    pub verdict: PreconditionVerdict,
    pub detail: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulationVerdict {
    CleanEstimate,
    RiskDetected,
    BlockedPrecondition,
    #[default]
    UnobservedOrUnavailable,
}

impl SimulationVerdict {
    pub fn text_badge(self) -> &'static str {
        match self {
            Self::CleanEstimate => "[SIM:CLEAN-EST]",
            Self::RiskDetected => "[SIM:RISK]",
            Self::BlockedPrecondition => "[SIM:BLOCK]",
            Self::UnobservedOrUnavailable => "[SIM:UNOBS]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMergeSimulationDrawer {
    pub schema_version: String,
    /// Always `"CounterfactualEstimate"` — simulation never constitutes proof.
    pub classification: String,
    pub authoritative: bool,
    pub grants_current_readiness: bool,
    pub source_capability: InquisitionCapabilityState,
    pub overall_estimate: SimulationVerdict,
    pub preconditions: Vec<SimulationPrecondition>,
    #[serde(default)]
    pub blast_radius_rings: Vec<BlastRadiusRing>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorecard_tier_impact: Option<String>,
    #[serde(default)]
    pub blind_spots: Vec<String>,
    pub evaluated_at: String,
}

impl PreMergeSimulationDrawer {
    pub fn clamp_non_authoritative(&mut self) {
        self.schema_version = SIMULATION_REPORT_SCHEMA_V1.to_string();
        self.classification = "CounterfactualEstimate".to_string();
        self.authoritative = false;
        self.grants_current_readiness = false;
    }

    /// Deterministically evaluates pre-merge preconditions (`mergeability`,
    /// `conflict_risk`, `invariant_preservation`, `proof_freshness`) from observed
    /// manifest, Inquisition impact, optional `inquisition.simulate` RPC output, and
    /// maturity scorecard — strictly preserving `Unobserved`/`Unavailable` when data
    /// is missing or offline and clamping `grants_current_readiness = false`.
    pub fn evaluate_deterministic(
        diff: &CandidateDiffSummary,
        impact: &ImpactProjection,
        scorecard: &RepoScorecardV1,
        simulate_rpc: &RpcOpOutcome,
        stale_assumptions: &[StaleAssumptionRecord],
        evaluated_at: &str,
    ) -> Self {
        let mut blind_spots = impact.blind_spots.clone();
        let source_capability = match simulate_rpc {
            RpcOpOutcome::Available(_) => InquisitionCapabilityState::Available,
            RpcOpOutcome::NotAdvertised { operation, reason } => {
                InquisitionCapabilityState::NotAdvertised {
                    operation: operation.clone(),
                    reason: reason.clone(),
                }
            }
            RpcOpOutcome::CapabilityUnavailable { operation, reason }
            | RpcOpOutcome::TransportUnavailable { operation, reason } => {
                blind_spots.push(format!(
                    "{operation} unavailable ({reason}); running deterministic local precondition simulation only"
                ));
                InquisitionCapabilityState::CapabilityUnavailable {
                    operation: operation.clone(),
                    reason: reason.clone(),
                }
            }
            RpcOpOutcome::Failed { operation, reason } => {
                blind_spots.push(format!("{operation} failed ({reason})"));
                InquisitionCapabilityState::Unsupported {
                    operation: operation.clone(),
                    reason: reason.clone(),
                }
            }
        };

        // 1. Mergeability precondition
        let mergeability = if !diff.diff_stat_observed {
            SimulationPrecondition {
                id: "mergeability".to_string(),
                label: "Mergeability vs Accepted Base".to_string(),
                verdict: PreconditionVerdict::Unobserved,
                detail: "observe.pr_manifest not observed; mergeability unknown".to_string(),
                evidence_refs: Vec::new(),
            }
        } else if diff.baseline_moved_vs_change_base {
            SimulationPrecondition {
                id: "mergeability".to_string(),
                label: "Mergeability vs Accepted Base".to_string(),
                verdict: PreconditionVerdict::Fail,
                detail: format!(
                    "Accepted target {} moved ahead of change base; rebase/reconcile required",
                    diff.target_base_branch
                ),
                evidence_refs: vec![format!("base:{}", diff.target_base_sha)],
            }
        } else {
            SimulationPrecondition {
                id: "mergeability".to_string(),
                label: "Mergeability vs Accepted Base".to_string(),
                verdict: PreconditionVerdict::Pass,
                detail: format!(
                    "Change base aligns with {} ({})",
                    diff.target_base_branch,
                    diff.target_base_sha.chars().take(7).collect::<String>()
                ),
                evidence_refs: vec![
                    format!("base:{}", diff.target_base_sha),
                    format!("head:{}", diff.candidate_sha),
                ],
            }
        };

        // 2. Conflict risk precondition
        let conflict_risk = if !diff.diff_stat_observed {
            SimulationPrecondition {
                id: "conflict_risk".to_string(),
                label: "Conflict & Dirty Worktree Risk".to_string(),
                verdict: PreconditionVerdict::Unobserved,
                detail: "Worktree and file overlap data unobserved".to_string(),
                evidence_refs: Vec::new(),
            }
        } else if !diff.uncommitted_files.is_empty() {
            SimulationPrecondition {
                id: "conflict_risk".to_string(),
                label: "Conflict & Dirty Worktree Risk".to_string(),
                verdict: PreconditionVerdict::Fail,
                detail: format!(
                    "{} uncommitted file(s) omitted from candidate HEAD: {}",
                    diff.uncommitted_files.len(),
                    diff.uncommitted_files.join(", ")
                ),
                evidence_refs: diff.uncommitted_files.clone(),
            }
        } else if !impact.unmapped_changed_paths.is_empty() {
            SimulationPrecondition {
                id: "conflict_risk".to_string(),
                label: "Conflict & Dirty Worktree Risk".to_string(),
                verdict: PreconditionVerdict::Warning,
                detail: format!(
                    "{} unmapped changed path(s) lack structural ownership graph coverage",
                    impact.unmapped_changed_paths.len()
                ),
                evidence_refs: impact.unmapped_changed_paths.clone(),
            }
        } else {
            SimulationPrecondition {
                id: "conflict_risk".to_string(),
                label: "Conflict & Dirty Worktree Risk".to_string(),
                verdict: PreconditionVerdict::Pass,
                detail: "Clean committed candidate with zero uncommitted edits".to_string(),
                evidence_refs: vec![format!("head:{}", diff.candidate_sha)],
            }
        };

        // 3. Invariant preservation precondition
        let invariant_preservation = if !diff.diff_stat_observed {
            SimulationPrecondition {
                id: "invariant_preservation".to_string(),
                label: "Invariants & Living-Spec Coverage".to_string(),
                verdict: PreconditionVerdict::Unobserved,
                detail: "Changed file inventory unobserved".to_string(),
                evidence_refs: Vec::new(),
            }
        } else if !diff.code_files_changed.is_empty() && diff.living_spec_files_changed.is_empty() {
            SimulationPrecondition {
                id: "invariant_preservation".to_string(),
                label: "Invariants & Living-Spec Coverage".to_string(),
                verdict: PreconditionVerdict::Fail,
                detail: "Code files changed without a material authored update to .decapod/managed/specs/*.md".to_string(),
                evidence_refs: diff.code_files_changed.clone(),
            }
        } else if impact.structural_observation_absent {
            blind_spots.push("STRUCTURAL_OBSERVATION_ABSENT in impact graph".to_string());
            SimulationPrecondition {
                id: "invariant_preservation".to_string(),
                label: "Invariants & Living-Spec Coverage".to_string(),
                verdict: PreconditionVerdict::Warning,
                detail: "Living specs updated, but structural impact observation is absent"
                    .to_string(),
                evidence_refs: diff.living_spec_files_changed.clone(),
            }
        } else {
            SimulationPrecondition {
                id: "invariant_preservation".to_string(),
                label: "Invariants & Living-Spec Coverage".to_string(),
                verdict: PreconditionVerdict::Pass,
                detail: format!(
                    "{} living spec file(s) updated alongside {} code file(s)",
                    diff.living_spec_files_changed.len(),
                    diff.code_files_changed.len()
                ),
                evidence_refs: diff.living_spec_files_changed.clone(),
            }
        };

        // 4. Proof freshness precondition
        let proof_freshness = if !diff.diff_stat_observed {
            SimulationPrecondition {
                id: "proof_freshness".to_string(),
                label: "Validation & Assumption Freshness".to_string(),
                verdict: PreconditionVerdict::Unavailable,
                detail: "Validation correspondence unavailable offline".to_string(),
                evidence_refs: Vec::new(),
            }
        } else if diff
            .drift_flags
            .iter()
            .any(|f| f.contains("validation_stale") || f.contains("missing"))
            || diff.readiness_verdict != "proven"
        {
            SimulationPrecondition {
                id: "proof_freshness".to_string(),
                label: "Validation & Assumption Freshness".to_string(),
                verdict: PreconditionVerdict::Fail,
                detail: format!(
                    "readiness_verdict={} (run `decapod validate` on exact candidate HEAD)",
                    diff.readiness_verdict
                ),
                evidence_refs: diff.drift_flags.clone(),
            }
        } else if !stale_assumptions.is_empty() {
            SimulationPrecondition {
                id: "proof_freshness".to_string(),
                label: "Validation & Assumption Freshness".to_string(),
                verdict: PreconditionVerdict::Warning,
                detail: format!(
                    "{} unresolved or stale assumption(s) require reviewer inspection",
                    stale_assumptions.len()
                ),
                evidence_refs: stale_assumptions
                    .iter()
                    .map(|a| a.assumption_id.clone())
                    .collect(),
            }
        } else {
            SimulationPrecondition {
                id: "proof_freshness".to_string(),
                label: "Validation & Assumption Freshness".to_string(),
                verdict: PreconditionVerdict::Pass,
                detail: "Validation receipt matches candidate HEAD with zero stale assumptions"
                    .to_string(),
                evidence_refs: vec![format!("head:{}", diff.candidate_sha)],
            }
        };

        // Harvest any extra blind spots or counterfactual signals from live `inquisition.simulate`.
        if let Some(sim_val) = simulate_rpc.ok_value() {
            let res = sim_val.get("result").unwrap_or(sim_val);
            if let Some(arr) = res.get("blind_spots").and_then(Value::as_array) {
                for item in arr.iter().filter_map(Value::as_str) {
                    let clean = redact_secrets(item);
                    if !blind_spots.contains(&clean) {
                        blind_spots.push(clean);
                    }
                }
            }
        }

        let preconditions = vec![
            mergeability,
            conflict_risk,
            invariant_preservation,
            proof_freshness,
        ];

        let any_fail = preconditions
            .iter()
            .any(|p| p.verdict == PreconditionVerdict::Fail);
        let any_unobs = preconditions.iter().any(|p| {
            matches!(
                p.verdict,
                PreconditionVerdict::Unobserved | PreconditionVerdict::Unavailable
            )
        });
        let any_warn = preconditions
            .iter()
            .any(|p| p.verdict == PreconditionVerdict::Warning);

        let overall_estimate = if any_fail {
            SimulationVerdict::BlockedPrecondition
        } else if any_unobs {
            SimulationVerdict::UnobservedOrUnavailable
        } else if any_warn || scorecard.fail_dimension_count > 0 {
            SimulationVerdict::RiskDetected
        } else {
            SimulationVerdict::CleanEstimate
        };

        let scorecard_tier_impact = Some(format!(
            "Current tier: {} (pass={} fail={} stale={} unobs={})",
            scorecard.tier.label(),
            scorecard.pass_dimension_count,
            scorecard.fail_dimension_count,
            scorecard.stale_dimension_count,
            scorecard.unobserved_dimension_count,
        ));

        let mut drawer = Self {
            schema_version: SIMULATION_REPORT_SCHEMA_V1.to_string(),
            classification: "CounterfactualEstimate".to_string(),
            authoritative: false,
            grants_current_readiness: false,
            source_capability,
            overall_estimate,
            preconditions,
            blast_radius_rings: impact.blast_radius_rings.clone(),
            scorecard_tier_impact,
            blind_spots,
            evaluated_at: evaluated_at.to_string(),
        };
        drawer.clamp_non_authoritative();
        drawer
    }
}

// ---------------------------------------------------------------------------
// 3. Receipt-Backed Review Dispositions (`[MODE:GOV]`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ReviewDispositionKind {
    Approve { note: String },
    RequestRevisionOrCounterexample { target_ref: String, note: String },
    Escalate { reason_code: String, note: String },
}

impl ReviewDispositionKind {
    pub fn operation(&self) -> ActionOperation {
        match self {
            Self::Approve { .. } => ActionOperation::ReviewApprove,
            Self::RequestRevisionOrCounterexample { .. } => ActionOperation::ReviewRequestRevision,
            Self::Escalate { .. } => ActionOperation::ReviewEscalate,
        }
    }

    pub fn text_badge(&self) -> &'static str {
        match self {
            Self::Approve { .. } => "[REV:APPROVE]",
            Self::RequestRevisionOrCounterexample { .. } => "[REV:REVISE]",
            Self::Escalate { .. } => "[REV:ESCALATE]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDispositionReceipt {
    pub receipt_id: String,
    pub receipt_sha256: String,
    pub disposition: ReviewDispositionKind,
    pub actor: String,
    pub repo_id: String,
    pub change_id: String,
    pub candidate_sha: String,
    pub base_sha: String,
    pub correlation: ActionCorrelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_up_todo_draft: Option<DecapodTodoDraft>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authored_todo: Option<AuthoredDecapodTodo>,
    pub recorded_at: String,
    /// Human review receipt records review custody without bypassing `decapod validate`.
    pub authoritative: bool,
    pub grants_merge_authority: bool,
}

// ---------------------------------------------------------------------------
// 4. Unified Agent-PR Review Workbench Projection (`amnion.pr_workbench.v1`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrReviewWorkbench {
    pub schema_version: String,
    pub pr_manifest_capability: InquisitionCapabilityState,
    pub diff: CandidateDiffSummary,
    #[serde(default)]
    pub claim_bindings: Vec<ClaimProofBinding>,
    #[serde(default)]
    pub unresolved_assumptions: Vec<StaleAssumptionRecord>,
    pub impact: ImpactProjection,
    pub compatibility: CompatibilityProofSummary,
    pub scorecard: RepoScorecardV1,
    pub simulation: PreMergeSimulationDrawer,
    #[serde(default)]
    pub review_receipts: Vec<ReviewDispositionReceipt>,
    pub grants_current_readiness: bool,
}

impl PrReviewWorkbench {
    /// Evaluates the full PR Review Workbench read-only from live Decapod 0.193.0
    /// (`observe.pr_manifest`, `inquisition.simulate`, `observe.scorecard`, and Wave 1
    /// `InquisitionProjection`).
    pub fn evaluate_live(
        repo: &Path,
        repo_id: &str,
        inquisition: &InquisitionProjection,
        decapod_bin: Option<&Path>,
    ) -> Self {
        let bin = decapod_bin
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("DECAPOD_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("decapod"));
        let pr_rpc = run_decapod_rpc_typed(&bin, repo, "observe.pr_manifest");
        let sim_rpc = run_decapod_rpc_typed(&bin, repo, "inquisition.simulate");
        let scorecard =
            RepoScorecardV1::evaluate_live(repo, repo_id, Some(inquisition), decapod_bin);
        Self::synthesize_from_inputs(
            repo_id,
            &pr_rpc,
            &sim_rpc,
            inquisition,
            scorecard,
            &now_iso8601(),
        )
    }

    pub fn synthesize_from_inputs(
        repo_id: &str,
        pr_manifest_rpc: &RpcOpOutcome,
        simulate_rpc: &RpcOpOutcome,
        inquisition: &InquisitionProjection,
        scorecard: RepoScorecardV1,
        observed_at: &str,
    ) -> Self {
        let (pr_manifest_capability, diff) = parse_pr_manifest(repo_id, pr_manifest_rpc);

        let mut claim_bindings = Vec::new();
        for c in &inquisition.coverage.verified_current {
            claim_bindings.push(ClaimProofBinding {
                claim_id: c.clone(),
                statement: format!("Verified current claim: {c}"),
                proof_gate: "decapod validate".to_string(),
                status: ClaimBindingStatus::VerifiedCurrent,
                evidence_refs: inquisition
                    .coverage
                    .receipt
                    .as_ref()
                    .and_then(|r| r.result_digest.clone())
                    .into_iter()
                    .collect(),
                subject_sha: Some(diff.candidate_sha.clone()),
            });
        }
        for c in &inquisition.coverage.asserted_unproven {
            claim_bindings.push(ClaimProofBinding {
                claim_id: c.clone(),
                statement: format!("Asserted unproven claim: {c}"),
                proof_gate: "decapod validate".to_string(),
                status: ClaimBindingStatus::Unproven,
                evidence_refs: Vec::new(),
                subject_sha: Some(diff.candidate_sha.clone()),
            });
        }
        for c in &inquisition.coverage.stale_or_drifted {
            claim_bindings.push(ClaimProofBinding {
                claim_id: c.clone(),
                statement: format!("Stale or drifted claim: {c}"),
                proof_gate: "decapod validate".to_string(),
                status: ClaimBindingStatus::Stale,
                evidence_refs: Vec::new(),
                subject_sha: Some(diff.candidate_sha.clone()),
            });
        }
        for c in &inquisition.coverage.contradicted_or_counterexampled {
            claim_bindings.push(ClaimProofBinding {
                claim_id: c.clone(),
                statement: format!("Contradicted claim: {c}"),
                proof_gate: "counterexample".to_string(),
                status: ClaimBindingStatus::Contradicted,
                evidence_refs: Vec::new(),
                subject_sha: Some(diff.candidate_sha.clone()),
            });
        }
        for c in &inquisition.coverage.abstained_or_inaccessible {
            claim_bindings.push(ClaimProofBinding {
                claim_id: c.clone(),
                statement: format!("Abstained/inaccessible claim: {c}"),
                proof_gate: "abstained".to_string(),
                status: ClaimBindingStatus::Abstained,
                evidence_refs: Vec::new(),
                subject_sha: Some(diff.candidate_sha.clone()),
            });
        }

        let mut unresolved_assumptions = inquisition.handoff.stale_assumptions.clone();
        for a in &inquisition.sdlc.stale_assumptions {
            if !unresolved_assumptions
                .iter()
                .any(|x| x.assumption_id == a.assumption_id)
            {
                unresolved_assumptions.push(a.clone());
            }
        }
        for a in &inquisition.root_cause.broken_assumptions {
            if !unresolved_assumptions
                .iter()
                .any(|x| x.assumption_id == a.assumption_id)
            {
                unresolved_assumptions.push(a.clone());
            }
        }

        let compatibility = if !inquisition.sdlc.migration_blockers.is_empty() {
            CompatibilityProofSummary {
                iac_status: "observed_with_blockers".to_string(),
                schema_status: "breaking_migration_detected".to_string(),
                lock_risk: inquisition.sdlc.migration_blockers[0]
                    .classification
                    .clone(),
                breaking_consumers: inquisition
                    .sdlc
                    .migration_blockers
                    .iter()
                    .map(|m| format!("{}: {}", m.migration_ref, m.detail))
                    .collect(),
                capability_state: InquisitionCapabilityState::Available,
            }
        } else if inquisition.sdlc.sdlc_status.is_available() {
            CompatibilityProofSummary {
                iac_status: "no_observed_iac_drift".to_string(),
                schema_status: "no_observed_breaking_migrations".to_string(),
                lock_risk: "low_observed".to_string(),
                breaking_consumers: Vec::new(),
                capability_state: InquisitionCapabilityState::Available,
            }
        } else {
            CompatibilityProofSummary {
                iac_status: "unobserved".to_string(),
                schema_status: "unobserved".to_string(),
                lock_risk: "unobserved".to_string(),
                breaking_consumers: Vec::new(),
                capability_state: inquisition.sdlc.sdlc_status.clone(),
            }
        };

        let simulation = PreMergeSimulationDrawer::evaluate_deterministic(
            &diff,
            &inquisition.impact,
            &scorecard,
            simulate_rpc,
            &unresolved_assumptions,
            observed_at,
        );

        Self {
            schema_version: PR_WORKBENCH_SCHEMA_V1.to_string(),
            pr_manifest_capability,
            diff,
            claim_bindings,
            unresolved_assumptions,
            impact: inquisition.impact.clone(),
            compatibility,
            scorecard,
            simulation,
            review_receipts: Vec::new(),
            grants_current_readiness: false,
        }
    }

    /// Records a receipt-backed human review disposition (`Approve`,
    /// `RequestRevisionOrCounterexample`, or `Escalate`), strictly gated behind
    /// `[MODE:GOV]` (`RequestMode::GovernedChange`) and optionally routing a targeted
    /// revision/counterexample todo through Decapod custody.
    pub fn record_disposition(
        &mut self,
        mode: RequestMode,
        disposition: ReviewDispositionKind,
        actor: &str,
        repo_for_todo: Option<&Path>,
        decapod_bin: Option<&Path>,
    ) -> Result<ReviewDispositionReceipt, WorkbenchError> {
        if mode != RequestMode::GovernedChange {
            return Err(WorkbenchError::GovernedModeRequired(
                "PR review disposition routing requires [MODE:GOV] (RequestMode::GovernedChange)"
                    .to_string(),
            ));
        }

        let follow_up_todo_draft = match &disposition {
            ReviewDispositionKind::Approve { .. } => None,
            ReviewDispositionKind::RequestRevisionOrCounterexample { target_ref, note } => {
                if note.trim().is_empty() {
                    return Err(WorkbenchError::InvalidDisposition(
                        "Targeted counterexample/revision request requires a non-empty note"
                            .to_string(),
                    ));
                }
                let clean_ref = if target_ref.trim().is_empty() {
                    format!("change:{}", self.diff.change_id)
                } else {
                    target_ref.trim().to_string()
                };
                let title = format!(
                    "Review revision ({}): {}",
                    self.diff.candidate_sha.chars().take(7).collect::<String>(),
                    redact_secrets(note.trim())
                );
                let op_seed = format!(
                    "rev|{}|{}|{}|{}",
                    self.diff.repo_id, self.diff.candidate_sha, clean_ref, note
                );
                let op_id = format!("rev_{}", &sha256_hex(op_seed.as_bytes())[..16]);
                Some(
                    DecapodTodoDraft::new(title)
                        .with_description(format!(
                            "Change ID: {}\nCandidate SHA: {}\nTarget Ref: {}\nReviewer: {}\n\nRevision / Counterexample Request:\n{}",
                            self.diff.change_id,
                            self.diff.candidate_sha,
                            clean_ref,
                            actor,
                            redact_secrets(note.trim())
                        ))
                        .with_priority("high")
                        .with_tags("pr-review,counterexample-request")
                        .with_ref(clean_ref)
                        .with_operation_id(op_id),
                )
            }
            ReviewDispositionKind::Escalate { reason_code, note } => {
                if reason_code.trim().is_empty() || note.trim().is_empty() {
                    return Err(WorkbenchError::InvalidDisposition(
                        "Escalation requires non-empty reason_code and note".to_string(),
                    ));
                }
                None
            }
        };

        let authored_todo =
            if let (Some(draft), Some(repo)) = (&follow_up_todo_draft, repo_for_todo) {
                author_decapod_todo(repo, draft, decapod_bin).ok()
            } else {
                None
            };

        let req_id = next_request_id();
        let receipt_id = format!("rev-rcpt-{req_id}");
        let recorded_at = now_iso8601();
        let correlation = ActionCorrelation {
            intent_id: Some(format!("intent:{}", self.diff.change_id)),
            run_id: None,
            session_id: None,
            work_unit_id: authored_todo.as_ref().map(|t| t.id.clone()),
            request_id: Some(req_id),
            subject_rev: Some(self.diff.candidate_sha.clone()),
            actor: Some(actor.to_string()),
            repo_id: Some(self.diff.repo_id.clone()),
            custody_id: Some(format!("pr:{}", self.diff.change_id)),
            scope: Some(self.diff.included_branch.clone()),
        };

        let canonical = format!(
            "v1|id={}|op={}|actor={}|repo={}|change={}|cand={}|base={}",
            receipt_id,
            disposition.operation().as_str(),
            actor,
            self.diff.repo_id,
            self.diff.change_id,
            self.diff.candidate_sha,
            self.diff.target_base_sha,
        );
        let receipt_sha256 = sha256_hex(canonical.as_bytes());

        let receipt = ReviewDispositionReceipt {
            receipt_id,
            receipt_sha256,
            disposition,
            actor: actor.to_string(),
            repo_id: self.diff.repo_id.clone(),
            change_id: self.diff.change_id.clone(),
            candidate_sha: self.diff.candidate_sha.clone(),
            base_sha: self.diff.target_base_sha.clone(),
            correlation,
            follow_up_todo_draft,
            authored_todo,
            recorded_at,
            authoritative: false,
            grants_merge_authority: false,
        };
        self.review_receipts.push(receipt.clone());
        Ok(receipt)
    }
}

fn parse_pr_manifest(
    repo_id: &str,
    outcome: &RpcOpOutcome,
) -> (InquisitionCapabilityState, CandidateDiffSummary) {
    let Some(val) = outcome.ok_value() else {
        let cap = match outcome {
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
        return (
            cap,
            CandidateDiffSummary {
                repo_id: repo_id.to_string(),
                change_id: "unobserved".to_string(),
                proposed_title: "PR manifest unavailable".to_string(),
                target_base_branch: "unknown".to_string(),
                target_base_sha: "unobserved".to_string(),
                candidate_sha: "unobserved".to_string(),
                included_branch: "unknown".to_string(),
                plan_approval_label: "unobserved".to_string(),
                readiness_verdict: "unobserved".to_string(),
                publication_disposition: "unobserved".to_string(),
                correspondence_state: "unobserved".to_string(),
                baseline_moved_vs_change_base: false,
                commits_since_base: Vec::new(),
                changed_files: Vec::new(),
                uncommitted_files: Vec::new(),
                living_spec_files_changed: Vec::new(),
                code_files_changed: Vec::new(),
                drift_flags: Vec::new(),
                correspondence_details: Vec::new(),
                diff_stat_observed: false,
            },
        );
    };

    let res = val.get("result").unwrap_or(val);
    let pr = res.get("prospective_pr").unwrap_or(res);
    let corr = res.get("correspondence");
    let snap = res.get("snapshot");

    let changed_files = json_str_list(pr.get("changed_files"));
    let uncommitted_files = json_str_list(pr.get("uncommitted_files"));
    let living_spec_files_changed: Vec<String> = changed_files
        .iter()
        .filter(|p| p.starts_with(".decapod/managed/specs/") && p.ends_with(".md"))
        .cloned()
        .collect();
    let code_files_changed: Vec<String> = changed_files
        .iter()
        .filter(|p| !p.starts_with(".decapod/"))
        .cloned()
        .collect();

    let summary = CandidateDiffSummary {
        repo_id: snap
            .and_then(|s| s.pointer("/repository/repo_id"))
            .and_then(Value::as_str)
            .unwrap_or(repo_id)
            .to_string(),
        change_id: pr
            .get("change_id")
            .and_then(Value::as_str)
            .unwrap_or("unobserved")
            .to_string(),
        proposed_title: pr
            .get("proposed_title")
            .and_then(Value::as_str)
            .unwrap_or("Untitled prospective PR")
            .to_string(),
        target_base_branch: pr
            .get("target_base_branch")
            .and_then(Value::as_str)
            .unwrap_or("origin/main")
            .to_string(),
        target_base_sha: pr
            .get("target_base_sha")
            .and_then(Value::as_str)
            .unwrap_or("unobserved")
            .to_string(),
        candidate_sha: snap
            .and_then(|s| s.pointer("/worktree/head_commit"))
            .and_then(Value::as_str)
            .unwrap_or("unobserved")
            .to_string(),
        included_branch: pr
            .get("included_branch")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        plan_approval_label: pr
            .get("plan_approval_label")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        readiness_verdict: pr
            .get("readiness_verdict")
            .and_then(Value::as_str)
            .unwrap_or("not_proven")
            .to_string(),
        publication_disposition: res
            .get("publication_disposition")
            .and_then(Value::as_str)
            .unwrap_or("not_published")
            .to_string(),
        correspondence_state: corr
            .and_then(|c| c.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        baseline_moved_vs_change_base: snap
            .and_then(|s| s.pointer("/baseline/baseline_moved_vs_change_base"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        commits_since_base: json_str_list(pr.get("commits_since_base")),
        changed_files,
        uncommitted_files,
        living_spec_files_changed,
        code_files_changed,
        drift_flags: json_str_list(corr.and_then(|c| c.get("drift_flags"))),
        correspondence_details: json_str_list(corr.and_then(|c| c.get("details"))),
        diff_stat_observed: true,
    };

    (InquisitionCapabilityState::Available, summary)
}

fn json_str_list(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Deterministic fixture for `--fixture` mode & tests (#29).
pub fn demo_pr_workbench(inquisition: &InquisitionProjection) -> PrReviewWorkbench {
    let diff = CandidateDiffSummary {
        repo_id: "DecapodLabs/amnion".to_string(),
        change_id: "change_01M9_DEMO_PR".to_string(),
        proposed_title: "Add governed retry backoff and schema migration guard".to_string(),
        target_base_branch: "origin/main".to_string(),
        target_base_sha: "956124b2b8d298517bfcfd242963adb48bfd8d01".to_string(),
        candidate_sha: "c0ffee1234567890abcdef1234567890abcdef12".to_string(),
        included_branch: "agent/reviewer/retry-guard".to_string(),
        plan_approval_label: "approved".to_string(),
        readiness_verdict: "proven".to_string(),
        publication_disposition: "not_published".to_string(),
        correspondence_state: "aligned_candidate".to_string(),
        baseline_moved_vs_change_base: false,
        commits_since_base: vec!["c0ffee1".to_string()],
        changed_files: vec![
            "src/ledger_client.rs".to_string(),
            "tests/idempotency.rs".to_string(),
            ".decapod/managed/specs/ARCHITECTURE.md".to_string(),
        ],
        uncommitted_files: Vec::new(),
        living_spec_files_changed: vec![".decapod/managed/specs/ARCHITECTURE.md".to_string()],
        code_files_changed: vec![
            "src/ledger_client.rs".to_string(),
            "tests/idempotency.rs".to_string(),
        ],
        drift_flags: Vec::new(),
        correspondence_details: Vec::new(),
        diff_stat_observed: true,
    };
    let mut scorecard = demo_repo_scorecard();
    // Ensure demo scorecard shows a concrete Silver tier with explicit stale/unobs dimensions.
    scorecard.dimensions[5].verdict = DimensionVerdict::Stale;
    scorecard.recompute();

    let sim_rpc = RpcOpOutcome::capability_unavailable(
        "inquisition.simulate",
        "offline fixture: running deterministic local precondition simulator",
    );
    let mut unresolved_assumptions = inquisition.handoff.stale_assumptions.clone();
    if unresolved_assumptions.is_empty() {
        unresolved_assumptions.push(StaleAssumptionRecord {
            assumption_id: "assump-lock-window".to_string(),
            summary: "Online DDL lock wait stays under 500ms at peak load".to_string(),
            stale_reason: "Awaiting staging load replay".to_string(),
            revision_anchor: Some(diff.candidate_sha.clone()),
        });
    }

    let simulation = PreMergeSimulationDrawer::evaluate_deterministic(
        &diff,
        &inquisition.impact,
        &scorecard,
        &sim_rpc,
        &unresolved_assumptions,
        "2026-12-15T19:20:00Z",
    );

    let claim_bindings = vec![
        ClaimProofBinding {
            claim_id: "claim-retry-idempotency".to_string(),
            statement: "Duplicate ledger submissions never double-charge on timeout".to_string(),
            proof_gate: "cargo test --test idempotency".to_string(),
            status: ClaimBindingStatus::VerifiedCurrent,
            evidence_refs: vec!["ve_demo_current".to_string()],
            subject_sha: Some(diff.candidate_sha.clone()),
        },
        ClaimProofBinding {
            claim_id: "claim-migration-zero-lock".to_string(),
            statement: "Migration adds index concurrently without table lock".to_string(),
            proof_gate: "inquisition.simulate / schema-check".to_string(),
            status: ClaimBindingStatus::Unproven,
            evidence_refs: Vec::new(),
            subject_sha: Some(diff.candidate_sha.clone()),
        },
    ];

    PrReviewWorkbench {
        schema_version: PR_WORKBENCH_SCHEMA_V1.to_string(),
        pr_manifest_capability: InquisitionCapabilityState::Available,
        diff,
        claim_bindings,
        unresolved_assumptions,
        impact: inquisition.impact.clone(),
        compatibility: CompatibilityProofSummary {
            iac_status: "unobserved".to_string(),
            schema_status: "breaking_lock_risk_flagged".to_string(),
            lock_risk: "access_exclusive_lock_warning".to_string(),
            breaking_consumers: vec!["checkout-service: ledger_entries writer".to_string()],
            capability_state: InquisitionCapabilityState::Available,
        },
        scorecard,
        simulation,
        review_receipts: Vec::new(),
        grants_current_readiness: false,
    }
}
