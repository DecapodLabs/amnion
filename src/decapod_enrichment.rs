use crate::events::{
    RevisionAnchor, SelectionEntityKind, SourceEvent, SourceFreshness, SourceType,
    is_canonical_sdlc_ref, normalize_timestamp, now_iso8601, redact_secrets,
    strip_private_prompt_and_reasoning,
};
use crate::fleet::{
    AuthorizedMemoriaContextRef, MemoriaContextRejection, MemoriaContextVerificationPolicy,
    verify_handoff_memoria_refs,
};
use crate::pincher_adapter::canonical_repo_id;
use crate::projection::{
    BlastRadiusRing, CausalLinkStatus, CbomBlocker, ComplianceControlFinding, CoverageProjection,
    DeliveryChainLink, DeliveryChainProjection, DeliveryLinkState, FlakyCheckBlocker,
    HandoffInquisitionProjection, INQUISITION_PROJECTION_SCHEMA_V1, ImpactProjection,
    InquisitionCapabilityState, InquisitionProjection, InquisitionReceiptMeta, IntentProjection,
    MigrationBlocker, ResourceAccountingBasis, ResourceBurnSummary, RootCauseHypothesis,
    RootCauseProjection, SdlcEnrichmentProjection, SdlcSignalItem, SessionCausalReference,
    StaleAssumptionRecord, StaleDrBlocker,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const INQUIRY_ANSWER_SCHEMA_V1: &str = "amnion.inquiry_answer.v1";

/// Negotiated read-only Decapod capability set returned by `decapod capabilities --format json` (#37).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecapodCapabilitySet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub operations: BTreeSet<String>,
    #[serde(default)]
    pub negotiated: bool,
}

impl DecapodCapabilitySet {
    pub fn supports(&self, op: &str) -> bool {
        self.operations.contains(op)
    }

    pub fn parse_json(raw: &str) -> Option<Self> {
        let val = parse_rpc_json(raw)?;
        if val["success"].as_bool() == Some(false) {
            return None;
        }
        let caps = val.get("capabilities")?.as_array()?;
        let mut operations = BTreeSet::new();
        for item in caps {
            let name = item.get("name").unwrap_or(item).as_str()?.trim();
            if name.is_empty() {
                return None;
            }
            operations.insert(name.to_owned());
        }
        let version = val
            .get("version")
            .and_then(Value::as_str)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Some(Self {
            version,
            operations,
            negotiated: true,
        })
    }
}

/// Preserves inherited `PATH` precedence while ensuring standard POSIX system tool directories
/// (`/usr/bin`, `/bin`) are available so Decapod read-only RPCs (e.g. `observe.discover` invoking
/// `git`) succeed even inside restricted toolchain-only `PATH` environments.
fn apply_standard_tool_path(cmd: &mut Command) {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for standard in ["/usr/bin", "/bin"] {
        let p = PathBuf::from(standard);
        if !dirs.iter().any(|existing| existing == &p) {
            dirs.push(p);
        }
    }
    if let Ok(joined) = std::env::join_paths(dirs) {
        cmd.env("PATH", joined);
    }
}

/// Queries `decapod capabilities --format json` read-only to negotiate supported RPC operations (#37).
pub fn query_decapod_capabilities(bin: &Path, repo: &Path) -> Option<DecapodCapabilitySet> {
    discover_capabilities(bin, repo).ok().flatten()
}

// Only an explicit rejection of discovery permits the legacy read-only probes.
fn discover_capabilities(bin: &Path, repo: &Path) -> Result<Option<DecapodCapabilitySet>, String> {
    let mut cmd = Command::new(bin);
    apply_standard_tool_path(&mut cmd);
    let output = cmd
        .current_dir(repo)
        .args(["capabilities", "--format", "json"])
        .output()
        .map_err(|err| format!("capabilities launch failed: {:?}", err.kind()))?;
    if !output.status.success() {
        // Older RPC-only shims interpret argv[3] ("json") as the operation.
        let legacy = serde_json::from_slice::<Value>(&output.stdout).is_ok_and(|v| {
            v["success"].as_bool() == Some(false)
                && v.pointer("/context_capsule/spec")
                    .and_then(Value::as_str)
                    .is_some_and(|spec| {
                        let mut fields = spec.split(';').map(str::trim);
                        matches!(fields.next(), Some("op=capabilities" | "op=json"))
                            && fields.next() == Some("code=unknown_op")
                            && fields.next() == Some("class=unsupported_no_recovery")
                    })
        });
        let unknown = output.status.code() == Some(2)
            && String::from_utf8_lossy(&output.stderr).lines().next()
                == Some("error: unrecognized subcommand 'capabilities'");
        if legacy || unknown {
            return Ok(None);
        }
        return Err(format!("capabilities failed: {}", output.status));
    }
    std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(DecapodCapabilitySet::parse_json)
        .map(Some)
        .ok_or_else(|| "capabilities returned an invalid response".to_string())
}

#[derive(Debug, Clone)]
pub struct DecapodEnrichmentConfig {
    pub repo: PathBuf,
    pub decapod_bin: Option<PathBuf>,
}

impl DecapodEnrichmentConfig {
    pub fn for_repo(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            decapod_bin: std::env::var_os("DECAPOD_BIN").map(PathBuf::from),
        }
    }

    pub fn with_decapod_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.decapod_bin = Some(bin.into());
        self
    }

    fn effective_bin(&self) -> PathBuf {
        self.decapod_bin
            .clone()
            .or_else(|| std::env::var_os("DECAPOD_BIN").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("decapod"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecapodSourceMode {
    CliRpc,
    GovernanceFileFallback,
    Unavailable,
}

impl DecapodSourceMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::CliRpc => "Decapod CLI RPC (read-only)",
            Self::GovernanceFileFallback => "Decapod governance.json fallback (read-only)",
            Self::Unavailable => "Decapod unavailable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecapodEnrichmentReport {
    pub events: Vec<SourceEvent>,
    pub freshness: SourceFreshness,
    pub source_mode: DecapodSourceMode,
    pub diagnostics: Vec<String>,
    pub inquisition: Option<InquisitionProjection>,
}

/// Strictly read-only Decapod authority enrichment adapter.
///
/// Queries Decapod via `rpc --op observe.workspace`, `observe.timeline`, and
/// `state.resolve`, falling back to read-only inspection of `.decapod/governance.json`
/// and `.decapod/data/decapod.db` presence when the CLI is unavailable.
/// Never mutates `.decapod/` state.
#[derive(Debug, Clone)]
pub struct DecapodEnrichmentAdapter {
    config: DecapodEnrichmentConfig,
}

impl DecapodEnrichmentAdapter {
    pub fn new(config: DecapodEnrichmentConfig) -> Self {
        Self { config }
    }

    pub fn enrich(&self, existing: &[IntentProjection]) -> DecapodEnrichmentReport {
        let bin = self.config.effective_bin();
        let workspace_rpc = run_decapod_rpc(&bin, &self.config.repo, "observe.workspace");
        let timeline_rpc = run_decapod_rpc(&bin, &self.config.repo, "observe.timeline");
        let state_rpc = run_decapod_rpc(&bin, &self.config.repo, "state.resolve");

        if workspace_rpc.is_ok() || state_rpc.is_ok() || timeline_rpc.is_ok() {
            let mut diagnostics = Vec::new();
            if let Err(err) = &workspace_rpc {
                diagnostics.push(format!("observe.workspace unavailable: {err}"));
            }
            if let Err(err) = &timeline_rpc {
                diagnostics.push(format!("observe.timeline unavailable: {err}"));
            }
            if let Err(err) = &state_rpc {
                diagnostics.push(format!("state.resolve unavailable: {err}"));
            }

            let observed_at = now_iso8601();
            let mut report = synthesize_from_rpc_outputs(
                workspace_rpc.ok().as_ref(),
                timeline_rpc.ok().as_ref(),
                state_rpc.ok().as_ref(),
                existing,
                &observed_at,
            );
            let repo_id = canonical_repo_id(&self.config.repo);
            let supervisory_rpc = run_decapod_rpc(&bin, &self.config.repo, "observe.supervisory");
            if let Ok(ref sup_val) = supervisory_rpc
                && let Some(intent_id) = report
                    .events
                    .first()
                    .and_then(|e| e.intent_id.clone())
                    .or_else(|| existing.first().map(|p| p.intent_id.clone()))
            {
                let (sup_events, sup_diags) =
                    synthesize_from_supervisory_output(sup_val, &intent_id, &repo_id, &observed_at);
                report.events.extend(sup_events);
                report.diagnostics.extend(sup_diags);
            }
            let anchor = report.events.iter().find_map(|ev| {
                let sha = ev.candidate_sha.as_deref()?;
                let mut a = RevisionAnchor::new(sha);
                if let Some(br) = ev.workspace_branch.as_deref() {
                    a = a.with_branch(br);
                }
                Some(a)
            });
            let inq = self.enrich_inquisition(anchor);
            if let Some(intent_id) = report
                .events
                .first()
                .and_then(|e| e.intent_id.clone())
                .or_else(|| existing.first().map(|p| p.intent_id.clone()))
                && let Ok(inq_val) = serde_json::to_value(&inq)
            {
                let mut inq_ev = SourceEvent::new(
                    format!("decapod-inquisition-{intent_id}-{observed_at}"),
                    "inquisition.observed",
                    &observed_at,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_repo_id(&repo_id)
                .with_payload(json!({ "inquisition": inq_val }));
                if let Some(ref a) = inq.commit_anchor {
                    inq_ev = inq_ev.with_candidate_sha(&a.commit_sha);
                    if let Some(ref br) = a.branch {
                        inq_ev = inq_ev.with_workspace_branch(br);
                    }
                }
                report.events.push(inq_ev);
            }
            report.inquisition = Some(inq);
            for event in &mut report.events {
                if event.repo_id.is_none() {
                    event.repo_id = Some(repo_id.clone());
                }
            }
            report.diagnostics.extend(diagnostics);
            return report;
        }

        // CLI unavailable: attempt strictly read-only fallback on `.decapod/governance.json`.
        let cli_error = workspace_rpc
            .err()
            .or_else(|| state_rpc.err())
            .unwrap_or_else(|| "Decapod CLI unavailable".to_string());

        let gov_path = self.config.repo.join(".decapod/governance.json");
        let db_path = self.config.repo.join(".decapod/data/decapod.db");
        if gov_path.is_file() {
            match fs::read_to_string(&gov_path) {
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Ok(doc) => {
                        let mut report = synthesize_from_governance_json(
                            &doc,
                            db_path.is_file(),
                            existing,
                            &now_iso8601(),
                        );
                        let repo_id = canonical_repo_id(&self.config.repo);
                        for event in &mut report.events {
                            if event.repo_id.is_none() {
                                event.repo_id = Some(repo_id.clone());
                            }
                        }
                        report.diagnostics.push(format!(
                            "Decapod CLI unavailable ({cli_error}); used read-only governance.json fallback"
                        ));
                        return report;
                    }
                    Err(err) => {
                        return unavailable_report(format!(
                            "Decapod CLI unavailable ({cli_error}) and .decapod/governance.json is unreadable JSON: {err}"
                        ));
                    }
                },
                Err(err) => {
                    return unavailable_report(format!(
                        "Decapod CLI unavailable ({cli_error}) and cannot read .decapod/governance.json: {err}"
                    ));
                }
            }
        }

        unavailable_report(format!(
            "Decapod authority unavailable: {cli_error} (and no .decapod/governance.json present)"
        ))
    }

    /// Queries Decapod's read-only Inquisition (`inquisition.*`) and SDLC (`observe.*`)
    /// surfaces with capability negotiation (`decapod capabilities --format json`, #37)
    /// and graceful degradation on older Decapod binaries (#26).
    ///
    /// Strictly zero-write: never mutates `.decapod/` state, never sends `null` for
    /// `observe.resource_accounting` `CommitCorrelationRef`, never probes unadvertised
    /// optional operations on negotiated binaries, and never fabricates verdicts or
    /// telemetry when a capability is absent.
    pub fn enrich_inquisition(
        &self,
        commit_anchor: Option<RevisionAnchor>,
    ) -> InquisitionProjection {
        let bin = self.config.effective_bin();
        let capabilities = discover_capabilities(&bin, &self.config.repo);
        let resolved_anchor =
            resolve_git_head_anchor(&self.config.repo, commit_anchor.as_ref()).or(commit_anchor);

        let inputs = if let Ok(Some(ref caps)) = capabilities {
            let version_label = caps.version.as_deref().unwrap_or("installed Decapod");
            let query_required = |op: &str| -> RpcOpOutcome {
                if caps.supports(op) {
                    run_decapod_rpc_typed(&bin, &self.config.repo, op)
                } else {
                    RpcOpOutcome::CapabilityUnavailable {
                        operation: op.to_string(),
                        reason: format!(
                            "operation '{op}' not advertised by {version_label} capabilities"
                        ),
                    }
                }
            };
            let query_optional = |op: &str, alternative: &str| -> RpcOpOutcome {
                if caps.supports(op) {
                    run_decapod_rpc_typed(&bin, &self.config.repo, op)
                } else {
                    RpcOpOutcome::NotAdvertised {
                        operation: op.to_string(),
                        reason: format!(
                            "not advertised as a read-only observe.* RPC by {version_label}; {alternative}"
                        ),
                    }
                }
            };

            let sdlc = if caps.supports("observe.sdlc") {
                run_decapod_rpc_typed(&bin, &self.config.repo, "observe.sdlc")
            } else if caps.supports("observe.causal_graph") || caps.supports("observe.discover") {
                RpcOpOutcome::NotAdvertised {
                    operation: "observe.sdlc".to_string(),
                    reason: format!(
                        "reconciled via observe.causal_graph/observe.discover on {version_label}"
                    ),
                }
            } else {
                RpcOpOutcome::CapabilityUnavailable {
                    operation: "observe.sdlc".to_string(),
                    reason: format!(
                        "neither observe.sdlc nor observe.causal_graph/observe.discover advertised by {version_label}"
                    ),
                }
            };

            let causal_graph = if caps.supports("observe.causal_graph") {
                run_decapod_rpc_typed(&bin, &self.config.repo, "observe.causal_graph")
            } else {
                RpcOpOutcome::NotAdvertised {
                    operation: "observe.causal_graph".to_string(),
                    reason: format!("not advertised by {version_label}"),
                }
            };
            let discover = if caps.supports("observe.discover") {
                run_decapod_rpc_typed(&bin, &self.config.repo, "observe.discover")
            } else {
                RpcOpOutcome::NotAdvertised {
                    operation: "observe.discover".to_string(),
                    reason: format!("not advertised by {version_label}"),
                }
            };

            let effective_ra_anchor = resolved_anchor
                .clone()
                .filter(|a| is_full_hex_commit_sha(&a.commit_sha))
                .or_else(|| {
                    [causal_graph.ok_value(), discover.ok_value()]
                        .into_iter()
                        .flatten()
                        .find_map(extract_commit_anchor_from_value)
                        .filter(|a| is_full_hex_commit_sha(&a.commit_sha))
                });

            let resource_accounting = if caps.supports("observe.resource_accounting") {
                if let Some(ref anchor) = effective_ra_anchor {
                    let params = build_resource_accounting_params(anchor);
                    run_decapod_rpc_typed_with_params(
                        &bin,
                        &self.config.repo,
                        "observe.resource_accounting",
                        Some(&params),
                    )
                } else {
                    RpcOpOutcome::CapabilityUnavailable {
                        operation: "observe.resource_accounting".to_string(),
                        reason: "40-char hex commit_sha unavailable for typed CommitCorrelationRef"
                            .to_string(),
                    }
                }
            } else {
                RpcOpOutcome::CapabilityUnavailable {
                    operation: "observe.resource_accounting".to_string(),
                    reason: format!(
                        "operation 'observe.resource_accounting' not advertised by {version_label}"
                    ),
                }
            };

            InquisitionRpcInputs {
                impact: query_required("inquisition.impact"),
                coverage: query_required("inquisition.coverage"),
                root_cause: query_required("inquisition.root_cause"),
                delivery_chain: query_required("inquisition.delivery_chain"),
                handoff: query_required("inquisition.handoff"),
                sdlc,
                causal_graph,
                discover,
                supply_chain: query_required("observe.supply_chain"),
                verification_envelopes: query_optional(
                    "observe.verification_envelopes",
                    "Decapod exposes parameterized verify.envelope.evaluate and read-only observe.validation_plan/observe.scorecard",
                ),
                resource_accounting,
                compliance: query_optional(
                    "observe.compliance",
                    "Decapod exposes parameterized compliance.check and read-only observe.scorecard",
                ),
                scorecard: query_optional(
                    "observe.scorecard",
                    "maturity scorecard surface not advertised",
                ),
                supervisory: query_optional(
                    "observe.supervisory",
                    "supervisory projection not advertised",
                ),
                telemetry: query_optional(
                    "observe.telemetry",
                    "execution telemetry projection not advertised",
                ),
                validation_plan: query_optional(
                    "observe.validation_plan",
                    "validation plan projection not advertised",
                ),
                specs: query_optional("observe.specs", "specs projection not advertised"),
                commit_anchor: resolved_anchor,
                capabilities: Some(caps.clone()),
            }
        } else {
            // A discovery failure leaves each surface unavailable without starting any RPC.
            let probe = |op: &str, params: Option<&Value>| match &capabilities {
                Err(reason) => RpcOpOutcome::capability_unavailable(op, reason),
                Ok(_) => run_decapod_rpc_typed_with_params(&bin, &self.config.repo, op, params),
            };
            let ra_params = resolved_anchor
                .as_ref()
                .filter(|a| is_full_hex_commit_sha(&a.commit_sha))
                .map(build_resource_accounting_params);
            InquisitionRpcInputs {
                impact: probe("inquisition.impact", None),
                coverage: probe("inquisition.coverage", None),
                root_cause: probe("inquisition.root_cause", None),
                delivery_chain: probe("inquisition.delivery_chain", None),
                handoff: probe("inquisition.handoff", None),
                sdlc: probe("observe.sdlc", None),
                causal_graph: RpcOpOutcome::not_advertised(
                    "observe.causal_graph",
                    "capabilities not negotiated",
                ),
                discover: RpcOpOutcome::not_advertised(
                    "observe.discover",
                    "capabilities not negotiated",
                ),
                supply_chain: probe("observe.supply_chain", None),
                verification_envelopes: probe("observe.verification_envelopes", None),
                resource_accounting: probe("observe.resource_accounting", ra_params.as_ref()),
                compliance: probe("observe.compliance", None),
                scorecard: RpcOpOutcome::not_advertised(
                    "observe.scorecard",
                    "capabilities not negotiated",
                ),
                supervisory: probe("observe.supervisory", None),
                telemetry: probe("observe.telemetry", None),
                validation_plan: probe("observe.validation_plan", None),
                specs: probe("observe.specs", None),
                commit_anchor: resolved_anchor,
                capabilities: None,
            }
        };
        synthesize_inquisition_from_rpc_outputs(&inputs, &now_iso8601())
    }
}

fn unavailable_report(reason: String) -> DecapodEnrichmentReport {
    DecapodEnrichmentReport {
        events: Vec::new(),
        freshness: SourceFreshness::Unavailable {
            reason: reason.clone(),
        },
        source_mode: DecapodSourceMode::Unavailable,
        diagnostics: vec![reason],
        inquisition: None,
    }
}

/// Typed outcome for an individual read-only Decapod RPC call.
#[derive(Debug, Clone, PartialEq)]
pub enum RpcOpOutcome {
    Available(Value),
    /// Optional probe gated off because `decapod capabilities --format json` did not advertise it.
    NotAdvertised {
        operation: String,
        reason: String,
    },
    CapabilityUnavailable {
        operation: String,
        reason: String,
    },
    TransportUnavailable {
        operation: String,
        reason: String,
    },
    Failed {
        operation: String,
        reason: String,
    },
}

impl Default for RpcOpOutcome {
    fn default() -> Self {
        Self::CapabilityUnavailable {
            operation: "unspecified".to_string(),
            reason: "operation not queried".to_string(),
        }
    }
}

impl RpcOpOutcome {
    pub fn capability_unavailable(operation: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::CapabilityUnavailable {
            operation: operation.into(),
            reason: reason.into(),
        }
    }

    pub fn not_advertised(operation: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::NotAdvertised {
            operation: operation.into(),
            reason: reason.into(),
        }
    }

    pub fn ok_value(&self) -> Option<&Value> {
        match self {
            Self::Available(v) => Some(v),
            _ => None,
        }
    }
}

/// Pure input bundle for `synthesize_inquisition_from_rpc_outputs`.
#[derive(Debug, Clone, Default)]
pub struct InquisitionRpcInputs {
    pub impact: RpcOpOutcome,
    pub coverage: RpcOpOutcome,
    pub root_cause: RpcOpOutcome,
    pub delivery_chain: RpcOpOutcome,
    pub handoff: RpcOpOutcome,
    pub sdlc: RpcOpOutcome,
    pub causal_graph: RpcOpOutcome,
    pub discover: RpcOpOutcome,
    pub supply_chain: RpcOpOutcome,
    pub verification_envelopes: RpcOpOutcome,
    pub resource_accounting: RpcOpOutcome,
    pub compliance: RpcOpOutcome,
    pub scorecard: RpcOpOutcome,
    pub supervisory: RpcOpOutcome,
    pub telemetry: RpcOpOutcome,
    pub validation_plan: RpcOpOutcome,
    pub specs: RpcOpOutcome,
    pub commit_anchor: Option<RevisionAnchor>,
    pub capabilities: Option<DecapodCapabilitySet>,
}

fn is_full_hex_commit_sha(sha: &str) -> bool {
    let s = sha.trim();
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn run_git_read_only(repo: &Path, args: &[&str]) -> Option<String> {
    for git_bin in ["git", "/usr/bin/git", "/opt/homebrew/bin/git"] {
        if let Ok(out) = Command::new(git_bin).current_dir(repo).args(args).output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

fn resolve_git_head_anchor(
    repo: &Path,
    existing: Option<&RevisionAnchor>,
) -> Option<RevisionAnchor> {
    if let Some(anchor) = existing
        && is_full_hex_commit_sha(&anchor.commit_sha)
    {
        return Some(anchor.clone());
    }
    let head = run_git_read_only(repo, &["rev-parse", "HEAD"])
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_full_hex_commit_sha(s))?;
    let mut anchor = RevisionAnchor::new(head);
    if let Some(br) = existing.and_then(|a| a.branch.clone()).or_else(|| {
        run_git_read_only(repo, &["rev-parse", "--abbrev-ref", "HEAD"])
            .filter(|b| !b.is_empty() && b != "HEAD")
    }) {
        anchor = anchor.with_branch(br);
    }
    if let Some(tag) = existing.and_then(|a| a.tag.clone()) {
        anchor = anchor.with_tag(tag);
    }
    Some(anchor)
}

fn extract_commit_anchor_from_value(candidate: &Value) -> Option<RevisionAnchor> {
    let (outer, inner) = inquisition_envelope_parts(candidate);
    let sha = outer
        .pointer("/receipt/revision_anchor/commit_sha")
        .or_else(|| outer.pointer("/revision_anchor/commit_sha"))
        .or_else(|| outer.pointer("/anchor/commit_sha"))
        .or_else(|| outer.pointer("/discovery/anchor/commit_sha"))
        .or_else(|| outer.pointer("/snapshot/worktree/head_commit"))
        .or_else(|| inner.get("target_commit"))
        .or_else(|| inner.get("commit_sha"))
        .or_else(|| outer.get("commit_sha"))
        .or_else(|| outer.pointer("/endpoint_semantics/source_revision"))
        .or_else(|| outer.pointer("/applicable_receipt/base_commit_sha"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let mut anchor = RevisionAnchor::new(sha);
    if let Some(br) = outer
        .pointer("/receipt/revision_anchor/branch")
        .or_else(|| outer.pointer("/revision_anchor/branch"))
        .or_else(|| outer.pointer("/anchor/branch"))
        .or_else(|| outer.pointer("/discovery/anchor/branch"))
        .or_else(|| outer.pointer("/snapshot/worktree/branch"))
        .or_else(|| inner.get("branch"))
        .or_else(|| outer.get("branch"))
        .and_then(Value::as_str)
    {
        anchor = anchor.with_branch(br);
    }
    if let Some(tag) = outer
        .pointer("/receipt/revision_anchor/tag")
        .or_else(|| outer.pointer("/revision_anchor/tag"))
        .or_else(|| outer.pointer("/anchor/tag"))
        .or_else(|| inner.get("tag"))
        .or_else(|| outer.get("tag"))
        .and_then(Value::as_str)
    {
        anchor = anchor.with_tag(tag);
    }
    Some(anchor)
}

fn build_resource_accounting_params(anchor: &RevisionAnchor) -> Value {
    let mut correlation = serde_json::Map::new();
    correlation.insert(
        "commit_sha".to_string(),
        json!(anchor.commit_sha.trim().to_ascii_lowercase()),
    );
    if let Some(ref br) = anchor.branch {
        correlation.insert("branch".to_string(), json!(br));
    }
    if let Some(ref tag) = anchor.tag {
        correlation.insert("tag".to_string(), json!(tag));
    }
    json!({
        "mode": "record",
        "correlation": Value::Object(correlation),
        "counters": []
    })
}

pub(crate) fn run_decapod_rpc_typed(bin: &Path, repo: &Path, op: &str) -> RpcOpOutcome {
    run_decapod_rpc_typed_with_params(bin, repo, op, None)
}

pub(crate) fn run_decapod_rpc_typed_with_params(
    bin: &Path,
    repo: &Path,
    op: &str,
    params: Option<&Value>,
) -> RpcOpOutcome {
    let mut cmd = Command::new(bin);
    apply_standard_tool_path(&mut cmd);
    cmd.current_dir(repo).arg("rpc").arg("--op").arg(op);
    if let Some(p) = params {
        cmd.arg("--params").arg(p.to_string());
    }
    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            return RpcOpOutcome::TransportUnavailable {
                operation: op.to_string(),
                reason: format!("failed to run {} rpc --op {op}: {err}", bin.display()),
            };
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let parsed = parse_rpc_json(&stdout).or_else(|| parse_rpc_json(&stderr));

    if let Some(val) = parsed {
        if val.get("success").and_then(Value::as_bool) == Some(false) {
            let capsule_spec = val
                .pointer("/context_capsule/spec")
                .and_then(Value::as_str)
                .unwrap_or("");
            let error_code = val
                .pointer("/error/code")
                .or_else(|| val.get("code"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let msg = val
                .pointer("/error/message")
                .or_else(|| val.get("message"))
                .and_then(Value::as_str)
                .unwrap_or(capsule_spec);
            let combined = format!("{error_code} {capsule_spec} {msg}").to_ascii_lowercase();
            if combined.contains("unknown_op")
                || combined.contains("unsupported")
                || combined.contains("not_implemented")
                || combined.contains("unrecognized")
            {
                return RpcOpOutcome::CapabilityUnavailable {
                    operation: op.to_string(),
                    reason: if msg.is_empty() {
                        format!("operation '{op}' not supported by installed Decapod binary")
                    } else {
                        msg.to_string()
                    },
                };
            }
            return RpcOpOutcome::Failed {
                operation: op.to_string(),
                reason: if msg.is_empty() {
                    "rpc returned success=false".to_string()
                } else {
                    msg.to_string()
                },
            };
        }
        if output.status.success() {
            return RpcOpOutcome::Available(val);
        }
    }

    let combined_text = format!("{stderr} {stdout}").to_ascii_lowercase();
    if combined_text.contains("unknown_op")
        || combined_text.contains("unsupported")
        || combined_text.contains("unrecognized")
        || combined_text.contains("unknown op")
    {
        return RpcOpOutcome::CapabilityUnavailable {
            operation: op.to_string(),
            reason: if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("operation '{op}' unavailable on installed Decapod binary")
            },
        };
    }
    RpcOpOutcome::CapabilityUnavailable {
        operation: op.to_string(),
        reason: if !stderr.is_empty() {
            stderr
        } else {
            format!(
                "decapod rpc --op {op} exited {:?} without valid JSON",
                output.status.code()
            )
        },
    }
}

fn parse_rpc_json(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    if let Some(idx) = trimmed.find('{')
        && let Ok(v) = serde_json::from_str::<Value>(&trimmed[idx..])
    {
        return Some(v);
    }
    None
}

fn run_decapod_rpc(bin: &Path, repo: &Path, op: &str) -> Result<Value, String> {
    let mut cmd = Command::new(bin);
    apply_standard_tool_path(&mut cmd);
    let output = cmd
        .current_dir(repo)
        .arg("rpc")
        .arg("--op")
        .arg(op)
        .output()
        .map_err(|err| format!("failed to run {} rpc --op {op}: {err}", bin.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "decapod rpc --op {op} exited {:?}: {}",
            output.status.code(),
            if stderr.is_empty() {
                "no stderr".to_string()
            } else {
                stderr
            }
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(stdout.trim())
        .map_err(|err| format!("invalid JSON from decapod rpc --op {op}: {err}"))?;
    if parsed.get("success").and_then(Value::as_bool) == Some(false) {
        let msg = parsed
            .get("error")
            .and_then(|e| e.get("message").or(Some(e)))
            .map(Value::to_string)
            .unwrap_or_else(|| "rpc returned success=false".to_string());
        return Err(msg);
    }
    Ok(parsed)
}

/// Pure reconciliation synthesizer from Decapod read-only RPC responses.
pub fn synthesize_from_rpc_outputs(
    observe_workspace: Option<&Value>,
    observe_timeline: Option<&Value>,
    state_resolve: Option<&Value>,
    existing: &[IntentProjection],
    observed_at_iso: &str,
) -> DecapodEnrichmentReport {
    let mut events = Vec::new();
    let mut diagnostics = Vec::new();
    let mut freshness = SourceFreshness::Fresh;

    let ws_result = observe_workspace.and_then(|v| v.get("result"));
    let tl_result = observe_timeline.and_then(|v| v.get("result"));
    let st_resolution = state_resolve
        .and_then(|v| v.get("result"))
        .and_then(|r| r.get("resolution"));

    let raw_intent_id = ws_result
        .and_then(|r| r.pointer("/evolution/intent_lineage/intent_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            st_resolution
                .and_then(|r| r.pointer("/custody/intent_id"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            tl_result
                .and_then(|r| r.pointer("/entries/0/intent_id"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let todo_id = tl_result
        .and_then(|r| r.pointer("/entries/0/task_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            st_resolution
                .and_then(|r| r.pointer("/identity/task_id"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let run_id = st_resolution
        .and_then(|r| r.pointer("/identity/run_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let session_id = st_resolution
        .and_then(|r| {
            r.pointer("/identity/session_id")
                .or_else(|| r.pointer("/custody/session_id"))
                .or_else(|| r.pointer("/custody/decapod_session_id"))
        })
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| {
                    r.pointer("/snapshot/session_id")
                        .or_else(|| r.pointer("/evolution/session_id"))
                })
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let title = ws_result
        .and_then(|r| r.pointer("/evolution/intent_lineage/refined_intent"))
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/evolution/intent_lineage/original_intent"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            st_resolution
                .and_then(|r| r.pointer("/custody/refined_intent"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let target_intent_id = resolve_target_intent_id(
        raw_intent_id.as_deref(),
        todo_id.as_deref(),
        run_id.as_deref(),
        existing,
    );

    let Some(intent_id) = target_intent_id else {
        diagnostics.push("Decapod RPC returned no active intent_id".to_string());
        return DecapodEnrichmentReport {
            events,
            freshness: SourceFreshness::Unknown,
            source_mode: DecapodSourceMode::CliRpc,
            diagnostics,
            inquisition: None,
        };
    };

    let receipt_ts = observe_workspace
        .and_then(|v| v.pointer("/receipt/timestamp"))
        .and_then(Value::as_str)
        .and_then(normalize_timestamp)
        .or_else(|| {
            state_resolve
                .and_then(|v| v.pointer("/receipt/timestamp"))
                .and_then(Value::as_str)
                .and_then(normalize_timestamp)
        })
        .unwrap_or_else(|| observed_at_iso.to_string());

    let commit_sha = ws_result
        .and_then(|r| r.pointer("/snapshot/worktree/head_commit"))
        .and_then(Value::as_str)
        .or_else(|| {
            tl_result
                .and_then(|r| r.pointer("/snapshot/worktree/head_commit"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            tl_result
                .and_then(|r| r.pointer("/snapshot/baseline/pinned_commit"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let branch = ws_result
        .and_then(|r| r.pointer("/snapshot/worktree/branch"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let accepted_rev = tl_result
        .and_then(|r| r.pointer("/snapshot/baseline/pinned_commit"))
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/snapshot/baseline/pinned_commit"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned)
        .or_else(|| commit_sha.clone());

    let repo_id = ws_result
        .and_then(|r| r.pointer("/snapshot/repository/id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/snapshot/repository/root"))
                .and_then(Value::as_str)
                .map(|root| canonical_repo_id(Path::new(root)))
        });

    let workspace_path = ws_result
        .and_then(|r| r.pointer("/snapshot/worktree/path"))
        .and_then(Value::as_str)
        .or_else(|| {
            ws_result
                .and_then(|r| r.pointer("/snapshot/repository/root"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    let touched_files: Vec<String> = ws_result
        .and_then(|r| r.pointer("/inventory/entries"))
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| e.get("path").and_then(Value::as_str))
                .filter(|p| !p.starts_with(".decapod/"))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    // 1. If no existing projection knows this intent yet, emit `intent.created` with title.
    if !existing.iter().any(|p| p.intent_id == intent_id)
        && let Some(ref title_text) = title
    {
        let mut created = SourceEvent::new(
            format!("decapod-intent-{intent_id}"),
            "intent.created",
            &receipt_ts,
            SourceType::Decapod,
            &intent_id,
        )
        .with_transport("decapod/rpc")
        .with_payload(json!({ "title": title_text }));
        if let Some(ref tid) = todo_id {
            created = created.with_todo(tid);
        }
        if let Some(ref rid) = run_id {
            created = created.with_run(rid);
        }
        if let Some(ref sid) = session_id {
            created = created.with_session(sid);
        }
        if let Some(ref repo) = repo_id {
            created = created.with_repo_id(repo);
        }
        events.push(created);
    }

    // 2. Context / custody enrichment from Decapod.
    let mut context_payload = serde_json::Map::new();
    if let Some(ref ws) = workspace_path {
        context_payload.insert("workspace".to_string(), json!(ws));
        context_payload.insert("workspace_known".to_string(), json!(true));
    }
    if let Some(ref br) = branch {
        context_payload.insert("branch".to_string(), json!(br));
    }
    if let Some(ref sha) = commit_sha {
        context_payload.insert("commit_sha".to_string(), json!(sha));
    }
    if !touched_files.is_empty() {
        context_payload.insert("touched_files".to_string(), json!(touched_files));
    }
    if let Some(ref raw_id) = raw_intent_id {
        context_payload.insert("decapod_intent_id".to_string(), json!(raw_id));
    }
    context_payload.insert(
        "summary".to_string(),
        json!("Decapod custody context reconciled"),
    );

    let mut ctx_event = SourceEvent::new(
        format!("decapod-ctx-{intent_id}-{receipt_ts}"),
        "context.resolved",
        &receipt_ts,
        SourceType::Decapod,
        &intent_id,
    )
    .with_transport("decapod/rpc")
    .with_payload(Value::Object(context_payload));
    if let Some(ref rid) = repo_id {
        ctx_event = ctx_event.with_repo_id(rid);
    }
    if let Some(ref rev) = accepted_rev {
        ctx_event = ctx_event.with_accepted_rev(rev);
    }
    if let Some(ref br) = branch {
        ctx_event = ctx_event.with_workspace_branch(br);
    }
    if let Some(ref tid) = todo_id {
        ctx_event = ctx_event.with_todo(tid);
    }
    if let Some(ref rid) = run_id {
        ctx_event = ctx_event.with_run(rid);
    }
    if let Some(ref sid) = session_id {
        ctx_event = ctx_event.with_session(sid);
    }
    if let Some(ref sha) = commit_sha {
        ctx_event = ctx_event.with_candidate_sha(sha);
    }
    events.push(ctx_event);

    // 3. Validation receipt enrichment from `observe.workspace` or `state.resolve`.
    let receipt = ws_result
        .and_then(|r| r.pointer("/evolution/validation_receipt"))
        .or_else(|| st_resolution.and_then(|r| r.pointer("/validation/validation_receipt")));

    if let Some(vr) = receipt
        && vr.get("present").and_then(Value::as_bool) == Some(true)
    {
        let integrity_valid = vr
            .get("integrity_valid")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let forged = vr
            .get("forged_or_tampered")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let revoked = vr.get("revoked").and_then(Value::as_bool).unwrap_or(false);
        let stale_vs_head = vr
            .get("stale_vs_head")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let fail_count = vr.get("fail_count").and_then(Value::as_u64).unwrap_or(0);
        let pass_count = vr.get("pass_count").and_then(Value::as_u64).unwrap_or(0);
        let validation_id = vr
            .get("receipt_id")
            .or_else(|| vr.get("validation_id"))
            .and_then(Value::as_str)
            .unwrap_or("decapod-validation-receipt");

        if revoked {
            let mut rev_event = SourceEvent::new(
                format!("decapod-val-revoked-{intent_id}-{validation_id}"),
                "validation.revoked",
                &receipt_ts,
                SourceType::Decapod,
                &intent_id,
            )
            .with_transport("decapod/rpc")
            .with_receipt_id(validation_id)
            .with_payload(json!({
                "receipt_id": validation_id,
                "reason": "Decapod validation receipt was revoked",
            }));
            if let Some(ref rid) = repo_id {
                rev_event = rev_event.with_repo_id(rid);
            }
            if let Some(ref sid) = session_id {
                rev_event = rev_event.with_session(sid);
            }
            events.push(rev_event);
        } else if forged || !integrity_valid || fail_count > 0 {
            let mut errors = Vec::new();
            if forged {
                errors.push("Decapod validation receipt flagged forged_or_tampered".to_string());
            }
            if !integrity_valid {
                errors.push("Decapod validation receipt integrity check failed".to_string());
            }
            if fail_count > 0 {
                errors.push(format!(
                    "Decapod validation reported {fail_count} failure(s)"
                ));
            }
            let mut payload = json!({
                "validation_id": validation_id,
                "errors": errors,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-val-fail-{intent_id}-{validation_id}"),
                    "validation.failed",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if stale_vs_head {
            freshness = SourceFreshness::Stale { age_seconds: 1 };
            diagnostics.push(
                "Decapod validation receipt is stale_vs_head; re-validation required".to_string(),
            );
            let mut payload = json!({
                "validation_id": validation_id,
                "proof_state": "historical",
                "stale_vs_head": true,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-val-hist-{intent_id}-{validation_id}"),
                    "proof.historical",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if pass_count > 0 {
            let mut payload = json!({
                "validation_id": validation_id,
                "gate": "decapod-validate",
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-val-pass-{intent_id}-{validation_id}"),
                    "validation.passed",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );

            // Emit canonical `validation.receipt` ONLY when the Decapod receipt explicitly
            // asserts verified + publication_ready alongside a candidate_sha.
            let verified = vr
                .get("verified")
                .and_then(Value::as_bool)
                .unwrap_or(integrity_valid);
            let publication_ready = vr
                .get("publication_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let candidate_sha = vr
                .get("candidate_sha")
                .or_else(|| vr.get("commit_sha"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| commit_sha.clone());
            if publication_ready
                && let Some(cand_sha) = candidate_sha
                && !cand_sha.trim().is_empty()
            {
                let mut rcpt_payload = json!({
                    "receipt_id": validation_id,
                    "verified": verified,
                    "publication_ready": true,
                    "candidate_sha": cand_sha,
                });
                if let Some(ref head_sha) = commit_sha {
                    rcpt_payload["head_sha"] = json!(head_sha);
                }
                if let Some(ref rev) = accepted_rev {
                    rcpt_payload["accepted_rev"] = json!(rev);
                }
                if let Some(ref rid) = repo_id {
                    rcpt_payload["repo_id"] = json!(rid);
                }
                if let Some(ref sid) = session_id {
                    rcpt_payload["session_id"] = json!(sid);
                }
                if let Some(sha256) = vr.get("receipt_sha256").and_then(Value::as_str) {
                    rcpt_payload["receipt_sha256"] = json!(sha256);
                }
                let mut rcpt_event = SourceEvent::new(
                    format!("decapod-val-rcpt-{intent_id}-{validation_id}"),
                    "validation.receipt",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_candidate_sha(&cand_sha)
                .with_receipt_id(validation_id)
                .with_payload(rcpt_payload);
                if let Some(ref rid) = repo_id {
                    rcpt_event = rcpt_event.with_repo_id(rid);
                }
                if let Some(ref sid) = session_id {
                    rcpt_event = rcpt_event.with_session(sid);
                }
                if let Some(ref rev) = accepted_rev {
                    rcpt_event = rcpt_event.with_accepted_rev(rev);
                }
                events.push(rcpt_event);
            }
        }
    } else if ws_result
        .and_then(|r| r.pointer("/fleet_summary/stale_source_detected"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        diagnostics.push("Decapod reported stale_source_detected in workspace".to_string());
    }

    // 4. Proof states enrichment from `state.resolve`.
    if let Some(proof_states) = st_resolution
        .and_then(|r| r.pointer("/proof/proof_states"))
        .and_then(Value::as_array)
        && !proof_states.is_empty()
    {
        let mut any_failed = false;
        let mut any_historical = false;
        let mut any_claimed_unverified = false;
        let mut all_passed = true;
        let mut errors = Vec::new();
        for ps in proof_states {
            let status = ps
                .get("status")
                .or_else(|| ps.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("pending")
                .to_lowercase();
            match status.as_str() {
                "passed" | "verified" | "verified_current" => {}
                "historical" | "superseded" | "stale_vs_head" => {
                    any_historical = true;
                    all_passed = false;
                }
                "claimed_unverified" => {
                    any_claimed_unverified = true;
                    all_passed = false;
                }
                "failed" | "rejected" | "blocked" => {
                    any_failed = true;
                    all_passed = false;
                    let detail = ps
                        .get("reason")
                        .or_else(|| ps.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("proof failed");
                    errors.push(detail.to_string());
                }
                _ => {
                    all_passed = false;
                }
            }
        }
        let proof_id = format!("decapod-proof-{intent_id}");
        if any_failed {
            let mut payload = json!({
                "proof_id": proof_id,
                "proof_state": "blocked",
                "errors": errors,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-fail-{intent_id}-{receipt_ts}"),
                    "proof.failed",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if any_historical {
            let mut payload = json!({
                "proof_id": proof_id,
                "proof_state": "historical",
                "stale_vs_head": true,
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-hist-{intent_id}-{receipt_ts}"),
                    "proof.historical",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else if any_claimed_unverified {
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-claimed-{intent_id}-{receipt_ts}"),
                    "proof.pending",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(json!({
                    "proof_id": proof_id,
                    "proof_state": "claimed_unverified",
                })),
            );
        } else if all_passed {
            let mut payload = json!({
                "proof_id": proof_id,
                "proof_state": "verified_current",
            });
            if let Some(ref sha) = commit_sha {
                payload["commit_sha"] = json!(sha);
            }
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-pass-{intent_id}-{receipt_ts}"),
                    "proof.verified",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(payload),
            );
        } else {
            events.push(
                SourceEvent::new(
                    format!("decapod-proof-pending-{intent_id}-{receipt_ts}"),
                    "proof.pending",
                    &receipt_ts,
                    SourceType::Decapod,
                    &intent_id,
                )
                .with_transport("decapod/rpc")
                .with_payload(json!({
                    "proof_id": proof_id,
                    "proof_state": "incomplete",
                })),
            );
        }
    }

    // 5. Blockers from `state.resolve` classified truthfully without approval routing.
    if let Some(blockers) = st_resolution
        .and_then(|r| r.get("blockers"))
        .and_then(Value::as_array)
    {
        for (idx, blocker) in blockers.iter().enumerate() {
            let cause = blocker
                .as_str()
                .map(str::to_owned)
                .or_else(|| {
                    blocker
                        .get("reason")
                        .or_else(|| blocker.get("message"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| blocker.to_string());
            let kind = blocker
                .get("kind")
                .or_else(|| blocker.get("category"))
                .or_else(|| blocker.get("blocker_kind"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let is_external = blocker.get("external").and_then(Value::as_bool) == Some(true)
                || matches!(
                    kind.as_str(),
                    "external"
                        | "external_blocker"
                        | "external_prerequisite"
                        | "credentials"
                        | "access_denied"
                        | "missing_dependency"
                        | "upstream_unavailable"
                );
            let is_denied = matches!(
                kind.as_str(),
                "denied"
                    | "denied_or_invalid_operation"
                    | "policy_denied"
                    | "invalid_operation"
                    | "contract_weakening"
            );
            let is_repair = matches!(
                kind.as_str(),
                "autonomous_repair" | "remediation" | "contract_evolution"
            );
            let (ev_type, payload) = if is_external {
                (
                    "external.blocker",
                    json!({
                        "blocker_id": blocker.get("id").and_then(Value::as_str).unwrap_or(&format!("ext-{idx}")),
                        "kind": if kind.is_empty() { "external_prerequisite" } else { kind.as_str() },
                        "prerequisite": blocker.get("prerequisite").and_then(Value::as_str).unwrap_or(&cause),
                        "reason": cause,
                    }),
                )
            } else if is_denied {
                (
                    "operation.denied",
                    json!({
                        "action": if kind.is_empty() { "policy.denied" } else { kind.as_str() },
                        "reason": cause,
                    }),
                )
            } else if is_repair {
                ("remediation.started", json!({ "summary": cause }))
            } else {
                ("blocked", json!({ "cause": cause }))
            };
            let mut ev = SourceEvent::new(
                format!("decapod-blocker-{intent_id}-{idx}"),
                ev_type,
                &receipt_ts,
                SourceType::Decapod,
                &intent_id,
            )
            .with_transport("decapod/rpc")
            .with_payload(payload);
            if let Some(ref rid) = repo_id {
                ev = ev.with_repo_id(rid);
            }
            if let Some(ref sid) = session_id {
                ev = ev.with_session(sid);
            }
            events.push(ev);
        }
    }

    for ev in &mut events {
        if ev.repo_id.is_none() {
            ev.repo_id = repo_id.clone();
        }
        if ev.decapod_session_id.is_none() {
            ev.decapod_session_id = session_id.clone();
        }
        if ev.accepted_rev.is_none() {
            ev.accepted_rev = accepted_rev.clone();
        }
        if ev.candidate_sha.is_none() {
            ev.candidate_sha = commit_sha.clone();
        }
        if ev.run_id.is_none() {
            ev.run_id = run_id.clone();
        }
    }

    DecapodEnrichmentReport {
        events,
        freshness,
        source_mode: DecapodSourceMode::CliRpc,
        diagnostics,
        inquisition: None,
    }
}

/// Strictly read-only fallback synthesizer from `.decapod/governance.json`.
pub fn synthesize_from_governance_json(
    doc: &Value,
    has_sqlite_db: bool,
    existing: &[IntentProjection],
    observed_at_iso: &str,
) -> DecapodEnrichmentReport {
    let mut events = Vec::new();
    let mut diagnostics = Vec::new();

    if !has_sqlite_db {
        diagnostics.push(
            ".decapod/data/decapod.db not found; governance.json fallback only provides local document context"
                .to_string(),
        );
    }

    let raw_intent_id = doc
        .pointer("/sections/trajectory/intent_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let todo_id = doc
        .pointer("/sections/trajectory/task_id")
        .and_then(Value::as_str)
        .or_else(|| {
            doc.pointer("/sections/plan/todo_ids/0")
                .and_then(Value::as_str)
        })
        .map(str::to_owned);
    let run_id = doc
        .pointer("/sections/trajectory/run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let title = doc
        .pointer("/sections/plan/title")
        .or_else(|| doc.pointer("/sections/plan/intent"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let updated_at = doc
        .pointer("/sections/plan/updated_at")
        .and_then(Value::as_str)
        .and_then(normalize_timestamp)
        .unwrap_or_else(|| observed_at_iso.to_string());

    let Some(intent_id) = resolve_target_intent_id(
        raw_intent_id.as_deref(),
        todo_id.as_deref(),
        run_id.as_deref(),
        existing,
    ) else {
        return DecapodEnrichmentReport {
            events,
            freshness: SourceFreshness::Unknown,
            source_mode: DecapodSourceMode::GovernanceFileFallback,
            diagnostics,
            inquisition: None,
        };
    };

    if !existing.iter().any(|p| p.intent_id == intent_id)
        && let Some(ref title_text) = title
    {
        let mut created = SourceEvent::new(
            format!("decapod-file-intent-{intent_id}"),
            "intent.created",
            &updated_at,
            SourceType::Decapod,
            &intent_id,
        )
        .with_transport("decapod/file-fallback")
        .with_payload(json!({ "title": title_text }));
        if let Some(ref tid) = todo_id {
            created = created.with_todo(tid);
        }
        events.push(created);
    }

    let modified_files: Vec<String> = doc
        .pointer("/sections/trajectory/modified_files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut ctx = SourceEvent::new(
        format!("decapod-file-ctx-{intent_id}-{updated_at}"),
        "context.resolved",
        &updated_at,
        SourceType::Decapod,
        &intent_id,
    )
    .with_transport("decapod/file-fallback")
    .with_payload(json!({
        "touched_files": modified_files,
        "summary": "Read-only governance.json fallback inspected (CLI unavailable)",
    }));
    if let Some(ref tid) = todo_id {
        ctx = ctx.with_todo(tid);
    }
    if let Some(ref rid) = run_id {
        ctx = ctx.with_run(rid);
    }
    events.push(ctx);

    DecapodEnrichmentReport {
        events,
        freshness: SourceFreshness::Fresh,
        source_mode: DecapodSourceMode::GovernanceFileFallback,
        diagnostics,
        inquisition: None,
    }
}

/// Pure synthesizer converting Decapod read-only `inquisition.*` and `observe.*` RPC outputs
/// into a deterministic, non-authoritative `InquisitionProjection` (`amnion.inquisition.v1`, #26, #37).
///
/// Reconciles live Decapod `v0.194.1`–`v0.201.2+` nested `inquisition.*` envelopes,
/// `observe.causal_graph`, `observe.discover`, `observe.supply_chain`, and typed
/// `observe.resource_accounting` (`decapod.resource-metering.v1`) while preserving
/// graceful degradation on older Decapod binaries (`0.192.0`) with explicit
/// `CapabilityUnavailable` / `NotAdvertised` badges, actual/estimated/unknown resource
/// accounting with freshness, established-only causal session refs, zero leaked raw
/// prompts/hidden reasoning, and strictly `grants_current_readiness = false`.
pub fn synthesize_inquisition_from_rpc_outputs(
    inputs: &InquisitionRpcInputs,
    observed_at_iso: &str,
) -> InquisitionProjection {
    let mut diagnostics = Vec::new();
    let mut commit_anchor = inputs.commit_anchor.clone();
    if commit_anchor.is_none() {
        commit_anchor = infer_commit_anchor_from_inputs(inputs);
    }

    let impact = parse_impact(&inputs.impact, observed_at_iso, &mut diagnostics);
    let coverage = parse_coverage(&inputs.coverage, observed_at_iso, &mut diagnostics);
    let root_cause = parse_root_cause(&inputs.root_cause, observed_at_iso, &mut diagnostics);
    let delivery_chain =
        parse_delivery_chain(&inputs.delivery_chain, observed_at_iso, &mut diagnostics);
    let mut handoff = parse_handoff(&inputs.handoff, observed_at_iso, &mut diagnostics);

    let mut sdlc = parse_sdlc_enrichment(inputs, commit_anchor.as_ref(), &mut diagnostics);
    let causal_session_refs = extract_established_causal_refs_from_inputs(inputs);

    // Harvest 0.192.0+ read-only fallback signals (observe.supervisory / observe.telemetry /
    // observe.validation_plan) without pretending unavailable inquisition.* ops succeeded.
    if let Some(sup) = inputs.supervisory.ok_value() {
        let sup_res = sup.get("result").unwrap_or(sup);
        if let Some(delta_obj) = sup_res
            .get("assumption_proof_delta")
            .and_then(Value::as_object)
        {
            for (k, v) in delta_obj {
                let rec = StaleAssumptionRecord {
                    assumption_id: k.clone(),
                    summary: strip_private_prompt_and_reasoning(
                        v.get("summary").and_then(Value::as_str).unwrap_or(k),
                    ),
                    stale_reason: strip_private_prompt_and_reasoning(
                        v.get("reason")
                            .or_else(|| v.get("status"))
                            .and_then(Value::as_str)
                            .unwrap_or("assumption proof delta observed via observe.supervisory"),
                    ),
                    revision_anchor: commit_anchor.as_ref().map(|a| a.commit_sha.clone()),
                };
                if !sdlc
                    .stale_assumptions
                    .iter()
                    .any(|a| a.assumption_id == rec.assumption_id)
                {
                    sdlc.stale_assumptions.push(rec.clone());
                }
                if !handoff
                    .stale_assumptions
                    .iter()
                    .any(|a| a.assumption_id == rec.assumption_id)
                {
                    handoff.stale_assumptions.push(rec);
                }
            }
        }
    }

    if let Some(tel) = inputs.telemetry.ok_value()
        && (sdlc.resource_burn.telemetry_source.is_empty()
            || (sdlc.resource_burn.accounting_basis == ResourceAccountingBasis::Unknown
                && sdlc.resource_burn.retry_count.is_none()
                && sdlc.resource_burn.total_tokens.is_none()))
    {
        let tel_res = tel.get("result").unwrap_or(tel);
        if sdlc.resource_burn.telemetry_source.is_empty() {
            sdlc.resource_burn.telemetry_source = "observe.telemetry (fallback)".to_string();
        }
        if sdlc.resource_burn.retry_count.is_none() {
            sdlc.resource_burn.retry_count = tel_res
                .get("retry_count")
                .or_else(|| tel_res.get("cancelled_or_partial_runs"))
                .and_then(Value::as_u64);
        }
        if sdlc.resource_burn.total_tokens.is_none() {
            sdlc.resource_burn.total_tokens = tel_res.get("total_tokens").and_then(Value::as_u64);
        }
        if sdlc.resource_burn.input_tokens.is_none() {
            sdlc.resource_burn.input_tokens = tel_res.get("input_tokens").and_then(Value::as_u64);
        }
        if sdlc.resource_burn.output_tokens.is_none() {
            sdlc.resource_burn.output_tokens = tel_res.get("output_tokens").and_then(Value::as_u64);
        }
        let has_missing_measurements = tel_res
            .get("missing_measurements")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if has_missing_measurements {
            sdlc.resource_burn.partial = true;
        }
        if sdlc.resource_burn.source_freshness == SourceFreshness::Unknown {
            sdlc.resource_burn.source_freshness = SourceFreshness::Fresh;
        }
        // Fallback telemetry never promotes unobserved tokens to Actual.
        if sdlc.resource_burn.total_tokens.is_none()
            && sdlc.resource_burn.input_tokens.is_none()
            && sdlc.resource_burn.output_tokens.is_none()
        {
            sdlc.resource_burn.accounting_basis = ResourceAccountingBasis::Unknown;
        } else if sdlc.resource_burn.accounting_basis == ResourceAccountingBasis::Unknown {
            sdlc.resource_burn.accounting_basis = ResourceAccountingBasis::Estimated;
        }
        sdlc.resource_burn.grants_current_readiness = false;
    }

    if let Some(vp) = inputs.validation_plan.ok_value()
        && let Some(missing) = vp
            .pointer("/result/applicable_receipt/missing_binding_fields")
            .and_then(Value::as_array)
        && !missing.is_empty()
    {
        let fields: Vec<String> = missing
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if !fields.is_empty() {
            diagnostics.push(format!(
                "observe.validation_plan reports unbound receipt fields: {}",
                fields.join(", ")
            ));
        }
    }

    let any_available = impact.status.is_available()
        || coverage.status.is_available()
        || root_cause.status.is_available()
        || delivery_chain.status.is_available()
        || handoff.status.is_available()
        || sdlc.sdlc_status.is_available()
        || sdlc.supply_chain_status.is_available()
        || sdlc.verification_envelopes_status.is_available()
        || sdlc.resource_accounting_status.is_available()
        || sdlc.compliance_status.is_available();
    let any_stale = impact.status.is_stale()
        || coverage.status.is_stale()
        || root_cause.status.is_stale()
        || delivery_chain.status.is_stale()
        || handoff.status.is_stale()
        || sdlc.sdlc_status.is_stale()
        || sdlc.supply_chain_status.is_stale()
        || sdlc.verification_envelopes_status.is_stale()
        || sdlc.resource_accounting_status.is_stale()
        || sdlc.compliance_status.is_stale();
    let any_fallback = inputs.supervisory.ok_value().is_some()
        || inputs.telemetry.ok_value().is_some()
        || inputs.validation_plan.ok_value().is_some()
        || inputs.specs.ok_value().is_some()
        || inputs.causal_graph.ok_value().is_some()
        || inputs.discover.ok_value().is_some()
        || inputs.scorecard.ok_value().is_some();

    let overall_freshness = if any_stale {
        SourceFreshness::Stale { age_seconds: 1 }
    } else if any_available || any_fallback {
        SourceFreshness::Fresh
    } else {
        SourceFreshness::Unavailable {
            reason: "All Decapod Inquisition and SDLC read-only surfaces are unavailable"
                .to_string(),
        }
    };

    let mut projection = InquisitionProjection {
        schema_version: INQUISITION_PROJECTION_SCHEMA_V1.to_string(),
        negotiated_decapod_version: inputs.capabilities.as_ref().and_then(|c| c.version.clone()),
        commit_anchor,
        overall_freshness,
        impact,
        coverage,
        root_cause,
        delivery_chain,
        handoff,
        sdlc,
        causal_session_refs,
        diagnostics,
        grants_current_readiness: false,
    };
    projection.clamp_non_authoritative();
    projection
}

fn inquisition_envelope_parts(val: &Value) -> (&Value, &Value) {
    let outer = val.get("result").unwrap_or(val);
    let inner = outer
        .get("result")
        .filter(|v| v.is_object())
        .unwrap_or(outer);
    (outer, inner)
}

fn infer_commit_anchor_from_inputs(inputs: &InquisitionRpcInputs) -> Option<RevisionAnchor> {
    for candidate in [
        inputs.causal_graph.ok_value(),
        inputs.delivery_chain.ok_value(),
        inputs.impact.ok_value(),
        inputs.discover.ok_value(),
        inputs.supply_chain.ok_value(),
        inputs.sdlc.ok_value(),
        inputs.specs.ok_value(),
        inputs.validation_plan.ok_value(),
    ]
    .into_iter()
    .flatten()
    {
        let (outer, inner) = inquisition_envelope_parts(candidate);
        let sha = outer
            .pointer("/receipt/revision_anchor/commit_sha")
            .or_else(|| outer.pointer("/revision_anchor/commit_sha"))
            .or_else(|| outer.pointer("/anchor/commit_sha"))
            .or_else(|| outer.pointer("/discovery/anchor/commit_sha"))
            .or_else(|| outer.pointer("/snapshot/worktree/head_commit"))
            .or_else(|| inner.get("target_commit"))
            .or_else(|| inner.get("commit_sha"))
            .or_else(|| outer.get("commit_sha"))
            .or_else(|| outer.pointer("/endpoint_semantics/source_revision"))
            .or_else(|| outer.pointer("/applicable_receipt/base_commit_sha"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(sha) = sha {
            let mut anchor = RevisionAnchor::new(sha);
            if let Some(br) = outer
                .pointer("/receipt/revision_anchor/branch")
                .or_else(|| outer.pointer("/revision_anchor/branch"))
                .or_else(|| outer.pointer("/anchor/branch"))
                .or_else(|| outer.pointer("/discovery/anchor/branch"))
                .or_else(|| outer.pointer("/snapshot/worktree/branch"))
                .or_else(|| inner.get("branch"))
                .or_else(|| outer.get("branch"))
                .and_then(Value::as_str)
            {
                anchor = anchor.with_branch(br);
            }
            if let Some(tag) = outer
                .pointer("/receipt/revision_anchor/tag")
                .or_else(|| outer.pointer("/revision_anchor/tag"))
                .or_else(|| outer.pointer("/anchor/tag"))
                .or_else(|| inner.get("tag"))
                .or_else(|| outer.get("tag"))
                .and_then(Value::as_str)
            {
                anchor = anchor.with_tag(tag);
            }
            return Some(anchor);
        }
    }
    None
}

fn capability_state_from_outcome(
    op_name: &str,
    outcome: &RpcOpOutcome,
    diagnostics: &mut Vec<String>,
) -> Option<InquisitionCapabilityState> {
    match outcome {
        RpcOpOutcome::Available(val) => {
            let (outer, inner) = inquisition_envelope_parts(val);
            let stale = outer
                .get("stale")
                .or_else(|| outer.get("stale_vs_head"))
                .or_else(|| inner.get("stale"))
                .or_else(|| inner.get("stale_vs_head"))
                .and_then(Value::as_bool)
                == Some(true)
                || outer
                    .get("freshness")
                    .or_else(|| inner.get("freshness"))
                    .and_then(Value::as_str)
                    .is_some_and(|f| f.eq_ignore_ascii_case("stale"));
            if stale {
                let reason = outer
                    .get("stale_reason")
                    .or_else(|| inner.get("stale_reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("snapshot behind current HEAD")
                    .to_string();
                diagnostics.push(format!("{op_name} is stale: {reason}"));
                Some(InquisitionCapabilityState::Stale { reason })
            } else {
                None
            }
        }
        RpcOpOutcome::NotAdvertised { operation, reason } => {
            // Gated optional probe not exposed by negotiated Decapod release:
            // stays explicit in capability state without emitting a false error diagnostic.
            Some(InquisitionCapabilityState::NotAdvertised {
                operation: operation.clone(),
                reason: reason.clone(),
            })
        }
        RpcOpOutcome::CapabilityUnavailable { operation, reason } => {
            diagnostics.push(format!("{operation} unavailable: {reason}"));
            Some(InquisitionCapabilityState::CapabilityUnavailable {
                operation: operation.clone(),
                reason: reason.clone(),
            })
        }
        RpcOpOutcome::TransportUnavailable { operation, reason } => {
            diagnostics.push(format!("{operation} transport unavailable: {reason}"));
            Some(InquisitionCapabilityState::CapabilityUnavailable {
                operation: operation.clone(),
                reason: reason.clone(),
            })
        }
        RpcOpOutcome::Failed { operation, reason } => {
            diagnostics.push(format!("{operation} failed: {reason}"));
            Some(InquisitionCapabilityState::Unsupported {
                operation: operation.clone(),
                reason: reason.clone(),
            })
        }
    }
}

fn extract_inquisition_receipt(
    op_name: &str,
    val: &Value,
    observed_at_iso: &str,
) -> InquisitionReceiptMeta {
    let (outer, inner) = inquisition_envelope_parts(val);
    let inq_rcpt = outer.get("receipt");
    let rpc_rcpt = val.get("receipt");
    let ts = rpc_rcpt
        .and_then(|r| r.get("timestamp"))
        .or_else(|| inq_rcpt.and_then(|r| r.get("timestamp")))
        .and_then(Value::as_str)
        .and_then(normalize_timestamp)
        .unwrap_or_else(|| observed_at_iso.to_string());
    InquisitionReceiptMeta {
        operation: op_name.to_string(),
        query_digest: inq_rcpt
            .and_then(|r| r.get("query_digest"))
            .or_else(|| outer.get("query_digest"))
            .or_else(|| rpc_rcpt.and_then(|r| r.get("inputs_hash")))
            .and_then(Value::as_str)
            .map(str::to_owned),
        snapshot_revision: inq_rcpt
            .and_then(|r| r.get("snapshot_revision"))
            .or_else(|| inq_rcpt.and_then(|r| r.pointer("/coverage/cursor_or_snapshot_id")))
            .or_else(|| outer.get("snapshot_revision"))
            .or_else(|| outer.pointer("/coverage/cursor_or_snapshot_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        result_digest: inq_rcpt
            .and_then(|r| r.get("result_digest"))
            .or_else(|| outer.get("result_digest"))
            .or_else(|| rpc_rcpt.and_then(|r| r.get("outputs_hash")))
            .and_then(Value::as_str)
            .map(str::to_owned),
        bounded_coverage: inq_rcpt
            .and_then(|r| r.pointer("/coverage/totals_semantics"))
            .or_else(|| outer.get("bounded_coverage"))
            .or_else(|| outer.pointer("/coverage/totals_semantics"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        commit_sha: inq_rcpt
            .and_then(|r| r.pointer("/revision_anchor/commit_sha"))
            .or_else(|| inner.get("target_commit"))
            .or_else(|| outer.get("commit_sha"))
            .or_else(|| outer.pointer("/anchor/commit_sha"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        branch: inq_rcpt
            .and_then(|r| r.pointer("/revision_anchor/branch"))
            .or_else(|| outer.get("branch"))
            .or_else(|| outer.pointer("/anchor/branch"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        tag: inq_rcpt
            .and_then(|r| r.pointer("/revision_anchor/tag"))
            .or_else(|| outer.get("tag"))
            .or_else(|| outer.pointer("/anchor/tag"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        observed_at: ts,
        grants_current_readiness: false,
    }
}

fn parse_impact(
    outcome: &RpcOpOutcome,
    observed_at_iso: &str,
    diagnostics: &mut Vec<String>,
) -> ImpactProjection {
    let status_override = capability_state_from_outcome("inquisition.impact", outcome, diagnostics);
    let Some(val) = outcome.ok_value() else {
        return ImpactProjection {
            status: status_override.unwrap_or(InquisitionCapabilityState::Degraded),
            ..ImpactProjection::default()
        };
    };
    let (outer, inner) = inquisition_envelope_parts(val);
    let mut rings: Vec<BlastRadiusRing> = inner
        .get("blast_radius_rings")
        .or_else(|| inner.get("rings"))
        .or_else(|| outer.get("blast_radius_rings"))
        .or_else(|| outer.get("rings"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(idx, r)| {
                    let hop = r
                        .get("hop")
                        .or_else(|| r.get("ring_distance"))
                        .and_then(Value::as_u64)
                        .unwrap_or((idx + 1) as u64) as u32;
                    let entities = r.get("entities").and_then(Value::as_array);
                    let category = r
                        .get("category")
                        .or_else(|| r.get("kind"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            entities
                                .and_then(|e| e.first())
                                .and_then(|item| {
                                    item.get("stratum")
                                        .or_else(|| item.get("entity_kind"))
                                        .and_then(Value::as_str)
                                })
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| "impact".to_string());
                    let mut targets = json_string_array(r.get("targets"));
                    if targets.is_empty()
                        && let Some(ents) = entities
                    {
                        for e in ents {
                            let label = e
                                .get("entity_id")
                                .or_else(|| e.get("title"))
                                .or_else(|| e.get("node_id"))
                                .and_then(Value::as_str)
                                .map(strip_private_prompt_and_reasoning)
                                .filter(|s| !s.is_empty());
                            if let Some(lbl) = label {
                                targets.push(lbl);
                            }
                        }
                    }
                    let risk_badge = r
                        .get("risk_badge")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("[HOP:{hop}]"));
                    BlastRadiusRing {
                        hop,
                        category,
                        targets,
                        risk_badge,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    // Surface affected proof gates / specs if Decapod returned them outside `rings`.
    if rings.is_empty() {
        let proof_gates = json_string_array(inner.get("affected_proof_gates"));
        if !proof_gates.is_empty() {
            rings.push(BlastRadiusRing {
                hop: 1,
                category: "proof_gates".to_string(),
                targets: proof_gates,
                risk_badge: "[HOP:1]".to_string(),
            });
        }
        let specs = json_string_array(inner.get("affected_specs"));
        if !specs.is_empty() {
            rings.push(BlastRadiusRing {
                hop: 1,
                category: "living_specs".to_string(),
                targets: specs,
                risk_badge: "[HOP:1]".to_string(),
            });
        }
    }

    let mut blind_spots = json_string_array(inner.get("blind_spots"));
    if blind_spots.is_empty() {
        blind_spots = json_string_array(outer.get("blind_spots"));
    }
    let mut receipt_has_structural_absent = false;
    if let Some(rcpt_spots) = outer
        .pointer("/receipt/blind_spots")
        .and_then(Value::as_array)
    {
        for spot in rcpt_spots {
            let code = spot
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("BLIND_SPOT");
            if code.eq_ignore_ascii_case("STRUCTURAL_OBSERVATION_ABSENT") {
                receipt_has_structural_absent = true;
            }
            let detail = spot.get("detail").and_then(Value::as_str).unwrap_or("");
            let entry = if detail.is_empty() {
                code.to_string()
            } else {
                format!("{code}: {}", strip_private_prompt_and_reasoning(detail))
            };
            if !blind_spots.contains(&entry) {
                blind_spots.push(entry);
            }
        }
    }

    let structural_observation_absent = inner
        .get("structural_observation_absent")
        .or_else(|| outer.get("structural_observation_absent"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            inner
                .get("structural_observation_present")
                .and_then(Value::as_bool)
                .map(|present| !present)
                .unwrap_or(receipt_has_structural_absent)
        });

    ImpactProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.impact",
            val,
            observed_at_iso,
        )),
        blast_radius_rings: rings,
        unmapped_changed_paths: json_string_array(
            inner
                .get("unmapped_changed_paths")
                .or_else(|| outer.get("unmapped_changed_paths")),
        ),
        structural_observation_absent,
        blind_spots,
    }
}

fn json_bucket_entries(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.as_str()
                        .map(strip_private_prompt_and_reasoning)
                        .or_else(|| {
                            let kind = item.get("entity_kind").and_then(Value::as_str);
                            let id = item
                                .get("entity_id")
                                .or_else(|| item.get("node_id"))
                                .or_else(|| item.get("title"))
                                .and_then(Value::as_str)?;
                            let label = match kind {
                                Some(k) => format!("{k}:{id}"),
                                None => id.to_string(),
                            };
                            Some(strip_private_prompt_and_reasoning(&label))
                        })
                })
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_coverage(
    outcome: &RpcOpOutcome,
    observed_at_iso: &str,
    diagnostics: &mut Vec<String>,
) -> CoverageProjection {
    let status_override =
        capability_state_from_outcome("inquisition.coverage", outcome, diagnostics);
    let Some(val) = outcome.ok_value() else {
        return CoverageProjection {
            status: status_override.unwrap_or(InquisitionCapabilityState::Degraded),
            ..CoverageProjection::default()
        };
    };
    let (outer, inner) = inquisition_envelope_parts(val);
    let buckets = inner.get("buckets").unwrap_or(inner);
    let mut zero_evidence_blind_spots = json_bucket_entries(
        buckets
            .get("zero_evidence_blind_spots")
            .or_else(|| outer.get("zero_evidence_blind_spots")),
    );
    if let Some(unobs_strata) = inner.get("unobserved_strata").and_then(Value::as_array) {
        for s in unobs_strata.iter().filter_map(Value::as_str) {
            let entry = format!("stratum:{s}");
            if !zero_evidence_blind_spots.contains(&entry) {
                zero_evidence_blind_spots.push(entry);
            }
        }
    }
    CoverageProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.coverage",
            val,
            observed_at_iso,
        )),
        verified_current: json_bucket_entries(
            buckets
                .get("verified_current")
                .or_else(|| outer.get("verified_current")),
        ),
        asserted_unproven: json_bucket_entries(
            buckets
                .get("asserted_unproven")
                .or_else(|| outer.get("asserted_unproven")),
        ),
        stale_or_drifted: json_bucket_entries(
            buckets
                .get("stale_or_drifted")
                .or_else(|| outer.get("stale_or_drifted")),
        ),
        contradicted_or_counterexampled: json_bucket_entries(
            buckets
                .get("contradicted_or_counterexampled")
                .or_else(|| outer.get("contradicted_or_counterexampled")),
        ),
        abstained_or_inaccessible: json_bucket_entries(
            buckets
                .get("abstained_or_inaccessible")
                .or_else(|| outer.get("abstained_or_inaccessible")),
        ),
        zero_evidence_blind_spots,
    }
}

fn parse_root_cause(
    outcome: &RpcOpOutcome,
    observed_at_iso: &str,
    diagnostics: &mut Vec<String>,
) -> RootCauseProjection {
    let status_override =
        capability_state_from_outcome("inquisition.root_cause", outcome, diagnostics);
    let Some(val) = outcome.ok_value() else {
        return RootCauseProjection {
            status: status_override.unwrap_or(InquisitionCapabilityState::Degraded),
            ..RootCauseProjection::default()
        };
    };
    let (outer, inner) = inquisition_envelope_parts(val);
    let hypotheses = inner
        .get("hypotheses")
        .or_else(|| inner.get("ranked_hypotheses"))
        .or_else(|| outer.get("hypotheses"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(idx, h)| RootCauseHypothesis {
                    hypothesis_id: h
                        .get("hypothesis_id")
                        .or_else(|| h.get("cause_key"))
                        .or_else(|| h.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("hyp-{}", idx + 1)),
                    rank: h
                        .get("rank")
                        .and_then(Value::as_u64)
                        .unwrap_or((idx + 1) as u64) as u32,
                    domain: h
                        .get("domain")
                        .or_else(|| h.get("category"))
                        .and_then(Value::as_str)
                        .unwrap_or("sdlc")
                        .to_string(),
                    summary: strip_private_prompt_and_reasoning(
                        h.get("summary")
                            .or_else(|| h.get("description"))
                            .and_then(Value::as_str)
                            .unwrap_or("unspecified hypothesis"),
                    ),
                    warrant_refs: json_string_array(
                        h.get("warrant_refs").or_else(|| h.get("evidence_refs")),
                    ),
                    retracted: h.get("retracted").and_then(Value::as_bool).unwrap_or(false),
                    counterfactual_note: h
                        .get("counterfactual_note")
                        .or_else(|| h.get("disconfirming_note"))
                        .and_then(Value::as_str)
                        .map(strip_private_prompt_and_reasoning),
                    confidence_class: h
                        .get("confidence_class")
                        .or_else(|| h.get("epistemic_class"))
                        .and_then(Value::as_str)
                        .unwrap_or("inferred_hypothesized")
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    let broken_assumptions = parse_stale_assumptions(
        inner
            .get("broken_assumptions")
            .or_else(|| outer.get("broken_assumptions")),
    );

    let cause_unknown = inner
        .get("cause_unknown")
        .or_else(|| inner.get("cause_unknown_abstained"))
        .or_else(|| outer.get("cause_unknown"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            inner
                .get("overall_verdict")
                .and_then(Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("cause_unknown"))
        });

    RootCauseProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.root_cause",
            val,
            observed_at_iso,
        )),
        failure_signature: inner
            .get("failure_signature")
            .or_else(|| inner.get("failure_subject"))
            .or_else(|| outer.get("failure_signature"))
            .and_then(Value::as_str)
            .map(strip_private_prompt_and_reasoning),
        baseline_rev: inner
            .get("baseline_rev")
            .or_else(|| inner.get("baseline_ref"))
            .or_else(|| outer.get("baseline_rev"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        candidate_rev: inner
            .get("candidate_rev")
            .or_else(|| inner.get("failure_ref"))
            .or_else(|| outer.get("candidate_rev"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        hypotheses,
        cause_unknown,
        broken_assumptions,
    }
}

fn parse_delivery_chain(
    outcome: &RpcOpOutcome,
    observed_at_iso: &str,
    diagnostics: &mut Vec<String>,
) -> DeliveryChainProjection {
    let status_override =
        capability_state_from_outcome("inquisition.delivery_chain", outcome, diagnostics);
    let Some(val) = outcome.ok_value() else {
        return DeliveryChainProjection {
            status: status_override.unwrap_or(InquisitionCapabilityState::Degraded),
            ..DeliveryChainProjection::default()
        };
    };
    let (outer, inner) = inquisition_envelope_parts(val);
    let links: Vec<DeliveryChainLink> = inner
        .get("links")
        .or_else(|| outer.get("links"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(idx, l)| {
                    let link_id = l
                        .get("link_id")
                        .or_else(|| l.get("link_kind"))
                        .or_else(|| l.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("link_{}", idx + 1));
                    let label = l
                        .get("label")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| link_id.clone());
                    let state_str = l
                        .get("state")
                        .or_else(|| l.get("status"))
                        .and_then(Value::as_str)
                        .unwrap_or("unobserved");
                    let evidence_ref = l
                        .get("evidence_ref")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or_else(|| {
                            l.get("evidence_refs")
                                .and_then(Value::as_array)
                                .and_then(|refs| refs.first())
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                        });
                    DeliveryChainLink {
                        index: l
                            .get("index")
                            .or_else(|| l.get("link_index"))
                            .and_then(Value::as_u64)
                            .unwrap_or((idx + 1) as u64) as u8,
                        link_id,
                        label,
                        state: DeliveryLinkState::parse(state_str),
                        evidence_ref,
                        commit_sha: l
                            .get("commit_sha")
                            .or_else(|| l.get("observed_anchor"))
                            .or_else(|| l.get("expected_anchor"))
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        detail: l
                            .get("detail")
                            .and_then(Value::as_str)
                            .map(strip_private_prompt_and_reasoning),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let first_broken_link = inner
        .get("first_broken_link")
        .or_else(|| outer.get("first_broken_link"))
        .and_then(|v| {
            v.as_str().map(str::to_owned).or_else(|| {
                v.get("link_kind")
                    .or_else(|| v.get("link_id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
        })
        .or_else(|| {
            links
                .iter()
                .find(|l| l.state == DeliveryLinkState::Broken)
                .map(|l| l.link_id.clone())
        });

    DeliveryChainProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.delivery_chain",
            val,
            observed_at_iso,
        )),
        links,
        first_broken_link,
    }
}

fn parse_handoff(
    outcome: &RpcOpOutcome,
    observed_at_iso: &str,
    diagnostics: &mut Vec<String>,
) -> HandoffInquisitionProjection {
    let status_override =
        capability_state_from_outcome("inquisition.handoff", outcome, diagnostics);
    let Some(val) = outcome.ok_value() else {
        return HandoffInquisitionProjection {
            status: status_override.unwrap_or(InquisitionCapabilityState::Degraded),
            ..HandoffInquisitionProjection::default()
        };
    };
    let (outer, inner) = inquisition_envelope_parts(val);
    let bundle = inner
        .get("bundle")
        .filter(|v| v.is_object())
        .unwrap_or(inner);
    let mut unknowns = json_string_array(
        bundle
            .get("open_epistemic_unknowns")
            .or_else(|| bundle.get("risk_and_abstention_signals"))
            .or_else(|| outer.get("open_epistemic_unknowns")),
    );
    if unknowns.is_empty()
        && let Some(unproven) = bundle.get("unproven_claims").and_then(Value::as_array)
    {
        for c in unproven {
            if let Some(id) = c.get("claim_id").and_then(Value::as_str) {
                unknowns.push(format!("unproven_claim:{id}"));
            }
        }
    }
    let pending_lesson_tasks = json_string_array(
        bundle
            .get("pending_lesson_tasks")
            .or_else(|| bundle.get("lesson_regression_closures"))
            .or_else(|| outer.get("pending_lesson_tasks")),
    );
    HandoffInquisitionProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.handoff",
            val,
            observed_at_iso,
        )),
        bundle_version: bundle
            .get("bundle_version")
            .or_else(|| bundle.get("schema_version"))
            .or_else(|| outer.get("bundle_version"))
            .or_else(|| outer.get("schema_version"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        rejected_alternatives: json_string_array(
            bundle
                .get("rejected_alternatives")
                .or_else(|| outer.get("rejected_alternatives")),
        ),
        open_epistemic_unknowns: unknowns,
        stale_assumptions: parse_stale_assumptions(
            bundle
                .get("stale_assumptions")
                .or_else(|| bundle.get("unresolved_assumptions"))
                .or_else(|| outer.get("stale_assumptions")),
        ),
        pending_lesson_tasks,
    }
}

fn extract_established_causal_refs_from_inputs(
    inputs: &InquisitionRpcInputs,
) -> Vec<SessionCausalReference> {
    let mut out = Vec::new();
    let Some(cg) = inputs.causal_graph.ok_value() else {
        return out;
    };
    let res = cg.get("result").unwrap_or(cg);
    let Some(edges) = res.get("edges").and_then(Value::as_array) else {
        return out;
    };
    for edge in edges {
        let basis = edge
            .get("relationship_basis")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            basis.as_str(),
            "cryptographic_binding"
                | "explicit_spawn"
                | "explicit_parent_child"
                | "kernel_custody"
                | "decapod_witnessed"
        ) {
            continue;
        }
        let kind = edge
            .get("edge_kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let relation = match kind.as_str() {
            "spawned_child_session" | "child_session" => "child_session",
            "parent_session" | "derived_from_session" => "parent_session",
            _ => continue,
        };
        let Some(target) = edge.get("to_node_id").and_then(Value::as_str) else {
            continue;
        };
        let sid = target
            .rsplit(':')
            .next()
            .unwrap_or(target)
            .trim()
            .to_string();
        if sid.is_empty() {
            continue;
        }
        if !out
            .iter()
            .any(|r: &SessionCausalReference| r.relation == relation && r.session_id == sid)
        {
            out.push(SessionCausalReference {
                relation: relation.to_string(),
                session_id: sid,
                run_id: None,
                evidence_ref: edge
                    .get("evidence_ref")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                source: SourceType::Decapod,
                status: CausalLinkStatus::Established,
                grants_current_readiness: false,
            });
        }
    }
    out
}

fn parse_sdlc_enrichment(
    inputs: &InquisitionRpcInputs,
    default_anchor: Option<&RevisionAnchor>,
    diagnostics: &mut Vec<String>,
) -> SdlcEnrichmentProjection {
    let sdlc_status = if inputs.sdlc.ok_value().is_some() {
        capability_state_from_outcome("observe.sdlc", &inputs.sdlc, diagnostics)
            .unwrap_or(InquisitionCapabilityState::Available)
    } else if inputs.causal_graph.ok_value().is_some() || inputs.discover.ok_value().is_some() {
        let cg_state = capability_state_from_outcome(
            "observe.causal_graph",
            &inputs.causal_graph,
            diagnostics,
        );
        let disc_state =
            capability_state_from_outcome("observe.discover", &inputs.discover, diagnostics);
        if let Some(InquisitionCapabilityState::Stale { reason }) = cg_state {
            InquisitionCapabilityState::Stale { reason }
        } else if let Some(InquisitionCapabilityState::Stale { reason }) = disc_state {
            InquisitionCapabilityState::Stale { reason }
        } else {
            InquisitionCapabilityState::Available
        }
    } else {
        capability_state_from_outcome("observe.sdlc", &inputs.sdlc, diagnostics)
            .unwrap_or(InquisitionCapabilityState::Available)
    };

    let mut out = SdlcEnrichmentProjection {
        sdlc_status,
        supply_chain_status: capability_state_from_outcome(
            "observe.supply_chain",
            &inputs.supply_chain,
            diagnostics,
        )
        .unwrap_or(InquisitionCapabilityState::Available),
        verification_envelopes_status: capability_state_from_outcome(
            "observe.verification_envelopes",
            &inputs.verification_envelopes,
            diagnostics,
        )
        .unwrap_or(InquisitionCapabilityState::Available),
        resource_accounting_status: capability_state_from_outcome(
            "observe.resource_accounting",
            &inputs.resource_accounting,
            diagnostics,
        )
        .unwrap_or(InquisitionCapabilityState::Available),
        compliance_status: capability_state_from_outcome(
            "observe.compliance",
            &inputs.compliance,
            diagnostics,
        )
        .unwrap_or(InquisitionCapabilityState::Available),
        ..SdlcEnrichmentProjection::default()
    };

    if let Some(val) = inputs.sdlc.ok_value() {
        let res = val.get("result").unwrap_or(val);
        if let Some(arr) = res.get("signals").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(sig) = parse_sdlc_signal_item(item, idx, default_anchor) {
                    out.signals.push(sig);
                }
            }
        }
        if let Some(arr) = res.get("migration_blockers").and_then(Value::as_array) {
            for m in arr {
                out.migration_blockers.push(MigrationBlocker {
                    migration_ref: m
                        .get("migration_ref")
                        .or_else(|| m.get("ref"))
                        .and_then(Value::as_str)
                        .unwrap_or("sdlc:migration/unknown")
                        .to_string(),
                    classification: m
                        .get("classification")
                        .and_then(Value::as_str)
                        .unwrap_or("breaking_wire_or_lock")
                        .to_string(),
                    detail: strip_private_prompt_and_reasoning(
                        m.get("detail").and_then(Value::as_str).unwrap_or(""),
                    ),
                });
            }
        }
        out.stale_assumptions
            .extend(parse_stale_assumptions(res.get("stale_assumptions")));
    }

    // Reconcile real Decapod v0.194.1+ / v0.201.2 `observe.discover` surfaces (CBOM,
    // migrations, CI workflows, IaC definitions).
    if let Some(val) = inputs.discover.ok_value() {
        let res = val.get("result").unwrap_or(val);
        let disc = res.get("discovery").unwrap_or(res);
        let disc_anchor = disc
            .get("anchor")
            .and_then(|a| a.get("commit_sha").and_then(Value::as_str))
            .map(|sha| {
                let mut anchor = RevisionAnchor::new(sha);
                if let Some(br) = disc.pointer("/anchor/branch").and_then(Value::as_str) {
                    anchor = anchor.with_branch(br);
                }
                anchor
            })
            .or_else(|| default_anchor.cloned())
            .unwrap_or_else(|| RevisionAnchor::new("HEAD"));

        if let Some(algos) = disc.get("cbom_algorithms").and_then(Value::as_array) {
            for (idx, algo) in algos.iter().enumerate() {
                if algo.get("deprecated").and_then(Value::as_bool) != Some(true) {
                    continue;
                }
                let name = algo
                    .get("algorithm")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let sample_path = algo
                    .get("sample_paths")
                    .and_then(Value::as_array)
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let occ = algo
                    .get("occurrence_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let finding_id = format!("cbom-discover-{}-{}", name.to_ascii_lowercase(), idx + 1);
                if !out.cbom_blockers.iter().any(|b| b.finding_id == finding_id) {
                    out.cbom_blockers.push(CbomBlocker {
                        finding_id,
                        algorithm: name.to_string(),
                        posture: "deprecated_algorithm_observed".to_string(),
                        location: sample_path.to_string(),
                        detail: format!(
                            "Observed {occ} static reference(s) via observe.discover (read-only)"
                        ),
                    });
                }
            }
        }

        if let Some(migs) = disc.get("database_migrations").and_then(Value::as_array) {
            for mig in migs {
                if let Some(path) = mig
                    .as_str()
                    .or_else(|| mig.get("path").and_then(Value::as_str))
                {
                    let migration_ref = format!("sdlc:migration/{path}");
                    if !out
                        .migration_blockers
                        .iter()
                        .any(|m| m.migration_ref == migration_ref)
                    {
                        out.migration_blockers.push(MigrationBlocker {
                            migration_ref,
                            classification: "migration_observed".to_string(),
                            detail: format!("Database migration discovered at {path} (read-only)"),
                        });
                    }
                }
            }
        }

        if let Some(workflows) = disc.get("ci_workflows").and_then(Value::as_array) {
            for (idx, wf) in workflows.iter().enumerate() {
                let path = wf.get("path").and_then(Value::as_str).unwrap_or("workflow");
                let provider = wf.get("provider").and_then(Value::as_str).unwrap_or("ci");
                let canonical_ref = format!("sdlc:ci/{provider}/{}", path.trim_start_matches('.'));
                if !out.signals.iter().any(|s| s.canonical_ref == canonical_ref) {
                    out.signals.push(SdlcSignalItem {
                        signal_id: format!("discover-ci-{}", idx + 1),
                        entity_kind: SelectionEntityKind::CiRun,
                        canonical_ref,
                        title: format!("CI workflow ({provider}): {path}"),
                        summary: format!("Discovered read-only CI workflow definition at {path}"),
                        severity: "low".to_string(),
                        anchor: disc_anchor.clone(),
                        artifact_or_check_id: Some(path.to_string()),
                        failure_signature: None,
                        scope_hint: Some(path.to_string()),
                        freshness: SourceFreshness::Fresh,
                    });
                }
            }
        }
    }

    if let Some(val) = inputs.supply_chain.ok_value() {
        let res = val.get("result").unwrap_or(val);
        out.supply_chain_provenance_tier = res
            .get("provenance_tier")
            .or_else(|| res.get("provenance_state"))
            .or_else(|| res.pointer("/payload/provenance_state"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(arr) = res.get("cbom_blockers").and_then(Value::as_array) {
            for c in arr {
                out.cbom_blockers.push(CbomBlocker {
                    finding_id: c
                        .get("finding_id")
                        .or_else(|| c.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("cbom-gap")
                        .to_string(),
                    algorithm: c
                        .get("algorithm")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    posture: c
                        .get("posture")
                        .and_then(Value::as_str)
                        .unwrap_or("pqc_migration_needed")
                        .to_string(),
                    location: c
                        .get("location")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_string(),
                    detail: strip_private_prompt_and_reasoning(
                        c.get("detail").and_then(Value::as_str).unwrap_or(""),
                    ),
                });
            }
        }
        if let Some(arr) = res.get("findings").and_then(Value::as_array) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(sig) = parse_sdlc_signal_item(item, idx, default_anchor) {
                    out.signals.push(sig);
                }
            }
        }
    }

    if let Some(val) = inputs.verification_envelopes.ok_value() {
        let res = val.get("result").unwrap_or(val);
        if let Some(arr) = res.get("flaky_checks").and_then(Value::as_array) {
            for f in arr {
                let classification = f
                    .get("classification")
                    .and_then(Value::as_str)
                    .unwrap_or("flaky_pass_on_retry")
                    .to_string();
                let retry_pass_masked = f
                    .get("retry_pass_masked")
                    .and_then(Value::as_bool)
                    .unwrap_or(classification == "flaky_pass_on_retry");
                out.flaky_checks.push(FlakyCheckBlocker {
                    check_name: f
                        .get("check_name")
                        .or_else(|| f.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("unnamed-check")
                        .to_string(),
                    classification,
                    retry_pass_masked,
                    detail: strip_private_prompt_and_reasoning(
                        f.get("detail").and_then(Value::as_str).unwrap_or(""),
                    ),
                    evidence_ref: f
                        .get("evidence_ref")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            }
        }
        if let Some(arr) = res.get("stale_dr_drills").and_then(Value::as_array) {
            for d in arr {
                out.stale_dr_drills.push(StaleDrBlocker {
                    drill_id: d
                        .get("drill_id")
                        .or_else(|| d.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("dr-drill")
                        .to_string(),
                    state: d
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("verified_stale_ttl")
                        .to_string(),
                    rpo_measured: d
                        .get("rpo_measured")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    rto_measured: d
                        .get("rto_measured")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    evidence_ref: d
                        .get("evidence_ref")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            }
        }
    }

    if let Some(val) = inputs.resource_accounting.ok_value() {
        let res = val.get("result").unwrap_or(val);
        let freshness = match &out.resource_accounting_status {
            InquisitionCapabilityState::Stale { .. } => SourceFreshness::Stale { age_seconds: 1 },
            InquisitionCapabilityState::Available => SourceFreshness::Fresh,
            InquisitionCapabilityState::CapabilityUnavailable { reason, .. }
            | InquisitionCapabilityState::Unsupported { reason, .. } => {
                SourceFreshness::Unavailable {
                    reason: reason.clone(),
                }
            }
            _ => SourceFreshness::Unknown,
        };
        out.resource_burn = parse_resource_burn_summary(res, freshness);
    }

    if let Some(val) = inputs.compliance.ok_value() {
        let res = val.get("result").unwrap_or(val);
        if let Some(arr) = res
            .get("controls")
            .or_else(|| res.get("verdicts"))
            .and_then(Value::as_array)
        {
            for c in arr {
                out.compliance_verdicts.push(ComplianceControlFinding {
                    framework: c
                        .get("framework")
                        .and_then(Value::as_str)
                        .unwrap_or("soc2.v1")
                        .to_string(),
                    control_id: c
                        .get("control_id")
                        .or_else(|| c.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    verdict: c
                        .get("verdict")
                        .and_then(Value::as_str)
                        .unwrap_or("failed_gap")
                        .to_string(),
                    evidence_ref: c
                        .get("evidence_ref")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    summary: strip_private_prompt_and_reasoning(
                        c.get("summary").and_then(Value::as_str).unwrap_or(""),
                    ),
                });
            }
        }
        if let Some(arr) = res.get("cbom_blockers").and_then(Value::as_array) {
            for c in arr {
                out.cbom_blockers.push(CbomBlocker {
                    finding_id: c
                        .get("finding_id")
                        .or_else(|| c.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("cbom-gap")
                        .to_string(),
                    algorithm: c
                        .get("algorithm")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    posture: c
                        .get("posture")
                        .and_then(Value::as_str)
                        .unwrap_or("pqc_migration_needed")
                        .to_string(),
                    location: c
                        .get("location")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_string(),
                    detail: strip_private_prompt_and_reasoning(
                        c.get("detail").and_then(Value::as_str).unwrap_or(""),
                    ),
                });
            }
        }
    }

    out
}

fn parse_resource_burn_summary(
    res: &Value,
    default_freshness: SourceFreshness,
) -> ResourceBurnSummary {
    // Live Decapod `decapod.resource-metering.v1` carries a `counters` array with explicit
    // `measured` | `incomplete` | `unobserved` | `empty_denominator` statuses.
    if let Some(counters) = res.get("counters").and_then(Value::as_array) {
        let mut input_tokens: Option<u64> = None;
        let mut output_tokens: Option<u64> = None;
        let mut total_tokens: Option<u64> = None;
        let mut retry_count: Option<u64> = None;
        let mut ci_flake_waste_seconds: Option<u64> = None;
        let mut any_measured = false;
        let mut any_incomplete = false;
        let mut any_unobserved = false;
        let mut regression_flags = json_string_array(res.get("regression_flags"));

        for c in counters {
            let status = c
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unobserved")
                .to_ascii_lowercase();
            let metric = c
                .get("metric_name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let unit = c
                .get("unit")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let val = c.get("value").and_then(Value::as_u64);

            match status.as_str() {
                "measured" => {
                    if val.is_some() {
                        any_measured = true;
                    } else {
                        any_unobserved = true;
                        continue;
                    }
                }
                "incomplete" | "estimated" => {
                    any_incomplete = true;
                }
                _ => {
                    // `unobserved` or `empty_denominator`: preserve None, never coerce to 0.
                    any_unobserved = true;
                    continue;
                }
            }

            if metric.contains("input_token") || unit == "tokens_input" {
                input_tokens = val;
            } else if metric.contains("output_token") || unit == "tokens_output" {
                output_tokens = val;
            } else if metric.contains("total_token") || unit == "tokens_total" || unit == "tokens" {
                total_tokens = val;
            } else if metric.contains("retry") || unit == "retries" {
                retry_count = val;
            } else if metric.contains("flake") || unit == "flake_wasted_seconds" {
                ci_flake_waste_seconds = val;
            }
        }

        if let Some(violations) = res.get("violations").and_then(Value::as_array) {
            for v in violations {
                if let Some(code) = v.get("code").and_then(Value::as_str) {
                    regression_flags.push(strip_private_prompt_and_reasoning(code));
                }
            }
        }

        let accounting_basis = if any_incomplete {
            ResourceAccountingBasis::Estimated
        } else if any_measured {
            ResourceAccountingBasis::Actual
        } else {
            ResourceAccountingBasis::Unknown
        };
        let partial = any_incomplete || (any_measured && any_unobserved);

        let mut summary = ResourceBurnSummary {
            input_tokens,
            output_tokens,
            total_tokens: total_tokens.or_else(|| match (input_tokens, output_tokens) {
                (Some(i), Some(o)) => Some(i.saturating_add(o)),
                _ => None,
            }),
            retry_count,
            ci_flake_waste_seconds,
            regression_flags,
            telemetry_source: "observe.resource_accounting".to_string(),
            accounting_basis,
            source_freshness: default_freshness,
            accounting_revision: res
                .get("report_digest")
                .and_then(Value::as_str)
                .map(str::to_owned),
            partial,
            corrected: res
                .get("corrected")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            grants_current_readiness: false,
        };
        summary.clamp_non_authoritative();
        return summary;
    }

    // Backwards-compatible flat JSON shape (fixtures & unit tests).
    let input_tokens = res.get("input_tokens").and_then(Value::as_u64);
    let output_tokens = res.get("output_tokens").and_then(Value::as_u64);
    let total_tokens = res.get("total_tokens").and_then(Value::as_u64);
    let retry_count = res.get("retry_count").and_then(Value::as_u64);
    let ci_flake_waste_seconds = res.get("ci_flake_waste_seconds").and_then(Value::as_u64);
    let accounting_basis = res
        .get("accounting_basis")
        .or_else(|| res.get("basis"))
        .and_then(Value::as_str)
        .map(ResourceAccountingBasis::parse)
        .unwrap_or_else(|| {
            if input_tokens.is_some()
                || output_tokens.is_some()
                || total_tokens.is_some()
                || retry_count.is_some()
            {
                ResourceAccountingBasis::Actual
            } else {
                ResourceAccountingBasis::Unknown
            }
        });
    let mut summary = ResourceBurnSummary {
        input_tokens,
        output_tokens,
        total_tokens,
        retry_count,
        ci_flake_waste_seconds,
        regression_flags: json_string_array(res.get("regression_flags")),
        telemetry_source: "observe.resource_accounting".to_string(),
        accounting_basis,
        source_freshness: default_freshness,
        accounting_revision: res
            .get("accounting_revision")
            .or_else(|| res.get("report_digest"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        partial: res.get("partial").and_then(Value::as_bool).unwrap_or(false),
        corrected: res
            .get("corrected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        grants_current_readiness: false,
    };
    summary.clamp_non_authoritative();
    summary
}

fn parse_sdlc_signal_item(
    item: &Value,
    idx: usize,
    default_anchor: Option<&RevisionAnchor>,
) -> Option<SdlcSignalItem> {
    let kind_str = item
        .get("entity_kind")
        .or_else(|| item.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("ci_run");
    let entity_kind = SelectionEntityKind::parse_sdlc_kind(kind_str)?;
    let raw_ref = item
        .get("canonical_ref")
        .or_else(|| item.get("ref"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let canonical_ref = if is_canonical_sdlc_ref(raw_ref) {
        raw_ref.to_string()
    } else {
        let fallback_id = item
            .get("signal_id")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        format!("sdlc:{}/{fallback_id}", entity_kind.label())
    };
    let commit_sha = item
        .get("commit_sha")
        .or_else(|| item.pointer("/anchor/commit_sha"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| default_anchor.map(|a| a.commit_sha.clone()))
        .unwrap_or_else(|| "HEAD".to_string());
    let mut anchor = RevisionAnchor::new(commit_sha);
    if let Some(br) = item
        .get("branch")
        .or_else(|| item.pointer("/anchor/branch"))
        .and_then(Value::as_str)
        .or_else(|| default_anchor.and_then(|a| a.branch.as_deref()))
    {
        anchor = anchor.with_branch(br);
    }
    if let Some(tag) = item
        .get("tag")
        .or_else(|| item.pointer("/anchor/tag"))
        .and_then(Value::as_str)
        .or_else(|| default_anchor.and_then(|a| a.tag.as_deref()))
    {
        anchor = anchor.with_tag(tag);
    }

    let title = redact_secrets(
        item.get("title")
            .and_then(Value::as_str)
            .unwrap_or("SDLC signal"),
    );
    let summary = redact_secrets(item.get("summary").and_then(Value::as_str).unwrap_or(""));
    let freshness = match item
        .get("freshness")
        .and_then(Value::as_str)
        .unwrap_or("fresh")
        .to_ascii_lowercase()
        .as_str()
    {
        "stale" => SourceFreshness::Stale { age_seconds: 1 },
        "unavailable" => SourceFreshness::Unavailable {
            reason: "signal unavailable".to_string(),
        },
        _ => SourceFreshness::Fresh,
    };

    Some(SdlcSignalItem {
        signal_id: item
            .get("signal_id")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("sig-{}", idx + 1)),
        entity_kind,
        canonical_ref,
        title,
        summary,
        severity: item
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("high")
            .to_string(),
        anchor,
        artifact_or_check_id: item
            .get("artifact_or_check_id")
            .or_else(|| item.get("check_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        failure_signature: item
            .get("failure_signature")
            .and_then(Value::as_str)
            .map(redact_secrets),
        scope_hint: item
            .get("scope_hint")
            .or_else(|| item.get("scope"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        freshness,
    })
}

fn parse_stale_assumptions(val: Option<&Value>) -> Vec<StaleAssumptionRecord> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .enumerate()
        .map(|(idx, item)| StaleAssumptionRecord {
            assumption_id: item
                .get("assumption_id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("assump-{}", idx + 1)),
            summary: redact_secrets(
                item.get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("stale assumption"),
            ),
            stale_reason: redact_secrets(
                item.get("stale_reason")
                    .or_else(|| item.get("reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("revision drifted since assumption was verified"),
            ),
            revision_anchor: item
                .get("revision_anchor")
                .or_else(|| item.get("commit_sha"))
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
        .collect()
}

/// Pure synthesizer converting Decapod 0.193.0 `observe.supervisory`
/// (`decapod.observe-supervisory.v1`, `#2053`/`#2054`) responses into bounded
/// `SourceEvent`s and honest epistemic diagnostics for `#19`.
///
/// Hard invariants:
/// - Preserves material delegated decisions and assumption deltas as observational
///   `progress.observed` events (`grants_readiness: false`).
/// - Surfaces ONLY genuine `actionable_human_dependencies` as `external.blocker`
///   events — never turns routine autonomous work into a human approval inbox.
/// - Preserves `epistemic_summary.unknowns` honestly without fabricating causal links.
pub fn synthesize_from_supervisory_output(
    supervisory: &Value,
    intent_id: &str,
    repo_id: &str,
    observed_at_iso: &str,
) -> (Vec<SourceEvent>, Vec<String>) {
    let mut events = Vec::new();
    let mut diagnostics = Vec::new();
    let res = supervisory.get("result").unwrap_or(supervisory);

    let head_commit = res
        .pointer("/snapshot/worktree/head_commit")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let branch = res
        .pointer("/snapshot/worktree/branch")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let base_commit = res
        .pointer("/snapshot/baseline/pinned_commit")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let snapshot_id = res
        .pointer("/snapshot/snapshot_id")
        .and_then(Value::as_str)
        .unwrap_or("supervisory-snap");

    // 1. Material delegated decisions (#2053) -> non-authoritative progress.observed
    if let Some(decisions) = res.get("material_decisions").and_then(Value::as_array) {
        for (idx, dec) in decisions.iter().enumerate() {
            let dec_id = dec
                .get("decision_id")
                .or_else(|| dec.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("dec-{}", idx + 1));
            let summary = redact_secrets(
                dec.get("summary")
                    .or_else(|| dec.get("title"))
                    .or_else(|| dec.get("decision"))
                    .and_then(Value::as_str)
                    .unwrap_or("Material delegated decision recorded"),
            );
            let mut refs = Vec::new();
            refs.push(format!("decision:{dec_id}"));
            if let Some(ev_arr) = dec.get("evidence_refs").and_then(Value::as_array) {
                for r in ev_arr.iter().filter_map(Value::as_str) {
                    refs.push(r.to_string());
                }
            }
            let mut ev = SourceEvent::new(
                format!("decapod-sup-dec-{intent_id}-{dec_id}-{snapshot_id}"),
                "progress.observed",
                observed_at_iso,
                SourceType::Decapod,
                intent_id,
            )
            .with_transport("decapod/observe.supervisory")
            .with_repo_id(repo_id)
            .with_payload(json!({
                "kind": "implementation",
                "delta": "revised_decision",
                "attempt": 1,
                "summary": summary,
                "candidate_sha": head_commit,
                "evidence_refs": refs,
                "grants_readiness": false,
            }));
            if let Some(ref sha) = head_commit {
                ev = ev.with_candidate_sha(sha);
            }
            if let Some(ref br) = branch {
                ev = ev.with_workspace_branch(br);
            }
            if let Some(ref base) = base_commit {
                ev = ev.with_accepted_rev(base);
            }
            events.push(ev);
        }
    }

    // 2. Assumption proof delta (#2053) -> non-authoritative progress.observed
    if let Some(delta_obj) = res.get("assumption_proof_delta").and_then(Value::as_object) {
        for (key, val) in delta_obj {
            let summary = redact_secrets(
                val.get("summary")
                    .or_else(|| val.get("status"))
                    .and_then(Value::as_str)
                    .unwrap_or(key),
            );
            let mut ev = SourceEvent::new(
                format!("decapod-sup-assump-{intent_id}-{key}-{snapshot_id}"),
                "progress.observed",
                observed_at_iso,
                SourceType::Decapod,
                intent_id,
            )
            .with_transport("decapod/observe.supervisory")
            .with_repo_id(repo_id)
            .with_payload(json!({
                "kind": "observed_check",
                "delta": "new_verified_fact",
                "attempt": 1,
                "summary": format!("Assumption delta ({key}): {summary}"),
                "candidate_sha": head_commit,
                "evidence_refs": [format!("assumption:{key}")],
                "grants_readiness": false,
            }));
            if let Some(ref sha) = head_commit {
                ev = ev.with_candidate_sha(sha);
            }
            if let Some(ref br) = branch {
                ev = ev.with_workspace_branch(br);
            }
            events.push(ev);
        }
    }

    // 3. Actionable human dependencies (#2054) -> genuine external blockers ONLY
    // (never routine engineering or internal approval ceremony!)
    if let Some(deps) = res
        .get("actionable_human_dependencies")
        .and_then(Value::as_array)
    {
        for (idx, dep) in deps.iter().enumerate() {
            let is_routine = dep
                .get("routine_admin")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if is_routine {
                continue;
            }
            let dep_id = dep
                .get("dependency_id")
                .or_else(|| dep.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("hum-dep-{}", idx + 1));
            let kind = dep
                .get("dependency_class")
                .or_else(|| dep.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("external_prerequisite");
            let prerequisite = redact_secrets(
                dep.get("question")
                    .or_else(|| dep.get("prerequisite"))
                    .or_else(|| dep.get("summary"))
                    .and_then(Value::as_str)
                    .unwrap_or("External human authority or prerequisite required"),
            );
            let reason = redact_secrets(
                dep.get("why_agent_cannot_settle")
                    .or_else(|| dep.get("reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("Recorded actionable human dependency in observe.supervisory"),
            );
            let mut ev = SourceEvent::new(
                format!("decapod-sup-dep-{intent_id}-{dep_id}-{snapshot_id}"),
                "external.blocker",
                observed_at_iso,
                SourceType::Decapod,
                intent_id,
            )
            .with_transport("decapod/observe.supervisory")
            .with_repo_id(repo_id)
            .with_payload(json!({
                "blocker_id": dep_id,
                "kind": kind,
                "prerequisite": prerequisite,
                "reason": reason,
            }));
            if let Some(ref sha) = head_commit {
                ev = ev.with_candidate_sha(sha);
            }
            if let Some(ref br) = branch {
                ev = ev.with_workspace_branch(br);
            }
            events.push(ev);
        }
    }

    // 4. Preserve epistemic unknowns honestly without fabricating causal links.
    if let Some(unknowns) = res
        .pointer("/epistemic_summary/unknowns")
        .and_then(Value::as_array)
    {
        for unk in unknowns {
            let code = unk.get("code").and_then(Value::as_str).unwrap_or("unknown");
            let summary = unk
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("epistemic unknown recorded");
            diagnostics.push(format!(
                "observe.supervisory unknown [{code}]: {}",
                redact_secrets(summary)
            ));
        }
    }

    (events, diagnostics)
}

fn json_string_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(strip_private_prompt_and_reasoning)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Explicit scope of a read-only observation inquiry (#37).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope_kind", rename_all = "snake_case")]
pub enum InquiryScope {
    SelectedObject {
        repo_id: String,
        entity_kind: SelectionEntityKind,
        entity_id: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
        #[serde(default)]
        stale: bool,
    },
    Repository {
        repo_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
    },
    Estate {
        #[serde(default)]
        repo_ids: Vec<String>,
        #[serde(default)]
        unselected: bool,
    },
    NoAuthorizedRepository {
        reason: String,
    },
}

/// Read-only inquiry input evaluated strictly against revision-qualified observations (#37).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationInquiryRequest {
    pub question: String,
    pub scope: InquiryScope,
    #[serde(default)]
    pub authorized_repos: BTreeSet<String>,
}

/// Revision-qualified, non-authoritative answer consuming read-only observations rather
/// than parroting generic counter summaries or inventing facts (#37).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationInquiryAnswer {
    pub schema_version: String,
    pub scope_qualification: String,
    pub authorized: bool,
    pub abstained: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_anchor: Option<RevisionAnchor>,
    pub evidence_freshness: SourceFreshness,
    pub answer: String,
    #[serde(default)]
    pub evidence_qualifications: Vec<String>,
    #[serde(default)]
    pub cited_evidence_refs: Vec<String>,
    #[serde(default)]
    pub unavailable_capabilities: Vec<String>,
    /// Read-only inquiry answers NEVER grant validation or publication readiness.
    pub grants_current_readiness: bool,
    /// Read-only inquiry answers NEVER require modal or manual approval ceremony.
    pub requires_modal_ceremony: bool,
}

/// Consumes read-only, revision-qualified observation results (`InquisitionProjection` and
/// `IntentProjection`s) to answer the specific asked question within its authorized scope (#37).
///
/// Hard invariants:
/// - Explicitly qualifies selected object, explicit estate scope, missing/stale evidence,
///   and no authorized repository.
/// - Answers the actual asked question facet instead of repeating identical counter summaries
///   for unrelated questions; abstains explicitly when observations do not cover the question.
/// - Never invents facts, never leaks raw prompts or hidden reasoning, never requires modal
///   ceremony, and always keeps `grants_current_readiness = false`.
pub fn answer_observation_inquiry(
    request: &ObservationInquiryRequest,
    inquisition: Option<&InquisitionProjection>,
    projections: &[IntentProjection],
) -> ObservationInquiryAnswer {
    let clean_question = strip_private_prompt_and_reasoning(&request.question);
    let q_lower = clean_question.to_ascii_lowercase();
    let mut qualifications = Vec::new();
    let mut cited_refs = Vec::new();
    let mut unavailable_caps = Vec::new();

    // 1. Fail-closed repository authorization check & explicit scope qualification.
    let (authorized, scope_qualification, scoped_repo_filter): (bool, String, Option<String>) =
        match &request.scope {
            InquiryScope::NoAuthorizedRepository { reason } => {
                let clean_reason = strip_private_prompt_and_reasoning(reason);
                qualifications.push(format!("no_authorized_repository: {clean_reason}"));
                (
                    false,
                    format!("No authorized repository ({clean_reason})"),
                    None,
                )
            }
            InquiryScope::SelectedObject {
                repo_id,
                entity_kind,
                entity_id,
                label,
                revision,
                stale,
            } => {
                let rev_str = revision.as_deref().unwrap_or("unpinned");
                let qual = format!(
                    "Selected {} '{}' ({}) in repo {} @{}",
                    entity_kind.label(),
                    strip_private_prompt_and_reasoning(label),
                    strip_private_prompt_and_reasoning(entity_id),
                    strip_private_prompt_and_reasoning(repo_id),
                    strip_private_prompt_and_reasoning(rev_str),
                );
                if *stale {
                    qualifications.push(format!(
                        "selected_object_stale: selection '{}' is stale relative to current state",
                        strip_private_prompt_and_reasoning(entity_id)
                    ));
                }
                let ok = !request.authorized_repos.is_empty()
                    && request.authorized_repos.contains(repo_id);
                if !ok {
                    qualifications.push(format!(
                        "no_authorized_repository: repository '{repo_id}' is not authorized"
                    ));
                }
                (ok, qual, Some(repo_id.clone()))
            }
            InquiryScope::Repository { repo_id, revision } => {
                let rev_str = revision.as_deref().unwrap_or("unpinned");
                let qual = format!(
                    "Repository {} @{}",
                    strip_private_prompt_and_reasoning(repo_id),
                    strip_private_prompt_and_reasoning(rev_str)
                );
                let ok = !request.authorized_repos.is_empty()
                    && request.authorized_repos.contains(repo_id);
                if !ok {
                    qualifications.push(format!(
                        "no_authorized_repository: repository '{repo_id}' is not authorized"
                    ));
                }
                (ok, qual, Some(repo_id.clone()))
            }
            InquiryScope::Estate {
                repo_ids,
                unselected,
            } => {
                if request.authorized_repos.is_empty() {
                    qualifications.push(
                        "no_authorized_repository: no repositories are authorized in this estate scope"
                            .to_string(),
                    );
                    (
                        false,
                        "Estate scope (All Workspaces — no authorized repositories)".to_string(),
                        None,
                    )
                } else {
                    let visible: Vec<String> = if repo_ids.is_empty() {
                        request.authorized_repos.iter().cloned().collect()
                    } else {
                        repo_ids
                            .iter()
                            .filter(|r| request.authorized_repos.contains(*r))
                            .cloned()
                            .collect()
                    };
                    if visible.is_empty() {
                        qualifications.push(
                            "no_authorized_repository: requested estate repos are not authorized"
                                .to_string(),
                        );
                        (
                            false,
                            "Estate scope (requested repositories unauthorized)".to_string(),
                            None,
                        )
                    } else {
                        let mode_lbl = if *unselected {
                            "All Workspaces (unselected estate focus)"
                        } else {
                            "Explicit multi-repo estate scope"
                        };
                        qualifications.push(
                            "estate_scope: independent per-repository watermarks (non-atomic)"
                                .to_string(),
                        );
                        (true, format!("{mode_lbl}: {}", visible.join(", ")), None)
                    }
                }
            }
        };

    if !authorized {
        return ObservationInquiryAnswer {
            schema_version: INQUIRY_ANSWER_SCHEMA_V1.to_string(),
            scope_qualification,
            authorized: false,
            abstained: true,
            revision_anchor: None,
            evidence_freshness: SourceFreshness::Unavailable {
                reason: "no authorized repository".to_string(),
            },
            answer: "Cannot answer: no authorized repository is available for the requested scope; read-only observations are withheld rather than invented."
                .to_string(),
            evidence_qualifications: qualifications,
            cited_evidence_refs: Vec::new(),
            unavailable_capabilities: Vec::new(),
            grants_current_readiness: false,
            requires_modal_ceremony: false,
        };
    }

    // Filter projections strictly to authorized repositories & scope.
    let visible_projections: Vec<&IntentProjection> = projections
        .iter()
        .filter(|p| {
            let Some(ref rid) = p.repo_id else {
                return false;
            };
            if !request.authorized_repos.contains(rid) {
                return false;
            }
            scoped_repo_filter
                .as_deref()
                .is_none_or(|wanted| wanted == rid.as_str())
        })
        .collect();

    // Collect revision anchor, freshness, and explicit unavailable capabilities.
    let revision_anchor = inquisition.and_then(|i| i.commit_anchor.clone());
    let evidence_freshness = match inquisition {
        Some(inq) => inq.overall_freshness.clone(),
        None => visible_projections
            .first()
            .map(|p| p.freshness.clone())
            .unwrap_or(SourceFreshness::Unavailable {
                reason: "no read-only observation snapshot loaded".to_string(),
            }),
    };

    if let InquiryScope::SelectedObject {
        revision: Some(sel_rev),
        ..
    }
    | InquiryScope::Repository {
        revision: Some(sel_rev),
        ..
    } = &request.scope
        && let Some(ref obs_anchor) = revision_anchor
        && obs_anchor.commit_sha != *sel_rev
    {
        qualifications.push(format!(
            "revision_mismatch: selected revision {} differs from observed snapshot {}",
            strip_private_prompt_and_reasoning(sel_rev),
            obs_anchor.commit_sha
        ));
    }

    match &evidence_freshness {
        SourceFreshness::Stale { age_seconds } => {
            qualifications.push(format!(
                "stale_evidence: observations are stale ({age_seconds}s)"
            ));
        }
        SourceFreshness::Unavailable { reason } => {
            qualifications.push(format!(
                "missing_evidence: {}",
                strip_private_prompt_and_reasoning(reason)
            ));
        }
        SourceFreshness::Unknown => {
            qualifications.push("unknown_freshness: source freshness is unknown".to_string());
        }
        SourceFreshness::Fresh => {}
    }

    if let Some(inq) = inquisition {
        for (name, st) in [
            ("inquisition.impact", &inq.impact.status),
            ("inquisition.coverage", &inq.coverage.status),
            ("inquisition.root_cause", &inq.root_cause.status),
            ("inquisition.delivery_chain", &inq.delivery_chain.status),
            ("inquisition.handoff", &inq.handoff.status),
            ("sdlc", &inq.sdlc.sdlc_status),
            ("observe.supply_chain", &inq.sdlc.supply_chain_status),
            (
                "observe.verification_envelopes",
                &inq.sdlc.verification_envelopes_status,
            ),
            (
                "observe.resource_accounting",
                &inq.sdlc.resource_accounting_status,
            ),
            ("observe.compliance", &inq.sdlc.compliance_status),
        ] {
            if st.is_unavailable() || st.is_not_advertised() {
                unavailable_caps.push(format!("{name}: {}", st.label()));
            }
        }
    } else {
        qualifications
            .push("missing_evidence: no inquisition observation snapshot present".to_string());
    }

    let anchor_tag = revision_anchor
        .as_ref()
        .map(|a| a.compact_label())
        .unwrap_or_else(|| "(revision unpinned)".to_string());

    // 2. Dispatch answer synthesis to the concrete observation facet(s) asked by the question.
    let asks_delivery = q_lower.contains("delivery")
        || q_lower.contains("chain")
        || q_lower.contains("broken link")
        || q_lower.contains("ready")
        || q_lower.contains("readiness")
        || q_lower.contains("validation");
    let asks_impact = q_lower.contains("impact")
        || q_lower.contains("blast")
        || q_lower.contains("ring")
        || q_lower.contains("unmapped")
        || q_lower.contains("affected");
    let asks_root_cause = q_lower.contains("root cause")
        || q_lower.contains("why")
        || q_lower.contains("fail")
        || q_lower.contains("hypothes")
        || q_lower.contains("cause");
    let asks_coverage = q_lower.contains("coverage")
        || q_lower.contains("blind spot")
        || q_lower.contains("epistemic")
        || q_lower.contains("unproven");
    let asks_resources = q_lower.contains("token")
        || q_lower.contains("resource")
        || q_lower.contains("burn")
        || q_lower.contains("meter")
        || q_lower.contains("retry")
        || q_lower.contains("flake waste");
    let asks_lineage = q_lower.contains("session")
        || q_lower.contains("child")
        || q_lower.contains("parent")
        || q_lower.contains("subagent")
        || q_lower.contains("lineage")
        || q_lower.contains("causal");
    let asks_capabilities = q_lower.contains("capabilit")
        || q_lower.contains("compliance")
        || q_lower.contains("supply chain")
        || q_lower.contains("sbom")
        || q_lower.contains("cbom")
        || q_lower.contains("verification");
    let asks_estate_status = q_lower.contains("estate")
        || q_lower.contains("workspace")
        || q_lower.contains("intent")
        || q_lower.contains("blocker")
        || q_lower.contains("status");

    let mut answer_segments: Vec<String> = Vec::new();
    let mut abstained = false;

    if asks_delivery {
        if let Some(inq) = inquisition {
            if inq.delivery_chain.status.is_unavailable() {
                abstained = true;
                answer_segments.push(format!(
                    "Delivery chain at {anchor_tag} is unavailable ({}).",
                    inq.delivery_chain.status.label()
                ));
            } else {
                let verified = inq
                    .delivery_chain
                    .links
                    .iter()
                    .filter(|l| l.state == DeliveryLinkState::Verified)
                    .count();
                let total = inq.delivery_chain.links.len();
                let broken = inq
                    .delivery_chain
                    .first_broken_link
                    .as_deref()
                    .unwrap_or("none");
                if let Some(ref rcpt) = inq.delivery_chain.receipt
                    && let Some(ref digest) = rcpt.result_digest
                {
                    cited_refs.push(format!("delivery_chain:{digest}"));
                }
                for link in &inq.delivery_chain.links {
                    if let Some(ref er) = link.evidence_ref {
                        cited_refs.push(er.clone());
                    }
                }
                answer_segments.push(format!(
                    "Delivery chain at {anchor_tag}: {verified}/{total} links verified; first_broken_link={broken}; read-only observation grants_current_readiness=false."
                ));
            }
        } else {
            abstained = true;
            answer_segments.push(
                "Delivery chain evidence is missing for this scope; cannot report link status."
                    .to_string(),
            );
        }
    }

    if asks_impact {
        if let Some(inq) = inquisition {
            if inq.impact.status.is_unavailable() {
                abstained = true;
                answer_segments.push(format!(
                    "Impact observation at {anchor_tag} is unavailable ({}).",
                    inq.impact.status.label()
                ));
            } else {
                let ring_summary = if inq.impact.blast_radius_rings.is_empty() {
                    "0 blast-radius rings observed".to_string()
                } else {
                    inq.impact
                        .blast_radius_rings
                        .iter()
                        .map(|r| {
                            format!("hop {} ({}: {})", r.hop, r.category, r.targets.join(", "))
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                let struct_note = if inq.impact.structural_observation_absent {
                    " STRUCTURAL_OBSERVATION_ABSENT (cross-service/runtime blast radius unobserved)."
                } else {
                    ""
                };
                if let Some(ref rcpt) = inq.impact.receipt
                    && let Some(ref digest) = rcpt.result_digest
                {
                    cited_refs.push(format!("impact:{digest}"));
                }
                answer_segments.push(format!(
                    "Blast-radius impact at {anchor_tag}: {ring_summary}; unmapped_changed_paths={}.{struct_note}",
                    inq.impact.unmapped_changed_paths.len()
                ));
            }
        } else {
            abstained = true;
            answer_segments.push("Blast-radius impact evidence is missing.".to_string());
        }
    }

    if asks_root_cause {
        if let Some(inq) = inquisition {
            if inq.root_cause.status.is_unavailable() {
                abstained = true;
                answer_segments.push(format!(
                    "Root-cause analysis at {anchor_tag} is unavailable ({}).",
                    inq.root_cause.status.label()
                ));
            } else if inq.root_cause.cause_unknown || inq.root_cause.hypotheses.is_empty() {
                abstained = true;
                answer_segments.push(format!(
                    "Root cause at {anchor_tag}: CAUSE_UNKNOWN (no warranted causal hypothesis observed; abstaining rather than guessing)."
                ));
            } else {
                let active: Vec<String> = inq
                    .root_cause
                    .hypotheses
                    .iter()
                    .filter(|h| !h.retracted)
                    .map(|h| format!("#{} [{}] {}", h.rank, h.domain, h.summary))
                    .collect();
                let retracted_count = inq
                    .root_cause
                    .hypotheses
                    .iter()
                    .filter(|h| h.retracted)
                    .count();
                for h in &inq.root_cause.hypotheses {
                    cited_refs.extend(h.warrant_refs.iter().cloned());
                }
                answer_segments.push(format!(
                    "Root-cause hypotheses at {anchor_tag}: {} (retracted={retracted_count}).",
                    if active.is_empty() {
                        "none active".to_string()
                    } else {
                        active.join("; ")
                    }
                ));
            }
        } else {
            abstained = true;
            answer_segments.push("Root-cause evidence is missing.".to_string());
        }
    }

    if asks_coverage {
        if let Some(inq) = inquisition {
            if inq.coverage.status.is_unavailable() {
                abstained = true;
                answer_segments.push(format!(
                    "Epistemic coverage at {anchor_tag} is unavailable ({}).",
                    inq.coverage.status.label()
                ));
            } else {
                answer_segments.push(format!(
                    "Epistemic coverage at {anchor_tag} (no synthetic %): verified_current={}, asserted_unproven={}, stale_or_drifted={}, contradicted={}, abstained={}, zero_evidence_blind_spots={}.",
                    inq.coverage.verified_current.len(),
                    inq.coverage.asserted_unproven.len(),
                    inq.coverage.stale_or_drifted.len(),
                    inq.coverage.contradicted_or_counterexampled.len(),
                    inq.coverage.abstained_or_inaccessible.len(),
                    inq.coverage.zero_evidence_blind_spots.len(),
                ));
            }
        } else {
            abstained = true;
            answer_segments.push("Epistemic coverage evidence is missing.".to_string());
        }
    }

    if asks_resources {
        let burn = visible_projections
            .iter()
            .find_map(|p| p.effective_resource_burn())
            .or_else(|| inquisition.map(|i| &i.sdlc.resource_burn));
        if let Some(burn) = burn {
            let tok_str = match burn.total_tokens {
                Some(t) => format!("{t}"),
                None => "unknown/unobserved".to_string(),
            };
            if burn.accounting_basis == ResourceAccountingBasis::Unknown {
                qualifications
                    .push("resource_accounting_unknown: token counts unobserved".to_string());
            } else if burn.accounting_basis == ResourceAccountingBasis::Estimated {
                qualifications
                    .push("resource_accounting_estimated: figures are estimates".to_string());
            }
            if burn.partial {
                qualifications
                    .push("resource_accounting_partial: subset of counters observed".to_string());
            }
            if burn.corrected {
                qualifications
                    .push("resource_accounting_corrected: superseded prior reading".to_string());
            }
            answer_segments.push(format!(
                "Resource accounting at {anchor_tag}: basis={}, total_tokens={tok_str}, retries={}, freshness={}, source={}.",
                burn.accounting_basis.as_str(),
                burn.retry_count
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                burn.source_freshness.label(),
                if burn.telemetry_source.is_empty() {
                    "unavailable"
                } else {
                    burn.telemetry_source.as_str()
                }
            ));
        } else {
            abstained = true;
            answer_segments.push("Resource accounting observations are missing.".to_string());
        }
    }

    if asks_lineage {
        let mut refs: Vec<String> = Vec::new();
        for p in &visible_projections {
            for r in &p.custody.causal_session_refs {
                if r.status == CausalLinkStatus::Established {
                    refs.push(format!("{}:{}", r.relation, r.session_id));
                    if let Some(ref er) = r.evidence_ref {
                        cited_refs.push(er.clone());
                    }
                }
            }
        }
        if let Some(inq) = inquisition {
            for r in &inq.causal_session_refs {
                if r.status == CausalLinkStatus::Established {
                    let entry = format!("{}:{}", r.relation, r.session_id);
                    if !refs.contains(&entry) {
                        refs.push(entry);
                    }
                }
            }
        }
        if refs.is_empty() {
            answer_segments.push(format!(
                "Session/child lineage at {anchor_tag}: no established parent/child session causal references observed (unestablished/speculative links are excluded)."
            ));
        } else {
            answer_segments.push(format!(
                "Established session/child causal references at {anchor_tag}: {}.",
                refs.join(", ")
            ));
        }
    }

    if asks_capabilities {
        if let Some(inq) = inquisition {
            let sc_tier = inq
                .sdlc
                .supply_chain_provenance_tier
                .as_deref()
                .unwrap_or("unobserved");
            answer_segments.push(format!(
                "Capabilities at {anchor_tag}: supply_chain={} (tier={sc_tier}), sdlc={}, resource_accounting={}, verification_envelopes={}, compliance={}.",
                inq.sdlc.supply_chain_status.text_badge(),
                inq.sdlc.sdlc_status.text_badge(),
                inq.sdlc.resource_accounting_status.text_badge(),
                inq.sdlc.verification_envelopes_status.text_badge(),
                inq.sdlc.compliance_status.text_badge(),
            ));
        } else {
            abstained = true;
            answer_segments.push("Capability observation snapshot is missing.".to_string());
        }
    }

    if asks_estate_status && answer_segments.is_empty() {
        if visible_projections.is_empty() {
            abstained = true;
            answer_segments.push(format!(
                "No observed intent projections are loaded for {scope_qualification}."
            ));
        } else {
            let summary: Vec<String> = visible_projections
                .iter()
                .map(|p| {
                    let repo = p.repo_id.as_deref().unwrap_or("unknown");
                    let rev = p.commit_sha.as_deref().unwrap_or("unpinned");
                    format!(
                        "{} ({} @{}): state={}, proof={}",
                        p.intent_id,
                        repo,
                        rev,
                        p.operational_state.as_str(),
                        p.proof_state.as_str()
                    )
                })
                .collect();
            answer_segments.push(format!(
                "Observed status across {scope_qualification}: {}.",
                summary.join("; ")
            ));
        }
    }

    // Unrelated / out-of-evidence question: abstain explicitly rather than parroting generic counts.
    if answer_segments.is_empty() {
        abstained = true;
        qualifications.push(
            "question_outside_observed_evidence: read-only observations do not contain facts answering this question"
                .to_string(),
        );
        answer_segments.push(format!(
            "Abstaining for '{scope_qualification}' at {anchor_tag}: current read-only observations do not contain evidence answering \"{}\" (facts are not invented and unrelated counter summaries are withheld).",
            clean_question
        ));
    }

    cited_refs.sort();
    cited_refs.dedup();
    qualifications.sort();
    qualifications.dedup();

    ObservationInquiryAnswer {
        schema_version: INQUIRY_ANSWER_SCHEMA_V1.to_string(),
        scope_qualification,
        authorized: true,
        abstained,
        revision_anchor,
        evidence_freshness,
        answer: strip_private_prompt_and_reasoning(&answer_segments.join(" ")),
        evidence_qualifications: qualifications,
        cited_evidence_refs: cited_refs,
        unavailable_capabilities: unavailable_caps,
        grants_current_readiness: false,
        requires_modal_ceremony: false,
    }
}

/// Strictly read-only verification of separately authorized Memoria context
/// references against a repository's `.decapod/memoria/` artifacts and caller
/// authorization policy (#83).
///
/// Never mutates `.decapod/memoria/`, refuses path traversal outside
/// `.decapod/memoria/`, and enforces fail-closed repo/scope, authorization
/// receipt, SHA-256 digest, secret, and cross-tenant guards.
pub fn verify_authorized_memoria_context_for_repo(
    repo_root: &Path,
    refs: &[AuthorizedMemoriaContextRef],
    base_policy: &MemoriaContextVerificationPolicy,
) -> Result<Vec<AuthorizedMemoriaContextRef>, MemoriaContextRejection> {
    let mut effective_policy = base_policy.clone();
    if effective_policy.expected_repo_id.trim().is_empty() {
        effective_policy.expected_repo_id = canonical_repo_id(repo_root);
    }

    let memoria_dir = repo_root.join(".decapod").join("memoria");
    let canonical_memoria_dir = fs::canonicalize(&memoria_dir).ok();

    for ctx_ref in refs {
        if effective_policy
            .observed_artifacts
            .contains_key(&ctx_ref.artifact_id)
        {
            continue;
        }
        // Only resolve safe relative artifact paths contained strictly inside `.decapod/memoria/`.
        let trimmed = ctx_ref.artifact_id.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('/')
            || trimmed.contains("..")
            || trimmed.contains('\\')
            || trimmed.contains('\0')
        {
            return Err(MemoriaContextRejection::InvalidMetadata {
                reason: format!("unsafe Memoria artifact_id '{}'", ctx_ref.artifact_id),
            });
        }
        if let Some(ref base_dir) = canonical_memoria_dir {
            let candidate = memoria_dir.join(trimmed);
            if let Ok(resolved) = fs::canonicalize(&candidate)
                && resolved.starts_with(base_dir)
                && resolved.is_file()
                && let Ok(content) = fs::read_to_string(&resolved)
            {
                effective_policy
                    .observed_artifacts
                    .insert(ctx_ref.artifact_id.clone(), content);
            }
        }
    }

    verify_handoff_memoria_refs(refs, &effective_policy)?;
    Ok(refs.to_vec())
}

fn resolve_target_intent_id(
    decapod_intent_id: Option<&str>,
    todo_id: Option<&str>,
    run_id: Option<&str>,
    existing: &[IntentProjection],
) -> Option<String> {
    if let Some(id) = decapod_intent_id
        && existing.iter().any(|p| p.intent_id == id)
    {
        return Some(id.to_string());
    }
    if let Some(tid) = todo_id
        && let Some(found) = existing
            .iter()
            .find(|p| p.custody.todo.as_ref().map(|t| t.id.as_str()) == Some(tid))
    {
        return Some(found.intent_id.clone());
    }
    if let Some(rid) = run_id
        && let Some(found) = existing
            .iter()
            .find(|p| p.custody.run_id.as_deref() == Some(rid))
    {
        return Some(found.intent_id.clone());
    }
    if existing.len() == 1 {
        return Some(existing[0].intent_id.clone());
    }
    decapod_intent_id.map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projection::{AuthorityState, EvidenceState, IntentStatus, Reducer};
    use tempfile::tempdir;

    #[test]
    fn rpc_enrichment_reconciles_decapod_validation_and_proof_onto_pincher_intent() {
        let pincher_events = vec![
            SourceEvent::new(
                "p1",
                "intent.created",
                "2026-12-05T10:00:00Z",
                SourceType::Pincher,
                "pincher-intent-1",
            )
            .with_todo("todo-abc")
            .with_payload(json!({"title": "Ship feature"})),
            SourceEvent::new(
                "p2",
                "run.ready",
                "2026-12-05T10:00:05Z",
                SourceType::Pincher,
                "pincher-intent-1",
            )
            .with_todo("todo-abc"),
        ];

        let mut reducer = Reducer::new();
        reducer.apply_batch(pincher_events);
        let before = reducer.state().projections();
        assert_eq!(before[0].status, IntentStatus::WaitingForEvidence);

        let observe_ws = json!({
            "success": true,
            "receipt": { "timestamp": "2026-12-05T10:01:00Z" },
            "result": {
                "evolution": {
                    "intent_lineage": {
                        "intent_id": "intent:change_xyz",
                        "refined_intent": "Ship feature"
                    },
                    "validation_receipt": {
                        "present": true,
                        "integrity_valid": true,
                        "forged_or_tampered": false,
                        "stale_vs_head": false,
                        "pass_count": 4,
                        "fail_count": 0,
                        "receipt_id": "val-receipt-1"
                    }
                },
                "snapshot": {
                    "worktree": {
                        "branch": "agent/ship",
                        "head_commit": "abc1234",
                        "path": ".decapod/workspaces/ship"
                    }
                }
            }
        });
        let observe_tl = json!({
            "success": true,
            "result": {
                "entries": [{ "task_id": "todo-abc", "intent_id": "intent:change_xyz" }]
            }
        });
        let state_resolve = json!({
            "success": true,
            "result": {
                "resolution": {
                    "proof": {
                        "proof_states": [{ "name": "cargo test", "status": "verified" }]
                    },
                    "blockers": []
                }
            }
        });

        let report = synthesize_from_rpc_outputs(
            Some(&observe_ws),
            Some(&observe_tl),
            Some(&state_resolve),
            &before,
            "2026-12-05T10:01:00Z",
        );
        assert_eq!(report.source_mode, DecapodSourceMode::CliRpc);
        assert_eq!(report.freshness, SourceFreshness::Fresh);

        reducer.apply_batch(report.events);
        let after = reducer
            .state()
            .projection("pincher-intent-1")
            .expect("reconciled projection");
        assert_eq!(after.custody.validation.state, EvidenceState::Passed);
        assert_eq!(after.custody.validation.source, Some(SourceType::Decapod));
        assert_eq!(after.custody.proof.state, EvidenceState::Passed);
        assert_eq!(after.custody.proof.source, Some(SourceType::Decapod));
        assert_eq!(after.authority, AuthorityState::Confirmed);
        assert_eq!(after.status, IntentStatus::ReadyForReview);
        assert!(after.has_authoritative_ready_evidence());
    }

    #[test]
    fn tampered_or_stale_decapod_receipt_never_claims_ready() {
        let observe_ws = json!({
            "success": true,
            "receipt": { "timestamp": "2026-12-05T10:01:00Z" },
            "result": {
                "evolution": {
                    "intent_lineage": { "intent_id": "intent:1", "refined_intent": "Test" },
                    "validation_receipt": {
                        "present": true,
                        "integrity_valid": false,
                        "forged_or_tampered": true,
                        "stale_vs_head": false,
                        "pass_count": 3,
                        "fail_count": 0
                    }
                }
            }
        });
        let report =
            synthesize_from_rpc_outputs(Some(&observe_ws), None, None, &[], "2026-12-05T10:01:00Z");
        let state = Reducer::new().reduce(report.events);
        let intent = state.projection("intent:1").expect("intent");
        assert_eq!(intent.custody.validation.state, EvidenceState::Failed);
        assert_eq!(intent.status, IntentStatus::Failed);
        assert!(!intent.has_authoritative_ready_evidence());
    }

    #[test]
    fn unavailable_cli_and_missing_decapod_dir_reports_unavailable() {
        let dir = tempdir().expect("tempdir");
        let adapter = DecapodEnrichmentAdapter::new(
            DecapodEnrichmentConfig::for_repo(dir.path())
                .with_decapod_bin(dir.path().join("nonexistent-decapod")),
        );
        let report = adapter.enrich(&[]);
        assert_eq!(report.source_mode, DecapodSourceMode::Unavailable);
        assert!(matches!(
            report.freshness,
            SourceFreshness::Unavailable { .. }
        ));
    }
}
