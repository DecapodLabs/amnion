use crate::events::{
    RevisionAnchor, SelectionEntityKind, SourceEvent, SourceFreshness, SourceType,
    is_canonical_sdlc_ref, normalize_timestamp, now_iso8601, redact_secrets,
};
use crate::pincher_adapter::canonical_repo_id;
use crate::projection::{
    BlastRadiusRing, CbomBlocker, ComplianceControlFinding, CoverageProjection, DeliveryChainLink,
    DeliveryChainProjection, DeliveryLinkState, FlakyCheckBlocker, HandoffInquisitionProjection,
    INQUISITION_PROJECTION_SCHEMA_V1, ImpactProjection, InquisitionCapabilityState,
    InquisitionProjection, InquisitionReceiptMeta, IntentProjection, MigrationBlocker,
    ResourceBurnSummary, RootCauseHypothesis, RootCauseProjection, SdlcEnrichmentProjection,
    SdlcSignalItem, StaleAssumptionRecord, StaleDrBlocker,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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
    /// surfaces with graceful degradation on older Decapod binaries (#26).
    ///
    /// Strictly zero-write: never mutates `.decapod/` state and never fabricates verdicts
    /// when a capability is absent in the installed binary.
    pub fn enrich_inquisition(
        &self,
        commit_anchor: Option<RevisionAnchor>,
    ) -> InquisitionProjection {
        let bin = self.config.effective_bin();
        let inputs = InquisitionRpcInputs {
            impact: run_decapod_rpc_typed(&bin, &self.config.repo, "inquisition.impact"),
            coverage: run_decapod_rpc_typed(&bin, &self.config.repo, "inquisition.coverage"),
            root_cause: run_decapod_rpc_typed(&bin, &self.config.repo, "inquisition.root_cause"),
            delivery_chain: run_decapod_rpc_typed(
                &bin,
                &self.config.repo,
                "inquisition.delivery_chain",
            ),
            handoff: run_decapod_rpc_typed(&bin, &self.config.repo, "inquisition.handoff"),
            sdlc: run_decapod_rpc_typed(&bin, &self.config.repo, "observe.sdlc"),
            supply_chain: run_decapod_rpc_typed(&bin, &self.config.repo, "observe.supply_chain"),
            verification_envelopes: run_decapod_rpc_typed(
                &bin,
                &self.config.repo,
                "observe.verification_envelopes",
            ),
            resource_accounting: run_decapod_rpc_typed(
                &bin,
                &self.config.repo,
                "observe.resource_accounting",
            ),
            compliance: run_decapod_rpc_typed(&bin, &self.config.repo, "observe.compliance"),
            supervisory: run_decapod_rpc_typed(&bin, &self.config.repo, "observe.supervisory"),
            telemetry: run_decapod_rpc_typed(&bin, &self.config.repo, "observe.telemetry"),
            validation_plan: run_decapod_rpc_typed(
                &bin,
                &self.config.repo,
                "observe.validation_plan",
            ),
            specs: run_decapod_rpc_typed(&bin, &self.config.repo, "observe.specs"),
            commit_anchor,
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
    CapabilityUnavailable { operation: String, reason: String },
    TransportUnavailable { operation: String, reason: String },
    Failed { operation: String, reason: String },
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
    pub supply_chain: RpcOpOutcome,
    pub verification_envelopes: RpcOpOutcome,
    pub resource_accounting: RpcOpOutcome,
    pub compliance: RpcOpOutcome,
    pub supervisory: RpcOpOutcome,
    pub telemetry: RpcOpOutcome,
    pub validation_plan: RpcOpOutcome,
    pub specs: RpcOpOutcome,
    pub commit_anchor: Option<RevisionAnchor>,
}

pub(crate) fn run_decapod_rpc_typed(bin: &Path, repo: &Path, op: &str) -> RpcOpOutcome {
    let output = match Command::new(bin)
        .current_dir(repo)
        .arg("rpc")
        .arg("--op")
        .arg(op)
        .output()
    {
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
    let output = Command::new(bin)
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
/// into a deterministic, non-authoritative `InquisitionProjection` (`amnion.inquisition.v1`, #26).
///
/// Gracefully degrades on older Decapod binaries (e.g. `0.192.0`) by emitting explicit
/// `InquisitionCapabilityState::CapabilityUnavailable` badges for missing surfaces while
/// harvesting supported read-only `observe.supervisory`, `observe.telemetry`,
/// `observe.validation_plan`, and `observe.specs` signals without fabricating verdicts.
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

    // Harvest 0.192.0 read-only fallback signals (observe.supervisory / observe.telemetry /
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
                    summary: v
                        .get("summary")
                        .and_then(Value::as_str)
                        .unwrap_or(k)
                        .to_string(),
                    stale_reason: v
                        .get("reason")
                        .or_else(|| v.get("status"))
                        .and_then(Value::as_str)
                        .unwrap_or("assumption proof delta observed via observe.supervisory")
                        .to_string(),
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
        && sdlc.resource_burn.telemetry_source.is_empty()
    {
        let tel_res = tel.get("result").unwrap_or(tel);
        sdlc.resource_burn.telemetry_source = "observe.telemetry (fallback)".to_string();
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
        || inputs.specs.ok_value().is_some();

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
        commit_anchor,
        overall_freshness,
        impact,
        coverage,
        root_cause,
        delivery_chain,
        handoff,
        sdlc,
        diagnostics,
        grants_current_readiness: false,
    };
    projection.clamp_non_authoritative();
    projection
}

fn infer_commit_anchor_from_inputs(inputs: &InquisitionRpcInputs) -> Option<RevisionAnchor> {
    for candidate in [
        inputs.delivery_chain.ok_value(),
        inputs.impact.ok_value(),
        inputs.sdlc.ok_value(),
        inputs.specs.ok_value(),
        inputs.validation_plan.ok_value(),
    ]
    .into_iter()
    .flatten()
    {
        let res = candidate.get("result").unwrap_or(candidate);
        let sha = res
            .get("commit_sha")
            .or_else(|| res.pointer("/anchor/commit_sha"))
            .or_else(|| res.pointer("/endpoint_semantics/source_revision"))
            .or_else(|| res.pointer("/applicable_receipt/base_commit_sha"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(sha) = sha {
            let mut anchor = RevisionAnchor::new(sha);
            if let Some(br) = res
                .get("branch")
                .or_else(|| res.pointer("/anchor/branch"))
                .and_then(Value::as_str)
            {
                anchor = anchor.with_branch(br);
            }
            if let Some(tag) = res
                .get("tag")
                .or_else(|| res.pointer("/anchor/tag"))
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
            let res = val.get("result").unwrap_or(val);
            let stale = res
                .get("stale")
                .or_else(|| res.get("stale_vs_head"))
                .and_then(Value::as_bool)
                == Some(true)
                || res
                    .get("freshness")
                    .and_then(Value::as_str)
                    .is_some_and(|f| f.eq_ignore_ascii_case("stale"));
            if stale {
                let reason = res
                    .get("stale_reason")
                    .and_then(Value::as_str)
                    .unwrap_or("snapshot behind current HEAD")
                    .to_string();
                diagnostics.push(format!("{op_name} is stale: {reason}"));
                Some(InquisitionCapabilityState::Stale { reason })
            } else {
                None
            }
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
    let res = val.get("result").unwrap_or(val);
    let rcpt = res.get("receipt").or_else(|| val.get("receipt"));
    let ts = rcpt
        .and_then(|r| r.get("timestamp"))
        .and_then(Value::as_str)
        .and_then(normalize_timestamp)
        .unwrap_or_else(|| observed_at_iso.to_string());
    InquisitionReceiptMeta {
        operation: op_name.to_string(),
        query_digest: res
            .get("query_digest")
            .or_else(|| rcpt.and_then(|r| r.get("inputs_hash")))
            .and_then(Value::as_str)
            .map(str::to_owned),
        snapshot_revision: res
            .get("snapshot_revision")
            .or_else(|| res.pointer("/coverage/cursor_or_snapshot_id"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        result_digest: res
            .get("result_digest")
            .or_else(|| rcpt.and_then(|r| r.get("outputs_hash")))
            .and_then(Value::as_str)
            .map(str::to_owned),
        bounded_coverage: res
            .get("bounded_coverage")
            .or_else(|| res.pointer("/coverage/totals_semantics"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        commit_sha: res
            .get("commit_sha")
            .or_else(|| res.pointer("/anchor/commit_sha"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        branch: res
            .get("branch")
            .or_else(|| res.pointer("/anchor/branch"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        tag: res
            .get("tag")
            .or_else(|| res.pointer("/anchor/tag"))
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
    let res = val.get("result").unwrap_or(val);
    let rings = res
        .get("blast_radius_rings")
        .or_else(|| res.get("rings"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(idx, r)| {
                    let hop = r
                        .get("hop")
                        .and_then(Value::as_u64)
                        .unwrap_or((idx + 1) as u64) as u32;
                    let category = r
                        .get("category")
                        .or_else(|| r.get("kind"))
                        .and_then(Value::as_str)
                        .unwrap_or("impact")
                        .to_string();
                    let targets = json_string_array(r.get("targets"));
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

    ImpactProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.impact",
            val,
            observed_at_iso,
        )),
        blast_radius_rings: rings,
        unmapped_changed_paths: json_string_array(res.get("unmapped_changed_paths")),
        structural_observation_absent: res
            .get("structural_observation_absent")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        blind_spots: json_string_array(res.get("blind_spots")),
    }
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
    let res = val.get("result").unwrap_or(val);
    CoverageProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.coverage",
            val,
            observed_at_iso,
        )),
        verified_current: json_string_array(res.get("verified_current")),
        asserted_unproven: json_string_array(res.get("asserted_unproven")),
        stale_or_drifted: json_string_array(res.get("stale_or_drifted")),
        contradicted_or_counterexampled: json_string_array(
            res.get("contradicted_or_counterexampled"),
        ),
        abstained_or_inaccessible: json_string_array(res.get("abstained_or_inaccessible")),
        zero_evidence_blind_spots: json_string_array(res.get("zero_evidence_blind_spots")),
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
    let res = val.get("result").unwrap_or(val);
    let hypotheses = res
        .get("hypotheses")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(idx, h)| RootCauseHypothesis {
                    hypothesis_id: h
                        .get("hypothesis_id")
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
                        .and_then(Value::as_str)
                        .unwrap_or("sdlc")
                        .to_string(),
                    summary: redact_secrets(
                        h.get("summary")
                            .and_then(Value::as_str)
                            .unwrap_or("unspecified hypothesis"),
                    ),
                    warrant_refs: json_string_array(h.get("warrant_refs")),
                    retracted: h.get("retracted").and_then(Value::as_bool).unwrap_or(false),
                    counterfactual_note: h
                        .get("counterfactual_note")
                        .and_then(Value::as_str)
                        .map(redact_secrets),
                    confidence_class: h
                        .get("confidence_class")
                        .and_then(Value::as_str)
                        .unwrap_or("inferred_hypothesized")
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    let broken_assumptions = parse_stale_assumptions(res.get("broken_assumptions"));

    RootCauseProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.root_cause",
            val,
            observed_at_iso,
        )),
        failure_signature: res
            .get("failure_signature")
            .and_then(Value::as_str)
            .map(redact_secrets),
        baseline_rev: res
            .get("baseline_rev")
            .and_then(Value::as_str)
            .map(str::to_owned),
        candidate_rev: res
            .get("candidate_rev")
            .and_then(Value::as_str)
            .map(str::to_owned),
        hypotheses,
        cause_unknown: res
            .get("cause_unknown")
            .and_then(Value::as_bool)
            .unwrap_or(false),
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
    let res = val.get("result").unwrap_or(val);
    let links: Vec<DeliveryChainLink> = res
        .get("links")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .enumerate()
                .map(|(idx, l)| {
                    let link_id = l
                        .get("link_id")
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
                    DeliveryChainLink {
                        index: l
                            .get("index")
                            .and_then(Value::as_u64)
                            .unwrap_or((idx + 1) as u64) as u8,
                        link_id,
                        label,
                        state: DeliveryLinkState::parse(state_str),
                        evidence_ref: l
                            .get("evidence_ref")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        commit_sha: l
                            .get("commit_sha")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        detail: l.get("detail").and_then(Value::as_str).map(redact_secrets),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let first_broken_link = res
        .get("first_broken_link")
        .and_then(Value::as_str)
        .map(str::to_owned)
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
    let res = val.get("result").unwrap_or(val);
    HandoffInquisitionProjection {
        status: status_override.unwrap_or(InquisitionCapabilityState::Available),
        receipt: Some(extract_inquisition_receipt(
            "inquisition.handoff",
            val,
            observed_at_iso,
        )),
        bundle_version: res
            .get("bundle_version")
            .or_else(|| res.get("schema_version"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        rejected_alternatives: json_string_array(res.get("rejected_alternatives")),
        open_epistemic_unknowns: json_string_array(res.get("open_epistemic_unknowns")),
        stale_assumptions: parse_stale_assumptions(res.get("stale_assumptions")),
        pending_lesson_tasks: json_string_array(res.get("pending_lesson_tasks")),
    }
}

fn parse_sdlc_enrichment(
    inputs: &InquisitionRpcInputs,
    default_anchor: Option<&RevisionAnchor>,
    diagnostics: &mut Vec<String>,
) -> SdlcEnrichmentProjection {
    let mut out = SdlcEnrichmentProjection {
        sdlc_status: capability_state_from_outcome("observe.sdlc", &inputs.sdlc, diagnostics)
            .unwrap_or(InquisitionCapabilityState::Available),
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
                    detail: redact_secrets(m.get("detail").and_then(Value::as_str).unwrap_or("")),
                });
            }
        }
        out.stale_assumptions
            .extend(parse_stale_assumptions(res.get("stale_assumptions")));
    }

    if let Some(val) = inputs.supply_chain.ok_value() {
        let res = val.get("result").unwrap_or(val);
        out.supply_chain_provenance_tier = res
            .get("provenance_tier")
            .or_else(|| res.get("provenance_state"))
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
                    detail: redact_secrets(c.get("detail").and_then(Value::as_str).unwrap_or("")),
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
                    detail: redact_secrets(f.get("detail").and_then(Value::as_str).unwrap_or("")),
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
        out.resource_burn = ResourceBurnSummary {
            input_tokens: res.get("input_tokens").and_then(Value::as_u64),
            output_tokens: res.get("output_tokens").and_then(Value::as_u64),
            total_tokens: res.get("total_tokens").and_then(Value::as_u64),
            retry_count: res.get("retry_count").and_then(Value::as_u64),
            ci_flake_waste_seconds: res.get("ci_flake_waste_seconds").and_then(Value::as_u64),
            regression_flags: json_string_array(res.get("regression_flags")),
            telemetry_source: "observe.resource_accounting".to_string(),
        };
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
                    summary: redact_secrets(c.get("summary").and_then(Value::as_str).unwrap_or("")),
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
                    detail: redact_secrets(c.get("detail").and_then(Value::as_str).unwrap_or("")),
                });
            }
        }
    }

    out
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
                .map(redact_secrets)
                .collect()
        })
        .unwrap_or_default()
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
