use crate::actions::{
    ActionCorrelation, ActionOperation, ActionReceipt, ActionRouter, ContextualRequest,
    DEFAULT_ACTION_TIMEOUT_MS, GuardedActionRouter, PendingAckLifecycle, PendingActionRequest,
    ReadOnlyActionRouter, ReceiptAckLedger, ReceiptState, enforce_request_mode, next_request_id,
};
use crate::decapod_todo::{
    ALLOWED_TODO_PRIORITIES, AuthoredDecapodTodo, DecapodBackendPosture, DecapodTodoDraft,
    DecapodTodoError, author_decapod_todo, detect_repo_backend,
};
use crate::events::{
    ComparisonCitation, ComparisonContext, ComparisonSubjectRef, ComparisonTurnRecord, RequestMode,
    SelectionContext, SelectionEntityKind, SelectionProvenance, SelectionRevalidation,
    SelectionScope, SourceFreshness, SourceType, now_iso8601,
};
use crate::fleet::{
    DeliveryApprovalDecision, FleetPortfolioProjection, RepoFanOutTarget, fan_out_governed_todos,
    route_scoped_delivery_approval,
};
use crate::pincher_adapter::ModelCatalogResponse;
use crate::projection::{
    Activity, Attention, AttentionInbox, AttentionItem, AttentionKind, InquisitionProjection,
    IntentProjection, Reducer, SdlcSignalItem,
};
use crate::unattended_intake::{
    DurableDecisionStore, DurableHumanDecision, HumanDecisionResponseKind,
    LiveDecisionActionReport, LiveDecisionRespondRequest, LiveDecisionResumeRequest,
    admit_durable_decision_resume_live, respond_to_durable_decision_live,
};
use crate::warroom::{
    GroupScorecardRollup, IncidentWarRoomState, RepoScorecardV1, confirm_rollback_admission,
};
use crate::workbench::{PrReviewWorkbench, ReviewDispositionKind};
use crossterm::event::{KeyCode, KeyEvent};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_ACTION_RECEIPTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Verbosity {
    #[default]
    Quiet,
    Summary,
    Detailed,
    Debug,
}

impl Verbosity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Quiet => "Quiet",
            Self::Summary => "Summary",
            Self::Detailed => "Detailed",
            Self::Debug => "Debug",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Quiet => Self::Summary,
            Self::Summary => Self::Detailed,
            Self::Detailed => Self::Debug,
            Self::Debug => Self::Quiet,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DetailTab {
    #[default]
    Summary,
    Conversation,
    Workspace,
    Validation,
    Events,
    Inbox,
    Inquisition,
    Review,
    WarRoom,
    Scorecard,
}

impl DetailTab {
    pub fn all() -> [Self; 10] {
        [
            Self::Summary,
            Self::Conversation,
            Self::Workspace,
            Self::Validation,
            Self::Events,
            Self::Inbox,
            Self::Inquisition,
            Self::Review,
            Self::WarRoom,
            Self::Scorecard,
        ]
    }

    pub fn number(self) -> u8 {
        match self {
            Self::Summary => 1,
            Self::Conversation => 2,
            Self::Workspace => 3,
            Self::Validation => 4,
            Self::Events => 5,
            Self::Inbox => 6,
            Self::Inquisition => 7,
            Self::Review => 8,
            Self::WarRoom => 9,
            Self::Scorecard => 0,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Summary => "Summary",
            Self::Conversation => "Conversation",
            Self::Workspace => "Workspace",
            Self::Validation => "Validation",
            Self::Events => "Events",
            Self::Inbox => "Inbox",
            Self::Inquisition => "Inquisition",
            Self::Review => "Review",
            Self::WarRoom => "WarRoom",
            Self::Scorecard => "Scorecard",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Summary => Self::Conversation,
            Self::Conversation => Self::Workspace,
            Self::Workspace => Self::Validation,
            Self::Validation => Self::Events,
            Self::Events => Self::Inbox,
            Self::Inbox => Self::Inquisition,
            Self::Inquisition => Self::Review,
            Self::Review => Self::WarRoom,
            Self::WarRoom => Self::Scorecard,
            Self::Scorecard => Self::Summary,
        }
    }

    pub fn previous(self) -> Self {
        match self {
            Self::Summary => Self::Scorecard,
            Self::Conversation => Self::Summary,
            Self::Workspace => Self::Conversation,
            Self::Validation => Self::Workspace,
            Self::Events => Self::Validation,
            Self::Inbox => Self::Events,
            Self::Inquisition => Self::Inbox,
            Self::Review => Self::Inquisition,
            Self::WarRoom => Self::Review,
            Self::Scorecard => Self::WarRoom,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum InputMode {
    #[default]
    Normal,
    ComposeIntent {
        buffer: String,
    },
    AuthorTodo {
        title: String,
        description: String,
        priority_index: usize,
        active_field: u8,
    },
    ConfirmSdlcTodo {
        draft: DecapodTodoDraft,
        signal_ref: String,
        commit_anchor: String,
    },
    ConfirmDeliveryApproval {
        approval_id: String,
        repo_id: String,
        commit_sha: String,
        environment: String,
        decision_index: usize,
    },
    ConfirmRepoFanOut {
        title: String,
        target_count: usize,
    },
    ConfirmReviewDisposition {
        kind_index: usize,
        target_ref: String,
        note: String,
        active_field: u8,
    },
    ConfirmRollbackAdmission {
        decision_id: String,
        environment: String,
        from_sha: String,
        target_sha: String,
        approve: bool,
    },
    CaptureWarRoomNote {
        buffer: String,
    },
    ContextualPrompt {
        mode: RequestMode,
        buffer: String,
        scope_paths: String,
        editing_scope: bool,
    },
    ReplyMessage {
        run_id: String,
        buffer: String,
    },
    ConfirmCancel {
        run_id: String,
    },
    ConfirmPause {
        run_id: String,
    },
    ConfirmHandoff {
        run_id: String,
        handoff_id: String,
        accept: bool,
        comment: String,
    },
    ResumeRun {
        run_id: String,
        buffer: String,
    },
    RespondDurableDecision {
        decision_id: String,
        task_id: String,
        subject_rev: String,
        action_index: usize,
        rationale: String,
    },
}

/// Strictly ephemeral UI presentation preferences persisted separately from
/// Pincher runtime state and Decapod governance truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UiPreferences {
    pub selected_intent_id: Option<String>,
    pub active_tab: DetailTab,
    pub verbosity: Verbosity,
    pub detail_open: bool,
}

impl UiPreferences {
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache/amnion/ui-state.json"))
    }

    pub fn load_from(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        fs::write(path, encoded)
    }
}

/// Snapshot of the user's current work focus saved before following a comparison
/// citation so returning restores their exact prior view without losing work (#18).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedWorkFocus {
    pub selected: usize,
    pub active_tab: DetailTab,
    pub detail_open: bool,
    pub detail_scroll: u16,
    pub selection_context: Option<SelectionContext>,
    pub request_mode: RequestMode,
}

#[derive(Debug)]
pub struct App {
    projections: Vec<IntentProjection>,
    selected: usize,
    pub inbox: AttentionInbox,
    pub inbox_selected: usize,
    pub selection_context: Option<SelectionContext>,
    pub comparison_before: Option<ComparisonSubjectRef>,
    pub comparison_after: Option<ComparisonSubjectRef>,
    pub local_comparisons: Vec<ComparisonTurnRecord>,
    pub selected_comparison: usize,
    pub selected_citation: usize,
    pub focus_return_stack: Vec<SavedWorkFocus>,
    pub request_mode: RequestMode,
    pub default_repo_id: String,
    pub selection_notice: Option<String>,
    pub detail_scroll: u16,
    pub detail_open: bool,
    pub active_tab: DetailTab,
    pub verbosity: Verbosity,
    pub monochrome: bool,
    pub input_mode: InputMode,
    pub action_receipts: Vec<ActionReceipt>,
    pub ack_ledger: ReceiptAckLedger,
    pub actor: String,
    dispatched_pending: Vec<PendingActionRequest>,
    pub source_label: String,
    pub pincher_freshness: SourceFreshness,
    pub decapod_freshness: SourceFreshness,
    pub decapod_bin: Option<PathBuf>,
    pub repo_backend: DecapodBackendPosture,
    pub last_authored_todo: Option<AuthoredDecapodTodo>,
    pub inquisition_override: Option<InquisitionProjection>,
    pub inquisition_signal_selected: usize,
    pub fleet_portfolio: Option<FleetPortfolioProjection>,
    pub fleet_selected_dispute: usize,
    pub fleet_selected_approval: usize,
    pub pr_workbench: Option<PrReviewWorkbench>,
    pub simulation_drawer_open: bool,
    pub warroom: Option<IncidentWarRoomState>,
    pub repo_scorecard: Option<RepoScorecardV1>,
    pub group_scorecard: Option<GroupScorecardRollup>,
    pub durable_decisions_path: Option<PathBuf>,
    pub outstanding_decisions: Vec<DurableHumanDecision>,
    pub selected_durable_decision: usize,
    pub last_decision_action: Option<LiveDecisionActionReport>,
    pub local_only: bool,
    pub model_catalog: Option<ModelCatalogResponse>,
    pub status_notice: Option<String>,
    pub should_quit: bool,
}

fn default_operator_actor() -> String {
    std::env::var("AMNION_ACTOR")
        .or_else(|_| std::env::var("USER"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.contains(':') {
                s
            } else {
                format!("human:{s}")
            }
        })
        .unwrap_or_else(|| "human:operator".to_string())
}

impl App {
    pub fn new(mut projections: Vec<IntentProjection>) -> Self {
        projections.sort_by(|left, right| left.intent_id.cmp(&right.intent_id));
        let default_repo_id = projections
            .first()
            .and_then(|p| p.repo_id.clone())
            .unwrap_or_else(|| "repo:local".to_string());
        let inbox = AttentionInbox::from_projections(&projections);
        let selection_context = projections
            .first()
            .map(|p| p.to_selection_context(&default_repo_id));
        Self {
            projections,
            selected: 0,
            inbox,
            inbox_selected: 0,
            selection_context,
            comparison_before: None,
            comparison_after: None,
            local_comparisons: Vec::new(),
            selected_comparison: 0,
            selected_citation: 0,
            focus_return_stack: Vec::new(),
            request_mode: RequestMode::ReadOnly,
            default_repo_id,
            selection_notice: None,
            detail_scroll: 0,
            detail_open: false,
            active_tab: DetailTab::Summary,
            verbosity: Verbosity::Quiet,
            monochrome: std::env::var_os("NO_COLOR").is_some(),
            input_mode: InputMode::Normal,
            action_receipts: Vec::new(),
            ack_ledger: ReceiptAckLedger::default(),
            actor: default_operator_actor(),
            dispatched_pending: Vec::new(),
            source_label: "fixture/replay".to_string(),
            pincher_freshness: SourceFreshness::Unknown,
            decapod_freshness: SourceFreshness::Unknown,
            decapod_bin: None,
            repo_backend: DecapodBackendPosture::Local,
            last_authored_todo: None,
            inquisition_override: None,
            inquisition_signal_selected: 0,
            fleet_portfolio: None,
            fleet_selected_dispute: 0,
            fleet_selected_approval: 0,
            pr_workbench: None,
            simulation_drawer_open: false,
            warroom: None,
            repo_scorecard: None,
            group_scorecard: None,
            durable_decisions_path: None,
            outstanding_decisions: Vec::new(),
            selected_durable_decision: 0,
            last_decision_action: None,
            local_only: false,
            model_catalog: None,
            status_notice: None,
            should_quit: false,
        }
    }

    pub fn set_local_only(&mut self, local_only: bool) {
        self.local_only = local_only;
    }

    pub fn set_model_catalog(&mut self, catalog: Option<ModelCatalogResponse>) {
        self.model_catalog = catalog;
    }

    /// Configures an optional durable human decisions file path and loads
    /// outstanding decisions strictly read-only (never creates files or locks).
    pub fn set_durable_decisions_path(&mut self, path: Option<PathBuf>) {
        self.durable_decisions_path = path;
        self.reload_durable_decisions_readonly();
    }

    /// Reloads outstanding durable decisions strictly via read-only
    /// `DurableDecisionStore::load_from_path`. Never creates or mutates files.
    pub fn reload_durable_decisions_readonly(&mut self) {
        let Some(ref path) = self.durable_decisions_path else {
            return;
        };
        if !path.is_file() {
            self.outstanding_decisions.clear();
            self.selected_durable_decision = 0;
            return;
        }
        if let Ok(store) = DurableDecisionStore::load_from_path(path) {
            self.outstanding_decisions = store.retrieve_outstanding(None, &now_iso8601());
            if self.outstanding_decisions.is_empty() {
                self.selected_durable_decision = 0;
            } else if self.selected_durable_decision >= self.outstanding_decisions.len() {
                self.selected_durable_decision = self.outstanding_decisions.len() - 1;
            }
        }
    }

    pub fn set_outstanding_decisions(&mut self, decisions: Vec<DurableHumanDecision>) {
        self.outstanding_decisions = decisions;
        self.selected_durable_decision = 0;
    }

    pub fn set_fleet_portfolio(&mut self, fleet: Option<FleetPortfolioProjection>) {
        self.fleet_portfolio = fleet;
        self.fleet_selected_dispute = 0;
        self.fleet_selected_approval = 0;
    }

    pub fn set_pr_workbench(&mut self, workbench: Option<PrReviewWorkbench>) {
        self.pr_workbench = workbench;
    }

    pub fn set_warroom(&mut self, warroom: Option<IncidentWarRoomState>) {
        self.warroom = warroom;
    }

    pub fn set_repo_scorecard(&mut self, scorecard: Option<RepoScorecardV1>) {
        self.repo_scorecard = scorecard;
    }

    pub fn set_group_scorecard(&mut self, rollup: Option<GroupScorecardRollup>) {
        self.group_scorecard = rollup;
    }

    pub fn toggle_simulation_drawer(&mut self) {
        self.simulation_drawer_open = !self.simulation_drawer_open;
        self.status_notice = Some(if self.simulation_drawer_open {
            "Pre-Merge Simulation Drawer opened (CounterfactualEstimate; grants_current_readiness=false)"
                .to_string()
        } else {
            "Pre-Merge Simulation Drawer closed".to_string()
        });
    }

    pub fn set_decapod_config(
        &mut self,
        repo_backend: DecapodBackendPosture,
        decapod_bin: Option<PathBuf>,
    ) {
        self.repo_backend = repo_backend;
        self.decapod_bin = decapod_bin;
    }

    pub fn set_inquisition_override(&mut self, inquisition: Option<InquisitionProjection>) {
        self.inquisition_override = inquisition;
        self.clamp_inquisition_signal_index();
    }

    /// Returns the active Terminal Inquisition Lens projection: prefers the currently
    /// selected intent's inquisition, then `inquisition_override`, then the richest
    /// intent carrying an inquisition projection.
    pub fn active_inquisition(&self) -> Option<&InquisitionProjection> {
        self.selected_projection()
            .and_then(|p| p.inquisition.as_ref())
            .or(self.inquisition_override.as_ref())
            .or_else(|| {
                self.projections
                    .iter()
                    .filter_map(|p| p.inquisition.as_ref())
                    .find(|inq| {
                        !inq.sdlc.signals.is_empty() || inq.unavailable_capability_count() == 0
                    })
            })
            .or_else(|| self.projections.iter().find_map(|p| p.inquisition.as_ref()))
    }

    pub fn selected_sdlc_signal(&self) -> Option<&SdlcSignalItem> {
        let inq = self.active_inquisition()?;
        inq.sdlc.signals.get(self.inquisition_signal_selected)
    }

    fn clamp_inquisition_signal_index(&mut self) {
        let count = self
            .active_inquisition()
            .map(|inq| inq.sdlc.signals.len())
            .unwrap_or(0);
        if count == 0 {
            self.inquisition_signal_selected = 0;
        } else if self.inquisition_signal_selected >= count {
            self.inquisition_signal_selected = count - 1;
        }
    }

    pub fn next_inquisition_signal(&mut self) {
        let count = self
            .active_inquisition()
            .map(|inq| inq.sdlc.signals.len())
            .unwrap_or(0);
        if count > 0 {
            self.inquisition_signal_selected = (self.inquisition_signal_selected + 1) % count;
            self.sync_selection_from_sdlc_signal();
        }
    }

    pub fn previous_inquisition_signal(&mut self) {
        let count = self
            .active_inquisition()
            .map(|inq| inq.sdlc.signals.len())
            .unwrap_or(0);
        if count > 0 {
            self.inquisition_signal_selected = self
                .inquisition_signal_selected
                .checked_sub(1)
                .unwrap_or(count - 1);
            self.sync_selection_from_sdlc_signal();
        }
    }

    fn sync_selection_from_sdlc_signal(&mut self) {
        let Some(sig) = self.selected_sdlc_signal().cloned() else {
            return;
        };
        let repo_id = self
            .selected_projection()
            .and_then(|p| p.repo_id.clone())
            .unwrap_or_else(|| self.default_repo_id.clone());
        let provenance = SelectionProvenance {
            source: SourceType::Decapod,
            transport: Some("decapod/inquisition".to_string()),
            observed_at: now_iso8601(),
            authoritative: false,
        };
        if let Ok(ctx) = SelectionContext::for_sdlc_signal(
            repo_id,
            sig.entity_kind,
            sig.canonical_ref,
            sig.title,
            &sig.anchor,
            provenance,
        ) {
            self.selection_context = Some(ctx);
            self.selection_notice = None;
        }
    }

    /// Pre-populates a one-confirmation evidence-anchored Decapod todo modal from the
    /// currently selected SDLC/compliance signal in the Terminal Inquisition Lens (#27).
    pub fn open_sdlc_todo_modal(&mut self, repo: &Path) -> bool {
        let Some(sig) = self.selected_sdlc_signal().cloned() else {
            return false;
        };
        self.repo_backend = detect_repo_backend(repo);
        let selection = sig.to_evidence_selection();
        match DecapodTodoDraft::from_sdlc_selection(&selection) {
            Ok(draft) => {
                self.input_mode = InputMode::ConfirmSdlcTodo {
                    draft,
                    signal_ref: sig.canonical_ref,
                    commit_anchor: sig.anchor.compact_label(),
                };
                true
            }
            Err(err) => {
                self.status_notice = Some(format!("Cannot draft SDLC todo: {err}"));
                false
            }
        }
    }

    /// Authors a Decapod todo directly via `decapod todo add --format json --headless`
    /// without requiring an LLM provider or Pincher transport, and records a
    /// non-authoritative action receipt plus copyable agent handoff prompt.
    pub fn author_todo(
        &mut self,
        repo: &Path,
        draft: &DecapodTodoDraft,
    ) -> Result<AuthoredDecapodTodo, DecapodTodoError> {
        self.repo_backend = detect_repo_backend(repo);
        match author_decapod_todo(repo, draft, self.decapod_bin.as_deref()) {
            Ok(authored) => {
                self.repo_backend = authored.backend.clone();
                self.last_authored_todo = Some(authored.clone());
                let receipt = ActionReceipt {
                    request_id: next_request_id(),
                    action_kind: "decapod_todo_add".to_string(),
                    intent_id: None,
                    run_id: None,
                    session_id: None,
                    work_unit_id: Some(authored.id.clone()),
                    decision_id: None,
                    state: ReceiptState::Acknowledged,
                    message: format!(
                        "{} (say: {}) [{}]",
                        authored.handoff_prompt,
                        authored.short_command,
                        authored.backend.label(),
                    ),
                    timestamp: now_iso8601(),
                    authoritative: false,
                };
                self.record_receipt(receipt);
                Ok(authored)
            }
            Err(err) => {
                let state = match &err {
                    DecapodTodoError::Unavailable { .. } => ReceiptState::Unavailable,
                    _ => ReceiptState::Rejected,
                };
                let receipt = ActionReceipt {
                    request_id: next_request_id(),
                    action_kind: "decapod_todo_add".to_string(),
                    intent_id: None,
                    run_id: None,
                    session_id: None,
                    work_unit_id: None,
                    decision_id: None,
                    state,
                    message: err.to_string(),
                    timestamp: now_iso8601(),
                    authoritative: false,
                };
                self.record_receipt(receipt);
                Err(err)
            }
        }
    }

    pub fn set_actor(&mut self, actor: impl Into<String>) {
        self.actor = actor.into();
    }

    pub fn ack_ledger(&self) -> &ReceiptAckLedger {
        &self.ack_ledger
    }

    /// Drains newly dispatched pending action requests so a live `Reducer` /
    /// `ProjectionEngine` registers them in its authoritative `ack_ledger`.
    pub fn drain_dispatched_pending_actions(&mut self) -> Vec<PendingActionRequest> {
        std::mem::take(&mut self.dispatched_pending)
    }

    /// Synchronizes the UI's view of the receipt acknowledgement ledger from
    /// the projection engine without mutating any local projection state.
    pub fn sync_ack_ledger(&mut self, ledger: &ReceiptAckLedger) {
        self.ack_ledger = ledger.clone();
    }

    /// Expires timed-out pending requests at `now` while leaving projected
    /// approval, proof, and promotion state strictly unchanged.
    pub fn expire_timed_out_actions(&mut self, now: &str) -> Vec<String> {
        let expired = self.ack_ledger.expire_timed_out(now);
        if !expired.is_empty() {
            for receipt in &mut self.action_receipts {
                if expired.contains(&receipt.request_id)
                    && matches!(
                        receipt.state,
                        ReceiptState::Requested | ReceiptState::Acknowledged
                    )
                {
                    receipt.state = ReceiptState::TimedOut;
                    receipt.message =
                        "Timed out waiting for authoritative confirmation (safe to retry)"
                            .to_string();
                }
            }
            self.status_notice = Some(format!(
                "{} pending action(s) timed out — state unchanged; safe to retry",
                expired.len()
            ));
        }
        expired
    }

    pub fn set_monochrome(&mut self, monochrome: bool) {
        self.monochrome = monochrome;
    }

    pub fn set_default_repo_id(&mut self, repo_id: impl Into<String>) {
        self.default_repo_id = repo_id.into();
        if let Some(proj) = self.selected_projection()
            && self.selection_context.is_none()
        {
            self.selection_context = Some(proj.to_selection_context(&self.default_repo_id));
        }
    }

    pub fn set_request_mode(&mut self, mode: RequestMode) {
        self.request_mode = mode;
    }

    pub fn selected_inbox_item(&self) -> Option<&AttentionItem> {
        self.inbox.items.get(self.inbox_selected)
    }

    pub fn next_inbox_item(&mut self) {
        if !self.inbox.items.is_empty() {
            self.inbox_selected = (self.inbox_selected + 1) % self.inbox.items.len();
            self.sync_selection_from_inbox();
        }
    }

    pub fn previous_inbox_item(&mut self) {
        if !self.inbox.items.is_empty() {
            self.inbox_selected = self
                .inbox_selected
                .checked_sub(1)
                .unwrap_or(self.inbox.items.len() - 1);
            self.sync_selection_from_inbox();
        }
    }

    pub fn clear_selection(&mut self) {
        self.selection_context = None;
        self.selection_notice = Some("Selection cleared".to_string());
    }

    pub fn refresh_selection_from_current(&mut self) {
        if let Some(proj) = self.selected_projection() {
            let mut next = proj.to_selection_context(&self.default_repo_id);
            if let Some(prev) = &self.selection_context
                && prev.repo_id == next.repo_id
                && prev.entity_id == next.entity_id
            {
                next.scope = prev.scope.clone();
            }
            self.selection_context = Some(next);
            self.selection_notice = None;
        }
    }

    pub fn revalidate_selection(
        &mut self,
        current_repo_id: &str,
        current_accepted_rev: Option<&str>,
        current_workspace_branch: Option<&str>,
    ) -> Option<SelectionRevalidation> {
        let ctx = self.selection_context.as_mut()?;
        let outcome = ctx.revalidate(
            current_repo_id,
            current_accepted_rev,
            current_workspace_branch,
        );
        match &outcome {
            SelectionRevalidation::Cleared { reason } => {
                self.selection_context = None;
                self.selection_notice = Some(format!("Selection cleared: {reason}"));
            }
            SelectionRevalidation::Stale { reason } => {
                self.selection_notice = Some(format!("Selection stale: {reason}"));
            }
            SelectionRevalidation::Preserved => {}
        }
        Some(outcome)
    }

    fn sync_selection_from_inbox(&mut self) {
        if let Some(item) = self.selected_inbox_item().cloned() {
            let kind = if item.kind == AttentionKind::ExternalBlocker {
                SelectionEntityKind::ExternalBlocker
            } else {
                SelectionEntityKind::Intent
            };
            let entity_id = item
                .decision_id
                .clone()
                .unwrap_or_else(|| item.canonical_decision_id.clone());
            let source = item
                .source_types
                .first()
                .cloned()
                .unwrap_or(SourceType::Pincher);
            let mut ctx = SelectionContext::new(
                item.repo_id.clone(),
                kind,
                entity_id,
                item.title.clone(),
                SelectionProvenance {
                    source,
                    transport: None,
                    observed_at: item.last_observed_at.clone(),
                    authoritative: item.source_types.contains(&SourceType::Decapod),
                },
            )
            .with_source_refs(vec![
                format!("canonical_decision:{}", item.canonical_decision_id),
                format!("intent:{}", item.intent_id),
            ]);
            if let Some(rev) = item.subject_rev {
                ctx = ctx.with_accepted_rev(rev);
            }
            self.selection_context = Some(ctx);
            self.selection_notice = None;
        }
    }

    pub fn set_source_metadata(
        &mut self,
        source_label: impl Into<String>,
        pincher_freshness: SourceFreshness,
        decapod_freshness: SourceFreshness,
    ) {
        self.source_label = source_label.into();
        self.pincher_freshness = pincher_freshness;
        self.decapod_freshness = decapod_freshness;
    }

    pub fn apply_preferences(&mut self, prefs: &UiPreferences) {
        self.active_tab = prefs.active_tab;
        self.verbosity = prefs.verbosity;
        self.detail_open = prefs.detail_open;
        if let Some(wanted) = prefs.selected_intent_id.as_deref()
            && let Some(idx) = self.projections.iter().position(|p| p.intent_id == wanted)
        {
            self.selected = idx;
        }
    }

    pub fn to_preferences(&self) -> UiPreferences {
        UiPreferences {
            selected_intent_id: self.selected_projection().map(|p| p.intent_id.clone()),
            active_tab: self.active_tab,
            verbosity: self.verbosity,
            detail_open: self.detail_open,
        }
    }

    pub fn update_projections(&mut self, mut projections: Vec<IntentProjection>) {
        let prev_id = self.selected_projection().map(|p| p.intent_id.clone());
        projections.sort_by(|left, right| left.intent_id.cmp(&right.intent_id));
        self.inbox = AttentionInbox::from_projections(&projections);
        if self.inbox.items.is_empty() {
            self.inbox_selected = 0;
        } else if self.inbox_selected >= self.inbox.items.len() {
            self.inbox_selected = self.inbox.items.len() - 1;
        }
        self.projections = projections;
        if let Some(wanted) = prev_id
            && let Some(idx) = self.projections.iter().position(|p| p.intent_id == wanted)
        {
            self.selected = idx;
        } else if self.projections.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.projections.len() {
            self.selected = self.projections.len() - 1;
        }

        // Revalidate existing selection context against updated snapshot/repo.
        if let Some(proj) = self.selected_projection() {
            let repo_id = proj
                .repo_id
                .clone()
                .unwrap_or_else(|| self.default_repo_id.clone());
            let rev = proj
                .accepted_rev
                .clone()
                .or_else(|| proj.commit_sha.clone());
            let branch = proj.branch.clone();
            if self.selection_context.is_some() {
                self.revalidate_selection(&repo_id, rev.as_deref(), branch.as_deref());
            } else {
                self.selection_context = Some(proj.to_selection_context(&self.default_repo_id));
            }
        } else {
            self.selection_context = None;
        }
    }

    pub fn projections(&self) -> &[IntentProjection] {
        &self.projections
    }

    pub fn selected_index(&self) -> usize {
        self.selected
    }

    pub fn selected_projection(&self) -> Option<&IntentProjection> {
        self.projections.get(self.selected)
    }

    /// Bind an explicit before/after subject pair for a read-only comparison turn (#18).
    /// Selection never initiates governed work by itself.
    pub fn bind_comparison_pair(
        &mut self,
        before: ComparisonSubjectRef,
        after: ComparisonSubjectRef,
    ) {
        self.comparison_before = Some(before);
        self.comparison_after = Some(after);
        self.status_notice = Some("Comparison pair bound (read-only)".to_string());
    }

    /// Return all comparison records visible for the selected projection plus any
    /// locally dispatched in-flight comparison turns.
    pub fn visible_comparisons(&self) -> Vec<&ComparisonTurnRecord> {
        let mut out: Vec<&ComparisonTurnRecord> = self
            .selected_projection()
            .map(|p| p.comparisons.iter().collect())
            .unwrap_or_default();
        for local in &self.local_comparisons {
            if !out.iter().any(|c| c.comparison_id == local.comparison_id) {
                out.push(local);
            }
        }
        out
    }

    /// Submit a read-only comparison question bound to the exact current
    /// `(before, after)` pair at send time (#18). Subsequent focus changes or new
    /// revisions never alter the bound pair on this record.
    pub fn submit_comparison_question(
        &mut self,
        repo: &Path,
        router: &dyn ActionRouter,
        comparison_id: impl Into<String>,
        question: impl Into<String>,
    ) -> Result<ActionReceipt, String> {
        let before = self
            .comparison_before
            .clone()
            .ok_or_else(|| "Comparison requires a 'before' subject reference".to_string())?;
        let after = self
            .comparison_after
            .clone()
            .ok_or_else(|| "Comparison requires an 'after' subject reference".to_string())?;
        let context = ComparisonContext::new(comparison_id, before, after);
        let question_str = question.into();
        let request =
            ContextualRequest::read_only_comparison(question_str.clone(), context.clone());
        request.validate()?;
        let receipt = router.submit_contextual_request(repo, &request);
        let max_comp = context.max_verdict_completeness();
        let mut coverage_notes = Vec::new();
        if !context.before.available {
            coverage_notes.push(format!(
                "Before side unavailable ({})",
                context
                    .before
                    .unavailable_reason
                    .as_deref()
                    .unwrap_or("missing")
            ));
        }
        if !context.after.available {
            coverage_notes.push(format!(
                "After side unavailable ({})",
                context
                    .after
                    .unavailable_reason
                    .as_deref()
                    .unwrap_or("missing")
            ));
        }
        if context.before.is_truncated() || context.after.is_truncated() {
            coverage_notes.push(
                "Reference set truncated; summary cannot stand in for full evidence".to_string(),
            );
        }
        let record = ComparisonTurnRecord {
            comparison_id: context.comparison_id.clone(),
            question: question_str,
            context,
            verdict_completeness: ComparisonTurnRecord::clamp_verdict_completeness(
                &request.comparison.unwrap(),
                max_comp,
            ),
            coverage_notes,
            citations: Vec::new(),
            answer: None,
            in_flight: true,
            run_id: receipt.run_id.clone(),
        };
        // Append without replacing prior comparison records.
        self.local_comparisons.push(record);
        self.action_receipts.push(receipt.clone());
        self.status_notice = Some(format!(
            "Comparison inquiry dispatched (read-only, state={})",
            receipt.state.label()
        ));
        Ok(receipt)
    }

    pub fn cycle_citation(&mut self, forward: bool) {
        let comparisons = self.visible_comparisons();
        let Some(comp) = comparisons
            .get(self.selected_comparison)
            .or_else(|| comparisons.last())
        else {
            return;
        };
        if comp.citations.is_empty() {
            return;
        }
        let len = comp.citations.len();
        if forward {
            self.selected_citation = (self.selected_citation + 1) % len;
        } else {
            self.selected_citation = (self.selected_citation + len - 1) % len;
        }
    }

    /// Follow the currently highlighted citation, saving current work focus so
    /// `return_from_citation()` restores the exact prior view (#18).
    pub fn follow_selected_citation(&mut self) -> Option<ComparisonCitation> {
        let comparisons = self.visible_comparisons();
        let comp_idx = self
            .selected_comparison
            .min(comparisons.len().saturating_sub(1));
        let cit_idx = self.selected_citation;
        self.follow_citation(comp_idx, cit_idx)
    }

    /// Follow a specific comparison citation without losing current work (#18).
    /// Always strictly read-only; never initiates governed work.
    pub fn follow_citation(
        &mut self,
        comparison_idx: usize,
        citation_idx: usize,
    ) -> Option<ComparisonCitation> {
        let citation = self
            .visible_comparisons()
            .get(comparison_idx)
            .and_then(|c| c.citations.get(citation_idx))
            .cloned()?;

        self.focus_return_stack.push(SavedWorkFocus {
            selected: self.selected,
            active_tab: self.active_tab,
            detail_open: self.detail_open,
            detail_scroll: self.detail_scroll,
            selection_context: self.selection_context.clone(),
            request_mode: self.request_mode,
        });

        self.selection_context = Some(citation.to_selection_context());
        if !citation.resolvable {
            let reason = citation
                .limitation
                .as_deref()
                .unwrap_or("cited reference no longer resolves");
            self.status_notice = Some(format!(
                "Citation {} ({} @{}) unresolved: {} (press Backspace to return)",
                citation.citation_id,
                citation.side.text_badge(),
                citation.revision.chars().take(7).collect::<String>(),
                reason
            ));
        } else if citation.superseded {
            self.status_notice = Some(format!(
                "Viewing superseded citation {} ({} {} @{} — press Backspace to return)",
                citation.citation_id,
                citation.side.text_badge(),
                citation.path_or_ref,
                citation.revision.chars().take(7).collect::<String>(),
            ));
        } else {
            self.status_notice = Some(format!(
                "Viewing citation {} ({} {} @{} — press Backspace to return)",
                citation.citation_id,
                citation.side.text_badge(),
                citation.path_or_ref,
                citation.revision.chars().take(7).collect::<String>(),
            ));
        }
        Some(citation)
    }

    /// Restore the exact work focus saved before following a citation (#18).
    pub fn return_from_citation(&mut self) -> bool {
        let Some(saved) = self.focus_return_stack.pop() else {
            return false;
        };
        if saved.selected < self.projections.len() {
            self.selected = saved.selected;
        }
        self.active_tab = saved.active_tab;
        self.detail_open = saved.detail_open;
        self.detail_scroll = saved.detail_scroll;
        self.selection_context = saved.selection_context;
        self.request_mode = saved.request_mode;
        self.status_notice = Some("Returned to prior work focus".to_string());
        true
    }

    pub fn visible_activity(&self) -> Vec<&Activity> {
        let Some(projection) = self.selected_projection() else {
            return Vec::new();
        };
        projection
            .recent_activity
            .iter()
            .filter(|activity| match self.verbosity {
                Verbosity::Quiet => activity.meaningful,
                Verbosity::Summary | Verbosity::Detailed | Verbosity::Debug => true,
            })
            .collect()
    }

    pub fn next_intent(&mut self) {
        if !self.projections.is_empty() {
            self.selected = (self.selected + 1) % self.projections.len();
            self.detail_scroll = 0;
            self.refresh_selection_from_current();
        }
    }

    pub fn previous_intent(&mut self) {
        if !self.projections.is_empty() {
            self.selected = self
                .selected
                .checked_sub(1)
                .unwrap_or(self.projections.len() - 1);
            self.detail_scroll = 0;
            self.refresh_selection_from_current();
        }
    }

    /// Records a routed human action receipt without optimistically mutating
    /// any authoritative governance projection.
    pub fn record_receipt(&mut self, receipt: ActionReceipt) {
        self.status_notice = Some(format!(
            "{} [{}]: {}",
            receipt.action_kind,
            receipt.state.label(),
            receipt.message
        ));
        self.action_receipts.push(receipt);
        if self.action_receipts.len() > MAX_ACTION_RECEIPTS {
            let excess = self.action_receipts.len() - MAX_ACTION_RECEIPTS;
            self.action_receipts.drain(0..excess);
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        let router = ReadOnlyActionRouter::fixture();
        self.handle_key_with_router(key, &router, Path::new("."));
    }

    /// Handles a keypress with `router` and immediately mirrors any newly
    /// dispatched `PendingActionRequest` into `reducer`'s `ack_ledger`, leaving
    /// projected governance state strictly unchanged until an authoritative
    /// `ActionReceiptAck` is verified.
    pub fn handle_key_with_router_and_reducer(
        &mut self,
        key: KeyEvent,
        router: &dyn ActionRouter,
        repo: &Path,
        reducer: &mut Reducer,
    ) {
        self.handle_key_with_router(key, router, repo);
        for pending in self.drain_dispatched_pending_actions() {
            reducer.register_pending_action(pending);
        }
    }

    pub fn handle_key_with_router(
        &mut self,
        key: KeyEvent,
        router: &dyn ActionRouter,
        repo: &Path,
    ) {
        if !matches!(self.input_mode, InputMode::Normal) {
            self.handle_modal_key(key, router, repo);
            return;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Down | KeyCode::Char('j') => {
                if self.active_tab == DetailTab::Inbox {
                    self.next_inbox_item();
                } else if self.active_tab == DetailTab::Inquisition
                    && self
                        .active_inquisition()
                        .is_some_and(|inq| !inq.sdlc.signals.is_empty())
                {
                    self.next_inquisition_signal();
                } else {
                    self.next_intent();
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.active_tab == DetailTab::Inbox {
                    self.previous_inbox_item();
                } else if self.active_tab == DetailTab::Inquisition
                    && self
                        .active_inquisition()
                        .is_some_and(|inq| !inq.sdlc.signals.is_empty())
                {
                    self.previous_inquisition_signal();
                } else {
                    self.previous_intent();
                }
            }
            KeyCode::Char(']') => {
                if self.active_tab == DetailTab::Conversation {
                    self.cycle_citation(true);
                } else if self.active_tab == DetailTab::Inquisition {
                    self.next_inquisition_signal();
                } else {
                    self.next_inbox_item();
                }
            }
            KeyCode::Char('[') => {
                if self.active_tab == DetailTab::Conversation {
                    self.cycle_citation(false);
                } else if self.active_tab == DetailTab::Inquisition {
                    self.previous_inquisition_signal();
                } else {
                    self.previous_inbox_item();
                }
            }
            KeyCode::Enter | KeyCode::Char('d') => {
                self.detail_open = !self.detail_open;
                self.detail_scroll = 0;
            }
            KeyCode::Char('v') => self.verbosity = self.verbosity.next(),
            KeyCode::Char('m') => {
                self.request_mode = self.request_mode.toggle();
                self.status_notice =
                    Some(format!("Mode switched to {}", self.request_mode.label()));
            }
            KeyCode::Char('R') => {
                self.refresh_selection_from_current();
                self.status_notice =
                    Some("Selection context re-anchored to current view".to_string());
            }
            KeyCode::Char('C') => {
                self.clear_selection();
                self.status_notice = Some("Selection context cleared".to_string());
            }
            KeyCode::Char('1') => {
                self.active_tab = DetailTab::Summary;
                self.detail_scroll = 0;
            }
            KeyCode::Char('2') => {
                self.active_tab = DetailTab::Conversation;
                self.detail_scroll = 0;
            }
            KeyCode::Char('3') => {
                self.active_tab = DetailTab::Workspace;
                self.detail_scroll = 0;
            }
            KeyCode::Char('4') => {
                self.active_tab = DetailTab::Validation;
                self.detail_scroll = 0;
            }
            KeyCode::Char('5') => {
                self.active_tab = DetailTab::Events;
                self.detail_scroll = 0;
            }
            KeyCode::Char('6') | KeyCode::Char('i') => {
                self.active_tab = DetailTab::Inbox;
                self.detail_scroll = 0;
            }
            KeyCode::Char('7') | KeyCode::Char('I') => {
                self.active_tab = DetailTab::Inquisition;
                self.detail_scroll = 0;
                self.clamp_inquisition_signal_index();
            }
            KeyCode::Char('8') | KeyCode::Char('W') => {
                self.active_tab = DetailTab::Review;
                self.detail_scroll = 0;
            }
            KeyCode::Char('9') | KeyCode::Char('!') => {
                self.active_tab = DetailTab::WarRoom;
                self.detail_scroll = 0;
            }
            KeyCode::Char('0') | KeyCode::Char('S') => {
                self.active_tab = DetailTab::Scorecard;
                self.detail_scroll = 0;
            }
            KeyCode::Char('s') if self.active_tab == DetailTab::Review => {
                self.toggle_simulation_drawer();
            }
            KeyCode::Char('a') => {
                if self.active_tab == DetailTab::Inbox {
                    if self.guard_mutating_key("delivery_approve") {
                        if let Some(req) = self
                            .fleet_portfolio
                            .as_ref()
                            .and_then(|f| f.delivery_approvals.get(self.fleet_selected_approval))
                            .cloned()
                        {
                            self.input_mode = InputMode::ConfirmDeliveryApproval {
                                approval_id: req.approval_id,
                                repo_id: req.repo_id,
                                commit_sha: req.commit_sha,
                                environment: req.environment,
                                decision_index: 0,
                            };
                        } else {
                            self.status_notice = Some(
                                "No scoped delivery approval request selected in Portfolio Inbox"
                                    .to_string(),
                            );
                        }
                    }
                } else if self.active_tab == DetailTab::Review
                    && self.guard_mutating_key("review_approve")
                {
                    if self.pr_workbench.is_some() {
                        self.input_mode = InputMode::ConfirmReviewDisposition {
                            kind_index: 0,
                            target_ref: String::new(),
                            note: String::new(),
                            active_field: 1,
                        };
                    } else {
                        self.status_notice =
                            Some("No PR Review Workbench loaded to approve".to_string());
                    }
                }
            }
            KeyCode::Char('x') if self.active_tab == DetailTab::Review => {
                if self.guard_mutating_key("review_request_revision") {
                    if self.pr_workbench.is_some() {
                        self.input_mode = InputMode::ConfirmReviewDisposition {
                            kind_index: 1,
                            target_ref: String::new(),
                            note: String::new(),
                            active_field: 0,
                        };
                    } else {
                        self.status_notice =
                            Some("No PR Review Workbench loaded to request revision".to_string());
                    }
                }
            }
            KeyCode::Char('E') if self.active_tab == DetailTab::Review => {
                if self.guard_mutating_key("review_escalate") {
                    if self.pr_workbench.is_some() {
                        self.input_mode = InputMode::ConfirmReviewDisposition {
                            kind_index: 2,
                            target_ref: "REVIEW_POLICY_ESCALATION".to_string(),
                            note: String::new(),
                            active_field: 1,
                        };
                    } else {
                        self.status_notice =
                            Some("No PR Review Workbench loaded to escalate".to_string());
                    }
                }
            }
            KeyCode::Char('f') if self.active_tab == DetailTab::Inbox => {
                if self.guard_mutating_key("governed_todo_fan_out") {
                    let target_count = self
                        .fleet_portfolio
                        .as_ref()
                        .map(|f| f.group.repos.len())
                        .unwrap_or(0);
                    if target_count > 0 {
                        self.input_mode = InputMode::ConfirmRepoFanOut {
                            title: String::new(),
                            target_count,
                        };
                    } else {
                        self.status_notice = Some(
                            "No multi-repo group loaded for per-repo todo fan-out".to_string(),
                        );
                    }
                }
            }
            KeyCode::Char('D') if self.active_tab == DetailTab::Inbox => {
                if self.guard_mutating_key("durable_decision_respond") {
                    if self.durable_decisions_path.is_none() {
                        self.status_notice = Some(
                            "No --decisions-file configured; pass --decisions-file <path> to respond or admit resume"
                                .to_string(),
                        );
                    } else if let Some(dec) = self
                        .outstanding_decisions
                        .get(self.selected_durable_decision)
                        .or_else(|| self.outstanding_decisions.first())
                        .cloned()
                    {
                        self.input_mode = InputMode::RespondDurableDecision {
                            decision_id: dec.decision_id,
                            task_id: dec.subject.task_id,
                            subject_rev: dec.subject.subject_rev,
                            action_index: 0,
                            rationale: String::new(),
                        };
                    } else {
                        self.status_notice = Some(
                            "No outstanding durable human decision loaded in Inbox".to_string(),
                        );
                    }
                }
            }
            KeyCode::Char('B') if self.active_tab == DetailTab::WarRoom => {
                if self.guard_mutating_key("rollback_admit") {
                    if let Some(prompt) = self
                        .warroom
                        .as_ref()
                        .and_then(|w| w.rollback_prompt.as_ref())
                        .cloned()
                    {
                        self.input_mode = InputMode::ConfirmRollbackAdmission {
                            decision_id: prompt.decision_id,
                            environment: prompt.environment,
                            from_sha: prompt.from_commit_sha,
                            target_sha: prompt.target_commit_sha,
                            approve: true,
                        };
                    } else {
                        self.status_notice = Some(
                            "No active rollback ActionAdmissionDecision prompt in War-Room"
                                .to_string(),
                        );
                    }
                }
            }
            KeyCode::Char('N') if self.active_tab == DetailTab::WarRoom => {
                if self.warroom.is_some() {
                    self.input_mode = InputMode::CaptureWarRoomNote {
                        buffer: String::new(),
                    };
                } else {
                    self.status_notice = Some("No active War-Room incident loaded".to_string());
                }
            }
            KeyCode::Char('P') if self.active_tab == DetailTab::WarRoom => {
                if let Some(wr) = self.warroom.as_ref() {
                    match wr.to_postmortem_hardening_plan(None) {
                        Ok(plan) => {
                            self.status_notice = Some(format!(
                                "Postmortem handoff ready ({}, op={}): {} [grants_readiness=false]",
                                plan.postmortem_id,
                                plan.remediation_todo.operation_id.as_deref().unwrap_or("-"),
                                plan.remediation_todo.title,
                            ));
                        }
                        Err(err) => {
                            self.status_notice =
                                Some(format!("Postmortem handoff unavailable: {err}"));
                        }
                    }
                } else {
                    self.status_notice = Some("No active War-Room incident loaded".to_string());
                }
            }
            KeyCode::Tab => {
                self.active_tab = self.active_tab.next();
                self.detail_scroll = 0;
            }
            KeyCode::BackTab => {
                self.active_tab = self.active_tab.previous();
                self.detail_scroll = 0;
            }
            KeyCode::PageDown | KeyCode::Char('J') => {
                self.detail_scroll = self.detail_scroll.saturating_add(4);
            }
            KeyCode::PageUp | KeyCode::Char('K') => {
                self.detail_scroll = self.detail_scroll.saturating_sub(4);
            }
            KeyCode::Char('e') => {
                let scope_paths = self
                    .selection_context
                    .as_ref()
                    .map(|ctx| ctx.scope.paths.join(","))
                    .unwrap_or_default();
                self.input_mode = InputMode::ContextualPrompt {
                    mode: RequestMode::ReadOnly,
                    buffer: String::new(),
                    scope_paths,
                    editing_scope: false,
                };
            }
            KeyCode::Char('n') => {
                if self.request_mode == RequestMode::ReadOnly {
                    let scope_paths = self
                        .selection_context
                        .as_ref()
                        .map(|ctx| ctx.scope.paths.join(","))
                        .unwrap_or_default();
                    self.input_mode = InputMode::ContextualPrompt {
                        mode: RequestMode::ReadOnly,
                        buffer: String::new(),
                        scope_paths,
                        editing_scope: false,
                    };
                } else {
                    self.input_mode = InputMode::ComposeIntent {
                        buffer: String::new(),
                    };
                }
            }
            KeyCode::Char('t') => {
                if self.active_tab == DetailTab::Inquisition && self.open_sdlc_todo_modal(repo) {
                    return;
                }
                self.repo_backend = detect_repo_backend(repo);
                self.input_mode = InputMode::AuthorTodo {
                    title: String::new(),
                    description: String::new(),
                    priority_index: 2,
                    active_field: 0,
                };
            }
            KeyCode::Char('w') => {
                if !self.open_sdlc_todo_modal(repo) {
                    self.status_notice = Some(
                        "No SDLC/compliance signal selected; open tab 7 (Inquisition) first"
                            .to_string(),
                    );
                }
            }
            KeyCode::Char('T') => {
                if self.guard_mutating_key("submit_intent") {
                    if let Some(todo) = self.last_authored_todo.clone() {
                        let guarded = GuardedActionRouter::new(router, self.request_mode);
                        let receipt =
                            guarded.submit_intent_for_todo(repo, &todo.handoff_prompt, &todo.id);
                        self.record_receipt(receipt);
                    } else {
                        self.status_notice = Some(
                            "No authored Decapod todo to hand off; press 't' to author one first"
                                .to_string(),
                        );
                    }
                }
            }
            KeyCode::Char('r') => {
                if self.guard_mutating_key("send_message")
                    && let Some(proj) = self.selected_projection()
                {
                    if let Some(run_id) = proj.custody.run_id.clone() {
                        self.input_mode = InputMode::ReplyMessage {
                            run_id,
                            buffer: String::new(),
                        };
                    } else {
                        self.status_notice =
                            Some("Selected intent has no active run_id to reply to".to_string());
                    }
                }
            }
            KeyCode::Char('c') => {
                if self.guard_mutating_key("cancel_run")
                    && let Some(proj) = self.selected_projection()
                {
                    if let Some(run_id) = proj.custody.run_id.clone() {
                        self.input_mode = InputMode::ConfirmCancel { run_id };
                    } else {
                        self.status_notice =
                            Some("Selected intent has no active run_id to cancel".to_string());
                    }
                }
            }
            KeyCode::Char('p') => {
                if self.guard_mutating_key("pause_run")
                    && let Some(proj) = self.selected_projection()
                {
                    if let Some(run_id) = proj.custody.run_id.clone() {
                        self.input_mode = InputMode::ConfirmPause { run_id };
                    } else {
                        self.status_notice =
                            Some("Selected intent has no active run_id to pause".to_string());
                    }
                }
            }
            KeyCode::Char('u') => {
                if self.guard_mutating_key("resume_run")
                    && let Some(proj) = self.selected_projection()
                {
                    if let Some(run_id) = proj.custody.run_id.clone() {
                        self.input_mode = InputMode::ResumeRun {
                            run_id,
                            buffer: String::new(),
                        };
                    } else {
                        self.status_notice =
                            Some("Selected intent has no run_id to resume".to_string());
                    }
                }
            }
            KeyCode::Char('h') => {
                if self.guard_mutating_key("handoff_accept") {
                    self.open_handoff_modal(true);
                }
            }
            KeyCode::Char('H') if self.guard_mutating_key("handoff_reject") => {
                self.open_handoff_modal(false);
            }
            KeyCode::Char('g') => {
                self.follow_selected_citation();
            }
            KeyCode::Backspace => {
                self.return_from_citation();
            }
            _ => {}
        }
    }

    fn current_correlation(
        &self,
        request_id: Option<String>,
        scope: Option<String>,
    ) -> ActionCorrelation {
        let proj = self.selected_projection();
        let repo_id = proj
            .and_then(|p| p.repo_id.clone())
            .unwrap_or_else(|| self.default_repo_id.clone());
        let subject_rev = proj
            .and_then(|p| p.accepted_rev.clone().or_else(|| p.commit_sha.clone()))
            .or_else(|| {
                self.selection_context
                    .as_ref()
                    .and_then(|c| c.accepted_rev.clone())
            })
            .unwrap_or_else(|| "HEAD".to_string());
        let custody_id = proj
            .and_then(|p| {
                p.custody
                    .decapod_session_id
                    .clone()
                    .or_else(|| p.custody.work_unit_id.clone())
                    .or_else(|| p.custody.todo.as_ref().map(|t| t.id.clone()))
                    .or_else(|| p.custody.run_id.clone())
            })
            .unwrap_or_else(|| format!("custody:{repo_id}"));
        ActionCorrelation {
            intent_id: proj.map(|p| p.intent_id.clone()),
            run_id: proj.and_then(|p| p.custody.run_id.clone()),
            session_id: proj.and_then(|p| p.custody.decapod_session_id.clone()),
            work_unit_id: proj.and_then(|p| p.custody.work_unit_id.clone()),
            request_id,
            subject_rev: Some(subject_rev),
            actor: Some(self.actor.clone()),
            repo_id: Some(repo_id),
            custody_id: Some(custody_id),
            scope,
        }
    }

    fn register_dispatched_action(
        &mut self,
        receipt: &ActionReceipt,
        operation: ActionOperation,
        correlation: &ActionCorrelation,
        decision_id: Option<String>,
    ) {
        let lifecycle = match receipt.state {
            ReceiptState::Requested | ReceiptState::Acknowledged => PendingAckLifecycle::Pending,
            ReceiptState::TimedOut => PendingAckLifecycle::TimedOut { elapsed_ms: 0 },
            ReceiptState::Rejected | ReceiptState::Unavailable => return,
        };
        let intent_id = receipt
            .intent_id
            .clone()
            .or_else(|| correlation.intent_id.clone())
            .unwrap_or_else(|| "intent:unknown".to_string());
        let retry_of_request_id = self
            .ack_ledger
            .latest_timed_out_for(&intent_id, operation, decision_id.as_deref())
            .map(|prev| prev.request_id.clone());
        let pending = PendingActionRequest {
            request_id: receipt.request_id.clone(),
            actor: correlation
                .actor
                .clone()
                .unwrap_or_else(|| self.actor.clone()),
            repo_id: correlation
                .repo_id
                .clone()
                .unwrap_or_else(|| self.default_repo_id.clone()),
            subject_rev: correlation
                .subject_rev
                .clone()
                .unwrap_or_else(|| "HEAD".to_string()),
            operation,
            scope: correlation
                .scope
                .clone()
                .unwrap_or_else(|| format!("intent:{intent_id}")),
            custody_id: correlation
                .custody_id
                .clone()
                .unwrap_or_else(|| format!("custody:{}", self.default_repo_id)),
            intent_id,
            run_id: receipt
                .run_id
                .clone()
                .or_else(|| correlation.run_id.clone()),
            session_id: receipt
                .session_id
                .clone()
                .or_else(|| correlation.session_id.clone()),
            work_unit_id: receipt
                .work_unit_id
                .clone()
                .or_else(|| correlation.work_unit_id.clone()),
            decision_id,
            requested_at: receipt.timestamp.clone(),
            timeout_ms: Some(DEFAULT_ACTION_TIMEOUT_MS),
            retry_of_request_id,
            state: lifecycle,
        };
        self.ack_ledger.register(pending.clone());
        self.dispatched_pending.push(pending);
    }

    fn guard_mutating_key(&mut self, action_kind: &str) -> bool {
        if let Err(reason) = enforce_request_mode(self.request_mode, action_kind) {
            let proj = self.selected_projection();
            self.record_receipt(ActionReceipt {
                request_id: next_request_id(),
                action_kind: action_kind.to_string(),
                intent_id: proj.map(|p| p.intent_id.clone()),
                run_id: proj.and_then(|p| p.custody.run_id.clone()),
                session_id: proj.and_then(|p| p.custody.decapod_session_id.clone()),
                work_unit_id: proj.and_then(|p| p.custody.work_unit_id.clone()),
                decision_id: None,
                state: ReceiptState::Rejected,
                message: reason,
                timestamp: now_iso8601(),
                authoritative: false,
            });
            return false;
        }
        true
    }

    fn open_handoff_modal(&mut self, accept: bool) {
        let Some(proj) = self.selected_projection() else {
            self.status_notice = Some("No intent selected".to_string());
            return;
        };
        if proj.custody.handoff.is_none() && proj.attention != Attention::HandoffDecision {
            self.status_notice = Some("No pending handoff on selected intent".to_string());
            return;
        }
        let handoff_id = proj
            .custody
            .handoff
            .as_ref()
            .and_then(|h| h.reference.clone())
            .unwrap_or_else(|| format!("handoff:{}", proj.intent_id));
        let run_id = proj
            .custody
            .run_id
            .clone()
            .unwrap_or_else(|| proj.intent_id.clone());
        self.input_mode = InputMode::ConfirmHandoff {
            run_id,
            handoff_id,
            accept,
            comment: String::new(),
        };
    }

    fn handle_modal_key(&mut self, key: KeyEvent, router: &dyn ActionRouter, repo: &Path) {
        let guarded = GuardedActionRouter::new(router, self.request_mode);
        match key.code {
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
                self.status_notice = Some("Cancelled".to_string());
            }
            KeyCode::Tab => match &mut self.input_mode {
                InputMode::ContextualPrompt { editing_scope, .. } => {
                    *editing_scope = !*editing_scope;
                }
                InputMode::AuthorTodo { active_field, .. } => {
                    *active_field = (*active_field + 1) % 3;
                }
                InputMode::ConfirmReviewDisposition { active_field, .. } => {
                    *active_field = (*active_field + 1) % 2;
                }
                InputMode::RespondDurableDecision { action_index, .. } => {
                    *action_index = (*action_index + 1) % 4;
                }
                _ => {}
            },
            KeyCode::BackTab => {
                if let InputMode::AuthorTodo { active_field, .. } = &mut self.input_mode {
                    *active_field = (*active_field + 2) % 3;
                } else if let InputMode::RespondDurableDecision { action_index, .. } =
                    &mut self.input_mode
                {
                    *action_index = (*action_index + 3) % 4;
                }
            }
            KeyCode::Left => {
                if let InputMode::AuthorTodo {
                    priority_index,
                    active_field,
                    ..
                } = &mut self.input_mode
                    && *active_field == 2
                {
                    *priority_index = (*priority_index + ALLOWED_TODO_PRIORITIES.len() - 1)
                        % ALLOWED_TODO_PRIORITIES.len();
                } else if let InputMode::ConfirmDeliveryApproval { decision_index, .. } =
                    &mut self.input_mode
                {
                    *decision_index = (*decision_index + 3) % 4;
                } else if let InputMode::ConfirmRollbackAdmission { approve, .. } =
                    &mut self.input_mode
                {
                    *approve = !*approve;
                } else if let InputMode::RespondDurableDecision { action_index, .. } =
                    &mut self.input_mode
                {
                    *action_index = (*action_index + 3) % 4;
                }
            }
            KeyCode::Right => {
                if let InputMode::AuthorTodo {
                    priority_index,
                    active_field,
                    ..
                } = &mut self.input_mode
                    && *active_field == 2
                {
                    *priority_index = (*priority_index + 1) % ALLOWED_TODO_PRIORITIES.len();
                } else if let InputMode::ConfirmDeliveryApproval { decision_index, .. } =
                    &mut self.input_mode
                {
                    *decision_index = (*decision_index + 1) % 4;
                } else if let InputMode::ConfirmRollbackAdmission { approve, .. } =
                    &mut self.input_mode
                {
                    *approve = !*approve;
                } else if let InputMode::RespondDurableDecision { action_index, .. } =
                    &mut self.input_mode
                {
                    *action_index = (*action_index + 1) % 4;
                }
            }
            KeyCode::Enter => {
                let mode = std::mem::take(&mut self.input_mode);
                let receipt = match mode {
                    InputMode::ComposeIntent { buffer } => {
                        let req = ContextualRequest::governed_change(
                            buffer,
                            self.selection_context.clone(),
                        );
                        guarded.submit_contextual_request(repo, &req)
                    }
                    InputMode::AuthorTodo {
                        title,
                        description,
                        priority_index,
                        ..
                    } => {
                        let priority = ALLOWED_TODO_PRIORITIES
                            .get(priority_index)
                            .copied()
                            .unwrap_or("medium");
                        let mut draft = DecapodTodoDraft::new(title).with_priority(priority);
                        if !description.trim().is_empty() {
                            draft = draft.with_description(description);
                        }
                        let _ = self.author_todo(repo, &draft);
                        return;
                    }
                    InputMode::ConfirmSdlcTodo { draft, .. } => {
                        let _ = self.author_todo(repo, &draft);
                        return;
                    }
                    InputMode::ConfirmDeliveryApproval {
                        commit_sha,
                        decision_index,
                        ..
                    } => {
                        let decision = match decision_index {
                            0 => DeliveryApprovalDecision::ScopedApprove,
                            1 => DeliveryApprovalDecision::AutonomousContinue,
                            2 => DeliveryApprovalDecision::Hold,
                            _ => DeliveryApprovalDecision::Reject,
                        };
                        let actor = self.actor.clone();
                        let mode = self.request_mode;
                        let now = now_iso8601();
                        if let Some(fleet) = self.fleet_portfolio.as_mut()
                            && let Some(req) = fleet
                                .delivery_approvals
                                .get_mut(self.fleet_selected_approval)
                        {
                            match route_scoped_delivery_approval(
                                req,
                                mode,
                                decision,
                                &commit_sha,
                                &actor,
                                &now,
                            ) {
                                Ok(audit) => {
                                    let msg = format!(
                                        "Routed {} for {}@{} (audit={}, grants_validation_readiness=false)",
                                        decision.as_str(),
                                        audit.repo_id,
                                        audit.commit_sha.chars().take(7).collect::<String>(),
                                        audit.audit_receipt_id,
                                    );
                                    fleet.audit_receipts.push(audit);
                                    self.status_notice = Some(msg);
                                }
                                Err(err) => {
                                    self.status_notice =
                                        Some(format!("Delivery approval blocked: {err}"));
                                }
                            }
                        }
                        return;
                    }
                    InputMode::ConfirmRepoFanOut { title, .. } => {
                        let actor = self.actor.clone();
                        let mode = self.request_mode;
                        let bin = self.decapod_bin.clone();
                        if let Some(fleet) = self.fleet_portfolio.as_mut() {
                            let targets: Vec<RepoFanOutTarget> = fleet
                                .group
                                .repos
                                .iter()
                                .filter_map(|m| {
                                    let root = m.local_path.clone()?;
                                    let rev = m
                                        .watermark
                                        .as_ref()
                                        .map(|w| w.commit_sha.clone())
                                        .unwrap_or_else(|| "HEAD".to_string());
                                    Some(RepoFanOutTarget {
                                        repo_id: m.canonical_repo.clone(),
                                        repo_root: root,
                                        subject_rev: rev,
                                        draft: DecapodTodoDraft::new(title.clone())
                                            .with_priority("high")
                                            .with_tags("fleet-fanout"),
                                    })
                                })
                                .collect();
                            match fan_out_governed_todos(
                                &targets,
                                mode,
                                true,
                                &actor,
                                bin.as_deref(),
                            ) {
                                Ok(report) => {
                                    self.status_notice = Some(format!(
                                        "Per-repo fan-out batch {}: ok={} failed={} (independent ActionReceiptAck per repo)",
                                        report.correlation_batch_id,
                                        report.succeeded_count,
                                        report.failed_count,
                                    ));
                                    fleet.fan_out_reports.push(report);
                                }
                                Err(err) => {
                                    self.status_notice =
                                        Some(format!("Per-repo fan-out blocked: {err}"));
                                }
                            }
                        }
                        return;
                    }
                    InputMode::ConfirmReviewDisposition {
                        kind_index,
                        target_ref,
                        note,
                        ..
                    } => {
                        let disposition = match kind_index {
                            0 => ReviewDispositionKind::Approve { note },
                            1 => ReviewDispositionKind::RequestRevisionOrCounterexample {
                                target_ref,
                                note,
                            },
                            _ => ReviewDispositionKind::Escalate {
                                reason_code: if target_ref.trim().is_empty() {
                                    "REVIEW_ESCALATION".to_string()
                                } else {
                                    target_ref
                                },
                                note,
                            },
                        };
                        let actor = self.actor.clone();
                        let mode = self.request_mode;
                        let bin = self.decapod_bin.clone();
                        if let Some(wb) = self.pr_workbench.as_mut() {
                            match wb.record_disposition(
                                mode,
                                disposition,
                                &actor,
                                Some(repo),
                                bin.as_deref(),
                            ) {
                                Ok(rcpt) => {
                                    self.status_notice = Some(format!(
                                        "Review disposition {} recorded (receipt={}, grants_merge_authority=false)",
                                        rcpt.disposition.text_badge(),
                                        rcpt.receipt_id,
                                    ));
                                }
                                Err(err) => {
                                    self.status_notice =
                                        Some(format!("Review disposition blocked: {err}"));
                                }
                            }
                        }
                        return;
                    }
                    InputMode::ConfirmRollbackAdmission { approve, .. } => {
                        let actor = self.actor.clone();
                        let mode = self.request_mode;
                        let now = now_iso8601();
                        if let Some(wr) = self.warroom.as_mut()
                            && let Some(prompt) = wr.rollback_prompt.as_mut()
                        {
                            match confirm_rollback_admission(prompt, mode, approve, &actor, &now) {
                                Ok(rcpt) => {
                                    self.status_notice = Some(format!(
                                        "Rollback admission {} recorded (receipt={}, readback_required=true)",
                                        rcpt.admission_status.text_badge(),
                                        rcpt.receipt_id,
                                    ));
                                    wr.rollback_receipts.push(rcpt);
                                }
                                Err(err) => {
                                    self.status_notice =
                                        Some(format!("Rollback admission blocked: {err}"));
                                }
                            }
                        }
                        return;
                    }
                    InputMode::CaptureWarRoomNote { buffer } => {
                        if let Some(wr) = self.warroom.as_mut() {
                            match wr.capture_postmortem_note(&buffer) {
                                Ok(()) => {
                                    self.status_notice = Some(
                                        "Live postmortem note captured (redacted) into War-Room timeline"
                                            .to_string(),
                                    );
                                }
                                Err(err) => {
                                    self.status_notice = Some(format!("Note rejected: {err}"));
                                }
                            }
                        }
                        return;
                    }
                    InputMode::ContextualPrompt {
                        mode: req_mode,
                        buffer,
                        scope_paths,
                        ..
                    } => {
                        let paths: Vec<String> = scope_paths
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                        let scope = SelectionScope::default().with_paths(paths);
                        if let Some(ctx) = self.selection_context.as_mut() {
                            ctx.scope = scope.clone();
                        }
                        let req = match req_mode {
                            RequestMode::ReadOnly => {
                                ContextualRequest::read_only(buffer, self.selection_context.clone())
                                    .with_scope_override(scope)
                            }
                            RequestMode::GovernedChange => ContextualRequest::governed_change(
                                buffer,
                                self.selection_context.clone(),
                            )
                            .with_scope_override(scope),
                        };
                        guarded.submit_contextual_request(repo, &req)
                    }
                    InputMode::ReplyMessage { run_id, buffer } => {
                        let mut corr = self.current_correlation(
                            Some(next_request_id()),
                            Some(format!("run:{run_id}")),
                        );
                        corr.run_id = Some(run_id.clone());
                        guarded
                            .send_message_correlated(repo, &run_id, &buffer, &corr)
                            .with_correlation(&corr)
                    }
                    InputMode::ConfirmCancel { run_id } => {
                        let mut corr = self.current_correlation(
                            Some(next_request_id()),
                            Some(format!("run:{run_id}")),
                        );
                        corr.run_id = Some(run_id.clone());
                        let receipt = guarded
                            .cancel_run_correlated(repo, &run_id, &corr)
                            .with_correlation(&corr);
                        self.register_dispatched_action(
                            &receipt,
                            ActionOperation::Cancel,
                            &corr,
                            None,
                        );
                        receipt
                    }
                    InputMode::ConfirmPause { run_id } => {
                        let mut corr = self.current_correlation(
                            Some(next_request_id()),
                            Some(format!("run:{run_id}")),
                        );
                        corr.run_id = Some(run_id.clone());
                        let receipt = guarded
                            .pause_run_correlated(repo, &run_id, &corr)
                            .with_correlation(&corr);
                        self.register_dispatched_action(
                            &receipt,
                            ActionOperation::Pause,
                            &corr,
                            None,
                        );
                        receipt
                    }
                    InputMode::ConfirmHandoff {
                        run_id,
                        handoff_id,
                        accept,
                        comment,
                    } => {
                        let opt = if comment.trim().is_empty() {
                            None
                        } else {
                            Some(comment.as_str())
                        };
                        let mut corr = self.current_correlation(
                            Some(next_request_id()),
                            Some(format!("handoff:{handoff_id}")),
                        );
                        corr.run_id = Some(run_id.clone());
                        let (receipt, op) = if accept {
                            (
                                guarded
                                    .handoff_accept_correlated(
                                        repo,
                                        &run_id,
                                        &handoff_id,
                                        opt,
                                        &corr,
                                    )
                                    .with_correlation(&corr),
                                ActionOperation::HandoffAccept,
                            )
                        } else {
                            (
                                guarded
                                    .handoff_reject_correlated(
                                        repo,
                                        &run_id,
                                        &handoff_id,
                                        opt,
                                        &corr,
                                    )
                                    .with_correlation(&corr),
                                ActionOperation::HandoffReject,
                            )
                        };
                        self.register_dispatched_action(&receipt, op, &corr, Some(handoff_id));
                        receipt
                    }
                    InputMode::ResumeRun { run_id, buffer } => {
                        let opt = if buffer.trim().is_empty() {
                            None
                        } else {
                            Some(buffer.as_str())
                        };
                        let mut corr = self.current_correlation(
                            Some(next_request_id()),
                            Some(format!("run:{run_id}")),
                        );
                        corr.run_id = Some(run_id.clone());
                        let receipt = guarded
                            .resume_run_correlated(repo, &run_id, opt, &corr)
                            .with_correlation(&corr);
                        self.register_dispatched_action(
                            &receipt,
                            ActionOperation::Resume,
                            &corr,
                            None,
                        );
                        receipt
                    }
                    InputMode::RespondDurableDecision {
                        decision_id,
                        action_index,
                        rationale,
                        ..
                    } => {
                        let Some(path) = self.durable_decisions_path.clone() else {
                            self.status_notice = Some(
                                "No --decisions-file configured for locked decision response"
                                    .to_string(),
                            );
                            return;
                        };
                        let now = now_iso8601();
                        let report = match action_index {
                            0 | 1 | 3 => {
                                let kind = if action_index == 3 {
                                    HumanDecisionResponseKind::Deny
                                } else {
                                    HumanDecisionResponseKind::Approve
                                };
                                respond_to_durable_decision_live(LiveDecisionRespondRequest {
                                    decisions_path: &path,
                                    repo_root: repo,
                                    decapod_bin: self.decapod_bin.as_deref(),
                                    decision_id: &decision_id,
                                    response_id: None,
                                    decision_revision: None,
                                    repo_id: None,
                                    task_id: None,
                                    subject_rev: None,
                                    actor: &self.actor,
                                    grant_id: None,
                                    grant_active: true,
                                    kind,
                                    rationale: if rationale.trim().is_empty() {
                                        "Recorded via Amnion TUI"
                                    } else {
                                        rationale.trim()
                                    },
                                    expected_task_generation: None,
                                    handoff_summary: None,
                                    open_checks: &[],
                                    now: &now,
                                    admit_resume: action_index == 0,
                                })
                            }
                            _ => admit_durable_decision_resume_live(LiveDecisionResumeRequest {
                                decisions_path: &path,
                                repo_root: repo,
                                decapod_bin: self.decapod_bin.as_deref(),
                                decision_id: &decision_id,
                                repo_id: None,
                                task_id: None,
                                subject_rev: None,
                                grant_id: None,
                                grant_active: true,
                                expected_task_generation: None,
                                handoff_summary: None,
                                open_checks: &[],
                                now: &now,
                            }),
                        };
                        self.status_notice = Some(format!(
                            "{} {} ({}) — {}",
                            if report.admitted {
                                "[ADMITTED]"
                            } else {
                                "[REJECTED]"
                            },
                            report.native_resume_status.text_badge(),
                            report.action_taken,
                            report.diagnostic,
                        ));
                        self.last_decision_action = Some(report);
                        self.reload_durable_decisions_readonly();
                        return;
                    }
                    InputMode::Normal => return,
                };
                self.record_receipt(receipt);
            }
            KeyCode::Backspace => match &mut self.input_mode {
                InputMode::ComposeIntent { buffer }
                | InputMode::ReplyMessage { buffer, .. }
                | InputMode::ResumeRun { buffer, .. }
                | InputMode::CaptureWarRoomNote { buffer } => {
                    buffer.pop();
                }
                InputMode::ConfirmRepoFanOut { title, .. } => {
                    title.pop();
                }
                InputMode::ConfirmReviewDisposition {
                    target_ref,
                    note,
                    active_field,
                    ..
                } => {
                    if *active_field == 0 {
                        target_ref.pop();
                    } else {
                        note.pop();
                    }
                }
                InputMode::ContextualPrompt {
                    buffer,
                    scope_paths,
                    editing_scope,
                    ..
                } => {
                    if *editing_scope {
                        scope_paths.pop();
                    } else {
                        buffer.pop();
                    }
                }
                InputMode::AuthorTodo {
                    title,
                    description,
                    active_field,
                    ..
                } => match *active_field {
                    0 => {
                        title.pop();
                    }
                    1 => {
                        description.pop();
                    }
                    _ => {}
                },
                InputMode::ConfirmHandoff { comment, .. } => {
                    comment.pop();
                }
                InputMode::RespondDurableDecision { rationale, .. } => {
                    rationale.pop();
                }
                InputMode::ConfirmCancel { .. }
                | InputMode::ConfirmPause { .. }
                | InputMode::ConfirmSdlcTodo { .. }
                | InputMode::ConfirmDeliveryApproval { .. }
                | InputMode::ConfirmRollbackAdmission { .. }
                | InputMode::Normal => {}
            },
            KeyCode::Char(ch) => match &mut self.input_mode {
                InputMode::ComposeIntent { buffer }
                | InputMode::ReplyMessage { buffer, .. }
                | InputMode::ResumeRun { buffer, .. }
                | InputMode::CaptureWarRoomNote { buffer } => {
                    buffer.push(ch);
                }
                InputMode::ConfirmRepoFanOut { title, .. } => {
                    title.push(ch);
                }
                InputMode::ConfirmReviewDisposition {
                    target_ref,
                    note,
                    active_field,
                    ..
                } => {
                    if *active_field == 0 {
                        target_ref.push(ch);
                    } else {
                        note.push(ch);
                    }
                }
                InputMode::ConfirmDeliveryApproval { decision_index, .. } if ch == ' ' => {
                    *decision_index = (*decision_index + 1) % 4;
                }
                InputMode::ConfirmRollbackAdmission { approve, .. } if ch == ' ' => {
                    *approve = !*approve;
                }
                InputMode::ContextualPrompt {
                    buffer,
                    scope_paths,
                    editing_scope,
                    ..
                } => {
                    if *editing_scope {
                        scope_paths.push(ch);
                    } else {
                        buffer.push(ch);
                    }
                }
                InputMode::AuthorTodo {
                    title,
                    description,
                    priority_index,
                    active_field,
                } => match *active_field {
                    0 => title.push(ch),
                    1 => description.push(ch),
                    2 if ch == ' ' => {
                        *priority_index = (*priority_index + 1) % ALLOWED_TODO_PRIORITIES.len();
                    }
                    _ => {}
                },
                InputMode::ConfirmHandoff { comment, .. } => {
                    comment.push(ch);
                }
                InputMode::RespondDurableDecision { rationale, .. } => {
                    rationale.push(ch);
                }
                InputMode::ConfirmCancel { .. }
                | InputMode::ConfirmPause { .. }
                | InputMode::ConfirmSdlcTodo { .. }
                | InputMode::ConfirmDeliveryApproval { .. }
                | InputMode::ConfirmRollbackAdmission { .. }
                | InputMode::Normal => {}
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::ReceiptState;
    use crate::projection::{Attention, IntentStatus, Reducer};
    use crate::{events::now_iso8601, fixtures};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use tempfile::tempdir;

    struct AckRouter;
    impl ActionRouter for AckRouter {
        fn submit_intent(&self, _repo: &Path, prompt: &str) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-1".to_string(),
                action_kind: "submit_intent".to_string(),
                intent_id: None,
                run_id: None,
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: format!("queued: {prompt}"),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn send_message(&self, _repo: &Path, run_id: &str, _message: &str) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-3".to_string(),
                action_kind: "send_message".to_string(),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "sent".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn cancel_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-4".to_string(),
                action_kind: "cancel_run".to_string(),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "cancel requested".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn pause_run(&self, _repo: &Path, run_id: &str) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-6".to_string(),
                action_kind: "pause_run".to_string(),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "pause requested".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn resume_run(&self, _repo: &Path, run_id: &str, _message: Option<&str>) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-5".to_string(),
                action_kind: "resume_run".to_string(),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                session_id: None,
                work_unit_id: None,
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "resume requested".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn handoff_accept(
            &self,
            _repo: &Path,
            run_id: &str,
            handoff_id: &str,
            _comment: Option<&str>,
        ) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-7".to_string(),
                action_kind: "handoff_accept".to_string(),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                session_id: None,
                work_unit_id: None,
                decision_id: Some(handoff_id.to_string()),
                state: ReceiptState::Acknowledged,
                message: "handoff accept requested".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn handoff_reject(
            &self,
            _repo: &Path,
            run_id: &str,
            handoff_id: &str,
            _comment: Option<&str>,
        ) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-8".to_string(),
                action_kind: "handoff_reject".to_string(),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                session_id: None,
                work_unit_id: None,
                decision_id: Some(handoff_id.to_string()),
                state: ReceiptState::Acknowledged,
                message: "handoff reject requested".to_string(),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
    }

    #[test]
    fn controls_change_only_local_view_state() {
        let state = Reducer::new().reduce(fixtures::events_for(
            fixtures::FixtureScenario::ActiveHealthy,
        ));
        let before = state.projections();
        let mut app = App::new(before.clone());
        app.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(app.verbosity, Verbosity::Summary);
        assert!(app.detail_open);
        assert_eq!(app.selected_projection(), Some(&before[0]));
    }

    #[test]
    fn quiet_mode_keeps_blocking_activity_visible() {
        let state = Reducer::new().reduce(fixtures::events_for(
            fixtures::FixtureScenario::ValidationFailure,
        ));
        let app = App::new(state.projections());
        assert!(
            app.visible_activity()
                .iter()
                .any(|activity| activity.text.contains("failed"))
        );
    }

    #[test]
    fn optional_pause_control_records_receipt_without_optimistically_mutating_projection() {
        let state = Reducer::new().reduce(fixtures::events_for(
            fixtures::FixtureScenario::AutonomousRepair,
        ));
        let mut app = App::new(state.projections());
        let router = AckRouter;

        // Default ReadOnly mode must block pause mutation locally until switched.
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
        assert_eq!(app.input_mode, InputMode::Normal);
        assert_eq!(app.action_receipts.len(), 1);
        assert_eq!(app.action_receipts[0].state, ReceiptState::Rejected);

        // Mandatory approval keys 'a' and 'x' no longer open any approval modal!
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
        assert_eq!(app.request_mode, RequestMode::GovernedChange);
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
        assert_eq!(app.input_mode, InputMode::Normal);

        // Optional pause ('p' + Enter) submits non-authoritative receipt without mutating projection.
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
        assert!(matches!(app.input_mode, InputMode::ConfirmPause { .. }));
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &router,
            Path::new("."),
        );

        assert_eq!(app.input_mode, InputMode::Normal);
        assert_eq!(app.action_receipts.len(), 2);
        assert_eq!(app.action_receipts[1].state, ReceiptState::Acknowledged);
        assert!(!app.action_receipts[1].authoritative);

        // CRITICAL: projection must STILL be AutonomousRepair until canonical Decapod event arrives!
        let proj = app.selected_projection().expect("projection");
        assert_eq!(proj.status, IntentStatus::AutonomousRepair);
        assert_eq!(proj.attention, Attention::None);
    }

    #[test]
    fn ui_preferences_roundtrip_restores_selection_and_tab_after_restart() {
        let dir = tempdir().expect("tempdir");
        let prefs_path = dir.path().join("ui-state.json");
        let state = Reducer::new().reduce(fixtures::demo_events());
        let mut app = App::new(state.projections());
        app.next_intent();
        app.next_intent();
        app.handle_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
        app.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE));
        let chosen_id = app.selected_projection().unwrap().intent_id.clone();

        app.to_preferences().save_to(&prefs_path).expect("save");

        // Simulate restart: replay fresh projections and reload ephemeral UI prefs.
        let replayed = Reducer::new().reduce(fixtures::demo_events());
        let mut restored = App::new(replayed.projections());
        let loaded = UiPreferences::load_from(&prefs_path).expect("load");
        restored.apply_preferences(&loaded);

        assert_eq!(restored.selected_projection().unwrap().intent_id, chosen_id);
        assert_eq!(restored.active_tab, DetailTab::Validation);
        assert_eq!(restored.verbosity, Verbosity::Summary);
    }
}
