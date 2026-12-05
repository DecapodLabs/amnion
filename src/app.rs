use crate::actions::{ActionReceipt, ActionRouter, DecisionAction, ReadOnlyActionRouter};
use crate::events::SourceFreshness;
use crate::projection::{Activity, IntentProjection};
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
}

impl DetailTab {
    pub fn all() -> [Self; 5] {
        [
            Self::Summary,
            Self::Conversation,
            Self::Workspace,
            Self::Validation,
            Self::Events,
        ]
    }

    pub fn number(self) -> u8 {
        match self {
            Self::Summary => 1,
            Self::Conversation => 2,
            Self::Workspace => 3,
            Self::Validation => 4,
            Self::Events => 5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Summary => "Summary",
            Self::Conversation => "Conversation",
            Self::Workspace => "Workspace",
            Self::Validation => "Validation",
            Self::Events => "Events",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Summary => Self::Conversation,
            Self::Conversation => Self::Workspace,
            Self::Workspace => Self::Validation,
            Self::Validation => Self::Events,
            Self::Events => Self::Summary,
        }
    }

    pub fn previous(self) -> Self {
        match self {
            Self::Summary => Self::Events,
            Self::Conversation => Self::Summary,
            Self::Workspace => Self::Conversation,
            Self::Validation => Self::Workspace,
            Self::Events => Self::Validation,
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
    ConfirmDecision {
        decision_id: String,
        run_id: String,
        action: DecisionAction,
        comment: String,
    },
    ReplyMessage {
        run_id: String,
        decision_id: Option<String>,
        buffer: String,
    },
    ConfirmCancel {
        run_id: String,
    },
    ResumeRun {
        run_id: String,
        buffer: String,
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

#[derive(Debug)]
pub struct App {
    projections: Vec<IntentProjection>,
    selected: usize,
    pub detail_scroll: u16,
    pub detail_open: bool,
    pub active_tab: DetailTab,
    pub verbosity: Verbosity,
    pub monochrome: bool,
    pub input_mode: InputMode,
    pub action_receipts: Vec<ActionReceipt>,
    pub source_label: String,
    pub pincher_freshness: SourceFreshness,
    pub decapod_freshness: SourceFreshness,
    pub status_notice: Option<String>,
    pub should_quit: bool,
}

impl App {
    pub fn new(mut projections: Vec<IntentProjection>) -> Self {
        projections.sort_by(|left, right| left.intent_id.cmp(&right.intent_id));
        Self {
            projections,
            selected: 0,
            detail_scroll: 0,
            detail_open: false,
            active_tab: DetailTab::Summary,
            verbosity: Verbosity::Quiet,
            monochrome: std::env::var_os("NO_COLOR").is_some(),
            input_mode: InputMode::Normal,
            action_receipts: Vec::new(),
            source_label: "fixture/replay".to_string(),
            pincher_freshness: SourceFreshness::Unknown,
            decapod_freshness: SourceFreshness::Unknown,
            status_notice: None,
            should_quit: false,
        }
    }

    pub fn set_monochrome(&mut self, monochrome: bool) {
        self.monochrome = monochrome;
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
        }
    }

    pub fn previous_intent(&mut self) {
        if !self.projections.is_empty() {
            self.selected = self
                .selected
                .checked_sub(1)
                .unwrap_or(self.projections.len() - 1);
            self.detail_scroll = 0;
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
            KeyCode::Down | KeyCode::Char('j') => self.next_intent(),
            KeyCode::Up | KeyCode::Char('k') => self.previous_intent(),
            KeyCode::Enter | KeyCode::Char('d') => {
                self.detail_open = !self.detail_open;
                self.detail_scroll = 0;
            }
            KeyCode::Char('v') => self.verbosity = self.verbosity.next(),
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
            KeyCode::Char('n') => {
                self.input_mode = InputMode::ComposeIntent {
                    buffer: String::new(),
                };
            }
            KeyCode::Char('a') => self.open_decision_modal(DecisionAction::Approve),
            KeyCode::Char('x') => self.open_decision_modal(DecisionAction::Deny),
            KeyCode::Char('r') => {
                if let Some(proj) = self.selected_projection() {
                    if let Some(run_id) = proj.custody.run_id.clone() {
                        let decision_id = proj.first_open_decision().map(|d| d.decision_id.clone());
                        self.input_mode = InputMode::ReplyMessage {
                            run_id,
                            decision_id,
                            buffer: String::new(),
                        };
                    } else {
                        self.status_notice =
                            Some("Selected intent has no active run_id to reply to".to_string());
                    }
                }
            }
            KeyCode::Char('c') => {
                if let Some(proj) = self.selected_projection() {
                    if let Some(run_id) = proj.custody.run_id.clone() {
                        self.input_mode = InputMode::ConfirmCancel { run_id };
                    } else {
                        self.status_notice =
                            Some("Selected intent has no active run_id to cancel".to_string());
                    }
                }
            }
            KeyCode::Char('u') => {
                if let Some(proj) = self.selected_projection() {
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
            _ => {}
        }
    }

    fn open_decision_modal(&mut self, action: DecisionAction) {
        let Some(proj) = self.selected_projection() else {
            self.status_notice = Some("No intent selected".to_string());
            return;
        };
        let Some(decision) = proj.first_open_decision() else {
            self.status_notice = Some("No pending decision on selected intent".to_string());
            return;
        };
        let run_id = proj
            .custody
            .run_id
            .clone()
            .unwrap_or_else(|| proj.intent_id.clone());
        self.input_mode = InputMode::ConfirmDecision {
            decision_id: decision.decision_id.clone(),
            run_id,
            action,
            comment: String::new(),
        };
    }

    fn handle_modal_key(&mut self, key: KeyEvent, router: &dyn ActionRouter, repo: &Path) {
        match key.code {
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
                self.status_notice = Some("Cancelled".to_string());
            }
            KeyCode::Enter => {
                let mode = std::mem::take(&mut self.input_mode);
                let receipt = match mode {
                    InputMode::ComposeIntent { buffer } => router.submit_intent(repo, &buffer),
                    InputMode::ConfirmDecision {
                        decision_id,
                        run_id,
                        action,
                        comment,
                    } => {
                        let opt = if comment.trim().is_empty() {
                            None
                        } else {
                            Some(comment.as_str())
                        };
                        router.decide(repo, &run_id, &decision_id, action, opt)
                    }
                    InputMode::ReplyMessage {
                        run_id,
                        decision_id,
                        buffer,
                    } => {
                        if let Some(dec_id) = decision_id {
                            router.decide(
                                repo,
                                &run_id,
                                &dec_id,
                                DecisionAction::Respond,
                                Some(&buffer),
                            )
                        } else {
                            router.send_message(repo, &run_id, &buffer)
                        }
                    }
                    InputMode::ConfirmCancel { run_id } => router.cancel_run(repo, &run_id),
                    InputMode::ResumeRun { run_id, buffer } => {
                        let opt = if buffer.trim().is_empty() {
                            None
                        } else {
                            Some(buffer.as_str())
                        };
                        router.resume_run(repo, &run_id, opt)
                    }
                    InputMode::Normal => return,
                };
                self.record_receipt(receipt);
            }
            KeyCode::Backspace => match &mut self.input_mode {
                InputMode::ComposeIntent { buffer }
                | InputMode::ReplyMessage { buffer, .. }
                | InputMode::ResumeRun { buffer, .. } => {
                    buffer.pop();
                }
                InputMode::ConfirmDecision { comment, .. } => {
                    comment.pop();
                }
                InputMode::ConfirmCancel { .. } | InputMode::Normal => {}
            },
            KeyCode::Char(ch) => match &mut self.input_mode {
                InputMode::ComposeIntent { buffer }
                | InputMode::ReplyMessage { buffer, .. }
                | InputMode::ResumeRun { buffer, .. } => {
                    buffer.push(ch);
                }
                InputMode::ConfirmDecision { comment, .. } => {
                    comment.push(ch);
                }
                InputMode::ConfirmCancel { .. } | InputMode::Normal => {}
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
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: format!("queued: {prompt}"),
                timestamp: now_iso8601(),
                authoritative: false,
            }
        }
        fn decide(
            &self,
            _repo: &Path,
            run_id: &str,
            decision_id: &str,
            action: DecisionAction,
            _comment: Option<&str>,
        ) -> ActionReceipt {
            ActionReceipt {
                request_id: "req-ack-2".to_string(),
                action_kind: format!("decide.{}", action.as_str()),
                intent_id: None,
                run_id: Some(run_id.to_string()),
                decision_id: Some(decision_id.to_string()),
                state: ReceiptState::Acknowledged,
                message: "decision forwarded to Pincher".to_string(),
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
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "cancel requested".to_string(),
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
                decision_id: None,
                state: ReceiptState::Acknowledged,
                message: "resume requested".to_string(),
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
    fn approving_decision_records_receipt_without_optimistically_mutating_projection() {
        let state = Reducer::new().reduce(fixtures::events_for(
            fixtures::FixtureScenario::AwaitingApproval,
        ));
        let mut app = App::new(state.projections());
        let router = AckRouter;

        // Open approval confirm modal with 'a' and submit with Enter.
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
            &router,
            Path::new("."),
        );
        assert!(matches!(app.input_mode, InputMode::ConfirmDecision { .. }));
        app.handle_key_with_router(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &router,
            Path::new("."),
        );

        assert_eq!(app.input_mode, InputMode::Normal);
        assert_eq!(app.action_receipts.len(), 1);
        assert_eq!(app.action_receipts[0].state, ReceiptState::Acknowledged);
        assert!(!app.action_receipts[0].authoritative);

        // CRITICAL: projection must STILL be WaitingApproval until authoritative event arrives!
        let proj = app.selected_projection().expect("projection");
        assert_eq!(proj.status, IntentStatus::WaitingApproval);
        assert_eq!(proj.attention, Attention::Approval);
        assert!(proj.has_open_decision());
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
