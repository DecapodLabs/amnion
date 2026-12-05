use crate::events::{
    SourceEvent, SourceFreshness, SourceType, parse_iso8601_unix_seconds, timestamp_is_plausible,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_RECENT_ACTIVITY: usize = 30;
const MAX_OBSERVED_EVENTS: usize = 256;
const MAX_CONVERSATION_TURNS: usize = 128;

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
            Self::WaitingApproval => "Waiting for approval",
            Self::Blocked => "Blocked",
            Self::Interrupted => "Interrupted",
            Self::Failed => "Failed",
            Self::ProofPending => "Proof pending",
            Self::WaitingForEvidence => "Ready observed; evidence missing",
            Self::ReadyForReview => "Ready for review",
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
    Responded,
}

impl DecisionState {
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Pending | Self::ObservedGranted)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ObservedGranted => "observed-granted (unconfirmed)",
            Self::ObservedDenied => "observed-denied",
            Self::Granted => "granted (Decapod)",
            Self::Denied => "denied (Decapod)",
            Self::Responded => "responded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDecision {
    pub decision_id: String,
    pub decision_kind: String,
    pub reason: String,
    pub options: Vec<String>,
    pub requested_at: String,
    pub state: DecisionState,
    pub comment: Option<String>,
    pub source: SourceType,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentProjection {
    pub intent_id: String,
    pub title: Option<String>,
    pub status: IntentStatus,
    pub attention: Attention,
    pub authority: AuthorityState,
    pub freshness: SourceFreshness,
    pub branch: Option<String>,
    pub transport: Option<String>,
    pub commit_sha: Option<String>,
    pub custody: Custody,
    pub validation_history: Vec<ValidationAttempt>,
    pub denied_actions: Vec<DeniedAction>,
    pub conversation: Vec<ConversationTurn>,
    pub pending_decisions: Vec<PendingDecision>,
    pub events: Vec<ObservedEvent>,
    pub unknown_events: Vec<ObservedEvent>,
    pub diagnostics: Vec<String>,
    pub recent_activity: Vec<Activity>,
}

impl IntentProjection {
    fn new(intent_id: String) -> Self {
        Self {
            intent_id,
            title: None,
            status: IntentStatus::Unknown,
            attention: Attention::None,
            authority: AuthorityState::NotProvided,
            freshness: SourceFreshness::Unknown,
            branch: None,
            transport: None,
            commit_sha: None,
            custody: Custody::default(),
            validation_history: Vec::new(),
            denied_actions: Vec::new(),
            conversation: Vec::new(),
            pending_decisions: Vec::new(),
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
            && self.authority == AuthorityState::Confirmed
            && !self.has_open_decision()
            && self.attention == Attention::None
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
}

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
                    .or_else(|| event.payload_string("rule"));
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
            "approval.requested" => {
                let decision_id = event
                    .payload_string("decision_id")
                    .or_else(|| event.payload_string("approval_id"))
                    .or_else(|| event.payload_string("interlock_id"))
                    .unwrap_or_else(|| event.event_id.clone());
                let decision_kind = event
                    .payload_string("decision_kind")
                    .or_else(|| event.payload_string("kind"))
                    .unwrap_or_else(|| "approval".to_string());
                let reason = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("prompt"))
                    .unwrap_or_else(|| "Human approval required".to_string());
                let mut options = event.payload_strings("options");
                if options.is_empty() {
                    options = vec!["approve".to_string(), "deny".to_string()];
                }
                let comment = event.payload_string("comment");

                push_approval(
                    projection,
                    ApprovalReference {
                        id: decision_id.clone(),
                        state: "requested".to_string(),
                        source: event.source_type.clone(),
                    },
                );
                upsert_pending_decision(
                    projection,
                    PendingDecision {
                        decision_id,
                        decision_kind,
                        reason: reason.clone(),
                        options,
                        requested_at: event.source_timestamp.clone(),
                        state: DecisionState::Pending,
                        comment,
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
            "approval.granted" | "approval.denied" => {
                handle_approval_resolution(projection, &event, is_decapod);
            }
            "blocked" | "interlock.encountered" => {
                let cause = event
                    .payload_string("reason")
                    .or_else(|| event.payload_string("cause"))
                    .unwrap_or_else(|| "Blocker cause not provided".to_string());
                projection.custody.blockers.push(Blocker {
                    reference: event.payload_string("blocker_id"),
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
                add_activity(projection, &event, &format!("Interrupted: {reason}"), true);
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
            "ready" | "run.ready" => {
                handle_ready_event(projection, &event, is_decapod);
            }
            "handoff.requested" | "handoff.accepted" | "handoff.rejected" => {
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
        "ready" | "ready_for_review" => {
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
    let state_label = event
        .event_type
        .strip_prefix("approval.")
        .unwrap_or("observed");
    let target_id = event
        .payload_string("decision_id")
        .or_else(|| event.payload_string("approval_id"))
        .or_else(|| event.payload_string("interlock_id"));
    let comment = event
        .payload_string("comment")
        .or_else(|| event.payload_string("reason"));

    if let Some(approval) = match target_id.as_deref() {
        Some(id) => projection
            .custody
            .approvals
            .iter_mut()
            .find(|existing| existing.id == id),
        None => projection.custody.approvals.last_mut(),
    } {
        approval.state = state_label.to_string();
        if is_decapod {
            approval.source = SourceType::Decapod;
        }
    }

    let decision_match = match target_id.as_deref() {
        Some(id) => projection
            .pending_decisions
            .iter_mut()
            .find(|existing| existing.decision_id == id),
        None => projection
            .pending_decisions
            .iter_mut()
            .rev()
            .find(|existing| existing.state.is_open()),
    };

    if let Some(decision) = decision_match {
        if comment.is_some() {
            decision.comment = comment.clone();
        }
        decision.state = match (is_decapod, state_label) {
            (true, "granted") => DecisionState::Granted,
            (true, "denied") => DecisionState::Denied,
            (false, "granted") => DecisionState::ObservedGranted,
            (false, "denied") => DecisionState::ObservedDenied,
            _ => DecisionState::Responded,
        };
    }

    add_activity(projection, event, &format!("Approval {state_label}"), true);
    if !is_decapod {
        projection.diagnostics.push(format!(
            "{} is a local observation and cannot grant authority",
            event.event_id
        ));
        if state_label == "denied" {
            projection.status = IntentStatus::Blocked;
            projection.attention = Attention::Blocked;
        }
    } else if state_label == "granted" {
        if !projection.has_open_decision() {
            projection.attention = Attention::None;
            if projection.status == IntentStatus::WaitingApproval {
                projection.status = IntentStatus::Working;
            }
        }
    } else if state_label == "denied" {
        projection.status = IntentStatus::Blocked;
        projection.attention = Attention::Blocked;
        if let Some(reason) = comment {
            projection.custody.blockers.push(Blocker {
                reference: target_id,
                cause: format!("Approval denied: {reason}"),
            });
        }
    }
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
        && projection.custody.proof.source == Some(SourceType::Decapod);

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
    if let Some(branch) = event.payload_string("branch") {
        projection.branch = Some(branch);
    }
    if let Some(commit_sha) = event
        .payload_string("commit_sha")
        .or_else(|| event.payload_string("head_sha"))
    {
        projection.commit_sha = Some(commit_sha);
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

    if decapod_validation
        && decapod_proof
        && projection.authority == AuthorityState::Confirmed
        && !projection.has_open_decision()
        && !matches!(
            projection.status,
            IntentStatus::HandedOff | IntentStatus::Interrupted | IntentStatus::Blocked
        )
    {
        projection.status = IntentStatus::ReadyForReview;
        projection.attention = Attention::None;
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
