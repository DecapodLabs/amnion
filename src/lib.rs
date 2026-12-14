//! Amnion is a calm, foreground terminal projection client for Pincher and Decapod state.
//!
//! The projection layer is independent from terminal rendering and from Pincher
//! transports. Pincher owns execution and runtime events (`pincher.host.v1`);
//! Decapod owns authoritative governance truth; Amnion projects reconciled
//! session-native autonomous state (`autonomous_repair`,
//! `authoritative_pending_proof`, `denied_or_invalid_operation`,
//! `external_blocker`, `verified_delivery`) and routes optional human controls
//! without mandatory approval routing or fabricated authority.

pub mod actions;
pub mod app;
pub mod decapod_enrichment;
pub mod decapod_todo;
pub mod events;
pub mod fixtures;
pub mod pincher_adapter;
pub mod projection;
pub mod sources;
pub mod ui;

pub use actions::{
    ActionAckStatus, ActionCorrelation, ActionExecutor, ActionOperation, ActionReceipt,
    ActionReceiptAck, ActionRouter, ContextualRequest, DEFAULT_ACTION_TIMEOUT_MS,
    GuardedActionRouter, PendingAckLifecycle, PendingActionRequest, PincherActionRouter,
    ReceiptAckLedger, ReceiptAckOutcome, ReceiptAckRejection, ReceiptState,
};
pub use app::{App, DetailTab, InputMode, SavedWorkFocus, UiPreferences, Verbosity};
pub use decapod_enrichment::{
    DecapodEnrichmentAdapter, DecapodEnrichmentConfig, DecapodEnrichmentReport, DecapodSourceMode,
};
pub use decapod_todo::{
    ALLOWED_TODO_PRIORITIES, AuthoredDecapodTodo, DecapodBackendPosture, DecapodTodoDraft,
    DecapodTodoError, DecapodTodoList, DecapodTodoRecord, MAX_OPERATION_ID_LEN,
    MAX_TODO_DESCRIPTION_LEN, MAX_TODO_META_LEN, MAX_TODO_TITLE_LEN, ValidatedTodoDraft,
    agent_handoff_prompt, author_decapod_todo, build_todo_add_args, build_todo_list_args,
    detect_repo_backend, list_decapod_todos, list_decapod_todos_with_status,
    parse_repo_backend_from_toml, short_handoff_prompt,
};
pub use events::{
    AssessmentFindingRecord, COMPARISON_CONTEXT_SCHEMA_V1, ComparisonCitation, ComparisonContext,
    ComparisonContextError, ComparisonCoverage, ComparisonRole, ComparisonSubjectRef,
    ComparisonTurnRecord, ComparisonVerdictCompleteness, ContextRenewalRecord,
    EvidenceApplicability, EvidenceCompletionSummary, ObservationCoverageStatus,
    ObservationPublicationDisposition, ObservationPublicationState, PINCHER_HOST_SCHEMA_V1,
    ProgressDeltaKind, ProgressObservationKind, ProgressObservationRecord,
    ProviderErrorDisposition, ProviderErrorEvent, QuietActivityClass, RequestMode, RunModelBinding,
    SELECTION_CONTEXT_SCHEMA_V1, SelectionContext, SelectionContextError, SelectionEntityKind,
    SelectionProvenance, SelectionRevalidation, SelectionScope, SourceEvent, SourceFreshness,
    SourceType, VisualFunctionalObservation,
};
pub use pincher_adapter::{
    InitRepoRequest, InitRepoResponse, ModelCatalogEntry, ModelCatalogResponse, PincherClient,
    PincherClientError, PincherPollResult, PincherSourceAdapter, PincherSourceConfig,
    ProviderStatusSnapshot, ProviderUpdateRequest, canonical_repo_id,
};
pub use projection::{
    AttentionCategory, AttentionInbox, AttentionItem, AttentionKind, AttentionNotificationPolicy,
    AuthoritativeProofState, CanonicalValidationReceipt, ContractEvolutionEvent,
    ExternalBlockerRecord, IntentProjection, OperationalState, ProjectionEngine, ProvenanceSummary,
    Reducer, RunProjection, SessionSummary,
};
