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
pub mod ticket_intake;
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
    InquisitionRpcInputs, RpcOpOutcome, synthesize_inquisition_from_rpc_outputs,
};
pub use decapod_todo::{
    ALLOWED_TODO_PRIORITIES, AuthoredDecapodTodo, DecapodBackendPosture, DecapodTodoDraft,
    DecapodTodoError, DecapodTodoList, DecapodTodoRecord, LivingSpecProposalDraft,
    MAX_OPERATION_ID_LEN, MAX_TODO_DESCRIPTION_LEN, MAX_TODO_META_LEN, MAX_TODO_TITLE_LEN,
    POSTMORTEM_BUNDLE_SCHEMA_V1, PostmortemBundleV1, PostmortemHardeningPlan,
    PostmortemKnowledgeDraft, RegressionClaimDraft, SdlcEvidenceSelection, ValidatedTodoDraft,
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
    ProviderErrorDisposition, ProviderErrorEvent, QuietActivityClass, RequestMode, RevisionAnchor,
    RunModelBinding, SELECTION_CONTEXT_SCHEMA_V1, SelectionContext, SelectionContextError,
    SelectionEntityKind, SelectionProvenance, SelectionRevalidation, SelectionScope, SourceEvent,
    SourceFreshness, SourceType, VisualFunctionalObservation, is_canonical_sdlc_ref,
    redact_secrets,
};
pub use pincher_adapter::{
    InitRepoRequest, InitRepoResponse, ModelCatalogEntry, ModelCatalogResponse, PincherClient,
    PincherClientError, PincherPollResult, PincherSourceAdapter, PincherSourceConfig,
    ProviderStatusSnapshot, ProviderUpdateRequest, canonical_repo_id,
};
pub use projection::{
    AttentionCategory, AttentionInbox, AttentionItem, AttentionKind, AttentionNotificationPolicy,
    AuthoritativeProofState, BlastRadiusRing, CanonicalValidationReceipt, CbomBlocker,
    ComplianceControlFinding, ContractEvolutionEvent, CoverageProjection, DeliveryChainLink,
    DeliveryChainProjection, DeliveryLinkState, ExternalBlockerRecord, FlakyCheckBlocker,
    HandoffInquisitionProjection, INQUISITION_PROJECTION_SCHEMA_V1, ImpactProjection,
    InquisitionCapabilityState, InquisitionProjection, InquisitionReceiptMeta, IntentProjection,
    MigrationBlocker, OperationalState, ProjectionEngine, ProvenanceSummary, Reducer,
    ResourceBurnSummary, RootCauseHypothesis, RootCauseProjection, RunProjection,
    SdlcEnrichmentProjection, SdlcSignalItem, SessionSummary, StaleAssumptionRecord,
    StaleDrBlocker,
};
pub use ticket_intake::{
    CanonicalIntentEnvelope, DecapodEvalSafetyGate, GitHubIssuesAdapter, GitLabIssuesAdapter,
    INTENT_INTAKE_SCHEMA_V1, IntakeSubmissionReceipt, IntentIntakePipeline, IntentSyncPolicy,
    JiraAdapter, LinearAdapter, ManualIntentAdapter, MirrorOptions, PromptSafetyGate,
    PromptSafetyVerdict, ProviderMirrorRequest, ShortcutAdapter, StatusMirrorReceipt,
    TicketAdapterConfig, TicketIntakeAdapter, TicketIntakeError, TicketIntakeQuery,
    TicketProviderKind, VerifiedStatusTransition, adapter_for_provider,
};
