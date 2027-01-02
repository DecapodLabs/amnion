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
pub mod attention_routing;
pub mod decapod_enrichment;
pub mod decapod_todo;
pub mod events;
pub mod fixtures;
pub mod fleet;
pub mod orchestration;
pub mod pincher_adapter;
pub mod projection;
pub mod sources;
pub mod thread_interaction;
pub mod ticket_intake;
pub mod ui;
pub mod unattended_intake;
pub mod warroom;
pub mod workbench;

pub use actions::{
    ActionAckStatus, ActionCorrelation, ActionExecutor, ActionOperation, ActionReceipt,
    ActionReceiptAck, ActionRouter, ContextualRequest, DEFAULT_ACTION_TIMEOUT_MS,
    GuardedActionRouter, PendingAckLifecycle, PendingActionRequest, PincherActionExecutor,
    PincherActionRouter, ReceiptAckLedger, ReceiptAckOutcome, ReceiptAckRejection, ReceiptState,
};
pub use app::{App, DetailTab, InputMode, SavedWorkFocus, UiPreferences, Verbosity};
pub use attention_routing::{
    ATTENTION_ROUTING_SCHEMA_V1, AccessState, AgingReport, AttentionLifecycleItem,
    AttentionLifecycleState, AttentionMessage, AttentionMessageClass, AttentionPersistenceError,
    AttentionRoutingEngine, AttentionRoutingPolicy, ComprehensionState, CorrectionDeliveryRecord,
    CorrectionDeliveryStage, CorrectionReceipt, CorrectionReceiptRejection,
    CorrectionRoutingReport, DeliveryBoundary, DeliveryStrategyMetrics, DeliverySuppressionReason,
    DispositionState, EvidenceUsageRecord, MinimalCorrectionPayload, PullVsTargetedComparison,
    ReceiptRejectionReason, RecipientRegistration, ResurfaceContext, ResurfaceReport,
    ResurfaceTrigger, RevisionBoundReceipt, RouteMessageOutcome, ScopedCorrectionNotice,
    WakeDecision, contains_instruction_injection, evaluate_pull_vs_targeted,
};
pub use decapod_enrichment::{
    DecapodCapabilitySet, DecapodEnrichmentAdapter, DecapodEnrichmentConfig,
    DecapodEnrichmentReport, DecapodSourceMode, INQUIRY_ANSWER_SCHEMA_V1, InquiryScope,
    InquisitionRpcInputs, ObservationInquiryAnswer, ObservationInquiryRequest, RpcOpOutcome,
    answer_observation_inquiry, query_decapod_capabilities, synthesize_from_supervisory_output,
    synthesize_inquisition_from_rpc_outputs, verify_authorized_memoria_context_for_repo,
};
pub use decapod_todo::{
    ALLOWED_TODO_PRIORITIES, AuthoredDecapodTodo, DecapodBackendPosture, DecapodTodoDraft,
    DecapodTodoError, DecapodTodoList, DecapodTodoLiveEntry, DecapodTodoLiveList,
    DecapodTodoRecord, LivingSpecProposalDraft, MAX_OPERATION_ID_LEN, MAX_TODO_DESCRIPTION_LEN,
    MAX_TODO_META_LEN, MAX_TODO_TITLE_LEN, POSTMORTEM_BUNDLE_SCHEMA_V1, PostmortemBundleV1,
    PostmortemHardeningPlan, PostmortemKnowledgeDraft, RegressionClaimDraft, SdlcEvidenceSelection,
    ValidatedTodoDraft, agent_handoff_prompt, author_decapod_todo, build_todo_add_args,
    build_todo_list_args, detect_repo_backend, list_decapod_todos, list_decapod_todos_live,
    list_decapod_todos_with_status, parse_repo_backend_from_toml, short_handoff_prompt,
};
pub use events::{
    AssessmentFindingRecord, COMPARISON_CONTEXT_SCHEMA_V1, CONVERSATIONAL_MODALITY,
    CandidateSignalRecord, ComparisonCitation, ComparisonContext, ComparisonContextError,
    ComparisonCoverage, ComparisonRole, ComparisonSubjectRef, ComparisonTurnRecord,
    ComparisonVerdictCompleteness, ContextRenewalRecord, EvidenceApplicability,
    EvidenceCompletionSummary, NON_CONVERSATIONAL_MODALITIES, ObservationCoverageStatus,
    ObservationPublicationDisposition, ObservationPublicationState, PINCHER_HOST_SCHEMA_V1,
    ProgressDeltaKind, ProgressObservationKind, ProgressObservationRecord,
    ProviderErrorDisposition, ProviderErrorEvent, QuietActivityClass, QuietAttentionIndicator,
    QuietAttentionSignal, RequestMode, RevisionAnchor, RunModelBinding,
    SELECTION_CONTEXT_SCHEMA_V1, SelectionContext, SelectionContextError, SelectionEntityKind,
    SelectionProvenance, SelectionRevalidation, SelectionScope, SourceEvent, SourceFreshness,
    SourceReportedOutcome, SourceType, VisualFunctionalObservation,
    incompatible_conversational_modalities, is_canonical_sdlc_ref,
    is_forbidden_private_telemetry_key, redact_secrets, sanitize_observed_value,
    strip_private_prompt_and_reasoning,
};
pub use fleet::{
    AuthorizedMemoriaContextRef, COLD_HANDOFF_CONTINUITY_SCHEMA_V1, ColdHandoffContinuityEnvelope,
    CrossRepoEdge, CrossRepoReceiptRef, DeliveryApprovalAlternative, DeliveryApprovalDecision,
    DeliveryApprovalState, DeliveryPolicyPosture, DisputeClaimParty, DisputePartyVerdict,
    FEDERATION_GROUP_SCHEMA_V1, FLEET_PORTFOLIO_SCHEMA_V1, FleetDispute, FleetDisputeAction,
    FleetDisputeStatus, FleetDisputeTriageReceipt, FleetError, FleetFanOutReport,
    FleetPortfolioProjection, GroupConvergenceProjection, GroupManifestV1, GroupMemberRepo,
    HANDOFF_ENVELOPE_SCHEMA_V2, HandoffEnvelopeV2, MAX_HANDOFF_ENVELOPE_BYTES,
    MAX_MEMORIA_CONTEXT_REFS, MAX_VERIFIED_CORRECTION_CHARS, MAX_VERIFIED_CORRECTIONS,
    MemoriaContextRejection, MemoriaContextVerificationPolicy, PINCHER_HANDOFF_ENVELOPE_SCHEMA_V2,
    PerRepoFanOutResult, PincherHandoffEnvelopeV2, PincherRejectedHypothesisRecord,
    ReleaseTrainProjection, ReleaseTrainStage, ReleaseTrainStageStatus, RepoFanOutTarget,
    RepoWatermark, ScopedDeliveryApprovalRequest, ScopedDeliveryAuditReceipt,
    VerifiedUserCorrection, demo_fleet_portfolio, discover_repos_in_dir,
    extract_verified_user_corrections_from_projection,
    extract_verified_user_corrections_from_thread, fan_out_governed_todos,
    inspect_local_repo_readonly, route_scoped_delivery_approval, verify_authorized_memoria_ref,
    verify_handoff_memoria_refs,
};
pub use orchestration::{
    AgentRoutingConfig, AvailableHarness, BudgetSteeringAction, CANONICAL_HARNESS_IDS,
    CanonicalHarness, ConciseLifecycleState, ConversationContextSession, FocusPosture,
    HarnessRoute, InteractionMode, LIFECYCLE_CARD_SCHEMA_V1, LifecycleCard, LiveSpatialContext,
    MAX_SPATIAL_LABEL_LEN, MAX_SPATIAL_REFS, ORCHESTRATION_ENVELOPE_SCHEMA_V1,
    OrchestrationEnvelope, OrchestrationError, OrchestratorPolicy, PromptSource, QuotaPressure,
    RecentIntentRef, RouteSource, SPATIAL_CONTEXT_SCHEMA_V1, SpatialContextRef,
    SpatialContextSnapshot, SpatialScale, StashedLifecycleTray, SubmittedWorkRecord,
    UsageBudgetPosture, WorkBlockReason, WorkDeliveryState, canonical_available_harnesses,
    canonical_available_harnesses_from_models, canonical_available_harnesses_with_probe,
    is_canonical_harness, load_repo_agent_routing, parse_agent_routing_from_toml,
};
pub use pincher_adapter::{
    DEFAULT_HTTP_CONNECT_TIMEOUT_MS, DEFAULT_HTTP_READ_TIMEOUT_MS, InitRepoRequest,
    InitRepoResponse, ModelCatalogEntry, ModelCatalogResponse, PincherClient, PincherClientError,
    PincherPollResult, PincherSourceAdapter, PincherSourceConfig, ProviderStatusSnapshot,
    ProviderUpdateRequest, canonical_repo_id, is_loopback_url, validate_loopback_url,
};
pub use projection::{
    AttentionCategory, AttentionInbox, AttentionItem, AttentionKind, AttentionNotificationPolicy,
    AuthoritativeProofState, BlastRadiusRing, CanonicalValidationReceipt, CausalLinkStatus,
    CbomBlocker, ComplianceControlFinding, ContractEvolutionEvent, ConversationRole,
    ConversationTurn, CoverageProjection, DeliveryChainLink, DeliveryChainProjection,
    DeliveryLinkState, ExternalBlockerRecord, FlakyCheckBlocker, HandoffInquisitionProjection,
    INQUISITION_PROJECTION_SCHEMA_V1, ImpactProjection, InquisitionCapabilityState,
    InquisitionProjection, InquisitionReceiptMeta, IntentProjection, MigrationBlocker,
    ModelSwapRecord, OperationalState, ProjectionEngine, ProvenanceSummary, Reducer,
    ResourceAccountingBasis, ResourceBurnSummary, RootCauseHypothesis, RootCauseProjection,
    RunProjection, SdlcEnrichmentProjection, SdlcSignalItem, SessionCausalReference,
    SessionSummary, StaleAssumptionRecord, StaleDrBlocker,
};
pub use thread_interaction::{
    AuthorityProofClaim, CoalescedNotificationBucket, CoalescingPolicy, DeferredOrUncertainRecord,
    DeferredUncertainReason, SenderAuthorityDecision, SenderIdentity, THREAD_INTERACTION_SCHEMA_V1,
    ThreadAttentionSummary, ThreadInputEvent, ThreadInputKind, ThreadInputRecord,
    ThreadLifecycleStatus, ThreadReconcileOutcome, ThreadReconciler, ThreadScope, ThreadState,
    evaluate_sender_authority,
};
pub use ticket_intake::{
    CANDIDATE_MAPPING_PREVIEW_SCHEMA_V1, CANDIDATE_MAPPING_RULE_SCHEMA_V1,
    CandidateMappingDisposition, CandidateMappingPreview, CandidateMappingPreviewer,
    CandidateMappingRule, CanonicalIntentEnvelope, DecapodEvalSafetyGate, DeliveryRecord,
    ExternalEventKind, ExternalSignalEvent, GitHubIssuesAdapter, GitLabIssuesAdapter,
    INTENT_INTAKE_SCHEMA_V1, IntakeAttemptKind, IntakePipelineSnapshot, IntakeSubmissionReceipt,
    IntentIntakePipeline, IntentSyncPolicy, JiraAdapter, LinearAdapter, ManualIntentAdapter,
    MappingRuleRegistry, MappingRuleResolution, MirrorOptions, MirrorOutcomeClassification,
    MirrorTruthAssessment, PromptSafetyGate, PromptSafetyVerdict, ProviderMirrorRequest,
    ShortcutAdapter, SignalDeliveryLedger, StatusMirrorReceipt, TicketAdapterConfig,
    TicketIntakeAdapter, TicketIntakeError, TicketIntakeQuery, TicketProviderKind,
    VerifiedStatusTransition, adapter_for_provider, evaluate_mirror_truth,
};
pub use unattended_intake::{
    AdditionalTrackerAdapter, AuthenticatedIssuer, BlockageClassification,
    CanonicalDecapodReadback, DURABLE_HUMAN_DECISION_SCHEMA_V1, DecisionContinuation,
    DecisionResumeRejection, DecisionSubject, DigestBlockedDisposition, DigestCoverageGap,
    DigestDeliveryLedger, DigestDeliveryOutcome, DigestGoverningSurfaceProposal,
    DigestKnowledgeStateDelta, DigestOutstandingDecision, DigestScopeChange,
    DigestVerifiedOutcomeRef, DurableDecisionStore, DurableHumanDecision,
    DurableHumanDecisionStatus, HumanDecisionResponse, HumanDecisionResponseKind,
    KnowledgeStateKind, LIVE_DECISION_ACTION_SCHEMA_V1, LatestIntentRevision,
    LiveDecisionActionReport, LiveDecisionFailureKind, LiveDecisionRespondRequest,
    LiveDecisionResumeRequest, LogicalOperationId, MinimumInfoNotification,
    MirroredMilestoneRecord, NativeResumePossibility, NotificationChannelConfig,
    PinnedObservationCursor, PollCadenceConfig, PolledSignalEnvelope,
    RETURN_TO_WORK_DIGEST_SCHEMA_V1, RecordedLogicalOperation, ResumeAdmissibilityVerdict,
    ResumeVerificationRequest, ReturnToWorkDigest, ScheduledSignalOccurrence,
    SignalIntakeCoordinator, SignalIntakeDisposition, SignalIntakeOutcome, SignalMismatchKind,
    SignalTriggerKind, StrictTaskReadbackAssessment, TrackerCandidateEnvelope,
    UNATTENDED_INTAKE_SCHEMA_V1, UnattendedIntakeError, VERSIONED_SOURCE_CONFIG_SCHEMA_V1,
    VersionedSourceConfig, WritebackAuthorizationGrant, WritebackMilestone, WritebackMirrorLedger,
    WritebackMirrorOutcome, WritebackMirrorRequest, WritebackRejectionReason,
    admit_durable_decision_resume_live, assess_strict_decapod_task_readback,
    authorize_and_mirror_milestone, check_durable_decision_resume_readonly, classify_blockage,
    demo_durable_decision_store, pinned_cursor_from_projections, readback_decapod_task_binding,
    readback_decapod_task_binding_strict, render_live_decision_action_report,
    render_terminal_digest, respond_to_durable_decision_live,
    validate_continuity_handoff_against_decision,
};
pub use warroom::{
    ActiveMitigation, DeploymentLineageNode, DeploymentNodeState, DimensionVerdict,
    GROUP_SCORECARD_SCHEMA_V1, GroupScorecardRollup, IncidentSeverity, IncidentTimelineEntry,
    IncidentWarRoomState, MitigationStatus, RepoScorecardV1, RollbackAdmissionPrompt,
    RollbackAdmissionReceipt, RollbackAdmissionStatus, SCORECARD_SCHEMA_V1, ScorecardDimension,
    ScorecardTier, WARROOM_SCHEMA_V1, WarRoomError, confirm_rollback_admission,
    demo_group_scorecard, demo_repo_scorecard, demo_warroom_state,
};
pub use workbench::{
    CandidateDiffSummary, ClaimBindingStatus, ClaimProofBinding, CompatibilityProofSummary,
    PR_WORKBENCH_SCHEMA_V1, PrReviewWorkbench, PreMergeSimulationDrawer, PreconditionVerdict,
    ReviewDispositionKind, ReviewDispositionReceipt, SIMULATION_REPORT_SCHEMA_V1,
    SimulationPrecondition, SimulationVerdict, WorkbenchError, demo_pr_workbench,
};
