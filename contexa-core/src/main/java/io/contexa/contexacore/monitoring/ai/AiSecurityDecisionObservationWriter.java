/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.contexa.contexacore.monitoring.ai;

import java.util.Locale;
import io.contexa.contexacore.utils.SensitiveValueSanitizer;
import io.contexa.contexacommon.json.JsonNodeValues;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionCitationCheck;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.autonomous.service.RecordedDecisionLearning;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcOperations;

import java.sql.Date;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Supplier;

@Slf4j
public class AiSecurityDecisionObservationWriter {

    /** Why the provider gave no decision, as the orchestrator names it; kept as the failure type. */
    private static final Set<String> PROVIDER_ANSWER_FAILURES =
            Set.of("OUTPUT_TRUNCATED", "PROVIDER_REFUSAL", "PROVIDER_OVERLOADED", "PROVIDER_RATE_LIMITED",
                    "PROVIDER_REQUEST_REJECTED", "MODEL_SERVER_BUSY");
    private static final String LEGACY_TRIGGER_SOURCE_NOT_APPLICABLE = "UNKNOWN";
    private static final String LEGACY_TRIGGER_RELATION_NOT_APPLICABLE = "NOT_APPLICABLE";
    private static final String LEGACY_OUTCOME_NOT_APPLICABLE = "NOT_APPLICABLE";

    /** Why a decision waits in the review queue: a decision rule its model answer still broke. */
    public static final String REVIEW_RULE_BREACH = "RULE_BREACH";
    /**
     * A block SHADOW would have made blocks nobody, so no blocked account is reviewed; it
     * waits in the review queue instead.
     */
    public static final String REVIEW_SHADOW_BLOCK = "SHADOW_BLOCK";

    private final Supplier<JdbcOperations> jdbcOperationsSupplier;
    private final ObjectMapper objectMapper;
    private final String defaultModelProvider;
    private final String defaultModelId;
    /** The decisions this node stored, by the mode they were made in and their action. */
    private final Map<String, LongAdder> decisionCounts = new ConcurrentHashMap<>();
    /** The analyses of this node the model gave no decision to, by what became of them. */
    private final Map<AnalysisFailure, LongAdder> failureCounts = new ConcurrentHashMap<>();

    /** What became of an analysis the model gave no decision to. */
    public enum AnalysisFailure {
        /** The engine set the action without the model. */
        MODEL_LESS,
        /** The analysis ended at its time limit, without a decision. */
        TIMEOUT,
        /** The analysis was refused its turn, without a decision. */
        REJECTED,
        /** The model was asked about the request again after a failure and gave no answer either. */
        ASKED_AGAIN,
        /** The decision was made and could not be stored. */
        NOT_STORED
    }

    public record PersistedFinalDecision(
            String observationId,
            String tenantId,
            String userId,
            String finalAction,
            String contextBindingHash,
            String processingGeneration,
            String requestId,
            String decisionBoundaryMode,
            String runtimeEnforcementMode,
            String reasoning,
            Boolean llmDecisionPresent) {
        public PersistedFinalDecision(String observationId, String tenantId, String userId,
                                      String finalAction, String contextBindingHash,
                                      String processingGeneration, String requestId) {
            this(observationId, tenantId, userId, finalAction, contextBindingHash,
                    processingGeneration, requestId, null, null, null);
        }

        public PersistedFinalDecision(String observationId, String tenantId, String userId,
                                      String finalAction, String contextBindingHash,
                                      String processingGeneration, String requestId,
                                      String decisionBoundaryMode, String runtimeEnforcementMode, String reasoning) {
            this(observationId, tenantId, userId, finalAction, contextBindingHash, processingGeneration, requestId,
                    decisionBoundaryMode, runtimeEnforcementMode, reasoning, null);
        }
    }

    public AiSecurityDecisionObservationWriter(
            Supplier<JdbcOperations> jdbcOperationsSupplier,
            ObjectMapper objectMapper) {
        this(jdbcOperationsSupplier, objectMapper, null, null);
    }

    public AiSecurityDecisionObservationWriter(
            Supplier<JdbcOperations> jdbcOperationsSupplier,
            ObjectMapper objectMapper,
            String defaultModelProvider,
            String defaultModelId) {
        this.jdbcOperationsSupplier = jdbcOperationsSupplier == null ? () -> null : jdbcOperationsSupplier;
        this.objectMapper = objectMapper;
        this.defaultModelProvider = text(defaultModelProvider);
        this.defaultModelId = text(defaultModelId);
    }

    /**
     * Whether a decision observation store (the Contexa JDBC template) is configured.
     * Without it every recordDecision call returns null and no final decision can be enforced.
     */
    public boolean isStoreConfigured() {
        return jdbcOperations() != null;
    }

    /**
     * The decisions of an action this node stored since its start, as the console counts decisions, a test run left
     * out.
     *
     * @param mode {@code SHADOW} or {@code ENFORCE}
     */
    public long decisions(String mode, ZeroTrustAction action) {
        LongAdder counted = decisionCounts.get(mode + ' ' + action);
        return counted == null ? 0 : counted.sum();
    }

    /** The analyses since this node's start the model gave no decision to, a test run left out. */
    public long failures(AnalysisFailure failure) {
        LongAdder counted = failureCounts.get(failure);
        return counted == null ? 0 : counted.sum();
    }

    private void countStored(DecisionConsoleColumns.Values console, String mode, ZeroTrustAction action) {
        String attempt = console.attemptKind();
        String source = console.decisionSource();
        if (DecisionConsoleColumns.isDecision(attempt, source)) {
            if (action != null) {
                decisionCounts.computeIfAbsent(mode + ' ' + action, key -> new LongAdder()).increment();
            }
            if (DecisionConsoleColumns.SOURCE_MODEL_LESS.equals(source)) {
                countFailure(AnalysisFailure.MODEL_LESS);
            }
        } else if (DecisionConsoleColumns.ATTEMPT_TIMEOUT.equals(attempt)) {
            countFailure(AnalysisFailure.TIMEOUT);
        } else if (DecisionConsoleColumns.ATTEMPT_REJECTED.equals(attempt)) {
            countFailure(AnalysisFailure.REJECTED);
        } else if (DecisionConsoleColumns.ATTEMPT_AGAIN.equals(attempt)) {
            countFailure(AnalysisFailure.ASKED_AGAIN);
        }
    }

    private void countFailure(AnalysisFailure failure) {
        failureCounts.computeIfAbsent(failure, key -> new LongAdder()).increment();
    }

    public String recordDecision(SecurityEvent event, ProcessingResult result, ZeroTrustAction finalAction) {
        if (event == null) {
            return null;
        }
        JdbcOperations jdbcOperations = jdbcOperations();
        if (jdbcOperations == null) {
            return null;
        }

        Map<String, Object> metadata = event.getMetadata() == null ? Map.of() : event.getMetadata();
        String observationId = UUID.randomUUID().toString();
        String testRunId = testRunId(metadata);
        boolean protectable = isProtectable(metadata);
        Boolean llmDecisionPresent = firstBoolean(
                result != null ? result.getLlmDecisionPresent() : null,
                metadata.get("llmDecisionPresent"));
        boolean responseActionFallback = (result != null
                && Boolean.TRUE.equals(result.getResponseActionFallbackApplied()))
                || Boolean.TRUE.equals(bool(metadata.get("responseActionFallbackApplied")))
                || Boolean.TRUE.equals(bool(metadata.get("securityDecisionParsingFallbackApplied")));
        // When the model's answer never came, the action the parser filled is a technical fallback,
        // not a parser failure.
        boolean answerNeverCame = Boolean.FALSE.equals(bool(metadata.get("rawExecutionSucceeded")));
        boolean parserFailure = !answerNeverCame
                && (responseActionFallback || isParserFailure(result) || isParserFailure(metadata));
        boolean technicalFallback = answerNeverCame || !responseActionFallback
                && ((result != null && Boolean.TRUE.equals(result.getTechnicalFallbackApplied()))
                || Boolean.TRUE.equals(bool(metadata.get("technicalFallbackApplied")))
                || Boolean.TRUE.equals(bool(metadata.get("securityDecisionFallbackApplied")))
                || Boolean.TRUE.equals(bool(metadata.get("syntheticSecurityDecisionApplied")))
                || Boolean.FALSE.equals(bool(metadata.get("rawExecutionSucceeded"))));
        String failureReason = failureReason(result, metadata);
        String failureType = failureType(result, metadata, parserFailure, technicalFallback, failureReason, llmDecisionPresent, finalAction);
        String triggerSource = protectable ? "PROTECTABLE" : firstText(metadata, "triggerSource");
        if ("PENDING_REDLINE".equalsIgnoreCase(triggerSource)) {
            triggerSource = LEGACY_TRIGGER_SOURCE_NOT_APPLICABLE;
        }
        if (triggerSource == null) {
            triggerSource = LEGACY_TRIGGER_SOURCE_NOT_APPLICABLE;
        }
        // The record names the model that answered, else the one the call asked; the configured model only stands
        // in for a decision a model gave, or a decision that never reached a model would name a model never called.
        boolean modelDecided = Boolean.TRUE.equals(llmDecisionPresent);
        String fallbackModelProvider = modelDecided ? defaultModelProvider : null;
        String modelId = firstTextWithFallback(metadata, modelDecided ? defaultModelId : null,
                "providerResponseModel",
                "selectedModelId",
                "modelId",
                "runtimeModelId",
                "requestedModelId",
                "preferredModel");
        String modelProvider = firstText(
                firstTextWithFallback(metadata, fallbackModelProvider,
                        "selectedModelProvider",
                        "modelProvider",
                        "runtimeModelProvider",
                        "structuredOutputProviderFamily"),
                inferProviderFromModelId(modelId));
        if (isUnknown(modelProvider)) {
            modelProvider = firstText(fallbackModelProvider, inferProviderFromModelId(modelId));
        }
        String contextBindingHash = firstText(metadata, "contextBindingHash");
        if (contextBindingHash == null) {
            contextBindingHash = SessionFingerprintUtil.generateContextBindingHash(
                    event.getSessionId(), event.getSourceIp(), event.getUserAgent());
        }
        Map<String, Object> storedMetadata = metadataWithLatencyBreakdown(metadata, result, System.currentTimeMillis());
        storedMetadata.computeIfPresent("sessionId",
                (key, session) -> RequestFactRedaction.sessionReference(String.valueOf(session)));
        // What the request's learning is known by when an administrator finds the decision wrong later.
        if (event.getDescription() != null) {
            storedMetadata.put(RecordedDecisionLearning.EVENT_DESCRIPTION,
                    SensitiveValueSanitizer.sanitizeText(event.getDescription()));
        }
        if (result != null && result.getReasoning() != null) {
            storedMetadata.put("finalDecisionReasoning", SensitiveValueSanitizer.sanitizeText(result.getReasoning()));
        }
        // The reason codes the model gave with the fact IDs they cite, next to the final reasoning.
        if (result != null && result.getReasonCodes() != null && !result.getReasonCodes().isEmpty()) {
            storedMetadata.put("finalDecisionReasonCodes", result.getReasonCodes());
        }
        if (contextBindingHash != null) {
            storedMetadata.put("contextBindingHash", contextBindingHash);
        }
        Map<String, Object> latencyBreakdown = latencyBreakdownMetadata(storedMetadata);
        // How long the model took: every call of the decision together, not the last one alone.
        Long modelMs = longValue(latencyBreakdown.get("providerCallMs"));
        LocalDateTime now = LocalDateTime.now();
        String requestId = firstText(metadata, "requestId", "correlationId");
        String correlationId = firstText(firstText(metadata, "correlationId", "requestId"), requestId);
        String userId = firstText(event.getUserId(), text(metadata.get("userId")));
        String actorSessionKey = firstText(metadata, "actorSessionKey");
        String windowId = firstText(metadata, "windowId");

        String tenantId = firstText(metadata, "tenantId", "tenant_id");
        boolean successfulFinal = result != null && result.isSuccess() && failureType == null;
        String eventProcessingIdentity = firstText(metadata, "eventProcessingIdentity");
        String idempotencyKey = successfulFinal ? eventProcessingIdentity : null;
        String processingGeneration = firstText(metadata, "eventProcessingOwnerToken");
        // The columns the Zero Trust console reads, from what the engine already kept.
        DecisionConsoleColumns.Values console = DecisionConsoleColumns.of(metadata, result, finalAction, Instant.now());
        SecurityDecisionCitationCheck citation = console.citationCheck();

        long persistStart = System.currentTimeMillis();
        try {
            if (idempotencyKey != null) {
                // Retain legacy failed observations while releasing their final-decision slot.
                // Their event identity and attempt generation remain in the original metadata.
                jdbcOperations.update("""
                        UPDATE ctxa_ai_security_decision_observation
                           SET idempotency_key = NULL
                         WHERE idempotency_key = ?
                           AND success = FALSE
                        """, idempotencyKey);
            }
            // A decision whose row cannot be stored is not enforced, so a value the caller chose, such as its path or a
            // header, must fit its column whatever its length. The user and the tenant are never cut: a name that is cut
            // may be another's.
            Object[] observationArgs = {
                    observationId,
                    tenantId,
                    idempotencyKey,
                    processingGeneration,
                    event.getEventId(),
                    truncate(requestId, 160),
                    truncate(correlationId, 160),
                    truncate(testRunId, 160),
                    userId,
                    RequestFactRedaction.sessionReference(event.getSessionId()),
                    contextBindingHash,
                    truncate(actorSessionKey, 128),
                    truncate(windowId, 64),
                    truncate(triggerSource, 64),
                    LEGACY_TRIGGER_RELATION_NOT_APPLICABLE,
                    zeroTrustBoundary(metadata),
                    truncate(firstText(metadata, "httpMethod", "method"), 16),
                    truncate(firstText(metadata, "requestPath", "requestUri", "httpUri"), 2048),
                    truncate(firstText(metadata, "resourceId"), 512),
                    truncate(modelProvider, 128),
                    truncate(modelId, 160),
                    truncate(firstText(metadata, "templateKey", "promptTemplateKey"), 160),
                    finalAction != null ? finalAction.name() : text(result != null ? result.getAction() : null),
                    result != null ? truncate(result.getProposedAction(), 64) : null,
                    result != null ? result.resolveAuditRiskScore() : null,
                    result != null ? result.resolveAuditConfidence() : null,
                    modelMs,
                    longValue(latencyBreakdown.get("queueWaitMs")),
                    longValue(latencyBreakdown.get("promptBuildMs")),
                    longValue(latencyBreakdown.get("ragVectorMs")),
                    modelMs,
                    longValue(latencyBreakdown.get("parseMs")),
                    longValue(latencyBreakdown.get("persistMs")),
                    longValue(latencyBreakdown.get("totalAnalysisMs")),
                    llmDecisionPresent,
                    parserFailure,
                    technicalFallback,
                    containsTimeout(failureReason) || "TIMEOUT".equals(failureType),
                    containsModelUnavailable(failureReason) || "MODEL_UNAVAILABLE".equals(failureType),
                    truncate(failureType, 64),
                    result != null ? truncate(firstText(result.getTechnicalFallbackCategory(), result.getResponseActionFallbackCategory()), 128) : null,
                    result != null ? summarize(SensitiveValueSanitizer.sanitizeText(firstText(result.getTechnicalFallbackReason(), result.getResponseActionFallbackReason())), 1024) : null,
                    LEGACY_OUTCOME_NOT_APPLICABLE,
                    writeJson(storedMetadata),
                    successfulFinal,
                    now,
                    now,
                    // The console columns, with the provider throttle the engine reported.
                    console.attemptKind(),
                    console.originalEventId(),
                    truncate(console.decisionStage(), 64),
                    console.analysisDepth(),
                    console.decisionSource(),
                    console.decisionChangeCause(),
                    console.enforcementTiming(),
                    console.actorKind(),
                    console.resourceClass(),
                    truncate(console.promptBundleVersion(), 64),
                    truncate(console.promptContentHash(), 64),
                    console.mostLikelyHypothesis(),
                    console.contextCoverageLevel(),
                    truncate(console.baselineStatus(), 48),
                    console.unknownFactCount(),
                    console.promptTokens(),
                    console.cachedPromptTokens(),
                    console.outputTokens(),
                    console.modelCallCount(),
                    console.userWaitMs(),
                    summaryJson(console.summary()),
                    console.providerThrottleWaitMs(),
                    console.providerThrottleAcquired(),
                    console.providerThrottleReason(),
                    console.providerEstimatedTokens(),
                    // What the response check found of the citations of the answer that was kept.
                    citation != null ? citation.state().name() : null,
                    citation != null ? Integer.valueOf(citation.cited()) : null,
                    citation != null ? citation.present() : null,
                    citation != null ? citation.flagged() : null,
                    citation != null ? citation.undecided() : null,
                    citation != null ? citation.unsupported() : null
            };
            // A decision whose model answer still broke a decision rule waits for a person's review.
            String review = reviewReason(console, testRunId, metadata, finalAction);
            jdbcOperations.update(observationInsert(console.reasons().size(), review != null),
                    observationArguments(observationArgs, console.reasons(), now, review));
            if (testRunId == null) {
                countStored(console, zeroTrustBoundary(metadata), finalAction);
            }

            long observationInsertMs = System.currentTimeMillis() - persistStart;
            log.info("[AiSecurityDecisionObservationWriter.timing] eventId={} observationId={} insertMs={} totalPersistMs={}",
                    event.getEventId(),
                    observationId,
                    observationInsertMs,
                    System.currentTimeMillis() - persistStart);
            recordPersistTime(jdbcOperations, observationId, observationInsertMs);
            return observationId;
        } catch (DataAccessException ex) {
            log.error("[AiSecurityDecisionObservationWriter] Failed to record AI security decision observation: eventId={}",
                    event.getEventId(), ex);
            if (testRunId == null) {
                countFailure(AnalysisFailure.NOT_STORED);
            }
            return null;
        }
    }

    /**
     * The time the row took to store (the release of a failed row's slot and the insert of the row with its
     * reason rows), known only once it is stored; the operations screen's store stage reads it. The row is stored
     * either way, so a failure here only leaves the time unmeasured.
     */
    private void recordPersistTime(JdbcOperations jdbcOperations, String observationId, long persistMs) {
        try {
            jdbcOperations.update("UPDATE ctxa_ai_security_decision_observation SET persist_ms = ? WHERE observation_id = ?",
                    persistMs, observationId);
        } catch (DataAccessException ex) {
            log.error("[AiSecurityDecisionObservationWriter] Failed to record the store time of observation {}",
                    observationId, ex);
        }
    }

    /**
     * Why the decision joins the review queue as it is written, or null: a rule its model answer still broke, else
     * a block SHADOW would have made, by the first analysis of the request or by the model asked about it again after
     * a failure. A test run is no decision to review.
     */
    static String reviewReason(DecisionConsoleColumns.Values console, String testRunId, Map<String, Object> metadata,
                               ZeroTrustAction finalAction) {
        if (testRunId != null) {
            return null;
        }
        if (console.ruleBroken()) {
            return REVIEW_RULE_BREACH;
        }
        boolean shadowBlock = finalAction == ZeroTrustAction.BLOCK && "SHADOW".equals(zeroTrustBoundary(metadata))
                && DecisionConsoleColumns.isDecision(console.attemptKind(), console.decisionSource());
        return shadowBlock ? REVIEW_SHADOW_BLOCK : null;
    }

    /** The columns of a decision row, in the order of {@code observationArgs}. */
    private static final String OBSERVATION_COLUMNS = """
            observation_id, tenant_id, idempotency_key, processing_generation, event_id, request_id, correlation_id,
            test_run_id, user_id, session_id, context_binding_hash, actor_session_key, window_id, trigger_source,
            trigger_relation, decision_boundary_mode, http_method, request_path, resource_id, model_provider, model_id,
            prompt_template_key, final_action, proposed_action, llm_risk_score, llm_confidence, llm_latency_ms,
            queue_wait_ms, prompt_build_ms, rag_vector_ms, openai_call_ms, parse_ms, persist_ms, total_analysis_ms,
            llm_decision_present, parser_failure, technical_fallback, timeout_failure, model_unavailable, failure_type,
            fallback_category, fallback_reason, outcome_class, metadata_json, success, created_at, decided_at,
            attempt_kind, original_event_id, decision_stage, analysis_depth, decision_source, decision_change_cause,
            enforcement_timing, actor_kind, resource_class, prompt_bundle_version, prompt_content_hash,
            most_likely_hypothesis, context_coverage_level, baseline_status, unknown_fact_count, prompt_tokens,
            cached_prompt_tokens, output_tokens, model_call_count, user_wait_ms, decision_summary_json,
            provider_throttle_wait_ms, provider_throttle_acquired, provider_throttle_reason, provider_estimated_tokens,
            citation_check_state, citation_cited_count, citation_present_count, citation_flagged_count,
            citation_undecided_count, citation_unsupported""";

    /** How many values a decision row has. */
    private static final int OBSERVATION_VALUES = 78;

    /**
     * The insert of a decision row; with reason codes, one statement inserts the row and its reason rows (in the same
     * transaction), so a row never lacks the reasons it was decided on.
     */
    static String observationInsert(int reasons) {
        return observationInsert(reasons, false);
    }

    /**
     * The insert of a decision row with its reason rows and, for a decision whose model answer still broke a decision
     * rule, its entry in the review queue: one statement, so the row never lacks either.
     */
    static String observationInsert(int reasons, boolean review) {
        String values = String.join(", ", Collections.nCopies(OBSERVATION_VALUES, "?"));
        String insert = "INSERT INTO ctxa_ai_security_decision_observation (" + OBSERVATION_COLUMNS + ") VALUES ("
                + values + ")";
        if (reasons <= 0 && !review) {
            return insert;
        }
        String queue = "INSERT INTO ctxa_zt_review_queue (observation_id, sample_day, sampled_at, review_status, "
                + "review_reason) SELECT decided.observation_id, CAST(? AS DATE), CAST(? AS TIMESTAMP), 'PENDING', "
                + "CAST(? AS VARCHAR) FROM decided";
        if (reasons <= 0) {
            return "WITH decided AS (" + insert + " RETURNING observation_id) " + queue;
        }
        String reasonValues = String.join(", ", Collections.nCopies(reasons,
                "(CAST(? AS SMALLINT), CAST(? AS VARCHAR), CAST(? AS VARCHAR), CAST(? AS VARCHAR), CAST(? AS VARCHAR))"));
        return "WITH decided AS (" + insert + " RETURNING observation_id)"
                + (review ? ", queued AS (" + queue + ")" : "") + " "
                + "INSERT INTO ctxa_zt_decision_reason (observation_id, reason_rank, reason_code, reason_group, fact_id, "
                + "fact_name, created_at) "
                + "SELECT decided.observation_id, cited.reason_rank, cited.reason_code, cited.reason_group, cited.fact_id, "
                + "cited.fact_name, CAST(? AS TIMESTAMP) FROM decided CROSS JOIN (VALUES " + reasonValues + ") "
                + "AS cited(reason_rank, reason_code, reason_group, fact_id, fact_name)";
    }

    /** The arguments of {@link #observationInsert}: the row's values, then the creation time and each reason's. */
    static Object[] observationArguments(Object[] observationArgs, List<DecisionConsoleColumns.Reason> reasons,
                                         LocalDateTime now) {
        return observationArguments(observationArgs, reasons, now, null);
    }

    /**
     * The arguments of {@link #observationInsert(int, boolean)}: the row's values, then the review queue's day and
     * time (UTC, as the daily sample's), then the creation time and each reason's.
     */
    static Object[] observationArguments(Object[] observationArgs, List<DecisionConsoleColumns.Reason> reasons,
                                         LocalDateTime now, String review) {
        if (observationArgs.length != OBSERVATION_VALUES) {
            throw new IllegalStateException("A decision row has " + OBSERVATION_VALUES + " values, not "
                    + observationArgs.length);
        }
        boolean reasoned = reasons != null && !reasons.isEmpty();
        if (!reasoned && review == null) {
            return observationArgs;
        }
        List<Object> arguments = new ArrayList<>(Arrays.asList(observationArgs));
        if (review != null) {
            Instant at = Instant.now();
            arguments.add(Date.valueOf(LocalDate.ofInstant(at, ZoneOffset.UTC)));
            arguments.add(Timestamp.from(at));
            arguments.add(review);
        }
        if (!reasoned) {
            return arguments.toArray();
        }
        arguments.add(now);
        for (DecisionConsoleColumns.Reason reason : reasons) {
            arguments.add(reason.rank());
            arguments.add(reason.code());
            arguments.add(reason.group());
            arguments.add(reason.factId());
            arguments.add(reason.factName());
        }
        return arguments.toArray();
    }

    /** The decision summary of the detail screen, bounded. */
    private String summaryJson(Map<String, Object> summary) {
        String json = writeJson(summary);
        return json != null && json.length() > DecisionConsoleColumns.SUMMARY_LIMIT ? null : json;
    }

    /**
     * What the store did with the decision, known only after the row was written: applied, a
     * stricter action in force kept, remembered in SHADOW (or not), or discarded because another processing owns the
     * request. A stricter action kept over the model's makes the engine the source of the action in force.
     */
    public void recordEnforcement(String observationId, String enforcementResult) {
        JdbcOperations jdbcOperations = jdbcOperations();
        if (jdbcOperations == null || text(observationId) == null || text(enforcementResult) == null) {
            return;
        }
        try {
            jdbcOperations.update("""
                    UPDATE ctxa_ai_security_decision_observation
                       SET enforcement_result = ?,
                           decision_source = CASE WHEN ? IN ('KEPT_STRICTER', 'SHADOW_KEPT_STRICTER')
                                                   AND decision_source = 'MODEL'
                                                  THEN 'ENGINE_CHANGED' ELSE decision_source END,
                           decision_change_cause = CASE WHEN ? IN ('KEPT_STRICTER', 'SHADOW_KEPT_STRICTER')
                                                         AND decision_source = 'MODEL'
                                                        THEN 'KEPT_STRICTER' ELSE decision_change_cause END
                     WHERE observation_id = ?
                    """, enforcementResult, enforcementResult, enforcementResult, observationId);
        }
        catch (DataAccessException ex) {
            log.error("[AiSecurityDecisionObservationWriter] Failed to record the enforcement {} of observation {}",
                    enforcementResult, observationId, ex);
        }
    }

    public PersistedFinalDecision findFinalDecision(String idempotencyKey) {
        String normalizedKey = text(idempotencyKey);
        JdbcOperations jdbcOperations = jdbcOperations();
        if (normalizedKey == null || jdbcOperations == null) {
            return null;
        }
        try {
            List<PersistedFinalDecision> decisions = jdbcOperations.query("""
                    SELECT observation_id,
                           tenant_id,
                           user_id,
                           final_action,
                           context_binding_hash,
                           processing_generation,
                           request_id,
                           decision_boundary_mode,
                           metadata_json,
                           llm_decision_present
                      FROM ctxa_ai_security_decision_observation
                     WHERE idempotency_key = ?
                       AND success = TRUE
                       AND final_action IS NOT NULL
                     ORDER BY decided_at DESC
                     LIMIT 1
                    """,
                    (resultSet, rowNumber) -> new PersistedFinalDecision(
                            resultSet.getString("observation_id"),
                            resultSet.getString("tenant_id"),
                            resultSet.getString("user_id"),
                            resultSet.getString("final_action"),
                            resultSet.getString("context_binding_hash"),
                            resultSet.getString("processing_generation"),
                            resultSet.getString("request_id"),
                            resultSet.getString("decision_boundary_mode"),
                            persistedMetadataText(resultSet.getString("metadata_json"), "runtimeEnforcementMode"),
                            persistedMetadataText(resultSet.getString("metadata_json"), "finalDecisionReasoning"),
                            resultSet.getObject("llm_decision_present", Boolean.class)),
                    normalizedKey);
            return decisions.isEmpty() ? null : decisions.get(0);
        } catch (DataAccessException exception) {
            log.error("[AiSecurityDecisionObservationWriter] Failed to read final decision: idempotencyKey={}",
                    normalizedKey, exception);
            return null;
        }
    }

    private String persistedMetadataText(String json, String field) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            var value = objectMapper.readTree(json).get(field);
            return value != null && value.isString() ? text(JsonNodeValues.asText(value)) : null;
        } catch (Exception exception) {
            throw new IllegalStateException("Persisted final decision metadata cannot be read", exception);
        }
    }

    private Map<String, Object> metadataWithLatencyBreakdown(Map<String, Object> metadata, ProcessingResult result, long observationRecordedAtMs) {
        Map<String, Object> copy = new LinkedHashMap<>();
        if (metadata != null) {
            metadata.forEach((key, value) -> copy.put(key, SensitiveValueSanitizer.sanitizeValueForKey(key, value)));
        }
        // A row stored before its analysis ended (a timeout, a rejection) still finds the prompt on the event.
        copy.keySet().removeAll(PromptRuntimeTelemetrySupport.analysisOnlyKeys());
        copy.putIfAbsent("analysisObservationRecordedAt", observationRecordedAtMs);
        Long executionStartedAt = longValue(copy.get("analysisExecutionStartedAt"));
        if (executionStartedAt != null && result != null && result.getProcessingTimeMs() > 0) {
            copy.putIfAbsent("analysisExecutionFinishedAt", executionStartedAt + result.getProcessingTimeMs());
            copy.putIfAbsent("analysisCompletedAt", executionStartedAt + result.getProcessingTimeMs());
        } else {
            copy.putIfAbsent("analysisCompletedAt", observationRecordedAtMs);
        }
        Map<String, Object> latencyBreakdown = latencyBreakdown(copy, result);
        copy.put("latencyBreakdown", latencyBreakdown);
        // The provider call time keeps its own key; no latency copy of it.
        latencyBreakdown.forEach((key, value) -> {
            if (!"providerCallMs".equals(key)) {
                copy.put("latency" + Character.toUpperCase(key.charAt(0)) + key.substring(1), value);
            }
        });
        return copy;
    }


    @SuppressWarnings("unchecked")
    private Map<String, Object> latencyBreakdownMetadata(Map<String, Object> metadata) {
        Object value = metadata == null ? null : metadata.get("latencyBreakdown");
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> result = new LinkedHashMap<>();
            map.forEach((key, mapValue) -> result.put(String.valueOf(key), mapValue));
            return result;
        }
        return Map.of();
    }
    private Map<String, Object> latencyBreakdown(Map<String, Object> metadata, ProcessingResult result) {
        Map<String, Object> breakdown = new LinkedHashMap<>();
        Long monitorQueueWaitMs = durationBetween(metadata, "queuedAt", "dequeuedAt");
        Long stripeQueueWaitMs = durationBetween(metadata, "analysisQueuedAt", "analysisStartedAt");
        Long executorQueueWaitMs = durationBetween(metadata, "analysisSubmittedAt", "analysisExecutionStartedAt");
        breakdown.put("monitorQueueWaitMs", monitorQueueWaitMs);
        breakdown.put("stripeQueueWaitMs", stripeQueueWaitMs);
        breakdown.put("executorQueueWaitMs", executorQueueWaitMs);
        breakdown.put("queueWaitMs", sum(monitorQueueWaitMs, stripeQueueWaitMs, executorQueueWaitMs));
        breakdown.put("providerThrottleWaitMs", firstLong(metadata,
                "providerThrottleWaitMs",
                "layer1ProviderThrottleWaitMs",
                "layer2ProviderThrottleWaitMs"));
        breakdown.put("promptBuildMs", firstLong(metadata,
                "promptBuildLatencyMs",
                "promptCompositionMs",
                "promptViewCompositionMs",
                "promptRenderMs",
                "pipelinePromptGenerationMs"));
        breakdown.put("layerPreparationMs", firstLong(metadata,
                "layer1PromptPreparationMs",
                "promptBuildMs"));
        breakdown.put("ragVectorMs", firstLong(metadata,
                "ragVectorMs",
                "vectorSearchMs",
                "vectorLookupMs",
                "embeddingAcquireMs",
                "semanticEvidenceLookupMs",
                "contextRetrievalMs",
                "layer1RagSearchMs"));
        Long modelCallsMs = PromptRuntimeTelemetrySupport.modelCallTotals(
                metadata.get(PromptRuntimeTelemetrySupport.MODEL_CALLS)).callMs();
        breakdown.put("providerCallMs", modelCallsMs != null ? modelCallsMs : firstLong(metadata, "providerCallMs"));
        breakdown.put("providerCallTimeoutMs", firstLong(metadata,
                "providerCallTimeoutMs",
                "layer1ProviderCallTimeoutMs",
                "layer2ProviderCallTimeoutMs"));
        breakdown.put("parseMs", firstLong(metadata,
                "parseMs",
                "responseParseMs",
                "securityDecisionParseMs",
                "structuredOutputParseMs",
                "responseParsingMs",
                "responseExtractMs",
                "layer1ResponseValidateMs"));
        breakdown.put("persistMs", firstLong(metadata, "persistMs", "decisionPersistMs"));
        Long processingTimeMs = result == null ? null : result.getProcessingTimeMs();
        Long total = processingTimeMs != null && processingTimeMs > 0
                ? processingTimeMs
                : durationBetween(metadata, "analysisQueuedAt", "analysisCompletedAt");
        breakdown.put("totalAnalysisMs", total);
        return breakdown;
    }
    private Long sum(Long... values) {
        if (values == null) {
            return null;
        }
        long total = 0L;
        boolean present = false;
        for (Long value : values) {
            if (value != null) {
                total += value;
                present = true;
            }
        }
        return present ? total : null;
    }

    private Long durationBetween(Map<String, Object> metadata, String startKey, String endKey) {
        Long start = firstLong(metadata, startKey);
        Long end = firstLong(metadata, endKey);
        if (start == null || end == null || end < start) {
            return null;
        }
        return end - start;
    }

    private Long firstLong(Map<String, Object> metadata, String... keys) {
        if (metadata == null || keys == null) {
            return null;
        }
        for (String key : keys) {
            Long value = longValue(metadata.get(key));
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private Long longValue(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        String text = text(value);
        if (text == null) {
            return null;
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException ex) {
            try {
                return Math.round(Double.parseDouble(text));
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
    }
    private boolean isProtectable(Map<String, Object> metadata) {
        return Boolean.TRUE.equals(metadata.get("protectableDeclared"))
                || metadata.containsKey("protectableMethod");
    }

    private boolean isParserFailure(ProcessingResult result) {
        if (result == null) {
            return false;
        }
        return Boolean.TRUE.equals(result.getResponseActionFallbackApplied())
                || containsParserFailure(result.getTechnicalFallbackCategory())
                || containsParserFailure(result.getTechnicalFallbackReason())
                || containsParserFailure(result.getResponseActionFallbackCategory())
                || containsParserFailure(result.getResponseActionFallbackReason());
    }

    private String failureType(
            ProcessingResult result,
            Map<String, Object> metadata,
            boolean parserFailure,
            boolean technicalFallback,
            String failureReason,
            Boolean llmDecisionPresent,
            ZeroTrustAction finalAction) {
        String structuredFailure = firstText(
                metadata,
                "structuredOutputFailureCategory",
                "securityDecisionParseFailureCategory",
                "decisionFailureCategory",
                "providerCallFailureCategory");
        if (containsBackpressure(structuredFailure) || containsBackpressure(failureReason)) {
            return "REJECTED_BACKPRESSURE";
        }
        if (containsProviderTimeout(structuredFailure) || containsProviderTimeout(failureReason)) {
            return "PROVIDER_CALL_TIMEOUT";
        }
        // Why the provider gave no decision, as the orchestrator named it.
        if (structuredFailure != null && PROVIDER_ANSWER_FAILURES.contains(structuredFailure.trim())) {
            return structuredFailure.trim();
        }
        if (containsQueueTimeout(structuredFailure) || containsQueueTimeout(failureReason)) {
            return "QUEUE_TIMEOUT";
        }
        if (containsEventTimeout(structuredFailure) || containsEventTimeout(failureReason)) {
            return "EVENT_TIMEOUT";
        }
        if (containsTimeout(structuredFailure) || containsTimeout(failureReason)) {
            return "TIMEOUT";
        }
        if (containsProviderAuthenticationFailure(structuredFailure) || containsProviderAuthenticationFailure(failureReason)) {
            return "MODEL_UNAVAILABLE";
        }
        if (containsNoRuntimeLlmClient(failureReason)) {
            return "NO_RUNTIME_LLM_CLIENT";
        }
        if (containsNoPipelineExecutor(failureReason)) {
            return "NO_PIPELINE_EXECUTOR";
        }
        if (containsPromptContractViolation(failureReason)) {
            return "PROMPT_CONTRACT_VIOLATION";
        }
        if (containsMalformedJson(structuredFailure) || containsMalformedJson(failureReason)) {
            return "MALFORMED_JSON";
        }
        if (containsEmptyResponse(structuredFailure) || containsEmptyResponse(failureReason)) {
            return "EMPTY_RESPONSE";
        }
        if (parserFailure) {
            return "PARSER_FAILURE";
        }
        if (containsModelUnavailable(structuredFailure) || containsModelUnavailable(failureReason)) {
            return "MODEL_UNAVAILABLE";
        }
        if (containsLlmExecutionFailure(structuredFailure) || containsLlmExecutionFailure(failureReason)) {
            return "MODEL_UNAVAILABLE";
        }
        if (Boolean.FALSE.equals(llmDecisionPresent) && !isConcreteLlmDecision(finalAction)) {
            return "LLM_DECISION_MISSING";
        }
        if (technicalFallback) {
            return "TECHNICAL_FALLBACK";
        }
        if (result == null || !result.isSuccess()) {
            return "EXECUTION_FAILURE";
        }
        return null;
    }


    private boolean isConcreteLlmDecision(ZeroTrustAction finalAction) {
        return finalAction == ZeroTrustAction.ALLOW
                || finalAction == ZeroTrustAction.CHALLENGE
                || finalAction == ZeroTrustAction.BLOCK;
    }
    private String failureReason(ProcessingResult result, Map<String, Object> metadata) {
        return SensitiveValueSanitizer.sanitizeText(firstText(
                result != null ? result.getErrorMessage() : null,
                result != null ? result.getMessage() : null,
                result != null ? result.getTechnicalFallbackReason() : null,
                result != null ? result.getTechnicalFallbackCategory() : null,
                result != null ? result.getResponseActionFallbackReason() : null,
                result != null ? result.getResponseActionFallbackCategory() : null,
                firstText(metadata, "securityDecisionRawExecutionFailureMessage"),
                firstText(metadata, "securityDecisionFallbackReason"),
                firstText(metadata, "decisionFailureMessage"),
                firstText(metadata, "structuredOutputFailureCategory"),
                firstText(metadata, "securityDecisionParseFailureCategory"),
                firstText(metadata, "providerCallFailureCategory")));
    }

    private boolean containsParserFailure(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("parser") || normalized.contains("parse"));
    }

    private boolean isParserFailure(Map<String, Object> metadata) {
        if (Boolean.TRUE.equals(bool(metadata.get("securityDecisionParsingFallbackApplied")))) {
            return true;
        }
        String category = firstText(
                metadata,
                "structuredOutputFailureCategory",
                "securityDecisionParseFailureCategory",
                "providerCallFailureCategory");
        String normalized = normalize(category);
        return normalized != null && !"none".equals(normalized)
                && (normalized.contains("json")
                || normalized.contains("parser")
                || normalized.contains("parse")
                || normalized.contains("missing_action")
                || normalized.contains("action_format")
                || normalized.contains("action_missing")
                || normalized.contains("empty_response"));
    }

    private boolean containsBackpressure(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("rejected_backpressure")
                || normalized.contains("backpressure")
                || normalized.contains("queue rejected"));
    }
    private boolean containsProviderTimeout(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("provider_call_timeout")
                || normalized.contains("provider_timeout")
                || normalized.contains("provider call exceeded timeout")
                || normalized.contains("llm provider call exceeded timeout"));
    }

    private boolean containsQueueTimeout(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("queue_timeout")
                || normalized.contains("executor queue timeout")
                || normalized.contains("llm executor queue timeout"));
    }

    private boolean containsEventTimeout(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("event_timeout")
                || normalized.contains("event processing timeout")
                || normalized.contains("budget exceeded"));
    }

    private boolean containsTimeout(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("timeout") || normalized.contains("timed out"));
    }

    private boolean containsModelUnavailable(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("model unavailable")
                || normalized.contains("no runtime llm client")
                || normalized.contains("no pipeline executor")
                || normalized.contains("no model available"));
    }

    private boolean containsProviderAuthenticationFailure(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("invalid_api_key")
                || normalized.contains("incorrect api key")
                || normalized.contains("401 unauthorized")
                || normalized.contains("http 401")
                || normalized.contains("api key"));
    }

    private boolean containsLlmExecutionFailure(String value) {
        String normalized = normalize(value);
        return normalized != null && normalized.contains("llm_execution_failed");
    }

    private boolean containsNoRuntimeLlmClient(String value) {
        String normalized = normalize(value);
        return normalized != null && normalized.contains("no runtime llm client");
    }

    private boolean containsNoPipelineExecutor(String value) {
        String normalized = normalize(value);
        return normalized != null && normalized.contains("no pipeline executor");
    }

    private boolean containsPromptContractViolation(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("prompt contract")
                || normalized.contains("contract violation")
                || normalized.contains("decision contract"));
    }

    private boolean containsMalformedJson(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("malformed json")
                || normalized.contains("invalid json")
                || normalized.contains("json parse"));
    }

    private boolean containsEmptyResponse(String value) {
        String normalized = normalize(value);
        return normalized != null && (normalized.contains("empty response")
                || normalized.contains("blank response")
                || normalized.contains("empty llm response"));
    }

    private String normalize(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim().toLowerCase(Locale.ROOT);
    }

    private JdbcOperations jdbcOperations() {
        return jdbcOperationsSupplier == null ? null : jdbcOperationsSupplier.get();
    }

    /**
     * The Zero Trust mode the decision ran under (SHADOW or ENFORCE), which the console reads as its mode. A boundary
     * the event states ({@code decisionBoundaryMode}, a prompt shadow run's SHADOW among them) comes first; otherwise the
     * mode the enforcement handler states as {@code runtimeEnforcementMode} right before the row is written. The LLM step
     * writes its own label ({@code RUNTIME_MODEL_SELECTION}) under {@code decisionBoundaryMode} when runtime model options
     * apply and no boundary was stated: that label is no mode and stays in the metadata.
     */
    static String zeroTrustBoundary(Map<String, Object> metadata) {
        if (metadata == null) {
            return null;
        }
        for (String key : new String[] {"decisionBoundaryMode", "runtimeEnforcementMode"}) {
            Object value = metadata.get(key);
            String mode = value == null ? null : value.toString().trim().toUpperCase(Locale.ROOT);
            if ("SHADOW".equals(mode) || "ENFORCE".equals(mode)) {
                return mode;
            }
        }
        return null;
    }

    private String firstText(Map<String, Object> metadata, String... keys) {
        if (metadata == null || keys == null) {
            return null;
        }
        for (String key : keys) {
            String value = text(metadata.get(key));
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private String firstTextWithFallback(Map<String, Object> metadata, String fallback, String... keys) {
        return firstText(firstText(metadata, keys), fallback);
    }

    private String inferProviderFromModelId(String modelId) {
        String normalized = normalize(modelId);
        if (normalized == null) {
            return null;
        }
        if (normalized.startsWith("gpt-")
                || normalized.startsWith("o1")
                || normalized.startsWith("o3")
                || normalized.startsWith("o4")) {
            return "openai";
        }
        if (normalized.startsWith("claude-")) {
            return "anthropic";
        }
        if (normalized.contains("llama") || normalized.contains("mistral") || normalized.contains("qwen")) {
            return "ollama";
        }
        return null;
    }

    private boolean isUnknown(String value) {
        String normalized = normalize(value);
        return normalized == null || "unknown".equals(normalized) || "n/a".equals(normalized);
    }

    private String firstText(String... values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            String text = text(value);
            if (text != null) {
                return text;
            }
        }
        return null;
    }

    private String testRunId(Map<String, Object> metadata) {
        String direct = firstText(metadata,
                "testRunId",
                "xContexaTestRunId");
        if (direct != null) {
            return direct;
        }
        Object rawSignals = firstObject(metadata, "rawSignalSnapshot", "rawSignalSnapshotJson", "rawSignalSnapshotMap");
        return testRunId(rawSignals);
    }

    @SuppressWarnings("unchecked")
    private String testRunId(Object rawSignals) {
        if (!(rawSignals instanceof Map<?, ?> map)) {
            return null;
        }
        Map<String, Object> typed = (Map<String, Object>) map;
        String direct = firstText(typed,
                "testRunId",
                "xContexaTestRunId");
        if (direct != null) {
            return direct;
        }
        Object ignored = typed.get("ignoredInputs");
        if (ignored instanceof Map<?, ?> ignoredMap) {
            for (Map.Entry<?, ?> entry : ignoredMap.entrySet()) {
                String key = entry.getKey() == null ? "" : entry.getKey().toString();
                if ("header.X-Contexa-Test-Run-Id".equalsIgnoreCase(key)
                        || "header.x-contexa-test-run-id".equalsIgnoreCase(key)
                        || key.toLowerCase(Locale.ROOT).endsWith(".x-contexa-test-run-id")) {
                    return text(entry.getValue());
                }
            }
        }
        return null;
    }

    private Object firstObject(Map<String, Object> metadata, String... keys) {
        if (metadata == null || keys == null) {
            return null;
        }
        for (String key : keys) {
            if (metadata.containsKey(key) && metadata.get(key) != null) {
                return metadata.get(key);
            }
        }
        return null;
    }

    private String text(Object value) {
        if (value == null) {
            return null;
        }
        String text = value.toString().trim();
        return text.isBlank() ? null : text;
    }

    private Boolean bool(Object... values) {
        if (values == null) {
            return null;
        }
        for (Object value : values) {
            if (value instanceof Boolean bool) {
                return bool;
            }
            String text = text(value);
            if (text != null) {
                return Boolean.parseBoolean(text);
            }
        }
        return null;
    }

    private Boolean firstBoolean(Object... values) {
        if (values == null) {
            return null;
        }
        for (Object value : values) {
            Boolean resolved = bool(value);
            if (resolved != null) {
                return resolved;
            }
        }
        return null;
    }

    private String writeJson(Object value) {
        if (value == null || objectMapper == null) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JacksonException ex) {
            return "{\"serializationError\":\"" + ex.getClass().getSimpleName() + "\"}";
        }
    }

    private String truncate(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength);
    }

    private String summarize(String value, int maxLength) {
        String text = text(value);
        return text == null ? null : truncate(text.replaceAll("\\s+", " "), maxLength);
    }
}
