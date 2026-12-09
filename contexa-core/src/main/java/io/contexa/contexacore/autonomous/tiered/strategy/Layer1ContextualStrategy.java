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
package io.contexa.contexacore.autonomous.tiered.strategy;

import io.contexa.contexacommon.cache.ContexaCaffeine;
import io.contexa.contexacore.infra.ContexaBackgroundExecution;
import io.contexa.contexacore.infra.ContexaReactorResources;
import io.contexa.contexacore.autonomous.context.support.SessionStart;
import java.time.Instant;
import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.SecurityResponse;
import io.contexa.contexacore.ThreatAssessment;
import io.contexa.contexacore.autonomous.context.policy.PromptRelevantRequestPathPolicy;
import io.contexa.contexacore.autonomous.saas.PromptContextAuditRecorder;
import io.contexa.contexacore.autonomous.saas.SaasBaselineSeedService;
import io.contexa.contexacore.autonomous.saas.SaasDetectionStrategyPackService;
import io.contexa.contexacore.autonomous.saas.SaasThreatIntelligenceService;
import io.contexa.contexacore.autonomous.saas.SaasThreatKnowledgePackService;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.autonomous.tiered.prompt.SimilarCases;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponse;
import io.contexa.contexacore.autonomous.tiered.util.SecurityEventEnricher;
import io.contexa.contexacore.autonomous.baseline.BaselineLearningService;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.bundle.PromptShadowRun;
import io.contexa.contexacore.std.labs.behavior.BehaviorVectorService;
import io.contexa.contexacore.std.llm.client.StructuredOutputCapabilityRegistry;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.std.llm.gate.ModelServerSignals;
import io.contexa.contexacore.std.pipeline.PipelineOrchestrator;
import io.contexa.contexacore.std.rag.service.UnifiedVectorService;
import io.contexa.contexacore.std.security.PromptContextAuthorizationService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.ai.document.Document;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

@Slf4j
public class Layer1ContextualStrategy extends AbstractTieredStrategy {

    private final SecurityContextDataStore dataStore;
    private final SecurityLearningService securityLearningService;
    private final SaasBaselineSeedService baselineSeedService;
    private final SaasThreatIntelligenceService threatIntelligenceService;
    private final SaasThreatKnowledgePackService threatKnowledgePackService;
    private final SaasDetectionStrategyPackService detectionStrategyPackService;
    private final PipelineOrchestrator pipelineOrchestrator;
    private final ExecutorService ragRetrievalExecutor;
    private final Cache<String, SessionContext> sessionContextCache;

    public Layer1ContextualStrategy(UnifiedVectorService unifiedVectorService,
                                    SecurityContextDataStore dataStore,
                                    SecurityEventEnricher eventEnricher,
                                    SecurityDecisionStandardPromptTemplate promptTemplate,
                                    BehaviorVectorService behaviorVectorService,
                                    BaselineLearningService baselineLearningService,
                                    SecurityLearningService securityLearningService,
                                    SaasBaselineSeedService baselineSeedService,
                                    SaasThreatIntelligenceService threatIntelligenceService,
                                    SaasThreatKnowledgePackService threatKnowledgePackService,
                                    PromptContextAuthorizationService promptContextAuthorizationService,
                                    PromptContextAuditRecorder promptContextAuditRecorder,
                                    PipelineOrchestrator pipelineOrchestrator,
                                    TieredStrategyProperties tieredStrategyProperties) {
        this(
                unifiedVectorService,
                dataStore,
                eventEnricher,
                promptTemplate,
                behaviorVectorService,
                baselineLearningService,
                securityLearningService,
                baselineSeedService,
                threatIntelligenceService,
                threatKnowledgePackService,
                null,
                promptContextAuthorizationService,
                promptContextAuditRecorder,
                pipelineOrchestrator,
                tieredStrategyProperties);
    }

    public Layer1ContextualStrategy(UnifiedVectorService unifiedVectorService,
                                    SecurityContextDataStore dataStore,
                                    SecurityEventEnricher eventEnricher,
                                    SecurityDecisionStandardPromptTemplate promptTemplate,
                                    BehaviorVectorService behaviorVectorService,
                                    BaselineLearningService baselineLearningService,
                                    SecurityLearningService securityLearningService,
                                    SaasBaselineSeedService baselineSeedService,
                                    SaasThreatIntelligenceService threatIntelligenceService,
                                    SaasThreatKnowledgePackService threatKnowledgePackService,
                                    SaasDetectionStrategyPackService detectionStrategyPackService,
                                    PromptContextAuthorizationService promptContextAuthorizationService,
                                    PromptContextAuditRecorder promptContextAuditRecorder,
                                    PipelineOrchestrator pipelineOrchestrator,
                                    TieredStrategyProperties tieredStrategyProperties) {
        this(
                unifiedVectorService,
                dataStore,
                eventEnricher,
                promptTemplate,
                behaviorVectorService,
                baselineLearningService,
                securityLearningService,
                baselineSeedService,
                threatIntelligenceService,
                threatKnowledgePackService,
                detectionStrategyPackService,
                promptContextAuthorizationService,
                promptContextAuditRecorder,
                pipelineOrchestrator,
                tieredStrategyProperties,
                null);
    }

    public Layer1ContextualStrategy(UnifiedVectorService unifiedVectorService,
                                    SecurityContextDataStore dataStore,
                                    SecurityEventEnricher eventEnricher,
                                    SecurityDecisionStandardPromptTemplate promptTemplate,
                                    BehaviorVectorService behaviorVectorService,
                                    BaselineLearningService baselineLearningService,
                                    SecurityLearningService securityLearningService,
                                    SaasBaselineSeedService baselineSeedService,
                                    SaasThreatIntelligenceService threatIntelligenceService,
                                    SaasThreatKnowledgePackService threatKnowledgePackService,
                                    SaasDetectionStrategyPackService detectionStrategyPackService,
                                    PromptContextAuthorizationService promptContextAuthorizationService,
                                    PromptContextAuditRecorder promptContextAuditRecorder,
                                     PipelineOrchestrator pipelineOrchestrator,
                                     TieredStrategyProperties tieredStrategyProperties,
                                     StructuredOutputCapabilityRegistry structuredOutputCapabilityRegistry) {
        this(
                unifiedVectorService,
                dataStore,
                eventEnricher,
                promptTemplate,
                behaviorVectorService,
                baselineLearningService,
                securityLearningService,
                baselineSeedService,
                threatIntelligenceService,
                threatKnowledgePackService,
                detectionStrategyPackService,
                promptContextAuthorizationService,
                promptContextAuditRecorder,
                pipelineOrchestrator,
                tieredStrategyProperties,
                structuredOutputCapabilityRegistry,
                ContexaBackgroundExecution.executor());
    }

    public Layer1ContextualStrategy(UnifiedVectorService unifiedVectorService,
                                    SecurityContextDataStore dataStore,
                                    SecurityEventEnricher eventEnricher,
                                    SecurityDecisionStandardPromptTemplate promptTemplate,
                                    BehaviorVectorService behaviorVectorService,
                                    BaselineLearningService baselineLearningService,
                                    SecurityLearningService securityLearningService,
                                    SaasBaselineSeedService baselineSeedService,
                                    SaasThreatIntelligenceService threatIntelligenceService,
                                    SaasThreatKnowledgePackService threatKnowledgePackService,
                                    SaasDetectionStrategyPackService detectionStrategyPackService,
                                    PromptContextAuthorizationService promptContextAuthorizationService,
                                    PromptContextAuditRecorder promptContextAuditRecorder,
                                    PipelineOrchestrator pipelineOrchestrator,
                                    TieredStrategyProperties tieredStrategyProperties,
                                    StructuredOutputCapabilityRegistry structuredOutputCapabilityRegistry,
                                    ExecutorService ragRetrievalExecutor) {
        super(eventEnricher, promptTemplate,
                behaviorVectorService, unifiedVectorService, baselineLearningService,
                promptContextAuthorizationService, promptContextAuditRecorder, tieredStrategyProperties,
                structuredOutputCapabilityRegistry);
        this.dataStore = dataStore;
        this.securityLearningService = securityLearningService;
        this.baselineSeedService = baselineSeedService;
        this.threatIntelligenceService = threatIntelligenceService;
        this.threatKnowledgePackService = threatKnowledgePackService;
        this.detectionStrategyPackService = detectionStrategyPackService;
        this.pipelineOrchestrator = pipelineOrchestrator;
        this.ragRetrievalExecutor = ragRetrievalExecutor != null ? ragRetrievalExecutor : ContexaBackgroundExecution.executor();

        TieredStrategyProperties.Layer1.Cache cacheConfig = tieredStrategyProperties.getLayer1().getCache();
        this.sessionContextCache = ContexaCaffeine.newBuilder()
                .maximumSize(cacheConfig.getMaxSize())
                .expireAfterAccess(cacheConfig.getTtlMinutes(), TimeUnit.MINUTES)
                .recordStats()
                .build();
    }

    @Override
    public ThreatAssessment evaluate(SecurityEvent event) {

        SecurityDecision decision = analyzeWithContext(event);
        ZeroTrustAction autonomousAction = decision.resolveAutonomousAction();
        boolean shouldEscalate = autonomousAction == ZeroTrustAction.ESCALATE;
        String action = decision.getAction() != null ? decision.getAction().name() : null;

        return ThreatAssessment.builder()
                .eventId(event.getEventId())
                .assessedAt(LocalDateTime.now())
                .riskScore(null)
                .confidence(decision.getConfidence())
                .llmAuditRiskScore(decision.resolveAuditRiskScore())
                .llmAuditConfidence(decision.resolveAuditConfidence())
                .indicators(new ArrayList<>())
                .recommendedActions(List.of(mapActionToRecommendation(autonomousAction)))
                .strategyName("Layer1-Contextual")
                .shouldEscalate(shouldEscalate)
                .action(action)
                .autonomousAction(autonomousAction.name())
                .llmDecisionPresent(decision.getLlmDecisionPresent())
                .technicalFallbackApplied(decision.getTechnicalFallbackApplied())
                .technicalFallbackCategory(decision.getTechnicalFallbackCategory())
                .technicalFallbackReason(decision.getTechnicalFallbackReason())
                .technicalFallbackAction(decision.getTechnicalFallbackAction())
                .responseActionFallbackApplied(decision.getResponseActionFallbackApplied())
                .responseActionFallbackCategory(decision.getResponseActionFallbackCategory())
                .responseActionFallbackReason(decision.getResponseActionFallbackReason())
                .responseActionFallbackAction(decision.getResponseActionFallbackAction())
                .reasoning(decision.getReasoning())
                .llmReasoning(decision.getLlmReasoning())
                .reasonCodes(decision.getReasonCodes())
                .hypotheses(decision.getHypotheses())
                .citationCheck(decision.getCitationCheck())
                .autonomyConstraintApplied(decision.getAutonomyConstraintApplied())
                .autonomyConstraintReasons(decision.getAutonomyConstraintReasons())
                .autonomyConstraintSummary(decision.getAutonomyConstraintSummary())
                .autonomyConstraintPolicy(decision.getAutonomyConstraintPolicy())
                .autonomyConstraintSource(decision.getAutonomyConstraintSource())
                .autonomyConstraintVersion(decision.getAutonomyConstraintVersion())
                .fieldProvenance(decision.getFieldProvenance())
                .build();
    }

    public SecurityDecision analyzeWithContext(SecurityEvent event) {
        log.info("[Layer1ContextualStrategy.analyzeWithContext] Start processing event {}", event.getEventId());
        long startTime = System.currentTimeMillis();
        long sessionContextMs = 0L;
        long ragSearchMs = 0L;
        long ragBlockedMs = 0L;
        long behaviorAnalysisMs = 0L;
        long promptBuildMs = 0L;
        long llmExecutionMs = 0L;
        long responseParseMs = 0L;
        long promptTelemetryMs = 0L;
        long decisionConvertMs = 0L;
        long runtimeTelemetryMs = 0L;
        long escalateClassificationMs = 0L;
        long contextEnrichMs = 0L;
        long postProcessMs = 0L;

        try {
            // The past record search starts at the entry and runs while the stages before the prompt work.
            long ragSearchStart = System.currentTimeMillis();
            PendingRagRetrieval pendingRag = startRelatedContextRetrieval(event);

            long sessionContextStart = System.currentTimeMillis();
            SessionContext sessionContext = buildSessionContext(event);
            sessionContextMs = System.currentTimeMillis() - sessionContextStart;

            long behaviorAnalysisStart = System.currentTimeMillis();
            BaseBehaviorAnalysis behaviorAnalysis = analyzeBehaviorPatternsBase(event, baselineLearningService, List.of());
            behaviorAnalysisMs = System.currentTimeMillis() - behaviorAnalysisStart;

            long promptBuildStart = System.currentTimeMillis();
            SecurityDecisionStandardPromptTemplate.SessionContext sessionCtx = convertToTemplateSessionContext(sessionContext);
            SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorCtx = convertToTemplateBehaviorAnalysis(behaviorAnalysis, event);
            annotateThreatKnowledgeContext(event, behaviorCtx);
            promptBuildMs = System.currentTimeMillis() - promptBuildStart;

            // The records are first needed here: wait for them as long as the wait allows from here.
            long ragWaitStart = System.currentTimeMillis();
            RagRetrievalOutcome ragOutcome = awaitRelatedContext(event, pendingRag);
            ragBlockedMs = pendingRag.blockedMs() + (System.currentTimeMillis() - ragWaitStart);
            ragSearchMs = System.currentTimeMillis() - ragSearchStart;
            List<Document> relatedDocuments = ragOutcome.relatedDocuments();
            behaviorAnalysis.setSimilarEvents(ragOutcome.similarEvents());

            long escalationCacheStart = System.currentTimeMillis();
            cacheEscalationContext(event.getEventId(), sessionCtx, behaviorCtx, relatedDocuments);
            promptBuildMs += System.currentTimeMillis() - escalationCacheStart;
            long llmTimeoutMs = tieredStrategyProperties.getLayer1().getTimeout().getLlmMs();

            SecurityResponse response = null;
            SecurityDecisionResponse pipelineResponse = null;
            clearPromptRuntimeTelemetry(event);
            if (pipelineOrchestrator != null) {
                long llmExecutionStart = System.currentTimeMillis();
                // Apply layer1.timeout.llmMs to the blocking pipeline call so a stalled
                // upstream model never wedges Layer 1 indefinitely. A timeout is an
                // IllegalStateException, which the outer catch converts to a technical
                // fallback decision (ESCALATE to Layer 2). The time the model call
                // waits at its server's gate is not counted; the event's deadline bounds it.
                pipelineResponse = awaitPipeline(executeSecurityDecisionPipeline(
                                pipelineOrchestrator,
                                event,
                                sessionCtx,
                                behaviorCtx,
                                relatedDocuments),
                        llmTimeoutMs, event,
                        limitMs -> new IllegalStateException("Timeout on blocking read for "
                                + TimeUnit.MILLISECONDS.toNanos(limitMs) + " NANOSECONDS"));
                llmExecutionMs = System.currentTimeMillis() - llmExecutionStart;

                if (pipelineResponse == null) {
                    throw new IllegalStateException("Layer1 structured security decision pipeline returned null");
                }

                long responseParseStart = System.currentTimeMillis();
                response = validateAndFixResponse(pipelineResponse.toSecurityResponse());
                responseParseMs = System.currentTimeMillis() - responseParseStart;
                long promptTelemetryStart = System.currentTimeMillis();
                capturePromptRuntimeTelemetry(event, pipelineResponse);
                promptTelemetryMs = System.currentTimeMillis() - promptTelemetryStart;
            } else {
                throw new IllegalStateException("Layer1 PipelineOrchestrator not available");
            }

            long decisionConvertStart = System.currentTimeMillis();
            SecurityDecision decision = convertToSecurityDecision(response, event);
            decisionConvertMs = System.currentTimeMillis() - decisionConvertStart;
            long runtimeTelemetryStart = System.currentTimeMillis();
            decision.setLlmDecisionPresent(true);
            decision.setTechnicalFallbackApplied(false);
            applySecurityDecisionRuntimeTelemetry(decision, pipelineResponse);
            applyCanonicalDecisionReasoning(decision, event, relatedDocuments);
            applyMinimumActionRules(decision, event);
            decision.setProcessingTimeMs(System.currentTimeMillis() - startTime);
            decision.setProcessingLayer(1);
            runtimeTelemetryMs = System.currentTimeMillis() - runtimeTelemetryStart;
            long escalateClassificationStart = System.currentTimeMillis();
            recordLayer1EscalateClassification(event, decision);
            escalateClassificationMs = System.currentTimeMillis() - escalateClassificationStart;

            if (securityLearningService != null) {
                long postProcessStart = System.currentTimeMillis();
                securityLearningService.postProcessDecision(event, decision);
                postProcessMs = System.currentTimeMillis() - postProcessStart;
            }

            long contextEnrichStart = System.currentTimeMillis();
            enrichDecisionWithContext(
                    decision,
                    sessionContext,
                    behaviorAnalysis,
                    sessionContextMs,
                    ragSearchMs,
                    ragBlockedMs,
                    behaviorAnalysisMs,
                    promptBuildMs,
                    llmExecutionMs,
                    responseParseMs,
                    postProcessMs);
            contextEnrichMs = System.currentTimeMillis() - contextEnrichStart;
            recordLayer1TimingMetadata(
                    event,
                    sessionContextMs,
                    ragSearchMs,
                    ragBlockedMs,
                    behaviorAnalysisMs,
                    promptBuildMs,
                    llmExecutionMs,
                    responseParseMs,
                    postProcessMs,
                    promptTelemetryMs,
                    decisionConvertMs,
                    runtimeTelemetryMs,
                    escalateClassificationMs,
                    contextEnrichMs,
                    System.currentTimeMillis() - startTime);

            log.info("[Layer1ContextualStrategy.analyzeWithContext] End. SessionContext: {} ms, RAG Search: {} ms, Behavior Analysis: {} ms, Prompt Build: {} ms, LLM Execution: {} ms, Response Parse: {} ms, Prompt Telemetry: {} ms, Decision Convert: {} ms, Runtime Telemetry: {} ms, Escalate Classification: {} ms, Post Process: {} ms, Context Enrich: {} ms. Total: {} ms",
                    sessionContextMs, ragSearchMs, behaviorAnalysisMs, promptBuildMs, llmExecutionMs, responseParseMs, promptTelemetryMs, decisionConvertMs, runtimeTelemetryMs, escalateClassificationMs, postProcessMs, contextEnrichMs, (System.currentTimeMillis() - startTime));

            return decision;

        } catch (Exception e) {
            if (ModelServerSignals.isTimeLimit(e)) {
                // The analysis ended at its time limit; the escalation below is the defined outcome.
                log.warn("Layer 1 analysis ended at its time limit for event {}: {}", event.getEventId(), e.toString());
            } else {
                log.error("Layer 1 analysis failed for event {}", event.getEventId(), e);
            }
            SecurityDecision fallbackDecision = createTechnicalFallbackDecision(
                    event,
                    ZeroTrustAction.ESCALATE,
                    "[AI Native] Layer 1 analysis failed - escalating to Layer 2",
                    resolveTechnicalFailureCategory(e),
                    startTime,
                    1);
            recordLayer1EscalateClassification(event, fallbackDecision);
            return fallbackDecision;
        }
    }

    public Mono<SecurityDecision> analyzeWithContextAsync(SecurityEvent event) {
        long totalTimeoutMs = tieredStrategyProperties.getLayer1().getTimeout().getTotalMs();
        long startTime = System.currentTimeMillis();
        return Mono.fromCallable(() -> analyzeWithContext(event))
                // On a thread of its own, so the total budget holds for a synchronous analysis.
                .subscribeOn(ContexaBackgroundExecution.scheduler())
                .timeout(Duration.ofMillis(totalTimeoutMs), ContexaReactorResources.timer())
                .onErrorResume(throwable -> {
                    log.error("[Layer1][AI Native v4.3.0] Async analysis failed or timed out ({}ms)",
                            totalTimeoutMs, throwable);
                    SecurityDecision fallbackDecision = createTechnicalFallbackDecision(
                            event,
                            ZeroTrustAction.ESCALATE,
                            "[AI Native] Layer 1 async analysis failed - escalating to Layer 2",
                            resolveTechnicalFailureCategory(throwable),
                            startTime,
                            1);
                    recordLayer1EscalateClassification(event, fallbackDecision);
                    return Mono.just(fallbackDecision);
                });
    }

    private SessionContext buildSessionContext(SecurityEvent event) {
        String sessionId = event.getSessionId();
        // A shadow run's copy reads no cached session and adds nothing to it.
        boolean shadow = PromptShadowRun.isShadow(event);
        if (sessionId != null && !shadow) {
            SessionContext cached = sessionContextCache.getIfPresent(sessionId);
            if (cached != null && cached.isValid()) {
                // The cached session keeps its request summaries; what the session stored since (an MFA, a refusal)
                // and its current authentication method are read again, so the first event does not fix them.
                cached.refresh(event, readStoredSessionActions(sessionId));
                cached.addEvent(event);
                return cached;
            }
        }

        SessionContext context = new SessionContext();
        context.setSessionId(sessionId);
        context.setUserId(event.getUserId());
        context.setIpAddress(event.getSourceIp());
        // The session clock is the event clock. The session starts at its sign-in (or creation) when known, as the
        // session narrative does, else at its first analysed event.
        SessionStart start = SessionStart.of(event);
        context.setStartTime(start != null ? start.at()
                : event.getTimestamp() != null ? event.getTimestamp() : Instant.now());

        if (event.getMetadata() != null) {
            Object authMethodObj = event.getMetadata().get("authMethod");
            if (authMethodObj instanceof String) {
                context.setAuthMethod((String) authMethodObj);
            }
        }

        if (event.getUserAgent() != null) {
            context.setUserAgent(event.getUserAgent());
        }

        if (sessionId != null) {
            List<String> storedActions = readStoredSessionActions(sessionId);
            if (!storedActions.isEmpty()) {
                context.setRecentActions(storedActions);
                context.setAccessFrequency(storedActions.size());
            }
            context.rememberStoredActions(storedActions);
        }
        if (context.getAccessFrequency() <= 0 && event.getMetadata() != null) {
            Object recentRequestCountObj = event.getMetadata().get("recentRequestCount");
            if (recentRequestCountObj instanceof Number) {
                context.setAccessFrequency(((Number) recentRequestCountObj).intValue());
            }
        }
        context.addEvent(event);
        if (sessionId != null && context.getUserId() != null && !shadow) {
            sessionContextCache.put(sessionId, context);
        }
        return context;
    }

    /** The session's stored actions that belong in the prompt, oldest first; none when they cannot be read. */
    private List<String> readStoredSessionActions(String sessionId) {
        if (sessionId == null || dataStore == null) {
            return List.of();
        }
        try {
            return dataStore.getRecentSessionActions(sessionId, 10).stream()
                    .filter(PromptRelevantRequestPathPolicy::isPromptRelevantActionSummary)
                    .toList();
        } catch (Exception e) {
            log.error("[Layer1] Failed to retrieve recent actions: {}", e.getMessage());
            return List.of();
        }
    }

    private List<Document> searchRelatedContext(SecurityEvent event) {
        double similarityThreshold = tieredStrategyProperties.getLayer1().getRag().getSimilarityThreshold();
        int topK = tieredStrategyProperties.getLayer1().getVectorSearchLimit();
        return searchRelatedContextBase(event, topK, similarityThreshold);
    }

    /**
     * Starts the past record search at the analysis entry. The search runs on a copy of the event while the stages
     * before the prompt work and is waited for where the records are first needed.
     */
    private PendingRagRetrieval startRelatedContextRetrieval(SecurityEvent event) {
        // The bundle decides how the past records are read, so it is fixed on the event before the search copy.
        promptBundleOf(event);
        return submitRelatedContextRetrieval(copyEventForRagRetrieval(event));
    }

    private PendingRagRetrieval submitRelatedContextRetrieval(SecurityEvent retrievalEvent) {
        try {
            Future<RagRetrievalOutcome> future = ragRetrievalExecutor.submit(() -> {
                List<Document> relatedDocuments = searchRelatedContext(retrievalEvent);
                List<String> similarEvents = extractSimilarEventsSummary(relatedDocuments);
                return new RagRetrievalOutcome(relatedDocuments, similarEvents);
            });
            return new PendingRagRetrieval(retrievalEvent, future, null, null, 0L);
        }
        catch (RuntimeException submitFailure) {
            return new PendingRagRetrieval(retrievalEvent, null, submitFailure, null, 0L);
        }
    }

    /** Waits for a started past record search for as long as the wait allows, counted from here. */
    private RagRetrievalOutcome awaitRelatedContext(SecurityEvent event, PendingRagRetrieval pending) {
        if (pending.outcome() != null) {
            return pending.outcome();
        }
        long ragTimeoutMs = Math.max(1L, tieredStrategyProperties.getLayer1().getTimeout().getRagMs());
        long ragWaitMs = resolveLayer1RagWaitMs(event, ragTimeoutMs);
        SecurityEvent retrievalEvent = pending.retrievalEvent();
        Future<RagRetrievalOutcome> future = pending.future();
        try {
            if (pending.failure() != null) {
                throw pending.failure();
            }

            long retrievalStartedAt = System.currentTimeMillis();
            RagRetrievalOutcome outcome = future.get(ragWaitMs, TimeUnit.MILLISECONDS);
            long retrievalElapsedMs = System.currentTimeMillis() - retrievalStartedAt;
            if (retrievalEvent != event) {
                copyRagRetrievalMetadata(retrievalEvent, event);
            }
            annotateRagInteractiveBudget(event, ragWaitMs, ragTimeoutMs, false);
            if (event != null && event.getMetadata() != null
                    && Boolean.TRUE.equals(event.getMetadata().get("ragTimedOut"))) {
                // Preserve a timeout already recorded by the underlying vector lookup.
                return outcome;
            }
            if (!hasRagUnavailableMetadata(event)) {
                annotateRagRetrievalResult(event, outcome.relatedDocuments(), false, null, false);
            } else if (isRagBudgetInterrupted(event) || retrievalElapsedMs >= Math.max(1L, ragWaitMs - 25L)) {
                annotateRagBudgetExpired(event, ragWaitMs, retrievalElapsedMs);
            }
            return outcome;
        } catch (TimeoutException timeoutException) {
            boolean backgroundWarmup = shouldContinueRagWarmupAfterInteractiveTimeout(event);
            if (!backgroundWarmup && future != null) {
                future.cancel(true);
            }
            annotateRagRetrievalResult(event, List.of(), true, timeoutException, true);
            annotateRagInteractiveBudget(event, ragWaitMs, ragTimeoutMs, backgroundWarmup);
            log.warn("[Layer1] RAG retrieval exceeded hot-path wait budget after {}ms for event {}. fullTimeoutMs={}, backgroundWarmup={}",
                    ragWaitMs,
                    event != null ? event.getEventId() : "unknown",
                    ragTimeoutMs,
                    backgroundWarmup,
                    timeoutException);
            return RagRetrievalOutcome.empty();
        } catch (ExecutionException executionException) {
            Throwable cause = executionException.getCause() instanceof Exception
                    ? executionException.getCause()
                    : executionException;
            Exception ragFailure = cause instanceof Exception
                    ? (Exception) cause
                    : new RuntimeException(cause);
            annotateRagRetrievalResult(event, List.of(), true, ragFailure, false);
            log.error("[Layer1] RAG retrieval failed for event {}. Continuing with empty relatedDocuments.",
                    event != null ? event.getEventId() : "unknown",
                    ragFailure);
            return RagRetrievalOutcome.empty();
        } catch (Exception ragFailure) {
            annotateRagRetrievalResult(event, List.of(), true, ragFailure, false);
            log.error("[Layer1] RAG retrieval failed for event {}. Continuing with empty relatedDocuments.",
                    event != null ? event.getEventId() : "unknown",
                    ragFailure);
            return RagRetrievalOutcome.empty();
        }
    }

    @Override
    protected long resolveSimilarCaseWaitBudgetMs() {
        TieredStrategyProperties.Layer1.Timeout timeout = tieredStrategyProperties.getLayer1().getTimeout();
        if (timeout == null) {
            return 0L;
        }
        long fullTimeoutMs = Math.max(1L, timeout.getRagMs());
        long interactiveWaitMs = timeout.getInteractiveRagWaitMs();
        if (interactiveWaitMs <= 0L) {
            return 0L;
        }
        // Leave a small margin inside interactiveRagWaitMs so exact SQL records always return before outer timeout.
        long budget = Math.min(fullTimeoutMs, Math.max(1L, interactiveWaitMs));
        return Math.max(50L, budget - 50L);
    }

    @Override
    protected boolean shouldContinueSimilarWarmupAfterBudget() {
        return shouldContinueRagWarmupAfterInteractiveTimeout(null);
    }

    private long resolveLayer1RagWaitMs(SecurityEvent event, long ragTimeoutMs) {
        long fullTimeoutMs = Math.max(1L, ragTimeoutMs);
        long interactiveWaitMs = tieredStrategyProperties.getLayer1().getTimeout().getInteractiveRagWaitMs();
        if (interactiveWaitMs <= 0L) {
            return fullTimeoutMs;
        }
        return Math.min(fullTimeoutMs, Math.max(1L, interactiveWaitMs));
    }

    private boolean shouldContinueRagWarmupAfterInteractiveTimeout(SecurityEvent event) {
        TieredStrategyProperties.Layer1.Timeout timeout = tieredStrategyProperties.getLayer1().getTimeout();
        return timeout != null && timeout.isBackgroundRagWarmupOnInteractiveTimeout();
    }

    private void copyRagRetrievalMetadata(SecurityEvent source, SecurityEvent target) {
        if (source == null || target == null || source.getMetadata() == null) {
            return;
        }
        Map<String, Object> targetMetadata = mutableMetadata(target);
        for (Map.Entry<String, Object> entry : source.getMetadata().entrySet()) {
            String key = entry.getKey();
            if (isRagRetrievalMetadataKey(key)) {
                targetMetadata.put(key, entry.getValue());
            }
        }
    }

    private boolean isRagRetrievalMetadataKey(String key) {
        if (!StringUtils.hasText(key)) {
            return false;
        }
        return key.startsWith("rag")
                || key.startsWith("relatedDocument")
                || key.endsWith("DocumentCount")
                || key.equals("requestedDocumentCount")
                || key.equals("allowedDocumentCount")
                || key.equals("deniedDocumentCount")
                || key.equals("promptContextAuditPayload")
                || key.equals("promptContextAuditForwarded");
    }
    private void annotateRagInteractiveBudget(SecurityEvent event,
                                              long ragWaitMs,
                                              long ragTimeoutMs,
                                              boolean backgroundWarmup) {
        Map<String, Object> metadata = mutableMetadata(event);
        if (metadata == null) {
            return;
        }
        metadata.put("ragInteractiveWaitMs", Math.max(1L, ragWaitMs));
        metadata.put("ragFullTimeoutMs", Math.max(1L, ragTimeoutMs));
        metadata.put("ragRuntimeBudgetPolicy", ragWaitMs < ragTimeoutMs
                ? (backgroundWarmup ? "INTERACTIVE_WAIT_WITH_BACKGROUND_WARMUP" : "INTERACTIVE_WAIT_CANCEL_ON_TIMEOUT")
                : "FULL_WAIT");
        if (backgroundWarmup) {
            metadata.put("ragBackgroundWarmup", true);
            metadata.put("ragFailureMessage",
                    "RAG retrieval exceeded the interactive hot-path budget; background lookup continues for cache warm-up.");
        } else {
            metadata.remove("ragBackgroundWarmup");
        }
        if (Boolean.TRUE.equals(metadata.get("ragTimedOut"))) {
            metadata.put("ragTimeoutMs", Math.max(1L, ragWaitMs));
        }
    }

    static Map<String, Object> mutableMetadata(SecurityEvent event) {
        if (event == null) {
            return null;
        }
        Map<String, Object> metadata = event.getMetadata();
        if (metadata == null) {
            metadata = new LinkedHashMap<>();
            event.setMetadata(metadata);
        } else if (!(metadata instanceof LinkedHashMap) && !(metadata instanceof HashMap)
                && !SecurityEvent.isGuardedMetadata(metadata)) {
            metadata = new LinkedHashMap<>(metadata);
            event.setMetadata(metadata);
        }
        return metadata;
    }
    private SecurityDecisionStandardPromptTemplate.SessionContext convertToTemplateSessionContext(SessionContext sessionContext) {
        SecurityDecisionStandardPromptTemplate.SessionContext ctx = new SecurityDecisionStandardPromptTemplate.SessionContext();
        ctx.setSessionId(sessionContext.getSessionId());
        ctx.setUserId(sessionContext.getUserId());
        ctx.setAuthMethod(sessionContext.getAuthMethod());
        ctx.setRecentActions(sessionContext.getRecentActions());

        if (sessionContext.getStartTime() != null) {
            ctx.setSessionAgeMinutes((int) Math.max(0, sessionContext.getSessionDuration()));
        }
        ctx.setRequestCount(sessionContext.getAccessFrequency());
        return ctx;
    }

    private SecurityDecisionStandardPromptTemplate.BehaviorAnalysis convertToTemplateBehaviorAnalysis(
            BaseBehaviorAnalysis behaviorAnalysis,
            SecurityEvent event) {
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis ctx = new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();
        ctx.setBaselineEstablished(behaviorAnalysis.isBaselineEstablished());

        enrichBehaviorAnalysisWithRuntimeLearningSupport(
                ctx,
                event,
                baselineSeedService,
                threatIntelligenceService,
                threatKnowledgePackService,
                detectionStrategyPackService);

        return ctx;
    }

    private SecurityDecision convertToSecurityDecision(SecurityResponse response,
                                                       SecurityEvent event) {
        return convertToSecurityDecisionBase(response, event);
    }

    private void annotateRagRetrievalResult(
            SecurityEvent event,
            List<Document> relatedDocuments,
            boolean ragUnavailable,
            Exception ragFailure,
            boolean ragTimedOut) {
        if (event == null) {
            return;
        }
        Map<String, Object> metadata = mutableMetadata(event);

        if (ragUnavailable && !ragTimedOut && isRagBudgetFailure(ragFailure)) {
            long ragTimeoutMs = Math.max(1L, tieredStrategyProperties.getLayer1().getTimeout().getRagMs());
            annotateRagBudgetExpired(event, ragTimeoutMs, ragTimeoutMs);
            return;
        }

        metadata.put("ragUnavailable", ragUnavailable);
        metadata.put("ragTimedOut", ragTimedOut);
        // v1.0: the counts and states are the exact lookup's; the similar cases are drawn apart.
        int relatedDocumentCount = SimilarCases.exact(relatedDocuments).size();
        boolean hasSearchLedgerMetadata = hasRagSearchLedgerMetadata(metadata);
        metadata.put("ragSearchExecuted", true);
        if (!hasSearchLedgerMetadata || ragUnavailable || ragTimedOut) {
            metadata.put("ragRetrievalState", ragRetrievalState(ragUnavailable, ragTimedOut, relatedDocumentCount));
        }
        Object retrievalState = metadata.get("ragRetrievalState");
        boolean permissionFiltered = Boolean.TRUE.equals(metadata.get("ragPermissionFiltered"))
                || "PERMISSION_FILTERED".equals(retrievalState);
        metadata.put("ragProjectionState", relatedDocumentCount > 0
                ? "PROJECTED"
                : (permissionFiltered ? "PERMISSION_FILTERED_DECLARED" : "ZERO_RESULTS_DECLARED"));
        metadata.put("ragProjectedToFinalPrompt", relatedDocumentCount > 0);
        metadata.put("ragStatusProjectedToFinalPrompt", true);
        metadata.put("relatedDocumentCount", relatedDocumentCount);
        metadata.put("relatedDocumentsCount", relatedDocumentCount);
        metadata.putIfAbsent("ragCandidateDocumentCount", relatedDocumentCount);
        metadata.putIfAbsent("ragAuthorizedDocumentCount", relatedDocumentCount);
        metadata.putIfAbsent("ragDeniedDocumentCount", 0);
        metadata.putIfAbsent("ragPermissionFiltered", permissionFiltered);
        if (relatedDocumentCount == 0) {
            metadata.putIfAbsent("ragAbsenceReason", ragUnavailable
                    ? (ragTimedOut ? "TIMEOUT" : "UNAVAILABLE")
                    : (permissionFiltered ? "PERMISSION_FILTER_EXCLUDED" : "ZERO_RESULTS"));
        } else {
            metadata.remove("ragAbsenceReason");
        }
        if (!ragUnavailable) {
            metadata.remove("ragFailureType");
            metadata.remove("ragFailureMessage");
            metadata.remove("ragTimeoutMs");
            return;
        }

        metadata.put("ragFailureType", ragFailure != null ? ragFailure.getClass().getName() : "unknown");
        metadata.put("ragFailureMessage",
                ragFailure != null && ragFailure.getMessage() != null ? ragFailure.getMessage() : "RAG retrieval unavailable");
        if (ragTimedOut) {
            metadata.put("ragTimeoutMs", Math.max(1L, tieredStrategyProperties.getLayer1().getTimeout().getRagMs()));
        } else {
            metadata.remove("ragTimeoutMs");
        }
    }

    private boolean hasRagSearchLedgerMetadata(Map<String, Object> metadata) {
        return metadata.containsKey("ragRetrievalState")
                || metadata.containsKey("ragCandidateDocumentCount")
                || metadata.containsKey("ragAuthorizedDocumentCount")
                || metadata.containsKey("ragDeniedDocumentCount")
                || metadata.containsKey("ragPermissionFiltered")
                || metadata.containsKey("requestedDocumentCount")
                || metadata.containsKey("allowedDocumentCount")
                || metadata.containsKey("deniedDocumentCount");
    }

    private String ragRetrievalState(boolean ragUnavailable, boolean ragTimedOut, int relatedDocumentCount) {
        if (ragTimedOut) {
            return "TIMEOUT";
        }
        if (ragUnavailable) {
            return "UNAVAILABLE";
        }
        return relatedDocumentCount > 0 ? "AVAILABLE" : "ZERO_RESULTS";
    }

    
    private void annotateRagBudgetExpired(SecurityEvent event, long ragTimeoutMs, long elapsedMs) {
        if (event == null) {
            return;
        }
        Map<String, Object> metadata = event.getMetadata();
        if (metadata == null) {
            metadata = new LinkedHashMap<>();
            event.setMetadata(metadata);
        }
        metadata.put("ragUnavailable", false);
        metadata.put("ragTimedOut", true);
        metadata.put("ragSearchExecuted", true);
        metadata.put("ragRetrievalState", "BUDGET_EXPIRED");
        metadata.put("ragAbsenceReason", "BUDGET_EXPIRED");
        metadata.put("ragProjectionState", "BUDGET_EXPIRED_DECLARED");
        metadata.put("ragProjectedToFinalPrompt", false);
        metadata.put("ragStatusProjectedToFinalPrompt", true);
        metadata.put("relatedDocumentCount", 0);
        metadata.put("relatedDocumentsCount", 0);
        metadata.put("ragTimeoutMs", Math.max(1L, ragTimeoutMs));
        metadata.put("ragElapsedMs", Math.max(0L, elapsedMs));
        metadata.remove("ragFailureType");
        metadata.remove("ragFailureMessage");
    }
    private boolean isRagBudgetFailure(Exception ragFailure) {
        if (ragFailure == null || ragFailure.getMessage() == null) {
            return false;
        }
        String normalized = ragFailure.getMessage().toLowerCase(Locale.ROOT);
        return normalized.contains("interrupted") || normalized.contains("timed out");
    }

    private boolean isRagBudgetInterrupted(SecurityEvent event) {
        if (event == null || event.getMetadata() == null) {
            return false;
        }
        Object failureMessage = event.getMetadata().get("ragFailureMessage");
        if (!(failureMessage instanceof String message)) {
            return false;
        }
        String normalized = message.toLowerCase(Locale.ROOT);
        return normalized.contains("interrupted") || normalized.contains("timed out");
    }

    private boolean hasRagUnavailableMetadata(SecurityEvent event) {
        return event != null
                && event.getMetadata() != null
                && Boolean.TRUE.equals(event.getMetadata().get("ragUnavailable"));
    }

    void recordLayer1TimingMetadata(
            SecurityEvent event,
            long sessionContextMs,
            long ragSearchMs,
            long ragBlockedMs,
            long behaviorAnalysisMs,
            long promptBuildMs,
            long pipelineBlockMs,
            long responseValidateMs,
            long postProcessMs,
            long promptTelemetryMs,
            long decisionConvertMs,
            long runtimeTelemetryMs,
            long escalateClassificationMs,
            long contextEnrichMs,
            long totalMs) {
        if (event == null) {
            return;
        }
        event.addMetadata("layer1SessionContextMs", sessionContextMs);
        event.addMetadata("layer1RagSearchMs", ragSearchMs);
        // The search runs while the stages before the prompt work: only the time blocked on it adds to the total.
        event.addMetadata("layer1RagWaitMs", ragBlockedMs);
        event.addMetadata("layer1BehaviorAnalysisMs", behaviorAnalysisMs);
        event.addMetadata("layer1PromptPreparationMs", promptBuildMs);
        event.addMetadata("layer1PipelineBlockMs", pipelineBlockMs);
        event.addMetadata("layer1ResponseValidateMs", responseValidateMs);
        event.addMetadata("layer1PostProcessMs", postProcessMs);
        event.addMetadata("layer1PromptTelemetryCaptureMs", promptTelemetryMs);
        event.addMetadata("layer1DecisionConvertMs", decisionConvertMs);
        event.addMetadata("layer1RuntimeTelemetryApplyMs", runtimeTelemetryMs);
        event.addMetadata("layer1EscalateClassificationMs", escalateClassificationMs);
        event.addMetadata("layer1ContextEnrichMs", contextEnrichMs);
        long accountedMs = sessionContextMs + ragBlockedMs + behaviorAnalysisMs + promptBuildMs + pipelineBlockMs
                + responseValidateMs + postProcessMs + promptTelemetryMs + decisionConvertMs + runtimeTelemetryMs
                + escalateClassificationMs + contextEnrichMs;
        long unaccountedMs = Math.max(0L, totalMs - accountedMs);
        event.addMetadata("layer1UnaccountedMs", unaccountedMs);
        event.addMetadata("layer1TotalMs", totalMs);
        event.addMetadata("ragVectorMs", ragSearchMs);
        event.addMetadata("pipelineBlockMs", pipelineBlockMs);
        log.info("[Layer1ContextualStrategy.timing] eventId={} sessionContextMs={} ragSearchMs={} behaviorAnalysisMs={} promptPreparationMs={} pipelineBlockMs={} responseValidateMs={} promptTelemetryMs={} decisionConvertMs={} runtimeTelemetryMs={} escalateClassificationMs={} postProcessMs={} contextEnrichMs={} unaccountedMs={} totalMs={}",
                event.getEventId(),
                sessionContextMs,
                ragSearchMs,
                behaviorAnalysisMs,
                promptBuildMs,
                pipelineBlockMs,
                responseValidateMs,
                promptTelemetryMs,
                decisionConvertMs,
                runtimeTelemetryMs,
                escalateClassificationMs,
                postProcessMs,
                contextEnrichMs,
                unaccountedMs,
                totalMs);
    }
    private void recordLayer1EscalateClassification(SecurityEvent event, SecurityDecision decision) {
        if (event == null || decision == null) {
            return;
        }
        ZeroTrustAction action = decision.resolveAutonomousAction();
        boolean technicalFallback = Boolean.TRUE.equals(decision.getTechnicalFallbackApplied());
        boolean technicalFallbackEscalate = technicalFallback && action == ZeroTrustAction.ESCALATE;
        boolean modelDecidedEscalate = !technicalFallback && action == ZeroTrustAction.ESCALATE;
        String reasonType;
        if (technicalFallbackEscalate) {
            reasonType = "TECHNICAL_FALLBACK_ESCALATE";
        } else if (modelDecidedEscalate) {
            reasonType = "MODEL_DECIDED_ESCALATE";
        } else {
            reasonType = "NOT_ESCALATED";
        }
        event.addMetadata("layer1EscalateReasonType", reasonType);
        event.addMetadata("layer1ModelDecidedEscalate", modelDecidedEscalate);
        event.addMetadata("layer1TechnicalFallbackEscalate", technicalFallbackEscalate);
        event.addMetadata("layer1TechnicalFallbackApplied", technicalFallback);
        if (decision.getTechnicalFallbackCategory() != null) {
            event.addMetadata("layer1TechnicalFallbackCategory", decision.getTechnicalFallbackCategory());
        }
        if (decision.getTechnicalFallbackReason() != null) {
            event.addMetadata("layer1TechnicalFallbackReason", decision.getTechnicalFallbackReason());
        }
    }
    private void enrichDecisionWithContext(SecurityDecision decision,
                                           SessionContext sessionContext,
                                           BaseBehaviorAnalysis behaviorAnalysis,
                                           long sessionContextMs,
                                           long ragSearchMs,
                                           long ragBlockedMs,
                                           long behaviorAnalysisMs,
                                           long promptBuildMs,
                                           long llmExecutionMs,
                                           long responseParseMs,
                                           long postProcessMs) {

        Map<String, Object> sessionData = new HashMap<>();
        sessionData.put("sessionId", RequestFactRedaction.sessionReference(sessionContext.getSessionId()));
        sessionData.put("userId", sessionContext.getUserId());
        sessionData.put("sessionDuration", sessionContext.getSessionDuration());
        sessionData.put("accessFrequency", sessionContext.getAccessFrequency());
        sessionData.put("sessionContextBuildMs", sessionContextMs);
        sessionData.put("ragSearchMs", ragSearchMs);
        sessionData.put("behaviorAnalysisMs", behaviorAnalysisMs);
        sessionData.put("promptBuildMs", promptBuildMs);
        sessionData.put("llmExecutionMs", llmExecutionMs);
        sessionData.put("responseParseMs", responseParseMs);
        sessionData.put("postProcessMs", postProcessMs);
        // The search overlaps the earlier stages: only the time blocked on it is preparation time.
        sessionData.put("preLlmPreparationMs", sessionContextMs + ragBlockedMs + behaviorAnalysisMs + promptBuildMs);

        decision.setSessionContext(sessionData);
        if (decision.getBehaviorPatterns() == null) {
            decision.setBehaviorPatterns(new ArrayList<>());
        }
        decision.getBehaviorPatterns().addAll(behaviorAnalysis.getSimilarEvents());
    }

    @Override
    protected String getLayerName() {
        return "Layer1";
    }

    private String mapActionToRecommendation(ZeroTrustAction action) {
        return switch (action) {
            case ALLOW -> "ALLOW";
            case BLOCK -> "BLOCK_IMMEDIATELY";
            case CHALLENGE -> "REQUIRE_MFA";
            case ESCALATE, PENDING_ANALYSIS -> "ESCALATE_TO_EXPERT";
        };
    }

    private class SessionContext extends BaseSessionContext {

        private List<String> lastStoredActions = List.of();

        void rememberStoredActions(List<String> storedActions) {
            lastStoredActions = List.copyOf(storedActions);
        }

        /** The session's current authentication method and the stored actions added since the last request. */
        void refresh(SecurityEvent event, List<String> storedActions) {
            Object currentAuthMethod = event.getMetadata() != null ? event.getMetadata().get("authMethod") : null;
            if (currentAuthMethod instanceof String text && StringUtils.hasText(text)) {
                setAuthMethod(text);
            }
            int maxRecentActions = tieredStrategyProperties.getLayer1().getSession().getMaxRecentActions();
            for (String storedAction : storedActions.subList(alreadyRead(storedActions), storedActions.size())) {
                if (recentActions.size() >= maxRecentActions) {
                    recentActions.remove(0);
                }
                recentActions.add(storedAction);
                accessFrequency++;
            }
            rememberStoredActions(storedActions);
        }

        /**
         * How many of the stored actions were read at the last request: the longest end of that read which starts this
         * one. Records are compared by position, so a line stored twice in the same minute counts twice.
         */
        private int alreadyRead(List<String> storedActions) {
            for (int overlap = Math.min(lastStoredActions.size(), storedActions.size()); overlap > 0; overlap--) {
                List<String> lastEnd = lastStoredActions.subList(lastStoredActions.size() - overlap, lastStoredActions.size());
                if (lastEnd.equals(storedActions.subList(0, overlap))) {
                    return overlap;
                }
            }
            return 0;
        }

        public void addEvent(SecurityEvent event) {
            recordEventTime(event.getTimestamp());
            String requestPath = extractRequestPath(event);
            if (!PromptRelevantRequestPathPolicy.isPromptRelevantPath(requestPath)) {
                return;
            }
            accessFrequency++;

            int maxRecentActions = tieredStrategyProperties.getLayer1().getSession().getMaxRecentActions();
            if (recentActions.size() >= maxRecentActions) {
                recentActions.remove(0);
            }

            recentActions.add(buildActionSummary(event));
        }

        private String buildActionSummary(SecurityEvent event) {
            StringBuilder action = new StringBuilder();

            if (event.getTimestamp() != null) {
                action.append(String.format(Locale.ROOT, "%02d:%02d",
                        event.getLocalTimestamp().getHour(),
                        event.getLocalTimestamp().getMinute()));
            }
            action.append(" | ");

            if (event.getMetadata() != null) {
                Object method = event.getMetadata().get("httpMethod");
                if (method != null) action.append(method).append(" ");
            }

            String path = null;
            if (event.getMetadata() != null) {
                Object p = event.getMetadata().get("requestPath");
                if (p == null) p = event.getMetadata().get("targetResource");
                if (p != null) path = p.toString();
            }
            if (path != null) {
                action.append(path);
            } else if (event.getDescription() != null) {
                action.append(event.getDescription());
            }

            action.append(" | ");
            if (event.getSourceIp() != null) action.append(event.getSourceIp());

            return action.toString();
        }

        private String extractRequestPath(SecurityEvent event) {
            if (event == null || event.getMetadata() == null) {
                return null;
            }
            Object requestPath = event.getMetadata().get("requestPath");
            if (requestPath == null) {
                requestPath = event.getMetadata().get("targetResource");
            }
            return requestPath != null ? requestPath.toString() : null;
        }
    }

    /**
     * A past record search started at the analysis entry: the event it runs on, its future or the failure to start it,
     * or its outcome when it was already waited for, with the time the analysis was blocked on it.
     */
    private record PendingRagRetrieval(
            SecurityEvent retrievalEvent,
            Future<RagRetrievalOutcome> future,
            RuntimeException failure,
            RagRetrievalOutcome outcome,
            long blockedMs) {
    }

    private record RagRetrievalOutcome(
            List<Document> relatedDocuments,
            List<String> similarEvents) {

        private static RagRetrievalOutcome empty() {
            return new RagRetrievalOutcome(List.of(), List.of());
        }
    }

    /** The ids the session had before its id was replaced, from the context store. */
    @Override
    protected List<String> previousSessionIds(String sessionId) {
        return dataStore != null ? dataStore.getSessionPreviousIds(sessionId) : List.of();
    }
}
