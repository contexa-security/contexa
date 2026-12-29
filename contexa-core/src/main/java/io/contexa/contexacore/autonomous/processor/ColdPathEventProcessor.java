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
package io.contexa.contexacore.autonomous.processor;

import java.util.Locale;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.ThreatAssessment;
import io.contexa.contexacore.autonomous.event.CompositeLlmAnalysisEventListener;
import io.contexa.contexacore.autonomous.event.LlmAnalysisEventListener;
import io.contexa.contexacore.autonomous.store.ExpiringStateStore;
import io.contexa.contexacore.autonomous.tiered.prompt.PromptFactLines;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionCitationCheck;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContract;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.tiered.routing.ProcessingMode;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer1ContextualStrategy;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer2ExpertStrategy;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicInteger;

@Slf4j
@RequiredArgsConstructor
public class ColdPathEventProcessor implements IPathProcessor, ExpiringStateStore {

    /** The shadow run of a candidate bundle after the decision; none when not configured. */
    private PromptShadowRunner shadowRunner;

    /** The shadow run's analysis: the same layers, publishing nothing and keeping its own escalation windows. */
    private ColdPathEventProcessor shadowAnalysis;


    private final Layer1ContextualStrategy contextualStrategy;
    private final Layer2ExpertStrategy expertStrategy;
    private final LlmAnalysisEventListener llmAnalysisEventListener;

    private static final int ESCALATE_SAMPLE_WINDOW = 100;
    private static final Duration ESCALATION_WINDOW_IDLE_TTL = Duration.ofHours(24);
    private static final double ESCALATE_RATE_THRESHOLD = 0.5;
    /** The most escalation protection windows kept unless configured otherwise. */
    public static final int DEFAULT_MAX_ESCALATION_WINDOWS = 10_000;
    private final ConcurrentMap<String, EscalationProtectionWindow> escalationProtectionWindows = new ConcurrentHashMap<>();
    private volatile int maxEscalationWindows = DEFAULT_MAX_ESCALATION_WINDOWS;

    @Override
    public ProcessingResult processEvent(SecurityEvent event, double riskScore) {
        long startTime = System.currentTimeMillis();

        try {
            String userId = event.getUserId();
            if (userId == null) {
                log.error("[ColdPath] Event missing userId: eventId={}", event.getEventId());
                return ProcessingResult.failure(
                        ProcessingResult.ProcessingPath.COLD_PATH,
                        "Missing userId"
                );
            }

            // The shadow run's copy is the event as it came, before the decision writes into it.
            SecurityEvent shadowCopy = shadowRunner != null ? shadowRunner.prepare(event) : null;
            String requestPath = extractRequestPath(event);
            Map<String, Object> listenerMetadata = buildListenerMetadata(event, requestPath);
            publishContextCollected(userId, requestPath, listenerMetadata);

            ProcessingResult result = ProcessingResult.builder()
                    .processingPath(ProcessingResult.ProcessingPath.COLD_PATH)
                    .currentRiskLevel(riskScore)
                    .success(true)
                    .build();
            ThreatAnalysisResult analysisResult = performTieredAIAnalysis(event, riskScore, listenerMetadata);
            result.setPromptFacts(promptFactsOf(event, analysisResult.getReasonCodes()));
            result.setAction(analysisResult.getAction());
            result.setProposedAction(analysisResult.getProposedAction());
            result.setConfidence(analysisResult.getConfidence());
            result.setLlmAuditRiskScore(analysisResult.getFinalScore());
            result.setLlmAuditConfidence(analysisResult.getLlmAuditConfidence());
            result.setLlmDecisionPresent(analysisResult.getLlmDecisionPresent());
            result.setTechnicalFallbackApplied(analysisResult.getTechnicalFallbackApplied());
            result.setTechnicalFallbackCategory(analysisResult.getTechnicalFallbackCategory());
            result.setTechnicalFallbackReason(analysisResult.getTechnicalFallbackReason());
            result.setTechnicalFallbackAction(analysisResult.getTechnicalFallbackAction());
            result.setResponseActionFallbackApplied(analysisResult.getResponseActionFallbackApplied());
            result.setResponseActionFallbackCategory(analysisResult.getResponseActionFallbackCategory());
            result.setResponseActionFallbackReason(analysisResult.getResponseActionFallbackReason());
            result.setResponseActionFallbackAction(analysisResult.getResponseActionFallbackAction());
            result.setReasoning(analysisResult.getReasoning());
            result.setLlmReasoning(analysisResult.getLlmReasoning());
            result.setReasonCodes(analysisResult.getReasonCodes());
            result.setHypotheses(analysisResult.getHypotheses());
            result.setCitationCheck(analysisResult.getCitationCheck());
            result.setThreatIndicators(analysisResult.getIndicators());
            result.setRecommendedActions(new ArrayList<>(analysisResult.getRecommendedActions()));
            result.setAiAnalysisLevel(analysisResult.getAnalysisDepth());
            result.setAutonomyConstraintApplied(analysisResult.getAutonomyConstraintApplied());
            result.setAutonomyConstraintReasons(analysisResult.getAutonomyConstraintReasons());
            result.setAutonomyConstraintSummary(analysisResult.getAutonomyConstraintSummary());
            result.setAutonomyConstraintPolicy(analysisResult.getAutonomyConstraintPolicy());
            result.setAutonomyConstraintSource(analysisResult.getAutonomyConstraintSource());
            result.setAutonomyConstraintVersion(analysisResult.getAutonomyConstraintVersion());
            result.setFieldProvenance(analysisResult.getFieldProvenance());
            result.addAnalysisData("aiAssessment", analysisResult);
            result.addAnalysisData("llmAuditRiskScore", analysisResult.getFinalScore());
            result.addAnalysisData("confidence", analysisResult.getConfidence());
            result.addAnalysisData("llmAuditConfidence", analysisResult.getLlmAuditConfidence());
            result.addAnalysisData("llmProposedAction", analysisResult.getProposedAction());
            result.addAnalysisData("autonomousEnforcementAction", analysisResult.getAction());
            result.addAnalysisData("responseActionFallbackApplied", analysisResult.getResponseActionFallbackApplied());
            result.addAnalysisData("responseActionFallbackCategory", analysisResult.getResponseActionFallbackCategory());
            result.addAnalysisData("responseActionFallbackReason", analysisResult.getResponseActionFallbackReason());
            result.addAnalysisData("responseActionFallbackAction", analysisResult.getResponseActionFallbackAction());
            result.addAnalysisData("autonomyConstraintApplied", analysisResult.getAutonomyConstraintApplied());
            result.addAnalysisData("autonomyConstraintSummary", analysisResult.getAutonomyConstraintSummary());
            result.addAnalysisData("autonomyConstraintPolicy", analysisResult.getAutonomyConstraintPolicy());
            result.addAnalysisData("autonomyConstraintSource", analysisResult.getAutonomyConstraintSource());
            result.addAnalysisData("autonomyConstraintVersion", analysisResult.getAutonomyConstraintVersion());
            result.addAnalysisData("fieldProvenance", analysisResult.getFieldProvenance());
            if (analysisResult.getLayer1AssessmentSnapshot() != null && !analysisResult.getLayer1AssessmentSnapshot().isEmpty()) {
                result.addAnalysisData("layer1Assessment", analysisResult.getLayer1AssessmentSnapshot());
            }
            if (analysisResult.getLayer2AssessmentSnapshot() != null && !analysisResult.getLayer2AssessmentSnapshot().isEmpty()) {
                result.addAnalysisData("layer2Assessment", analysisResult.getLayer2AssessmentSnapshot());
            }
            if (analysisResult.getDecisionAppliedStage() != null && !analysisResult.getDecisionAppliedStage().isBlank()) {
                result.addAnalysisData("decisionAppliedStage", analysisResult.getDecisionAppliedStage());
            }

            long processingTime = System.currentTimeMillis() - startTime;
            result.setProcessingTimeMs(processingTime);
            result.setProcessedAt(LocalDateTime.now());
            result.setStatus(ProcessingResult.ProcessingStatus.SUCCESS);
            if (shadowCopy != null) {
                ColdPathEventProcessor analysis = shadowAnalysis;
                shadowRunner.run(shadowCopy, copy -> analysis.processEvent(copy, riskScore));
            }

            return result;

        } catch (Exception e) {
            log.error("[ColdPath] Processing failed: eventId={}", event.getEventId(), e);
            publishError(event.getUserId(), "AI analysis failed: " + e.getMessage(), buildErrorMetadata(event));
            return ProcessingResult.failure(
                    ProcessingResult.ProcessingPath.COLD_PATH,
                    "AI analysis failed: " + e.getMessage()
            );
        } finally {
            // The prompts were kept only for the second pass and for naming the facts the reasons cite; so
            // were the first reason codes, and the explanations it weighed. An analysis that failed leaves none either.
            dropAnalysisText(event);
        }
    }

    private static void dropAnalysisText(SecurityEvent event) {
        Map<String, Object> metadata = event != null ? event.getMetadata() : null;
        if (metadata == null) {
            return;
        }
        for (String key : PromptRuntimeTelemetrySupport.analysisOnlyKeys()) {
            if (metadata.containsKey(key)) {
                metadata.remove(key);
            }
        }
    }

    /**
     * The numbered facts of the prompt the kept reason codes were given on: the first one when a second pass kept the
     * first reasons, else the last one drawn.
     */
    private static PromptFactLines promptFactsOf(SecurityEvent event,
                                                 List<SecurityDecisionOutputContract.Citation> reasonCodes) {
        Map<String, Object> metadata = event.getMetadata();
        if (metadata == null || reasonCodes == null || reasonCodes.isEmpty()) {
            return null;
        }
        boolean firstReasonsKept = reasonCodes.equals(metadata.get(PromptRuntimeTelemetrySupport.FIRST_PASS_REASON_CODES));
        Object prompt = metadata.get(firstReasonsKept ? PromptRuntimeTelemetrySupport.FIRST_PASS_USER_PROMPT
                : PromptRuntimeTelemetrySupport.LAST_USER_PROMPT);
        return prompt instanceof String text ? PromptFactLines.read(text) : null;
    }

    private ThreatAnalysisResult performTieredAIAnalysis(SecurityEvent event, double riskScore, Map<String, Object> listenerMetadata) {
        ThreatAnalysisResult result = new ThreatAnalysisResult();
        result.setBaseScore(riskScore);
        String userId = event.getUserId();
        String requestPath = extractRequestPath(event);
        ThreatAssessment layer1Assessment = null;
        EscalationProtectionSample escalationProtectionSample = null;

        try {
            if (contextualStrategy != null) {
                publishLayer1Start(userId, requestPath, listenerMetadata);
                long layer1StartTime = System.currentTimeMillis();
                layer1Assessment = contextualStrategy.evaluate(event);
                long layer1ElapsedMs = System.currentTimeMillis() - layer1StartTime;
                Map<String, Object> layer1Snapshot = buildAssessmentSnapshot(layer1Assessment, "LAYER1");
                result.setLayer1AssessmentSnapshot(layer1Snapshot);
                putAssessmentSnapshot(event, "layer1Assessment", layer1Snapshot);
                // The first pass's reason codes stay for the Layer2 second pass (the snapshot keeps none); a
                // second pass that keeps the first verdict without a model call keeps them with it.
                putFirstPassReasonCodes(event, layer1Assessment);
                Map<String, Object> pipelineMetadata = buildPipelineMetadata(event, requestPath);
                publishSessionContextLoaded(userId, pipelineMetadata);
                publishBehaviorAnalysisComplete(userId, pipelineMetadata);
                escalationProtectionSample = recordEscalationProtectionSample(
                        event,
                        requestPath,
                        layer1Assessment.isShouldEscalate());

                if (!layer1Assessment.isShouldEscalate()) {
                    result.setFinalScore(layer1Assessment.resolveAuditRiskScore());
                    result.setConfidence(layer1Assessment.getConfidence());
                    result.setLlmAuditConfidence(layer1Assessment.resolveAuditConfidence());
                    result.addIndicators(layer1Assessment.getIndicators());
                    result.addRecommendedActions(layer1Assessment.getRecommendedActions());
                    result.setAnalysisDepth(1);
                    result.setProposedAction(layer1Assessment.getAction());
                    result.setAction(resolveEnforcedAction(layer1Assessment));
                    result.setReasoning(layer1Assessment.getReasoning());
                    result.setLlmReasoning(layer1Assessment.getLlmReasoning());
                    result.setReasonCodes(layer1Assessment.getReasonCodes());
                    result.setHypotheses(layer1Assessment.getHypotheses());
                    result.setCitationCheck(layer1Assessment.getCitationCheck());
                    result.setAutonomyConstraintApplied(layer1Assessment.getAutonomyConstraintApplied());
                    result.setAutonomyConstraintReasons(layer1Assessment.getAutonomyConstraintReasons());
                    result.setAutonomyConstraintSummary(layer1Assessment.getAutonomyConstraintSummary());
                    result.setAutonomyConstraintPolicy(layer1Assessment.getAutonomyConstraintPolicy());
                    result.setAutonomyConstraintSource(layer1Assessment.getAutonomyConstraintSource());
                    result.setAutonomyConstraintVersion(layer1Assessment.getAutonomyConstraintVersion());
                    result.setFieldProvenance(layer1Assessment.getFieldProvenance());
                    result.setLlmDecisionPresent(defaultBoolean(layer1Assessment.getLlmDecisionPresent(), true));
                    result.setTechnicalFallbackApplied(defaultBoolean(layer1Assessment.getTechnicalFallbackApplied(), false));
                    result.setTechnicalFallbackCategory(layer1Assessment.getTechnicalFallbackCategory());
                    result.setTechnicalFallbackReason(layer1Assessment.getTechnicalFallbackReason());
                    result.setTechnicalFallbackAction(layer1Assessment.getTechnicalFallbackAction());
                    copyResponseActionFallback(result, layer1Assessment);
                    result.setDecisionAppliedStage("LAYER1");
                    String reasoning = layer1Assessment.getReasoning() != null
                            ? layer1Assessment.getReasoning() : "Layer1 analysis completed";
                    publishLayer1Complete(
                            userId,
                            resolveEnforcedAction(layer1Assessment),
                            layer1Assessment.resolveAuditRiskScore(),
                            layer1Assessment.resolveAuditConfidence(),
                            reasoning,
                            extractMitre(layer1Assessment),
                            layer1ElapsedMs,
                            augmentAssessmentMetadata(currentListenerMetadata(event, requestPath, listenerMetadata), layer1Assessment, "LAYER1"));

                    publishDecisionApplied(
                            userId,
                            result.getAction(),
                            "LAYER1",
                            requestPath,
                            augmentDecisionMetadata(currentListenerMetadata(event, requestPath, listenerMetadata), result, "LAYER1"));

                    return result;
                }

                publishLayer1Complete(
                        userId,
                        ZeroTrustAction.ESCALATE.name(),
                        layer1Assessment.resolveAuditRiskScore(),
                        layer1Assessment.resolveAuditConfidence(),
                        "Escalating to Layer2 for deeper analysis",
                        "none",
                        layer1ElapsedMs,
                        augmentAssessmentMetadata(currentListenerMetadata(event, requestPath, listenerMetadata), layer1Assessment, "LAYER1"));

                result.setDecisionAppliedStage("LAYER1_ESCALATED");
            }

            if (layer1Assessment != null && layer1Assessment.isShouldEscalate()) {
                EscalationProtectionSample sample = escalationProtectionSample;
                int escalates = sample.escalates();
                int total = sample.total();
                double escalateRate = sample.escalateRate();
                if (escalateRate > ESCALATE_RATE_THRESHOLD && total > 10) {
                    log.warn("[ColdPath] Escalate rate {}/{} ({}%) exceeded threshold, applying CHALLENGE fallback: eventId={}",
                            escalates, total, String.format(Locale.ROOT, "%.1f", escalateRate * 100), event.getEventId());
                    publishEscalateProtectionTriggered(userId, requestPath, escalates, total);
                    result.setFinalScore(null);
                    result.setConfidence(null);
                    result.setAction(ZeroTrustAction.CHALLENGE.name());
                    result.setProposedAction(layer1Assessment.getAction());
                    result.setLlmDecisionPresent(defaultBoolean(layer1Assessment.getLlmDecisionPresent(), true));
                    result.setTechnicalFallbackApplied(true);
                    result.setTechnicalFallbackCategory("ESCALATE_PROTECTION");
                    result.setTechnicalFallbackReason("Escalate overload protection - CHALLENGE applied");
                    result.setTechnicalFallbackAction(ZeroTrustAction.CHALLENGE.name());
                    result.setReasoning("Escalate overload protection - CHALLENGE applied");
                    result.setAnalysisDepth(1);
                    result.setDecisionAppliedStage("ESCALATE_PROTECTION");
                    publishDecisionApplied(
                            userId,
                            ZeroTrustAction.CHALLENGE.name(),
                            "ESCALATE_PROTECTION",
                            requestPath,
                            augmentDecisionMetadata(currentListenerMetadata(event, requestPath, listenerMetadata), result, "ESCALATE_PROTECTION"));
                    return result;
                }
            }

            if (expertStrategy != null) {

                String layer2EntryReasonType = resolveLayer2EntryReasonType(layer1Assessment);
                if (event.getMetadata() != null) {
                    event.addMetadata("layer2EntryReasonType", layer2EntryReasonType);
                }
                String escalationReason = layer1Assessment != null
                        ? "Layer1 requested expert review based on contextual ambiguity"
                        : "Direct escalation to expert analysis";
                publishLayer2Start(userId, requestPath, escalationReason,
                        currentListenerMetadata(event, requestPath, listenerMetadata));

                long layer2StartTime = System.currentTimeMillis();
                ThreatAssessment layer2Assessment = expertStrategy.evaluate(event);
                long layer2ElapsedMs = System.currentTimeMillis() - layer2StartTime;
                Map<String, Object> layer2Snapshot = buildAssessmentSnapshot(layer2Assessment, "LAYER2");
                result.setLayer2AssessmentSnapshot(layer2Snapshot);
                putAssessmentSnapshot(event, "layer2Assessment", layer2Snapshot);

                result.setFinalScore(layer2Assessment.resolveAuditRiskScore());
                result.setConfidence(layer2Assessment.getConfidence());
                result.setLlmAuditConfidence(layer2Assessment.resolveAuditConfidence());
                result.addIndicators(layer2Assessment.getIndicators());
                result.addRecommendedActions(layer2Assessment.getRecommendedActions());
                result.setAnalysisDepth(2);
                result.setProposedAction(layer2Assessment.getAction());
                result.setAction(resolveEnforcedAction(layer2Assessment));
                result.setLlmDecisionPresent(defaultBoolean(layer2Assessment.getLlmDecisionPresent(), true));
                result.setTechnicalFallbackApplied(defaultBoolean(layer2Assessment.getTechnicalFallbackApplied(), false));
                result.setTechnicalFallbackCategory(layer2Assessment.getTechnicalFallbackCategory());
                result.setTechnicalFallbackReason(layer2Assessment.getTechnicalFallbackReason());
                result.setTechnicalFallbackAction(layer2Assessment.getTechnicalFallbackAction());
                copyResponseActionFallback(result, layer2Assessment);
                result.setReasoning(layer2Assessment.getReasoning());
                result.setLlmReasoning(layer2Assessment.getLlmReasoning());
                result.setReasonCodes(layer2Assessment.getReasonCodes());
                result.setHypotheses(layer2Assessment.getHypotheses());
                result.setCitationCheck(layer2Assessment.getCitationCheck());
                result.setAutonomyConstraintApplied(layer2Assessment.getAutonomyConstraintApplied());
                result.setAutonomyConstraintReasons(layer2Assessment.getAutonomyConstraintReasons());
                result.setAutonomyConstraintSummary(layer2Assessment.getAutonomyConstraintSummary());
                result.setAutonomyConstraintPolicy(layer2Assessment.getAutonomyConstraintPolicy());
                result.setAutonomyConstraintSource(layer2Assessment.getAutonomyConstraintSource());
                result.setAutonomyConstraintVersion(layer2Assessment.getAutonomyConstraintVersion());
                result.setFieldProvenance(layer2Assessment.getFieldProvenance());
                result.setDecisionAppliedStage("LAYER2");
                String layer2Reasoning = layer2Assessment.getReasoning() != null
                        ? layer2Assessment.getReasoning() : "Layer2 expert analysis completed";
                publishLayer2Complete(
                        userId,
                        resolveEnforcedAction(layer2Assessment),
                        layer2Assessment.resolveAuditRiskScore(),
                        layer2Assessment.resolveAuditConfidence(),
                        layer2Reasoning,
                        extractMitre(layer2Assessment),
                        layer2ElapsedMs,
                        augmentAssessmentMetadata(currentListenerMetadata(event, requestPath, listenerMetadata), layer2Assessment, "LAYER2"));

                publishDecisionApplied(
                        userId,
                        result.getAction(),
                        "LAYER2",
                        requestPath,
                        augmentDecisionMetadata(currentListenerMetadata(event, requestPath, listenerMetadata), result, "LAYER2"));

                return result;
            }
            return result;

        } catch (Exception e) {
            log.error("[ColdPath] Tiered AI analysis failed, using fallback riskScore: eventId={}", event.getEventId(), e);
            publishError(userId, "Tiered AI analysis failed: " + e.getMessage(), buildErrorMetadata(event));
            if (layer1Assessment != null) {
                result.setLayer1AssessmentSnapshot(buildAssessmentSnapshot(layer1Assessment, "LAYER1"));
                putAssessmentSnapshot(event, "layer1Assessment", result.getLayer1AssessmentSnapshot());
                result.setDecisionAppliedStage("LAYER1_FALLBACK");
                result.setFinalScore(layer1Assessment.resolveAuditRiskScore());
                result.setConfidence(layer1Assessment.getConfidence());
                result.setLlmAuditConfidence(layer1Assessment.resolveAuditConfidence());
                result.addIndicators(layer1Assessment.getIndicators());
                result.addRecommendedActions(layer1Assessment.getRecommendedActions());
                result.setProposedAction(layer1Assessment.getAction());
                result.setLlmReasoning(layer1Assessment.getLlmReasoning());
                result.setReasonCodes(layer1Assessment.getReasonCodes());
                result.setHypotheses(layer1Assessment.getHypotheses());
                result.setCitationCheck(layer1Assessment.getCitationCheck());
                result.setAutonomyConstraintApplied(layer1Assessment.getAutonomyConstraintApplied());
                result.setAutonomyConstraintReasons(layer1Assessment.getAutonomyConstraintReasons());
                result.setAutonomyConstraintSummary(layer1Assessment.getAutonomyConstraintSummary());
                result.setAutonomyConstraintPolicy(layer1Assessment.getAutonomyConstraintPolicy());
                result.setAutonomyConstraintSource(layer1Assessment.getAutonomyConstraintSource());
                result.setAutonomyConstraintVersion(layer1Assessment.getAutonomyConstraintVersion());
                result.setFieldProvenance(layer1Assessment.getFieldProvenance());
                copyResponseActionFallback(result, layer1Assessment);
                result.setLlmDecisionPresent(defaultBoolean(layer1Assessment.getLlmDecisionPresent(), true));
            } else {
                result.setDecisionAppliedStage("COLD_PATH_FALLBACK");
                result.setFinalScore(null);
                result.setConfidence(null);
                result.setLlmAuditConfidence(null);
                result.setLlmDecisionPresent(false);
            }
            result.setAction(ZeroTrustAction.CHALLENGE.name());
            result.setTechnicalFallbackApplied(true);
            result.setTechnicalFallbackCategory(e.getClass().getSimpleName());
            result.setTechnicalFallbackReason("Tiered AI analysis failed - CHALLENGE fallback applied");
            result.setTechnicalFallbackAction(ZeroTrustAction.CHALLENGE.name());
            if (result.getReasoning() == null || result.getReasoning().isBlank()) {
                result.setReasoning("Tiered AI analysis failed - CHALLENGE fallback applied");
            }
            result.setAnalysisDepth(layer1Assessment != null ? 1 : 0);
            return result;
        }
    }

    EscalationProtectionSample recordEscalationProtectionSample(
            SecurityEvent event,
            String requestPath,
            boolean escalated) {
        String key = resolveEscalationProtectionKey(event, requestPath);
        EscalationProtectionSample[] sample = new EscalationProtectionSample[1];
        // Recorded inside compute so a concurrent sweep cannot drop the window between lookup and record.
        escalationProtectionWindows.compute(key, (ignored, window) -> {
            EscalationProtectionWindow current = window != null ? window : new EscalationProtectionWindow();
            sample[0] = current.record(escalated);
            return current;
        });
        return sample[0];
    }

    /**
     * Releases escalation protection windows that no longer affect a decision: a full window (100 analyses) is reset
     * by its next record anyway, and a window idle for a day restarts its count. The window key contains the raw
     * request path, so without this the map grows with every distinct path.
     */
    @Override
    public void removeExpiredEntries() {
        removeInactiveEscalationWindows(System.currentTimeMillis());
        if (shadowAnalysis != null) {
            shadowAnalysis.removeExpiredEntries();
        }
    }

    /**
     * Sets the shadow run. Its copy is analysed by the same layers on a processor of its own, so the user's live
     * analysis shows only the decision and the decision's escalation windows count only decisions.
     */
    public void setShadowRunner(PromptShadowRunner shadowRunner) {
        this.shadowRunner = shadowRunner;
        this.shadowAnalysis = shadowRunner == null ? null : new ColdPathEventProcessor(contextualStrategy,
                expertStrategy, new CompositeLlmAnalysisEventListener(List.of()));
        if (shadowAnalysis != null) {
            shadowAnalysis.setMaxEscalationWindows(maxEscalationWindows);
        }
    }

    /**
     * The most escalation protection windows kept, at least one; past it the sweep releases the windows idle the
     * longest first, on top of the day an idle window is kept. A released window starts its count anew, as one idle for
     * a day does. The shadow run's windows keep the same bound.
     */
    public void setMaxEscalationWindows(int maxEscalationWindows) {
        this.maxEscalationWindows = Math.max(1, maxEscalationWindows);
        ColdPathEventProcessor shadow = shadowAnalysis;
        if (shadow != null) {
            shadow.setMaxEscalationWindows(this.maxEscalationWindows);
        }
    }

    public int getMaxEscalationWindows() {
        return maxEscalationWindows;
    }

    void removeInactiveEscalationWindows(long nowMs) {
        long idleBefore = nowMs - ESCALATION_WINDOW_IDLE_TTL.toMillis();
        for (String key : escalationProtectionWindows.keySet()) {
            escalationProtectionWindows.computeIfPresent(key, (ignored, window) ->
                    window.isFull() || window.lastRecordedAtMs() < idleBefore ? null : window);
        }
        releaseLongestIdleEscalationWindows();
    }

    /**
     * Keeps at most {@link #maxEscalationWindows} windows, releasing the ones idle the longest first. One pass
     * chooses them; a window recorded since it was chosen stays.
     */
    private void releaseLongestIdleEscalationWindows() {
        int excess = escalationProtectionWindows.size() - maxEscalationWindows;
        if (excess <= 0) {
            return;
        }
        // The window idle the shortest of the chosen on top, so that one idle longer takes its place.
        PriorityQueue<IdleWindow> longestIdle = new PriorityQueue<>(
                Comparator.comparingLong(IdleWindow::lastRecordedAtMs).reversed());
        escalationProtectionWindows.forEach((key, window) -> {
            long lastRecordedAtMs = window.lastRecordedAtMs();
            if (longestIdle.size() < excess) {
                longestIdle.add(new IdleWindow(key, lastRecordedAtMs));
            } else if (lastRecordedAtMs < longestIdle.peek().lastRecordedAtMs()) {
                longestIdle.poll();
                longestIdle.add(new IdleWindow(key, lastRecordedAtMs));
            }
        });
        for (IdleWindow idle : longestIdle) {
            escalationProtectionWindows.computeIfPresent(idle.key(), (ignored, window) ->
                    window.lastRecordedAtMs() == idle.lastRecordedAtMs() ? null : window);
        }
    }

    /** A window chosen for release, with the time of its last record then. */
    private record IdleWindow(String key, long lastRecordedAtMs) {
    }

    int escalationWindowCount() {
        return escalationProtectionWindows.size();
    }

    Set<String> escalationWindowKeys() {
        return Set.copyOf(escalationProtectionWindows.keySet());
    }

    /** Drops the escalation protection windows scoped to a user whose account is deleted. */
    public void clearUserEscalationProtection(String userId) {
        if (userId == null || userId.isBlank()) {
            return;
        }
        String userScope = "user:" + userId + "|";
        escalationProtectionWindows.keySet().removeIf(key -> key.startsWith(userScope));
    }

    private String resolveEscalationProtectionKey(SecurityEvent event, String requestPath) {
        if (event == null) {
            return "unknown|unknown";
        }
        Map<String, Object> metadata = event.getMetadata();
        String scope = firstText(metadata, "organizationId", "orgId", "tenantId", "tenant", "organization");
        if (scope == null || scope.isBlank()) {
            scope = event.getUserId() != null && !event.getUserId().isBlank()
                    ? "user:" + event.getUserId()
                    : "ip:" + event.getSourceIp();
        }
        String scenario = firstText(metadata, "scenario", "scenarioClass", "threatScenario");
        if (scenario == null || scenario.isBlank()) {
            scenario = requestPath != null && !requestPath.isBlank() ? requestPath : "unknown";
        }
        return scope + "|" + scenario;
    }

    private String firstText(Map<String, Object> metadata, String... keys) {
        if (metadata == null) {
            return null;
        }
        for (String key : keys) {
            Object value = metadata.get(key);
            if (value instanceof String text && !text.isBlank()) {
                return text.trim();
            }
        }
        return null;
    }

    private static final class EscalationProtectionWindow {
        private final AtomicInteger escalateCount = new AtomicInteger(0);
        private final AtomicInteger totalAnalysisCount = new AtomicInteger(0);
        private volatile long lastRecordedAtMs = System.currentTimeMillis();

        synchronized EscalationProtectionSample record(boolean escalated) {
            if (totalAnalysisCount.get() >= ESCALATE_SAMPLE_WINDOW) {
                totalAnalysisCount.set(0);
                escalateCount.set(0);
            }
            lastRecordedAtMs = System.currentTimeMillis();
            int total = totalAnalysisCount.incrementAndGet();
            int escalates = escalated ? escalateCount.incrementAndGet() : escalateCount.get();
            return new EscalationProtectionSample(escalates, total);
        }

        boolean isFull() {
            return totalAnalysisCount.get() >= ESCALATE_SAMPLE_WINDOW;
        }

        long lastRecordedAtMs() {
            return lastRecordedAtMs;
        }
    }

    private record EscalationProtectionSample(int escalates, int total) {
        private double escalateRate() {
            return total <= 0 ? 0.0d : (double) escalates / total;
        }
    }

    @Override
    public ProcessingMode getProcessingMode() {
        return ProcessingMode.AI_ANALYSIS;
    }

    @Override
    public String getProcessorName() {
        return "ColdPathEventProcessor-AI";
    }

    @Getter
    @Setter
    public static class ThreatAnalysisResult {
        private double baseScore;
        private Double finalScore;
        private Double confidence;
        private Double llmAuditConfidence;
        private Set<String> indicators = new HashSet<>();
        private Set<String> recommendedActions = new HashSet<>();
        private int analysisDepth = 0;
        private String action;
        private String proposedAction;
        private String reasoning;
        private String llmReasoning;
        private List<SecurityDecisionOutputContract.Citation> reasonCodes;
        /** The explanations a v21 model weighed; none before v21. */
        private List<Map<String, Object>> hypotheses;
        /** What the response check found of the reason codes of the answer that was kept. */
        private SecurityDecisionCitationCheck citationCheck;
        private Boolean llmDecisionPresent;
        private Boolean technicalFallbackApplied;
        private String technicalFallbackCategory;
        private String technicalFallbackReason;
        private String technicalFallbackAction;
        private Boolean responseActionFallbackApplied;
        private String responseActionFallbackCategory;
        private String responseActionFallbackReason;
        private String responseActionFallbackAction;
        private Boolean autonomyConstraintApplied;
        private List<String> autonomyConstraintReasons = new ArrayList<>();
        private String autonomyConstraintSummary;
        private String autonomyConstraintPolicy;
        private String autonomyConstraintSource;
        private String autonomyConstraintVersion;
        private Map<String, String> fieldProvenance = Map.of();
        private Map<String, Object> layer1AssessmentSnapshot = Map.of();
        private Map<String, Object> layer2AssessmentSnapshot = Map.of();
        private String decisionAppliedStage;

        public List<String> getIndicators() {
            return new ArrayList<>(indicators);
        }

        public void addIndicators(List<?> newIndicators) {
            if (newIndicators != null) {
                newIndicators.forEach(i -> this.indicators.add(i.toString()));
            }
        }

        public void addRecommendedActions(List<String> actions) {
            if (actions != null) {
                this.recommendedActions.addAll(actions);
            }
        }

        public SecurityDecision getFinalDecision() {
            ZeroTrustAction proposedDecisionAction;
            ZeroTrustAction enforcedDecisionAction;
            String reasoningPrefix;

            if (proposedAction != null && !proposedAction.isBlank()) {
                reasoningPrefix = "AI Native Decision: ";
                proposedDecisionAction = ZeroTrustAction.fromString(proposedAction);
                enforcedDecisionAction = action != null && !action.isBlank()
                        ? ZeroTrustAction.fromString(action)
                        : proposedDecisionAction;
            } else if (action != null && !action.isBlank()) {
                reasoningPrefix = "AI Native Decision: ";
                proposedDecisionAction = ZeroTrustAction.fromString(action);
                enforcedDecisionAction = proposedDecisionAction;
            } else {
                proposedDecisionAction = ZeroTrustAction.ESCALATE;
                enforcedDecisionAction = ZeroTrustAction.ESCALATE;
                reasoningPrefix = "AI Analysis Incomplete: ";
            }
            return SecurityDecision.builder()
                    .action(proposedDecisionAction)
                    .autonomousAction(enforcedDecisionAction)
                    .riskScore(null)
                    .confidence(confidence)
                    .llmAuditRiskScore(finalScore)
                    .llmAuditConfidence(llmAuditConfidence)
                    .llmDecisionPresent(llmDecisionPresent)
                    .technicalFallbackApplied(technicalFallbackApplied)
                    .technicalFallbackCategory(technicalFallbackCategory)
                    .technicalFallbackReason(technicalFallbackReason)
                    .technicalFallbackAction(technicalFallbackAction)
                    .responseActionFallbackApplied(responseActionFallbackApplied)
                    .responseActionFallbackCategory(responseActionFallbackCategory)
                    .responseActionFallbackReason(responseActionFallbackReason)
                    .responseActionFallbackAction(responseActionFallbackAction)
                    .iocIndicators(new ArrayList<>(indicators))
                    .mitigationActions(new ArrayList<>(recommendedActions))
                    .reasoning(reasoningPrefix + (reasoning != null ? reasoning : "No additional reasoning"))
                    .llmReasoning(llmReasoning)
                    .reasonCodes(reasonCodes)
                    .hypotheses(hypotheses)
                    .citationCheck(citationCheck)
                    .autonomyConstraintApplied(autonomyConstraintApplied)
                    .autonomyConstraintReasons(new ArrayList<>(autonomyConstraintReasons))
                    .autonomyConstraintSummary(autonomyConstraintSummary)
                    .autonomyConstraintPolicy(autonomyConstraintPolicy)
                    .autonomyConstraintSource(autonomyConstraintSource)
                    .autonomyConstraintVersion(autonomyConstraintVersion)
                    .fieldProvenance(fieldProvenance)
                    .build();
        }
    }

    private String resolveEnforcedAction(ThreatAssessment assessment) {
        if (assessment == null) {
            return ZeroTrustAction.ESCALATE.name();
        }
        if (assessment.getAutonomousAction() != null && !assessment.getAutonomousAction().isBlank()) {
            return assessment.getAutonomousAction();
        }
        if (assessment.getAction() != null && !assessment.getAction().isBlank()) {
            return assessment.getAction();
        }
        return ZeroTrustAction.ESCALATE.name();
    }

    private boolean defaultBoolean(Boolean value, boolean fallback) {
        return value != null ? value : fallback;
    }

    private void copyResponseActionFallback(
            ThreatAnalysisResult target,
            ThreatAssessment assessment) {
        target.setResponseActionFallbackApplied(assessment.getResponseActionFallbackApplied());
        target.setResponseActionFallbackCategory(assessment.getResponseActionFallbackCategory());
        target.setResponseActionFallbackReason(assessment.getResponseActionFallbackReason());
        target.setResponseActionFallbackAction(assessment.getResponseActionFallbackAction());
    }

    private void publishContextCollected(String userId, String requestPath, Map<String, Object> metadata) {
        if (llmAnalysisEventListener != null) {
            try {
                llmAnalysisEventListener.onContextCollected(userId, requestPath, metadata);
            } catch (Exception e) {
                log.error("[ColdPath] Failed to publish context collection event: userId={}, requestPath={}", userId, requestPath, e);
            }
        }
    }

    private String extractRequestPath(SecurityEvent event) {
        if (event == null || event.getMetadata() == null) {
            return "unknown";
        }
        Object requestPath = event.getMetadata().get("requestPath");
        if (requestPath != null) {
            return requestPath.toString();
        }
        Object fullPath = event.getMetadata().get("fullPath");
        if (fullPath != null) {
            return fullPath.toString();
        }
        return "unknown";
    }

    private String extractMitre(ThreatAssessment assessment) {
        if (assessment == null || assessment.getIndicators() == null) {
            return "none";
        }
        for (Object indicator : assessment.getIndicators()) {
            String str = indicator.toString();
            if (str.startsWith("T") && str.matches("T\\d{4}.*")) {
                return str.split(" ")[0];
            }
        }
        return "none";
    }

    private void publishLayer1Start(String userId, String requestPath, Map<String, Object> metadata) {
        llmAnalysisEventListener.onLayer1Start(userId, requestPath, metadata);
    }

    private void publishLayer1Complete(
            String userId,
            String action,
            Double riskScore,
            Double confidence,
            String reasoning,
            String mitre,
            Long elapsedMs,
            Map<String, Object> metadata) {
        llmAnalysisEventListener.onLayer1Complete(userId, action, riskScore, confidence, reasoning, mitre, elapsedMs, metadata);
    }

    private void publishLayer2Start(String userId, String requestPath, String reason, Map<String, Object> metadata) {
        llmAnalysisEventListener.onLayer2Start(userId, requestPath, reason, metadata);
    }

    private void publishLayer2Complete(
            String userId,
            String action,
            Double riskScore,
            Double confidence,
            String reasoning,
            String mitre,
            Long elapsedMs,
            Map<String, Object> metadata) {
        llmAnalysisEventListener.onLayer2Complete(userId, action, riskScore, confidence, reasoning, mitre, elapsedMs, metadata);
    }

    private void publishDecisionApplied(String userId, String action, String layer, String requestPath, Map<String, Object> metadata) {
        llmAnalysisEventListener.onDecisionApplied(userId, action, layer, requestPath, metadata);
    }

    private void publishError(String userId, String message, Map<String, Object> metadata) {
        llmAnalysisEventListener.onError(userId, message, metadata);
    }

    private void publishEscalateProtectionTriggered(String userId, String requestPath, int escalateCount, int totalAnalysisCount) {
        llmAnalysisEventListener.onEscalateProtectionTriggered(userId, requestPath, escalateCount, totalAnalysisCount);
    }

    private void publishSessionContextLoaded(String userId, Map<String, Object> metadata) {
        llmAnalysisEventListener.onSessionContextLoaded(userId, metadata);
    }

    private void publishBehaviorAnalysisComplete(String userId, Map<String, Object> metadata) {
        llmAnalysisEventListener.onBehaviorAnalysisComplete(userId, metadata);
    }

    private String resolveLayer2EntryReasonType(ThreatAssessment layer1Assessment) {
        if (layer1Assessment == null) {
            return "DIRECT_LAYER2";
        }
        boolean technicalFallback = Boolean.TRUE.equals(layer1Assessment.getTechnicalFallbackApplied());
        boolean escalated = layer1Assessment.isShouldEscalate();
        if (technicalFallback && escalated) {
            return "TECHNICAL_FALLBACK_ESCALATE";
        }
        if (escalated) {
            return "MODEL_DECIDED_ESCALATE";
        }
        return "NOT_ESCALATED";
    }
    private Map<String, Object> buildPipelineMetadata(SecurityEvent event, String requestPath) {
        Map<String, Object> metadata = new LinkedHashMap<>(buildListenerMetadata(event, requestPath));
        if (!metadata.containsKey("requestCount") && metadata.containsKey("recentRequestCount")) {
            metadata.put("requestCount", metadata.get("recentRequestCount"));
        }
        if (!metadata.containsKey("baselineEstablished") && metadata.containsKey("organizationBaselineEstablished")) {
            metadata.put("baselineEstablished", metadata.get("organizationBaselineEstablished"));
        }
        if (!metadata.containsKey("newDevice") && metadata.containsKey("isNewDevice")) {
            metadata.put("newDevice", metadata.get("isNewDevice"));
        }
        return Map.copyOf(metadata);
    }

    private Map<String, Object> buildListenerMetadata(SecurityEvent event, String requestPath) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        if (event != null && event.getMetadata() != null) {
            event.getMetadata().forEach((key, value) -> {
                if (key != null && value != null) {
                    metadata.put(key, value);
                }
            });
        }
        if (event != null) {
            putIfNotNull(metadata, "eventId", event.getEventId());
            putIfNotNull(metadata, "userId", event.getUserId());
            putIfNotNull(metadata, "sessionId", RequestFactRedaction.sessionReference(event.getSessionId()));
            putIfNotNull(metadata, "clientIp", event.getSourceIp());
            putIfNotNull(metadata, "userAgent", event.getUserAgent());
        }
        putIfNotNull(metadata, "requestPath", requestPath);
        if (!metadata.containsKey("correlationId") && event != null) {
            putIfNotNull(metadata, "correlationId", event.getEventId());
        }
        return Map.copyOf(metadata);
    }

    private Map<String, Object> currentListenerMetadata(
            SecurityEvent event,
            String requestPath,
            Map<String, Object> fallback
    ) {
        Map<String, Object> current = buildListenerMetadata(event, requestPath);
        if (!current.isEmpty()) {
            return current;
        }
        return fallback != null ? fallback : Map.of();
    }

    private Map<String, Object> augmentAssessmentMetadata(
            Map<String, Object> baseMetadata,
            ThreatAssessment assessment,
            String layer) {
        Map<String, Object> metadata = new LinkedHashMap<>(baseMetadata);
        metadata.put("layer", layer);
        Map<String, Object> assessmentSnapshot = buildAssessmentSnapshot(assessment, layer);
        if (!assessmentSnapshot.isEmpty()) {
            metadata.put("assessmentSnapshot", assessmentSnapshot);
            if ("LAYER1".equalsIgnoreCase(layer)) {
                metadata.put("layer1Assessment", assessmentSnapshot);
            }
            if ("LAYER2".equalsIgnoreCase(layer)) {
                metadata.put("layer2Assessment", assessmentSnapshot);
            }
        }
        if (assessment != null) {
            putIfNotNull(metadata, "llmAction", assessment.getAction());
            putIfNotNull(metadata, "autonomousAction", assessment.getAutonomousAction());
            putIfNotNull(metadata, "riskScore", assessment.resolveAuditRiskScore());
            putIfNotNull(metadata, "confidence", assessment.resolveAuditConfidence());
            putIfNotNull(metadata, "reasoning", assessment.getReasoning());
            putIfNotNull(metadata, "autonomyConstraintApplied", assessment.getAutonomyConstraintApplied());
            putIfNotNull(metadata, "autonomyConstraintSummary", assessment.getAutonomyConstraintSummary());
            putIfNotNull(metadata, "autonomyConstraintPolicy", assessment.getAutonomyConstraintPolicy());
            putIfNotNull(metadata, "autonomyConstraintSource", assessment.getAutonomyConstraintSource());
            putIfNotNull(metadata, "autonomyConstraintVersion", assessment.getAutonomyConstraintVersion());
            putIfNotNull(metadata, "fieldProvenance", assessment.getFieldProvenance());
            putIfNotNull(metadata, "llmDecisionPresent", assessment.getLlmDecisionPresent());
            putIfNotNull(metadata, "technicalFallbackApplied", assessment.getTechnicalFallbackApplied());
            putIfNotNull(metadata, "technicalFallbackCategory", assessment.getTechnicalFallbackCategory());
            putIfNotNull(metadata, "technicalFallbackReason", assessment.getTechnicalFallbackReason());
            putIfNotNull(metadata, "technicalFallbackAction", assessment.getTechnicalFallbackAction());
            putIfNotNull(metadata, "responseActionFallbackApplied", assessment.getResponseActionFallbackApplied());
            putIfNotNull(metadata, "responseActionFallbackCategory", assessment.getResponseActionFallbackCategory());
            putIfNotNull(metadata, "responseActionFallbackReason", assessment.getResponseActionFallbackReason());
            putIfNotNull(metadata, "responseActionFallbackAction", assessment.getResponseActionFallbackAction());
            if (assessment.getAutonomyConstraintReasons() != null && !assessment.getAutonomyConstraintReasons().isEmpty()) {
                metadata.put("autonomyConstraintReasons", assessment.getAutonomyConstraintReasons());
            }
        }
        return Map.copyOf(metadata);
    }

    private Map<String, Object> augmentDecisionMetadata(
            Map<String, Object> baseMetadata,
            ThreatAnalysisResult result,
            String layer) {
        Map<String, Object> metadata = new LinkedHashMap<>(baseMetadata);
        metadata.put("layer", layer);
        putIfNotNull(metadata, "action", result.getAction());
        putIfNotNull(metadata, "proposedAction", result.getProposedAction());
        putIfNotNull(metadata, "llmDecisionPresent", result.getLlmDecisionPresent());
        putIfNotNull(metadata, "technicalFallbackApplied", result.getTechnicalFallbackApplied());
        putIfNotNull(metadata, "technicalFallbackCategory", result.getTechnicalFallbackCategory());
        putIfNotNull(metadata, "technicalFallbackReason", result.getTechnicalFallbackReason());
        putIfNotNull(metadata, "technicalFallbackAction", result.getTechnicalFallbackAction());
        putIfNotNull(metadata, "responseActionFallbackApplied", result.getResponseActionFallbackApplied());
        putIfNotNull(metadata, "responseActionFallbackCategory", result.getResponseActionFallbackCategory());
        putIfNotNull(metadata, "responseActionFallbackReason", result.getResponseActionFallbackReason());
        putIfNotNull(metadata, "responseActionFallbackAction", result.getResponseActionFallbackAction());
        putIfNotNull(metadata, "riskScore", result.getFinalScore());
        putIfNotNull(metadata, "confidence", result.getLlmAuditConfidence());
        putIfNotNull(metadata, "reasoning", result.getReasoning());
        metadata.put("analysisDepth", result.getAnalysisDepth());
        putIfNotNull(metadata, "decisionAppliedStage", result.getDecisionAppliedStage());
        if (result.getLayer1AssessmentSnapshot() != null && !result.getLayer1AssessmentSnapshot().isEmpty()) {
            metadata.put("layer1Assessment", result.getLayer1AssessmentSnapshot());
        }
        if (result.getLayer2AssessmentSnapshot() != null && !result.getLayer2AssessmentSnapshot().isEmpty()) {
            metadata.put("layer2Assessment", result.getLayer2AssessmentSnapshot());
        }
        putIfNotNull(metadata, "autonomyConstraintApplied", result.getAutonomyConstraintApplied());
        putIfNotNull(metadata, "autonomyConstraintSummary", result.getAutonomyConstraintSummary());
        putIfNotNull(metadata, "autonomyConstraintPolicy", result.getAutonomyConstraintPolicy());
        putIfNotNull(metadata, "autonomyConstraintSource", result.getAutonomyConstraintSource());
        putIfNotNull(metadata, "autonomyConstraintVersion", result.getAutonomyConstraintVersion());
        putIfNotNull(metadata, "fieldProvenance", result.getFieldProvenance());
        if (result.getAutonomyConstraintReasons() != null && !result.getAutonomyConstraintReasons().isEmpty()) {
            metadata.put("autonomyConstraintReasons", result.getAutonomyConstraintReasons());
        }
        return Map.copyOf(metadata);
    }

    private Map<String, Object> buildAssessmentSnapshot(ThreatAssessment assessment, String layer) {
        if (assessment == null) {
            return Map.of();
        }
        Map<String, Object> snapshot = new LinkedHashMap<>();
        putIfNotNull(snapshot, "layer", layer);
        putIfNotNull(snapshot, "strategyName", assessment.getStrategyName());
        putIfNotNull(snapshot, "llmAction", assessment.getAction());
        putIfNotNull(snapshot, "autonomousAction", assessment.getAutonomousAction());
        putIfNotNull(snapshot, "llmDecisionPresent", assessment.getLlmDecisionPresent());
        putIfNotNull(snapshot, "technicalFallbackApplied", assessment.getTechnicalFallbackApplied());
        putIfNotNull(snapshot, "technicalFallbackCategory", assessment.getTechnicalFallbackCategory());
        putIfNotNull(snapshot, "technicalFallbackReason", assessment.getTechnicalFallbackReason());
        putIfNotNull(snapshot, "technicalFallbackAction", assessment.getTechnicalFallbackAction());
        putIfNotNull(snapshot, "responseActionFallbackApplied", assessment.getResponseActionFallbackApplied());
        putIfNotNull(snapshot, "responseActionFallbackCategory", assessment.getResponseActionFallbackCategory());
        putIfNotNull(snapshot, "responseActionFallbackReason", assessment.getResponseActionFallbackReason());
        putIfNotNull(snapshot, "responseActionFallbackAction", assessment.getResponseActionFallbackAction());
        putIfNotNull(snapshot, "riskScore", assessment.resolveAuditRiskScore());
        putIfNotNull(snapshot, "confidence", assessment.getConfidence());
        putIfNotNull(snapshot, "llmAuditConfidence", assessment.resolveAuditConfidence());
        putIfNotNull(snapshot, "reasoning", assessment.getReasoning());
        putIfNotNull(snapshot, "assessedAt", assessment.getAssessedAt());
        putIfNotNull(snapshot, "shouldEscalate", assessment.isShouldEscalate());
        putIfNotNull(snapshot, "autonomyConstraintApplied", assessment.getAutonomyConstraintApplied());
        putIfNotNull(snapshot, "autonomyConstraintSummary", assessment.getAutonomyConstraintSummary());
        putIfNotNull(snapshot, "autonomyConstraintPolicy", assessment.getAutonomyConstraintPolicy());
        putIfNotNull(snapshot, "autonomyConstraintSource", assessment.getAutonomyConstraintSource());
        putIfNotNull(snapshot, "autonomyConstraintVersion", assessment.getAutonomyConstraintVersion());
        putIfNotNull(snapshot, "fieldProvenance", assessment.getFieldProvenance());
        if (assessment.getIndicators() != null && !assessment.getIndicators().isEmpty()) {
            snapshot.put("indicators", new ArrayList<>(assessment.getIndicators()));
        }
        if (assessment.getRecommendedActions() != null && !assessment.getRecommendedActions().isEmpty()) {
            snapshot.put("recommendedActions", new ArrayList<>(assessment.getRecommendedActions()));
        }
        if (assessment.getAutonomyConstraintReasons() != null && !assessment.getAutonomyConstraintReasons().isEmpty()) {
            snapshot.put("autonomyConstraintReasons", new ArrayList<>(assessment.getAutonomyConstraintReasons()));
        }
        return snapshot.isEmpty() ? Map.of() : Map.copyOf(snapshot);
    }

    private void putAssessmentSnapshot(SecurityEvent event, String key, Map<String, Object> snapshot) {
        if (event == null || event.getMetadata() == null || key == null || snapshot == null || snapshot.isEmpty()) {
            return;
        }
        event.getMetadata().put(key, snapshot);
    }

    /** The first pass's reason codes for the Layer2 second pass, under their own key; none without codes. */
    private void putFirstPassReasonCodes(SecurityEvent event, ThreatAssessment layer1Assessment) {
        if (event == null || event.getMetadata() == null) {
            return;
        }
        // The explanations a v21 first pass weighed go with its verdict as its reason codes do.
        List<Map<String, Object>> hypotheses = layer1Assessment != null ? layer1Assessment.getHypotheses() : null;
        if (hypotheses == null || hypotheses.isEmpty()) {
            event.getMetadata().remove(PromptRuntimeTelemetrySupport.FIRST_PASS_HYPOTHESES);
        }
        else {
            event.getMetadata().put(PromptRuntimeTelemetrySupport.FIRST_PASS_HYPOTHESES, List.copyOf(hypotheses));
        }
        List<SecurityDecisionOutputContract.Citation> reasonCodes =
                layer1Assessment != null ? layer1Assessment.getReasonCodes() : null;
        if (reasonCodes == null || reasonCodes.isEmpty()) {
            event.getMetadata().remove(PromptRuntimeTelemetrySupport.FIRST_PASS_REASON_CODES);
            return;
        }
        event.getMetadata().put(PromptRuntimeTelemetrySupport.FIRST_PASS_REASON_CODES, List.copyOf(reasonCodes));
    }

    private void putIfNotNull(Map<String, Object> metadata, String key, Object value) {
        if (key != null && value != null) {
            metadata.put(key, value);
        }
    }

    private Map<String, Object> buildErrorMetadata(SecurityEvent event) {
        String requestPath = extractRequestPath(event);
        return buildListenerMetadata(event, requestPath);
    }
}
